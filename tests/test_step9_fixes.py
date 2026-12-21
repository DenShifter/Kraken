"""Offline regression tests for the requested Step 9 fixes.

FastAPI/Pydantic and the network/media runtimes are deliberately not required:
API functions are compiled from their AST with small request/decorator stubs,
and external I/O is replaced with in-memory SQLite or mocks.
Run with: python tests/test_step9_fixes.py
"""
from __future__ import annotations

import ast
import json
import logging
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import checker, deep_unique  # noqa: E402
from kraken.store import Store  # noqa: E402

API_PATH = ROOT / "kraken" / "api.py"


class _IdentityApp:
    def post(self, *_args, **_kwargs):
        return lambda fn: fn


class _HTTPException(Exception):
    def __init__(self, status_code, detail=None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _api_namespace(*names, **extra):
    """Compile selected api.py definitions without importing FastAPI."""
    tree = ast.parse(API_PATH.read_text(encoding="utf-8"))
    wanted = set(names)
    selected = [node for node in tree.body
                if isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef,
                                     ast.ClassDef))
                and node.name in wanted]
    found = {node.name for node in selected}
    missing = wanted - found
    if missing:
        raise AssertionError(f"API definitions not found: {sorted(missing)}")

    module = ast.Module(
        body=[ast.ImportFrom(module="__future__",
                             names=[ast.alias(name="annotations")],
                             level=0), *selected],
        type_ignores=[],
    )
    ast.fix_missing_locations(module)
    namespace = {
        "__name__": "kraken._step9_api_test",
        "__package__": "kraken",
        "app": _IdentityApp(),
        "HTTPException": _HTTPException,
        "json": json,
        "logging": logging,
        "log": logging.getLogger("kraken.step9.test"),
        "sqlite3": sqlite3,
        "time": __import__("time"),
        "tempfile": tempfile,
    }
    namespace.update(extra)
    exec(compile(module, str(API_PATH), "exec"), namespace)
    return namespace


class _ProxyStore:
    def __init__(self):
        self.items = [
            {"id": 1, "dsn": "http://list-one:8001", "list_id": 11,
             "status": "ok", "enabled": 1, "provider": ""},
            {"id": 2, "dsn": "http://list-two:8002", "list_id": 22,
             "status": "unknown", "enabled": 1, "provider": ""},
            {"id": 3, "dsn": "http://proxy9:8003", "list_id": 0,
             "status": "ok", "enabled": 1, "provider": "9proxy"},
            {"id": 4, "dsn": "http://bad:8004", "list_id": 11,
             "status": "bad", "enabled": 1, "provider": ""},
            {"id": 5, "dsn": "http://disabled:8005", "list_id": 11,
             "status": "ok", "enabled": 0, "provider": ""},
        ]
        self.log = Mock()

    def proxies(self, only_enabled=False):
        if only_enabled:
            return [p for p in self.items if p.get("enabled")]
        return list(self.items)


class _FakeCheckerJob:
    instances = []

    def __init__(self, rows, **kwargs):
        self.rows = rows
        self.threads = kwargs.get("threads", 5)
        self.use_proxy_pool = kwargs.get("use_proxy_pool", True)
        self.kwargs = kwargs
        self.started = False
        self.instances.append(self)

    def start(self):
        self.started = True

    def progress(self):
        return {"running": False}

    def stop(self):
        pass


class CheckerProxySelectionTests(unittest.TestCase):
    def setUp(self):
        _FakeCheckerJob.instances.clear()
        self.store = _ProxyStore()
        self.checker_stub = SimpleNamespace(
            parse_lines=lambda _text: ["parsed-row"],
            CheckerJob=_FakeCheckerJob,
        )
        self.ns = _api_namespace(
            "_checker_proxies", "_proxies_for_check", "checker_start",
            store=self.store,
            checker=self.checker_stub,
            _checker_state={"job": None},
        )

    def _start(self, source, list_id=0):
        body = SimpleNamespace(
            text="alice:secret", threads=3, use_proxy_pool=True,
            proxy_source=source, proxy_list_id=list_id,
        )
        return self.ns["checker_start"](body)

    def test_checker_start_passes_the_selected_list_directly_to_job(self):
        response = self._start("list", 11)

        self.assertTrue(response["started"])
        self.assertEqual(response["proxies"], 1)
        job, = _FakeCheckerJob.instances
        self.assertEqual(job.kwargs["proxies"], ["http://list-one:8001"])
        self.assertTrue(job.started)

    def test_all_and_proxy9_are_resolved_from_their_selected_sources(self):
        for source, expected in (
            ("all", ["http://list-one:8001", "http://list-two:8002",
                     "http://proxy9:8003"]),
            ("proxy9", ["http://proxy9:8003"]),
        ):
            with self.subTest(source=source):
                _FakeCheckerJob.instances.clear()
                self.ns["_checker_state"] = {"job": None}
                response = self._start(source)
                self.assertEqual(response["proxies"], len(expected))
                self.assertEqual(_FakeCheckerJob.instances[-1].kwargs["proxies"],
                                 expected)

    def test_mismatched_or_empty_selection_fails_closed(self):
        for source, list_id in (("list", 0), ("list", 999),
                                ("proxy9", 11), ("all", 11),
                                ("unknown", 0)):
            with self.subTest(source=source, list_id=list_id):
                self.ns["_checker_state"] = {"job": None}
                with self.assertRaises(_HTTPException) as caught:
                    self._start(source, list_id)
                self.assertEqual(caught.exception.status_code, 400)
        self.assertEqual(_FakeCheckerJob.instances, [])

    def test_checker_job_does_not_replace_an_injected_pool_with_global_pool(self):
        row = checker.Row(idx=1, raw="alice:secret")
        job = checker.CheckerJob([row], proxies=["http://selected:9000"])
        fake_thread = Mock()
        with patch.object(checker, "_pick_proxies",
                          side_effect=AssertionError("unexpected global pool")) as pick:
            with patch.object(checker.threading, "Thread", return_value=fake_thread):
                job.start()
        self.assertEqual(job._proxies, ["http://selected:9000"])
        pick.assert_not_called()
        fake_thread.start.assert_called_once()


class CheckerTempDirectoryTests(unittest.TestCase):
    def test_check_row_uses_platform_temp_directory(self):
        class Engine:
            device_label = "test iPhone"
            tls_applied = "ios"

            def login(self):
                return None

            def account_info(self):
                return SimpleNamespace(username="alice", followers=1,
                                       following=2, media_count=3)

            def session_cookies(self):
                return {}

            def close(self):
                return None

        engine = Engine()
        row = checker.Row(idx=1, raw="alice:secret", login="alice",
                          password="secret")
        job = checker.CheckerJob([row], proxies=["http://proxy:8000"])
        job._proxies = ["http://proxy:8000"]

        with patch("kraken.engines.make_engine", return_value=engine) as make_engine:
            with patch.object(checker, "_reels_stats", return_value=(0, 0)):
                job._check_row(row, 0)

        self.assertEqual(
            make_engine.call_args.args[2],
            Path(tempfile.gettempdir()) / "kraken_checker_sessions",
        )
        self.assertEqual(row.status, "live")


class AccountBulkUpsertTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory(prefix="kraken-step9-bulk-")
        self.store = Store(Path(self.tempdir.name) / "accounts.sqlite")
        self.list_id = self.store.add_account_list("Step 9 Android import")

    def tearDown(self):
        self.store.close()
        self.tempdir.cleanup()

    def test_repeated_android_import_uses_upsert_and_counts_refreshes(self):
        real_upsert = self.store.upsert_account
        upsert_calls = []

        def tracked_upsert(**kwargs):
            upsert_calls.append(dict(kwargs))
            return real_upsert(**kwargs)

        self.store.upsert_account = tracked_upsert
        ns = _api_namespace(
            "_save_imported_account", "account_list_bulk",
            store=self.store,
            _proxy_from_line=lambda _line: "",
            _rotate_from_line=lambda _line: "",
            _purge_sessions_for=lambda _login: None,
            proxies=SimpleNamespace(normalize_dsn=lambda dsn: dsn),
        )

        response = ns["account_list_bulk"](
            self.list_id,
            {"text": "alice:first-password\nalice:refreshed-password",
             "platform": "android"},
        )

        self.assertEqual(response["added"], 1)
        self.assertEqual(response["refreshed"], 1)
        self.assertEqual(response["total"], 2)
        self.assertEqual(response["errors"], [])
        self.assertEqual(len(upsert_calls), 2)
        self.assertTrue(all(call["platform"] == "android"
                            for call in upsert_calls))
        accounts = self.store.accounts(list_id=self.list_id)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["platform"], "android")
        self.assertEqual(accounts[0]["password"], "refreshed-password")


class PresetDeclarationTests(unittest.TestCase):
    def test_preset_in_declares_photo_folder_once_and_remains_instantiable(self):
        tree = ast.parse(API_PATH.read_text(encoding="utf-8"))
        preset = next(node for node in tree.body
                      if isinstance(node, ast.ClassDef)
                      and node.name == "PresetIn")
        photo_fields = [node for node in preset.body
                        if isinstance(node, ast.AnnAssign)
                        and isinstance(node.target, ast.Name)
                        and node.target.id == "photo_folder"]
        self.assertEqual(len(photo_fields), 1)

        module = ast.Module(
            body=[ast.ImportFrom(module="__future__",
                                 names=[ast.alias(name="annotations")],
                                 level=0), preset],
            type_ignores=[],
        )
        ast.fix_missing_locations(module)
        namespace = {"BaseModel": type("BaseModel", (), {})}
        exec(compile(module, str(API_PATH), "exec"), namespace)
        self.assertEqual(namespace["PresetIn"]().photo_folder, "")


class DeepUniqueAudioTests(unittest.TestCase):
    def test_audio_passthrough_is_explicitly_connected_when_audio_layer_is_off(self):
        with tempfile.TemporaryDirectory(prefix="kraken-step9-audio-") as tmp:
            src = Path(tmp) / "source.mp4"
            dst = Path(tmp) / "result.mp4"
            src.write_bytes(b"input")
            captured = {}

            def fake_run(command, _timeout, **_kwargs):
                captured["command"] = list(command)
                Path(command[-1]).write_bytes(b"x" * 2048)

            with patch.object(deep_unique, "have_ffmpeg", return_value=True), \
                    patch.object(deep_unique, "ffmpeg_path", return_value="ffmpeg"), \
                    patch.object(deep_unique, "probe_streams",
                                 return_value={"width": 1080, "height": 1920,
                                               "duration": 1.0,
                                               "has_audio": True,
                                               "audio_sample_rate": 44100}), \
                    patch.object(deep_unique, "build_visual_filter",
                                 return_value=("[0:v]null[vout]", "test 1.000x", [])), \
                    patch.object(deep_unique, "build_audio_filter") as audio_filter, \
                    patch.object(deep_unique, "build_container_args", return_value=[]), \
                    patch.object(deep_unique, "_run", side_effect=fake_run):
                result = deep_unique.process(
                    src, dst,
                    opts={"audio_on": 0, "rotate": 0, "speed": 0,
                          "color": 0, "noise": 0},
                    seed=123,
                )

            audio_filter.assert_not_called()
            command = captured["command"]
            graph = command[command.index("-filter_complex") + 1]
            self.assertEqual(graph,
                             "[0:v]null[vout];[0:a]anull[aout]")
            self.assertIn("[aout]", command)
            self.assertTrue(result["audio"])
            self.assertNotIn("аудио", result["layers"])


class CleanupTests(unittest.TestCase):
    def test_root_debug_upload_script_is_absent(self):
        self.assertFalse((ROOT / "debug_upload.py").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
