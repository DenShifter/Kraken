from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

# Importing the API initializes its Store and data paths. Isolate that bootstrap
# from the checkout and any pre-existing KRAKEN_DATA directory.
_API_BOOTSTRAP = tempfile.TemporaryDirectory(prefix="kraken-step5-api-")
_PATHS_WAS_LOADED = "kraken.paths" in sys.modules
_OLD_DATA = os.environ.get("KRAKEN_DATA")
os.environ["KRAKEN_DATA"] = _API_BOOTSTRAP.name
from kraken import paths as _paths  # noqa: E402

_OLD_PATH_DATA = _paths.DATA_DIR if _PATHS_WAS_LOADED else None
_OLD_PATH_TMP = _paths.TMP_DIR if _PATHS_WAS_LOADED else None
_OLD_MIGRATE = _paths.migrate_legacy_data
_paths.DATA_DIR = Path(_API_BOOTSTRAP.name).resolve()
_paths.TMP_DIR = _paths.DATA_DIR / "tmp"
_paths.migrate_legacy_data = lambda: []  # noqa: E731
from kraken import api, presets  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import (  # noqa: E402
    EngineError, ErrorKind, classify_exception,
)
from kraken.store import Store  # noqa: E402
from kraken.tls import NativeHttpError  # noqa: E402
from kraken.worker import Runner  # noqa: E402

_paths.migrate_legacy_data = _OLD_MIGRATE
if _OLD_DATA is None:
    os.environ.pop("KRAKEN_DATA", None)
else:
    os.environ["KRAKEN_DATA"] = _OLD_DATA
if _PATHS_WAS_LOADED:
    _paths.DATA_DIR = _OLD_PATH_DATA
    _paths.TMP_DIR = _OLD_PATH_TMP
else:
    _paths.DATA_DIR = _paths._data_dir()
    _paths.TMP_DIR = _paths.DATA_DIR / "tmp"


class _JsonRequest:
    def __init__(self, payload: dict):
        self.payload = payload

    async def json(self):
        return self.payload


class Step5BioSessionAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kraken-step5-")
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "state.db")
        self._store_patch = patch.object(api, "store", self.store)
        self._store_patch.start()
        self._preset_root_patch = patch.object(
            api, "PRESET_ROOT", self.root / "presets")
        self._preset_root_patch.start()
        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            self.runner = Runner(self.store, self.root / "runner")

    def tearDown(self):
        self._preset_root_patch.stop()
        self._store_patch.stop()
        self.store.close()
        self.tmp.cleanup()

    def _account(self, username: str = "bio-user", **fields) -> dict:
        account_id = self.store.add_account(
            name=username, username=username, platform="ios", **fields)
        return self.store.account(account_id)

    def test_bio_toggle_roundtrips_through_api_schema_and_ui(self):
        cols = {row["name"]: row for row in self.store.conn.execute(
            "PRAGMA table_info(presets)")}
        self.assertIn("bio_on", cols)
        self.assertEqual(str(cols["bio_on"]["dflt_value"]), "0")

        created = api.preset_create(api.PresetIn(
            name="bio-toggle", bio_on=1, bio_mode="template",
            bio_template="hello {username}"))
        preset_id = created["id"]
        self.assertEqual(self.store.preset(preset_id)["bio_on"], 1)

        updated = asyncio.run(api.preset_update(
            preset_id, _JsonRequest({"bio_on": "0"})))
        saved = updated["preset"]
        self.assertEqual(saved["bio_on"], 0)
        # A one-field toggle update must not wipe the configured bio template.
        self.assertEqual(saved["bio_template"], "hello {username}")

        flags = asyncio.run(api.preset_update(preset_id, _JsonRequest({
            "stories_on": "0", "story_link_on": "0", "bio_link_on": "0",
            "cover_enabled": "0",
        })))['preset']
        self.assertEqual(flags["stories_on"], 0)
        self.assertEqual(flags["story_link_on"], 0)
        self.assertEqual(flags["bio_link_on"], 0)
        self.assertEqual(flags["cover_enabled"], 0)

        html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(
            encoding="utf-8")
        self.assertIn("'bio_on',this.checked?1:0", html)
        self.assertIn("bio_on: p.bio_on || 0", html)

    def test_bio_toggle_gates_template_changes_and_csv_row_consumption(self):
        acc = self._account()

        off_id = self.store.add_preset(
            "bio-off-template", bio_on=0, bio_mode="template",
            bio_template="must not be applied")
        off_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            off_engine, acc, self.store.preset(off_id), jid=0)
        off_engine.change_bio.assert_not_called()

        csv_id = self.store.add_preset(
            "bio-off-csv", bio_on=0, bio_mode="csv", bio_template="")
        self.assertEqual(self.store.add_profile_rows(csv_id, [
            {"bio": "CSV bio must remain unused", "story_link": ""},
        ]), 1)
        self.assertFalse(self.runner._profile_csv_needed(
            self.store.preset(csv_id)))
        csv_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            csv_engine, acc, self.store.preset(csv_id), jid=0)
        csv_engine.change_bio.assert_not_called()
        self.assertEqual(self.store.profile_stats(csv_id)["used"], 0)

        # Story-link CSV remains independent of the bio toggle: its row is
        # claimed for the enabled story sticker, but the bio is still untouched.
        story_id = self.store.add_preset(
            "bio-off-story-link", bio_on=0, bio_mode="csv",
            stories_on=1, story_link_on=1)
        self.store.add_profile_rows(story_id, [{
            "bio": "must not be applied", "story_link": "https://example.test",
        }])
        story_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            story_engine, acc, self.store.preset(story_id), jid=0)
        story_engine.change_bio.assert_not_called()
        self.assertEqual(self.store.profile_stats(story_id)["used"], 1)
        self.assertEqual(self.store.account(acc["id"])["story_link"],
                         "https://example.test")

        header_id = self.store.add_preset(
            "bio-off-profile-link", bio_on=0, bio_mode="template",
            bio_link_on=1, bio_link_source="csv")
        self.store.add_profile_rows(header_id, [{
            "bio": "must not be applied", "story_link": "https://header.example",
        }])
        header_engine = SimpleNamespace(
            change_bio=Mock(), set_bio_link=Mock(return_value=True))
        self.runner._profile_prepare(
            header_engine, acc, self.store.preset(header_id), jid=0)
        header_engine.change_bio.assert_not_called()
        header_engine.set_bio_link.assert_called_once_with(
            "https://header.example", "")

        on_id = self.store.add_preset(
            "bio-on-template", bio_on=1, bio_mode="template",
            bio_template="apply to {username}")
        on_engine = SimpleNamespace(change_bio=Mock(return_value=True))
        self.runner._profile_prepare(
            on_engine, acc, self.store.preset(on_id), jid=0)
        on_engine.change_bio.assert_called_once()
        self.assertIn("bio-user", on_engine.change_bio.call_args.args[0])

    def test_zero_string_flags_stay_disabled_across_profile_helpers(self):
        self.assertFalse(presets.flag_is_on("0"))
        self.assertEqual(presets.publication_format({
            "stories_on": "0", "story_order": "only",
        }), "reels")
        self.assertEqual(presets.publication_format({
            "stories_on": "1", "story_order": "only",
        }), "stories")
        self.assertFalse(self.runner._profile_csv_needed({
            "id": 1, "bio_on": "0", "bio_mode": "csv",
            "stories_on": "0", "story_link_on": "0",
            "bio_link_on": "0", "bio_link_source": "csv",
        }))
        bio_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            bio_engine, self._account("string-zero"),
            {"id": 0, "bio_on": "0", "bio_mode": "template",
             "bio_template": "must stay disabled"}, jid=0)
        bio_engine.change_bio.assert_not_called()
        self.assertIsNone(presets.pick_cover(
            None, {"cover_enabled": "0", "cover_on": "0"},
            covers=[{"path": "unused.jpg"}],
        ))

    def test_logout_reason_two_is_session_and_token_only_account_stops(self):
        for raw in (
                RuntimeError("logout_reason: 2"),
                RuntimeError('{"message":"logout_reason: 2","status":"fail"}')):
            error = classify_exception(raw)
            self.assertEqual(error.kind, ErrorKind.SESSION)
            self.assertFalse(error.retryable)
            self.assertIn("logout_reason: 2", str(error))
            self.assertIs(classify_exception(error), error)

        response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            text='{"message":"logout_reason: 2","status":"fail"}')
        native_error = classify_exception(NativeHttpError(response))
        self.assertEqual(native_error.kind, ErrorKind.SESSION)

        acc = self._account(
            "token-only", password="", ios_token="Bearer IGT:2:opaque",
            auth_mode="cookies", enabled=1)
        engine = ApiEngine(
            acc, self.root / "sessions", proxy_dsn="http://127.0.0.1:9999",
            settings={"api_warmup_session": "0"})
        client = SimpleNamespace(
            get_current_user=Mock(return_value={
                "logout_reason": 2, "message": "session rejected",
            }),
            _save_state=Mock(), login=Mock())
        with patch.object(engine, "_build", return_value=client) as build:
            with self.assertRaises(EngineError) as raised:
                engine.login()
        build.assert_called_once_with(for_login=True)
        client.get_current_user.assert_called_once_with()
        client.login.assert_not_called()  # iOS token auth has no password fallback.
        self.assertEqual(raised.exception.kind, ErrorKind.SESSION)
        self.assertFalse(engine._logged_in)

        task_id = self.store.create_task(0, "token-only-session")
        with self.store.task_context(task_id):
            self.runner._report_login_failure(
                acc, raised.exception, "api", job={"id": 0})
        saved = self.store.account(acc["id"])
        self.assertEqual(saved["enabled"], 0)
        self.assertEqual(saved["status"], "login_required")
        task_messages = [row["message"] for row in self.store.task_logs(task_id)]
        self.assertTrue(any("logout_reason: 2" in message
                            and "session rejected" in message
                            for message in task_messages), task_messages)
        self.assertTrue(any("только iOS-токен, пароля нет" in message
                            for message in task_messages), task_messages)


if __name__ == "__main__":
    unittest.main()
