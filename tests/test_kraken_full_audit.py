"""Unified offline smoke/integration audit for KRAKEN.

The suite composes the repository's step-level unittest audits and adds the
remaining cross-cutting regressions. It uses only the standard library. When
optional web dependencies are absent, tiny import-time stubs let the real
application modules load; tests replace network/media boundaries with mocks.

Run from the repository root:
    python -m unittest tests/test_kraken_full_audit.py -v
"""
from __future__ import annotations

import atexit
import copy
import importlib
import importlib.util
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _module_available(name: str) -> bool:
    if name in sys.modules and sys.modules[name] is not None:
        return True
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def _install_optional_dependency_stubs() -> None:
    """Stub only missing imports; no requests, FastAPI, or Pydantic calls run."""
    if not (_module_available("fastapi") and _module_available("pydantic")):
        class _HTTPException(Exception):
            def __init__(self, status_code, detail=None):
                super().__init__(detail)
                self.status_code = status_code
                self.detail = detail

        class _BaseModel:
            """Minimal field/default container for API schema smoke tests."""
            def __init__(self, **kwargs):
                for cls in reversed(type(self).__mro__):
                    annotations = getattr(cls, "__annotations__", {})
                    for name in annotations:
                        if name in kwargs or name not in cls.__dict__:
                            continue
                        setattr(self, name, copy.deepcopy(cls.__dict__[name]))
                for name, value in kwargs.items():
                    setattr(self, name, value)

            def dict(self, *args, **kwargs):
                return dict(vars(self))

            def model_dump(self, *args, **kwargs):
                return dict(vars(self))

        class _FastAPI:
            def __init__(self, *args, **kwargs):
                self.title = kwargs.get("title", "")

            def mount(self, *args, **kwargs):
                return None

            def __getattr__(self, name):
                if name in {"get", "post", "put", "delete", "on_event"}:
                    return lambda *args, **kwargs: (lambda fn: fn)
                raise AttributeError(name)

        fastapi = types.ModuleType("fastapi")
        fastapi.FastAPI = _FastAPI
        fastapi.HTTPException = _HTTPException
        fastapi.File = lambda default=None, *args, **kwargs: default
        fastapi.Form = lambda default=None, *args, **kwargs: default
        fastapi.Request = type("Request", (), {})
        fastapi.UploadFile = type("UploadFile", (), {})
        responses = types.ModuleType("fastapi.responses")
        responses.FileResponse = lambda *args, **kwargs: None
        staticfiles = types.ModuleType("fastapi.staticfiles")
        staticfiles.StaticFiles = lambda *args, **kwargs: None
        pydantic = types.ModuleType("pydantic")
        pydantic.BaseModel = _BaseModel
        sys.modules.update({
            "fastapi": fastapi,
            "fastapi.responses": responses,
            "fastapi.staticfiles": staticfiles,
            "pydantic": pydantic,
        })

    if not _module_available("requests"):
        # Proxies/Telegram import requests at module load; no test invokes it.
        sys.modules["requests"] = types.ModuleType("requests")


# Import the full API only against a disposable data directory. This allows
# the existing API/worker tests to exercise real code without touching state.db
# or log files in the checkout.
_BOOTSTRAP = tempfile.TemporaryDirectory(prefix="kraken-full-audit-api-")
_OLD_KRAKEN_DATA = os.environ.get("KRAKEN_DATA")
os.environ["KRAKEN_DATA"] = _BOOTSTRAP.name
from kraken import paths as _paths  # noqa: E402

_OLD_PATH_DATA = _paths.DATA_DIR
_OLD_PATH_TMP = _paths.TMP_DIR
_OLD_MIGRATE = _paths.migrate_legacy_data
_paths.DATA_DIR = Path(_BOOTSTRAP.name).resolve()
_paths.TMP_DIR = _paths.DATA_DIR / "tmp"
_paths.migrate_legacy_data = lambda: []  # noqa: E731
_install_optional_dependency_stubs()
try:
    api = importlib.import_module("kraken.api")
finally:
    _paths.migrate_legacy_data = _OLD_MIGRATE
    _paths.DATA_DIR = _OLD_PATH_DATA
    _paths.TMP_DIR = _OLD_PATH_TMP
    if _OLD_KRAKEN_DATA is None:
        os.environ.pop("KRAKEN_DATA", None)
    else:
        os.environ["KRAKEN_DATA"] = _OLD_KRAKEN_DATA

from kraken import proxies, tls  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.store import Store  # noqa: E402
from kraken.worker import Runner  # noqa: E402
import kraken.worker as worker_module  # noqa: E402


def _cleanup_api_bootstrap() -> None:
    try:
        api.store.close()
    except Exception:  # noqa: BLE001
        pass
    _BOOTSTRAP.cleanup()


atexit.register(_cleanup_api_bootstrap)


def _load_local_test_module(filename: str):
    path = TESTS / filename
    name = f"_kraken_full_audit_{path.stem}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load audit module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# These modules contain the detailed, already-offline suites for encoding,
# schema/jobs, media formats, the earlier steps, and Step 9. This aggregator
# runs their TestCases together with the additional regressions below.
_AUDIT_MODULES = tuple(_load_local_test_module(name) for name in (
    "test_encoding_audit.py",
    "test_store_schema_audit.py",
    "test_worker_job_context_audit.py",
    "test_preset_media_formats_audit.py",
    "test_step5_bio_session_audit.py",
    "test_step6_ios_fingerprint.py",
    "test_step7_ios_api.py",
    "test_step8_reels_pipeline.py",
    "test_step9_fixes.py",
))


class FullAuditPresetToggleTests(unittest.TestCase):
    """String-zero flags stay disabled even when their text/path is populated."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kraken-full-audit-flags-")
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.db")
        self.store.set_setting("warmup_enabled", "1")
        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            self.runner = Runner(self.store, self.root / "runner")

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_off_switches_override_populated_warmup_profile_and_caption_fields(self):
        preset_id = self.store.add_preset("full-audit-flags")
        preset = {
            "id": preset_id,
            "warmup_on": "0",
            "warmup_posts_min": "8",
            "warmup_posts_max": "12",
            "cover_enabled": "0",
            "cover_on": "0",
            "caption_on": "0",
            "caption": "This text must not be used",
            "clean_on": "0",
            "clean_posts": "1",
            "clean_stories": "1",
            "avatar_on": "0",
            "avatar_folder": str(self.root / "avatars"),
            "avatar_delete_used": "1",
            "profile_name_on": "0",
            "profile_name_template": "Filled {username}",
            "bio_on": "0",
            "bio_mode": "template",
            "bio_template": "Filled bio text",
            "bio_link_on": "0",
            "bio_link_urls": "https://example.invalid/",
            "pro_on": "0",
            "pro_category": "Filled category",
            "cta_on": "0",
            "cta_text": "Filled first comment",
        }

        settings = self.runner._warmup_settings(
            preset_id, {}, preset=preset)
        self.assertFalse(settings["_warmup"]["enabled"])
        self.assertEqual(settings["cover_enabled"], 0)
        self.assertEqual(settings["cover_on"], 0)

        caption_probe = {"caption_on": "0", "caption": "filled caption"}
        with patch.object(worker_module.tagbank, "preset_tag_pool",
                          return_value=([], "test-empty")):
            diagnostic = self.runner.caption_diagnostics(caption_probe)
        self.assertIn("подпись: выключена", diagnostic)

        account_id = self.store.add_account(
            name="flag-user", username="flag_user", platform="ios")
        account = self.store.account(account_id)
        engine = Mock()
        with patch.object(worker_module.stories, "pick_media") as pick_avatar:
            self.runner._profile_prepare(engine, account, preset, jid=0)

        pick_avatar.assert_not_called()
        for method in ("my_media_ids", "my_highlight_ids", "my_story_ids",
                       "change_avatar", "change_name", "change_bio",
                       "set_bio_link", "switch_professional"):
            getattr(engine, method).assert_not_called()


class FullAuditProxyFinallyTests(unittest.TestCase):
    def test_proxy_lease_releases_when_session_error_escapes_worker(self):
        with tempfile.TemporaryDirectory(prefix="kraken-full-audit-lease-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            try:
                account_id = store.add_account(
                    name="lease-user", username="lease_user")
                account = store.account(account_id)
                with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
                    runner = Runner(store, root / "runner")

                proxy = {"id": 51, "name": "lease-proxy",
                         "dsn": "http://127.0.0.1:8051"}
                lease = Mock()
                lease.claim.return_value = proxy
                failure = EngineError(
                    "logout_reason: 2", ErrorKind.SESSION, retryable=False)
                job = {"id": 901, "account_id": account_id, "task_id": 902}
                with patch.object(runner, "_config_for", return_value={}), \
                        patch.object(runner, "_lease_pool", return_value=[proxy]), \
                        patch.object(runner, "_lease_per_proxy", return_value=1), \
                        patch.object(runner, "_process_job_locked",
                                     side_effect=failure), \
                        patch.object(proxies, "LEASES", lease):
                    with self.assertRaises(EngineError) as caught:
                        runner._process_job_locked_account(job)

                self.assertEqual(caught.exception.kind, ErrorKind.SESSION)
                lease.claim.assert_called_once()
                lease.release.assert_called_once_with(account_id)
            finally:
                store.close()


class FullAuditPublicAccountPrivacyTests(unittest.TestCase):
    def test_stored_profile_fields_are_not_returned_to_the_ui(self):
        public = api._public_account({
            "id": 1, "name": "private-profile", "username": "private-profile",
            "password": "", "cookies": "", "totp_secret": "",
            "platform": "ios", "ios_token": "", "ios_meta_json": "{}",
            "ios_device_json": "{}", "ios_ua_json": "{}",
            "ios_app_json": "{}", "uuids": "{}",
            "profile_fields_json": "private-email@example.test",
        })
        self.assertNotIn("profile_fields_json", public)
        self.assertNotIn("private-email@example.test", repr(public))

    def test_public_account_cookie_summary_omits_stable_user_id(self):
        public = api._public_account({
            "id": 2, "name": "cookie-account", "username": "cookie-account",
            "password": "", "cookies": (
                "sessionid=123456%3A" + "a" * 32 + "; ds_user_id=123456"),
            "totp_secret": "", "platform": "android",
        })

        self.assertEqual(public["cookies_info"]["count"], 2)
        self.assertNotIn("user_id", public["cookies_info"])
        self.assertNotIn("123456", repr(public["cookies_info"]))


class FullAuditUpdatedStateHeaderTests(unittest.TestCase):
    def test_ig_set_headers_update_session_state_and_are_persisted(self):
        client = tls.NativeIosClient.__new__(tls.NativeIosClient)
        client.state = {}
        client.headers = tls.CaseInsensitiveDict()
        client.private = SimpleNamespace(headers=tls.CaseInsensitiveDict())
        client.uuids = {}
        client.user_id = ""
        client._on_state_update = Mock()
        client._save_state = Mock()
        response = SimpleNamespace(headers={
            "ig-set-authorization": "Bearer IGT:2:refreshed-token",
            "ig-set-www-claim": "claim-refreshed",
            "ig-set-x-mid": "mid-refreshed",
            "ig-set-ig-u-ds-user-id": "1234567",
            "ig-set-ig-u-rur": "US%2CEAST%3Aregion",
        })

        saved = client._capture_state_headers(response)
        self.assertEqual(saved["authorization"],
                         "Bearer IGT:2:refreshed-token")
        self.assertEqual(saved["www_claim"], "claim-refreshed")
        self.assertEqual(saved["mid"], "mid-refreshed")
        self.assertEqual(saved["ds_user_id"], "1234567")
        self.assertEqual(saved["rur"], "US,EAST:region")
        self.assertEqual(client.headers["Authorization"],
                         "Bearer IGT:2:refreshed-token")
        self.assertEqual(client.private.headers["X-IG-WWW-Claim"],
                         "claim-refreshed")
        self.assertEqual(client.private.headers["X-MID"], "mid-refreshed")
        self.assertEqual(client.private.headers["ig-u-rur"], "US,EAST:region")
        self.assertEqual(client.state["ig-u-ds-user-id"], "1234567")
        client._on_state_update.assert_called_once()
        client._save_state.assert_called_once_with()


def load_tests(loader, standard_tests, pattern):
    """Run all requested audit step suites in one unittest invocation."""
    suite = unittest.TestSuite()
    for module in _AUDIT_MODULES:
        suite.addTests(loader.loadTestsFromModule(module))
    suite.addTests(loader.loadTestsFromTestCase(FullAuditPresetToggleTests))
    suite.addTests(loader.loadTestsFromTestCase(FullAuditProxyFinallyTests))
    suite.addTests(loader.loadTestsFromTestCase(FullAuditPublicAccountPrivacyTests))
    suite.addTests(loader.loadTestsFromTestCase(FullAuditUpdatedStateHeaderTests))
    return suite


if __name__ == "__main__":
    unittest.main(verbosity=2)
