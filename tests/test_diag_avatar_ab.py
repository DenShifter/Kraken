"""Offline regression coverage for the opt-in avatar diagnostic."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import diag_avatar_ab as diag  # noqa: E402


class FakeResponse:
    def __init__(self, payload=None, *, status=200, headers=None):
        self.status_code = status
        self.reason = "OK" if status < 400 else "HTTP error"
        self._payload = payload if payload is not None else {}
        self.text = json.dumps(self._payload)
        self.content = self.text.encode("utf-8")
        self.headers = dict(headers or {})
        self.url = ""

    def json(self):
        return self._payload


class FakeCookieJar:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def set(self, name, value, **_kwargs):
        self.values[str(name)] = str(value)

    def get(self, name, default=None):
        return self.values.get(name, default)

    def __iter__(self):
        return iter(SimpleNamespace(name=name, value=value)
                    for name, value in self.values.items())


class FakeRequestsSession:
    def __init__(self):
        self.trust_env = True
        self.proxies = {"http": "ambient-proxy"}
        self.cookies = FakeCookieJar()
        self.calls = []
        self.closed = False

    def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        self.cookies.set("csrftoken", "WEB-CSRF-SECRET")
        response = FakeResponse({"rollout_hash": "rollout-test"})
        response.url = url
        return response

    def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        response = FakeResponse({"status": "ok"})
        response.url = url
        return response

    def close(self):
        self.closed = True


class FakeNativeClient:
    def __init__(self, *, include_csrf=False):
        self.account = {"username": "avatar-test-user", "proxy_dsn": ""}
        self.user_id = "10101"
        self.uuids = {
            "ds_user_id": "10101", "guid": "GUID-101",
            "uuid": "UUID-101", "device_id": "DEVICE-101",
            "phone_id": "PHONE-101",
        }
        self.headers = {"Authorization": "Bearer IGT:2:TOKEN-SECRET"}
        self.private = SimpleNamespace(cookies=FakeCookieJar())
        self._kraken_last_request_auth_metadata = {}
        self._diag_csrf_token = ""
        self.route_cookies = {
            "sessionid": "SESSION-SECRET",
            "ds_user_id": "10101",
            "mid": "MID-TEST",
        }
        if include_csrf:
            self.route_cookies["csrftoken"] = "COOKIE-CSRF"

    def request(self, method, path, **_kwargs):
        if method == "GET" and "current_user" in path:
            response = FakeResponse({
                "status": "ok",
                "user": {"pk": "10101", "username": "avatar-test-user"},
            })
            response.url = path
            return response
        raise AssertionError(f"unexpected native request: {method} {path}")

    def get_current_user(self):
        return self.request("GET", "/api/v1/accounts/current_user/?edit=true")

    def _route_cookie_values(self):
        return dict(self.route_cookies)

    def _cookie_auth_matches_live_user(self, values=None):
        return bool((values or {}).get("ds_user_id") == self.user_id
                    and (values or {}).get("sessionid"))

    def _has_active_igt2_authorization(self):
        return True


class AvatarDiagnosticTests(unittest.TestCase):
    def test_proxy_forms_and_variants_cli_are_parsed_without_opening_db(self):
        self.assertEqual(
            diag._normalize_proxy("127.0.0.1:8080:diag-user:diag-pass"),
            "http://diag-user:diag-pass@127.0.0.1:8080")
        self.assertEqual(
            diag._normalize_proxy("socks5://diag-user:diag-pass@proxy.test:1080"),
            "socks5://diag-user:diag-pass@proxy.test:1080")

        args = diag._parser().parse_args([
            "--account-id", "11", "--db", "/tmp/state-copy.db",
            "--image", "/tmp/avatar.jpg", "--variants", "E",
            "--proxy", "proxy.test:3128:diag-user:diag-pass",
        ])
        self.assertEqual(args.db, Path("/tmp/state-copy.db"))
        self.assertEqual(args.variants, ("E",))
        self.assertEqual(args.proxy,
                         "http://diag-user:diag-pass@proxy.test:3128")

        with patch.dict(os.environ, {
                "KRAKEN_TEST_PROXY": "https://env-user:env-pass@proxy.test:8443"}):
            env_args = diag._parser().parse_args([
                "--account-id", "11", "--db", "/tmp/state-copy.db",
                "--image", "/tmp/avatar.jpg",
            ])
        self.assertEqual(env_args.proxy,
                         "https://env-user:env-pass@proxy.test:8443")

    def test_diagnostic_rejects_live_database_and_hardlink_aliases(self):
        with tempfile.TemporaryDirectory(prefix="kraken-diag-db-") as td:
            live_db = Path(td) / "state.db"
            copied_db = Path(td) / "state-copy.db"
            live_db.write_bytes(b"live database fixture")
            copied_db.write_bytes(b"independent database fixture")

            with patch.object(diag, "_live_database_paths",
                              return_value=(live_db,)):
                with self.assertRaisesRegex(ValueError, "separate copy"):
                    diag._ensure_separate_database_copy(live_db)
                diag._ensure_separate_database_copy(copied_db)

                hardlink = Path(td) / "state-hardlink.db"
                try:
                    os.link(live_db, hardlink)
                except OSError:
                    hardlink = None
                if hardlink is not None:
                    with self.assertRaisesRegex(ValueError, "separate copy"):
                        diag._ensure_separate_database_copy(hardlink)

    def test_missing_cookie_context_csrf_uses_requests_session_and_web_edit_get(self):
        instances = []
        requests_module = ModuleType("requests")

        def make_session():
            session = FakeRequestsSession()
            instances.append(session)
            return session

        requests_module.Session = make_session
        client = FakeNativeClient(include_csrf=False)
        rows = []
        proxy = "http://diag-user:diag-pass@127.0.0.1:8080"

        with patch.dict(sys.modules, {"requests": requests_module}):
            succeeded = diag.run_diagnostics(
                client, store=None, account_id=11,
                image_bytes=b"offline-avatar", image_size=(256, 256),
                emit=rows.append, variants="E", proxy=proxy)

        self.assertTrue(succeeded)
        self.assertEqual(len(instances), 1)
        session = instances[0]
        self.assertFalse(session.trust_env)
        self.assertEqual(session.proxies, {"http": proxy, "https": proxy})
        self.assertEqual(client._diag_web_cookie_values.get("csrftoken"),
                         "WEB-CSRF-SECRET")
        self.assertTrue(session.closed)
        self.assertEqual([call[0] for call in session.calls], ["GET", "POST"])

        get_method, get_url, _get_kwargs = session.calls[0]
        self.assertEqual((get_method, get_url),
                         ("GET", "https://www.instagram.com/accounts/edit/"))
        post_method, post_url, post_kwargs = session.calls[1]
        self.assertEqual((post_method, post_url),
                         ("POST", "https://www.instagram.com/api/v1/accounts/"
                                  "change_profile_picture/"))
        self.assertEqual(post_kwargs["headers"]["X-CSRFToken"],
                         "WEB-CSRF-SECRET")
        self.assertEqual(post_kwargs["data"], {"_csrftoken": "WEB-CSRF-SECRET"})
        self.assertEqual(post_kwargs["headers"]["X-Instagram-AJAX"],
                         "rollout-test")
        safe_output = json.dumps(rows)
        for secret in ("WEB-CSRF-SECRET", "SESSION-SECRET", "diag-pass",
                       "TOKEN-SECRET"):
            self.assertNotIn(secret, safe_output)

    def test_feedback_spam_and_challenge_stop_before_any_next_variant(self):
        generic_failure = "We're sorry, but something went wrong. Please try again."
        stop_payloads = (
            {"status": "fail", "message": generic_failure,
             "error_type": "feedback_required"},
            {"status": "fail", "message": generic_failure, "spam": True},
            {"status": "fail", "message": generic_failure,
             "challenge": "challenge required"},
        )
        for payload in stop_payloads:
            with self.subTest(payload=payload):
                client = FakeNativeClient(include_csrf=True)
                response = FakeResponse(payload, status=200)
                rows = []
                with patch.object(
                        diag, "_send_rupload",
                        return_value=(response, response, None, "UPLOAD-ID", True)
                        ) as rupload, \
                        patch.object(diag, "_send_signed_bind") as signed_bind, \
                        patch.object(diag, "_send_plain_cookie_bind") as plain_bind, \
                        contextlib.redirect_stderr(io.StringIO()):
                    succeeded = diag.run_diagnostics(
                        client, store=None, account_id=11,
                        image_bytes=b"offline-avatar", image_size=(256, 256),
                        emit=rows.append, variants=("A", "C"))

                self.assertFalse(succeeded)
                self.assertEqual(rupload.call_count, 1)
                signed_bind.assert_not_called()
                plain_bind.assert_not_called()
                self.assertEqual(rows[-1]["variant"], "A1.igt2_rupload")

    def test_proxy_credentials_and_web_cookies_are_redacted_from_errors(self):
        proxy = diag._normalize_proxy("proxy.test:8080:diag-user:diag-pass")
        client = FakeNativeClient(include_csrf=True)
        web_session = FakeRequestsSession()
        web_session.cookies.set("csrftoken", "WEB-CSRF-SECRET")
        web_session.cookies.set("sessionid", "WEB-SESSION-SECRET")
        diag._remember_web_cookie_values(client, web_session)
        self.assertEqual(client._diag_web_cookie_values, {
            "csrftoken": "WEB-CSRF-SECRET",
            "sessionid": "WEB-SESSION-SECRET",
        })
        raw = ("connection failed for " + proxy + " WEB-CSRF-SECRET "
               "WEB-SESSION-SECRET SESSION-SECRET TOKEN-SECRET")
        message = diag._safe_exception_message(
            RuntimeError(raw), client, proxy=proxy)
        for secret in ("diag-user", "diag-pass", proxy, "WEB-CSRF-SECRET",
                       "WEB-SESSION-SECRET", "SESSION-SECRET", "TOKEN-SECRET"):
            self.assertNotIn(secret, message)

    def test_multipart_boundary_is_random_neutral_hex(self):
        boundary, body = diag._make_multipart(
            [("_uid", "10101")], b"diagnostic-jpeg")

        self.assertRegex(boundary, r"^[0-9a-f]{32}$")
        self.assertNotIn("kraken", boundary.lower())
        self.assertIn(("--" + boundary + "\r\n").encode("ascii"), body)
        self.assertTrue(body.endswith(("--" + boundary + "--\r\n")
                                       .encode("ascii")))

    def test_avatar_identity_uses_guid_uuid_and_explicit_device_id(self):
        client = FakeNativeClient()
        self.assertEqual(diag._avatar_identity_fields(client), {
            "_uid": "10101", "_uuid": "GUID-101",
            "device_id": "DEVICE-101",
        })
        client.uuids["guid"] = ""
        self.assertEqual(diag._avatar_identity_fields(client)["_uuid"],
                         "UUID-101")


if __name__ == "__main__":
    unittest.main()
