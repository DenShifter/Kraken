"""Regression coverage for Native WWW-Claim validation and persistence."""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from requests.cookies import RequestsCookieJar
from requests.structures import CaseInsensitiveDict

from kraken import http_log, ios_avatar, ios_session, ios_upload, tls
from kraken.engines.api_engine import ApiEngine
from kraken.store import Store


class FakeResponse:
    def __init__(self, status=200, *, headers=None, payload=None,
                 text=None, url=""):
        self.status_code = int(status)
        self.headers = dict(headers or {})
        self._payload = payload
        self.text = (text if text is not None else
                     json.dumps(payload if payload is not None
                                else {"status": "ok"}, separators=(",", ":")))
        self.url = url
        self.reason = "OK" if status < 400 else "HTTP error"
        self.http_version = 2

    def json(self):
        if self._payload is not None:
            return self._payload
        return json.loads(self.text)


class FakePrivateSession:
    """Requests-shaped transport with deterministic responses and no I/O."""

    def __init__(self, responder=None, *, proxy="", on_state_update=None):
        self.headers = CaseInsensitiveDict()
        self.cookies = RequestsCookieJar()
        self.proxy = proxy
        self.proxies = {}
        self.last_ip = ""
        self.exit_ip = ""
        self.history = []
        self.calls = []
        self._on_state_update = on_state_update
        self.responder = responder or (
            lambda _method, _url, _kwargs: FakeResponse())

    def request(self, method, url, **kwargs):
        row = {
            "method": str(method or "GET").upper(),
            "url": url,
            "kwargs": dict(kwargs),
            "headers": CaseInsensitiveDict(kwargs.get("headers") or {}),
        }
        self.calls.append(row)
        response = self.responder(row["method"], url, kwargs)
        response.url = response.url or url
        return response

    def _remember(self, *args, **kwargs):
        self.history.append((args, kwargs))

    def close(self):
        return None


def igt2_token(user_id="123456"):
    payload = json.dumps({"ds_user_id": str(user_id)}, separators=(",", ":"))
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    return "Bearer IGT:2:" + encoded


def header(call, name):
    return str((call.get("headers") or {}).get(name, "") or "")


class WwwClaimStateTests(unittest.TestCase):
    def setUp(self):
        self.previous_active = getattr(Store, "_ACTIVE", None)
        self.tmp = tempfile.TemporaryDirectory(prefix="kr-www-claim-")
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "state.db")
        Store._ACTIVE = self.store
        self.account_number = 0
        self.token = igt2_token()

    def tearDown(self):
        try:
            self.store.close()
        finally:
            Store._ACTIVE = self.previous_active
            self.tmp.cleanup()

    def add_account(self, *, claim="", cookies=(
            "sessionid=123456%3Acookie-session; ds_user_id=123456")):
        self.account_number += 1
        metadata = {"www_claim": claim} if claim else {}
        account_id = self.store.add_account(
            name=f"claim-{self.account_number}",
            username=f"claim-{self.account_number}",
            platform="ios", ios_token=self.token, cookies=cookies,
            ios_meta_json=json.dumps(metadata))
        self.store.update_account(account_id, ig_user_id="123456")
        return self.store.account(account_id)

    def make_client(self, account, responder=None, *, claim=None,
                    session_file=None):
        client = tls.NativeIosClient.__new__(tls.NativeIosClient)
        client.session_file = Path(session_file or self.root / "session.json")
        client.account = dict(account)
        resolved_claim = (claim if claim is not None else
                          ios_session.www_claim_from_sources(account))
        client.state = {
            "authorization": str(account.get("ios_token") or self.token),
            "user_id": "123456",
            "ds_user_id": "123456",
            "cookies": {},
        }
        if resolved_claim:
            client.state["www_claim"] = resolved_claim
        client.uuids = {
            "ds_user_id": "123456", "device_id": "device-claim-test",
            "phone_id": "phone-claim-test", "guid": "device-claim-test",
        }
        client.user_id = "123456"
        client.headers = CaseInsensitiveDict({
            "Authorization": str(account.get("ios_token") or self.token),
            "X-IG-App-ID": tls.NativeIosClient.APP_ID,
            "User-Agent": "Instagram (iPhone; iOS 18_0; en_US)",
            "X-IG-WWW-Claim": resolved_claim or "0",
        })
        client.private = FakePrivateSession(responder)
        client.private.headers.update(client.headers)
        client.private.cookies.set(
            "ds_user_id", "123456", domain=".instagram.com", path="/")
        client._kraken_current_user_live = True
        client._kraken_current_user_id = "123456"
        client._kraken_current_user_checked_at = time.time()
        client._kraken_profile_cookie_values = {}
        client._kraken_profile_changes_stopped = False
        client._kraken_auth_mode_fallback_outcome = ""
        client._kraken_igt2_refresh_required = False
        client._kraken_avatar_upload_auth_modes = {}
        client._kraken_last_avatar_upload_auth_metadata = {}
        client._kraken_last_avatar_bind_auth_metadata = {}
        client._kraken_last_request_auth_metadata = {}
        client._authorization_needs_persist = False
        client._ios_cookie_upload_mode = False
        client._ios_cookie_upload_cookies = {}
        client.strict_fingerprint = False
        return client

    def assert_persisted_claim(self, account_id, session_file, expected):
        account = self.store.account(account_id)
        metadata = json.loads(account.get("ios_meta_json") or "{}")
        state = json.loads(Path(session_file).read_text(encoding="utf-8"))
        self.assertEqual(metadata.get("www_claim"), expected)
        self.assertEqual(state.get("www_claim"), expected)
        self.assertNotIn("x-ig-www-claim", state)
        return account, state

    def test_classifier_rejects_whitespace_controls_and_response_lookup_ignores_case(self):
        self.assertEqual(ios_session.classify_www_claim(None), "missing")
        self.assertEqual(ios_session.classify_www_claim(""), "missing")
        self.assertEqual(ios_session.classify_www_claim("0"), "zero")
        self.assertEqual(ios_session.classify_www_claim(" HmAc.fresh "), "hmac")
        self.assertEqual(ios_session.classify_www_claim("opaque-token"), "other")
        for invalid in ("hmac.", "hmac.two words", "hmac.one\nline",
                        "hmac.one\rline", "hmac.\x00bad"):
            with self.subTest(invalid=repr(invalid)):
                self.assertEqual(ios_session.classify_www_claim(invalid),
                                 "missing")
                self.assertEqual(ios_session.normalize_www_claim(invalid), "")

        response = FakeResponse(headers={
            "X-iG-SeT-WwW-cLaIm": " hmac.case-insensitive "})
        session = SimpleNamespace(headers=CaseInsensitiveDict())
        changes = tls.sync_session_headers(session, response)
        self.assertEqual(changes["X-IG-WWW-Claim"], "hmac.case-insensitive")
        self.assertEqual(session.headers["X-IG-WWW-Claim"],
                         "hmac.case-insensitive")

    def test_zero_empty_and_invalid_response_values_never_replace_saved_claim(self):
        saved = "hmac.saved-claim"
        for value, expected_action in (
                ("0", "zero_ignored_state_retained"),
                ("", "empty_ignored_state_retained"),
                ("   ", "empty_ignored_state_retained"),
                ("hmac.bad claim", "invalid_ignored_state_retained"),
                ("hmac.bad\r\nclaim", "invalid_ignored_state_retained")):
            with self.subTest(value=repr(value)):
                effective, action = ios_session.www_claim_response_update(
                    value, saved, header_present=True)
                self.assertEqual(effective, saved)
                self.assertEqual(action, expected_action)

        account = self.add_account(claim=saved)
        client = self.make_client(account, claim=saved)
        responses = ["0", "", "hmac.bad claim", "hmac.bad\r\nclaim"]
        def respond_from_list(_method, _url, _kwargs):
            value = responses.pop(0)
            return FakeResponse(403, headers={"X-IG-SET-WWW-CLAIM": value},
                                payload={"message": "login_required"})
        client.private.responder = respond_from_list
        for _ in range(4):
            with self.assertRaises(tls.NativeHttpError):
                client.request("GET", "/api/v1/accounts/current_user/")
            self.assertEqual(client.state.get("www_claim"), saved)
            self.assertEqual(client.headers["X-IG-WWW-Claim"], saved)
            self.assert_persisted_claim(
                account["id"], client.session_file, saved)

    def test_4xx_claim_is_persisted_before_error_then_sent_and_reloaded_by_client_and_engine(self):
        account = self.add_account()
        fresh_400 = "hmac.claim-from-400"
        fresh_403 = "claim-from-403"
        responses = [
            FakeResponse(400, headers={"X-IG-SET-WWW-CLAIM": fresh_400},
                         payload={"message": "bad_request"}),
            FakeResponse(403, headers={"x-Ig-SeT-WwW-cLaIm": fresh_403},
                         payload={"message": "login_required"}),
            FakeResponse(200, payload={"status": "ok"}),
        ]
        client = self.make_client(
            account, lambda _method, _url, _kwargs: responses.pop(0))

        for expected in (fresh_400, fresh_403):
            with self.assertRaises(tls.NativeHttpError):
                client.request("GET", "/api/v1/accounts/current_user/")
            self.assertEqual(client.state.get("www_claim"), expected)
            self.assertEqual(client.headers["X-IG-WWW-Claim"], expected)
            self.assert_persisted_claim(
                account["id"], client.session_file, expected)

        client.request("GET", "/api/v1/accounts/current_user/")
        self.assertEqual(header(client.private.calls[1], "X-IG-WWW-Claim"),
                         fresh_400)
        self.assertEqual(header(client.private.calls[2], "X-IG-WWW-Claim"),
                         fresh_403)

        # Rehydrating the native client reads the same canonical DB/file keys.
        def fake_transport(proxy="", on_state_update=None):
            return FakePrivateSession(
                proxy=proxy, on_state_update=on_state_update)
        with patch.object(tls, "IosSession", side_effect=fake_transport):
            reloaded = tls.NativeIosClient(
                client.session_file, self.store.account(account["id"]), proxy="")
        self.assertEqual(reloaded.state["www_claim"], fresh_403)
        self.assertEqual(reloaded.headers["X-IG-WWW-Claim"], fresh_403)

        # ApiEngine's client-construction path must hydrate the same claim.
        engine = ApiEngine.__new__(ApiEngine)
        engine.account = self.store.account(account["id"])
        engine.settings = {}
        engine.proxy_dsn = "http://127.0.0.1:8000"
        engine.session_file = client.session_file
        engine.account_name = "claim-reload"
        engine.step = Mock()
        engine._resolve_startup_network_profile = lambda: {}
        engine._account_with_startup_network_profile = lambda _profile: dict(
            engine.account)
        with (patch.object(tls, "IosSession", side_effect=fake_transport),
              patch("kraken.engines.api_engine.tls.ensure_transport",
                    return_value=True),
              patch("kraken.engines.api_engine.apply_profile_to_client")):
            rebuilt = engine._build()
        self.assertEqual(rebuilt.headers["X-IG-WWW-Claim"], fresh_403)

    def test_edit_profile_igt2_to_cookie_fallback_carries_fresh_claim(self):
        account = self.add_account()
        fresh = "hmac.claim-before-cookie-fallback"
        responses = [
            FakeResponse(403, headers={"x-ig-set-www-claim": fresh},
                         payload={"message": "login_required"}),
            FakeResponse(200, payload={"status": "ok"}),
        ]
        client = self.make_client(
            account, lambda _method, _url, _kwargs: responses.pop(0))

        def send(mode):
            options = {"_kraken_auth_mode": mode}
            if mode == "cookie":
                options["_kraken_cookie_values"] = (
                    client._route_cookie_values())
            return client.request(
                "POST", "/api/v1/accounts/edit_profile/",
                data="signed_body=test", **options)

        result = client._call_with_auth_fallback(
            "POST", "/api/v1/accounts/edit_profile/", send)
        self.assertEqual(result.json()["status"], "ok")
        first, second = client.private.calls
        self.assertTrue(header(first, "Authorization").startswith("Bearer IGT:2:"))
        self.assertFalse(header(first, "Cookie"))
        self.assertEqual(header(second, "X-IG-WWW-Claim"), fresh)
        self.assertFalse(header(second, "Authorization"))
        self.assertIn("sessionid=", header(second, "Cookie"))
        self.assertEqual(client.state["www_claim"], fresh)
        metadata = json.loads(self.store.account(account["id"])["ios_meta_json"])
        self.assertEqual(metadata["www_claim"], fresh)

    def test_avatar_bind_http_400_keeps_cookie_priority_but_saves_valid_claim(self):
        account = self.add_account()
        fresh = "hmac.claim-from-avatar-400"
        client = self.make_client(account, lambda *_: FakeResponse(
            400, headers={"X-iG-SeT-WwW-cLaIm": fresh},
            payload={"message": "invalid_profile_picture"}))
        cookies = client._route_cookie_values()

        with self.assertRaises(tls.NativeHttpError):
            client.request(
                "POST", "/api/v1/accounts/change_profile_picture/",
                data="signed_body=test", _kraken_auth_mode="cookie",
                _kraken_cookie_values=cookies)

        self.assertEqual(len(client.private.calls), 1)
        self.assertIn("sessionid=", header(client.private.calls[0], "Cookie"))
        self.assertFalse(header(client.private.calls[0], "Authorization"))
        self.assertEqual(client.state["www_claim"], fresh)
        self.assertEqual(client.headers["X-IG-WWW-Claim"], fresh)
        self.assert_persisted_claim(account["id"], client.session_file, fresh)

    def test_avatar_preflight_recovers_valid_account_session_claim_after_zero_fallback(self):
        account = self.add_account()
        saved = "hmac.claim-in-account-session"
        self.store.update_account(account["id"], ios_meta_json=json.dumps({
            "session": {"X-IG-WWW-Claim": saved}}))
        account = self.store.account(account["id"])
        client = self.make_client(account, lambda *_: FakeResponse(
            200, payload={"status": "ok", "user": {"pk": "123456"}}))
        client.state["www_claim"] = "0"
        client.state["x-ig-www-claim"] = "0"
        client.headers["X-IG-WWW-Claim"] = "0"
        client.private.headers["X-IG-WWW-Claim"] = "0"

        client._prepare_avatar_upload()

        self.assertEqual(len(client.private.calls), 1)
        self.assertEqual(header(client.private.calls[0], "X-IG-WWW-Claim"),
                         saved)
        self.assertEqual(client.state["www_claim"], saved)
        self.assertNotIn("x-ig-www-claim", client.state)
        self.assertEqual(client.headers["X-IG-WWW-Claim"], saved)
        self.assertEqual(client.private.headers["X-IG-WWW-Claim"], saved)
        self.assertEqual(
            ios_session.www_claim_from_sources(client.account), saved)

    def test_zero_is_wire_only_and_upload_avatar_wrappers_normalize_claims(self):
        account = self.add_account()
        client = self.make_client(account, lambda *_: FakeResponse())
        client.state.pop("www_claim", None)
        client.headers["X-IG-WWW-Claim"] = "0"
        client.private.headers["X-IG-WWW-Claim"] = "0"
        client.request("GET", "/api/v1/accounts/current_user/")
        self.assertEqual(header(client.private.calls[0], "X-IG-WWW-Claim"), "0")
        self.assertNotIn("www_claim", client.state)
        client._save_state()
        saved_file = json.loads(client.session_file.read_text(encoding="utf-8"))
        self.assertNotIn("www_claim", saved_file)
        self.assertNotIn("x-ig-www-claim", saved_file)
        metadata = json.loads(
            self.store.account(account["id"])["ios_meta_json"] or "{}")
        self.assertNotIn("www_claim", metadata)

        fake_client = SimpleNamespace(
            state={"www_claim": "0", "x-ig-www-claim": "invalid claim"},
            account={}, headers=CaseInsensitiveDict({
                "X-IG-WWW-Claim": "hmac.bad claim"}),
            private=SimpleNamespace(headers=CaseInsensitiveDict({
                "x-ig-www-claim": "hmac.bad claim"})))
        ios_upload._apply_live_www_claim(fake_client)
        self.assertNotIn("www_claim", fake_client.state)
        self.assertEqual(fake_client.headers["X-IG-WWW-Claim"], "0")
        self.assertEqual(fake_client.private.headers["X-IG-WWW-Claim"], "0")

        class AvatarSession:
            def __init__(self):
                self.headers = {"x-iG-wWw-cLaIm": "hmac.avatar-wrapper"}
                self.cookies = RequestsCookieJar()
                self.proxy = "http://proxy"
                self.calls = []

            def post(self, url, **kwargs):
                self.calls.append((url, kwargs))
                return FakeResponse(200, payload={"status": "ok"})

        avatar_session = AvatarSession()
        with patch.object(ios_avatar, "_image_bytes",
                          return_value=(b"jpeg-bytes", "image/jpeg")):
            ios_avatar.upload_photo(
                avatar_session, self.root / "avatar.jpg", dump=False)
        sent_headers = avatar_session.calls[0][1]["headers"]
        self.assertEqual(
            next(value for key, value in sent_headers.items()
                 if key.lower() == "x-ig-www-claim"),
            "hmac.avatar-wrapper")

    def test_response_claim_logs_only_kind_action_length_and_sha_prefix(self):
        secret = "hmac.never-log-this-claim-value"
        expected_sha = hashlib.sha256(secret.encode()).hexdigest()[:12]
        response_headers = {"X-iG-SeT-WwW-cLaIm": secret}
        rows = http_log.response_set_header_states(response_headers)
        row = next(item for item in rows
                   if item["header"] == "x-ig-set-www-claim")
        self.assertEqual(row["www_claim_kind"], "hmac")
        self.assertEqual(row["www_claim_action"], "updated")
        self.assertIs(row["fresh_www_claim_present"], True)
        self.assertEqual(row["www_claim_length"], len(secret))
        self.assertEqual(row["www_claim_sha256_prefix"], expected_sha)
        self.assertNotIn(secret, json.dumps(rows))

        zero_rows = http_log.response_set_header_states(
            {"x-ig-set-www-claim": "0"})
        zero = next(item for item in zero_rows
                    if item["header"] == "x-ig-set-www-claim")
        self.assertEqual(zero["www_claim_kind"], "zero")
        self.assertEqual(zero["www_claim_action"],
                         "zero_ignored_state_retained")
        self.assertNotIn("www_claim_length", zero)
        self.assertNotIn("www_claim_sha256_prefix", zero)

        old_enabled = http_log.is_trace_enabled()
        old_sink = http_log._trace_sink
        http_log.set_trace_enabled(True)
        try:
            http_log.set_trace_sink(lambda _level, line, *_args: None)
            line = http_log.trace_http_response(
                "claim-response", "GET",
                "https://i.instagram.com/api/v1/accounts/current_user/",
                status=403, final_url=(
                    "https://i.instagram.com/api/v1/accounts/current_user/"),
                headers=response_headers, body='{"status":"fail"}')
            self.assertNotIn(secret, line)
            self.assertIn("www_claim_kind", line)
            self.assertIn("www_claim_action", line)
            self.assertIn("fresh_www_claim_present", line)
            self.assertIn(expected_sha, line)
        finally:
            http_log.set_trace_enabled(old_enabled)
            http_log.set_trace_sink(old_sink)

        response = FakeResponse(
            403, headers=response_headers, payload={"message": "login_required"},
            url="https://i.instagram.com/api/v1/accounts/current_user/")
        response._kraken_request_url = response.url
        client = self.make_client(self.add_account())
        with self.assertLogs("kraken.tls", level="INFO") as captured:
            client._trace_claim_state(response)
        rendered = "\n".join(captured.output)
        self.assertNotIn(secret, rendered)
        self.assertIn("www_claim_kind=hmac", rendered)
        self.assertIn("www_claim_sha256_prefix=" + expected_sha, rendered)


if __name__ == "__main__":
    unittest.main()
