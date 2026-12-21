"""Regression tests for safe Instagram Authorization refresh/persistence."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from requests.cookies import RequestsCookieJar
from requests.structures import CaseInsensitiveDict

from kraken import http_log, ios_session, session_files, tls
from kraken.engines.api_engine import ApiEngine
from kraken.store import Store


class FakeResponse:
    def __init__(self, status, headers=None, body=None, url=""):
        self.status_code = int(status)
        self.headers = CaseInsensitiveDict(headers or {})
        self.text = (body if isinstance(body, str)
                     else json.dumps(body or {}, separators=(",", ":")))
        self.url = url
        self.reason = "Forbidden" if self.status_code >= 400 else "OK"
        self.http_version = 2

    def json(self):
        return json.loads(self.text)


class FakePrivateSession:
    """Small deterministic stand-in for IosSession; it never performs I/O."""

    def __init__(self, responder):
        self.headers = CaseInsensitiveDict()
        self.cookies = RequestsCookieJar()
        self.last_ip = ""
        self.history = []
        self.calls = []
        self._responder = responder

    def request(self, method, url, **kwargs):
        headers = CaseInsensitiveDict(kwargs.get("headers") or {})
        self.calls.append({"method": method, "url": url,
                           "headers": headers, "kwargs": kwargs})
        response = self._responder(method, url, kwargs)
        response.url = response.url or url
        return response

    def _remember(self, *args, **kwargs):
        self.history.append((args, kwargs))

    def close(self):
        return None


class IgAuthorizationStateTests(unittest.TestCase):
    def test_shared_validator_rejects_empty_stub_and_internal_whitespace(self):
        invalid = (
            None, "", " \t ", "Bearer", "Bearer ", "Bearer IGT:2",
            "Bearer IGT:2:", "Bearer token payload", "Bearer token\nmore",
            "Bearer token\rmore", "Basic token",
        )
        for value in invalid:
            with self.subTest(value_type=type(value).__name__):
                self.assertFalse(ios_session.is_valid_ig_authorization(value))

        self.assertTrue(ios_session.is_valid_ig_authorization(
            "  bEaReR\topaque-token-1 \t"))
        self.assertTrue(ios_session.is_valid_ig_authorization(
            "Bearer IGT:2:opaque-token-1"))

    def test_dump_parser_drops_stub_but_keeps_valid_authorization(self):
        stub = ios_session.session_from_dump({
            "session": {"authorization": "Bearer IGT:2:"}})
        self.assertNotIn("authorization", stub)

        valid = ios_session.encode_token({"ds_user_id": "123456"})
        parsed = ios_session.session_from_dump({
            "session": {"authorization": valid}})
        self.assertEqual(parsed["authorization"], ios_session.extract_token(valid))

        account = {"ios_meta_json": json.dumps({
            "authorization": "Bearer IGT:2:"})}
        self.assertNotIn("authorization", ios_session.state_headers_from_dump(account))
        self.assertEqual(ios_session.account_auth_from_record(account)[0], "")

    def test_sync_session_headers_retains_old_for_empty_and_stub(self):
        old = ios_session.extract_token(
            ios_session.encode_token({"ds_user_id": "123456"}))
        target = CaseInsensitiveDict({"Authorization": old})
        session = SimpleNamespace(headers=target)
        for value in ("", "Bearer", "Bearer IGT:2:"):
            with self.subTest(response_value="empty" if not value else "stub"):
                response = FakeResponse(403, {"ig-set-authorization": value})
                self.assertEqual(tls.sync_session_headers(session, response), {})
                self.assertEqual(target["Authorization"], old)

        new = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "new-session"}))
        changes = tls.sync_session_headers(
            session, FakeResponse(403, {"ig-set-authorization": new}))
        self.assertEqual(changes["Authorization"], new)
        self.assertEqual(target["Authorization"], new)

    def test_403_refresh_updates_memory_store_meta_and_file_before_control_get(self):
        old_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "old-session"}))
        new_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "new-session"}))
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-ig-auth-403-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            try:
                account_id = store.add_account(
                    name="auth-test", username="auth-test", platform="ios",
                    ios_token=old_token)
                account = store.account(account_id)
                responses = []

                def respond(method, url, _kwargs):
                    responses.append((method, url))
                    live_user = {"user": {"pk": "123456",
                                           "username": "auth-test"}}
                    if len(responses) == 1:
                        # NativeIosClient requires an account-bound current_user
                        # response before it will issue any POST.
                        return FakeResponse(200, {}, live_user, url=url)
                    if len(responses) == 2:
                        # The edit POST itself fails, but refreshes Authorization.
                        return FakeResponse(
                            403, {"ig-set-authorization": new_token},
                            {"status": "fail", "message": "login_required"},
                            url=url)
                    return FakeResponse(200, {}, live_user, url=url)

                private = FakePrivateSession(respond)
                session_file = root / "sessions" / "auth-test" / "session.json"
                with patch.object(tls, "IosSession", return_value=private):
                    client = tls.NativeIosClient(
                        session_file, account,
                        proxy="http://127.0.0.1:8000")
                    with self.assertRaises(tls.NativeHttpError):
                        client.request("POST", "/api/v1/accounts/edit_profile/",
                                       data={"biography": "test"})

                    # The 403 response has already refreshed all in-memory and
                    # persisted auth state before the independent control GET.
                    self.assertEqual(client.headers["Authorization"], new_token)
                    self.assertEqual(client.state["authorization"], new_token)
                    self.assertEqual(client.account["ios_token"], new_token)
                    row = store.account(account_id)
                    self.assertEqual(row["ios_token"], new_token)
                    meta = json.loads(row["ios_meta_json"])
                    self.assertEqual(meta["authorization"], new_token)
                    saved_file = json.loads(session_file.read_text(encoding="utf-8"))
                    self.assertEqual(saved_file["authorization"], new_token)

                    current_user = client.get_current_user()
                    self.assertEqual(current_user["user"]["pk"], "123456")
                    self.assertEqual(len(responses), 3)
                    self.assertEqual(responses[0][0], "GET")
                    self.assertEqual(responses[1][0], "POST")
                    self.assertEqual(responses[2][0], "GET")
                    sent_auth = private.calls[2]["headers"].get("Authorization")
                    self.assertEqual(sent_auth, new_token)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_empty_start_and_stub_response_never_save_authorization(self):
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-ig-auth-stub-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            try:
                account_id = store.add_account(
                    name="empty-auth", username="empty-auth", platform="ios")
                account = store.account(account_id)
                stub = "Bearer IGT:2:"
                private = FakePrivateSession(lambda method, url, _kwargs:
                    FakeResponse(403, {"ig-set-authorization": stub},
                                 {"status": "fail"}, url=url))
                session_file = root / "sessions" / "empty-auth" / "session.json"
                with patch.object(tls, "IosSession", return_value=private):
                    client = tls.NativeIosClient(
                        session_file, account,
                        proxy="http://127.0.0.1:8000")
                    with self.assertRaises(tls.NativeHttpError):
                        client.request("POST", "/api/v1/accounts/edit_profile/",
                                       data={"biography": "test"})

                row = store.account(account_id)
                saved = json.loads(session_file.read_text(encoding="utf-8"))
                self.assertEqual(row["ios_token"], "")
                self.assertNotIn("authorization", json.loads(
                    row["ios_meta_json"] or "{}"))
                self.assertEqual(client.account.get("ios_token"), "")
                self.assertFalse(ios_session.is_valid_ig_authorization(
                    client.state.get("authorization")))
                self.assertFalse(ios_session.is_valid_ig_authorization(
                    saved.get("authorization")))
                self.assertNotIn(stub, json.dumps(saved))
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_http_error_stub_or_empty_header_retains_previous_token(self):
        old_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "retained-session"}))
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-ig-auth-retain-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            try:
                for index, replacement in enumerate(("", "Bearer IGT:2:"), 1):
                    name = f"retained-auth-{index}"
                    account_id = store.add_account(
                        name=name, username=name, platform="ios",
                        ios_token=old_token)
                    account = store.account(account_id)
                    calls = []

                    def respond(method, url, _kwargs):
                        calls.append((method, url))
                        if len(calls) == 1:
                            return FakeResponse(200, {}, {"user": {
                                "pk": "123456", "username": name}}, url=url)
                        return FakeResponse(
                            403, {"ig-set-authorization": replacement},
                            {"status": "fail", "message": "login_required"},
                            url=url)

                    private = FakePrivateSession(respond)
                    session_file = root / "sessions" / name / "session.json"
                    with patch.object(tls, "IosSession", return_value=private):
                        client = tls.NativeIosClient(
                            session_file, account,
                            proxy="http://127.0.0.1:8000")
                        with self.assertRaises(tls.NativeHttpError):
                            client.request(
                                "POST", "/api/v1/accounts/edit_profile/",
                                data={"biography": "test"})

                    self.assertEqual(client.headers["Authorization"], old_token)
                    self.assertEqual(client.state["authorization"], old_token)
                    self.assertEqual(client.account["ios_token"], old_token)
                    row = store.account(account_id)
                    self.assertEqual(row["ios_token"], old_token)
                    saved = json.loads(session_file.read_text(encoding="utf-8"))
                    self.assertEqual(saved["authorization"], old_token)
                    self.assertEqual(len(calls), 2)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_store_ignores_invalid_token_updates_and_empty_new_rows(self):
        previous_active = Store._ACTIVE
        old_token = ios_session.extract_token(
            ios_session.encode_token({"ds_user_id": "123456"}))
        replacement = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "replacement-session"}))
        with tempfile.TemporaryDirectory(prefix="kr-ig-auth-store-") as td:
            store = Store(Path(td) / "state.db")
            try:
                account_id = store.add_account(
                    name="stored-auth", username="stored-auth", platform="ios",
                    ios_token=old_token)
                for bad_value in ("", "Bearer", "Bearer IGT:2:",
                                  "Bearer value with-space"):
                    store.update_account(account_id, ios_token=bad_value)
                    self.assertEqual(store.account(account_id)["ios_token"],
                                     old_token)

                empty_id = store.add_account(
                    name="stub-auth", username="stub-auth", platform="ios",
                    ios_token="Bearer IGT:2:")
                self.assertEqual(store.account(empty_id)["ios_token"], "")

                store.update_account(account_id, ios_token=replacement)
                self.assertEqual(store.account(account_id)["ios_token"], replacement)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_session_file_identity_uses_only_valid_saved_authorization(self):
        token = ios_session.encode_token({"ds_user_id": "7654321"})
        self.assertIn("7654321", session_files._account_ids({"ios_token": token}))
        self.assertEqual(session_files._account_ids({
            "ios_token": token + " invalid-extra"}), set())
        self.assertEqual(session_files.account_keys({
            "ios_token": token + " invalid-extra"}), set())

    def test_http_trace_contains_only_auth_lengths_actions_and_sha8(self):
        previous_trace = http_log.is_trace_enabled()
        previous_detail = http_log.is_enabled()
        previous_sink = http_log._trace_sink
        records = []
        http_log.set_trace_sink(lambda level, message, task_id=None:
                                records.append(message))
        try:
            http_log.set_trace_enabled(True)
            old_token = ios_session.encode_token({
                "ds_user_id": "123456", "sessionid": "old-log-session"})
            new_token = ios_session.encode_token({
                "ds_user_id": "123456", "sessionid": "new-log-session"})
            response_headers = {"ig-set-authorization": new_token}
            http_log.trace_http_response(
                "auth-safe-trace", "POST",
                "https://i.instagram.com/api/v1/accounts/edit_profile/",
                status=403, headers=response_headers,
                authorization_before=old_token,
                body='{"status":"fail","message":"login_required"}')
            row = json.loads(records[-1])
            state = next(item for item in row["response_set_header_states"]
                         if item["header"] == "ig-set-authorization")
            self.assertEqual(state["state_action"], "updated")
            self.assertEqual(state["old_length"], len(old_token))
            self.assertEqual(state["new_length"], len(new_token))
            self.assertEqual(state["old_sha8"],
                             hashlib.sha256(old_token.encode()).hexdigest()[:8])
            self.assertEqual(state["new_sha8"],
                             hashlib.sha256(new_token.encode()).hexdigest()[:8])

            line = http_log.record(
                "POST", "https://i.instagram.com/api/v1/accounts/edit_profile/",
                status=403, headers={"Authorization": new_token}, force=True,
                context={"response_set_header_states":
                         http_log.response_set_header_states(
                             response_headers, authorization_before=old_token)})
            serialized = records[-1] + line
            for secret in (old_token, new_token, "old-log-session",
                           "new-log-session"):
                self.assertNotIn(secret, serialized)
            self.assertIn("authorization_length", line)
            self.assertIn("old_sha8", line)
            self.assertIn("new_sha8", line)

            for value, expected in (
                    ("", "empty_ignored_state_retained"),
                    ("Bearer IGT:2:", "stub_ignored_state_retained")):
                state = next(item for item in
                             http_log.response_set_header_states(
                                 {"ig-set-authorization": value},
                                 authorization_before=old_token)
                             if item["header"] == "ig-set-authorization")
                self.assertEqual(state["state_action"], expected)
                self.assertEqual(state["old_length"], len(old_token))
                self.assertEqual(state["new_length"], len(old_token))
                self.assertNotIn("value", state)
        finally:
            http_log.set_trace_enabled(previous_trace)
            http_log.set_enabled(previous_detail)
            http_log.set_trace_sink(previous_sink)

    def test_api_engine_auth_hydration_is_read_only(self):
        old_token = ios_session.encode_token({"ds_user_id": "123456"})
        account = {
            "id": 99, "name": "api-auth-test", "username": "api-auth-test",
            "platform": "ios", "ios_token": old_token,
            "cookies": "sessionid=123456%3Aengine-session",
        }
        fake_store = SimpleNamespace(update_account=Mock())
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-ig-api-auth-") as td:
            try:
                Store._ACTIVE = fake_store
                engine = ApiEngine(
                    account, Path(td) / "sessions",
                    proxy_dsn="http://127.0.0.1:8000", settings={})
                normalized = engine.ios_token
                self.assertTrue(ios_session.is_valid_ig_authorization(normalized))
                self.assertNotEqual(normalized, old_token)
                self.assertEqual(account["ios_token"], old_token)
                fake_store.update_account.assert_not_called()
            finally:
                Store._ACTIVE = previous_active


if __name__ == "__main__":
    unittest.main()
