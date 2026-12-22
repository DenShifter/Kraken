"""Transport and temporary-DB coverage for one-shot profile auth fallback."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs
from unittest.mock import Mock, patch

from requests.cookies import RequestsCookieJar
from requests.structures import CaseInsensitiveDict

from kraken import http_log, ios_session, tls
from kraken.engines.api_engine import ApiEngine
from kraken.engines.base import EngineError, ErrorKind, classify_exception
from kraken.store import Store


USER_ID = "123456"
SESSIONID = "123456%3Aprofile-session-cookie"
LIVE_HEADERS = {
    "ig-set-x-mid": "MID-LIVE-123",
    "ig-set-u-rur": "RVA,live",
    "ig-set-ig-u-ds-user-id": USER_ID,
}
PROFILE_USER = {
    "pk": USER_ID,
    "username": "profile_test_user",
    "first_name": "Profile",
    "biography": "old bio",
    "external_url": "",
    "email": "",
    "phone_number": "",
    "gender": "unknown",
}


class FakeResponse:
    def __init__(self, status=200, body=None, *, headers=None, url="",
                 text=None):
        self.status_code = int(status)
        self.headers = CaseInsensitiveDict(headers or {})
        self.text = (str(text) if text is not None else
                     json.dumps(body if body is not None else {},
                                ensure_ascii=False, separators=(",", ":")))
        self.url = url
        self.reason = "Forbidden" if self.status_code >= 400 else "OK"
        self.http_version = 2
        self.content = self.text.encode("utf-8")

    def json(self):
        return json.loads(self.text)


def signed_body(call):
    encoded = str(call["kwargs"].get("data") or "")
    signed = parse_qs(encoded).get("signed_body", [""])[0]
    raw = signed.split(".", 1)[1] if "." in signed else signed
    return json.loads(raw)


class FakePrivateSession:
    """requests-shaped transport that records the final NativeIosClient call."""

    def __init__(self, responder):
        self.headers = CaseInsensitiveDict()
        self.cookies = RequestsCookieJar()
        self.last_ip = ""
        self.history = []
        self.calls = []
        self._responder = responder

    def request(self, method, url, **kwargs):
        call = {
            "method": str(method).upper(),
            "url": str(url),
            "headers": CaseInsensitiveDict(kwargs.get("headers") or {}),
            "cookies_at_request": self.cookies.get_dict(),
            "kwargs": kwargs,
        }
        self.calls.append(call)
        response = self._responder(call["method"], call["url"], kwargs)
        response.url = response.url or call["url"]
        return response

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def _remember(self, *args, **kwargs):
        self.history.append((args, kwargs))

    def close(self):
        return None


class AuthModeFallbackTests(unittest.TestCase):
    def setUp(self):
        self._previous_store = Store._ACTIVE
        self._tmp = tempfile.TemporaryDirectory(prefix="kr-auth-fallback-")
        self.root = Path(self._tmp.name)
        self.store = Store(self.root / "state.sqlite")

    def tearDown(self):
        self.store.close()
        Store._ACTIVE = self._previous_store
        self._tmp.cleanup()

    @staticmethod
    def _profile_response(url=""):
        return FakeResponse(200, {"user": dict(PROFILE_USER)},
                            headers=LIVE_HEADERS, url=url)

    def _make_client(self, responder, *, with_sessionid=True, name="fallback"):
        token_payload = {"ds_user_id": USER_ID}
        cookies = ""
        if with_sessionid:
            token_payload["sessionid"] = "123456:profile-session-cookie"
            cookies = (
                f"sessionid={SESSIONID}; ds_user_id={USER_ID}; "
                "mid=MID-COOKIE-INIT; csrftoken=csrf-cookie; rur=RVA,init")
        stored_token = ios_session.extract_token(
            ios_session.encode_token(token_payload))
        account_id = self.store.add_account(
            name=name, username=name, platform="ios", ios_token=stored_token,
            cookies=cookies,
            ios_meta_json=json.dumps({"mid": "MID-META", "rur": "RVA,meta"}))
        account = self.store.account(account_id)
        private = FakePrivateSession(responder)
        session_file = self.root / "sessions" / name / "session.json"
        with patch.object(tls, "IosSession", return_value=private):
            client = tls.NativeIosClient(
                session_file, account, proxy="http://127.0.0.1:8000")
        return client, private, account_id, stored_token, session_file

    @staticmethod
    def _engine(client):
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine.account_name = "profile-fallback-test"
        engine.on_step = None
        engine.step = lambda *args, **kwargs: None
        return engine

    def _make_profile_edit_client(self, profile, post_body, *, name):
        posted_payloads = []

        def respond(method, url, kwargs):
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse(
                    200, {"status": "ok", "user": dict(profile)},
                    headers=LIVE_HEADERS, url=url)
            if (method == "POST" and any(
                    path in url for path in ("/accounts/edit_profile/",
                                             "/accounts/set_biography/"))):
                payload = signed_body({"kwargs": kwargs})
                posted_payloads.append(payload)
                callback_payload = dict(payload)
                if "raw_text" in payload:
                    callback_payload.setdefault("biography", payload["raw_text"])
                body = (post_body(callback_payload) if callable(post_body)
                        else post_body)
                return FakeResponse(200, body, url=url)
            self.fail(f"unexpected profile edit request: {method} {url}")

        client, private, account_id, stored_token, session_file = self._make_client(
            respond, with_sessionid=True, name=name)
        return (client, private, account_id, stored_token, session_file,
                posted_payloads)

    @staticmethod
    def _enable_trace(test):
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        records = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: records.append(line))
        http_log.set_trace_enabled(True)
        test.addCleanup(http_log.set_trace_enabled, previous_enabled)
        test.addCleanup(http_log.set_trace_sink, previous_sink)
        return records

    def test_edit_profile_403_login_required_logout_two_retries_once_and_keeps_old_token(self):
        refreshed_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": USER_ID, "sessionid": "123456:new-server-session"}))
        replacement_from_cookie = ios_session.extract_token(
            ios_session.encode_token({"ds_user_id": USER_ID,
                                     "sessionid": "123456:cookie-issued"}))
        posts = 0

        def respond(method, url, _kwargs):
            nonlocal posts
            if method == "GET":
                return self._profile_response(url)
            if (method == "POST" and "/accounts/" in url
                    and url.endswith(("/accounts/edit_profile/",
                                      "/accounts/set_biography/"))):
                posts += 1
                if posts == 1:
                    return FakeResponse(
                        403,
                        {"status": "fail", "message": "login_required",
                         "logout_reason": 2},
                        headers={"ig-set-authorization": refreshed_token},
                        url=url)
                if posts == 2:
                    return FakeResponse(
                        200, {"status": "ok"},
                        headers={"ig-set-authorization": replacement_from_cookie},
                        url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, account_id, old_token, session_file = self._make_client(
            respond, with_sessionid=True, name="fallback-success")
        result = client.account_edit(biography="new bio")

        self.assertEqual(result.get("status"), "ok")
        self.assertEqual(posts, 2)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST"])
        primary, fallback = private.calls[1:]
        self.assertTrue(primary["headers"].get("Authorization", "")
                        .startswith("Bearer IGT:2:"))
        self.assertEqual(primary["headers"].get("Cookie", ""), "")
        self.assertEqual(fallback["headers"].get("Authorization", ""), "")
        self.assertIn(f"sessionid={SESSIONID}",
                      fallback["headers"].get("Cookie", ""))

        row = self.store.account(account_id)
        self.assertEqual(client.headers["Authorization"], old_token)
        self.assertEqual(client.state["authorization"], old_token)
        self.assertEqual(client.account["ios_token"], old_token)
        self.assertEqual(row["ios_token"], old_token)
        saved_state = json.loads(session_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_state["authorization"], old_token)
        self.assertTrue(client._kraken_igt2_refresh_required)
        self.assertTrue(client.state["igt2_needs_refresh"])
        self.assertTrue(json.loads(row["ios_meta_json"])["igt2_needs_refresh"])

        # The original SID remains available to related requests even though
        # it is deliberately not hydrated into the IGT:2 native cookie jar.
        self.assertEqual(client._route_cookie_values()["sessionid"], SESSIONID)
        self.assertNotIn("sessionid", private.cookies.get_dict())

        events = [json.loads(line) for line in records]
        success = next(row for row in events
                       if row.get("event") == "auth_mode_fallback_succeeded")
        self.assertEqual(success["primary_auth_mode"], "igt2")
        self.assertEqual(success["fallback_auth_mode"], "cookie")
        self.assertTrue(success["sessionid_cookie_present"])
        self.assertTrue(success["igt2_refresh_required"])
        serialized = "\n".join(records)
        for secret in (SESSIONID, "profile-session-cookie", old_token,
                       refreshed_token, replacement_from_cookie):
            self.assertNotIn(secret, serialized)

    def test_repeated_cookie_403_is_session_expired_even_if_control_get_is_200(self):
        posts = 0

        def respond(method, url, _kwargs):
            nonlocal posts
            if method == "GET":
                return self._profile_response(url)
            if (method == "POST" and "/accounts/" in url
                    and url.endswith(("/accounts/edit_profile/",
                                      "/accounts/set_biography/"))):
                posts += 1
                return FakeResponse(
                    403, {"status": "fail", "message": "login_required"},
                    url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, _account_id, _old, _session_file = self._make_client(
            respond, with_sessionid=True, name="fallback-repeat-403")
        engine = self._engine(client)
        with self.assertRaises(EngineError) as raised:
            engine._account_edit_with_control_get(biography="new bio")

        self.assertEqual(raised.exception.kind, ErrorKind.SESSION)
        self.assertFalse(raised.exception.retryable)
        self.assertEqual(posts, 2)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST", "GET"])
        self.assertIn("current_user", private.calls[-1]["url"])
        failed_events = [json.loads(line) for line in records
                         if json.loads(line).get("event")
                         == "auth_mode_fallback_failed"]
        self.assertEqual(len(failed_events), 1)
        self.assertEqual(failed_events[0]["fallback_reason"],
                         "repeated_http_403_session_expired")
        control = next(json.loads(line) for line in records
                       if json.loads(line).get("event")
                       == "edit_profile.control_get")
        self.assertEqual(control["status"], 200)
        self.assertTrue(control["user_pk_present"])
        self.assertIn("auth_mode", control)
        self.assertIn("response_set_header_states", control)

        # A second profile operation is refused before it can send another POST.
        call_count = len(private.calls)
        with self.assertRaises(RuntimeError):
            client.account_edit(biography="another bio")
        self.assertEqual(len(private.calls), call_count)

    def test_missing_sessionid_skips_retry_and_control_200_does_not_mean_success(self):
        posts = 0

        def respond(method, url, _kwargs):
            nonlocal posts
            if method == "GET":
                return self._profile_response(url)
            if (method == "POST" and "/accounts/" in url
                    and url.endswith(("/accounts/edit_profile/",
                                      "/accounts/set_biography/"))):
                posts += 1
                return FakeResponse(
                    403, {"status": "fail", "message": "login_required"},
                    url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, _account_id, _old, _session_file = self._make_client(
            respond, with_sessionid=False, name="fallback-no-sid")
        engine = self._engine(client)
        with self.assertRaises(EngineError) as raised:
            engine._account_edit_with_control_get(biography="new bio")

        self.assertEqual(raised.exception.kind, ErrorKind.SESSION)
        self.assertFalse(raised.exception.retryable)
        self.assertEqual(posts, 1)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "GET"])
        skipped = [json.loads(line) for line in records
                   if json.loads(line).get("event")
                   == "auth_mode_fallback_skipped_no_sessionid"]
        self.assertEqual(len(skipped), 1)
        self.assertFalse(skipped[0]["sessionid_cookie_present"])
        control = next(json.loads(line) for line in records
                       if json.loads(line).get("event")
                       == "edit_profile.control_get")
        self.assertEqual(control["status"], 200)
        self.assertTrue(control["user_pk_present"])
        self.assertIn("response_set_header_states", control)
        self.assertTrue(client._kraken_profile_changes_stopped)

    def test_http_400_never_switches_auth_mode_or_retries(self):
        posts = 0

        def respond(method, url, _kwargs):
            nonlocal posts
            if method == "GET":
                return self._profile_response(url)
            if (method == "POST" and "/accounts/" in url
                    and url.endswith(("/accounts/edit_profile/",
                                      "/accounts/set_biography/"))):
                posts += 1
                return FakeResponse(
                    400, {"status": "fail", "message": "invalid form"},
                    url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, _account_id, _old, _session_file = self._make_client(
            respond, with_sessionid=True, name="fallback-http-400")
        with self.assertRaises(tls.NativeHttpError) as raised:
            client.account_edit(biography="new bio")

        self.assertEqual(raised.exception.response.status_code, 400)
        self.assertEqual(posts, 1)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST"])
        self.assertTrue(private.calls[1]["headers"].get("Authorization", "")
                        .startswith("Bearer IGT:2:"))
        self.assertEqual(private.calls[1]["headers"].get("Cookie", ""), "")
        self.assertFalse(any(
            json.loads(line).get("event", "").startswith("auth_mode_fallback_")
            for line in records))

    def test_cookie_validation_400_is_auth_success_and_persists_400_response_state(self):
        refreshed_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": USER_ID,
            "sessionid": "123456:" + ("x" * 78),
        }))
        self.assertEqual(len(refreshed_token), 177)
        client_ref = {}
        posts = 0
        records = self._enable_trace(self)

        def respond(method, url, _kwargs):
            nonlocal posts
            if method == "GET" and "/accounts/current_user/" in url:
                return self._profile_response(url)
            if method == "POST" and "/accounts/set_biography/" in url:
                posts += 1
                if posts == 1:
                    return FakeResponse(
                        403, {"status": "fail", "message": "login_required"},
                        headers={
                            "ig-set-authorization": "Bearer IGT:2:",
                            "ig-set-ig-u-ds-user-id": USER_ID,
                            "ig-set-ig-u-rur": "RVA,403",
                        }, url=url)
                current = client_ref["client"]
                # The 13-byte auth stub from the IGT:2 403 was ignored.
                self.assertEqual(current.headers["Authorization"],
                                 current._kraken_initial_auth_for_test)
                return FakeResponse(
                    400,
                    {"status": "fail", "message":
                     '{"errors":["You need an email or confirmed phone number."]}'},
                    headers={
                        "ig-set-authorization": refreshed_token,
                        "ig-set-ig-u-ds-user-id": USER_ID,
                        "ig-set-ig-u-rur": "RVA,400",
                        "ig-set-ig-u-shbid": "",
                        "ig-set-ig-u-shbts": "",
                        "ig-set-ig-u-ig-direct-region-hint": "",
                        "ig-set-use-auth-header-for-sso": "1",
                    }, url=url)
            self.fail(f"unexpected auth fallback request: {method} {url}")

        client, private, account_id, old_token, session_file = self._make_client(
            respond, with_sessionid=True, name="fallback-validation-400")
        client_ref["client"] = client
        client._kraken_initial_auth_for_test = old_token
        prior_routing = {
            "shbid": "SHBID-OLD", "shbts": "SHBTS-OLD",
            "direct_region_hint": "DEU-OLD",
        }
        client.state.update(prior_routing)

        with self.assertRaises(tls.NativeHttpError) as raised:
            client.account_edit(biography="new bio")

        self.assertEqual(raised.exception.response.status_code, 400)
        self.assertEqual(posts, 2)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST"])
        self.assertEqual(client.headers["Authorization"], refreshed_token)
        self.assertEqual(client.state["authorization"], refreshed_token)
        self.assertEqual(client.account["ios_token"], refreshed_token)
        self.assertEqual(client.headers["ig-u-ds-user-id"], USER_ID)
        self.assertEqual(client.state["ds_user_id"], USER_ID)
        self.assertEqual(client.headers["ig-u-rur"], "RVA,400")
        self.assertEqual(client.state["rur"], "RVA,400")
        for key, value in prior_routing.items():
            self.assertEqual(client.state[key], value)
        row = self.store.account(account_id)
        self.assertEqual(row["ios_token"], refreshed_token)
        saved_meta = json.loads(row["ios_meta_json"])
        self.assertEqual(saved_meta["authorization"], refreshed_token)
        self.assertEqual(saved_meta["ds_user_id"], USER_ID)
        self.assertEqual(saved_meta["rur"], "RVA,400")
        self.assertTrue(saved_meta["igt2_needs_refresh"])
        saved_session = json.loads(session_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_session["authorization"], refreshed_token)
        self.assertTrue(saved_session["igt2_needs_refresh"])
        self.assertTrue(client._kraken_igt2_refresh_required)
        self.assertFalse(client._kraken_profile_changes_stopped)

        failed = next(json.loads(line) for line in records
                      if json.loads(line).get("event")
                      == "auth_mode_fallback_failed")
        self.assertEqual(failed["http_status"], 400)
        self.assertEqual(failed["fallback_reason"],
                         "cookie_validation_http_400")
        self.assertEqual(failed["fallback_error_class"], "validation_error")
        self.assertTrue(failed["fallback_auth_succeeded"])
        self.assertTrue(failed["igt2_refresh_required"])
        self.assertFalse(any("Bearer" in line or SESSIONID in line
                             or "x" * 78 in line for line in records))

        states = {item["header"]: item
                  for item in http_log.response_set_header_states(
                      raised.exception.response.headers,
                      authorization_before=old_token)}
        self.assertEqual(states["ig-set-authorization"]["state"],
                         "present(len=177)")
        self.assertEqual(states["ig-set-authorization"]["state_action"],
                         "updated")
        self.assertEqual(states["ig-set-use-auth-header-for-sso"]["state"],
                         "present")
        for header_name in (
                "ig-set-ig-u-shbid", "ig-set-ig-u-shbts",
                "ig-set-ig-u-ig-direct-region-hint"):
            self.assertEqual(states[header_name]["state_action"],
                             "empty_ignored_state_retained")

    def _avatar_responder(self, profile_status):
        profile_posts = 0

        def respond(method, url, kwargs):
            nonlocal profile_posts
            if method == "GET":
                return self._profile_response(url)
            if method == "POST" and "/rupload_igphoto/" in url:
                headers = CaseInsensitiveDict(kwargs.get("headers") or {})
                params = json.loads(headers.get("X-Instagram-Rupload-Params"))
                return FakeResponse(200, {
                    "status": "ok", "upload_id": params["upload_id"]},
                    url=url)
            if method == "POST" and "/change_profile_picture/" in url:
                profile_posts += 1
                if profile_posts == 1:
                    if profile_status == 403:
                        return FakeResponse(
                            403,
                            {"status": "fail", "message": "login_required"},
                            url=url)
                    return FakeResponse(
                        400, {"status": "fail", "message": "invalid avatar"},
                        url=url)
                return FakeResponse(200, {"status": "ok"}, url=url)
            self.fail(f"unexpected avatar request: {method} {url}")

        return respond

    def _run_avatar_change(self, *, profile_status, name, auth_mode=None):
        from kraken import ios_avatar

        client, private, account_id, old_token, session_file = self._make_client(
            self._avatar_responder(profile_status), with_sessionid=True, name=name)
        source = self.root / f"{name}.png"
        source.write_bytes(b"test image placeholder")
        with patch("kraken.ios_avatar._image_bytes",
                   return_value=(b"binary-jpeg", "image/jpeg")), \
                patch("kraken.tls.time.sleep", return_value=None):
            result = ios_avatar.set_profile_picture(
                client, source, dump=False, raise_native_http_errors=True,
                auth_mode=auth_mode)
        return result, client, private, account_id, old_token, session_file

    def test_ios_avatar_login_required_403_does_not_retry_or_switch_auth_mode(self):
        from kraken import ios_avatar

        records = self._enable_trace(self)
        client, private, account_id, old_token, session_file = self._make_client(
            self._avatar_responder(403), with_sessionid=True,
            name="avatar-login-required-no-retry")
        source = self.root / "avatar-login-required-no-retry.png"
        source.write_bytes(b"test image placeholder")
        with patch("kraken.ios_avatar._image_bytes",
                   return_value=(b"binary-jpeg", "image/jpeg")), \
                patch("kraken.tls.time.sleep", return_value=None):
            with self.assertRaises(tls.NativeHttpError) as raised:
                ios_avatar.set_profile_picture(
                    client, source, dump=False, raise_native_http_errors=True,
                    auth_mode="igt2")

        self.assertEqual(raised.exception.response.status_code, 403)
        calls = private.calls
        self.assertEqual([call["method"] for call in calls],
                         ["GET", "POST", "POST"])
        self.assertIn("/rupload_igphoto/", calls[1]["url"])
        self.assertIn("/change_profile_picture/", calls[2]["url"])
        self.assertTrue(calls[2]["headers"].get("Authorization", "")
                        .startswith("Bearer IGT:2:"))
        self.assertEqual(calls[2]["headers"].get("Cookie", ""), "")
        self.assertEqual(self.store.account(account_id)["ios_token"], old_token)
        self.assertEqual(client.headers["Authorization"], old_token)
        self.assertEqual(client._route_cookie_values()["sessionid"], SESSIONID)
        self.assertEqual(json.loads(session_file.read_text(
            encoding="utf-8"))["authorization"], old_token)
        self.assertNotIn("igt2_needs_refresh", client.state)
        self.assertFalse(any(
            json.loads(line).get("event") in {
                "auth_mode_fallback_succeeded", "avatar_bind_fallback"}
            for line in records))
        self.assertEqual(client._kraken_last_avatar_bind_auth_metadata[
            "bind_auth_mode"], "igt2")

    def test_ios_avatar_igt2_login_required_keeps_native_jar_without_retry(self):
        from kraken import ios_avatar

        bind_posts = 0

        def respond(method, url, kwargs):
            nonlocal bind_posts
            if method == "GET":
                return self._profile_response(url)
            if method == "POST" and "/rupload_igphoto/" in url:
                headers = CaseInsensitiveDict(kwargs.get("headers") or {})
                params = json.loads(
                    headers.get("X-Instagram-Rupload-Params") or "{}")
                return FakeResponse(200, {
                    "status": "ok", "upload_id": params["upload_id"]},
                    url=url)
            if method == "POST" and "/change_profile_picture/" in url:
                bind_posts += 1
                return FakeResponse(403, {
                    "status": "fail", "message": "login_required"}, url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, _account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=False, name="avatar-jar-no-retry")
        for cookie_name, value in (
                ("sessionid", SESSIONID), ("ds_user_id", USER_ID),
                ("mid", "MID-NATIVE"), ("rur", "RVA,NATIVE")):
            private.cookies.set(cookie_name, value,
                                domain=".instagram.com", path="/")
        source = self.root / "avatar-jar-no-retry.png"

        def inject_non_native_bind_cookies(_seconds):
            # Verify the native IGT:2 path prunes browser-only cookies before
            # the one bind attempt; there is deliberately no Cookie retry.
            private.cookies.set("csrftoken", "bind-web-csrf",
                                domain=".instagram.com", path="/")
            private.cookies.set("ig_did", "bind-web-device",
                                domain=".instagram.com", path="/")
        source.write_bytes(b"image placeholder")
        with patch("kraken.ios_avatar._image_bytes",
                   return_value=(b"binary-image", "image/jpeg")), \
                patch("kraken.ios_avatar.time.sleep",
                      side_effect=inject_non_native_bind_cookies), \
                patch("kraken.ios_avatar.random.uniform", return_value=0):
            with self.assertRaises(tls.NativeHttpError) as raised:
                ios_avatar.set_profile_picture(
                    client, source, dump=False, raise_native_http_errors=True,
                    auth_mode="igt2")

        self.assertEqual(raised.exception.response.status_code, 403)
        self.assertEqual(bind_posts, 1)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST"])
        upload, primary_bind = private.calls[1:]
        self.assertTrue(upload["headers"].get("Authorization", "")
                        .startswith("Bearer IGT:2:"))
        self.assertEqual(upload["headers"].get("Cookie", ""), "")
        self.assertTrue(primary_bind["headers"].get("Authorization", "")
                        .startswith("Bearer IGT:2:"))
        self.assertEqual(primary_bind["headers"].get("Cookie", ""), "")
        self.assertEqual(
            set(primary_bind["cookies_at_request"]),
            {"sessionid", "ds_user_id", "mid", "rur"})
        self.assertNotIn("csrftoken", primary_bind["cookies_at_request"])
        self.assertNotIn("ig_did", primary_bind["cookies_at_request"])
        self.assertEqual(private.cookies.get_dict().get("sessionid"), SESSIONID)
        self.assertEqual(client._route_cookie_values().get("sessionid"), SESSIONID)
        events = [json.loads(line) for line in records]
        self.assertFalse(any(row.get("event") in {
            "auth_mode_fallback_succeeded", "avatar_bind_fallback"
        } for row in events))

    def test_ios_avatar_http_400_does_not_switch_or_retry(self):
        from kraken import ios_avatar

        client, private, _account_id, _old, _session_file = self._make_client(
            self._avatar_responder(400), with_sessionid=True,
            name="avatar-http-400")
        source = self.root / "avatar-http-400.png"
        source.write_bytes(b"test image placeholder")
        with patch("kraken.ios_avatar._image_bytes",
                   return_value=(b"binary-jpeg", "image/jpeg")), \
                patch("kraken.tls.time.sleep", return_value=None):
            with self.assertRaises(tls.NativeHttpError) as raised:
                ios_avatar.set_profile_picture(
                    client, source, dump=False, raise_native_http_errors=True)

        self.assertEqual(raised.exception.response.status_code, 400)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST"])
        self.assertIn("/rupload_igphoto/", private.calls[1]["url"])
        self.assertIn("/change_profile_picture/", private.calls[2]["url"])
        self.assertEqual(private.calls[2]["headers"].get("Authorization", ""), "")
        self.assertIn("sessionid=" + SESSIONID,
                      private.calls[2]["headers"].get("Cookie", ""))
        self.assertEqual(raised.exception.avatar_update_status, "failed")
        self.assertIn("invalid avatar", raised.exception.avatar_update_reason)

    def test_avatar_routes_are_cookie_first_when_live_sessionid_is_verified(self):
        rupload = tls.NativeIosClient._auth_route_for(
            "POST", "/rupload_igphoto/avatar_0_entity")
        bind = tls.NativeIosClient._auth_route_for(
            "POST", "/api/v1/accounts/change_profile_picture/")
        self.assertEqual(tuple(rupload["modes"]), ("cookie", "igt2"))
        self.assertEqual(tuple(bind["modes"]), ("cookie", "igt2"))
        self.assertEqual(bind["fallback_on"], "never")

        def respond(method, url, _kwargs):
            if method == "GET":
                return self._profile_response(url)
            if method == "POST":
                if "/rupload_igphoto/" in url:
                    params = json.loads(
                        _kwargs["headers"]["X-Instagram-Rupload-Params"])
                    return FakeResponse(200, {
                        "status": "ok", "upload_id": params["upload_id"]},
                        url=url)
                if "/change_profile_picture/" in url:
                    return FakeResponse(200, {"status": "ok"}, url=url)
            self.fail(f"unexpected avatar request: {method} {url}")

        records = self._enable_trace(self)
        client, private, _account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=True, name="avatar-cookie-first")
        with patch("kraken.tls.time.sleep", return_value=None):
            result = client.change_profile_picture(
                b"binary-image", "COOKIE-FIRST-ID")

        self.assertEqual(result.get("status"), "ok")
        upload, bind_call = private.calls[1:]
        for call in (upload, bind_call):
            self.assertEqual(call["headers"].get("Authorization", ""), "")
            self.assertIn("sessionid=" + SESSIONID,
                          call["headers"].get("Cookie", ""))
        upload_meta = client._kraken_avatar_upload_auth_modes[
            "COOKIE-FIRST-ID"]
        self.assertEqual(upload_meta["auth_mode"], "cookie")
        self.assertTrue(upload_meta["has_sessionid"])
        bind_meta = client._kraken_last_avatar_bind_auth_metadata
        self.assertEqual(bind_meta["upload_auth_mode"], "cookie")
        self.assertEqual(bind_meta["bind_auth_mode"], "cookie")
        self.assertTrue(bind_meta["auth_mode_matched"])
        self.assertTrue(bind_meta["has_sessionid"])
        self.assertIn("sessionid", {
            name.lower() for name in bind_meta["request_cookie_names"]})
        trace_row = next(json.loads(line) for line in reversed(records)
                         if json.loads(line).get("event") == "native.avatar_auth")
        self.assertEqual(trace_row["upload_auth_mode"], "cookie")
        self.assertEqual(trace_row["bind_auth_mode"], "cookie")
        self.assertTrue(trace_row["auth_mode_matched"])
        self.assertTrue(trace_row["has_sessionid"])
        upload_trace = next(json.loads(line) for line in records
                            if json.loads(line).get("event")
                            == "native.avatar_upload_auth")
        self.assertEqual(upload_trace["upload_auth_mode"], "cookie")
        self.assertNotIn("bind_auth_mode", upload_trace)
        self.assertNotIn("auth_mode_matched", upload_trace)
        trace_text = "\n".join(records)
        self.assertNotIn(SESSIONID, trace_text)
        self.assertNotIn("profile-session-cookie", trace_text)

    def test_avatar_without_sessionid_uses_igt2_for_upload_and_inherited_bind(self):
        def respond(method, url, kwargs):
            if method == "GET":
                return self._profile_response(url)
            if method == "POST" and "/rupload_igphoto/" in url:
                params = json.loads(
                    kwargs["headers"]["X-Instagram-Rupload-Params"])
                return FakeResponse(200, {
                    "status": "ok", "upload_id": params["upload_id"]},
                    url=url)
            if method == "POST" and "/change_profile_picture/" in url:
                return FakeResponse(200, {"status": "ok"}, url=url)
            self.fail(f"unexpected avatar request: {method} {url}")

        client, private, _account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=False, name="avatar-igt2-inherited")
        for name, value in (("ds_user_id", USER_ID),
                            ("mid", "MID-KEEP"), ("rur", "RVA,KEEP"),
                            ("csrftoken", "csrf-drop"), ("ig_did", "web-drop")):
            private.cookies.set(name, value, domain=".instagram.com", path="/")

        with patch("kraken.tls.time.sleep", return_value=None):
            result = client.change_profile_picture(
                b"binary-image", "IGT2-INHERITED-ID")

        self.assertEqual(result.get("status"), "ok")
        upload, bind_call = private.calls[1:]
        for call in (upload, bind_call):
            self.assertTrue(call["headers"].get("Authorization", "")
                            .startswith("Bearer IGT:2:"))
            self.assertEqual(call["headers"].get("Cookie", ""), "")
            self.assertEqual(set(call["cookies_at_request"]),
                             {"ds_user_id", "mid", "rur"})
            self.assertFalse(call["kwargs"].get(
                "_kraken_cookie_jar_suppressed", False))
        upload_meta = client._kraken_avatar_upload_auth_modes[
            "IGT2-INHERITED-ID"]
        self.assertEqual(upload_meta["auth_mode"], "igt2")
        self.assertEqual(set(upload_meta["request_cookie_names"]),
                         {"ds_user_id", "mid", "rur"})
        self.assertFalse(upload_meta["has_sessionid"])
        bind_meta = client._kraken_last_avatar_bind_auth_metadata
        self.assertEqual(bind_meta["upload_auth_mode"], "igt2")
        self.assertEqual(bind_meta["bind_auth_mode"], "igt2")
        self.assertTrue(bind_meta["auth_mode_matched"])
        self.assertFalse(bind_meta["has_sessionid"])

    def test_avatar_igt2_sessionid_allowlist_avoids_conflicts(self):
        trace_records = self._enable_trace(self)
        cases = (
            ("token-sessionid", "123456:token-session", "",
             False, "123456:token-session"),
            ("source-sessionid", "", "123456:source-session",
             False, "123456:source-session"),
            ("mismatched-source-sessionid", "", "999999:foreign-session",
             False, ""),
            ("no-token-or-source-sessionid", "", "",
             True, ""),
        )
        for name, token_sessionid, source_sessionid, expect_jar_sessionid, \
                expected_token_sessionid in cases:
            with self.subTest(case=name):
                captured = {}

                def respond(method, url, kwargs):
                    if method == "GET":
                        return self._profile_response(url)
                    if method == "POST" and "/rupload_igphoto/" in url:
                        captured["jar"] = dict(
                            kwargs.get("_kraken_cookie_jar_suppressed", False)
                            and {} or client.private.cookies.get_dict())
                        captured["headers"] = CaseInsensitiveDict(
                            kwargs.get("headers") or {})
                        params = json.loads(captured["headers"].get(
                            "X-Instagram-Rupload-Params") or "{}")
                        return FakeResponse(200, {
                            "status": "ok", "upload_id": params["upload_id"]},
                            url=url)
                    self.fail(f"unexpected avatar request: {method} {url}")

                client, private, _account_id, _token, _session_file = (
                    self._make_client(
                        respond, with_sessionid=False, name=f"avatar-{name}"))
                payload = {"ds_user_id": USER_ID}
                if token_sessionid:
                    payload["sessionid"] = token_sessionid
                auth = ios_session.encode_token(payload)
                client.headers["Authorization"] = auth
                client.state["authorization"] = auth
                client.account["ios_token"] = auth
                private.headers["Authorization"] = auth
                client.account["cookies"] = (
                    f"sessionid={source_sessionid}; ds_user_id={USER_ID}"
                    if source_sessionid else "")
                client.account["cookies_json"] = ""
                private.cookies.clear()
                for cookie_name, value in (
                        ("sessionid", "123456:jar-session-conflict"),
                        ("ds_user_id", USER_ID), ("mid", "MID-NATIVE"),
                        ("rur", "RVA,NATIVE"), ("csrftoken", "csrf-drop"),
                        ("ig_did", "web-cookie-drop")):
                    private.cookies.set(
                        cookie_name, value, domain=".instagram.com", path="/")

                with patch("kraken.tls.time.sleep", return_value=None):
                    result = client.upload_avatar(
                        b"binary-image", f"UPLOAD-{name}", auth_mode="igt2")

                self.assertEqual(result.get("status"), "ok")
                names = set(captured["jar"])
                self.assertEqual(names, {"ds_user_id", "mid", "rur"}
                                 | ({"sessionid"} if expect_jar_sessionid else set()))
                self.assertNotIn("csrftoken", names)
                self.assertNotIn("ig_did", names)
                request_auth = captured["headers"].get("Authorization", "")
                self.assertTrue(request_auth.startswith("Bearer IGT:2:"))
                token_payload = ios_session.decode_token(
                    ios_session.extract_token(request_auth))
                if expected_token_sessionid:
                    self.assertEqual(token_payload.get("sessionid"),
                                     expected_token_sessionid)
                else:
                    self.assertNotIn("sessionid", token_payload)
                self.assertEqual(
                    client._kraken_avatar_upload_auth_modes[
                        f"UPLOAD-{name}"]["has_sessionid"],
                    expect_jar_sessionid)

        trace_text = "\n".join(trace_records)
        for secret in ("token-session", "source-session", "jar-session-conflict",
                       "web-cookie-drop"):
            self.assertNotIn(secret, trace_text)

    def test_bool_wire_serialization_is_lowercase_form_and_native_json(self):
        source = {"use_fbuploader": True, "source_type": False,
                  "nested": [True, False]}
        form = tls.normalize_request_payload(source, encoding="form")
        self.assertEqual(form, {
            "use_fbuploader": "true", "source_type": "false",
            "nested": ["true", "false"],
        })
        signed = tls.encode_signed_form(source)
        signed_value = parse_qs(signed)["signed_body"][0]
        signed_payload = json.loads(signed_value.split(".", 1)[1])
        self.assertIs(signed_payload["use_fbuploader"], True)
        self.assertIs(signed_payload["source_type"], False)
        self.assertIs(signed_payload["nested"][0], True)
        self.assertIs(signed_payload["nested"][1], False)

        signed_shape = http_log._request_body_shape(
            data=signed, headers={"Content-Type": tls.FORM_CONTENT_TYPE})
        self.assertEqual(signed_shape["request_body_safe_values"][
            "use_fbuploader"], "true")
        self.assertEqual(signed_shape["request_body_safe_values"][
            "source_type"], "false")
        self.assertNotIn("True", signed_shape["request_body_safe_values"].values())
        self.assertNotIn("False", signed_shape["request_body_safe_values"].values())

        def respond(method, url, _kwargs):
            self.assertEqual(method, "POST")
            return FakeResponse(200, {"status": "ok"}, url=url)

        client, private, _account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=False, name="bool-wire")
        client._kraken_current_user_live = True
        client._kraken_current_user_checked_at = tls.time.time()
        client.request(
            "POST", "/api/v1/form-test/",
            data={"use_fbuploader": True, "source_type": False},
            headers={"Content-Type": tls.FORM_CONTENT_TYPE})
        self.assertEqual(private.calls[-1]["kwargs"]["data"], {
            "use_fbuploader": "true", "source_type": "false"})
        form_shape = http_log._request_body_shape(
            data=private.calls[-1]["kwargs"]["data"],
            headers=private.calls[-1]["headers"])
        self.assertEqual(form_shape["request_body_safe_values"], {
            "use_fbuploader": "true", "source_type": "false"})
        client.request(
            "POST", "/api/v1/json-test/",
            json={"use_fbuploader": True, "source_type": False},
            headers={"Content-Type": "application/json"})
        json_payload = private.calls[-1]["kwargs"]["json"]
        self.assertIs(json_payload["use_fbuploader"], True)
        self.assertIs(json_payload["source_type"], False)
        json_shape = http_log._request_body_shape(
            json_body=json_payload,
            headers=private.calls[-1]["headers"])
        self.assertEqual(json_shape["request_body_safe_values"], {
            "use_fbuploader": "true", "source_type": "false"})

        client._form("/api/v1/accounts/edit_profile/",
                     {"use_fbuploader": True, "source_type": False})
        edit_payload = signed_body(private.calls[-1])
        self.assertIs(edit_payload["use_fbuploader"], True)
        self.assertIs(edit_payload["source_type"], False)
        edit_shape = http_log._request_body_shape(
            data=private.calls[-1]["kwargs"].get("data"),
            headers=private.calls[-1]["headers"])
        self.assertEqual(edit_shape["request_body_safe_values"][
            "use_fbuploader"], "true")
        self.assertEqual(edit_shape["request_body_safe_values"][
            "source_type"], "false")
        self.assertNotIn("True", edit_shape["request_body_safe_values"].values())
        self.assertNotIn("False", edit_shape["request_body_safe_values"].values())

    def test_avatar_upload_id_is_unchanged_and_use_fbuploader_is_optional(self):
        self._enable_trace(self)
        for index, use_fbuploader in enumerate((True, False, None)):
            with self.subTest(use_fbuploader=use_fbuploader):
                upload_id = f"avatar-bind-id-{index}"

                def respond(method, url, kwargs):
                    if method == "GET":
                        return self._profile_response(url)
                    if method == "POST" and "/rupload_igphoto/" in url:
                        headers = CaseInsensitiveDict(kwargs.get("headers") or {})
                        params = json.loads(
                            headers.get("X-Instagram-Rupload-Params") or "{}")
                        return FakeResponse(200, {
                            "status": "ok", "upload_id": params["upload_id"]},
                            url=url)
                    if method == "POST" and "/change_profile_picture/" in url:
                        return FakeResponse(200, {"status": "ok"}, url=url)
                    self.fail(f"unexpected request: {method} {url}")

                client, private, _account_id, _token, _session_file = (
                    self._make_client(
                        respond, with_sessionid=True,
                        name=f"avatar-payload-{index}"))
                with patch("kraken.tls.time.sleep", return_value=None):
                    result = client.change_profile_picture(
                        b"binary-image", upload_id,
                        use_fbuploader=use_fbuploader)
                self.assertEqual(result.get("status"), "ok")
                upload, bind = private.calls[-2:]
                params = json.loads(CaseInsensitiveDict(
                    upload["headers"]).get("X-Instagram-Rupload-Params"))
                self.assertEqual(params["upload_id"], upload_id)
                payload = signed_body(bind)
                self.assertEqual(payload["upload_id"], upload_id)
                self.assertIsInstance(payload["upload_id"], str)
                self.assertEqual(client._kraken_last_avatar_upload_id, upload_id)
                if use_fbuploader is None:
                    self.assertNotIn("use_fbuploader", payload)
                else:
                    self.assertIs(payload["use_fbuploader"], use_fbuploader)
                upload_trace = json.loads(http_log.trace_http_request(
                    "POST", upload["url"], headers=upload["headers"],
                    data=upload["kwargs"].get("data")))
                bind_trace = json.loads(http_log.trace_http_request(
                    "POST", bind["url"], headers=bind["headers"],
                    data=bind["kwargs"].get("data")))
                self.assertIn("/rupload_igphoto/", upload_trace["url"])
                self.assertIn("/change_profile_picture/", bind_trace["url"])
                self.assertEqual(upload_trace["upload_ids"], [upload_id])
                self.assertEqual(bind_trace["upload_ids"], [upload_id])

    def test_avatar_upload_id_mismatch_stops_before_bind(self):
        def respond(method, url, kwargs):
            if method == "GET":
                return self._profile_response(url)
            if method == "POST" and "/rupload_igphoto/" in url:
                return FakeResponse(200, {
                    "status": "ok", "upload_id": "different-upload"},
                    url=url)
            self.fail("a mismatched rupload upload_id must not reach bind")

        client, private, _account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=False, name="avatar-upload-id-mismatch")
        with patch("kraken.tls.time.sleep", return_value=None):
            with self.assertRaisesRegex(
                    RuntimeError, "acknowledged a different avatar upload_id"):
                client.change_profile_picture(b"binary-image", "requested-upload")
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST"])
        self.assertIn("/rupload_igphoto/", private.calls[-1]["url"])
        self.assertNotIn("change_profile_picture", private.calls[-1]["url"])

    def test_avatar_bind_http400_is_safe_state_preserving_and_worker_visible(self):
        from kraken.worker import Runner

        response_payload = {
            "status": "fail",
            "error_type": "invalid_request",
            "message": "Invalid request",
            "feedback_title": "Avatar update rejected",
            "feedback_message": "A required field was rejected",
            "error_title": "Invalid form",
            "error_body": "Internal validation details",
            "logout_reason": 2,
            "logout_expectedness": "unexpected",
            "rejected_fields": ["use_fbuploader"],
            "authorization": None,
            "cookie": None,
            "sessionid": None,
            "profile": {"username": None, "email": None},
        }
        refreshed_token = ios_session.extract_token(ios_session.encode_token({
            "ds_user_id": USER_ID,
            "sessionid": "123456:avatar-bind-refreshed"}))
        client_ref = {}
        bind_posts = 0

        def respond(method, url, kwargs):
            nonlocal bind_posts
            if method == "GET":
                return FakeResponse(200, {"user": dict(PROFILE_USER)}, url=url)
            if method == "POST" and "/rupload_igphoto/" in url:
                headers = CaseInsensitiveDict(kwargs.get("headers") or {})
                params = json.loads(
                    headers.get("X-Instagram-Rupload-Params") or "{}")
                return FakeResponse(200, {
                    "status": "ok", "upload_id": params["upload_id"]},
                    url=url)
            if method == "POST" and "/change_profile_picture/" in url:
                bind_posts += 1
                current = client_ref["client"]
                # Simulate an untrusted transport-side state mutation at the
                # rejection boundary; the HTTP 400 path must restore snapshots.
                current.headers.pop("Authorization", None)
                current.state["authorization"] = ""
                current.account.pop("ios_token", None)
                current.private.headers.pop("Authorization", None)
                current.headers.pop("X-IG-WWW-Claim", None)
                current.private.headers.pop("X-IG-WWW-Claim", None)
                current.state["www_claim"] = ""
                current.state["rur"] = ""
                current.private.cookies.set("transient_marker", "")
                # Model a transport callback that persisted a newly issued
                # token before the native avatar-400 rollback completed.
                current._on_state_update({"Authorization": refreshed_token})
                return FakeResponse(
                    400, response_payload,
                    headers={"Content-Type": "application/json"}, url=url)
            self.fail(f"unexpected request: {method} {url}")

        records = self._enable_trace(self)
        client, private, account_id, old_token, session_file = self._make_client(
            respond, with_sessionid=True, name="avatar-bind-http-400")
        client_ref["client"] = client
        client.state["www_claim"] = "0"
        client.headers["X-IG-WWW-Claim"] = "0"
        client.private.headers["X-IG-WWW-Claim"] = "0"
        cookie_jar_before = private.cookies.get_dict()
        session_state_before = json.loads(session_file.read_text(
            encoding="utf-8")) if session_file.exists() else {}
        account_before = self.store.account(account_id)
        state_before = {
            "authorization": client.state.get("authorization"),
            "www_claim": client.state.get("www_claim"),
            "rur": client.state.get("rur"),
            "header_authorization": client.headers.get("Authorization"),
            "private_authorization": private.headers.get("Authorization"),
            "header_claim": client.headers.get("X-IG-WWW-Claim"),
            "private_claim": private.headers.get("X-IG-WWW-Claim"),
            "route_sessionid_present": bool(
                client._route_cookie_values().get("sessionid")),
        }
        source = self.root / "avatar-bind-http-400.png"
        source.write_bytes(b"test image placeholder")
        engine = ApiEngine.__new__(ApiEngine)
        engine._logged_in = True
        engine.cl = client
        engine.account_name = "avatar-bind-http-400"
        engine.save = Mock()

        with self.assertLogs("kraken.http", level="INFO") as http_records, \
                self.assertLogs("kraken.tls", level="ERROR") as tls_records:
            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-image", "image/jpeg")), \
                    patch("kraken.tls.time.sleep", return_value=None):
                with self.assertRaises(tls.NativeHttpError) as raised:
                    engine.change_avatar(source)

        http_log_text = "\n".join(http_records.output)
        tls_log_text = "\n".join(tls_records.output)
        for log_text in (http_log_text, tls_log_text):
            self.assertNotIn("MID-LIVE-123", log_text)
            self.assertNotIn(USER_ID, log_text)
            self.assertNotIn("RVA,live", log_text)
            self.assertNotIn("sessionid=", log_text.lower())
            self.assertNotIn(old_token, log_text)
        self.assertIn("x-mid=present", http_log_text)
        self.assertNotIn("ig-u-ds-user-id=present", http_log_text)
        self.assertIn("X-MID=present", tls_log_text)
        self.assertNotIn("ig-u-ds-user-id=present", tls_log_text)
        for log_text in (http_log_text, tls_log_text):
            for excluded in ("error_body", "logout_reason",
                             "logout_expectedness", "Internal validation details"):
                self.assertNotIn(excluded, log_text)

        error = raised.exception
        self.assertEqual(error.avatar_update_status, "failed")
        self.assertEqual(error.avatar_ig_status, "fail")
        self.assertEqual(engine._kraken_avatar_ig_status, "fail")
        self.assertEqual(error.avatar_update_http_status, 400)
        self.assertEqual(error.avatar_update_reason,
                         "Invalid request; rejected_fields=use_fbuploader")
        self.assertEqual(bind_posts, 1)
        self.assertEqual([call["method"] for call in private.calls],
                         ["GET", "POST", "POST"])
        upload, bind = private.calls[-2:]
        self.assertIn("sessionid", {
            item.partition("=")[0].strip().lower()
            for item in upload["headers"].get("Cookie", "").split(";")
            if item.partition("=")[2].strip()
        })
        self.assertEqual(bind["headers"].get("Authorization", ""), "")
        self.assertIn("sessionid=" + SESSIONID,
                      bind["headers"].get("Cookie", ""))
        self.assertEqual(private.cookies.get_dict(), cookie_jar_before)
        self.assertNotIn("transient_marker", private.cookies.get_dict())
        self.assertEqual(client.state.get("authorization"),
                         state_before["authorization"])
        self.assertEqual(client.headers.get("Authorization"),
                         state_before["header_authorization"])
        self.assertEqual(private.headers.get("Authorization"),
                         state_before["private_authorization"])
        self.assertEqual(client.account.get("ios_token"), old_token)
        # The legacy wire-start fallback must not survive as persisted state.
        self.assertNotIn("www_claim", client.state)
        self.assertEqual(client.headers.get("X-IG-WWW-Claim"),
                         state_before["header_claim"])
        self.assertEqual(private.headers.get("X-IG-WWW-Claim"),
                         state_before["private_claim"])
        self.assertEqual(client.state.get("rur"), state_before["rur"])
        self.assertEqual(bool(client._route_cookie_values().get("sessionid")),
                         state_before["route_sessionid_present"])
        self.assertEqual(self.store.account(account_id)["ios_token"],
                         account_before["ios_token"])
        session_state_after = json.loads(session_file.read_text(
            encoding="utf-8")) if session_file.exists() else {}
        self.assertEqual(session_state_after, session_state_before)
        engine.save.assert_not_called()

        summary = http_log.change_profile_picture_response_summary(
            json.dumps(response_payload),
            url="https://i.instagram.com/api/v1/accounts/change_profile_picture/",
            http_status=400)
        self.assertEqual(set(summary["response_diagnostics"]), {
            "http_status", "status", "error_type", "message",
            "feedback_title", "feedback_message", "error_title",
            "rejected_field_names",
        })
        self.assertEqual(summary["response_diagnostics"]["rejected_field_names"],
                         ["use_fbuploader"])
        summary_text = json.dumps(summary)
        for excluded in ("username", "email", "error_body",
                         "logout_reason", "logout_expectedness"):
            self.assertNotIn(f'"{excluded}"', summary_text)
        result_events = [json.loads(line) for line in records
                         if json.loads(line).get("event")
                         == "avatar.update_result"]
        self.assertEqual(len(result_events), 1)
        self.assertEqual(result_events[0]["avatar_update_status"], "failed")
        self.assertEqual(result_events[0]["ig_status"], "fail")
        self.assertEqual(result_events[0]["reason"], error.avatar_update_reason)

        class CaptureStore:
            def __init__(self):
                self.steps = []
                self.outcomes = []

            def step(self, _account_id, message, **kwargs):
                self.steps.append((message, kwargs))

            def record_task_outcome(self, tid, aid, **kwargs):
                self.outcomes.append((tid, aid, kwargs))

        worker = Runner.__new__(Runner)
        worker.store = CaptureStore()
        worker._ctx_set("_job_task_id", 99)

        class FailedAvatarEngine:
            def change_avatar(self, _path):
                raise error

        with patch("kraken.worker.stories.scan_folder",
                   return_value={"photos": [source]}):
            worker._profile_prepare(
                FailedAvatarEngine(), {"id": account_id, "username": ""},
                {"avatar_on": 1, "avatar_folder": str(self.root),
                 "profile_name_on": 0, "bio_on": 0}, 99)
        worker_messages = [message for message, _kwargs in worker.store.steps]
        self.assertEqual(len(worker_messages), 1)
        self.assertIn("avatar_update_status=failed", worker_messages[0])
        self.assertIn("Invalid request", worker_messages[0])
        self.assertNotIn("аватарка обновлена", worker_messages[0])
        self.assertEqual(len(worker.store.outcomes), 1)
        self.assertEqual(worker.store.outcomes[0][0], 99)
        self.assertEqual(worker.store.outcomes[0][2]["ig_status"], "fail")

    def test_contact_required_edit_profile_error_has_safe_specific_code(self):
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        payload = {
            "status": "fail",
            "message": "You need an email or confirmed phone number",
        }
        response = FakeResponse(400, payload, url=url)
        rejected = tls.NativeHttpError(response)

        classified = classify_exception(rejected)
        self.assertEqual(classified.kind, ErrorKind.UNKNOWN)
        self.assertFalse(classified.retryable)
        self.assertEqual(classified.short, "profile_contact_required")
        self.assertEqual(
            classified._kraken_task_error_code, "profile_contact_required")

        metadata = http_log.task_error_metadata(
            rejected, failed_step="bio", error_code="bio_failed")
        self.assertEqual(metadata["http_status"], 400)
        self.assertEqual(metadata["error_code"], "profile_contact_required")

        summary = http_log.response_diagnostics_summary(
            payload, url=url, http_status=400)
        self.assertEqual(summary["error_code"], "profile_contact_required")
        serialized = json.dumps(summary, ensure_ascii=False)
        self.assertNotIn("private@example.test", serialized)
        self.assertNotIn("381611234721", serialized)

    def test_edit_profile_bio_only_sends_explicit_field_and_traces_safe_metadata(self):
        requested_bio = "Привет\n#bio+% &"
        profile = dict(PROFILE_USER)
        profile.update({
            "username": "private_username_721",
            "first_name": "None",
            "full_name": "Private Full Name 721",
            "biography": "old bio",
            "email": "private-email-721@example.invalid",
            "phone_number": "+381611234721",
            "gender": "2",
        })
        (client, private, _account_id, token, _session_file,
         posted_payloads) = self._make_profile_edit_client(
            profile,
            lambda payload: {"status": "ok", "user": {
                "biography": payload["biography"]}},
            name="edit-bio-selective")
        records = self._enable_trace(self)
        engine = self._engine(client)
        engine._logged_in = True
        engine.save = Mock()
        steps = []
        engine.step = lambda *args: steps.append(args)

        self.assertTrue(engine.change_bio(
            requested_bio, requested_fields=("biography",)))

        self.assertEqual([call["method"] for call in private.calls], ["GET", "POST"])
        self.assertIn("current_user/?edit=true", private.calls[0]["url"])
        payload = posted_payloads[0]
        self.assertEqual(payload["raw_text"], requested_bio)
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "device_id", "raw_text"})
        for field in ("email", "username", "gender", "phone_number",
                      "first_name", "full_name", "external_url", "biography"):
            self.assertNotIn(field, payload)
        self.assertEqual(engine._kraken_bio_update_status, "updated")
        self.assertTrue(engine._kraken_bio_update_step_emitted)
        engine.save.assert_called_once_with()
        self.assertEqual(sum("био обновлено" in step[0] for step in steps), 1,
                         steps)

        post_call = private.calls[-1]
        wire_request_row = json.loads(http_log.trace_http_request(
            "POST", post_call["url"], headers=post_call["headers"],
            data=post_call["kwargs"].get("data")))
        rows = [json.loads(line) for line in records]
        request_row = next(row for row in rows
                           if row.get("event") == "edit_profile.request")
        result_row = next(row for row in rows
                          if row.get("event") == "edit_profile.result")
        self.assertEqual(request_row["requested_fields"], ["biography"])
        self.assertEqual(request_row["sent_fields"], [
            "_uid", "_uuid", "device_id", "raw_text"])
        self.assertEqual(request_row["preserved_fields"], [
            "email", "external_url", "first_name", "gender",
            "phone_number", "username"])
        self.assertEqual(request_row["profile_edit_params"], [
            "_uid", "_uuid", "device_id", "raw_text"])
        self.assertEqual(wire_request_row["profile_edit_params"], [
            "_uid", "_uuid", "device_id", "raw_text"])
        self.assertEqual(request_row["sent_field_lengths"]["raw_text"],
                         len(requested_bio))
        self.assertEqual(request_row["skipped_missing_fields"], [])
        self.assertEqual(request_row["name_source"], "full_name")
        self.assertEqual(request_row["bio_len_requested"], len(requested_bio))
        self.assertEqual(result_row["bio_update_status"], "updated")
        self.assertEqual(result_row["bio_len_returned"], len(requested_bio))
        self.assertTrue(result_row["bio_returned_present"])
        self.assertTrue(result_row["changed"])

        serialized = "\n".join(records)
        for secret in (
                "private_username_721", "private-email-721@example.invalid",
                "+381611234721", "Private Full Name 721", requested_bio,
                token, "123456:profile-session-cookie", SESSIONID,
                "sessionid=", "cookie="):
            self.assertNotIn(secret, serialized)
        summary = http_log.current_user_edit_summary(
            json.dumps({"user": profile}, ensure_ascii=False))
        self.assertEqual(summary["name_source"], "full_name")
        self.assertNotIn("Private Full Name 721", json.dumps(summary))

    def test_multi_field_edit_profile_preserves_nonempty_contacts_and_traces_lengths(self):
        profile = dict(PROFILE_USER)
        profile.update({
            "username": "private-username-contacts",
            "first_name": "None",
            "full_name": "Actual Full Name",
            "biography": "old bio",
            "external_url": "https://old.example.invalid",
            "email": "private-contact@example.invalid",
            "phone_number": "+381611234567",
            "gender": "2",
        })
        (client, _private, _account_id, _token, _session_file,
         posted_payloads) = self._make_profile_edit_client(
            profile, {"status": "ok"}, name="profile-preserve-contacts")
        records = self._enable_trace(self)

        result = client.account_edit(
            biography="new bio", external_url="https://new.example.invalid",
            email="", phone_number="")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual(len(posted_payloads), 1)
        payload = posted_payloads[0]
        self.assertEqual(payload["biography"], "new bio")
        self.assertEqual(payload["external_url"], "https://new.example.invalid")
        self.assertEqual(payload["email"], "private-contact@example.invalid")
        self.assertEqual(payload["phone_number"], "+381611234567")
        self.assertEqual(payload["username"], "private-username-contacts")
        self.assertEqual(payload["first_name"], "Actual Full Name")
        self.assertEqual(payload["gender"], "2")
        self.assertNotIn("full_name", payload)
        self.assertNotIn("", payload.values())
        self.assertEqual(client.private.calls[-1]["url"].rstrip("/"),
                         "https://i.instagram.com/api/v1/accounts/edit_profile")

        request_row = next(json.loads(line) for line in records
                           if json.loads(line).get("event")
                           == "edit_profile.request")
        self.assertIn("email", request_row["sent_fields"])
        self.assertIn("phone_number", request_row["sent_fields"])
        self.assertEqual(request_row["sent_field_lengths"]["email"],
                         len("private-contact@example.invalid"))
        self.assertEqual(request_row["sent_field_lengths"]["phone_number"],
                         len("+381611234567"))
        self.assertEqual(request_row["name_source"], "full_name")
        serialized = "\n".join(records)
        self.assertNotIn("private-contact@example.invalid", serialized)
        self.assertNotIn("+381611234567", serialized)

    def test_current_user_edit_name_source_prefers_first_name_then_full_name(self):
        cases = (
            ({"first_name": "  Ada  ", "full_name": "Ada Lovelace"},
             "first_name", "Ada"),
            ({"first_name": "None", "full_name": " Grace Hopper "},
             "full_name", "Grace Hopper"),
            ({}, "missing", None),
        )
        for index, (name_fields, expected_source, expected_name) in enumerate(cases):
            with self.subTest(name_source=expected_source):
                profile = dict(PROFILE_USER)
                profile.pop("first_name", None)
                profile.pop("full_name", None)
                profile.update(name_fields)
                client, _private, _account_id, _token, _session_file = (
                    self._make_client(
                        lambda method, url, _kwargs: FakeResponse(
                            200, {"user": dict(profile)},
                            headers=LIVE_HEADERS, url=url),
                        with_sessionid=True,
                        name=f"edit-name-source-{index}"))

                current_fields = client._current_edit_fields()

                self.assertEqual(client._kraken_edit_profile_name_source,
                                 expected_source)
                if expected_name is None:
                    self.assertNotIn("first_name", current_fields)
                else:
                    self.assertEqual(current_fields["first_name"], expected_name)
                    result = client.account_edit(first_name=expected_name)
                    self.assertTrue(result.get("skipped"))
                    self.assertFalse(client._kraken_last_edit_profile_metadata[
                        "changed"])
                self.assertEqual(len(client.private.calls), 1)
                self.assertIn("current_user/?edit=true",
                              client.private.calls[0]["url"])

    def test_missing_profile_name_is_not_echoed_as_none_or_empty(self):
        profile = dict(PROFILE_USER)
        profile.pop("first_name", None)
        profile.pop("full_name", None)
        (client, _private, _account_id, _token, _session_file,
         posted_payloads) = self._make_profile_edit_client(
            profile, {"status": "ok"}, name="edit-name-missing")

        current_fields = client._current_edit_fields()
        self.assertEqual(client._kraken_edit_profile_name_source, "missing")
        self.assertNotIn("first_name", current_fields)
        result = client.account_edit(biography="new bio")

        self.assertEqual(result, {"status": "ok"})
        payload = posted_payloads[0]
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "device_id", "raw_text"})
        self.assertNotIn("biography", payload)
        self.assertNotIn("first_name", payload)
        self.assertNotIn("None", payload.values())
        self.assertNotIn("", payload.values())

    def test_edit_profile_bio_status_requires_actual_response_confirmation(self):
        requested_bio = "bio-verification-target"
        cases = (
            ("not-ok", {"status": "fail", "message": "rejected"},
             "failed", None),
            ("unconfirmed", {"status": "ok"}, "unconfirmed", False),
            ("mismatch", {"status": "ok", "user": {
                "biography": "server returned a different bio"}},
             "mismatch", False),
            ("updated", {"status": "ok", "user": {
                "biography": requested_bio}}, "updated", True),
            ("updated-top-level", {"status": "ok",
                                   "biography": requested_bio},
             "updated", True),
        )
        for name, response_body, expected_status, expected_result in cases:
            with self.subTest(case=name):
                verification_profile = dict(PROFILE_USER)
                if name == "unconfirmed":
                    verification_profile.pop("biography", None)
                (client, private, _account_id, _token, _session_file,
                 _payloads) = self._make_profile_edit_client(
                    verification_profile, response_body,
                    name=f"bio-verify-{name}")
                records = self._enable_trace(self)
                engine = self._engine(client)
                engine._logged_in = True
                engine.save = Mock()
                steps = []
                engine.step = lambda *args: steps.append(args)

                if expected_result is None:
                    with self.assertRaisesRegex(
                            RuntimeError, "Instagram rejected bio update"):
                        engine.change_bio(requested_bio)
                else:
                    self.assertIs(engine.change_bio(requested_bio),
                                  expected_result)

                self.assertEqual(engine._kraken_bio_update_status,
                                 expected_status)
                if name == "unconfirmed":
                    self.assertEqual([call["method"] for call in private.calls],
                                     ["GET", "POST", "GET"])
                    self.assertIn("current_user/?edit=true",
                                  private.calls[-1]["url"])
                else:
                    self.assertEqual([call["method"] for call in private.calls],
                                     ["GET", "POST"])
                if expected_status != "updated":
                    self.assertFalse(any("био обновлено" in step[0]
                                         for step in steps))
                result_row = next(
                    json.loads(line) for line in records
                    if json.loads(line).get("event") == "edit_profile.result")
                self.assertEqual(result_row["bio_update_status"], expected_status)
                if name == "unconfirmed":
                    self.assertIn("bio_len_returned", result_row)
                    self.assertIsNone(result_row["bio_len_returned"])
                    self.assertFalse(result_row["bio_returned_present"])
                elif name in {"mismatch", "updated", "updated-top-level"}:
                    self.assertTrue(result_row["bio_returned_present"])
                    self.assertIn("bio_len_returned", result_row)

    def test_bio_response_without_value_is_confirmed_by_current_user_and_one_char_is_preserved(self):
        profile = dict(PROFILE_USER)
        calls = []

        def respond(method, url, kwargs):
            calls.append((method, url))
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse(
                    200, {"status": "ok", "user": dict(profile)},
                    headers=LIVE_HEADERS, url=url)
            if method == "POST" and "/accounts/set_biography/" in url:
                payload = signed_body({"kwargs": kwargs})
                self.assertEqual(payload["raw_text"], "x")
                profile["biography"] = payload["raw_text"]
                return FakeResponse(200, {"status": "ok"}, url=url)
            self.fail(f"unexpected bio verification request: {method} {url}")

        records = self._enable_trace(self)
        client, private, account_id, _token, _session_file = self._make_client(
            respond, with_sessionid=True, name="bio-confirm-current-user")
        engine = self._engine(client)
        engine._logged_in = True
        engine.save = Mock()
        engine.step = Mock()

        self.assertTrue(engine.change_bio("x"))

        self.assertEqual(calls, [
            ("GET", calls[0][1]), ("POST", calls[1][1]),
            ("GET", calls[2][1])])
        self.assertIn("current_user/?edit=true", calls[0][1])
        self.assertIn("/accounts/set_biography/", calls[1][1])
        self.assertIn("current_user/?edit=true", calls[2][1])
        self.assertEqual(engine._kraken_bio_update_status, "updated")
        self.assertEqual(len(private.calls), 3)
        request_row = next(json.loads(line) for line in records
                           if json.loads(line).get("event")
                           == "edit_profile.request")
        result_row = next(json.loads(line) for line in records
                          if json.loads(line).get("event")
                          == "edit_profile.result")
        self.assertEqual(request_row["bio_len_requested"], 1)
        self.assertEqual(request_row["sent_field_lengths"]["raw_text"], 1)
        self.assertEqual(request_row["sent_fields"], [
            "_uid", "_uuid", "device_id", "raw_text"])
        self.assertEqual(result_row["bio_update_status"], "updated")
        self.assertEqual(result_row["bio_len_returned"], 1)
        self.assertTrue(result_row["bio_returned_present"])
        stored = json.loads(self.store.account(account_id)["profile_fields_json"])
        self.assertEqual(stored["biography"], "x")
        self.assertNotIn('"raw_text":"x"', "\n".join(records))

    def test_http_trace_exposes_only_safe_profile_auth_cookie_and_header_flags(self):
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        records = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: records.append(line))
        http_log.set_trace_enabled(True)
        try:
            auth = ios_session.encode_token({
                "ds_user_id": USER_ID, "sessionid": "123456:trace-session"})
            replacement = ios_session.encode_token({
                "ds_user_id": USER_ID, "sessionid": "123456:replacement"})
            profile_url = (
                "https://i.instagram.com/api/v1/accounts/edit_profile/")
            control_url = (
                "https://i.instagram.com/api/v1/accounts/current_user/")
            http_log.trace_http_request(
                "POST", profile_url,
                headers={"Authorization": auth, "X-IG-App-ID": "app-id"})
            http_log.trace_http_response(
                "profile-write", "POST", profile_url, status=403,
                headers={"ig-set-authorization": replacement,
                         "set-cookie": "sessionid=123456%3Areplacement; Path=/"},
                authorization_before=auth,
                body='{"status":"fail","message":"login_required",'
                     '"logout_reason":2}')
            http_log.trace_http_request(
                "GET", control_url,
                headers={"Authorization": auth})
            http_log.trace_http_response(
                "profile-control", "GET", control_url, status=200,
                headers={"ig-set-u-rur": "RVA,control"},
                authorization_before=auth,
                body='{"user":{"pk":"123456"}}')

            rows = [json.loads(line) for line in records]
            requests = [row for row in rows if row.get("event") == "http.request"]
            responses = [row for row in rows
                         if row.get("event") == "http.response"]
            self.assertEqual(len(requests), 2)
            self.assertEqual(requests[0]["auth_mode"], "igt2")
            self.assertFalse(requests[0]["sessionid_cookie_present"])
            self.assertEqual(requests[1]["method"], "GET")
            self.assertEqual(requests[1]["auth_mode"], "igt2")
            self.assertTrue(all("response_set_header_states" in row
                                for row in responses))
            self.assertTrue(any(
                any(state.get("header") == "ig-set-authorization"
                    for state in row["response_set_header_states"])
                for row in responses))
            serialized = "\n".join(records)
            for secret in (auth, replacement, "trace-session", "replacement"):
                self.assertNotIn(secret, serialized)
        finally:
            http_log.set_trace_enabled(previous_enabled)
            http_log.set_trace_sink(previous_sink)


if __name__ == "__main__":
    unittest.main()
