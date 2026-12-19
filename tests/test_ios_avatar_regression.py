"""Regression tests for IGT:2 avatar session preflight and wire ordering."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from threading import RLock
from types import SimpleNamespace
from urllib.parse import parse_qs
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, ios_avatar, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402


class FakeResponse:
    def __init__(self, payload=None, *, status=200, headers=None, text=None):
        self.status_code = status
        self.reason = "OK" if status == 200 else "HTTP error"
        self._payload = payload if payload is not None else {"status": "ok"}
        self.text = text if text is not None else json.dumps(self._payload)
        self.headers = dict(headers or {})
        self.http_version = 2
        self.url = ""

    def json(self):
        return self._payload


class FakeCookies:
    def __init__(self, values=None):
        self.values = dict(values or {})

    def get_dict(self):
        return dict(self.values)

    def set(self, name, value, **kwargs):
        self.values[name] = value

    def delete(self, name, **kwargs):
        self.values.pop(name, None)

    def __iter__(self):
        return iter(())


class FakeHttpSession:
    def __init__(self, responder):
        self.headers = tls.CaseInsensitiveDict()
        self.cookies = FakeCookies()
        self.calls = []
        self.responder = responder
        self.proxy = ""
        self.last_ip = ""
        self._lock = RLock()

    def request(self, method, url, **kwargs):
        row = {"method": str(method).upper(), "url": url,
               "kwargs": kwargs,
               "cookies_at_request": self.cookies.get_dict()}
        self.calls.append(row)
        response = self.responder(row["method"], url, kwargs)
        response.url = url
        return response

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def _remember(self, *args, **kwargs):
        pass

    def close(self):
        pass


def make_client(responder, *, locale="en_GB", claim="0"):
    token = "Bearer IGT:2:avatar-regression-token"
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    client.account = {"ios_token": token, "auth_mode": "igt2"}
    client.state = {
        "authorization": token,
        "cookies": {},
        "ds_user_id": "123456",
        "www_claim": claim,
        "rur": "RVA,OLD",
        "locale": locale,
    }
    client.uuids = {"ds_user_id": "123456", "device_id": "DEVICE-1",
                    "phone_id": "PHONE-1", "guid": "DEVICE-1"}
    client.user_id = "123456"
    client.headers = tls.CaseInsensitiveDict({
        "Authorization": token,
        "X-IG-App-ID": tls.NativeIosClient.APP_ID,
        "X-IG-WWW-Claim": claim,
        "ig-u-rur": "RVA,OLD",
        "X-IG-Device-Locale": locale,
        "User-Agent": (
            "Instagram 456.0.0.1.1 "
            f"(iPhone; iOS 18_0; {locale}; {locale.split('_')[0]})"),
    })
    client.private = FakeHttpSession(responder)
    client.private.headers.update(client.headers)
    client._on_state_update = Mock()
    client._save_state = Mock()
    return client


def header(call, name):
    wanted = name.lower()
    for key, value in (call["kwargs"].get("headers") or {}).items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def signed_body(call):
    parsed = parse_qs(str(call["kwargs"].get("data") or ""),
                      keep_blank_values=True)
    signed = parsed.get("signed_body", [""])[0]
    raw = signed.split(".", 1)[1] if "." in signed else signed
    return json.loads(raw)


class IosAvatarRegressionTests(unittest.TestCase):
    def test_avatar_rupload_accepts_retry_context_and_xsharing_user_ids(self):
        client = make_client(lambda method, url, kwargs: FakeResponse())
        # The schema-only test replaces the transport helper, so model the
        # completed current_user preflight explicitly.
        client._kraken_current_user_live = True
        captured = []

        def build_headers(extra, **kwargs):
            captured.append(dict(extra))
            return dict(extra)

        with patch.object(client, "_prepare_avatar_upload"), \
                patch.object(client, "_rupload_headers", side_effect=build_headers), \
                patch.object(client, "_rupload_post_with_resume",
                             return_value={"status": "ok"}):
            client.upload_avatar(b"jpeg-bytes", "UPLOAD-42", width=640,
                                 height=480)
            defaults = json.loads(
                captured[-1]["X-Instagram-Rupload-Params"])
            self.assertEqual(defaults["retry_context"],
                             client._retry_context_params())
            self.assertEqual(defaults["xsharing_user_ids"], "[]")
            self.assertEqual(defaults["upload_id"], "UPLOAD-42")

            client.upload_avatar(
                b"jpeg-bytes", "UPLOAD-43", retry_context={
                    "num_step_auto_retry": 2, "num_reupload": 1,
                    "num_step_manual_retry": 0},
                xsharing_user_ids=["123", "456"])
            custom = json.loads(captured[-1]["X-Instagram-Rupload-Params"])
            self.assertEqual(json.loads(custom["retry_context"]), {
                "num_step_auto_retry": 2, "num_reupload": 1,
                "num_step_manual_retry": 0})
            self.assertEqual(json.loads(custom["xsharing_user_ids"]),
                             ["123", "456"])

    def test_igt2_preflight_refreshes_claim_and_rur_before_avatar_posts(self):
        fresh_claim = "hmac.avatar-live-claim"
        fresh_rur = "RVA,AVATAR-ROUTE"

        def respond(method, url, kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456",
                                                  "username": "avatar_user"}},
                    headers={"x-ig-set-www-claim": fresh_claim,
                             "ig-set-u-rur": fresh_rur})
            if method == "POST" and "rupload_igphoto" in url:
                return FakeResponse({"status": "ok"})
            if method == "POST" and "change_profile_picture" in url:
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_GB", claim="0")
        # The routed avatar rupload should prefer the account session cookie;
        # the following profile-binding POST keeps its existing IGT:2 route.
        client.private.cookies.set("sessionid", "123456%3Acookie-session")
        # Simulate an OS/transport default leaking into the client. Avatar
        # requests must replace it with the account device locale.
        client.headers["Accept-Language"] = "uk-UA,uk;q=0.9"
        client.private.headers["Accept-Language"] = "uk-UA,uk;q=0.9"
        result = client.change_profile_picture(b"binary-jpeg", "AVATAR-UPLOAD-1")
        calls = client.private.calls

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([call["method"] for call in calls],
                         ["GET", "POST", "POST"])
        self.assertIn("current_user/?edit=true", calls[0]["url"])
        self.assertIn("/rupload_igphoto/", calls[1]["url"])
        self.assertIn("/api/v1/accounts/change_profile_picture/", calls[2]["url"])

        upload = calls[1]
        entity = upload["url"].rsplit("/", 1)[-1]
        params = json.loads(header(upload, "X-Instagram-Rupload-Params"))
        self.assertEqual(entity, header(upload, "X-Entity-Name"))
        self.assertEqual(header(upload, "X-Entity-Type"), "image/jpeg")
        self.assertEqual(header(upload, "X-Entity-Length"),
                         str(len(b"binary-jpeg")))
        self.assertEqual(header(upload, "Offset"), "0")
        self.assertEqual(upload["kwargs"]["data"], b"binary-jpeg")
        self.assertEqual(upload["cookies_at_request"], {})
        self.assertIn("sessionid=123456%3Acookie-session",
                      header(upload, "Cookie"))
        self.assertEqual(header(upload, "Authorization"), "")
        self.assertEqual(params["upload_id"], "AVATAR-UPLOAD-1")
        self.assertEqual(params["media_type"], "1")
        self.assertEqual(params["xsharing_user_ids"], "[]")
        self.assertEqual(json.loads(params["retry_context"]), {
            "num_step_auto_retry": 0, "num_reupload": 0,
            "num_step_manual_retry": 0,
        })
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), fresh_claim)
        self.assertNotEqual(header(upload, "X-IG-WWW-Claim"), "0")
        # Cookie-mode rupload omits routing headers, while the Set-Cookie /
        # ig-set-* state rotation remains available to the next IGT:2 request.
        self.assertEqual(header(upload, "ig-u-rur"), "")
        self.assertEqual(header(upload, "Accept-Language"),
                         "en-GB,en;q=0.9")
        self.assertEqual(header(calls[0], "Accept-Language"),
                         "en-GB,en;q=0.9")
        self.assertEqual(client.state["www_claim"], fresh_claim)
        self.assertEqual(client.state["rur"], fresh_rur)
        self.assertEqual(client.headers["ig-u-rur"], fresh_rur)

        changed = calls[2]
        body = signed_body(changed)
        self.assertEqual(body["upload_id"], "AVATAR-UPLOAD-1")
        self.assertEqual(body["use_fbuploader"], "true")
        self.assertEqual(header(changed, "X-IG-WWW-Claim"), fresh_claim)
        self.assertEqual(header(changed, "ig-u-rur"), fresh_rur)

    def test_confirmed_igt2_avatar_uses_zero_claim_when_current_user_omits_it(self):
        def respond(method, url, kwargs):
            if method == "GET":
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            return FakeResponse({"status": "ok"})

        client = make_client(respond, locale="en_US", claim="0")
        result = client.change_profile_picture(b"binary-jpeg", "ZERO-CLAIM")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "POST"])
        upload, change = client.private.calls[1:]
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), "0")
        self.assertEqual(header(change, "X-IG-WWW-Claim"), "0")
        self.assertIn("rupload_igphoto", upload["url"])
        self.assertIn("change_profile_picture", change["url"])

    def test_avatar_still_requires_confirmed_current_user(self):
        client = make_client(
            lambda *_: FakeResponse({"status": "ok", "user": {}}),
            locale="en_US", claim="0")
        with self.assertRaisesRegex(RuntimeError,
                                    "avatar session preflight did not confirm"):
            client.change_profile_picture(b"binary-jpeg", "UNCONFIRMED")

        self.assertEqual([call["method"] for call in client.private.calls], ["GET"])

    def test_change_profile_picture_waits_for_http_200_rupload(self):
        def respond(method, url, kwargs):
            if method == "GET":
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"ig-set-www-claim": "hmac.http-200-only"})
            if "rupload_igphoto" in url:
                return FakeResponse({"status": "ok"}, status=201)
            self.fail("profile-change POST must not follow non-200 rupload")

        client = make_client(respond, locale="en_US", claim="0")
        with self.assertRaisesRegex(tls.NativeHttpError,
                                    "expected HTTP 200"):
            client.change_profile_picture(b"binary-jpeg", "NON-200")
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        self.assertIn("rupload_igphoto", client.private.calls[-1]["url"])

    def test_zero_claim_is_logged_when_current_user_issues_no_claim(self):
        client = make_client(
            lambda method, _url, _kwargs: FakeResponse(
                {"status": "ok", "user": {"pk": "123456"}})
            if method == "GET" else FakeResponse({"status": "ok"}),
            locale="en_US", claim="0")
        traces = []
        client._kraken_step = lambda message, stage, level: traces.append(
            (message, stage, level))

        client.get_current_user()

        self.assertTrue(any(
            "current_user HTTP 200" in message
            and "fresh x-ig-set-www-claim=absent" in message
            and "saved www_claim=0(len=1)" in message
            for message, _stage, _level in traces), traces)
        self.assertEqual(client.state["www_claim"], "0")

    def test_claims_from_current_user_discover_and_seen_are_synced_and_persisted(self):
        fresh = {
            "current_user": "hmac.current-user-claim",
            "discover": "hmac.discover-claim",
            "seen": "hmac.seen-claim",
        }

        def respond(method, url, kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"X-IG-Set-Www-Claim": fresh["current_user"]})
            if method == "POST" and "clips/discover" in url:
                return FakeResponse(
                    {"status": "ok", "items": [{
                        "media": {"pk": "9001", "media_type": 2,
                                 "code": "Caaa"}}]},
                    headers={"x-ig-set-www-claim": fresh["discover"]})
            if method == "POST" and "clips/write_seen_state" in url:
                sent_claim = next((str(value) for key, value in
                                   kwargs["headers"].items()
                                   if str(key).lower() == "x-ig-www-claim"), "")
                self.assertEqual(sent_claim, fresh["discover"])
                return FakeResponse(
                    {"status": "ok"},
                    headers={"ig-set-www-claim": fresh["seen"]})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        traces = []
        client._kraken_step = lambda message, stage, level: traces.append(
            (message, stage, level))
        client.get_current_user()
        warm = IosWarmupEngine(
            client,
            {"warmup_posts_min": 1, "warmup_posts_max": 1,
             "warmup_view_min": 1, "warmup_view_max": 1,
             "warmup_like": 0},
        )
        warm._pause = Mock()

        result = warm.run("startup")

        self.assertTrue(result["ok"])
        self.assertEqual(client.state["www_claim"], fresh["seen"])
        calls = client.private.calls
        self.assertEqual([call["method"] for call in calls],
                         ["GET", "POST", "POST"])
        self.assertEqual(header(calls[1], "X-IG-WWW-Claim"),
                         fresh["current_user"])
        self.assertEqual(header(calls[2], "X-IG-WWW-Claim"),
                         fresh["discover"])
        persisted_claims = [call.args[0].get("X-IG-WWW-Claim")
                            for call in client._on_state_update.call_args_list
                            if call.args and isinstance(call.args[0], dict)]
        for claim in fresh.values():
            self.assertIn(claim, persisted_claims)
        for endpoint in ("current_user", "clips/discover",
                         "clips/write_seen_state"):
            self.assertTrue(any(endpoint in message for message, _, _ in traces),
                            (endpoint, traces))
        self.assertTrue(any("saved www_claim=real_hmac" in message
                            for message, _, _ in traces), traces)

    def test_manual_avatar_photo_fallback_uses_avatar_schema(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-photo-fallback-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            session = FakeHttpSession(
                lambda *_: FakeResponse({"status": "ok"}))
            legacy = SimpleNamespace(
                private=session,
                photo_rupload=Mock(side_effect=RuntimeError("legacy unavailable")),
                app_id=tls.NativeIosClient.APP_ID,
            )

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"fallback-jpeg", "image/jpeg")):
                upload_id = ios_avatar.upload_photo_via_client(
                    legacy, source, token="Bearer IGT:2:fallback-token",
                    dump=False)

        self.assertTrue(upload_id)
        self.assertEqual(len(session.calls), 1)
        call = session.calls[0]
        params = json.loads(header(call, "X-Instagram-Rupload-Params"))
        self.assertEqual(params["upload_id"], upload_id)
        self.assertEqual(params["media_type"], "1")
        self.assertNotIn("xsharing_user_ids", params)
        self.assertNotIn("retry_context", params)

    def test_avatar_rupload_403_login_required_checks_current_user_after_failure(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-post-403-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            gets = 0
            fresh_claim = "hmac.post-rupload-control"

            def respond(method, url, _kwargs):
                nonlocal gets
                if method == "GET" and "current_user" in url:
                    gets += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if gets == 2 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456",
                                                      "username": "avatar_user"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}',
                        headers={"CONTENT-TYPE": "application/json",
                                 "X-FB-DEBUG": "avatar-403-debug",
                                 "WWW-AUTHENTICATE": "Bearer realm=upload"})
                self.fail(f"avatar change must stop after rupload 403: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(EngineError) as raised:
                    engine.change_avatar(source)

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertTrue(raised.exception.retryable)
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "GET"])
        self.assertIn("rupload_igphoto", client.private.calls[1]["url"])
        self.assertIn("current_user", client.private.calls[2]["url"])
        self.assertEqual(header(client.private.calls[1], "X-IG-WWW-Claim"), "0")
        self.assertEqual(client.state["www_claim"], fresh_claim)
        messages = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "current_user HTTP 200" in message
            and "user.pk=123456" in message
            and "fresh x-ig-set-www-claim=real_hmac" in message
            and "saved www_claim=real_hmac" in message
            for message in messages), messages)
        self.assertTrue(any("180-минутная пауза" in message
                            for message in messages), messages)
        engine.save.assert_not_called()

    def test_profile_photo_rupload_403_retries_through_shared_cookie_route(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-cookie-fallback-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            holder = {}
            upload_posts = 0

            def respond(method, url, kwargs):
                nonlocal upload_posts
                if method == "GET" and "current_user" in url:
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456",
                                                      "username": "avatar_user"}})
                if method == "POST" and "/rupload_igphoto/" in url:
                    upload_posts += 1
                    if upload_posts == 1:
                        # The account Cookie becomes available after the
                        # primary IGT:2 request is rejected.
                        holder["client"].private.cookies.set(
                            "sessionid", "123456%3Aavatar-cookie")
                        holder["client"].private.cookies.set(
                            "ds_user_id", "123456")
                        return FakeResponse(
                            {"message": "login_required", "status": "fail"},
                            status=403,
                            text='{"message":"login_required","status":"fail"}')
                    return FakeResponse({"status": "ok"})
                if method == "POST" and "change_profile_picture" in url:
                    return FakeResponse({"status": "ok"})
                self.fail(f"unexpected avatar request: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            holder["client"] = client
            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                result = client.change_profile_picture(
                    b"binary-jpeg", "AVATAR-COOKIE-FALLBACK")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual(upload_posts, 2)
        calls = client.private.calls
        uploads = [call for call in calls if "/rupload_igphoto/" in call["url"]]
        self.assertEqual(len(uploads), 2)
        self.assertTrue(header(uploads[0], "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(uploads[0], "Cookie"), "")
        self.assertIn("sessionid=123456%3Aavatar-cookie",
                      header(uploads[1], "Cookie"))
        self.assertEqual(header(uploads[1], "Authorization"), "")
        self.assertEqual(uploads[0]["url"], uploads[1]["url"])
        self.assertIn("change_profile_picture", calls[-1]["url"])

    def test_standalone_photo_rupload_403_runs_control_get_before_classification(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-photo-post-403-") as td:
            source = Path(td) / "post.jpg"
            source.write_bytes(b"jpeg-bytes")
            get_count = 0
            fresh_claim = "hmac.photo-control-claim"

            def respond(method, url, _kwargs):
                nonlocal get_count
                if method == "GET" and "current_user" in url:
                    get_count += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if get_count == 2 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}')
                self.fail(f"unexpected photo request: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "photo_user"
            engine.step = Mock()
            engine.save = Mock()

            with self.assertRaises(EngineError) as raised:
                engine.photo_upload(source, "caption")

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "GET"])
        self.assertIn("current_user", client.private.calls[0]["url"])
        upload = client.private.calls[1]
        self.assertIn("rupload_igphoto", upload["url"])
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), "0")
        params = json.loads(header(upload, "X-Instagram-Rupload-Params"))
        self.assertTrue(params["upload_id"])
        diagnostic = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "post-rupload_igphoto control GET current_user HTTP 200" in line
            and "user.pk=123456" in line
            and "fresh x-ig-set-www-claim=real_hmac" in line
            and "saved www_claim=real_hmac" in line
            for line in diagnostic), diagnostic)

    def test_avatar_legacy_photo_rupload_fallback_propagates_403_to_control_check(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-fallback-403-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            gets = 0
            fresh_claim = "hmac.avatar-fallback-control"

            def respond(method, url, _kwargs):
                nonlocal gets
                if method == "GET" and "current_user" in url:
                    gets += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if gets == 2 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}')
                self.fail(f"unexpected fallback request: {method} {url}")

            native = make_client(respond, locale="en_US", claim="0")

            class LegacyAvatarClient:
                def __init__(self):
                    self.private = native.private
                    self.state = native.state
                    self.headers = native.headers
                    self.uuids = native.uuids
                    self.user_id = native.user_id
                    self.account = native.account
                    self.request = native.request

                def photo_rupload(self, _path):
                    return native.upload_photo(
                        "LEGACY-AVATAR-ENTITY", b"binary-jpeg",
                        "LEGACY-AVATAR-UPLOAD")

            legacy = LegacyAvatarClient()
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = legacy
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(EngineError) as raised:
                    engine.change_avatar(source)

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertEqual([call["method"] for call in native.private.calls],
                         ["GET", "POST", "GET"])
        self.assertIn("rupload_igphoto", native.private.calls[1]["url"])
        self.assertIn("current_user", native.private.calls[2]["url"])
        self.assertTrue(all(call["method"] != "POST"
                            or "rupload_igphoto" in call["url"]
                            for call in native.private.calls))
        diagnostics = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "post-rupload_igphoto control GET current_user HTTP 200" in line
            and "user.pk=123456" in line
            and "fresh x-ig-set-www-claim=real_hmac" in line
            and "saved www_claim=real_hmac" in line
            for line in diagnostics), diagnostics)
        engine.save.assert_not_called()

    def test_avatar_rupload_logout_reason_two_skips_control_get(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-logout2-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")

            def respond(method, url, _kwargs):
                if method == "GET" and "current_user" in url:
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}})
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "logout_reason": 2},
                        status=403,
                        text='{"message":"login_required","logout_reason":2}')
                self.fail(f"unexpected avatar request: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(tls.NativeHttpError):
                    engine.change_avatar(source)

        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        engine.save.assert_not_called()

    def test_avatar_accept_language_is_derived_from_device_locale(self):
        client_us = make_client(lambda *_: FakeResponse(), locale="en_US")
        client_gb = make_client(lambda *_: FakeResponse(), locale="en_GB")
        self.assertEqual(client_us._avatar_accept_language(),
                         "en-US,en;q=0.9")
        self.assertEqual(client_gb._avatar_accept_language(),
                         "en-GB,en;q=0.9")

        # With the explicit locale header absent, the account User-Agent/profile
        # still wins over a stale operating-system Accept-Language.
        client_gb.headers.pop("X-IG-Device-Locale", None)
        client_gb.headers["Accept-Language"] = "uk-UA,uk;q=0.9"
        client_gb.state["locale"] = ""
        client_gb.state["device_settings"] = {}
        self.assertEqual(client_gb._avatar_accept_language(),
                         "en-GB,en;q=0.9")


if __name__ == "__main__":
    unittest.main()
