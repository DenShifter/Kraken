"""Offline regression tests for Step 7 native iOS transport/profile behavior."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import ios_session, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.store import Store  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402


class FakeResponse:
    def __init__(self, payload=None, headers=None, status=200, url=""):
        self.status_code = status
        self.headers = dict(headers or {})
        self._payload = payload if payload is not None else {"status": "ok"}
        self.text = json.dumps(self._payload)
        self.url = url
        self.http_version = 2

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
    """Minimal transport stand-in; never constructs curl_cffi."""

    def __init__(self, responder=None, cookies=None):
        self.headers = tls.CaseInsensitiveDict()
        self.cookies = FakeCookies(cookies)
        self.calls = []
        self.responder = responder or (lambda method, url, kwargs:
                                       FakeResponse(url=url))

    def request(self, method, url, **kwargs):
        self.calls.append({"method": method.upper(), "url": url,
                           "cookies_at_request": self.cookies.get_dict(),
                           **kwargs})
        response = self.responder(method.upper(), url, kwargs)
        response.url = url
        return response

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def _remember(self, *args, **kwargs):
        pass


PROFILE = {
    "username": "ada_ios",
    "first_name": "Ada",
    "biography": "old bio",
    "external_url": "https://example.test/profile",
    "email": "ada@example.test",
    "phone_number": "+38160000000",
    "gender": "2",
}


def header(call, name):
    wanted = str(name).lower()
    return next((str(value) for key, value in
                 (call.get("headers") or {}).items()
                 if str(key).lower() == wanted), "")


def make_client(responder=None, cookies=None, account=None):
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    client.account = dict(account or {})
    client.state = {
        "authorization": "Bearer IGT:2:test", "cookies": {},
        "ds_user_id": "123456", "www_claim": "hmac.profile-claim",
        "rur": "RVA,EDIT", "mid": "MID-EDIT",
    }
    client.uuids = {
        "ds_user_id": "123456",
        "device_id": "device-uuid",
        "phone_id": "phone-uuid",
    }
    client.user_id = "123456"
    # These API form tests model a client after its startup current_user GET.
    client._kraken_current_user_live = True
    client._kraken_current_user_checked_at = tls.time.time()
    client.headers = tls.CaseInsensitiveDict({
        "Authorization": "Bearer IGT:2:test",
        "X-IG-App-ID": tls.NativeIosClient.APP_ID,
        "X-IG-WWW-Claim": "hmac.profile-claim",
        "X-MID": "MID-EDIT",
        "ig-u-ds-user-id": "123456",
        "ig-u-rur": "RVA,EDIT",
    })
    client.private = FakeHttpSession(responder, cookies)
    client.private.headers.update(client.headers)
    client._on_state_update = Mock()
    client._save_state = Mock()
    return client


class Step7IosApiTests(unittest.TestCase):
    def test_url_normalization_for_native_api_rupload_and_warmup_paths(self):
        client = make_client()
        endpoints = {
            "clips/discover/":
                "https://i.instagram.com/api/v1/clips/discover/",
            "/api/v1/clips/discover/":
                "https://i.instagram.com/api/v1/clips/discover/",
            "/rupload_igvideo/123?upload_id=123":
                "https://i.instagram.com/rupload_igvideo/123?upload_id=123",
            "/api/v1/feed/timeline/":
                "https://i.instagram.com/api/v1/feed/timeline/",
            "tags/example/sections/":
                "https://i.instagram.com/api/v1/tags/example/sections/",
            "media/456/like/":
                "https://i.instagram.com/api/v1/media/456/like/",
            "clips/write_seen_state/":
                "https://i.instagram.com/api/v1/clips/write_seen_state/",
        }
        for path, expected in endpoints.items():
            with self.subTest(path=path):
                client.request("GET", path)
                self.assertEqual(client.private.calls[-1]["url"], expected)

        warmup = IosWarmupEngine(SimpleNamespace(BASE_URL="https://i.instagram.com"))
        for path, expected in endpoints.items():
            with self.subTest(warmup_path=path):
                self.assertEqual(warmup._url(path), expected)

        api_transport = FakeHttpSession()
        api_client = SimpleNamespace(BASE_URL="https://i.instagram.com",
                                     private=api_transport)
        api_client.request = lambda method, url, **kwargs: (
            api_transport.request(method, url, **kwargs))
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = api_client
        for path in ("feed/timeline/", "tags/example/sections/"):
            engine._ios_native_get(path)
            self.assertEqual(
                api_transport.calls[-1]["url"],
                tls.build_native_api_url("https://i.instagram.com", path))

    def test_rur_decoding_from_response_set_cookie_cookie_jar_and_metadata(self):
        raw_rur = r'"US\054EAST%2Fregion"'
        expected = "US,EAST/region"

        client = make_client(
            responder=lambda method, url, kwargs: FakeResponse(
                headers={"Set-Cookie": f"rur={raw_rur}; Path=/; Domain=.instagram.com"},
                url=url))
        client.request("GET", "clips/discover/")
        self.assertEqual(client.headers.get("ig-u-rur"), expected)
        self.assertEqual(client.private.headers.get("ig-u-rur"), expected)
        self.assertEqual(client.state.get("ig-u-rur"), expected)

        cookies = ios_session.native_cookies({"cookies": {"rur": raw_rur}})
        self.assertEqual(cookies.get("rur"), expected)

        session = ios_session.session_from_dump({"session": {"ig-u-rur": raw_rur}})
        self.assertEqual(session.get("rur"), expected)
        metadata = ios_session.state_headers_from_dump({
            "ios_meta_json": json.dumps({"ig-u-rur": raw_rur})})
        self.assertEqual(metadata.get("rur"), expected)

    def test_form_post_scrubs_encodes_and_sets_required_content_type(self):
        client = make_client()
        bio = "A & B + 100% # café"
        client._form("/api/v1/accounts/edit_profile/", {
            "biography": bio,
            "android_version": 17,
            "nested": {"dpi": 320, "keep": "yes"},
        })
        call = client.private.calls[-1]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["headers"]["Content-Type"], tls.FORM_CONTENT_TYPE)
        self.assertIsInstance(call["data"], str)
        self.assertNotIn("#", call["data"])
        self.assertNotIn("& B", call["data"])

        signed_body = parse_qs(call["data"], keep_blank_values=True)["signed_body"][0]
        self.assertTrue(signed_body.startswith("SIGNATURE."))
        payload = json.loads(signed_body[len("SIGNATURE."):])
        self.assertEqual(payload["biography"], bio)
        self.assertEqual(payload["nested"], {"keep": "yes"})
        self.assertNotIn("android_version", payload)
        self.assertEqual(payload["_uid"], "123456")

    def test_warmup_fallback_posts_use_signed_urlencoded_forms(self):
        transport = FakeHttpSession()
        client = SimpleNamespace(
            BASE_URL="https://i.instagram.com", private=transport,
            _kraken_ios_uuids={"uuid": "uuid-1", "device_id": "device-1",
                               "phone_id": "phone-1", "ds_user_id": "123456"},
            user_id="123456")
        client.request = lambda method, url, **kwargs: (
            transport.request(method, url, **kwargs))
        warmup = IosWarmupEngine(client)
        for endpoint in ("clips/discover/", "clips/write_seen_state/",
                         "media/456/like/"):
            with self.subTest(endpoint=endpoint):
                warmup._post_form(endpoint, {"media_id": "456",
                                             "android_version": 17})
                call = transport.calls[-1]
                self.assertEqual(call["url"],
                                 "https://i.instagram.com/api/v1/" + endpoint)
                self.assertEqual(call["headers"]["Content-Type"],
                                 tls.FORM_CONTENT_TYPE)
                body = parse_qs(call["data"])["signed_body"][0]
                payload = json.loads(body[len("SIGNATURE."):])
                self.assertEqual(payload["media_id"], "456")
                self.assertNotIn("android_version", payload)
                self.assertEqual(payload["_uid"], "123456")

    def test_configure_clips_serializes_explicit_profile_grid_flag(self):
        for value, expected in ((False, "0"), (True, "1"),
                                ("0", "0"), ("1", "1")):
            with self.subTest(show_in_grid=value):
                client = make_client()
                client.configure_clips(
                    "UPLOAD-GRID", "caption",
                    {"duration_ms": 1000, "duration_sec": 1,
                     "width": 720, "height": 1280},
                    show_in_grid=value)
                call = client.private.calls[-1]
                self.assertTrue(call["url"].split("?", 1)[0].endswith(
                    "/api/v1/media/configure_to_clips/"), call["url"])
                signed = parse_qs(call["data"])["signed_body"][0]
                payload = json.loads(signed[len("SIGNATURE."):])
                self.assertEqual(payload["clips_share_preview_to_feed"], expected)

    def test_api_engine_avatar_sends_normalized_jpeg_through_native_client(self):
        import io
        import tempfile
        from PIL import Image

        with tempfile.TemporaryDirectory(prefix="kraken-native-avatar-") as td:
            source = Path(td) / "profile.png"
            Image.new("RGBA", (1600, 1200), (20, 80, 140, 180)).save(source)
            def responder(method, url, _kwargs):
                if method == "GET" and "/accounts/current_user/" in url:
                    return FakeResponse(
                        {"user": {"pk": "123456", "username": "ada_ios"}},
                        headers={"ig-set-www-claim": "hmac.avatar-init"})
                return FakeResponse({"status": "ok"})

            client = make_client(responder=responder)
            # Exercise the expired-proof path: the avatar preflight must refresh
            # current_user before rupload, then reuse that fresh proof for bind.
            client._kraken_current_user_checked_at = 0
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.save = Mock()

            with patch("kraken.tls.time.sleep"), \
                    patch("kraken.tls.random.uniform", return_value=2.0):
                self.assertTrue(engine.change_avatar(source))
            calls = client.private.calls
            self.assertEqual(len(calls), 3, calls)
            init_get, rupload, change = calls
            self.assertEqual(init_get["method"], "GET")
            self.assertIn("/accounts/current_user/", init_get["url"])
            self.assertEqual(rupload["method"], "POST")
            self.assertIn("/rupload_igphoto/", rupload["url"])
            self.assertTrue(header(rupload, "Authorization").startswith(
                "Bearer IGT:2:"))
            self.assertEqual(header(rupload, "Cookie"), "")
            params = json.loads(rupload["headers"]["X-Instagram-Rupload-Params"])
            self.assertEqual(params["media_type"], "1")
            self.assertTrue(params["upload_id"])
            with Image.open(io.BytesIO(rupload["data"])) as uploaded:
                self.assertEqual(uploaded.format, "JPEG")
                self.assertEqual(uploaded.size, (1080, 1080))

            self.assertEqual(change["method"], "POST")
            self.assertTrue(change["url"].endswith(
                "/api/v1/accounts/change_profile_picture/"))
            signed = parse_qs(change["data"])["signed_body"][0]
            body = json.loads(signed[len("SIGNATURE."):])
            self.assertEqual(body["upload_id"], params["upload_id"])
            self.assertIs(body["use_fbuploader"], True)
            engine.save.assert_called_once_with()

    def test_api_engine_avatar_rejects_explicit_client_failure(self):
        import tempfile
        from PIL import Image

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-failure-") as td:
            source = Path(td) / "profile.png"
            Image.new("RGB", (128, 128), (20, 80, 140)).save(source)
            client = SimpleNamespace(change_profile_picture=Mock(return_value=False))
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.save = Mock()

            with self.assertRaisesRegex(RuntimeError, "клиент вернул отказ"):
                engine.change_avatar(source)
            engine.save.assert_not_called()

    def test_current_user_to_edit_profile_sends_only_requested_bio_and_ids(self):
        def respond(method, url, kwargs):
            if "/accounts/current_user/" in url:
                return FakeResponse({"user": PROFILE})
            return FakeResponse({"status": "ok"})

        client = make_client(respond)
        result = client.set_biography("updated bio")
        self.assertEqual(result, {"status": "ok"})
        calls = client.private.calls
        self.assertEqual([call["method"] for call in calls], ["GET", "POST"])
        self.assertEqual(calls[0]["url"],
                         "https://i.instagram.com/api/v1/accounts/current_user/?edit=true")
        self.assertEqual(calls[1]["url"],
                         "https://i.instagram.com/api/v1/accounts/set_biography/")
        self.assertEqual(header(calls[1], "Content-Type"), tls.FORM_CONTENT_TYPE)
        signed = parse_qs(calls[1]["data"])["signed_body"][0]
        payload = json.loads(signed[len("SIGNATURE."):])
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "raw_text", "device_id"})
        self.assertEqual(payload["raw_text"], "updated bio")
        self.assertEqual(payload["_uid"], "123456")
        self.assertEqual(payload["_uuid"], "device-uuid")
        self.assertEqual(payload["device_id"], "phone-uuid")
        self.assertTrue(signed.startswith("SIGNATURE."))
        self.assertEqual(header(calls[1], "ig-u-rur"), "RVA,EDIT")
        self.assertEqual(header(calls[1], "ig-u-ds-user-id"), "123456")
        self.assertEqual(header(calls[1], "X-MID"), "MID-EDIT")
        self.assertEqual(header(calls[1], "X-IG-WWW-Claim"),
                         "hmac.profile-claim")

    def test_bio_update_uses_full_name_for_literal_missing_first_name(self):
        profile = dict(PROFILE)
        profile["first_name"] = "missing"
        profile["full_name"] = "Ada Lovelace"

        def respond(method, url, kwargs):
            if "/accounts/current_user/" in url:
                return FakeResponse({"user": profile})
            return FakeResponse({"status": "ok", "user": {
                "biography": "updated bio"}})

        client = make_client(respond)
        result = client.set_biography("updated bio")

        self.assertEqual(result["status"], "ok")
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        self.assertIn("current_user/?edit=true", client.private.calls[0]["url"])
        signed = parse_qs(client.private.calls[1]["data"])["signed_body"][0]
        payload = json.loads(signed[len("SIGNATURE."):])
        self.assertEqual(payload["raw_text"], "updated bio")
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "device_id", "raw_text"})
        self.assertEqual(
            client._kraken_edit_profile_fields_cache["first_name"],
            "Ada Lovelace")
        self.assertEqual(client._kraken_edit_profile_name_source, "full_name")

    def test_edit_profile_omits_missing_first_name_and_empty_unchanged_fields(self):
        profile = dict(PROFILE)
        profile.pop("first_name")
        profile.update({"external_url": "", "phone_number": ""})
        client = make_client(
            lambda method, _url, _kwargs: FakeResponse({"user": profile})
            if method == "GET" else FakeResponse({"status": "ok"}))

        result = client.account_edit(biography="new bio")

        self.assertEqual(result, {"status": "ok"})
        signed = parse_qs(client.private.calls[-1]["data"])["signed_body"][0]
        payload = json.loads(signed.split(".", 1)[1])
        self.assertEqual(payload["raw_text"], "new bio")
        self.assertNotIn("biography", payload)
        self.assertNotIn("first_name", payload)
        self.assertNotIn("external_url", payload)
        self.assertNotIn("phone_number", payload)
        self.assertNotIn("", payload.values())

    def test_edit_profile_fields_use_short_cache_updated_after_success(self):
        profile = dict(PROFILE)
        get_count = 0

        def respond(method, _url, kwargs):
            nonlocal get_count
            if method == "GET":
                get_count += 1
                return FakeResponse({"user": dict(profile)})
            signed = parse_qs(kwargs.get("data") or "")["signed_body"][0]
            payload = json.loads(signed.split(".", 1)[1])
            if "raw_text" in payload:
                profile["biography"] = payload["raw_text"]
            profile.update({key: payload[key] for key in PROFILE if key in payload})
            return FakeResponse({"status": "ok", "user": {
                "biography": profile["biography"]}})

        client = make_client(respond)
        client.account_edit(biography="first cached edit")
        client.account_edit(first_name="Grace Hopper")

        self.assertEqual(get_count, 1)
        posts = [call for call in client.private.calls
                 if call["method"] == "POST"]
        second_payload = json.loads(
            parse_qs(posts[1]["data"])["signed_body"][0].split(".", 1)[1])
        self.assertEqual(second_payload["biography"], "first cached edit")
        self.assertEqual(second_payload["first_name"], "Grace Hopper")
        self.assertEqual(set(second_payload), {
            "_uid", "_uuid", "device_id", "username", "biography",
            "external_url", "email", "phone_number", "gender",
            "first_name"})

        # The cache is short-lived; expiration causes a fresh profile read.
        client._kraken_edit_profile_fields_cached_at = (
            tls.time.monotonic() - client.EDIT_PROFILE_CACHE_TTL_SECONDS - 1)
        client.account_edit(phone_number="+38161111222")
        self.assertEqual(get_count, 2)

    def test_fresh_current_user_preflight_snapshot_prevents_repeat_get(self):
        profile = dict(PROFILE)
        get_count = 0

        def respond(method, _url, _kwargs):
            nonlocal get_count
            if method == "GET":
                get_count += 1
                return FakeResponse({"status": "ok", "user": dict(profile)})
            return FakeResponse({"status": "ok"})

        client = make_client(respond)
        client._kraken_current_user_live = False
        client.get_current_user()  # Same fresh preflight used before rupload.
        result = client.account_edit(first_name="Grace Hopper")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual(get_count, 1)
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])

    def test_edit_profile_form_error_invalidates_cached_fields(self):
        def respond(method, _url, _kwargs):
            if method == "GET":
                return FakeResponse({"user": PROFILE})
            return FakeResponse({"status": "ok", "user": {
                "biography": "cached bio"}})

        client = make_client(respond)
        client.account_edit(biography="cached bio")
        self.assertIsInstance(client._kraken_edit_profile_fields_cache, dict)

        original_form = client._form
        client._form = Mock(side_effect=RuntimeError("edit failed"))
        with self.assertRaisesRegex(RuntimeError, "edit failed"):
            client.account_edit(external_url="https://new.example.test")
        self.assertIsNone(client._kraken_edit_profile_fields_cache)
        client._form = original_form

    def test_bio_only_edit_profile_payload_and_cookie_names_are_exact(self):
        profile = {
            "username": "ada_ios", "full_name": "Ada Lovelace",
            "biography": "old bio", "external_url": "",
            "email": "ada@example.test", "phone_number": "", "gender": 2,
        }

        def respond(method, _url, _kwargs):
            return FakeResponse({"status": "ok", "user": profile}) \
                if method == "GET" else FakeResponse({"status": "ok"})

        client = make_client(
            respond, cookies={"ds_user_id": "123456", "mid": "MID-EDIT",
                     "rur": "RVA,EDIT"})
        client.account["cookies"] = []
        client.account["cookies_json"] = "[]"
        token = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "123456:payload-session",
            "mid": "MID-EDIT", "rur": "RVA,EDIT",
        })
        client.account["ios_token"] = token
        client.state["authorization"] = token
        client.headers["Authorization"] = token
        client.private.headers["Authorization"] = token

        result = client.account_edit(biography="new bio")

        self.assertEqual(result, {"status": "ok"})
        post = client.private.calls[-1]
        signed = parse_qs(post["data"])["signed_body"][0]
        payload = json.loads(signed.split(".", 1)[1])
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "raw_text", "device_id",
        })
        self.assertEqual(payload["raw_text"], "new bio")
        for field in ("email", "username", "gender", "phone_number",
                      "first_name", "external_url"):
            self.assertNotIn(field, payload)
        self.assertEqual(set(post["cookies_at_request"]),
                         {"ds_user_id", "mid", "rur"})
        self.assertNotIn("sessionid", post["cookies_at_request"])
        self.assertNotIn("csrftoken", post["cookies_at_request"])
        self.assertEqual(header(post, "Cookie"), "")
        request_authorization = header(post, "Authorization")
        self.assertTrue(request_authorization.startswith("Bearer IGT:2:"))
        self.assertEqual(
            ios_session.decode_token(
                request_authorization.split("IGT:2:", 1)[1]),
            ios_session.decode_token(token.split("IGT:2:", 1)[1]))

    def test_set_biography_csrftoken_is_added_only_from_native_cookie_jar(self):
        for jar_cookies, expected_csrf in (
                ({"csrftoken": "jar-csrf-value"}, "jar-csrf-value"),
                ({}, "")):
            with self.subTest(jar_has_csrf=bool(expected_csrf)):
                def respond(method, _url, kwargs):
                    if method == "GET":
                        return FakeResponse({"user": PROFILE})
                    signed = parse_qs(kwargs["data"])["signed_body"][0]
                    payload = json.loads(signed.split(".", 1)[1])
                    return FakeResponse({"status": "ok", "user": {
                        "biography": payload["raw_text"]}})

                client = make_client(respond, cookies=jar_cookies)
                client.account["cookies"] = {
                    "csrftoken": "account-cookie-must-not-enter-body"}
                result = client.set_biography("new bio")
                self.assertEqual(result["status"], "ok")
                post = client.private.calls[-1]
                signed = parse_qs(post["data"])["signed_body"][0]
                payload = json.loads(signed.split(".", 1)[1])
                if expected_csrf:
                    self.assertEqual(payload["_csrftoken"], expected_csrf)
                else:
                    self.assertNotIn("_csrftoken", payload)
                self.assertEqual(payload["raw_text"], "new bio")
                self.assertNotIn("account-cookie-must-not-enter-body",
                                 json.dumps(payload))

    def test_explicit_profile_fields_are_sent_and_full_name_maps_to_first_name(self):
        profile = dict(PROFILE, full_name="Ada Lovelace")

        def respond(method, _url, kwargs):
            if method == "GET":
                return FakeResponse({"user": dict(profile)})
            signed = parse_qs(kwargs.get("data") or "")["signed_body"][0]
            payload = json.loads(signed.split(".", 1)[1])
            profile.update({key: payload[key] for key in (
                "first_name", "username", "biography", "email", "gender")
                            if key in payload})
            return FakeResponse({"status": "ok"})

        client = make_client(respond)
        result = client.account_edit(
            first_name="Grace Hopper", biography="new bio",
            username="grace_hopper", email="grace@example.test", gender="1")

        self.assertEqual(result, {"status": "ok"})
        first_payload = json.loads(parse_qs(
            client.private.calls[-1]["data"])["signed_body"][0].split(".", 1)[1])
        self.assertEqual({key: first_payload[key] for key in (
            "first_name", "biography", "username", "email", "gender")}, {
                "first_name": "Grace Hopper", "biography": "new bio",
                "username": "grace_hopper", "email": "grace@example.test",
                "gender": "1"})
        self.assertNotIn("full_name", first_payload)
        self.assertEqual(first_payload["external_url"],
                         PROFILE["external_url"])
        self.assertEqual(first_payload["phone_number"],
                         PROFILE["phone_number"])
        self.assertEqual(client._kraken_edit_profile_fields_cache["first_name"],
                         "Grace Hopper")
        self.assertEqual(client._kraken_edit_profile_fields_cache["username"],
                         "grace_hopper")
        self.assertEqual(client._kraken_edit_profile_fields_cache["email"],
                         "grace@example.test")
        self.assertEqual(client._kraken_edit_profile_fields_cache["gender"], "1")

        result = client.account_edit(full_name="Ada Grace Hopper")

        self.assertEqual(result, {"status": "ok"})
        second_payload = json.loads(parse_qs(
            client.private.calls[-1]["data"])["signed_body"][0].split(".", 1)[1])
        self.assertEqual(second_payload["first_name"], "Ada Grace Hopper")
        self.assertNotIn("full_name", second_payload)
        self.assertEqual(second_payload["biography"], "new bio")
        self.assertEqual(second_payload["username"], "grace_hopper")
        self.assertEqual(second_payload["email"], "grace@example.test")
        self.assertEqual(second_payload["phone_number"],
                         PROFILE["phone_number"])
        self.assertEqual(second_payload["external_url"],
                         PROFILE["external_url"])
        self.assertEqual(second_payload["gender"], "1")
        self.assertEqual(client._kraken_edit_profile_fields_cache["first_name"],
                         "Ada Grace Hopper")

    def test_successful_explicit_profile_fields_are_saved_in_store(self):
        previous_store = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-profile-store-") as td:
            store = Store(Path(td) / "state.db")
            try:
                account_id = store.add_account(
                    "profile-store", "profile_store_login")
                profile = dict(PROFILE, full_name="Ada Lovelace")

                def respond(method, _url, kwargs):
                    if method == "GET":
                        return FakeResponse({"user": dict(profile)})
                    signed = parse_qs(kwargs.get("data") or "")["signed_body"][0]
                    payload = json.loads(signed.split(".", 1)[1])
                    profile.update({key: payload[key] for key in (
                        "first_name", "username", "biography", "external_url",
                        "email", "phone_number", "gender") if key in payload})
                    return FakeResponse({"status": "ok"})

                client = make_client(
                    respond, account=store.account(account_id))
                client.account_edit(
                    first_name="Grace Hopper", biography="new bio",
                    username="grace_hopper", external_url="https://example.test/grace",
                    email="grace@example.test", phone_number="+38161111222",
                    gender="1")
                client.account_edit(full_name="Ada Grace Hopper")

                saved = json.loads(
                    store.account(account_id)["profile_fields_json"])
                self.assertEqual(saved, {
                    "first_name": "Ada Grace Hopper",
                    "full_name": "Ada Grace Hopper",
                    "biography": "new bio",
                    "username": "grace_hopper",
                    "external_url": "https://example.test/grace",
                    "email": "grace@example.test",
                    "phone_number": "+38161111222",
                    "gender": "1",
                })
                self.assertEqual(store.account(account_id)["username"],
                                 "grace_hopper")
            finally:
                store.close()
                Store._ACTIVE = previous_store

    def test_account_edit_without_requested_fields_does_not_make_requests(self):
        client = make_client()

        result = client.account_edit()

        self.assertEqual(result, {"status": "ok", "skipped": True})
        self.assertEqual(client.private.calls, [])

    def test_account_edit_adds_required_headers_from_session_state(self):
        def respond(method, url, kwargs):
            if "current_user/" in url:
                return FakeResponse({"user": PROFILE})
            return FakeResponse({"status": "ok"})

        client = make_client(respond)
        required = {"ig-u-rur", "ig-u-ds-user-id", "x-mid",
                    "x-ig-www-claim"}
        for container in (client.headers, client.private.headers):
            for key in tuple(container):
                if str(key).lower() in required:
                    container.pop(key)

        result = client.account_edit(biography="new bio")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        post = client.private.calls[-1]
        self.assertEqual(header(post, "ig-u-rur"), "RVA,EDIT")
        self.assertEqual(header(post, "ig-u-ds-user-id"), "123456")
        self.assertEqual(header(post, "x-mid"), "MID-EDIT")
        self.assertEqual(header(post, "x-ig-www-claim"),
                         "hmac.profile-claim")

    def test_account_edit_refuses_missing_required_headers_before_post(self):
        client = make_client(lambda *_: FakeResponse({"user": PROFILE}))
        client.state.pop("rur")
        client.state.pop("mid")
        for container in (client.headers, client.private.headers):
            for key in tuple(container):
                if str(key).lower() in {"ig-u-rur", "x-mid"}:
                    container.pop(key)

        with self.assertRaisesRegex(
                RuntimeError,
                "missing required session headers ig-u-rur, X-MID"):
            client.account_edit(biography="new bio")

        self.assertEqual([call["method"] for call in client.private.calls], ["GET"])

    def test_account_edit_does_not_require_unrequested_profile_fields(self):
        partial_profile = {key: value for key, value in PROFILE.items()
                           if key not in {"email", "gender"}}
        client = make_client(
            lambda method, _url, _kwargs: FakeResponse({"user": partial_profile})
            if method == "GET" else FakeResponse({"status": "ok"}))

        result = client.account_edit(biography="new bio")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        self.assertIn("current_user/?edit=true", client.private.calls[0]["url"])
        payload = json.loads(parse_qs(
            client.private.calls[-1]["data"])["signed_body"][0].split(".", 1)[1])
        self.assertEqual(set(payload), {
            "_uid", "_uuid", "device_id", "raw_text"})
        self.assertEqual(payload["raw_text"], "new bio")

    def test_account_edit_with_unchanged_profile_value_skips_post(self):
        client = make_client(lambda *_: FakeResponse({"user": PROFILE}))

        result = client.account_edit(external_url=PROFILE["external_url"])

        self.assertEqual(result, {"status": "ok", "skipped": True})
        self.assertEqual([call["method"] for call in client.private.calls], ["GET"])

    def test_api_engine_bio_update_uses_account_edit_profile(self):
        engine = ApiEngine.__new__(ApiEngine)
        engine._logged_in = True
        engine.cl = SimpleNamespace(account_edit=Mock(
            return_value={"status": "ok", "skipped": True}))
        engine.save = Mock()
        engine.step = Mock()
        self.assertTrue(engine.change_bio("new bio"))
        engine.cl.account_edit.assert_called_once_with(
            requested_fields=("biography",), biography="new bio")
        engine.save.assert_called_once_with()
        self.assertIn("совпадает", engine.step.call_args.args[0])

    def test_api_engine_name_update_rejects_edit_profile_failures(self):
        for status in ("fail", "error"):
            with self.subTest(status=status):
                engine = ApiEngine.__new__(ApiEngine)
                engine._logged_in = True
                engine.cl = SimpleNamespace(account_edit=Mock(return_value={
                    "status": status, "message": "profile edit rejected"}))
                engine.save = Mock()
                engine.step = Mock()

                with self.assertRaisesRegex(
                        RuntimeError, "Instagram rejected name update"):
                    engine.change_name("Ada Lovelace")

                engine.cl.account_edit.assert_called_once_with(
                    requested_fields=("first_name",),
                    first_name="Ada Lovelace")
                engine.save.assert_not_called()
                engine.step.assert_not_called()

    def test_api_engine_bio_link_rejection_does_not_verify_stale_biography(self):
        for status in ("fail", "error"):
            with self.subTest(status=status):
                client = SimpleNamespace(
                    account_edit=Mock(return_value={
                        "status": status, "message": "profile edit rejected"}),
                    get_current_user=Mock(return_value={"user": {
                        "biography": "https://example.test/already-present"}}))
                engine = ApiEngine.__new__(ApiEngine)
                engine._logged_in = True
                engine.cl = client
                engine._bio_with_link = Mock(return_value="new profile text")

                with self.assertRaisesRegex(
                        RuntimeError, "Instagram rejected bio link update"):
                    engine.set_bio_link("https://example.test/already-present")

                client.account_edit.assert_called_once_with(
                    requested_fields=("biography",),
                    biography="new profile text")
                client.get_current_user.assert_not_called()

    def test_unchanged_biography_skips_edit_profile_post(self):
        def respond(method, url, kwargs):
            return FakeResponse({"user": PROFILE})

        client = make_client(respond)
        with self.assertLogs("kraken.tls", level="INFO") as logs:
            result = client.set_biography("old bio")
        self.assertTrue(result.get("skipped"))
        self.assertEqual(len(client.private.calls), 1)
        self.assertEqual(client.private.calls[0]["method"], "GET")
        self.assertTrue(any("requested values unchanged" in line
                            for line in logs.output))


if __name__ == "__main__":
    unittest.main()
