"""Regression tests for IGT:2 avatar session preflight and wire ordering."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from threading import RLock
from urllib.parse import parse_qs
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import tls  # noqa: E402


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
        self.assertEqual(params["upload_id"], "AVATAR-UPLOAD-1")
        self.assertEqual(params["media_type"], "1")
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), fresh_claim)
        self.assertNotEqual(header(upload, "X-IG-WWW-Claim"), "0")
        self.assertEqual(header(upload, "ig-u-rur"), fresh_rur)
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
