"""Step 6 regression: full persisted iOS fingerprint stays coherent end-to-end."""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import device as device_state  # noqa: E402
from kraken import geo_locale, ios_session, ios_upload, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine, ios_user_agent  # noqa: E402


TOKEN_PAYLOAD = {"ds_user_id": "5522113344", "sessionid": "KODA-SESSION-1"}
TOKEN = "Bearer IGT:2:" + base64.b64encode(
    json.dumps(TOKEN_PAYLOAD, separators=(",", ":")).encode()).decode().rstrip("=")

REFERENCE = {
    "session": {
        "authorization": TOKEN,
        "ds_user_id": "5522113344",
        "mid": "KODA-MID-0001",
        "www_claim": "KODA-WWW-CLAIM-0001",
        "timezone_offset": "-14400",
    },
    "device": {
        "guid": "KODA-GUID-0001",
        "uuid": "KODA-UUID-0001",
        "family_device_id": "KODA-FAMILY-0001",
        "phone_id": "KODA-PHONE-0001",
        "device_id": "KODA-DEVICE-0001",
        "pigeon_session": "KODA-PIGEON-0001",
        "fb_anon_id": "KODA-FB-0001",
        "waterfall_id": "KODA-WATERFALL-0001",
        "reg_flow_id": "KODA-REGFLOW-0001",
        "aac_jid": "KODA-AAC-0001",
        "machine_id": "KODA-MACHINE-0001",
        "cloud_trust": "KODA-CLOUD-0001",
        "advertising_id": "KODA-ADVERTISING-0001",
        "manufacturer": "Apple",
        "platform": "ios",
    },
    "ua_profile": {
        "device_model": "iPhone11,6",
        "os_version": "16.4.1",
        "os_build": "20E252",
        "resolution": "1242x2688",
        "scale": "3.00",
        "locale": "en_US",
        "tz_name": "America/New_York",
        "ua_version": "456.0.0.36.62",
        "build_number": "1114925422",
    },
    "app": {
        "app_id": "124024574287414",
        "version": "456.0.0.36.62",
        "version_code": "1114925422",
        "bloks_versioning_id": "KODA-BLOKS",
    },
    "cookies": [],
}

FINGERPRINT = {
    "model": "iPhone11,6",
    "ios_version": "16.4.1",
    "os_build": "20E252",
    "resolution": "1242x2688",
    "scale": "3.00",
    "manufacturer": "Apple",
    "platform": "ios",
    "locale": "en_US",
    "tz_name": "America/New_York",
    "app_version": "456.0.0.36.62",
    "build_number": "1114925422",
    "version_code": "1114925422",
    "app_id": "124024574287414",
    "bloks_version": "KODA-BLOKS",
    "bloks_versioning_id": "KODA-BLOKS",
}

SESSION_IDS = {
    "guid": "KODA-GUID-0001",
    "uuid": "KODA-UUID-0001",
    "family_device_id": "KODA-FAMILY-0001",
    "phone_id": "KODA-PHONE-0001",
    "device_id": "KODA-DEVICE-0001",
    "pigeon_session": "KODA-PIGEON-0001",
    "fb_anon_id": "KODA-FB-0001",
    "waterfall_id": "KODA-WATERFALL-0001",
    "reg_flow_id": "KODA-REGFLOW-0001",
    "aac_jid": "KODA-AAC-0001",
    "machine_id": "KODA-MACHINE-0001",
    "cloud_trust": "KODA-CLOUD-0001",
}

ANDROID_HEADERS = (
    "X-IG-Android-ID", "X-IG-Bandwidth-Speed-KBPS",
    "X-IG-Bandwidth-TotalBytes-B", "X-IG-Bandwidth-TotalTime-MS",
    "X-IG-Nav-Chain", "X-Device-Id", "Sec-Fetch-Site",
    "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest",
    "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform",
)
IOS_NATIVE_HEADERS = {
    "X-IG-Capabilities": "3brTv10=",
    "X-IG-Connection-Type": "WIFI",
    "X-FB-HTTP-Engine": "Liger",
}
ANDROID_BODY_FIELDS = (
    "android_version", "android_release", "dpi", "resolution",
    "android_device_id", "machine_id_android",
)
EXPECTED_UA = (
    "Instagram 456.0.0.36.62 (iPhone11,6; iOS 16.4.1; en_US; en; "
    "scale=3.00; 1242x2688; 1114925422) AppleWebKit/420+"
)


def _base64_dump(reference: dict = REFERENCE) -> str:
    blob = base64.b64encode(json.dumps(reference, separators=(",", ":")).encode()).decode()
    return "koda_account:password::" + blob


def _account_from_dump(reference: dict = REFERENCE) -> dict:
    dump = ios_session.decode_dump(_base64_dump(reference))
    return {
        "id": 7,
        "name": "koda_account",
        "username": "koda_account",
        "platform": "ios",
        "ios_token": dump["token"],
        "ios_model": "iPhone11,6",
        "ios_version": "16.4.1",
        "ig_user_id": "5522113344",
        "ios_device_json": json.dumps(dump["device"]),
        "ios_ua_json": json.dumps(dump["ua_profile"]),
        "ios_app_json": json.dumps(dump["app"]),
        "ios_meta_json": json.dumps(ios_session.session_from_dump(dump)),
    }


def _write_device_file(path: Path, values: dict | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {**SESSION_IDS, **FINGERPRINT}
    if values:
        payload.update(values)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _has_header(headers, name: str) -> bool:
    return any(str(key).strip().lower() == name.lower()
               for key in (headers or {}))


class FakePrivateSession:
    def __init__(self, *args, **kwargs):
        self.headers = tls.CaseInsensitiveDict(kwargs.get("headers") or {})
        self.cookies = type("CookieJar", (), {"get_dict": lambda _self: {}})()
        self.proxies = {}
        self.verify = True
        self.last_request = None

    def request(self, method, url, **kwargs):
        self.last_request = (method, url, kwargs)
        return FakeResponse()


class FakeResponse:
    status_code = 200
    text = '{"status":"ok"}'
    headers = {}
    http_version = 3
    url = "https://i.instagram.com/api/v1/accounts/current_user/"

    @staticmethod
    def json():
        return {"status": "ok"}


class Step6IosFingerprintTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kraken_step6_")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def _client(self, session_file, account, *, strict_fingerprint=False):
        with patch.object(tls, "IosSession", FakePrivateSession):
            return tls.NativeIosClient(
                session_file, account, proxy="http://127.0.0.1:8000",
                strict_fingerprint=strict_fingerprint)

    def _assert_client_fingerprint(self, client, *, session_headers=True):
        self.assertEqual(client.user_agent, EXPECTED_UA)
        for key, expected in FINGERPRINT.items():
            self.assertEqual(client.state["device_settings"].get(key), expected, key)
        self.assertEqual(client.state["device_settings"].get("w_logical"), "414")
        self.assertEqual(client.state["device_settings"].get("h_logical"), "896")
        self.assertEqual(client.headers.get("X-IG-App-ID"), FINGERPRINT["app_id"])
        self.assertEqual(client.headers.get("X-Bloks-Version-Id"), "KODA-BLOKS")
        self.assertEqual(client.headers.get("Authorization"), TOKEN)
        if session_headers:
            self.assertEqual(client.headers.get("X-MID"), "KODA-MID-0001")
            self.assertEqual(client.headers.get("X-IG-WWW-Claim"),
                             "KODA-WWW-CLAIM-0001")
            self.assertEqual(client.headers.get("X-IG-Timezone-Offset"), "-14400")
        self.assertEqual(client.headers.get("X-IG-Device-ID"), SESSION_IDS["device_id"])
        self.assertEqual(client.headers.get("X-IG-Family-Device-ID"),
                         SESSION_IDS["family_device_id"])
        self.assertEqual(client.headers.get("X-Pigeon-Session-Id"),
                         SESSION_IDS["pigeon_session"])
        for key, expected in SESSION_IDS.items():
            self.assertEqual(client.uuids.get(key), expected, key)
            self.assertEqual(client.state["uuids"].get(key), expected, key)
        for headers in (client.headers, client.private.headers):
            for forbidden in ANDROID_HEADERS:
                self.assertFalse(_has_header(headers, forbidden), forbidden)

    def test_base64_db_columns_and_session_mode_use_one_fingerprint(self):
        dump = ios_session.decode_dump(_base64_dump())
        self.assertEqual(dump["token"], TOKEN)
        case_variant = ios_session.decode_dump(_base64_dump({
            key.upper(): value for key, value in REFERENCE.items()}))
        self.assertEqual(ios_session.device_from_dump(case_variant)["model"],
                         "iPhone11,6")
        self.assertEqual(ios_session.app_from_dump(case_variant)["app_id"],
                         FINGERPRINT["app_id"])
        self.assertEqual(ios_session.session_from_dump(case_variant)["mid"],
                         "KODA-MID-0001")

        device = ios_session.device_from_dump(dump)
        app = ios_session.app_from_dump(dump)
        ua = ios_session.ua_from_dump(dump)
        for key, expected in FINGERPRINT.items():
            self.assertEqual(device.get(key), expected, key)
        self.assertEqual(app.get("bloks_version"), "KODA-BLOKS")
        self.assertEqual(app.get("bloks_versioning_id"), "KODA-BLOKS")
        android_app_dump = json.loads(json.dumps(REFERENCE))
        android_app_dump["app"]["app_id"] = ios_session.APP_ID_ANDROID
        android_app_dump["device"]["app_id"] = ios_session.APP_ID_ANDROID
        self.assertNotIn("app_id", ios_session.app_from_dump(android_app_dump))
        self.assertNotIn("app_id", ios_session.device_from_dump(android_app_dump))
        android_uuid_dump = {
            "device": {"guid": "Android-GUID", "uuid": "android-UUID"},
            "uuids": {"device_id": "android-device"},
        }
        normalized_android_ids = ios_session.device_from_dump(android_uuid_dump)
        self.assertFalse(any(str(normalized_android_ids.get(key) or "")
                             .lower().startswith("android-")
                             for key in ("device_id", "guid", "uuid")))
        generated_ids, _ = device_state.ensure(
            json.dumps({"guid": "android-stale-id"}), ios=True)
        self.assertFalse(any(str(generated_ids.get(key) or "")
                             .lower().startswith("android-")
                             for key in ("device_id", "guid", "uuid")))
        user_id_payload = {
            "user_id": "5522113344", "device": "android-stale-device-id",
        }
        user_id_token = "Bearer IGT:2:" + base64.b64encode(
            json.dumps(user_id_payload, separators=(",", ":")).encode()
        ).decode().rstrip("=")
        token_ids = ios_session.uuids_from_token(user_id_token)
        self.assertEqual(token_ids.get("ds_user_id"), "5522113344")
        self.assertNotIn("device_id", token_ids)

        self.assertEqual(ua.get("scale"), "3.00")
        self.assertEqual(ua.get("build_number"), "1114925422")
        for key, expected in SESSION_IDS.items():
            self.assertEqual(device.get(key), expected, key)

        account = _account_from_dump()
        account_dump = ios_session.dump_from_account(account)
        self.assertEqual(ios_session.device_from_dump(account_dump)["app_version"],
                         "456.0.0.36.62")
        self.assertEqual(ios_session.state_headers_from_dump(account)["bloks_version"],
                         "KODA-BLOKS")

        session_dir = self.root / "sessions" / "koda_account"
        session_dir.mkdir(parents=True)
        # A stale local profile must not replace values from the account dump.
        _write_device_file(session_dir / "device.json", {
            "model": "iPhone15,4", "ios_version": "17.4.1",
            "android_release": "17.4.1", "app_version": "457.0.0.34.70",
            "version_code": "394815438", "app_id": "999999999999999",
            "bloks_version": "STALE-BLOKS", "device_id": "STALE-DEVICE",
        })
        (session_dir / "session.json").write_text(json.dumps({
            "user_id": "5522113344", "authorization": TOKEN,
            "app_id": "999999999999999", "bloks_version": "STALE-BLOKS",
            "user_agent": (
                "Instagram 456.0.0.36.62 (iPhone15,4; iOS 17.4.1; en_US; en; "
                "scale=3.00; 1179x2556; 1114925422) AppleWebKit/420+"),
            "uuids": {**SESSION_IDS, "device_id": "STALE-DEVICE"},
        }), encoding="utf-8")
        client = self._client(session_dir / "session.json", account,
                              strict_fingerprint=True)
        self._assert_client_fingerprint(client)

        # Explicit session mode must not splice missing screen/build values
        # from the fallback iPhone profile.
        partial = _account_from_dump()
        partial_ua = json.loads(partial["ios_ua_json"])
        for key in ("resolution", "scale", "build_number", "version_code"):
            partial_ua.pop(key, None)
        partial["ios_ua_json"] = json.dumps(partial_ua)
        partial_app = json.loads(partial["ios_app_json"])
        partial_app.pop("build_number", None)
        partial_app.pop("version_code", None)
        partial["ios_app_json"] = json.dumps(partial_app)
        with self.assertRaisesRegex(ValueError, "неполный fingerprint"):
            self._client(self.root / "partial" / "session.json", partial,
                         strict_fingerprint=True)

        # Session mode in ApiEngine must not apply IOS_DEVICES/VERIFIED_APP.
        engine = ApiEngine(account, self.root / "engine_sessions",
                           "http://127.0.0.1:8000",
                           {"ios_version": "session", "ig_version": "session"})
        engine_device = engine._device()
        for key, expected in FINGERPRINT.items():
            self.assertEqual(engine_device.get(key), expected, key)
        self.assertEqual(ios_user_agent(engine_device), EXPECTED_UA)
        self.assertNotEqual(engine_device.get("model"), "iPhone17,2")
        self.assertNotEqual(engine_device.get("app_version"), "457.0.0.34.70")

        # Outbound request headers drop caller-supplied Android/legacy headers.
        captured = {}
        client._sync = lambda _response: None

        def fake_request(method, url, **kwargs):
            captured.update(kwargs)
            return FakeResponse()

        client.private.request = fake_request
        request_headers = {name: "android-value" for name in ANDROID_HEADERS}
        request_headers.update(IOS_NATIVE_HEADERS)
        client.request("GET", "/api/v1/accounts/current_user/",
                       headers=request_headers)
        for forbidden in ANDROID_HEADERS:
            self.assertFalse(_has_header(captured.get("headers"), forbidden), forbidden)
        for name, expected in IOS_NATIVE_HEADERS.items():
            self.assertEqual(captured["headers"].get(name), expected, name)

        # Native form generation also strips Android-only body fields recursively.
        form_capture = {}

        def capture_form(_method, _path, **kwargs):
            form_capture.update(kwargs)
            return FakeResponse()

        client.request = capture_form
        client._form("/api/v1/test/", {
            "caption": "ok",
            "_uuid": client.uuids["device_id"],
            "device_id": client.uuids["phone_id"],
            "device": {
                "ANDROID_VERSION": "16", "Android_Release": "16.4.1",
                "DPI": "460dpi", "Resolution": "1242x2688",
                "android_device_id": "android-id",
                "Machine_ID_Android": "android-machine",
            },
        })
        signed = parse_qs(form_capture["data"])["signed_body"][0]
        payload = json.loads(signed.split(".", 1)[1])
        payload_text = json.dumps(payload).lower()
        for forbidden in ANDROID_BODY_FIELDS:
            self.assertNotIn(f'"{forbidden}"', payload_text)
        self.assertEqual(payload["_uuid"], SESSION_IDS["device_id"])
        self.assertEqual(payload["device_id"], SESSION_IDS["phone_id"])

    def test_upload_mask_clears_android_ids_from_legacy_client_state(self):
        private = SimpleNamespace(headers={
            "X-IG-Device-ID": "android-private-id",
            "X-IG-Android-ID": "android-private-id",
        })
        client = SimpleNamespace(
            uuids={"device_id": "android-dict-id", "guid": "Android-guid",
                    "uuid": "android-uuid", "phone_id": "PHONE-ID"},
            state={"uuids": {"device_id": "android-state-id"}},
            android_device_id="android-attribute-id",
            uuid="android-attribute-uuid",
            headers={"X-IG-Android-ID": "android-header-id",
                     "X-IG-Device-ID": "android-header-device-id"},
            private=private,
        )
        ios_upload._apply_uuids(client, {})
        self.assertEqual(client.uuids, {"phone_id": "PHONE-ID"})
        self.assertEqual(client.state["uuids"], client.uuids)
        self.assertEqual(client.android_device_id, "")
        self.assertEqual(client.uuid, "")
        self.assertNotIn("X-IG-Android-ID", client.headers)
        self.assertNotIn("X-IG-Device-ID", client.headers)
        self.assertNotIn("X-IG-Android-ID", private.headers)
        self.assertNotIn("X-IG-Device-ID", private.headers)

    def test_tls_app_id_hydration_filters_android_and_web_values(self):
        candidates = (
            ("1234567890123", "1234567890123"),
            (ios_session.APP_ID_ANDROID, tls.NativeIosClient.APP_ID),
            (ios_session.APP_ID_WEB, tls.NativeIosClient.APP_ID),
            ("not-a-numeric-app-id", tls.NativeIosClient.APP_ID),
        )
        for index, (candidate, expected) in enumerate(candidates):
            with self.subTest(app_id=candidate):
                account = _account_from_dump()
                app = json.loads(account["ios_app_json"])
                app["app_id"] = candidate
                account["ios_app_json"] = json.dumps(app)
                device = json.loads(account["ios_device_json"])
                device["app_id"] = candidate
                account["ios_device_json"] = json.dumps(device)

                session_dir = self.root / f"app_id_{index}"
                session_dir.mkdir()
                session_file = session_dir / "session.json"
                session_file.write_text(json.dumps({
                    "user_id": "5522113344", "authorization": TOKEN,
                    "app_id": candidate,
                }), encoding="utf-8")
                client = self._client(session_file, account)
                self.assertEqual(client.headers.get("X-IG-App-ID"), expected)
                hydrated = ios_session.state_headers_from_dump(account)
                if ios_session.is_ios_app_id(candidate):
                    self.assertEqual(hydrated.get("app_id"), candidate)
                else:
                    self.assertNotIn("app_id", hydrated)

        # The header hydration boundary validates again, even if an upstream
        # state provider unexpectedly supplies a forbidden Android app ID.
        account = _account_from_dump()
        app = json.loads(account["ios_app_json"])
        app["app_id"] = "1234567890123"
        account["ios_app_json"] = json.dumps(app)
        session_file = self.root / "app_id_direct" / "session.json"
        with patch.object(ios_session, "state_headers_from_dump",
                          return_value={"app_id": ios_session.APP_ID_ANDROID}):
            client = self._client(session_file, account)
        self.assertEqual(client.headers.get("X-IG-App-ID"), "1234567890123")

    def test_session_device_without_session_ignores_local_fallback(self):
        account = {
            "id": 103, "name": "plain", "username": "plain",
            "platform": "ios", "ios_token": "", "cookies": "",
        }
        engine = ApiEngine(
            account, self.root / "plain_sessions", "http://127.0.0.1:8000",
            {"device_platform": "ios", "ios_version": "auto",
             "ig_version": "auto", "tls_mode": "ios"})
        _write_device_file(engine.device_file, {
            "model": "iPhone11,6", "ios_version": "16.4.1",
            "app_version": "456.0.0.36.62", "build_number": "1114925422",
        })
        self.assertEqual(engine.session_device(), {})

    def test_upload_mask_uses_valid_dump_app_id_and_timezone(self):
        account = _account_from_dump()
        client = self._client(self.root / "upload_mask" / "session.json",
                              account, strict_fingerprint=True)
        mask = ios_upload.prepare_ios_client(
            client, TOKEN, account=account,
            app_id=ios_session.APP_ID_ANDROID)
        self.assertEqual(mask["app_id"], FINGERPRINT["app_id"])
        self.assertEqual(client.headers.get("X-IG-App-ID"), FINGERPRINT["app_id"])
        self.assertEqual(client.headers.get("X-IG-Timezone-Offset"), "-14400")
        token_payload = {
            **TOKEN_PAYLOAD, "device_id": "TOKEN-DEVICE",
            "guid": "TOKEN-GUID", "phone_id": "TOKEN-PHONE",
            "uuid": "TOKEN-UUID",
        }
        conflicting_token = "Bearer IGT:2:" + base64.b64encode(
            json.dumps(token_payload, separators=(",", ":")).encode()
        ).decode().rstrip("=")
        restored = {"_uuid": "stale", "device_id": "stale"}
        ios_upload._restore_uuids(restored, conflicting_token, client)
        self.assertEqual(restored["_uuid"], SESSION_IDS["device_id"])
        self.assertEqual(restored["device_id"], SESSION_IDS["phone_id"])

    def test_numeric_zero_timezone_survives_database_and_strict_hydration(self):
        reference = json.loads(json.dumps(REFERENCE))
        reference["session"]["timezone_offset"] = 0
        reference["ua_profile"].pop("tz_name", None)
        account = _account_from_dump(reference)
        self.assertEqual(
            json.loads(account["ios_meta_json"])["timezone_offset"], "0")

        client = self._client(self.root / "zero_timezone" / "session.json",
                              account, strict_fingerprint=True)
        self.assertEqual(client.state["timezone_offset"], "0")
        self.assertEqual(client.headers.get("X-IG-Timezone-Offset"), "0")
        ios_upload.prepare_ios_client(client, TOKEN, account=account)
        self.assertEqual(client.headers.get("X-IG-Timezone-Offset"), "0")

    def test_device_json_alone_hydrates_full_fingerprint(self):
        session_dir = self.root / "device_json_only"
        session_dir.mkdir()
        _write_device_file(session_dir / "device.json", {
            "model": "iPhone11,6", "ios_version": "16.4.1",
            "os_build": "20E252", "resolution": "1242x2688", "scale": "3.00",
            "manufacturer": "Apple", "platform": "ios", "locale": "en_US",
            "tz_name": "America/New_York", "app_version": "456.0.0.36.62",
            "build_number": "1114925422", "app_id": "124024574287414",
            "bloks_versioning_id": "KODA-BLOKS",
        })
        account = {"platform": "ios", "ios_token": TOKEN,
                   "ig_user_id": "5522113344"}
        client = self._client(session_dir / "session.json", account)
        self._assert_client_fingerprint(client, session_headers=False)

    def test_ios_user_agent_preserves_physical_iphone_pixels(self):
        ua = ios_user_agent({
            "model": "iPhone11,8", "ios_version": "16.4.1",
            "app_version": "456.0.0.36.62", "locale": "en_US",
            "scale": "2.00", "resolution": "828x1792",
            "build_number": "1114925422",
        })
        self.assertIn("scale=2.00; 828x1792;", ua)
        self.assertNotIn("414x896", ua)

    def test_resolution_and_stored_ua_keep_pixels_while_viewport_uses_points(self):
        profile = {
            "device_model": "iPhone11,8", "os_version": "16.4.1",
            "resolution": "828x1792", "scale": "2.00",
            "locale": "en_US", "ua_version": "456.0.0.36.62",
            "build_number": "1114925422",
        }
        normalized = ios_session.normalize_device_profile(profile)
        self.assertEqual(normalized["resolution"], "828x1792")
        self.assertEqual(normalized["w_logical"], "414")
        self.assertEqual(normalized["h_logical"], "896")

        parsed = ios_session.ua_from_dump({"ua_profile": profile})
        self.assertEqual(parsed["resolution"], "828x1792")
        self.assertIn("scale=2.00; 828x1792;", parsed["ua"])
        self.assertEqual(parsed["w_logical"], "414")
        self.assertEqual(parsed["h_logical"], "896")

        stored = ios_upload.ua_from_stored({
            "ios_ua_json": json.dumps(profile),
        }, strict=True)
        self.assertIn("scale=2.00; 828x1792;", stored)

        raw_full_ua = (
            "Instagram 456.0.0.36.62 (iPhone11,8; iOS 16.4.1; en_US; en; "
            "scale=2.00; 828x1792; 1114925422) AppleWebKit/420+")
        kept_full = ios_session.ua_from_dump({
            "ua_profile": {**profile, "ua": raw_full_ua},
        })["ua"]
        self.assertIn("scale=2.00; 828x1792;", kept_full)
        self.assertEqual(ios_session.normalize_ios_user_agent_resolution(raw_full_ua),
                         raw_full_ua)
        self.assertIn("scale=2.00; 828x1792;", ios_upload.ua_from_stored({
            "ios_ua_json": json.dumps({"ua": raw_full_ua}),
        }))

    def test_ios_ua_language_tracks_saved_locale_and_ios_ver_alias(self):
        dump = {
            "device": {"model": "iPhone11,8", "ios_ver": "17.4.1",
                       "resolution": "1179x2556", "scale": "3.00"},
            "ua_profile": {"locale": "sr_RS"},
            "app": {"app_version": "456.0.0.36.62",
                    "build_number": "1114925422"},
        }
        profile = ios_session.ua_from_dump(dump)
        self.assertEqual(profile["ios_version"], "17.4.1")
        self.assertIn("iOS 17.4.1; sr_RS; sr;", profile["user_agent"])
        self.assertIn("sr_RS; sr;", geo_locale.apply_to_user_agent(
            "Instagram 456.0.0.36.62 (iPhone11,8; iOS 17.4.1; en_US; en; "
            "scale=3.00; 1179x2556; 1114925422) AppleWebKit/420+", "sr_RS"))


if __name__ == "__main__":
    unittest.main()
