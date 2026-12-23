"""Offline end-to-end smoke checks for the iOS overhaul.

Run with `.venv/bin/python tests/test_ios_overhaul_smoke.py`.
No Instagram request is made: imports call the route functions directly,
NativeIosClient's request method is replaced with a local recorder, and the
queue uses a temporary SQLite database.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_TMP_ROOT = Path(tempfile.mkdtemp(prefix="kr_ios_overhaul_smoke_"))
os.environ["KRAKEN_HOME"] = str(ROOT)
os.environ["KRAKEN_DATA"] = str(_TMP_ROOT / "api-data")

# `api` normally copies legacy data from the program directory at import.
# This is an isolated smoke test; suppress only that migration so no local
# account database/files are touched. The API still mounts the real `web/`.
from kraken import paths  # noqa: E402

paths.migrate_legacy_data = lambda: []  # noqa: E731

from kraken import api, ios_session, tls  # noqa: E402
from kraken.store import Store  # noqa: E402


class FakeResponse:
    status_code = 200
    reason = "OK"
    text = '{"status":"ok"}'
    headers: dict[str, str] = {}
    content = b"{}"
    encoding = "utf-8"
    http_version = 3
    url = "https://i.instagram.com/api/v1/accounts/set_biography/"

    def json(self):
        return {"status": "ok"}


class BadResponse(FakeResponse):
    status_code = 400
    reason = "Bad Request"
    text = "BODY400-" + ("x" * 700)
    content = text.encode("utf-8")
    headers = {"content-type": "text/plain"}
    url = "https://i.instagram.com/api/v1/smoke/bad_request/"
    http_version = 2


class Recorder:
    def __init__(self, response=None):
        self.calls: list[dict] = []
        self.response = response or FakeResponse()

    def __call__(self, method, url, **kwargs):
        self.calls.append({"method": method, "url": url, "kwargs": kwargs})
        return self.response


def _token(ds_user_id: str, session_marker: str = "smoke-session") -> str:
    body = {"ds_user_id": ds_user_id,
            "sessionid": f"{ds_user_id}%3A{session_marker}"}
    encoded = base64.b64encode(json.dumps(body).encode()).decode().rstrip("=")
    return "Bearer IGT:2:" + encoded


class StateResponse(FakeResponse):
    _body = (b'{"status":"ok","user":{"pk":"5522113344",'
             b'"username":"smoke"}}')
    text = _body.decode("utf-8")
    content = _body

    def json(self):
        return {"status": "ok",
                "user": {"pk": "5522113344", "username": "smoke"}}

    headers = {
        "Content-Type": "application/json",
        "x-ig-set-authorization": _token("5522113344", "fresh-response"),
        "ig-set-www-claim": "hmac.FRESH-RESPONSE",
        "x-ig-set-x-mid": "MID-FRESH-RESPONSE",
        "x-ig-set-ig-u-ds-user-id": "5522113344",
        "x-ig-set-ig-u-rur": "RVA,RESPONSE",
        "ig-set-ig-u-shbid": "SHBID-RESPONSE",
        "x-ig-set-ig-u-shbts": "SHBTS-RESPONSE",
        "x-ig-set-ig-u-ig-direct-region-hint": "DEU-RESPONSE",
    }
    url = "https://i.instagram.com/api/v1/smoke/state/"


def _dump(ds_user_id: str = "5522113344") -> dict:
    token = _token(ds_user_id)
    return {
        "session": {
            "authorization": token,
            "ig-u-ds-user-id": ds_user_id,
            "ig-u-rur": "RVA,1",
            "ig-u-shbid": "123456789",
            "ig-u-shbts": "1700000000",
            "ig-u-ig-direct-region-hint": "DEU",
            "x_mid": "MID-SMOKE-1",
            "ig_www_claim": "hmac.SMOKE-CLAIM",
            "csrftoken": "CSRF-SMOKE",
            "timezone_offset": "3600",
            "accept_language": "en-US;q=1, en;q=0.9",
        },
        "device": {
            "guid": "GUID-SMOKE-1",
            "device_id": "DEVICE-SMOKE-1",
            "family_device_id": "FAMILY-SMOKE-1",
            "phone_id": "PHONE-SMOKE-1",
            "pigeon_session_id": "PIGEON-SMOKE-1",
            "advertising_id": "AD-SMOKE-1",
            "machine_id": "MACHINE-SMOKE-1",
            "cloud_trust": "CLOUD-SMOKE-1",
            "custom_device_field": "preserve-device-extension",
        },
        "ua_profile": {
            "device_model": "iPhone12,1",
            "os_version": "16.4.1",
            "os_build": "20E252",
            "resolution": "828x1792",
            "scale": "2.00",
            "locale": "en_US",
            "tz_name": "Europe/Belgrade",
            "timezone_offset": "3600",
            "accept_language": "en-US;q=1, en;q=0.9",
            "ua_version": "456.0.0.36.62",
            "custom_ua_field": "preserve-ua-extension",
        },
        "app": {
            "app_id": "124024574287414",
            "version_code": "456000036",
            "build_number": "1114925422",
            "bloks_version": "BLOKS-SMOKE-1",
            "custom_app_field": "preserve-app-extension",
        },
        "unrecognized_koda_block": {"custom": "preserve-whole-block"},
        "cookies": [
            {"name": "mid", "value": "COOKIE-MID-SMOKE"},
            {"name": "ig_did", "value": "IGDID-SMOKE"},
            {"name": "sessionid", "value": "WEB-SESSION-MUST-NOT-SEND"},
            {"name": "csrftoken", "value": "WEB-CSRF-MUST-NOT-SEND"},
        ],
    }


def _encoded_dump(dump: dict) -> str:
    return base64.b64encode(json.dumps(
        dump, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")).decode("ascii").rstrip("=")


def _load(raw: str) -> dict:
    data = json.loads(raw or "{}")
    assert isinstance(data, dict)
    return data


def _header(headers: dict, name: str) -> str:
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _check_import_routes() -> dict:
    # Automatic detection keeps ordinary credentials on the legacy path;
    # API imports with the default/explicit iOS selector remain iOS-strict.
    from kraken import parser as accparser
    plain = accparser.normalize("plain_smoke:password")
    assert accparser.platform_for(plain, "") == "android"
    assert accparser.platform_for(plain, "ios") == "ios"
    dump = _dump()
    encoded = _encoded_dump(dump)
    line = f"smoke_bulk::{encoded}"

    # Bulk import accepts KODA Base64 without a password/sessionid field.
    first = api.bulk_accounts(api.BulkAccounts(text=line, platform="ios"))
    assert first["added"] == 1 and first["refreshed"] == 0, first
    bulk = api.store.account_in_list(0, "smoke_bulk")
    assert bulk, "bulk import did not save account"
    assert bulk["status"] == "new" and bulk["enabled"] == 1, bulk
    device = _load(bulk["ios_device_json"])
    ua = _load(bulk["ios_ua_json"])
    app_data = _load(bulk["ios_app_json"])
    meta = _load(bulk["ios_meta_json"])
    assert all((device, ua, app_data, meta)), "one of the iOS JSON blocks is empty"
    assert device["pigeon_session_id"] == "PIGEON-SMOKE-1", device
    assert device["pigeon_session"] == "PIGEON-SMOKE-1", device
    assert device["custom_device_field"] == "preserve-device-extension", device
    assert ua["custom_ua_field"] == "preserve-ua-extension", ua
    assert app_data["custom_app_field"] == "preserve-app-extension", app_data
    assert meta["ig-u-rur"] == "RVA,1" and meta["rur"] == "RVA,1", meta
    assert meta["ig-u-shbid"] == "123456789" and meta["shbid"] == "123456789", meta
    assert meta["ig-u-shbts"] == "1700000000" and meta["shbts"] == "1700000000", meta
    assert meta["ig-u-ig-direct-region-hint"] == "DEU", meta
    assert meta["direct_region_hint"] == "DEU", meta
    assert meta["mid"] == "MID-SMOKE-1" and meta["www_claim"] == "hmac.SMOKE-CLAIM", meta
    assert meta["authorization"].startswith("Bearer IGT:2:"), meta
    uuids = _load(bulk["uuids"])
    assert uuids["device_id"] == "DEVICE-SMOKE-1", uuids
    assert uuids["family_device_id"] == "FAMILY-SMOKE-1", uuids
    assert uuids["phone_id"] == "PHONE-SMOKE-1", uuids
    assert uuids["pigeon_session"] == "PIGEON-SMOKE-1", uuids
    restored = ios_session.dump_from_account(bulk)
    assert restored["unrecognized_koda_block"] == {"custom": "preserve-whole-block"}, restored
    public = api._public_account(bulk)
    assert not any(key in public for key in (
        "ios_token", "ios_meta_json", "ios_device_json", "ios_ua_json",
        "ios_app_json", "uuids")), public
    assert public["ios_uuid_count"] >= 4 and public["ios_ua_version"], public

    # Regression: username:password::Base64 with nested KODA blocks, an
    # IGT token, URL-escaped sessionid/cookies, and metadata fields.
    nested_uid = "5522113346"
    nested_token = "Bearer IGT:2:" + base64.b64encode(json.dumps(
        {"ds_user_id": nested_uid}, separators=(",", ":")
    ).encode()).decode().rstrip("=")
    nested_dump = {
        "session": {
            "authorization": nested_token,
            "ig-u-ds-user-id": nested_uid,
            "locale": "pt_BR",
            "country": "BR",
            "email": "nested@example.test",
            "totp_secret": "JBSWY3DPEHPK3PXP",
        },
        "device": {
            "model": "iPhone11,8",
            "ios_ver": "16.4.1",
            "phone_id": "NESTED-PHONE-1",
            "device_id": "NESTED-DEVICE-1",
        },
        "ua_profile": {
            "locale": "pt_BR",
            "ua_version": "456.0.0.36.62",
            "build_number": "1114925422",
            "scale": "3.00",
            "resolution": "1170x2532",
        },
        "app": {"app_id": "124024574287414"},
        "cookies": [
            {"Name": "sessionid", "Value": f"{nested_uid}%3Anested%3A1"},
            {"name": "csrftoken", "value": "CSRF%2FNESTED"},
            {"name": "mid", "value": "MID%2520NESTED"},
            {"name": "ig_did", "value": "WEB-COOKIE-MUST-NOT-SEND"},
        ],
        "unrecognized_koda_block": {"custom": "nested-block-preserved"},
    }
    nested_encoded = _encoded_dump(nested_dump)
    nested_line = f"nested_smoke:nested_password::{nested_encoded}"
    nested_parsed = accparser.normalize(nested_line)
    assert nested_parsed["username"] == "nested_smoke", nested_parsed
    assert nested_parsed["password"] == "nested_password", nested_parsed
    assert nested_parsed["email"] == "nested@example.test", nested_parsed
    assert nested_parsed["totp_seed"] == "JBSWY3DPEHPK3PXP", nested_parsed
    assert nested_parsed["sessionid"] == f"{nested_uid}:nested:1", nested_parsed
    assert ios_session.status_for_ios(nested_line) == (True, "")
    nested_dump_decoded = ios_session.decode_dump(nested_line)
    assert nested_dump_decoded["token"].startswith("Bearer IGT:2:"), nested_dump_decoded
    assert ios_session.decode_token(nested_dump_decoded["token"])["sessionid"] == \
        f"{nested_uid}:nested:1", nested_dump_decoded
    nested_import = api.bulk_accounts(api.BulkAccounts(
        text=nested_line, platform="ios"))
    assert nested_import["added"] == 1 and not nested_import["errors"], nested_import
    nested_row = api.store.account_in_list(0, "nested_smoke")
    assert nested_row and nested_row["status"] == "new", nested_row
    assert nested_row["ios_token"].startswith("Bearer IGT:2:"), nested_row
    assert nested_row["totp_secret"] == "JBSWY3DPEHPK3PXP", nested_row
    nested_meta = _load(nested_row["ios_meta_json"])
    assert nested_meta["email"] == "nested@example.test", nested_meta
    assert nested_meta["totp_seed"] == "JBSWY3DPEHPK3PXP", nested_meta
    assert nested_meta["locale"] == "pt_BR" and nested_meta["country"] == "BR", nested_meta
    assert nested_meta["tz_name"] == "America/Sao_Paulo", nested_meta
    nested_device = _load(nested_row["ios_device_json"])
    nested_ua = _load(nested_row["ios_ua_json"])
    assert nested_device["ios_version"] == "16.4.1", nested_device
    assert "; pt_BR; pt;" in nested_ua["user_agent"], nested_ua
    nested_restored = ios_session.dump_from_account(nested_row)
    native_cookie_jar = ios_session.native_cookies(nested_restored, nested_row)
    assert native_cookie_jar["csrftoken"] == "CSRF/NESTED", native_cookie_jar
    assert native_cookie_jar["mid"] == "MID%20NESTED", native_cookie_jar
    assert "sessionid" not in native_cookie_jar and "ig_did" not in native_cookie_jar, \
        native_cookie_jar
    assert nested_restored["unrecognized_koda_block"] == {
        "custom": "nested-block-preserved"}, nested_restored

    # Optional seller columns before the Base64 remain importable too; explicit
    # line credentials override values inside the dump.
    prefix_line = (
        "nested_prefix:nested_password:2FA=KRSXG5DSNFXGOIDB:"
        "email=prefix@example.test::" + nested_encoded)
    prefix_parsed = accparser.normalize(prefix_line)
    assert prefix_parsed["totp_seed"] == "KRSXG5DSNFXGOIDB", prefix_parsed
    assert prefix_parsed["email"] == "prefix@example.test", prefix_parsed
    prefix_import = api.bulk_accounts(api.BulkAccounts(
        text=prefix_line, platform="ios"))
    assert prefix_import["added"] == 1 and not prefix_import["errors"], prefix_import
    prefix_row = api.store.account_in_list(0, "nested_prefix")
    assert prefix_row["totp_secret"] == "KRSXG5DSNFXGOIDB", prefix_row
    assert _load(prefix_row["ios_meta_json"])["email"] == "prefix@example.test", prefix_row

    # Re-import over login_required must refresh rather than retain a stale
    # status/cooldown or create a duplicate row.
    api.store.update_account(
        bulk["id"], status="login_required", status_detail="expired",
        enabled=0, cooldown_until=time.time() + 9000)
    refreshed = api.bulk_accounts(api.BulkAccounts(text=line, platform="ios"))
    current = api.store.account(bulk["id"])
    assert refreshed["added"] == 0 and refreshed["refreshed"] == 1, refreshed
    assert current["status"] == "new" and current["status_detail"] == "", current
    assert current["enabled"] == 1 and current["cooldown_until"] == 0, current

    # Account-list bulk goes through the same importer and persists all dump
    # blocks. It uses a separate list, so the unique key is intentionally new.
    list_id = api.store.add_account_list("iOS smoke list")
    list_line = f"smoke_list::{encoded}"
    list_result = api.account_list_bulk(
        list_id, {"text": list_line, "platform": "ios"})
    assert list_result["added"] == 1 and list_result["refreshed"] == 0, list_result
    listed = api.store.account_in_list(list_id, "smoke_list")
    assert listed and all(_load(listed[k]) for k in (
        "ios_device_json", "ios_ua_json", "ios_app_json", "ios_meta_json")), listed

    # Single-account POST also accepts the full KODA dump in the password
    # field (the UI's legacy form), without requiring an actual password.
    single = api.add_account(api.AccountIn(
        username="smoke_single", password=encoded, platform="ios"))
    single_row = api.store.account(single["id"])
    assert single["ios_session"] and single["status"] == "new", single
    assert all(_load(single_row[k]) for k in (
        "ios_device_json", "ios_ua_json", "ios_app_json", "ios_meta_json")), single_row
    api.store.update_account(single["id"], enabled=0)
    disabled = api.add_account(api.AccountIn(
        username="smoke_single", password=encoded, platform="ios", enabled=0))
    assert not disabled["created"] and api.store.account(
        single["id"])["enabled"] == 0, disabled
    reenabled = api.add_account(api.AccountIn(
        username="smoke_single", password=encoded, platform="ios", enabled=1))
    assert not reenabled["created"] and api.store.account(
        single["id"])["enabled"] == 1, reenabled

    # Checker live import uses the same UPSERT helper; the original line's
    # proxy credentials and rotate URL are recovered without network access.
    checker_dump = _dump("5522113345")
    checker_encoded = _encoded_dump(checker_dump)
    checker_line = (f"smoke_checker::{checker_encoded}|"
                    "socks5://user:pass@127.0.0.1:19081 "
                    "@https://rotate.example/change")
    checker_session = dict(checker_dump["session"])
    checker_row = SimpleNamespace(
        status="live", raw=checker_line, login="smoke_checker",
        username="smoke_checker", password="", cookies="", totp="",
        sessionid="", ds_user_id="5522113345", ios_token=_token("5522113345"),
        ios_meta_json=json.dumps(checker_session),
        ios_device_json=json.dumps(checker_dump["device"]),
        ios_ua_json=json.dumps(checker_dump["ua_profile"]),
        ios_app_json=json.dumps(checker_dump["app"]),
        uuids=json.dumps(checker_dump["device"]), proxy="127.0.0.1:19081",
        followers=120, following=80, media_count=5,
        reels_views=0, reels_likes=0)
    old_job = api._checker_state.get("job")
    api._checker_state["job"] = SimpleNamespace(rows=[checker_row])
    try:
        checker_result = api.checker_import_live({"list_id": 0})
    finally:
        api._checker_state["job"] = old_job
    assert checker_result["added"] == 1, checker_result
    checker_acc = api.store.account_in_list(0, "smoke_checker")
    assert checker_acc and checker_acc["platform"] == "ios", checker_acc
    proxy = api.store.proxy(int(checker_acc["proxy_id"]))
    assert proxy["dsn"] == "socks5://user:pass@127.0.0.1:19081", proxy
    assert proxy["rotate_url"] == "https://rotate.example/change", proxy

    # Preset filtering is case-insensitive just like Store.account_plans().
    real_store = api.store
    api.store = SimpleNamespace(
        latest_account_stats=lambda: [{"account_id": 1,
                                       "username": "mixedCaseLogin"}],
        _all=lambda sql, params: [{"account_login": "MIXEDCASELOGIN"}])
    try:
        filtered = api.stats_filtered(preset_id=71)
        assert len(filtered["rows"]) == 1, filtered
    finally:
        api.store = real_store

    return bulk


def _check_native_client(account: dict) -> None:
    session_file = _TMP_ROOT / "session" / "ios.json"
    session_file.parent.mkdir(parents=True, exist_ok=True)
    session_file.write_text(json.dumps({
        "user_id": "5522113344",
        "authorization": _token("5522113344"),
        "x-mid": "MID-FRESH-FILE",
        "x-ig-www-claim": "hmac.FRESH-FILE",
        "ig-u-rur": "RVA,FILE",
        "accept_language": "en-US;q=1, en;q=0.9",
    }), encoding="utf-8")
    client = tls.NativeIosClient(
        session_file, account=account,
        proxy="socks5://user:pass@127.0.0.1:1080")
    # This smoke test focuses on POST serialization after a successful login.
    client._kraken_current_user_live = True
    client._kraken_current_user_checked_at = tls.time.time()
    try:
        headers = dict(client.headers)
        user_agent = _header(headers, "User-Agent")
        assert user_agent.startswith("Instagram "), headers
        assert "iPhone12,1" in user_agent, user_agent
        assert user_agent.split(" ", 2)[1] == "456.0.0.36.62", user_agent
        assert _header(headers, "X-Bloks-Version-Id") == "BLOKS-SMOKE-1", headers
        assert _header(headers, "Accept-Language") == "en-US;q=1, en;q=0.9", headers
        assert _header(headers, "X-IG-App-ID") == "124024574287414", headers
        assert _header(headers, "X-IG-Capabilities") == "3brTv10=", headers
        assert _header(headers, "X-IG-Connection-Type") == "WIFI", headers
        assert _header(headers, "X-IG-App-Locale") == "en_US", headers
        assert _header(headers, "X-IG-Device-Locale") == "en_US", headers
        assert _header(headers, "X-IG-Mapped-Locale") == "en_US", headers
        assert _header(headers, "X-IG-Timezone-Offset") == "3600", headers
        assert _header(headers, "X-FB-HTTP-Engine") == "Liger", headers
        assert _header(headers, "X-FB-Client-IP") == "True", headers
        assert _header(headers, "X-FB-Server-Cluster") == "True", headers
        assert _header(headers, "X-IG-Device-ID") == "DEVICE-SMOKE-1", headers
        assert _header(headers, "X-IG-Family-Device-ID") == "FAMILY-SMOKE-1", headers
        assert _header(headers, "Authorization").startswith("Bearer IGT:2:"), headers
        assert _header(headers, "X-Pigeon-Session-Id") == "PIGEON-SMOKE-1", headers
        assert _header(headers, "X-MID") == "MID-FRESH-FILE", headers
        assert _header(headers, "X-IG-WWW-Claim") == "hmac.FRESH-FILE", headers
        assert _header(headers, "ig-u-rur") == "RVA,FILE", headers
        cookie_jar = client.private.cookies.get_dict()
        assert "ig_did" not in cookie_jar, cookie_jar
        assert cookie_jar.get("mid") == "MID-SMOKE-1", cookie_jar
        assert "sessionid" not in cookie_jar, cookie_jar
        assert cookie_jar.get("csrftoken") == "CSRF-SMOKE", cookie_jar
        assert cookie_jar.get("rur") == "RVA,1", cookie_jar
        assert cookie_jar.get("ds_user_id") == "5522113344", cookie_jar
        assert set(cookie_jar) <= {"mid", "csrftoken", "rur", "ds_user_id"}, cookie_jar
        for key, value in headers.items():
            assert value is not None and str(value).strip(), (key, value)
            assert "android" not in str(key).lower(), (key, value)
            assert "android" not in str(value).lower(), (key, value)
        assert "x-zero-eh" not in {str(key).lower() for key in headers}

        # `_form` delegates to the native request method. Replace only the
        # transport call with a recorder: no socket or Instagram request.
        recorder = Recorder()
        client.private.request = recorder
        result = client._form(
            "/api/v1/accounts/set_biography/",
            {"raw_text": "#хэштегом & символами + 100%"})
        assert result == {"status": "ok"}, result
        assert len(recorder.calls) == 1, recorder.calls
        call = recorder.calls[0]
        encoded = call["kwargs"].get("data")
        parsed = parse_qs(str(encoded), keep_blank_values=True)
        signed = parsed["signed_body"][0]
        prefix, payload = signed.split(".", 1)
        assert prefix == "SIGNATURE", signed
        assert json.loads(payload)["raw_text"] == "#хэштегом & символами + 100%", payload
        assert "application/x-www-form-urlencoded" in _header(
            call["kwargs"].get("headers", {}), "Content-Type")

        # Exercise the complete response-header path. The IosSession callback
        # persists to SQLite; NativeIosClient must also use the new values on
        # the very next request (not resend its stale request-header copy).
        del client.private.request
        client.private.cookies.set("ig_did", "IGDID-REFRESHED")
        response_recorder = Recorder(StateResponse())
        client.private._session.request = response_recorder
        client.get_current_user()
        live_cookies = client.private.cookies.get_dict()
        assert "sessionid" not in live_cookies and "ig_did" not in live_cookies, live_cookies
        assert set(live_cookies) <= {"mid", "csrftoken", "rur", "ds_user_id"}, live_cookies
        saved = api.store.account(int(account["id"]))
        saved_meta = _load(saved["ios_meta_json"])
        fresh_token = _token("5522113344", "fresh-response")
        assert saved["ios_token"] == fresh_token, saved
        assert saved_meta["www_claim"] == "hmac.FRESH-RESPONSE", saved_meta
        assert saved_meta["mid"] == "MID-FRESH-RESPONSE", saved_meta
        assert saved_meta["ds_user_id"] == "5522113344", saved_meta
        assert saved_meta["rur"] == "RVA,RESPONSE", saved_meta
        assert saved_meta["shbid"] == "SHBID-RESPONSE", saved_meta
        assert saved_meta["shbts"] == "SHBTS-RESPONSE", saved_meta
        assert saved_meta["direct_region_hint"] == "DEU-RESPONSE", saved_meta
        assert set(saved_meta.get("_dump_cookies", {})) <= {
            "mid", "csrftoken", "rur", "ds_user_id"}, saved_meta
        assert "ig_did" not in saved_meta.get("_dump_cookies", {}), saved_meta
        assert "sessionid" not in saved_meta.get("_dump_cookies", {}), saved_meta
        file_state = _load(session_file.read_text(encoding="utf-8"))
        assert file_state["authorization"] == fresh_token, file_state
        assert set(file_state.get("cookies", {})) <= {
            "mid", "csrftoken", "rur", "ds_user_id"}, file_state
        assert "sessionid" not in file_state.get("cookies", {}), file_state
        restored_cookie_client = tls.NativeIosClient(
            session_file, account=saved,
            proxy="socks5://user:pass@127.0.0.1:1080")
        try:
            assert "ig_did" not in restored_cookie_client.private.cookies.get_dict()
        finally:
            restored_cookie_client.private.close()
        assert _header(dict(client.headers), "Authorization") == fresh_token
        assert _header(dict(client.headers), "X-MID") == "MID-FRESH-RESPONSE"
        assert _header(dict(client.headers), "X-IG-WWW-Claim") == "hmac.FRESH-RESPONSE"
        assert _header(dict(client.headers), "ig-u-ds-user-id") == "5522113344"
        assert _header(dict(client.headers), "ig-u-rur") == "RVA,RESPONSE"
        assert _header(dict(client.headers), "ig-u-shbid") == "SHBID-RESPONSE"
        assert _header(dict(client.headers), "ig-u-shbts") == "SHBTS-RESPONSE"
        assert _header(dict(client.headers), "ig-u-ig-direct-region-hint") == "DEU-RESPONSE"

        next_recorder = Recorder()
        client.private._session.request = next_recorder
        client.request("GET", "/api/v1/smoke/next/")
        next_headers = next_recorder.calls[0]["kwargs"]["headers"]
        assert _header(next_headers, "Authorization") == fresh_token, next_headers
        assert _header(next_headers, "X-MID") == "MID-FRESH-RESPONSE", next_headers
        assert _header(next_headers, "X-IG-WWW-Claim") == "hmac.FRESH-RESPONSE", next_headers
        assert _header(next_headers, "ig-u-ds-user-id") == "5522113344", next_headers
        assert _header(next_headers, "ig-u-rur") == "RVA,RESPONSE", next_headers
        assert _header(next_headers, "ig-u-shbid") == "SHBID-RESPONSE", next_headers
        assert _header(next_headers, "ig-u-shbts") == "SHBTS-RESPONSE", next_headers
        assert _header(next_headers, "ig-u-ig-direct-region-hint") == \
            "DEU-RESPONSE", next_headers

        rupload_state = client._rupload_headers()
        for name, value in (
                ("ig-u-ds-user-id", "5522113344"),
                ("ig-u-rur", "RVA,RESPONSE"),
                ("ig-u-shbid", "SHBID-RESPONSE"),
                ("ig-u-shbts", "SHBTS-RESPONSE"),
                ("X-IG-WWW-Claim", "hmac.FRESH-RESPONSE"),
                ("X-Bloks-Version-Id", "BLOKS-SMOKE-1")):
            assert _header(rupload_state, name) == value, (name, rupload_state)
        diag_line = client._diag_line(
            "POST", "/rupload_igvideo/diag.mp4", rupload_state, BadResponse())
        assert "has_cookie_sessionid=False" in diag_line, diag_line
        assert "has_www_claim=True" in diag_line, diag_line
        assert "ig-u-rur=present" in diag_line, diag_line
        assert "RVA,RESPONSE" not in diag_line, diag_line
        assert "hmac.FRESH-RESPONSE" not in diag_line, diag_line

        steps: list[str] = []
        client._kraken_step = lambda message, stage, level: steps.append(message)
        client.private._session.request = Recorder(BadResponse())
        try:
            client.request("POST", "/api/v1/smoke/bad_request/")
        except tls.NativeHttpError:
            pass
        else:
            raise AssertionError("HTTP 400 should raise NativeHttpError")
        assert steps and BadResponse.text[:500] in steps[0], steps

        # A transient handshake recovery must keep auth headers, cookies,
        # sticky proxy, and the requested TLS verification policy.
        client.private.cookies.set(
            "smoke-cookie", "COOKIE-SMOKE", domain="i.instagram.com", path="/")
        client.private.verify = True
        from curl_cffi import CurlOpt, CurlHttpVersion
        assert CurlOpt.SSL_VERIFYPEER not in client.private._session.curl_options
        client.private._recreate_transport()
        assert client.private.headers.get("X-MID") == "MID-FRESH-RESPONSE"
        assert client.private.cookies.get("smoke-cookie") == "COOKIE-SMOKE"
        assert client.private.proxy == "socks5h://user:pass@127.0.0.1:1080"
        assert client.private._session.proxies["https"] == client.private.proxy
        assert client.private._session.verify is True
        assert CurlOpt.SSL_VERIFYPEER not in client.private._session.curl_options
        assert client.private._session.curl_options[CurlOpt.HTTP_VERSION] == CurlHttpVersion.V2_0
        client.private.verify = False
        assert client.private._session.curl_options[CurlOpt.SSL_VERIFYPEER] == 0

        stale_file = _TMP_ROOT / "session" / "stale.json"
        stale_file.write_text(json.dumps({
            "user_id": "1111111111", "ds_user_id": "1111111111",
            "authorization": _token("1111111111"),
            "mid": "MID-STALE", "www_claim": "hmac.STALE",
            "ig-u-rur": "STALE-RUR",
            "uuids": {"device_id": "STALE-DEVICE"},
        }), encoding="utf-8")
        fresh = tls.NativeIosClient(
            stale_file, account=account,
            proxy="socks5://user:pass@127.0.0.1:1080")
        try:
            fresh_headers = dict(fresh.headers)
            assert fresh.user_id == "5522113344", fresh.user_id
            assert _header(fresh_headers, "Authorization") == account["ios_token"], fresh_headers
            assert _header(fresh_headers, "X-MID") == "MID-SMOKE-1", fresh_headers
            assert _header(fresh_headers, "X-IG-WWW-Claim") == "hmac.SMOKE-CLAIM", fresh_headers
            assert _header(fresh_headers, "ig-u-rur") == "RVA,1", fresh_headers
            assert _header(fresh_headers, "X-IG-Device-ID") == "DEVICE-SMOKE-1", fresh_headers
        finally:
            fresh.private.close()

        # A session file whose identity is only inside Authorization is still
        # foreign. Its UA/app/locale must not leak into a token-only account.
        foreign_token = _token("1111111111")
        foreign_file = _TMP_ROOT / "session" / "foreign-fingerprint.json"
        foreign_file.write_text(json.dumps({
            "authorization": foreign_token,
            "user_agent": "Instagram 999.0 iPhone17,3; iOS 18.0",
            "app_id": "999999999999999",
            "bloks_version": "STALE-BLOKS",
            "accept_language": "ru-RU,ru;q=0.9",
            "locale": "ru_RU", "model": "iPhone17,3",
            "mid": "MID-FOREIGN", "www_claim": "hmac.FOREIGN",
            "uuids": {"device_id": "DEVICE-FOREIGN"},
        }), encoding="utf-8")
        minimal_account = {
            "username": "minimal-smoke", "platform": "ios",
            "ios_token": _token("5533112200"),
            "ios_meta_json": "", "ios_device_json": "{}",
            "ios_ua_json": "{}", "ios_app_json": "{}", "uuids": "{}",
        }
        minimal = tls.NativeIosClient(
            foreign_file, account=minimal_account,
            proxy="socks5://user:pass@127.0.0.1:1080")
        try:
            minimal_headers = dict(minimal.headers)
            assert minimal.user_id == "5533112200", minimal.user_id
            assert _header(minimal_headers, "Authorization") == minimal_account["ios_token"]
            assert _header(minimal_headers, "X-IG-App-ID") == tls.NativeIosClient.APP_ID
            assert "iPhone17,3" not in _header(minimal_headers, "User-Agent")
            assert _header(minimal_headers, "X-IG-WWW-Claim") != "hmac.FOREIGN"
            assert _header(minimal_headers, "X-MID") != "MID-FOREIGN"
            assert "STALE-BLOKS" != _header(minimal_headers, "X-Bloks-Version-Id")
            assert not _header(minimal_headers, "Accept-Language").startswith("ru-RU")
            assert minimal.uuids.get("device_id") != "DEVICE-FOREIGN", minimal.uuids
            minimal.private.cookies.clear()
            missing_state_diag = minimal._diag_line(
                "POST", "/rupload_igvideo/no-state.mp4", {}, BadResponse())
            assert "has_cookie_sessionid=False" in missing_state_diag, missing_state_diag
            assert "has_www_claim=False" in missing_state_diag, missing_state_diag
        finally:
            minimal.private.close()

        # An incomplete dump with Bloks but no app version must select the
        # stable default pair, not mix the orphaned Bloks ID with a fallback UA.
        fallback_token = _token("5544221100")
        fallback_account = {
            "username": "fallback-fingerprint", "platform": "ios",
            "ios_token": fallback_token,
            "ios_device_json": json.dumps({"device_id": "FALLBACK-DEVICE"}),
            "ios_ua_json": json.dumps({
                "device_model": "iPhone12,1", "os_version": "16.4.1",
                "locale": "en_US"}),
            "ios_app_json": json.dumps({
                "app_id": tls.NativeIosClient.APP_ID,
                "bloks_version": "BLOKS-WITHOUT-VERSION"}),
            "ios_meta_json": "{}", "uuids": "{}",
        }
        fallback = tls.NativeIosClient(
            _TMP_ROOT / "session" / "fallback-fingerprint.json",
            account=fallback_account,
            proxy="socks5://user:pass@127.0.0.1:1080")
        try:
            from kraken import ios_upload
            ios_upload.prepare_ios_client(
                fallback, fallback_token, account=fallback_account)
            fallback_headers = dict(fallback.headers)
            assert _header(fallback_headers, "User-Agent").split(" ", 2)[1] == \
                tls.DEFAULT_IOS_APP_VERSION, fallback_headers
            assert not _header(fallback_headers, "X-Bloks-Version-Id"), \
                fallback_headers
            assert fallback.state.get("bloks_version") is None, fallback.state
            fallback._build_headers()
            rebuilt_fallback = dict(fallback.headers)
            assert not _header(rebuilt_fallback, "X-Bloks-Version-Id"), \
                rebuilt_fallback
            assert fallback.state.get("bloks_version") is None, fallback.state
        finally:
            fallback.private.close()
    finally:
        client.private.close()


def _check_native_login_route() -> None:
    from kraken.engines.api_engine import ApiEngine
    from kraken.engines.base import EngineError, ErrorKind

    class LoginClient:
        def __init__(self, payload: dict, error=None):
            self.payload = payload
            self.error = error
            self.user_id = "5522113344"
            self.state: dict[str, str] = {}
            self.current_user_calls = 0
            self.saves = 0

        def get_current_user(self):
            self.current_user_calls += 1
            if self.error is not None:
                raise self.error
            return self.payload

        def _save_state(self):
            self.saves += 1

    def engine_for(payload: dict, error=None):
        engine = ApiEngine(
            {"id": 77, "name": "login-smoke", "username": "login-smoke",
             "platform": "ios", "ios_token": _token("5522113344")},
            _TMP_ROOT / "engine-sessions",
            proxy_dsn="http://127.0.0.1:18080",
            settings={"api_warmup_session": "0"})
        client = LoginClient(payload or {}, error=error)
        engine._build = lambda **_kwargs: client
        warmed: list[dict] = []
        engine._warm_session = lambda settings: warmed.append(settings)
        return engine, client, warmed

    # The old private entry point remains only as a compatibility alias;
    # even a legacy "password" mode must route through Native login.
    engine, client, warmed = engine_for({
        "status": "ok", "user": {"pk": "5522113344", "username": "login-smoke"}})
    assert engine._login_ios("password") is True
    assert client.current_user_calls == 1, client.current_user_calls
    assert engine._logged_in and engine.cl is client
    assert client.state["user_id"] == "5522113344", client.state
    assert warmed and warmed[0] is engine.settings, warmed
    assert engine.check_session() is True
    assert client.current_user_calls == 2, client.current_user_calls

    # A username is sufficient when the API omits pk; an unrelated `id`
    # field alone is not one of the accepted login identities.
    engine, client, _warmed = engine_for({
        "status": "ok", "user": {"username": "login-smoke"}})
    assert engine.login() is True
    assert client.user_id == "5522113344", client.user_id

    # A 200 response with no accepted user identity is not proof the session
    # expired. Preserve it as retryable UNKNOWN unless auth text is explicit.
    engine, client, _warmed = engine_for({"status": "ok", "user": {}})
    try:
        engine.login()
    except EngineError as exc:
        assert exc.kind == ErrorKind.UNKNOWN and exc.retryable, exc
    else:
        raise AssertionError("empty current_user payload was accepted as login")
    assert not engine._logged_in and engine.cl is None

    engine, _client, _warmed = engine_for({
        "status": "ok", "user": {"id": "5522113344"}})
    try:
        engine.login()
    except EngineError as exc:
        assert exc.kind == ErrorKind.UNKNOWN and exc.retryable, exc
    else:
        raise AssertionError("current_user with only id was accepted as login")

    engine, _client, _warmed = engine_for({
        "status": "fail", "message": "login_required"})
    try:
        engine.login()
    except EngineError as exc:
        assert exc.kind == ErrorKind.SESSION, exc
    else:
        raise AssertionError("explicit login_required was accepted as login")

    # Actual transport exceptions retain their distinct meanings through the
    # same login path: proxy is retryable, login_required is SESSION, and a
    # checkpoint is not an expired session.
    native_errors = (
        (407, "Proxy Authentication Required", ErrorKind.PROXY),
        (403, "login_required", ErrorKind.SESSION),
        (403, "checkpoint_required", ErrorKind.CHALLENGE),
        (400, "Bad Request", ErrorKind.UNKNOWN),
    )
    for status, body, expected in native_errors:
        response = SimpleNamespace(
            status_code=status, reason=body, text=body)
        error = tls.NativeHttpError(response)
        engine, _client, _warmed = engine_for({}, error=error)
        try:
            engine.login()
        except EngineError as exc:
            assert exc.kind == expected, (status, body, exc.kind, expected)
            if expected == ErrorKind.PROXY:
                assert exc.retryable, exc
        else:
            raise AssertionError(f"HTTP {status} {body} was accepted as login")


def _check_fresh_check_before_upload() -> None:
    """Recheck identity after local media work and block publish if missing."""
    from kraken import media, ios_upload
    from kraken.engines.api_engine import ApiEngine
    from kraken.engines.base import EngineError, ErrorKind

    video = _TMP_ROOT / "check-before-upload.mp4"
    cover = _TMP_ROOT / "check-before-upload.jpg"
    video.write_bytes(b"local-video")
    cover.write_bytes(b"local-cover")
    engine = ApiEngine(
        {"id": 88, "name": "fresh-check", "username": "fresh-check",
         "platform": "ios", "ios_token": _token("5522113344")},
        _TMP_ROOT / "fresh-check-sessions", proxy_dsn="http://127.0.0.1:18081",
        settings={"api_warmup_session": "0", "api_max_retries": 1,
                  "ios_transcode_wait_min": 0, "ios_transcode_wait_max": 0})
    events: list[str] = []

    class CheckedClient:
        def __init__(self):
            self.uuids = {}
            self.user_id = "5522113344"
            self.state = {}
            self.payload = {"status": "ok", "user": {
                "pk": "5522113344", "username": "fresh-check"}}

        def get_current_user(self):
            events.append("current_user")
            return self.payload

        def _save_state(self):
            events.append("save_state")

    client = CheckedClient()
    engine.cl = client
    engine._logged_in = True
    engine._ensure_thumb = lambda _video, _thumb: (
        events.append("prepare_cover") or cover)
    old_probe = media.probe
    old_publish = ios_upload.publish_reels

    def probe(_path):
        events.append("probe_media")
        # Supply a confirmed compatible profile so this ordering smoke test is
        # independent of whether the host has ffmpeg installed.
        return SimpleNamespace(width=1080, height=1920, duration=2.0, fps=30,
                               vcodec="h264", acodec="aac", pix_fmt="yuv420p")

    media.probe = probe

    def publish(_client, **_kwargs):
        assert events.index("current_user") > events.index("probe_media"), events
        assert events[-1] == "save_state", events
        events.append("publish_reels")
        return {"status": "ok", "media": {
            "pk": "FRESH-MEDIA", "code": "FRESH-CODE"}}

    ios_upload.publish_reels = publish
    try:
        result = engine.upload(video, "fresh check", cover)
        assert (result.ok and result.media_pk == "FRESH-MEDIA"
                and result.media_code == "FRESH-CODE"), result
        assert events[:4] == ["prepare_cover", "probe_media", "current_user",
                              "save_state"], events
        assert events.count("publish_reels") == 1, events

        # If the second current_user call returns no identity, no rupload call
        # is allowed to begin even though media preparation already completed.
        events.clear()
        client.payload = {"status": "ok", "user": {}}
        try:
            engine.upload(video, "missing identity", cover)
        except EngineError as exc:
            assert exc.kind == ErrorKind.UNKNOWN and exc.retryable, exc
        else:
            raise AssertionError("upload proceeded without identified current_user")
        assert "current_user" in events and "publish_reels" not in events, events
    finally:
        media.probe = old_probe
        ios_upload.publish_reels = old_publish


def _check_rupload_headers(account: dict) -> None:
    """Both native upload methods send complete JSON rupload params."""
    client = tls.NativeIosClient(
        _TMP_ROOT / "session" / "rupload-headers.json", account=account,
        proxy="socks5://user:pass@127.0.0.1:1080")
    # Model a successful, fresh current_user preflight and a task-local
    # Cookie-compatibility snapshot. A valid IGT:2 bearer must still win, and
    # its sessionid must never be copied into the outbound Cookie header.
    client._kraken_current_user_live = True
    client._kraken_current_user_id = "5522113344"
    client._kraken_current_user_checked_at = time.time()
    client._ios_cookie_upload_mode = True
    client._ios_cookie_upload_cookies = {
        "sessionid": "5522113344%3Asmoke-session",
        "ds_user_id": "5522113344",
        "csrftoken": "CSRF-SMOKE",
        "mid": "MID-SMOKE-1",
        "rur": "RVA,1",
    }
    recorder = Recorder()
    client.private.request = recorder
    upload_id = "RU-HEADER-TEST-1"
    meta = {"width": 1080, "height": 1920,
            "duration_sec": 8.25, "duration_ms": 8250}
    try:
        client.upload_video("fb_uploader_RU-HEADER-TEST-1", b"video-bytes",
                            upload_id, "waterfall-test", meta)
        client.upload_photo("fb_uploader_RU-HEADER-TEST-1", b"jpeg-bytes",
                            upload_id, meta)
    finally:
        client.private.close()

    video_calls = [call for call in recorder.calls
                   if "/rupload_igvideo/" in call["url"]]
    photo_calls = [call for call in recorder.calls
                   if "/rupload_igphoto/" in call["url"]]
    assert [call["method"] for call in video_calls] == ["POST"], video_calls
    assert [call["method"] for call in photo_calls] == ["POST"], photo_calls
    assert video_calls[0]["url"].rsplit("/", 1)[-1] == _header(
        video_calls[0]["kwargs"].get("headers", {}), "X-Entity-Name")
    assert video_calls[0]["url"].endswith(
        "/fb_uploader_RU-HEADER-TEST-1")
    assert not video_calls[0]["url"].endswith(".mp4")
    assert photo_calls[0]["url"].rsplit("/", 1)[-1] == _header(
        photo_calls[0]["kwargs"].get("headers", {}), "X-Entity-Name")

    common = {"media_type", "upload_id", "retry_context"}
    for label, calls in (("video", video_calls), ("photo", photo_calls)):
        for call in calls:
            raw = _header(call["kwargs"].get("headers", {}),
                          "X-Instagram-Rupload-Params")
            assert raw, f"{label} {call['method']} missing rupload params header"
            params = json.loads(raw)
            assert common <= params.keys(), (label, call["method"], params)
            assert params["upload_id"] == upload_id, params
            # The cover JPEG is attached to a Reels/video upload, unlike an
            # independent photo/avatar request which uses media_type=1.
            assert params["media_type"] == "2", params
            retry = json.loads(params["retry_context"])
            assert retry == {"num_step_auto_retry": 0, "num_reupload": 0,
                             "num_step_manual_retry": 0}, retry
            if label == "video":
                assert "image_compression" not in params, params
            else:
                assert "image_compression" in params, params
                compression = json.loads(params["image_compression"])
                assert compression.get("lib_name") == "ios", compression
            assert params["upload_media_width"] == "1080", params
            assert params["upload_media_height"] == "1920", params
            assert params["xsharing_user_ids"] == "[]", params
            headers = call["kwargs"].get("headers", {})
            expected_bytes = (b"video-bytes" if label == "video"
                              else b"jpeg-bytes")
            assert call["method"] == "POST", call
            assert call["kwargs"].get("data") == expected_bytes, call
            assert _header(headers, "Offset") == "0", headers
            assert _header(headers, "X-Entity-Length") == str(len(expected_bytes)), headers
            assert _header(headers, "X-IG-Capabilities") == "3brTv10=", headers
            assert _header(headers, "X-IG-Connection-Type") == "WIFI", headers
            assert _header(headers, "X-FB-HTTP-Engine") == "Liger", headers
            assert _header(headers, "X-IG-App-Locale") == "en_US", headers
            assert _header(headers, "X-IG-Timezone-Offset") == "3600", headers
            assert _header(headers, "X-Bloks-Version-Id") == "BLOKS-SMOKE-1", headers
            cookie_header = _header(headers, "Cookie")
            assert not cookie_header, headers
            assert "sessionid" not in cookie_header.lower(), headers
            assert _header(headers, "Authorization").startswith(
                "Bearer IGT:2:"), headers
            assert "WEB-SESSION-MUST-NOT-SEND" not in cookie_header, headers
            assert "IGDID-SMOKE" not in cookie_header, headers
            assert _header(headers, "ig-u-ds-user-id") == "5522113344", headers
            assert _header(headers, "ig-u-rur") == "RVA,1", headers
            assert _header(headers, "ig-u-shbid") == "123456789", headers
            assert _header(headers, "ig-u-shbts") == "1700000000", headers
            cookie_jar = client.private.cookies.get_dict()
            assert "sessionid" not in cookie_jar, cookie_jar
            assert set(cookie_jar) <= {"csrftoken", "ds_user_id", "mid", "rur"}, cookie_jar
            assert _header(headers, "X-IG-WWW-Claim") == "hmac.SMOKE-CLAIM", headers
            if label == "video":
                assert params.get("upload_media_duration_ms") == "8250", params
                assert params.get("is_clips_video") == "1", params
                headers = call["kwargs"].get("headers", {})
                assert not _header(headers, "Segment-Type"), headers
            else:
                assert "is_clips_video" not in params, params

    class ResumeResponse:
        def __init__(self, offset=None):
            self.headers = {"Offset": str(offset)} if offset is not None else {}

        def json(self):
            return {"status": "ok"}

    # A fresh upload is one full POST. Only a transport break permits a GET,
    # followed by the remaining bytes at the server-reported offset.
    resume_calls = []

    def resume_request(method, path, **kwargs):
        resume_calls.append((method, path, kwargs))
        if method == "POST" and sum(row[0] == "POST" for row in resume_calls) == 1:
            raise ConnectionError("connection reset by peer")
        if method == "GET":
            return ResumeResponse(offset=4)
        return ResumeResponse()

    client.request = resume_request
    full_video = b"0123456789"
    resumed = client.upload_video(
        "RU-HEADER-TEST-1.mp4", full_video, "RU-HEADER-TEST-1",
        "waterfall-test", meta)
    assert resumed == {"status": "ok"}, resumed
    assert [row[0] for row in resume_calls] == ["POST", "GET", "POST"], resume_calls
    first_post, probe, resumed_post = resume_calls
    assert first_post[2]["data"] == full_video
    assert _header(first_post[2]["headers"], "Offset") == "0"
    assert "Content-Length" not in probe[2]["headers"]
    assert resumed_post[2]["data"] == full_video[4:]
    assert _header(resumed_post[2]["headers"], "Offset") == "4"
    assert _header(resumed_post[2]["headers"], "Segment-Start-Offset") == "4"
    assert _header(resumed_post[2]["headers"], "X-Entity-Length") == str(len(full_video))

    # Application HTTP errors are not network interruptions and must not
    # start a resume probe.
    error_calls = []

    def rejected_request(method, path, **kwargs):
        error_calls.append(method)
        raise RuntimeError("HTTP 403 login_required")

    client.request = rejected_request
    try:
        client.upload_photo("COV-HTTP-ERROR", b"jpeg", "RU-HEADER-TEST-1", meta)
    except RuntimeError as exc:
        assert "403" in str(exc), exc
    else:
        raise AssertionError("HTTP error was swallowed")
    assert error_calls == ["POST"], error_calls


def _check_reels_cover_and_202_retry(account: dict) -> None:
    from kraken import ios_upload

    class UploadResponse:
        def __init__(self, status: int, payload: dict):
            self.status_code = status
            self.reason = {202: "Accepted", 400: "Bad Request"}.get(status, "OK")
            self._payload = payload
            self.text = json.dumps(payload)
            self.content = self.text.encode("utf-8")
            self.headers = {"content-type": "application/json"}
            self.encoding = "utf-8"
            self.http_version = 3
            self.url = "https://i.instagram.com/api/v1/media/configure_to_clips/?video=1"

        def json(self):
            return self._payload

    class ResponseSequence:
        def __init__(self, responses):
            self.responses = list(responses)
            self.calls: list[dict] = []

        def __call__(self, method, url, **kwargs):
            self.calls.append({"method": method, "url": url, "kwargs": kwargs})
            response = self.responses.pop(0)
            response.url = url
            return response

    session_file = _TMP_ROOT / "session" / "reels-retry.json"
    client = tls.NativeIosClient(
        session_file, account=account,
        proxy="socks5://user:pass@127.0.0.1:1080")
    client._kraken_current_user_live = True
    client._kraken_current_user_checked_at = tls.time.time()
    uid = "UPLOAD-ID-SAME-1"
    uploads: list[tuple] = []
    configure_ids: list[str] = []
    client.upload_photo = lambda name, data, upload_id, meta: uploads.append(
        ("cover", name, upload_id)) or {"status": "ok"}
    client.upload_video = lambda name, data, upload_id, waterfall, meta: uploads.append(
        ("video", name, upload_id)) or {"status": "ok"}
    configure = client.configure_clips

    def track_configure(upload_id, caption, video_meta, session_uuids=None,
                        show_in_grid=None, tz_name="", *,
                        num_step_manual_retry=0, force_igt2=False):
        configure_ids.append(str(upload_id))
        return configure(
            upload_id, caption, video_meta, session_uuids,
            show_in_grid=show_in_grid, tz_name=tz_name,
            num_step_manual_retry=num_step_manual_retry,
            force_igt2=force_igt2)

    client.configure_clips = track_configure
    responses = ResponseSequence([
        UploadResponse(202, {"message": "Transcode not finished"}),
        UploadResponse(202, {"message": "Transcode not finished"}),
        UploadResponse(200, {"status": "ok", "media": {"pk": "MEDIA-1"}}),
    ])
    client.private._session.request = responses
    old_sleep, old_uniform = ios_upload.time.sleep, ios_upload.random.uniform
    try:
        ios_upload.time.sleep = lambda _seconds: None
        ios_upload.random.uniform = lambda _low, _high: 0.0
        result = ios_upload.publish_reels(
            client, video_bytes=b"video-bytes", cover_bytes=b"cover-bytes",
            caption="retry smoke", video_meta={"duration_sec": 1},
            upload_id=uid, transcode_wait=(0, 0), configure_attempts=4)
    finally:
        ios_upload.time.sleep, ios_upload.random.uniform = old_sleep, old_uniform
        client.private.close()

    assert result["status"] == "ok", result
    assert [row[0] for row in uploads] == ["video", "cover"], uploads
    assert uploads[0][2] == uid, uploads
    assert uploads[1][2] == uid and uploads[1][1] == "fb_uploader_" + uid, uploads
    assert configure_ids == [uid, uid, uid], configure_ids
    assert len(responses.calls) == 3, responses.calls


def _check_queue_and_store() -> None:
    previous = Store._ACTIVE
    store = Store(_TMP_ROOT / "queue.sqlite")
    try:
        store.set_setting("timezone", "Europe/Belgrade")
        store.set_setting("account_cooldown_seconds", "7200-7200")
        store.set_setting("max_tasks_per_account_per_day", "20")
        zone = ZoneInfo("Europe/Belgrade")
        local = datetime(2026, 3, 29, 12, 0, tzinfo=zone)
        start, end = store._day_bounds(local.timestamp())
        assert datetime.fromtimestamp(start, zone).hour == 0
        assert datetime.fromtimestamp(end, zone).hour == 0
        assert datetime.fromtimestamp(start, zone).date() == local.date()
        assert end - start == 23 * 3600, (start, end, end - start)

        account_id = store.add_account(
            name="queue-smoke", username="queue-smoke", platform="ios",
            ios_token=_token("5522113344"), enabled=1, status="new")
        creative_id = store.add_creative(
            "smoke.mp4", str(_TMP_ROOT / "smoke.mp4"), "smoke-hash")
        task_id = store.create_task(0, "three-posts", total=3)
        store.update_task(task_id, status="running")
        old = time.time() - 60
        job_id = store.add_job(
            account_id, creative_id, scheduled_at=old,
            task_id=task_id, creative_ids=[creative_id] * 3, total_count=3)
        assert job_id

        first = store.next_job()
        assert first and first["id"] == job_id, first
        assert store.job_creative_ids(first) == [creative_id] * 3, first
        assert store.claim_job(job_id)
        for number in range(1, 4):
            assert store.record_job_post(
                job_id, media_pk=f"MEDIA-{number}",
                media_code=f"post-{number}") == number
        store.finish_job(job_id, "published", media_code="post-3")
        completed = store.job(job_id)
        assert completed["completed_count"] == 3
        assert completed["total_count"] == 3 and completed["status"] == "published"

        # A distinct task is held by the configured cooldown; a force_now
        # job from that task is immediately selectable and remains unchanged.
        other_task = store.create_task(0, "other-task", total=2)
        store.update_task(other_task, status="running")
        delayed_id = store.add_job(
            account_id, creative_id, scheduled_at=time.time() - 1,
            task_id=other_task)
        assert store.next_job() is None
        delayed = store.job(delayed_id)
        assert delayed and delayed["scheduled_at"] > time.time() + 7190, delayed
        force_at = time.time() + 100000
        store._exec(
            "UPDATE jobs SET scheduled_at=?, force_now=1 WHERE id=?",
            (force_at, delayed_id))
        picked = store.next_job()
        forced = store.job(delayed_id)
        assert picked and picked["id"] == delayed_id, picked
        assert forced and forced["force_now"] == 1, forced
        assert forced["scheduled_at"] == force_at, forced

        # Missing task_id=0 remains eligible through LEFT JOIN.
        manual_account = store.add_account(
            name="manual-smoke", username="manual-smoke", platform="ios",
            ios_token=_token("5522113346"), enabled=1, status="new")
        manual_id = store.add_job(
            manual_account, creative_id, scheduled_at=time.time() - 1,
            task_id=0)
        manual = store.next_job(exclude_accounts={account_id})
        assert manual and manual["id"] == manual_id, manual
        store.finish_job(manual_id, "published", media_code="manual")

        # Daily quota reschedules ordinary jobs at the next local day, but
        # never changes force_now. Freeze the clock: published rows and quota
        # boundary are deterministic, and the 23-hour DST day is exercised.
        import kraken.store as store_module
        real_time = store_module.time.time
        try:
            zone = __import__("zoneinfo").ZoneInfo("Europe/Belgrade")
            fixed_now = datetime(2026, 3, 29, 12, tzinfo=zone).timestamp()
            store_module.time.time = lambda: fixed_now
            store.set_setting("timezone", "Europe/Belgrade")
            store.set_setting("max_tasks_per_account_per_day", "3")
            day_start, next_day_start = store._day_bounds(fixed_now)
            assert next_day_start - day_start == 23 * 3600, (day_start, next_day_start)
            quota_job_id = store.add_job(
                manual_account, creative_id, scheduled_at=fixed_now - 1,
                task_id=0)
            assert quota_job_id, quota_job_id
            for index in range(3):
                store._exec(
                    "INSERT INTO jobs(account_id,creative_id,status,published_at,"
                    "created_at,task_id,completed_count) "
                    "VALUES(?,?, 'published',?,?,?,1)",
                    (manual_account, creative_id, fixed_now - index, fixed_now, 0))
            store._exec("UPDATE jobs SET scheduled_at=? WHERE id=?",
                        (fixed_now - 1, quota_job_id))
            picked_after_quota = store.next_job(
                exclude_accounts={account_id})
            assert picked_after_quota is None, picked_after_quota
            quota_after = store.job(quota_job_id)
            forced_after_quota = store.job(delayed_id)
            assert quota_after and abs(
                quota_after["scheduled_at"] - next_day_start) < 1, quota_after
            assert forced_after_quota and forced_after_quota["force_now"] == 1, forced_after_quota
            assert forced_after_quota["scheduled_at"] == force_at, forced_after_quota
        finally:
            store_module.time.time = real_time
        store._exec(
            "DELETE FROM jobs WHERE account_id=? AND status='published' "
            "AND published_at BETWEEN ? AND ?",
            (manual_account, fixed_now - 3, fixed_now))

        # Public UPSERT contract: token alone resets stale login_required.
        store.update_account(
            account_id, status="login_required", status_detail="expired",
            enabled=0, cooldown_until=time.time() + 9000)
        _, created = store.upsert_account(
            list_id=0, username="queue-smoke", platform="ios",
            ios_token=_token("5522113344"), status="new", status_detail="",
            enabled=1)
        refreshed = store.account(account_id)
        assert not created, created
        assert refreshed["status"] == "new" and refreshed["status_detail"] == "", refreshed
        assert refreshed["enabled"] == 1 and refreshed["cooldown_until"] == 0, refreshed

        # Case-insensitive account_plans and ready-hash merge must not create
        # a second history row for the same published media.
        store.remember_ready_hash("QUEUE-SMOKE", "sha-smoke", "merge-code")
        store.add_published("queue-smoke", media_code="merge-code")
        history_count = store.conn.execute(
            "SELECT COUNT(*) FROM published_history WHERE media_code='merge-code'"
        ).fetchone()[0]
        assert history_count == 1, history_count
        plan = next(x for x in store.account_plans()
                    if x["username"] == "queue-smoke")
        assert plan["published_jobs"] == 3 and plan["published_history"] == 1, plan
        assert plan["posted_total"] == 3, plan
        remembered = store.conn.execute(
            "SELECT ready_sha256 FROM published_history WHERE media_code='merge-code'"
        ).fetchone()[0]
        assert remembered == "sha-smoke", remembered
        merge_kind = store.conn.execute(
            "SELECT is_post FROM published_history WHERE media_code='merge-code'"
        ).fetchone()[0]
        assert merge_kind == 1, merge_kind

        # Photo/carousel fingerprint rows remain searchable but must not
        # inflate post counts or count toward a preset's completion plan.
        stats_list_id = store.add_account_list("preset stats smoke")
        stats_preset_id = store.add_preset(
            "photo stats smoke", posts_per_acc=2)
        assert stats_preset_id, "could not create test preset"
        photo_account_id = store.add_account(
            name="photo-smoke", username="photo-smoke", platform="ios",
            ios_token=_token("5522113347"), list_id=stats_list_id,
            enabled=1, status="new")
        store.remember_ready_hash(
            "photo-smoke", "photo-main-sha", "", preset_id=stats_preset_id)
        store.remember_ready_hash(
            "photo-smoke", "photo-slide-sha", "POST-SMOKE#0",
            preset_id=stats_preset_id)
        store.remember_ready_sig(
            "photo-smoke", "photo-slide-signature", "POST-SMOKE#0")
        store.remember_ready_phash(
            "photo-smoke", "a1", "POST-SMOKE#0")
        store.add_published(
            "photo-smoke", media_code="", preset_id=stats_preset_id)
        photo_rows = store._all(
            "SELECT media_code, preset_id, is_post, ready_sha256, ready_sig,"
            " ready_phash FROM published_history"
            " WHERE LOWER(account_login)='photo-smoke' ORDER BY id")
        assert len(photo_rows) == 3, photo_rows
        actual_photo_posts = [r for r in photo_rows if r["is_post"] == 1]
        helper_rows = [r for r in photo_rows if r["is_post"] == 0]
        assert len(actual_photo_posts) == 1, photo_rows
        assert actual_photo_posts[0]["preset_id"] == stats_preset_id, actual_photo_posts
        assert len(helper_rows) == 2 and all(
            row["preset_id"] == 0 for row in helper_rows), helper_rows
        assert store.published_for("PHOTO-SMOKE") == 1
        assert store.published_counts()["photo-smoke"] == 1
        store.remember_ready_hash(
            "photo-smoke", "photo-second-sha", "",
            preset_id=stats_preset_id)
        store.add_published("PHOTO-SMOKE", media_code="",
                            preset_id=stats_preset_id)
        assert store.published_for("photo-smoke") == 2
        # Simulate a stale fingerprint row carrying a preset id: every
        # consumer must still require is_post=1, independently of migration.
        store._exec(
            "INSERT INTO published_history(account_login,media_code,preset_id,"
            "created_at,ready_sha256,is_post) VALUES(?,?,?,?,?,0)",
            ("photo-smoke", "legacy-helper", stats_preset_id, time.time(),
             "legacy-helper-sha"))
        performance = next(row for row in store.preset_performance(
            preset_id=stats_preset_id, account_list_id=stats_list_id)
                            if row["id"] == stats_preset_id)
        assert performance["posted"] == 2, performance

        from kraken.worker import Runner
        probe_worker = Runner.__new__(Runner)
        probe_worker.store = store
        probe_worker.step = lambda *args, **kwargs: None
        account = store.account(photo_account_id)
        completion_account = dict(account, username="PHOTO-SMOKE")
        Runner._maybe_mark_exhausted(
            probe_worker, completion_account,
            {"id": stats_preset_id, "posts_per_acc": 3}, posted_now=0)
        assert not store.account(photo_account_id)["exhausted"]
        Runner._maybe_mark_exhausted(
            probe_worker, completion_account,
            {"id": stats_preset_id, "posts_per_acc": 2}, posted_now=0)
        assert store.account(photo_account_id)["exhausted"]
    finally:
        store.conn.close()
        Store._ACTIVE = previous


def _check_history_migration() -> None:
    path = _TMP_ROOT / "history-legacy.sqlite"
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE published_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_login TEXT DEFAULT '', ds_user_id TEXT DEFAULT '',
            media_code TEXT DEFAULT '', preset_id INTEGER DEFAULT 0,
            created_at REAL, ready_sha256 TEXT DEFAULT '',
            ready_phash TEXT DEFAULT ''
        )
    """)
    conn.executemany(
        "INSERT INTO published_history"
        " (account_login,media_code,preset_id,created_at,ready_sha256)"
        " VALUES(?,?,?,?,?)",
        [("legacy-photo", "PK#0", 9, time.time(), "slide-hash"),
         ("legacy-photo", "", 9, time.time(), "orphan-blank-hash"),
         ("legacy-photo", "", 9, time.time(), ""),
         ("legacy-photo", "VIDEO-CODE", 9, time.time(), "video-hash"),
         ("legacy-photo", "VIDEO-CODE", 9, time.time(), "")])
    conn.commit()
    conn.close()

    previous = Store._ACTIVE
    migrated = Store(path)
    try:
        rows = migrated._all(
            "SELECT media_code,preset_id,ready_sha256,is_post "
            "FROM published_history ORDER BY id")
        assert [(r["is_post"], r["preset_id"], r["ready_sha256"])
                for r in rows] == [
            (0, 0, "slide-hash"),
            (0, 0, "orphan-blank-hash"),
            (1, 9, ""),
            (1, 9, "video-hash"),
            (0, 0, "")], rows
        assert migrated.published_for("LEGACY-PHOTO") == 2
        assert migrated.published_counts()["legacy-photo"] == 2
    finally:
        migrated.conn.close()
        Store._ACTIVE = previous


def main() -> None:
    account = _check_import_routes()
    _check_native_client(account)
    _check_native_login_route()
    _check_fresh_check_before_upload()
    _check_rupload_headers(account)
    _check_reels_cover_and_202_retry(account)
    _check_queue_and_store()
    _check_history_migration()
    print("offline iOS overhaul smoke: PASS")
    print(f"isolated test data: {_TMP_ROOT}")
    try:
        api.store.conn.close()
    except Exception:
        pass


if __name__ == "__main__":
    main()
