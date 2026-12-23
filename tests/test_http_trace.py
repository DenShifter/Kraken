"""Opt-in task HTTP/worker trace coverage and privacy regression tests."""
from __future__ import annotations

import hashlib
import importlib
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, ios_session, tls  # noqa: E402
from kraken.store import DEFAULT_SETTINGS, Store  # noqa: E402


class HttpTraceTests(unittest.TestCase):
    def setUp(self):
        self.previous_trace = http_log.is_trace_enabled()
        self.previous_detail = http_log.is_enabled()
        self.previous_sink = http_log._trace_sink
        self.records = []
        http_log.set_trace_sink(
            lambda level, message, task_id=None:
            self.records.append((level, message, task_id)))

    def tearDown(self):
        http_log.set_trace_enabled(self.previous_trace)
        http_log.set_enabled(self.previous_detail)
        http_log.set_trace_sink(self.previous_sink)

    def test_setting_persists_disabled_default_and_has_independent_ui_toggle(self):
        self.assertEqual(DEFAULT_SETTINGS["log_trace"], "0")
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="set-log_trace"', html)
        self.assertGreaterEqual(html.count("'log_trace'"), 2)
        with tempfile.TemporaryDirectory(prefix="kraken-trace-setting-") as td:
            store = Store(Path(td) / "state.db")
            try:
                self.assertFalse(store.sbool("log_trace"))
                store.set_setting("log_trace", "1")
                self.assertTrue(store.sbool("log_trace"))
                store.set_setting("log_trace", "0")
                self.assertFalse(store.sbool("log_trace"))
            finally:
                store.close()

    def test_trace_is_disabled_by_default_and_independent_of_detail_toggle(self):
        http_log.set_trace_enabled(False)
        http_log.set_enabled(True)
        self.assertEqual(http_log.trace_event("test.disabled", value="x"), "")
        self.assertEqual(self.records, [])

        http_log.set_enabled(False)
        http_log.set_trace_enabled(True)
        line = http_log.trace_event("test.enabled", value="y")
        self.assertTrue(line)
        self.assertEqual(len(self.records), 1)
        self.assertFalse(http_log.is_enabled())

    def test_locale_timezone_trace_includes_values_and_origin_sources(self):
        http_log.set_trace_enabled(True)
        from kraken import tls

        tls._trace_session_locale_timezone(
            locale="uk_UA", locale_source="dump",
            locale_source_detail="session_file.device_settings.locale",
            proxy_country="UA", accept_language="uk-UA,uk;q=0.9,en;q=0.8",
            timezone_name="Europe/Kyiv", timezone_offset="7200",
            timezone_source="session_file.timezone_offset")
        row = json.loads(self.records[-1][1])
        self.assertEqual(row["event"], "session.locale_timezone")
        self.assertEqual(row["locale"], "uk_UA")
        self.assertEqual(row["locale_source"], "dump")
        self.assertEqual(row["locale_source_detail"],
                         "session_file.device_settings.locale")
        self.assertEqual(row["timezone_offset"], "7200")
        self.assertEqual(row["timezone_source"],
                         "session_file.timezone_offset")

    def _native_startup_trace(self, root: Path, name: str, account: dict,
                              *, state: dict | None = None,
                              device_file: dict | None = None) -> dict:
        from kraken import tls

        session_dir = root / name
        session_dir.mkdir(parents=True)
        session_file = session_dir / "session.json"
        session_file.write_text(
            json.dumps(state or {"user_id": "123456"}), encoding="utf-8")
        if device_file is not None:
            (session_dir / "device.json").write_text(
                json.dumps(device_file), encoding="utf-8")
        fake_private = SimpleNamespace(
            headers={},
            cookies=SimpleNamespace(set=lambda *args, **kwargs: None),
            last_ip="")
        with patch.object(tls, "IosSession", return_value=fake_private):
            tls.NativeIosClient(
                session_file, account=account,
                proxy="http://127.0.0.1:8000")
        rows = [json.loads(message) for _level, message, _task_id
                in self.records]
        return next(row for row in reversed(rows)
                    if row.get("event") == "session.locale_timezone")

    def test_resolved_timezone_diagnostic_fields_are_trace_safe(self):
        http_log.set_trace_enabled(True)
        line = http_log.trace_event(
            "timezone.resolved",
            resolved_timezone="America/Los_Angeles",
            resolved_timezone_offset=-28800,
            timezone_source="proxy_geo",
            timezone_fallback_reason="",
            proxy_geo_timezone="America/Los_Angeles",
            timezone_mismatch=False)
        row = json.loads(line)
        self.assertEqual(row["resolved_timezone"], "America/Los_Angeles")
        self.assertEqual(row["resolved_timezone_offset"], -28800)
        self.assertEqual(row["timezone_source"], "proxy_geo")
        self.assertEqual(row["timezone_fallback_reason"], "")
        self.assertEqual(row["proxy_geo_timezone"], "America/Los_Angeles")
        self.assertIs(row["timezone_mismatch"], False)

    def test_native_startup_trace_records_session_account_proxy_and_default_origins(self):
        http_log.set_trace_enabled(True)
        from kraken.geo_locale import timezone_offset_for

        with tempfile.TemporaryDirectory(prefix="kraken-locale-trace-") as td:
            root = Path(td)
            file_row = self._native_startup_trace(
                root, "from-session-file",
                {"platform": "ios", "ig_user_id": "123456"},
                device_file={"locale": "uk_UA", "timezone_offset": "7200",
                             "tz_name": "Europe/Kyiv"})
            self.assertEqual(file_row["locale"], "uk_UA")
            self.assertEqual(file_row["locale_source_detail"],
                             "session_file.device_settings.locale")
            self.assertEqual(file_row["timezone_offset"], "7200")
            self.assertEqual(file_row["timezone_source"],
                             "session_file.device_settings.timezone_offset")

            account_row = self._native_startup_trace(
                root, "from-account-profile",
                {"platform": "ios", "ig_user_id": "123456",
                 "ios_device_json": json.dumps({
                     "locale": "uk_UA", "timezone_offset": "7200",
                     "tz_name": "Europe/Kyiv"})})
            self.assertEqual(account_row["locale_source_detail"],
                             "account_profile.device.locale")
            self.assertEqual(account_row["timezone_source"],
                             "account_profile.device.timezone_offset")

            proxy_row = self._native_startup_trace(
                root, "from-proxy-geo",
                {"platform": "ios", "ig_user_id": "123456",
                 "proxy_country": "UA"})
            self.assertEqual(proxy_row["locale"], "uk_UA")
            self.assertEqual(proxy_row["locale_source_detail"],
                             "proxy_geo.country")
            self.assertEqual(
                proxy_row["timezone_offset"],
                str(timezone_offset_for("uk_UA", "UA")))
            self.assertEqual(proxy_row["timezone_source"], "proxy_geo.country")

            neutral_row = self._native_startup_trace(
                root, "neutral-default",
                {"platform": "ios", "ig_user_id": "123456"})
            self.assertEqual(neutral_row["locale_source_detail"], "default")
            self.assertEqual(neutral_row["locale_source_detail"], "default")
            self.assertEqual(neutral_row["timezone_offset"],
                             str(timezone_offset_for("en_US", "")))
            self.assertEqual(neutral_row["timezone_source"],
                             "locale_country.default")

    def test_cookie_redaction_keeps_following_json_header_separate(self):
        malformed = 'Cookie=[REDACTED]"X-MID":"present"'
        safe = http_log.mask_trace_text(malformed)
        self.assertEqual(safe, 'Cookie=[REDACTED] "X-MID":"present"')
        self.assertNotIn("cookie-value-secret", safe)

    def test_worker_trace_masks_bare_handles_and_email_addresses(self):
        http_log.set_trace_enabled(True)
        http_log.trace_event(
            "worker.step",
            message="подписка на @private_handle и user@example.test")
        serialized = self.records[-1][1]
        self.assertNotIn("private_handle", serialized)
        self.assertNotIn("user@example.test", serialized)
        self.assertIn("@[REDACTED]", serialized)

    def test_request_trace_keeps_wire_schema_not_credentials_or_profile_values(self):
        http_log.set_trace_enabled(True)
        params = {
            "media_type": "2",
            "upload_id": "UPLOAD-4242",
            "retry_context": '{"num_step_auto_retry":0}',
            "xsharing_user_ids": '["PERSONAL-USER-ID"]',
        }
        url = ("https://i.instagram.com/api/v1/users/778899/info/"
               "?user_id=778899&email=private%40example.test"
               "&api-key=URL-API-KEY-SECRET")
        http_log.trace_http_request(
            "POST", url,
            headers={
                "Authorization": "Bearer IGT:2:AUTH-SECRET",
                "Cookie": "sessionid=COOKIE-SECRET; csrftoken=CSRF-SECRET",
                "ig-u-ds-user-id": "ACCOUNT-PRIVATE-ID",
                "X-MID": "MID-PRIVATE-ID",
                "X-IG-Device-ID": "DEVICE-PRIVATE-ID",
                "X-IG-Family-Device-ID": "FAMILY-DEVICE-PRIVATE-ID",
                "Content-Type": "application/json",
                "X-Instagram-Rupload-Params": json.dumps(
                    params, separators=(",", ":")),
            },
            json_body={"username": "private_user",
                       "email": "private@example.test",
                       "biography": "private biography"},
            request_id="trace-request-42")

        row = json.loads(self.records[-1][1])
        serialized = self.records[-1][1]
        self.assertEqual(row["event"], "http.request")
        self.assertEqual(row["request_id"], "trace-request-42")
        self.assertEqual(row["auth_mode"], "igt2")
        self.assertEqual(row["request_cookie_names"], ["csrftoken", "sessionid"])
        self.assertEqual(row["request_header_values"]["x-ig-device-id"],
                         "present")
        self.assertEqual(
            row["request_header_values"]["x-ig-family-device-id"], "present")
        self.assertTrue(row["wire_cookie_header_present"])
        self.assertEqual(row["wire_cookie_names"], ["csrftoken", "sessionid"])
        self.assertEqual(row["jar_cookie_names"], [])
        self.assertTrue(row["sessionid_cookie_present"])
        self.assertIn("UPLOAD-4242", row["upload_ids"])
        self.assertTrue(row["retry_context_present"])
        self.assertTrue(row["xsharing_user_ids_present"])
        self.assertEqual(row["xsharing_user_ids_count"], 1)
        self.assertIn("/users/[REDACTED]/", row["url"])
        for secret in ("AUTH-SECRET", "COOKIE-SECRET", "CSRF-SECRET",
                       "ACCOUNT-PRIVATE-ID", "MID-PRIVATE-ID",
                       "DEVICE-PRIVATE-ID", "FAMILY-DEVICE-PRIVATE-ID",
                       "private_user",
                       "private@example.test", "private biography",
                       "PERSONAL-USER-ID", "778899",
                       "URL-API-KEY-SECRET"):
            self.assertNotIn(secret, serialized)

    def test_requests_response_hash_uses_pre_request_authorization_snapshot(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        old_auth = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "old-request-session"})
        new_auth = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "new-response-session"})
        headers = {"Authorization": old_auth}

        def request_callable():
            # Model a transport that normalizes/mutates the caller's mapping.
            headers["Authorization"] = new_auth
            return SimpleNamespace(
                status_code=403, url=url,
                headers={"ig-set-authorization": new_auth},
                text='{"status":"fail","message":"login_required"}')

        http_log.trace_requests_call(
            "POST", url, request_callable, headers=headers)
        rows = [json.loads(line) for _level, line, _task_id in self.records]
        request = next(row for row in rows if row["event"] == "http.request")
        response = next(row for row in rows if row["event"] == "http.response")
        state = next(item for item in response["response_set_header_states"]
                     if item["header"] == "ig-set-authorization")
        self.assertEqual(state["old_sha8"],
                         hashlib.sha256(old_auth.encode()).hexdigest()[:8])
        self.assertEqual(state["new_sha8"],
                         hashlib.sha256(new_auth.encode()).hexdigest()[:8])
        self.assertEqual(request["request_id"], response["request_id"])
        serialized = "\n".join(line for _level, line, _task_id in self.records)
        self.assertNotIn(old_auth, serialized)
        self.assertNotIn(new_auth, serialized)
        self.assertNotIn("old-request-session", serialized)
        self.assertNotIn("new-response-session", serialized)

    def test_ios_session_response_hash_uses_pre_request_authorization_snapshot(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        old_auth = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "old-ios-request-session"})
        new_auth = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "new-ios-response-session"})
        raw = SimpleNamespace(
            status_code=403, url=url, reason="Forbidden", http_version=2,
            headers={"Content-Type": "application/json",
                     "ig-set-authorization": new_auth},
            content=b'{"status":"fail","message":"login_required"}',
            text='{"status":"fail","message":"login_required"}',
            encoding="utf-8")
        session = tls.IosSession(proxy="http://127.0.0.1:1")

        def respond(method, request_url, **kwargs):
            self.assertEqual(method, "POST")
            self.assertEqual(request_url, url)
            wire_headers = kwargs["headers"]
            self.assertEqual(wire_headers.get("Authorization"), old_auth)
            # Simulate mutation by the transport after request bytes are chosen.
            wire_headers["Authorization"] = new_auth
            return raw

        session._session.request = respond
        try:
            session.request("POST", url, headers={"Authorization": old_auth})
        finally:
            session.close()

        rows = [json.loads(line) for _level, line, _task_id in self.records]
        request = next(row for row in rows if row["event"] == "http.request")
        response = next(row for row in rows if row["event"] == "http.response")
        state = next(item for item in response["response_set_header_states"]
                     if item["header"] == "ig-set-authorization")
        self.assertEqual(state["old_sha8"],
                         hashlib.sha256(old_auth.encode()).hexdigest()[:8])
        self.assertEqual(state["new_sha8"],
                         hashlib.sha256(new_auth.encode()).hexdigest()[:8])
        self.assertEqual(request["request_id"], response["request_id"])
        serialized = "\n".join(line for _level, line, _task_id in self.records)
        self.assertNotIn(old_auth, serialized)
        self.assertNotIn(new_auth, serialized)
        self.assertNotIn("old-ios-request-session", serialized)
        self.assertNotIn("new-ios-response-session", serialized)

    def test_cookie_diagnostic_distinguishes_wire_header_from_cookie_jar(self):
        http_log.set_trace_enabled(True)
        jar = SimpleNamespace(get_dict=lambda: {
            "sessionid": "JAR-SESSION-SECRET",
            "csrftoken": "JAR-CSRF-SECRET",
        })
        http_log.trace_http_request(
            "POST", "https://i.instagram.com/api/v1/example/",
            headers={"Content-Type": "application/json"},
            cookie_jar=jar, request_id="trace-cookie-source-split")
        row = json.loads(self.records[-1][1])
        self.assertFalse(row["wire_cookie_header_present"])
        self.assertEqual(row["wire_cookie_names"], [])
        self.assertEqual(row["jar_cookie_names"], ["csrftoken", "sessionid"])
        self.assertEqual(row["request_cookie_names"], ["csrftoken", "sessionid"])
        serialized = self.records[-1][1]
        self.assertNotIn("JAR-SESSION-SECRET", serialized)
        self.assertNotIn("JAR-CSRF-SECRET", serialized)

    def test_request_body_safe_values_normalize_serialized_booleans(self):
        http_log.set_trace_enabled(True)
        http_log.trace_http_request(
            "POST", "https://i.instagram.com/api/v1/example/",
            headers={
                "Content-Type": "application/json",
                "X-Instagram-Rupload-Params": json.dumps({
                    "source_type": "False"}),
            },
            json_body={"use_fbuploader": "True"},
            request_id="trace-boolean-values")

        row = json.loads(self.records[-1][1])
        safe_values = row["request_body_safe_values"]
        self.assertEqual(safe_values["use_fbuploader"], "true")
        self.assertEqual(safe_values["source_type"], "false")
        self.assertNotIn('"True"', json.dumps(safe_values))
        self.assertNotIn('"False"', json.dumps(safe_values))

    def test_trace_urls_redact_userinfo_key_paths_and_secret_query_values(self):
        http_log.set_trace_enabled(True)
        private_values = ("USER-INFO-PRIVATE", "URL-PATH-KEY-PRIVATE",
                          "QUERY-KEY-PRIVATE", "query@example.test",
                          "private_handle")
        http_log.trace_http_request(
            "GET",
            "https://USER-INFO-PRIVATE%3APASS@api.example.test/"
            "key/URL-PATH-KEY-PRIVATE?key=QUERY-KEY-PRIVATE"
            "&q=query%40example.test&target=%40private_handle")
        row = json.loads(self.records[-1][1])
        self.assertIn("https://api.example.test/", row["url"])
        self.assertIn("/key/[REDACTED]", row["url"])
        for private_value in private_values:
            self.assertNotIn(private_value, self.records[-1][1])

        rotation_secret = "ROTATION-PATH-PRIVATE"
        http_log.trace_http_request(
            "GET", f"https://rotate.example.test/rotate/{rotation_secret}")
        rotation_url = json.loads(self.records[-1][1])["url"]
        self.assertIn("/rotate/[REDACTED]", rotation_url)
        self.assertNotIn(rotation_secret, rotation_url)

    def test_transport_error_masks_private_values_echoed_inside_urls(self):
        http_log.set_trace_enabled(True)
        http_log.trace_http_response(
            "r-url-error", "GET", "https://i.instagram.com/api/v1/profile/",
            status=0,
            error=("connection failed for "
                   "https://i.instagram.com/api/v1/users/PRIVATE-USER-123/"
                   "?user_id=PRIVATE-USER-123&api-key=PRIVATE-API-KEY"))
        row = json.loads(self.records[-1][1])
        self.assertIn("/users/[REDACTED]/", row["error"])
        self.assertNotIn("PRIVATE-USER-123", row["error"])
        self.assertNotIn("PRIVATE-API-KEY", row["error"])

    def test_rupload_response_logs_only_status_and_upload_id_match(self):
        http_log.set_trace_enabled(True)
        private_upload_id = "RUPLOAD-ID-PRIVATE-731"
        headers = {"X-Instagram-Rupload-Params": json.dumps({
            "upload_id": private_upload_id,
        })}
        self.assertEqual(http_log._request_upload_id(headers),
                         private_upload_id)
        line = http_log.trace_http_response(
            "r-rupload-ok", "POST",
            "https://i.instagram.com/rupload_igphoto/entity-name",
            status=200, headers={"Content-Type": "application/json"},
            request_upload_id=private_upload_id,
            body=json.dumps({"status": "ok", "upload_id": private_upload_id}))
        row = json.loads(line)
        self.assertEqual(row["response_body_policy"],
                         "rupload_ack_safe_summary")
        self.assertEqual(row["response_body_summary"], {
            "body_kind": "rupload_response", "status": "ok",
            "upload_id_type": "string", "upload_id_matched": True,
        })
        self.assertNotIn(private_upload_id, line)

        fail_line = http_log.trace_http_response(
            "r-rupload-fail", "POST",
            "https://i.instagram.com/rupload_igphoto/entity-name",
            status=200, request_upload_id=private_upload_id,
            body=json.dumps({"status": "fail",
                             "upload_id": "DIFFERENT-PRIVATE-UPLOAD"}))
        failed = json.loads(fail_line)
        self.assertEqual(failed["response_body_summary"]["status"], "fail")
        self.assertFalse(failed["response_body_summary"]["upload_id_matched"])
        self.assertNotIn("DIFFERENT-PRIVATE-UPLOAD", fail_line)
        self.assertEqual(self.records[-1][0], "warn")

        hostile_status = http_log.rupload_response_summary(
            {"status": "token=PRIVATE-STATUS-SECRET",
             "upload_id": private_upload_id},
            request_upload_id=private_upload_id)
        self.assertEqual(hostile_status["status"], "other")
        self.assertNotIn("PRIVATE-STATUS-SECRET", json.dumps(hostile_status))

    def test_current_user_trace_includes_only_allowlisted_blocking_flags(self):
        http_log.set_trace_enabled(True)
        payload = {
            "status": "ok",
            "user": {
                "pk": "CURRENT-USER-PRIVATE",
                "username": "private-user-name",
                "email": "private-user@example.test",
                "blocked_by_viewer": True,
                "is_blocked": False,
                "is_daily_limit_blocking": 1,
                "is_restricted_by_viewer": "true",
                "has_anonymous_profile_picture": True,
                "is_business": True,
                "is_private": 0,
                "is_verified": 1,
                "is_verified_by_mv4b": True,
                "has_legacy_bb_pending_profile_picture_update": "true",
                "has_mv4b_pending_profile_picture_update": False,
                "is_mv4b_biz_asset_profile_locked": True,
                "is_mv4b_max_profile_edit_reached": False,
                "is_mv4b_application_matured_for_profile_edit": "true",
                "account_type": 2,
                "timezone_offset": -21600,
                "timezone_name": "Europe/Belgrade",
                "last_seen_timezone": "Europe/Belgrade",
                "profile_edit_params": {
                    "biography": "profile bio must not be logged",
                    "email": "profile@example.test",
                    "has_anonymous_profile_picture": True,
                    "is_business": True,
                    "is_private": False,
                    "is_verified_by_mv4b": "true",
                    "has_legacy_bb_pending_profile_picture_update": 1,
                    "has_mv4b_pending_profile_picture_update": False,
                    "is_mv4b_biz_asset_profile_locked": True,
                    "is_mv4b_max_profile_edit_reached": False,
                    "is_mv4b_application_matured_for_profile_edit": 1,
                    "account_type": 2,
                    "last_seen_timezone": "Europe/Belgrade",
                    "private_internal_flag": "secret-value",
                },
                "unrelated_internal_flag": "private-value",
            },
        }
        line = http_log.trace_http_response(
            "r-current-user", "GET",
            "https://i.instagram.com/api/v1/accounts/current_user/?edit=true",
            status=200, body=json.dumps(payload))
        row = json.loads(line)
        summary = row["response_body_summary"]
        self.assertEqual(row["response_body_policy"], "profile_values_omitted")
        self.assertEqual(summary["blocking_flags"], {
            "blocked_by_viewer": True,
            "is_blocked": False,
            "is_daily_limit_blocking": True,
            "is_restricted_by_viewer": True,
            "has_anonymous_profile_picture": True,
            "is_business": True,
            "is_private": False,
            "is_verified": True,
            "is_verified_by_mv4b": True,
            "has_legacy_bb_pending_profile_picture_update": True,
            "has_mv4b_pending_profile_picture_update": False,
            "is_mv4b_biz_asset_profile_locked": True,
            "is_mv4b_max_profile_edit_reached": False,
            "is_mv4b_application_matured_for_profile_edit": True,
            "account_type": 2,
            "timezone_offset": -21600,
            "timezone_name": "Europe/Belgrade",
            "last_seen_timezone": "Europe/Belgrade",
        })
        self.assertEqual(summary["profile_edit_params"], {
            "keys": [
                "account_type", "biography", "email",
                "has_anonymous_profile_picture",
                "has_legacy_bb_pending_profile_picture_update",
                "has_mv4b_pending_profile_picture_update",
                "is_business", "is_mv4b_application_matured_for_profile_edit",
                "is_mv4b_biz_asset_profile_locked",
                "is_mv4b_max_profile_edit_reached", "is_private",
                "is_verified_by_mv4b", "last_seen_timezone",
            ],
            "boolean_values": [
                {"key": "has_anonymous_profile_picture", "value": True},
                {"key": "has_legacy_bb_pending_profile_picture_update",
                 "value": True},
                {"key": "has_mv4b_pending_profile_picture_update",
                 "value": False},
                {"key": "is_business", "value": True},
                {"key": "is_mv4b_application_matured_for_profile_edit",
                 "value": True},
                {"key": "is_mv4b_biz_asset_profile_locked", "value": True},
                {"key": "is_mv4b_max_profile_edit_reached", "value": False},
                {"key": "is_private", "value": False},
                {"key": "is_verified_by_mv4b", "value": True},
            ],
        })
        for private_value in (
                "CURRENT-USER-PRIVATE", "private-user-name",
                "private-user@example.test", "private-value",
                "profile bio must not be logged", "profile@example.test",
                "secret-value", "private_internal_flag"):
            self.assertNotIn(private_value, line)

    def test_signed_body_trace_distinguishes_boolean_from_string_scalar(self):
        http_log.set_trace_enabled(True)
        endpoint = "https://i.instagram.com/api/v1/accounts/change_profile_picture/"

        for use_fbuploader, expected_type in ((True, "boolean"),
                                             ("true", "string")):
            signed = "SIGNATURE." + json.dumps(
                {"upload_id": "UPLOAD-TRACE",
                 "use_fbuploader": use_fbuploader}, separators=(",", ":"))
            body = urlencode({"signed_body": signed})
            line = http_log.trace_http_request(
                "POST", endpoint,
                headers={"Content-Type":
                         "application/x-www-form-urlencoded; charset=UTF-8"},
                data=body)
            row = json.loads(line)
            self.assertEqual(
                row["request_body_safe_values"]["use_fbuploader"], "true")
            self.assertEqual(
                row["request_body_safe_value_types"]["use_fbuploader"],
                expected_type)

    def test_multipart_trace_keeps_only_part_names_and_file_mime(self):
        http_log.set_trace_enabled(True)
        boundary = "BOUNDARY-AVATAR-TRACE"
        body = b"".join((
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="_uid"\r\n\r\n',
            b"123456-PRIVATE-UID\r\n",
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="_uuid"\r\n\r\n',
            b"DEVICE-PRIVATE-UUID\r\n",
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="device_id"\r\n\r\n',
            b"PHONE-PRIVATE-ID\r\n",
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="profile_pic"; '
            b'filename="private-avatar.jpg"\r\n'
            b"Content-Type: image/jpeg\r\n\r\n",
            b"JPEG-PHOTO-BYTES-PRIVATE\r\n",
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="private_internal_field"\r\n\r\n',
            b"MULTIPART-FIELD-NAME-SECRET\r\n",
            f"--{boundary}--\r\n".encode(),
        ))
        line = http_log.trace_http_request(
            "POST",
            "https://i.instagram.com/api/v1/accounts/change_profile_picture/",
            headers={"Content-Type":
                     f"multipart/form-data; boundary={boundary}"},
            data=body)
        row = json.loads(line)
        self.assertEqual(row["multipart_part_names"], [
            "_uid", "_uuid", "device_id", "profile_pic"])
        self.assertEqual(row["multipart_file_content_type"], "image/jpeg")
        for private_value in (
                "123456-PRIVATE-UID", "DEVICE-PRIVATE-UUID",
                "PHONE-PRIVATE-ID", "private-avatar.jpg",
                "JPEG-PHOTO-BYTES-PRIVATE", "private_internal_field",
                "MULTIPART-FIELD-NAME-SECRET"):
            self.assertNotIn(private_value, line)

    def test_success_json_is_schema_only_and_error_body_is_full_masked(self):
        http_log.set_trace_enabled(True)
        success = {
            "status": "ok",
            "user": {"username": "profile-name", "email": "private@example.test"},
            "items": [{"id": "public-value", "title": "private title"}],
            "upload_id": "response-upload-private-value",
        }
        http_log.trace_http_response(
            "r-success", "GET", "https://i.instagram.com/api/v1/feed/",
            status=200, headers={"Content-Type": "application/json"},
            body=json.dumps(success))
        success_row = json.loads(self.records[-1][1])
        self.assertEqual(success_row["response_body_policy"],
                         "compact_json_schema_no_values")
        success_serialized = self.records[-1][1]
        for private_value in ("profile-name", "private@example.test",
                              "public-value", "private title",
                              "response-upload-private-value"):
            self.assertNotIn(private_value, success_serialized)
        self.assertIn("user.username", success_row["response_body_summary"]["json_keys"])
        self.assertEqual(success_row["response_body_summary"]["array_fields"],
                         ["items"])

        long_error = "diagnostic-" + ("x" * 3000)
        error_body = json.dumps({
            "status": "fail", "message": "login_required",
            "authorization": "Bearer ERROR-AUTH-SECRET",
            "api_key": "ERROR-API-KEY-SECRET",
            "private_key": "ERROR-PRIVATE-KEY-SECRET",
            "xsharing_user_ids": ["ERROR-PERSONAL-USER-ID"],
            "email": "error@example.test", "username": "error-account",
            "diagnostic": long_error,
        })
        http_log.trace_http_response(
            "r-error", "POST", "https://i.instagram.com/api/v1/login/",
            status=403, headers={"Content-Type": "application/json"},
            body=error_body)
        error_row = json.loads(self.records[-1][1])
        self.assertEqual(error_row["response_body_policy"],
                         "full_masked_error_body")
        self.assertGreater(len(error_row["response_body"]), 2000)
        self.assertIn("login_required", error_row["response_body"])
        self.assertIn(long_error, error_row["response_body"])
        for private_value in ("ERROR-AUTH-SECRET", "ERROR-API-KEY-SECRET",
                              "ERROR-PRIVATE-KEY-SECRET",
                              "ERROR-PERSONAL-USER-ID", "error@example.test",
                              "error-account", "Bearer "):
            self.assertNotIn(private_value, self.records[-1][1])

        long_500_error = "server-diagnostic-" + ("y" * 9000) + "-TAIL-500"
        http_log.trace_http_response(
            "r-error-500", "POST", "https://i.instagram.com/api/v1/upload/",
            status=500, headers={"Content-Type": "application/json"},
            body=json.dumps({"message": "internal_server_error",
                             "diagnostic": long_500_error}))
        error_500_row = json.loads(self.records[-1][1])
        self.assertEqual(error_500_row["status"], 500)
        self.assertEqual(error_500_row["response_body_policy"],
                         "full_masked_error_body")
        self.assertGreater(len(error_500_row["response_body"]), 8192)
        self.assertIn(long_500_error, error_500_row["response_body"])
        self.assertEqual(len(self.records), 3)

    def test_current_user_edit_response_exposes_only_structure_and_field_states(self):
        http_log.set_trace_enabled(True)
        profile = {
            "status": "ok",
            "user": {
                "pk": "987654", "username": "private_user",
                "first_name": "Private Name", "biography": "Private bio",
                "external_url": "https://private.example/",
                "email": "private@example.test", "phone_number": "+381600000",
                "gender": 2,
            },
        }
        http_log.trace_http_response(
            "r-profile", "GET",
            "https://i.instagram.com/api/v1/accounts/current_user/?edit=true",
            status=200, headers={"Content-Type": "application/json"},
            body=json.dumps(profile))
        row = json.loads(self.records[-1][1])
        summary = row["response_body_summary"]
        self.assertEqual(row["response_body_policy"], "profile_values_omitted")
        self.assertEqual(summary["user_field_states"], {
            "username": "present", "first_name": "present",
            "full_name": "missing", "biography": "present",
            "external_url": "present", "email": "present",
            "phone_number": "present", "gender": "present",
        })
        self.assertEqual(summary["name_source"], "first_name")
        for private_value in ("987654", "private_user", "Private Name",
                              "Private bio", "private@example.test",
                              "+381600000", "private.example"):
            self.assertNotIn(private_value, self.records[-1][1])

    def test_edit_profile_responses_never_log_profile_values(self):
        http_log.set_trace_enabled(True)
        private_values = (
            "edit-private-user", "Edit Private Name", "Edit Private Bio",
            "edit-private@example.test", "+381601234567",
            "https://edit-private.example/",
        )
        payload = {
            "status": "ok",
            "user": {
                "pk": "edit-private-pk", "username": private_values[0],
                "first_name": private_values[1], "biography": private_values[2],
                "email": private_values[3], "phone_number": private_values[4],
                "external_url": private_values[5],
            },
        }
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        self.assertTrue(http_log.is_edit_profile_url(url))
        self.assertTrue(http_log.is_profile_edit_url(url))
        self.assertFalse(http_log.is_edit_profile_url(
            "https://i.instagram.com/api/v1/accounts/edit_profile_extra/"))

        for status in (200, 400):
            http_log.trace_http_response(
                f"r-edit-profile-{status}", "POST", url, status=status,
                final_url=url, headers={"Content-Type": "application/json"},
                body=json.dumps(payload))
            row = json.loads(self.records[-1][1])
            self.assertEqual(row["response_body_policy"],
                             "profile_values_omitted")
            self.assertEqual(row["response_body_summary"]["body_kind"],
                             "edit_profile_response")
            self.assertIn("first_name",
                          row["response_body_summary"]["user_keys"])
            for value in private_values + ("edit-private-pk",):
                self.assertNotIn(value, self.records[-1][1])

        from kraken.tls import NativeHttpError
        response = SimpleNamespace(
            status_code=400, reason="Bad Request", url=url,
            text=json.dumps(payload))
        native_error = NativeHttpError(response)
        self.assertIn("edit_profile_response", str(native_error))
        for value in private_values + ("edit-private-pk",):
            self.assertNotIn(value, str(native_error))

        from kraken import tls
        client = tls.NativeIosClient.__new__(tls.NativeIosClient)
        client.private = SimpleNamespace(
            proxy="", cookies=SimpleNamespace(get_dict=lambda: {}))
        client.headers = tls.CaseInsensitiveDict()
        client.build_url = lambda _path: url
        client._known_proxy_exit_ip = lambda: ""
        with patch.object(http_log, "record") as record, \
                self.assertLogs("kraken.tls", level="ERROR") as captured:
            client._diag_line(
                "POST", "/api/v1/accounts/edit_profile/", {}, response)
        safe_body = record.call_args.kwargs["body"]
        self.assertIn("edit_profile_response", safe_body)
        self.assertNotIn("edit-private-user", safe_body)
        for value in private_values + ("edit-private-pk",):
            self.assertNotIn(value, "\n".join(captured.output))

    def test_edit_profile_error_diagnostics_and_set_header_states_are_safe(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        payload = {
            "status": "fail",
            "message": "login_required",
            "error_title": "Login required",
            "error_body": "The profile update was rejected.",
            "logout_reason": 2,
            "logout_expectedness": "unexpected",
            "user": {"username": "private-edit-user",
                     "biography": "private-edit-bio"},
        }
        response_headers = {
            "Ig-Set-Authorization": "Bearer PRIVATE-IGT-AUTH-SECRET",
            "ig-set-ig-u-ds-user-id": "PRIVATE-USER-ID-SECRET",
            "ig-set-ig-u-rur": "",
            "x-ig-set-ig-u-shbid": "PRIVATE-SHBID-SECRET",
        }
        http_log.trace_http_response(
            "r-edit-diagnostics", "POST", url, status=403,
            headers=response_headers, body=json.dumps(payload))

        row = json.loads(self.records[-1][1])
        self.assertEqual(row["response_body_policy"], "profile_values_omitted")
        self.assertEqual(row["response_diagnostics"], {
            "http_status": 403,
            "status": "fail",
            "error_type": None,
            "message": "login_required",
            "feedback_title": None,
            "feedback_message": None,
            "error_title": "Login required",
        })
        states = {item["header"]: item for item in
                  row["response_set_header_states"]}
        self.assertEqual(states["ig-set-authorization"]["state"],
                         "present(len=30)")
        self.assertEqual(states["ig-set-authorization"]["state_action"],
                         "updated")
        self.assertEqual(states["x-ig-set-authorization"]["state"], "absent")
        self.assertEqual(states["ig-set-ig-u-ds-user-id"]["state"], "present")
        self.assertEqual(states["ig-set-ig-u-ds-user-id"]["state_action"],
                         "updated")
        self.assertEqual(states["ig-set-ig-u-rur"]["state"], "empty")
        self.assertEqual(states["ig-set-ig-u-rur"]["state_action"],
                         "empty_ignored_state_retained")
        self.assertEqual(states["x-ig-set-ig-u-shbid"]["state"], "present")
        self.assertNotIn("value", states["ig-set-ig-u-ds-user-id"])
        serialized = self.records[-1][1]
        for secret in ("PRIVATE-IGT-AUTH-SECRET", "PRIVATE-USER-ID-SECRET",
                       "PRIVATE-SHBID-SECRET", "private-edit-user",
                       "private-edit-bio"):
            self.assertNotIn(secret, serialized)

    def test_sso_routing_header_state_is_tristate_and_value_free(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        cases = (
            ("absent", {}, "absent", "unchanged"),
            ("empty", {"ig-set-use-auth-header-for-sso": ""},
             "empty", "empty_ignored_state_retained"),
            ("present", {"x-ig-set-use-auth-header-for-sso": "1"},
             "present", "updated"),
        )
        for label, headers, expected_state, expected_action in cases:
            line = http_log.trace_http_response(
                f"r-sso-state-{label}", "POST", url, status=400,
                headers=headers,
                body='{"status":"fail","message":"login_required"}')
            row = json.loads(line)
            states = {item["header"]: item for item in
                      row["response_set_header_states"]}
            name = ("x-ig-set-use-auth-header-for-sso"
                    if label == "present" else
                    "ig-set-use-auth-header-for-sso")
            self.assertEqual(states[name]["state"], expected_state)
            self.assertEqual(states[name]["state_action"], expected_action)
            self.assertNotIn('"value"', line)
            if label == "present":
                self.assertNotIn('"1"', line)

    def test_ig_set_authorization_header_state_is_tristate_and_value_free(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        cases = (
            ("absent", None, "absent", "unchanged"),
            ("empty", "", "empty", "empty_ignored_state_retained"),
            ("present", "Bearer IGT:2:HEADER-SECRET", "present(len=26)",
             "updated"),
        )
        for request_id, value, expected_state, expected_action in cases:
            headers = ({} if value is None
                       else {"ig-set-authorization": value})
            http_log.trace_http_response(
                f"r-auth-state-{request_id}", "POST", url, status=403,
                headers=headers,
                body=json.dumps({"status": "fail",
                                 "message": "login_required"}))
            row = json.loads(self.records[-1][1])
            state = next(item for item in row["response_set_header_states"]
                         if item["header"] == "ig-set-authorization")
            self.assertEqual(state["state"], expected_state)
            self.assertEqual(state["state_action"], expected_action)
            self.assertNotIn("HEADER-SECRET", self.records[-1][1])
            self.assertNotIn("value", state)

    def test_response_diagnostics_mask_free_text_identity_and_credentials(self):
        payload = {
            "status": "fail",
            "message": "Rejected for user@example.test",
            "error_title": "username=private-diagnostic-user",
            "error_body": (
                "phone_number=38160000000 Bearer IGT:2:DIAGNOSTIC-SECRET"),
            "logout_reason": 2,
            "logout_expectedness": "unexpected",
        }

        summary = http_log.response_diagnostics_summary(
            payload,
            url="https://i.instagram.com/api/v1/accounts/edit_profile/",
            http_status=403)
        serialized = json.dumps(summary, ensure_ascii=False)

        for private_value in (
                "user@example.test", "private-diagnostic-user",
                "38160000000", "DIAGNOSTIC-SECRET"):
            self.assertNotIn(private_value, serialized)
        self.assertEqual(summary["message"], "Rejected for [REDACTED]")
        self.assertEqual(summary["error_title"], "username=[REDACTED]")
        for excluded in ("error_body", "logout_reason", "logout_expectedness"):
            self.assertNotIn(excluded, summary)

    def test_response_trace_records_x_fb_debug_presence_without_value(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/example/"
        private_debug_value = "X-FB-DEBUG-PRIVATE-VALUE"
        for request_id, headers, expected in (
                ("debug-present", {"X-Fb-Debug": private_debug_value}, True),
                ("debug-absent", {}, False)):
            line = http_log.trace_http_response(
                request_id, "GET", url, status=200,
                headers=headers, body='{"status":"ok"}')
            row = json.loads(line)
            self.assertIs(row["has_x_fb_debug"], expected)
            self.assertNotIn("response_x_fb_debug", row)
            self.assertNotIn("x-fb-debug", row["response_header_values"])
            self.assertNotIn(private_debug_value, line)

    def test_non_profile_success_diagnostics_omit_logout_private_fields(self):
        http_log.set_trace_enabled(True)
        url = "https://i.instagram.com/api/v1/accounts/current_user/"
        http_log.trace_http_response(
            "r-logout-success", "GET", url, status=200,
            body=json.dumps({"status": "fail", "message": "session rejected",
                             "logout_reason": 7,
                             "error_title": "Action blocked",
                             "error_body": "Server diagnostic",
                             "logout_expectedness": "expected"}))
        row = json.loads(self.records[-1][1])
        self.assertEqual(row["response_diagnostics"], {
            "http_status": 200,
            "status": "fail",
            "error_type": None,
            "message": "session rejected",
            "feedback_title": None,
            "feedback_message": None,
            "error_title": "Action blocked",
        })

    def test_requests_wrapper_emits_linked_events_with_millisecond_timestamps(self):
        http_log.set_trace_enabled(True)
        url = "https://api.example.test/v1/ping"
        response = SimpleNamespace(
            status_code=200, url=url,
            headers={"Content-Type": "application/json"},
            text='{"status":"ok","value":"must-not-be-recorded"}')
        returned = http_log.trace_requests_call(
            "GET", url, lambda: response,
            headers={"Authorization": "Bearer CALL-SECRET"})
        self.assertIs(returned, response)
        self.assertEqual(len(self.records), 2)
        request_row, response_row = [json.loads(record[1])
                                     for record in self.records]
        self.assertEqual(request_row["event"], "http.request")
        self.assertEqual(response_row["event"], "http.response")
        self.assertEqual(request_row["request_id"], response_row["request_id"])
        self.assertRegex(request_row["ts"], r"^\d{4}-\d\d-\d\dT.+\.\d{3}[+-]\d\d:\d\d$")
        self.assertNotIn("CALL-SECRET", self.records[0][1])
        self.assertNotIn("must-not-be-recorded", self.records[1][1])

    def test_proxy_precheck_request_is_traced_without_proxy_or_geo_values(self):
        http_log.set_trace_enabled(True)
        private_values = (
            "PROXY-USER-PRIVATE", "PROXY-PASSWORD-PRIVATE", "203.0.113.42",
            "Belgrade Private City", "Private ISP Name")
        response_payload = {
            "status": "success", "query": private_values[2],
            "country": "Serbia", "countryCode": "RS",
            "city": private_values[3], "isp": private_values[4],
            "org": "Private Organization", "as": "AS64500 Private ASN",
        }
        response_text = json.dumps(response_payload)
        response = SimpleNamespace(
            status_code=200, url="http://ip-api.com/json/",
            headers={"Content-Type": "application/json"},
            text=response_text, json=lambda: response_payload,
            raise_for_status=lambda: None)
        fake_requests = SimpleNamespace(
            get=lambda *args, **kwargs: response)
        missing = object()
        previous_requests = sys.modules.get("requests", missing)
        previous_module = sys.modules.get("kraken.proxy_precheck", missing)
        package = sys.modules["kraken"]
        previous_package_module = getattr(package, "proxy_precheck", missing)
        proxy_precheck = None
        previous_precheck_requests = missing
        sys.modules["requests"] = fake_requests
        try:
            proxy_precheck = importlib.import_module("kraken.proxy_precheck")
            previous_precheck_requests = getattr(
                proxy_precheck, "requests", missing)
            proxy_precheck.requests = fake_requests
            result = proxy_precheck.check_proxy(
                "http://PROXY-USER-PRIVATE:PROXY-PASSWORD-PRIVATE@"
                "proxy.example:8080", timeout_seconds=2)
            self.assertEqual(result["status"], "online")
        finally:
            if proxy_precheck is not None:
                if previous_precheck_requests is missing:
                    try:
                        del proxy_precheck.requests
                    except AttributeError:
                        pass
                else:
                    proxy_precheck.requests = previous_precheck_requests
            if previous_module is missing:
                sys.modules.pop("kraken.proxy_precheck", None)
            else:
                sys.modules["kraken.proxy_precheck"] = previous_module
            if previous_package_module is missing:
                try:
                    delattr(package, "proxy_precheck")
                except AttributeError:
                    pass
            else:
                package.proxy_precheck = previous_package_module
            if previous_requests is missing:
                sys.modules.pop("requests", None)
            else:
                sys.modules["requests"] = previous_requests

        self.assertEqual(len(self.records), 2)
        request_row, response_row = [json.loads(record[1])
                                     for record in self.records]
        self.assertEqual(request_row["event"], "http.request")
        self.assertNotIn("PROXY-USER-PRIVATE", request_row["proxy"])
        self.assertNotIn("PROXY-PASSWORD-PRIVATE", request_row["proxy"])
        self.assertEqual(response_row["response_body_policy"],
                         "compact_json_schema_no_values")
        for private_value in private_values + (
                "Private Organization", "Private ASN"):
            self.assertNotIn(private_value, "\\n".join(
                record[1] for record in self.records))

    def test_remote_totp_and_telegram_http_values_are_never_traced(self):
        http_log.set_trace_enabled(True)
        secret = "JBSWY3DPEHPK3PXP"
        otp = "123456"
        totp_url = f"https://2fa.live/tok/{secret}"
        totp_response = SimpleNamespace(
            status_code=200, url=totp_url,
            headers={"Content-Type": "application/json"},
            text=json.dumps({"token": otp}),
            json=lambda: {"token": otp})
        bot_token = "BOT-TOKEN-PRIVATE-123456"
        chat_id = "CHAT-ID-PRIVATE-98765"
        personal_message = "notice for alice@example.test"
        bot_response = SimpleNamespace(
            status_code=200,
            url=f"https://api.telegram.org/bot{bot_token}/sendMessage",
            headers={"Content-Type": "application/json"},
            text='{"ok":true,"result":{"message_id":42}}')
        fake_requests = SimpleNamespace(
            get=lambda *args, **kwargs: totp_response,
            post=lambda *args, **kwargs: bot_response)
        missing = object()
        previous_requests = sys.modules.get("requests", missing)
        previous_totp = sys.modules.get("kraken.totp", missing)
        previous_telegram = sys.modules.get("kraken.telegram_bot", missing)
        totp_module = None
        telegram_module = None
        previous_totp_requests = missing
        previous_telegram_requests = missing
        sys.modules["requests"] = fake_requests
        try:
            from kraken import totp
            totp_module = totp
            previous_totp_requests = getattr(totp_module, "requests", missing)
            totp_module.requests = fake_requests
            result = totp.generate_remote(secret, service="2fa.live")
            self.assertEqual(result["code"], otp)

            from kraken.telegram_bot import TelegramNotifier
            telegram_module = sys.modules.get("kraken.telegram_bot")
            if telegram_module is not None:
                previous_telegram_requests = getattr(
                    telegram_module, "requests", missing)
                telegram_module.requests = fake_requests
            notifier = TelegramNotifier(bot_token, chat_id, enabled=True)
            self.assertTrue(notifier.send(personal_message, markdown=False))
        finally:
            for module, previous_requests_module in (
                    (totp_module, previous_totp_requests),
                    (telegram_module, previous_telegram_requests)):
                if module is None:
                    continue
                if previous_requests_module is missing:
                    try:
                        del module.requests
                    except AttributeError:
                        pass
                else:
                    module.requests = previous_requests_module
            if previous_requests is missing:
                sys.modules.pop("requests", None)
            else:
                sys.modules["requests"] = previous_requests
            if previous_totp is missing:
                sys.modules.pop("kraken.totp", None)
            else:
                sys.modules["kraken.totp"] = previous_totp
            if previous_telegram is missing:
                sys.modules.pop("kraken.telegram_bot", None)
            else:
                sys.modules["kraken.telegram_bot"] = previous_telegram

        trace_text = "\n".join(record[1] for record in self.records)
        for private_value in (secret, otp, bot_token, chat_id,
                              personal_message, "alice@example.test"):
            self.assertNotIn(private_value, trace_text)
        self.assertIn("/tok/[REDACTED]", trace_text)
        self.assertIn("sendMessage", trace_text)

    def test_store_log_sinks_redact_private_and_credential_values(self):
        http_log.set_trace_enabled(True)
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-store-log-redaction-") as td:
            store = Store(Path(td) / "state.db")
            try:
                task_id = store.create_task(0, "log redaction")
                messages = (
                    "follow @private_handle and private@example.test",
                    json.dumps({
                        "username": "private_json_user",
                        "biography": "private biography",
                        "email": "json-private@example.test",
                        "phone_number": "+381600000",
                    }, separators=(",", ":")),
                    ("Authorization: Bearer IGT:2:PRIVATE-TOKEN "
                     "proxy=http://proxy-user:PROXY-PASSWORD@proxy.example:8080 "
                     "Cookie: sessionid=PRIVATE-SESSION; csrftoken=PRIVATE-CSRF"),
                )
                account_id = store.add_account(
                    "audit_user", "audit_user", status_detail=messages[1])
                self.assertNotIn("private_json_user",
                                 store.account(account_id)["status_detail"])
                creative_id = store.add_creative(
                    "audit.mp4", "/tmp/audit.mp4", "audit-file-hash")
                job_id = store.add_job(account_id, creative_id)
                for message in messages:
                    store.update_account(account_id, status_detail=message)
                    status_detail = store.account(account_id)["status_detail"]
                    store.finish_job(job_id, "failed", error=message)
                    job_error = store.job(job_id)["error"]
                    for private_value in (
                            "private_handle", "private@example.test",
                            "private_json_user", "private biography",
                            "json-private@example.test", "+381600000",
                            "PRIVATE-TOKEN", "PRIVATE-SESSION", "PRIVATE-CSRF",
                            "PROXY-PASSWORD"):
                        self.assertNotIn(private_value, status_detail)
                        self.assertNotIn(private_value, job_error)

                with store.task_context(task_id):
                    for message in messages:
                        store.step(None, message, stage="audit", level="warn")
                        store.task_log(task_id, "warn", message)
                        store.log(None, "warn", message)

                step_text = "\n".join(
                    row["message"] for row in store.steps(20))
                task_text = "\n".join(
                    row["message"] for row in store.task_logs(task_id))
                event_text = "\n".join(
                    row["message"] for row in store.events(20))
                for private_value in (
                        "private_handle", "private@example.test",
                        "private_json_user", "private biography",
                        "json-private@example.test", "+381600000",
                        "PRIVATE-TOKEN", "PRIVATE-SESSION", "PRIVATE-CSRF",
                        "PROXY-PASSWORD"):
                    with self.subTest(value=private_value):
                        for sink_text in (step_text, task_text, event_text):
                            self.assertNotIn(private_value, sink_text)
                for sink_text in (step_text, task_text, event_text):
                    self.assertIn("@[REDACTED]", sink_text)
                    self.assertIn("[REDACTED]", sink_text)

                # Trace rows were already field-sanitized by trace_event. Keep
                # their exact JSON, including numeric account IDs, in sync
                # with the append-only trace file.
                trace_line = http_log.trace_event(
                    "test.store_sink", account_id=123,
                    message="trace @private_handle")
                store.task_log(task_id, "info", trace_line, is_trace=True)
                self.assertEqual(store.task_logs(task_id)[-1]["message"],
                                 trace_line)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_trace_step_is_untruncated_and_task_sink_appends_full_file(self):
        http_log.set_trace_enabled(True)
        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-trace-test-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            lock = threading.RLock()
            try:
                task_id = store.create_task(0, "trace test")
                trace_dir = root / "data" / "logs"

                def sink(level, message, tid=None):
                    if not tid or not store.task(tid):
                        return
                    store.task_log(tid, level, message,
                                   is_detail=1, is_trace=True)
                    trace_dir.mkdir(parents=True, exist_ok=True)
                    with lock, (trace_dir / f"trace_job_{tid}.log").open(
                            "a", encoding="utf-8", newline="\n") as stream:
                        stream.write(message + "\n")

                http_log.set_trace_sink(sink)
                message = "worker-detail-" + ("y" * 5000)
                store.trace_step(None, message, stage="upload", task_id=task_id)
                worker_row = json.loads(
                    store.task_logs(task_id)[0]["message"])
                self.assertEqual(worker_row["event"], "worker.step")
                self.assertEqual(worker_row["message"], message)
                trace_file = trace_dir / f"trace_job_{task_id}.log"
                self.assertEqual(trace_file.read_text(encoding="utf-8"),
                                 store.task_logs(task_id)[0]["message"] + "\n")
                self.assertGreater(len(store.task_logs(task_id)[0]["message"]),
                                   5000)
            finally:
                store.close()
                Store._ACTIVE = previous_active


if __name__ == "__main__":
    unittest.main()
