"""Credential masking tests for HTTP failure diagnostics."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, tls  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.store import Store  # noqa: E402


class _RawResponse:
    def __init__(self, status: int, text: str, headers=None):
        self.status_code = status
        self.reason = {403: "Forbidden", 500: "Internal Server Error"}.get(
            status, "OK")
        self.url = ""
        self.headers = {"content-type": "application/json", **(headers or {})}
        self.content = text.encode("utf-8")
        self.encoding = "utf-8"
        self.http_version = 3


class HttpLogRedactionTests(unittest.TestCase):
    def test_native_avatar_flag_is_safe_to_trace_and_cookie_suppression_is_truthful(self):
        body = tls.encode_signed_form({
            "upload_id": "BIND-TRACE-1", "use_fbuploader": True})
        headers = {"Content-Type": tls.FORM_CONTENT_TYPE,
                   "Authorization": "Bearer IGT:2:trace-token"}
        shape = http_log._request_body_shape(data=body, headers=headers)
        self.assertEqual(shape["request_body_safe_values"]["use_fbuploader"],
                         "true")

        old_enabled = http_log.is_trace_enabled()
        old_sink = http_log._trace_sink
        http_log.set_trace_enabled(True)
        http_log.set_trace_sink(None)
        try:
            line = http_log.trace_http_request(
                "POST", "https://i.instagram.com/api/v1/accounts/change_profile_picture/",
                headers=headers, data=body, cookie_jar=None)
        finally:
            http_log.set_trace_enabled(old_enabled)
            http_log.set_trace_sink(old_sink)
        row = json.loads(line)
        self.assertFalse(row["has_cookie"])
        self.assertEqual(row["request_cookie_names"], [])
        self.assertEqual(row["request_body_safe_values"]["use_fbuploader"],
                         "true")
        self.assertNotIn("trace-token", line)

    def test_json_error_body_retains_reason_but_masks_secret_fields(self):
        body = (
            '{"message":"login_required","authorization":"Bearer IGT:2:SECRET",'
            '"sessionid":"SIDSECRET","x-ig-www-claim":"hmac.CLAIMSECRET",'
            '"signature":"SIGNATURESECRET","api_key":"APIKEYSECRET"}')

        safe = http_log.mask_secrets(body)

        self.assertIn("login_required", safe)
        self.assertIn('"authorization":"[REDACTED]"', safe)
        self.assertIn('"sessionid":"[REDACTED]"', safe)
        self.assertIn('"x-ig-www-claim":"[REDACTED]"', safe)
        self.assertIn('"signature":"[REDACTED]"', safe)
        self.assertIn('"api_key":"[REDACTED]"', safe)
        for secret in ("SECRET", "SIDSECRET", "CLAIMSECRET",
                       "SIGNATURESECRET", "APIKEYSECRET", "Bearer IGT:2:"):
            self.assertNotIn(secret, safe)

    def test_plain_text_cookie_bearer_and_hmac_values_are_masked(self):
        body = ("Authorization: Bearer IGT:2:SECRET "
                "x-ig-www-claim=hmac.CLAIMSECRET "
                "Cookie: sessionid=SIDSECRET; csrftoken=CSRFSECRET "
                "proxy=http://proxy-user:PROXY-PASSWORD@proxy.example:8080")

        safe = http_log.mask_secrets(body)

        self.assertIn("Authorization: [REDACTED]", safe)
        self.assertIn("Cookie: [REDACTED]", safe)
        self.assertIn("x-ig-www-claim=[REDACTED]", safe)
        for secret in ("SECRET", "SIDSECRET", "CSRFSECRET", "CLAIMSECRET",
                       "PROXY-PASSWORD"):
            self.assertNotIn(secret, safe)
        proxy_error = http_log.mask_secrets(
            "connection to http://proxy-user:PROXY-PASSWORD@proxy.example:8080 failed")
        self.assertIn("http://[REDACTED]@proxy.example:8080", proxy_error)
        self.assertNotIn("PROXY-PASSWORD", proxy_error)

    def test_non_secret_raw_body_is_preserved_verbatim(self):
        body = '{"message":"login_required","status":"fail"}'
        self.assertEqual(http_log.mask_secrets(body), body)

    def test_engine_error_masks_embedded_credentials_and_keeps_classifier_text(self):
        error = EngineError(
            '{"message":"login_required","authorization":"Bearer SECRET"}',
            ErrorKind.PROXY)

        self.assertIn("login_required", str(error))
        self.assertNotIn("SECRET", str(error))
        self.assertEqual(error.kind, ErrorKind.PROXY)

    def test_native_http_error_masks_implicit_response_body(self):
        response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            text='{"message":"login_required","sessionid":"SESSION-SECRET"}')

        error = tls.NativeHttpError(response)

        self.assertIn("login_required", str(error))
        self.assertNotIn("SESSION-SECRET", str(error))

    def test_tls_log_text_helper_masks_response_and_redirect_content(self):
        safe = tls._safe_log_text(
            'response: {"sessionid":"SESSION-SECRET",'
            '"authorization":"Bearer BEARER-SECRET"}')

        self.assertIn("response", safe)
        self.assertNotIn("SESSION-SECRET", safe)
        self.assertNotIn("BEARER-SECRET", safe)

    def test_record_masks_secrets_in_exception_text(self):
        line = http_log.record(
            "POST", "https://i.instagram.com/api/v1/example/", force=True,
            error='failed: {"authorization":"Bearer ERROR-SECRET"}')

        self.assertIn("failed", line)
        self.assertNotIn("ERROR-SECRET", line)

    def test_authorization_trace_keeps_scheme_without_token_prefix(self):
        line = http_log.record(
            "POST", "https://i.instagram.com/api/v1/example/", force=True,
            headers={"Authorization": "IGT:2:AUTH-SECRET-VALUE"})

        self.assertIn("auth_prefix=IGT:2", line)
        self.assertNotIn("AUTH-SECRET-VALUE", line)

        opaque = http_log.record(
            "POST", "https://i.instagram.com/api/v1/example/", force=True,
            headers={"Authorization": "OPAQUE-SECRET-AUTH"})
        self.assertIn("auth_prefix=token", opaque)
        self.assertNotIn("OPAQUE-SECRET-AUTH", opaque)

    def test_rur_values_are_redacted_from_legacy_diagnostics(self):
        rur_value = "PRIVATE-RUR-VALUE"
        url = "https://i.instagram.com/rupload_igphoto/ENTITY"
        request_line = http_log.request_line(
            "POST", url, headers={"ig-u-rur": rur_value})
        self.assertIn("ig-u-rur=present", request_line)
        self.assertNotIn(rur_value, request_line)

        detail_line = http_log.record(
            "POST", url, status=403,
            headers={"ig-u-rur": rur_value},
            context={"ig-u-rur": rur_value}, force=True)
        self.assertIn("ig-u-rur=present", detail_line)
        self.assertNotIn(rur_value, detail_line)

    def test_private_device_and_account_headers_are_presence_only(self):
        headers = {
            "X-IG-Device-ID": "DEVICE-ID-PRIVATE",
            "X-IG-Family-Device-ID": "FAMILY-DEVICE-ID-PRIVATE",
            "X-MID": "MID-PRIVATE",
            "ig-u-ds-user-id": "DS-USER-ID-PRIVATE",
        }
        secrets = tuple(value for value in headers.values())
        for redact_private_values in (False, True):
            rendered = http_log._headers_line(
                headers, redact_private_values=redact_private_values)
            for secret in secrets:
                self.assertNotIn(secret, rendered)
            for name in ("X-IG-Device-ID", "X-IG-Family-Device-ID",
                         "X-MID", "ig-u-ds-user-id"):
                self.assertIn(f"{name}=present", rendered)

        request_line = http_log.request_line(
            "POST", "https://i.instagram.com/rupload_igphoto/ENTITY",
            headers=headers)
        for secret in secrets:
            self.assertNotIn(secret, request_line)
        self.assertIn("X-Mid=present", request_line)

        detailed = http_log.record(
            "POST", "https://i.instagram.com/api/v1/accounts/edit_profile/",
            headers=headers,
            context={
                "auth_mode": "igt2",
                "response_set_header_states": http_log.response_set_header_states(
                    {"ig-set-u-rur": "RVA,PRIVATE-RUR"}),
            },
            force=True)
        for secret in secrets:
            self.assertNotIn(secret, detailed)
        for name in ("X-IG-Device-ID", "X-IG-Family-Device-ID",
                     "X-MID", "ig-u-ds-user-id"):
            self.assertIn(f"{name}=present", detailed)
        self.assertIn("auth_mode=igt2 · response_set_header_states=", detailed)

    def test_403_detail_masks_private_headers_and_keeps_cookie_separator(self):
        headers = {
            "X-IG-Device-ID": "DEVICE-403-PRIVATE",
            "X-IG-Family-Device-ID": "FAMILY-403-PRIVATE",
            "X-MID": "MID-403-PRIVATE",
            "ig-u-ds-user-id": "DS-USER-403-PRIVATE",
            "Cookie": "sessionid=COOKIE-403-PRIVATE",
        }
        states = http_log.response_set_header_states({
            "ig-set-authorization": "Bearer RESPONSE-AUTH-PRIVATE",
            "ig-set-u-rur": "RVA,RESPONSE-RUR-PRIVATE",
        })
        # Reproduce the legacy concatenation that used to make the response
        # state marker disappear when the detailed line was redacted.
        error = ('Cookie=[REDACTED]"response_set_header_states":'
                 + json.dumps(states, separators=(",", ":")))
        line = http_log.record(
            "POST", "https://i.instagram.com/api/v1/accounts/edit_profile/",
            status=403, headers=headers,
            context={"auth_mode": "igt2", "has_cookie": True,
                     "response_set_header_states": states},
            error=error, force=True)

        for secret in (
                "DEVICE-403-PRIVATE", "FAMILY-403-PRIVATE", "MID-403-PRIVATE",
                "DS-USER-403-PRIVATE", "COOKIE-403-PRIVATE",
                "RESPONSE-AUTH-PRIVATE", "RESPONSE-RUR-PRIVATE"):
            self.assertNotIn(secret, line)
        for name in ("X-IG-Device-ID", "X-IG-Family-Device-ID",
                     "X-MID", "ig-u-ds-user-id"):
            self.assertIn(f"{name}=present", line)
        self.assertIn("Cookie=[REDACTED] \"response_set_header_states\":", line)
        self.assertIn("response_set_header_states=", line)
        self.assertIn("ig-set-u-rur", line)

    def test_rupload_params_are_not_cut_by_header_or_store_log_limits(self):
        params = '{"media_type":"1","upload_id":"' + ("UPLOAD-" * 300) + '"}'
        line = http_log.record(
            "POST", "https://i.instagram.com/rupload_igphoto/ENTITY",
            headers={"x-instagram-rupload-params": params}, force=True)
        self.assertIn("x-instagram-rupload-params=", line.lower())
        self.assertIn(params, line)
        self.assertGreater(len(line), 1000)

        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-http-log-") as td:
            store = Store(Path(td) / "state.db")
            try:
                task_id = store.create_task(0, "HTTP diagnostic")
                store.log(None, "warn", line)
                self.assertEqual(store.events(1)[0]["message"], line)
                store.step(None, line, stage="upload", task_id=task_id)
                self.assertEqual(store.steps(1)[0]["message"], line)
                self.assertEqual(store.task_logs(task_id)[0]["message"], line)

                # Ordinary event messages retain their existing storage cap.
                store.log(None, "info", "x" * 1200)
                self.assertEqual(len(store.events(1)[0]["message"]), 1000)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_redirect_http_diagnostics_are_not_truncated_by_store(self):
        previous_active = Store._ACTIVE
        previous_trace = http_log.is_trace_enabled()
        with tempfile.TemporaryDirectory(prefix="kraken-redirect-log-") as td:
            store = Store(Path(td) / "state.db")
            try:
                http_log.set_trace_enabled(False)
                task_id = store.create_task(0, "HTTP redirect diagnostics")
                expected = []
                with patch.object(http_log.log, "info"):
                    for status in (301, 302, 303, 307, 308):
                        marker = f"redirect-diagnostic-tail-{status}"
                        body = ('{"message":"redirect","detail":"'
                                + ("x" * 3000)
                                + f'","tail":"{marker}"}}')
                        line = http_log.record(
                            "GET", "https://i.instagram.com/api/v1/redirect/",
                            status=status, body=body, force=True)
                        self.assertGreater(len(line), 2000)
                        self.assertIn(marker, line)
                        expected.append(line)
                        store.step(None, line, stage="http", level="warn",
                                   task_id=task_id)

                stored_steps = {row["message"] for row in store.steps(10)}
                stored_task_logs = {
                    row["message"] for row in store.task_logs(task_id)}
                for line in expected:
                    self.assertIn(line, stored_steps)
                    self.assertIn(line, stored_task_logs)
            finally:
                store.close()
                Store._ACTIVE = previous_active
                http_log.set_trace_enabled(previous_trace)

    def test_http_diagnostics_are_routed_to_the_active_task_log(self):
        from kraken import api

        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-http-task-log-") as td:
            store = Store(Path(td) / "state.db")
            try:
                task_id = store.create_task(0, "HTTP task diagnostic")
                params = ('{"media_type":"1","upload_id":"'
                          + ("UPLOAD-" * 300) + '"}')
                with patch.object(api, "store", store):
                    with store.task_context(task_id):
                        line = http_log.record(
                            "POST",
                            "https://i.instagram.com/rupload_igphoto/ENTITY",
                            headers={"X-Instagram-Rupload-Params": params},
                            status=403,
                            body='{"message":"login_required"}', force=True)
                    self.assertGreater(len(line), 1000)
                    self.assertEqual(store.events(1)[0]["message"], line)
                    task_logs = store.task_logs(task_id)
                    self.assertEqual(len(task_logs), 1)
                    self.assertEqual(task_logs[0]["message"], line)
                    self.assertEqual(task_logs[0]["is_detail"], 1)

                    # An explicit inactive context must not leak this line to
                    # the previous task, while the event feed stays enabled.
                    with store.task_context(0):
                        other = http_log.record(
                            "GET", "https://i.instagram.com/api/v1/ping/",
                            force=True)
                    self.assertEqual(len(store.task_logs(task_id)), 1)
                    self.assertEqual(store.events(1)[0]["message"], other)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi not installed")
    def test_native_http_failures_emit_one_complete_system_record(self):
        previous_enabled = http_log.is_enabled()
        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._sink
        previous_active = Store._ACTIVE
        store = None
        client = None
        try:
            with tempfile.TemporaryDirectory(prefix="kraken-http-failure-") as td:
                store = Store(Path(td) / "state.db")
                task_id = store.create_task(0, "HTTP failure diagnostics")
                records = []

                def sink(level, message):
                    records.append((level, message))
                    store.log(None, level, message)
                    current = store.current_task_id()
                    if current:
                        store.task_log(current, level, message, is_detail=1)

                http_log.set_sink(sink)
                http_log.set_trace_enabled(False)
                http_log.set_enabled(True)
                client = tls.NativeIosClient(
                    Path(td) / "session.json",
                    account={"username": "http-failure-test", "platform": "ios"},
                    proxy="http://127.0.0.1:8080")
                responses = []
                for status, message in ((403, "login_required"),
                                        (500, "internal_server_error")):
                    marker = f"full-diagnostic-tail-{status}"
                    body = json.dumps({
                        "message": message,
                        "authorization": "Bearer HTTP-DIAG-AUTH-SECRET",
                        "www_claim": "hmac.HTTP-DIAG-CLAIM-SECRET",
                        "diagnostic": "x" * 9000,
                        "tail": marker,
                    }, separators=(",", ":"))
                    responses.append((marker, _RawResponse(status, body)))

                def respond(_method, url, **_kwargs):
                    _marker, response = responses.pop(0)
                    response.url = url
                    return response

                client.private._session.request = respond
                with (store.task_context(task_id),
                      patch.object(http_log.log, "info"),
                      patch.object(tls.log, "error")):
                    for status in (403, 500):
                        with self.subTest(status=status):
                            start = len(records)
                            with self.assertRaises(tls.NativeHttpError):
                                client.request("GET", "/api/v1/diagnostic/")
                            self.assertEqual(len(records) - start, 1)
                            level, line = records[-1]
                            marker = f"full-diagnostic-tail-{status}"
                            self.assertEqual(level, "warn")
                            self.assertIn(f"HTTP {status}", line)
                            self.assertIn(marker, line)
                            self.assertNotIn("HTTP-DIAG-AUTH-SECRET", line)
                            self.assertNotIn("HTTP-DIAG-CLAIM-SECRET", line)
                            self.assertGreater(len(line), 8192)

                            event_rows = [
                                row for row in store.events(10)
                                if marker in row["message"]]
                            task_rows = [
                                row for row in store.task_logs(task_id)
                                if marker in row["message"]]
                            self.assertEqual(len(event_rows), 1)
                            self.assertEqual(len(task_rows), 1)
                            self.assertEqual(event_rows[0]["message"], line)
                            self.assertEqual(task_rows[0]["message"], line)
        finally:
            if client is not None:
                client.private.close()
            if store is not None:
                store.close()
            Store._ACTIVE = previous_active
            http_log.set_enabled(previous_enabled)
            http_log.set_trace_enabled(previous_trace)
            http_log.set_sink(previous_sink)

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi not installed")
    def test_igt2_403_login_rejection_emits_once_without_cookie_fallback(self):
        previous_enabled = http_log.is_enabled()
        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._sink
        previous_trace_sink = http_log._trace_sink
        previous_active = Store._ACTIVE
        store = None
        client = None
        records = []
        traces = []
        try:
            with tempfile.TemporaryDirectory(prefix="kraken-http-fallback-") as td:
                store = Store(Path(td) / "state.db")
                http_log.set_trace_enabled(False)
                task_id = store.create_task(0, "HTTP IGT2 rejection diagnostics")

                def sink(level, message):
                    records.append((level, message))
                    store.log(None, level, message)
                    current = store.current_task_id()
                    if current:
                        store.task_log(current, level, message, is_detail=1)

                http_log.set_sink(sink)
                http_log.set_trace_sink(
                    lambda _level, message, _task_id=None:
                    traces.append(message))
                http_log.set_enabled(True)
                client = tls.NativeIosClient(
                    Path(td) / "session.json",
                    account={"username": "http-fallback-test", "platform": "ios"},
                    proxy="http://127.0.0.1:8080")
                client._kraken_current_user_live = True
                client._kraken_current_user_checked_at = tls.time.time()
                client.state["authorization"] = "IGT:2:FALLBACK-TEST"
                client.headers["Authorization"] = "Bearer IGT:2:FALLBACK-TEST"
                cookie_values = {
                    "sessionid": "123456:COOKIE-SESSION",
                    "ds_user_id": "123456",
                    "csrftoken": "COOKIE-CSRF",
                }
                client._route_cookie_values = lambda: dict(cookie_values)
                client._auth_mode_available = lambda mode, cookie_values=None: (
                    mode in {"igt2", "cookie"})
                client._cookie_auth_matches_live_user = lambda _values: True

                status, message = 403, "login_required"
                marker = f"fallback-response-tail-{status}"
                body = json.dumps({
                    "message": message,
                    "diagnostic": "x" * 9000,
                    "tail": marker,
                }, separators=(",", ":"))
                response = _RawResponse(status, body)
                responses = [response]
                expected = [(status, marker)]

                def respond(_method, url, **_kwargs):
                    response = responses.pop(0)
                    response.url = url
                    return response

                client.private._session.request = respond
                endpoint = "/api/v1/media/configure_to_clips/?video=1"
                attempted_modes = []

                def operation(auth_mode):
                    attempted_modes.append(auth_mode)
                    options = {"_kraken_auth_mode": auth_mode}
                    if auth_mode == "cookie":
                        options["_kraken_cookie_values"] = dict(cookie_values)
                    return client.request(
                        "POST", endpoint, data=b"signed form", **options)

                http_log.set_trace_enabled(True)
                with (store.task_context(task_id),
                      patch.object(http_log.log, "info"),
                      patch.object(tls.log, "info"),
                      patch.object(tls.log, "error")):
                    with self.assertRaises(tls.NativeHttpError):
                        client._call_with_auth_fallback(
                            "POST", endpoint, operation)

                self.assertEqual(attempted_modes, ["igt2"])
                self.assertEqual(len(records), 1)
                response_traces = [
                    json.loads(message) for message in traces
                    if json.loads(message).get("event") == "http.response"]
                self.assertEqual(len(response_traces), 1)
                for status, marker in expected:
                    matching_records = [line for _level, line in records
                                        if marker in line]
                    self.assertEqual(len(matching_records), 1)
                    line = matching_records[0]
                    self.assertIn(f"HTTP {status}", line)
                    self.assertIn(marker, line)
                    self.assertGreater(len(line), 8192)

                    matching_traces = [row for row in response_traces
                                       if row["status"] == status
                                       and marker in row["response_body"]]
                    self.assertEqual(len(matching_traces), 1)
                    self.assertEqual(matching_traces[0]["response_body_policy"],
                                     "full_masked_error_body")
                    self.assertGreater(
                        len(matching_traces[0]["response_body"]), 8192)

                    event_rows = [row for row in store.events(10)
                                  if marker in row["message"]]
                    task_rows = [row for row in store.task_logs(task_id)
                                 if marker in row["message"]]
                    self.assertEqual(len(event_rows), 1)
                    self.assertEqual(len(task_rows), 1)
                    self.assertEqual(event_rows[0]["message"], line)
                    self.assertEqual(task_rows[0]["message"], line)
                self.assertFalse(responses)
        finally:
            if client is not None:
                client.private.close()
            if store is not None:
                store.close()
            Store._ACTIVE = previous_active
            http_log.set_enabled(previous_enabled)
            http_log.set_trace_enabled(previous_trace)
            http_log.set_sink(previous_sink)
            http_log.set_trace_sink(previous_trace_sink)

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi not installed")
    def test_500_configure_retry_cycle_logs_once_per_failed_response(self):
        from kraken import ios_upload

        previous_enabled = http_log.is_enabled()
        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._sink
        previous_active = Store._ACTIVE
        store = None
        client = None
        records = []
        try:
            with tempfile.TemporaryDirectory(prefix="kraken-http-retry-") as td:
                store = Store(Path(td) / "state.db")
                http_log.set_trace_enabled(False)
                task_id = store.create_task(0, "HTTP configure retry diagnostics")

                def sink(level, message):
                    records.append((level, message))
                    store.log(None, level, message)
                    current = store.current_task_id()
                    if current:
                        store.task_log(current, level, message, is_detail=1)

                http_log.set_sink(sink)
                # The forced NativeIosClient failure record still reaches the
                # sink; disabling routine detail excludes the successful retry.
                http_log.set_enabled(False)
                client = tls.NativeIosClient(
                    Path(td) / "session.json",
                    account={"username": "http-retry-test", "platform": "ios"},
                    proxy="http://127.0.0.1:8080")
                client._kraken_current_user_live = True
                client._kraken_current_user_checked_at = tls.time.time()
                client.state["authorization"] = "IGT:2:RETRY-TEST"
                client.headers["Authorization"] = "Bearer IGT:2:RETRY-TEST"
                client._auth_mode_available = lambda mode, cookie_values=None: (
                    mode == "igt2")

                expected = []
                responses = []
                for index in (1, 2):
                    marker = f"configure-retry-tail-{index}"
                    body = json.dumps({
                        "message": "Something went wrong during media publish",
                        "diagnostic": "y" * 9000,
                        "tail": marker,
                    }, separators=(",", ":"))
                    responses.append(_RawResponse(500, body))
                    expected.append(marker)
                responses.append(_RawResponse(
                    200, '{"status":"ok","media_id":"123456_20001"}'))

                def respond(_method, url, **_kwargs):
                    response = responses.pop(0)
                    response.url = url
                    return response

                client.private._session.request = respond
                with (store.task_context(task_id),
                      patch.object(ios_upload, "upload_video_native",
                                  return_value={"status": "ok"}),
                      patch.object(http_log.log, "info"),
                      patch.object(tls.log, "info"),
                      patch.object(tls.log, "error"),
                      patch.object(ios_upload.time, "sleep")):
                    result = ios_upload.publish_reels(
                        client, video_bytes=b"already-uploaded-video",
                        cover_enabled=False, caption="retry test",
                        video_meta={"width": 720, "height": 1280,
                                    "duration_sec": 4, "duration_ms": 4000},
                        upload_id="HTTP-RETRY-1", transcode_wait=(0, 0),
                        configure_attempts=3)

                self.assertEqual(result["status"], "ok")
                self.assertFalse(responses)
                self.assertEqual(len(records), 2)
                for marker in expected:
                    matching = [line for _level, line in records
                                if marker in line]
                    self.assertEqual(len(matching), 1)
                    self.assertIn("HTTP 500", matching[0])
                    self.assertGreater(len(matching[0]), 8192)
                    event_rows = [row for row in store.events(10)
                                  if marker in row["message"]]
                    task_rows = [row for row in store.task_logs(task_id)
                                 if marker in row["message"]]
                    self.assertEqual(len(event_rows), 1)
                    self.assertEqual(len(task_rows), 1)
                    self.assertEqual(event_rows[0]["message"], matching[0])
                    self.assertEqual(task_rows[0]["message"], matching[0])
        finally:
            if client is not None:
                client.private.close()
            if store is not None:
                store.close()
            Store._ACTIVE = previous_active
            http_log.set_enabled(previous_enabled)
            http_log.set_trace_enabled(previous_trace)
            http_log.set_sink(previous_sink)

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi not installed")
    def test_http_400_keeps_short_job_step_and_full_transport_trace(self):
        previous_enabled = http_log.is_enabled()
        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._sink
        previous_trace_sink = http_log._trace_sink
        previous_active = Store._ACTIVE
        store = None
        client = None
        structured = []
        traces = []
        try:
            with tempfile.TemporaryDirectory(prefix="kraken-http-400-") as td:
                store = Store(Path(td) / "state.db")
                http_log.set_trace_enabled(False)
                task_id = store.create_task(0, "HTTP 400 trace and step")

                def sink(level, message):
                    structured.append((level, message))
                    store.log(None, level, message)
                    current = store.current_task_id()
                    if current:
                        store.task_log(current, level, message, is_detail=1)

                http_log.set_sink(sink)
                http_log.set_trace_sink(
                    lambda _level, message, _task_id=None:
                    traces.append(message))
                http_log.set_enabled(True)
                client = tls.NativeIosClient(
                    Path(td) / "session.json",
                    account={"username": "http-400-test", "platform": "ios"},
                    proxy="http://127.0.0.1:8080")
                marker = "http-400-full-trace-tail"
                secret = "HTTP-400-AUTH-SECRET"
                body = json.dumps({
                    "message": "bad_request",
                    "authorization": f"Bearer {secret}",
                    "diagnostic": "x" * 9000,
                    "tail": marker,
                }, separators=(",", ":"))
                response = _RawResponse(400, body)

                def respond(_method, url, **_kwargs):
                    response.url = url
                    return response

                client.private._session.request = respond
                client._kraken_step = lambda message, stage, level: store.step(
                    None, message, stage=stage, level=level)
                http_log.set_trace_enabled(True)
                with (store.task_context(task_id),
                      patch.object(http_log.log, "info"),
                      patch.object(tls.log, "error")):
                    with self.assertRaises(tls.NativeHttpError):
                        client.request("GET", "/api/v1/diagnostic/")

                self.assertEqual(len(structured), 1)
                level, line = structured[0]
                self.assertEqual(level, "warn")
                self.assertLess(len(line), 8192)
                self.assertIn("bad_request", line)
                self.assertNotIn(marker, line)
                self.assertNotIn(secret, line)

                response_traces = [
                    json.loads(message) for message in traces
                    if json.loads(message).get("event") == "http.response"]
                self.assertEqual(len(response_traces), 1)
                trace = response_traces[0]
                self.assertEqual(trace["status"], 400)
                self.assertEqual(trace["response_body_policy"],
                                 "error_diagnostics_only")
                self.assertNotIn("response_body", trace)
                self.assertEqual(
                    trace["response_diagnostics"]["message"], "bad_request")
                self.assertNotIn(marker, json.dumps(trace))
                self.assertNotIn(secret, json.dumps(trace))

                step_rows = [row for row in store.steps(10)
                             if row["message"].startswith("HTTP 400 ")]
                self.assertEqual(len(step_rows), 1)
                self.assertEqual(step_rows[0]["level"], "warn")
                self.assertLess(len(step_rows[0]["message"]), 600)
                self.assertIn("bad_request", step_rows[0]["message"])
                self.assertNotIn(marker, step_rows[0]["message"])
                task_steps = [row for row in store.task_logs(task_id)
                              if row["message"].startswith("HTTP 400 ")]
                self.assertEqual(len(task_steps), 1)
                self.assertLess(len(task_steps[0]["message"]), 600)
                self.assertIn("bad_request", task_steps[0]["message"])
                self.assertNotIn(marker, task_steps[0]["message"])
        finally:
            if client is not None:
                client.private.close()
            if store is not None:
                store.close()
            Store._ACTIVE = previous_active
            http_log.set_enabled(previous_enabled)
            http_log.set_trace_enabled(previous_trace)
            http_log.set_sink(previous_sink)
            http_log.set_trace_sink(previous_trace_sink)

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi not installed")
    def test_www_claim_is_case_insensitive_and_missing_or_empty_keeps_saved_value(self):
        previous_enabled = http_log.is_enabled()
        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._sink
        client = None
        try:
            http_log.set_enabled(False)
            http_log.set_trace_enabled(False)
            http_log.set_sink(None)
            with tempfile.TemporaryDirectory(prefix="kraken-www-claim-") as td:
                client = tls.NativeIosClient(
                    Path(td) / "session.json",
                    account={"username": "www-claim-test", "platform": "ios"},
                    proxy="http://127.0.0.1:8080")
                responses = [
                    _RawResponse(403, '{"message":"login_required"}', {
                        "X-iG-sEt-WwW-cLaIm": "hmac.claim-from-error"}),
                    _RawResponse(200, '{"status":"ok"}'),
                    _RawResponse(200, '{"status":"ok"}', {
                        "x-iG-SeT-wWw-cLaIm": "  "}),
                    _RawResponse(200, '{"status":"ok"}', {
                        "X-IG-SET-WWW-CLAIM": "hmac.updated-case-insensitive"}),
                ]

                def respond(_method, url, **_kwargs):
                    response = responses.pop(0)
                    response.url = url
                    return response

                client.private._session.request = respond
                with self.assertRaises(tls.NativeHttpError):
                    client.request("GET", "/api/v1/claim/refresh-error/")
                self.assertEqual(
                    client.private.headers["X-IG-WWW-Claim"],
                    "hmac.claim-from-error")

                # An HTTP response without the set-claim header must not
                # replace the transport's already-saved non-empty value by 0.
                client.request("GET", "/api/v1/claim/no-header/")
                for owner in (client.headers, client.state,
                              client.private.headers):
                    key = ("www_claim" if owner is client.state
                           else "X-IG-WWW-Claim")
                    self.assertEqual(owner.get(key), "hmac.claim-from-error")

                # Empty values are ignored by the same sync path.
                client.request("GET", "/api/v1/claim/empty-header/")
                self.assertEqual(client.state["www_claim"],
                                 "hmac.claim-from-error")
                self.assertEqual(client.headers["X-IG-WWW-Claim"],
                                 "hmac.claim-from-error")

                # A non-empty header still refreshes the claim regardless of
                # the response field's capitalization.
                client.request("GET", "/api/v1/claim/new-header/")
                self.assertEqual(client.state["www_claim"],
                                 "hmac.updated-case-insensitive")
                self.assertEqual(client.headers["X-IG-WWW-Claim"],
                                 "hmac.updated-case-insensitive")

                current_user_url = (
                    "https://i.instagram.com/api/v1/accounts/current_user/")
                present = SimpleNamespace(
                    _kraken_request_url=current_user_url,
                    status_code=200,
                    headers={"X-iG-sEt-WwW-cLaIm":
                             "hmac.updated-case-insensitive"})
                with self.assertLogs("kraken.tls", level="INFO") as captured:
                    client._trace_claim_state(present)
                present_debug = "\n".join(captured.output)
                self.assertIn(
                    "fresh x-ig-set-www-claim=real_hmac(len=",
                    present_debug)
                self.assertIn("fresh_www_claim_present=yes", present_debug)
                self.assertNotIn("hmac.updated-case-insensitive", present_debug)

                absent = SimpleNamespace(
                    _kraken_request_url=current_user_url,
                    status_code=200, headers={})
                with self.assertLogs("kraken.tls", level="INFO") as captured:
                    client._trace_claim_state(absent)
                absent_debug = "\n".join(captured.output)
                self.assertIn("fresh x-ig-set-www-claim=absent", absent_debug)
                self.assertIn("fresh_www_claim_present=no", absent_debug)
                self.assertIn("saved www_claim=real_hmac(len=", absent_debug)
                self.assertNotIn("hmac.updated-case-insensitive", absent_debug)
        finally:
            if client is not None:
                client.private.close()
            http_log.set_enabled(previous_enabled)
            http_log.set_trace_enabled(previous_trace)
            http_log.set_sink(previous_sink)

    def test_curl_cffi_response_headers_are_read_safely_case_insensitively(self):
        try:
            from curl_cffi.requests import Headers
        except ImportError:
            self.skipTest("curl_cffi not installed")
        headers = Headers({
            "X-FB-Debug": "debug-wire-value",
            "WWW-Authenticate": "Bearer realm=upload",
            "X-IG-Set-Www-Claim": "hmac.claim-secret",
        })
        response = SimpleNamespace(headers=headers)

        self.assertEqual(tls._response_header_value(response, "x-fb-debug"),
                         "debug-wire-value")
        self.assertEqual(tls._response_header_value(
            response, "www-authenticate"), "Bearer realm=upload")
        self.assertEqual(tls._response_header_value(
            response, "x-ig-set-www-claim"), "hmac.claim-secret")
        self.assertEqual(
            tls._response_header_value(
                SimpleNamespace(headers={}, raw_headers=[
                    (b"X-FB-Debug", b"bytes-debug")]), "x-fb-debug"),
            "bytes-debug")


if __name__ == "__main__":
    unittest.main()
