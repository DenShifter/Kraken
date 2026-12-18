"""Credential masking tests for HTTP failure diagnostics."""
from __future__ import annotations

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


class HttpLogRedactionTests(unittest.TestCase):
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
