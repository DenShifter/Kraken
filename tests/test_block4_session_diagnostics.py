"""Block 4 regressions: session-check cadence and safe 400 diagnostics."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, media, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind, classify_exception  # noqa: E402


class Block4SessionDiagnosticsTests(unittest.TestCase):
    def test_reels_do_not_force_current_user_between_posts(self):
        compatible = media.Probe(
            width=720, height=1280, duration=4, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        with tempfile.TemporaryDirectory(prefix="kr-block4-reels-") as tmp:
            video = Path(tmp) / "video.mp4"
            video.write_bytes(b"source-video")
            engine = ApiEngine.__new__(ApiEngine)
            engine.account = {}
            engine.account_name = "session-test"
            engine.settings = {
                "cover_enabled": "0",
                "ios_transcode_wait_min": 0,
                "ios_transcode_wait_max": 0,
            }
            engine._logged_in = True
            engine.max_retries = 1
            engine.verify = False
            engine.upload_mode = "clip"
            engine.cl = SimpleNamespace()
            engine.step = Mock()
            engine.save = Mock()
            engine.check_session = Mock()
            engine._egress_locale_profile = {}
            success = {
                "status": "ok", "media_id": "123456_7890",
                "media_code": "REEL-CODE",
            }

            with patch.object(
                    media, "prepare_reels_video",
                    return_value=(video, compatible, False)), \
                    patch("kraken.ios_upload.publish_reels",
                          return_value=success) as publish:
                first = engine.upload(video, "first")
                second = engine.upload(video, "second")

        self.assertEqual(first.media_code, "REEL-CODE")
        self.assertEqual(second.media_code, "REEL-CODE")
        self.assertEqual(publish.call_count, 2)
        engine.check_session.assert_not_called()

    def test_startup_soft_check_still_reads_current_user_without_fresh_proof(self):
        engine = ApiEngine.__new__(ApiEngine)
        engine.account_name = "startup-test"
        engine._kraken_soft_check_error = None
        client = SimpleNamespace(
            _current_user_live_within_ttl=Mock(return_value=False),
            get_current_user=Mock(return_value={
                "user": {"pk": "123456", "username": "startup-user"}}),
        )
        engine.cl = client

        result = engine.soft_check()

        self.assertTrue(result["ok"])
        self.assertEqual(result["user"]["pk"], "123456")
        client.get_current_user.assert_called_once_with()

    def test_rupload_401_triggers_one_post_failure_current_user_check(self):
        compatible = media.Probe(
            width=720, height=1280, duration=4, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        error_body = '{"status":"fail","message":"unauthorized"}'
        response = SimpleNamespace(
            status_code=401, reason="Unauthorized",
            url="https://i.instagram.com/rupload_igvideo/ENTITY-PRIVATE-ID",
            text=error_body, headers={},
        )
        rupload_error = tls.NativeHttpError(response)
        rupload_error._kraken_rupload_endpoint = "rupload_igvideo"
        generic_403 = tls.NativeHttpError(SimpleNamespace(
            status_code=403, reason="Forbidden",
            url="https://i.instagram.com/rupload_igvideo/ENTITY-PRIVATE-ID",
            text='{"message":"request rejected"}',
        ))
        generic_403._kraken_rupload_endpoint = "rupload_igvideo"
        self.assertFalse(ApiEngine._is_rupload_login_rejection(generic_403))
        control = SimpleNamespace(
            status_code=200, text='{"user":{"pk":"123456"}}',
            headers={},
            json=Mock(return_value={
                "status": "ok",
                "user": {"pk": "123456", "username": "session-user"},
            }),
        )
        client = SimpleNamespace(
            state={"www_claim": "0"}, headers={}, user_id="123456",
            private=None, request=Mock(return_value=control),
            _save_state=Mock(), _capture_state_headers=Mock(),
            _kraken_current_user_live=True,
            _kraken_current_user_id="123456",
            _kraken_current_user_checked_at=123.0,
        )
        with tempfile.TemporaryDirectory(prefix="kr-block4-auth-") as tmp:
            video = Path(tmp) / "video.mp4"
            video.write_bytes(b"source-video")
            engine = ApiEngine.__new__(ApiEngine)
            engine.account = {"username": "session-user"}
            engine.account_name = "session-user"
            engine.settings = {
                "cover_enabled": "0",
                "ios_transcode_wait_min": 0,
                "ios_transcode_wait_max": 0,
            }
            engine._logged_in = True
            engine.max_retries = 1
            engine.verify = False
            engine.upload_mode = "clip"
            engine.cl = client
            engine.step = Mock()
            engine.save = Mock()
            engine.check_session = Mock()
            engine._egress_locale_profile = {}

            with patch.object(
                    media, "prepare_reels_video",
                    return_value=(video, compatible, False)), \
                    patch("kraken.ios_upload.publish_reels",
                          side_effect=rupload_error) as publish:
                with self.assertRaises(EngineError) as raised:
                    engine.upload(video, "caption")

        self.assertEqual(publish.call_count, 1)
        client.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")
        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        engine.check_session.assert_not_called()

    def test_http_classification_requires_suspension_evidence(self):
        def rejected(payload, status=400):
            response = SimpleNamespace(
                status_code=status, reason="HTTP error",
                url="https://i.instagram.com/api/v1/accounts/current_user/?edit=true",
                text=json.dumps(payload, ensure_ascii=False),
            )
            return classify_exception(tls.NativeHttpError(response))

        checkpoint = rejected({
            "status": "fail", "message": "challenge_required",
            "challenge": {"url": "https://www.instagram.com/challenge/"},
        })
        self.assertEqual(checkpoint.kind, ErrorKind.CHALLENGE)

        challenge_key_only = rejected({
            "status": "fail", "challenge": {"opaque": "not a suspension code"},
        })
        self.assertEqual(challenge_key_only.kind, ErrorKind.CHALLENGE)
        self.assertNotEqual(challenge_key_only.kind, ErrorKind.BANNED)

        rate_limit = rejected({
            "status": "fail", "error_type": "rate_limit_error",
            "challenge": {"context": "not proof of suspension"},
        })
        self.assertEqual(rate_limit.kind, ErrorKind.THROTTLE)

        rate_limit_status = rejected({
            "message": "challenge_required",
        }, status=429)
        self.assertEqual(rate_limit_status.kind, ErrorKind.CHALLENGE)

        status_only_429 = rejected({}, status=429)
        self.assertEqual(status_only_429.kind, ErrorKind.THROTTLE)

        login_rejection = rejected({
            "message": "login_required",
        }, status=429)
        self.assertEqual(login_rejection.kind, ErrorKind.SESSION)

        # A concrete structured account code remains authoritative even when
        # the HTTP envelope also carries a rate-limit status.
        structured_suspension = rejected({
            "status": "fail", "error_type": "account_suspended",
            "challenge": {"context": "optional"},
        }, status=429)
        self.assertEqual(structured_suspension.kind, ErrorKind.BANNED)
        explicit_suspended_code = rejected({"error_type": "suspended"})
        self.assertEqual(explicit_suspended_code.kind, ErrorKind.BANNED)

        suspended_path = rejected({
            "status": "fail", "message": "challenge_required",
            "challenge_api_path": "/api/v1/accounts/suspended/?context=secret",
            "challenge": {"url": "/challenge/"},
        })
        self.assertEqual(suspended_path.kind, ErrorKind.BANNED)

        incidental_word = rejected({
            "status": "fail",
            "message": "This request mentions suspended state but is malformed",
        })
        self.assertEqual(incidental_word.kind, ErrorKind.UNKNOWN)
        self.assertEqual(rejected({"message": "suspended"}).kind,
                         ErrorKind.UNKNOWN)
        self.assertEqual(
            classify_exception(RuntimeError("suspended")).kind,
            ErrorKind.UNKNOWN)

        forbidden_only = rejected({}, status=403)
        self.assertNotEqual(forbidden_only.kind, ErrorKind.BANNED)

    def test_http_400_diagnostics_and_trace_omit_secrets_and_personal_data(self):
        secrets = (
            "PRIVATE-USERNAME", "private@example.test", "38160000000",
            "PRIVATE-SESSION-TOKEN", "PRIVATE-COOKIE", "QUERY-TOKEN",
            "987654321",
        )
        payload = {
            "status": "fail",
            "error_type": "checkpoint_required",
            "challenge_type": "verification",
            "challenge": {
                "challenge_api_path": (
                    "/api/v1/challenge/987654321/?challenge_context=QUERY-TOKEN"),
            },
            "message": (
                "challenge_required username=PRIVATE-USERNAME "
                "private@example.test phone_number=+38160000000 "
                "Bearer IGT:2:PRIVATE-SESSION-TOKEN"),
            "feedback_title": "Confirm user_id is 987654321",
            "authorization": "Bearer PRIVATE-SESSION-TOKEN",
            "cookie": "sessionid=PRIVATE-COOKIE",
            "user": {"pk": "987654321", "username": "PRIVATE-USERNAME"},
        }
        url = ("https://i.instagram.com/api/v1/users/987654321/info/"
               "?token=QUERY-TOKEN")
        summary = http_log.http_error_diagnostics_summary(
            payload, url=url, http_status=400)
        serialized_summary = json.dumps(summary, ensure_ascii=False)
        for private_value in secrets:
            self.assertNotIn(private_value, serialized_summary)
        self.assertEqual(summary["http_status"], 400)
        self.assertEqual(summary["endpoint"], "/api/v1/users/[redacted]/info/")
        self.assertEqual(summary["challenge_api_path"],
                         "/api/v1/challenge/[redacted]/")
        self.assertEqual(summary["error_type"], "checkpoint_required")
        self.assertIn("challenge_required", summary["message"])
        self.assertEqual(set(summary), {
            "http_status", "endpoint", "status", "error_type", "challenge_type",
            "message", "feedback_title", "challenge_api_path",
        })

        previous_trace = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        traces = []
        try:
            http_log.set_trace_enabled(True)
            http_log.set_trace_sink(
                lambda _level, line, _task_id=None: traces.append(line))
            line = http_log.trace_http_response(
                "block4-400", "GET", url, status=400,
                headers={"Content-Type": "application/json"},
                body=json.dumps(payload, ensure_ascii=False))
            row = json.loads(line)
            self.assertEqual(row["response_diagnostics"], summary)
            self.assertNotIn("response_body", row)
            self.assertEqual(row["response_body_policy"], "error_diagnostics_only")
            self.assertEqual(row["response_body_summary"]["response_diagnostics"],
                             summary)
            trace_text = json.dumps(row, ensure_ascii=False)
            for private_value in secrets:
                self.assertNotIn(private_value, trace_text)
            self.assertEqual(len(traces), 1)
        finally:
            http_log.set_trace_enabled(previous_trace)
            http_log.set_trace_sink(previous_sink)

        response = SimpleNamespace(
            status_code=400, reason="Bad Request", url=url,
            text=json.dumps(payload, ensure_ascii=False))
        native_error = tls.NativeHttpError(response)
        error_text = str(native_error)
        for private_value in secrets:
            self.assertNotIn(private_value, error_text)
        self.assertIn("HTTP 400", error_text)
        self.assertIn("checkpoint_required", error_text)
        self.assertNotIn("PRIVATE-SESSION-TOKEN", error_text)


if __name__ == "__main__":
    unittest.main()
