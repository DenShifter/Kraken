"""Offline Step 8 tests for the native iOS Reels upload pipeline.

All HTTP is served by an in-memory transport. Codec probing/transcoding tests
mock the media boundary, so this suite does not require curl_cffi or ffmpeg.
Run with: python tests/test_step8_reels_pipeline.py
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, ios_session, ios_upload, media, parser, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind, UploadResult  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402


class FakeResponse:
    def __init__(self, payload=None, *, status=200, text=None, headers=None):
        self.status_code = status
        self.reason = {200: "OK", 202: "Accepted", 400: "Bad Request",
                       412: "Precondition Failed"}.get(status, "HTTP error")
        self._payload = payload if payload is not None else {"status": "ok"}
        self.text = (text if text is not None
                     else json.dumps(self._payload, ensure_ascii=False))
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
    """Small requests-like transport; never imports/constructs curl_cffi."""

    def __init__(self, responder=None, cookies=None):
        self.headers = tls.CaseInsensitiveDict()
        self.cookies = FakeCookies(cookies)
        self.calls = []
        self.responder = responder or (
            lambda method, url, kwargs: FakeResponse())
        self.proxy = ""
        self.last_ip = ""

    def request(self, method, url, **kwargs):
        row = {
            "method": str(method).upper(),
            "url": url,
            "kwargs": kwargs,
            "cookies_at_request": self.cookies.get_dict(),
        }
        self.calls.append(row)
        response = self.responder(str(method).upper(), url, kwargs)
        response.url = url
        return response

    def _remember(self, *args, **kwargs):
        pass

    def close(self):
        pass


def igt2_token(payload):
    encoded = base64.b64encode(json.dumps(
        payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    return "Bearer IGT:2:" + encoded


def make_client(responder=None, cookies=None, token=None):
    token = token or "Bearer IGT:2:offline-test-token"
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    client.account = {"ios_token": token}
    client.state = {"authorization": token, "cookies": {},
                    "ds_user_id": "123456"}
    client.uuids = {"ds_user_id": "123456", "device_id": "device-id",
                    "phone_id": "phone-id", "guid": "device-id"}
    client.user_id = "123456"
    # Upload-pipeline unit tests begin after the account's login GET; the
    # explicit init-GET guard has dedicated regression coverage below.
    client._kraken_current_user_live = True
    client._kraken_current_user_id = "123456"
    client._kraken_current_user_checked_at = tls.time.time()
    client.headers = tls.CaseInsensitiveDict({
        "Authorization": token,
        "X-IG-App-ID": tls.NativeIosClient.APP_ID,
        "User-Agent": "Instagram 456.0.0.1.1 (iPhone; iOS 18_0; en_US)",
    })
    client.private = FakeHttpSession(responder, cookies)
    client.private.headers.update(client.headers)
    client._on_state_update = Mock()
    client._save_state = Mock()
    return client


def header(call, name):
    want = name.lower()
    for key, value in (call["kwargs"].get("headers") or {}).items():
        if str(key).lower() == want:
            return str(value)
    return ""


def signed_payload(call):
    from urllib.parse import parse_qs
    form = parse_qs(str(call["kwargs"].get("data") or ""),
                    keep_blank_values=True)
    signed = form.get("signed_body", [""])[0]
    raw = signed.split(".", 1)[1] if "." in signed else signed
    return json.loads(raw)


class Step8ReelsPipelineTests(unittest.TestCase):
    def test_auth_route_fallback_policy_honors_never_and_auth_error(self):
        client = make_client()
        response = FakeResponse({"message": "generic authorization failure"},
                                status=403)
        error = tls.NativeHttpError(response)
        self.assertFalse(client._auth_fallback_allowed(
            error, {"fallback_on": "never"}))
        self.assertTrue(client._auth_fallback_allowed(
            error, {"fallback_on": "auth_error"}))
        self.assertFalse(client._auth_fallback_allowed(
            error, {"fallback_on": "unknown-policy"}))

    def test_first_native_post_performs_current_user_init_get(self):
        def respond(method, url, _kwargs):
            if method == "GET":
                self.assertIn("/api/v1/accounts/current_user/?edit=true", url)
                return FakeResponse(
                    {"user": {"pk": "123456", "username": "ios-user"}},
                    headers={"ig-set-www-claim": "init-claim",
                             "ig-set-u-rur": "RVA,init",
                             "ig-set-x-mid": "MID-INIT"})
            return FakeResponse({"status": "ok"})

        client = make_client(responder=respond)
        client._kraken_current_user_live = False
        client.request("POST", "/api/v1/accounts/edit_profile/",
                       data="signed_body=test")

        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        post = client.private.calls[1]
        self.assertEqual(header(post, "X-IG-WWW-Claim"), "init-claim")
        self.assertEqual(header(post, "ig-u-rur"), "RVA,init")
        self.assertEqual(header(post, "X-MID"), "MID-INIT")

    def test_full_video_cover_configure_pipeline_and_rupload_schema(self):
        upload_id = "STEP8-UPLOAD-100"
        configure_payload = {
            "status": "ok",
            "media_id": "99001_123456",
            "media_code": "REELCODE8",
        }
        client = make_client(
            responder=lambda method, url, kwargs: FakeResponse(configure_payload))
        result = ios_upload.publish_reels(
            client,
            video_bytes=b"binary-mp4-data",
            cover_bytes=b"binary-jpeg-data",
            cover_enabled=True,
            caption="offline reels",
            video_meta={"width": 1080, "height": 1920,
                        "duration_sec": 12.5, "duration_ms": 12500},
            upload_id=upload_id,
            transcode_wait=(0, 0),
        )

        self.assertEqual(result, configure_payload)
        self.assertEqual(len(client.private.calls), 3)
        calls = client.private.calls
        self.assertEqual([row["method"] for row in calls], ["POST", "POST", "POST"])
        self.assertIn("/rupload_igvideo/", calls[0]["url"])
        self.assertIn("/rupload_igphoto/", calls[1]["url"])
        self.assertIn("/api/v1/media/configure_to_clips/", calls[2]["url"])

        expected_entity = f"fb_uploader_{upload_id}"
        video, cover = calls[0], calls[1]
        self.assertEqual(video["url"].rsplit("/", 1)[-1], expected_entity)
        self.assertEqual(header(video, "X-Entity-Name"), expected_entity)
        self.assertEqual(cover["url"].rsplit("/", 1)[-1], expected_entity)
        self.assertEqual(header(cover, "X-Entity-Name"), expected_entity)
        self.assertFalse(video["url"].endswith(".mp4"))
        self.assertFalse(cover["url"].endswith(".jpg"))
        configure_body = signed_payload(calls[2])
        self.assertIs(configure_body["hide_from_profile_grid"], False)
        self.assertIs(configure_body["audio_muted"], False)
        segment = configure_body["clips_segments_metadata"][
            "clips_segments"][0]
        self.assertIs(segment["is_remix"], False)
        self.assertIs(segment["has_reusable_template_asset"], False)

        self.assertIsInstance(video["kwargs"]["data"], bytes)
        self.assertIsInstance(cover["kwargs"]["data"], bytes)
        self.assertEqual(video["kwargs"]["data"], b"binary-mp4-data")
        self.assertEqual(cover["kwargs"]["data"], b"binary-jpeg-data")
        for upload_call in (video, cover):
            body = upload_call["kwargs"]["data"]
            self.assertEqual(len(body), int(header(upload_call, "X-Entity-Length")))
            self.assertEqual(len(body), int(header(upload_call, "Content-Length")))
            self.assertEqual(header(upload_call, "X-FB-HTTP-Engine"), "Liger")
            self.assertEqual(header(upload_call, "X-IG-Connection-Type"), "WIFI")
        self.assertEqual(header(video, "Offset"), "0")
        self.assertEqual(header(video, "Segment-Start-Offset"), "0")
        self.assertEqual(header(video, "Segment-Type"), "")
        self.assertTrue(header(video, "Authorization").startswith("Bearer IGT:2:"))
        for upload_call in (video, cover):
            self.assertFalse(any(
                str(name).strip().lower() == "expect"
                for name in upload_call["kwargs"]["headers"]),
                "rupload must not send an Expect header")

        video_params = json.loads(header(video, "X-Instagram-Rupload-Params"))
        for field in ("media_type", "upload_id", "upload_media_height",
                      "upload_media_width", "upload_media_duration_ms",
                      "is_clips_video", "xsharing_user_ids", "retry_context"):
            self.assertIsInstance(video_params[field], str, field)
        self.assertEqual(video_params["media_type"], "2")
        self.assertEqual(video_params["is_clips_video"], "1")
        self.assertEqual(video_params["upload_id"], upload_id)
        self.assertEqual(video_params["upload_media_duration_ms"], "12500")
        self.assertEqual(video_params["upload_media_width"], "1080")
        self.assertEqual(video_params["upload_media_height"], "1920")
        self.assertEqual(video_params["xsharing_user_ids"], "[]")
        self.assertEqual(video_params["extract_audio_chunk"], "0")
        self.assertNotIn("image_compression", video_params)
        retry_context = json.loads(video_params["retry_context"])
        self.assertEqual(retry_context, {
            "num_step_auto_retry": 0,
            "num_reupload": 0,
            "num_step_manual_retry": 0,
        })

        cover_params = json.loads(header(cover, "X-Instagram-Rupload-Params"))
        for field in ("media_type", "upload_id", "upload_media_width",
                      "upload_media_height", "retry_context",
                      "image_compression"):
            self.assertIsInstance(cover_params[field], str, field)
        self.assertEqual(cover_params["media_type"], "2")
        self.assertEqual(cover_params["upload_id"], upload_id)
        self.assertEqual(cover_params["upload_media_width"], "1080")
        self.assertEqual(cover_params["upload_media_height"], "1920")
        self.assertEqual(cover_params["xsharing_user_ids"], "[]")
        self.assertIn("image_compression", cover_params)
        self.assertEqual(json.loads(cover_params["retry_context"]), retry_context)
        self.assertEqual(json.loads(cover_params["image_compression"])["lib_name"],
                         "ios")

    def test_photo_and_sidecar_boolean_fields_remain_json_booleans(self):
        client = make_client()
        client.configure_photo("PHOTO-BOOL", "", photo_meta={})
        photo = signed_payload(client.private.calls[-1])
        self.assertIs(photo["allow_full_aspect_ratio"], True)

        client.configure_sidecar(
            [{"upload_id": "SIDECAR-CHILD"}], "sidecar")
        sidecar = signed_payload(client.private.calls[-1])
        self.assertIs(sidecar["children_metadata"][0][
            "allow_full_aspect_ratio"], True)

    def test_reels_auth_routing_prefers_igt2_for_all_native_steps(self):
        client = make_client(cookies={
            "sessionid": "123456%3Areels-cookie",
            "ds_user_id": "123456",
            "csrftoken": "reels-csrf",
            "mid": "reels-mid",
        })
        result = ios_upload.publish_reels(
            client, video_bytes=b"route-video", cover_bytes=b"route-cover",
            cover_enabled=True, caption="auth route",
            video_meta={"width": 720, "height": 1280,
                        "duration_sec": 3, "duration_ms": 3000},
            upload_id="AUTH-ROUTE-PIPELINE", transcode_wait=(0, 0))

        self.assertEqual(result["status"], "ok")
        calls = client.private.calls
        video = next(row for row in calls if "/rupload_igvideo/" in row["url"])
        cover = next(row for row in calls if "/rupload_igphoto/" in row["url"])
        configure = next(row for row in calls
                         if "/media/configure_to_clips/" in row["url"])
        technical_cookies = {"csrftoken", "ds_user_id", "mid"}
        for request in (video, cover, configure):
            self.assertTrue(header(request, "Authorization").startswith(
                "Bearer IGT:2:"))
            self.assertFalse(header(request, "Cookie"))
            self.assertNotIn("sessionid", request["cookies_at_request"])
            self.assertEqual(set(request["cookies_at_request"]),
                             technical_cookies)
        video_params = json.loads(
            header(video, "X-Instagram-Rupload-Params"))
        self.assertEqual(video_params["is_unified_video"], "1")
        self.assertFalse(client._kraken_last_request_auth_metadata[
            "has_sessionid"])
    def test_initial_rupload_cookie_requires_matching_live_identity(self):
        def responder(method, url, _kwargs):
            if method == "GET":
                self.assertIn("current_user/", url)
                return FakeResponse({"user": {"pk": "123456",
                                               "username": "account-user"}})
            return FakeResponse({"status": "ok"})

        cookies = {"sessionid": "999999%3Aother-account",
                   "ds_user_id": "999999"}
        client = make_client(responder=responder, cookies=cookies)
        # Force the helper to perform the live GET before evaluating this jar.
        client._kraken_current_user_checked_at = 0

        result = client.upload_video(
            "MISMATCHED-INITIAL-COOKIE", b"video", "MISMATCHED-INITIAL-COOKIE",
            "waterfall", {"width": 720, "height": 1280,
                           "duration_ms": 3000})
        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([row["method"] for row in client.private.calls],
                         ["GET", "POST"])
        upload = client.private.calls[-1]
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertEqual(upload["cookies_at_request"], {})

        direct = make_client(responder=responder, cookies=cookies)
        direct._kraken_current_user_checked_at = 0
        direct.request("POST", "/rupload_igvideo/DIRECT-MISMATCH",
                       data=b"video")
        self.assertEqual([row["method"] for row in direct.private.calls],
                         ["GET", "POST"])
        direct_post = direct.private.calls[-1]
        self.assertTrue(header(direct_post, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(direct_post, "Cookie"), "")

        # A ds_user_id merged from the valid IGT token must not bless an opaque
        # web sessionid from a different persisted cookie source.
        opaque = make_client(
            responder=responder,
            cookies={"sessionid": "WEB-SESSION-MUST-NOT-SEND",
                     "ds_user_id": "123456"})
        opaque._kraken_current_user_checked_at = 0
        opaque_result = opaque.upload_video(
            "OPAQUE-COOKIE-IDENTITY", b"video", "OPAQUE-COOKIE-IDENTITY",
            "waterfall", {"width": 720, "height": 1280,
                           "duration_ms": 3000})
        self.assertEqual(opaque_result, {"status": "ok"})
        self.assertEqual([row["method"] for row in opaque.private.calls],
                         ["GET", "POST"])
        opaque_upload = opaque.private.calls[-1]
        self.assertTrue(header(opaque_upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(opaque_upload, "Cookie"), "")
        self.assertEqual(opaque_upload["cookies_at_request"],
                         {"ds_user_id": "123456"})
        self.assertNotIn("sessionid", opaque_upload["cookies_at_request"])

        explicit = make_client(
            responder=lambda *_: FakeResponse({"status": "ok"}),
            cookies=cookies)
        explicit.request(
            "POST", "/rupload_igvideo/EXPLICIT-IGT2-OVERRIDE",
            data=b"video", _kraken_auth_mode="igt2")
        override_call = explicit.private.calls[0]
        self.assertEqual(override_call["method"], "POST")
        self.assertTrue(header(override_call, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertFalse(any(str(key).lower() == "cookie"
                             for key in override_call["kwargs"]["headers"]))
        self.assertEqual(override_call["cookies_at_request"], {})

    def test_cookie_mode_configure_headers_and_signed_identity_fields(self):
        upload_id = "COOKIE-CONFIGURE-100"
        response_body = {
            "status": "ok", "media_id": "123456_10001",
            "message": "configure response body is logged in full",
        }
        client = make_client(
            responder=lambda method, url, kwargs: FakeResponse(response_body),
            cookies={"csrftoken": "jar-csrf", "mid": "jar-mid"})
        client.headers["X-IG-WWW-Claim"] = "live-www-claim"
        client.private.headers["X-IG-WWW-Claim"] = "live-www-claim"
        client._ios_cookie_upload_mode = True
        client._ios_cookie_upload_cookies = {
            "sessionid": "123456%3Acookie-session",
            "ds_user_id": "123456",
            "csrftoken": "jar-csrf",
        }

        with self.assertLogs("kraken.tls", level="INFO") as captured:
            result = ios_upload.publish_reels(
                client, video_bytes=b"cookie-video", cover_bytes=b"cookie-cover",
                caption="cookie configure", video_meta={
                    "width": 720, "height": 1280, "duration_sec": 3,
                    "duration_ms": 3000,
                }, upload_id=upload_id, transcode_wait=(0, 0))

        self.assertEqual(result, response_body)
        configure = client.private.calls[-1]
        payload = signed_payload(configure)
        self.assertEqual(payload["_csrftoken"], "jar-csrf")
        self.assertEqual(payload["_uid"], "123456")
        self.assertEqual(payload["device_id"], client.uuids["phone_id"])
        self.assertEqual(payload["upload_id"], upload_id)
        self.assertEqual(json.loads(payload["retry_context"]), {
            "num_step_auto_retry": 0,
            "num_reupload": 0,
            "num_step_manual_retry": 0,
        })
        self.assertEqual(header(configure, "X-CSRFToken"), "jar-csrf")
        self.assertEqual(header(configure, "X-IG-WWW-Claim"), "live-www-claim")
        # The per-upload cookie flag must not override the central
        # configure_to_clips IGT:2-first route.
        self.assertTrue(header(configure, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(configure, "Cookie"), "")
        self.assertEqual(configure["cookies_at_request"], {
            "csrftoken": "jar-csrf", "mid": "jar-mid"})
        self.assertNotIn("sessionid", configure["cookies_at_request"])
        log_output = "\n".join(captured.output)
        self.assertIn("HTTP 200", log_output)
        self.assertIn(f"upload_id={upload_id}", log_output)
        self.assertIn("x-csrftoken=present", log_output)
        self.assertIn("configure response body is logged in full", log_output)

        # If the client has no real claim, the signed-form POST uses the
        # protocol fallback rather than omitting X-IG-WWW-Claim.
        no_claim = make_client(cookies={"csrftoken": "csrf-no-claim"})
        no_claim._ios_cookie_upload_mode = True
        no_claim._ios_cookie_upload_cookies = {"sessionid": "sid",
                                               "csrftoken": "csrf-no-claim"}
        no_claim.configure_clips("NO-CLAIM-ID", "", {}, no_claim.uuids)
        self.assertEqual(header(no_claim.private.calls[-1], "X-IG-WWW-Claim"),
                         "0")

    def test_configure_http_failure_logs_only_a_masked_response_body(self):
        secrets = ("CONFIGURE-BEARER-SECRET", "CONFIGURE-COOKIE-SECRET",
                   "CONFIGURE-CLAIM-SECRET")
        raw_body = (
            '{"message":"login_required","authorization":"Bearer '
            + secrets[0] + '","cookie":"sessionid=' + secrets[1]
            + '","www_claim":"hmac.' + secrets[2] + '"}')
        client = make_client(responder=lambda _method, _url, _kwargs: FakeResponse(
            {"message": "login_required", "status": "fail"}, status=400,
            text=raw_body))

        with self.assertLogs("kraken.tls", level="INFO") as captured:
            with self.assertRaises(tls.NativeHttpError) as raised:
                client.configure_clips(
                    "CONFIGURE-REDACTION-1", "caption",
                    {"duration_sec": 4, "duration_ms": 4000,
                     "width": 720, "height": 1280})

        joined = "\n".join(captured.output)
        self.assertIn("configure_to_clips response HTTP 400", joined)
        self.assertIn("login_required", joined)
        for secret in secrets:
            self.assertNotIn(secret, joined)
            self.assertNotIn(secret, str(raised.exception))

    def test_configure_retries_500_and_202_without_reuploading_media(self):
        upload_id = "RETRY-CONFIGURE-100"
        configure_responses = [
            (500, {"message": "Something went wrong during media publish"}),
            (202, {"message": "Transcode not finished yet"}),
            (500, {"message": "Something went wrong during media publish"}),
            (200, {"status": "ok", "media_id": "123456_20001"}),
        ]
        configure_index = 0

        def responder(method, url, kwargs):
            nonlocal configure_index
            if "/media/configure_to_clips/" not in url:
                return FakeResponse()
            status, payload = configure_responses[configure_index]
            configure_index += 1
            return FakeResponse(payload, status=status)

        client = make_client(responder=responder)
        client._kraken_egress_locale_profile = {
            "resolved_timezone": "America/Los_Angeles",
            "resolved_timezone_offset": -28800,
            "timezone_source": "proxy_geo",
        }
        # A stale zero in restored state must never win over the resolved task
        # profile while configure_to_clips is retried and headers are rebuilt.
        client.state["timezone_offset"] = "0"
        with patch.object(ios_upload.time, "sleep") as sleep:
            result = ios_upload.publish_reels(
                client, video_bytes=b"one-video-upload",
                cover_bytes=b"one-cover-upload", caption="retry me",
                video_meta={"width": 720, "height": 1280,
                            "duration_sec": 4, "duration_ms": 4000},
                upload_id=upload_id, transcode_wait=(0, 0))

        self.assertEqual(result["status"], "ok")
        calls = client.private.calls
        video_calls = [row for row in calls if "/rupload_igvideo/" in row["url"]]
        cover_calls = [row for row in calls if "/rupload_igphoto/" in row["url"]]
        configure_calls = [row for row in calls
                           if "/media/configure_to_clips/" in row["url"]]
        self.assertEqual(len(video_calls), 1)
        self.assertEqual(len(cover_calls), 1)
        self.assertEqual(len(configure_calls), 4)
        self.assertEqual([signed_payload(row)["upload_id"]
                          for row in configure_calls], [upload_id] * 4)
        self.assertEqual([json.loads(signed_payload(row)["retry_context"])
                          ["num_step_manual_retry"] for row in configure_calls],
                         [0, 1, 2, 3])
        self.assertEqual([signed_payload(row)["timezone_offset"]
                          for row in configure_calls], ["-28800"] * 4)
        self.assertEqual([header(row, "X-IG-Timezone-Offset")
                          for row in configure_calls], ["-28800"] * 4)
        self.assertEqual([call.args[0] for call in sleep.call_args_list],
                         [6.0, 10.0, 15.0])

    def test_configure_429_retries_in_place_without_reuploading_video_or_cover(self):
        compatible = media.Probe(
            width=720, height=1280, duration=4, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        with tempfile.TemporaryDirectory(prefix="kr-step8-configure-429-") as tmp:
            video = Path(tmp) / "video.mp4"
            cover = Path(tmp) / "cover.jpg"
            video.write_bytes(b"one-video-upload")
            cover.write_bytes(b"one-cover-upload")

            def responder(_method, url, _kwargs):
                if "/media/configure_to_clips/" in url:
                    return FakeResponse(
                        {"message": "Too many requests"}, status=429)
                return FakeResponse({"status": "ok"})

            client = make_client(responder=responder)
            engine = ApiEngine.__new__(ApiEngine)
            engine.account = {}
            engine.account_name = "offline"
            engine.settings = {
                "cover_enabled": "1",
                "ios_transcode_wait_min": 0,
                "ios_transcode_wait_max": 0,
            }
            engine._logged_in = True
            engine.max_retries = 3
            engine.verify = False
            engine.upload_mode = "clip"
            engine.cl = client
            engine.step = Mock()
            engine.save = Mock()
            engine.check_session = Mock()
            engine._egress_locale_profile = {}

            clock = {"now": 100.0}

            def fake_sleep(seconds):
                clock["now"] += float(seconds)

            with patch.object(media, "prepare_reels_video",
                              return_value=(video, compatible, False)) as prepare, \
                    patch.object(ios_upload.time, "monotonic",
                                 side_effect=lambda: clock["now"]), \
                    patch.object(ios_upload.time, "sleep",
                                 side_effect=fake_sleep) as sleep:
                with self.assertRaises(EngineError) as raised:
                    engine.upload(video, "caption", cover)

            self.assertEqual(raised.exception.kind, ErrorKind.THROTTLE)
            self.assertFalse(raised.exception.retryable)
            prepare.assert_called_once()
            engine.check_session.assert_not_called()
            engine.save.assert_not_called()

            calls = client.private.calls
            video_calls = [row for row in calls
                           if "/rupload_igvideo/" in row["url"]]
            cover_calls = [row for row in calls
                           if "/rupload_igphoto/" in row["url"]]
            configure_calls = [row for row in calls
                               if "/media/configure_to_clips/" in row["url"]]
            self.assertEqual(len(video_calls), 1)
            self.assertEqual(len(cover_calls), 1)
            self.assertEqual(len(configure_calls), 4)
            self.assertEqual([call.args[0] for call in sleep.call_args_list],
                             [6.0, 10.0, 15.0])
            configure_upload_ids = [signed_payload(row)["upload_id"]
                                    for row in configure_calls]
            self.assertEqual(len(set(configure_upload_ids)), 1)

    def test_configure_publish_500_retries_same_igt2_mode_without_cookie_fallback(self):
        upload_id = "CONFIGURE-AUTH-ROUTE-100"
        client = make_client(cookies={"csrftoken": "csrf-control",
                                      "mid": "control-mid"})
        client.account["cookies"] = {
            "sessionid": "123456%3Acookie-session",
            "ds_user_id": "123456",
            "csrftoken": "csrf-control",
        }
        configure_modes = []

        def responder(method, url, kwargs):
            if "/media/configure_to_clips/" not in url:
                return FakeResponse()
            headers = kwargs.get("headers") or {}
            has_cookie = any(str(key).lower() == "cookie" and value
                             for key, value in headers.items())
            authorization = next((str(value) for key, value in headers.items()
                                  if str(key).lower() == "authorization"), "")
            configure_modes.append(("cookie" if has_cookie else "igt2",
                                    authorization, has_cookie))
            if len(configure_modes) == 1:
                return FakeResponse(
                    {"message": "Something went wrong during media publish"},
                    status=500)
            return FakeResponse({"status": "ok", "media_id": "123456_30001"})

        client.private.responder = responder
        result = ios_upload.publish_reels(
            client, video_bytes=b"control-video", cover_bytes=b"control-cover",
            caption="control configure", video_meta={
                "width": 720, "height": 1280, "duration_sec": 3,
                "duration_ms": 3000,
            }, upload_id=upload_id, transcode_wait=(0, 0))

        self.assertEqual(result["status"], "ok")
        self.assertEqual([row[0] for row in configure_modes], ["igt2", "igt2"])
        self.assertTrue(configure_modes[0][1].startswith("Bearer IGT:2:"))
        self.assertFalse(configure_modes[0][2])
        self.assertTrue(configure_modes[1][1].startswith("Bearer IGT:2:"))
        self.assertFalse(configure_modes[1][2])
        calls = client.private.calls
        self.assertEqual(len([row for row in calls
                              if "/rupload_igvideo/" in row["url"]]), 1)
        self.assertEqual(len([row for row in calls
                              if "/rupload_igphoto/" in row["url"]]), 1)
        configure_calls = [row for row in calls
                           if "/media/configure_to_clips/" in row["url"]]
        self.assertEqual(len(configure_calls), 2)
        for row in configure_calls:
            self.assertEqual(signed_payload(row)["upload_id"], upload_id)
        self.assertEqual(
            [json.loads(signed_payload(row)["retry_context"])
             ["num_step_manual_retry"] for row in configure_calls], [0, 1])
        expected_native_cookies = {
            "csrftoken": "csrf-control", "mid": "control-mid"}
        self.assertEqual(configure_calls[0]["cookies_at_request"],
                         expected_native_cookies)
        self.assertEqual(configure_calls[1]["cookies_at_request"],
                         expected_native_cookies)
        for row in configure_calls:
            self.assertNotIn("sessionid", row["cookies_at_request"])
        self.assertEqual(header(configure_calls[1], "Cookie"), "")
        self.assertTrue(header(configure_calls[1], "Authorization").startswith(
            "Bearer IGT:2:"))

    def test_first_configure_wait_defaults_to_four_to_six_seconds(self):
        client = make_client()
        with patch.object(ios_upload.random, "uniform", return_value=5.0) as uniform, \
                patch.object(ios_upload.time, "sleep") as sleep:
            ios_upload.publish_reels(
                client, video_bytes=b"timed-video", caption="wait",
                video_meta={"width": 720, "height": 1280,
                            "duration_sec": 2, "duration_ms": 2000},
                upload_id="WAIT-4-6", cover_enabled=False)
        uniform.assert_called_once_with(4.0, 6.0)
        sleep.assert_called_once_with(5.0)

    def test_native_client_constructor_enriches_and_persists_igt2_token(self):
        token = igt2_token({"ds_user_id": "123456"})
        account = {
            "id": 71,
            "ios_token": token,
            "cookies": json.dumps({"sessionid": "123456%3Aconstructor-session"}),
            "ios_meta_json": json.dumps({"www_claim": "constructor-claim"}),
        }
        fake_private = FakeHttpSession()
        with tempfile.TemporaryDirectory(prefix="kr-ios-auth-init-") as tmp:
            with patch.object(tls, "IosSession", return_value=fake_private), \
                    patch.object(tls.NativeIosClient, "_on_state_update") as persist:
                client = tls.NativeIosClient(
                    Path(tmp) / "session.json", account=account,
                    proxy="http://127.0.0.1:8000")

        token_payload = ios_session.decode_token(client.account["ios_token"])
        self.assertEqual(token_payload["sessionid"],
                         "123456:constructor-session")
        self.assertIs(token_payload["should_use_header_over_cookies"], True)
        self.assertEqual(client.headers["Authorization"], client.account["ios_token"])
        self.assertEqual(client.headers["X-IG-WWW-Claim"], "constructor-claim")
        persist.assert_called_once_with({"Authorization": client.account["ios_token"]})

    def test_legacy_database_account_hydrates_igt2_sid_and_token_www_claim(self):
        from kraken.store import Store

        old_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-ios-legacy-db-") as tmp:
            store = Store(Path(tmp) / "state.db")
            try:
                claim = "hmac.AR1-legacy-account-claim"
                old_token = igt2_token({"ds_user_id": "123456"})
                account_id = store.add_account(
                    name="legacy-ios", username="legacy-ios",
                    platform="ios", ios_token=old_token,
                    cookies="sessionid=123456%3Adatabase-session",
                    ios_meta_json=json.dumps({"x-ig-set-www-claim": claim}))
                account = store.account(account_id)
                engine = ApiEngine(
                    account, Path(tmp) / "sessions",
                    proxy_dsn="http://127.0.0.1:8000", settings={})
                def respond(method, url, _kwargs):
                    if method == "GET":
                        return FakeResponse(
                            {"user": {"pk": "123456",
                                      "username": "legacy-ios"}},
                            headers={"x-ig-set-www-claim":
                                     "hmac.AR1-response-refresh"})
                    return FakeResponse()

                fake_private = FakeHttpSession(responder=respond)

                with patch.object(tls, "IosSession", return_value=fake_private), \
                        patch("kraken.engines.api_engine.tls.ensure_transport",
                              return_value=True):
                    client = engine._build()
                    persisted = store.account(account_id)
                    persisted_token = persisted["ios_token"]
                    payload = ios_session.decode_token(persisted_token)
                    self.assertEqual(payload["sessionid"],
                                     "123456:database-session")
                    self.assertIs(payload["should_use_header_over_cookies"], True)
                    self.assertTrue(ios_session.has_igt2_sessionid(persisted_token))
                    self.assertEqual(
                        client.headers["X-IG-WWW-Claim"], claim)
                    self.assertGreater(len(client.headers["X-IG-WWW-Claim"]), 10)
                    self.assertNotEqual(client.headers["X-IG-WWW-Claim"], "0")

                    client.request(
                        "POST", "/rupload_igvideo/fb_uploader_legacy",
                        data=b"video", _kraken_auth_mode="igt2")
                    sent = fake_private.calls[-1]
                    sent_auth = header(sent, "Authorization")
                    self.assertTrue(ios_session.has_igt2_sessionid(sent_auth))
                    self.assertEqual(header(sent, "X-IG-WWW-Claim"),
                                     "hmac.AR1-response-refresh")
                    diag_response = FakeResponse(status=412, text="offline 412")
                    with patch.object(http_log, "record") as record:
                        line = client._diag_line(
                            "POST", "/rupload_igvideo/fb_uploader_legacy",
                            sent["kwargs"]["headers"], diag_response,
                            body_size=len(b"video"))
                    self.assertIn("has_igt2_sessionid=True", line)
                    context = record.call_args.kwargs["context"]
                    self.assertIs(context["has_igt2_sessionid"], True)

                    refreshed_meta = json.loads(
                        store.account(account_id)["ios_meta_json"])
                    self.assertEqual(
                        refreshed_meta["www_claim"],
                        "hmac.AR1-response-refresh")
            finally:
                store.close()
                Store._ACTIVE = old_active

    def test_saved_zero_www_claim_is_replaced_by_account_claim(self):
        token = igt2_token({"ds_user_id": "123456"})
        account = {
            "ios_token": token,
            "ios_meta_json": json.dumps({"www_claim": "claim-from-account"}),
        }
        fake_private = FakeHttpSession()
        with tempfile.TemporaryDirectory(prefix="kr-ios-claim-state-") as tmp:
            session_file = Path(tmp) / "session.json"
            session_file.write_text(json.dumps({
                "user_id": "123456", "authorization": token,
                "www_claim": "0",
            }), encoding="utf-8")
            with patch.object(tls, "IosSession", return_value=fake_private):
                client = tls.NativeIosClient(
                    session_file, account=account,
                    proxy="http://127.0.0.1:8000")

        self.assertEqual(client.state["www_claim"], "claim-from-account")
        client.request("GET", "/api/v1/accounts/current_user/")
        self.assertEqual(
            header(client.private.calls[0], "X-IG-WWW-Claim"),
            "claim-from-account")

    def test_native_header_rebuild_preserves_live_www_claim(self):
        token = igt2_token({"ds_user_id": "123456"})
        fake_private = FakeHttpSession()
        with tempfile.TemporaryDirectory(prefix="kr-ios-claim-rebuild-") as tmp:
            with patch.object(tls, "IosSession", return_value=fake_private):
                client = tls.NativeIosClient(
                    Path(tmp) / "session.json", account={"ios_token": token},
                    proxy="http://127.0.0.1:8000")

        fresh_claim = "hmac.AR1-live-response-claim"
        client.headers["X-IG-WWW-Claim"] = fresh_claim
        client.private.headers["X-IG-WWW-Claim"] = fresh_claim
        client._build_headers()
        self.assertEqual(client.headers["X-IG-WWW-Claim"], fresh_claim)

    def test_ios_upload_claim_resolver_uses_token_when_state_is_zero(self):
        claim = "hmac.AR1-upload-claim"
        client = SimpleNamespace(
            state={"www_claim": "0"},
            account={"ios_token": igt2_token({"www_claim": claim})},
            headers=tls.CaseInsensitiveDict({"X-IG-WWW-Claim": "0"}),
            private=SimpleNamespace(headers=tls.CaseInsensitiveDict({
                "X-IG-WWW-Claim": "0"})),
        )
        ios_upload._apply_live_www_claim(client)
        self.assertEqual(client.state["www_claim"], claim)
        self.assertEqual(client.headers["X-IG-WWW-Claim"], claim)
        self.assertEqual(client.private.headers["X-IG-WWW-Claim"], claim)

    def test_www_claim_hydration_accepts_session_meta_aliases_and_token_payload(self):
        sources = (
            ({"ios_meta_json": json.dumps({"www_claim": "hmac.meta"})},
             "hmac.meta"),
            ({"ios_meta_json": json.dumps({"x-ig-www-claim": "hmac.header"})},
             "hmac.header"),
            ({"ios_meta_json": json.dumps({"x-ig-set-www-claim": "hmac.set"})},
             "hmac.set"),
            ({"ios_meta_json": json.dumps({
                "session": {"www_claim": "hmac.session"}})},
             "hmac.session"),
            ({"ios_token": igt2_token({"ds_user_id": "123456",
                                       "www_claim": "hmac.token"})},
             "hmac.token"),
            ({"www_claim": "hmac.direct"}, "hmac.direct"),
            ({"www_claim": "hmac.direct-priority",
              "ios_token": igt2_token({"www_claim": "hmac.old-token"})},
             "hmac.direct-priority"),
            ({"X-IG-WWW-Claim": "hmac.direct-header"},
             "hmac.direct-header"),
            ({"x-ig-set-www-claim": "hmac.direct-response-header"},
             "hmac.direct-response-header"),
            ({"ios_token": igt2_token({
                "ds_user_id": "123456",
                "x-ig-set-www-claim": "hmac.token-response-header"})},
             "hmac.token-response-header"),
        )
        for source, expected in sources:
            with self.subTest(expected=expected):
                account = {"ios_token": igt2_token({"ds_user_id": "123456"}),
                           **source}
                self.assertEqual(
                    ios_session.state_headers_from_dump(account)["www_claim"],
                    expected)
                _token, claim = ios_session.account_auth_from_record(account)
                self.assertEqual(claim, expected)

    def test_igt2_token_enrichment_uses_cookie_and_session_metadata_sources(self):
        token = igt2_token({"ds_user_id": "123456"})
        token_with_sid = igt2_token({
            "ds_user_id": "123456",
            "sessionid": "123456:token-session",
            "should_use_header_over_cookies": False,
        })
        preserved = ios_session.enrich_token_sessionid(
            token_with_sid, {"cookies": {"sessionid": "other-session"}})
        preserved_payload = ios_session.decode_token(preserved)
        self.assertEqual(preserved_payload["sessionid"], "123456:token-session")
        self.assertIs(preserved_payload["should_use_header_over_cookies"], False)

        from_cookie = ios_session.enrich_token_sessionid(
            token, {"cookies": json.dumps({
                "sessionid": "123456%3Acookie-session"})})
        cookie_payload = ios_session.decode_token(from_cookie)
        self.assertEqual(cookie_payload["sessionid"], "123456:cookie-session")
        self.assertIs(cookie_payload["should_use_header_over_cookies"], True)

        from_metadata = ios_session.enrich_token_sessionid(
            token, {"ios_meta_json": json.dumps({
                "session": {"sessionid": "123456%3Ameta-session"}})})
        metadata_payload = ios_session.decode_token(from_metadata)
        self.assertEqual(metadata_payload["sessionid"], "123456:meta-session")
        self.assertIs(metadata_payload["should_use_header_over_cookies"], True)

        with self.assertLogs("kraken.ios", level="WARNING") as mismatch_logs:
            mismatched_source = ios_session.enrich_token_sessionid(
                token, {"cookies": json.dumps({
                    "sessionid": "999999%3Aforeign-session"})})
        self.assertNotIn(
            "sessionid", ios_session.decode_token(mismatched_source))
        self.assertTrue(any(
            "does not match the token" in entry.getMessage()
            for entry in mismatch_logs.records))

        from_cookies_json, _claim = ios_session.account_auth_from_record({
            "ios_token": token,
            "cookies_json": json.dumps({
                "sessionid": "123456%3Acookies-json-session"}),
        })
        self.assertEqual(
            ios_session.decode_token(from_cookies_json)["sessionid"],
            "123456:cookies-json-session")
        self.assertTrue(ios_session.has_igt2_sessionid(from_cookies_json))

        account = {
            "ios_token": token,
            "cookies": json.dumps({"sessionid": "123456%3Aaccount-cookie"}),
            "ios_meta_json": json.dumps({"www_claim": "claim-from-meta"}),
        }
        normalized_dump = ios_session.dump_from_account(account)
        self.assertEqual(
            ios_session.decode_token(normalized_dump["token"])["sessionid"],
            "123456:account-cookie")
        self.assertEqual(
            ios_session.state_headers_from_dump(account)["www_claim"],
            "claim-from-meta")

        parsed = parser.split_platform_session({
            "raw": token,
            "sessionid": "",
            "cookies": "sessionid=123456%3Aparsed-cookie; ds_user_id=123456",
            "jar": {"sessionid": "123456%3Aparsed-cookie",
                    "ds_user_id": "123456"},
        }, "ios")
        parsed_payload = ios_session.decode_token(parsed["ios_token"])
        self.assertEqual(parsed_payload["sessionid"], "123456:parsed-cookie")
        self.assertIs(parsed_payload["should_use_header_over_cookies"], True)
        self.assertEqual(parsed["ios_session_meta"]["sessionid"],
                         "123456:parsed-cookie")

        parsed_nested = parser.split_platform_session({
            "raw": token,
            "session": {"sessionid": "123456%3Anested-session"},
        }, "ios")
        self.assertEqual(
            ios_session.decode_token(parsed_nested["ios_token"])["sessionid"],
            "123456:nested-session")

        full_dump = {
            "session": {"authorization": token},
            "misc": {"cookies": {"sessionid": "123456%3Adump-session"}},
        }
        encoded_dump = base64.b64encode(json.dumps(full_dump).encode()).decode()
        decoded_dump = ios_session.decode_dump(encoded_dump)
        self.assertEqual(
            ios_session.decode_token(decoded_dump["token"])["sessionid"],
            "123456:dump-session")

    def test_sessionid_allowlist_excludes_auth_cookie(self):
        client = make_client(token="Bearer IGT:2:not-base64-json")
        self.assertFalse(client._has_sessionid_in_token_or_sources())
        self.assertEqual(client._native_cookie_allowlist(),
                         frozenset({"mid", "csrftoken", "rur", "ds_user_id"}))
        self.assertNotIn("sessionid", client._native_cookie_allowlist())
    def test_media_rupload_uses_igt2_and_strips_sessionid_cookie(self):
        client = make_client(
            cookies={"sessionid": "123456%3Acookie-session", "ig_did": "browser-id",
                     "mid": "native-mid"},
            token=igt2_token({"ds_user_id": "123456"}),
        )
        client.upload_video(
            "VIDEO-IGT2-FIRST", b"video", "IGT2-FIRST", "waterfall",
            {"width": 1080, "height": 1920, "duration_ms": 4000})
        video = client.private.calls[0]
        self.assertEqual(video["cookies_at_request"], {"mid": "native-mid"})
        self.assertFalse(header(video, "Cookie"))
        self.assertTrue(header(video, "Authorization").startswith("Bearer IGT:2:"))
        self.assertNotIn("sessionid", client.private.cookies.get_dict())

        # Caller Cookie arguments/headers cannot override the routed IGT:2 mode.
        client.request(
            "POST", "/rupload_igvideo/COOKIE-HEADER", data=b"video",
            headers={"Cookie": "sessionid=cookie-header; mid=native-mid; "
                                "ig_did=browser-id"},
            cookies={"sessionid": "cookie-argument", "mid": "native-mid"},
            _kraken_auth_mode="cookie")
        sent = client.private.calls[1]
        self.assertEqual(sent["cookies_at_request"], {"mid": "native-mid"})
        self.assertFalse(header(sent, "Cookie"))
        self.assertTrue(header(sent, "Authorization").startswith("Bearer IGT:2:"))
        self.assertNotIn("sessionid", client._kraken_last_request_auth_metadata[
            "request_cookie_names"])

        client.upload_photo("PHOTO-IGT2-FIRST", b"jpeg", "PHOTO-IGT2-FIRST")
        photo = client.private.calls[2]
        self.assertIn("/rupload_igphoto/", photo["url"])
        self.assertEqual(photo["cookies_at_request"], {"mid": "native-mid"})
        self.assertFalse(header(photo, "Cookie"))
        self.assertTrue(header(photo, "Authorization").startswith("Bearer IGT:2:"))
        client.request("POST", "/rupload_igphoto/EMPTY-COOKIE", data=b"jpeg",
                       headers={"Cookie": ""}, _kraken_auth_mode="igt2")
        empty_cookie = client.private.calls[3]
        self.assertFalse(header(empty_cookie, "Cookie"))
        self.assertTrue(header(empty_cookie, "Authorization").startswith(
            "Bearer IGT:2:"))
    def test_photo_rupload_keeps_token_sessionid_inside_igt2_not_cookie(self):
        token = igt2_token({
            "ds_user_id": "123456",
            "sessionid": "123456:token-session",
        })
        client = make_client(token=token)
        client.account["cookies"] = []
        client.account["cookies_json"] = "[]"

        client.upload_photo("IGT2-SID-PHOTO", b"jpeg", "IGT2-SID-PHOTO")

        post = client.private.calls[-1]
        self.assertIn("/rupload_igphoto/", post["url"])
        self.assertFalse(header(post, "Cookie"))
        self.assertTrue(header(post, "Authorization").startswith("Bearer IGT:2:"))
        payload = ios_session.decode_token(header(post, "Authorization"))
        self.assertEqual(payload["sessionid"], "123456:token-session")
        self.assertNotIn("sessionid", post["cookies_at_request"])
        self.assertFalse(client._kraken_last_request_auth_metadata[
            "has_sessionid"])
    def test_rupload_enriches_sessionid_source_then_prunes_duplicate_cookie(self):
        client = make_client(
            cookies={"sessionid": "cookie-only-session", "mid": "native-mid"},
            token=igt2_token({"ds_user_id": "123456"}),
        )
        client.account["cookies"] = json.dumps({
            "sessionid": "123456%3Ametadata-session"})
        client._rupload_post_with_resume(
            "/rupload_igvideo/VIDEO-ENRICHED", b"video",
            client._rupload_headers({
                "X-Entity-Length": "5", "Content-Length": "5",
                "X-Entity-Name": "VIDEO-ENRICHED",
                "X-Entity-Type": "video/mp4", "Offset": "0"}),
            segmented=True, auth_mode="igt2")
        sent = client.private.calls[0]
        payload = ios_session.decode_token(header(sent, "Authorization"))
        self.assertEqual(payload["sessionid"], "123456:metadata-session")
        self.assertIs(payload["should_use_header_over_cookies"], True)
        self.assertNotIn("sessionid", sent["cookies_at_request"])

    def test_current_user_seen_state_and_set_cookie_rur_survive_igt2_media_route(self):
        calls = []
        responses = {
            "current_user": "RVA%2CCURRENT-USER",
            "media": "RVA%2CMEDIA-UPLOAD",
            "seen": "RVA%2CSEEN-STATE",
        }

        def responder(method, url, kwargs):
            row = {"method": method, "url": url, "kwargs": kwargs,
                   "cookies_at_request": client.private.cookies.get_dict()}
            calls.append(row)
            if method == "GET" and "current_user" in url:
                # FakeHttpSession does not run requests' Set-Cookie parser;
                # mirror the cookie jar update the real IosSession performs.
                client.private.cookies.set("rur", responses["current_user"])
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"Set-Cookie":
                             f"rur={responses['current_user']}; Path=/; "
                             "Domain=.instagram.com"})
            if method == "POST" and "/rupload_igvideo/" in url:
                client.private.cookies.set("rur", responses["media"])
                return FakeResponse(
                    {"status": "ok"},
                    headers={"Set-Cookie":
                             f"rur={responses['media']}; Path=/; "
                             "Domain=.instagram.com"})
            if method == "POST" and "clips/write_seen_state" in url:
                client.private.cookies.set("rur", responses["seen"])
                return FakeResponse(
                    {"status": "ok"},
                    headers={"Set-Cookie":
                             f"rur={responses['seen']}; Path=/; "
                             "Domain=.instagram.com"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(
            responder=responder,
            cookies={"sessionid": "123456%3Acookie-session",
                     "ds_user_id": "123456", "csrftoken": "csrf",
                     "mid": "native-mid"})
        client._kraken_current_user_live = False

        self.assertEqual(client.get_current_user()["user"]["pk"], "123456")
        current_user_call = calls[0]
        self.assertEqual(current_user_call["method"], "GET")
        self.assertIn("/api/v1/accounts/current_user/?edit=true",
                      current_user_call["url"])
        self.assertEqual(client.headers["ig-u-rur"], "RVA,CURRENT-USER")
        client.request(
            "POST", "/rupload_igvideo/IGT2-RUR-ROTATION", data=b"video",
            headers={"Cookie": "sessionid=caller-cookie; ig_did=browser"},
            _kraken_auth_mode="igt2")

        media_call = calls[1]
        self.assertEqual(set(media_call["cookies_at_request"]),
                         {"ds_user_id", "csrftoken", "mid", "rur"})
        self.assertEqual(media_call["cookies_at_request"].get("rur"),
                         "RVA%2CCURRENT-USER")
        self.assertNotIn("sessionid", media_call["cookies_at_request"])
        self.assertFalse(any(str(key).lower() == "cookie"
                             for key in media_call["kwargs"]["headers"]))
        self.assertEqual(client.headers["ig-u-rur"], "RVA,MEDIA-UPLOAD")

        warm = IosWarmupEngine(client, {})
        self.assertTrue(warm._write_seen_state("123456_1", 1500))
        seen_call = calls[2]
        self.assertEqual(seen_call["method"], "POST")
        self.assertIn("/clips/write_seen_state/", seen_call["url"])
        self.assertTrue(header(seen_call, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(set(seen_call["cookies_at_request"]),
                         {"ds_user_id", "csrftoken", "mid", "rur"})
        self.assertNotIn("sessionid", seen_call["cookies_at_request"])
        self.assertEqual(seen_call["cookies_at_request"].get("rur"),
                         "RVA%2CMEDIA-UPLOAD")
        self.assertEqual(header(seen_call, "ig-u-rur"), "RVA,MEDIA-UPLOAD")
        self.assertEqual(client.headers["ig-u-rur"], "RVA,SEEN-STATE")

    def test_native_request_deduplicates_case_variant_rur_and_lowercases_keys(self):
        client = make_client()
        client.headers = {
            "Authorization": "Bearer IGT:2:offline-test-token",
            "ig-u-rur": "RVA,OLD",
            "IG-U-RUR": "RVA,NEW",
            "User-Agent": "Instagram 456.0.0.1.1 (iPhone; iOS 18_0; en_US)",
        }

        client.request("GET", "/api/v1/accounts/current_user/")
        outgoing = client.private.calls[0]["kwargs"]["headers"]
        rur_keys = [key for key in outgoing if str(key).lower() == "ig-u-rur"]
        self.assertEqual(rur_keys, ["ig-u-rur"])
        self.assertEqual(outgoing["ig-u-rur"], "RVA,NEW")
        self.assertTrue(all(str(key) == str(key).lower() for key in outgoing))

    def test_rupload_video_omits_expect_and_keeps_native_binary_headers(self):
        client = make_client()
        client.headers.update({
            "ig-u-ds-user-id": "123456",
            "ig-u-rur": "RVA,1",
            "ig-u-shbid": "SHBID-1",
            "ig-u-shbts": "SHBTS-1",
            "ig-u-ig-direct-region-hint": "RVA",
            "X-IG-WWW-Claim": "hmac.offline-claim",
            "X-FB-HTTP-Engine": "wrong-engine",
            "X-IG-Connection-Type": "CELL",
            # Caller-provided Expect values must be removed at the wire
            # boundary, whether empty or asking for 100-continue.
            "Expect": "100-continue",
        })
        client.upload_video(
            "VIDEO-ENTITY", b"video", "VIDEO-1", "waterfall",
            {"width": 1080, "height": 1920, "duration_ms": 4000})
        sent = client.private.calls[0]
        outgoing = sent["kwargs"]["headers"]

        self.assertIsInstance(sent["kwargs"]["data"], bytes)
        self.assertEqual(len(sent["kwargs"]["data"]),
                         int(outgoing["x-entity-length"]))
        self.assertFalse(any(str(key).lower() == "expect" for key in outgoing))
        self.assertEqual(outgoing["content-type"], "application/octet-stream")
        self.assertEqual(outgoing["content-length"], "5")
        self.assertEqual(outgoing["x-entity-length"], "5")
        self.assertEqual(outgoing["x-fb-http-engine"], "Liger")
        self.assertEqual(outgoing["x-ig-connection-type"], "WIFI")
        self.assertEqual(outgoing["x-fb-client-ip"], "True")
        self.assertEqual(outgoing["x-fb-server-cluster"], "True")
        self.assertTrue(outgoing["authorization"].startswith("Bearer IGT:2:"))
        for name, value in {
            "ig-u-ds-user-id": "123456",
            "ig-u-rur": "RVA,1",
            "ig-u-shbid": "SHBID-1",
            "ig-u-shbts": "SHBTS-1",
            "ig-u-ig-direct-region-hint": "RVA",
            "x-ig-www-claim": "hmac.offline-claim",
        }.items():
            self.assertEqual(outgoing[name], value)
        self.assertTrue(all(str(key) == str(key).lower() for key in outgoing))

    def test_rupload_video_also_omits_empty_expect_header(self):
        client = make_client()
        client.headers["Expect"] = ""
        client.upload_video(
            "VIDEO-ENTITY", b"video", "VIDEO-EMPTY-EXPECT", "waterfall",
            {"width": 1080, "height": 1920, "duration_ms": 4000})
        outgoing = client.private.calls[0]["kwargs"]["headers"]
        self.assertFalse(any(str(key).lower() == "expect" for key in outgoing))

    def test_native_api_and_ruploads_send_default_claim_then_fresh_claim(self):
        fresh_claim = "claim-from-response"

        def responder(method, url, kwargs):
            if "/api/v1/accounts/current_user/" in url:
                return FakeResponse(
                    {"user": {"pk": "123456"}},
                    headers={"x-ig-set-www-claim": fresh_claim})
            return FakeResponse()

        client = make_client(responder)
        client.request("GET", "/api/v1/accounts/current_user/")
        current_user_call = client.private.calls[0]
        self.assertEqual(header(current_user_call, "X-IG-WWW-Claim"), "0")
        self.assertEqual(client.state["www_claim"], fresh_claim)
        self.assertEqual(client.headers["X-IG-WWW-Claim"], fresh_claim)
        self.assertTrue(any(
            call.args == ({"X-IG-WWW-Claim": fresh_claim},)
            for call in client._on_state_update.call_args_list))

        client.upload_video(
            "VIDEO-CLAIM", b"video", "CLAIM", "waterfall",
            {"width": 1080, "height": 1920, "duration_ms": 4000})
        client.upload_photo("PHOTO-CLAIM", b"photo", "CLAIM")
        for call in client.private.calls[1:]:
            self.assertEqual(header(call, "X-IG-WWW-Claim"), fresh_claim)

    def test_native_request_loads_www_claim_from_ios_meta_json(self):
        client = make_client()
        client.account["ios_meta_json"] = json.dumps({
            "www_claim": "claim-from-ios-meta"})
        client.request("GET", "/api/v1/accounts/current_user/")
        self.assertEqual(
            header(client.private.calls[0], "X-IG-WWW-Claim"),
            "claim-from-ios-meta")

    def test_www_claim_response_updates_account_database_metadata(self):
        from kraken.store import Store

        client = tls.NativeIosClient.__new__(tls.NativeIosClient)
        client.account = {"id": 77, "ios_meta_json": json.dumps({"mid": "old-mid"})}
        active_store = SimpleNamespace(update_account=Mock())
        with patch.object(Store, "_ACTIVE", active_store):
            client._on_state_update({"X-IG-WWW-Claim": "claim-persisted"})

        active_store.update_account.assert_called_once()
        account_id = active_store.update_account.call_args.args[0]
        fields = active_store.update_account.call_args.kwargs
        self.assertEqual(account_id, 77)
        metadata = json.loads(fields["ios_meta_json"])
        self.assertEqual(metadata["www_claim"], "claim-persisted")
        self.assertEqual(metadata["mid"], "old-mid")
        self.assertEqual(client.account["ios_meta_json"], fields["ios_meta_json"])

    def test_current_user_session_headers_are_forwarded_to_both_ruploads(self):
        fresh_claim = "hmac.current-user-claim"
        fresh_mid = "MID-from-current-user"

        def responder(method, url, kwargs):
            if method == "GET" and "/api/v1/accounts/current_user/" in url:
                return FakeResponse(
                    {"user": {"pk": "123456", "username": "offline"}},
                    headers={"x-ig-set-www-claim": fresh_claim,
                             "x-ig-set-x-mid": fresh_mid})
            return FakeResponse()

        client = make_client(responder)
        client.headers.update({
            "ig-u-ds-user-id": "123456",
            "ig-u-rur": "RVA,1",
            "ig-u-shbid": "SHBID-current-client",
            "ig-u-shbts": "SHBTS-current-client",
            "ig-u-ig-direct-region-hint": "RVA",
            "X-IG-Device-ID": "device-current-client",
            "X-IG-Family-Device-ID": "family-current-client",
        })
        client.request("GET", "/api/v1/accounts/current_user/")
        self.assertEqual(client.headers.get("X-IG-WWW-Claim"), fresh_claim)
        self.assertEqual(client.state.get("www_claim"), fresh_claim)
        self.assertEqual(client.headers.get("X-MID"), fresh_mid)

        # Reapply from this same client's live state just before each POST.
        client.headers.pop("X-IG-WWW-Claim", None)
        client.private.headers.pop("X-IG-WWW-Claim", None)
        meta = {"width": 720, "height": 1280, "duration_ms": 4000}
        ios_upload.upload_video_native(
            client, "CLAIM-1", bytearray(b"video"), meta, waterfall_id="wf")
        ios_upload.upload_cover(client, "CLAIM-1", memoryview(b"photo"), meta)

        video, photo = client.private.calls[1:]
        self.assertIn("/rupload_igvideo/", video["url"])
        self.assertIn("/rupload_igphoto/", photo["url"])
        for call in (video, photo):
            self.assertIsInstance(call["kwargs"]["data"], bytes)
            self.assertEqual(len(call["kwargs"]["data"]),
                             int(header(call, "X-Entity-Length")))
            for name, value in {
                "Authorization": "Bearer IGT:2:offline-test-token",
                "ig-u-ds-user-id": "123456",
                "ig-u-rur": "RVA,1",
                "ig-u-shbid": "SHBID-current-client",
                "ig-u-shbts": "SHBTS-current-client",
                "ig-u-ig-direct-region-hint": "RVA",
                "X-MID": fresh_mid,
                "X-IG-WWW-Claim": fresh_claim,
                "X-IG-Device-ID": "device-current-client",
                "X-IG-Family-Device-ID": "family-current-client",
                "X-IG-App-ID": tls.NativeIosClient.APP_ID,
                "User-Agent": client.headers["User-Agent"],
            }.items():
                self.assertEqual(header(call, name), value, name)

    def test_rupload_locale_and_timezone_override_caller_defaults(self):
        client = make_client()
        client.state.update({"locale": "en_GB", "locale_source": "dump",
                             "timezone_offset": "3600"})
        client.headers.update({
            "Accept-Language": "uk-UA,uk;q=0.9",
            "X-IG-App-Locale": "uk_UA",
            "X-IG-Device-Locale": "uk_UA",
            "X-IG-Mapped-Locale": "uk_UA",
            "X-IG-Timezone-Offset": "0",
        })

        headers = client._rupload_headers({
            "Offset": "0",
            "Accept-Language": "uk-UA,uk;q=0.9",
            "X-IG-Device-Locale": "uk_UA",
            "X-IG-Timezone-Offset": "0",
        })

        self.assertEqual(header({"kwargs": {"headers": headers}},
                                "Accept-Language"), "en-GB,en;q=0.9")
        for name in ("X-IG-App-Locale", "X-IG-Device-Locale",
                     "X-IG-Mapped-Locale"):
            self.assertEqual(header({"kwargs": {"headers": headers}}, name),
                             "en_GB")
        self.assertEqual(header({"kwargs": {"headers": headers}},
                                "X-IG-Timezone-Offset"), "3600")

    def test_resume_replaces_case_variant_offset_and_length_headers(self):
        calls = []

        def respond(method, _url, _kwargs):
            calls.append((method, _kwargs))
            if method == "POST" and sum(m == "POST" for m, _ in calls) == 1:
                raise ConnectionError("connection reset")
            if method == "GET":
                return FakeResponse(headers={"Offset": "4"})
            return FakeResponse({"status": "ok"})

        client = make_client(responder=respond)
        headers = client._rupload_headers({
            "offset": "0",
            "content-length": "8",
            "x-entity-length": "8",
            "segment-start-offset": "0",
        })
        result = client._rupload_post_with_resume(
            "/rupload_igvideo/ENTITY", b"12345678", headers,
            segmented=True)

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([method for method, _ in calls],
                         ["POST", "GET", "POST"])
        resumed_headers = calls[-1][1]["headers"]
        offset_items = [(key, value) for key, value in resumed_headers.items()
                        if str(key).lower() == "offset"]
        length_items = [(key, value) for key, value in resumed_headers.items()
                        if str(key).lower() == "content-length"]
        self.assertEqual(offset_items, [("offset", "4")])
        self.assertEqual(length_items, [("content-length", "4")])
        self.assertEqual(header({"kwargs": {"headers": resumed_headers}},
                                "Segment-Start-Offset"), "4")
        self.assertEqual(calls[-1][1]["data"], b"5678")

    def test_standalone_photo_keeps_photo_rupload_schema(self):
        client = make_client()
        client.upload_photo("PHOTO-ENTITY", bytearray(b"jpeg"), "PHOTO-1")
        call = client.private.calls[0]
        params = json.loads(header(call, "X-Instagram-Rupload-Params"))
        self.assertTrue(all(isinstance(value, str) for value in params.values()))
        self.assertEqual(params["media_type"], "1")
        self.assertEqual(params["upload_id"], "PHOTO-1")
        self.assertNotIn("xsharing_user_ids", params)
        self.assertNotIn("retry_context", params)
        self.assertNotIn("upload_media_width", params)
        self.assertIsInstance(call["kwargs"]["data"], bytes)
        self.assertEqual(call["kwargs"]["data"], b"jpeg")
        self.assertEqual(int(header(call, "X-Entity-Length")), len(b"jpeg"))
        self.assertEqual(int(header(call, "Content-Length")), len(b"jpeg"))
        self.assertFalse(any(str(key).lower() == "expect"
                             for key in call["kwargs"]["headers"]))

    def test_rupload_rejects_body_length_mismatch_before_transport(self):
        client = make_client()
        headers = client._rupload_headers({"X-Entity-Length": "4"})
        with self.assertRaisesRegex(ValueError, "X-Entity-Length"):
            client._rupload_post_with_resume(
                "/rupload_igvideo/ENTITY", b"video", headers)
        self.assertEqual(client.private.calls, [])

    def test_reels_pipeline_stops_on_missing_or_mismatched_rupload_ack(self):
        for video_ack, expected_kind in (
                ({"status": "pending", "upload_id": "ACK-FAIL"}, ErrorKind.MEDIA),
                ({"status": "ok", "upload_id": "OTHER-UPLOAD"}, ErrorKind.PARSE)):
            with self.subTest(video_ack=video_ack):
                client = make_client(responder=lambda _method, _url, _kwargs:
                                     FakeResponse(video_ack))
                with self.assertRaises(EngineError) as raised:
                    ios_upload.publish_reels(
                        client, video_bytes=b"video", cover_bytes=b"cover",
                        caption="", video_meta={"width": 720,
                                                  "height": 1280,
                                                  "duration_sec": 3,
                                                  "duration_ms": 3000},
                        upload_id="ACK-FAIL", transcode_wait=(0, 0))
                self.assertEqual(raised.exception.kind, expected_kind)
                self.assertFalse(raised.exception.retryable)
                self.assertEqual(len(client.private.calls), 1)
                self.assertIn("/rupload_igvideo/",
                              client.private.calls[0]["url"])

        responses = {
            "/rupload_igvideo/": FakeResponse({"status": "ok"}),
            "/rupload_igphoto/": FakeResponse({"message": "no acknowledgement"}),
        }
        client = make_client(responder=lambda _method, url, _kwargs:
                             next((response for marker, response in responses.items()
                                   if marker in url), FakeResponse()))
        with self.assertRaises(EngineError) as raised:
            ios_upload.publish_reels(
                client, video_bytes=b"video", cover_bytes=b"cover",
                caption="", video_meta={"width": 720, "height": 1280,
                                          "duration_sec": 3,
                                          "duration_ms": 3000},
                upload_id="COVER-ACK-FAIL", transcode_wait=(0, 0))
        self.assertFalse(raised.exception.retryable)
        self.assertEqual(len(client.private.calls), 2)
        self.assertIn("/rupload_igphoto/", client.private.calls[-1]["url"])

    def test_cover_rupload_is_skipped_when_toggle_is_off(self):
        client = make_client()
        result = ios_upload.publish_reels(
            client, video_bytes=b"video", cover_bytes=b"ignored-cover",
            cover_enabled="0", caption="no custom cover",
            video_meta={"duration_sec": 3, "duration_ms": 3000},
            upload_id="NO-COVER-1", transcode_wait=(0, 0))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(client.private.calls), 2)
        self.assertIn("/rupload_igvideo/", client.private.calls[0]["url"])
        self.assertIn("configure_to_clips", client.private.calls[1]["url"])
        self.assertNotIn("rupload_igphoto", client.private.calls[1]["url"])

    def test_detailed_http_log_includes_igt2_payload_sid_presence(self):
        line = http_log.record(
            "POST", "https://i.instagram.com/rupload_igvideo/test",
            headers={"Authorization": igt2_token({
                "ds_user_id": "123456", "sessionid": "123456:session"})},
            force=True, context={"has_igt2_sessionid": True})
        self.assertIn("has_igt2_sessionid=True", line)

    def test_igt2_cookie_pruning_and_http_412_diagnostics(self):
        raw_body = '{"message":"precondition_failed","detail":"raw-body-412"}'
        cookies = {
            "sessionid": "web-session-secret",
            "ig_did": "browser-id",
            "shbid": "browser-shbid",
            "shbts": "browser-shbts",
            "mid": "technical-mid",
            "csrftoken": "technical-csrf",
            "rur": "RVA,1",
            "ds_user_id": "123456",
        }
        client = make_client(
            responder=lambda method, url, kwargs: FakeResponse(
                status=412, text=raw_body,
                headers={"Content-Type": "application/json",
                         "x-fb-debug": "debug-token-412",
                         "WWW-Authenticate": "Bearer realm=ig"}),
            cookies=cookies,
            token=igt2_token({"ds_user_id": "123456",
                              "sessionid": "123456%3Anative-session"}),
        )
        secret_claim = "hmac.claim-secret-value"
        client.headers["X-IG-WWW-Claim"] = secret_claim

        with patch.object(http_log, "record", wraps=http_log.record) as records:
            with self.assertLogs("kraken.tls", level="ERROR") as captured:
                with self.assertRaises(tls.NativeHttpError) as raised:
                    client._rupload_post_with_resume(
                        "/rupload_igvideo/fb_uploader_412", b"video",
                        client._rupload_headers({
                            "X-Entity-Length": "5", "Content-Length": "5",
                            "X-Entity-Name": "fb_uploader_412",
                            "X-Entity-Type": "video/mp4", "Offset": "0",
                            "X-Instagram-Rupload-Params": "{}"}),
                        segmented=True, auth_mode="igt2")

        self.assertEqual(raised.exception.response.status_code, 412)
        self.assertEqual(len(client.private.calls), 1, "412 must not start a resume GET")
        sent = client.private.calls[0]
        self.assertEqual(sent["url"],
                         "https://i.instagram.com/rupload_igvideo/fb_uploader_412")
        self.assertTrue(header(sent, "Authorization").startswith("Bearer IGT:2:"))
        self.assertNotIn("Cookie", {key.title(): value
                                     for key, value in sent["kwargs"]["headers"].items()})
        self.assertEqual(sent["cookies_at_request"], {
            "mid": "technical-mid", "csrftoken": "technical-csrf",
            "rur": "RVA,1", "ds_user_id": "123456"})
        self.assertNotIn("sessionid", sent["cookies_at_request"],
                         "IGT:2 rupload must prune sessionid from the jar")

        diag_calls = [call for call in records.call_args_list
                      if call.kwargs.get("context")]
        self.assertTrue(diag_calls, "HTTP error should create forced diagnostics")
        context = diag_calls[-1].kwargs["context"]
        self.assertEqual(context["auth_mode"], "igt2")
        self.assertTrue(context["has_cookie"])
        self.assertEqual(context["response_x_fb_debug"], "debug-token-412")
        self.assertEqual(context["response_www_authenticate"], "Bearer realm=ig")
        self.assertEqual(context["response_content_type"], "application/json")
        self.assertFalse(context["has_cookie_sessionid"])
        self.assertEqual(context["rupload_body_bytes"], 5)
        params = header(sent, "X-Instagram-Rupload-Params")
        self.assertEqual(context["rupload_params"], params)
        self.assertEqual(context["www_claim_masked"],
                         f"present(masked,len={len(secret_claim)})")
        for flag in ("has_rupload_offset", "has_rupload_entity_length",
                     "has_rupload_entity_name", "has_rupload_entity_type"):
            self.assertTrue(context[flag], f"missing detailed diagnostic: {flag}")
        self.assertFalse(context["has_rupload_expect"],
                         "no Expect header should be present on rupload")
        joined_logs = "\n".join(captured.output)
        self.assertIn("HTTP 412", joined_logs)
        self.assertIn("rupload_igvideo/fb_uploader_412", joined_logs)
        self.assertIn(raw_body, joined_logs)
        self.assertIn("has_cookie_sessionid=False", joined_logs)
        self.assertIn("auth_mode=igt2", joined_logs)
        # The explicit Cookie header is absent; the transport still carries
        # its allowlisted technical-cookie jar, but never sessionid.
        self.assertIn("Cookie=present", joined_logs)
        self.assertIn("x-fb-debug=debug-token-412", joined_logs)
        self.assertIn("www-authenticate=Bearer realm=ig", joined_logs)
        self.assertIn("content-type=application/json", joined_logs)
        self.assertIn("rupload_body_bytes=5", joined_logs)
        self.assertIn(f"x-instagram-rupload-params={params}", joined_logs)
        self.assertIn(f"x-ig-www-claim=present(masked,len={len(secret_claim)})",
                      joined_logs)
        self.assertNotIn(secret_claim, joined_logs)

    def test_rupload_403_diagnostics_include_safe_wire_headers_and_redact_body_secrets(self):
        secrets = ("BEARER-SECRET-403", "SESSION-SECRET-403",
                   "CLAIM-SECRET-403")
        raw_body = (
            '{"message":"login_required","authorization":"Bearer '
            + secrets[0] + '","sessionid":"' + secrets[1]
            + '","www_claim":"hmac.' + secrets[2] + '"}')
        client = make_client(responder=lambda _method, _url, _kwargs: FakeResponse(
            {"message": "login_required", "status": "fail"}, status=403,
            text=raw_body,
            headers={"CONTENT-TYPE": "application/json",
                     "X-Fb-Debug": "debug-token-avatar-403",
                     "wWw-AuThEnTiCaTe": "Bearer realm=upload"}))
        claim = "hmac.request-claim-secret-403"
        client.headers.update({
            "Accept-Language": "en-US,en;q=0.9",
            "X-IG-App-ID": "124024574287414",
            "X-IG-Device-ID": "IOS-DEVICE-403",
            "X-IG-Family-Device-ID": "IOS-FAMILY-403",
            "X-MID": "MID-403",
            "ig-u-ds-user-id": "123456",
            "X-IG-WWW-Claim": claim,
        })
        client.private.headers.update(client.headers)

        with patch.object(http_log, "record", wraps=http_log.record) as records:
            with self.assertLogs("kraken.tls", level="ERROR") as captured:
                with self.assertRaises(tls.NativeHttpError):
                    client.upload_photo("AVATAR-ENTITY-403", b"jpeg-bytes",
                                        "AVATAR-UPLOAD-403")

        context_calls = [call for call in records.call_args_list
                         if call.kwargs.get("context")]
        self.assertTrue(context_calls)
        diag_call = context_calls[-1]
        context = diag_call.kwargs["context"]
        self.assertEqual(context["response_content_type"], "application/json")
        self.assertEqual(context["response_x_fb_debug"],
                         "debug-token-avatar-403")
        self.assertEqual(context["response_www_authenticate"],
                         "Bearer realm=upload")
        self.assertEqual(context["www_claim_kind"], "hmac")
        self.assertEqual(context["www_claim_masked"],
                         f"present(masked,len={len(claim)})")
        self.assertEqual(context["request_user_agent"], client.headers["User-Agent"])
        self.assertEqual(context["request_accept_language"],
                         "en-US,en;q=0.9")
        self.assertEqual(context["request_x_ig_app_id"], "124024574287414")
        self.assertEqual(context["request_x_ig_device_id"], "present")
        self.assertEqual(context["request_x_ig_family_device_id"], "present")
        self.assertEqual(context["request_x_mid"], "present")
        self.assertEqual(context["request_ig_u_ds_user_id"], "present")
        self.assertEqual(context["request_x_entity_type"], "image/jpeg")
        self.assertEqual(context["request_x_entity_name"], "AVATAR-ENTITY-403")
        self.assertEqual(context["request_x_entity_length"], str(len(b"jpeg-bytes")))
        self.assertEqual(context["request_offset"], "0")
        sent = client.private.calls[0]
        params = header(sent, "X-Instagram-Rupload-Params")
        self.assertEqual(context["rupload_params"], params)
        self.assertEqual(json.loads(params)["upload_id"], "AVATAR-UPLOAD-403")

        joined = "\n".join(captured.output)
        for safe_value in (
                "User-Agent=Instagram", "accept-language=en-US,en;q=0.9",
                "x-ig-app-id=124024574287414",
                "x-ig-device-id=present",
                "x-ig-family-device-id=present", "x-mid=present",
                "ig-u-ds-user-id=present", "x-entity-type=image/jpeg",
                "x-entity-name=AVATAR-ENTITY-403", "offset=0",
                "x-fb-debug=debug-token-avatar-403",
                "www-authenticate=Bearer realm=upload",
                "content-type=application/json",
                "x-ig-www-claim=present(masked,len=",
                "www_claim_kind=hmac", "login_required"):
            self.assertIn(safe_value, joined)
        for secret in (*secrets, "request-claim-secret-403",
                       "IOS-DEVICE-403", "IOS-FAMILY-403", "MID-403", "123456"):
            self.assertNotIn(secret, joined)
        safe_body = diag_call.kwargs["body"]
        self.assertIn("login_required", safe_body)
        self.assertNotIn(secrets[0], safe_body)
        self.assertNotIn(secrets[1], safe_body)
        self.assertNotIn(secrets[2], safe_body)

    def test_rupload_application_failure_logs_raw_body_without_resume_get(self):
        raw_body = '{"status":"fail","message":"upload rejected","code":412}'
        payload = {"status": "fail", "message": "upload rejected", "code": 412}
        client = make_client(responder=lambda method, url, kwargs: FakeResponse(
            payload, text=raw_body))
        meta = {"width": 1080, "height": 1920,
                "duration_sec": 4, "duration_ms": 4000}
        with self.assertLogs("kraken.tls", level="ERROR") as captured:
            with self.assertRaises(tls.NativeHttpError):
                client.upload_video("fb_uploader_FAIL", b"video", "FAIL",
                                    "waterfall", meta)
        self.assertEqual(len(client.private.calls), 1)
        self.assertIn(raw_body, "\n".join(captured.output))

    def test_cookie_pruning_is_scoped_to_effective_igt2_and_native_host(self):
        cookies = {"sessionid": "web-session", "mid": "native-mid"}
        client = make_client(cookies=cookies)
        client.request(
            "GET", "/api/v1/accounts/current_user/",
            headers={"Authorization": "Not-IGT:2-token"})
        self.assertIn("sessionid", client.private.cookies.get_dict())
        sent = client.private.calls[0]
        self.assertEqual(header(sent, "Authorization"),
                         "Bearer Not-IGT:2-token")

        external = make_client(cookies=cookies)
        external._prune_native_cookies(
            "https://www.instagram.com/api/v1/accounts/current_user/",
            "Bearer IGT:2:offline-test-token")
        self.assertIn("sessionid", external.private.cookies.get_dict())

        failed = make_client(cookies=cookies)
        def reissue_cookie_then_fail(_method, _url, _kwargs):
            failed.private.cookies.set("sessionid", "unexpected-web-cookie")
            raise ConnectionError("offline transport failure")
        failed.private.responder = reissue_cookie_then_fail
        with self.assertRaises(ConnectionError):
            failed.request("GET", "/api/v1/accounts/current_user/")
        # Even if a failing IGT:2 transport reintroduces a web sessionid,
        # prune it before a subsequent native request can inherit it.
        self.assertNotIn("sessionid", failed.private.cookies.get_dict())

    def test_ffmpeg_probe_captures_pixel_format_and_audio_codec(self):
        with tempfile.TemporaryDirectory(prefix="kr-step8-probe-") as tmp:
            source = Path(tmp) / "sample.mp4"
            source.write_bytes(b"fake-media")
            output = SimpleNamespace(
                returncode=1,
                stdout="",
                stderr=(
                    "Duration: 00:00:12.50, start: 0.000000, bitrate: 800 kb/s\n"
                    "Stream #0:0(und): Video: h264 (High), "
                    "yuv420p(tv, bt709), 1080x1920, 30 fps\n"
                    "Stream #0:1(eng): Audio: aac (LC), 44100 Hz, stereo\n"),
            )
            with patch.object(media, "have_ffmpeg", return_value=True), \
                    patch.object(media.subprocess, "run", return_value=output):
                info = media.probe(source)
        self.assertEqual(info.vcodec.lower(), "h264")
        self.assertEqual(info.pix_fmt, "yuv420p")
        self.assertEqual(info.acodec.lower(), "aac")
        self.assertTrue(media.reels_compatibility(info)["ok"])

    def test_normalize_can_add_a_silent_aac_stream(self):
        with tempfile.TemporaryDirectory(prefix="kr-step8-silent-") as tmp:
            source = Path(tmp) / "source.mp4"
            target = Path(tmp) / "normalized.mp4"
            source.write_bytes(b"video-without-audio")

            def fake_ffmpeg(command, **_kwargs):
                Path(command[-1]).write_bytes(b"normalized-mp4")
                return SimpleNamespace(returncode=0, stderr="")

            with patch.object(media, "have_ffmpeg", return_value=True), \
                    patch.object(media, "ffmpeg_path", return_value="ffmpeg"), \
                    patch.object(media.subprocess, "run",
                                 side_effect=fake_ffmpeg) as run:
                media.normalize(source, target,
                                {"reels_add_silent_audio": True})
            command = run.call_args.args[0]
            self.assertIn("anullsrc=channel_layout=stereo:sample_rate=44100",
                          command)
            self.assertIn("-c:a", command)
            self.assertEqual(command[command.index("-c:a") + 1], "aac")
            self.assertEqual(target.read_bytes(), b"normalized-mp4")

    def test_reels_compatibility_transcodes_or_falls_back_without_ffmpeg(self):
        with tempfile.TemporaryDirectory(prefix="kr-step8-media-") as tmp:
            root = Path(tmp)
            src = root / "source.mp4"
            dst = root / "normalized.mp4"
            src.write_bytes(b"source-video")
            compatible = media.Probe(
                width=1080, height=1920, duration=5, vcodec="h264",
                acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")

            with patch.object(media, "have_ffmpeg", return_value=False), \
                    patch.object(media, "probe", return_value=compatible), \
                    patch.object(media, "normalize") as normalize:
                selected, probe, converted = media.prepare_reels_video(src, dst)
            self.assertEqual(selected, src)
            self.assertIs(probe, compatible)
            self.assertFalse(converted)
            normalize.assert_not_called()

            incompatible = media.Probe(
                width=1920, height=1080, duration=5, vcodec="hevc",
                acodec="mp3", fps=30, size_mb=0.1, pix_fmt="yuv422p")
            transcoded_probe = media.Probe(
                width=1080, height=1920, duration=5, vcodec="h264",
                acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")

            def mock_normalize(_src, target, _cfg):
                Path(target).write_bytes(b"transcoded-video")
                return Path(target)

            with patch.object(media, "have_ffmpeg", return_value=True), \
                    patch.object(media, "probe",
                                 side_effect=[incompatible, transcoded_probe]), \
                    patch.object(media, "normalize", side_effect=mock_normalize) as normalize:
                selected, probe, converted = media.prepare_reels_video(src, dst)
            self.assertEqual(selected, dst)
            self.assertIs(probe, transcoded_probe)
            self.assertTrue(converted)
            self.assertEqual(selected.read_bytes(), b"transcoded-video")
            normalize.assert_called_once()

            silent_source = media.Probe(
                width=1080, height=1920, duration=5, vcodec="h264",
                acodec="", fps=30, size_mb=0.1, pix_fmt="yuv422p")
            with patch.object(media, "have_ffmpeg", return_value=True), \
                    patch.object(media, "probe",
                                 side_effect=[silent_source, transcoded_probe]), \
                    patch.object(media, "normalize",
                                 side_effect=mock_normalize) as normalize:
                selected, _probe, converted = media.prepare_reels_video(src, dst)
            self.assertEqual(selected, dst)
            self.assertTrue(converted)
            self.assertTrue(normalize.call_args.args[2]["reels_add_silent_audio"])

    def test_api_engine_honors_cover_toggle_and_extracts_media_id_and_code(self):
        compatible = media.Probe(
            width=1080, height=1920, duration=6, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        configure_result = {
            "status": "ok",
            "media_id": "12345_67890",
            "media_code": "REEL-SHORTCODE",
        }
        with tempfile.TemporaryDirectory(prefix="kr-step8-engine-") as tmp:
            video = Path(tmp) / "video.mp4"
            cover = Path(tmp) / "cover.jpg"
            video.write_bytes(b"source-video")
            cover.write_bytes(b"cover-image")

            def engine_for(settings):
                engine = ApiEngine.__new__(ApiEngine)
                engine.account = {}
                engine.account_name = "offline"
                engine.settings = dict(settings)
                engine._logged_in = True
                engine.max_retries = 1
                engine.verify = False
                engine.upload_mode = "clip"
                engine.cl = SimpleNamespace()
                engine.step = Mock()
                engine.save = Mock()
                engine.check_session = Mock()
                engine._ensure_thumb = Mock(return_value=cover)
                return engine

            with patch.object(media, "prepare_reels_video",
                              return_value=(video, compatible, False)), \
                    patch.object(ios_upload, "publish_reels",
                                 return_value=configure_result) as publish:
                disabled = engine_for({"cover_enabled": "0",
                                       "ios_transcode_wait_min": 0,
                                       "ios_transcode_wait_max": 0})
                disabled_result = disabled.upload(video, "caption", cover)
                disabled._ensure_thumb.assert_not_called()
                self.assertFalse(publish.call_args.kwargs["cover_enabled"])
                self.assertEqual(publish.call_args.kwargs["cover_bytes"], b"")
                self.assertEqual(disabled_result.media_pk, "12345")
                self.assertEqual(disabled_result.media_code, "REEL-SHORTCODE")
                self.assertTrue(disabled_result.url.endswith("/reel/REEL-SHORTCODE/"))

                enabled = engine_for({"cover_enabled": 1,
                                      "ios_transcode_wait_min": 0,
                                      "ios_transcode_wait_max": 0})
                enabled_result = enabled.upload(video, "caption", cover)
                enabled._ensure_thumb.assert_called_once_with(video, cover)
                self.assertTrue(publish.call_args.kwargs["cover_enabled"])
                self.assertEqual(publish.call_args.kwargs["cover_bytes"], b"cover-image")
                self.assertEqual(enabled_result.media_pk, "12345")
                self.assertEqual(enabled_result.media_code, "REEL-SHORTCODE")

    def test_api_engine_removes_generated_cover_after_reading_its_bytes(self):
        compatible = media.Probe(
            width=1080, height=1920, duration=6, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        with tempfile.TemporaryDirectory(prefix="kr-step8-generated-cover-") as tmp:
            root = Path(tmp)
            video = root / "video.mp4"
            temp_dir = root / "tmp"
            generated_cover = temp_dir / "generated.jpg"
            video.write_bytes(b"source-video")
            temp_dir.mkdir()
            generated_cover.write_bytes(b"generated-cover-bytes")

            engine = ApiEngine.__new__(ApiEngine)
            engine.account = {}
            engine.account_name = "offline"
            engine.settings = {
                "cover_enabled": "1",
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
            engine._ensure_thumb = Mock(return_value=generated_cover)

            with patch("kraken.engines.api_engine.TMP_DIR", temp_dir), \
                    patch.object(media, "prepare_reels_video",
                                 return_value=(video, compatible, False)), \
                    patch.object(ios_upload, "publish_reels", return_value={
                        "status": "ok", "media_id": "12345_67890",
                        "media_code": "GENERATED-COVER",
                    }) as publish:
                result = engine.upload(video, "caption")

            self.assertEqual(result.media_code, "GENERATED-COVER")
            self.assertEqual(publish.call_args.kwargs["cover_bytes"],
                             b"generated-cover-bytes")
            self.assertTrue(publish.call_args.kwargs["cover_enabled"])
            self.assertFalse(generated_cover.exists())

    def test_api_engine_requires_configure_status_and_complete_media_identity(self):
        compatible = media.Probe(
            width=1080, height=1920, duration=6, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        invalid_responses = (
            {"status": "ok", "media_id": "12345_67890"},
            {"media_id": "12345_67890", "media_code": "REEL-CODE"},
        )
        with tempfile.TemporaryDirectory(prefix="kr-step8-configure-ack-") as tmp:
            video = Path(tmp) / "video.mp4"
            video.write_bytes(b"source-video")
            for response in invalid_responses:
                with self.subTest(response=response):
                    engine = ApiEngine.__new__(ApiEngine)
                    engine.account = {}
                    engine.account_name = "offline"
                    engine.settings = {
                        "cover_enabled": "0",
                        "ios_transcode_wait_min": 0,
                        "ios_transcode_wait_max": 0,
                    }
                    engine._logged_in = True
                    # A configure ambiguity must not restart the whole media
                    # chain, even when the API engine is allowed several tries.
                    engine.max_retries = 3
                    engine.verify = False
                    engine.upload_mode = "clip"
                    engine.cl = SimpleNamespace()
                    engine.step = Mock()
                    engine.save = Mock()
                    engine.check_session = Mock()

                    with patch.object(
                            media, "prepare_reels_video",
                            return_value=(video, compatible, False)), \
                            patch.object(ios_upload, "publish_reels",
                                         return_value=response) as publish_reels:
                        with self.assertRaises(EngineError) as raised:
                            engine.upload(video, "caption")
                    self.assertEqual(raised.exception.kind, ErrorKind.PARSE)
                    self.assertFalse(raised.exception.retryable)
                    publish_reels.assert_called_once()
                    engine.save.assert_not_called()

    def test_igt2_rupload_403_is_not_retried_with_cookie(self):
        full_cookie = (
            "sessionid=123456%3Acookie-session; ds_user_id=123456; "
            "csrftoken=full-csrf; mid=full-mid; ig_did=full-ig-did")
        seen = []

        def responder(method, url, kwargs):
            headers = kwargs.get("headers") or {}
            seen.append({"method": method, "url": url,
                         "headers": dict(headers),
                         "cookies_at_request": dict(
                             client.private.cookies.get_dict())})
            if method == "POST" and "/rupload_igvideo/" in url:
                return FakeResponse(
                    {"message": "login_required", "status": "fail"},
                    status=403,
                    text='{"message":"login_required","status":"fail"}')
            self.fail(f"unexpected retry or later pipeline step: {method} {url}")

        client = make_client(
            responder=responder,
            cookies={"sessionid": "123456%3Acookie-session",
                     "ds_user_id": "123456", "csrftoken": "full-csrf",
                     "mid": "full-mid"},
            token=igt2_token({"ds_user_id": "123456"}),
        )
        client.account["cookies"] = full_cookie
        client.headers.update({"ig-u-ds-user-id": "123456",
                               "ig-u-rur": "RVA,1"})
        client.private.headers.update(client.headers)

        with self.assertRaises(tls.NativeHttpError) as raised:
            ios_upload.publish_reels(
                client, video_bytes=b"native-ios-video-bytes",
                caption="igt2 no retry", cover_bytes=b"ios-cover-bytes",
                cover_enabled=True,
                video_meta={"width": 1080, "height": 1920,
                            "duration_sec": 4, "duration_ms": 4000},
                upload_id="IGT2-403-NO-RETRY", waterfall_id="ios-waterfall",
                transcode_wait=(0, 0))

        self.assertEqual(raised.exception.response.status_code, 403)
        self.assertEqual(len(seen), 1)
        request = seen[0]
        self.assertIn("/rupload_igvideo/", request["url"])
        self.assertTrue(header({"kwargs": {"headers": request["headers"]}},
                               "Authorization").startswith("Bearer IGT:2:"))
        self.assertFalse(header({"kwargs": {"headers": request["headers"]}},
                                "Cookie"))
        self.assertNotIn("sessionid", request["cookies_at_request"])
        self.assertEqual(len(client.private.calls), 1)
        self.assertFalse(getattr(client, "_ios_cookie_upload_mode", False))
    def test_logout_reason_two_does_not_trigger_auth_mode_retry(self):
        calls = []

        def responder(method, url, kwargs):
            calls.append({"method": method, "url": url,
                          "headers": dict(kwargs.get("headers") or {})})
            return FakeResponse(
                {"message": "login_required", "logout_reason": 2},
                status=403,
                text='{"message":"login_required","logout_reason":2}')

        client = make_client(
            responder=responder,
            cookies={"sessionid": "123456%3Acookie-session",
                     "ds_user_id": "123456"})
        with self.assertRaises(tls.NativeHttpError):
            client.upload_video(
                "LOGOUT-REASON-2", b"video", "LOGOUT-REASON-2",
                "waterfall", {"width": 1080, "height": 1920,
                               "duration_ms": 4000})

        self.assertEqual(len(calls), 1)
        self.assertIn("/rupload_igvideo/", calls[0]["url"])
        request_headers = {"kwargs": {"headers": calls[0]["headers"]}}
        self.assertTrue(header(request_headers, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertFalse(header(request_headers, "Cookie"))

    def test_igt2_rejection_never_retries_after_cookie_identity_changes(self):
        calls = []
        client_ref = {}

        def responder(method, url, kwargs):
            calls.append((method, url, dict(kwargs.get("headers") or {})))
            if method == "POST" and "/rupload_igvideo/" in url:
                client_ref["client"].private.cookies.set(
                    "sessionid", "999999%3Aother-account")
                client_ref["client"].private.cookies.set("ds_user_id", "999999")
                client_ref["client"]._kraken_current_user_checked_at = 0
                return FakeResponse(
                    {"message": "login_required", "status": "fail"},
                    status=403,
                    text='{"message":"login_required","status":"fail"}')
            self.fail(f"IGT:2 rejection must not trigger another request: {method} {url}")

        client = make_client(
            responder=responder,
            token=igt2_token({"ds_user_id": "123456"}))
        client_ref["client"] = client

        with self.assertRaises(tls.NativeHttpError) as raised:
            client.upload_video(
                "fb_uploader_MISMATCHED-ACCOUNT", b"video",
                "MISMATCHED-ACCOUNT", "waterfall",
                {"width": 1080, "height": 1920, "duration_ms": 4000})

        self.assertEqual(raised.exception.response.status_code, 403)
        self.assertEqual([method for method, _url, _headers in calls], ["POST"])
        self.assertTrue(header({"kwargs": {"headers": calls[0][2]}},
                               "Authorization").startswith("Bearer IGT:2:"))
        self.assertFalse(header({"kwargs": {"headers": calls[0][2]}}, "Cookie"))
        self.assertNotIn("sessionid", client.private.cookies.get_dict())
        self.assertNotIn("ds_user_id", client.private.cookies.get_dict())
        self.assertFalse(getattr(client, "_ios_cookie_upload_mode", False))
    def test_igt2_rejection_does_not_verify_or_retry_new_cookie(self):
        calls = []
        client_ref = {}

        def responder(method, url, kwargs):
            calls.append((method, url, dict(kwargs.get("headers") or {})))
            if method == "POST" and "/rupload_igvideo/" in url:
                client_ref["client"].private.cookies.set(
                    "sessionid", "123456%3Acookie-session")
                client_ref["client"].private.cookies.set("ds_user_id", "123456")
                client_ref["client"]._kraken_current_user_checked_at = 0
                return FakeResponse(
                    {"message": "login_required", "status": "fail"},
                    status=403,
                    text='{"message":"login_required","status":"fail"}')
            self.fail(f"IGT:2 rejection must not trigger another request: {method} {url}")

        client = make_client(
            responder=responder,
            token=igt2_token({"ds_user_id": "123456"}))
        client_ref["client"] = client

        with self.assertRaises(tls.NativeHttpError) as raised:
            client.upload_video(
                "fb_uploader-COOKIE-APPEARED", b"video",
                "COOKIE-APPEARED", "waterfall",
                {"width": 1080, "height": 1920, "duration_ms": 4000})

        self.assertEqual(raised.exception.response.status_code, 403)
        self.assertEqual([method for method, _url, _headers in calls], ["POST"])
        self.assertTrue(calls[0][1].endswith(
            "/rupload_igvideo/fb_uploader-COOKIE-APPEARED"))
        self.assertFalse(any(str(key).lower() == "cookie"
                             for key in calls[0][2]))
        self.assertNotIn("sessionid", client.private.cookies.get_dict())
        self.assertEqual(client.private.cookies.get_dict().get("ds_user_id"),
                         "123456")
        self.assertFalse(client._current_user_live_within_ttl())
        self.assertFalse(getattr(client, "_ios_cookie_upload_mode", False))
        self.assertFalse(client._kraken_last_request_auth_metadata[
            "has_sessionid"])
    def test_rupload_403_with_live_control_current_user_keeps_account_ok(self):
        compatible = media.Probe(
            width=1080, height=1920, duration=6, vcodec="h264",
            acodec="aac", fps=30, size_mb=0.1, pix_fmt="yuv420p")
        rupload_body = '{"message":"login_required","status":"fail"}'

        def responder(method, url, _kwargs):
            if method == "POST" and "/rupload_igvideo/" in url:
                return FakeResponse(
                    {"message": "login_required", "status": "fail"},
                    status=403, text=rupload_body,
                    headers={"Content-Type": "application/json"})
            if method == "GET" and "/api/v1/accounts/current_user/" in url:
                return FakeResponse({
                    "status": "ok",
                    "user": {"pk": "123456", "username": "live-account"},
                })
            return FakeResponse()

        client = make_client(responder=responder)
        with tempfile.TemporaryDirectory(prefix="kr-step8-live-session-") as tmp:
            video = Path(tmp) / "video.mp4"
            video.write_bytes(b"source-video")
            engine = ApiEngine.__new__(ApiEngine)
            engine.account = {"id": 12, "username": "live-account"}
            engine.account_name = "live-account"
            engine.settings = {"cover_enabled": 0,
                               "ios_transcode_wait_min": 0,
                               "ios_transcode_wait_max": 0}
            engine._logged_in = True
            engine.max_retries = 1
            engine.verify = False
            engine.upload_mode = "clip"
            engine.cl = client
            engine.step = Mock()
            engine.save = Mock()
            # Even if a stale/local preflight flag is false, a rupload 403
            # must still trigger its own post-failure current_user GET before
            # the engine can classify the account as expired.
            engine.check_session = Mock(return_value=False)

            with patch.object(media, "prepare_reels_video",
                              return_value=(video, compatible, False)):
                with self.assertRaises(EngineError) as raised:
                    engine.upload(video, "caption")

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertIn("rotating-proxy IP change", str(raised.exception))
        self.assertIn("if the egress IP is unchanged", str(raised.exception))
        self.assertIn("proxy ASN", str(raised.exception))
        self.assertIn("datacenter-proxy policy", str(raised.exception))
        self.assertEqual(raised.exception.raw._kraken_rupload_endpoint,
                         "rupload_igvideo")
        self.assertEqual(len(client.private.calls), 2)
        self.assertEqual(client.private.calls[0]["method"], "POST")
        self.assertIn("/rupload_igvideo/", client.private.calls[0]["url"])
        self.assertEqual(client.private.calls[1]["method"], "GET")
        self.assertTrue(client.private.calls[1]["url"].endswith(
            "/api/v1/accounts/current_user/"))

        # The worker maps PROXY to an `ok` account plus proxy rotation; it must
        # not take the SESSION branch that disables accounts as login_required.
        requests_stub = ModuleType("requests")
        requests_stub.get = Mock()
        with patch.dict(sys.modules, {"requests": requests_stub}):
            from kraken.worker import Runner

        store = SimpleNamespace(
            log=Mock(), step=Mock(), job=Mock(return_value={"status": "running", "task_id": 0}),
            bump_job=Mock(return_value="pending"),
            reschedule_job=Mock(return_value=True),
            sint=Mock(return_value=3), set_status=Mock(), _exec=Mock())
        runner = Runner.__new__(Runner)
        runner.store = store
        runner.notifier = None
        runner._engines = {}
        runner._switch_proxy = Mock(return_value="rotated-proxy")
        account = {"id": 12, "username": "live-account", "proxy_dsn": "proxy"}
        runner._handle_error({"id": 99}, account, raised.exception, "api")

        self.assertEqual(store.set_status.call_count, 1)
        self.assertEqual(store.set_status.call_args.args[1], "ok")
        runner._switch_proxy.assert_called_once()

    def test_post_rupload_control_diagnostic_is_kept_in_quiet_task_log(self):
        from kraken.store import Store

        requests_stub = ModuleType("requests")
        requests_stub.get = Mock()
        with patch.dict(sys.modules, {"requests": requests_stub}):
            from kraken.worker import _should_persist_worker_step

        previous_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kraken-post-403-task-") as td:
            store = Store(Path(td) / "state.db")
            try:
                for endpoint in ("rupload_igphoto", "rupload_igvideo"):
                    with self.subTest(endpoint=endpoint):
                        task_id = store.create_task(
                            0, f"post-403 {endpoint} control check")
                        rupload_response = FakeResponse(
                            {"message": "login_required"}, status=403,
                            text='{"message":"login_required"}')
                        rupload_response.url = (
                            f"https://i.instagram.com/{endpoint}/ENTITY")
                        rupload_error = tls.NativeHttpError(rupload_response)
                        rupload_error._kraken_rupload_endpoint = endpoint
                        fresh_claim = f"hmac.{endpoint}-quiet-task-claim"
                        control_response = FakeResponse(
                            {"status": "ok", "user": {"pk": "123456"}},
                            headers={"X-IG-Set-Www-Claim": fresh_claim})
                        control_response.url = (
                            "https://i.instagram.com/api/v1/accounts/current_user/")
                        engine = ApiEngine.__new__(ApiEngine)
                        engine.account_name = "quiet-task-user"
                        engine.cl = SimpleNamespace(
                            request=Mock(return_value=control_response),
                            state={"www_claim": "0"}, headers={})
                        engine.on_step = lambda message, stage="", level="info": (
                            store.step(None, message, stage=stage, level=level)
                            if _should_persist_worker_step(False, stage) else None)

                        with store.task_context(task_id):
                            classified = engine._control_rupload_session(
                                rupload_error)

                        self.assertEqual(classified.kind, ErrorKind.PROXY)
                        rows = store.task_logs(task_id)
                        self.assertEqual(len(rows), 1)
                        diagnostic = rows[0]["message"]
                        self.assertIn(
                            f"post-{endpoint} control GET current_user HTTP 200",
                            diagnostic)
                        self.assertIn("user_state=present", diagnostic)
                        self.assertNotIn("123456", diagnostic)
                        self.assertIn(
                            "fresh_claim_summary="
                            f"real_hmac(len={len(fresh_claim)})", diagnostic)
                        self.assertIn("saved_claim_summary=absent", diagnostic)
                        self.assertEqual(rows[0]["is_detail"], 0)
            finally:
                store.close()
                Store._ACTIVE = previous_active

    def test_control_current_user_403_confirms_session_error(self):
        rupload_response = FakeResponse(
            {"message": "login_required"}, status=403,
            text='{"message":"login_required"}')
        rupload_response.url = (
            "https://i.instagram.com/rupload_igvideo/VIDEO-ENTITY")
        rupload_error = tls.NativeHttpError(rupload_response)
        rupload_error._kraken_rupload_endpoint = "rupload_igvideo"

        control_response = FakeResponse(
            {"message": "login_required"}, status=403,
            text='{"message":"login_required"}')
        control_response.url = (
            "https://i.instagram.com/api/v1/accounts/current_user/")
        engine = ApiEngine.__new__(ApiEngine)
        engine.account_name = "offline"
        engine.cl = SimpleNamespace(request=Mock(
            side_effect=tls.NativeHttpError(control_response)))
        engine.step = Mock()

        classified = engine._control_rupload_session(rupload_error)
        self.assertEqual(classified.kind, ErrorKind.SESSION)
        self.assertFalse(classified.retryable)
        engine.cl.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")

    def test_control_does_not_reuse_stale_rupload_user_as_current_user_proof(self):
        rupload_response = FakeResponse(
            {"message": "login_required"}, status=403,
            text='{"message":"login_required"}')
        rupload_response.url = (
            "https://i.instagram.com/rupload_igphoto/PHOTO-ENTITY")
        rupload_error = tls.NativeHttpError(rupload_response)
        rupload_error._kraken_rupload_endpoint = "rupload_igphoto"
        rupload_error._kraken_last_json = {"user": {"pk": "stale-user"}}
        control_response = SimpleNamespace(
            status_code=200,
            headers={},
            text="not-json",
            json=Mock(side_effect=ValueError("bad control JSON")),
        )
        control_response.url = (
            "https://i.instagram.com/api/v1/accounts/current_user/")
        engine = ApiEngine.__new__(ApiEngine)
        engine.account_name = "offline"
        engine.cl = SimpleNamespace(request=Mock(return_value=control_response),
                                    state={"www_claim": "0"}, headers={})
        engine.step = Mock()

        classified = engine._control_rupload_session(rupload_error)

        self.assertEqual(classified.kind, ErrorKind.UNKNOWN)
        self.assertTrue(classified.retryable)
        self.assertIn("current_user check was inconclusive", str(classified))
        engine.cl.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")
        diagnostics = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "post-rupload_igphoto control GET current_user HTTP 200" in line
            and "user_state=absent" in line
            and "fresh_claim_summary=absent" in line
            and "saved_claim_summary=absent" in line
            for line in diagnostics), diagnostics)

    def test_rupload_control_get_http_statuses_keep_instagram_errors_distinct(self):
        rupload_response = FakeResponse(
            {"message": "login_required"}, status=403,
            text='{"message":"login_required"}')
        rupload_response.url = (
            "https://i.instagram.com/rupload_igphoto/PHOTO-ENTITY")
        rupload_error = tls.NativeHttpError(rupload_response)
        rupload_error._kraken_rupload_endpoint = "rupload_igphoto"

        for status, expected_kind in (
                (200, ErrorKind.UNKNOWN),
                (400, ErrorKind.UNKNOWN),
                (407, ErrorKind.PROXY),
                (429, ErrorKind.THROTTLE),
                (500, ErrorKind.UNKNOWN),
                (503, ErrorKind.UNKNOWN)):
            with self.subTest(status=status):
                payload = ({"status": "ok", "user": {}}
                           if status == 200 else {
                               "status": "fail", "message": "server_error"})
                response = FakeResponse(payload, status=status)
                response.url = (
                    "https://i.instagram.com/api/v1/accounts/current_user/")
                request = (Mock(side_effect=tls.NativeHttpError(response))
                           if status >= 400 else Mock(return_value=response))
                engine = ApiEngine.__new__(ApiEngine)
                engine.account_name = f"control-{status}"
                engine.cl = SimpleNamespace(
                    request=request, state={"www_claim": "0"}, headers={})
                engine.step = Mock()

                classified = engine._control_rupload_session(rupload_error)

                self.assertEqual(classified.kind, expected_kind)
                self.assertTrue(classified.retryable)
                if status != 407:
                    self.assertNotEqual(classified.kind, ErrorKind.PROXY)
                request.assert_called_once_with(
                    "GET", "/api/v1/accounts/current_user/")

    def test_rupload_control_get_only_routes_explicit_proxy_transport_errors(self):
        rupload_response = FakeResponse(
            {"message": "login_required"}, status=403,
            text='{"message":"login_required"}')
        rupload_response.url = (
            "https://i.instagram.com/rupload_igvideo/VIDEO-ENTITY")
        rupload_error = tls.NativeHttpError(rupload_response)
        rupload_error._kraken_rupload_endpoint = "rupload_igvideo"

        for control_error, expected_kind in (
                (tls.NativeHttpError(
                    None, "curl: (7) Failed to connect to i.instagram.com over proxy"),
                 ErrorKind.PROXY),
                (TimeoutError("timed out"), ErrorKind.NETWORK)):
            with self.subTest(expected_kind=expected_kind):
                engine = ApiEngine.__new__(ApiEngine)
                engine.account_name = "control-no-response"
                engine.cl = SimpleNamespace(
                    request=Mock(side_effect=control_error),
                    state={"www_claim": "0"}, headers={})
                engine.step = Mock()

                classified = engine._control_rupload_session(rupload_error)

                self.assertEqual(classified.kind, expected_kind)
                self.assertTrue(classified.retryable)

    def test_worker_passes_the_preset_cover_toggle_to_engine_settings(self):
        # Worker imports a requests-backed proxy module at startup; stub that
        # optional path so the setting-propagation test remains offline.
        requests_stub = ModuleType("requests")
        requests_stub.get = Mock()
        with patch.dict(sys.modules, {"requests": requests_stub}):
            from kraken.worker import Runner

        runner = Runner.__new__(Runner)
        runner.store = SimpleNamespace(sbool=lambda _key: False)
        settings = {"cover_enabled": 1, "cover_on": 1}
        # Cover switches are preset-owned; without a selected preset, a generic
        # preview must not be promoted to a custom Reels cover.
        unscoped = Runner._warmup_settings(runner, None, settings)
        self.assertEqual(unscoped["cover_enabled"], 0)
        self.assertEqual(unscoped["cover_on"], 0)
        disabled = Runner._warmup_settings(
            runner, None, settings,
            preset={"cover_enabled": "0", "cover_on": "0"})
        self.assertEqual(disabled["cover_enabled"], 0)
        self.assertEqual(disabled["cover_on"], 0)
        enabled = Runner._warmup_settings(
            runner, None, settings,
            preset={"cover_enabled": "0", "cover_on": "1"})
        self.assertEqual(enabled["cover_enabled"], 1)
        self.assertEqual(enabled["cover_on"], 1)

    def test_optional_publication_verification_matches_media_code(self):
        engine = ApiEngine.__new__(ApiEngine)
        engine.account_name = "offline"
        engine.cl = object()
        engine._unsupported_native = Mock(return_value={
            "media_id": "777_123", "media_code": "CODE-VERIFY"})
        result = UploadResult(ok=True, media_pk="777", media_code="CODE-VERIFY")
        with patch("kraken.engines.api_engine.time.sleep", return_value=None):
            self.assertTrue(engine.verify_upload(result))
        engine._unsupported_native.assert_called_once_with(
            "media_info", "777", use_cache=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
