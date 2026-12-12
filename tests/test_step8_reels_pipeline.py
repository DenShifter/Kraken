"""Offline Step 8 tests for the native iOS Reels upload pipeline.

All HTTP is served by an in-memory transport. Codec probing/transcoding tests
mock the media boundary, so this suite does not require curl_cffi or ffmpeg.
Run with: python tests/test_step8_reels_pipeline.py
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, ios_upload, media, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind, UploadResult  # noqa: E402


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


def make_client(responder=None, cookies=None):
    token = "Bearer IGT:2:offline-test-token"
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    client.account = {"ios_token": token}
    client.state = {"authorization": token, "cookies": {},
                    "ds_user_id": "123456"}
    client.uuids = {"ds_user_id": "123456", "device_id": "device-id",
                    "phone_id": "phone-id", "guid": "device-id"}
    client.user_id = "123456"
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


class Step8ReelsPipelineTests(unittest.TestCase):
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
        self.assertIn("image_compression", cover_params)
        self.assertEqual(json.loads(cover_params["retry_context"]), retry_context)
        self.assertEqual(json.loads(cover_params["image_compression"])["lib_name"],
                         "ios")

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

    def test_standalone_photo_keeps_photo_rupload_schema(self):
        client = make_client()
        client.upload_photo("PHOTO-ENTITY", bytearray(b"jpeg"), "PHOTO-1")
        call = client.private.calls[0]
        params = json.loads(header(call, "X-Instagram-Rupload-Params"))
        self.assertTrue(all(isinstance(value, str) for value in params.values()))
        self.assertEqual(params["media_type"], "1")
        self.assertEqual(params["upload_id"], "PHOTO-1")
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
                headers={"Content-Type": "application/json"}),
            cookies=cookies,
        )
        secret_claim = "hmac.claim-secret-value"
        client.headers["X-IG-WWW-Claim"] = secret_claim
        meta = {"width": 1080, "height": 1920,
                "duration_sec": 4, "duration_ms": 4000}

        with patch.object(http_log, "record", wraps=http_log.record) as records:
            with self.assertLogs("kraken.tls", level="ERROR") as captured:
                with self.assertRaises(tls.NativeHttpError) as raised:
                    client.upload_video("fb_uploader_412", b"video", "412",
                                        "waterfall", meta)

        self.assertEqual(raised.exception.response.status_code, 412)
        self.assertEqual(len(client.private.calls), 1, "412 must not start a resume GET")
        sent = client.private.calls[0]
        self.assertEqual(sent["url"],
                         "https://i.instagram.com/rupload_igvideo/fb_uploader_412")
        self.assertTrue(header(sent, "Authorization").startswith("Bearer IGT:2:"))
        self.assertNotIn("Cookie", {key.title(): value
                                     for key, value in sent["kwargs"]["headers"].items()})
        forbidden = {"sessionid", "ig_did", "shbid", "shbts"}
        self.assertFalse(forbidden.intersection(
            {name.lower() for name in sent["cookies_at_request"]}))
        self.assertTrue({"mid", "csrftoken", "rur", "ds_user_id"}.issubset(
            {name.lower() for name in sent["cookies_at_request"]}))

        diag_calls = [call for call in records.call_args_list
                      if call.kwargs.get("context")]
        self.assertTrue(diag_calls, "HTTP error should create forced diagnostics")
        context = diag_calls[-1].kwargs["context"]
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
        self.assertIn("rupload_body_bytes=5", joined_logs)
        self.assertIn(f"x-instagram-rupload-params={params}", joined_logs)
        self.assertIn(f"x-ig-www-claim=present(masked,len={len(secret_claim)})",
                      joined_logs)
        self.assertNotIn(secret_claim, joined_logs)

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
            # This represents current_user succeeding immediately before the
            # same job's rupload request.
            engine.check_session = Mock(return_value=True)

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
            log=Mock(), step=Mock(), bump_job=Mock(return_value="pending"),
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
