"""Regression tests for IGT:2 avatar session preflight and wire ordering."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from threading import RLock
from types import ModuleType, SimpleNamespace
from urllib.parse import parse_qs
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import http_log, ios_avatar, ios_session, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402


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

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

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
    client._kraken_current_user_live = False
    client._kraken_current_user_id = ""
    client._kraken_current_user_username = ""
    client._kraken_current_user_checked_at = tls.time.time()
    client._kraken_igt2_refresh_required = False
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
    @staticmethod
    def _encoded_image(image_format, size=(640, 640), mode="RGB", color=None):
        from PIL import Image

        color = color or ((255, 0, 0, 128) if mode == "RGBA" else (80, 120, 160))
        image = Image.new(mode, size, color)
        buffer = io.BytesIO()
        image.save(buffer, format=image_format, quality=87)
        return buffer.getvalue()

    def test_compliant_jpeg_is_sent_byte_for_byte_with_safe_diagnostics(self):
        from PIL import Image

        image = Image.new("RGB", (640, 640), (70, 120, 160))
        exif = Image.Exif()
        exif[270] = "private source metadata"
        buffer = io.BytesIO()
        image.save(buffer, format="JPEG", quality=87, exif=exif)
        original = buffer.getvalue()

        with tempfile.TemporaryDirectory(prefix="avatar-jpeg-source-") as td:
            source = Path(td) / "private-avatar-name.jpg"
            source.write_bytes(original)
            with self.assertLogs("kraken.ios_avatar", level="INFO") as captured:
                result, mime = ios_avatar._image_bytes(source)

        self.assertEqual(result, original)
        self.assertEqual(mime, "image/jpeg")
        diagnostic = "\n".join(captured.output)
        self.assertIn("original_format=JPEG", diagnostic)
        self.assertIn("final_format=JPEG", diagnostic)
        self.assertIn("original_dimensions=640x640", diagnostic)
        self.assertIn("final_dimensions=640x640", diagnostic)
        self.assertIn(f"original_bytes={len(original)}", diagnostic)
        self.assertIn(f"final_bytes={len(original)}", diagnostic)
        self.assertIn("converted=false", diagnostic)
        self.assertIn("reencoded=false", diagnostic)
        self.assertNotIn("private-avatar-name.jpg", diagnostic)
        self.assertNotIn(td, diagnostic)

    def test_non_jpeg_is_converted_to_jpeg_and_diagnostic_is_safe(self):
        from PIL import Image

        original = self._encoded_image("PNG", (320, 240), mode="RGBA")
        with tempfile.TemporaryDirectory(prefix="avatar-png-source-") as td:
            source = Path(td) / "private-avatar-name.png"
            source.write_bytes(original)
            with self.assertLogs("kraken.ios_avatar", level="INFO") as captured:
                result, mime = ios_avatar._image_bytes(source)

        with Image.open(io.BytesIO(result)) as converted:
            self.assertEqual(converted.format, "JPEG")
            self.assertEqual(converted.size, (320, 240))
        self.assertEqual(mime, "image/jpeg")
        self.assertNotEqual(result, original)
        diagnostic = "\n".join(captured.output)
        self.assertIn("original_format=PNG", diagnostic)
        self.assertIn("final_format=JPEG", diagnostic)
        self.assertIn("original_dimensions=320x240", diagnostic)
        self.assertIn("final_dimensions=320x240", diagnostic)
        self.assertIn("converted=true", diagnostic)
        self.assertIn("reencoded=true", diagnostic)
        self.assertNotIn("private-avatar-name.png", diagnostic)
        self.assertNotIn(td, diagnostic)

    def test_oversized_jpeg_is_normalized_only_for_the_edge_limit(self):
        from PIL import Image

        original = self._encoded_image("JPEG", (1200, 800))
        with tempfile.TemporaryDirectory(prefix="avatar-large-source-") as td:
            source = Path(td) / "large-avatar.jpg"
            source.write_bytes(original)
            with self.assertLogs("kraken.ios_avatar", level="INFO") as captured:
                result, _mime = ios_avatar._image_bytes(source)

        with Image.open(io.BytesIO(result)) as normalized:
            self.assertEqual(normalized.format, "JPEG")
            self.assertEqual(normalized.size, (1080, 720))
        diagnostic = "\n".join(captured.output)
        self.assertIn("converted=false", diagnostic)
        self.assertIn("reencoded=true", diagnostic)
        self.assertIn("resized=true", diagnostic)
        self.assertNotIn("large-avatar.jpg", diagnostic)
        self.assertNotIn(td, diagnostic)

    def test_oversized_jpeg_is_reencoded_under_the_byte_limit(self):
        from PIL import Image

        original = self._encoded_image("JPEG", (640, 640))
        # Trailing bytes keep the image decodable while forcing the input over
        # the upload byte limit, exercising byte-limit normalization directly.
        oversized = original + b"x" * (ios_avatar.AVATAR_MAX_BYTES + 1)
        with tempfile.TemporaryDirectory(prefix="avatar-byte-limit-") as td:
            source = Path(td) / "private-large-avatar.jpg"
            source.write_bytes(oversized)
            with self.assertLogs("kraken.ios_avatar", level="INFO") as captured:
                result, _mime = ios_avatar._image_bytes(source)

        with Image.open(io.BytesIO(result)) as normalized:
            self.assertEqual(normalized.format, "JPEG")
            self.assertEqual(normalized.size, (640, 640))
        self.assertLessEqual(len(result), ios_avatar.AVATAR_MAX_BYTES)
        diagnostic = "\n".join(captured.output)
        self.assertIn("original_bytes=", diagnostic)
        self.assertIn("final_bytes=", diagnostic)
        self.assertIn("converted=false", diagnostic)
        self.assertIn("reencoded=true", diagnostic)
        self.assertNotIn("private-large-avatar.jpg", diagnostic)
        self.assertNotIn(td, diagnostic)

    def test_avatar_rupload_accepts_retry_context_and_xsharing_user_ids(self):
        client = make_client(lambda method, url, kwargs: FakeResponse())
        # The schema-only test replaces the transport helper, so model the
        # completed current_user preflight explicitly.
        client._kraken_current_user_live = True
        captured = []

        def build_headers(extra, **kwargs):
            captured.append(dict(extra))
            return dict(extra)

        with patch.object(client, "_prepare_avatar_upload"), \
                patch.object(client, "_rupload_headers", side_effect=build_headers), \
                patch.object(client, "_rupload_post_with_resume",
                             return_value={"status": "ok"}) as upload_post:
            client.upload_avatar(b"jpeg-bytes", "UPLOAD-42", width=640,
                                 height=480)
            defaults = json.loads(
                captured[-1]["X-Instagram-Rupload-Params"])
            self.assertEqual(defaults["retry_context"],
                             client._retry_context_params())
            self.assertEqual(defaults["xsharing_user_ids"], "[]")
            self.assertEqual(defaults["upload_id"], "UPLOAD-42")

            client.upload_avatar(
                b"jpeg-bytes", "UPLOAD-43", retry_context={
                    "num_step_auto_retry": 2, "num_reupload": 1,
                    "num_step_manual_retry": 0},
                xsharing_user_ids=["123", "456"])
            custom = json.loads(captured[-1]["X-Instagram-Rupload-Params"])
            self.assertEqual(json.loads(custom["retry_context"]), {
                "num_step_auto_retry": 2, "num_reupload": 1,
                "num_step_manual_retry": 0})
            self.assertEqual(json.loads(custom["xsharing_user_ids"]),
                             ["123", "456"])
            self.assertEqual(
                [call.kwargs.get("auth_mode")
                 for call in upload_post.call_args_list], ["igt2", "igt2"])

    def test_native_multipart_avatar_wire_order_headers_and_optional_csrf(self):
        client = make_client(lambda method, url, _kwargs: self.fail(
            f"unexpected request: {method} {url}"))
        client.uuids.update({"guid": "AVATAR-GUID", "uuid": "AVATAR-UUID",
                             "device_id": "AVATAR-DEVICE",
                             "phone_id": "AVATAR-PHONE"})
        client.private.cookies.set("csrftoken", "CSRF-PRIVATE-TOKEN")
        captured = []
        client.request = Mock(side_effect=lambda *args, **kwargs: (
            captured.append((args, kwargs)) or FakeResponse()))
        jpeg = b"JPEG-BYTES-PRIVATE"

        client._send_native_avatar_multipart(jpeg, auth_mode="igt2")
        args, kwargs = captured[-1]
        body = kwargs["data"]
        content_type = kwargs["headers"]["Content-Type"]
        boundary = content_type.split("boundary=", 1)[1]
        self.assertRegex(boundary, r"^[0-9a-f]{32}$")
        self.assertNotIn("kraken", boundary.lower())
        self.assertEqual(kwargs["headers"]["Content-Length"], str(len(body)))
        expected = b"".join((
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="_uid"\r\n\r\n',
            b"123456\r\n",
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="_uuid"\r\n\r\n',
            b"AVATAR-GUID\r\n",
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="device_id"\r\n\r\n',
            b"AVATAR-DEVICE\r\n",
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="_csrftoken"\r\n\r\n',
            b"CSRF-PRIVATE-TOKEN\r\n",
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="profile_pic"; '
            b'filename="profile_pic.jpg"\r\n',
            b"Content-Type: image/jpeg\r\n\r\n",
            jpeg, b"\r\n",
            f"--{boundary}--\r\n".encode("ascii"),
        ))
        self.assertEqual(args[:2], (
            "POST", "/api/v1/accounts/change_profile_picture/"))
        self.assertEqual(body, expected)
        self.assertEqual(kwargs["_kraken_auth_mode"], "igt2")
        shape = http_log._request_body_shape(
            data=body, headers=kwargs["headers"])
        self.assertEqual(shape["multipart_part_names"], [
            "_uid", "_uuid", "device_id", "_csrftoken", "profile_pic"])
        self.assertEqual(shape["multipart_file_content_type"], "image/jpeg")
        self.assertNotIn("CSRF-PRIVATE-TOKEN", json.dumps(shape))
        self.assertNotIn("JPEG-BYTES-PRIVATE", json.dumps(shape))

        client.private.cookies.delete("csrftoken")
        client._send_native_avatar_multipart(jpeg, auth_mode="igt2")
        _, no_csrf_kwargs = captured[-1]
        no_csrf_shape = http_log._request_body_shape(
            data=no_csrf_kwargs["data"], headers=no_csrf_kwargs["headers"])
        self.assertEqual(no_csrf_shape["multipart_part_names"], [
            "_uid", "_uuid", "device_id", "profile_pic"])

    def test_current_csrf_token_uses_session_then_live_cookie_only(self):
        client = make_client(lambda *_: FakeResponse())
        client.state["csrf"] = "CSRF-SESSION"
        client.private.cookies.set("csrftoken", "CSRF-LIVE")
        client._ios_cookie_upload_mode = True
        client._ios_cookie_upload_cookies = {
            "csrftoken": "CSRF-LEGACY-UPLOAD"}

        self.assertEqual(client._current_csrf_token(), "CSRF-SESSION")
        client.state.pop("csrf")
        self.assertEqual(client._current_csrf_token(), "CSRF-LIVE")

        client.private.cookies.delete("csrftoken")
        self.assertEqual(client._current_csrf_token(), "")
        self.assertEqual(client._current_csrf_token(
            {"csrftoken": "CSRF-POSITIONAL"}, legacy_flag=True), "")
        self.assertEqual(client._current_csrf_token(
            fallback_cookies={"csrftoken": "CSRF-KEYWORD"}), "")

    def test_non_ascii_certifi_ca_is_copied_for_curl_cffi(self):
        with tempfile.TemporaryDirectory(prefix="kraken-ca-тест-") as td:
            source = Path(td) / "cacert.pem"
            source.write_bytes(b"offline CA fixture")
            certifi_module = ModuleType("certifi")
            certifi_module.where = lambda: str(source)
            curl_package = ModuleType("curl_cffi")
            curl_package.__path__ = []
            curl_module = ModuleType("curl_cffi.curl")
            curl_module.DEFAULT_CACERT = str(source)
            safe_path = ""

            with patch.dict(sys.modules, {
                    "certifi": certifi_module,
                    "curl_cffi": curl_package,
                    "curl_cffi.curl": curl_module}):
                self.assertTrue(tls._prepare_curl_ca_bundle())
                safe_path = certifi_module.where()
                self.assertTrue(safe_path.isascii(), safe_path)
                self.assertEqual(Path(safe_path).read_bytes(),
                                 b"offline CA fixture")
                self.assertEqual(curl_module.DEFAULT_CACERT, safe_path)

            if safe_path:
                Path(safe_path).unlink(missing_ok=True)

    def test_avatar_signed_bind_uses_guid_and_device_id_fields(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            if method == "POST":
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond)
        client.uuids.update({"guid": "BIND-GUID", "uuid": "BIND-UUID",
                             "device_id": "BIND-DEVICE",
                             "phone_id": "BIND-PHONE"})
        client._kraken_current_user_live = True
        client._kraken_current_user_id = "123456"
        client._kraken_current_user_checked_at = tls.time.time()
        with patch.object(client, "upload_avatar", return_value={
                "status": "ok", "upload_id": "BIND-UPLOAD"}), \
                patch("kraken.tls.time.sleep"), \
                patch("kraken.tls.random.uniform", return_value=1.0):
            result = client.change_profile_picture(b"jpeg", "BIND-UPLOAD")

        self.assertEqual(result, {"status": "ok"})
        bind = next(call for call in client.private.calls
                    if call["method"] == "POST"
                    and "/accounts/change_profile_picture/" in call["url"])
        payload = signed_body(bind)
        self.assertEqual(payload["_uuid"], "BIND-GUID")
        self.assertEqual(payload["device_id"], "BIND-DEVICE")

    def test_avatar_auth_trace_reports_not_sent_instead_of_unknown(self):
        client = make_client(lambda method, url, _kwargs: self.fail(
            f"unexpected request: {method} {url}"))
        client.upload_avatar = Mock(return_value={"status": "ok"})
        client._call_with_auth_fallback = Mock(
            side_effect=RuntimeError("avatar bind preflight failed"))
        old_enabled = http_log.is_trace_enabled()
        old_sink = http_log._trace_sink
        records = []
        http_log.set_trace_enabled(True)
        http_log.set_trace_sink(lambda _level, line, _task_id=None:
                                records.append(line))
        self.addCleanup(http_log.set_trace_enabled, old_enabled)
        self.addCleanup(http_log.set_trace_sink, old_sink)

        with patch("kraken.tls.time.sleep", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "preflight failed"):
                client.change_profile_picture(b"binary-jpeg", "NOT-SENT-ID")

        avatar_auth = next(json.loads(line) for line in records
                           if json.loads(line).get("event") == "native.avatar_auth")
        self.assertEqual(avatar_auth["bind_auth_mode"], "not_sent")
        self.assertFalse(avatar_auth["bind_attempted"])
        self.assertFalse(avatar_auth["auth_mode_matched"])

    def test_avatar_preflight_reuses_live_current_user_within_ttl(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse({"status": "ok", "user": {
                    "pk": "123456", "username": "avatar_user"}})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond)
        client._kraken_current_user_live = True
        client._kraken_current_user_id = "123456"
        client._kraken_current_user_username = "avatar_user"
        client._kraken_current_user_checked_at = tls.time.time()
        client._kraken_igt2_refresh_required = False

        client._prepare_avatar_upload()
        self.assertEqual(client.private.calls, [])

        # An aged proof still triggers one mocked refresh; the TTL is not an
        # indefinite authorization cache.
        client._kraken_current_user_checked_at = (
            tls.time.time() - client.CURRENT_USER_LIVE_TTL_SECONDS - 1)
        client._prepare_avatar_upload()
        self.assertEqual(len(client.private.calls), 1)
        self.assertIn("current_user/?edit=true", client.private.calls[0]["url"])

    def test_soft_check_reuses_fresh_native_current_user_proof(self):
        client = make_client(lambda method, url, _kwargs: self.fail(
            f"unexpected request: {method} {url}"))
        client._kraken_current_user_live = True
        client._kraken_current_user_id = "123456"
        client._kraken_current_user_username = "avatar_user"
        client._kraken_current_user_checked_at = tls.time.time()
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine._kraken_soft_check_error = None

        result = engine.soft_check()

        self.assertEqual(result, {"ok": True,
                                  "user": {"pk": "123456",
                                           "username": "avatar_user"},
                                  "error": ""})
        self.assertEqual(client.private.calls, [])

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
        client.state["csrf"] = "avatar-session-csrf"
        # A Cookie dump may contain a sessionid, but a valid IGT:2 bearer
        # wins for native avatar routes. The token's sessionid must stay inside
        # Authorization and never be emitted as an outbound Cookie.
        avatar_token = ios_session.encode_token({
            "ds_user_id": "123456", "sessionid": "123456:token-session",
            "mid": "MID-TOKEN-AVATAR", "rur": "RVA,TOKEN-AVATAR",
            "should_use_header_over_cookies": True,
        })
        client.account["ios_token"] = avatar_token
        client.state["authorization"] = avatar_token
        client.headers["Authorization"] = avatar_token
        client.private.headers["Authorization"] = avatar_token
        client.state["mid"] = "MID-TOKEN-AVATAR"
        client.headers["X-MID"] = "MID-TOKEN-AVATAR"
        client.private.headers["X-MID"] = "MID-TOKEN-AVATAR"
        client.private.cookies.set("sessionid", "123456%3Acookie-session")
        # Keep the imported offset available as a fallback for a client with
        # no resolved API timezone yet; the startup integration below verifies
        # that the fully resolved value is shared by API and avatar rupload.
        client.account["ios_meta_json"] = json.dumps({
            "timezone_offset": "-21600"})
        # Simulate an OS/transport language default leaking into the client.
        client.headers["Accept-Language"] = "uk-UA,uk;q=0.9"
        client.private.headers["Accept-Language"] = "uk-UA,uk;q=0.9"
        with patch("kraken.tls.time.sleep") as sleep, \
                patch("kraken.tls.random.uniform", return_value=2.0) as pause:
            result = client.change_profile_picture(
                b"binary-jpeg", "AVATAR-UPLOAD-1")
        pause.assert_called_once_with(1.0, 3.0)
        sleep.assert_called_once_with(2.0)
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
        self.assertEqual(header(upload, "Content-Length"),
                         str(len(upload["kwargs"]["data"])))
        self.assertEqual(header(upload, "Content-Type"),
                         "application/octet-stream")
        self.assertEqual(header(upload, "Offset"), "0")
        self.assertEqual(upload["kwargs"]["data"], b"binary-jpeg")
        self.assertEqual(upload["cookies_at_request"], {})
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertNotIn("sessionid", upload["cookies_at_request"])
        self.assertEqual(header(upload, "X-MID"), "MID-TOKEN-AVATAR")
        self.assertEqual(header(upload, "ig-u-ds-user-id"), "123456")
        self.assertEqual(header(upload, "ig-u-rur"), fresh_rur)
        self.assertEqual(header(upload, "X-IG-Timezone-Offset"), "-21600")
        self.assertEqual(params["upload_id"], "AVATAR-UPLOAD-1")
        self.assertEqual(params["media_type"], "1")
        self.assertEqual(params["xsharing_user_ids"], "[]")
        self.assertEqual(json.loads(params["retry_context"]), {
            "num_step_auto_retry": 0, "num_reupload": 0,
            "num_step_manual_retry": 0,
        })
        self.assertEqual(json.loads(params["image_compression"]), {
            "lib_name": "ios", "lib_version": "1.0", "quality": "90",
        })
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), fresh_claim)
        self.assertNotEqual(header(upload, "X-IG-WWW-Claim"), "0")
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
        self.assertEqual(body["upload_id"], params["upload_id"])
        self.assertIsInstance(body["upload_id"], str)
        self.assertIs(body["use_fbuploader"], True)
        self.assertEqual(header(changed, "Content-Type"),
                         tls.FORM_CONTENT_TYPE)
        self.assertEqual(header(changed, "X-CSRFToken"),
                         "avatar-session-csrf")
        self.assertEqual(header(changed, "X-IG-Timezone-Offset"), "-21600")
        changed_authorization = header(changed, "Authorization")
        self.assertTrue(changed_authorization.startswith("Bearer IGT:2:"))
        self.assertEqual(header(changed, "Cookie"), "")
        self.assertNotIn("sessionid", changed["cookies_at_request"])
        self.assertEqual(header(changed, "X-IG-WWW-Claim"), fresh_claim)
        self.assertEqual(header(changed, "ig-u-rur"), fresh_rur)
        self.assertEqual(client._kraken_last_avatar_bind_auth_metadata[
            "upload_auth_mode"], "igt2")
        self.assertEqual(client._kraken_last_avatar_bind_auth_metadata[
            "bind_auth_mode"], "igt2")
        self.assertTrue(client._kraken_last_avatar_bind_auth_metadata[
            "auth_mode_matched"])

    def test_api_engine_startup_timezone_precedence_reaches_api_and_avatar_rupload(self):
        profile_data = {
            "pk": "123456", "username": "avatar_user",
            "first_name": "Ada", "biography": "old bio",
            "external_url": "https://example.test/profile",
            "email": "ada@example.test", "phone_number": "+38160000000",
            "gender": 2,
        }
        fresh_claim = "hmac.startup-claim"
        geo = {
            "status": "online", "exit_ip": "172.112.22.17",
            "country": "Ukraine", "country_code": "UA",
            "iana_tz": "", "timezone": "",
            "error": "",
        }

        def respond(method, url, _kwargs):
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse(
                    {"status": "ok", "user": profile_data},
                    headers={"x-ig-set-www-claim": fresh_claim,
                             "ig-set-u-rur": "RVA,STARTUP"})
            if method == "POST":
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        cases = (
            ({}, "-21600", "ios_meta_json"),
            ({"timezone_offset_override": "3600"}, "3600", "manual"),
        )
        for index, (settings, expected_offset, expected_source) in enumerate(cases):
            with self.subTest(settings=settings), tempfile.TemporaryDirectory(
                    prefix=f"kr-avatar-startup-tz-{index}-") as td:
                meta = {
                    "session": {
                        "timezone_offset": "-21600", "ds_user_id": "123456",
                        "mid": "MID-STARTUP", "rur": "RVA,STARTUP",
                    },
                    "device": {"locale": "en_US", "tz_name": "Europe/Kyiv"},
                }
                account = {
                    "id": 310, "name": "avatar-timezone",
                    "username": "avatar_user", "platform": "ios",
                    "ios_token": "Bearer IGT:2:avatar-regression-token",
                    "ios_meta_json": json.dumps(meta),
                }
                engine = ApiEngine(
                    account, Path(td), "http://proxy.example:8080",
                    settings=settings)
                # A same-account session file can carry a stale egress offset.
                # With no IANA timezone from this proxy probe, imported iOS
                # metadata is the fallback; an explicit manual offset wins.
                engine.session_file.write_text(json.dumps({
                    "authorization": account["ios_token"],
                    "user_id": "123456", "ds_user_id": "123456",
                    "timezone_offset": "7200", "locale": "en_US",
                }), encoding="utf-8")

                fake_precheck = SimpleNamespace(
                    check_proxy=Mock(return_value=geo))
                with (patch.dict(sys.modules, {
                            "kraken.proxy_precheck": fake_precheck}),
                      patch("kraken.egress_locale.timezone_offset_for_iana",
                            return_value=7200)):
                    started = engine._build()

                fake_precheck.check_proxy.assert_called_once_with(
                    engine.proxy_dsn, timeout_seconds=5)
                self.assertIsInstance(started, tls.NativeIosClient)
                self.assertEqual(engine._egress_locale_profile["tz_offset_sec"],
                                 int(expected_offset))
                self.assertEqual(engine._egress_locale_profile[
                    "tz_offset_source"], expected_source)
                self.assertEqual(started.headers["X-IG-Timezone-Offset"],
                                 expected_offset)
                self.assertEqual(started.state["timezone_offset"],
                                 expected_offset)
                updated_meta = json.loads(started.account["ios_meta_json"])
                self.assertNotIn("timezone_offset", updated_meta)
                self.assertEqual(updated_meta["session"]["timezone_offset"],
                                 "-21600")

                # Keep startup and construction real; replace only the network
                # transport with an offline recorder for API/rupload requests.
                native_transport = started.private
                native_transport.close()
                started.private = FakeHttpSession(respond)
                started.private.headers.update(started.headers)

                with patch("kraken.tls.time.sleep"), \
                        patch("kraken.tls.random.uniform", return_value=2.0):
                    result = started.change_profile_picture(
                        b"binary-jpeg", "STARTUP-AVATAR-ID")
                self.assertEqual(result, {"status": "ok"})
                self.assertEqual(started.account_edit(biography="new bio"),
                                 {"status": "ok"})

                calls = started.private.calls
                api_read = next(call for call in calls
                                if call["method"] == "GET"
                                and "/accounts/current_user/" in call["url"])
                avatar_upload = next(call for call in calls
                                     if "/rupload_igphoto/" in call["url"])
                avatar_bind = next(call for call in calls
                                   if "/accounts/change_profile_picture/"
                                   in call["url"])
                profile_edit = next(call for call in calls
                                    if "/accounts/set_biography/" in call["url"])
                for call in (api_read, avatar_upload, avatar_bind, profile_edit):
                    self.assertEqual(header(call, "X-IG-Timezone-Offset"),
                                     expected_offset, call)
                # current_user issues the fresh claim; rupload and binding use it.
                self.assertEqual(header(avatar_upload, "X-IG-WWW-Claim"),
                                 fresh_claim)
                self.assertEqual(header(avatar_upload, "Authorization"),
                                 account["ios_token"])
                self.assertEqual(header(avatar_upload, "Cookie"), "")
                self.assertEqual(avatar_upload["cookies_at_request"], {})

    def test_avatar_rupload_reuses_startup_timezone_over_stale_meta_dump(self):
        def respond(method, url, _kwargs):
            if method == "GET":
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"x-ig-set-www-claim": "hmac.timezone-refresh"})
            return FakeResponse({"status": "ok"})

        client = make_client(respond, locale="en_US", claim="0")
        # Reproduce the split that yielded job 310's two wire values: API state
        # already selected the imported -21600, while the account dump still
        # carries +7200 from the egress zone. Rupload must not re-resolve it.
        client.account["ios_meta_json"] = json.dumps({
            "timezone_offset": "7200"})
        client.state["timezone_offset"] = "-21600"
        client.headers["X-IG-Timezone-Offset"] = "-21600"
        client.private.headers["X-IG-Timezone-Offset"] = "-21600"
        client._kraken_egress_locale_profile = {"tz_offset_sec": -21600}

        result = client.upload_avatar(b"binary-jpeg", "STALE-META-TZ")
        self.assertEqual(result, {"status": "ok"})
        api_read, avatar_upload = client.private.calls
        self.assertEqual(header(api_read, "X-IG-Timezone-Offset"), "-21600")
        self.assertEqual(header(avatar_upload, "X-IG-Timezone-Offset"), "-21600")

    def test_avatar_bind_uses_named_auth_route_and_boolean_fbuploader_flag(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            if method == "POST":
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond)
        old_trace_enabled = http_log.is_trace_enabled()
        old_trace_sink = http_log._trace_sink
        traces = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: traces.append((level, line)))
        http_log.set_trace_enabled(True)
        try:
            with patch("kraken.tls.time.sleep"), \
                    patch("kraken.tls.random.uniform", return_value=2.0):
                result = client.change_profile_picture(b"binary-jpeg", "BIND-ROUTE")
        finally:
            http_log.set_trace_enabled(old_trace_enabled)
            http_log.set_trace_sink(old_trace_sink)

        self.assertEqual(result, {"status": "ok"})
        bind = next(call for call in client.private.calls
                    if "/accounts/change_profile_picture/" in call["url"])
        body = signed_body(bind)
        self.assertIs(body["use_fbuploader"], True)
        self.assertEqual(body["upload_id"], "BIND-ROUTE")
        self.assertTrue(header(bind, "Authorization").startswith("Bearer IGT:2:"))
        self.assertEqual(header(bind, "Cookie"), "")
        self.assertEqual(bind["cookies_at_request"], {})
        route_rows = [json.loads(line) for _level, line in traces
                      if json.loads(line).get("event") == "native.auth_route"]
        self.assertTrue(any(row.get("route") == "change_profile_picture"
                            and row.get("auth_mode") == "igt2"
                            for row in route_rows), traces)

    def test_legacy_avatar_bind_fallback_uses_boolean_fbuploader(self):
        session = FakeHttpSession(
            lambda _method, _url, _kwargs: FakeResponse({"status": "ok"}))
        session.headers.update({"Authorization": "Bearer IGT:2:legacy"})
        client = SimpleNamespace(
            private=session, app_id=tls.NativeIosClient.APP_ID,
            photo_rupload=Mock(), authorization_data={},
            _kraken_ios_uuids={"guid": "LEGACY-GUID",
                               "uuid": "LEGACY-UUID",
                               "device_id": "LEGACY-DEVICE"})

        with patch.object(ios_avatar, "upload_photo_via_client",
                          return_value="LEGACY-AVATAR-ID"), \
                patch("kraken.ios_avatar.time.sleep"), \
                patch("kraken.ios_avatar.random.uniform", return_value=0.0):
            result = ios_avatar.set_profile_picture(
                client, Path("legacy-avatar.jpg"), dump=False)

        self.assertTrue(result["ok"], result)
        self.assertEqual(len(session.calls), 1)
        bind = session.calls[0]
        body = json.loads(parse_qs(bind["kwargs"]["data"])
                          ["signed_body"][0].split(".", 1)[1])
        self.assertIs(body["use_fbuploader"], True)
        self.assertEqual(body["upload_id"], "LEGACY-AVATAR-ID")
        self.assertEqual(body["_uuid"], "LEGACY-GUID")
        self.assertEqual(body["device_id"], "LEGACY-DEVICE")

    def test_legacy_avatar_bind_uses_private_request_when_available(self):
        session = FakeHttpSession(lambda *_: FakeResponse({"status": "ok"}))
        private_request = Mock(return_value=FakeResponse({"status": "ok"}))
        client = SimpleNamespace(
            private=session, app_id=tls.NativeIosClient.APP_ID,
            authorization_data={}, private_request=private_request,
            _kraken_ios_uuids={
                "guid": "NATIVE-GUID", "uuid": "NATIVE-UUID",
                "device_id": "NATIVE-DEVICE"})

        with patch.object(ios_avatar, "upload_photo_via_client",
                          return_value="NATIVE-UPLOAD-ID"), \
                patch("kraken.ios_avatar.time.sleep"), \
                patch("kraken.ios_avatar.random.uniform", return_value=0.0):
            result = ios_avatar.set_profile_picture(
                client, Path("legacy-avatar.jpg"), dump=False)

        self.assertTrue(result["ok"], result)
        private_request.assert_called_once()
        args, kwargs = private_request.call_args
        self.assertEqual(args, ("accounts/change_profile_picture/",))
        self.assertTrue(kwargs["with_signature"])
        self.assertEqual(kwargs["data"]["_uuid"], "NATIVE-GUID")
        self.assertEqual(kwargs["data"]["device_id"], "NATIVE-DEVICE")
        self.assertEqual(kwargs["data"]["upload_id"], "NATIVE-UPLOAD-ID")
        self.assertEqual(session.calls, [])

    def test_bind_400_is_not_retried_with_another_auth_mode(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "/accounts/current_user/" in url:
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                return FakeResponse({"status": "ok"})
            if method == "POST" and "/change_profile_picture/" in url:
                return FakeResponse(
                    {"message": "Invalid request", "status": "fail"},
                    status=400)
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond)
        client.private.cookies.set("sessionid", "123456%3Abind-cookie")
        client.private.cookies.set("ds_user_id", "123456")
        client.state["mid"] = "MID-BIND-400"
        client.headers["X-MID"] = "MID-BIND-400"
        client._on_state_update = Mock()
        old_trace_enabled = http_log.is_trace_enabled()
        old_trace_sink = http_log._trace_sink
        traces = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: traces.append((level, line)))
        http_log.set_trace_enabled(True)
        try:
            with patch("kraken.tls.time.sleep"), \
                    patch("kraken.tls.random.uniform", return_value=2.0), \
                    self.assertRaises(tls.NativeHttpError):
                client.change_profile_picture(b"binary-jpeg", "BIND-400")
        finally:
            http_log.set_trace_enabled(old_trace_enabled)
            http_log.set_trace_sink(old_trace_sink)

        bind_calls = [call for call in client.private.calls
                      if "/accounts/change_profile_picture/" in call["url"]]
        self.assertEqual(len(bind_calls), 1)
        bind = bind_calls[0]
        self.assertTrue(header(bind, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(bind, "Cookie"), "")
        self.assertNotIn("sessionid", bind["cookies_at_request"])
        self.assertEqual(bind["cookies_at_request"], {"ds_user_id": "123456"})
        bind_routes = [json.loads(line) for _level, line in traces
                       if json.loads(line).get("event") == "native.auth_route"
                       and json.loads(line).get("route") == "change_profile_picture"]
        self.assertEqual(len(bind_routes), 2, traces)
        self.assertEqual(bind_routes[0]["auth_mode"], "igt2")
        self.assertFalse(bind_routes[0]["sessionid_cookie_present"])
        self.assertEqual(bind_routes[1]["fallback_reason"],
                         "igt2_http_400_no_retry")

    def test_confirmed_igt2_avatar_uses_zero_claim_when_current_user_omits_it(self):
        def respond(method, url, kwargs):
            if method == "GET":
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            return FakeResponse({"status": "ok"})

        client = make_client(respond, locale="en_US", claim="0")
        with patch("kraken.tls.time.sleep") as sleep, \
                patch("kraken.tls.random.uniform", return_value=2.0):
            result = client.change_profile_picture(b"binary-jpeg", "ZERO-CLAIM")
        sleep.assert_called_once_with(2.0)

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "POST"])
        upload, change = client.private.calls[1:]
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), "0")
        self.assertEqual(header(change, "X-IG-WWW-Claim"), "0")
        self.assertIn("rupload_igphoto", upload["url"])
        self.assertIn("change_profile_picture", change["url"])

    def test_avatar_rupload_response_claim_is_used_by_binding_post(self):
        fresh_claim = "hmac.avatar-rupload-response"

        def respond(method, url, kwargs):
            if method == "GET":
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                self.assertEqual(header({"kwargs": kwargs}, "X-IG-WWW-Claim"),
                                 "0")
                return FakeResponse(
                    {"status": "ok"},
                    headers={"x-ig-set-www-claim": fresh_claim})
            if method == "POST" and "change_profile_picture" in url:
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        with patch("kraken.tls.time.sleep"), \
                patch("kraken.tls.random.uniform", return_value=2.0):
            result = client.change_profile_picture(
                b"binary-jpeg", "AVATAR-RUPLOAD-CLAIM")

        self.assertEqual(result, {"status": "ok"})
        calls = client.private.calls
        self.assertEqual(header(calls[1], "X-IG-WWW-Claim"), "0")
        self.assertEqual(header(calls[2], "X-IG-WWW-Claim"), fresh_claim)
        self.assertEqual(client.state["www_claim"], fresh_claim)
        persisted = [call.args[0].get("X-IG-WWW-Claim")
                     for call in client._on_state_update.call_args_list
                     if call.args and isinstance(call.args[0], dict)]
        self.assertIn(fresh_claim, persisted)

    def test_generic_photo_rupload_prefers_igt2_over_cookie_state(self):
        client = make_client(lambda *_: FakeResponse({"status": "ok"}))
        client.private.cookies.set("sessionid", "123456%3Ageneric-photo")
        client.private.cookies.set("ds_user_id", "123456")
        client.state["mid"] = "MID-GENERIC-PHOTO"
        client.state["rur"] = "RVA,GENERIC-PHOTO"
        client.headers["X-MID"] = "MID-GENERIC-PHOTO"
        client.headers["ig-u-rur"] = "RVA,GENERIC-PHOTO"
        client._kraken_current_user_live = True
        client._kraken_current_user_id = "123456"
        client._kraken_current_user_checked_at = tls.time.time()

        result = client.upload_photo(
            "GENERIC-PHOTO-ENTITY", b"binary-jpeg", "GENERIC-PHOTO-ID")

        self.assertEqual(result, {"status": "ok"})
        self.assertEqual(len(client.private.calls), 1)
        upload = client.private.calls[0]
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertNotIn("sessionid", upload["cookies_at_request"])
        self.assertEqual(upload["cookies_at_request"],
                         {"ds_user_id": "123456"})

    def test_avatar_never_emits_igt2_sessionid_as_cookie_when_dump_empty(self):
        fresh_claim = "hmac.avatar-token-cookie"

        def respond(method, url, _kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"x-ig-set-www-claim": fresh_claim,
                             "ig-set-x-mid": "MID-FRESH-AVATAR",
                             "ig-set-u-rur": "RVA,FRESH-AVATAR"})
            if method == "POST":
                return FakeResponse({"status": "ok"})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        client.account["cookies"] = []
        client.account["cookies_json"] = "[]"
        token = ios_session.encode_token({
            "ds_user_id": "123456",
            "sessionid": "123456:from-igt2-payload",
            "mid": "MID-STALE-AVATAR",
            "rur": "RVA,STALE-AVATAR",
            "should_use_header_over_cookies": True,
        })
        client.account["ios_token"] = token
        client.state["authorization"] = token
        client.headers["Authorization"] = token
        client.private.headers["Authorization"] = token
        client.state["mid"] = "MID-STALE-AVATAR"
        client.headers["X-MID"] = "MID-STALE-AVATAR"
        client.private.headers["X-MID"] = "MID-STALE-AVATAR"
        self.assertEqual(client.private.cookies.get_dict(), {})

        old_trace_enabled = http_log.is_trace_enabled()
        old_trace_sink = http_log._trace_sink
        traces = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: traces.append((level, line)))
        http_log.set_trace_enabled(True)
        try:
            with patch("kraken.tls.time.sleep"), \
                    patch("kraken.tls.random.uniform", return_value=2.0):
                result = client.change_profile_picture(
                    b"binary-jpeg", "AVATAR-IGT2-SESSIONID")
        finally:
            http_log.set_trace_enabled(old_trace_enabled)
            http_log.set_trace_sink(old_trace_sink)

        self.assertEqual(result, {"status": "ok"})
        upload = next(call for call in client.private.calls
                      if "/rupload_igphoto/" in call["url"])
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertNotIn("sessionid", upload["cookies_at_request"])
        self.assertEqual(header(upload, "X-MID"), "MID-FRESH-AVATAR")
        self.assertEqual(client.private.cookies.get_dict(), {})

        route_rows = [json.loads(line) for _level, line in traces
                      if json.loads(line).get("event") == "native.auth_route"]
        self.assertTrue(route_rows, traces)
        self.assertEqual(route_rows[0]["auth_mode"], "igt2")
        self.assertFalse(route_rows[0]["sessionid_cookie_present"])
        self.assertEqual(route_rows[0]["fallback_reason"],
                         "valid_igt2_authorization_available")
        self.assertNotIn("from-igt2-payload", "\n".join(
            line for _level, line in traces))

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

    def test_http200_generic_avatar_failure_uses_one_native_multipart_fallback(self):
        generic_message = (
            "We're sorry, but something went wrong. Please try again.")
        cases = (("igt2", ""), ("cookie", "csrf-native-cookie"))
        for mode, csrf_token in cases:
            with self.subTest(auth_mode=mode, csrf=bool(csrf_token)):
                counts = {"signed_bind": 0, "multipart_bind": 0}
                captured = {}
                wire_order = []

                def respond(method, url, kwargs):
                    if method == "GET" and "current_user" in url:
                        return FakeResponse({
                            "status": "ok", "user": {"pk": "123456"}})
                    if method == "POST" and "/rupload_igphoto/" in url:
                        return FakeResponse({"status": "ok"})
                    if method == "POST" and "/change_profile_picture/" in url:
                        content_type = header(
                            {"kwargs": kwargs}, "Content-Type").lower()
                        if content_type.startswith("multipart/form-data;"):
                            counts["multipart_bind"] += 1
                            wire_order.append("multipart")
                            captured["multipart"] = {
                                "url": url, "kwargs": kwargs,
                            }
                            return FakeResponse({"status": "ok"})
                        counts["signed_bind"] += 1
                        wire_order.append("signed")
                        captured["signed"] = {"url": url, "kwargs": kwargs}
                        return FakeResponse({
                            "status": "fail", "message": generic_message})
                    self.fail(f"unexpected request: {method} {url}")

                client = make_client(respond, locale="en_US", claim="0")
                if mode == "cookie":
                    client.private.cookies.set(
                        "sessionid", "123456:avatar-native-cookie")
                    client.private.cookies.set("ds_user_id", "123456")
                    client.private.cookies.set("csrftoken", csrf_token)
                    # Exercise Cookie compatibility only when no usable IGT:2
                    # credential exists; otherwise native IGT:2 must win.
                    client.account.pop("ios_token", None)
                    client.state.pop("authorization", None)
                    client.headers.pop("Authorization", None)
                    client.private.headers.pop("Authorization", None)

                previous_enabled = http_log.is_trace_enabled()
                previous_sink = http_log._trace_sink
                records = []
                http_log.set_trace_sink(
                    lambda level, line, task_id=None: records.append(line))
                http_log.set_trace_enabled(True)
                try:
                    with patch("kraken.tls.time.sleep", return_value=None) as wait, \
                            patch("kraken.tls.random.uniform",
                                  return_value=2.0) as choose_delay:
                        result = client.change_profile_picture(
                            b"prepared-rgb-jpeg", f"GENERIC-{mode.upper()}",
                            auth_mode=mode)
                    choose_delay.assert_any_call(2.0, 5.0)
                    wait.assert_any_call(2.0)
                finally:
                    http_log.set_trace_enabled(previous_enabled)
                    http_log.set_trace_sink(previous_sink)

                self.assertEqual(result, {"status": "ok"})
                self.assertEqual(counts, {"signed_bind": 1,
                                          "multipart_bind": 1})
                self.assertEqual(wire_order, ["signed", "multipart"])
                self.assertEqual(client._kraken_last_avatar_bind_auth_metadata[
                    "bind_auth_mode"], mode)
                self.assertTrue(client._kraken_last_avatar_bind_auth_metadata[
                    "auth_mode_matched"])
                signed = captured["signed"]
                multipart = captured["multipart"]
                self.assertEqual(signed["url"], multipart["url"])
                self.assertNotIn("/api/v1/web/", multipart["url"])
                signed_payload = signed_body({"kwargs": signed["kwargs"]})
                self.assertIs(signed_payload["use_fbuploader"], True)

                self.assertEqual(header({"kwargs": signed["kwargs"]},
                                        "Authorization"),
                                 header({"kwargs": multipart["kwargs"]},
                                        "Authorization"))
                self.assertEqual(header({"kwargs": signed["kwargs"]},
                                        "Cookie"),
                                 header({"kwargs": multipart["kwargs"]},
                                        "Cookie"))
                self.assertEqual(counts["multipart_bind"], 1)
                content_type = header({"kwargs": multipart["kwargs"]},
                                      "Content-Type")
                self.assertTrue(content_type.startswith("multipart/form-data; "))
                boundary = content_type.split("boundary=", 1)[1]
                self.assertRegex(boundary, r"^[0-9a-f]{32}$")
                self.assertNotIn("kraken", boundary.lower())
                body = multipart["kwargs"]["data"]
                self.assertIsInstance(body, bytes)
                self.assertEqual(header({"kwargs": multipart["kwargs"]},
                                        "Content-Length"), str(len(body)))
                self.assertIn(b"--" + boundary.encode("ascii") + b"\r\n", body)
                self.assertIn(
                    b'Content-Disposition: form-data; name="_uid"\r\n\r\n'
                    b"123456\r\n", body)
                self.assertIn(
                    b'Content-Disposition: form-data; name="_uuid"\r\n\r\n'
                    b"DEVICE-1\r\n", body)
                self.assertIn(
                    b'Content-Disposition: form-data; name="device_id"\r\n\r\n'
                    b"DEVICE-1\r\n", body)
                self.assertIn(
                    b'Content-Disposition: form-data; name="profile_pic"; '
                    b'filename="profile_pic.jpg"\r\n'
                    b"Content-Type: image/jpeg\r\n\r\n"
                    b"prepared-rgb-jpeg\r\n", body)
                if csrf_token:
                    self.assertIn(
                        b'Content-Disposition: form-data; name="_csrftoken"'
                        b"\r\n\r\n" + csrf_token.encode() + b"\r\n", body)
                else:
                    self.assertNotIn(b'name="_csrftoken"', body)

                fallback_events = [json.loads(line) for line in records
                                   if json.loads(line).get("event")
                                   == "avatar_bind_fallback"]
                self.assertEqual(len(fallback_events), 1)
                self.assertEqual(fallback_events[0]["strategy"],
                                 "native_multipart")
                self.assertEqual(fallback_events[0]["http_status"], 200)
                self.assertEqual(fallback_events[0]["ig_status"], "ok")
                self.assertEqual(fallback_events[0]["trigger_http_status"], 200)
                self.assertEqual(fallback_events[0]["trigger_ig_status"], "fail")
                trace_text = "\n".join(records)
                self.assertNotIn("prepared-rgb-jpeg", trace_text)
                self.assertNotIn("csrf-native-cookie", trace_text)
                self.assertNotIn("avatar-native-cookie", trace_text)

    def test_ios_avatar_result_preserves_fallback_ig_status(self):
        generic_message = (
            "We're sorry, but something went wrong. Please try again.")

        def respond(method, url, kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse({
                    "status": "ok", "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                params = json.loads(header(
                    {"kwargs": kwargs}, "X-Instagram-Rupload-Params"))
                return FakeResponse({
                    "status": "ok", "upload_id": params["upload_id"]})
            if method == "POST" and "/change_profile_picture/" in url:
                content_type = header({"kwargs": kwargs}, "Content-Type").lower()
                if content_type.startswith("multipart/form-data;"):
                    return FakeResponse({"status": "ok"})
                return FakeResponse({"status": "fail",
                                     "message": generic_message})
            self.fail(f"unexpected request: {method} {url}")

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-status-") as td:
            source = Path(td) / "avatar.png"
            source.write_bytes(b"image placeholder")
            client = make_client(respond, locale="en_US", claim="0")
            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"prepared-rgb-jpeg", "image/jpeg")), \
                    patch("kraken.tls.time.sleep", return_value=None), \
                    patch("kraken.tls.random.uniform", return_value=2.0):
                result = ios_avatar.set_profile_picture(
                    client, source, dump=False)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["avatar_update_status"], "succeeded")
        self.assertEqual(result["ig_status"], "ok")
        self.assertEqual(client._kraken_avatar_ig_status, "ok")

    def test_native_multipart_avatar_fallback_http400_is_terminal(self):
        generic_message = (
            "We're sorry, but something went wrong. Please try again.")
        counts = {"signed_bind": 0, "multipart_bind": 0}

        def respond(method, url, kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse({"status": "ok",
                                     "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                return FakeResponse({"status": "ok"})
            if method == "POST" and "/change_profile_picture/" in url:
                content_type = header({"kwargs": kwargs}, "Content-Type").lower()
                if content_type.startswith("multipart/form-data;"):
                    counts["multipart_bind"] += 1
                    self.assertEqual(header({"kwargs": kwargs},
                                            "Content-Length"),
                                     str(len(kwargs["data"])))
                    return FakeResponse(
                        {"status": "fail", "message": "invalid avatar"},
                        status=400)
                counts["signed_bind"] += 1
                return FakeResponse({"status": "fail",
                                     "message": generic_message})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        records = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: records.append(line))
        http_log.set_trace_enabled(True)
        try:
            with patch("kraken.tls.time.sleep", return_value=None), \
                    patch("kraken.tls.random.uniform", return_value=2.0), \
                    self.assertRaises(tls.NativeHttpError) as raised:
                client.change_profile_picture(
                    b"prepared-rgb-jpeg", "FALLBACK-400", auth_mode="igt2")
        finally:
            http_log.set_trace_enabled(previous_enabled)
            http_log.set_trace_sink(previous_sink)

        self.assertEqual(raised.exception.response.status_code, 400)
        self.assertEqual(raised.exception.avatar_ig_status, "fail")
        self.assertEqual(client._kraken_avatar_ig_status, "fail")
        self.assertEqual(counts, {"signed_bind": 1, "multipart_bind": 1})
        self.assertEqual(len([call for call in client.private.calls
                              if "/accounts/change_profile_picture/"
                              in call["url"]]), 2)
        fallback_event = next(json.loads(line) for line in records
                              if json.loads(line).get("event")
                              == "avatar_bind_fallback")
        self.assertEqual(fallback_event["http_status"], 400)
        self.assertEqual(fallback_event["ig_status"], "fail")
        result_events = [json.loads(line) for line in records
                         if json.loads(line).get("event") == "avatar.update_result"]
        self.assertEqual(len(result_events), 1)
        self.assertEqual(result_events[0]["http_status"], 400)
        self.assertEqual(result_events[0]["avatar_update_status"], "failed")
        self.assertEqual(result_events[0]["ig_status"], "fail")

    def test_avatar_blocking_responses_do_not_retry_multipart_or_auth(self):
        cases = (("challenge_required", 200),
                 ("checkpoint_required", 200),
                 ("feedback_required", 200),
                 ("login_required", 200),
                 ("login_required", 403),
                 ("invalid image format", 200))
        for marker, http_status in cases:
            with self.subTest(marker=marker, http_status=http_status):
                def respond(method, url, _kwargs):
                    if method == "GET" and "current_user" in url:
                        return FakeResponse({
                            "status": "ok", "user": {"pk": "123456"}})
                    if method == "POST" and "/rupload_igphoto/" in url:
                        return FakeResponse({"status": "ok"})
                    if method == "POST" and "/change_profile_picture/" in url:
                        return FakeResponse(
                            {"status": "fail", "message": marker},
                            status=http_status)
                    self.fail(f"unexpected request: {method} {url}")

                client = make_client(respond, locale="en_US", claim="0")
                client.private.cookies.set(
                    "sessionid", "123456:verified-native-cookie")
                client.private.cookies.set("ds_user_id", "123456")
                with patch("kraken.tls.time.sleep", return_value=None), \
                        patch("kraken.tls.random.uniform", return_value=2.0), \
                        self.assertRaises((RuntimeError, tls.NativeHttpError)):
                    client.change_profile_picture(
                        b"prepared-rgb-jpeg", f"NO-RETRY-{marker}-{http_status}",
                        auth_mode="igt2")

                bind_calls = [call for call in client.private.calls
                              if "/accounts/change_profile_picture/"
                              in call["url"]]
                self.assertEqual(len(bind_calls), 1)
                self.assertFalse(any(
                    "multipart/form-data" in header(call, "Content-Type").lower()
                    for call in bind_calls))
                self.assertFalse(any("/api/v1/web/" in call["url"]
                                     for call in client.private.calls))
                self.assertEqual(client._kraken_last_avatar_bind_auth_metadata[
                    "bind_auth_mode"], "igt2")

    def test_http_200_avatar_bind_rejection_emits_safe_result_event(self):
        private_email = "avatar-user-private@example.test"

        def respond(method, url, _kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                return FakeResponse({"status": "ok"})
            if method == "POST" and "/change_profile_picture/" in url:
                return FakeResponse({
                    "status": "fail",
                    "message": f"Rejected for {private_email}",
                })
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        records = []
        http_log.set_trace_sink(
            lambda level, line, task_id=None: records.append(line))
        http_log.set_trace_enabled(True)
        try:
            with patch("kraken.tls.time.sleep", return_value=None), \
                    patch("kraken.tls.random.uniform", return_value=2.0), \
                    self.assertRaisesRegex(
                        RuntimeError, "Instagram rejected avatar change"):
                client.change_profile_picture(b"binary-jpeg", "APP-FAIL-ID")
        finally:
            http_log.set_trace_enabled(previous_enabled)
            http_log.set_trace_sink(previous_sink)

        event = next(json.loads(line) for line in records
                     if json.loads(line).get("event") == "avatar.update_result")
        self.assertEqual(event["http_status"], 200)
        self.assertEqual(event["avatar_update_status"], "failed")
        self.assertEqual(event["reason"], "Rejected for [REDACTED]")
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "POST"])
        serialized = "\n".join(records)
        self.assertNotIn(private_email, serialized)
        self.assertNotIn("APP-FAIL-ID", serialized)

    def test_zero_claim_is_logged_when_current_user_issues_no_claim(self):
        client = make_client(
            lambda method, _url, _kwargs: FakeResponse(
                {"status": "ok", "user": {"pk": "123456"}})
            if method == "GET" else FakeResponse({"status": "ok"}),
            locale="en_US", claim="0")
        traces = []
        client._kraken_step = lambda message, stage, level: traces.append(
            (message, stage, level))

        client.get_current_user()

        self.assertTrue(any(
            "current_user HTTP 200" in message
            and "fresh x-ig-set-www-claim=absent" in message
            and "www_claim_kind=missing" in message
            and "www_claim_action=unchanged" in message
            and "fresh_www_claim_present=no" in message
            and "saved www_claim=absent" in message
            for message, _stage, _level in traces), traces)
        self.assertNotIn("www_claim", client.state)

    def test_claims_from_current_user_discover_and_seen_are_synced_and_persisted(self):
        fresh = {
            "current_user": "hmac.current-user-claim",
            "discover": "hmac.discover-claim",
            "seen": "hmac.seen-claim",
        }

        def respond(method, url, kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}},
                    headers={"X-IG-Set-Www-Claim": fresh["current_user"]})
            if method == "POST" and "clips/discover" in url:
                return FakeResponse(
                    {"status": "ok", "items": [{
                        "media": {"pk": "9001", "media_type": 2,
                                 "code": "Caaa"}}]},
                    headers={"x-ig-set-www-claim": fresh["discover"]})
            if method == "POST" and "clips/write_seen_state" in url:
                sent_claim = next((str(value) for key, value in
                                   kwargs["headers"].items()
                                   if str(key).lower() == "x-ig-www-claim"), "")
                self.assertEqual(sent_claim, fresh["discover"])
                return FakeResponse(
                    {"status": "ok"},
                    headers={"ig-set-www-claim": fresh["seen"]})
            self.fail(f"unexpected request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        traces = []
        client._kraken_step = lambda message, stage, level: traces.append(
            (message, stage, level))
        client.get_current_user()
        warm = IosWarmupEngine(
            client,
            {"warmup_posts_min": 1, "warmup_posts_max": 1,
             "warmup_view_min": 1, "warmup_view_max": 1,
             "warmup_like": 0},
        )
        warm._pause = Mock()

        result = warm.run("startup")

        self.assertTrue(result["ok"])
        self.assertEqual(client.state["www_claim"], fresh["seen"])
        calls = client.private.calls
        self.assertEqual([call["method"] for call in calls],
                         ["GET", "POST", "POST"])
        self.assertEqual(header(calls[1], "X-IG-WWW-Claim"),
                         fresh["current_user"])
        self.assertEqual(header(calls[2], "X-IG-WWW-Claim"),
                         fresh["discover"])
        persisted_claims = [call.args[0].get("X-IG-WWW-Claim")
                            for call in client._on_state_update.call_args_list
                            if call.args and isinstance(call.args[0], dict)]
        for claim in fresh.values():
            self.assertIn(claim, persisted_claims)
        for endpoint in ("current_user", "clips/discover",
                         "clips/write_seen_state"):
            self.assertTrue(any(endpoint in message for message, _, _ in traces),
                            (endpoint, traces))
        self.assertTrue(any("saved www_claim=real_hmac" in message
                            for message, _, _ in traces), traces)

    def test_manual_avatar_photo_fallback_uses_avatar_schema(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-photo-fallback-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            session = FakeHttpSession(
                lambda *_: FakeResponse({"status": "ok"}))
            legacy = SimpleNamespace(
                private=session,
                photo_rupload=Mock(side_effect=RuntimeError("legacy unavailable")),
                app_id=tls.NativeIosClient.APP_ID,
            )

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"fallback-jpeg", "image/jpeg")):
                upload_id = ios_avatar.upload_photo_via_client(
                    legacy, source, token="Bearer IGT:2:fallback-token",
                    dump=False)

        self.assertTrue(upload_id)
        self.assertEqual(len(session.calls), 1)
        legacy.photo_rupload.assert_not_called()
        call = session.calls[0]
        self.assertEqual(header(call, "Content-Length"),
                         str(len(call["kwargs"]["data"])))
        params = json.loads(header(call, "X-Instagram-Rupload-Params"))
        self.assertEqual(params["upload_id"], upload_id)
        self.assertEqual(params["media_type"], "1")
        self.assertNotIn("xsharing_user_ids", params)
        self.assertNotIn("retry_context", params)

    def test_private_transport_fallback_does_not_require_legacy_photo_method(self):
        def respond(_method, _url, _kwargs):
            return FakeResponse({"status": "ok"})

        with tempfile.TemporaryDirectory(prefix="avatar-private-transport-") as td:
            source = Path(td) / "avatar.png"
            source.write_bytes(b"input-placeholder")
            session = FakeHttpSession(respond)
            session.headers.update({
                "Authorization": "Bearer IGT:2:private-transport-token",
                "X-IG-App-ID": tls.NativeIosClient.APP_ID,
            })
            client = SimpleNamespace(
                private=session, app_id=tls.NativeIosClient.APP_ID,
                authorization_data={},
                _kraken_ios_uuids={"uuid": "DEVICE-1",
                                   "device_id": "DEVICE-1"})
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "avatar-private-transport"
            engine.save = Mock()
            engine.step = Mock()
            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"prepared-jpeg", "image/jpeg")), \
                    patch("kraken.ios_avatar.time.sleep", return_value=None), \
                    patch("kraken.ios_avatar.random.uniform", return_value=2.0):
                self.assertTrue(engine.change_avatar(source))

        self.assertEqual(len(session.calls), 2)
        params = json.loads(header(
            session.calls[0], "X-Instagram-Rupload-Params"))
        bind = signed_body(session.calls[1])
        self.assertEqual(bind["upload_id"], params["upload_id"])
        engine.save.assert_called_once()

    def test_manual_rupload_requires_success_status_and_matching_upload_id(self):
        source = Path("prepared-avatar.jpg")
        prepared = (b"prepared-jpeg", "image/jpeg")
        missing_status = FakeHttpSession(
            lambda *_: FakeResponse({"upload_id": "ignored"}))
        with self.assertRaisesRegex(RuntimeError, "status=missing"):
            ios_avatar.upload_photo(
                missing_status, source, dump=False,
                _prepared_image=prepared)
        self.assertEqual(header(missing_status.calls[0], "Content-Length"),
                         str(len(prepared[0])))

        wrong_id = FakeHttpSession(
            lambda *_: FakeResponse({
                "status": "ok", "upload_id": "different-upload"}))
        with self.assertRaisesRegex(RuntimeError, "different avatar upload_id"):
            ios_avatar.upload_photo(
                wrong_id, source, dump=False,
                _prepared_image=prepared)

    def test_legacy_avatar_bind_signed_body_keeps_bool_and_can_omit_flag(self):
        with tempfile.TemporaryDirectory(
                prefix="kraken-legacy-avatar-bool-") as td:
            source = Path(td) / "legacy.png"
            source.write_bytes(b"image placeholder")
            for index, use_fbuploader in enumerate((True, None)):
                with self.subTest(use_fbuploader=use_fbuploader):
                    private = FakeHttpSession(
                        lambda method, url, _kwargs: FakeResponse(
                            {"status": "ok"}))
                    legacy = SimpleNamespace(
                        private=private, app_id=tls.NativeIosClient.APP_ID,
                        photo_rupload=Mock(return_value=(
                            f"LEGACY-UPLOAD-{index}", 0, 0)),
                        authorization_data={},
                    )
                    with patch("kraken.ios_avatar._image_bytes",
                               return_value=(b"binary-jpeg", "image/jpeg")), \
                            patch("kraken.ios_avatar.time.sleep"), \
                            patch("kraken.ios_avatar.random.uniform",
                                  return_value=0):
                        result = ios_avatar.set_profile_picture(
                            legacy, source, dump=False,
                            use_fbuploader=use_fbuploader)
                    self.assertTrue(result["ok"], result)
                    self.assertEqual(result["avatar_update_status"], "succeeded")
                    self.assertEqual(result["ig_status"], "ok")
                    self.assertEqual(len(private.calls), 2)
                    params = json.loads(header(
                        private.calls[0], "X-Instagram-Rupload-Params"))
                    self.assertEqual(header(private.calls[0], "Content-Length"),
                                     str(len(private.calls[0]["kwargs"]["data"])))
                    legacy.photo_rupload.assert_not_called()
                    body = signed_body(private.calls[-1])
                    self.assertEqual(body["upload_id"], params["upload_id"])
                    if use_fbuploader is None:
                        self.assertNotIn("use_fbuploader", body)
                    else:
                        self.assertIs(body["use_fbuploader"], True)

    def test_avatar_rupload_403_login_required_checks_current_user_after_failure(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-post-403-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            gets = 0
            fresh_claim = "hmac.post-rupload-control"

            def respond(method, url, _kwargs):
                nonlocal gets
                if method == "GET" and "current_user" in url:
                    gets += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if gets == 2 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456",
                                                      "username": "avatar_user"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}',
                        headers={"CONTENT-TYPE": "application/json",
                                 "X-FB-DEBUG": "avatar-403-debug",
                                 "WWW-AUTHENTICATE": "Bearer realm=upload"})
                self.fail(f"avatar change must stop after rupload 403: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(EngineError) as raised:
                    engine.change_avatar(source)

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertTrue(raised.exception.retryable)
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "GET"])
        self.assertIn("rupload_igphoto", client.private.calls[1]["url"])
        self.assertIn("current_user", client.private.calls[2]["url"])
        self.assertEqual(header(client.private.calls[1], "X-IG-WWW-Claim"), "0")
        self.assertEqual(client.state["www_claim"], fresh_claim)
        messages = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "current_user HTTP 200" in message
            and "user_state=present" in message
            and "fresh_claim_summary=real_hmac" in message
            and "saved_claim_summary=real_hmac" in message
            for message in messages), messages)
        self.assertTrue(any("180-минутная пауза" in message
                            for message in messages), messages)
        engine.save.assert_not_called()

    def test_avatar_rupload_igt2_403_does_not_retry_with_cookie(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456",
                                                  "username": "avatar_user"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                return FakeResponse(
                    {"message": "login_required", "status": "fail"},
                    status=403,
                    text='{"message":"login_required","status":"fail"}')
            self.fail(f"unexpected avatar request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        client.state["mid"] = "MID-AVATAR-COOKIE"
        client.headers["X-MID"] = "MID-AVATAR-COOKIE"
        client.private.headers["X-MID"] = "MID-AVATAR-COOKIE"
        client.private.cookies.set("sessionid", "123456%3Ainitial-cookie")
        with self.assertRaises(tls.NativeHttpError):
            client.change_profile_picture(
                b"binary-jpeg", "AVATAR-COOKIE-403")

        calls = client.private.calls
        self.assertEqual([call["method"] for call in calls], ["GET", "POST"])
        upload = calls[1]
        self.assertIn("/rupload_igphoto/", upload["url"])
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertNotIn("sessionid", upload["cookies_at_request"])
        self.assertEqual(
            client._kraken_last_request_auth_metadata["auth_mode"], "igt2")
        self.assertFalse(client._kraken_last_request_auth_metadata[
            "has_sessionid"])
        self.assertFalse(any("change_profile_picture" in call["url"]
                             for call in calls))

    def test_avatar_rupload_does_not_fallback_after_logout_reason_two(self):
        def respond(method, url, _kwargs):
            if method == "GET" and "current_user" in url:
                return FakeResponse(
                    {"status": "ok", "user": {"pk": "123456"}})
            if method == "POST" and "/rupload_igphoto/" in url:
                payload = {
                    "message": "login_required", "status": "fail",
                    "logout_reason": 2,
                }
                return FakeResponse(payload, status=403, text=json.dumps(payload))
            self.fail(f"unexpected avatar request: {method} {url}")

        client = make_client(respond, locale="en_US", claim="0")
        client.private.cookies.set("sessionid", "123456%3Alogout-cookie")
        with self.assertRaises(tls.NativeHttpError):
            client.change_profile_picture(b"binary-jpeg", "AVATAR-LOGOUT-2")

        calls = client.private.calls
        self.assertEqual([call["method"] for call in calls], ["GET", "POST"])
        upload = calls[-1]
        self.assertTrue(header(upload, "Authorization").startswith(
            "Bearer IGT:2:"))
        self.assertEqual(header(upload, "Cookie"), "")
        self.assertNotIn("sessionid", upload["cookies_at_request"])
        self.assertEqual(
            client._kraken_last_request_auth_metadata["auth_mode"], "igt2")
        self.assertFalse(client._kraken_last_request_auth_metadata[
            "has_sessionid"])

    def test_standalone_photo_rupload_403_runs_control_get_before_classification(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-photo-post-403-") as td:
            source = Path(td) / "post.jpg"
            source.write_bytes(b"jpeg-bytes")
            get_count = 0
            fresh_claim = "hmac.photo-control-claim"

            def respond(method, url, _kwargs):
                nonlocal get_count
                if method == "GET" and "current_user" in url:
                    get_count += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if get_count == 2 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}')
                self.fail(f"unexpected photo request: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "photo_user"
            engine.step = Mock()
            engine.save = Mock()

            with self.assertRaises(EngineError) as raised:
                engine.photo_upload(source, "caption")

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST", "GET"])
        self.assertIn("current_user", client.private.calls[0]["url"])
        upload = client.private.calls[1]
        self.assertIn("rupload_igphoto", upload["url"])
        self.assertEqual(header(upload, "X-IG-WWW-Claim"), "0")
        params = json.loads(header(upload, "X-Instagram-Rupload-Params"))
        self.assertTrue(params["upload_id"])
        diagnostic = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "post-rupload_igphoto control GET current_user HTTP 200" in line
            and "user_state=present" in line
            and "fresh_claim_summary=real_hmac" in line
            and "saved_claim_summary=real_hmac" in line
            for line in diagnostic), diagnostic)

    def test_avatar_private_rupload_403_propagates_to_control_check(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-fallback-403-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")
            gets = 0
            fresh_claim = "hmac.avatar-fallback-control"

            def respond(method, url, _kwargs):
                nonlocal gets
                if method == "GET" and "current_user" in url:
                    gets += 1
                    headers = ({"X-IG-Set-Www-Claim": fresh_claim}
                               if gets == 1 else {})
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}},
                        headers=headers)
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "status": "fail"},
                        status=403,
                        text='{"message":"login_required","status":"fail"}')
                self.fail(f"unexpected fallback request: {method} {url}")

            native = make_client(respond, locale="en_US", claim="0")

            class LegacyAvatarClient:
                def __init__(self):
                    self.private = native.private
                    self.state = native.state
                    self.headers = native.headers
                    self.uuids = native.uuids
                    self.user_id = native.user_id
                    self.account = native.account
                    self.request = native.request
                    self.photo_rupload = Mock(side_effect=AssertionError(
                        "legacy photo_rupload must not reprocess the image"))

            legacy = LegacyAvatarClient()
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = legacy
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(EngineError) as raised:
                    engine.change_avatar(source)

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        legacy.photo_rupload.assert_not_called()
        self.assertEqual([call["method"] for call in native.private.calls],
                         ["POST", "GET"])
        self.assertIn("rupload_igphoto", native.private.calls[0]["url"])
        self.assertIn("current_user", native.private.calls[1]["url"])
        self.assertTrue(all(call["method"] != "POST"
                            or "rupload_igphoto" in call["url"]
                            for call in native.private.calls))
        diagnostics = [str(call.args[0]) for call in engine.step.call_args_list]
        self.assertTrue(any(
            "post-rupload_igphoto control GET current_user HTTP 200" in line
            and "user_state=present" in line
            and "fresh_claim_summary=real_hmac" in line
            and "saved_claim_summary=real_hmac" in line
            for line in diagnostics), diagnostics)
        engine.save.assert_not_called()

    def test_avatar_rupload_logout_reason_two_skips_control_get(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="kraken-avatar-logout2-") as td:
            source = Path(td) / "profile.png"
            source.write_bytes(b"fake avatar input")

            def respond(method, url, _kwargs):
                if method == "GET" and "current_user" in url:
                    return FakeResponse(
                        {"status": "ok", "user": {"pk": "123456"}})
                if method == "POST" and "rupload_igphoto" in url:
                    return FakeResponse(
                        {"message": "login_required", "logout_reason": 2},
                        status=403,
                        text='{"message":"login_required","logout_reason":2}')
                self.fail(f"unexpected avatar request: {method} {url}")

            client = make_client(respond, locale="en_US", claim="0")
            engine = ApiEngine.__new__(ApiEngine)
            engine._logged_in = True
            engine.cl = client
            engine.account_name = "avatar_user"
            engine.step = Mock()
            engine.save = Mock()

            with patch("kraken.ios_avatar._image_bytes",
                       return_value=(b"binary-jpeg", "image/jpeg")):
                with self.assertRaises(tls.NativeHttpError):
                    engine.change_avatar(source)

        self.assertEqual([call["method"] for call in client.private.calls],
                         ["GET", "POST"])
        engine.save.assert_not_called()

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
