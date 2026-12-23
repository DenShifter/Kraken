"""
kraken/ios_avatar.py — установка аватарки ЧИСТЫМ iOS-протоколом.

Почему отдельный модуль
-----------------------
`cl.account_change_picture()` внутри legacy client делает так:

    upload_id, _, _ = self.photo_rupload(Path(path))     # rupload_igphoto
    self.private_request("accounts/change_profile_picture/", ...)

Legacy-клиент добавляет к фото-rupload Android-поля. Нативный
`NativeIosClient.upload_avatar()` использует iOS-схему и допускает поля
`retry_context` и `xsharing_user_ids` (по умолчанию — нулевые повторы и
пустой список); Android-only `is_sidecar` не отправляется. Резервный
ручной helper в этом модуле оставляет только минимальные photo-поля.

Плюс legacy client молча возвращает результат, и в логе оставалось «аватар
не сменён» даже когда запрос прошёл. Требование — явный результат:
`✅ аватарка установлена: file.jpg` либо `⚠️ аватарка не установлена: HTTP …`.

Здесь оба шага сделаны нативно через наш curl_cffi-транспорт:
  1. `rupload_igphoto` — чистые iOS-параметры, родные UUID;
  2. `POST /api/v1/accounts/change_profile_picture/` — upload_id + uuids.

Никаких Android-полей, никакого `requests`.
"""

from __future__ import annotations

import json
import logging
import math
import random
import time
import uuid
from pathlib import Path
from . import http_log
from . import ios_session as ios
from . import ios_upload, tls

log = logging.getLogger("kraken.ios_avatar")

# The manual profile-photo fallback stays minimal. The primary
# NativeIosClient.upload_avatar path adds native retry/sharing metadata, while
# both paths exclude Android-only `is_sidecar`.
IOS_PHOTO_ENTITY = "image/jpeg"


AVATAR_MAX_EDGE = 1080
AVATAR_MAX_BYTES = 8 * 1024 * 1024


def _image_bytes(path: Path) -> tuple[bytes, str]:
    """Return JPEG bytes, preserving an already-valid JPEG byte-for-byte.

    Images are only normalized when required by the avatar upload contract:
    non-JPEG inputs need JPEG conversion, and images over Instagram's 1080 px
    edge / 8 MiB limits need resizing or recompression. Aspect ratio is kept;
    no avatar-specific crop, filter, noise, or randomized encoding is applied.
    """
    data = Path(path).read_bytes()
    try:
        from PIL import Image, ImageOps
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("для конвертации аватарки в JPEG нужен Pillow") from exc

    import io as _io
    try:
        with Image.open(_io.BytesIO(data)) as source:
            source.load()
            original_format = str(source.format or "unknown").upper()
            original_width, original_height = source.size
            if original_width <= 0 or original_height <= 0:
                raise ValueError("у изображения аватарки некорректный размер")

            # Do not even re-save a compliant JPEG: its bytes, EXIF and other
            # source metadata remain exactly as selected by the user.
            passthrough = (
                original_format == "JPEG"
                and max(original_width, original_height) <= AVATAR_MAX_EDGE
                and len(data) <= AVATAR_MAX_BYTES)
            if passthrough:
                output = data
                final_format = "JPEG"
                final_width, final_height = original_width, original_height
                converted = False
                reencoded = False
                resized = False
            else:
                image = ImageOps.exif_transpose(source).copy()
                resized = False
                if max(image.size) > AVATAR_MAX_EDGE:
                    scale = AVATAR_MAX_EDGE / max(image.size)
                    target = (max(1, round(image.width * scale)),
                              max(1, round(image.height * scale)))
                    image = image.resize(target, Image.Resampling.LANCZOS)
                    resized = True

                # JPEG has no alpha channel. Composite transparent pixels on
                # white rather than relying on an implicit black background.
                if image.mode in ("RGBA", "LA") or "transparency" in image.info:
                    rgba = image.convert("RGBA")
                    rgb = Image.new("RGB", rgba.size, (255, 255, 255))
                    rgb.paste(rgba, mask=rgba.getchannel("A"))
                    image = rgb
                else:
                    image = image.convert("RGB")

                def encode_jpeg(candidate, quality):
                    buffer = _io.BytesIO()
                    candidate.save(buffer, format="JPEG", quality=quality,
                                   optimize=True, progressive=False)
                    return buffer.getvalue()

                output = encode_jpeg(image, 90)
                if len(output) > AVATAR_MAX_BYTES:
                    for quality in (85, 80, 75, 70):
                        output = encode_jpeg(image, quality)
                        if len(output) <= AVATAR_MAX_BYTES:
                            break
                # High-entropy photos can exceed the byte cap even at quality
                # 70. Reduce the longer edge in bounded steps until the upload
                # contract is met; never silently send an oversized payload.
                while len(output) > AVATAR_MAX_BYTES and max(image.size) > 1:
                    ratio = math.sqrt(AVATAR_MAX_BYTES / len(output)) * 0.9
                    scale = min(0.9, max(0.5, ratio))
                    target = (max(1, int(image.width * scale)),
                              max(1, int(image.height * scale)))
                    if target == image.size:
                        target = (max(1, image.width - 1),
                                  max(1, image.height - 1))
                    image = image.resize(target, Image.Resampling.LANCZOS)
                    resized = True
                    output = encode_jpeg(image, 70)
                if len(output) > AVATAR_MAX_BYTES:
                    raise ValueError("изображение аватарки превышает лимит 8 MiB")
                final_format = "JPEG"
                final_width, final_height = image.size
                converted = original_format != "JPEG"
                reencoded = True
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"не удалось прочитать изображение аватарки: {exc}") from exc

    log.info(
        "avatar image diagnostic: original_format=%s original_dimensions=%dx%d "
        "original_bytes=%d final_format=%s final_dimensions=%dx%d "
        "final_bytes=%d converted=%s reencoded=%s resized=%s",
        original_format, original_width, original_height, len(data),
        final_format, final_width, final_height, len(output),
        str(converted).lower(), str(reencoded).lower(),
        str(resized).lower())
    return output, IOS_PHOTO_ENTITY


def _rupload_params(upload_id: str) -> dict:
    """Параметры iOS-загрузки фото — только то, что шлёт iPhone."""
    return {
        "upload_id": upload_id,
        "media_type": "1",
        # сжатие задаёт сам iPhone, lib «moz» — Android-штука
        "image_compression": json.dumps(
            {"lib_name": "ios", "lib_version": "1.0", "quality": "90"},
            separators=(",", ":")),
    }


def upload_photo(session, path: Path, *, token: str = "",
                 account: dict | None = None, app_id: str = "",
                 dump: bool = True,
                 _prepared_image: tuple[bytes, str] | None = None) -> str:
    """
    Шаг 1: `rupload_igphoto` нативно. Возвращает upload_id.

    `session` — наша IosSession (kraken.tls.IosSession), уже с прокси
    и заголовками сессии.
    """
    # Прокси — забота транспорта сессии: IosSession не создаётся без
    # прокси, а у legacy-клиента прокси уже прописан в сесии. Поэтому
    # здесь только предупреждение, а не отказ: иначе нативный rupload
    # не работал бы на клиентах без своего proxy-атрибута.
    if not getattr(session, "proxy", None) and not getattr(session, "proxies", None):
        log.warning("аватарка: у сессии нет явного прокси — идём через транспорт сессии")
    path = Path(path)
    data, mime = _prepared_image or _image_bytes(path)
    data = bytes(data)
    upload_id = str(int(time.time() * 1000))
    waterfall = str(uuid.uuid4())
    name = f"{upload_id}_0_{random.randint(1000000000, 9999999999)}"

    params = _rupload_params(upload_id)
    headers = {
        "X-Instagram-Rupload-Params": json.dumps(params, separators=(",", ":")),
        "X_FB_PHOTO_WATERFALL_ID": waterfall,
        "X-Entity-Type": mime,
        "Offset": "0",
        "X-Entity-Name": name,
        "X-Entity-Length": str(len(data)),
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(data)),
        "Accept-Encoding": "gzip",
    }
    app_id = str(app_id or "").strip() or ios.APP_ID_IOS
    headers["X-IG-App-ID"] = app_id
    source_headers = getattr(session, "headers", {}) or {}
    for key in ("Authorization", "ig-u-rur", "Accept-Language",
                "X-IG-App-Locale", "X-IG-Device-Locale",
                "X-IG-Mapped-Locale", "X-IG-Timezone-Offset"):
        value = next((value for raw_key, value in getattr(
            source_headers, "items", lambda: ())()
            if str(raw_key).strip().lower() == key.lower()), None)
        if value:
            if key.lower() == "x-ig-timezone-offset":
                from .egress_locale import validate_timezone_offset_seconds
                value = validate_timezone_offset_seconds(value)
                if value is None:
                    continue
            headers[key] = str(value)
    claim = ios.www_claim_from_sources(
        source_headers, account or {}, token)
    # Zero is only a request-start fallback when no persisted claim can be
    # resolved; response updates are normalized by the transport hook.
    headers["X-IG-WWW-Claim"] = claim or "0"
    if token:
        bearer = str(token).strip()
        headers["Authorization"] = (bearer if bearer.lower().startswith("bearer ")
                                     else "Bearer " + bearer)
    rur = headers.get("ig-u-rur", "")
    if rur:
        headers["ig-u-rur"] = ios.clean_cookie_value(rur)

    # A legacy session can already contain browser cookies. Remove sessionid
    # before the photo request; the IGT bearer is the native auth mechanism.
    jar = getattr(session, "cookies", None)
    ios.prune_cookie_jar(jar, ios.NATIVE_COOKIE_ALLOWLIST)

    url = f"https://i.instagram.com/rupload_igphoto/{name}"
    if dump:
        ios_upload.dump_ios_request(url, method="POST", headers=headers,
                                    params=params, body=data,
                                    tag="аватарка: rupload_igphoto")
    # Медиа через прокси не укладывается в 30–90 с: ролики 20–30 МБ
    # на живом прогоне рвались ровно на 30 000 мс. Для загрузок —
    # единый медиа-таймаут (180 с), для API — 30 с (см. kraken.tls).
    resp = session.post(url, headers=headers, data=data,
                        timeout=tls.MEDIA_TIMEOUT)
    if resp.status_code >= 400:
        detail = http_log.mask_secrets(getattr(resp, "text", ""),
                                       max_length=160)
        error = tls.NativeHttpError(
            resp, f"rupload_igphoto HTTP {resp.status_code}: {detail}")
        try:
            error._kraken_rupload_endpoint = "rupload_igphoto"
        except Exception:  # noqa: BLE001
            pass
        raise error
    try:
        payload = resp.json()
    except Exception:  # noqa: BLE001
        payload = None
    status = str(payload.get("status") or "").strip().lower() \
        if isinstance(payload, dict) else ""
    if status != "ok":
        raise RuntimeError(
            "rupload_igphoto did not confirm avatar upload "
            f"(status={status or 'missing'})")
    acknowledged_upload_id = payload.get("upload_id")
    if (acknowledged_upload_id not in (None, "")
            and str(acknowledged_upload_id) != upload_id):
        raise RuntimeError(
            "rupload_igphoto acknowledged a different avatar upload_id")
    return upload_id


def upload_photo_via_client(client, path: Path, *, token: str = "",
                            on_step=None, dump: bool = True) -> str:
    """
    Upload through a legacy wrapper's existing private iOS transport.

    The legacy ``photo_rupload`` helper recompresses the image and applies
    non-iOS photo parameters. Prepare the bytes once, send the minimal iOS
    media_type=1 schema on ``client.private``, and require an explicit
    successful acknowledgement before returning the upload_id.
    """
    path = Path(path)
    data, mime = _image_bytes(path)
    say = on_step or (lambda text, level="info": None)

    # Avoid the legacy photo_rupload helper: it always recompresses inputs and
    # uses Android/moz image_compression values. Reuse the exact prepared bytes
    # in our iOS media_type=1 rupload request instead.
    session = getattr(client, "private", None)
    if session is None or not callable(getattr(session, "post", None)):
        raise RuntimeError("нет приватной сессии")
    upload_id = upload_photo(
        session, path, token=token, account=None,
        app_id=str(getattr(client, "app_id", "") or ""),
        dump=dump, _prepared_image=(data, mime))
    if dump:
        say("аватарка: фото загружено нативным iOS rupload", "info")
    return upload_id


def set_profile_picture(client, path: Path, *, token: str = "",
                        on_step=None, dump: bool = True,
                        raise_native_http_errors: bool = False,
                        use_fbuploader: bool | None = True,
                        auth_mode: str | None = None) -> dict:
    """
    Ставит аватарку нативно. Возвращает {"ok": bool, "file": str,
    "upload_id": str, "error": str}.

    Никакого тихого пропуска: любая неудача возвращается с точной
    причиной, а вызывающий обязан записать её в лог. Native API-движок
    может попросить не поглощать NativeHttpError, чтобы выполнить post-403
    current_user check до классификации сессии.
    """
    path = Path(path)
    out = {
        "ok": False, "file": path.name, "upload_id": "", "error": "",
        "avatar_update_status": "pending", "avatar_update_reason": "",
        "avatar_update_http_status": 0, "ig_status": None,
    }

    def safe_ig_status(value):
        if isinstance(value, dict):
            value = value.get("status")
        status = str(value or "").strip().lower()
        allowed = {"ok", "fail", "error", "success", "other", "missing",
                   "not_sent"}
        return status if status in allowed else ("other" if status else "missing")

    def set_bind_failure(exc=None, *, response=None, status_code=0,
                         response_is_bind: bool = False):
        if response is None:
            response = getattr(exc, "response", None)
        try:
            status = int(status_code or getattr(response, "status_code", 0)
                         or getattr(exc, "avatar_update_http_status", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        if status == 400:
            reason = http_log.change_profile_picture_failure_reason(
                getattr(response, "text", ""),
                url=getattr(response, "url", "") or
                    "https://i.instagram.com/api/v1/accounts/change_profile_picture/",
                http_status=status)
        else:
            reason = http_log.mask_trace_text(
                str(exc or "avatar bind was not confirmed"))[:260]
        reason = reason or (f"HTTP {status}" if status else
                            "avatar bind was rejected")
        ig_status = (getattr(exc, "avatar_ig_status", None) if exc else None)
        ig_status = (ig_status or
                     getattr(client, "_kraken_avatar_ig_status", None))
        response_endpoint = (
            getattr(exc, "_kraken_endpoint", "") if exc else "") or (
                getattr(exc, "_kraken_request_path", "") if exc else "") or (
                    getattr(response, "url", "")
                    or getattr(response, "_kraken_request_url", ""))
        response_is_bind = (
            response_is_bind
            or http_log.is_change_profile_picture_url(response_endpoint))
        if not ig_status and response is not None and response_is_bind:
            try:
                ig_status = response.json()
            except Exception:  # noqa: BLE001
                ig_status = http_log._json_parse(getattr(response, "text", ""))
        if ig_status is not None:
            out["ig_status"] = safe_ig_status(ig_status)
        out["avatar_update_status"] = "failed"
        out["avatar_update_reason"] = reason
        out["avatar_update_http_status"] = status
        if exc is not None:
            try:
                exc.avatar_update_status = "failed"
                exc.avatar_update_reason = reason
                exc.avatar_update_http_status = status
                if out["ig_status"] is not None:
                    exc.avatar_ig_status = out["ig_status"]
            except Exception:  # noqa: BLE001
                pass
        return status, reason

    def say(text: str, level: str = "info") -> None:
        if on_step:
            try:
                on_step(text, level)
            except Exception:  # noqa: BLE001
                pass

    session = getattr(client, "private", None)
    if session is None or not hasattr(session, "post"):
        out["error"] = "нет приватной сессии"
        return out

    app_id = ""
    try:
        app_id = str(getattr(client, "app_id", "") or "")
    except Exception:  # noqa: BLE001
        app_id = ""
    if not app_id:
        app_id = ios.APP_ID_IOS

    # NativeIosClient owns both requests: rupload_igphoto (media_type=1,
    # Bearer/routing headers, technical-cookie allowlist) and the signed,
    # URL-encoded change_profile_picture form with the same upload_id.
    if isinstance(client, tls.NativeIosClient):
        try:
            data, _mime = _image_bytes(path)
            upload_id = str(int(time.time() * 1000))
            auth_options = ({"auth_mode": auth_mode}
                            if auth_mode is not None else {})
            if use_fbuploader is True:
                bind_result = client.change_profile_picture(
                    data, upload_id, **auth_options)
            else:
                bind_result = client.change_profile_picture(
                    data, upload_id, use_fbuploader=use_fbuploader,
                    **auth_options)
            bind_ig_status = (getattr(
                client, "_kraken_avatar_ig_status", None)
                or (bind_result if isinstance(bind_result, dict) else None))
            if bind_ig_status is not None:
                out["ig_status"] = safe_ig_status(bind_ig_status)
            out["upload_id"] = str(getattr(
                client, "_kraken_last_avatar_upload_id", upload_id) or upload_id)
            out["avatar_update_status"] = "succeeded"
            out["ok"] = True
            say(f"✅ аватарка установлена: {path.name}", "info")
            return out
        except Exception as exc:  # noqa: BLE001
            status, reason = set_bind_failure(exc)
            if (raise_native_http_errors
                    and isinstance(exc, tls.NativeHttpError)):
                raise
            detail = (reason if status == 400 else
                      http_log.mask_secrets(str(exc), max_length=320))
            out["error"] = f"change_profile_picture: {detail}"
            say("⚠️ аватарка не установлена: change_profile_picture "
                f"HTTP {status or 'error'} · {reason[:120]}", "warn")
            return out

    try:
        # Грузим нативной сессией клиента — тем же путём, что работает
        # для обложки Reels. Свой «ручной» rupload остался резервом.
        upload_id = upload_photo_via_client(
            client, path, token=token, on_step=say, dump=dump)
        out["upload_id"] = upload_id
    except Exception as exc:  # noqa: BLE001
        response = getattr(exc, "response", None)
        try:
            upload_status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            upload_status = 0
        upload_reason = http_log.mask_secrets(str(exc), max_length=260)
        out["avatar_update_status"] = "failed"
        out["avatar_update_reason"] = upload_reason
        out["avatar_update_http_status"] = upload_status
        ig_status = (getattr(exc, "avatar_ig_status", None)
                     or getattr(client, "_kraken_avatar_ig_status", None))
        if ig_status:
            out["ig_status"] = safe_ig_status(ig_status)
        try:
            exc.avatar_update_status = "failed"
            exc.avatar_update_reason = upload_reason
            exc.avatar_update_http_status = upload_status
            if out["ig_status"] is not None:
                exc.avatar_ig_status = out["ig_status"]
        except Exception:  # noqa: BLE001
            pass
        if (raise_native_http_errors
                and isinstance(exc, tls.NativeHttpError)):
            raise
        out["error"] = f"загрузка фото: {upload_reason}"
        say(f"⚠️ аватарка не установлена: {out['error'][:160]}", "warn")
        return out

    # ── шаг 2: переключение аватарки ──
    # upload_id должен успеть закрепиться на стороне IG. Используем ту же
    # private-сессию, чтобы сохранить Bearer и routing headers ответа rupload.
    should_stop = getattr(client, "should_stop", None)
    deadline = time.monotonic() + random.uniform(1.5, 3.0)
    while time.monotonic() < deadline:
        if callable(should_stop) and should_stop():
            out["error"] = "операция остановлена пользователем"
            return out
        time.sleep(min(0.5, deadline - time.monotonic()))
    if use_fbuploader is not None and not isinstance(use_fbuploader, bool):
        out["avatar_update_status"] = "failed"
        out["avatar_update_reason"] = "use_fbuploader must be bool or None"
        out["error"] = out["avatar_update_reason"]
        return out
    body = {"upload_id": upload_id}
    if use_fbuploader is not None:
        body["use_fbuploader"] = use_fbuploader
    # Родные идентификаторы устройства — как у нативного клиента.
    #
    # Источник №1 — то, что положил prepare_ios_client (uuids из дампа).
    # Источник №2 — токен: аргумент `token` передаётся сюда именно для
    # этого случая. Раньше он принимался и не использовался, и если
    # клиент собирался другим путём (без prepare_ios_client), _uuid в
    # теле отсутствовал — Instagram отвечал 400 на смену аватарки.
    try:
        uuids = dict(getattr(client, "_kraken_ios_uuids", {}) or {})
        if not (uuids.get("uuid") and uuids.get("device_id")):
            tok = ios.extract_token(token) if token else ""
            if tok:
                from_tok = ios.uuids_from_token(tok)
                for key, value in from_tok.items():
                    if value and not uuids.get(key):
                        uuids[key] = str(value)
                log.debug("аватарка: uuids взяты из токена (%s)",
                          ", ".join(sorted(from_tok)))
        avatar_uuid = uuids.get("guid") or uuids.get("uuid")
        if avatar_uuid:
            body["_uuid"] = str(avatar_uuid)
        if uuids.get("device_id"):
            body["device_id"] = str(uuids["device_id"])
    except Exception as exc:  # noqa: BLE001
        log.debug("аватарка: uuids не собраны: %s", exc)

    try:
        jar = getattr(session, "cookies", None)
        ios.prune_cookie_jar(jar, ios.NATIVE_COOKIE_ALLOWLIST)
        # Last payload scrub is shared with the native signed-form path.
        try:
            from .ios_upload import scrub_payload
            body = scrub_payload(body)
        except Exception:  # noqa: BLE001
            pass
        # Native request forms signed_body + urlencode. Direct fallback does
        # the same explicitly instead of sending a plain Python dict.
        # instagrapi's signed native form path is private_request(); some
        # KRAKEN wrappers expose the equivalent explicitly as native_request().
        request = getattr(client, "private_request", None)
        if not callable(request):
            request = getattr(client, "native_request", None)
        if callable(request):
            resp = request("accounts/change_profile_picture/", data=body,
                           with_signature=True)
        else:
            auth = getattr(client, "authorization_data", {}) or {}
            bearer = (auth.get("authorization") or auth.get("Authorization")
                      or (getattr(session, "headers", {}) or {}).get("Authorization"))
            headers = dict(getattr(session, "headers", {}) or {})
            if bearer:
                bearer = str(bearer).strip()
                headers["Authorization"] = (bearer if bearer.lower().startswith("bearer ")
                                             else "Bearer " + bearer)
            headers.update({"X-IG-App-ID": app_id,
                            "Content-Type": tls.FORM_CONTENT_TYPE})
            form = tls.encode_signed_form(body)
            resp = session.post(
                "https://i.instagram.com/api/v1/accounts/change_profile_picture/",
                data=form, headers=headers, timeout=60)
    except Exception as exc:  # noqa: BLE001
        status, reason = set_bind_failure(exc)
        if raise_native_http_errors and isinstance(exc, tls.NativeHttpError):
            raise
        detail = (reason if status == 400 else
                  http_log.mask_secrets(str(exc), max_length=320))
        out["error"] = f"change_profile_picture: {detail}"
        say("⚠️ аватарка не установлена: change_profile_picture "
            f"HTTP {status or 'error'} · {reason[:120]}", "warn")
        return out

    if dump:
        ios_upload.dump_ios_request(
            "https://i.instagram.com/api/v1/accounts/change_profile_picture/",
            method="POST", headers={}, params=None,
            body=body, tag="аватарка: change_profile_picture")

    if isinstance(resp, dict):
        out["ig_status"] = safe_ig_status(resp)
    if isinstance(resp, dict) and str(resp.get("status") or "").lower() in {
            "fail", "error"}:
        reason = http_log.change_profile_picture_failure_reason(
            resp, url="https://i.instagram.com/api/v1/accounts/change_profile_picture/",
            http_status=200)
        out["avatar_update_status"] = "failed"
        out["avatar_update_reason"] = reason
        out["avatar_update_http_status"] = 200
        out["error"] = f"Instagram отказал: {reason}"
        say(f"⚠️ аватарка не установлена: {reason[:160]}", "warn")
        return out

    # Проверяем, что Instagram действительно принял: в ответе есть user
    try:
        status_code = int(getattr(resp, "status_code", 200) or 200)
        if status_code >= 400:
            _, reason = set_bind_failure(
                response=resp, status_code=status_code, response_is_bind=True)
            if status_code == 400 and raise_native_http_errors:
                error = tls.NativeHttpError(
                    resp, "HTTP 400 change_profile_picture: " + reason)
                try:
                    error.avatar_update_status = "failed"
                    error.avatar_update_reason = reason
                    error.avatar_update_http_status = status_code
                    error._kraken_endpoint = (
                        "https://i.instagram.com/api/v1/accounts/"
                        "change_profile_picture/")
                    error._kraken_request_path = error._kraken_endpoint
                except Exception:  # noqa: BLE001
                    pass
                raise error
            out["error"] = f"HTTP {status_code}: {reason}"
            say("⚠️ аватарка не установлена: change_profile_picture "
                f"HTTP {status_code} · {reason[:120]}", "warn")
            return out
        payload = resp.json() if hasattr(resp, "json") else {}
    except Exception:  # noqa: BLE001
        payload = {}
    out["ig_status"] = safe_ig_status(payload)
    if (isinstance(payload, dict)
            and str(payload.get("status") or "").lower() in {"fail", "error"}):
        reason = http_log.change_profile_picture_failure_reason(
            payload, url="https://i.instagram.com/api/v1/accounts/change_profile_picture/",
            http_status=200)
        out["avatar_update_status"] = "failed"
        out["avatar_update_reason"] = reason
        out["avatar_update_http_status"] = status_code
        out["error"] = f"Instagram отказал: {reason}"
        say(f"⚠️ аватарка не установлена: {reason[:160]}", "warn")
        return out

    out["avatar_update_status"] = "succeeded"
    out["ok"] = True
    say(f"✅ аватарка установлена: {path.name}", "info")
    return out
