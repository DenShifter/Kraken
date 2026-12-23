"""
kraken/tls.py — ЕДИНСТВЕННЫЙ сетевой транспорт KRAKEN.

Только `curl_cffi` + HTTP/2 + отпечаток Safari iOS. Никакого Python
`requests` в сетевом слое: ни импорта, ни адаптера, ни аварийного отк��та.

Почему так
----------
Раньше транспорт legacy client (обычный `requests`) подменялся на HTTPAdapter,
который внутри ходил через curl_cffi. Схема работала ровно до первой
ошибки: стоило curl_cffi упасть на прокси (а он падал регулярно —
`BoringSSL SSL_connect` через socks5 с локальным DNS), как срабатывал
«безопасный откат» на обычный `requests`:

    TLS: отпечаток не смог поднять CA — работаем обычным транспортом

Дальше весь залив шёл через Python OpenSSL и HTTP/1.1 с заголовками
iPhone. Для антифрода Instagram это однозначный признак скрипта: TLS
ClientHello не совпадает с iOS-приложением. Отсюда теневые удаления и баны.

Что здесь есть
--------------
• `IosSession` — сессия с интерфейсом requests-сессии (`headers`, `cookies`,
  `proxies`, `verify`, `get`, `post`, `mount`), но запросы выполняет
  libcurl с профилем Safari. `mount()`/`adapters` — заглушки: legacy client
  любит перевешивать транспорт, а перевешивать больше не во что.
• `to_curl_proxy()` — `socks5://` → `socks5h://` (DNS на стороне прокси).
• `classify_transport_error()` — сетевые ошибки → `ErrorKind.PROXY`.
• `check_http2()` — подтверждение, что соединение реально HTTP/2.

Чего здесь НЕТ и не будет
-------------------------
• `import requests` (кроме `requests.cookies` для совместимости куки-банки)
• проверки сертификата с чтением CA-файла: на Windows кириллица в пути
  превращается в мусор (curl: (77)), поэтому SSL_VERIFYPEER/PROXY_SSL_*
  снимаются на уровне libcurl ровно как и раньше — это не понижение
  отпечатка, отпечаток формируется ClientHello, а не проверкой CA.
"""

from __future__ import annotations

import atexit
import copy
import importlib
import logging
import json
import os
import random
import re
import shutil
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlencode, urlparse

log = logging.getLogger("kraken.tls")


def _safe_log_text(value, *, max_length: int = 8192) -> str:
    """Mask credential-shaped content before any response/error is logged."""
    try:
        from . import http_log
        return http_log.mask_secrets(
            http_log.mask_trace_text(value), max_length=max_length)
    except Exception:  # noqa: BLE001
        return "<details redacted>"


FORM_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=UTF-8"
AVATAR_MULTIPART_FALLBACK_DELAY_RANGE = (2.0, 5.0)

# Authentication policy for the Native iOS API. Valid IGT:2 Authorization is
# selected for every i.instagram.com request, including routes that do not have
# a dedicated entry below. The secondary Cookie mode is only an initial mode
# for accounts that have no usable IGT:2 token; an IGT:2 rejection is never
# retried with Cookie. The transport keeps the same technical-cookie allowlist
# on each route and never emits a sessionid cookie beside IGT:2.
_NATIVE_MEDIA_LIKE_AUTH_ROUTE = {
    "name": "media_like",
    "modes": ("igt2", "cookie"),
    "fallback_on": "never",
}

_NATIVE_AUTH_MODE_ROUTING = (
    ("/rupload_igphoto/", {
        "name": "rupload_igphoto",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
    ("/rupload_igvideo/", {
        "name": "rupload_igvideo",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
    ("/api/v1/media/configure_to_clips/", {
        "name": "configure_to_clips",
        "modes": ("igt2", "cookie"),
        # Publish/transcode retries remain bounded in ios_upload.publish_reels;
        # they do not change credentials after an IGT:2 rejection.
        "fallback_on": "never",
    }),
    ("/api/v1/accounts/change_profile_picture/", {
        "name": "change_profile_picture",
        "modes": ("igt2", "cookie"),
        # Keep the avatar bind one-shot for each HTTP/auth rejection. The
        # existing same-mode multipart compatibility path is unchanged.
        "fallback_on": "never",
    }),
    ("/api/v1/accounts/set_biography/", {
        "name": "set_biography",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
    ("/api/v1/accounts/edit_profile/", {
        "name": "edit_profile",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
    ("/api/v1/clips/discover/", {
        "name": "clips_discover",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
    ("/api/v1/clips/write_seen_state/", {
        "name": "clips_write_seen_state",
        "modes": ("igt2", "cookie"),
        "fallback_on": "never",
    }),
)


def build_native_api_url(base_url: str, path: str, *,
                         api_version: str = "v1") -> str:
    """Build a slash-safe i.instagram.com URL for API and rupload paths."""
    base = str(base_url or "https://i.instagram.com").strip().rstrip("/")
    raw = str(path or "").strip()
    if not raw:
        raw = "/"

    # Repair the historical `https://i.instagram.comclips:443` shape before
    # parsing it as an absolute URL.
    if (raw.lower().startswith(base.lower()) and len(raw) > len(base)
            and raw[len(base)] not in "/?#"):
        raw = base + "/" + raw[len(base):]

    if raw.lower().startswith(("https://", "http://")):
        parsed = urlparse(raw)
        base_host = urlparse(base).netloc.lower()
        if parsed.netloc and parsed.netloc.lower() != base_host:
            return raw
        path_part = parsed.path or "/"
        query = parsed.query
    else:
        relative = raw.split("#", 1)[0]
        path_part, _, query = relative.partition("?")

    clean_path = path_part.lstrip("/")
    version = str(api_version or "v1").strip("/") or "v1"
    api_prefix = f"api/{version}/"
    if not (clean_path.lower().startswith(api_prefix.lower())
            or clean_path.lower().startswith("rupload_")):
        clean_path = api_prefix + clean_path
    url = f"{base}/{clean_path}"
    return f"{url}?{query}" if query else url


def normalize_request_payload(value, *, encoding: str = "json"):
    """Normalize bools for a concrete wire serialization without string leaks.

    A plain ``application/x-www-form-urlencoded`` mapping serializes booleans
    as lowercase text. JSON and Instagram ``signed_body`` keep native Python
    booleans so ``json.dumps`` emits JSON ``true``/``false``. Check ``bool``
    before ``int`` because bool is an int subclass in Python.
    """
    mode = str(encoding or "json").strip().lower()
    form_encoded = mode in {
        "form", "urlencoded", "application/x-www-form-urlencoded"}
    if not form_encoded and mode not in {
            "json", "signed", "signed_body", "signed_json"}:
        raise ValueError(f"unsupported request payload encoding: {encoding}")

    def normalize(item):
        if isinstance(item, bool):
            return ("true" if item else "false") if form_encoded else item
        if isinstance(item, int):
            return str(item) if form_encoded else item
        if isinstance(item, Mapping):
            return {key: normalize(child) for key, child in item.items()}
        if isinstance(item, list):
            return [normalize(child) for child in item]
        if isinstance(item, tuple):
            return tuple(normalize(child) for child in item)
        return item

    return normalize(value)


def encode_signed_form(payload: dict) -> str:
    """Scrub an iOS form and encode its signed-body wrapper with urlencode."""
    from .ios_upload import scrub_payload
    normalized = normalize_request_payload(dict(payload or {}), encoding="json")
    clean = scrub_payload(normalized)
    signed = "SIGNATURE." + json.dumps(
        clean, ensure_ascii=False, separators=(",", ":"))
    return urlencode({"signed_body": signed})


# Локаль/зона — единый расчёт по ГЕО прокси или дампу сессии.
from .geo_locale import (  # noqa: E402
    apply_to_user_agent, locale_headers, norm_country, norm_locale,
    resolve_locale)


def _proxy_country(account: dict | None) -> str:
    """
    Страна прокси аккаунта — из колонки ``proxies.country``.

    Нужна для локали и часового пояса: ``US`` → ``en_US``, ``DE`` →
    ``de_DE`` и т.д. Пусто, если страна неизвестна — тогда локаль берётся
    из дампа сессии или нейтральный ``en_US``.
    """
    account = account or {}
    for key in ("proxy_country", "country", "proxy_country_code"):
        value = norm_country(str(account.get(key) or "").strip())
        if value:
            return value
    pid = str(account.get("proxy_id") or "").strip()
    if not pid.isdigit():
        return ""
    # База живёт в kraken.store; тянем её через уже открытый объект, если
    # он есть (иначе — тихий пусто, сработает дамп/en_US).
    try:
        from .store import Store
        holder = getattr(Store, "_ACTIVE", None)
        db = getattr(holder, "conn", None) if holder is not None else None
    except Exception:  # noqa: BLE001
        db = None
    if db is None:
        return ""
    try:
        row = db.execute(
            "SELECT country FROM proxies WHERE id=?", (int(pid),)).fetchone()
    except Exception:  # noqa: BLE001
        return ""
    # `db` — живой connection из store.Store, а его row_factory —
    # sqlite3.Row. У Row нет `.get()`, и строка падала с
    # `'sqlite3.Row' object has no attribute 'get'` ещё до локали —
    # то есть проверка аккаунта и залив ломались на ровном месте.
    # Приводим к dict на уровне чтения, как это уже делают хелперы
    # store (_all/_one): ни один вызывающий не должен видеть Row.
    if row is None:
        return ""
    if isinstance(row, dict):
        country = row.get("country")
    else:
        try:
            country = row["country"]
        except (IndexError, KeyError):
            country = None
    return norm_country(str(country or ""))


def _language_matches(header: str, locale: str) -> bool:
    """
    Согласован ли Accept-Language с вычисленной локалью.

    Сверяем язык и регион, если оба заданы: ``en-US`` подходит ``en_US``,
    а ``en-GB``/``pt-PT`` не подменяют другой регион. Общий ``en`` остаётся
    допустимым для локали ``en_US``.
    """
    text = str(header or "").strip().lower()
    if not text:
        return False
    first = text.split(",")[0].split(";")[0].strip()
    header_locale = norm_locale(first).lower()
    wanted_locale = str(norm_locale(locale) or "").lower()
    hparts = header_locale.split("_")
    wparts = wanted_locale.split("_")
    if hparts and wparts and hparts[0] != wparts[0]:
        return False
    if len(hparts) > 1 and len(wparts) > 1:
        return hparts[1] == wparts[1]
    return bool(hparts and wparts and hparts[0] == wparts[0])


class CaseInsensitiveDict(dict):
    """Словарь заголовков без учёта регистра.

    Заменяет requests.structures.CaseInsensitiveDict: сетевой слой не должен
    зависеть от requests (гейт «ноль requests»). Ключи хранятся в нижнем
    регистре, поиск/вставка/удаление регистронезависимы.
    """

    def __init__(self, data=None, **kwargs):
        super().__init__()
        if data:
            self.update(data)
        if kwargs:
            self.update(kwargs)

    @staticmethod
    def _norm(key):
        return key.lower() if isinstance(key, str) else key

    def __setitem__(self, key, value):
        super().__setitem__(self._norm(key), value)

    def __getitem__(self, key):
        return super().__getitem__(self._norm(key))

    def __delitem__(self, key):
        super().__delitem__(self._norm(key))

    def __contains__(self, key):
        return super().__contains__(self._norm(key))

    def get(self, key, default=None):
        return super().get(self._norm(key), default)

    def setdefault(self, key, default=None):
        return super().setdefault(self._norm(key), default)

    def pop(self, key, *default):
        return super().pop(self._norm(key), *default)

    def update(self, other=(), **kwargs):
        if hasattr(other, "items"):
            for key, value in other.items():
                self[key] = value
        else:
            for key, value in other:
                self[key] = value
        for key, value in kwargs.items():
            self[key] = value

    def copy(self):
        return CaseInsensitiveDict(self)


_SCHEMA_SECRET_KEYS = ("authorization", "cookie", "password", "sessionid",
                       "csrftoken", "signature", "signed_body", "token",
                       "upload_id")


def _schema_dump_value(value, key: str = ""):
    """Convert an outgoing request value to a JSON-loggable representation."""
    if any(secret in str(key).lower() for secret in _SCHEMA_SECRET_KEYS):
        return "<redacted>"
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str) and ("=" in value or value.startswith("Bearer ")):
        try:
            pairs = parse_qsl(value, keep_blank_values=True) if "=" in value else []
            if pairs and "&" in value:
                return urlencode([(k, "<redacted>" if any(
                    secret in k.lower() for secret in _SCHEMA_SECRET_KEYS
                ) else v) for k, v in pairs])
            if value.startswith("Bearer "):
                return "<redacted>"
        except Exception:  # noqa: BLE001
            pass
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, dict):
        return {str(key): _schema_dump_value(item, str(key))
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_schema_dump_value(item) for item in value]
    return str(value)


def _schema_dump(method: str, url: str, headers, params, data, json_body) -> None:
    """Retained as a no-op compatibility hook after schema validation."""
    return

# Профиль Safari iOS. Требование ТЗ — строго safari18_0_ios; если сборка
# curl_cffi его не знает, падаем на ближайший Safari и ГОВОРИМ об этом.
REQUIRED_PROFILE = "safari18_0_ios"
_FALLBACK_PROFILES = ("safari18_0_ios", "safari17_2_ios", "safari17_0")

# HTTP/2 обязателен: HTTP/1.1 с отпечатком Safari iOS — противоречие.
# ВНИМАНИЕ на константы: у libcurl CURL_HTTP_VERSION_1_1 == 2, а
# CURL_HTTP_VERSION_2_0 == 3. Проверять «response.http_version == 2» как
# «это h2» — грубая ошибка, именно на ней ловились ложные срабатывания.
HTTP_VERSION_1_1 = 2
HTTP_VERSION_2 = 3
HTTP_VERSION_3 = 30
DEFAULT_HTTP_VERSION = 2

# Что просим у Instagram по сжатию.
#
# legacy client зовёт requests с "zstd, deflate, gzip, br", Instagram честно
# отвечает zstd/br. Мы просим ровно то, что умеем разобрать своим кодом
# (decode_body: gzip/deflate/br/zstd через пакеты brotli и zstandard) и что
# шлёт нативный iPhone-клиент: `gzip, deflate, br`. zstd НЕ просим — его в
# заголовке Safari нет, а лишний кодек в Accept-Encoding уже читался как
# отпечаток не-телефона.
DEFAULT_ACCEPT_ENCODING = "gzip, deflate, br"
# Fallback app profile already used by Kraken's native iOS config. No iOS
# Bloks ID is verified for this version, so do not invent or borrow an Android
# identifier; use a Bloks value only when the account dump/server supplied it.
DEFAULT_IOS_APP_VERSION = "457.0.0.34.70"
DEFAULT_IOS_VERSION_CODE = "394815438"
DEFAULT_IOS_BLOKS_VERSION_ID = ""
DEFAULT_IOS_USER_AGENT = (
    f"Instagram {DEFAULT_IOS_APP_VERSION} "
    "(iPhone15,4; iOS 17_4_1; en_US; en; "
    f"scale=3.00; 1179x2556; {DEFAULT_IOS_VERSION_CODE}) AppleWebKit/420+"
)


def _ios_app_version_from_user_agent(value: object) -> str:
    """Extract the app version from a native iPhone Instagram User-Agent."""
    match = re.match(r"^Instagram\s+(\d+(?:\.\d+)+)\s+\(",
                     str(value or "").strip())
    return match.group(1) if match else ""


def _ios_user_agent_parts(value: object) -> dict[str, str]:
    """Extract comparable fingerprint fields from full or legacy iOS UAs."""
    text = str(value or "").strip()
    parts = {"app_version": _ios_app_version_from_user_agent(text)}
    model = re.search(r"\((?P<model>[^;]*iPhone[^;]*);", text, re.IGNORECASE)
    ios = re.search(r";\s*iOS\s+(?P<ios>[^;);]+)", text, re.IGNORECASE)
    locale = re.search(r";\s*iOS\s+[^;);]+;\s*(?P<locale>[^;]+);",
                       text, re.IGNORECASE)
    if model:
        parts["model"] = model.group("model").strip()
    if ios:
        parts["ios_version"] = ios.group("ios").strip()
    if locale:
        parts["locale"] = locale.group("locale").strip()
    match = re.search(
        r";\s*[^;]+;\s*scale=(?P<scale>[^;]+);\s*"
        r"(?P<resolution>[^;\)]+)(?:;\s*(?P<build>[^\)]+))?\)",
        text, re.IGNORECASE)
    if match:
        parts.update({key: str(val or "").strip()
                      for key, val in match.groupdict().items() if val})
    return parts

# ─────────── ТАЙМАУТЫ: ОБЫЧНЫЕ API ≠ МЕДИА ───────────
#
# Живой прогон: ролики 20–30 МБ через прокси обрывались РОВНО на
# «30000 ms» с curl: (28) Operation timed out, дальше три ретрая и бан.
# Причина — один общий таймаут 30 с на ВСЁ, включая загрузку медиа:
# 30 с хватает на JSON-запрос, но 25 МБ через мобильный прокси за 30 с
# не уходят почти никогда.
#
# Поэтому таймаут выбирается по адресу запроса:
#   • обычные API (feed, login, configure, ...)         — 30 с
#   • загрузка медиа (rupload_igvideo/igphoto, clip)    — 180 с
# Явно переданный timeout всегда главнее.
API_TIMEOUT = 30
MEDIA_TIMEOUT = 180

# Признаки медиа-эндпоинта в URL. Проверяем по подстроке — в этих
# адресах всегда есть имя ручки или /upload/ в пути.
_MEDIA_URL_MARKERS = (
    "rupload_igvideo",
    "rupload_igphoto",
    "rupload_igfile",
    "clip_upload",
    "/upload/",
    "upload_photo",
    "upload_video",
    "video_upload",
    "photo_upload",
    "igtv_upload",
    "segment_upload",
)


def timeout_for_url(url: str, fallback: int = API_TIMEOUT) -> int:
    """
    Сколько секунд ждать ответа для ЭТОГО адреса.

    Медиа-загрузка получает 180 с, обычные API — 30 с. Функция
    вызывается из IosSession.request(), когда legacy client не передал
    свой таймаут явно.
    """
    low = str(url or "").lower()
    for marker in _MEDIA_URL_MARKERS:
        if marker in low:
            return MEDIA_TIMEOUT
    return fallback

# Android/legacy headers excluded from every outbound iOS request. This list
# is the final transport boundary, so caller-supplied copies are removed too.
FORBIDDEN_HEADERS = (
    "X-IG-Android-ID",
    "X-IG-Bandwidth-TotalBytes-B",
    "X-IG-Bandwidth-TotalTime-MS",
    "X-IG-Bandwidth-Speed-KBPS",
    "X-IG-Nav-Chain",
    "X-Device-Id",              # android-… ID; у iOS это в другом поле
    "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest",
    "Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform",
)
_FORBIDDEN_HEADER_NAMES = frozenset(name.lower() for name in FORBIDDEN_HEADERS)

# Fields forbidden in generic query parameters. Reels retry_context belongs
# in rupload/configure payloads, xsharing_user_ids in rupload metadata; neither
# may leak into unrelated endpoint query strings.
FORBIDDEN_PARAMS = (
    "retry_context",
    "xsharing_user_ids",
    "is_sidecar",
    "nav_chain",
)

# Заголовки маршрутизации, которые Instagram может обновить в ответе.
# Имена ответа намеренно сопоставляются без учёта регистра.
def _header_text(value) -> str:
    """Decode HTTP header names/values returned as bytes by curl adapters."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace").strip()
    return str(value).strip()


def _header_items(headers):
    """Yield header pairs from mappings and curl/http-style pair sequences."""
    if headers is None:
        return ()
    getter = getattr(headers, "items", None)
    if callable(getter):
        try:
            return tuple(getter())
        except Exception:  # noqa: BLE001
            pass
    try:
        return tuple(headers)
    except Exception:  # noqa: BLE001
        return ()


def _normalized_headers(headers) -> dict[str, str]:
    """Copy headers to a string-keyed mapping without assuming key casing."""
    result = {}
    for pair in _header_items(headers):
        try:
            key, value = pair
        except (TypeError, ValueError):
            continue
        name = _header_text(key)
        if name:
            if name.lower() in {
                    "x-ig-www-claim", "ig-www-claim",
                    "x-ig-set-www-claim", "ig-set-www-claim"}:
                result[name] = (value.decode("latin-1", errors="replace")
                                if isinstance(value, bytes)
                                else "" if value is None else str(value))
            else:
                result[name] = _header_text(value)
    return result


def _response_headers(response) -> dict[str, str]:
    """Read response headers from IosResponse, curl_cffi, or raw tuples."""
    if response is None:
        return {}
    candidates = (
        getattr(response, "headers", None),
        getattr(response, "raw_headers", None),
        getattr(getattr(response, "raw", None), "headers", None),
    )
    result = {}
    # The public response mapping is authoritative; raw curl headers fill any
    # fields omitted by wrappers that expose only a partial mapping.
    for source in reversed(candidates):
        result.update(_normalized_headers(source))
    return result


def _response_header_value(response, name: str) -> str:
    return _header_value_case_insensitive(_response_headers(response), name)


def _raw_header_text(value) -> str:
    """Convert a response-header value without trimming validation evidence."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    return str(value)


def _response_header_entry(response, *names):
    """Return ``(present, raw_value, matched_name)`` for headers, any casing."""
    wanted = tuple(str(name or "").strip().lower()
                   for name in names if str(name or "").strip())
    if not wanted or response is None:
        return False, "", ""
    sources = (
        getattr(response, "headers", None),
        getattr(response, "raw_headers", None),
        getattr(getattr(response, "raw", None), "headers", None),
    )
    for name in wanted:
        for source in sources:
            for pair in _header_items(source):
                try:
                    key, value = pair
                except (TypeError, ValueError):
                    continue
                if _header_text(key).lower() == name:
                    return True, _raw_header_text(value), name
    return False, "", ""


def _header_value_case_insensitive(headers, name: str) -> str:
    """Read one HTTP header from dict/curl Headers/raw pairs, any casing."""
    wanted = str(name or "").strip().lower()
    if not wanted or headers is None:
        return ""
    getter = getattr(headers, "get", None)
    if callable(getter):
        try:
            value = _header_text(getter(name))
            if value:
                return value
        except Exception:  # noqa: BLE001
            pass
    for pair in _header_items(headers):
        try:
            key, value = pair
        except (TypeError, ValueError):
            continue
        if _header_text(key).lower() == wanted:
            return _header_text(value)
    return ""


def _www_claim_log_label(value) -> str:
    """Describe a claim without disclosing an Instagram-issued HMAC."""
    try:
        from . import ios_session
        claim = ios_session.normalize_www_claim(value)
        kind = ios_session.classify_www_claim(claim)
    except Exception:  # noqa: BLE001
        claim = str(value or "").strip()
        kind = ("missing" if not claim else "zero" if claim == "0" else
                "hmac" if claim.lower().startswith("hmac.") else "other")
    if kind == "missing":
        return "absent"
    if kind == "zero":
        return "0"
    label = "real_hmac" if kind == "hmac" else "real"
    return f"{label}(len={len(claim)})"


def _www_claim_response_metadata(response, *, saved_value="", present=None,
                                raw_value=None, matched_name="", action=None,
                                effective_value=None) -> dict:
    """Build safe response-claim metadata; never return the claim itself."""
    try:
        from . import ios_session
        if present is None:
            present, raw_value, matched_name = _response_header_entry(
                response, "x-ig-set-www-claim", "ig-set-www-claim",
                "x-ig-www-claim", "ig-www-claim")
        kind = (ios_session.classify_www_claim(raw_value)
                if present else "missing")
        fresh = ios_session.normalize_www_claim(raw_value) if present else ""
        if action is None:
            _effective, action = ios_session.www_claim_response_update(
                raw_value, saved_value, header_present=bool(present))
        metadata = {
            "www_claim_kind": kind,
            "www_claim_action": str(action or "unchanged"),
            "fresh_www_claim_present": kind in {"hmac", "other"},
        }
        if kind in {"hmac", "other"}:
            import hashlib
            metadata["www_claim_length"] = len(fresh)
            metadata["www_claim_sha256_prefix"] = hashlib.sha256(
                fresh.encode("utf-8", errors="replace")).hexdigest()[:12]
        return metadata
    except Exception:  # noqa: BLE001
        return {
            "www_claim_kind": "missing",
            "www_claim_action": "invalid_ignored_state_retained",
            "fresh_www_claim_present": False,
        }


_SET_HEADER_MAP = {
    # Instagram uses both ``ig-set-*`` and ``x-ig-set-*`` on different
    # endpoints/versions. Normalize either spelling to the same live header.
    "ig-set-authorization": "Authorization",
    "x-ig-set-authorization": "Authorization",
    "ig-set-www-claim": "X-IG-WWW-Claim",
    "x-ig-set-www-claim": "X-IG-WWW-Claim",
    "ig-set-x-mid": "X-MID",
    "x-ig-set-x-mid": "X-MID",
    "ig-set-ig-u-ds-user-id": "ig-u-ds-user-id",
    "x-ig-set-ig-u-ds-user-id": "ig-u-ds-user-id",
    "ig-set-ig-u-rur": "ig-u-rur",
    "x-ig-set-ig-u-rur": "ig-u-rur",
    "ig-set-u-rur": "ig-u-rur",
    "x-ig-set-u-rur": "ig-u-rur",
    "ig-set-ig-u-shbid": "ig-u-shbid",
    "x-ig-set-ig-u-shbid": "ig-u-shbid",
    "ig-set-ig-u-shbts": "ig-u-shbts",
    "x-ig-set-ig-u-shbts": "ig-u-shbts",
    "ig-set-ig-u-ig-direct-region-hint": "ig-u-ig-direct-region-hint",
    "x-ig-set-ig-u-ig-direct-region-hint": "ig-u-ig-direct-region-hint",
}


def _normalize_valid_ig_authorization(value) -> str:
    """Return a usable Authorization candidate, never a truncated Bearer stub."""
    if isinstance(value, dict):
        value = (value.get("authorization") or value.get("Authorization") or "")
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        from . import ios_session
        if ios_session.is_valid_ig_authorization(raw):
            token = ios_session.extract_token(raw)
            return (token if token and ios_session.is_valid_ig_authorization(token)
                    else raw)
        # `extract_token` is deliberately permissive for import blobs. Do not
        # use that behavior to truncate a malformed saved Bearer header.
        if raw[:6].lower() == "bearer":
            return ""
        token = ios_session.extract_token(raw)
        return token if ios_session.is_valid_ig_authorization(token) else ""
    except Exception:  # noqa: BLE001
        return ""


def _normalize_ig_rur(value) -> str:
    """Decode quotes, escaped commas, and URL escapes in the RUR value."""
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]:
        text = text[1:-1]
    text = unquote(text.replace(r"\054", ",")).strip()
    if len(text) >= 2 and text[0] in ('"', "'") and text[-1] == text[0]:
        text = text[1:-1]
    return text


def _rur_from_set_cookie(headers) -> str:
    """Extract and normalize a RUR cookie from one or more Set-Cookie values."""
    for name, raw in _normalized_headers(headers).items():
        if name.lower() != "set-cookie":
            continue
        match = re.search(
            r"(?:^|[,;])\s*rur\s*=\s*(\"[^\"]*\"|'[^']*'|[^;,\s]*)",
            raw, re.IGNORECASE)
        if match:
            value = _normalize_ig_rur(match.group(1))
            if value:
                return value
    return ""


def sync_session_headers(client_or_session, response, *,
                         claim_only: bool = False) -> dict[str, str]:
    """Transfer validated response state to the live native session headers."""
    session = getattr(client_or_session, "private", client_or_session)
    headers = _response_headers(response)
    target = getattr(session, "headers", None)
    if target is None:
        return {}
    changes: dict[str, str] = {}
    if not claim_only:
        for source, dest in _SET_HEADER_MAP.items():
            if dest.lower() == "x-ig-www-claim":
                continue
            value = _header_value_case_insensitive(headers, source)
            if not value:
                continue
            if dest == "Authorization":
                try:
                    from . import ios_session as _ios_session
                    if not _ios_session.is_valid_ig_authorization(value):
                        continue
                    value = _normalize_valid_ig_authorization(value)
                except Exception:  # noqa: BLE001
                    continue
                if not value:
                    continue
            if dest.lower() == "ig-u-rur":
                value = _normalize_ig_rur(value)
            target[dest] = value
            changes[dest] = value

    try:
        from . import ios_session as _ios_session
        present, raw_claim, matched_name = _response_header_entry(
            response, "x-ig-set-www-claim", "ig-set-www-claim",
            "x-ig-www-claim", "ig-www-claim")
        state = getattr(client_or_session, "state", {}) or {}
        account = getattr(client_or_session, "account", {}) or {}
        saved_claim = _ios_session.www_claim_from_sources(
            state, account, target,
            getattr(client_or_session, "headers", None))
        effective_claim, action = _ios_session.www_claim_response_update(
            raw_claim, saved_claim, header_present=present)
        metadata = _www_claim_response_metadata(
            response, saved_value=saved_claim,
            present=present, raw_value=raw_claim,
            matched_name=matched_name, action=action,
            effective_value=effective_claim)
        try:
            response._kraken_www_claim_metadata = metadata
        except Exception:  # noqa: BLE001
            pass
        if action == "updated" and effective_claim:
            target["X-IG-WWW-Claim"] = effective_claim
            changes["X-IG-WWW-Claim"] = effective_claim
    except Exception as exc:  # noqa: BLE001
        log.debug("Native WWW-Claim response state ignored: %s",
                  type(exc).__name__)
    return changes

# Сколько запросов помнить для диагностики
_HISTORY_LIMIT = 40


class TransportUnavailable(RuntimeError):
    """Отпечаток Safari недоступен. Работать без него НЕЛЬЗЯ."""


_CURL_CA_TEMP_COPY_CACHE: dict[str, str] = {}
_CURL_CA_TEMP_COPY_LOCK = threading.RLock()


def _path_is_ascii(path) -> bool:
    try:
        return os.fsdecode(os.fspath(path)).isascii()
    except (TypeError, ValueError, UnicodeError):
        return False


def _windows_ascii_short_path(path: str) -> str:
    """Return an 8.3 ASCII alias when Windows has one for a Unicode path."""
    if os.name != "nt":
        return ""
    try:
        import ctypes
        buffer = ctypes.create_unicode_buffer(32768)
        get_short_path = ctypes.windll.kernel32.GetShortPathNameW
        length = get_short_path(path, buffer, len(buffer))
        if not length or length >= len(buffer):
            return ""
        short_path = buffer.value
        return short_path if short_path.isascii() else ""
    except Exception:  # noqa: BLE001
        return ""


def _ascii_temp_directories():
    candidates = []
    for name in ("TMPDIR", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            candidates.append(value)
    try:
        candidates.append(tempfile.gettempdir())
    except Exception:  # noqa: BLE001
        pass
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        drive = (os.path.splitdrive(system_root)[0]
                 or os.environ.get("SystemDrive", "C:"))
        candidates.extend((
            os.path.join(system_root, "Temp"),
            os.path.join(drive + os.sep, "Temp"),
            r"C:\Temp",
        ))
    else:
        candidates.extend(("/tmp", "/var/tmp"))

    seen = set()
    for candidate in candidates:
        try:
            path = os.path.abspath(os.path.expanduser(os.fsdecode(candidate)))
        except (TypeError, ValueError, UnicodeError, OSError):
            continue
        paths = (path,) if _path_is_ascii(path) else (_windows_ascii_short_path(path),)
        for ascii_path in paths:
            if ascii_path and ascii_path.isascii() and ascii_path not in seen:
                seen.add(ascii_path)
                yield ascii_path


def _remove_curl_ca_temp_copy(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _copy_cacert_to_ascii_temp(source_path) -> str:
    """Copy a CA bundle from a Unicode path to an ASCII-only temp path."""
    source = os.fsdecode(os.fspath(source_path))
    if not source:
        raise ValueError("CA bundle path is empty")
    if _path_is_ascii(source):
        return source

    with _CURL_CA_TEMP_COPY_LOCK:
        cached = _CURL_CA_TEMP_COPY_CACHE.get(source, "")
        if cached and _path_is_ascii(cached) and os.path.isfile(cached):
            return cached
        _CURL_CA_TEMP_COPY_CACHE.pop(source, None)

        for directory in _ascii_temp_directories():
            descriptor = None
            target_path = ""
            try:
                descriptor, target_path = tempfile.mkstemp(
                    prefix="kraken-cacert-", suffix=".pem", dir=directory)
                with os.fdopen(descriptor, "wb") as target:
                    descriptor = None
                    with open(source, "rb") as bundle:
                        shutil.copyfileobj(bundle, target)
                if not _path_is_ascii(target_path):
                    raise OSError("temporary CA path is not ASCII-only")
                _CURL_CA_TEMP_COPY_CACHE[source] = target_path
                atexit.register(_remove_curl_ca_temp_copy, target_path)
                return target_path
            except (OSError, ValueError, UnicodeError):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                if target_path:
                    _remove_curl_ca_temp_copy(target_path)

    raise OSError("could not create an ASCII-only temporary CA bundle") from None


def _prepare_curl_ca_bundle() -> bool:
    """Make curl_cffi's default CA path safe for libcurl's narrow fopen API."""
    certifi_module = None
    certifi_path = ""
    safe_certifi_path = ""
    source_needs_copy = False
    try:
        certifi_module = importlib.import_module("certifi")
        certifi_path = os.fsdecode(os.fspath(certifi_module.where()))
        source_needs_copy = bool(certifi_path and not _path_is_ascii(certifi_path))
    except Exception:  # noqa: BLE001
        certifi_module = None
        certifi_path = ""

    if source_needs_copy:
        try:
            safe_certifi_path = _copy_cacert_to_ascii_temp(certifi_path)
        except (OSError, ValueError, UnicodeError):
            log.warning(
                "TLS: non-ASCII certifi bundle could not be copied to an "
                "ASCII-only temporary path")
        else:
            try:
                certifi_module.where = lambda: safe_certifi_path
            except Exception:  # noqa: BLE001
                pass

    try:
        curl_module = importlib.import_module("curl_cffi.curl")
    except Exception:  # noqa: BLE001
        # curl_cffi may not be installed yet; certifi.where is already patched
        # before its first import whenever the copy succeeded.
        return not source_needs_copy or bool(safe_certifi_path)

    default_path = ""
    try:
        default_path = os.fsdecode(os.fspath(
            getattr(curl_module, "DEFAULT_CACERT", "") or ""))
    except (TypeError, ValueError, UnicodeError):
        default_path = ""

    if default_path and not default_path.isascii():
        try:
            replacement = _copy_cacert_to_ascii_temp(default_path)
        except (OSError, ValueError, UnicodeError):
            replacement = safe_certifi_path
        if not replacement:
            log.warning(
                "TLS: curl_cffi CA bundle could not be copied to an "
                "ASCII-only temporary path")
            return False
        try:
            # Curl.__init__ reads this module global when it creates a handle.
            curl_module.DEFAULT_CACERT = replacement
        except Exception:  # noqa: BLE001
            return False
        return True

    if not default_path and safe_certifi_path:
        try:
            curl_module.DEFAULT_CACERT = safe_certifi_path
        except Exception:  # noqa: BLE001
            return False
    # A currently active ASCII default is safe even if certifi's optional copy
    # failed; curl_cffi will use the path above rather than certifi.where().
    return True


def curl_cffi_available() -> bool:
    try:
        # curl_cffi may consume DEFAULT_CACERT when it creates its first
        # handle. Prepare the ASCII-safe copy before importing its curl module.
        if not _prepare_curl_ca_bundle():
            log.warning("TLS: curl CA bundle path may be unreadable by libcurl")
        import curl_cffi
        return bool(curl_cffi.__version__)
    except Exception:  # noqa: BLE001
        return False


def http_version_name(value: int) -> str:
    """Константа libcurl → человеческое имя (для лога и отчёта)."""
    return {HTTP_VERSION_1_1: "HTTP/1.1", HTTP_VERSION_2: "HTTP/2",
            HTTP_VERSION_3: "HTTP/3"}.get(int(value or 0), f"HTTP({value})")


def pick_ios_profile() -> str:
    """Первый профиль Safari iOS, который принимает установленная сборка."""
    if not curl_cffi_available():
        return ""
    from curl_cffi.requests import Session
    for name in _FALLBACK_PROFILES:
        try:
            Session(impersonate=name).close()
            return name
        except Exception:  # noqa: BLE001
            continue
    return ""


# ────────────────────────────────────────────────────────────────
# прокси
# ────────────────────────────────────────────────────────────────
def to_curl_proxy(dsn: str) -> str:
    """
    Приводит прокси к виду, который понимает OUR curl_cffi.

    `socks5://` → `socks5h://`: разбирать `i.instagram.com` должен
    ПРОКСИ, а не компьютер пользователя. С локальным DNS запрос
    уходил на IP, которого у Instagram нет для этой сессии, и падал с
    `curl: (35) BoringSSL SSL_connect` ещё до всякого Instagram.
    """
    dsn = (dsn or "").strip()
    if not dsn:
        return ""
    low = dsn.lower()
    if low.startswith("socks5://"):
        return "socks5h://" + dsn[len("socks5://"):]
    if low.startswith("socks5h://"):
        return dsn
    if low.startswith("socks4://"):
        return "socks4a://" + dsn[len("socks4://"):]
    return dsn


def proxy_dict(dsn: str) -> dict:
    """Словарь прокси в формате curl_cffi."""
    if not dsn:
        return {}
    dsn = to_curl_proxy(dsn)
    return {"http": dsn, "https": dsn}


def require_proxy(dsn: str) -> str:
    """Normalize and validate an account proxy before any network request."""
    normalized = to_curl_proxy(dsn)
    if not normalized:
        raise ValueError("proxy is required for iOS transport: empty proxy")
    if "://" not in normalized or normalized.endswith("://"):
        raise ValueError(f"invalid proxy DSN: {dsn!r}")
    return normalized


# ────────────────────────────────────────────────────────────────
# расшифровка ответа
# ────────────────────────────────────────────────────────────────
_ENCODING_ALIASES = {
    "x-gzip": "gzip", "gzip": "gzip", "deflate": "deflate",
    "br": "br", "brotli": "br", "zstd": "zstd", "zstandard": "zstd",
    "x-zstd": "zstd",
}


def decode_body(body: bytes, encoding: str) -> tuple[bytes, str]:
    """Распаковка gzip/deflate/br/zstd силами Python (libcurl не распаковывает)."""
    enc = (encoding or "").strip().lower()
    applied = ""
    for part in [p.strip() for p in enc.split(",") if p.strip()]:
        name = _ENCODING_ALIASES.get(part, "")
        if name:
            applied = name
    if not applied or not body:
        return body, ""
    try:
        if applied == "gzip":
            import gzip
            return gzip.decompress(body), "gzip"
        if applied == "deflate":
            import zlib
            try:
                return zlib.decompress(body), "deflate"
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), "deflate"
        if applied == "br":
            import brotli
            return brotli.decompress(body), "br"
        if applied == "zstd":
            import zstandard
            return zstandard.ZstdDecompressor().decompress(body), "zstd"
    except ImportError as exc:
        # Молча вернуть сжатое тело — значит отдать вызывающему бинарный
        # мусор вместо JSON, и настоящая причина (нет пакета) потеряется
        # за «JSONDecodeError». Говорим прямо, что установить.
        pkg = {"br": "brotli", "zstd": "zstandard"}.get(applied, applied)
        raise RuntimeError(
            f"нет библиотеки для распаковки {applied} — "
            f"выполните: pip install {pkg}") from exc
    except Exception as exc:  # noqa: BLE001
        # Do not pass compressed bytes to JSON parsing. Report the encoding
        # failure directly instead of producing a misleading JSONDecodeError.
        raise RuntimeError(f"не удалось распаковать {applied}: {exc}") from exc
    return body, ""


# ────────────────────────────────────────────────────────────────
# ошибки транспорта → ErrorKind.PROXY
# ────────────────────────────────────────────────────────────────
# Всё, что говорит «проблема на пути к Instagram, а не у аккаунта».
_PROXY_MARKERS = (
    "407", "proxy authentication required",
    "connect tunnel failed", "tunnel connection failed",
    "cannot connect to proxy", "failed to connect to proxy",
    "proxy connect aborted", "proxyerror", "proxy error",
    "err_tunnel_connection_failed",
    "curl: (35)", "curl: (56)", "curl: (7)", "curl: (52)", "curl: (28)",
    "curl: (97)", "failed to receive socks response", "proxy closed connection",
    "ssl_connect", "boringssl", "ssl connect error",
    "connection reset by peer", "recv failure", "empty reply from server",
    "could not resolve host", "failed to connect",
)


def classify_transport_error(exc: BaseException) -> str:
    """
    Возвращает разметку ошибки: "proxy" | "tls" | "other".

    Нужна, чтобы движок отдал наверх ErrorKind.PROXY и воркер сменил
    адрес, а не объявил аккаунт мёртвым.
    """
    text = f"{type(exc).__name__}: {exc}".lower()
    if any(m in text for m in _PROXY_MARKERS):
        return "proxy"
    if "ssl" in text or "tls" in text or "certificate" in text:
        return "tls"
    return "other"


def is_transient_tls_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in (
        "curl: (35)", "ssl_connect", "ssl_error_syscall",
        "boringssl", "tls handshake",
    ))


def is_proxy_tunnel_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in (
        "curl: (97)", "failed to receive socks response",
        "proxy closed connection", "can't complete socks5 connection",
    ))


def scrub_headers(headers) -> tuple[dict, list]:
    """
    Убирает Android-заголовки. Возвращает (чистые, список удалённых).

    Регистр не важен: legacy client и libcurl пишут по-разному.
    """
    if not headers:
        return {}, []
    bad = {h.lower() for h in FORBIDDEN_HEADERS}
    out, gone = {}, []
    for key, value in dict(headers).items():
        if str(key).strip().lower() in bad:
            gone.append(str(key))
            continue
        if value is None or isinstance(value, (dict, list, tuple, set)):
            gone.append(str(key))
            continue
        value = str(value)
        if any(ord(ch) >= 128 or ch in "\r\n" for ch in value):
            gone.append(str(key))
            continue
        out[str(key)] = value
    return out, gone


def scrub_params(params) -> tuple[dict, list]:
    """Убирает Android-поля из параметров запроса."""
    if not isinstance(params, dict):
        return params, []
    out, gone = {}, []
    for key, value in params.items():
        if str(key).strip().lower() in {p.lower() for p in FORBIDDEN_PARAMS}:
            gone.append(str(key))
            continue
        out[key] = value
    return out, gone


# ────────────────────────────────────────────────────────────────
# ответ
# ────────────────────────────────────────────────────────────────
class _RequestInfo:
    """Минимальная замена `response.request` (legacy client читает .method)."""

    __slots__ = ("method", "url", "headers")

    def __init__(self, method: str, url: str, headers: dict | None = None):
        self.method = method
        self.url = url
        self.headers = dict(headers or {})


class RedirectResponseError(RuntimeError):
    """Instagram sent a redirect that must be handled as an application error."""

    def __init__(self, status_code: int, final_url: str, location: str,
                 category: str):
        self.status_code = status_code
        self.final_url = _safe_log_text(final_url, max_length=512)
        self.location = _safe_log_text(location, max_length=512)
        self.category = category
        super().__init__(
            f"HTTP {status_code} redirect ({category}): {self.location} "
            f"(final_url={self.final_url})")


class IosResponse:
    """
    Ответ в форме, которую ждёт legacy client.

    `raise_for_status()` бросает НАСТОЯЩИЙ
    `curl_cffi.requests.exceptions.HTTPError` — legacy client ловит именно
    его (`except requests.HTTPError`) и по нему строит понятные ошибки:
    LoginRequired, ChallengeRequired, BadPassword и т.д. Подделка класса
    сломала бы разбор кода ответа.
    """

    def __init__(self, raw, method: str, url: str, elapsed: float = 0.0):
        from curl_cffi.requests import exceptions as ce

        self._ce = ce
        self.status_code: int = int(getattr(raw, "status_code", 0) or 0)
        self.url: str = str(getattr(raw, "url", "") or url)
        self.reason: str = str(getattr(raw, "reason", "") or "")
        self.elapsed = elapsed
        self.http_version = int(getattr(raw, "http_version", 0) or 0)
        raw_headers = getattr(raw, "headers", {}) or {}
        self.headers = _normalized_headers(raw_headers)
        # Keep a distinct raw-header copy as a fallback for diagnostics and
        # state capture if a response wrapper exposes only a partial mapping.
        self.raw_headers = dict(self.headers)
        self.raw_body = getattr(raw, "content", b"") or b""
        if self.status_code in (301, 302, 303, 307, 308):
            location = next(
                (str(value or "") for key, value in self.raw_headers.items()
                 if str(key).lower() == "location"), "")
            location_lower = location.lower()
            # A location can contain both a challenge endpoint and a
            # suspension target. Permanent suspension must win over the
            # recoverable checkpoint category.
            if "suspended" in location_lower:
                category = "suspended"
            elif "login" in location_lower:
                category = "login"
            elif "challenge" in location_lower:
                category = "challenge"
            elif "checkpoint" in location_lower:
                category = "checkpoint"
            elif "consent" in location_lower:
                category = "consent"
            elif "unsupportedbrowser" in location_lower:
                category = "unsupportedbrowser"
            else:
                category = "redirect"
            log.error(
                "HTTP redirect: final_url=%s status=%s Location=%r category=%s",
                _safe_log_text(self.url, max_length=512), self.status_code,
                _safe_log_text(location, max_length=512), category)
            raise RedirectResponseError(
                self.status_code, self.url, location, category)
        body = self.raw_body
        enc = ""
        for k, v in self.headers.items():
            if k.lower() == "content-encoding":
                enc = str(v or "")
                break
        body, applied = decode_body(body, enc)
        if applied:
            self.headers = {k: v for k, v in self.headers.items()
                            if k.lower() not in ("content-encoding",
                                                 "content-length")}
            self.headers["Content-Length"] = str(len(body))
        self.content: bytes = body
        # Content-Length выставляем ВСЕГДА по факту тела. libcurl при
        # chunked/HTTP2 может не отдать заголовок, а legacy client сравнивает
        # длину ответа с ним (ClientIncompleteReadError на public-путях).
        self.headers.pop("Content-Length", None)
        self.headers.pop("content-length", None)
        self.headers["Content-Length"] = str(len(body))
        try:
            self.encoding = raw.encoding or "utf-8"
        except Exception:  # noqa: BLE001
            self.encoding = "utf-8"
        self.decoded_body = self.content.decode(self.encoding, "replace")
        self.request = _RequestInfo(method, self.url)

    # --- то, что реально используется legacy client ---
    @property
    def text(self) -> str:
        return self.decoded_body

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    def json(self, **kw):
        import json as _json
        headers = {str(k).lower(): v for k, v in self.raw_headers.items()}
        content_type = str(headers.get("content-type", ""))
        is_json = "application/json" in content_type.lower()
        safe_url = _safe_log_text(self.url, max_length=512)
        safe_content_type = _safe_log_text(content_type, max_length=160)
        try:
            from . import http_log
            if http_log.is_change_profile_picture_url(self.url):
                safe_body = json.dumps(
                    http_log.change_profile_picture_response_summary(
                        self.decoded_body, url=self.url,
                        http_status=self.status_code),
                    ensure_ascii=False, separators=(",", ":"))
            elif http_log.is_profile_edit_url(self.url):
                safe_body = json.dumps(
                    http_log.profile_edit_response_summary(
                        self.decoded_body, url=self.url,
                        http_status=self.status_code),
                    ensure_ascii=False, separators=(",", ":"))
            else:
                safe_body = _safe_log_text(self.decoded_body[:500], max_length=500)
        except Exception:  # noqa: BLE001
            safe_body = "<profile response omitted>"
        if not self.decoded_body and self.status_code != 200:
            log.error(
                "HTTP response has empty body: final_url=%s status=%s "
                "Content-Type=%r",
                safe_url, self.status_code, safe_content_type,
            )
            return None
        if not is_json:
            log.error(
                "HTTP response is not JSON: final_url=%s status=%s "
                "Content-Type=%r decoded_body=%r",
                safe_url, self.status_code, safe_content_type, safe_body,
            )
        try:
            return _json.loads(self.decoded_body, **kw)
        except _json.JSONDecodeError:
            log.error(
                "HTTP JSONDecodeError: final_url=%s status=%s "
                "Content-Type=%r decoded_body=%r",
                safe_url, self.status_code, safe_content_type, safe_body,
            )
            raise

    def raise_for_status(self) -> None:
        if self.status_code < 400:
            return
        raise self._ce.HTTPError(
            f"{self.status_code} {self.reason} for {self.url}", response=self)

    def close(self) -> None:
        return None

    def __repr__(self) -> str:  # pragma: no cover
        return f"<IosResponse [{self.status_code}] {self.url[:60]}>"


def _raw_response_text(raw) -> str:
    """Decode a curl response body for safe diagnostics, including redirects."""
    content = getattr(raw, "content", b"") or b""
    headers = _normalized_headers(getattr(raw, "headers", {}) or {})
    encoding = _header_value_case_insensitive(headers, "content-encoding")
    if isinstance(content, (bytes, bytearray, memoryview)):
        body = bytes(content)
        try:
            body, _applied = decode_body(body, encoding)
        except Exception:  # noqa: BLE001
            pass
        try:
            charset = str(getattr(raw, "encoding", "") or "utf-8")
            return body.decode(charset, "replace")
        except Exception:  # noqa: BLE001
            return body.decode("utf-8", "replace")
    return str(getattr(raw, "text", "") or "")


# ────────────────────────────────────────────────────────────────
# сессия
# ────────────────────────────────────────────────────────────────
class _NoopMount(dict):
    """
    Заглушка `adapters`.

    Наследуемся от dict, потому что legacy client и наши тесты читают его
    по ключу (`adapters["https://"]`) и ждут `.values()`. Настоящий
    requests-адаптер вернуть нельзя — транспорт один и подменять его
    запрещено, поэтому отдаём саму сессию: она умеет `request()`.
    """

    def __init__(self, session=None):
        super().__init__()
        self._session = session
        if session is not None:
            dict.__setitem__(self, "https://", session)
            dict.__setitem__(self, "http://", session)


class IosSession:
    """
    HTTP-сессия поверх `curl_cffi` с отпечатком Safari iOS.

    Интерфейс повторяет то, что legacy client использует у requests-сессии:
      headers, cookies, proxies, verify, get, post, request,
      mount, adapters, close
    """

    def __init__(self, profile: str = "", proxy: str = "",
                 verify: bool = False, http_version: int = DEFAULT_HTTP_VERSION,
                 on_state_update=None):
        if not curl_cffi_available():
            raise TransportUnavailable(
                "curl_cffi не установлен — работать без отпечатка Safari "
                "iOS запрещено (это и есть причина теневых банов)")
        if verify and not _prepare_curl_ca_bundle():
            raise TransportUnavailable(
                "curl CA bundle could not be copied to an ASCII-only path")
        from curl_cffi.requests import Session
        from curl_cffi import CurlHttpVersion

        self.profile = (profile if profile in _FALLBACK_PROFILES
                        else pick_ios_profile())
        if not self.profile:
            raise TransportUnavailable(
                "ни один профиль Safari iOS не поддерживается сборкой "
                "curl_cffi — обновить curl_cffi")
        if self.profile != REQUIRED_PROFILE:
            log.warning("TLS: требуемый профиль %s недоступен, использую %s",
                        REQUIRED_PROFILE, self.profile)

        self._http_version = (CurlHttpVersion.V2_0 if http_version == 2
                              else CurlHttpVersion.V1_1)
        # HTTP_VERSION ставим и в curl_options, и после создания сессии:
        # часть путей curl_cffi переписывает http_version при инициализации,
        # и тогда запрос молча уходит по HTTP/1.1 — ровно то понижение
        # отпечатка, от которого мы уходим.
        cc = __import__("curl_cffi")
        self._curl_options = {
            # libcurl не распаковывает: делаем сами, иначе json() не прочтёт
            cc.CurlOpt.HTTP_CONTENT_DECODING: 0,
            cc.CurlOpt.HTTP_VERSION: self._http_version,
            # без этого libcurl может уйти в h3 по Alt-Svc
            cc.CurlOpt.ALTSVC: "",
            # Локальные адреса (localhost, 127.0.0.1, ::1) идут НАПРЯМУЮ,
            # минуя прокси. Иначе тестовый стенд и локальный API получали
            # «Failed to connect to 127.0.0.1 over proxy» — прокси для них
            # бессмысленен, а «прямой выход запрещён» должно касаться
            # только внешней сети.
            cc.CurlOpt.NOPROXY: "localhost,127.0.0.1,::1",
        }
        if not verify:
            # Не понижение отпечатка: ClientHello формируется профилем.
            # Причина — curl: (77) на кириллическом пути к cacert.pem в
            # Windows и резидентские прокси со своим сертификатом.
            co = __import__("curl_cffi").CurlOpt
            self._curl_options.update({
                co.SSL_VERIFYPEER: 0, co.SSL_VERIFYHOST: 0,
                co.PROXY_SSL_VERIFYPEER: 0, co.PROXY_SSL_VERIFYHOST: 0,
            })

        # Keep curl handles and TLS/session caches private to this account.
        # curl_cffi has a thread-local handle by default; state it explicitly
        # and never attach CurlShare, which shares DNS/TLS caches.
        self._session = Session(
            impersonate=self.profile,
            http_version=self._http_version,
            curl_options=dict(self._curl_options),
            trust_env=False,
            default_headers=False,   # заголовки ставим сами, iOS-набором
            discard_cookies=False,   # куки ведёт legacy client
            use_thread_local_curl=True,
            curl_share=None,
        )
        self._session.verify = verify
        self._lock_h2()
        self._verify = verify
        self._lock = threading.RLock()
        self._mounts: dict = {}
        self._adapters = _NoopMount(self)
        self.history: list[dict] = []
        self._kraken_last_request_auth_metadata = {}
        # сколько раз транспорт не пустил Android-поля в сеть
        self.stats = {"android_headers_blocked": 0,
                      "android_params_blocked": 0}
        self._proxy = ""
        self._proxies: dict[str, str] = {}
        # Колбэк сохранения состояния в БД: вызывается, когда Instagram
        # прислала свежие `ig-set-*`. Так новый токен и метаданные не
        # теряются между запусками и не переизобретаются при каждом
        # пересоздании клиента.
        self._on_state_update = on_state_update
        if not proxy:
            raise TransportUnavailable("прямой выход запрещён: proxy не задан")
        self.set_proxy(proxy)
        if not self._proxy or not self._proxies:
            raise TransportUnavailable("прокси не применился — прямой выход запрещён")
        log.info("TLS: proxy=%s · direct egress=blocked", self._proxy.rsplit("@", 1)[-1])
        # Реальный Exit IP заполняется из результата чекера на уровне
        # NativeIosClient, если он известен. DNS gateway не является Exit IP.
        self.last_ip = ""

    def _lock_h2(self) -> None:
        """
        Жёстко возвращает HTTP/2 в живую curl-сессию.

        Вызывается после каждого места, где curl_cffi или legacy client
        могли тронуть версию: повторная настройка, смена прокси,
        восстановление транспорта. Молчаливое понижение запрещено.
        """
        try:
            from curl_cffi import CurlHttpVersion
            self._session.curl_options[
                __import__("curl_cffi").CurlOpt.HTTP_VERSION] = \
                CurlHttpVersion.V2_0
            self._session.curl_options[
                __import__("curl_cffi").CurlOpt.ALTSVC] = ""
        except Exception as exc:  # noqa: BLE001
            log.warning("TLS: не зафиксировал HTTP/2 (%s)", exc)

    # --- совместимость с requests.Session ---
    @property
    def headers(self):
        return self._session.headers

    @headers.setter
    def headers(self, value):
        self._session.headers = value

    @property
    def cookies(self):
        return self._session.cookies

    @cookies.setter
    def cookies(self, value):
        self._session.cookies = value

    @property
    def proxies(self) -> dict:
        return self._proxies

    @proxies.setter
    def proxies(self, value: dict | None):
        d = ""
        if isinstance(value, dict):
            d = value.get("https") or value.get("http") or ""
        self.set_proxy(d)

    @property
    def verify(self):
        return self._verify

    @verify.setter
    def verify(self, value):
        self._verify = value
        try:
            self._session.verify = value
            options = self._curl_options_for_verify(value)
            self._curl_options = options
            # curl_cffi applies curl_options after verify_list; stale
            # SSL_VERIFYPEER=0 would otherwise override a new verify=True.
            self._session.curl_options.clear()
            self._session.curl_options.update(options)
        except Exception:  # noqa: BLE001
            pass

    def _curl_options_for_verify(self, verify):
        """Keep explicit libcurl TLS flags aligned with Session.verify."""
        co = __import__("curl_cffi").CurlOpt
        options = dict(self._curl_options)
        verify_options = (co.SSL_VERIFYPEER, co.SSL_VERIFYHOST,
                          co.PROXY_SSL_VERIFYPEER, co.PROXY_SSL_VERIFYHOST)
        if verify:
            for option in verify_options:
                options.pop(option, None)
        else:
            options.update({option: 0 for option in verify_options})
        return options

    def _recreate_transport(self) -> None:
        """Recreate curl after a transient handshake failure, preserving state."""
        from curl_cffi.requests import Session
        # A client may issue feed/check requests concurrently. Do not close
        # a handle while another request is using the same Session.
        with self._lock:
            old = self._session
            headers = dict(getattr(old, "headers", {}) or {})
            cookies = getattr(old, "cookies", None)
            options = self._curl_options_for_verify(self._verify)
            self._curl_options = options

            # Build the replacement before closing the old session. If the
            # installed curl_cffi cannot recreate it, the existing transport
            # is still available for a later attempt.
            replacement = Session(
                impersonate=self.profile,
                http_version=self._http_version,
                curl_options=dict(options),
                trust_env=False,
                default_headers=False,
                discard_cookies=False,
                use_thread_local_curl=True,
                curl_share=None,
            )
            replacement.verify = self._verify
            replacement.headers.update(headers)
            try:
                replacement.cookies.update(cookies)
            except Exception:  # noqa: BLE001
                pass
            replacement.proxies = dict(self._proxies)

            self._session = replacement
            self._lock_h2()
            try:
                old.close()
            except Exception:  # noqa: BLE001
                pass

    @property
    def adapters(self):
        return self._adapters

    def mount(self, prefix: str, adapter) -> None:
        """
        Заглушка. legacy client монтирует адаптеры (в т.ч. свой curl-h2),
        но транспорт у нас один и менять его нельзя — иначе отпечаток
        молча подменится на Android/HTTP1.1.
        """
        self._mounts[prefix] = adapter

    def close(self) -> None:
        try:
            self._session.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # --- прокси ---
    def set_proxy(self, dsn: str) -> None:
        """Ставит прокси. Держится до явной смены — sticky на всю пачку."""
        normalized = require_proxy(dsn)
        new_proxies = proxy_dict(normalized)
        try:
            self._session.proxies = dict(new_proxies)
        except Exception:  # noqa: BLE001
            try:
                self._session.proxies.clear()
                self._session.proxies.update(new_proxies)
            except Exception as exc:  # noqa: BLE001
                raise TransportUnavailable(f"прокси не применился: {exc}") from exc
        self._proxy = normalized
        self._proxies = new_proxies

    @property
    def proxy(self) -> str:
        return self._proxy

    @staticmethod
    def _native_igt2_cookie_values(source) -> dict[str, str]:
        """Filter an explicit cookie argument to native technical cookies."""
        if source is None:
            return {}
        try:
            from . import ios_session as _ios_session
            allowed = _ios_session.NATIVE_COOKIE_ALLOWLIST
        except Exception:  # noqa: BLE001
            allowed = frozenset({"mid", "csrftoken", "rur", "ds_user_id"})
        if isinstance(source, str):
            raw = {}
            for part in source.split(";"):
                name, sep, value = part.partition("=")
                if sep:
                    raw[name.strip()] = value.strip()
        elif callable(getattr(source, "get_dict", None)):
            try:
                raw = source.get_dict()
            except Exception:  # noqa: BLE001
                raw = {}
        elif isinstance(source, Mapping):
            raw = source
        elif isinstance(source, (list, tuple)):
            raw = {
                str(item.get("name") or item.get("Name") or ""):
                item.get("value", item.get("Value"))
                for item in source if isinstance(item, Mapping)}
        else:
            raw = {}
        return {
            str(name).strip().lower(): str(value).strip()
            for name, value in (raw.items() if isinstance(raw, Mapping) else ())
            if str(name).strip().lower() in allowed
            and str(value or "").strip()
            and not any(char in str(value) for char in ";\\r\\n")
        }

    # --- запросы ---
    def request(self, method: str, url: str, **kw):
        method = (method or "GET").upper()
        timeout = kw.pop("timeout", None)
        headers = kw.pop("headers", None)
        params = kw.pop("params", None)
        data = kw.pop("data", None)
        json_body = kw.pop("json", None)
        content = kw.pop("content", None)
        cookies = kw.pop("cookies", None)
        allow_redirects = kw.pop("allow_redirects", True)
        if urlparse(url).hostname == "i.instagram.com":
            allow_redirects = False
        stream = kw.pop("stream", False)
        # instagrapi-подобные вызовы помечают нативные запросы как
        # «без подписи»: для нашего транспорта это маркер, подпись мы и так
        # не формируем. К curl_cffi это уходить нельзя — он не знает такого
        # параметра и упадёт с TypeError.
        kw.pop("with_signature", None)
        proxies = kw.pop("proxies", None)
        verify = kw.pop("verify", None)
        # NativeIosClient emits a richer forced diagnostic after receiving an
        # HTTP failure. Defer only that duplicate detail record; keep the
        # transport trace and all transport-error logging intact.
        defer_http_error_log = bool(
            kw.pop("_kraken_defer_http_error_log", False))
        cookie_jar_suppressed = bool(
            kw.pop("_kraken_cookie_jar_suppressed", False))

        if verify is not None and verify != self._verify:
            self.verify = verify
        session_proxy = self._proxy
        if proxies is not None:
            d = (proxies.get("https") or proxies.get("http")
                 if isinstance(proxies, dict) else str(proxies))
            session_proxy = require_proxy(d)
        if session_proxy != self._proxy:
            # прокси запроса важен: legacy client передаёт .proxies в каждом
            self._session.proxies = proxy_dict(session_proxy)

        # Accept-Encoding приводим к тому, что умеем распаковать: см.
        # DEFAULT_ACCEPT_ENCODING. Иначе ответ придёт zstd/br и json()
        # развалится на бинарном мусоре.
        merged = CaseInsensitiveDict()
        merged.update(dict(getattr(self._session, "headers", {}) or {}))
        if headers:
            merged.update(dict(headers))
        merged["Accept-Encoding"] = DEFAULT_ACCEPT_ENCODING
        # ZERO-ANDROID: последний рубеж перед сетью
        merged, android_gone = scrub_headers(merged)
        # scrub_headers возвращает обычный dict с ключами в нижнем
        # регистре: без регистронезависимой обёртки блок чистки ниже
        # (Authorization/Cookie/User-Agent) не увидит переданные поля —
        # например Bearer-токен и Cookie ушли бы в сеть вместе.
        merged = CaseInsensitiveDict(merged)
        if android_gone:
            self.stats["android_headers_blocked"] += len(android_gone)
            log.debug("TLS: заблокированы Android-заголовки: %s",
                      ", ".join(android_gone[:4]))
        if params:
            params, params_gone = scrub_params(params)
            if params_gone:
                self.stats["android_params_blocked"] += len(params_gone)
        # i.instagram.com принимает API-запросы как нативный клиент. Убираем
        # браузерные признаки и HTML Accept. Bearer IGT:2 и allowlisted
        # account-bound cookies сосуществуют; cookie jar сам ограничивает их
        # доменом .instagram.com.
        native_host = (urlparse(url).hostname or "").lower().rstrip(".") \
            == "i.instagram.com"
        if native_host:
            for key in tuple(merged):
                if str(key).lower().startswith("sec-"):
                    merged.pop(key, None)
            if "text/html" in str(merged.get("Accept", "")).lower():
                merged["Accept"] = "*/*"
            user_agent = str(merged.get("User-Agent", "") or "")
            if not user_agent.startswith("Instagram ") or "iPhone" not in user_agent:
                merged["User-Agent"] = DEFAULT_IOS_USER_AGENT

        native_igt2_request = False
        if native_host:
            native_auth = _normalize_valid_ig_authorization(
                merged.get("Authorization"))
            native_token = (native_auth.split(None, 1)[1]
                            if native_auth.lower().startswith("bearer ")
                            else native_auth)
            native_igt2_request = (
                native_token.upper().startswith("IGT:2:")
                and len(native_token) > len("IGT:2:"))
        if native_igt2_request:
            try:
                from . import ios_session as _ios_session
                _ios_session.prune_cookie_jar(
                    self._session.cookies,
                    _ios_session.NATIVE_COOKIE_ALLOWLIST)
            except Exception:  # noqa: BLE001
                pass
            if cookies is not None:
                filtered_cookies = self._native_igt2_cookie_values(cookies)
                cookies = filtered_cookies or None
            explicit_cookie = str(merged.get("Cookie") or "")
            if explicit_cookie:
                filtered_header = self._native_igt2_cookie_values(
                    explicit_cookie)
                if filtered_header:
                    merged["Cookie"] = "; ".join(
                        f"{name}={value}"
                        for name, value in filtered_header.items())
                else:
                    merged.pop("Cookie", None)

        headers = merged
        declared_content_type = str(headers.get("Content-Type") or "").lower()
        if (json_body is None
                and isinstance(data, (Mapping, list, tuple))
                and (not declared_content_type
                     or "application/x-www-form-urlencoded"
                     in declared_content_type)):
            data = normalize_request_payload(data, encoding="form")
        elif json_body is not None:
            json_body = normalize_request_payload(json_body, encoding="json")

        request_cookie_names = []
        try:
            from . import http_log as _http_log
            cookie_sources = [cookies]
            if not cookie_jar_suppressed:
                cookie_sources.append(self._session.cookies)
            request_cookie_names = _http_log._cookie_names_from_sources(
                headers, *cookie_sources, url=url)
        except Exception:  # noqa: BLE001
            request_cookie_names = []
        # Freeze the effective bearer before I/O. Some transports normalize or
        # mutate their input mapping; the response trace must describe the
        # Authorization that preceded this exact request.
        authorization = str(headers.get("Authorization") or "").strip()
        authorization_token = authorization
        if authorization.lower().startswith("bearer "):
            authorization_token = authorization.split(None, 1)[1].strip()
        if authorization_token.upper().startswith("IGT:2:"):
            request_auth_mode = "igt2"
        elif authorization:
            request_auth_mode = "bearer"
        elif request_cookie_names:
            request_auth_mode = "cookie"
        else:
            request_auth_mode = "none"
        request_auth_metadata = {
            "auth_mode": request_auth_mode,
            "request_cookie_names": list(request_cookie_names),
            "has_sessionid": any(
                str(name).strip().lower() == "sessionid"
                for name in request_cookie_names),
            "cookie_jar_suppressed": bool(cookie_jar_suppressed),
        }
        self._kraken_last_request_auth_metadata = dict(request_auth_metadata)

        # Keep the post-scrub request headers at the final transport boundary.
        # Trace one line for each real curl attempt, including a TLS retry.
        started = time.perf_counter()
        request_id = uuid.uuid4().hex
        try:
            from . import http_log
        except Exception:  # noqa: BLE001
            http_log = None
        avatar_bind_request = bool(
            method == "POST" and http_log is not None
            and http_log.is_change_profile_picture_url(url))
        avatar_bind_cookie_snapshot = None
        if avatar_bind_request:
            try:
                avatar_bind_cookie_snapshot = (
                    NativeIosClient._snapshot_cookie_jar(self.cookies))
            except Exception:  # noqa: BLE001
                avatar_bind_cookie_snapshot = None

        def emit_response(status, final_url, response_headers, body,
                          version, elapsed_ms, error=""):
            if http_log is None:
                return
            try:
                if http_log.is_trace_enabled():
                    http_log.trace_http_response(
                        request_id, method, url, status=status,
                        final_url=final_url, headers=response_headers,
                        authorization_before=authorization,
                        request_upload_id=http_log._request_upload_id(headers),
                        body=body, http_version=version,
                        elapsed_ms=elapsed_ms, error=error)
                try:
                    status_code = int(status or 0)
                except (TypeError, ValueError):
                    status_code = 0
                failed_http_response = status_code >= 400
                response_url = final_url or url
                if defer_http_error_log and failed_http_response:
                    return
                if not http_log.is_enabled():
                    return
                response_diagnostics = http_log.response_diagnostics_summary(
                    body, url=response_url, http_status=status_code)
                auth = authorization
                cookie_sources = [cookies]
                if not cookie_jar_suppressed:
                    cookie_sources.append(self._session.cookies)
                cookie_names = http_log._cookie_names_from_sources(
                    headers, *cookie_sources, url=url)
                if re.match(r"(?i)^Bearer\s+IGT:2:", auth):
                    auth_mode = "igt2"
                elif auth:
                    auth_mode = "bearer"
                elif cookie_names:
                    auth_mode = "cookie"
                else:
                    auth_mode = "none"
                header_summary = http_log._response_header_summary(
                    response_headers)
                response_values = header_summary["response_header_values"]
                detail_body = body
                if (http_log.is_change_profile_picture_url(final_url)
                        or http_log.is_change_profile_picture_url(url)):
                    avatar_url = (final_url if http_log.is_change_profile_picture_url(final_url)
                                  else url)
                    detail_body = http_log.change_profile_picture_response_summary(
                        body, url=avatar_url, http_status=status)
                elif (http_log.is_profile_edit_url(final_url)
                        or http_log.is_profile_edit_url(url)):
                    profile_url = (final_url if http_log.is_profile_edit_url(final_url)
                                   else url)
                    detail_body = http_log.profile_edit_response_summary(
                        body, url=profile_url, http_status=status)
                elif int(status or 0) >= 400:
                    detail_body = http_log.mask_trace_text(body)
                context = {
                    "auth_mode": auth_mode,
                    "has_cookie": bool(cookie_names),
                    "response_x_fb_debug": response_values.get(
                        "x-fb-debug", "—"),
                    "response_www_authenticate": response_values.get(
                        "www-authenticate", "—"),
                    "response_content_type": response_values.get(
                        "content-type", "—"),
                    "response_set_header_states":
                        http_log.response_set_header_states(
                            response_headers, authorization_before=auth),
                }
                if response_diagnostics is not None:
                    context["response_diagnostics"] = response_diagnostics
                http_log.record(
                    method, url, proxy=session_proxy, exit_ip=self.last_ip,
                    status=status, headers=dict(headers or {}),
                    body=(detail_body if int(status or 0) >= 400 else None),
                    context=context)
            except Exception:  # noqa: BLE001
                pass

        raw = None
        transport_exc = None
        for transport_attempt in range(2):
            attempt_started = time.perf_counter()
            try:
                if http_log is not None and http_log.is_trace_enabled():
                    http_log.trace_http_request(
                        method, url, headers=headers, proxy=session_proxy,
                        exit_ip=self.last_ip, params=params, data=data,
                        json_body=json_body, content=content, cookies=cookies,
                        cookie_jar=(None if cookie_jar_suppressed
                                    else self._session.cookies),
                        attempt=transport_attempt + 1, request_id=request_id)
                with self._lock:
                    raw = self._session.request(
                        method, url,
                        headers=headers, params=params, data=data,
                        json=json_body, content=content, cookies=cookies,
                        timeout=(timeout if timeout is not None
                                 else timeout_for_url(url)),
                        allow_redirects=allow_redirects,
                    )
                break
            except Exception as exc:  # noqa: BLE001
                transport_exc = exc
                emit_response(
                    0, url, {}, None, "unknown",
                    round((time.perf_counter() - attempt_started) * 1000, 3),
                    error=exc)
                if transport_attempt == 0 and is_transient_tls_error(exc):
                    log.warning("TLS: transient handshake failure, recreating curl session")
                    self._recreate_transport()
                    time.sleep(1.0)
                    continue
                break
        if raw is None:
            if session_proxy != self._proxy:
                try:
                    self._session.proxies = proxy_dict(self._proxy)
                except Exception as restore_exc:  # noqa: BLE001
                    log.warning("TLS: не восстановил базовый proxy после ошибки: %s",
                                restore_exc)
            exc = transport_exc or RuntimeError("empty transport response")
            kind = classify_transport_error(exc)
            try:
                from . import http_log
                safe_error = http_log.mask_secrets(str(exc), max_length=200)
            except Exception:  # noqa: BLE001
                safe_error = "transport error (details redacted)"
            self._remember(method, url, 0, kind, safe_error)
            log.warning("TLS: %s %s — ошибка (%s): %s",
                        method, url.split("?")[0][:90], kind,
                        safe_error[:180])
            raise exc
        if session_proxy != self._proxy:
            self._session.proxies = proxy_dict(self._proxy)

        elapsed = time.perf_counter() - started
        try:
            resp = IosResponse(raw, method, url, elapsed)
        except RedirectResponseError as exc:
            raw_status = int(getattr(raw, "status_code", 0) or 0)
            raw_headers = _normalized_headers(getattr(raw, "headers", {}) or {})
            emit_response(
                raw_status, str(getattr(raw, "url", "") or url), raw_headers,
                _raw_response_text(raw),
                http_version_name(int(getattr(raw, "http_version", 0) or 0)),
                round(elapsed * 1000, 3), error=exc)
            raise
        try:
            resp._kraken_request_auth_mode = request_auth_metadata["auth_mode"]
            resp._kraken_request_cookie_names = list(request_cookie_names)
            resp._kraken_request_has_sessionid = bool(
                request_auth_metadata["has_sessionid"])
            resp._kraken_request_cookie_jar_suppressed = bool(
                cookie_jar_suppressed)
        except Exception:  # noqa: BLE001
            pass
        self._kraken_last_request_auth_metadata = dict(request_auth_metadata)
        response_status = int(getattr(resp, "status_code", 0) or 0)
        preserve_avatar_bind_state = bool(
            avatar_bind_request and response_status == 400)
        if preserve_avatar_bind_state:
            try:
                NativeIosClient._clear_cookie_jar(self.cookies)
                NativeIosClient._restore_cookie_jar_snapshot(
                    self.cookies, avatar_bind_cookie_snapshot)
            except Exception:  # noqa: BLE001
                pass
        emit_response(
            resp.status_code, resp.url, dict(resp.headers or {}), resp.text,
            http_version_name(resp.http_version), round(elapsed * 1000, 3))
        if resp.http_version == HTTP_VERSION_1_1:
            # Понижение до HTTP/1.1 — это уже не Safari. Не роняем запрос
            # (ответ мог быть валидным), но об этом обязано быть в логе и
            # в history: иначе «перевёз на h2» остаётся обещанием.
            log.warning("TLS: %s ответил по HTTP/1.1, хотя запрошен HTTP/2",
                        url.split("?")[0][:90])
        self._remember(method, url, resp.status_code, "ok", "",
                       resp.http_version)
        # A rejected avatar bind must not rotate auth/routing headers or
        # cookies. A valid response WWW-Claim is independent session state and
        # must survive even though the HTTP mutation failed.
        changes = (sync_session_headers(self, resp, claim_only=True)
                   if preserve_avatar_bind_state
                   else sync_session_headers(self, resp))
        if changes and callable(self._on_state_update):
            try:
                self._on_state_update(dict(changes))
            except Exception as exc:  # noqa: BLE001
                log.debug("TLS: колбэк сохранения состояния не сработал: %s",
                          exc)
        if native_igt2_request:
            try:
                from . import ios_session as _ios_session
                _ios_session.prune_cookie_jar(
                    self._session.cookies,
                    _ios_session.NATIVE_COOKIE_ALLOWLIST)
            except Exception as exc:  # noqa: BLE001
                log.debug("native IGT:2 cookie pruning after response failed: %s",
                          type(exc).__name__)
        if stream:
            try:
                resp.raw = raw
            except Exception:  # noqa: BLE001
                pass
        return resp

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw):
        return self.request("POST", url, **kw)

    # --- диагностика ---
    def _remember(self, method, url, status, kind, error="", version=0):
        self.history.append({
            "ts": time.time(), "method": method, "url": url,
            "status": status, "kind": kind, "error": error,
            "http_version": version, "proxy": self._proxy,
        })
        if len(self.history) > _HISTORY_LIMIT:
            del self.history[:-_HISTORY_LIMIT]

    def http2_seen(self) -> bool:
        """Был ли хотя бы один ответ по HTTP/2 (константа libcurl 3)."""
        return any(h.get("http_version") == HTTP_VERSION_2
                   for h in self.history)

    def http1_downgrades(self) -> int:
        """Сколько ответов пришло по HTTP/1.1 при запрошенном HTTP/2."""
        return sum(1 for h in self.history
                   if h.get("http_version") == HTTP_VERSION_1_1)


class NativeHttpError(RuntimeError):
    """HTTP response rejected by the native client."""

    def __init__(self, response, message=None):
        self.response = response
        if message is None:
            raw_body = str(getattr(response, "text", "") or "")
            body = raw_body[:300]
            try:
                from . import http_log
                response_url = str(getattr(response, "url", "") or "")
                response_status = int(
                    getattr(response, "status_code", 0) or 0)
                if response_status == 400:
                    diagnostics = http_log.http_error_diagnostics_summary(
                        raw_body, url=response_url,
                        http_status=response_status)
                    if http_log.is_change_profile_picture_url(response_url):
                        summary = http_log.change_profile_picture_response_summary(
                            raw_body, url=response_url,
                            http_status=response_status)
                        summary["http_error_diagnostics"] = diagnostics
                    elif http_log.is_profile_edit_url(response_url):
                        summary = http_log.profile_edit_response_summary(
                            raw_body, url=response_url,
                            http_status=response_status)
                        summary["http_error_diagnostics"] = diagnostics
                    else:
                        summary = diagnostics
                    body = json.dumps(summary, ensure_ascii=False,
                                      separators=(",", ":"))
                elif http_log.is_change_profile_picture_url(response_url):
                    body = json.dumps(
                        http_log.change_profile_picture_response_summary(
                            raw_body, url=response_url,
                            http_status=response_status),
                        ensure_ascii=False, separators=(",", ":"))
                elif http_log.is_profile_edit_url(response_url):
                    body = json.dumps(
                        http_log.profile_edit_response_summary(
                            raw_body, url=response_url,
                            http_status=response_status),
                        ensure_ascii=False, separators=(",", ":"))
            except Exception:  # noqa: BLE001
                body = "<response diagnostics omitted>"
            message = (f"HTTP {getattr(response, 'status_code', 0)} "
                       f"{getattr(response, 'reason', '')}: {body}")
        try:
            from . import http_log
            message = http_log.mask_secrets(
                http_log.mask_trace_text(message), max_length=512)
        except Exception:  # noqa: BLE001
            message = "Native HTTP request failed (details redacted)"
        super().__init__(str(message))


# Редирект Instagram, разобранный по категории. `IosResponse.__init__`
# кидает `RedirectResponseError` раньше, чем `_redirect_error()` успевал
# его увидеть, — из-за этого сессия истекла молча, без причины. Теперь
# `NativeIosClient.request()` перехватывает его и отдаёт наружу эту
# ошибку с готовой категорией: login → SESSION, challenge/checkpoint/
# consent → CHALLENGE, suspended → BANNED.
_REDIRECT_CATEGORY_MARKERS = {
    "login": "login_required",
    "challenge": "checkpoint_required",
    "checkpoint": "checkpoint_required",
    "consent": "checkpoint_required",
    "suspended": "suspended",
    "unsupportedbrowser": "unsupported_browser",
}


class NativeRedirectError(RuntimeError):
    """Редирект Instagram, который надо разобрать как ошибку приложения."""

    def __init__(self, category: str, location: str = "",
                 status_code: int = 0, final_url: str = ""):
        self.category = category
        self.location = location
        self.status_code = status_code
        self.final_url = final_url
        text = {
            "login": "login_required: Instagram перенаправил на "
                     f"{location or '/accounts/login/'} — сессия истекла",
            "challenge": "checkpoint_required: Instagram запросил "
                         f"проверку ({location})",
            "checkpoint": "checkpoint_required: Instagram запросил "
                          f"проверку ({location})",
            "consent": "checkpoint_required: требуется согласие "
                       f"({location})",
            "suspended": f"аккаунт заблокирован (suspended): {location}",
        }.get(category, f"redirect {category}: {location}")
        try:
            from . import http_log
            text = http_log.mask_secrets(
                http_log.mask_trace_text(text), max_length=512)
        except Exception:  # noqa: BLE001
            text = "Instagram redirect rejected (details redacted)"
        super().__init__(str(text))


def _redirect_error(response):
    location = str(response.headers.get("Location", "") or "")
    path = urlparse(location).path.lower()
    if response.status_code not in (301, 302):
        return None
    if path == "/accounts/login/":
        return "сессия отклонена: Instagram перенаправил на /accounts/login/"
    if "suspended" in path:
        return "Аккаунт забанен Instagram (suspended)"
    if path == "/challenge/":
        return f"чекпоинт Instagram: перенаправление на {path}"
    return None


def _html_error(response):
    content_type = str(response.headers.get("Content-Type", "") or "")
    if "text/html" not in content_type.lower():
        return None
    title = ""
    match = re.search(r"<title[^>]*>\s*(.*?)\s*</title>", response.text,
                      re.IGNORECASE | re.DOTALL)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()
    detail = f"<title>: {title}" if title else f"final_url: {response.url}"
    return f"получен HTML-ответ ({detail})"


def _trace_session_locale_timezone(*, locale: str, locale_source: str,
                                   locale_source_detail: str,
                                   proxy_country: str, accept_language: str,
                                   timezone_name: str, timezone_offset: str,
                                   timezone_source: str,
                                   resolved_timezone: str = "",
                                   resolved_timezone_offset=None,
                                   proxy_geo_timezone: str = "",
                                   timezone_mismatch: bool = False) -> None:
    """Trace the resolved worker fingerprint provenance without profile data."""
    try:
        from . import http_log
        http_log.trace_event(
            "session.locale_timezone", locale=locale,
            locale_source=locale_source,
            locale_source_detail=locale_source_detail,
            proxy_country=proxy_country,
            accept_language=accept_language,
            timezone_name=timezone_name,
            timezone_offset=timezone_offset,
            timezone_source=timezone_source,
            resolved_timezone=resolved_timezone or timezone_name,
            resolved_timezone_offset=(
                resolved_timezone_offset if resolved_timezone_offset is not None
                else timezone_offset),
            proxy_geo_timezone=proxy_geo_timezone,
            timezone_mismatch=bool(timezone_mismatch))
    except Exception:  # noqa: BLE001
        pass


class NativeIosClient:
    """Small native iOS API client backed exclusively by :class:`IosSession`."""

    BASE_URL = "https://i.instagram.com"
    APP_ID = "124024574287414"
    CURRENT_USER_LIVE_TTL_SECONDS = 120.0
    EDIT_PROFILE_CACHE_TTL_SECONDS = 20.0
    _EDIT_PROFILE_FIELDS = frozenset((
        "username", "first_name", "biography", "external_url",
        "email", "phone_number", "gender",
    ))

    def __init__(self, session_file, account=None, proxy="", *,
                 strict_fingerprint: bool = False):
        self.session_file = Path(session_file)
        self.account = dict(account or {})
        startup_profile = self.account.pop("_kraken_egress_locale_profile", {})
        self._kraken_egress_locale_profile = (
            dict(startup_profile) if isinstance(startup_profile, dict) else {})
        self._authorization_needs_persist = False
        self._ios_cookie_upload_mode = False
        self._ios_cookie_upload_cookies = {}
        # Keep an account-bound cookie snapshot outside the IGT:2 native jar.
        # The jar itself remains allowlisted; this cache lets a later eligible
        # profile fallback reuse the same live sessionid after IGT requests
        # have pruned/suppressed browser cookies.
        self._kraken_profile_cookie_values = {}
        self._kraken_igt2_refresh_required = False
        self._kraken_profile_changes_stopped = False
        self._kraken_auth_mode_fallback_outcome = ""
        self._kraken_auth_mode_fallback_auth_succeeded = False
        self._kraken_current_user_live = False
        self._kraken_current_user_id = ""
        self._kraken_current_user_username = ""
        self._kraken_current_user_checked_at = 0.0
        self._kraken_edit_profile_fields_cache = None
        self._kraken_edit_profile_fields_cached_at = 0.0
        self._kraken_edit_profile_fields_user_id = ""
        self._kraken_edit_profile_name_source = "missing"
        self._kraken_last_edit_profile_metadata = {}
        self._kraken_avatar_upload_auth_modes = {}
        self._kraken_last_avatar_upload_auth_metadata = {}
        self._kraken_last_avatar_bind_auth_metadata = {}
        self._kraken_last_request_auth_metadata = {}
        # An iOS row can keep its sessionid in cookies/metadata while the IGT
        # payload contains only ds_user_id. Normalize before headers/state are
        # hydrated so Authorization always carries the complete native token.
        try:
            from . import ios_session as _ios_session
            stored_token = str(self.account.get("ios_token") or "")
            normalized, account_claim = (
                _ios_session.account_auth_from_record(self.account))
            if normalized and normalized != stored_token:
                self.account["ios_token"] = normalized
                self._authorization_needs_persist = True
            elif (stored_token
                  and not _ios_session.is_valid_ig_authorization(stored_token)):
                self.account["ios_token"] = ""
            if account_claim:
                # Keep the resolved DB/dump/token claim available to header
                # builders even when this legacy row has no claim column.
                self.account["www_claim"] = account_claim
        except Exception as exc:  # noqa: BLE001
            log.debug("iOS account auth hydration skipped: %s", exc)
        # Explicit «session» selection must never be completed from a different
        # fallback handset/app profile. Non-session/emulation callers retain
        # the established default profile behavior.
        self.strict_fingerprint = bool(strict_fingerprint)
        self.session_file.parent.mkdir(parents=True, exist_ok=True)
        self.state = self._load_state()
        # Гидратация из колонок аккаунта (БД): дамп — источник железа,
        # User-Agent и заголовков состояния. Файл сессии главнее, только
        # если он про ТОТ ЖЕ ds_user_id; иначе устаревшие ig-u-*/claim
        # сбрасываются, чтобы не подставить чужую сессию.
        self._hydrate_from_account()
        try:
            from . import ios_session as _ios_session
            claim = _ios_session.www_claim_from_sources(
                self.state, self.account)
            account_claim = _ios_session.www_claim_from_sources(self.account)
        except Exception:  # noqa: BLE001
            claim = ""
            account_claim = ""
        if account_claim:
            self.account["www_claim"] = account_claim
            self.account.pop("x-ig-www-claim", None)
        else:
            self.account.pop("www_claim", None)
            self.account.pop("x-ig-www-claim", None)
        if claim:
            self.state["www_claim"] = claim
        else:
            self.state.pop("www_claim", None)
        for raw_key in tuple(self.state):
            normalized_key = str(raw_key).strip().lower().replace("_", "-")
            if (raw_key != "www_claim"
                    and (normalized_key in {
                        "www-claim", "ig-www-claim", "x-ig-www-claim",
                        "ig-set-www-claim", "x-ig-set-www-claim",
                        "response-ig-set-www-claim",
                        "response-x-ig-set-www-claim"})):
                self.state.pop(raw_key, None)
        try:
            from . import ios_session as _ios_session
            auth_token = ""
            for candidate in (self.state.get("authorization"),
                             self.state.get("authorization_data"),
                             self.account.get("ios_token")):
                auth_token = _normalize_valid_ig_authorization(candidate)
                if auth_token:
                    break
            if auth_token:
                normalized = _ios_session.enrich_token_sessionid(
                    auth_token, auth_token, self.state, self.account)
                if (normalized
                        and _ios_session.is_valid_ig_authorization(normalized)):
                    self.state["authorization"] = normalized
                    if normalized != str(self.account.get("ios_token") or ""):
                        self.account["ios_token"] = normalized
                        self._authorization_needs_persist = True
        except Exception:  # noqa: BLE001
            pass
        device = dict(self.state.get("device_settings") or {})
        cached_uuids = dict(self.state.get("uuids") or {})
        self.uuids = dict(device)
        self.uuids.update(cached_uuids)
        try:
            from . import ios_session as _ios_session
            self.uuids = _ios_session.normalize_uuids(self.uuids)
        except Exception:  # noqa: BLE001
            pass
        for _key in ("device_id", "guid", "uuid", "android_device_id"):
            if str(self.uuids.get(_key) or "").lower().startswith("android-"):
                self.uuids.pop(_key, None)
        self.state["uuids"] = dict(self.uuids)
        self.user_id = str(self.state.get("user_id")
                           or self.state.get("ds_user_id")
                           or self.uuids.get("ds_user_id") or "")
        self.headers = CaseInsensitiveDict()
        self._build_headers()
        self.private = IosSession(proxy=proxy,
                                 on_state_update=self._on_state_update)
        known_exit_ip = self._known_proxy_exit_ip()
        if known_exit_ip:
            self.private.last_ip = known_exit_ip
        self.private.headers.update(self.headers)
        # Вход идёт через NativeIosClient; `_login_ios` — только совместимый
        # алиас этого же пути. Гидрируем allowlist из IGT/KODA-сессии и
        # same-account cache. Parent domain `.instagram.com` покрывает как
        # i.instagram.com, так и сам instagram.com, не создавая дубликаты
        # одинаковых cookie для одного запроса.
        try:
            from . import ios_session as _ios_session
            account_dump = _ios_session.dump_from_account(self.account)
            safe_cookies = _ios_session.native_cookies(account_dump, None)
            saved_cookies = _ios_session.native_cookies(
                {"cookies": self.state.get("cookies") or {}})
            safe_cookies.update(saved_cookies)  # verified same-account cache wins
            if self.user_id and not safe_cookies.get("ds_user_id"):
                safe_cookies["ds_user_id"] = self.user_id
            for name, value in safe_cookies.items():
                self.private.cookies.set(
                    name, value, domain=".instagram.com", path="/")
            self.state["cookies"] = dict(safe_cookies)
        except Exception as exc:  # noqa: BLE001
            log.debug("native cookies из дампа не загружены: %s", exc)
        if self._authorization_needs_persist:
            self._authorization_needs_persist = False
            self._on_state_update({
                "Authorization": str(self.account.get("ios_token") or "")})

    def _hydrate_from_account(self) -> None:
        """
        Состояние клиента из сохранённого дампа аккаунта.

        Раньше `NativeIosClient(session_file, account=acc)` читал ТОЛЬКО
        `session.json`, а `ios_device_json`/`ios_ua_json`/`ios_app_json`/
        `ios_meta_json` игнорировал: User-Agent и версия Instagram
        брались из шаблона, `X-IG-Device-ID` уходил пустым. Теперь дамп
        аккаунта гидратирует состояние до первой сборки заголовков.
        """
        try:
            from . import ios_session as ios
        except Exception:  # noqa: BLE001
            return
        dump = ios.dump_from_account(self.account)
        state_patch = ios.state_headers_from_dump(self.account) or {}

        # device.json is the local persisted profile for this session folder;
        # DB/Base64 fields are the authoritative overlay when both exist.
        file_device: dict = {}
        try:
            value = json.loads((self.session_file.parent / "device.json")
                               .read_text(encoding="utf-8"))
            if isinstance(value, dict):
                file_device = ios.normalize_device_profile(value)
        except (OSError, ValueError):
            pass
        account_device = ios.device_from_dump(dump) if dump else {}
        device_profile = dict(file_device)
        device_profile.update({k: v for k, v in account_device.items() if v})

        # Нормализуем имена заголовков из session.json, который мог быть
        # сохранён `_save_state` (x-mid/x-ig-www-claim/ig-u-rur), в те же
        # канонические ключи, что и `state_headers_from_dump`.
        for source, target in (
                ("x-mid", "mid"), ("x-ig-www-claim", "www_claim"),
                ("ig-u-ds-user-id", "ds_user_id"),
                ("ig-u-rur", "rur"), ("ig-u-shbid", "shbid"),
                ("ig-u-shbts", "shbts"),
                ("ig-u-ig-direct-region-hint", "direct_region_hint"),
                ("x-bloks-version-id", "bloks_version")):
            if self.state.get(source) and not self.state.get(target):
                self.state[target] = self.state[source]
        for rur_key in ("rur", "ig-u-rur"):
            if self.state.get(rur_key):
                self.state[rur_key] = _normalize_ig_rur(self.state[rur_key])

        # Файл сессии старше импортированного дампа ТОЛЬКО если удалось
        # подтвердить тот же ds_user_id. Поддерживаем старые файлы без
        # отдельного user_id: он может быть вложен в сохранённый IGT.
        auth_state = (self.state.get("authorization")
                      or self.state.get("authorization_data") or "")
        if isinstance(auth_state, dict):
            file_ds_from_auth = str(auth_state.get("ds_user_id") or "").strip()
            auth_state = (auth_state.get("authorization")
                          or auth_state.get("Authorization") or "")
        else:
            file_ds_from_auth = ""
        file_token = _normalize_valid_ig_authorization(auth_state)
        if file_token:
            self.state["authorization"] = file_token
        else:
            self.state.pop("authorization", None)
        if file_token and not file_ds_from_auth:
            file_ds_from_auth = str(
                (ios.decode_token(file_token) or {}).get("ds_user_id") or "").strip()
        file_ds = str(self.state.get("user_id")
                      or self.state.get("ds_user_id")
                      or self.state.get("ig-u-ds-user-id")
                      or file_ds_from_auth or "").strip()
        dump_ds = str(state_patch.get("ds_user_id") or "").strip()
        same_account = bool(file_ds and dump_ds and file_ds == dump_ds)
        if not same_account:
            # Unknown identity is not proof of sameness. Drop cached auth,
            # response state, device/UA/app identity, and locale so a reused
            # session path cannot leak another account's fingerprint.
            for key in ("authorization", "authorization_data", "user_id",
                        "ds_user_id", "sessionid", "www_claim",
                        "x-ig-www-claim", "mid", "x-mid", "rur",
                        "ig-u-rur", "shbid", "ig-u-shbid", "shbts",
                        "ig-u-shbts", "direct_region_hint",
                        "ig-u-ig-direct-region-hint", "ig-u-ds-user-id",
                        "timezone_offset", "cookies",
                        "uuids", "device_settings", "user_agent", "ua",
                        "ua_profile", "model", "device_model", "ios_version",
                        "android_release", "os_build", "resolution", "scale",
                        "manufacturer", "platform", "app_id", "app_version",
                        "ua_version", "build_number", "version_code",
                        "bloks_version", "bloks_versioning_id", "tz_name",
                        "x-ig-app-id", "x-bloks-version-id", "locale",
                        "locale_source"):
                self.state.pop(key, None)
            for key in list(self.state):
                if str(key).lower().startswith(("response_ig-set-",
                                                "response_x-ig-set-")):
                    self.state.pop(key, None)
        for key, value in state_patch.items():
            if not value:
                continue
            if same_account:
                current = self.state.get(key)
                if not current:
                    self.state[key] = value
                elif key == "www_claim":
                    current_claim = str(current).strip()
                    account_claim = str(value).strip()
                    # `0` is only the wire fallback, not a claim issued by
                    # Instagram. Let an account dump replace that placeholder.
                    if (current_claim == "0" and account_claim
                            and account_claim != "0"):
                        self.state[key] = value
            else:
                self.state[key] = value
        if dump_ds and not same_account:
            self.state["user_id"] = dump_ds

        # UUID/session IDs: exact DB/Base64 values first, device.json fallback,
        # then saved account UUIDs and the token payload. Never regenerate a
        # value that was present in any source.
        merged: dict[str, str] = {}
        token_uuids = (ios.uuids_from_token(dump.get("token") or "")
                       if dump.get("token") else {})
        for source in (account_device, device_profile,
                       ios.normalize_uuids(self.account.get("uuids") or {}),
                       token_uuids):
            for key in ios.UUID_KEYS:
                value = (source or {}).get(key)
                if value and not merged.get(key):
                    merged[key] = str(value)
        if merged:
            self.state["uuids"] = merged
            device_profile.update(merged)

        # Keep a full normalized device profile internally; .uuids is also
        # exposed as the legacy device_settings view for upload builders.
        if device_profile:
            device_profile.setdefault("platform", "ios")
            self.state["device_settings"] = dict(device_profile)
            for key in ("model", "ios_version", "android_release", "os_build",
                        "resolution", "scale", "manufacturer", "platform",
                        "locale", "tz_name", "app_version", "build_number",
                        "version_code", "app_id", "bloks_version",
                        "bloks_versioning_id"):
                if device_profile.get(key):
                    self.state[key] = device_profile[key]

        # User-Agent: preserve a complete session string, otherwise build it
        # from the same normalized fingerprint used by headers and IDs.
        ua = ios.ua_from_dump(dump) if dump else {}
        app = ios.app_from_dump(dump) if dump else {}
        full_ua = str(ua.get("ua") or ua.get("user_agent")
                      or device_profile.get("ua")
                      or device_profile.get("user_agent") or "").strip()
        if full_ua:
            self.state["user_agent"] = full_ua
        else:
            self.state["ua_profile"] = {**dict(ua), **dict(device_profile)}
            app_version = str(app.get("app_version") or app.get("ua_version")
                              or device_profile.get("app_version")
                              or device_profile.get("ua_version") or "").strip()
            if app_version:
                try:
                    from .engines.api_engine import ios_user_agent
                    ua_device = dict(device_profile)
                    ua_device["app_version"] = app_version
                    if self.strict_fingerprint and not all((
                            ua_device.get("model"), ua_device.get("ios_version"),
                            ua_device.get("build_number") or ua_device.get("version_code"),
                            ua_device.get("locale"), ua_device.get("scale"),
                            ua_device.get("resolution"))):
                        raise ValueError("incomplete persisted iOS fingerprint")
                    built = ios_user_agent(
                        ua_device, locale=str(ua_device.get("locale") or "en_US"),
                        strict=self.strict_fingerprint)
                    self.state["user_agent"] = built
                except Exception:  # noqa: BLE001
                    pass

        if app.get("app_id"):
            self.state["app_id"] = app["app_id"]
        elif device_profile.get("app_id"):
            self.state["app_id"] = device_profile["app_id"]
        if app.get("bloks_version") or app.get("bloks_versioning_id"):
            self.state["bloks_version"] = (app.get("bloks_version")
                                            or app.get("bloks_versioning_id"))
        elif device_profile.get("bloks_version"):
            self.state["bloks_version"] = device_profile["bloks_version"]
        app_version = str(app.get("app_version") or app.get("ua_version")
                          or device_profile.get("app_version") or "").strip()
        if app_version:
            self.state["app_version"] = app_version
            self.state["ua_version"] = app_version
        build_number = str(app.get("build_number") or app.get("version_code")
                           or device_profile.get("build_number")
                           or device_profile.get("version_code") or "").strip()
        if build_number:
            self.state["build_number"] = build_number
            self.state["version_code"] = build_number

    def _load_state(self):
        try:
            value = json.loads(self.session_file.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                return {}
            for key in ("authorization", "authorization_data"):
                raw = value.get(key)
                if isinstance(raw, str):
                    normalized = _normalize_valid_ig_authorization(raw)
                    if normalized:
                        value[key] = normalized
                    else:
                        value.pop(key, None)
                elif isinstance(raw, dict):
                    for auth_key in ("authorization", "Authorization"):
                        candidate = raw.get(auth_key)
                        if not isinstance(candidate, str):
                            continue
                        normalized = _normalize_valid_ig_authorization(candidate)
                        if normalized:
                            raw[auth_key] = normalized
                        else:
                            raw.pop(auth_key, None)
            # These values duplicate the real authorization and are not used
            # for request construction; discard legacy raw response snapshots.
            for key in ("response_ig-set-authorization",
                        "response_x-ig-set-authorization"):
                value.pop(key, None)
            return value
        except (OSError, ValueError):
            return {}

    # Заголовки, которые пересборка НЕ ИМЕЕТ ПРАВА затирать: их уже
    # выставила iOS-маска из дампа сессии (см. ios_upload.prepare_ios_client),
    # и повторный `_build_headers()` стирал `ig-u-rur`/UA/device-id —
    # в логе v2.1.7 это и дало пустые `x-ig-device-id=` и зашитый UA.
    _KEEP_HEADERS = ("Authorization", "User-Agent", "X-MID", "X-IG-WWW-Claim",
                     "ig-u-ds-user-id", "ig-u-rur", "ig-u-shbid", "ig-u-shbts",
                     "ig-u-ig-direct-region-hint", "X-IG-Device-ID",
                     "X-IG-Family-Device-ID", "X-Pigeon-Session-Id",
                     "X-Bloks-Version-Id")

    def _ensure_device_uuids(self) -> dict:
        """
        Детерминированные UUID, если в сессии их нет вовсе.

        Случай, с которого начинался v2.1.8: в базе только
        `Bearer IGT:2:…` без блока `device`. Пустые
        `x-ig-device-id=`/`x-ig-family-device-id=` → `403 login_required`
        на каждом POST. Значения выводятся из ds_user_id (device.derive),
        поэтому одинаковы при каждом запуске — это не «новое устройство».
        """
        if self.uuids.get("device_id") and self.uuids.get("phone_id") \
                and self.uuids.get("family_device_id"):
            return {}
        ds = str(getattr(self, "user_id", "") or self.state.get("user_id")
                 or self.uuids.get("ds_user_id") or "").strip()
        if not ds:
            return {}
        try:
            from . import device as _devmod
            derived = _devmod.derive(ds)
        except Exception:  # noqa: BLE001
            return {}
        added: dict[str, str] = {}
        for key in _devmod.UUID_KEYS:
            if not self.uuids.get(key) and derived.get(key):
                self.uuids[key] = derived[key]
                added[key] = derived[key]
        # Accept any old alias when evaluating whether pigeon_session exists.
        if not self.uuids.get("pigeon_session") \
                and not self.uuids.get("pigeon_session_id"):
            pigeon = str(uuid.uuid5(uuid.NAMESPACE_URL,
                                    f"kraken:pigeon:{ds}")).upper()
            self.uuids["pigeon_session"] = pigeon
            added["pigeon_session"] = pigeon
        if added:
            self.state["uuids"] = dict(self.uuids)
        return added

    def _build_headers(self):
        s = self.state
        u = self.uuids
        # Уже выставленные значения — священны: их вернуть в конце.
        kept = {name: self.headers.get(name) for name in self._KEEP_HEADERS
                if self.headers.get(name)}
        self._ensure_device_uuids()
        u = self.uuids
        # Явная локаль KODA — часть fingerprint устройства и главнее GeoIP.
        # Страну прокси используем лишь если locale в дампе отсутствует.
        try:
            from . import ios_session as _ios
            _dump_data0 = _ios.dump_from_account(self.account)
            _dump_state0 = _ios.state_headers_from_dump(self.account)
            _dump_session0 = _ios.session_from_dump(_dump_data0)
            _dump_app0 = _ios.app_from_dump(_dump_data0)
            _dump_ua0 = _ios.ua_from_dump(_dump_data0)
            _dump_device0 = _ios.device_from_dump(_dump_data0)
            _device_profile0 = dict(s.get("device_settings") or {})
            _device_profile0.update({k: v for k, v in _dump_device0.items() if v})
        except Exception:  # noqa: BLE001
            (_dump_data0, _dump_state0, _dump_session0, _dump_app0,
             _dump_ua0, _dump_device0, _device_profile0) = (
                {}, {}, {}, {}, {}, {}, {})
        dump_ua = str(_dump_ua0.get("ua") or _dump_ua0.get("user_agent") or "").strip()
        state_ua = str(s.get("user_agent") or s.get("ua") or "").strip()
        state_locale_source = str(s.get("locale_source") or "").strip().lower()
        dump_version = str(_dump_app0.get("app_version")
                           or _dump_app0.get("ua_version")
                           or _dump_device0.get("app_version") or "").strip()
        if not dump_version:
            dump_version = _ios_app_version_from_user_agent(dump_ua)
        state_version = str(s.get("ua_version") or s.get("app_version")
                            or _device_profile0.get("app_version")
                            or _device_profile0.get("ua_version") or "").strip()
        ua = str(dump_ua or state_ua or "").strip()
        if self.strict_fingerprint and ua:
            parts = _ios_user_agent_parts(ua)
            expected = {
                "model": (_device_profile0.get("model")
                          or _dump_ua0.get("device_model")),
                "ios_version": (_device_profile0.get("ios_version")
                                or _device_profile0.get("android_release")
                                or _dump_ua0.get("ios_version")
                                or _dump_ua0.get("os_version")),
                "resolution": _device_profile0.get("resolution")
                              or _dump_ua0.get("resolution"),
                "scale": _device_profile0.get("scale") or _dump_ua0.get("scale"),
                "locale": (_device_profile0.get("locale")
                           or _dump_ua0.get("locale")),
                "build": (_device_profile0.get("build_number")
                          or _device_profile0.get("version_code")
                          or _dump_app0.get("build_number")
                          or _dump_app0.get("version_code")),
                "app_version": dump_version or state_version,
            }
            for key, wanted in expected.items():
                actual = str(parts.get(key) or "").strip()
                wanted = str(wanted or "").strip()
                if not actual or not wanted:
                    continue
                if key == "ios_version":
                    actual, wanted = actual.replace("_", "."), wanted.replace("_", ".")
                elif key == "locale":
                    actual, wanted = actual.replace("-", "_").lower(), \
                        wanted.replace("-", "_").lower()
                if actual != wanted:
                    ua = ""
                    break
        ua_version = _ios_app_version_from_user_agent(ua)
        # KODA app-version wins over any previously cached/default UA version.
        # A full KODA UA is also a source of version when the separate field
        # was omitted. Only when neither exists do we select the stable pair.
        # The default version can itself be cached in an older session file;
        # without an independent KODA app/UA source it is still only the
        # fallback profile, not evidence that a cached Bloks ID belongs to it.
        state_version_source = bool(
            state_version and (state_version != DEFAULT_IOS_APP_VERSION
                               or dump_version or bool(dump_ua)))
        has_app_version_source = bool(
            dump_version or state_version_source
            or (ua_version and (ua_version != DEFAULT_IOS_APP_VERSION
                                or bool(dump_ua))))
        use_default_pair = not has_app_version_source
        app_version = (dump_version or state_version or ua_version
                       or DEFAULT_IOS_APP_VERSION)
        if not ua.startswith("Instagram ") or "iPhone" not in ua:
            ua = ""
        current_ua_version = _ios_app_version_from_user_agent(ua)
        if ua and app_version and current_ua_version != app_version:
            if dump_ua and ua == dump_ua and current_ua_version:
                ua = re.sub(r"^(Instagram\s+)\S+(?=\s+\()",
                            lambda match: match.group(1) + app_version,
                            ua, count=1)
            else:
                # A cached UA can belong to the default/older app profile;
                # regenerate it from KODA's device fields instead of just
                # swapping its version while keeping stale hardware details.
                ua = ""
        if not ua or not _ios_app_version_from_user_agent(ua):
            if self.strict_fingerprint and use_default_pair:
                raise ValueError(
                    "неполный fingerprint iOS-сессии: отсутствует версия Instagram")
            if app_version:
                try:
                    from .engines.api_engine import ios_user_agent
                    ua_device = dict(_device_profile0)
                    ua_device.update({
                        "model": (s.get("model") or ua_device.get("model")
                                  or _dump_ua0.get("device_model") or ""),
                        "ios_version": (s.get("ios_version")
                                        or ua_device.get("ios_version")
                                        or _dump_ua0.get("ios_version")
                                        or _dump_ua0.get("os_version") or ""),
                        "app_version": app_version,
                        "build_number": (s.get("build_number")
                                         or ua_device.get("build_number")
                                         or _dump_app0.get("build_number")
                                         or _dump_app0.get("version_code")
                                         or (DEFAULT_IOS_VERSION_CODE
                                             if use_default_pair else "")),
                        "resolution": (ua_device.get("resolution")
                                       or _dump_ua0.get("resolution") or ""),
                        "scale": (ua_device.get("scale")
                                  or _dump_ua0.get("scale") or ""),
                        "locale": (s.get("locale") or ua_device.get("locale")
                                   or _dump_ua0.get("locale") or ""),
                    })
                    if self.strict_fingerprint and not all((
                            ua_device.get("model"), ua_device.get("ios_version"),
                            ua_device.get("app_version"),
                            ua_device.get("build_number") or ua_device.get("version_code"),
                            ua_device.get("locale"), ua_device.get("scale"),
                            ua_device.get("resolution"))):
                        raise ValueError(
                            "неполный fingerprint iOS-сессии: не заполнены "
                            "model/iOS/app/build/locale/scale/resolution")
                    ua = ios_user_agent(
                        ua_device, locale=str(ua_device.get("locale") or "en_US"),
                        strict=self.strict_fingerprint)
                except Exception:
                    if self.strict_fingerprint:
                        raise
                    # Last-resort fallback still uses the selected app
                    # version; never silently replace a KODA version.
                    ua = re.sub(r"^(Instagram\s+)\S+",
                                lambda match: match.group(1) + app_version,
                                DEFAULT_IOS_USER_AGENT, count=1)
            else:
                if self.strict_fingerprint:
                    raise ValueError(
                        "неполный fingerprint iOS-сессии: User-Agent отсутствует")
                ua = DEFAULT_IOS_USER_AGENT
        if use_default_pair:
            s["ua_version"] = DEFAULT_IOS_APP_VERSION
        country = _proxy_country(self.account)
        explicit_state_ua = bool(
            state_ua and state_locale_source not in ("proxy", "default"))
        ua_locale = (_ios_user_agent_parts(ua).get("locale")
                     if dump_ua or explicit_state_ua else "")
        profile_locale = str(
            _device_profile0.get("locale") or _dump_ua0.get("locale")
            or ua_locale or "").strip()
        cached_locale = str(s.get("locale") or "").strip()
        if (not profile_locale and cached_locale
                and s.get("locale_source") not in ("proxy", "default")):
            profile_locale = cached_locale
        if self.strict_fingerprint and not profile_locale:
            raise ValueError(
                "неполный fingerprint iOS-сессии: отсутствует locale")
        locale, locale_src = resolve_locale(
            country=country, dump=_dump_data0,
            explicit=profile_locale)
        _file_device_profile = s.get("device_settings")
        if not isinstance(_file_device_profile, dict):
            _file_device_profile = {}
        locale_origin = ""
        for _block_name in ("ua_profile", "session", "app", "device", "ua",
                            "profile", "_root"):
            _block = _dump_data0.get(_block_name)
            if not isinstance(_block, dict):
                continue
            for _key in ("locale", "language", "device_locale", "app_locale"):
                if norm_locale(_block.get(_key) or ""):
                    locale_origin = f"account_profile.{_block_name}.{_key}"
                    break
            if locale_origin:
                break
        if not locale_origin:
            if _dump_device0.get("locale"):
                locale_origin = "account_profile.device.locale"
            elif _file_device_profile.get("locale"):
                locale_origin = "session_file.device_settings.locale"
            elif _dump_ua0.get("locale"):
                locale_origin = "account_profile.ua_profile.locale"
            elif dump_ua and ua_locale:
                locale_origin = "account_profile.ua_profile.user_agent"
            elif explicit_state_ua and ua_locale:
                locale_origin = "session_file.user_agent"
            elif locale_src == "proxy" and country:
                locale_origin = "proxy_geo.country"
            elif (cached_locale
                  and s.get("locale_source") not in ("proxy", "default")):
                locale_origin = "session_file.locale"
            else:
                locale_origin = "default"
        # Локаль в User-Agent обязана совпадать с заголовками.
        ua = apply_to_user_agent(ua, locale)
        loc_headers = locale_headers(
            locale, country if locale_src == "proxy" else "")
        # Startup's resolved profile is authoritative over stale metadata and
        # session-file offsets. Without it, use only a validated imported
        # integer offset, then an IANA device zone, then the locale fallback.
        saved_timezone = next((value for value in (
            _dump_state0.get("timezone_offset"),
            _device_profile0.get("timezone_offset"))
            if value is not None and str(value).strip()), None)
        if (saved_timezone is None and s.get("timezone_offset") is not None
                and str(s.get("timezone_offset")).strip()
                and s.get("locale_source") not in ("proxy", "default")):
            saved_timezone = s.get("timezone_offset")
        profile_offset = self._profile_timezone_offset()
        profile_data = getattr(self, "_kraken_egress_locale_profile", {}) or {}
        profile_timezone = str(
            (profile_data.get("resolved_timezone")
             or profile_data.get("iana_tz") or "")).strip()
        if profile_offset is not None:
            loc_headers["X-IG-Timezone-Offset"] = str(profile_offset)
            if profile_timezone:
                _device_profile0["tz_name"] = profile_timezone
        else:
            saved_offset = self._validated_timezone_offset(saved_timezone)
            if (self.strict_fingerprint and saved_timezone is not None
                    and saved_offset is None
                    and not _device_profile0.get("tz_name")):
                raise ValueError(
                    "невалидный timezone_offset в iOS fingerprint")
            if (self.strict_fingerprint and saved_timezone is None
                    and not _device_profile0.get("tz_name")):
                raise ValueError(
                    "неполный fingerprint iOS-сессии: отсутствует timezone")
            if saved_timezone is not None and saved_offset is None:
                log.warning(
                    "iOS: невалидный timezone_offset в fingerprint; значение игнорируется")
            if saved_offset is not None:
                loc_headers["X-IG-Timezone-Offset"] = str(saved_offset)
            elif _device_profile0.get("tz_name"):
                loc_headers["X-IG-Timezone-Offset"] = str(
                    self._timezone_offset(_device_profile0.get("tz_name"),
                                          loc_headers.get("X-IG-Timezone-Offset")))
        self.state["locale"] = locale
        if _device_profile0.get("tz_name"):
            self.state["tz_name"] = _device_profile0["tz_name"]
        self.state["locale_source"] = locale_src
        self.state["timezone_offset"] = loc_headers["X-IG-Timezone-Offset"]
        self._locale_source = locale_src

        def _account_profile_field_origin(field: str) -> str:
            """Find an explicit field's source before session normalization."""
            blocks = (
                "session", "headers", "meta", "auth", "state",
                "session_state", "auth_state", "ua_profile", "ua",
                "profile", "device", "ios_device", "device_settings",
                "device_info", "phone", "app", "cookies", "_root",
                "misc", "extra")
            aliases = getattr(_ios, "SESSION_ALIASES", {})

            def has_value(value) -> bool:
                return (value is not None
                        and not isinstance(value, (dict, list, tuple, set))
                        and bool(str(value).strip()))

            for block_name in blocks:
                block = _dump_data0.get(block_name)
                if not isinstance(block, dict):
                    continue
                for raw_key, value in block.items():
                    raw_name = str(raw_key).strip().lower()
                    if (aliases.get(raw_name, raw_name) == field
                            and has_value(value)):
                        return f"account_profile.{block_name}.{field}"
            token_data = _ios.decode_token(str(_dump_data0.get("token") or ""))
            if isinstance(token_data, dict):
                for raw_key, value in token_data.items():
                    raw_name = str(raw_key).strip().lower()
                    if (aliases.get(raw_name, raw_name) == field
                            and has_value(value)):
                        return f"account_profile.session.token.{field}"
            return ""

        account_timezone_offset_origin = (
            _account_profile_field_origin("timezone_offset"))
        account_timezone_name_origin = _account_profile_field_origin("tz_name")
        account_country_origin = _account_profile_field_origin("country")
        account_locale_origin = _account_profile_field_origin("locale")
        if profile_offset is not None:
            timezone_origin = str(
                profile_data.get("timezone_source") or "startup_profile")
        elif account_timezone_offset_origin:
            timezone_origin = account_timezone_offset_origin
        elif account_timezone_name_origin:
            timezone_origin = account_timezone_name_origin
        elif account_country_origin and _dump_session0.get("timezone_offset"):
            timezone_origin = account_country_origin
        elif account_locale_origin and _dump_session0.get("timezone_offset"):
            timezone_origin = f"locale_country.{account_locale_origin}"
        elif _file_device_profile.get("timezone_offset"):
            timezone_origin = "session_file.device_settings.timezone_offset"
        elif (s.get("timezone_offset") is not None
              and str(s.get("timezone_offset")).strip()
              and locale_src not in ("proxy", "default")):
            timezone_origin = "session_file.timezone_offset"
        elif _file_device_profile.get("tz_name"):
            timezone_origin = "session_file.device_settings.tz_name"
        elif locale_src == "proxy" and country:
            timezone_origin = "proxy_geo.country"
        elif "_" in locale:
            timezone_origin = f"locale_country.{locale_origin}"
        else:
            timezone_origin = "neutral_UTC"
        profile_locale_source = str(
            profile_data.get("locale_source") or "").strip()
        locale_trace_source = profile_locale_source or locale_src
        locale_trace_detail = {
            "manual": "network_profile.manual",
            "geo": "proxy_geo.country",
            "fallback": "documented_locale_fallback",
        }.get(profile_locale_source, locale_origin)
        _trace_session_locale_timezone(
            locale=locale, locale_source=locale_trace_source,
            locale_source_detail=locale_trace_detail,
            proxy_country=country or "",
            accept_language=loc_headers.get("Accept-Language", ""),
            timezone_name=str(_device_profile0.get("tz_name") or ""),
            timezone_offset=loc_headers.get("X-IG-Timezone-Offset", "0"),
            timezone_source=timezone_origin,
            resolved_timezone=profile_timezone or str(
                _device_profile0.get("tz_name") or ""),
            resolved_timezone_offset=profile_offset,
            proxy_geo_timezone=str(
                profile_data.get("proxy_geo_timezone") or ""),
            timezone_mismatch=bool(
                profile_data.get("timezone_mismatch")))
        token = ""
        for candidate in (s.get("authorization"),
                         s.get("authorization_data"),
                         self.account.get("ios_token")):
            token = _normalize_valid_ig_authorization(candidate)
            if token:
                break
        app_id = str(_dump_app0.get("app_id")
                     or _device_profile0.get("app_id")
                     or s.get("app_id") or u.get("app_id") or self.APP_ID).strip()
        if (not app_id.isdigit()
                or app_id in ("567067343352427", "936619743392459")):
            app_id = self.APP_ID
        try:
            from . import ios_session as _ios_claim
            www_claim = _ios_claim.www_claim_from_sources(
                s, _dump_state0, self.account, token)
        except Exception:  # noqa: BLE001
            www_claim = ""
        updates = {
            "Accept": "*/*",
            "Accept-Language": loc_headers["Accept-Language"],
            "Accept-Encoding": DEFAULT_ACCEPT_ENCODING, "User-Agent": ua,
            "X-IG-App-ID": app_id,
            # `guid` в дампе — это и есть device_id в терминах Instagram;
            # без фолбэка заголовок уходил ПУСТЫМ, и POST получал 403.
            "X-IG-Device-ID": (u.get("device_id") or u.get("guid") or ""),
            "X-IG-Family-Device-ID": (u.get("family_device_id")
                                      or u.get("family_device") or ""),
            "X-IG-App-Locale": loc_headers["X-IG-App-Locale"],
            "X-IG-Device-Locale": loc_headers["X-IG-Device-Locale"],
            "X-IG-Mapped-Locale": loc_headers["X-IG-Mapped-Locale"],
            "X-IG-Timezone-Offset": loc_headers["X-IG-Timezone-Offset"],
            "X-IG-Capabilities": "3brTv10=",
            "X-IG-Connection-Type": "WIFI",
            "X-FB-HTTP-Engine": "Liger",
            "X-IG-Network-Type": "WiFi",
            # У заголовков состояния два источника: дамп сессии и свежий
            # ответ `ig-set-*` на current_user (см. _capture_state_headers).
            # Именно пустой `www_claim` в дампе ронял следующий POST.
            "X-IG-WWW-Claim": www_claim or "0",
            "X-MID": s.get("mid") or s.get("x-mid") or "",
            "X-Bloks-Is-Layout-RTL": "false", "X-Bloks-Is-Panorama-Enabled": "true",
            "X-FB-Client-IP": "True", "X-FB-Server-Cluster": "True",
            # В дампе ключ называется `pigeon_session`, а не
            # `pigeon_session_id`: без фолбэка в заголовок уходил новый
            # случайный id — сервер видел «другое устройство».
            "X-Pigeon-Session-Id": (u.get("pigeon_session")
                                    or u.get("pigeon_session_id") or ""),
            "X-Tigon-Is-Retry": "False", "X-Zero-Balance": "INIT",
            "X-Zero-State": "unknown",
            "Zero-HTTP-Network-Interface": "wifi", "Priority": "u=3",
            "Connection": "keep-alive",
        }
        # Пустых заголовков быть не должно: `x-ig-device-id=` или
        # `x-ig-www-claim=` с пустым значением Instagram читает как
        # «новое устройство / новый клиент» и отвечает login_required.
        # Лучше не отправить поле вовсе, чем отправить пустым.
        for _key in list(updates):
            if not str(updates[_key]).strip():
                del updates[_key]
        self.headers.update(updates)
        for key in ("ig-u-ds-user-id", "ig-u-ig-direct-region-hint",
                    "ig-u-shbid", "ig-u-shbts", "ig-u-rur"):
            if s.get(key):
                self.headers[key] = s[key]
        # `rur` — состояние из ответа current_user; заголовок называется
        # иначе, поэтому переносим отдельно.
        if s.get("rur") and not self.headers.get("ig-u-rur"):
            self.headers["ig-u-rur"] = s["rur"]

        # ── ЗАГОЛОВКИ СОСТОЯНИЯ ИЗ ДАМПА СЕССИИ ──────────────────────────
        # X-MID, ig-u-ds-user-id, ig-u-rur, X-IG-WWW-Claim и
        # X-Bloks-Version-Id — это то, что Instagram выдал вместе с сессией.
        # Без них POST выглядит как «новый клиент»: сервер отвечает
        # login_required. Берём из блоков дампа аккаунта (ios_meta_json /
        # ios_app_json), а не только из session.json — иначе после
        # переимпорта или сброса кэша первый же запрос уходит «пустым».
        try:
            from . import ios_session
            dump_state = ios_session.state_headers_from_dump(self.account)
        except Exception:  # noqa: BLE001
            dump_state = {}
        if dump_state:
            self.state.update({k: v for k, v in dump_state.items()
                               if v and not self.state.get(k)})
            # Same-ds_user_id session_file state is freshest; account dump
            # fills missing values, never overwrites that live state.
            mid = s.get("mid") or dump_state.get("mid")
            claim = www_claim
            ds_user_id = s.get("ds_user_id") or dump_state.get("ds_user_id")
            rur = s.get("rur") or dump_state.get("rur")
            if mid:
                self.headers["X-MID"] = mid
            if claim:
                self.headers["X-IG-WWW-Claim"] = claim
            if ds_user_id:
                self.headers["ig-u-ds-user-id"] = ds_user_id
                self.uuids.setdefault("ds_user_id", ds_user_id)
            if rur:
                self.headers["ig-u-rur"] = rur
            for src, dest, header in (
                    ("shbid", "ig-u-shbid", "shbid"),
                    ("shbts", "ig-u-shbts", "shbts"),
                    ("direct_region_hint", "ig-u-ig-direct-region-hint",
                     "direct_region_hint")):
                value = s.get(dest) or s.get(src) or dump_state.get(src)
                if value:
                    self.headers[dest] = value
            dump_app_id = str(dump_state.get("app_id") or "").strip()
            if dump_app_id and ios_session.is_ios_app_id(dump_app_id):
                self.headers["X-IG-App-ID"] = dump_app_id
            # Локаль KODA уже выбрана из полного дампа (GeoIP — только
            # fallback) и согласованно выставлена в loc_headers выше.
        # Accept-Language из файла сессии — только если он СОГЛАСОВАН с
        # вычисленной локалью. Расхождение (en_US в заголовках и id-ID в
        # этом поле) хуже, чем отсутствие поля: Instagram читает язык из
        # заголовка как настройку устройства.
        # Accept-Language: KODA account dump, затем свежий session_file
        # того же ds_user_id, затем вычисленный по выбранной локали. У чужого session_file
        # accept_language выше уже сброшен. Жёсткого `id-ID, en-US` больше
        # нет: он не совпадал с en_US в UA и читался антифродом как чужой.
        # Сохраняем именно значение, реально записанное в дампе. Не
        # синтезируем Accept-Language из одного только токена: helper
        # возвращает свой iPhone-default (q=1), который подменяет
        # geo_locale-формат даже для обычных аккаунтов без KODA locale.
        dump_lang = str(_dump_state0.get("accept_language") or "").strip()
        if not dump_lang:
            try:
                from . import ios_session as _ios_lang
                _dump_lang = _ios_lang.dump_from_account(self.account)
                for _block_name in ("ua_profile", "session", "app",
                                    "_root"):
                    _block = _dump_lang.get(_block_name)
                    if not isinstance(_block, dict):
                        continue
                    candidate = str(_block.get("accept_language") or "").strip()
                    if candidate:
                        dump_lang = candidate
                        break
                if not dump_lang:
                    dump_lang = str(_dump_lang.get("accept_language")
                                    or "").strip()
            except Exception:  # noqa: BLE001
                dump_lang = ""
        saved_lang = str(s.get("accept_language") or "").strip()
        chosen_lang = ""
        for candidate in (dump_lang, saved_lang):
            if candidate and _language_matches(candidate, locale):
                chosen_lang = candidate
                break
        self.headers["Accept-Language"] = (chosen_lang
                                           or loc_headers["Accept-Language"])

        # Authorization уже стоял (например, его обновил ответ
        # current_user) — не перезаписываем: более свежее значение важнее
        # пересчитанного из state.
        if token and not self.headers.get("Authorization"):
            self.headers["Authorization"] = token

        # Возвращаем то, что было выставлено до пересборки (например,
        # свежий `ig-set-*` от сервера), но не оставляем старый device
        # header, если вызывающий код уже обновил UUID этого же устройства.
        device_values = {
            "X-IG-Device-ID": u.get("device_id") or u.get("guid") or "",
            "X-IG-Family-Device-ID": (u.get("family_device_id")
                                      or u.get("family_device") or ""),
            "X-Pigeon-Session-Id": (u.get("pigeon_session")
                                    or u.get("pigeon_session_id") or ""),
        }
        for name, value in kept.items():
            if not value:
                continue
            if str(name).strip().lower() == "x-ig-www-claim":
                try:
                    from . import ios_session as _ios_keep_claim
                    value = _ios_keep_claim.www_claim_from_sources(
                        {name: value})
                except Exception:  # noqa: BLE001
                    value = ""
                # A saved wire fallback must not clobber a real claim resolved
                # from the account/token above. If none exists, the rebuilt
                # header already contains the appropriate "0" fallback.
                if not value:
                    continue
            source = device_values.get(name)
            if source and str(source) != str(value):
                continue
            self.headers[name] = value

        # Keep app version and Bloks state coherent. A Bloks ID is trusted only
        # when the account dump provides it; the fallback app profile has no
        # verified iOS ID and must not inherit an orphaned token-only value.
        dump_bloks = str(_dump_state0.get("bloks_version") or "").strip()
        cached_bloks = str(s.get("bloks_version")
                           or s.get("x-bloks-version-id") or "").strip()
        if use_default_pair:
            bloks_version = DEFAULT_IOS_BLOKS_VERSION_ID
            self.state.pop("bloks_version", None)
            self.state.pop("x-bloks-version-id", None)
        elif dump_bloks:
            bloks_version = dump_bloks
        else:
            bloks_version = cached_bloks
            if (bloks_version == DEFAULT_IOS_BLOKS_VERSION_ID
                    and app_version != DEFAULT_IOS_APP_VERSION):
                bloks_version = ""
            if not bloks_version and app_version == DEFAULT_IOS_APP_VERSION:
                bloks_version = DEFAULT_IOS_BLOKS_VERSION_ID
        if bloks_version:
            self.headers["X-Bloks-Version-Id"] = bloks_version
            self.state["bloks_version"] = bloks_version
        else:
            self.headers.pop("X-Bloks-Version-Id", None)
            if cached_bloks == DEFAULT_IOS_BLOKS_VERSION_ID:
                self.state.pop("bloks_version", None)
                self.state.pop("x-bloks-version-id", None)

        # Do not retain caller/session copies of Android or legacy headers.
        for key in tuple(self.headers):
            if str(key).strip().lower() in _FORBIDDEN_HEADER_NAMES:
                self.headers.pop(key, None)
        private_headers = getattr(getattr(self, "private", None), "headers", None)
        if private_headers is not None:
            for key in tuple(private_headers):
                if str(key).strip().lower() in _FORBIDDEN_HEADER_NAMES:
                    private_headers.pop(key, None)

    # ── совместимость с legacy-клиентом ──────────────────────────────
    # Код движка и тесты обращаются к клиенту как к instagrapi:
    #   cl.user_agent, cl.device_settings, cl.set_user_agent(...)
    # У нативного клиента вместо атрибутов — заголовки и uuids. Отдаём их
    # через свойства, чтобы вызывающий код не ветвился по типу клиента.

    @property
    def user_agent(self) -> str:
        return str(self.headers.get("User-Agent", "") or "")

    @user_agent.setter
    def user_agent(self, value: str) -> None:
        self.headers["User-Agent"] = str(value or "")
        # private.headers — отдельный объект, созданный при __init__ из
        # self.headers. Без этого запрос ушёл бы со старым UA, а в логе
        # и тестах был бы новый: ровно та рассинхронизация, из-за которой
        # в дампе загрузки был Android-UA при выбранном iPhone.
        try:
            self.private.headers["User-Agent"] = str(value or "")
        except Exception:  # noqa: BLE001
            pass

    def set_user_agent(self, value: str) -> None:
        self.user_agent = value

    @property
    def device_settings(self) -> dict:
        return self.uuids

    @device_settings.setter
    def device_settings(self, value: dict) -> None:
        self.uuids = dict(value or {})
        self.state["uuids"] = dict(self.uuids)

    def set_device(self, value: dict) -> None:
        self.device_settings = value

    def _save_state(self):
        # Empty/stub Authorization is never written. Keep a valid prior token
        # when a response or caller supplies no replacement.
        auth = _normalize_valid_ig_authorization(
            self.headers.get("Authorization", ""))
        old = self._load_state()
        old_auth = _normalize_valid_ig_authorization(
            old.get("authorization") or old.get("authorization_data"))
        if not auth and old_auth:
            auth = old_auth
            self.headers["Authorization"] = auth
            try:
                self.private.headers["Authorization"] = auth
            except Exception:  # noqa: BLE001
                pass
        # НЕ затираем живой файл сессии пустым состоянием. Такое бывает,
        # когда клиент поднялся «вслепую» (без токена/uuids) и дошёл до
        # сохранения после login_required: файл оставался пустым, и
        # следующий запуск получал аккаунт вообще без сессии.
        if not (auth or self.uuids) and old and old.get("uuids"):
            log.warning("сессия не сохранена: состояние пустое, "
                        "файл %s оставлен без изменений",
                        self.session_file)
            return
        self.state["authorization"] = auth
        self.state["user_agent"] = self.headers.get("User-Agent", "")
        self.state["uuids"] = dict(self.uuids)
        try:
            from . import ios_session as _ios_session
            self.state["cookies"] = _ios_session.native_cookies(
                {"cookies": self.private.cookies.get_dict()})
        except Exception:  # noqa: BLE001
            pass
        # Persist only a validated, nonzero claim. A wire-start ``0`` or an
        # invalid/empty header must never overwrite the last issued claim.
        try:
            from . import ios_session as _ios_session
            saved_claim = _ios_session.www_claim_from_sources(
                self.headers, self.state, self.account,
                getattr(self.private, "headers", None))
            if saved_claim:
                self.state["www_claim"] = saved_claim
                self.state.pop("x-ig-www-claim", None)
                self.headers["X-IG-WWW-Claim"] = saved_claim
                self.private.headers["X-IG-WWW-Claim"] = saved_claim
            else:
                self.state.pop("www_claim", None)
            for raw_key in tuple(self.state):
                normalized_key = str(raw_key).strip().lower().replace("_", "-")
                if (raw_key != "www_claim"
                        and normalized_key in {
                            "ig-www-claim", "x-ig-www-claim",
                            "ig-set-www-claim", "x-ig-set-www-claim",
                            "response-ig-set-www-claim",
                            "response-x-ig-set-www-claim"}):
                    self.state.pop(raw_key, None)
        except Exception:  # noqa: BLE001
            pass
        # Other response-state headers also survive a client restart. WWW-Claim
        # is saved separately under the canonical ``www_claim`` key above.
        for key in ("X-MID", "ig-u-ds-user-id", "ig-u-rur",
                    "X-Bloks-Version-Id", "X-IG-App-ID"):
            low = key.lower()
            if self.headers.get(key):
                self.state[low] = self.headers[key]
        tmp = self.session_file.with_suffix(self.session_file.suffix + ".tmp")
        tmp.write_text(json.dumps(self.state, ensure_ascii=False,
                                  separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, self.session_file)

    # Заголовки ответа Instagram → поля аккаунта в базе.
    _STATE_TO_META = (
        ("X-IG-WWW-Claim", "www_claim"),
        ("X-MID", "mid"),
        ("ig-u-ds-user-id", "ds_user_id"),
        ("ig-u-rur", "rur"),
        ("ig-u-shbid", "shbid"),
        ("ig-u-shbts", "shbts"),
        ("ig-u-ig-direct-region-hint", "direct_region_hint"),
    )

    def _on_state_update(self, patch: dict) -> None:
        """
        Сохраняет свежие `ig-set-*` в SQLite (accounts.ios_token,
        accounts.ios_meta_json).

        Зачем: без этого новый `Authorization`/`X-IG-WWW-Claim` жили только
        в `session.json` внутри папки сессии и терялись при её очистке
        («Сбросить кэш сессии») или при переимпорте.
        """
        if not patch:
            return
        state = getattr(self, "state", None)
        state = state if isinstance(state, dict) else {}
        headers = getattr(self, "headers", None)
        account = getattr(self, "account", None)
        account = account if isinstance(account, dict) else {}
        should_save = False
        response_state_aliases = {
            "x-mid": ("X-MID", "mid"),
            "ig-u-ds-user-id": ("ig-u-ds-user-id", "ds_user_id"),
            "ig-u-rur": ("ig-u-rur", "rur"),
            "ig-u-shbid": ("ig-u-shbid", "shbid"),
            "ig-u-shbts": ("ig-u-shbts", "shbts"),
            "ig-u-ig-direct-region-hint": (
                "ig-u-ig-direct-region-hint", "direct_region_hint"),
        }
        for raw_key, raw_value in patch.items():
            key = str(raw_key or "").strip().lower()
            if key == "authorization":
                value = _normalize_valid_ig_authorization(raw_value)
                if not value:
                    continue
                state["authorization"] = value
                account["ios_token"] = value
                if headers is not None:
                    headers["Authorization"] = value
                try:
                    self.private.headers["Authorization"] = value
                except Exception:  # noqa: BLE001
                    pass
                should_save = True
                continue
            alias = response_state_aliases.get(key)
            if not alias:
                continue
            header_name, state_name = alias
            value = str(raw_value or "").strip()
            if key == "ig-u-rur":
                value = _normalize_ig_rur(value)
            if not value:
                continue
            state[header_name.lower()] = value
            state[state_name] = value
            account[state_name] = value
            if headers is not None:
                headers[header_name] = value
            try:
                self.private.headers[header_name] = value
            except Exception:  # noqa: BLE001
                pass
            if key == "ig-u-ds-user-id":
                self.user_id = value
                self.uuids["ds_user_id"] = value
                state["uuids"] = dict(self.uuids)
            should_save = True

        native_cookie_patch = patch.get("native_cookies")
        if isinstance(native_cookie_patch, dict):
            try:
                from . import ios_session as _ios_session
                native_cookie_patch = _ios_session.native_cookies(
                    {"cookies": native_cookie_patch})
            except Exception:  # noqa: BLE001
                native_cookie_patch = {}
            state["cookies"] = dict(native_cookie_patch)
            should_save = True

        raw_claim = next((value for key, value in patch.items()
                          if str(key).strip().lower() in {
                              "www_claim", "x-ig-www-claim", "ig-www-claim",
                              "x-ig-set-www-claim", "ig-set-www-claim"}), None)
        claim_update = ""
        if raw_claim is not None:
            try:
                from . import ios_session as _ios_session
                candidate = _ios_session.normalize_www_claim(raw_claim)
                if (_ios_session.classify_www_claim(candidate)
                        in {"hmac", "other"}):
                    claim_update = candidate
            except Exception:  # noqa: BLE001
                claim_update = ""
        if claim_update:
            state["www_claim"] = claim_update
            state.pop("x-ig-www-claim", None)
            if headers is not None:
                try:
                    headers["X-IG-WWW-Claim"] = claim_update
                except Exception:  # noqa: BLE001
                    pass
            private_headers = getattr(
                getattr(self, "private", None), "headers", None)
            if private_headers is not None:
                try:
                    private_headers["X-IG-WWW-Claim"] = claim_update
                except Exception:  # noqa: BLE001
                    pass
            account["www_claim"] = claim_update
            should_save = True
        aid = int(account.get("id") or 0)
        if not aid:
            if should_save and getattr(self, "session_file", None):
                try:
                    self._save_state()
                except Exception:  # noqa: BLE001
                    pass
            return
        try:
            from .store import Store
            store = getattr(Store, "_ACTIVE", None)
        except Exception:  # noqa: BLE001
            store = None
        if store is None:
            if should_save and getattr(self, "session_file", None):
                try:
                    self._save_state()
                except Exception:  # noqa: BLE001
                    pass
            return
        fields: dict = {}
        auth = str(patch.get("Authorization") or "").strip()
        valid_auth = ""
        if auth:
            try:
                from . import ios_session as _ios_session
                if _ios_session.is_valid_ig_authorization(auth):
                    valid_auth = auth
            except Exception:  # noqa: BLE001
                valid_auth = ""
        if valid_auth:
            fields["ios_token"] = valid_auth

        # Device/session identifiers belong to the account record as well as
        # its private session.json. Persist them with every response-state
        # callback so a cache reset cannot make the account look like a new
        # handset or borrow another account's values.
        try:
            from . import device as _device
            from . import ios_session as _ios_session
            normalized = _ios_session.normalize_uuids(
                getattr(self, "uuids", {}) or {})
            keep = set(_ios_session.UUID_KEYS) | {"ds_user_id"}
            uuid_state = {key: str(value) for key, value in normalized.items()
                          if key in keep and value}
            if uuid_state:
                fields["uuids"] = _device.dump(uuid_state)
        except Exception as exc:  # noqa: BLE001
            log.debug("UUID аккаунта %s не подготовлены для сохранения: %s",
                      aid, exc)

        meta = {"authorization": valid_auth} if valid_auth else {}
        if "igt2_needs_refresh" in patch:
            meta["igt2_needs_refresh"] = bool(
                patch.get("igt2_needs_refresh"))
        for header, key in self._STATE_TO_META:
            raw_value = patch.get(header)
            if key == "www_claim":
                try:
                    from . import ios_session as _ios_session
                    claim = _ios_session.normalize_www_claim(raw_value)
                    if (_ios_session.classify_www_claim(claim)
                            in {"hmac", "other"}):
                        meta[key] = claim
                except Exception:  # noqa: BLE001
                    pass
                continue
            value = str(raw_value or "").strip()
            if value:
                meta[key] = value
        # Serialise read/merge/write against the Store lock and start from the
        # latest row, not this client's possibly stale account snapshot. Two
        # response callbacks for the same account can then update different
        # routing headers without losing each other's metadata.
        lock = getattr(store, "_lock", None)
        manager = (lock if callable(getattr(lock, "__enter__", None))
                   and callable(getattr(lock, "__exit__", None))
                   else nullcontext())
        try:
            with manager:
                getter = getattr(store, "account", None)
                current = (getter(aid) if callable(getter) else None) or self.account
                current = current if isinstance(current, dict) else {}
                if meta or isinstance(native_cookie_patch, dict):
                    try:
                        raw = (current.get("ios_meta_json")
                               or self.account.get("ios_meta_json") or "")
                        old = json.loads(raw) if raw else {}
                        if not isinstance(old, dict):
                            old = {}
                    except Exception:  # noqa: BLE001
                        old = {}
                    old.update(meta)
                    try:
                        from . import ios_session as _ios_session
                        saved_claim = _ios_session.www_claim_from_sources(old)
                        if saved_claim:
                            old["www_claim"] = saved_claim
                            old.pop("x-ig-www-claim", None)
                        else:
                            old.pop("www_claim", None)
                            old.pop("x-ig-www-claim", None)
                        cookie_source = (
                            native_cookie_patch
                            if isinstance(native_cookie_patch, dict)
                            else old.get("_dump_cookies"))
                        if (isinstance(native_cookie_patch, dict)
                                or "_dump_cookies" in old):
                            old["_dump_cookies"] = _ios_session.native_cookies(
                                {"cookies": cookie_source or {}})
                    except Exception:  # noqa: BLE001
                        old["_dump_cookies"] = {}
                    fields["ios_meta_json"] = json.dumps(
                        old, ensure_ascii=False)
                if not fields:
                    return
                store.update_account(aid, **fields)
                self.account.update(fields)
        except Exception as exc:  # noqa: BLE001
            log.debug("состояние аккаунта %s не сохранено: %s", aid, exc)
        if should_save and getattr(self, "session_file", None):
            try:
                self._save_state()
            except Exception as exc:  # noqa: BLE001
                log.debug("native response state file was not saved: %s",
                          type(exc).__name__)

    _NATIVE_COOKIE_ALLOWLIST = frozenset({
        "mid", "csrftoken", "rur", "ds_user_id"})

    @staticmethod
    def _cookie_values_from_source(source) -> dict[str, str]:
        """Parse one account cookie representation without logging its values."""
        if source is None or source == "":
            return {}
        try:
            from .cookies import parse as parse_cookies
            if isinstance(source, str):
                parsed = parse_cookies(source)
            else:
                parsed = parse_cookies(json.dumps(source, ensure_ascii=False))
        except Exception:  # noqa: BLE001
            if isinstance(source, dict):
                parsed = source
            elif isinstance(source, list):
                parsed = {
                    str(item.get("name") or item.get("Name") or ""):
                    item.get("value", item.get("Value"))
                    for item in source if isinstance(item, dict)}
            else:
                try:
                    decoded = json.loads(str(source))
                except Exception:  # noqa: BLE001
                    return {}
                return NativeIosClient._cookie_values_from_source(decoded)
        if not isinstance(parsed, dict):
            return {}
        out: dict[str, str] = {}
        for raw_name, raw_value in parsed.items():
            name = str(raw_name or "").strip()
            value = str(raw_value or "").strip()
            if (not name or not value or any(char in name for char in "=; \t\r\n")
                    or any(char in value for char in ";\r\n")):
                continue
            out[name.lower()] = value
        return out

    def _account_cookie_values(self) -> dict[str, str]:
        """Collect the complete same-account cookie set for cookie-only rupload."""
        account = getattr(self, "account", {}) or {}
        values: dict[str, str] = {}

        # The live iOS jar is a low-priority source; the account's full cookie
        # fields below win so the fallback is not reduced to the IGT allowlist.
        try:
            jar = getattr(getattr(self, "private", None), "cookies", None)
            getter = getattr(jar, "get_dict", None)
            if callable(getter):
                values.update(self._cookie_values_from_source(getter()))
        except Exception:  # noqa: BLE001
            pass

        for key in ("cookies_json", "cookies"):
            values.update(self._cookie_values_from_source(account.get(key)))

        meta = account.get("ios_meta_json") or ""
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except Exception:  # noqa: BLE001
                meta = {}
        if isinstance(meta, dict):
            for key in ("_dump_cookies", "cookies"):
                values.update(self._cookie_values_from_source(meta.get(key)))
            session = meta.get("session")
            if isinstance(session, dict):
                values.update(self._cookie_values_from_source(
                    session.get("cookies")))

        try:
            from . import ios_session as _ios_session
            dump = _ios_session.dump_from_account(account)
            values.update(self._cookie_values_from_source(dump.get("cookies")))
            session = dump.get("session")
            if isinstance(session, dict):
                values.update(self._cookie_values_from_source(
                    session.get("cookies")))
            token = ""
            for token_source in (
                    getattr(self, "headers", {}).get("Authorization"),
                    getattr(self, "state", {}).get("authorization"),
                    account.get("ios_token")):
                token_text = _normalize_valid_ig_authorization(token_source)
                if token_text:
                    token = _ios_session.extract_token(token_text)
                    if _ios_session.is_valid_ig_authorization(token):
                        break
                    token = ""
            payload = _ios_session.decode_token(token) if token else {}
            # IGT payload cookie fields supplement a partial persisted jar,
            # but never overwrite an explicitly stored account cookie.
            token_cookie_names = {
                "sessionid", "ds_user_id", "csrftoken", "mid", "ig_did",
                "rur", "datr", "shbid", "shbts", "ig_nrcb", "wd",
                "ps_l", "ps_n",
            }
            for name, value in (payload or {}).items():
                if str(name).lower() not in token_cookie_names or not value:
                    continue
                values.setdefault(str(name).lower(), str(value).strip())
        except Exception as exc:  # noqa: BLE001
            log.debug("native cookie fallback sources skipped: %s", exc)

        # Cookie-only rupload must retain the account-routing identifiers even
        # when an imported cookie dump contains only sessionid. These are
        # sourced from the same live/native profile and never logged as values.
        routing_sources = (
            getattr(self, "state", {}) or {},
            getattr(self, "headers", {}) or {},
            getattr(getattr(self, "private", None), "headers", {}) or {},
            account,
            getattr(self, "uuids", {}) or {},
        )

        def routing_value(aliases):
            wanted = {str(alias).strip().lower() for alias in aliases}
            for source in routing_sources:
                if not hasattr(source, "items"):
                    continue
                for key, value in source.items():
                    if str(key).strip().lower() not in wanted:
                        continue
                    text = str(value or "").strip()
                    if text:
                        return text
            return ""

        routing_fields = {
            "ds_user_id": ("ds_user_id", "ig-u-ds-user-id", "user_id"),
            "mid": ("mid", "x_mid", "x-mid"),
            "rur": ("rur", "ig-u-rur"),
        }
        routing_fields["ds_user_id"] = (
            *routing_fields["ds_user_id"], "user_pk")
        for cookie_name, aliases in routing_fields.items():
            candidate = routing_value(aliases)
            if cookie_name == "ds_user_id" and not candidate:
                candidate = str(getattr(self, "user_id", "") or "").strip()
            safe = self._cookie_values_from_source(
                {cookie_name: candidate}) if candidate else {}
            # Fresh response-issued routing state outranks a stale cookie
            # dump/token copy, while sessionid keeps its source precedence.
            if safe.get(cookie_name):
                values[cookie_name] = safe[cookie_name]
        return values

    @staticmethod
    def _snapshot_cookie_jar(jar):
        """Take a reversible snapshot of requests/curl/Fake cookie containers."""
        if jar is None:
            return ("values", {})
        source = getattr(jar, "jar", None)
        source = source if source is not None else jar
        try:
            cookies = [copy.copy(item) for item in list(source)
                       if hasattr(item, "name")]
        except Exception:  # noqa: BLE001
            cookies = []
        if cookies:
            return ("objects", cookies)
        try:
            values = jar.get_dict()
        except Exception:  # noqa: BLE001
            values = jar if isinstance(jar, dict) else {}
        return ("values", dict(values) if isinstance(values, dict) else {})

    @staticmethod
    def _clear_cookie_jar(jar) -> None:
        """Empty a cookie container for one wire request, best effort."""
        if jar is None:
            return
        source = getattr(jar, "jar", None)
        source = source if source is not None else jar
        clear = getattr(source, "clear", None)
        if callable(clear):
            try:
                clear()
                return
            except Exception:  # noqa: BLE001
                pass
        try:
            from . import ios_session as _ios_session
            _ios_session.prune_cookie_jar(jar, frozenset())
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _restore_cookie_jar_snapshot(jar, snapshot) -> None:
        """Restore a snapshot after a one-request cookie suppression window."""
        if jar is None or not snapshot:
            return
        kind, content = snapshot
        source = getattr(jar, "jar", None)
        source = source if source is not None else jar
        if kind == "objects":
            setter = getattr(source, "set_cookie", None)
            if callable(setter):
                for cookie in content:
                    try:
                        setter(copy.copy(cookie))
                    except Exception:  # noqa: BLE001
                        pass
                return
        if not isinstance(content, dict):
            return
        updater = getattr(jar, "update", None)
        if callable(updater):
            try:
                updater(content)
                return
            except Exception:  # noqa: BLE001
                pass
        setter = getattr(jar, "set", None)
        for name, value in content.items():
            try:
                if callable(setter):
                    setter(name, value, domain=".instagram.com", path="/")
                elif isinstance(jar, dict):
                    jar[name] = value
            except TypeError:
                try:
                    setter(name, value)
                except Exception:  # noqa: BLE001
                    pass
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _snapshot_mapping_fields(mapping, names):
        """Copy only named state fields, never whole credential-bearing records."""
        wanted = {str(name).strip().lower() for name in names}
        snapshot = {name: (False, "", None) for name in wanted}
        if not hasattr(mapping, "items"):
            return snapshot
        for key, value in mapping.items():
            low = str(key).strip().lower()
            if low not in wanted:
                continue
            try:
                copied = copy.deepcopy(value)
            except Exception:  # noqa: BLE001
                copied = value
            snapshot[low] = (True, key, copied)
        return snapshot

    @staticmethod
    def _restore_mapping_fields(mapping, snapshot):
        if not hasattr(mapping, "items") or not isinstance(snapshot, dict):
            return
        wanted = set(snapshot)
        for key in tuple(mapping):
            if str(key).strip().lower() in wanted:
                try:
                    mapping.pop(key, None)
                except Exception:  # noqa: BLE001
                    pass
        for present, key, value in snapshot.values():
            if not present:
                continue
            try:
                mapping[key] = copy.deepcopy(value)
            except Exception:  # noqa: BLE001
                try:
                    mapping[key] = value
                except Exception:  # noqa: BLE001
                    pass

    def _snapshot_avatar_bind_state(self):
        """Capture only auth, claim and cookie state for a change-picture POST."""
        header_names = ("authorization", "cookie", "x-ig-www-claim",
                        "ig-u-rur", "ig-u-ds-user-id", "x-mid")
        state_names = ("authorization", "authorization_data", "www_claim",
                       "x-ig-www-claim", "ig-u-rur", "rur",
                       "ig-u-ds-user-id", "ds_user_id", "mid", "sessionid",
                       "cookies", "native_cookies")
        account_names = ("ios_token", "authorization", "authorization_data",
                         "cookies", "ios_meta_json", "mid", "rur",
                         "ig-u-rur", "ig-u-ds-user-id", "ds_user_id",
                         "sessionid", "www_claim", "x-ig-www-claim")
        private = getattr(self, "private", None)
        jar = getattr(private, "cookies", None)
        profile_cookie_values = getattr(
            self, "_kraken_profile_cookie_values", None)
        try:
            profile_cookie_values = copy.deepcopy(profile_cookie_values)
        except Exception:  # noqa: BLE001
            pass
        return {
            "headers": self._snapshot_mapping_fields(
                getattr(self, "headers", None), header_names),
            "state": self._snapshot_mapping_fields(
                getattr(self, "state", None), state_names),
            "account": self._snapshot_mapping_fields(
                getattr(self, "account", None), account_names),
            "private_headers": self._snapshot_mapping_fields(
                getattr(private, "headers", None), header_names),
            "cookie_jar": self._snapshot_cookie_jar(jar),
            "profile_cookie_values": profile_cookie_values,
        }

    def _restore_avatar_bind_state(self, snapshot) -> None:
        """Undo auth/cookie/claim side effects after a rejected HTTP 400 bind."""
        if not isinstance(snapshot, dict):
            return

        def saved_value(section, field):
            entry = (snapshot.get(section) or {}).get(str(field).lower())
            return entry[2] if isinstance(entry, tuple) and entry[0] else None

        prior_authorization = next((str(value).strip() for value in (
            saved_value("state", "authorization"),
            saved_value("state", "authorization_data"),
            saved_value("headers", "authorization"),
            saved_value("account", "ios_token"),
            saved_value("private_headers", "authorization"),
        ) if str(value or "").strip()), "")
        private = getattr(self, "private", None)
        current_authorizations = (
            (getattr(self, "state", {}) or {}).get("authorization"),
            (getattr(self, "state", {}) or {}).get("authorization_data"),
            (getattr(self, "headers", {}) or {}).get("Authorization"),
            (getattr(self, "account", {}) or {}).get("ios_token"),
            (getattr(self, "account", {}) or {}).get("authorization"),
            (getattr(self, "account", {}) or {}).get("authorization_data"),
            (getattr(private, "headers", {}) or {}).get("Authorization"),
        )
        authorization_changed = bool(
            prior_authorization and any(
                str(value or "").strip()
                and str(value).strip() != prior_authorization
                for value in current_authorizations))

        self._restore_mapping_fields(
            getattr(self, "headers", None), snapshot.get("headers"))
        self._restore_mapping_fields(
            getattr(self, "state", None), snapshot.get("state"))
        self._restore_mapping_fields(
            getattr(self, "account", None), snapshot.get("account"))
        private = getattr(self, "private", None)
        self._restore_mapping_fields(
            getattr(private, "headers", None), snapshot.get("private_headers"))
        jar = getattr(private, "cookies", None)
        self._clear_cookie_jar(jar)
        self._restore_cookie_jar_snapshot(jar, snapshot.get("cookie_jar"))
        if "profile_cookie_values" in snapshot:
            try:
                self._kraken_profile_cookie_values = copy.deepcopy(
                    snapshot["profile_cookie_values"])
            except Exception:  # noqa: BLE001
                self._kraken_profile_cookie_values = snapshot[
                    "profile_cookie_values"]
        try:
            from . import ios_session as _ios_session
            claim = _ios_session.www_claim_from_sources(
                getattr(self, "state", {}) or {},
                getattr(self, "account", {}) or {},
                getattr(self, "headers", None),
                getattr(private, "headers", None))
            state = getattr(self, "state", None)
            if isinstance(state, dict):
                if claim:
                    state["www_claim"] = claim
                else:
                    state.pop("www_claim", None)
                state.pop("x-ig-www-claim", None)
            account = getattr(self, "account", None)
            if isinstance(account, dict):
                if claim:
                    account["www_claim"] = claim
                else:
                    account.pop("www_claim", None)
                    account.pop("x-ig-www-claim", None)
        except Exception:  # noqa: BLE001
            pass
        if authorization_changed:
            callback = getattr(self, "_on_state_update", None)
            if callable(callback):
                try:
                    callback({"Authorization": prior_authorization})
                except Exception as exc:  # noqa: BLE001
                    log.debug("avatar HTTP 400 auth rollback was not persisted: %s",
                              type(exc).__name__)

    def _has_active_igt2_authorization(self, authorization=None) -> bool:
        """Whether this request authenticates with a valid IGT:2 bearer."""
        if authorization is not None:
            candidates = (authorization,)
        else:
            headers = getattr(self, "headers", {}) or {}
            state = getattr(self, "state", {}) or {}
            account = getattr(self, "account", {}) or {}
            candidates = (headers.get("Authorization"),
                          state.get("authorization"),
                          account.get("ios_token"))
        for candidate in candidates:
            auth = _normalize_valid_ig_authorization(candidate)
            if not auth:
                continue
            payload = auth.split(None, 1)[1] if " " in auth else ""
            if (payload.upper().startswith("IGT:2:")
                    and len(payload) > len("IGT:2:")):
                return True
        return False

    def _has_sessionid_in_token_or_sources(self, authorization=None) -> bool:
        """Whether native Authorization or its persisted sources contain a SID."""
        try:
            from . import ios_session as _ios_session
            auth = _normalize_valid_ig_authorization(authorization)
            if not auth:
                for candidate in (
                        getattr(self, "headers", {}).get("Authorization"),
                        getattr(self, "state", {}).get("authorization"),
                        getattr(self, "account", {}).get("ios_token")):
                    auth = _normalize_valid_ig_authorization(candidate)
                    if auth:
                        break
            token = (_ios_session.extract_token(auth)
                     if _ios_session.is_valid_ig_authorization(auth) else "")
            payload = _ios_session.decode_token(token) if token else {}
            if str((payload or {}).get("sessionid") or "").strip():
                return True
            return bool(_ios_session.sessionid_from_sources(
                auth, getattr(self, "state", {}) or {},
                getattr(self, "account", {}) or {}))
        except Exception:  # noqa: BLE001
            return False

    def _native_cookie_allowlist(self, authorization=None, *, url=""):
        """Return native technical cookies, never sessionid or foreign DS IDs."""
        allowed = set(self._NATIVE_COOKIE_ALLOWLIST)
        try:
            auth = _normalize_valid_ig_authorization(authorization)
            if auth and self._has_active_igt2_authorization(auth):
                from . import ios_session as _ios_session
                token = _ios_session.extract_token(auth)
                payload = (_ios_session.decode_token(token) if token else {})
                expected_user_id = str(
                    (payload or {}).get("ds_user_id")
                    or (payload or {}).get("user_id") or "").strip()
                if not expected_user_id:
                    live_check = getattr(
                        self, "_current_user_live_within_ttl", None)
                    if callable(live_check) and live_check():
                        expected_user_id = str(getattr(
                            self, "_kraken_current_user_id", "") or "").strip()
                if not expected_user_id:
                    headers = getattr(self, "headers", {}) or {}
                    state = getattr(self, "state", {}) or {}
                    account = getattr(self, "account", {}) or {}
                    expected_user_id = str(
                        headers.get("ig-u-ds-user-id")
                        or getattr(self, "user_id", "")
                        or state.get("ds_user_id")
                        or account.get("ds_user_id")
                        or account.get("user_id") or "").strip()

                jar = getattr(getattr(self, "private", None), "cookies", None)
                cookie_user_ids = set()
                source = getattr(jar, "jar", None) or jar
                try:
                    entries = list(source)
                except Exception:  # noqa: BLE001
                    entries = []
                for item in entries:
                    if (str(getattr(item, "name", "") or "").strip().lower()
                            == "ds_user_id"):
                        value = str(getattr(item, "value", "") or "").strip()
                        if value:
                            cookie_user_ids.add(value)
                if not cookie_user_ids:
                    getter = getattr(jar, "get_dict", None)
                    values = getter() if callable(getter) else (
                        jar if isinstance(jar, dict) else {})
                    if isinstance(values, dict):
                        cookie_user_ids.update(
                            str(value or "").strip()
                            for name, value in values.items()
                            if str(name).strip().lower() == "ds_user_id"
                            and str(value or "").strip())
                if (expected_user_id and cookie_user_ids
                        and any(value != expected_user_id
                                for value in cookie_user_ids)):
                    # ds_user_id is a native technical cookie, but it is also
                    # account-identifying state. Never pair a foreign value
                    # with an otherwise valid IGT:2 bearer.
                    allowed.discard("ds_user_id")
        except Exception as exc:  # noqa: BLE001
            log.debug("native cookie identity check skipped: %s",
                      type(exc).__name__)
        return frozenset(allowed)

    def _prune_native_cookies(self, url: str = "", authorization=None):
        """Prune non-native cookies and sessionid for IGT:2 API requests."""
        host = urlparse(str(url or self.BASE_URL)).hostname or ""
        if host.lower().rstrip(".") != "i.instagram.com":
            return
        if not self._has_active_igt2_authorization(authorization):
            return
        jar = getattr(getattr(self, "private", None), "cookies", None)
        if jar is None:
            return
        try:
            from . import ios_session as _ios_session
            _ios_session.prune_cookie_jar(
                jar, self._native_cookie_allowlist(authorization, url=url))
        except Exception as exc:  # noqa: BLE001
            log.debug("native cookie jar pruning failed: %s", exc)

    def _sync(self, response, *, url: str = "", authorization=None,
              claim_only: bool = False):
        # Keep the historic one-argument call contract for hooks/tests that
        # wrap this method; request context is attached to this response so
        # cookie pruning still follows the effective URL and Authorization.
        url = url or str(getattr(response, "_kraken_request_url", "") or "")
        if authorization is None:
            authorization = getattr(
                response, "_kraken_request_authorization", None)
        if claim_only:
            changes = sync_session_headers(self, response, claim_only=True)
            claim = changes.get("X-IG-WWW-Claim")
            if claim:
                self.headers["X-IG-WWW-Claim"] = claim
                self.state["www_claim"] = claim
                self.state.pop("x-ig-www-claim", None)
                self.account["www_claim"] = claim
                try:
                    self.private.headers["X-IG-WWW-Claim"] = claim
                except Exception:  # noqa: BLE001
                    pass
                self._on_state_update({"X-IG-WWW-Claim": claim})
                self._save_state()
            return
        # IosSession processes Set-Cookie before this response hook. Remove
        # browser/session cookies only for an active IGT:2 native request.
        self._prune_native_cookies(url, authorization)
        changes = sync_session_headers(self, response)
        for key, value in changes.items():
            # Keep the request-level headers in step with IosSession.headers.
            # NativeIosClient.request() passes this copy explicitly on the
            # next call, so updating only `private.headers` would resend the
            # stale X-MID / www-claim / ig-u-rur from this object.
            self.headers[key] = value
            key_lower = key.lower()
            if key_lower == "authorization":
                self.state["authorization"] = value
                self.account["ios_token"] = value
            else:
                self.state[key_lower] = value
                state_alias = {
                    "ig-u-ds-user-id": "ds_user_id",
                    "ig-u-rur": "rur",
                    "ig-u-shbid": "shbid",
                    "ig-u-shbts": "shbts",
                    "ig-u-ig-direct-region-hint": "direct_region_hint",
                }.get(key_lower)
                if state_alias:
                    self.state[state_alias] = value
                if key_lower == "ig-u-ds-user-id":
                    self.user_id = value
                    self.uuids["ds_user_id"] = value
            if key_lower == "x-ig-www-claim":
                # Keep one canonical saved key and mirror the live request
                # headers; a wire-only zero never reaches this response path.
                self.state["www_claim"] = value
                self.state.pop("x-ig-www-claim", None)
                self.account["www_claim"] = value
        # IosSession persists these through its response callback. Use the
        # NativeIosClient hook only for alternate transports that lack one,
        # avoiding a duplicate SQLite write on the normal path.
        if changes and not callable(getattr(self.private, "_on_state_update", None)):
            callback = getattr(self, "_on_state_update", None)
            if callable(callback):
                try:
                    callback(dict(changes))
                except Exception as exc:  # noqa: BLE001
                    log.debug("native response state was not persisted: %s", exc)
        all_headers = _response_headers(response)
        for key, value in all_headers.items():
            low = str(key).lower()
            if low in ("ig-set-authorization", "x-ig-set-authorization"):
                continue  # authorization is persisted only in its validated slot
            if low in {"ig-set-www-claim", "x-ig-set-www-claim",
                       "ig-www-claim", "x-ig-www-claim"}:
                continue  # raw claims are normalized into canonical www_claim
            if low.startswith(("ig-set-", "x-ig-set-")):
                self.state["response_" + low] = str(value)
        cookies_changed = False
        try:
            from . import ios_session as _ios_session
            native_cookie_state = _ios_session.native_cookies(
                {"cookies": self.private.cookies.get_dict()})
            set_cookie = ""
            for name, value in all_headers.items():
                if str(name).lower() == "set-cookie":
                    set_cookie += ";" + str(value or "")
            cookie_rur_refreshed = bool(re.search(
                r"(?:^|[,;])\s*rur\s*=", set_cookie, re.IGNORECASE))
            set_cookie_rur = _rur_from_set_cookie(all_headers)
            cookie_rur = (set_cookie_rur if cookie_rur_refreshed
                          else str(native_cookie_state.get("rur") or "").strip())
            current_rur = str(self.headers.get("ig-u-rur") or "").strip()
            # A response-issued routing header outranks a stale RUR cookie.
            # Refresh from the cookie only when no live header exists, or
            # this response explicitly delivered a new rur Set-Cookie.
            if (cookie_rur and "ig-u-rur" not in changes
                    and (not current_rur or cookie_rur_refreshed)):
                self.private.headers["ig-u-rur"] = cookie_rur
                self.headers["ig-u-rur"] = cookie_rur
                self.state["ig-u-rur"] = cookie_rur
                changes["ig-u-rur"] = cookie_rur
                self._on_state_update({"ig-u-rur": cookie_rur})
            saved_cookie_state = _ios_session.native_cookies(
                {"cookies": self.state.get("cookies") or {}})
            if native_cookie_state != saved_cookie_state:
                self.state["cookies"] = native_cookie_state
                cookies_changed = True
                self._on_state_update({"native_cookies": native_cookie_state})
        except Exception as exc:  # noqa: BLE001
            log.debug("native cookies не синхронизированы: %s", exc)
        if (changes or cookies_changed
                or any(str(k).lower().startswith(("ig-set-", "x-ig-set-"))
                       for k in all_headers)):
            self._save_state()
        self._trace_claim_state(response)

    def _trace_claim_state(self, response) -> None:
        """Record claim receipt/persistence after auth and warmup responses."""
        url = str(getattr(response, "_kraken_request_url", "") or "")
        path = (urlparse(url).path or "").lower()
        if "accounts/current_user" in path:
            endpoint = "current_user"
            stage = "session"
        elif path.rstrip("/").endswith("/clips/discover"):
            endpoint = "clips/discover"
            stage = "warmup"
        elif path.rstrip("/").endswith("/clips/write_seen_state"):
            endpoint = "clips/write_seen_state"
            stage = "warmup"
        else:
            return

        present, raw_claim, fresh_name = _response_header_entry(
            response, "x-ig-set-www-claim", "ig-set-www-claim",
            "x-ig-www-claim", "ig-www-claim")
        try:
            from . import ios_session as _ios_session
            saved_claim = _ios_session.www_claim_from_sources(
                getattr(self, "state", {}) or {},
                getattr(self, "account", {}) or {},
                getattr(self, "headers", {}),
                getattr(getattr(self, "private", None), "headers", {}))
        except Exception:  # noqa: BLE001
            saved_claim = ""
        claim_metadata = _www_claim_response_metadata(
            response, saved_value=saved_claim, present=present,
            raw_value=raw_claim, matched_name=fresh_name)
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        fresh_label = (_www_claim_log_label(raw_claim)
                       if claim_metadata["fresh_www_claim_present"]
                       else "absent")
        message_parts = [
            f"iOS response state {endpoint} HTTP {status}",
            f"fresh {fresh_name or 'x-ig-set-www-claim'}={fresh_label}",
            f"www_claim_kind={claim_metadata['www_claim_kind']}",
            f"www_claim_action={claim_metadata['www_claim_action']}",
            f"fresh_www_claim_present={'yes' if claim_metadata['fresh_www_claim_present'] else 'no'}",
            f"saved www_claim={_www_claim_log_label(saved_claim)}",
        ]
        if "www_claim_length" in claim_metadata:
            message_parts.append(
                f"www_claim_length={claim_metadata['www_claim_length']}")
            message_parts.append(
                "www_claim_sha256_prefix="
                f"{claim_metadata['www_claim_sha256_prefix']}")
        message = " · ".join(message_parts)
        log.info("%s", message)
        try:
            from . import http_log
            http_log.trace_event(
                "native.www_claim_response", endpoint=endpoint,
                stage=stage, status=status, **claim_metadata)
        except Exception:  # noqa: BLE001
            pass
        callback = getattr(self, "_kraken_step", None)
        if callable(callback):
            try:
                callback(message, stage, "info")
            except Exception as exc:  # noqa: BLE001
                log.debug("claim response trace was not added to job: %s",
                          type(exc).__name__)

    @classmethod
    def build_url(cls, path: str) -> str:
        """Normalize an iOS API/rupload endpoint against ``BASE_URL``."""
        return build_native_api_url(cls.BASE_URL, path)

    @staticmethod
    def _auth_route_for(method, path):
        """Return the centralized auth policy for a routed native API POST."""
        if str(method or "").upper() != "POST":
            return None
        endpoint = urlparse(str(path or "")).path.lower()
        for prefix, route in _NATIVE_AUTH_MODE_ROUTING:
            if endpoint.startswith(prefix):
                return route
        if re.fullmatch(r"/api/v1/media/[^/]+/like/?", endpoint):
            return _NATIVE_MEDIA_LIKE_AUTH_ROUTE
        return None

    def _route_cookie_values(self) -> dict[str, str]:
        """Return same-account cookies for initial Cookie-only compatibility.

        Keep a task-local snapshot as a source for sessionid because IGT:2
        requests prune it from the transport jar. It may be used only when no
        usable IGT:2 authorization exists before a request is sent.
        """
        stored = getattr(self, "_ios_cookie_upload_cookies", {})
        if (getattr(self, "_ios_cookie_upload_mode", False)
                and isinstance(stored, dict) and stored.get("sessionid")):
            values = self._cookie_values_from_source(stored)
        else:
            values = self._account_cookie_values()
        snapshot = getattr(self, "_kraken_profile_cookie_values", {})
        if isinstance(snapshot, dict) and snapshot:
            for name, value in self._cookie_values_from_source(snapshot).items():
                values.setdefault(name, value)
        return values

    def _auth_mode_available(self, auth_mode: str,
                             cookie_values: dict | None = None) -> bool:
        """Whether this client currently has the credential for one mode."""
        mode = str(auth_mode or "").strip().lower()
        if mode == "cookie":
            values = (self._cookie_values_from_source(cookie_values)
                      if isinstance(cookie_values, dict)
                      else self._route_cookie_values())
            return bool(values.get("sessionid"))
        if mode == "igt2":
            return self._has_active_igt2_authorization()
        return mode in {"bearer", "none"}

    def _preferred_auth_mode(self, route, *, cookie_values=None,
                             exclude=()) -> str:
        """Pick the first available mode from a centralized route policy."""
        excluded = {str(mode).lower() for mode in exclude}
        modes = tuple(route.get("modes") or ())
        for mode in modes:
            if (mode not in excluded
                    and self._auth_mode_available(mode, cookie_values)):
                return mode
        return next((mode for mode in modes if mode not in excluded),
                    modes[0] if modes else "")

    @staticmethod
    def _http_status_from_exception(exc) -> int:
        response = getattr(exc, "response", None)
        try:
            return int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            return 0

    def _log_igt2_request_failure(self, method, path, exc, *, status=None):
        """Log IGT:2 rejection status with response-shape-only safe detail."""
        response = getattr(exc, "response", None)
        if response is None and hasattr(exc, "status_code"):
            response = exc
        if (getattr(exc, "_kraken_igt2_failure_logged", False)
                or getattr(response, "_kraken_igt2_failure_logged", False)):
            return
        for target in (exc, response):
            try:
                if target is not None:
                    target._kraken_igt2_failure_logged = True
            except Exception:  # noqa: BLE001
                pass
        if status is None:
            status = self._http_status_from_exception(exc)
        try:
            endpoint = urlparse(self.build_url(str(path or ""))).path.lower()
        except Exception:  # noqa: BLE001
            endpoint = urlparse(str(path or "")).path.lower()
        route = self._auth_route_for(method, endpoint)
        route_name = str((route or {}).get("name") or "")
        if not route_name:
            if "/accounts/current_user" in endpoint:
                route_name = "current_user"
            elif "/clips/discover" in endpoint:
                route_name = "clips_discover"
            elif "/clips/write_seen_state" in endpoint:
                route_name = "clips_write_seen_state"
            elif "/like/" in endpoint:
                route_name = "media_like"
            elif "/rupload_igvideo/" in endpoint:
                route_name = "rupload_igvideo"
            elif "/rupload_igphoto/" in endpoint:
                route_name = "rupload_igphoto"
            else:
                route_name = "native_api"

        body = str(getattr(response, "text", "") or "")
        diagnostics = None
        if body:
            try:
                from . import http_log
                diagnostics = http_log.response_diagnostics_summary(
                    body, url=getattr(response, "url", "") or path,
                    http_status=status)
                if diagnostics is not None:
                    diagnostics = http_log.mask_trace_text(diagnostics)
                else:
                    payload = http_log._json_parse(body)
                    if isinstance(payload, (dict, list)):
                        keys, arrays = http_log._json_shape(payload)
                        diagnostics = {
                            "body_kind": "json",
                            "json_keys": keys[:24],
                            "json_arrays": arrays[:12],
                            "body_chars": len(body),
                        }
                    else:
                        diagnostics = {
                            "body_kind": "text",
                            "body_chars": len(body),
                        }
            except Exception:  # noqa: BLE001
                diagnostics = {"body_kind": "unavailable",
                              "body_chars": len(body)}
        else:
            diagnostics = {"body_kind": "empty"}
        if response is None:
            diagnostics["error_type"] = type(exc).__name__
        diagnostic_text = json.dumps(
            diagnostics, ensure_ascii=False, separators=(",", ":"))
        if len(diagnostic_text) > 1200:
            diagnostic_text = diagnostic_text[:1200] + "…"
        log.warning(
            "Native iOS IGT:2 request failed method=%s route=%s HTTP=%s "
            "safe_response=%s",
            str(method or "GET").upper(), route_name,
            int(status or 0) or "unknown", diagnostic_text)

    @staticmethod
    def _is_profile_login_required_403(exc) -> bool:
        """Recognize only a profile-mutation login_required 403.

        logout_reason: 2 is intentionally not excluded here: Instagram can
        include it alongside login_required on the initial IGT:2 rejection,
        which is exactly the condition for one verified Cookie attempt.
        """
        if not isinstance(exc, NativeHttpError):
            return False
        response = getattr(exc, "response", None)
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        if status != 403:
            return False
        endpoint = str(getattr(exc, "_kraken_endpoint", "")
                       or getattr(response, "url", "") or "")
        try:
            from . import http_log
            edit_profile = http_log.is_edit_profile_url(endpoint)
        except Exception:  # noqa: BLE001
            edit_profile = "/accounts/edit_profile" in endpoint.lower()
        if not (edit_profile
                or "/accounts/change_profile_picture/" in endpoint.lower()):
            return False
        body = str(getattr(response, "text", "") or "")
        try:
            payload = response.json() if response is not None else None
        except Exception:  # noqa: BLE001
            payload = None
        try:
            from .engines.base import _has_challenge_response
            if _has_challenge_response(payload):
                return False
        except Exception:  # noqa: BLE001
            pass
        text = (body + " " + str(payload or "")).lower()
        return any(marker in text for marker in (
            "login_required", "login required"))

    def _auth_fallback_allowed(self, exc, route, *, auth_mode="") -> bool:
        """Limit route fallback to the status classes defined by that route."""
        if not isinstance(exc, NativeHttpError):
            return False
        policy = str((route or {}).get("fallback_on") or "auth_error")
        if policy == "never":
            return False
        if policy == "profile_login_required_403":
            return (str(auth_mode or "").strip().lower() == "igt2"
                    and self._is_profile_login_required_403(exc))

        status = self._http_status_from_exception(exc)
        if policy == "http_error":
            # 202 from configure means transcode work is still pending; retain
            # the existing bounded retry path instead of changing auth mode.
            allowed = status >= 400 and status != 202
        elif policy == "auth_error":
            allowed = status in (401, 403)
        else:
            return False
        if not allowed:
            return False
        try:
            from .engines.base import (ErrorKind, classify_exception,
                                       is_logout_reason_2)
            response = getattr(exc, "response", None)
            body = str(getattr(response, "text", "") or "")
            try:
                payload = response.json() if response is not None else None
            except Exception:  # noqa: BLE001
                payload = None
            if (is_logout_reason_2(body) or is_logout_reason_2(payload)
                    or classify_exception(exc).kind in (
                        ErrorKind.BANNED, ErrorKind.CHALLENGE)):
                return False
        except Exception:  # noqa: BLE001
            pass
        return True

    @staticmethod
    def _is_igt2_authorization(value) -> bool:
        normalized = _normalize_valid_ig_authorization(value)
        token = normalized.split(None, 1)[1] if " " in normalized else normalized
        return token.upper().startswith("IGT:2:") and len(token) > len("IGT:2:")

    def _current_igt2_authorization(self) -> str:
        """Return the current validated IGT:2 value for reversible fallback."""
        for candidate in (
                getattr(self, "headers", {}).get("Authorization"),
                (getattr(self, "state", {}) or {}).get("authorization"),
                (getattr(self, "state", {}) or {}).get("authorization_data"),
                (getattr(self, "account", {}) or {}).get("ios_token")):
            normalized = _normalize_valid_ig_authorization(candidate)
            if normalized and self._is_igt2_authorization(normalized):
                return normalized
        return ""

    def _restore_igt2_authorization(self, authorization: str) -> None:
        """Keep the pre-fallback IGT:2 token across a Cookie-only success."""
        value = _normalize_valid_ig_authorization(authorization)
        if not value or not self._is_igt2_authorization(value):
            return
        self.headers["Authorization"] = value
        self.state["authorization"] = value
        self.account["ios_token"] = value
        try:
            self.private.headers["Authorization"] = value
        except Exception:  # noqa: BLE001
            pass
        callback = getattr(self, "_on_state_update", None)
        if callable(callback):
            try:
                callback({"Authorization": value})
            except Exception as exc:  # noqa: BLE001
                log.debug("preserved IGT:2 token was not persisted: %s",
                          type(exc).__name__)
        try:
            self._save_state()
        except Exception as exc:  # noqa: BLE001
            log.debug("preserved IGT:2 session file was not saved: %s",
                      type(exc).__name__)

    def _mark_igt2_refresh_required(self) -> None:
        """Persist a safe marker that the retained IGT:2 token needs reissue."""
        self._kraken_igt2_refresh_required = True
        self.state["igt2_needs_refresh"] = True
        callback = getattr(self, "_on_state_update", None)
        if callable(callback):
            try:
                callback({"igt2_needs_refresh": True})
            except Exception as exc:  # noqa: BLE001
                log.debug("IGT:2 refresh marker was not persisted: %s",
                          type(exc).__name__)
        try:
            self._save_state()
        except Exception as exc:  # noqa: BLE001
            log.debug("IGT:2 refresh marker session save failed: %s",
                      type(exc).__name__)

    @staticmethod
    def _profile_result_accepted(result) -> bool:
        """Treat explicit application-level fail/error responses as rejection."""
        if result is False:
            return False
        payload = result
        if not isinstance(payload, dict):
            try:
                status_code = int(getattr(result, "status_code", 0) or 0)
            except (TypeError, ValueError):
                status_code = 0
            if status_code >= 400:
                return False
            try:
                payload = result.json()
            except Exception:  # noqa: BLE001
                payload = None
        if isinstance(payload, dict):
            status = str(payload.get("status") or "").strip().lower()
            return status not in {"fail", "error"}
        return True

    @staticmethod
    def _profile_bio_from_result(result):
        if not isinstance(result, dict):
            return False, None
        user = result.get("user")
        if isinstance(user, dict) and "biography" in user:
            return True, user.get("biography")
        if "biography" in result:
            return True, result.get("biography")
        return False, None

    @staticmethod
    def _profile_fallback_error_class(error, *, status: int = 0) -> str:
        """Separate auth rejection from an authenticated validation failure."""
        response = getattr(error, "response", None)
        payload = error if isinstance(error, dict) else None
        if payload is None and response is not None:
            try:
                payload = response.json()
            except Exception:  # noqa: BLE001
                payload = None
        try:
            status = int(status or getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        body = str(getattr(response, "text", "") or "")
        try:
            payload_text = json.dumps(payload, ensure_ascii=False, default=str)
        except Exception:  # noqa: BLE001
            payload_text = str(payload or "")
        text = (body + " " + payload_text).casefold()
        if status in (401, 403) or any(marker in text for marker in (
                "login_required", "login required", "user_has_logged_out",
                "authentication required", "unauthorized")):
            return "auth_error"
        if status == 400 or (isinstance(payload, dict)
                             and str(payload.get("status") or "").lower()
                             in {"fail", "error"}):
            return "validation_error"
        if status >= 500:
            return "server_error"
        return "http_error" if status >= 400 else "application_error"

    def _profile_fallback_new_igt2_token(self,
                                         authorization_snapshot: str) -> bool:
        """Whether either response issued a different valid IGT:2 token."""
        current = self._current_igt2_authorization()
        previous = _normalize_valid_ig_authorization(authorization_snapshot)
        return bool(current and current != previous)

    def _trace_profile_fallback(self, event: str, *, method, route,
                                status: int, cookies: dict,
                                reason: str = "",
                                fallback_auth_succeeded=None,
                                fallback_error_class: str = "") -> None:
        """Record auth outcome separately from profile-mutation outcome."""
        cookie_values = self._cookie_values_from_source(cookies)
        cookie_names = sorted(cookie_values)
        sessionid_present = bool(cookie_values.get("sessionid"))
        route_name = str((route or {}).get("name") or "profile_edit")
        if fallback_auth_succeeded is None:
            fallback_auth_succeeded = (
                event == "auth_mode_fallback_succeeded")
        fallback_auth_succeeded = bool(fallback_auth_succeeded)
        refresh_required = bool(getattr(
            self, "_kraken_igt2_refresh_required", False))
        error_class = str(fallback_error_class or "").strip().lower()
        if error_class not in {"auth_error", "validation_error",
                               "server_error", "http_error",
                               "application_error"}:
            error_class = ""
        self._kraken_auth_mode_fallback_outcome = event
        self._kraken_auth_mode_fallback_auth_succeeded = (
            fallback_auth_succeeded)
        try:
            from . import http_log
            http_log.trace_event(
                event, method=str(method or "POST").upper(), route=route_name,
                primary_auth_mode="igt2", fallback_auth_mode=(
                    "cookie" if event != "auth_mode_fallback_skipped_no_sessionid"
                    else "none"),
                http_status=int(status or 0),
                sessionid_cookie_present=sessionid_present,
                cookie_names=cookie_names,
                fallback_reason=str(reason or ""),
                fallback_auth_succeeded=fallback_auth_succeeded,
                fallback_error_class=error_class,
                igt2_refresh_required=refresh_required)
        except Exception:  # noqa: BLE001
            pass
        log.info(
            "%s route=%s primary=igt2 fallback=%s http=%s "
            "sessionid_cookie_present=%s auth_succeeded=%s "
            "igt2_refresh_required=%s reason=%s",
            event, route_name,
            "cookie" if event != "auth_mode_fallback_skipped_no_sessionid"
            else "none",
            int(status or 0), sessionid_present, fallback_auth_succeeded,
            refresh_required, reason or "none")

    @staticmethod
    def _set_auth_fallback_error_state(exc, state: str, *,
                                       session_expired: bool = False,
                                       auth_succeeded: bool = False) -> None:
        try:
            exc._kraken_auth_mode_fallback = str(state)
            exc._kraken_auth_mode_fallback_session_expired = bool(
                session_expired)
            exc._kraken_auth_mode_fallback_auth_succeeded = bool(
                auth_succeeded)
        except Exception:  # noqa: BLE001
            pass

    def _call_profile_auth_fallback(self, method, path, route,
                                    primary_mode: str, primary_error,
                                    operation, authorization_snapshot: str):
        """Apply the single profile-only IGT:2 → verified Cookie retry."""
        status = self._http_status_from_exception(primary_error)
        if not self._auth_fallback_allowed(
                primary_error, route, auth_mode=primary_mode):
            self._trace_auth_route_decision(
                method, path, primary_mode,
                sessionid_cookie_present=False,
                fallback_reason=f"fallback_not_eligible_http_{status or 'unknown'}")
            raise primary_error

        if primary_mode != "igt2":
            self._trace_auth_route_decision(
                method, path, primary_mode,
                sessionid_cookie_present=False,
                fallback_reason="profile_fallback_requires_igt2_primary")
            raise primary_error

        cookie_values = self._route_cookie_values()
        sessionid_present = bool(cookie_values.get("sessionid"))
        if not sessionid_present:
            self._trace_profile_fallback(
                "auth_mode_fallback_skipped_no_sessionid", method=method,
                route=route, status=status, cookies=cookie_values,
                reason="sessionid_unavailable")
            self._set_auth_fallback_error_state(
                primary_error, "skipped_no_sessionid")
            self._kraken_profile_changes_stopped = True
            raise primary_error

        if not self._cookie_auth_matches_live_user(cookie_values):
            self._trace_profile_fallback(
                "auth_mode_fallback_skipped_cookie_identity_unverified",
                method=method, route=route, status=status,
                cookies=cookie_values, reason="cookie_identity_unverified")
            self._set_auth_fallback_error_state(
                primary_error, "skipped_cookie_identity_unverified")
            self._kraken_profile_changes_stopped = True
            raise primary_error

        self._trace_auth_route_decision(
            method, path, "cookie", sessionid_cookie_present=True,
            fallback_reason=f"igt2_http_{status}_login_required")
        try:
            result = operation("cookie")
        except Exception as fallback_error:  # noqa: BLE001
            fallback_status = self._http_status_from_exception(fallback_error)
            error_class = self._profile_fallback_error_class(
                fallback_error, status=fallback_status)
            token_changed = self._profile_fallback_new_igt2_token(
                authorization_snapshot)
            auth_succeeded = bool(
                error_class == "validation_error" or token_changed)
            if auth_succeeded:
                self._mark_igt2_refresh_required()
            repeated_403 = (fallback_status == 403
                            and error_class == "auth_error")
            if repeated_403:
                fallback_reason = "repeated_http_403_session_expired"
            elif error_class == "validation_error":
                fallback_reason = (
                    f"cookie_validation_http_{fallback_status or 'unknown'}")
            elif error_class == "auth_error":
                fallback_reason = (
                    f"cookie_auth_rejected_http_{fallback_status or 'unknown'}")
            else:
                fallback_reason = (
                    f"cookie_http_{fallback_status or 'unknown'}")
            self._trace_profile_fallback(
                "auth_mode_fallback_failed", method=method, route=route,
                status=fallback_status, cookies=cookie_values,
                reason=fallback_reason,
                fallback_auth_succeeded=auth_succeeded,
                fallback_error_class=error_class)
            self._set_auth_fallback_error_state(
                fallback_error, "failed",
                session_expired=repeated_403,
                auth_succeeded=auth_succeeded)
            if repeated_403:
                self._kraken_profile_changes_stopped = True
            raise

        if not self._profile_result_accepted(result):
            fallback_status = int(
                getattr(self, "_kraken_last_request_http_status", 0) or 200)
            error_class = self._profile_fallback_error_class(
                result, status=fallback_status)
            token_changed = self._profile_fallback_new_igt2_token(
                authorization_snapshot)
            auth_succeeded = bool(
                error_class != "auth_error" or token_changed)
            if auth_succeeded:
                self._mark_igt2_refresh_required()
            self._trace_profile_fallback(
                "auth_mode_fallback_failed", method=method, route=route,
                status=fallback_status, cookies=cookie_values,
                reason=(f"cookie_{error_class}_http_{fallback_status}"
                        if error_class else "cookie_response_rejected"),
                fallback_auth_succeeded=auth_succeeded,
                fallback_error_class=error_class)
            self._kraken_auth_mode_fallback_outcome = (
                "auth_mode_fallback_failed")
            self._kraken_auth_mode_fallback_auth_succeeded = auth_succeeded
            return result

        # Restore the exact old IGT:2 token even if either response carried a
        # valid ig-set-authorization. The Cookie success is not a token refresh.
        self._restore_igt2_authorization(authorization_snapshot)
        self._mark_igt2_refresh_required()
        self._trace_profile_fallback(
            "auth_mode_fallback_succeeded", method=method, route=route,
            status=200, cookies=cookie_values,
            reason="cookie_profile_mutation_accepted")
        return result

    def _cookie_auth_matches_live_user(self, cookie_values) -> bool:
        """Require live current_user/account identity before routed Cookie auth."""
        values = self._cookie_values_from_source(cookie_values)
        if not values.get("sessionid"):
            return False
        live_user_id = self._current_user_id_for_cookie_auth()
        if not live_user_id:
            return False
        # Bind the identity proof to the sessionid itself. The cookie mapping
        # may combine several persisted sources; trusting its ds_user_id alone
        # could pair a stale web sessionid with the IGT token's user ID.
        sessionid = unquote(str(values.get("sessionid") or "").strip())
        match = re.match(r"^(\d+):", sessionid)
        if not match:
            return False
        cookie_user_id = match.group(1)
        cookie_ds_user_id = str(values.get("ds_user_id") or "").strip()
        if cookie_ds_user_id and cookie_ds_user_id != cookie_user_id:
            return False
        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        client_user_id = str(
            getattr(self, "user_id", "")
            or state.get("ds_user_id")
            or account.get("ds_user_id")
            or account.get("user_id")
            or "").strip()
        return bool(cookie_user_id and cookie_user_id == live_user_id
                    and (not client_user_id or client_user_id == live_user_id))

    def _trace_auth_route_decision(self, method, path, auth_mode: str,
                                   sessionid_cookie_present: bool,
                                   fallback_reason: str) -> None:
        """Log a safe auth-routing decision without credential values."""
        endpoint = urlparse(str(path or "")).path.lower()
        route = next((route for prefix, route in _NATIVE_AUTH_MODE_ROUTING
                      if endpoint.startswith(prefix)), {})
        route_name = str(route.get("name") or "media")
        message = (
            f"Native iOS auth route {route_name} · "
            f"auth_mode={auth_mode or 'none'} · "
            f"sessionid_cookie_present={bool(sessionid_cookie_present)} · "
            f"fallback_reason={fallback_reason or 'none'}")
        log.info("%s", message)
        try:
            from . import http_log
            http_log.trace_event(
                "native.auth_route", method=str(method or "GET").upper(),
                route=route_name, auth_mode=auth_mode or "none",
                sessionid_cookie_present=bool(sessionid_cookie_present),
                fallback_reason=fallback_reason or "none")
        except Exception:  # noqa: BLE001
            pass
        callback = getattr(self, "_kraken_step", None)
        if callable(callback):
            try:
                callback(message, "network", "info")
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _trace_avatar_auth(*, upload_auth_mode="", bind_auth_mode="",
                           bind_attempted=None, auth_mode_matched=None,
                           request_cookie_names=(),
                           has_sessionid=False, event_name="native.avatar_auth",
                           include_bind_fields=True):
        """Trace only known auth decisions and cookie names, never credentials."""
        try:
            from . import http_log
            allowed_modes = {"cookie", "igt2", "bearer", "none", "not_sent"}

            def mode(value):
                value = str(value or "").strip().lower()
                return value if value in allowed_modes else "unknown"

            safe_names = []
            for name in request_cookie_names or ():
                text = str(name or "").strip()
                if (text and re.fullmatch(
                        r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", text)):
                    safe_names.append(text.lower())
            fields = {
                "upload_auth_mode": mode(upload_auth_mode),
                "request_cookie_names": sorted(set(safe_names)),
                "has_sessionid": bool(has_sessionid),
            }
            if include_bind_fields:
                fields.update({
                    "bind_auth_mode": mode(bind_auth_mode),
                    "bind_attempted": (None if bind_attempted is None
                                       else bool(bind_attempted)),
                    "auth_mode_matched": (
                        None if auth_mode_matched is None
                        else bool(auth_mode_matched)),
                })
            http_log.trace_event(event_name, **fields)
        except Exception:  # noqa: BLE001
            pass

    def _call_with_auth_fallback(self, method, path, operation):
        """Select one auth mode and send exactly one routed request.

        A valid IGT:2 bearer always wins, independent of route or caller
        preference. Rejected IGT:2 credentials are never retried as Cookie;
        Cookie is only an initial compatibility mode when no usable IGT:2
        authorization exists at all.
        """
        route = self._auth_route_for(method, path)
        if not route:
            return operation("")
        if (str(method or "").upper() == "POST"
                and not self._current_user_live_within_ttl()):
            self.get_current_user()
            if not getattr(self, "_kraken_current_user_live", False):
                raise RuntimeError(
                    "Native iOS POST blocked: current_user preflight did not "
                    "confirm this account")

        cookie_values = self._route_cookie_values()
        if self._auth_mode_available("igt2"):
            primary_mode = "igt2"
            selection_reason = "valid_igt2_authorization_available"
        else:
            primary_mode = self._preferred_auth_mode(
                route, cookie_values=cookie_values)
            if not self._auth_mode_available(primary_mode, cookie_values):
                self._trace_auth_route_decision(
                    method, path, primary_mode or "none",
                    sessionid_cookie_present=False,
                    fallback_reason="route_credential_unavailable")
                raise RuntimeError(
                    f"Native iOS route {route.get('name') or 'request'} "
                    "requires an available IGT:2 or same-account sessionid")
            if (primary_mode == "cookie"
                    and not self._cookie_auth_matches_live_user(cookie_values)):
                self._trace_auth_route_decision(
                    method, path, primary_mode,
                    sessionid_cookie_present=bool(
                        cookie_values.get("sessionid")),
                    fallback_reason="cookie_identity_unverified")
                raise RuntimeError(
                    "Native iOS Cookie auth requires a verified "
                    "same-account sessionid")
            selection_reason = "cookie_selected_without_igt2" \
                if primary_mode == "cookie" else "route_policy_selected"

        sessionid_cookie_present = bool(
            primary_mode == "cookie" and cookie_values.get("sessionid"))
        self._trace_auth_route_decision(
            method, path, primary_mode,
            sessionid_cookie_present=sessionid_cookie_present,
            fallback_reason=selection_reason)
        try:
            return operation(primary_mode)
        except Exception as request_error:  # noqa: BLE001
            status = self._http_status_from_exception(request_error)
            if primary_mode == "igt2":
                self._log_igt2_request_failure(
                    method, path, request_error, status=status)
            self._trace_auth_route_decision(
                method, path, primary_mode,
                sessionid_cookie_present=sessionid_cookie_present,
                fallback_reason=(
                    f"{primary_mode}_http_{status or 'unknown'}_no_retry"))
            raise

    def request(self, method, path, **kwargs):
        method = str(method or "GET").upper()
        self._kraken_last_request_http_status = 0
        if (method == "POST"
                and not self._current_user_live_within_ttl()):
            # Every Native iOS client must receive a lightweight account-bound
            # routing refresh before its first POST, including direct upload
            # and warmup callers that bypass ApiEngine.login().
            self.get_current_user()
            if not getattr(self, "_kraken_current_user_live", False):
                raise RuntimeError(
                    "Native iOS POST blocked: current_user preflight did not "
                    "confirm this account")
        auth_route_hint = self._auth_route_for(method, path)
        if (auth_route_hint
                and auth_route_hint.get("fallback_on")
                == "profile_login_required_403"
                and getattr(self, "_kraken_profile_changes_stopped", False)):
            raise RuntimeError(
                "Native iOS profile changes stopped after auth fallback failure")
        requested_mode_hint = str(
            kwargs.get("_kraken_auth_mode") or "").strip().lower()
        cookie_override_hint = kwargs.get("_kraken_cookie_auth")
        no_cookie_hint = bool(kwargs.get("_kraken_no_cookie", False))
        # Dispatch routed media/profile mutations through one policy point.
        # Public account_edit handles edit_profile itself so its response state
        # remains visible to profile-result validation.
        dispatch_profile_route = not (
            auth_route_hint
            and auth_route_hint.get("name") == "edit_profile")
        if (auth_route_hint and dispatch_profile_route
                and requested_mode_hint in {"", "auto", "default"}
                and cookie_override_hint is None and not no_cookie_hint):
            def send_routed(auth_mode):
                routed_kwargs = dict(kwargs)
                routed_kwargs["_kraken_auth_mode"] = auth_mode
                return self.request(method, path, **routed_kwargs)

            return self._call_with_auth_fallback(
                method, path, send_routed)

        url = self.build_url(path)
        avatar_bind_snapshot = None
        cookie_auth_override = kwargs.pop("_kraken_cookie_auth", None)
        forced_cookie_values = kwargs.pop("_kraken_cookie_values", None)
        requested_auth_mode = kwargs.pop("_kraken_auth_mode", None)
        force_no_cookie = bool(kwargs.pop("_kraken_no_cookie", False))
        configure_upload_id = str(
            kwargs.pop("_kraken_configure_upload_id", "") or "").strip()
        headers = CaseInsensitiveDict(self.headers)
        headers.update(kwargs.pop("headers", {}) or {})
        # Normalize at the NativeIosClient boundary as well as in IosSession:
        # callers may provide a plain dict containing both `ig-u-rur` and
        # `IG-U-RUR`. Keep one lowercase wire key, with the later value winning.
        headers = CaseInsensitiveDict({
            str(key).strip().lower(): value
            for key, value in headers.items() if str(key).strip()
        })
        endpoint_path = urlparse(url).path.lower()
        native_host = (urlparse(url).hostname or "").lower().rstrip(".") \
            == "i.instagram.com"
        is_rupload_post = (method == "POST" and endpoint_path.startswith(
            ("/rupload_igvideo/", "/rupload_igphoto/")))
        is_native_configure_post = (method == "POST" and
                                    "/api/v1/media/configure_to_clips/"
                                    in endpoint_path)
        auth_route = self._auth_route_for(method, endpoint_path)
        route_cookie_values = (
            self._cookie_values_from_source(forced_cookie_values)
            if isinstance(forced_cookie_values, dict)
            else self._route_cookie_values() if auth_route else {})
        auth_mode = str(requested_auth_mode or "").strip().lower()
        if auth_mode in {"", "auto", "default"}:
            auth_mode = ""
        if not auth_mode:
            if cookie_auth_override is True:
                auth_mode = "cookie"
            elif cookie_auth_override is False and auth_route:
                auth_mode = self._preferred_auth_mode(
                    auth_route, cookie_values=route_cookie_values,
                    exclude={"cookie"})
            elif auth_route:
                auth_mode = self._preferred_auth_mode(
                    auth_route, cookie_values=route_cookie_values)
        if force_no_cookie:
            # A caller may explicitly leave cookie mode for one control POST,
            # even while an earlier upload used the Cookie route.
            kwargs.pop("cookies", None)
            if auth_mode == "cookie":
                auth_mode = (self._preferred_auth_mode(
                    auth_route, cookie_values=route_cookie_values,
                    exclude={"cookie"}) if auth_route else "")
        if auth_mode not in {"", "auto", "default", "cookie", "igt2",
                             "bearer", "none"}:
            raise ValueError(f"unsupported native auth_mode: {auth_mode}")
        if isinstance(forced_cookie_values, dict):
            cookie_values = self._cookie_values_from_source(
                forced_cookie_values)
        elif auth_route:
            cookie_values = route_cookie_values
        else:
            stored_cookie_values = getattr(
                self, "_ios_cookie_upload_cookies", {})
            cookie_values = (stored_cookie_values
                             if isinstance(stored_cookie_values, dict) else {})
        rupload_body = kwargs.get("data")
        if rupload_body is None:
            rupload_body = kwargs.get("content")
        rupload_body_size = (
            len(rupload_body)
            if is_rupload_post and isinstance(
                rupload_body, (bytes, bytearray, memoryview))
            else None)
        for key in tuple(headers):
            if str(key).strip().lower() in _FORBIDDEN_HEADER_NAMES:
                headers.pop(key, None)
        # Pin a single resolved locale/timezone for API reads, profile writes,
        # media/configure calls, and both photo/video rupload at the final wire
        # boundary. Caller-supplied headers cannot resurrect a stale offset.
        self._apply_rupload_locale_context(headers)
        if is_rupload_post:
            # Native binary rupload contract. Never send Expect (including
            # `100-continue` or an empty value): curl_cffi/proxies can reject
            # it on this endpoint, and rupload does not need an expect handshake.
            for key in tuple(headers):
                if str(key).strip().lower() == "expect":
                    headers.pop(key, None)
            headers["content-type"] = "application/octet-stream"
            headers["x-fb-http-engine"] = "Liger"
            headers["x-ig-connection-type"] = "WIFI"
            headers["x-fb-client-ip"] = "True"
            headers["x-fb-server-cluster"] = "True"
        # Авторизация — ГАРАНТИРОВАНА на каждом запросе (и GET, и POST:
        # set_biography, rupload_igphoto, rupload_igvideo,
        # media/configure_to_clips). Если её забыли собрать в заголовках,
        # берём из state/account — иначе запрос уходит «пустым» и получает
        # 403 login_required при живом current_user.
        def auth_text(value):
            return _normalize_valid_ig_authorization(value)

        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        explicit_auth_raw = str(headers.get("Authorization") or "").strip()
        explicit_auth = auth_text(explicit_auth_raw)
        if (not explicit_auth and explicit_auth_raw
                and explicit_auth_raw[:6].lower() != "bearer"):
            # Preserve the legacy request contract for an explicitly supplied
            # scheme-less opaque bearer value, but still validate it as a full
            # Bearer header. Empty/stub Bearer values are never repaired.
            explicit_auth = auth_text("Bearer " + explicit_auth_raw)
        auth_candidates = (
            explicit_auth,
            auth_text(state.get("authorization")),
            auth_text(state.get("authorization_data")),
            auth_text(account.get("ios_token")),
        )

        def is_igt2(value):
            text = auth_text(value)
            if not text:
                return False
            if text.lower().startswith("bearer "):
                text = text.split(None, 1)[1]
            return (text.upper().startswith("IGT:2:")
                    and len(text) > len("IGT:2:"))

        native_auth = next((value for value in auth_candidates
                            if is_igt2(value)), "")
        # On configured routes, a usable IGT:2 token always outranks caller
        # Cookie hints. Unrouted requests retain an explicit effective-auth
        # override; cookie pruning below follows that exact resolved value.
        if auth_route and native_auth:
            auth_mode = "igt2"
        cookie_auth = auth_mode == "cookie"
        if (cookie_auth and auth_route and cookie_values.get("sessionid")
                and not self._cookie_auth_matches_live_user(cookie_values)):
            log.warning(
                "Native iOS Cookie auth skipped: current_user and account "
                "cookie identities do not match")
            raise RuntimeError(
                "Native iOS Cookie auth requires a verified same-account "
                "sessionid")
        auth = ("" if cookie_auth or auth_mode == "none"
                else next((value for value in auth_candidates if value), ""))
        if auth_mode == "igt2" or (is_rupload_post and not cookie_auth):
            if not native_auth:
                endpoint_label = ("rupload" if is_rupload_post
                                  else "media route")
                raise RuntimeError(
                    f"Native {endpoint_label} requires Bearer IGT:2 authorization")
            # Ignore a stale/non-native explicit override in favor of the
            # validated IGT:2 token from this same session/account.
            token = (native_auth[7:].strip()
                     if native_auth.lower().startswith("bearer ")
                     else native_auth)
            auth = "Bearer " + token
        elif auth and not auth.lower().startswith("bearer "):
            auth = "Bearer " + auth

        if (auth_route
                and auth_route.get("name") == "change_profile_picture"):
            # Snapshot after resolving this request's effective auth. An IGT:2
            # snapshot must never contain a sessionid that was pruned from the
            # jar; a non-IGT explicit override must not prune unrelated state.
            self._prune_native_cookies(url, auth)
            avatar_bind_snapshot = self._snapshot_avatar_bind_state()

        # Keep an account sessionid inside the native IGT payload if the token
        # needs enrichment. It is never copied to an outbound Cookie header.
        try:
            from . import ios_session as _ios_session
            token = (_ios_session.extract_token(auth)
                     if _ios_session.is_valid_ig_authorization(auth) else "")
            if token and _ios_session.is_valid_ig_authorization(token):
                enriched = _ios_session.enrich_token_sessionid(
                    token, auth, state, account)
                if (enriched
                        and _ios_session.is_valid_ig_authorization(enriched)):
                    if enriched != token:
                        auth = enriched
                        self.state["authorization"] = enriched
                        self.account["ios_token"] = enriched
                        self.headers["Authorization"] = enriched
                        try:
                            self.private.headers["Authorization"] = enriched
                        except Exception:  # noqa: BLE001
                            pass
                        callback = getattr(self, "_on_state_update", None)
                        if callable(callback):
                            callback({"Authorization": enriched})
                    else:
                        auth = enriched
        except Exception as exc:  # noqa: BLE001
            log.debug("iOS token normalization before request failed: %s", exc)

        if cookie_auth:
            # Cookie-only fallback is still the same native iOS transport and
            # fingerprint, but must not mix IGT Authorization or routing claims
            # (`ig-u-*`) with the full account Cookie.
            for key in tuple(headers):
                low = str(key).strip().lower()
                if low == "authorization" or low.startswith("ig-u-"):
                    headers.pop(key, None)
        elif auth:
            # Дубликаты в разном регистре (`authorization` vs `Authorization`)
            # убираем: libcurl унёс бы оба значения, и Instagram увидел бы
            # конфликт заголовков.
            for key in [k for k in headers
                        if str(k).lower() == "authorization"]:
                headers.pop(key, None)
            headers["Authorization"] = auth

        if native_host:
            try:
                from . import ios_session as _ios_session
                claim = _ios_session.www_claim_from_sources(
                    dict(headers or {}), state, account, auth,
                    dict(getattr(self.private, "headers", {}) or {}))
            except Exception:  # noqa: BLE001
                claim = ""
            # ``0`` is wire-only. A missing/zero response claim must not erase
            # the last real claim already saved in client/session state.
            claim = claim or "0"
            headers["x-ig-www-claim"] = claim
            self.headers["X-IG-WWW-Claim"] = claim
            if claim != "0":
                self.state["www_claim"] = claim
            else:
                try:
                    saved_claim = _ios_session.www_claim_from_sources(
                        state, account, self.headers,
                        getattr(self.private, "headers", None))
                except Exception:  # noqa: BLE001
                    saved_claim = ""
                if saved_claim:
                    self.state["www_claim"] = saved_claim
                else:
                    self.state.pop("www_claim", None)
            self.state.pop("x-ig-www-claim", None)
            try:
                self.private.headers["X-IG-WWW-Claim"] = claim
            except Exception:  # noqa: BLE001
                pass

        # IGT:2 is uniform across native API routes. Remove caller Cookie
        # headers/arguments but retain the same pruned technical-cookie jar.
        suppress_cookie_jar = False
        drop_private_headers = set()
        igt2_native_request = bool(
            native_host and self._has_active_igt2_authorization(auth))
        if cookie_auth:
            # The account-cookie route uses its explicit, identity-verified
            # cookie set only; never merge a caller cookie mapping as well.
            kwargs.pop("cookies", None)
            for key in tuple(headers):
                if str(key).strip().lower() == "cookie":
                    headers.pop(key, None)
            clean_cookie_values = self._cookie_values_from_source(
                cookie_values)
            cookie_parts = [f"{name}={value}"
                            for name, value in clean_cookie_values.items()]
            if not clean_cookie_values.get("sessionid"):
                raise RuntimeError(
                    "cookie-only native media request requires account sessionid")
            headers["Cookie"] = "; ".join(cookie_parts)
            suppress_cookie_jar = True
            drop_private_headers.update(("authorization", "cookie"))
            drop_private_headers.add("ig-u-*")
        elif force_no_cookie or igt2_native_request:
            # IGT:2 requests never inherit caller Cookie headers/arguments.
            # Keep the same pruned technical-cookie jar on every route unless
            # the caller explicitly requests a fully cookie-free probe.
            kwargs.pop("cookies", None)
            for key in tuple(headers):
                if str(key).strip().lower() == "cookie":
                    headers.pop(key, None)
            suppress_cookie_jar = bool(force_no_cookie)
            drop_private_headers.add("cookie")
        else:
            # Non-rupload native requests retain the established allowlist.
            allowed_cookies = (self._native_cookie_allowlist(auth, url=url)
                               if native_host else self._NATIVE_COOKIE_ALLOWLIST)
            for key in list(headers):
                if str(key).lower() != "cookie":
                    continue
                safe_parts = []
                for part in str(headers.get(key) or "").split(";"):
                    name, sep, value = part.partition("=")
                    if (sep and name.strip().lower() in allowed_cookies):
                        safe_parts.append(f"{name.strip()}={value.strip()}")
                if safe_parts:
                    headers[key] = "; ".join(safe_parts)
                else:
                    headers.pop(key, None)

        # Пустые значения не отправляем: пустой `x-ig-device-id=` — это
        # «новое устройство», а не «нет заголовка». В частности, пустой
        # Expect запрещён: curl_cffi иначе отправит `expect: ` по HTTP/2.
        for key in [k for k, v in headers.items()
                    if v is None or not str(v).strip()]:
            headers.pop(key, None)
        # Cookie policy is bound to the URL and the effective Authorization
        # after caller overrides/fallbacks have been resolved, not to stale
        # client state or a header value that will not actually be sent.
        self._prune_native_cookies(url, auth)
        kwargs.pop("allow_redirects", None)
        cookie_header_present = bool(str(headers.get("Cookie") or "").strip())
        request_cookie_names = []
        request_cookie_present = cookie_header_present
        try:
            from . import http_log as _http_log
            cookie_sources = [kwargs.get("cookies")]
            if not suppress_cookie_jar:
                cookie_sources.append(getattr(self.private, "cookies", None))
            request_cookie_names = _http_log._cookie_names_from_sources(
                headers, *cookie_sources, url=url)
            request_cookie_present = bool(request_cookie_names)
        except Exception:  # noqa: BLE001
            request_cookie_names = []
            request_cookie_present = cookie_header_present
        if auth_mode not in {"cookie", "igt2", "bearer", "none"}:
            if self._has_active_igt2_authorization(auth):
                auth_mode = "igt2"
            elif auth:
                auth_mode = "bearer"
            else:
                auth_mode = "none"
        request_auth_metadata = {
            "auth_mode": auth_mode,
            "request_cookie_names": list(request_cookie_names),
            "has_sessionid": any(
                str(name).strip().lower() == "sessionid"
                for name in request_cookie_names),
            "cookie_jar_suppressed": bool(suppress_cookie_jar),
        }
        self._kraken_last_request_auth_metadata = dict(request_auth_metadata)

        # IosSession merges its persistent header/cookie jars with per-request
        # headers. Temporarily remove only auth/cookie state forbidden for this
        # mode, then restore it (plus any Set-Cookie updates) after the request.
        transport_lock = getattr(self.private, "_lock", None)
        if not (callable(getattr(transport_lock, "__enter__", None))
                and callable(getattr(transport_lock, "__exit__", None))):
            transport_lock = nullcontext()
        private_headers = getattr(self.private, "headers", None)
        removed_private_headers = []
        cookie_jar = getattr(self.private, "cookies", None)
        cookie_snapshot = (self._snapshot_cookie_jar(cookie_jar)
                           if suppress_cookie_jar else None)
        response = None
        try:
            with transport_lock:
                if private_headers is not None and drop_private_headers:
                    for key in tuple(private_headers):
                        low = str(key).strip().lower()
                        if (low in drop_private_headers
                                or ("ig-u-*" in drop_private_headers
                                    and low.startswith("ig-u-"))):
                            try:
                                removed_private_headers.append(
                                    (key, private_headers.pop(key)))
                            except Exception:  # noqa: BLE001
                                pass
                if suppress_cookie_jar:
                    self._clear_cookie_jar(cookie_jar)
                outgoing_json = kwargs.get("json")
                if outgoing_json is not None:
                    kwargs["json"] = normalize_request_payload(
                        outgoing_json, encoding="json")
                else:
                    outgoing_data = kwargs.get("data")
                    outgoing_content_type = str(
                        headers.get("Content-Type") or "").lower()
                    if (isinstance(outgoing_data, (Mapping, list, tuple))
                            and (not outgoing_content_type
                                 or "application/x-www-form-urlencoded"
                                 in outgoing_content_type)):
                        kwargs["data"] = normalize_request_payload(
                            outgoing_data, encoding="form")
                transport_kwargs = dict(kwargs)
                # Tell IosSession's wire tracer when this request intentionally
                # bypasses its cookie jar; an unused stored cookie is not an
                # outbound Cookie header and must not appear as sent telemetry.
                transport_kwargs["_kraken_cookie_jar_suppressed"] = bool(
                    suppress_cookie_jar)
                # The NativeIosClient error path below writes the single
                # complete structured HTTP failure record.
                transport_kwargs["_kraken_defer_http_error_log"] = True
                try:
                    response = self.private.request(
                        method, url, headers=headers,
                        allow_redirects=False, **transport_kwargs)
                finally:
                    response_status_for_cookie = 0
                    try:
                        response_status_for_cookie = int(
                            getattr(response, "status_code", 0) or 0)
                    except (TypeError, ValueError):
                        pass
                    preserve_rejected_avatar_cookies = bool(
                        avatar_bind_snapshot is not None
                        and response_status_for_cookie == 400)
                    fresh_cookie_snapshot = (
                        self._snapshot_cookie_jar(cookie_jar)
                        if suppress_cookie_jar else None)
                    if suppress_cookie_jar:
                        self._clear_cookie_jar(cookie_jar)
                        self._restore_cookie_jar_snapshot(
                            cookie_jar, cookie_snapshot)
                        if not preserve_rejected_avatar_cookies:
                            self._restore_cookie_jar_snapshot(
                                cookie_jar, fresh_cookie_snapshot)
                    if private_headers is not None:
                        for old_key, old_value in removed_private_headers:
                            exists = any(
                                str(key).strip().lower()
                                == str(old_key).strip().lower()
                                for key in private_headers)
                            if not exists:
                                try:
                                    private_headers[old_key] = old_value
                                except Exception:  # noqa: BLE001
                                    pass
            try:
                response._kraken_request_auth_mode = auth_mode
                response._kraken_request_cookie_present = (
                    request_cookie_present)
                response._kraken_request_cookie_names = list(
                    request_cookie_names)
                response._kraken_request_has_sessionid = bool(
                    request_auth_metadata["has_sessionid"])
                response._kraken_request_cookie_jar_suppressed = bool(
                    suppress_cookie_jar)
            except Exception:  # noqa: BLE001
                pass
            self._kraken_last_request_auth_metadata = dict(
                request_auth_metadata)
        except RedirectResponseError as exc:
            # IosResponse кидает это САМ, до возврата наружу, поэтому
            # `_redirect_error()` ниже для редиректов недостижим. Разбираем
            # категорию здесь и отдаём наружу ошибку с готовой причиной.
            if auth_mode == "igt2":
                self._log_igt2_request_failure(
                    method, path, exc, status=getattr(exc, "status_code", 0))
            self._prune_native_cookies(url, auth)
            try:
                from . import http_log
                safe_location = http_log.mask_secrets(
                    exc.location, max_length=512)
            except Exception:  # noqa: BLE001
                safe_location = "<redirect details redacted>"
            self.private._remember(method, url,
                                   int(exc.status_code), exc.category,
                                   safe_location, 0)
            log.error("Native API redirect (%s): %s", exc.category,
                      safe_location)
            raise NativeRedirectError(exc.category, safe_location,
                                      int(exc.status_code)) from exc
        except Exception as request_error:
            if auth_mode == "igt2":
                self._log_igt2_request_failure(
                    method, path, request_error)
            self._prune_native_cookies(url, auth)
            raise
        status = int(getattr(response, "status_code", 0) or 0)
        self._kraken_last_request_http_status = status
        endpoint = str(path or "")
        # Keep response state context on failures too: Instagram may refresh a
        # valid Authorization on a 4xx/403 before the control current_user GET.
        try:
            response._kraken_request_url = url
            response._kraken_request_authorization = auth
        except Exception:  # noqa: BLE001
            pass
        raw_response_body = str(getattr(response, "text", "") or "")
        # This bounded copy feeds auxiliary TLS lines/cache and the short
        # HTTP 400 task step. The structured failure entry below re-reads and
        # masks the response without this display cap.
        try:
            from . import http_log
            if status == 400:
                diagnostics = http_log.http_error_diagnostics_summary(
                    raw_response_body, url=url, http_status=status)
                if http_log.is_change_profile_picture_url(url):
                    summary = http_log.change_profile_picture_response_summary(
                        raw_response_body, url=url, http_status=status)
                    summary["http_error_diagnostics"] = diagnostics
                elif http_log.is_profile_edit_url(url):
                    summary = http_log.profile_edit_response_summary(
                        raw_response_body, url=url, http_status=status)
                    summary["http_error_diagnostics"] = diagnostics
                else:
                    summary = diagnostics
                safe_response_body = json.dumps(
                    summary, ensure_ascii=False, separators=(",", ":"))
            elif http_log.is_change_profile_picture_url(url):
                safe_response_body = json.dumps(
                    http_log.change_profile_picture_response_summary(
                        raw_response_body, url=url, http_status=status),
                    ensure_ascii=False, separators=(",", ":"))
            elif http_log.is_profile_edit_url(url):
                safe_response_body = json.dumps(
                    http_log.profile_edit_response_summary(
                        raw_response_body, url=url, http_status=status),
                    ensure_ascii=False, separators=(",", ":"))
            else:
                safe_response_body = http_log.mask_secrets(
                    http_log.mask_trace_text(raw_response_body),
                    max_length=8192)
        except Exception:  # noqa: BLE001
            safe_response_body = "<response redacted>"
        if is_native_configure_post:
            has_csrf = bool(str(headers.get("x-csrftoken") or "").strip())
            log.info("configure_to_clips response HTTP %s upload_id=%s "
                     "x-csrftoken=%s body=%s",
                     status, configure_upload_id or "<unknown>",
                     "present" if has_csrf else "absent", safe_response_body)
        is_reels_endpoint = ("rupload_" in endpoint.lower()
                             or "configure_to_clips" in endpoint.lower())
        avatar_bind_http_400 = bool(
            avatar_bind_snapshot is not None and status == 400)
        avatar_failure_reason = ""
        avatar_ig_status = ""
        if avatar_bind_http_400:
            from . import http_log
            avatar_failure_reason = (
                http_log.change_profile_picture_failure_reason(
                    raw_response_body, url=url, http_status=status))
            avatar_ig_status = self._avatar_ig_status(
                http_log._json_parse(raw_response_body))
            self._kraken_avatar_update_status = "failed"
            self._kraken_avatar_update_reason = avatar_failure_reason
            self._kraken_avatar_ig_status = avatar_ig_status
            http_log.trace_event(
                "avatar.update_result", route="change_profile_picture",
                http_status=status, avatar_update_status="failed",
                ig_status=avatar_ig_status, reason=avatar_failure_reason)
            self._restore_avatar_bind_state(avatar_bind_snapshot)
        if status == 400:
            # Avatar binding failures carry an explicit, safe failed result;
            # other HTTP 400 steps retain their existing diagnostic format.
            try:
                step = getattr(self, "_kraken_step", None)
                if callable(step):
                    if avatar_bind_http_400:
                        step("avatar_update_status=failed · "
                             f"reason={avatar_failure_reason}",
                             "profile", "warn")
                    else:
                        safe_path = http_log.safe_endpoint_label(url)
                        step(f"HTTP 400 {method} {safe_path}: "
                             f"{safe_response_body[:500]}", "http", "warn")
            except Exception:  # noqa: BLE001
                pass

        redirect_error = _redirect_error(response)
        html_error = _html_error(response)

        def native_http_error(message=None):
            error = NativeHttpError(response, message)
            if is_rupload_post:
                try:
                    error._kraken_rupload_endpoint = endpoint
                except Exception:  # noqa: BLE001
                    pass
            if avatar_bind_http_400:
                try:
                    error.avatar_update_status = "failed"
                    error.avatar_update_reason = avatar_failure_reason
                    error.avatar_ig_status = avatar_ig_status
                    error._kraken_endpoint = endpoint
                    error._kraken_request_path = endpoint
                except Exception:  # noqa: BLE001
                    pass
            return error

        if status >= 400:
            if avatar_bind_http_400:
                # Roll back auth/cookies/routing changes for the rejected bind,
                # but retain a valid response-issued WWW-Claim.
                try:
                    self._sync(response, claim_only=True)
                except Exception as exc:  # noqa: BLE001
                    log.debug("avatar HTTP 400 WWW-Claim sync skipped: %s",
                              type(exc).__name__)
            else:
                # Other failures retain the existing response-state sync policy.
                try:
                    self._sync(response)
                except Exception as exc:  # noqa: BLE001
                    log.debug("native error response state sync skipped: %s",
                              type(exc).__name__)
                self._prune_native_cookies(url, auth)
            self.private._remember(method, endpoint, status, "http_error",
                                   safe_response_body[:200], response.http_version)
            self._diag_line(method, endpoint, headers, response,
                            body_size=rupload_body_size)
            if auth_mode == "igt2":
                self._log_igt2_request_failure(
                    method, endpoint, response, status=status)
            if redirect_error:
                raise native_http_error(redirect_error)
            if html_error:
                raise native_http_error(html_error)
            raise native_http_error()

        if redirect_error:
            if auth_mode == "igt2":
                self._log_igt2_request_failure(
                    method, endpoint, response, status=status)
            self._prune_native_cookies(url, auth)
            kind = "checkpoint" if "чекпоинт" in redirect_error else "session_error"
            self.private._remember(method, response.url, status, kind,
                                   redirect_error, response.http_version)
            if is_reels_endpoint:
                log.error("Native API HTTP %s %s %s · raw Instagram response=%s",
                          status, method, endpoint, safe_response_body)
                self._diag_line(method, endpoint, headers, response,
                                body_size=rupload_body_size)
            raise native_http_error(redirect_error)

        if html_error:
            if auth_mode == "igt2":
                self._log_igt2_request_failure(
                    method, endpoint, response, status=status)
            if is_reels_endpoint:
                self._prune_native_cookies(url, auth)
                log.error("Native API HTTP %s %s %s · raw Instagram response=%s",
                          status, method, endpoint, safe_response_body)
                self._diag_line(method, endpoint, headers, response,
                                body_size=rupload_body_size)
            raise native_http_error(html_error)

        # IGT:2 is the native authentication credential. Keep only the
        # technical-cookie allowlist; _sync prunes sessionid/browser cookies
        # before the next API or rupload request.
        self._sync(response)
        # Instagram can encode a login challenge in an HTTP 200 JSON body.
        # Catch it at the native transport boundary so every API consumer
        # (current_user, warmup, rupload, configure, etc.) sees the same
        # structured failure instead of treating it as an empty success.
        try:
            payload = response.json()
        except Exception:  # noqa: BLE001
            payload = None
        if isinstance(payload, dict):
            from .engines.base import _has_challenge_response
            if _has_challenge_response(payload):
                try:
                    from . import http_log as _http_log
                    if _http_log.is_profile_edit_url(url):
                        safe_payload = json.dumps(
                            _http_log.profile_edit_response_summary(
                                response.text, url=url, http_status=status),
                            ensure_ascii=False, separators=(",", ":"))
                    else:
                        safe_payload = _http_log.mask_trace_text(payload)
                except Exception:  # noqa: BLE001
                    safe_payload = "<challenge payload redacted>"
                error = NativeHttpError(
                    response,
                    f"Instagram challenge response: {safe_payload[:300]}")
                if auth_mode == "igt2":
                    self._log_igt2_request_failure(
                        method, endpoint, response, status=status)
                try:
                    error._kraken_last_json = payload
                except Exception:  # noqa: BLE001
                    pass
                raise error
        # 202 у configure_to_clips означает, что обработка медиа ещё не
        # завершена. Передаём его как response-bearing exception, чтобы
        # ios_upload.publish_reels мог применить bounded transcode retry;
        # в остальных native endpoints 202 остаётся обычным успешным ответом.
        if (status == 202 and method.upper() == "POST"
                and "configure_to_clips" in endpoint):
            self.private._remember(method, endpoint, status,
                                   "transcode_pending",
                                   safe_response_body[:200],
                                   response.http_version)
            raise NativeHttpError(response)
        return response

    def _known_proxy_exit_ip(self) -> str:
        """Return a known egress IP from this transport or proxy check cache."""
        try:
            from . import http_log
            account = getattr(self, "account", {}) or {}
            state = getattr(self, "state", {}) or {}
            account = account if isinstance(account, dict) else {}
            state = state if isinstance(state, dict) else {}
            private = getattr(self, "private", None)
            candidates = (
                getattr(private, "exit_ip", ""),
                getattr(private, "last_ip", ""),
                account.get("proxy_exit_ip"),
                account.get("exit_ip"),
                account.get("proxy_ip"),
                account.get("last_ip"),
                state.get("proxy_exit_ip"),
                state.get("exit_ip"),
                state.get("proxy_ip"),
            )
            for candidate in candidates:
                exit_ip = http_log._normalize_exit_ip(candidate)
                if exit_ip:
                    return exit_ip
        except Exception:  # noqa: BLE001
            pass
        return ""

    def _diag_line(self, method: str, path: str, headers, response,
                   *, body_size: int | None = None) -> str:
        """
        Одна строка диагностики неудачного запроса.

        Зачем: при «GET current_user проходит, а POST set_biography → 403
        login_required» в логе задания не было ни языка, ни признака
        Authorization, ни IP прокси — причину приходилось угадывать.
        Строка идёт и в файл лога, и в ленту событий (через http_log с
        force=True: диагностика важнее тумблера «подробные логи»), поэтому
        её видно и на вкладке «Логи».

        Секреты (Bearer, куки) не печатаются: только факт их наличия.
        """
        url = self.build_url(path)
        proxy = getattr(self.private, "proxy", "") or ""
        http_log_module = None
        try:
            from . import http_log
            http_log_module = http_log
            exit_ip = self._known_proxy_exit_ip()
            proxy_address = http_log._clean_proxy(proxy) if proxy else "—"
        except Exception:  # noqa: BLE001
            exit_ip = ""
            proxy_address = "—"

        def hvalue(source, name: str) -> str:
            return _header_value_case_insensitive(source, name)

        def private_header_state(name: str) -> str:
            return "present" if hvalue(headers, name) else "absent"

        auth = (hvalue(headers, "Authorization")
                or hvalue(self.headers, "Authorization"))
        # Исходящие заголовки — отдельной строкой и в лог, и в диагностике:
        # именно их не было видно, когда GET проходил, а POST получал
        # login_required. Bearer/cookie не раскрываем, WWW-Claim маскируем.
        is_rupload = "rupload_" in str(path).lower()
        cookie_sessionid = False
        has_igt2_sessionid = False
        try:
            from . import ios_session as _ios_session
            has_igt2_sessionid = _ios_session.has_igt2_sessionid(auth)
        except Exception:  # noqa: BLE001
            pass
        rur_value = ""
        claim_value = hvalue(headers, "X-IG-WWW-Claim")
        try:
            from . import ios_session as _ios_session
            request_claim = _ios_session.normalize_www_claim(claim_value)
            request_claim_kind = _ios_session.classify_www_claim(request_claim)
        except Exception:  # noqa: BLE001
            request_claim = claim_value if claim_value == "0" else ""
            request_claim_kind = "zero" if request_claim else "missing"
        claim_present = request_claim_kind in {"zero", "hmac", "other"}
        claim_masked = (
            f"present(masked,len={len(request_claim)})"
            if request_claim_kind in {"hmac", "other"} else
            "zero" if request_claim_kind == "zero" else
            "invalid" if claim_value else "absent")
        claim_response_metadata = getattr(
            response, "_kraken_www_claim_metadata", None)
        if not isinstance(claim_response_metadata, dict):
            try:
                saved_claim = _ios_session.www_claim_from_sources(
                    getattr(self, "state", {}) or {},
                    getattr(self, "account", {}) or {},
                    getattr(self, "headers", {}))
                claim_response_metadata = _www_claim_response_metadata(
                    response, saved_value=saved_claim)
            except Exception:  # noqa: BLE001
                claim_response_metadata = {
                    "www_claim_kind": "missing",
                    "www_claim_action": "unchanged",
                    "fresh_www_claim_present": False,
                }
        # The request summary describes the outgoing/current claim. Fresh
        # response classification/action and its digest are also available in
        # response_set_header_states from the transport trace.
        claim_kind = request_claim_kind
        request_claim_digest = ""
        if request_claim_kind in {"hmac", "other"}:
            import hashlib
            request_claim_digest = hashlib.sha256(
                request_claim.encode("utf-8", errors="replace")).hexdigest()[:12]
        rupload_params_raw = hvalue(headers, "X-Instagram-Rupload-Params")
        cookie_header = hvalue(headers, "Cookie")
        igt2_cookie_free = bool(
            is_rupload and not cookie_header.strip()
            and auth.lower().startswith("bearer igt:2:"))
        request_cookie_present = getattr(
            response, "_kraken_request_cookie_present", None)
        if request_cookie_present is None:
            request_cookie_present = bool(cookie_header.strip())
            if not igt2_cookie_free:
                try:
                    from . import http_log as _http_log
                    request_cookie_present = request_cookie_present or (
                        _http_log.has_cookie(self.private.cookies, url))
                except Exception:  # noqa: BLE001
                    pass
        cookie_jar_suppressed = getattr(
            response, "_kraken_request_cookie_jar_suppressed", None)
        request_cookie_jar = self.private.cookies
        if (cookie_jar_suppressed is True or igt2_cookie_free
                or (is_rupload and hasattr(
                    response, "_kraken_request_cookie_present"))):
            # The NativeIosClient records when the selected auth route
            # suppressed its jar; restored session state is not a wire cookie.
            request_cookie_jar = None
        try:
            from . import http_log as _http_log
            cookie_sessionid = _http_log.has_cookie(
                request_cookie_jar, url, "sessionid")
        except Exception:  # noqa: BLE001
            cookie_sessionid = False
        cookie_sessionid = cookie_sessionid or any(
            part.partition("=")[0].strip().lower() == "sessionid"
            and bool(part.partition("=")[2].strip())
            for part in cookie_header.split(";") if "=" in part)
        auth_mode = str(getattr(response, "_kraken_request_auth_mode", "") or "")
        if not auth_mode:
            if auth.lower().startswith("bearer igt:2:"):
                auth_mode = "igt2"
            elif cookie_header.strip():
                auth_mode = "cookie"
            else:
                auth_mode = "bearer" if auth else "none"

        def response_header_value(name: str) -> str:
            raw_value = _response_header_value(response, name)
            # Preserve the standard, non-secret WWW-Authenticate challenge
            # grammar (e.g. ``Bearer realm=upload``); mask any opaque token or
            # credential-shaped value in all other response-header content.
            safe_realm = bool(
                name.lower() == "www-authenticate"
                and re.fullmatch(
                    r"(?i)\s*[a-z][a-z0-9_-]*\s+realm\s*=\s*"
                    r"(?:\"[^\"\r\n]{0,160}\"|"
                    r"'[^'\r\n]{0,160}'|[A-Za-z0-9._:/-]{1,160})"
                    r"(?:\s*,\s*charset\s*=\s*[A-Za-z0-9_-]{1,24})?\s*",
                    raw_value))
            if not safe_realm and http_log_module:
                raw_value = http_log_module.mask_secrets(raw_value)
            text = " ".join(str(raw_value or "").split())
            return text[:240] + ("…" if len(text) > 240 else "")

        response_debug = response_header_value("x-fb-debug") or "—"
        response_authenticate = response_header_value("www-authenticate") or "—"
        response_content_type = response_header_value("content-type") or "—"
        try:
            rupload_params = (http_log_module.mask_secrets(rupload_params_raw)
                              if http_log_module else rupload_params_raw)
        except Exception:  # noqa: BLE001
            rupload_params = "<redacted>" if rupload_params_raw else ""
        rur_value = hvalue(headers, "ig-u-rur")
        rupload_field_names = {
            "has_rupload_offset": "offset",
            "has_rupload_entity_length": "x-entity-length",
            "has_rupload_entity_name": "x-entity-name",
            "has_rupload_entity_type": "x-entity-type",
            "has_rupload_expect": "expect",
        }
        header_names = {str(key).strip().lower() for key in headers}
        rupload_presence = {
            flag: name in header_names
            for flag, name in rupload_field_names.items()
        } if is_rupload else {}
        diagnostic_context = ({
            "auth_mode": auth_mode,
            "has_cookie": bool(request_cookie_present),
            "response_x_fb_debug": response_debug,
            "response_www_authenticate": response_authenticate,
            "response_content_type": response_content_type,
            "has_cookie_sessionid": cookie_sessionid,
            "has_igt2_sessionid": has_igt2_sessionid,
            "has_www_claim": claim_present,
            "www_claim_masked": claim_masked,
            "www_claim_kind": claim_kind,
            "www_claim_action": str(claim_response_metadata.get(
                "www_claim_action") or "unchanged"),
            "fresh_www_claim_present": bool(claim_response_metadata.get(
                "fresh_www_claim_present")),
            "www_claim_length": (len(request_claim)
                                  if request_claim_kind in {"hmac", "other"}
                                  else None),
            "www_claim_sha256_prefix": request_claim_digest or None,
            "ig-u-rur": rur_value,
            "rupload_body_bytes": body_size,
            "rupload_params": rupload_params,
            "request_user_agent": hvalue(headers, "User-Agent"),
            "request_accept_language": hvalue(headers, "Accept-Language"),
            "request_x_ig_app_id": hvalue(headers, "X-IG-App-ID"),
            "request_x_ig_device_id": private_header_state("X-IG-Device-ID"),
            "request_x_ig_family_device_id": private_header_state(
                "X-IG-Family-Device-ID"),
            "request_x_mid": private_header_state("X-MID"),
            "request_ig_u_ds_user_id": private_header_state(
                "ig-u-ds-user-id"),
            "request_x_entity_type": hvalue(headers, "X-Entity-Type"),
            "request_x_entity_name": hvalue(headers, "X-Entity-Name"),
            "request_x_entity_length": hvalue(headers, "X-Entity-Length"),
            "request_offset": hvalue(headers, "Offset"),
            **rupload_presence,
        } if is_rupload else None)
        rupload_presence_line = (
            "rupload header presence["
            + ", ".join(
                f"{name}={rupload_presence[flag]}"
                for flag, name in rupload_field_names.items())
            + "]"
        ) if is_rupload else ""

        rupload_fields_line = (
            f"User-Agent={hvalue(headers, 'User-Agent') or '—'} · "
            f"accept-language={hvalue(headers, 'Accept-Language') or '—'} · "
            f"x-ig-app-id={hvalue(headers, 'X-IG-App-ID') or '—'} · "
            f"x-ig-device-id={private_header_state('X-IG-Device-ID')} · "
            f"x-ig-family-device-id={private_header_state('X-IG-Family-Device-ID')} · "
            f"x-mid={private_header_state('X-MID')} · "
            f"ig-u-ds-user-id={private_header_state('ig-u-ds-user-id')} · "
            f"x-entity-type={hvalue(headers, 'X-Entity-Type') or '—'} · "
            f"x-entity-name={hvalue(headers, 'X-Entity-Name') or '—'} · "
            f"x-entity-length={hvalue(headers, 'X-Entity-Length') or '—'} · "
            f"offset={hvalue(headers, 'Offset') or '—'}"
        ) if is_rupload else ""
        rupload_debug_line = (
            f"auth_mode={auth_mode} · "
            f"Cookie={'present' if request_cookie_present else 'absent'} · "
            f"rupload_body_bytes={body_size if body_size is not None else 'unknown'} · "
            f"has_igt2_sessionid={has_igt2_sessionid} · "
            f"www_claim_kind={claim_kind} · "
            f"x-instagram-rupload-params={rupload_params or '—'} · "
            f"x-ig-www-claim={claim_masked} · "
            f"response_headers[x-fb-debug={response_debug}, "
            f"www-authenticate={response_authenticate}, "
            f"content-type={response_content_type}]"
        ) if is_rupload else ""
        response_url = str(getattr(response, "url", "") or url)
        try:
            response_status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            response_status = 0
        avatar_bind_http_400 = bool(
            response_status == 400 and http_log_module is not None
            and (http_log_module.is_change_profile_picture_url(response_url)
                 or http_log_module.is_change_profile_picture_url(url)))
        cookie_names_for_log = []
        try:
            from . import http_log
            cookie_names_for_log = http_log._cookie_names_from_sources(
                headers, request_cookie_jar, url=url)
            diagnostic_url = (http_log.safe_endpoint_url(url)
                              if response_status == 400 else url)
            outgoing = http_log.request_line(
                method, diagnostic_url, headers, proxy=proxy,
                status=response_status, cookie_jar=request_cookie_jar,
                exit_ip=exit_ip,
                redact_private_values=avatar_bind_http_400)
        except Exception:  # noqa: BLE001
            outgoing = ""
        raw_response_body = str(getattr(response, "text", "") or "")
        if http_log_module:
            diagnostic_context = dict(diagnostic_context or {})
            diagnostic_context["response_set_header_states"] = (
                http_log_module.response_set_header_states(
                    _response_headers(response), authorization_before=auth))
            response_diagnostics = (
                http_log_module.http_error_diagnostics_summary(
                    raw_response_body, url=response_url,
                    http_status=response_status)
                if response_status == 400 else
                http_log_module.response_diagnostics_summary(
                    raw_response_body, url=response_url,
                    http_status=response_status))
            if response_diagnostics is not None:
                diagnostic_context["response_diagnostics"] = response_diagnostics
        full_failure = (response_status >= 400
                        or response_status in {301, 302, 303, 307, 308})
        try:
            if response_status == 400 and http_log_module:
                diagnostics = http_log_module.http_error_diagnostics_summary(
                    raw_response_body, url=response_url,
                    http_status=response_status)
                if (http_log_module.is_change_profile_picture_url(response_url)
                        or http_log_module.is_change_profile_picture_url(url)):
                    avatar_url = (response_url
                                  if http_log_module.is_change_profile_picture_url(response_url)
                                  else url)
                    summary = http_log_module.change_profile_picture_response_summary(
                        raw_response_body, url=avatar_url,
                        http_status=response_status)
                    summary["http_error_diagnostics"] = diagnostics
                elif (http_log_module.is_profile_edit_url(response_url)
                      or http_log_module.is_profile_edit_url(url)):
                    profile_url = (response_url
                                   if http_log_module.is_profile_edit_url(response_url)
                                   else url)
                    summary = http_log_module.profile_edit_response_summary(
                        raw_response_body, url=profile_url,
                        http_status=response_status)
                    summary["http_error_diagnostics"] = diagnostics
                else:
                    summary = diagnostics
                safe_response_body = json.dumps(
                    summary, ensure_ascii=False, separators=(",", ":"))
            elif (http_log_module
                    and (http_log_module.is_change_profile_picture_url(response_url)
                         or http_log_module.is_change_profile_picture_url(url))):
                avatar_url = (response_url
                              if http_log_module.is_change_profile_picture_url(response_url)
                              else url)
                safe_response_body = json.dumps(
                    http_log_module.change_profile_picture_response_summary(
                        raw_response_body, url=avatar_url,
                        http_status=response_status),
                    ensure_ascii=False, separators=(",", ":"))
            elif (http_log_module
                    and (http_log_module.is_profile_edit_url(response_url)
                         or http_log_module.is_profile_edit_url(url))):
                profile_url = (response_url
                               if http_log_module.is_profile_edit_url(response_url)
                               else url)
                safe_response_body = json.dumps(
                    http_log_module.profile_edit_response_summary(
                        raw_response_body, url=profile_url,
                        http_status=response_status),
                    ensure_ascii=False, separators=(",", ":"))
            else:
                safe_response_body = (http_log_module.mask_secrets(
                    raw_response_body,
                    max_length=None if full_failure else 8192)
                    if http_log_module else "<response redacted>")
        except Exception:  # noqa: BLE001
            safe_response_body = "<response redacted>"
        def routing_header_for_log(name: str) -> str:
            value = hvalue(headers, name)
            low = str(name or "").strip().lower()
            if low in {"ig-u-rur", "x-mid", "ig-u-ds-user-id",
                       "x-ig-device-id", "x-ig-family-device-id"}:
                return "present" if value else "absent"
            if avatar_bind_http_400:
                return "present" if value else "НЕТ"
            return value or "НЕТ"

        # Secondary human-readable TLS summary only: keep the ordinary
        # diagnostic body short, and never include raw HTTP 400 payloads.
        diagnostic_path = (
            http_log_module.safe_endpoint_label(response_url or url)
            if response_status == 400 and http_log_module else path)
        line = (
            f"HTTP {response.status_code} {method} {diagnostic_path} · "
            + (outgoing + " · " if outgoing else "")
            + (rupload_presence_line + " · " if rupload_presence_line else "")
            + (rupload_fields_line + " · " if rupload_fields_line else "")
            + (rupload_debug_line + " · " if rupload_debug_line else "")
            + f"Accept-Language={hvalue(headers, 'Accept-Language') or '—'} · "
            f"X-IG-App-Locale={hvalue(headers, 'X-IG-App-Locale') or '—'} · "
            f"X-IG-Device-Locale={hvalue(headers, 'X-IG-Device-Locale') or '—'} · "
            f"X-IG-Timezone-Offset={hvalue(headers, 'X-IG-Timezone-Offset') or '—'} · "
            f"Authorization={'есть' if auth else 'НЕТ'} · "
            f"X-IG-App-ID={hvalue(headers, 'X-IG-App-ID') or '—'} · "
            f"X-IG-WWW-Claim={claim_masked} · "
            f"www_claim_kind={claim_kind} · "
            f"X-MID={routing_header_for_log('X-MID')} · "
            f"ig-u-ds-user-id={routing_header_for_log('ig-u-ds-user-id')} · "
            f"ig-u-rur={routing_header_for_log('ig-u-rur')} · "
            f"IP прокси={exit_ip or '—'} · "
            f"шлюз прокси={proxy_address} · "
            f"cookies={cookie_names_for_log} · "
            f"тело={safe_response_body[:400]}"
        )
        log.error("%s", line)
        try:
            from . import http_log
            # В подробный лог идут ОБА набора: исходящие заголовки (что ушло)
            # и ответ при 4xx/5xx; sensitive response fields are redacted.
            record_url = (http_log.safe_endpoint_url(url)
                          if response_status == 400 else url)
            http_log.record(method, record_url, proxy=proxy, exit_ip=exit_ip,
                            status=int(response.status_code),
                            headers=dict(headers or {}),
                            body=safe_response_body, force=True,
                            context=diagnostic_context)
        except Exception:  # noqa: BLE001
            pass
        return line

    # Заголовки, которые Instagram ВЫДАЁТ в ответ на current_user и которые
    # обязаны быть в состоянии клиента. В дампе сессии `www_claim` бывает
    # пустым (`""`), а без свежего claim/мids POST отвечает login_required.
    _STATE_RESPONSE_HEADERS = (
        ("ig-set-authorization", "authorization", "Authorization"),
        ("x-ig-set-authorization", "authorization", "Authorization"),
        ("ig-set-www-claim", "www_claim", "X-IG-WWW-Claim"),
        ("x-ig-set-www-claim", "www_claim", "X-IG-WWW-Claim"),
        ("ig-www-claim", "www_claim", "X-IG-WWW-Claim"),
        ("x-ig-www-claim", "www_claim", "X-IG-WWW-Claim"),
        ("ig-set-x-mid", "mid", "X-MID"),
        ("x-ig-set-x-mid", "mid", "X-MID"),
        ("ig-set-ig-u-ds-user-id", "ds_user_id", "ig-u-ds-user-id"),
        ("x-ig-set-ig-u-ds-user-id", "ds_user_id", "ig-u-ds-user-id"),
        ("ig-set-ig-u-rur", "rur", "ig-u-rur"),
        ("x-ig-set-ig-u-rur", "rur", "ig-u-rur"),
        ("ig-set-u-rur", "rur", "ig-u-rur"),
        ("x-ig-set-u-rur", "rur", "ig-u-rur"),
        ("ig-set-ig-u-shbid", "shbid", "ig-u-shbid"),
        ("x-ig-set-ig-u-shbid", "shbid", "ig-u-shbid"),
        ("ig-set-ig-u-shbts", "shbts", "ig-u-shbts"),
        ("x-ig-set-ig-u-shbts", "shbts", "ig-u-shbts"),
        ("ig-set-ig-u-ig-direct-region-hint", "direct_region_hint",
         "ig-u-ig-direct-region-hint"),
        ("x-ig-set-ig-u-ig-direct-region-hint", "direct_region_hint",
         "ig-u-ig-direct-region-hint"),
    )

    def _capture_state_headers(self, response) -> dict:
        """
        Переносит ig-set-* заголовки ОТВЕТА current_user в состояние клиента.

        Сохраняем все свежие routing-заголовки current_user (включая
        authorization и полный набор ig-u-*), чтобы их использовали rupload
        и последующие запуски. Пустые/невалидные значения игнорируем.
        """
        headers = _response_headers(response)
        account_record = getattr(self, "account", None)
        if not isinstance(account_record, dict):
            account_record = None
        account_source = account_record if account_record is not None else {}
        saved: dict[str, str] = {}
        db_patch: dict[str, str] = {}
        for src, state_key, header_name in self._STATE_RESPONSE_HEADERS:
            if state_key == "www_claim":
                present, raw_claim, matched_name = _response_header_entry(
                    response, src)
                if not present:
                    continue
                try:
                    from . import ios_session as _ios_session
                    saved_claim = _ios_session.www_claim_from_sources(
                        self.state, account_source, self.headers,
                        getattr(self.private, "headers", None))
                    value, action = _ios_session.www_claim_response_update(
                        raw_claim, saved_claim, header_present=True)
                    metadata = _www_claim_response_metadata(
                        response, saved_value=saved_claim, present=True,
                        raw_value=raw_claim, matched_name=matched_name,
                        action=action, effective_value=value)
                    try:
                        response._kraken_www_claim_metadata = metadata
                    except Exception:  # noqa: BLE001
                        pass
                    if action != "updated" or not value:
                        continue
                except Exception:  # noqa: BLE001
                    continue
            else:
                value = _header_value_case_insensitive(headers, src)
                if not value:
                    continue
            if state_key == "authorization":
                try:
                    from . import ios_session as _ios_session
                    if not _ios_session.is_valid_ig_authorization(value):
                        continue
                    value = _normalize_valid_ig_authorization(value)
                except Exception:  # noqa: BLE001
                    continue
                if not value:
                    continue
            if state_key == "rur":
                value = _normalize_ig_rur(value)
            saved[state_key] = value
            self.state[state_key] = value
            self.headers[header_name] = value
            db_patch[header_name] = value
            if state_key == "authorization" and account_record is not None:
                account_record["ios_token"] = value
            if state_key == "www_claim":
                if account_record is not None:
                    account_record["www_claim"] = value
                self.state.pop("x-ig-www-claim", None)
            if state_key == "ds_user_id":
                self.state["ig-u-ds-user-id"] = value
                self.user_id = value
                self.uuids["ds_user_id"] = value
        if db_patch:
            # IosSession normally persists these in its response hook. Keep
            # this explicit capture as a fallback for alternate transports.
            self._on_state_update(db_patch)
            try:
                self.private.headers.update(db_patch)
            except Exception:  # noqa: BLE001
                pass
            try:
                self._save_state()
            except Exception:  # noqa: BLE001
                pass
        return saved

    def get_current_user(self):
        # A rupload 403 may be a header-auth conflict rather than an expired
        # account. Keep a short-lived proof of life from this exact iOS client;
        # ApiEngine refreshes it immediately before uploading media.
        self._kraken_current_user_live = False
        self._kraken_current_user_id = ""
        self._kraken_current_user_username = ""
        self._kraken_current_user_checked_at = 0.0
        response = self.request(
            "GET", "/api/v1/accounts/current_user/?edit=true")
        self._capture_state_headers(response)
        payload = response.json()
        user = payload.get("user") if isinstance(payload, dict) else None
        live = bool(isinstance(user, dict)
                    and (user.get("pk") or user.get("username")))
        if live:
            self._kraken_current_user_live = True
            self._kraken_current_user_id = str(user.get("pk") or "").strip()
            self._kraken_current_user_username = str(
                user.get("username") or "").strip()
            self._kraken_current_user_checked_at = time.time()
            try:
                self._cache_current_edit_fields(
                    self._edit_profile_fields_from_user(user))
            except Exception as exc:  # noqa: BLE001
                log.debug("current_user profile snapshot cache skipped: %s",
                          type(exc).__name__)
        return payload

    def _current_csrf_token(self, *args, **kwargs) -> str:
        """Read saved session CSRF, then the live native cookie jar only.

        Positional/keyword legacy arguments are accepted for compatibility but
        deliberately do not provide a CSRF fallback source.
        """
        state = getattr(self, "state", {}) or {}
        csrf = str(state.get("csrf") or "").strip()
        if csrf:
            return csrf

        jar = getattr(getattr(self, "private", None), "cookies", None)
        values = {}
        try:
            getter = getattr(jar, "get_dict", None)
            source = getter() if callable(getter) else jar
            values = self._cookie_values_from_source(source)
        except Exception:  # noqa: BLE001
            values = {}
        csrf = str(values.get("csrftoken") or "").strip()
        if not csrf:
            try:
                direct = getattr(jar, "get", None)
                if callable(direct):
                    csrf = str(direct("csrftoken") or "").strip()
            except Exception:  # noqa: BLE001
                csrf = ""
        return csrf

    def _current_www_claim(self, *sources) -> str:
        """Resolve a real client WWW-Claim or the native wire fallback ``0``."""
        try:
            from . import ios_session as _ios_session
            claim = _ios_session.www_claim_from_sources(
                *sources, getattr(self, "state", {}) or {},
                getattr(self, "account", {}) or {},
                getattr(self, "headers", None),
                getattr(getattr(self, "private", None), "headers", None))
        except Exception:  # noqa: BLE001
            claim = ""
        return str(claim or "0").strip() or "0"

    def _form(self, path, payload, headers=None, *, request_options=None):
        # `signed_body` обязан быть ПОЛНОСТЬЮ URL-кодирован — так делает
        # сама instagrapi (`generate_signature` → `urllib.parse.quote_plus`).
        # Раньше здесь стоял голый `json.dumps`: фигурные скобки, кавычки и
        # двоеточия уходили как есть, Instagram читал такое тело как
        # повреждённую подпись и отвечал 403/400 вместо публикации.
        #
        # Любое POST в /api/v1/ — ТОЛЬКО form-urlencoded с signed_body.
        # `application/json` здесь давал 403 login_required при живом
        # current_user: GET проходил, а следующий POST отвергался.
        # Keep caller-owned payloads untouched; the shared encoder applies
        # scrub_payload immediately before URL-encoding the signed form.
        payload = dict(payload or {})
        # `_uid` — обязательное поле тела: без него Instagram считает
        # запрос «от нового клиента» и отвечает login_required, даже когда
        # заголовки и подпись верны. Значение — ds_user_id из токена.
        uid = str(self.user_id or self.uuids.get("ds_user_id") or "").strip()
        if uid and not str(payload.get("_uid") or "").strip():
            payload["_uid"] = uid
        # Именно urlencode, а не голый json.dumps и не ручной «+»:
        # `#`, `&`, `+` и `%` в описании/био обязаны быть закодированы,
        # иначе Instagram разбирает form-urlencoded иначе и отвечает
        # 400/403. `SIGNATURE.` — префикс подписи, он безопасен.
        body = encode_signed_form(payload)
        req_headers = {}
        # Bearer IGT:2 — источник авторизации. IosSession отдельно передаёт
        # allowlisted same-account native cookies из IGT/KODA; generic web
        # account.cookies сюда не гидрируются. Пустые значения не навязываем:
        # пустой Authorization перекрыл бы тот, что уже стоит в сессии.
        for src, dest in (("Authorization", "Authorization"),
                          ("User-Agent", "User-Agent"),
                          ("X-IG-App-ID", "X-IG-App-ID"),
                          ("X-Bloks-Version-Id", "X-Bloks-Version-Id")):
            value = str(self.headers.get(src) or "").strip()
            if value:
                req_headers[dest] = value
        req_headers["X-IG-App-ID"] = req_headers.get("X-IG-App-ID",
                                                     self.APP_ID)
        req_headers.update(headers or {})
        request_kwargs = dict(request_options or {})
        selected_mode = str(request_kwargs.get("_kraken_auth_mode") or "")
        explicit_cookie_values = request_kwargs.get("_kraken_cookie_values")
        if selected_mode.lower() == "cookie" or request_kwargs.get(
                "_kraken_cookie_auth"):
            if not isinstance(explicit_cookie_values, dict):
                explicit_cookie_values = self._route_cookie_values()
                request_kwargs["_kraken_cookie_values"] = explicit_cookie_values
        csrf = self._current_csrf_token()
        if csrf:
            req_headers["X-CSRFToken"] = csrf
        req_headers["X-IG-WWW-Claim"] = self._current_www_claim(req_headers)
        # Content-Type — не переопределяем: он обязателен и строгий.
        for name in list(req_headers):
            if str(name).strip().lower() == "content-type":
                req_headers.pop(name, None)
        req_headers["Content-Type"] = FORM_CONTENT_TYPE
        return self.request("POST", path, data=body,
                            headers=req_headers, **request_kwargs).json()

    # ── НАТИВНАЯ ЗАГРУЗКА REELS: 3 ЭТАПА, БЕЗ JSON-ИНИЦИАЛИЗАЦИИ ──
    # JSON-настроек загрузки (`POST /upload_settings/{id}` и его перенос на
    # `/rupload_igvideo/{id}` с `content-type=application/json`) в API
    # Instagram НЕТ: этот адрес принимает только бинарные байты медиа.
    # Живой HTTP-лог v2.1.6 это подтвердил дословно: `content-type=application/json`,
    # `x-entity-type=application/json`, `x-entity-length=949` и ПУСТОЙ
    # `x-instagram-rupload-params` → HTTP 403 login_required на каждом POST.
    # Три этапа публикации: бинарный POST видео, бинарный POST обложки,
    # затем POST configure. NativeIosClient отдельно делает лёгкий GET
    # current_user до первого POST; GET на rupload остаётся только resume
    # fallback после сетевого обрыва.

    def _apply_rupload_locale_context(self, headers) -> None:
        """Pin locale/timezone on every native request to the resolved profile."""
        base = CaseInsensitiveDict(getattr(self, "headers", {}) or {})
        locale = self._account_device_locale()
        try:
            country = _proxy_country(getattr(self, "account", {}) or {})
            locale_values = locale_headers(locale, country)
        except Exception:  # noqa: BLE001
            locale_values = {"X-IG-Timezone-Offset": "0"}
        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        private_headers = CaseInsensitiveDict(
            getattr(getattr(self, "private", None), "headers", {}) or {})
        # Startup resolves one authoritative profile before NativeIosClient
        # hydration and stores it on the client. Reuse that exact offset rather
        # than re-reading account metadata here: the API header and account dump
        # may have arrived from different generations of a saved session.
        profile = getattr(self, "_kraken_egress_locale_profile", {}) or {}
        saved_timezone = None
        try:
            from . import ios_session as _ios_session
            saved_timezone = _ios_session.state_headers_from_dump(
                account).get("timezone_offset")
        except Exception:  # noqa: BLE001
            pass
        active_timezone = (base.get("X-IG-Timezone-Offset")
                           or private_headers.get("X-IG-Timezone-Offset"))
        profile_offset = self._profile_timezone_offset()
        if profile_offset is not None:
            timezone_offset = profile_offset
        else:
            timezone_offset = next((offset for value in (
                saved_timezone, state.get("timezone_offset"),
                state.get("resolved_timezone_offset"), active_timezone)
                if (offset := self._validated_timezone_offset(value))
                is not None), None)
            if timezone_offset is None:
                timezone_offset = self._timezone_offset(
                    str(state.get("tz_name") or ""),
                    locale_values.get("X-IG-Timezone-Offset", "0"))
        timezone_offset = str(timezone_offset)
        context = {
            "Accept-Language": self._avatar_accept_language(),
            "X-IG-App-Locale": locale,
            "X-IG-Device-Locale": locale,
            "X-IG-Mapped-Locale": locale,
            "X-IG-Timezone-Offset": str(timezone_offset),
        }
        for name, value in context.items():
            for key in tuple(headers):
                if str(key).strip().lower() == name.lower():
                    headers.pop(key, None)
            if value:
                headers[name] = value

    def _rupload_headers(self, extra: dict | None = None, *,
                         account_locale: bool = False) -> dict:
        """
        Заголовки бинарной загрузки: авторизация и состояние — гарантированы.

        Без этого собирать `Authorization` в каждом шаге вручную — значит
        забыть его на одном из них (и получить 403 именно там). Здесь мы
        берём ТЕ ЖЕ заголовки, что уже стоят в клиенте, и докладываем
        только поля конкретного шага.
        """
        headers: dict[str, str] = {}
        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        state_fallbacks = {
            "Authorization": ("authorization",),
            "User-Agent": ("user_agent",),
            "X-IG-App-ID": ("app_id",),
            "X-IG-Device-ID": ("device_id", "guid", "uuid"),
            "X-IG-Family-Device-ID": ("family_device_id", "family_device"),
            "X-IG-WWW-Claim": ("www_claim", "ig_www_claim",
                                "x-ig-www-claim"),
            "X-MID": ("mid", "x-mid"),
            "ig-u-ds-user-id": ("ig-u-ds-user-id", "ds_user_id",
                                 "user_id"),
            "ig-u-rur": ("ig-u-rur", "rur"),
            "ig-u-shbid": ("ig-u-shbid", "shbid"),
            "ig-u-shbts": ("ig-u-shbts", "shbts"),
            "ig-u-ig-direct-region-hint": ("ig-u-ig-direct-region-hint",
                                            "direct_region_hint"),
        }
        uuid_fallbacks = {
            "X-IG-Device-ID": ("device_id", "guid", "uuid"),
            "X-IG-Family-Device-ID": ("family_device_id", "family_device"),
        }
        uuids = (getattr(self, "uuids", None)
                 or state.get("uuids") or state.get("device_settings") or {})
        if not isinstance(uuids, dict):
            uuids = {}
        for src, dest in (("Authorization", "Authorization"),
                          ("User-Agent", "User-Agent"),
                          ("Accept-Language", "Accept-Language"),
                          ("X-IG-App-ID", "X-IG-App-ID"),
                          ("X-IG-Device-ID", "X-IG-Device-ID"),
                          ("X-IG-Family-Device-ID", "X-IG-Family-Device-ID"),
                          ("X-IG-App-Locale", "X-IG-App-Locale"),
                          ("X-IG-Device-Locale", "X-IG-Device-Locale"),
                          ("X-IG-Mapped-Locale", "X-IG-Mapped-Locale"),
                          ("X-IG-Timezone-Offset", "X-IG-Timezone-Offset"),
                          ("X-FB-Client-IP", "X-FB-Client-IP"),
                          ("X-FB-Server-Cluster", "X-FB-Server-Cluster"),
                          ("X-FB-HTTP-Engine", "X-FB-HTTP-Engine"),
                          ("X-IG-Connection-Type", "X-IG-Connection-Type"),
                          ("X-IG-WWW-Claim", "X-IG-WWW-Claim"),
                          ("X-Bloks-Version-Id", "X-Bloks-Version-Id"),
                          ("X-MID", "X-MID"),
                          ("ig-u-ds-user-id", "ig-u-ds-user-id"),
                          ("ig-u-rur", "ig-u-rur"),
                          ("ig-u-shbid", "ig-u-shbid"),
                          ("ig-u-shbts", "ig-u-shbts"),
                          ("ig-u-ig-direct-region-hint",
                           "ig-u-ig-direct-region-hint")):
            value = str(self.headers.get(src) or "").strip()
            if not value:
                for state_key in state_fallbacks.get(src, ()):
                    value = str(state.get(state_key) or "").strip()
                    if value:
                        break
            if not value:
                for uuid_key in uuid_fallbacks.get(src, ()):
                    value = str(uuids.get(uuid_key) or "").strip()
                    if value:
                        break
            if src == "Authorization" and not value:
                value = str(account.get("ios_token") or "").strip()
            if value:
                if (dest.lower() == "authorization"
                        and not value.lower().startswith("bearer ")):
                    value = "Bearer " + value
                headers[dest] = value
        headers.update(extra or {})
        # This is now an invariant for all ruploads, not only avatars. Keep
        # the old keyword for callers from earlier releases.
        self._apply_rupload_locale_context(headers)
        try:
            from . import ios_session as _ios_session
            claim = _ios_session.www_claim_from_sources(
                extra or {}, state, account, self.headers, headers)
        except Exception:  # noqa: BLE001
            claim = ""
        claim = claim or "0"
        for key in tuple(headers):
            if str(key).strip().lower() == "x-ig-www-claim":
                headers.pop(key, None)
        headers["X-IG-WWW-Claim"] = claim
        # These are protocol values, not caller-tunable hints. request() also
        # enforces them at the final wire boundary for every rupload POST.
        # Intentionally omit Expect entirely: an empty value becomes an
        # invalid `expect: ` header on some HTTP/2 curl_cffi paths.
        headers["Content-Type"] = "application/octet-stream"
        headers["X-FB-HTTP-Engine"] = "Liger"
        headers["X-IG-Connection-Type"] = "WIFI"
        headers["X-FB-Client-IP"] = "True"
        headers["X-FB-Server-Cluster"] = "True"
        return headers

    @staticmethod
    def _image_compression_params() -> str:
        """Нативное iOS-описание JPEG-кодека для rupload-параметров."""
        return json.dumps({"lib_name": "ios", "lib_version": "1.0",
                           "quality": "90"}, separators=(",", ":"))

    def _account_device_locale(self) -> str:
        """Resolve account locale first, then the assigned proxy's GEO locale."""
        headers = getattr(self, "headers", {}) or {}
        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        device_settings = state.get("device_settings")
        device_settings = (device_settings if isinstance(device_settings, dict)
                           else {})
        try:
            from . import ios_session as _ios_session
            dump = _ios_session.dump_from_account(account)
            dump_device = _ios_session.device_from_dump(dump)
            dump_ua = _ios_session.ua_from_dump(dump)
            dump_locale = dump_device.get("locale") or dump_ua.get("locale")
        except Exception:  # noqa: BLE001
            dump_locale = ""
        ua_locale = _ios_user_agent_parts(
            headers.get("User-Agent") or state.get("user_agent")
            or state.get("ua") or "").get("locale", "")
        state_locale = (state.get("locale")
                        if str(state.get("locale_source") or "").lower()
                        not in {"proxy", "default"} else "")
        candidates = (
            dump_locale,
            account.get("locale"), account.get("device_locale"),
            device_settings.get("locale"), state_locale,
            headers.get("X-IG-Device-Locale"), ua_locale,
            headers.get("X-IG-App-Locale"),
        )
        locale = next((norm_locale(value) for value in candidates
                       if norm_locale(value)), "")
        if not locale:
            try:
                from .geo_locale import DEFAULT_LOCALE, locale_for_country
                locale = (locale_for_country(_proxy_country(account))
                          or DEFAULT_LOCALE)
            except Exception:  # noqa: BLE001
                locale = "en_US"
        return norm_locale(locale) or "en_US"

    def _avatar_accept_language(self) -> str:
        """Compatibility wrapper; every rupload uses the account device locale."""
        from .geo_locale import accept_language_for
        return accept_language_for(self._account_device_locale())

    def _prepare_avatar_upload(self) -> None:
        """Refresh IGT:2 routing state before native avatar uploads."""
        language = self._avatar_accept_language()
        self.headers["Accept-Language"] = language
        try:
            self.private.headers["Accept-Language"] = language
        except Exception:  # noqa: BLE001
            pass
        if not self._has_active_igt2_authorization():
            return

        def apply_current_claim() -> str:
            # ``0`` is a wire-only fallback. A persisted nonzero claim must
            # survive a fresh-proof fast path just as it does after a GET.
            claim = str(self._current_www_claim() or "0").strip() or "0"
            self.headers["X-IG-WWW-Claim"] = claim
            if claim != "0":
                self.state["www_claim"] = claim
                self.state.pop("x-ig-www-claim", None)
            else:
                self.state.pop("www_claim", None)
                self.state.pop("x-ig-www-claim", None)
            try:
                self.private.headers["X-IG-WWW-Claim"] = claim
            except Exception:  # noqa: BLE001
                pass
            return claim

        if self._current_user_live_within_ttl():
            apply_current_claim()
            if not getattr(self, "_kraken_igt2_refresh_required", False):
                return
            # A successful same-account Cookie route is sufficient for this
            # paired avatar upload/bind. Do not spend another current_user GET
            # solely to refresh IGT:2 when a verified Cookie credential exists.
            cookies = self._route_cookie_values()
            if (cookies.get("sessionid")
                    and self._cookie_auth_matches_live_user(cookies)):
                return
        payload = self.get_current_user()
        user = payload.get("user") if isinstance(payload, dict) else None
        if not isinstance(user, dict) or not (user.get("pk") or user.get("username")):
            raise RuntimeError(
                "avatar session preflight did not confirm current_user")
        # Native IGT:2 sessions may legitimately receive no claim header from
        # current_user. The native fallback "0" is acceptable once the live
        # response has confirmed the account.
        apply_current_claim()

    @staticmethod
    def _retry_context_params(num_step_manual_retry: int = 0) -> str:
        """Native retry metadata for ruploads and configure attempts."""
        try:
            manual_retry = max(0, int(num_step_manual_retry or 0))
        except (TypeError, ValueError):
            manual_retry = 0
        return json.dumps({"num_step_auto_retry": 0, "num_reupload": 0,
                           "num_step_manual_retry": manual_retry},
                          separators=(",", ":"))

    @staticmethod
    def _is_upload_network_interruption(exc: BaseException) -> bool:
        """Only transport failures may trigger the rupload resume GET."""
        if isinstance(exc, (NativeHttpError, NativeRedirectError)):
            return False
        if isinstance(exc, (TimeoutError, ConnectionError, InterruptedError)):
            return True
        if classify_transport_error(exc) in ("proxy", "tls"):
            return True
        text = f"{type(exc).__name__}: {exc}".lower()
        return any(marker in text for marker in (
            "timed out", "timeout", "connection reset", "connection aborted",
            "broken pipe", "remote end closed", "incomplete read",
            "curl: (18)", "curl: (28)", "curl: (52)", "curl: (55)",
            "curl: (56)", "recv failure", "empty reply from server",
            "econnreset", "econnaborted",
        ))

    @staticmethod
    def _rupload_resume_offset(response, total: int) -> int | None:
        """Read the server's committed upload offset from a resume GET."""
        response_headers = dict(getattr(response, "headers", {}) or {})
        for name in ("offset", "x-entity-offset", "upload-offset",
                     "x-instagram-rupload-offset"):
            value = next((val for key, val in response_headers.items()
                          if str(key).lower() == name), None)
            if value is None:
                continue
            try:
                offset = int(str(value).strip())
            except (TypeError, ValueError):
                continue
            if 0 <= offset <= total:
                return offset
        try:
            payload = response.json()
        except Exception:  # noqa: BLE001
            payload = None
        if isinstance(payload, dict):
            for name in ("offset", "upload_offset", "bytes_uploaded"):
                if name not in payload:
                    continue
                try:
                    offset = int(str(payload[name]).strip())
                except (TypeError, ValueError):
                    continue
                if 0 <= offset <= total:
                    return offset
        return None

    def _rupload_response_json(self, response, endpoint: str):
        """Decode and validate rupload JSON, preserving raw server failures."""
        status = int(getattr(response, "status_code", 0) or 0)
        raw_body = str(getattr(response, "text", "") or "")
        full_endpoint = self.build_url(endpoint)
        try:
            from . import http_log
            safe_body = http_log.mask_secrets(raw_body, max_length=8192)
        except Exception:  # noqa: BLE001
            safe_body = "<response redacted>"
        try:
            payload = response.json()
        except Exception:
            log.error("Native API HTTP %s POST %s · raw Instagram response=%s",
                      status, endpoint, safe_body)
            raise
        if isinstance(payload, dict):
            from .engines.base import _has_challenge_response
            result_status = str(payload.get("status") or "").lower()
            if (result_status in {"fail", "error"}
                    or _has_challenge_response(payload)):
                log.error("Native API HTTP %s POST %s · raw Instagram response=%s",
                          status, endpoint, safe_body or "<empty>")
                error = NativeHttpError(
                    response, f"rupload rejected at {full_endpoint}: "
                    f"{safe_body[:300] or '<empty>'}")
                try:
                    error._kraken_rupload_endpoint = str(endpoint)
                except Exception:  # noqa: BLE001
                    pass
                # Preserve the decoded payload as well as the response body.
                # The classifier needs challenge.url even when a test or
                # transport response has no textual JSON body.
                try:
                    error._kraken_last_json = payload
                except Exception:  # noqa: BLE001
                    pass
                raise error
        return payload

    def _rupload_post_with_resume(self, url: str, media_bytes: bytes,
                                  headers: dict, *, segmented: bool = False,
                                  cookie_auth: bool = False,
                                  cookie_values: dict | None = None,
                                  auth_mode: str | None = None,
                                  require_http_200: bool = False):
        """POST a validated bytes entity; GET only after transport break."""
        if isinstance(media_bytes, bytes):
            body = media_bytes
        elif isinstance(media_bytes, (bytearray, memoryview)):
            body = bytes(media_bytes)
        else:
            raise TypeError("rupload body must be bytes-like, not a stream")

        # Header-name updates on a resume must be case-insensitive; these
        # dicts can contain lowercase `offset` from the native base headers.
        request_headers = CaseInsensitiveDict(headers or {})

        def header_value(name):
            return next((value for key, value in request_headers.items()
                         if str(key).strip().lower() == name.lower()), None)

        raw_entity_length = header_value("X-Entity-Length")
        try:
            entity_length = int(str(raw_entity_length).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError("rupload requires a valid X-Entity-Length") from exc
        body_size = len(body)
        if entity_length != body_size:
            raise ValueError(
                f"rupload body length {body_size} does not match "
                f"X-Entity-Length {entity_length}")

        raw_content_length = header_value("Content-Length")
        if raw_content_length is not None:
            try:
                content_length = int(str(raw_content_length).strip())
            except (TypeError, ValueError) as exc:
                raise ValueError("rupload Content-Length must be an integer") from exc
            if content_length != body_size:
                raise ValueError(
                    f"rupload body length {body_size} does not match "
                    f"Content-Length {content_length}")
        for key in tuple(request_headers):
            if str(key).strip().lower() == "content-length":
                request_headers.pop(key, None)
        request_headers["Content-Length"] = str(body_size)

        def send(method, request_url, **request_kwargs):
            selected_mode = str(auth_mode or "").strip().lower()
            if cookie_auth:
                selected_mode = "cookie"
            if selected_mode:
                request_kwargs["_kraken_auth_mode"] = selected_mode
            if selected_mode == "cookie" or cookie_auth:
                request_kwargs["_kraken_cookie_values"] = (
                    cookie_values if isinstance(cookie_values, dict)
                    else self._route_cookie_values())
            return self.request(method, request_url, **request_kwargs)

        def decode_upload_post(response):
            if require_http_200:
                try:
                    status = int(getattr(response, "status_code", 0) or 0)
                except (TypeError, ValueError):
                    status = 0
                if status != 200:
                    error = NativeHttpError(
                        response,
                        f"rupload expected HTTP 200, received HTTP {status}")
                    try:
                        error._kraken_rupload_endpoint = str(url)
                    except Exception:  # noqa: BLE001
                        pass
                    raise error
            return self._rupload_response_json(response, url)

        upload_error = None
        try:
            response = send("POST", url, data=body,
                            headers=request_headers)
            return decode_upload_post(response)
        except Exception as exc:  # noqa: BLE001
            if not self._is_upload_network_interruption(exc):
                raise
            upload_error = exc

        # No preflight on a new upload. This GET is solely a resume probe after
        # a failed POST, so the server can tell us how many bytes it committed.
        probe_headers = request_headers.copy()
        probe_headers.pop("Content-Type", None)
        probe_headers.pop("Content-Length", None)
        probe_headers["Offset"] = "0"
        try:
            probe = send("GET", url, headers=probe_headers)
        except Exception:  # noqa: BLE001
            raise upload_error
        offset = self._rupload_resume_offset(probe, len(body))
        if offset is None:
            raise upload_error
        if offset == len(body):
            # Avatar profile changes require a successful rupload POST response
            # (HTTP 200) before the binding POST is sent. A resume GET cannot
            # substitute for that acknowledgement.
            if require_http_200:
                raise upload_error
            # The original response may have been lost after the final byte.
            # Accept a completed GET payload only when it explicitly confirms
            # success; otherwise preserve the original transport exception.
            try:
                payload = probe.json()
                if (isinstance(payload, dict)
                        and str(payload.get("status") or "").lower() == "ok"):
                    return payload
            except Exception:  # noqa: BLE001
                pass
            raise upload_error

        resume_headers = request_headers.copy()
        resume_headers["Offset"] = str(offset)
        resume_headers["Content-Length"] = str(len(body) - offset)
        if segmented:
            resume_headers["Segment-Start-Offset"] = str(offset)
            if offset > 0:
                resume_headers["Segment-Type"] = "3"
            else:
                resume_headers.pop("Segment-Type", None)
        response = send("POST", url,
                        data=body[offset:],
                        headers=resume_headers)
        return decode_upload_post(response)

    def _current_user_live_within_ttl(self) -> bool:
        """Whether this client has a recent account-bound current_user proof."""
        if not getattr(self, "_kraken_current_user_live", False):
            return False
        try:
            checked_at = float(getattr(
                self, "_kraken_current_user_checked_at", 0.0) or 0.0)
        except (TypeError, ValueError):
            checked_at = 0.0
        age = time.time() - checked_at
        if checked_at <= 0 or not 0 <= age <= self.CURRENT_USER_LIVE_TTL_SECONDS:
            return False
        live_user_id = str(getattr(
            self, "_kraken_current_user_id", "") or "").strip()
        expected_user_id = str(
            getattr(self, "user_id", "")
            or (getattr(self, "uuids", {}) or {}).get("ds_user_id")
            or "").strip()
        return not (live_user_id and expected_user_id
                    and live_user_id != expected_user_id)

    def _current_user_id_for_cookie_auth(self) -> str:
        """Return a fresh current_user ID for a cookie-auth identity check."""
        if self._current_user_live_within_ttl():
            return str(getattr(self, "_kraken_current_user_id", "") or "").strip()
        try:
            payload = self.get_current_user()
        except Exception as exc:  # noqa: BLE001
            log.info("Native iOS cookie auth check failed: current_user request (%s)",
                     type(exc).__name__)
            return ""
        user = payload.get("user") if isinstance(payload, dict) else None
        if not isinstance(user, dict) or not (user.get("pk") or user.get("username")):
            return ""
        return str(user.get("pk") or "").strip()

    def upload_photo(self, entity_name, image_bytes, upload_id, video_meta=None):
        """
        Binary JPEG rupload; non-None ``video_meta`` marks a Reels cover.

        Reels covers use media_type=2 plus the parent video dimensions and
        upload_id. A standalone photo uses media_type=1. GET is only used as
        a resume fallback after a transport interruption.
        """
        reels_cover = video_meta is not None
        meta = dict(video_meta or {})
        params = {"media_type": "2" if reels_cover else "1",
                  "upload_id": str(upload_id),
                  "image_compression": self._image_compression_params()}
        if reels_cover:
            # Keep Reels-only rupload fields off standalone photo/avatar
            # uploads. A cover is a frame attached to a video (media_type 2)
            # and shares the video upload ID and dimensions.
            params.update({
                "retry_context": self._retry_context_params(),
                "xsharing_user_ids": "[]",
                "upload_media_width": str(meta.get("width") or 0),
                "upload_media_height": str(meta.get("height") or 0),
            })
        entity_name = str(entity_name)
        url = f"/rupload_igphoto/{entity_name}"
        post_headers = self._rupload_headers({
            "Offset": "0",
            "X-Entity-Type": "image/jpeg",
            "X-Entity-Length": str(len(image_bytes)),
            "X-Entity-Name": entity_name,
            "X_FB_PHOTO_WATERFALL_ID": str(uuid.uuid4()),
            "X-Instagram-Rupload-Params":
                json.dumps(params, separators=(",", ":")),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(image_bytes)),
        })
        def send_with_mode(auth_mode):
            return self._rupload_post_with_resume(
                url, image_bytes, post_headers, segmented=False,
                auth_mode=auth_mode,
                cookie_values=(self._route_cookie_values()
                              if auth_mode == "cookie" else None))

        return self._call_with_auth_fallback(
            "POST", url, send_with_mode)

    def upload_video(self, entity_name, video_bytes, upload_id, waterfall_id,
                     video_meta):
        """
        Сам ролик: бинарный POST на путь, совпадающий с X-Entity-Name.

        Начальная загрузка делает ровно один POST с Offset=0; GET вызывается
        лишь как resume fallback после сетевого обрыва. Тело — полные MP4-байты.
        """
        m = dict(video_meta or {})
        ms = int(m.get("duration_ms")
                 or round(float(m.get("duration_sec") or 0) * 1000))
        params = {"media_type": "2",
                  "upload_id": str(upload_id),
                  "upload_media_height": str(m.get("height") or 0),
                  "upload_media_width": str(m.get("width") or 0),
                  "upload_media_duration_ms": str(ms),
                  "is_clips_video": "1",
                  "is_unified_video": "1",
                  "xsharing_user_ids": "[]",
                  "retry_context": self._retry_context_params(),
                  "extract_audio_chunk": "0"}
        rupload_params = json.dumps(params, separators=(",", ":"))
        entity_name = str(entity_name)
        url = f"/rupload_igvideo/{entity_name}"
        post_headers = self._rupload_headers({
            "X-Entity-Type": "video/mp4",
            "X-Entity-Name": entity_name,
            "X-Entity-Length": str(len(video_bytes)),
            "Offset": "0",
            "Segment-Start-Offset": "0",
            "X_FB_VIDEO_WATERFALL_ID": str(waterfall_id or upload_id),
            "X-Instagram-Rupload-Params": rupload_params,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(video_bytes)),
        })
        def send_with_mode(auth_mode):
            return self._rupload_post_with_resume(
                url, video_bytes, post_headers, segmented=True,
                auth_mode=auth_mode,
                cookie_values=(self._route_cookie_values()
                              if auth_mode == "cookie" else None))

        return self._call_with_auth_fallback(
            "POST", url, send_with_mode)



    @staticmethod
    def _validated_timezone_offset(value):
        """Return a supported integer-second timezone offset, or ``None``."""
        from .egress_locale import validate_timezone_offset_seconds
        return validate_timezone_offset_seconds(value)

    def _profile_timezone_offset(self):
        """Read the current task's already-resolved offset, if it is valid."""
        profile = getattr(self, "_kraken_egress_locale_profile", {}) or {}
        if not isinstance(profile, dict):
            return None
        value = profile.get("resolved_timezone_offset")
        if value is None:
            value = profile.get("tz_offset_sec")
        return self._validated_timezone_offset(value)

    def _resolved_timezone_offset(self, tz_name: str = "", fallback=None) -> int:
        """Use one startup resolution before any cached/session fallback."""
        profile_offset = self._profile_timezone_offset()
        if profile_offset is not None:
            return profile_offset
        state = getattr(self, "state", {}) or {}
        if isinstance(state, dict):
            for key in ("resolved_timezone_offset", "timezone_offset"):
                value = self._validated_timezone_offset(state.get(key))
                if value is not None:
                    return value
        fallback_offset = self._validated_timezone_offset(fallback)
        if fallback_offset is not None:
            return fallback_offset
        return self._timezone_offset(tz_name)

    @staticmethod
    def _timezone_offset(tz_name: str = "", fallback=None):
        """Use a DST-aware IANA offset, then a validated fixed fallback."""
        from .egress_locale import timezone_offset_for_iana
        name = str(tz_name or "").strip()
        if name:
            offset = timezone_offset_for_iana(name)
            if offset is not None:
                return offset
            log.warning(
                "iOS: timezone zone unavailable (unknown IANA zone or missing tzdata); fallback used")
        fallback_offset = NativeIosClient._validated_timezone_offset(fallback)
        return fallback_offset if fallback_offset is not None else 0

    def configure_clips(self, upload_id, caption, video_meta, session_uuids=None,
                        show_in_grid=None, tz_name="", *,
                        num_step_manual_retry: int = 0,
                        force_igt2: bool = False):
        m = dict(video_meta or {})
        u = dict(session_uuids or self.uuids)
        ms = int(m.get("duration_ms") or 0)
        # poster_frame_index: на коротких роликах (1–2 с) кадров меньше
        # 70, и жёстко зашитый индекс давал «кадр за пределами ролика».
        try:
            fps = float(m.get("fps") or 30)
        except (TypeError, ValueError):
            fps = 30.0
        dur = float(m.get("duration_sec") or (ms / 1000 if ms else 0) or 0)
        poster = min(30, max(0, int(dur * fps) - 1)) if dur > 0 else 0
        if show_in_grid is None:
            share = "1"
        elif isinstance(show_in_grid, str):
            share = ("1" if show_in_grid.strip().lower()
                     in {"1", "true", "yes", "on"} else "0")
        else:
            share = "1" if bool(show_in_grid) else "0"
        ds_user_id = (u.get("ds_user_id") or self.uuids.get("ds_user_id")
                      or self.state.get("ds_user_id") or self.user_id or "")
        csrf = self._current_csrf_token()
        payload = {"_uid": str(ds_user_id),
                   "_csrftoken": str(csrf or ""),
                   # В терминах Instagram `_uuid` = X-IG-Device-ID
                   # (=device_id/guid), `device_id` в теле = phone_id.
                   # Оба значения берём из одного профиля клиента, включая
                   # session_uuids, переданный цепочкой Reels.
                   "_uuid": str(u.get("device_id") or u.get("guid") or ""),
                   "device_id": str(u.get("phone_id") or u.get("device_id")
                                    or u.get("guid") or ""),
                   "retry_context": self._retry_context_params(
                       num_step_manual_retry),
                   "filter_type": "0",
                   "timezone_offset": str(self._resolved_timezone_offset(
                       tz_name, self.state.get("timezone_offset", 0))),
                   "location": "{}", "source_type": "4", "caption": caption or "",
                   "usertags": '{"in":[]}',
                   "clips_share_preview_to_feed": share,
                   "upload_id": str(upload_id), "length": dur,
                   "clips_segments_metadata": {"num_segments": 1, "clips_segments": [{
                       "index": 0, "face_effect_id": None, "speed": 100, "source_type": 4,
                       "duration_ms": ms, "audio_type": "original", "from_draft": 0,
                       "camera_position": -1, "media_folder": None, "media_type": "video",
                       "original_media_type": 2, "original_segment_hash": None,
                       "is_remix": False, "has_reusable_template_asset": False}]},
                   "clips_audio_metadata": {"original": {"volume_level": 1.0}},
                   "additional_audio_info": {"has_voiceover_attribution": 0},
                   "edits": {"filter_type": 0, "filter_strength": 1.0},
                   "capture_type": "clips_v2", "clips_creation_entry_point": "clips",
                   "camera_entry_point": "71", "audience": "default",
                   "include_e2ee_mentioned_user_list": "1", "hide_from_profile_grid": False,
                   "original_width": int(m.get("width") or 0), "original_height": int(m.get("height") or 0),
                   "extra": {"source_width": int(m.get("width") or 0), "source_height": int(m.get("height") or 0)},
                   "audio_muted": False, "poster_frame_index": poster}
        # Последний рубеж: в iOS-теле не должно быть Android-полей.
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        path = "/api/v1/media/configure_to_clips/?video=1"

        def send_with_mode(auth_mode):
            request_options = {
                "_kraken_configure_upload_id": str(upload_id),
                "_kraken_auth_mode": auth_mode or "igt2",
            }
            if auth_mode == "cookie":
                request_options["_kraken_cookie_values"] = (
                    self._route_cookie_values())
            if force_igt2:
                # Retain the compatibility probe while guaranteeing that the
                # IGT:2 request cannot inherit cookies from the transport jar.
                request_options["_kraken_no_cookie"] = True
            return self._form(path, payload, request_options=request_options)

        if force_igt2:
            return send_with_mode("igt2")
        return self._call_with_auth_fallback(
            "POST", path, send_with_mode)

    def configure_photo(self, upload_id, caption, photo_meta=None, location=None):
        """Одиночный фото-пост: `POST /api/v1/media/configure/`."""
        m = dict(photo_meta or {})
        payload = {
            "upload_id": str(upload_id),
            "caption": caption or "",
            "device_id": str(self.uuids.get("phone_id")
                             or self.uuids.get("device_id") or ""),
            "timezone_offset": str(self._resolved_timezone_offset(
                m.get("tz_name", ""), self.state.get("timezone_offset", 0))),
            "source_type": "4",
            "allow_full_aspect_ratio": True,
        }
        if location:
            payload["location"] = json.dumps(location, ensure_ascii=False)
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        return self._form("/api/v1/media/configure/?photo=1", payload)

    def configure_sidecar(self, children_meta, caption, location=None):
        """Фото-карусель: `POST /api/v1/media/configure_sidecar/`."""
        children = []
        for item in list(children_meta or []):
            children.append({
                "upload_id": str(item.get("upload_id") or ""),
                "caption": item.get("caption") or "",
                "device_id": str(self.uuids.get("phone_id")
                                 or self.uuids.get("device_id") or ""),
                "timezone_offset": str(self._resolved_timezone_offset(
                    item.get("tz_name", ""),
                    self.state.get("timezone_offset", 0))),
                "source_type": "4",
                "allow_full_aspect_ratio": True,
            })
        payload = {"caption": caption or "", "client_sidecar_id": str(uuid.uuid4()),
                   "children_metadata": children}
        if location:
            payload["location"] = json.dumps(location, ensure_ascii=False)
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        return self._form("/api/v1/media/configure_sidecar/", payload)

    def configure_story(self, upload_id, is_video, media_meta=None,
                        link_url="", link_text=""):
        """Сторис: `POST /api/v1/media/configure_to_story/`."""
        m = dict(media_meta or {})
        payload = {
            "upload_id": str(upload_id),
            "device_id": str(self.uuids.get("phone_id")
                             or self.uuids.get("device_id") or ""),
            "timezone_offset": str(self._resolved_timezone_offset(
                m.get("tz_name", ""), self.state.get("timezone_offset", 0))),
            "caption": "",
            "source_type": "4",
        }
        if is_video:
            ms = int(m.get("duration_ms") or 0)
            payload["clips_segments_metadata"] = {
                "num_segments": 1, "clips_segments": [{
                    "index": 0, "speed": 100, "source_type": 4,
                    "duration_ms": ms, "audio_type": "original",
                    "media_type": "video", "original_media_type": 2}]}
            try:
                fps = float(m.get("fps") or 30)
            except (TypeError, ValueError):
                fps = 30.0
            dur = float(m.get("duration_sec") or (ms / 1000 if ms else 0) or 0)
            payload["poster_frame_index"] = (min(30, max(0, int(dur * fps) - 1))
                                            if dur > 0 else 0)
        else:
            payload["media_type"] = "1"
        if link_url:
            payload["story_cta"] = json.dumps(
                [{"links": [{"link_url": link_url, "link_text": link_text}]}],
                ensure_ascii=False)
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        return self._form("/api/v1/media/configure_to_story/", payload)

    def _edit_profile_cache_user_id(self) -> str:
        state = getattr(self, "state", {}) or {}
        account = getattr(self, "account", {}) or {}
        return str(getattr(self, "user_id", "")
                   or state.get("ds_user_id")
                   or state.get("ig-u-ds-user-id")
                   or account.get("ds_user_id")
                   or account.get("user_id") or "").strip()

    def _invalidate_current_edit_fields_cache(self) -> None:
        self._kraken_edit_profile_fields_cache = None
        self._kraken_edit_profile_fields_cached_at = 0.0
        self._kraken_edit_profile_fields_user_id = ""

    def _cache_current_edit_fields(self, fields) -> None:
        source = fields if isinstance(fields, dict) else {}
        cached = {}
        for key in self._EDIT_PROFILE_FIELDS:
            if key in source:
                value = source[key]
                cached[key] = "" if value is None else str(value)
        self._kraken_edit_profile_fields_cache = cached
        self._kraken_edit_profile_fields_cached_at = time.monotonic()
        self._kraken_edit_profile_fields_user_id = (
            self._edit_profile_cache_user_id())

    def _current_edit_fields(self) -> dict[str, str]:
        """Use a short-lived, account-bound profile snapshot for edit forms."""
        user_id = self._edit_profile_cache_user_id()
        cached = getattr(self, "_kraken_edit_profile_fields_cache", None)
        try:
            cached_at = float(getattr(
                self, "_kraken_edit_profile_fields_cached_at", 0.0) or 0.0)
        except (TypeError, ValueError):
            cached_at = 0.0
        now = time.monotonic()
        if (user_id and isinstance(cached, dict)
                and getattr(self, "_kraken_edit_profile_fields_user_id", "")
                == user_id
                and 0 <= now - cached_at <= self.EDIT_PROFILE_CACHE_TTL_SECONDS):
            return dict(cached)
        try:
            fields = self._fetch_current_edit_fields()
        except Exception:
            self._invalidate_current_edit_fields_cache()
            raise
        self._cache_current_edit_fields(fields)
        return dict(fields)

    def _edit_profile_fields_from_user(self, user) -> dict[str, str]:
        """Extract the live edit snapshot without exposing profile values."""
        user = user if isinstance(user, dict) else {}

        def usable_name(value):
            if value is None:
                return ""
            text = str(value).strip()
            return ("" if text.casefold() in {"none", "missing"}
                    else text)

        first_name = usable_name(user.get("first_name"))
        full_name = usable_name(user.get("full_name"))
        if first_name:
            resolved_name = first_name
            name_source = "first_name"
        elif full_name:
            resolved_name = full_name
            name_source = "full_name"
        else:
            resolved_name = ""
            name_source = "missing"
        self._kraken_edit_profile_name_source = name_source

        result = {}
        for key in self._EDIT_PROFILE_FIELDS:
            if key == "first_name":
                value = resolved_name if name_source != "missing" else None
            elif key in user:
                value = user[key]
            else:
                continue
            if value is not None:
                result[key] = str(value)
        return result

    def _fetch_current_edit_fields(self) -> dict[str, str]:
        """Read available profile values for comparison, never for bulk echo."""
        response = self.get_current_user()  # GET current_user/?edit=true
        user = response.get("user") if isinstance(response, dict) else {}
        # get_current_user also places this fresh response in the short-lived
        # cache, so subsequent profile steps can reuse it without another GET.
        return self._edit_profile_fields_from_user(user)

    def _account_edit_headers(self) -> dict[str, str]:
        """Build the routing headers required by native edit_profile POSTs."""
        sources = (
            getattr(self, "headers", None),
            getattr(self, "state", None),
            getattr(self, "account", None),
            getattr(self, "uuids", None),
        )

        def value_for(*names: str) -> str:
            wanted = {str(name).strip().lower() for name in names}
            for source in sources:
                if not hasattr(source, "items"):
                    continue
                for key, value in source.items():
                    if (str(key).strip().lower() in wanted
                            and str(value or "").strip()):
                        return str(value).strip()
            return ""

        ds_user_id = (value_for("ig-u-ds-user-id", "ds_user_id", "user_id")
                      or str(getattr(self, "_kraken_current_user_id", "")
                             or getattr(self, "user_id", "") or "").strip())
        session_headers = {
            "ig-u-rur": value_for("ig-u-rur", "rur"),
            "ig-u-ds-user-id": ds_user_id,
            "X-MID": value_for("X-MID", "mid"),
            # Native IGT:2 sessions allow the protocol fallback "0" when the
            # live current_user response did not issue a claim.
            "X-IG-WWW-Claim": self._current_www_claim(),
        }
        missing = [name for name in ("ig-u-rur", "ig-u-ds-user-id", "X-MID")
                   if not session_headers[name]]
        if missing:
            raise RuntimeError(
                "Native iOS edit_profile blocked: missing required session "
                "headers " + ", ".join(missing))
        return session_headers

    @staticmethod
    def _normalize_requested_edit_fields(fields) -> list[str]:
        if isinstance(fields, str):
            fields = (fields,)
        try:
            source = tuple(fields or ())
        except TypeError:
            source = ()
        allowed = NativeIosClient._EDIT_PROFILE_FIELDS | {"full_name"}
        requested = []
        for item in source:
            name = str(item or "").strip().lower()
            if name in allowed and name not in requested:
                requested.append(name)
        return requested

    def _trace_edit_profile_fields(self, *, stage="request", **metadata) -> None:
        try:
            from . import http_log
            http_log.trace_edit_profile_fields(stage=stage, **metadata)
        except Exception as exc:  # noqa: BLE001
            log.debug("edit_profile field trace skipped: %s",
                      type(exc).__name__)

    def _persist_profile_fields_to_store(self, fields, requested) -> None:
        """Persist only explicit, successful profile edits for this account."""
        account = getattr(self, "account", None)
        if not isinstance(account, dict):
            return
        try:
            account_id = int(account.get("id") or 0)
        except (TypeError, ValueError):
            return
        if account_id <= 0:
            return
        from .store import Store
        store = getattr(Store, "_ACTIVE", None)
        if store is None:
            return
        getter = getattr(store, "account", None)
        if callable(getter):
            try:
                # Some tests and auxiliary clients carry an account snapshot
                # without a row in the process-wide Store. There is nothing to
                # persist in that case; do not turn a successful IG edit into
                # a failed task because an unrelated DB is active.
                if not getter(account_id):
                    return
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(
                    "Store account lookup failed after native profile edit") from exc
        saver = getattr(store, "save_profile_fields", None)
        if not callable(saver):
            raise RuntimeError("Store cannot persist native profile fields")
        persisted = dict(fields or {})
        if "full_name" in requested and "first_name" in persisted:
            # full_name is the caller's accepted alias; the native wire key is
            # first_name. Preserve both names in the local Store snapshot.
            persisted["full_name"] = persisted["first_name"]
        if not saver(account_id, persisted):
            raise RuntimeError(
                "Native edit_profile succeeded but Store profile fields "
                "were not saved for this account")
        if persisted.get("username"):
            account["username"] = persisted["username"]

    def account_edit(self, *, requested_fields=None, **fields):
        if getattr(self, "_kraken_profile_changes_stopped", False):
            raise RuntimeError(
                "Native iOS profile changes stopped after auth fallback failure")
        raw_updates = dict(fields or {})
        requested = self._normalize_requested_edit_fields(
            raw_updates.keys() if requested_fields is None else requested_fields)
        updates = {}
        skipped_missing = []
        for requested_name in requested:
            wire_name = ("first_name" if requested_name == "full_name"
                         else requested_name)
            candidates = ([requested_name, wire_name]
                          if requested_name != wire_name
                          else [requested_name])
            if wire_name == "first_name":
                candidates = list(dict.fromkeys(
                    candidates + ["full_name", "first_name"]))
            value = next((raw_updates[key] for key in candidates
                          if key in raw_updates and raw_updates[key] is not None),
                         None)
            if value is None:
                skipped_missing.append(requested_name)
                continue
            if (wire_name in {"email", "phone_number"}
                    and not str(value).strip()):
                # Empty contact values are not sent as destructive updates.
                skipped_missing.append(requested_name)
                continue
            if (wire_name in updates
                    and str(updates[wire_name]) != str(value)):
                raise ValueError(
                    "conflicting explicit full_name/first_name updates")
            updates[wire_name] = value
        bio_len_requested = (
            len(str(updates["biography"]))
            if "biography" in updates else None)
        current = {}
        if updates:
            current = self._current_edit_fields()
        changed_fields = [
            name for name, value in updates.items()
            if name not in current
            or str(value) != str(current.get(name))]
        changed = bool(changed_fields)
        biography_only = bool(
            changed and set(changed_fields) == {"biography"})

        payload = {}
        u = dict(getattr(self, "uuids", {}) or {})
        uid = str(getattr(self, "user_id", "")
                  or u.get("ds_user_id") or "").strip()
        device_uuid = str(u.get("device_id") or "").strip()
        phone_device_id = str(u.get("phone_id") or u.get("device_id") or "").strip()
        if uid:
            payload["_uid"] = uid
        else:
            skipped_missing.append("_uid")
        if device_uuid:
            payload["_uuid"] = device_uuid
        else:
            skipped_missing.append("_uuid")
        if phone_device_id:
            payload["device_id"] = phone_device_id
        else:
            skipped_missing.append("device_id")

        profile_fields = {"username", "first_name", "biography", "external_url",
                          "email", "phone_number", "gender"}
        preserved_fields = sorted(
            key for key in current
            if key in profile_fields and key not in updates)
        if biography_only:
            for name in ("_uid", "_uuid", "device_id"):
                if not payload.get(name):
                    raise RuntimeError(
                        "Native set_biography requires complete device identity")
            payload["raw_text"] = str(updates["biography"] or "")
            csrf_token = self._avatar_cookie_jar_csrf_token()
            if csrf_token:
                payload["_csrftoken"] = csrf_token
        else:
            # edit_profile is a replacement-style form: echo actual current
            # values for the fields Instagram requires, but never blank out
            # unavailable contacts or invent a name from a placeholder.
            for name in ("email", "phone_number", "username", "first_name",
                         "biography", "external_url", "gender"):
                if name in updates or name not in current:
                    continue
                value = str(current[name])
                if (not value.strip()
                        or value.strip().casefold() in {"none", "missing"}):
                    continue
                payload[name] = value
            payload.update(updates)

        sent_field_lengths = {
            name: len(str(value)) for name, value in payload.items()}
        metadata = {
            "requested_fields": list(requested),
            "sent_fields": list(payload),
            "sent_field_lengths": sent_field_lengths,
            "preserved_fields": preserved_fields,
            "profile_edit_params": list(payload),
            "skipped_missing_fields": list(dict.fromkeys(skipped_missing)),
            "name_source": str(getattr(
                self, "_kraken_edit_profile_name_source", "missing") or "missing"),
            "bio_len_requested": bio_len_requested,
            "changed_fields": changed_fields,
            "changed": changed,
        }
        self._kraken_last_edit_profile_metadata = dict(metadata)
        if not updates:
            metadata["sent_fields"] = []
            metadata["sent_field_lengths"] = {}
            metadata["profile_edit_params"] = []
            self._kraken_last_edit_profile_metadata = dict(metadata)
            self._trace_edit_profile_fields(**metadata)
            log.info("Native iOS profile edit skipped: no valid fields requested")
            return {"status": "ok", "skipped": True}
        if not changed:
            metadata["sent_fields"] = []
            metadata["sent_field_lengths"] = {}
            metadata["profile_edit_params"] = []
            self._kraken_last_edit_profile_metadata = dict(metadata)
            self._trace_edit_profile_fields(**metadata)
            self._persist_profile_fields_to_store(updates, requested)
            log.info("Native iOS profile edit skipped: requested values unchanged")
            return {"status": "ok", "skipped": True}

        self._trace_edit_profile_fields(**metadata)
        path = ("/api/v1/accounts/set_biography/" if biography_only
                else "/api/v1/accounts/edit_profile/")
        edit_headers = self._account_edit_headers()

        def send_with_mode(auth_mode):
            request_options = {"_kraken_auth_mode": auth_mode}
            if auth_mode == "cookie":
                request_options["_kraken_cookie_values"] = (
                    self._route_cookie_values())
            return self._form(path, payload, headers=edit_headers,
                              request_options=request_options)

        try:
            result = self._call_with_auth_fallback(
                "POST", path, send_with_mode)
        except Exception:
            self._invalidate_current_edit_fields_cache()
            raise
        if (isinstance(result, dict)
                and str(result.get("status") or "").strip().lower() == "ok"):
            bio_confirmed = True
            if biography_only:
                bio_present, bio_returned = self._profile_bio_from_result(result)
                bio_confirmed = (bio_present
                                 and bio_returned == updates["biography"])
            if bio_confirmed:
                cached = dict(current)
                cached.update({key: str(value) for key, value in updates.items()})
                self._cache_current_edit_fields(cached)
                self._persist_profile_fields_to_store(updates, requested)
            else:
                # The Engine must verify the live current_user value before
                # treating an unconfirmed set_biography response as success.
                self._invalidate_current_edit_fields_cache()
        else:
            self._invalidate_current_edit_fields_cache()
        return result

    def set_biography(self, biography):
        """Update only the biography through the native set_biography route."""
        return self.account_edit(biography=str(biography or ""))

    def upload_avatar(self, image_bytes, upload_id, *, width=0, height=0,
                      retry_context=None, xsharing_user_ids=None,
                      auth_mode: str | None = None):
        """Upload one profile photo with the native iOS media_type=1 flow."""
        upload_id = str(upload_id or int(time.time() * 1000))
        upload_modes = getattr(self, "_kraken_avatar_upload_auth_modes", None)
        if not isinstance(upload_modes, dict):
            upload_modes = {}
            self._kraken_avatar_upload_auth_modes = upload_modes
        upload_modes.pop(upload_id, None)
        self._kraken_last_avatar_upload_auth_metadata = {}
        if retry_context is None:
            retry_context_value = self._retry_context_params()
        elif isinstance(retry_context, str):
            retry_context_value = retry_context
        else:
            retry_context_value = json.dumps(
                retry_context, separators=(",", ":"))
        if xsharing_user_ids is None:
            xsharing_user_ids_value = "[]"
        elif isinstance(xsharing_user_ids, str):
            xsharing_user_ids_value = xsharing_user_ids
        else:
            xsharing_user_ids_value = json.dumps(
                xsharing_user_ids, separators=(",", ":"))
        # Refresh account-bound routing headers immediately before the first
        # upload POST. This GET captures x-ig-set-www-claim and ig-set-u-rur;
        # when no fresh claim is returned, confirmed IGT:2 may use the native
        # default claim "0".
        self._prepare_avatar_upload()
        entity_name = f"{upload_id}_0_{uuid.uuid4().hex[:12]}"
        params = {
            "media_type": "1",
            "upload_id": upload_id,
            "upload_media_height": str(int(height or 0)),
            "upload_media_width": str(int(width or 0)),
            "image_compression": self._image_compression_params(),
            "retry_context": retry_context_value,
            "xsharing_user_ids": xsharing_user_ids_value,
        }
        url = f"/rupload_igphoto/{entity_name}"
        headers = self._rupload_headers({
            "Offset": "0",
            "X-Entity-Type": "image/jpeg",
            "X-Entity-Length": str(len(image_bytes)),
            "X-Entity-Name": entity_name,
            "X_FB_PHOTO_WATERFALL_ID": str(uuid.uuid4()),
            "X-Instagram-Rupload-Params": json.dumps(
                params, separators=(",", ":")),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(image_bytes)),
        }, account_locale=True)
        # Keep the avatar-specific HTTP-200 acknowledgement requirement while
        # applying the same IGT:2-first policy as every other native route.
        requested_mode = str(auth_mode or "").strip().lower()
        if requested_mode in {"", "auto", "default"}:
            requested_mode = ""
        if requested_mode and requested_mode not in {"cookie", "igt2"}:
            raise ValueError("avatar upload auth_mode must be cookie or igt2")
        if self._auth_mode_available("igt2"):
            requested_mode = "igt2"
        if requested_mode == "cookie":
            cookie_values = self._route_cookie_values()
            if (not cookie_values.get("sessionid")
                    or not self._cookie_auth_matches_live_user(cookie_values)):
                raise RuntimeError(
                    "Native avatar upload Cookie auth requires a live, "
                    "verified same-account sessionid")
        if requested_mode == "igt2" and not self._auth_mode_available("igt2"):
            raise RuntimeError("Native avatar upload requires Bearer IGT:2")

        actual_upload_metadata = {}

        def send_with_mode(selected_mode):
            nonlocal actual_upload_metadata
            self._kraken_last_request_auth_metadata = {}
            result = self._rupload_post_with_resume(
                url, image_bytes, headers, segmented=False,
                auth_mode=selected_mode,
                cookie_values=(self._route_cookie_values()
                               if selected_mode == "cookie" else None),
                require_http_200=True)
            observed = getattr(
                self, "_kraken_last_request_auth_metadata", {})
            observed = observed if isinstance(observed, dict) else {}
            actual_mode = str(observed.get("auth_mode") or selected_mode).lower()
            if actual_mode not in {"cookie", "igt2"}:
                actual_mode = selected_mode
            actual_upload_metadata = {
                "auth_mode": actual_mode,
                "request_cookie_names": list(
                    observed.get("request_cookie_names") or []),
                "has_sessionid": bool(observed.get("has_sessionid")),
            }
            return result

        if requested_mode:
            upload_result = send_with_mode(requested_mode)
        else:
            upload_result = self._call_with_auth_fallback(
                "POST", url, send_with_mode)
        if (isinstance(upload_result, dict)
                and str(upload_result.get("status") or "").strip().lower() == "ok"
                and actual_upload_metadata.get("auth_mode")
                in {"cookie", "igt2"}):
            metadata = dict(actual_upload_metadata)
            metadata["upload_id"] = upload_id
            upload_modes = getattr(
                self, "_kraken_avatar_upload_auth_modes", None)
            if not isinstance(upload_modes, dict):
                upload_modes = {}
                self._kraken_avatar_upload_auth_modes = upload_modes
            upload_modes[upload_id] = metadata
            while len(upload_modes) > 64:
                upload_modes.pop(next(iter(upload_modes)))
            self._kraken_last_avatar_upload_auth_metadata = dict(metadata)
            self._trace_avatar_auth(
                upload_auth_mode=metadata["auth_mode"],
                request_cookie_names=metadata["request_cookie_names"],
                has_sessionid=metadata["has_sessionid"],
                event_name="native.avatar_upload_auth",
                include_bind_fields=False)
        return upload_result

    @staticmethod
    def _avatar_ig_status(payload) -> str:
        """Return an allowlisted Instagram status label, never response text."""
        value = (payload.get("status") if isinstance(payload, dict) else payload)
        value = str(value or "").strip().lower()
        return (value if value in {"ok", "fail", "error", "success",
                                    "not_sent"}
                else "other" if value else "missing")

    @staticmethod
    def _avatar_bind_block_marker(payload) -> str:
        """Find an explicit auth/challenge/rate-limit marker in a JSON result."""
        markers = ("challenge_required", "checkpoint_required",
                   "feedback_required", "login_required")

        def visit(node, depth=0):
            if depth > 12:
                return ""
            if isinstance(node, dict):
                for key, value in node.items():
                    marker = str(key or "").strip().lower()
                    if marker in markers and value not in (
                            None, False, 0, "", "false", "0"):
                        return marker
                    found = visit(value, depth + 1)
                    if found:
                        return found
            elif isinstance(node, (list, tuple)):
                for child in node[:32]:
                    found = visit(child, depth + 1)
                    if found:
                        return found
            elif isinstance(node, str):
                text = node.lower()
                for marker in markers:
                    if marker in text:
                        return marker
            return ""

        return visit(payload)

    def _avatar_cookie_jar_csrf_token(self) -> str:
        """Read csrftoken only from the native transport's live cookie jar."""
        jar = getattr(getattr(self, "private", None), "cookies", None)
        values = {}
        try:
            getter = getattr(jar, "get_dict", None)
            source = getter() if callable(getter) else jar
            values = self._cookie_values_from_source(source)
        except Exception:  # noqa: BLE001
            values = {}
        token = str(values.get("csrftoken") or "").strip()
        if token:
            return token
        try:
            getter = getattr(jar, "get", None)
            if callable(getter):
                token = str(getter("csrftoken") or "").strip()
        except Exception:  # noqa: BLE001
            token = ""
        return token

    def _wait_before_avatar_multipart_fallback(self):
        """Wait 2–5 seconds before the one-shot multipart compatibility bind."""
        delay = random.uniform(*AVATAR_MULTIPART_FALLBACK_DELAY_RANGE)
        time.sleep(delay)
        return delay

    def _send_native_avatar_multipart(self, image_bytes, *, auth_mode,
                                      cookie_values=None):
        """Send one same-auth native multipart avatar bind (never web auth)."""
        selected_mode = str(auth_mode or "").strip().lower()
        if selected_mode not in {"cookie", "igt2"}:
            raise RuntimeError(
                "Native avatar multipart fallback requires the bind auth mode")
        native_uid = str(
            self.user_id or self.uuids.get("ds_user_id") or "").strip()
        device_uuid = str(
            self.uuids.get("guid") or self.uuids.get("uuid") or "").strip()
        device_id = str(self.uuids.get("device_id") or "").strip()
        fields = {
            "_uid": native_uid,
            "_uuid": device_uuid,
            "device_id": device_id,
        }
        csrf = self._avatar_cookie_jar_csrf_token()
        if csrf:
            fields["_csrftoken"] = csrf
        if not all(fields.get(name) for name in ("_uid", "_uuid", "device_id")):
            raise RuntimeError(
                "Native avatar multipart fallback requires complete device identity")
        if not isinstance(image_bytes, (bytes, bytearray, memoryview)):
            raise TypeError("Native avatar multipart fallback requires JPEG bytes")
        jpeg = bytes(image_bytes)
        boundary = uuid.uuid4().hex
        boundary_bytes = boundary.encode("ascii")
        chunks = []
        for name, value in fields.items():
            text = str(value)
            if any(char in text for char in "\r\n"):
                raise ValueError("Native avatar multipart field is malformed")
            chunks.extend((
                b"--" + boundary_bytes + b"\r\n",
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                .encode("ascii"),
                text.encode("utf-8"), b"\r\n"))
        chunks.extend((
            b"--" + boundary_bytes + b"\r\n",
            b'Content-Disposition: form-data; name="profile_pic"; '
            b'filename="profile_pic.jpg"\r\n',
            b"Content-Type: image/jpeg\r\n\r\n",
            jpeg, b"\r\n",
            b"--" + boundary_bytes + b"--\r\n"))
        request_options = {"_kraken_auth_mode": selected_mode}
        if selected_mode == "cookie":
            selected_cookies = (self._cookie_values_from_source(cookie_values)
                                if isinstance(cookie_values, dict)
                                else self._route_cookie_values())
            if not selected_cookies.get("sessionid"):
                raise RuntimeError(
                    "Native avatar multipart Cookie auth requires sessionid")
            request_options["_kraken_cookie_values"] = selected_cookies
        body = b"".join(chunks)
        return self.request(
            "POST", "/api/v1/accounts/change_profile_picture/",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                     "Content-Length": str(len(body))},
            **request_options)

    def change_profile_picture(self, image_bytes, upload_id, *,
                               retry_context=None, xsharing_user_ids=None,
                               use_fbuploader: bool | None = True,
                               auth_mode: str | None = None):
        """Upload and bind an avatar; ``None`` omits use_fbuploader entirely."""
        self._kraken_avatar_ig_status = ""
        if getattr(self, "_kraken_profile_changes_stopped", False):
            raise RuntimeError(
                "Native iOS profile changes stopped after auth fallback failure")
        upload_id = str(upload_id or int(time.time() * 1000))
        try:
            from PIL import Image
            import io as _io
            with Image.open(_io.BytesIO(image_bytes)) as image:
                width, height = image.size
        except Exception:  # noqa: BLE001
            width = height = 0
        requested_mode = str(auth_mode or "").strip().lower()
        if requested_mode in {"", "auto", "default"}:
            requested_mode = ""
        if requested_mode and requested_mode not in {"cookie", "igt2"}:
            raise ValueError("avatar auth_mode must be cookie or igt2")
        if self._auth_mode_available("igt2"):
            requested_mode = "igt2"
        upload_options = {
            "width": width,
            "height": height,
            "retry_context": retry_context,
            "xsharing_user_ids": xsharing_user_ids,
        }
        if requested_mode:
            upload_options["auth_mode"] = requested_mode
        upload_result = self.upload_avatar(
            image_bytes, upload_id, **upload_options)
        upload_status = (str(upload_result.get("status") or "").lower()
                         if isinstance(upload_result, dict) else "")
        if upload_status != "ok":
            raise RuntimeError(
                "rupload_igphoto did not confirm avatar upload "
                f"(status={upload_status or 'missing'})")
        raw_acknowledged_upload_id = upload_result.get("upload_id")
        if isinstance(raw_acknowledged_upload_id, bool):
            raise RuntimeError(
                "rupload_igphoto returned an invalid avatar upload_id")
        if (raw_acknowledged_upload_id not in (None, "")
                and str(raw_acknowledged_upload_id) != upload_id):
            raise RuntimeError(
                "rupload_igphoto acknowledged a different avatar upload_id")
        binding_upload_id = upload_id
        if not binding_upload_id.strip():
            raise RuntimeError(
                "rupload_igphoto did not receive a non-empty avatar upload_id")
        self._kraken_last_avatar_upload_id = binding_upload_id
        upload_modes = getattr(self, "_kraken_avatar_upload_auth_modes", {})
        upload_auth_metadata = (
            upload_modes.get(binding_upload_id)
            if isinstance(upload_modes, dict) else None)
        if not isinstance(upload_auth_metadata, dict):
            upload_auth_metadata = getattr(
                self, "_kraken_last_avatar_upload_auth_metadata", {})
        upload_auth_metadata = (dict(upload_auth_metadata)
                                if isinstance(upload_auth_metadata, dict) else {})
        upload_auth_mode = str(
            upload_auth_metadata.get("auth_mode") or requested_mode).strip().lower()
        if upload_auth_mode not in {"cookie", "igt2"}:
            upload_auth_mode = ""

        # Instagram needs a short propagation window after rupload before the
        # same upload_id is bound to the profile. Keep this delay specific to
        # avatar setup; Reels cover/video upload timing is unchanged.
        time.sleep(random.uniform(1.0, 3.0))

        u = dict(self.uuids)
        # Signed-body JSON keeps use_fbuploader as a native boolean; None is
        # the explicit compatibility switch for omitting the field entirely.
        if use_fbuploader is not None and not isinstance(use_fbuploader, bool):
            raise TypeError("use_fbuploader must be bool or None")
        payload = {"upload_id": binding_upload_id}
        if use_fbuploader is not None:
            payload["use_fbuploader"] = use_fbuploader
        native_uid = str(self.user_id or u.get("ds_user_id") or "").strip()
        device_uuid = str(u.get("guid") or u.get("uuid") or "").strip()
        device_id = str(u.get("device_id") or "").strip()
        if native_uid:
            payload["_uid"] = native_uid
        if device_uuid:
            payload["_uuid"] = device_uuid
        if device_id:
            payload["device_id"] = device_id
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        path = "/api/v1/accounts/change_profile_picture/"

        bind_attempt_metadata = []

        def send_with_mode(selected_mode):
            options = {"_kraken_auth_mode": selected_mode}
            cookie_values_for_attempt = None
            if selected_mode == "cookie":
                cookie_values_for_attempt = self._route_cookie_values()
                options["_kraken_cookie_values"] = dict(
                    cookie_values_for_attempt)
            self._kraken_last_request_auth_metadata = {}
            self._kraken_last_request_http_status = 0
            try:
                return self._form(path, payload, request_options=options)
            finally:
                observed = getattr(
                    self, "_kraken_last_request_auth_metadata", {})
                observed = observed if isinstance(observed, dict) else {}
                actual_mode = str(
                    observed.get("auth_mode") or selected_mode or "").lower()
                if actual_mode not in {"cookie", "igt2"}:
                    actual_mode = selected_mode or "unknown"
                try:
                    response_status = int(getattr(
                        self, "_kraken_last_request_http_status", 0) or 0)
                except (TypeError, ValueError):
                    response_status = 0
                bind_attempt_metadata.append({
                    "auth_mode": actual_mode,
                    "request_cookie_names": list(
                        observed.get("request_cookie_names") or []),
                    "has_sessionid": bool(observed.get("has_sessionid")),
                    "http_status": response_status,
                    "cookie_values": dict(cookie_values_for_attempt or {}),
                })

        def record_bind_auth():
            bind_attempted = bool(bind_attempt_metadata)
            observed = (bind_attempt_metadata[-1]
                        if bind_attempted else {})
            bind_auth_mode = str(observed.get("auth_mode") or "").strip().lower()
            if bind_auth_mode not in {"cookie", "igt2", "bearer", "none"}:
                bind_auth_mode = "unknown" if bind_attempted else "not_sent"
            matched = bool(
                upload_auth_mode in {"cookie", "igt2"}
                and bind_auth_mode in {"cookie", "igt2"}
                and upload_auth_mode == bind_auth_mode)
            metadata = {
                "upload_auth_mode": upload_auth_mode or "unknown",
                "bind_auth_mode": bind_auth_mode,
                "bind_attempted": bind_attempted,
                "auth_mode_matched": matched,
                "request_cookie_names": list(
                    observed.get("request_cookie_names") or []),
                "has_sessionid": bool(observed.get("has_sessionid")),
            }
            self._kraken_last_avatar_bind_auth_metadata = dict(metadata)
            self._trace_avatar_auth(**metadata)

        def trace_avatar_result(http_status, reason, ig_status=None):
            from . import http_log
            try:
                safe_status = max(0, int(http_status or 0))
            except (TypeError, ValueError):
                safe_status = 0
            fields = {
                "route": "change_profile_picture",
                "http_status": safe_status,
                "avatar_update_status": "failed",
                "reason": reason or "avatar bind was rejected",
            }
            status_value = (ig_status or getattr(
                self, "_kraken_avatar_ig_status", ""))
            if status_value:
                fields["ig_status"] = self._avatar_ig_status(status_value)
            http_log.trace_event("avatar.update_result", **fields)

        def trace_bind_fallback(http_status, ig_status):
            from . import http_log
            http_log.trace_event(
                "avatar_bind_fallback", strategy="native_multipart",
                http_status=http_status, ig_status=ig_status,
                trigger_http_status=200, trigger_ig_status="fail")

        def avatar_failure_exception(reason, http_status, ig_status=None):
            error = RuntimeError("Instagram rejected avatar change: " +
                                 str(reason or "avatar bind was rejected"))
            try:
                error.avatar_update_status = "failed"
                error.avatar_update_http_status = max(
                    0, int(http_status or 0))
                error.avatar_update_reason = str(
                    reason or "avatar bind was rejected")
                if ig_status:
                    error.avatar_ig_status = self._avatar_ig_status(ig_status)
                error._kraken_endpoint = path
                error._kraken_request_path = path
            except (TypeError, ValueError):
                pass
            return error

        try:
            # The bind independently selects the account's native IGT:2 mode;
            # it does not inherit a Cookie credential from the upload attempt.
            result = self._call_with_auth_fallback(
                "POST", path, send_with_mode)
        except Exception as exc:  # noqa: BLE001
            record_bind_auth()
            try:
                exc.avatar_upload_id = binding_upload_id
                exc._kraken_avatar_upload_id = binding_upload_id
            except Exception:  # noqa: BLE001
                pass
            response = getattr(exc, "response", None)
            try:
                status = int(getattr(response, "status_code", 0) or 0)
            except (TypeError, ValueError):
                status = 0
            if not status and bind_attempt_metadata:
                status = int(bind_attempt_metadata[-1].get("http_status") or 0)
            from . import http_log
            if response is not None:
                self._kraken_avatar_ig_status = self._avatar_ig_status(
                    http_log._json_parse(getattr(response, "text", "")))
            ig_status = str(getattr(
                self, "_kraken_avatar_ig_status", "") or "")
            reason = http_log.change_profile_picture_failure_reason(
                getattr(response, "text", ""), url=path,
                http_status=status)
            self._kraken_avatar_update_status = "failed"
            self._kraken_avatar_update_reason = reason
            try:
                exc.avatar_update_status = "failed"
                exc.avatar_update_http_status = status
                exc.avatar_update_reason = reason
                if ig_status:
                    exc.avatar_ig_status = ig_status
                exc._kraken_endpoint = path
                exc._kraken_request_path = path
            except Exception:  # noqa: BLE001
                pass
            # The native transport already emits this event for HTTP 400.
            # Other rejected responses (including login/challenge errors) are
            # reported here, without changing auth mode or trying another route.
            if status != 400:
                trace_avatar_result(status, reason, ig_status)
            raise
        record_bind_auth()
        bind_attempt = (bind_attempt_metadata[-1]
                        if bind_attempt_metadata else {})
        try:
            bind_http_status = int(bind_attempt.get("http_status") or 0)
        except (TypeError, ValueError):
            bind_http_status = 0
        initial_ig_status = self._avatar_ig_status(
            result if isinstance(result, dict) else None)
        self._kraken_avatar_ig_status = initial_ig_status
        if (isinstance(result, dict)
                and str(result.get("status") or "").strip().lower()
                in {"fail", "error"}):
            from . import http_log
            reason = http_log.change_profile_picture_failure_reason(
                result, url=path, http_status=bind_http_status)
            result_status = str(result.get("status") or "").strip().lower()
            response_summary = http_log.change_profile_picture_response_summary(
                result, url=path, http_status=bind_http_status)
            response_diagnostics = response_summary.get(
                "response_diagnostics", {})
            message = str(response_diagnostics.get("message") or "")
            normalized_message = " ".join(message.casefold().split())
            generic_failure = (
                bind_http_status == 200 and result_status == "fail"
                and not self._avatar_bind_block_marker(result)
                and normalized_message == (
                    "we're sorry, but something went wrong. please try again."))
            if generic_failure:
                fallback_response = None
                fallback_http_status = 0
                fallback_ig_status = "not_sent"
                fallback_payload = None
                bind_auth_mode = str(
                    bind_attempt.get("auth_mode") or "").strip().lower()
                try:
                    self._wait_before_avatar_multipart_fallback()
                    self._kraken_last_request_http_status = 0
                    fallback_response = self._send_native_avatar_multipart(
                        image_bytes, auth_mode=bind_auth_mode,
                        cookie_values=bind_attempt.get("cookie_values"))
                    fallback_http_status = int(getattr(
                        fallback_response, "status_code", 0) or 0)
                    fallback_payload = fallback_response.json()
                    fallback_ig_status = self._avatar_ig_status(
                        fallback_payload)
                except Exception as fallback_error:  # noqa: BLE001
                    response = (getattr(fallback_error, "response", None)
                                or fallback_response)
                    response_url = str(
                        getattr(response, "url", "")
                        or getattr(response, "_kraken_request_url", "") or "")
                    if "/accounts/change_profile_picture/" in \
                            urlparse(response_url).path.lower():
                        try:
                            fallback_http_status = int(getattr(
                                response, "status_code", 0) or 0)
                        except (TypeError, ValueError):
                            fallback_http_status = 0
                        try:
                            fallback_payload = response.json()
                        except Exception:  # noqa: BLE001
                            fallback_payload = http_log._json_parse(
                                getattr(response, "text", ""))
                        fallback_ig_status = self._avatar_ig_status(
                            fallback_payload)
                    else:
                        fallback_http_status = 0
                        fallback_ig_status = "not_sent"
                    self._kraken_avatar_ig_status = fallback_ig_status
                    trace_bind_fallback(
                        fallback_http_status, fallback_ig_status)
                    fallback_reason = http_log.change_profile_picture_failure_reason(
                        getattr(response, "text", "") if response is not None
                        else "", url=path, http_status=fallback_http_status)
                    if (fallback_http_status == 0
                            and fallback_ig_status == "not_sent"):
                        fallback_reason = (
                            "native multipart avatar fallback could not be sent")
                    self._kraken_avatar_update_status = "failed"
                    self._kraken_avatar_update_reason = fallback_reason
                    try:
                        fallback_error.avatar_upload_id = binding_upload_id
                        fallback_error._kraken_avatar_upload_id = binding_upload_id
                        fallback_error.avatar_update_status = "failed"
                        fallback_error.avatar_update_http_status = (
                            fallback_http_status)
                        fallback_error.avatar_update_reason = fallback_reason
                        fallback_error.avatar_ig_status = fallback_ig_status
                        fallback_error._kraken_endpoint = path
                        fallback_error._kraken_request_path = path
                    except Exception:  # noqa: BLE001
                        pass
                    # HTTP 400 is already traced by NativeIosClient.request.
                    if fallback_http_status != 400:
                        trace_avatar_result(
                            fallback_http_status, fallback_reason,
                            fallback_ig_status)
                    raise
                self._kraken_avatar_ig_status = fallback_ig_status
                trace_bind_fallback(
                    fallback_http_status, fallback_ig_status)
                if (200 <= fallback_http_status < 300
                        and fallback_ig_status in {"ok", "success"}):
                    self._kraken_avatar_update_status = "succeeded"
                    self._kraken_avatar_update_reason = ""
                    return fallback_payload
                fallback_reason = http_log.change_profile_picture_failure_reason(
                    fallback_payload, url=path,
                    http_status=fallback_http_status)
                self._kraken_avatar_update_status = "failed"
                self._kraken_avatar_update_reason = fallback_reason
                trace_avatar_result(
                    fallback_http_status, fallback_reason, fallback_ig_status)
                raise avatar_failure_exception(
                    fallback_reason, fallback_http_status, fallback_ig_status)
            self._kraken_avatar_update_status = "failed"
            self._kraken_avatar_update_reason = reason
            trace_avatar_result(bind_http_status, reason, result_status)
            raise avatar_failure_exception(
                reason, bind_http_status, result_status)
        self._kraken_avatar_update_status = "succeeded"
        self._kraken_avatar_update_reason = ""
        return result


# ────────────────────────────────────────────────────────────────
# установка на клиент legacy client
# ────────────────────────────────────────────────────────────────
def check_http2(session: IosSession, host: str = "i.instagram.com") -> bool:
    """
    Живая проверка: поднимается ли HTTP/2 до Instagram через текущий прокси.

    Возвращает True только при реальном h2. На HTTP/1.1 — False и строка
    в лог: молча ехать по HTTP/1.1 с отпечатком Safari нельзя.
    """
    try:
        r = session.get(f"https://{host}/", timeout=20)
        ok = r.http_version == HTTP_VERSION_2
        if not ok:
            log.warning("TLS: %s ответил версией %s, а не HTTP/2",
                        host, r.http_version)
        return ok
    except Exception as exc:  # noqa: BLE001
        log.warning("TLS: проверка HTTP/2 не прошла (%s): %s",
                    host, str(exc)[:160])
        return False


def apply_to_client(client, proxy: str = "", profile: str = "",
                    verify: bool = False):
    """
    Ставит наш транспорт в legacy-клиент instagrapi (``cl.private``).

    Нативный клиент не наследует instagrapi.Client, но код движка и старые
    тесты настраивают именно legacy-клиент — поэтому точка входа одна.
    Прокси запоминается: если транспорт подменят на requests, его можно
    вернуть тем же адресом.
    """
    sess = IosSession(profile=profile, proxy=proxy, verify=verify)
    client.private = sess
    try:
        client._configure_private_session_retry()
    except Exception:  # noqa: BLE001
        pass
    try:
        client._kraken_tls_proxy = sess.proxy
    except Exception:  # noqa: BLE001
        pass
    return sess


def ensure_transport(client, proxy: str = "") -> bool:
    """
    Проверяет, что у клиента остался НАШ транспорт, а не requests/instagrapi.

    При чужом транспорте возвращает назад наш — если есть прокси (свой или
    запомненный при apply_to_client). Без прокси только сообщает False:
    прямой выход запрещён, восстанавливать нечем.

    Нативный клиент наследует IosSession через `private`; устаревший код и
    тесты зовут `ensure_applied` — держим оба имени.
    """
    sess = getattr(client, "private", None)
    if sess is None:
        sess = getattr(client, "_session", None)
    if isinstance(sess, IosSession):
        return True
    use = proxy or getattr(client, "_kraken_tls_proxy", "")
    if not use:
        return False
    try:
        apply_to_client(client, proxy=use)
    except Exception:  # noqa: BLE001
        return False
    return isinstance(getattr(client, "private", None), IosSession)


# старое имя — для совместимости с тестами и старым кодом
ensure_applied = ensure_transport


def describe() -> dict:
    """Что доступно в окружении — для настроек и отчёта."""
    profile = pick_ios_profile()
    return {
        "curl_cffi": curl_cffi_available(),
        "profile": profile,
        "required_profile": REQUIRED_PROFILE,
        "profile_ok": profile == REQUIRED_PROFILE,
        "transport": "curl_cffi",
        "http_version": DEFAULT_HTTP_VERSION,
        "requests_fallback": False,
        "ok": bool(profile),
    }
