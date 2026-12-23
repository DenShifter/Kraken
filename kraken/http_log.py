"""
Подробный HTTP/TLS-лог (переключатель «Подробные логи» в настройках).

Зачем. Когда залив падает, в интерфейсе видно только «HTTP 403 login_required»
— без адреса запроса, без прокси и без ответа. Человек не может понять,
это проблема прокси, сессии или подписи запроса, и просит включить «подробные
логи». До этого подробности приходилось вылавливать из файла лога на диске.

Что пишется (и только когда тумблер включён):

    ПОДРОБНЫЕ ЛОГИ · POST https://i.instagram.com/api/v1/... ·
    прокси 185.194.63.10:8080 · HTTP 403 ·
    X-IG-App-ID=124024574287414 X-Bloks-Version-Id=… ig-u-ds-user-id=… ·
    тело: {"message":"login_required", ...}

Ограничения, которые здесь держатся жёстко:

  • секретные значения не логируются — для Authorization допустимы только
    схема/состояние/длина и первые 8 hex-символов SHA-256 валидного значения
    (сырой токен никогда не попадает в лог); Cookie, Set-Cookie, WWW-Claim (masked/present и длина),
    ig-set-authorization, signed_body и всё, что похоже на токен, также
    закрыты белым списком заголовков;
  • тело запроса не логируется (там подписи и куки); ошибки кроме HTTP 400
    сохраняют полное маскированное тело, а HTTP 400 — только allowlisted,
    PII-минимизированную диагностическую сводку;
  • прокси-DSN очищается от логина/пароля;
  • строка уходит и в файл лога, и в ленту событий программы (вкладка
    «Логи»), откуда её можно скопировать.

Модуль намеренно не импортирует store: источник сообщений задаётся
`set_sink()` из api.py, поэтому транспорт остаётся независимым.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from datetime import datetime
from email.message import Message
from itertools import count
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

log = logging.getLogger("kraken.http")

# Заголовки, которые разрешено показывать. Белый список: всё, что сюда не
# входит, в лог не попадает — так секрет не утечёт даже при расширении
# набора заголовков в tls.py.
_ALLOWED_HEADERS = (
    "x-ig-app-id",
    "x-ig-app-locale",
    "x-ig-device-locale",
    "x-ig-mapped-locale",
    "x-ig-timezone-offset",
    "x-bloks-version-id",
    "x-bloks-is-layout-rtl",
    "x-bloks-is-panorama-enabled",
    "x-mid",
    "ig-u-ds-user-id",
    "ig-u-rur",
    "ig-u-shbid",
    "ig-u-shbts",
    "ig-u-ig-direct-region-hint",
    "user-agent",
    "content-type",
    "content-length",
    "x-fb-http-engine",
    "x-ig-connection-type",
    "x-fb-client-ip",
    "x-fb-server-cluster",
    "accept",
    "accept-language",
    "accept-encoding",
    "x-ig-device-id",
    "x-ig-family-device-id",
    "x-pigeon-session-id",
    "x-ig-network-type",
    "x-entity-name",
    "x-entity-type",
    "x-entity-length",
    "offset",
    "segment-type",
    "x-fb-video-waterfall-id",
    "x_fb_video_waterfall_id",
    "x-fb-photo-waterfall-id",
    "x_fb_photo_waterfall_id",
    "segment-start-offset",
    "x-instagram-rupload-params",
    "x-zero-state",
    "x-tigon-is-retry",
)

# Признак секретного значения: токен, Bearer, hmac, подпись.
_SECRET_VALUE = re.compile(
    r"(bearer\s|hmac\.|signature=|signed_body|sessionid=)", re.IGNORECASE)

_MAX_BODY = 500
_MAX_HEADER = 160

_SECRET_JSON_KEY = re.compile(
    r"(?:authorization|proxy[-_]?authorization|cookie|set[-_]?cookie|"
    r"session[-_]?id|sessionid|csrf(?:token|[-_]?token)?|"
    r"access[-_]?token|refresh[-_]?token|token|password|passwd|secret|"
    r"signature|api[-_]?key|private[-_]?key|secret[-_]?key|auth[-_]?key|"
    r"(?:^|[^a-z0-9])key(?:$|[^a-z0-9])|hmac|signed[-_]?body|www[-_]?claim|"
    r"x[-_]?ig[-_]?www[-_]?claim|email(?:[-_]?address)?|"
    r"phone(?:[-_]?number)?|first[-_]?name|one[-_]?time[-_]?code|"
    r"verification[-_]?code|otp|totp)",
    re.IGNORECASE)
_TRACE_PRIVATE_JSON_KEY = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:username|user_name|full_name|first_name|"
    r"last_name|display_name|name|email|email_address|phone|phone_number|"
    r"biography|bio|external_url|website|caption|comment_text|gender|age|"
    r"birthday|date_of_birth|address|location|pk|user|profile|account|"
    r"account_id|account_login|user_id|user_ids|xsharing_user_ids|"
    r"ds_user_id|device_id|family_device_id|phone_id|recipient_id|"
    r"sender_id|owner_id|author_id|target_user_id|profile_pic_url|"
    r"profile_picture_url)(?:$|[^a-z0-9])")
_TRACE_PRIVATE_FIELD_TEXT = re.compile(
    r"(?i)(?P<prefix>\b(?:username|user_name|full_name|first_name|"
    r"last_name|display_name|name|email|email_address|phone|phone_number|"
    r"biography|bio|external_url|website|caption|comment_text|gender|age|"
    r"birthday|date_of_birth|address|location|pk|account_id|"
    r"profile_pic_url|account_login|user_id|user_ids|xsharing_user_ids|"
    r"ds_user_id|device_id|family_device_id|phone_id|recipient_id|"
    r"sender_id|owner_id|author_id|target_user_id)\b[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<value>[^,;\r\n\"'}]+)")
_TRACE_PRIVATE_HEADER_NAMES = frozenset({
    "x-ig-device-id", "x-ig-family-device-id", "x-mid",
    "x-pigeon-session-id", "ig-u-ds-user-id", "ig-u-rur",
    "ig-u-shbid", "ig-u-shbts", "ig-u-ig-direct-region-hint",
    "x-fb-video-waterfall-id", "x_fb_video_waterfall_id",
    "x-fb-photo-waterfall-id", "x_fb_photo_waterfall_id",
})
_SECRET_FIELD_TEXT = re.compile(
    r"(?i)(?P<prefix>\b(?:authorization|proxy[-_]?authorization|"
    r"session[-_]?id|sessionid|csrftoken|csrf[-_]?token|access[-_]?token|"
    r"refresh[-_]?token|token|password|passwd|secret|signature|api[-_]?key|"
    r"private[-_]?key|secret[-_]?key|auth[-_]?key|key|"
    r"hmac|signed[-_]?body|www[-_]?claim|x[-_]?ig[-_]?www[-_]?claim|"
    r"email(?:[-_]?address)?|phone(?:[-_]?number)?|first[-_]?name)"
    r"\b[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<value>[^\s,;\"'}]+)")
_COOKIE_FIELD_TEXT = re.compile(
    r"(?i)(?P<prefix>\b(?:cookie|set-cookie)\b[\"']?\s*[:=]\s*[\"']?)"
    r"[^\"\r\n]+")
_COOKIE_JSON_JOIN = re.compile(
    r"(?i)(?P<cookie>\bcookie\s*[:=]\s*\[REDACTED\])"
    r"(?=(?:\"[A-Za-z_][A-Za-z0-9_-]{0,63}\"|"
    r"'[A-Za-z_][A-Za-z0-9_-]{0,63}')\s*:|"
    r"[A-Za-z_][A-Za-z0-9_-]{0,63}\s*[:=])")
_URL_CREDENTIALS_TEXT = re.compile(
    r"(?i)(?P<prefix>\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_BEARER_TEXT = re.compile(r"(?i)\bBearer\s+[^\s,;\"'}]+")
_IGT_TEXT = re.compile(r"(?i)\bIGT:2:[A-Za-z0-9._~+/=%-]+")
_HMAC_TEXT = re.compile(r"(?i)\bhmac\.[A-Za-z0-9._~+/=%-]+")
_TRACE_URL_IN_TEXT = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>\"']+")
_TRACE_EMAIL_TEXT = re.compile(
    r"(?i)\b[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_TRACE_HANDLE_TEXT = re.compile(r"(?<![A-Za-z0-9_.])@[A-Za-z0-9_.]{1,30}\b")
_SAFE_AUTH_PREFIX = re.compile(
    r"(?i)\bauth_prefix\s*=\s*Bearer\s+IGT:2"
    r"(?![:A-Za-z0-9._~+/=%-])")


def _redact_text(text: str) -> tuple[str, bool]:
    """Redact credential-shaped values while preserving ordinary raw text."""
    changed = False
    # `Bearer IGT:2` is an intentionally safe scheme-only diagnostic emitted
    # by http_log.record; protect that exact marker, but not an actual token
    # suffix such as `Bearer IGT:2:SECRET`.
    safe_auth_prefixes = []

    def preserve_auth_prefix(match):
        index = len(safe_auth_prefixes)
        safe_auth_prefixes.append(match.group(0))
        return f"\x00SAFE_AUTH_PREFIX_{index}\x00"

    text, protected = _SAFE_AUTH_PREFIX.subn(preserve_auth_prefix, text)
    for pattern, replacement in (
            (_URL_CREDENTIALS_TEXT,
             lambda match: match.group("prefix") + "[REDACTED]@"),
            (_BEARER_TEXT, "Bearer [REDACTED]"),
            (_IGT_TEXT, "IGT:2:[REDACTED]"),
            (_HMAC_TEXT, "hmac.[REDACTED]"),
            (_COOKIE_FIELD_TEXT, lambda match: match.group("prefix") + "[REDACTED]"),
            (_SECRET_FIELD_TEXT, lambda match: match.group("prefix") + "[REDACTED]")):
        updated, count = pattern.subn(replacement, text)
        if count:
            changed = True
            text = updated
    for index, auth_prefix in enumerate(safe_auth_prefixes):
        text = text.replace(f"\x00SAFE_AUTH_PREFIX_{index}\x00", auth_prefix)
    return text, bool(changed or protected)


def _redact_object(value):
    """Recursively mask secret-valued JSON fields without dropping context."""
    changed = False
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if _SECRET_JSON_KEY.search(str(key)):
                result[key] = "[REDACTED]"
                changed = True
            else:
                result[key], item_changed = _redact_object(item)
                changed = changed or item_changed
        return result, changed
    if isinstance(value, list):
        result = []
        for item in value:
            safe, item_changed = _redact_object(item)
            result.append(safe)
            changed = changed or item_changed
        return result, changed
    if isinstance(value, str):
        safe, changed = _redact_text(value)
        return safe, changed
    return value, False


def mask_secrets(value, *, max_length: int | None = None) -> str:
    """Return a log-safe body/text representation with credential values masked.

    JSON bodies retain all non-secret fields. Plain text keeps its original
    formatting unless a sensitive value is found; bearer, IGT:2, HMAC, cookie,
    claim, and token-shaped values are never emitted verbatim.
    """
    if isinstance(value, (dict, list)):
        parsed = value
        text = ""
    else:
        text = str(value or "")
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            parsed = None
    if parsed is not None:
        safe, changed = _redact_object(parsed)
        if changed:
            text = json.dumps(safe, ensure_ascii=False, separators=(",", ":"),
                              default=str)
        elif not text:
            text = json.dumps(safe, ensure_ascii=False, separators=(",", ":"),
                              default=str)
        else:
            text, _ = _redact_text(text)
    else:
        text, _ = _redact_text(text)
    if max_length is not None and len(text) > max(0, int(max_length)):
        limit = max(0, int(max_length))
        text = text[:limit] + f"…<{len(text)} символов>"
    return text


def _trace_redact_object(value):
    """Mask credential and profile-value fields in full job-trace bodies."""
    changed = False
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if (_SECRET_JSON_KEY.search(str(key))
                    or _TRACE_PRIVATE_JSON_KEY.search(str(key))):
                result[key] = "[REDACTED]"
                changed = True
            else:
                result[key], item_changed = _trace_redact_object(item)
                changed = changed or item_changed
        return result, changed
    if isinstance(value, list):
        result = []
        for item in value:
            safe, item_changed = _trace_redact_object(item)
            result.append(safe)
            changed = changed or item_changed
        return result, changed
    if isinstance(value, str):
        safe = mask_secrets(value)
        safe, private_count = _TRACE_PRIVATE_FIELD_TEXT.subn(
            lambda match: match.group("prefix") + "[REDACTED]", safe)
        return safe, safe != value or bool(private_count)
    return value, False


def _known_secret_variants(values) -> set[str]:
    variants = set()
    for raw in values or ():
        secret = str(raw or "")
        if len(secret) < 4:
            continue
        variants.update((secret, urlencode({"v": secret})[2:]))
        try:
            from urllib.parse import quote, quote_plus
            variants.update((quote(secret, safe=""), quote_plus(secret, safe="")))
        except Exception:  # noqa: BLE001
            pass
    return {value for value in variants if value}


def _replace_known_secrets(text: str, values) -> str:
    for secret in sorted(_known_secret_variants(values), key=len, reverse=True):
        text = text.replace(secret, "[REDACTED]")
    return text


def mask_trace_text(value, *, redact_values=()) -> str:
    """Mask credentials and named personal fields without shortening text."""
    if isinstance(value, (dict, list)):
        payload = value
        text = ""
    else:
        text = str(value or "")
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            payload = None
    if payload is not None:
        safe, changed = _trace_redact_object(payload)
        text = (json.dumps(safe, ensure_ascii=False, separators=(",", ":"),
                           default=str) if changed or not text
                else mask_secrets(text))
    else:
        text = mask_secrets(text)
        text, _ = _TRACE_PRIVATE_FIELD_TEXT.subn(
            lambda match: match.group("prefix") + "[REDACTED]", text)
    text, _ = _TRACE_EMAIL_TEXT.subn("[REDACTED]", text)
    text, _ = _TRACE_HANDLE_TEXT.subn("@[REDACTED]", text)
    text = _replace_known_secrets(text, redact_values)
    text = _redact_embedded_urls(text, redact_values=redact_values)
    # Repair a malformed concatenation left by a legacy ``Cookie=...`` plus
    # JSON header dump; this is diagnostic punctuation only, never cookie data.
    text = _COOKIE_JSON_JOIN.sub(r"\g<cookie> ", text)
    return text


# Необязательный кэш DNS входного gateway. Это не Exit IP; HTTP-логи не
# вызывают этот резолвер и показывают gateway только как endpoint.
_RESOLVE_CACHE: dict[str, str] = {}
_RESOLVE_SEEN: set[str] = set()


def _resolve_ip(host: str) -> str:
    """Resolve the proxy gateway hostname, not its public Exit IP."""
    host = str(host or "").strip("[]")
    if not host:
        return ""
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return ""
    if host in _RESOLVE_CACHE:
        return _RESOLVE_CACHE[host]
    if host in _RESOLVE_SEEN:
        return ""
    _RESOLVE_SEEN.add(host)
    out: dict[str, str] = {}

    def _run():
        try:
            out["ip"] = socket.gethostbyname(host)
        except Exception:  # noqa: BLE001
            out["ip"] = ""

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(1.5)
    ip = out.get("ip", "")
    _RESOLVE_CACHE[host] = ip
    return ip


def _clean_proxy(proxy: str) -> str:
    """Хост:порт прокси без логина и пароля."""
    text = str(proxy or "").strip()
    if not text:
        return "—"
    # scheme://user:pass@host:port/path
    m = re.match(r"^[a-z0-9]+://(?:[^@/]+@)?([^/:?#]+[:/]?\d*)", text,
                 re.IGNORECASE)
    if m:
        return m.group(1).replace("/", "")
    # user:pass@host:port
    if "@" in text:
        tail = text.rsplit("@", 1)[-1]
        return tail.split("/")[0]
    return text.split("/")[0][:_MAX_HEADER]


def _normalize_exit_ip(value) -> str:
    """Return a canonical public-IP candidate, never a proxy hostname."""
    try:
        return ipaddress.ip_address(str(value or "").strip()).compressed
    except ValueError:
        return ""


def _proxy_label(proxy: str, exit_ip: str = "") -> str:
    """Display the gateway endpoint separately from a known egress IP."""
    if isinstance(proxy, dict):
        proxy = proxy.get("https") or proxy.get("http") or ""
    label = _clean_proxy(proxy)
    normalized_exit_ip = _normalize_exit_ip(exit_ip)
    if normalized_exit_ip:
        return f"{label} (Exit IP {normalized_exit_ip})"
    return label


def _headers_line(headers, *, redact_private_values: bool = False) -> str:
    out = []
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        name = str(key)
        low = name.lower()
        if low not in _ALLOWED_HEADERS:
            continue
        text = str(value)
        if (low == "ig-u-rur"
                or low in {"x-ig-device-id", "x-ig-family-device-id",
                           "x-mid", "ig-u-ds-user-id"}
                or (redact_private_values
                    and low in _TRACE_PRIVATE_HEADER_NAMES)):
            text = "present" if text.strip() else "absent"
        else:
            safe_text = mask_secrets(text)
            if _SECRET_VALUE.search(text) and safe_text == text:
                continue
            text = safe_text
        # This request-owned JSON header is the upload schema itself. It is
        # bounded by our native payload builder and must remain intact in the
        # detailed rupload diagnostic; truncate other free-form header values.
        if low != "x-instagram-rupload-params" and len(text) > _MAX_HEADER:
            text = text[:_MAX_HEADER] + "…"
        out.append(f"{name}={text}")
    return " ".join(out)


def _body_line(body, *, full: bool = False) -> str:
    if body is None:
        return ""
    text = mask_trace_text(body)
    if not text.strip():
        return ""
    text = " ".join(text.split())
    if not full and len(text) > _MAX_BODY:
        text = text[:_MAX_BODY] + f"…<{len(text)} симв.>"
    return text


def _header_value(headers, name: str) -> str:
    """Значение заголовка без учёта регистра (headers — dict или пара)."""
    if not headers:
        return ""
    items = headers.items() if hasattr(headers, "items") else headers
    want = name.lower()
    for key, value in items:
        if str(key).lower() == want:
            return str(value if value is not None else "").strip()
    return ""


def has_cookie(cookie_jar, url: str, name: str | None = None) -> bool:
    """Whether a named (or any) cookie is eligible for this URL under RFC scope."""
    wanted = str(name or "").strip().lower()
    if cookie_jar is None:
        return False
    try:
        parsed = urlsplit(str(url or ""))
        host = (parsed.hostname or "").lower().rstrip(".")
        request_path = parsed.path or "/"
        secure_request = parsed.scheme.lower() == "https"
    except Exception:  # noqa: BLE001
        host, request_path, secure_request = "", "/", False

    jar = getattr(cookie_jar, "jar", cookie_jar)
    try:
        cookies = list(jar)
    except TypeError:
        cookies = []
    except Exception:  # noqa: BLE001
        cookies = []
    if any(hasattr(cookie, "name") for cookie in cookies):
        for cookie in cookies:
            cookie_name = str(getattr(cookie, "name", "")).lower()
            if ((wanted and cookie_name != wanted)
                    or not str(getattr(cookie, "value", "") or "")):
                continue
            domain = str(getattr(cookie, "domain", "") or "").lower().lstrip(".")
            if not domain:
                continue
            domain_specified = bool(getattr(cookie, "domain_specified", False))
            if domain_specified:
                if host != domain and not host.endswith("." + domain):
                    continue
            elif host != domain:
                continue
            path = str(getattr(cookie, "path", "/") or "/")
            if not request_path.startswith(path):
                continue
            if (len(request_path) > len(path) and not path.endswith("/")
                    and request_path[len(path)] != "/"):
                continue
            if bool(getattr(cookie, "secure", False)) and not secure_request:
                continue
            return True
        return False

    # A plain mapping has no domain metadata, so this fallback is useful for
    # unit-level callers only. Production NativeIosClient passes its cookie
    # jar, where domain/path/secure scope above is enforced.
    try:
        getter = getattr(cookie_jar, "get_dict", None)
        values = getter() if callable(getter) else dict(cookie_jar)
        return any((not wanted or str(key).strip().lower() == wanted)
                   and bool(value) for key, value in values.items())
    except Exception:  # noqa: BLE001
        return False


def auth_scheme(value: str) -> str:
    """
    Схема авторизации БЕЗ самого токена: `Bearer`, `IGT:2`, `Basic`, …

    В логе важно видеть не только «Authorization есть», но и ЧТО в нём:
    `Bearer IGT:2:…` — нативная iOS-сессия, а голый `IGT:2:…` или `Basic …`
    означают, что заголовок собран не так. Само значение не печатаем.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    head = text.split(" ", 1)[0]
    # `IGT:2:...` без слова Bearer: схема — это `IGT:2`, а не весь токен.
    if " " not in text:
        if head.count(":") >= 2:
            parts = head.split(":", 2)
            return f"{parts[0]}:{parts[1]}"
        if ":" in head:
            return head.split(":", 1)[0]
        # Never echo a scheme-less opaque credential (for example a JWT).
        return head if head.lower() in {"basic", "bearer", "digest", "token"} \
            else "token"
    return head


def request_line(method: str, url: str, headers=None,
                 proxy: str = "", status: int = 0,
                 cookie_jar=None, exit_ip: str = "",
                 redact_private_values: bool = False) -> str:
    """
    Строка диагностики ИСХОДЯЩЕГО запроса — то, что реально ушло в сеть.

    Зачем: при `403 login_required` в логе задания не было ни одного из
    полей, по которым видно, ЧЕМ именно POST отличается от проходящего GET —
    наличием Bearer, типом тела и sessionid-cookie, применимой к URL. Теперь в строке:
    `req_auth`/`has_auth`/`auth_scheme`, `req_content_type`,
    `req_has_cookie`, `has_cookie_sessionid`, `has_www_claim`; `ig-u-rur` и
    `X-Mid` выводятся только как признаки наличия, `Accept-Language` — открыто.

    Секреты не печатаются: Bearer и Cookie только признаками наличия,
    WWW-Claim — только masked/present с длиной, без значения claim. DNS
    gateway остаётся endpoint-меткой; Exit IP добавляется только когда
    известен из checker/session, без подмены его DNS-адресом шлюза.
    """
    method = str(method or "").upper()
    path = str(url or "").split("?")[0]
    auth = _header_value(headers, "Authorization")
    cookie = _header_value(headers, "Cookie")
    scheme = auth_scheme(auth)
    out = [f"ИСХОДЯЩИЙ {method} {path}"]
    if proxy:
        out.append(f"прокси {_proxy_label(proxy, exit_ip)}")
    if status:
        out.append(f"HTTP {status}")
    auth_text = auth.strip()
    auth_valid = _is_valid_ig_authorization(auth_text)
    auth_state = ("absent" if not auth_text else
                  "present" if auth_valid else
                  "stub" if _authorization_stub(auth_text) else "invalid")
    claim = _header_value(headers, "X-IG-WWW-Claim")
    try:
        from . import ios_session as _ios_session
        normalized_claim = _ios_session.normalize_www_claim(claim)
        claim_kind = _ios_session.classify_www_claim(normalized_claim)
    except Exception:  # noqa: BLE001
        normalized_claim = claim if claim and not any(
            char.isspace() for char in claim) else ""
        claim_kind = ("missing" if not normalized_claim else
                      "zero" if normalized_claim == "0" else
                      "hmac" if normalized_claim.lower().startswith("hmac.")
                      else "other")
    nonzero_claim = claim_kind in {"hmac", "other"}
    out.append(f"req_auth={bool(auth)}")
    out.append(f"has_auth={bool(auth)}")
    out.append(f"auth_scheme={scheme or '—'}")
    out.append(f"authorization_state={auth_state}")
    out.append(f"authorization_length={len(auth_text)}")
    if auth_valid:
        out.append(f"authorization_sha8={_authorization_sha8(auth_text)}")
    out.append("req_content_type="
               + (_header_value(headers, "Content-Type") or "—"))
    jar_has_cookie = has_cookie(cookie_jar, url)
    out.append(f"req_has_cookie={bool(cookie or jar_has_cookie)}")
    if "rupload_" in path.lower():
        cookie_names = set()
        for part in cookie.split(";"):
            name, sep, _value = part.partition("=")
            if sep and name.strip():
                cookie_names.add(name.strip().lower())
        has_sessionid = ("sessionid" in cookie_names
                         or has_cookie(cookie_jar, url, "sessionid"))
        out.append(f"has_cookie_sessionid={has_sessionid}")
        out.append(f"has_www_claim={nonzero_claim}")
        out.append("x-ig-www-claim=" + (
            f"present(masked,len={len(normalized_claim)})" if nonzero_claim
            else "zero" if claim_kind == "zero"
            else "invalid" if claim else "absent"))
        out.append(f"www_claim_kind={claim_kind}")
        if nonzero_claim:
            out.append(f"www_claim_length={len(normalized_claim)}")
            out.append("www_claim_sha256_prefix=" + hashlib.sha256(
                normalized_claim.encode("utf-8", errors="replace")
                ).hexdigest()[:12])
        rur = _header_value(headers, "ig-u-rur")
        out.append("ig-u-rur=" + ("present" if rur else "absent"))
    mid = (_header_value(headers, "X-Mid")
           or _header_value(headers, "X-MID"))
    out.append("X-Mid=" + ("present" if mid else "—"))
    out.append(f"has_www_claim={nonzero_claim}"
               if "rupload_" not in path.lower() else "")
    out.append("Accept-Language="
               + (_header_value(headers, "Accept-Language") or "—"))
    return " · ".join(part for part in out if part)


def set_enabled(value: bool) -> None:
    global _ENABLED
    _ENABLED = bool(value)


def is_enabled() -> bool:
    return bool(_ENABLED)


_ENABLED = False
# Куда уходит строка помимо файла лога: callable(level, message).
_sink = None


def set_sink(callback) -> None:
    global _sink
    _sink = callback


# Полная трассировка независима от «Подробных логов (HTTP/TLS)»: она
# включается отдельной настройкой и записывается только в task_logs и
# trace_job_<id>.log через callback из api.py.
_TRACE_ENABLED = False
_trace_sink = None
_trace_counter = count(1)
_trace_counter_lock = threading.Lock()

_TRACE_SAFE_METADATA_KEYS = frozenset({
    "authorization_prefix", "authorization_present", "authorization_state",
    "authorization_length", "authorization_sha8", "has_auth",
    "auth_mode", "primary_auth_mode", "fallback_auth_mode",
    "upload_auth_mode", "bind_auth_mode", "bind_attempted",
    "auth_mode_matched",
    "fallback_reason", "fallback_auth_succeeded", "fallback_error_class",
    "igt2_refresh_required", "sent_field_lengths",
    "has_cookie", "has_cookie_sessionid", "has_sessionid",
    "cookie_present", "cookie_names",
    "request_cookie_names", "response_cookie_names", "wire_cookie_header_present",
    "wire_cookie_names", "jar_cookie_names", "user_field_states",
    "preserved_fields", "blocking_flags", "profile_edit_params",
    "profile_edit_param_keys",
    "request_body_safe_value_types", "multipart_part_names",
    "multipart_file_content_type",
    "rupload_status", "upload_id_matched", "upload_id_type",
    "www_claim", "www_claim_kind", "www_claim_action",
    "fresh_www_claim_present", "www_claim_length",
    "www_claim_sha256_prefix", "fresh_www_claim_kind",
    "timezone_name", "resolved_timezone", "resolved_timezone_offset",
    "timezone_source", "timezone_fallback_reason", "proxy_geo_timezone",
    "timezone_mismatch",
    "user_keys", "user_state", "xsharing_user_ids_count",
    "xsharing_user_ids_present", "sessionid_cookie_present",
    "requested_fields", "sent_fields", "skipped_missing_fields",
    "changed_fields", "name_source", "bio_update_status",
    "bio_len_requested", "bio_len_returned", "bio_returned_present",
    "changed", "final_task_status", "failed_step", "http_status",
    "error_code", "logout_reason", "logout_expectedness",
    "completed_steps", "skipped_steps", "requested_steps",
    "avatar_update_status", "ig_status", "account_id", "account_status",
    "account_results", "has_x_fb_debug",
})
_TRACE_SAFE_BODY_FIELDS = frozenset({
    "upload_id", "media_type", "source_type", "timezone_offset",
    "use_fbuploader",
    "offset", "x-entity-length", "upload_media_width",
    "upload_media_height", "upload_media_duration_ms",
})
_PROFILE_EDIT_FIELDS = (
    "username", "first_name", "full_name", "biography", "external_url",
    "email", "phone_number", "gender",
)
_CURRENT_USER_BLOCKING_FLAGS = (
    "action_blocked", "blocked_by_viewer", "blocking", "has_blocked_viewer",
    "has_legacy_bb_pending_profile_picture_update",
    "has_mv4b_pending_profile_picture_update",
    "is_action_blocked", "is_blocked", "is_blocked_by_viewer", "is_daily_limit_blocking",
    "is_disabled", "is_mv4b_application_matured_for_profile_edit",
    "is_mv4b_biz_asset_profile_locked", "is_mv4b_max_profile_edit_reached",
    "is_restricted", "is_restricted_by_viewer", "is_spam", "is_suspended",
    "is_user_blocked", "is_verified_by_mv4b", "is_viewer_blocked",
    "restricted_by_viewer", "restricting",
)
_CURRENT_USER_SAFE_BOOLEAN_FIELDS = frozenset(
    _CURRENT_USER_BLOCKING_FLAGS + (
        "has_anonymous_profile_picture", "is_business", "is_creator",
        "is_private", "is_professional_account", "is_verified"))
_CURRENT_USER_SAFE_INTEGER_FIELDS = {
    # Small protocol enums and a bounded offset are useful diagnostics; raw
    # identifiers, counts, gender, and other profile attributes stay omitted.
    "account_type": (0, 3),
    "timezone_offset": (-50400, 50400),
}
_CURRENT_USER_TIMEZONE_FIELDS = (
    "last_seen_timezone", "timezone", "timezone_id", "timezone_name", "tz_name",
)
_TRACE_SAFE_MULTIPART_PART_NAMES = frozenset({
    "_uid", "_uuid", "_csrftoken", "device_id", "profile_pic",
})
_EDIT_PROFILE_TRACE_FIELDS = frozenset(
    _PROFILE_EDIT_FIELDS + ("_uid", "_uuid", "device_id", "raw_text",
                            "_csrftoken"))
_RESPONSE_DIAGNOSTIC_FIELDS = (
    "status", "error_type", "message", "feedback_title",
    "feedback_message", "error_title",
)
_REJECTED_FIELD_CONTAINERS = frozenset({
    "invalid_fields", "invalid_field_names", "rejected_fields",
    "rejected_field_names", "invalid_params", "invalid_parameters",
    "rejected_params", "field_errors", "error_fields", "errors",
})
_ERROR_DIAGNOSTIC_CONTAINERS = frozenset({
    "error", "errors", "feedback", "feedback_data", "validation",
    "details", "response",
})
_REJECTED_FIELD_DESCRIPTORS = frozenset({
    "field", "field_name", "parameter", "param", "name",
})
_REJECTED_FIELD_META = frozenset({
    "status", "error", "errors", "error_type", "message", "title",
    "detail", "code", "type", "reason",
})
_REJECTED_FIELD_SECRET = re.compile(
    r"(?i)(authorization|proxy[-_]?authorization|cookie|session|csrf|token|"
    r"password|passwd|secret|signature|hmac|claim|credential|api[-_]?key)")
_REJECTED_FIELD_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_SET_AUTHORIZATION_HEADERS = (
    "ig-set-authorization", "x-ig-set-authorization",
)
_SET_WWW_CLAIM_HEADERS = (
    "ig-set-www-claim", "x-ig-set-www-claim",
    "ig-www-claim", "x-ig-www-claim",
)
_SET_SSO_HEADERS = (
    "ig-set-use-auth-header-for-sso", "x-ig-set-use-auth-header-for-sso",
)
_SET_IG_U_HEADERS = (
    "ig-set-ig-u-ds-user-id", "x-ig-set-ig-u-ds-user-id",
    "ig-set-ig-u-rur", "x-ig-set-ig-u-rur",
    "ig-set-u-rur", "x-ig-set-u-rur",
    "ig-set-ig-u-shbid", "x-ig-set-ig-u-shbid",
    "ig-set-ig-u-shbts", "x-ig-set-ig-u-shbts",
    "ig-set-ig-u-ig-direct-region-hint",
    "x-ig-set-ig-u-ig-direct-region-hint",
)


def set_trace_enabled(value: bool) -> None:
    global _TRACE_ENABLED
    _TRACE_ENABLED = bool(value)


def is_trace_enabled() -> bool:
    return bool(_TRACE_ENABLED)


def set_trace_sink(callback) -> None:
    global _trace_sink
    _trace_sink = callback


def _trace_request_id() -> str:
    with _trace_counter_lock:
        return str(next(_trace_counter))


def _trace_safe_value(value, key: str = "", *, allow_field_names: bool = False):
    """Recursively sanitize trace fields without shortening any text."""
    low = str(key or "").strip().lower()
    if low in _TRACE_PRIVATE_HEADER_NAMES and not allow_field_names:
        return "present" if value not in (None, "", False) else "absent"
    if (not allow_field_names and low not in _TRACE_SAFE_METADATA_KEYS
            and (_SECRET_JSON_KEY.search(low)
                 or _TRACE_PRIVATE_JSON_KEY.search(low))):
        return "[REDACTED]"
    if isinstance(value, dict):
        preserve_names = allow_field_names or low in {
            "user_field_states", "sent_field_lengths", "blocking_flags",
            "profile_edit_params"}
        result = {}
        for name, item in value.items():
            clean_name = str(name)
            result[clean_name] = _trace_safe_value(
                item, clean_name, allow_field_names=preserve_names)
        return result
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        if isinstance(value, set):
            items.sort(key=lambda item: str(item))
        return [_trace_safe_value(item, low,
                                  allow_field_names=allow_field_names)
                for item in items]
    if isinstance(value, bytes):
        return {"bytes": len(value)}
    if isinstance(value, str):
        return mask_trace_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return mask_secrets(str(value))


def trace_event(event: str, *, task_id: int | None = None,
                level: str = "info", **fields) -> str:
    """Write one untruncated, millisecond-stamped JSONL trace record."""
    if not _TRACE_ENABLED:
        return ""
    try:
        timestamp = datetime.now().astimezone().isoformat(timespec="milliseconds")
        row = {"ts": timestamp, "event": str(event or "trace")}
        if task_id is not None:
            try:
                row["task_id"] = max(0, int(task_id or 0))
            except (TypeError, ValueError):
                row["task_id"] = 0
        for key, value in fields.items():
            row[str(key)] = _trace_safe_value(value, str(key))
        line = json.dumps(row, ensure_ascii=False, separators=(",", ":"),
                          default=str)
    except Exception as exc:  # noqa: BLE001
        log.debug("trace record build failed: %s", type(exc).__name__)
        return ""
    callback = _trace_sink
    if callback is not None:
        try:
            callback(level, line, task_id)
        except TypeError:
            # Keep compatibility with a two-argument test/application sink.
            try:
                callback(level, line)
            except Exception:  # noqa: BLE001
                pass
        except Exception:  # noqa: BLE001
            pass
    return line


_TASK_RESULT_STATUSES = frozenset({
    "running", "scheduled", "stopping", "stopped", "done", "error",
    "failed", "partial_failed", "session_expired",
})
_TASK_STEP_NAMES = frozenset({
    "start", "schedule", "queue", "login", "current_user", "soft_check",
    "warmup", "profile", "profile_clean", "avatar_upload",
    "change_profile_picture", "edit_profile", "profile_name", "bio",
    "bio_link", "professional_account", "stories", "story_before",
    "story_after", "publish", "remaining_profile", "remaining_publish",
    "remaining_steps", "scenario", "sniper", "farm", "follow",
    "rupload_igphoto", "rupload_igvideo", "configure", "task_runner",
})
_TASK_ERROR_CODES = frozenset({
    "session_expired", "avatar_bind_failed", "avatar_update_failed",
    "avatar_missing", "avatar_unconfirmed", "bio_mismatch", "bio_failed",
    "bio_unconfirmed", "profile_contact_required", "profile_step_failed",
    "step_exception", "http_error", "network_error", "task_setup_failed",
    "task_interrupted",
    "no_work", "user_stopped", "task_timeout", "creative_missing",
    "task_error",
})
_TASK_BIO_STATUSES = frozenset({
    "updated", "failed", "mismatch", "unconfirmed", "skipped", "mixed",
})
_TASK_AVATAR_STATUSES = frozenset({
    "succeeded", "failed", "unconfirmed", "skipped", "mixed",
})
_TASK_IG_STATUSES = frozenset({
    "ok", "fail", "error", "success", "other", "missing", "not_sent",
    "mixed",
})
_TASK_LOGOUT_EXPECTEDNESS = frozenset({"expected", "unexpected", "unknown"})


def _safe_task_status(value):
    value = str(value or "").strip().lower()
    return value if value in _TASK_RESULT_STATUSES else "failed"


def _safe_task_step(value):
    value = str(value or "").strip().lower()
    return value if value in _TASK_STEP_NAMES else ""


def _safe_task_steps(value):
    if not isinstance(value, (list, tuple, set)):
        return []
    steps = []
    for item in value:
        safe = _safe_task_step(item)
        if safe and safe not in steps:
            steps.append(safe)
    return steps


def _safe_task_error_code(value):
    value = str(value or "").strip().lower()
    return value if value in _TASK_ERROR_CODES else ("task_error" if value else None)


def _safe_task_ig_status(value):
    value = str(value or "").strip().lower()
    if not value:
        return None
    return value if value in _TASK_IG_STATUSES else "other"


def _safe_task_int(value, *, minimum=None, maximum=None):
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


def sanitize_task_result(value) -> dict:
    """Return only the finite, non-sensitive fields allowed in a task result."""
    value = value if isinstance(value, dict) else {}
    out = {
        "final_task_status": _safe_task_status(
            value.get("final_task_status", value.get("status"))),
        "failed_step": _safe_task_step(value.get("failed_step")) or None,
        "http_status": _safe_task_int(
            value.get("http_status"), minimum=100, maximum=599),
        "error_code": _safe_task_error_code(value.get("error_code")),
        "logout_reason": _safe_task_int(
            value.get("logout_reason"), minimum=0, maximum=999),
        "logout_expectedness": (
            str(value.get("logout_expectedness") or "").strip().lower()
            if str(value.get("logout_expectedness") or "").strip().lower()
            in _TASK_LOGOUT_EXPECTEDNESS else None),
        "completed_steps": _safe_task_steps(value.get("completed_steps")),
        "skipped_steps": _safe_task_steps(value.get("skipped_steps")),
        "requested_steps": _safe_task_steps(value.get("requested_steps")),
        "avatar_update_status": (
            str(value.get("avatar_update_status") or "").strip().lower()
            if str(value.get("avatar_update_status") or "").strip().lower()
            in _TASK_AVATAR_STATUSES else None),
        "bio_update_status": (
            str(value.get("bio_update_status") or "").strip().lower()
            if str(value.get("bio_update_status") or "").strip().lower()
            in _TASK_BIO_STATUSES else None),
        "ig_status": _safe_task_ig_status(value.get("ig_status")),
    }
    account_results = value.get("account_results")
    safe_accounts = []
    if isinstance(account_results, list):
        for item in account_results[:500]:
            if not isinstance(item, dict):
                continue
            account_id = _safe_task_int(item.get("account_id"), minimum=1)
            if account_id is None:
                continue
            entry = sanitize_task_result({
                **item,
                "final_task_status": item.get(
                    "account_status", item.get("final_task_status", "running")),
            })
            safe_accounts.append({
                "account_id": account_id,
                "account_status": entry["final_task_status"],
                **{key: entry[key] for key in (
                    "failed_step", "http_status", "error_code",
                    "logout_reason", "logout_expectedness", "completed_steps",
                    "skipped_steps", "requested_steps", "avatar_update_status",
                    "bio_update_status", "ig_status")},
            })
    out["account_results"] = safe_accounts
    return out


def task_error_metadata(exc, *, failed_step=None, error_code=None,
                        session_expired: bool = False) -> dict:
    """Extract only safe HTTP/logout fields from an exception chain."""
    pending = [exc]
    seen = set()
    http_status = None
    logout_reason = None
    contact_required = False
    while pending and len(seen) < 32:
        current = pending.pop(0)
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        response = getattr(current, "response", None)
        candidates = (current, response)
        for candidate in candidates:
            if candidate is None:
                continue
            if http_status is None:
                http_status = _safe_task_int(
                    getattr(candidate, "status_code", None),
                    minimum=100, maximum=599)
            if http_status is None:
                http_status = _safe_task_int(
                    getattr(candidate, "avatar_update_http_status", None),
                    minimum=100, maximum=599)
            if logout_reason is None:
                for attr in ("logout_reason", "_kraken_logout_reason"):
                    logout_reason = _safe_task_int(
                        getattr(candidate, attr, None), minimum=0, maximum=999)
                    if logout_reason is not None:
                        break
            if candidate is response:
                try:
                    payload = response.json()
                except Exception:  # noqa: BLE001
                    payload = _json_parse(getattr(response, "text", ""))
                body = str(getattr(response, "text", "") or "")
                response_url = str(getattr(response, "url", "") or "")
                if not response_url:
                    response_url = str(
                        getattr(current, "_kraken_endpoint", "") or "")
                status = _safe_task_int(
                    getattr(response, "status_code", None),
                    minimum=100, maximum=599)
                if (status == 400 and is_profile_edit_url(response_url)
                        and profile_contact_required(
                            payload if payload is not None else body)):
                    contact_required = True
                if logout_reason is None:
                    found, raw_reason = _find_json_field(
                        payload, "logout_reason")
                    if found:
                        logout_reason = _safe_task_int(
                            raw_reason, minimum=0, maximum=999)
                    if logout_reason is None:
                        match = re.search(
                            r"[\"']?logout_reason[\"']?\s*[:=]\s*"
                            r"[\"']?(\d+)", body, re.IGNORECASE)
                        if match:
                            logout_reason = _safe_task_int(
                                match.group(1), minimum=0, maximum=999)
        for name in ("raw", "__cause__", "__context__"):
            try:
                nested = getattr(current, name, None)
            except Exception:  # noqa: BLE001
                nested = None
            if nested is not None and id(nested) not in seen:
                pending.append(nested)

    code = ("profile_contact_required" if contact_required
            else _safe_task_error_code(error_code))
    expectedness = None
    if session_expired:
        expectedness = "expected" if logout_reason == 2 else "unknown"
    return sanitize_task_result({
        "final_task_status": "session_expired" if session_expired else "failed",
        "failed_step": failed_step,
        "http_status": http_status,
        "error_code": code,
        "logout_reason": logout_reason,
        "logout_expectedness": expectedness,
    })


def format_task_final_line(result) -> str:
    """Human-readable final task line built only from sanitized metadata."""
    safe = sanitize_task_result(result)
    parts = []
    if safe["failed_step"]:
        parts.append(f"step={safe['failed_step']}")
    if safe["http_status"] is not None:
        parts.append(f"http={safe['http_status']}")
    if safe["logout_reason"] is not None:
        parts.append(f"logout_reason={safe['logout_reason']}")
    if safe["logout_expectedness"]:
        parts.append(f"logout_expectedness={safe['logout_expectedness']}")
    if safe["error_code"] and safe["final_task_status"] not in {
            "done", "stopped"}:
        parts.append(f"error_code={safe['error_code']}")
    for label, key in (("completed", "completed_steps"),
                       ("skipped", "skipped_steps"),
                       ("requested", "requested_steps")):
        values = safe[key]
        if not values:
            continue
        shown = values[:12]
        suffix = f",+{len(values) - len(shown)}" if len(values) > len(shown) else ""
        parts.append(f"{label}={','.join(shown)}{suffix}")
    for label, key in (("avatar", "avatar_update_status"),
                       ("bio", "bio_update_status")):
        if safe[key]:
            parts.append(f"{label}_update_status={safe[key]}")
    if safe["ig_status"]:
        parts.append(f"ig_status={safe['ig_status']}")
    context = f" ({', '.join(parts)})" if parts else ""
    return f"задание завершено: {safe['final_task_status']}{context}"


def trace_task_final_result(task_id: int, result) -> str:
    """Write one structured, allowlisted final task record."""
    safe = sanitize_task_result(result)
    return trace_event("task.final_result", task_id=task_id, **safe)


def trace_edit_profile_fields(*, stage: str = "request",
                              requested_fields=(), sent_fields=(),
                              sent_field_lengths=None,
                              preserved_fields=(), profile_edit_params=(),
                              skipped_missing_fields=(),
                              name_source: str = "missing",
                              bio_update_status: str = "",
                              bio_len_requested=None,
                              bio_len_returned=None,
                              bio_returned_present=None, changed=None,
                              changed_fields=(),
                              task_id: int | None = None) -> str:
    """Trace edit_profile field names and lengths, never profile values."""
    allowed_stages = {"request", "result"}
    stage = str(stage or "request").strip().lower()
    if stage not in allowed_stages:
        stage = "request"

    def field_names(values):
        if isinstance(values, str):
            values = (values,)
        try:
            source = tuple(values or ())
        except TypeError:
            source = ()
        output = []
        seen = set()
        for value in source:
            name = str(value or "").strip().lower()
            if name in _EDIT_PROFILE_TRACE_FIELDS and name not in seen:
                output.append(name)
                seen.add(name)
        return output

    source = str(name_source or "missing").strip().lower()
    if source not in {"first_name", "full_name", "missing"}:
        source = "missing"
    fields = {
        "requested_fields": field_names(requested_fields),
        "sent_fields": field_names(sent_fields),
        "preserved_fields": field_names(preserved_fields),
        "profile_edit_params": field_names(profile_edit_params),
        "skipped_missing_fields": field_names(skipped_missing_fields),
        "changed_fields": field_names(changed_fields),
        "name_source": source,
    }
    if sent_field_lengths is not None:
        safe_lengths = {}
        if isinstance(sent_field_lengths, dict):
            for raw_name, value in sent_field_lengths.items():
                name = str(raw_name or "").strip().lower()
                if (name in _EDIT_PROFILE_TRACE_FIELDS
                        and isinstance(value, int)
                        and not isinstance(value, bool) and value >= 0):
                    safe_lengths[name] = value
        fields["sent_field_lengths"] = safe_lengths
    status = str(bio_update_status or "").strip().lower()
    if status in {"updated", "unconfirmed", "mismatch", "failed"}:
        fields["bio_update_status"] = status
    for key, value in (("bio_len_requested", bio_len_requested),
                       ("bio_len_returned", bio_len_returned)):
        if value is None:
            fields[key] = None
        elif isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            fields[key] = value
    if bio_returned_present is not None:
        fields["bio_returned_present"] = bool(bio_returned_present)
    if changed is not None:
        fields["changed"] = bool(changed)
    return trace_event(f"edit_profile.{stage}", task_id=task_id,
                       level="warn" if status in {"mismatch", "failed"}
                       else "info", **fields)


def _header_pairs(headers):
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


def _names_from_cookie_header(value: str) -> set[str]:
    names = set()
    for part in str(value or "").split(";"):
        name, sep, _value = part.partition("=")
        if sep and name.strip():
            names.add(name.strip())
    return names


def _cookie_names_from_sources(headers=None, *sources, url: str = "") -> list[str]:
    names = _names_from_cookie_header(_header_value(headers, "Cookie"))
    for source in sources:
        if source is None:
            continue
        jar = getattr(source, "jar", source)
        try:
            cookies = list(jar)
        except Exception:  # noqa: BLE001
            cookies = []
        if any(hasattr(cookie, "name") for cookie in cookies):
            for cookie in cookies:
                name = str(getattr(cookie, "name", "") or "").strip()
                if not name:
                    continue
                try:
                    eligible = not url or has_cookie(source, url, name)
                except Exception:  # noqa: BLE001
                    eligible = True
                if eligible:
                    names.add(name)
            continue
        try:
            getter = getattr(source, "get_dict", None)
            mapping = getter() if callable(getter) else dict(source)
            names.update(str(name).strip() for name in mapping
                         if str(name).strip())
        except Exception:  # noqa: BLE001
            pass
    return sorted(names, key=str.lower)


def _set_cookie_names(headers) -> list[str]:
    names = set()
    for key, value in _header_pairs(headers):
        if str(key).strip().lower() != "set-cookie":
            continue
        # Multiple Set-Cookie headers are sometimes folded into one value;
        # split only at a comma that begins another name=value pair so the
        # comma in Expires=Wed, 21 Oct ... is kept intact.
        for item in re.split(r",(?=\s*[^,;=\s]+\s*=)", str(value or "")):
            first = item.split(";", 1)[0]
            name, sep, _value = first.partition("=")
            if sep and name.strip():
                names.add(name.strip())
    return sorted(names, key=str.lower)


def _trace_url(url: str, params=None, redact_values=(), *,
               _mask_text: bool = True) -> str:
    text = _replace_known_secrets(str(url or ""), redact_values)
    try:
        parsed = urlsplit(text)
        path = parsed.path
        host = (parsed.hostname or "").lower()
        path = re.sub(
            r"(?i)(/(?:token|api[-_]?key|secret|auth|key|rotate|rotation)/)"
            r"[^/]+",
            r"\1[REDACTED]", path)
        if host == "api.telegram.org":
            path = re.sub(r"(?i)(/bot)[^/]+", r"\1[REDACTED]", path)
        if host in {"2fa.live", "2fa.fb.tools"}:
            path = re.sub(r"(?i)(/tok/|/api/)[^/]+$",
                          r"\1[REDACTED]", path)
        if host.endswith("instagram.com"):
            path = re.sub(r"(?i)(/users/)[^/]+", r"\1[REDACTED]", path)
            for route in ("friendships", "media", "clips", "comments"):
                path = re.sub(rf"(?i)(/{route}/)\d+(?=/|$)",
                              r"\1[REDACTED]", path)
            path = re.sub(r"(?i)(/feed/user/)\d+(?=/|$)",
                          r"\1[REDACTED]", path)
        pairs = list(parse_qsl(parsed.query, keep_blank_values=True))
        if isinstance(params, dict):
            pairs.extend((str(key), str(value)) for key, value in params.items())
        safe_pairs = []
        for key, value in pairs:
            if (_SECRET_JSON_KEY.search(str(key).lower())
                    or _TRACE_PRIVATE_JSON_KEY.search(str(key))):
                value = "[REDACTED]"
            else:
                value = _TRACE_EMAIL_TEXT.sub("[REDACTED]", str(value))
                value = _TRACE_HANDLE_TEXT.sub("@[REDACTED]", value)
            safe_pairs.append((key, value))
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        safe = urlunsplit((parsed.scheme, netloc, path,
                           urlencode(safe_pairs, doseq=True), ""))
    except Exception:  # noqa: BLE001
        safe = text
    return (mask_trace_text(safe, redact_values=redact_values)
            if _mask_text else safe)


def _redact_embedded_urls(text: str, *, redact_values=()) -> str:
    """Sanitize URLs echoed by plain-text worker/transport diagnostics."""
    def replace(match):
        raw = match.group(0)
        suffix = ""
        while raw and raw[-1] in ",.;!?":
            suffix = raw[-1] + suffix
            raw = raw[:-1]
        if not raw:
            return match.group(0)
        return _trace_url(raw, redact_values=redact_values,
                          _mask_text=False) + suffix

    return _TRACE_URL_IN_TEXT.sub(replace, str(text or ""))


def _safe_request_body_scalar(value) -> str:
    """Render allowlisted values with lowercase booleans for both JSON and forms."""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    # Some callers hand us values that have already passed through a form or
    # JSON encoder. Normalize those textual booleans too, so the safe-value
    # schema never varies between native bools and their serialized spelling.
    if text.strip().lower() in {"true", "false"}:
        return text.strip().lower()
    return text


def _request_scalar_type(value) -> str:
    """Report the JSON scalar type separately from its safe string value."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    return "other"


def _multipart_body_shape(body, content_type: str) -> dict:
    """Extract only ordered form part names and the first file part MIME type."""
    if (not isinstance(body, bytes) or len(body) > 2_000_000
            or "multipart/form-data" not in str(content_type or "").lower()):
        return {}
    try:
        media_type = Message()
        media_type["Content-Type"] = str(content_type)
        boundary = media_type.get_param("boundary", header="Content-Type")
        if not isinstance(boundary, str) or not (1 <= len(boundary) <= 200):
            return {}
        boundary_bytes = boundary.encode("ascii")
    except (LookupError, UnicodeEncodeError, TypeError, ValueError):
        return {}
    delimiter = b"--" + boundary_bytes
    names = []
    file_content_type = ""
    for chunk in body.split(delimiter)[1:65]:
        if chunk.startswith(b"--"):
            break
        part = chunk.lstrip(b"\r\n")
        header_block, separator, _part_value = part.partition(b"\r\n\r\n")
        if not separator:
            continue
        part_headers = {}
        for line in header_block.split(b"\r\n")[:32]:
            raw_name, colon, raw_value = line.partition(b":")
            if not colon:
                continue
            try:
                header_name = raw_name.decode("ascii").strip().lower()
                header_value = raw_value.decode("latin-1").strip()
            except (UnicodeDecodeError, AttributeError):
                continue
            if header_name in {"content-disposition", "content-type"}:
                part_headers[header_name] = header_value
        disposition = Message()
        raw_disposition = part_headers.get("content-disposition", "")
        if raw_disposition:
            try:
                disposition["Content-Disposition"] = raw_disposition
                part_name = disposition.get_param(
                    "name", header="Content-Disposition", unquote=True)
                filename = disposition.get_param(
                    "filename", header="Content-Disposition", unquote=True)
            except (LookupError, TypeError, ValueError):
                part_name = filename = None
            if (isinstance(part_name, str)
                    and part_name.lower() in _TRACE_SAFE_MULTIPART_PART_NAMES):
                names.append(part_name.lower())
            if filename is not None and not file_content_type:
                file_type = Message()
                raw_file_type = part_headers.get("content-type", "")
                if raw_file_type:
                    try:
                        file_type["Content-Type"] = raw_file_type
                        parsed_type = str(file_type.get_content_type() or "").lower()
                    except (LookupError, TypeError, ValueError):
                        parsed_type = ""
                    if re.fullmatch(
                            r"[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/"
                            r"[a-z0-9][a-z0-9!#$&^_.+-]{0,63}", parsed_type):
                        file_content_type = parsed_type
    result = {}
    if names:
        result["multipart_part_names"] = names
    if file_content_type:
        result["multipart_file_content_type"] = file_content_type
    return result


def _request_body_shape(*, data=None, json_body=None, content=None,
                        params=None, headers=None) -> dict:
    raw_content_type = _header_value(headers, "Content-Type")
    content_type = raw_content_type.lower()
    body = json_body if json_body is not None else (
        data if data is not None else content)
    if isinstance(body, bytes):
        body_size = len(body)
    elif body is None:
        body_size = 0
    elif isinstance(body, (dict, list, tuple)):
        try:
            body_size = len(json.dumps(body, ensure_ascii=False,
                                       default=str).encode("utf-8"))
        except Exception:  # noqa: BLE001
            body_size = 0
    else:
        body_size = len(str(body).encode("utf-8", "replace"))

    outer_keys = sorted(str(key) for key in params) if isinstance(params, dict) else []
    payload = None
    form_keys = []
    if isinstance(body, (dict, list)):
        payload = body
    elif isinstance(body, str) and len(body) <= 2_000_000:
        try:
            payload = json.loads(body)
        except (TypeError, ValueError):
            if "application/x-www-form-urlencoded" in content_type or "signed_body=" in body:
                try:
                    form = parse_qs(body, keep_blank_values=True)
                    form_keys = sorted(form)
                    signed_values = form.get("signed_body") or []
                    if signed_values:
                        signed = str(signed_values[0])
                        if signed.startswith("SIGNATURE."):
                            payload = json.loads(signed[len("SIGNATURE."):])
                except (TypeError, ValueError):
                    payload = None
    elif isinstance(body, bytes) and len(body) <= 2_000_000 \
            and "application/json" in content_type:
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, TypeError, ValueError):
            payload = None

    key_names: set[str] = set()
    safe_values: dict[str, str] = {}
    safe_value_types: dict[str, str] = {}
    upload_ids: set[str] = set()

    def visit(node, depth=0):
        if depth > 32:
            return
        if isinstance(node, dict):
            for raw_key, value in node.items():
                key = str(raw_key)
                low = key.strip().lower()
                key_names.add(key)
                if low == "upload_id" and value is not None:
                    upload_ids.add(str(value))
                if low in _TRACE_SAFE_BODY_FIELDS and value is not None \
                        and not isinstance(value, (dict, list, tuple)):
                    safe_values[key] = _safe_request_body_scalar(value)
                    safe_value_types[key] = _request_scalar_type(value)
                if isinstance(value, (dict, list, tuple)):
                    visit(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node:
                if isinstance(child, (dict, list, tuple)):
                    visit(child, depth + 1)

    visit(payload)
    rupload_raw = _header_value(headers, "X-Instagram-Rupload-Params")
    rupload = {}
    if rupload_raw:
        try:
            parsed = json.loads(rupload_raw)
            rupload = parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            rupload = {}
        for key, value in rupload.items():
            key_names.add(str(key))
            if str(key).lower() == "upload_id" and value is not None:
                upload_ids.add(str(value))
            if (str(key).lower() in _TRACE_SAFE_BODY_FIELDS and value is not None
                    and not isinstance(value, (dict, list, tuple))):
                safe_values[str(key)] = _safe_request_body_scalar(value)
                safe_value_types[str(key)] = _request_scalar_type(value)
    xsharing = rupload.get("xsharing_user_ids")
    result = {
        "request_body_bytes": body_size,
        "request_body_keys": sorted(key_names),
        "request_form_keys": form_keys,
        "request_param_keys": outer_keys,
        "request_body_safe_values": safe_values,
        "request_body_safe_value_types": safe_value_types,
        "upload_ids": sorted(value for value in upload_ids if value),
        "retry_context_present": "retry_context" in key_names,
        "xsharing_user_ids_present": "xsharing_user_ids" in key_names,
    }
    result.update(_multipart_body_shape(body, raw_content_type))
    if isinstance(xsharing, (list, tuple, set)):
        result["xsharing_user_ids_count"] = len(xsharing)
    elif isinstance(xsharing, str):
        try:
            parsed_xsharing = json.loads(xsharing)
            if isinstance(parsed_xsharing, list):
                result["xsharing_user_ids_count"] = len(parsed_xsharing)
        except (TypeError, ValueError):
            pass
    return result


def _is_valid_ig_authorization(value) -> bool:
    """Use the shared syntax check without importing it at module load time."""
    try:
        from . import ios_session
        return ios_session.is_valid_ig_authorization(value)
    except Exception:  # noqa: BLE001
        return False


def _authorization_sha8(value) -> str:
    """Short correlation hash for a valid authorization; never return its text."""
    text = str(value or "").strip()
    if not text or not _is_valid_ig_authorization(text):
        return ""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


def _authorization_stub(value) -> bool:
    """Recognize only the empty Bearer/IGT scheme placeholders."""
    text = str(value or "").strip()
    return bool(re.fullmatch(
        r"(?i)(?:Bearer(?:[ \t]+IGT:2:?)?|IGT:2:?)", text))


def _request_upload_id(headers) -> str:
    """Read an outbound rupload ID for boolean response correlation only."""
    raw = _header_value(headers, "X-Instagram-Rupload-Params")
    if not raw:
        return ""
    try:
        params = json.loads(raw)
    except (TypeError, ValueError):
        return ""
    value = params.get("upload_id") if isinstance(params, dict) else None
    return value if isinstance(value, str) else ""


def _safe_request_headers(headers, cookie_names: list[str]) -> dict:
    names = []
    values = {}
    auth = _header_value(headers, "Authorization")
    auth_text = auth.strip()
    auth_valid = _is_valid_ig_authorization(auth_text)
    auth_state = ("absent" if not auth_text else
                  "present" if auth_valid else
                  "stub" if _authorization_stub(auth_text) else "invalid")
    claim = _header_value(headers, "X-IG-WWW-Claim")
    try:
        from . import ios_session as _ios_session
        claim_kind = _ios_session.classify_www_claim(claim)
        normalized_claim = _ios_session.normalize_www_claim(claim)
    except Exception:  # noqa: BLE001
        normalized_claim = (claim if claim and not any(
            char.isspace() for char in claim) else "")
        claim_kind = ("missing" if not normalized_claim else
                      "zero" if normalized_claim == "0" else
                      "hmac" if normalized_claim.lower().startswith("hmac.")
                      else "other")
    for key, value in _header_pairs(headers):
        name = str(key).strip()
        if not name:
            continue
        low = name.lower()
        names.append(name)
        if low in {"authorization", "proxy-authorization", "cookie",
                   "set-cookie", "x-instagram-rupload-params",
                   "x-ig-www-claim"}:
            continue
        if low in _ALLOWED_HEADERS:
            values[low] = ("present" if str(value or "").strip() else "absent") \
                if low in _TRACE_PRIVATE_HEADER_NAMES else \
                mask_secrets(str(value or ""))
    result = {
        "request_header_names": sorted(set(names), key=str.lower),
        "request_header_values": values,
        "authorization_present": bool(auth),
        "authorization_state": auth_state,
        "authorization_length": len(auth_text),
        "authorization_prefix": (("Bearer IGT:2" if re.match(
            r"(?i)^Bearer\s+IGT:2:", auth) else auth_scheme(auth))
            if auth else ""),
        "auth_mode": ("igt2" if auth_valid and re.match(
            r"(?i)^Bearer\s+IGT:2:", auth) else
            "bearer" if auth_valid else "invalid" if auth else
            "cookie" if cookie_names else "none"),
        "has_auth": bool(auth),
        "has_cookie": bool(cookie_names),
        "request_cookie_names": cookie_names,
        "has_sessionid": any(
            str(name).strip().lower() == "sessionid" for name in cookie_names),
        "sessionid_cookie_present": any(
            str(name).strip().lower() == "sessionid" for name in cookie_names),
        "www_claim": (f"present(masked,len={len(normalized_claim)})"
                      if claim_kind in {"hmac", "other"} else
                      "zero" if claim_kind == "zero" else
                      "invalid" if claim and claim_kind == "missing" else
                      "absent"),
        "www_claim_kind": claim_kind,
    }
    if claim_kind in {"hmac", "other"}:
        result["www_claim_length"] = len(normalized_claim)
        result["www_claim_sha256_prefix"] = hashlib.sha256(
            normalized_claim.encode("utf-8", errors="replace")).hexdigest()[:12]
    if auth_valid:
        result["authorization_sha8"] = _authorization_sha8(auth_text)
    rupload_raw = _header_value(headers, "X-Instagram-Rupload-Params")
    if rupload_raw:
        try:
            params = json.loads(rupload_raw)
        except (TypeError, ValueError):
            params = {}
        if isinstance(params, dict):
            result["rupload_param_keys"] = sorted(str(key) for key in params)
    return result


def _response_header_summary(headers) -> dict:
    names = sorted({str(key).strip().lower() for key, _ in _header_pairs(headers)
                    if str(key).strip()})
    values = {}
    for name in ("content-type", "content-length"):
        value = _header_value(headers, name)
        if value:
            values[name] = mask_secrets(value)
    www_authenticate = _header_value(headers, "www-authenticate")
    if www_authenticate:
        safe_realm = bool(re.fullmatch(
            r"(?i)\s*[a-z][a-z0-9_-]*\s+realm\s*=\s*"
            r"(?:\"[^\"\r\n]{0,160}\"|"
            r"'[^'\r\n]{0,160}'|[A-Za-z0-9._:/-]{1,160})"
            r"(?:\s*,\s*charset\s*=\s*[A-Za-z0-9_-]{1,24})?\s*",
            www_authenticate))
        values["www-authenticate"] = (
            " ".join(www_authenticate.split()) if safe_realm else
            f"present(masked,len={len(www_authenticate)})")
    return {
        "response_header_names": names,
        "response_header_values": values,
        "response_cookie_names": _set_cookie_names(headers),
        "has_x_fb_debug": bool(_header_value(headers, "x-fb-debug").strip()),
    }


def response_set_header_states(headers, *, authorization_before=None) -> list[dict]:
    """Describe response-issued auth/routing headers using safe metadata only."""
    raw_values = {}
    for key, value in _header_pairs(headers):
        name = (key.decode("latin-1", errors="replace")
                if isinstance(key, bytes) else str(key or "")).strip().lower()
        if name:
            raw_values.setdefault(
                name, value.decode("latin-1", errors="replace")
                if isinstance(value, bytes) else
                "" if value is None else str(value))

    previous = str(authorization_before or "").strip()
    old_length = len(previous) if _is_valid_ig_authorization(previous) else None
    old_sha8 = _authorization_sha8(previous)
    result = []
    for name in (*_SET_AUTHORIZATION_HEADERS, *_SET_IG_U_HEADERS,
                 *_SET_SSO_HEADERS):
        if name in _SET_AUTHORIZATION_HEADERS:
            present = name in raw_values
            value = raw_values.get(name, "").strip()
            new_length = old_length
            new_sha8 = old_sha8
            if not present:
                state = "absent"
                action = "unchanged"
            elif not value:
                state = "empty"
                action = "empty_ignored_state_retained"
            elif _is_valid_ig_authorization(value):
                state = f"present(len={len(value)})"
                action = "updated"
                new_length = len(value)
                new_sha8 = _authorization_sha8(value)
            elif _authorization_stub(value):
                state = f"stub(len={len(value)})"
                action = "stub_ignored_state_retained"
            else:
                state = f"invalid(len={len(value)})"
                action = "invalid_ignored_state_retained"
            row = {"header": name, "state": state,
                   "state_action": action,
                   "old_length": old_length, "new_length": new_length}
            if old_sha8:
                row["old_sha8"] = old_sha8
            if new_sha8:
                row["new_sha8"] = new_sha8
            result.append(row)
            continue

        if name not in raw_values:
            state = "absent"
            action = "unchanged"
        elif not raw_values[name].strip():
            state = "empty"
            action = "empty_ignored_state_retained"
        else:
            state = "present"
            action = "updated"
        result.append({"header": name, "state": state,
                       "state_action": action})

    try:
        from . import ios_session as _ios_session
        for name in ("ig-set-www-claim", "x-ig-set-www-claim",
                     "ig-www-claim", "x-ig-www-claim"):
            present = name in raw_values
            raw_value = raw_values.get(name, "")
            kind = (_ios_session.classify_www_claim(raw_value)
                    if present else "missing")
            claim = (_ios_session.normalize_www_claim(raw_value)
                     if present else "")
            _effective, action = _ios_session.www_claim_response_update(
                raw_value, "", header_present=present)
            if not present:
                state = "absent"
            elif not raw_value.strip() and not _ios_session.is_invalid_www_claim(
                    raw_value):
                state = "empty"
            elif kind == "zero":
                state = "zero"
            elif kind == "missing":
                state = "invalid"
            else:
                state = f"present(len={len(claim)})"
            row = {
                "header": name,
                "state": state,
                "state_action": action,
                "www_claim_kind": kind,
                "www_claim_action": action,
                "fresh_www_claim_present": kind in {"hmac", "other"},
            }
            if kind in {"hmac", "other"}:
                row["www_claim_length"] = len(claim)
                row["www_claim_sha256_prefix"] = hashlib.sha256(
                    claim.encode("utf-8", errors="replace")).hexdigest()[:12]
            result.append(row)
    except Exception:  # noqa: BLE001
        # Claim diagnostics must not break logging, and never fall back to raw values.
        pass
    return result


def is_current_user_edit_url(url: str) -> bool:
    """True for the privacy-sensitive current_user/?edit=true profile response."""
    try:
        parsed = urlsplit(str(url or ""))
        path = (parsed.path or "").lower().rstrip("/")
        edit_values = dict(parse_qsl(parsed.query, keep_blank_values=True))
        return (path.endswith("/accounts/current_user")
                and str(edit_values.get("edit") or "").lower() == "true")
    except Exception:  # noqa: BLE001
        return False


def is_edit_profile_url(url: str) -> bool:
    """True for the profile-value-bearing accounts/edit_profile endpoint."""
    try:
        parsed = urlsplit(str(url or ""))
        path = (parsed.path or "").lower().rstrip("/")
        return (path.endswith("/accounts/edit_profile")
                or path.endswith("/accounts/set_biography"))
    except Exception:  # noqa: BLE001
        return False


def is_profile_edit_url(url: str) -> bool:
    """True for either private profile read/write response endpoint."""
    return is_current_user_edit_url(url) or is_edit_profile_url(url)


def is_change_profile_picture_url(url: str) -> bool:
    """True for the native profile-photo binding endpoint."""
    try:
        path = (urlsplit(str(url or "")).path or "").lower().rstrip("/")
        return path.endswith("/accounts/change_profile_picture")
    except Exception:  # noqa: BLE001
        return False


def _json_parse(body):
    if isinstance(body, (dict, list)):
        return body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    try:
        return json.loads(str(body or ""))
    except (TypeError, ValueError):
        return None


def _find_json_field(payload, wanted: str) -> tuple[bool, object]:
    """Find a response diagnostic field, preferring its top-level value."""
    target = str(wanted or "").strip().lower()
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).strip().lower() == target:
                return True, value
        for value in payload.values():
            found, item = _find_json_field(value, target)
            if found:
                return True, item
    elif isinstance(payload, (list, tuple)):
        for value in payload:
            found, item = _find_json_field(value, target)
            if found:
                return True, item
    return False, None


def profile_contact_required(body) -> bool:
    """Recognize Instagram's explicit email/confirmed-phone profile blocker."""
    payload = _json_parse(body)
    source = (json.dumps(payload, ensure_ascii=False, default=str)
              if payload is not None else str(body or ""))
    normalized = " ".join(source.lower().split())
    return "you need an email or confirmed phone number" in normalized


def rupload_response_summary(body, *, request_upload_id=None) -> dict:
    """Summarize avatar rupload acknowledgements without exposing upload IDs."""
    payload = _json_parse(body)
    if not isinstance(payload, dict):
        payload = {}
    status_value = str(payload.get("status") or "").strip().lower()
    status = (status_value if status_value in {"ok", "fail", "error", "success"}
              else "missing" if not status_value else "other")
    returned_id = payload.get("upload_id")
    if "upload_id" not in payload or returned_id is None or returned_id == "":
        upload_id_type = "missing"
    elif isinstance(returned_id, bool):
        upload_id_type = "boolean"
    elif isinstance(returned_id, str):
        upload_id_type = "string"
    elif isinstance(returned_id, (int, float)):
        upload_id_type = "number"
    else:
        upload_id_type = "other"
    expected = str(request_upload_id or "")
    return {
        "body_kind": "rupload_response",
        "status": status,
        "upload_id_type": upload_id_type,
        "upload_id_matched": bool(
            expected and isinstance(returned_id, str)
            and returned_id == expected),
    }


def _safe_current_user_boolean(value):
    """Normalize a known boolean scalar without serializing arbitrary data."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in {
            "true", "false", "1", "0"}:
        return value.strip().lower() in {"true", "1"}
    return None


def _safe_iana_timezone(value) -> str:
    """Accept only a short, installed IANA zone name (an enum, not free text)."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if (not text or len(text) > 64
            or not re.fullmatch(r"[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*", text)):
        return ""
    try:
        ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return ""
    return text


def current_user_blocking_flags(body) -> dict:
    """Return only explicitly allowlisted scalar account-state diagnostics."""
    payload = _json_parse(body)
    user = payload.get("user") if isinstance(payload, dict) else None
    if not isinstance(user, dict):
        return {}
    flags = {}
    for name in sorted(_CURRENT_USER_SAFE_BOOLEAN_FIELDS):
        if name not in user:
            continue
        value = _safe_current_user_boolean(user[name])
        # Do not echo a malformed server value; retain only its safe type state.
        flags[name] = value if value is not None else "non_boolean"
    for name, (minimum, maximum) in _CURRENT_USER_SAFE_INTEGER_FIELDS.items():
        if name not in user:
            continue
        value = user[name]
        if (isinstance(value, int) and not isinstance(value, bool)
                and minimum <= value <= maximum):
            flags[name] = value
        else:
            flags[name] = "non_integer"
    for name in _CURRENT_USER_TIMEZONE_FIELDS:
        if name not in user:
            continue
        timezone_name = _safe_iana_timezone(user[name])
        if timezone_name:
            flags[name] = timezone_name
    return flags


def _current_user_profile_edit_params(payload) -> dict:
    """Keep profile_edit_params to allowlisted field names and bool scalars."""
    if not isinstance(payload, dict):
        return {}
    user = payload.get("user")
    candidates = (payload.get("profile_edit_params"),
                  user.get("profile_edit_params") if isinstance(user, dict) else None)
    params = next((item for item in candidates if isinstance(item, dict)), None)
    if params is None:
        return {}
    allowed_names = (_EDIT_PROFILE_TRACE_FIELDS
                     | _CURRENT_USER_SAFE_BOOLEAN_FIELDS
                     | frozenset(_CURRENT_USER_SAFE_INTEGER_FIELDS)
                     | frozenset(_CURRENT_USER_TIMEZONE_FIELDS))
    names = set()
    bool_values = []
    for raw_name, value in params.items():
        name = str(raw_name or "").strip().lower()
        if name not in allowed_names:
            continue
        names.add(name)
        if name in _CURRENT_USER_SAFE_BOOLEAN_FIELDS:
            safe_bool = _safe_current_user_boolean(value)
            if safe_bool is not None:
                bool_values.append({"key": name, "value": safe_bool})
    bool_values.sort(key=lambda item: item["key"])
    return {"keys": sorted(names), "boolean_values": bool_values}


def _safe_response_diagnostic_value(value, *, max_length: int = 180):
    """Keep one allowlisted scalar response field safe for diagnostic logs."""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (str, int, float)):
        text = str(value)
    else:
        return None
    text = " ".join(mask_trace_text(text).split())
    if len(text) > max_length:
        text = text[:max_length] + "…"
    return text or None


def _find_error_diagnostic_field(payload, wanted: str, depth: int = 0):
    """Search top-level or known error/feedback containers, not arbitrary data."""
    if depth > 12:
        return False, None
    target = str(wanted or "").strip().lower()
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).strip().lower() == target:
                return True, value
        for key, value in payload.items():
            if str(key).strip().lower() in _ERROR_DIAGNOSTIC_CONTAINERS:
                found, item = _find_error_diagnostic_field(
                    value, target, depth + 1)
                if found:
                    return True, item
    elif isinstance(payload, (list, tuple)):
        for value in payload[:32]:
            found, item = _find_error_diagnostic_field(
                value, target, depth + 1)
            if found:
                return True, item
    return False, None


def _rejected_field_name(value) -> str:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return ""
    name = str(value).strip()
    if (not _REJECTED_FIELD_PATTERN.fullmatch(name)
            or _REJECTED_FIELD_SECRET.search(name)):
        return ""
    return name


def _rejected_field_names(payload) -> list[str]:
    """Extract only field identifiers from known validation-error structures."""
    found: set[str] = set()

    def add(value):
        name = _rejected_field_name(value)
        if name:
            found.add(name)

    def consume(container, depth=0, *, allow_strings=False):
        if depth > 8 or len(found) >= 24:
            return
        if isinstance(container, str):
            if allow_strings:
                add(container)
        elif isinstance(container, dict):
            descriptors = [(key, value) for key, value in container.items()
                           if str(key).strip().lower()
                           in _REJECTED_FIELD_DESCRIPTORS]
            if descriptors:
                for _key, value in descriptors:
                    add(value)
            else:
                for key in container:
                    if str(key).strip().lower() not in _REJECTED_FIELD_META:
                        add(key)
        elif isinstance(container, (list, tuple)):
            for child in container[:24]:
                if isinstance(child, dict):
                    consume(child, depth + 1, allow_strings=allow_strings)
                elif isinstance(child, (list, tuple)):
                    consume(child, depth + 1, allow_strings=allow_strings)
                elif allow_strings:
                    add(child)

    def visit(node, depth=0):
        if depth > 12 or len(found) >= 24:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                low = str(key).strip().lower()
                if low in _REJECTED_FIELD_CONTAINERS:
                    consume(value, allow_strings=(low != "errors"))
                if low in _ERROR_DIAGNOSTIC_CONTAINERS:
                    visit(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node[:32]:
                visit(child, depth + 1)

    visit(payload)
    return sorted(found, key=str.lower)


def _change_profile_picture_diagnostics(payload, status_code: int) -> dict:
    result = {"http_status": int(status_code or 0)}
    for name in ("status", "error_type", "message", "feedback_title",
                 "feedback_message", "error_title"):
        found, value = _find_error_diagnostic_field(payload, name)
        result[name] = (_safe_response_diagnostic_value(value)
                        if found else None)
    result["rejected_field_names"] = _rejected_field_names(payload)
    return result


def change_profile_picture_response_summary(
        body, *, url: str = "", http_status: int | None = None) -> dict:
    """Expose only allowlisted avatar-bind diagnostics, never the raw response."""
    try:
        status_code = int(http_status or 0)
    except (TypeError, ValueError):
        status_code = 0
    payload = _json_parse(body)
    return {
        "body_kind": "change_profile_picture_response",
        "http_status": status_code,
        "response_diagnostics": _change_profile_picture_diagnostics(
            payload, status_code),
    }


def change_profile_picture_failure_reason(
        body, *, url: str = "", http_status: int | None = None) -> str:
    """Return a short safe reason suitable for the avatar result/worker step."""
    summary = change_profile_picture_response_summary(
        body, url=url, http_status=http_status)
    diagnostics = summary["response_diagnostics"]
    detail = next((str(diagnostics.get(name) or "").strip()
                   for name in ("message", "error_type", "feedback_message",
                                "feedback_title", "error_title")
                   if str(diagnostics.get(name) or "").strip()), "")
    fields = diagnostics.get("rejected_field_names") or []
    if fields:
        rejected = "rejected_fields=" + ",".join(fields[:12])
        detail = f"{detail}; {rejected}" if detail else rejected
    return detail[:260] if detail else (
        f"HTTP {summary['http_status']}" if summary["http_status"] else
        "avatar bind was rejected")



_SAFE_ENDPOINT_SEGMENTS = frozenset({
    "api", "v1", "accounts", "current_user", "edit_profile",
    "change_profile_picture", "media", "configure_to_clips",
    "rupload_igvideo", "rupload_igphoto", "clips", "discover", "users",
    "user", "info", "friendships", "create", "destroy", "like", "unlike",
    "comments", "comment", "feed", "timeline", "stories", "story",
    "highlights", "highlight", "delete", "publish", "upload",
    "set_biography", "set_profile_picture", "edit", "update", "account",
    "profile", "bio", "web", "graphql", "challenge", "checkpoint",
    "suspended", "login", "logout", "verify", "consent", "two_factor",
    "security", "seen", "write_seen_state", "direct", "inbox", "search",
    "activity", "notifications", "account_edit", "profile_info",
})
_HTTP_ERROR_TEXT_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"']+")
_HTTP_ERROR_TEXT_PHONE = re.compile(
    r"(?<![A-Za-z0-9])\+?\d[\d .()\-]{5,}\d(?![A-Za-z0-9])")
_HTTP_ERROR_TEXT_LONG_NUMBER = re.compile(r"(?<!\w)\d{6,}(?!\w)")
_HTTP_ERROR_TEXT_OPAQUE = re.compile(r"\b[A-Za-z0-9_-]{32,}\b")
_HTTP_ERROR_TEXT_IDENTITY = re.compile(
    r"(?i)\b(?P<key>username|user_name|user_id|account_id|pk|"
    r"email|phone_number|phone|first_name|last_name|full_name|name)\s+is\s+"
    r"(?P<value>[^\s,;\"']+)")


def safe_endpoint_label(url: str) -> str:
    """Return a path-only route label with dynamic/unknown segments removed."""
    text = str(url or "").strip()
    try:
        parsed = urlsplit(text)
        path = (parsed.path if parsed.scheme or parsed.netloc else
                text.split("?", 1)[0].split("#", 1)[0])
    except (TypeError, ValueError):
        path = text.split("?", 1)[0].split("#", 1)[0]
    path = unquote(path or "")
    trailing = path.endswith("/")
    segments = []
    for segment in path.split("/"):
        if not segment:
            continue
        low = segment.strip().lower()
        segments.append(low if low in _SAFE_ENDPOINT_SEGMENTS else "[redacted]")
    if not segments:
        return "/<unknown>"
    return "/" + "/".join(segments) + ("/" if trailing else "")


def safe_endpoint_url(url: str) -> str:
    """Return the origin plus a sanitized route, without query or fragment."""
    text = str(url or "").strip()
    try:
        parsed = urlsplit(text)
        if parsed.scheme and parsed.netloc:
            netloc = parsed.netloc.rsplit("@", 1)[-1]
            return urlunsplit((parsed.scheme.lower(), netloc,
                               safe_endpoint_label(text), "", ""))
    except (TypeError, ValueError):
        pass
    return safe_endpoint_label(text)


def _safe_http_error_text(value, *, max_length: int = 180):
    """Scrub free-form allowlisted error text before emitting diagnostics."""
    text = _safe_response_diagnostic_value(value, max_length=max_length * 2)
    if not text:
        return None
    text = _HTTP_ERROR_TEXT_URL.sub("[URL]", text)
    text = _HTTP_ERROR_TEXT_IDENTITY.sub(
        lambda match: f"{match.group('key')} is [REDACTED]", text)
    text = _HTTP_ERROR_TEXT_PHONE.sub("[REDACTED]", text)
    text = _HTTP_ERROR_TEXT_LONG_NUMBER.sub("[REDACTED]", text)
    text = _HTTP_ERROR_TEXT_OPAQUE.sub("[REDACTED]", text)
    text = " ".join(text.split())
    if len(text) > max_length:
        text = text[:max_length] + "…"
    return text or None


def _find_challenge_diagnostic_field(payload, wanted: str):
    """Search only inside challenge blocks for challenge-specific values."""
    target = str(wanted or "").strip().lower()
    seen: set[int] = set()

    def visit(node, depth=0, inside_challenge=False):
        if depth > 12:
            return False, None
        if isinstance(node, dict):
            identity = id(node)
            if identity in seen:
                return False, None
            seen.add(identity)
            for key, value in node.items():
                low = str(key).strip().lower()
                in_challenge = inside_challenge or low == "challenge"
                if in_challenge and low == target:
                    return True, value
                found, item = visit(value, depth + 1, in_challenge)
                if found:
                    return True, item
        elif isinstance(node, (list, tuple)):
            for child in node[:32]:
                found, item = visit(child, depth + 1, inside_challenge)
                if found:
                    return True, item
        return False, None

    return visit(payload)


def http_error_diagnostics_summary(body, *, url: str = "",
                                   http_status: int | None = None) -> dict:
    """Emit a strict, PII-minimized summary for rejected Instagram requests."""
    try:
        status_code = int(http_status or 0)
    except (TypeError, ValueError):
        status_code = 0
    payload = _json_parse(body)
    result = {
        "http_status": status_code,
        "endpoint": safe_endpoint_label(url),
    }
    for name in ("status", "error_type", "challenge_type", "message",
                 "feedback_title"):
        found, value = _find_error_diagnostic_field(payload, name)
        if not found and name == "challenge_type":
            found, value = _find_challenge_diagnostic_field(payload, name)
        result[name] = _safe_http_error_text(value) if found else None

    found, challenge_path = _find_error_diagnostic_field(
        payload, "challenge_api_path")
    if not found:
        found, challenge_path = _find_challenge_diagnostic_field(
            payload, "challenge_api_path")
    if not found:
        found, challenge_path = _find_challenge_diagnostic_field(
            payload, "api_path")
    if not found:
        found, challenge_path = _find_challenge_diagnostic_field(
            payload, "url")
    result["challenge_api_path"] = (
        safe_endpoint_label(challenge_path) if found and challenge_path else None)
    return result


def response_diagnostics_summary(body, *, url: str = "",
                                http_status: int | None = None) -> dict | None:
    """Return only allowlisted error diagnostics with credential-safe values."""
    payload = _json_parse(body)
    if not isinstance(payload, (dict, list)):
        return None
    logout_present, _logout_value = _find_json_field(payload, "logout_reason")
    is_edit_profile = is_edit_profile_url(url)
    is_avatar_bind = is_change_profile_picture_url(url)
    status_code = None
    if http_status is not None:
        try:
            status_code = int(http_status or 0)
        except (TypeError, ValueError):
            status_code = 0
        edit_profile_error = is_edit_profile and status_code != 200
        avatar_status_error = is_avatar_bind and status_code >= 400
    else:
        found_status, response_status = _find_json_field(payload, "status")
        status_failed = (found_status and
                         str(response_status or "").strip().lower()
                         in {"fail", "error"})
        edit_profile_error = is_edit_profile and status_failed
        avatar_status_error = is_avatar_bind and status_failed
    if avatar_status_error:
        return _change_profile_picture_diagnostics(
            payload, int(status_code or 0))
    if not logout_present and not edit_profile_error:
        return None

    result = {"http_status": status_code}
    has_safe_diagnostic = False
    for name in _RESPONSE_DIAGNOSTIC_FIELDS:
        found, value = _find_json_field(payload, name)
        # The diagnostic keys are allowlisted, but their values are server
        # supplied free text. Scrub credentials and profile identifiers before
        # any caller can send them to a task log or the regular HTTP logger.
        if found and isinstance(value, (str, dict, list)):
            value = mask_trace_text(value)
        result[name] = value if found else None
        if found and value is not None and str(value).strip():
            has_safe_diagnostic = True
    if edit_profile_error and profile_contact_required(payload):
        # This is an account-profile validation blocker, not evidence of an
        # expired session. Emit a fixed code, never the server-supplied text.
        result["error_code"] = "profile_contact_required"
    # A logout marker can trigger safe-diagnostic handling, but is not itself
    # emitted. Avoid returning an empty object when no allowlisted detail exists.
    if not edit_profile_error and not has_safe_diagnostic:
        return None
    return result


def _json_shape(payload) -> tuple[list[str], list[str]]:
    """Return JSON key paths and array paths without exposing field values or counts."""
    keys: set[str] = set()
    arrays: set[str] = set()

    def visit(node, prefix="", depth=0):
        if depth > 32:
            return
        if isinstance(node, dict):
            for raw_key, value in node.items():
                key = str(raw_key)
                path = f"{prefix}.{key}" if prefix else key
                keys.add(path)
                if isinstance(value, dict):
                    visit(value, path, depth + 1)
                elif isinstance(value, (list, tuple)):
                    arrays.add(path)
                    # Keep array element structure, never its values or count.
                    for child in value:
                        if isinstance(child, dict):
                            visit(child, path + "[]", depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node:
                if isinstance(child, dict):
                    visit(child, prefix + "[]", depth + 1)
    visit(payload)
    return sorted(keys), sorted(arrays)


def _profile_name_source(user) -> str:
    """Identify which profile-name field is usable without exposing its value."""
    if not isinstance(user, dict):
        return "missing"
    for field, source in (("first_name", "first_name"),
                          ("full_name", "full_name")):
        value = user.get(field)
        if value is None:
            continue
        text = str(value).strip()
        if text and text.casefold() not in {"none", "missing"}:
            return source
    return "missing"


def current_user_edit_summary(body) -> dict:
    """Expose only schema keys and required-field states, never profile values."""
    payload = _json_parse(body)
    body_text = (body.decode("utf-8", "replace") if isinstance(body, bytes)
                 else str(body or ""))
    if not isinstance(payload, dict):
        return {"body_kind": "current_user_edit", "json_parse": "invalid",
                "body_bytes": len(body_text.encode("utf-8", "replace")),
                "json_keys": [], "user_keys": [], "name_source": "missing",
                "user_field_states": {key: "missing"
                                       for key in _PROFILE_EDIT_FIELDS},
                "blocking_flags": {}, "profile_edit_params": {}}
    user = payload.get("user")
    states = {}
    user_keys = sorted(str(key) for key in user) if isinstance(user, dict) else []
    for key in _PROFILE_EDIT_FIELDS:
        if not isinstance(user, dict) or key not in user:
            state = "missing"
        elif user[key] is None:
            state = "null"
        elif isinstance(user[key], str) and user[key] == "":
            state = "empty_string"
        else:
            state = "present"
        states[key] = state
    return {
        "body_kind": "current_user_edit",
        "json_parse": "ok",
        "body_bytes": len(body_text.encode("utf-8", "replace")),
        "json_keys": sorted(str(key) for key in payload),
        "user_keys": user_keys,
        "user_state": ("missing" if "user" not in payload else
                       "null" if user is None else
                       "object" if isinstance(user, dict) else "non_object"),
        "name_source": _profile_name_source(user),
        "user_field_states": states,
        "blocking_flags": current_user_blocking_flags(payload),
        "profile_edit_params": _current_user_profile_edit_params(payload),
    }


def profile_edit_response_summary(body, *, url: str = "",
                                  http_status: int | None = None) -> dict:
    """Summarize profile data, retaining only explicit error diagnostics."""
    summary = current_user_edit_summary(body)
    if is_edit_profile_url(url):
        summary["body_kind"] = "edit_profile_response"
    diagnostics = response_diagnostics_summary(
        body, url=url, http_status=http_status)
    if diagnostics is not None:
        # Keep this ahead of schema-only profile fields so even short UI/log
        # excerpts retain the server's selected diagnostic details.
        summary = {"body_kind": summary.get("body_kind", "profile_response"),
                   "response_diagnostics": diagnostics,
                   **{key: value for key, value in summary.items()
                      if key != "body_kind"}}
    return summary


def _request_safe_body_values(payload) -> dict[str, str]:
    values = {}

    def visit(node, depth=0):
        if depth > 32:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                low = str(key).strip().lower()
                if (low in _TRACE_SAFE_BODY_FIELDS and value is not None
                        and not isinstance(value, (dict, list, tuple))):
                    values[str(key)] = mask_secrets(
                        _safe_request_body_scalar(value))
                if isinstance(value, (dict, list, tuple)):
                    visit(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            for value in node:
                if isinstance(value, (dict, list, tuple)):
                    visit(value, depth + 1)
    visit(payload)
    return values


def trace_http_request(method: str, url: str, *, headers=None,
                       proxy: str = "", exit_ip: str = "", params=None,
                       data=None, json_body=None, content=None, cookies=None,
                       cookie_jar=None, attempt: int = 1,
                       request_id: str = "", elapsed_ms: float | None = None,
                       redact_values=(), task_id: int | None = None) -> str:
    """Record one actual outbound HTTP attempt with secrets/schema only."""
    if not _TRACE_ENABLED:
        return ""
    rid = str(request_id or _trace_request_id())
    cookie_names = _cookie_names_from_sources(
        headers, cookies, cookie_jar, url=url)
    wire_cookie_header_present = bool(_header_value(headers, "Cookie"))
    wire_cookie_names = _cookie_names_from_sources(headers, url=url)
    jar_cookie_names = _cookie_names_from_sources(
        {}, cookies, cookie_jar, url=url)
    safe_headers = _safe_request_headers(headers, cookie_names)
    shape = _request_body_shape(
        data=data, json_body=json_body, content=content, params=params,
        headers=headers)
    if is_profile_edit_url(url):
        allowed_profile_params = _EDIT_PROFILE_TRACE_FIELDS
        shape["profile_edit_params"] = [
            str(key).strip().lower()
            for key in shape.get("request_body_keys") or ()
            if str(key).strip().lower() in allowed_profile_params]
    proxy_label = _proxy_label(proxy, exit_ip) if proxy else ""
    return trace_event(
        "http.request", task_id=task_id, level="info",
        request_id=rid, attempt=max(1, int(attempt or 1)),
        method=str(method or "GET").upper(),
        url=_trace_url(url, params=params, redact_values=redact_values),
        proxy=proxy_label or None,
        exit_ip=_normalize_exit_ip(exit_ip) or None,
        elapsed_ms=elapsed_ms,
        wire_cookie_header_present=wire_cookie_header_present,
        wire_cookie_names=wire_cookie_names,
        jar_cookie_names=jar_cookie_names,
        **safe_headers, **shape)


def trace_http_response(request_id: str, method: str, requested_url: str, *,
                        status: int = 0, final_url: str = "", headers=None,
                        authorization_before: str = "", request_upload_id: str = "",
                        body=None,
                        http_version=None, elapsed_ms=None,
                        error: str = "", task_id: int | None = None,
                        redact_values=()) -> str:
    """Trace a response: HTTP 400 gets safe diagnostics; other errors stay masked."""
    if not _TRACE_ENABLED:
        return ""
    try:
        status_code = int(status or 0)
    except (TypeError, ValueError):
        status_code = 0
    body_text = (body.decode("utf-8", "replace") if isinstance(body, bytes)
                 else str(body or ""))
    response_url = str(final_url or requested_url or "")
    is_profile_edit = (is_profile_edit_url(response_url)
                       or is_profile_edit_url(requested_url))
    is_avatar_bind = (is_change_profile_picture_url(response_url)
                      or is_change_profile_picture_url(requested_url))
    is_photo_rupload = ("/rupload_igphoto/" in response_url.lower()
                        or "/rupload_igphoto/" in requested_url.lower())
    current_user_path = urlsplit(response_url).path.lower().rstrip("/")
    is_current_user = current_user_path.endswith("/accounts/current_user")
    payload = _json_parse(body_text)
    semantic_error = False
    if isinstance(payload, dict):
        semantic_error = str(payload.get("status") or "").lower() in {
            "fail", "error"}
        semantic_error = semantic_error or any(
            str(key).strip().lower() in {"challenge_required", "login_required"}
            for key in payload)
    is_error = (status_code >= 400
                or status_code in {301, 302, 303, 307, 308}
                or semantic_error or bool(error))
    header_summary = _response_header_summary(headers)
    set_header_states = response_set_header_states(
        headers, authorization_before=authorization_before)
    response_diagnostics = (
        http_error_diagnostics_summary(
            body_text, url=response_url, http_status=status_code)
        if status_code == 400 else
        response_diagnostics_summary(
            body_text, url=response_url, http_status=status_code))
    trace_requested_url = (safe_endpoint_url(requested_url)
                           if status_code == 400 else
                           _trace_url(requested_url,
                                      redact_values=redact_values))
    trace_final_url = (safe_endpoint_url(response_url)
                       if status_code == 400 else
                       _trace_url(response_url,
                                  redact_values=redact_values))
    fields = {
        "request_id": str(request_id or ""),
        "method": str(method or "GET").upper(),
        "requested_url": trace_requested_url,
        "final_url": trace_final_url,
        "status": status_code,
        "http_version": http_version,
        "elapsed_ms": elapsed_ms,
        **header_summary,
        "response_www_authenticate": _response_header_summary(headers)[
            "response_header_values"].get("www-authenticate", ""),
        "response_content_type": _header_value(headers, "content-type") or "",
        "response_set_header_states": set_header_states,
        "body_bytes": len(body_text.encode("utf-8", "replace")),
        "error": (mask_trace_text(error, redact_values=redact_values)
                  if error else ""),
    }
    if response_diagnostics is not None:
        fields["response_diagnostics"] = response_diagnostics
    if is_current_user:
        current_user_summary = profile_edit_response_summary(
            body_text, url=response_url, http_status=status_code)
        if status_code == 400:
            current_user_summary["response_diagnostics"] = response_diagnostics
        current_user_summary["blocking_flags"] = current_user_blocking_flags(
            payload)
        fields["response_body_summary"] = current_user_summary
        fields["response_body_policy"] = "profile_values_omitted"
    elif is_avatar_bind:
        avatar_url = (response_url
                      if is_change_profile_picture_url(response_url)
                      else requested_url)
        fields["response_body_summary"] = change_profile_picture_response_summary(
            body_text, url=avatar_url, http_status=status_code)
        if status_code == 400:
            fields["http_error_diagnostics"] = response_diagnostics
        fields["response_body_policy"] = "avatar_bind_diagnostics_only"
    elif is_profile_edit:
        profile_url = (response_url if is_profile_edit_url(response_url)
                       else requested_url)
        profile_summary = profile_edit_response_summary(
            body_text, url=profile_url, http_status=status_code)
        if status_code == 400:
            profile_summary["response_diagnostics"] = response_diagnostics
        fields["response_body_summary"] = profile_summary
        fields["response_body_policy"] = "profile_values_omitted"
    elif is_photo_rupload:
        fields["response_body_summary"] = rupload_response_summary(
            body_text, request_upload_id=request_upload_id
            or _request_upload_id(headers))
        fields["response_body_policy"] = "rupload_ack_safe_summary"
    elif is_error and status_code == 400:
        fields["response_body_summary"] = {
            "body_kind": "instagram_http_error",
            "response_diagnostics": response_diagnostics,
        }
        fields["response_body_policy"] = "error_diagnostics_only"
    elif is_error:
        # Other rejected responses retain the established masked-body trace.
        fields["response_body"] = mask_trace_text(
            body_text, redact_values=redact_values)
        if isinstance(payload, (dict, list)):
            keys, _arrays = _json_shape(payload)
            fields["response_json_keys"] = keys
        fields["response_body_policy"] = "full_masked_error_body"
    elif payload is not None:
        keys, arrays = _json_shape(payload)
        fields["response_body_summary"] = {
            "body_kind": "json", "json_keys": keys,
            "array_fields": arrays,
        }
        fields["response_body_policy"] = "compact_json_schema_no_values"
    else:
        fields["response_body_summary"] = {
            "body_kind": "empty" if not body_text else "non_json",
            "body_bytes": len(body_text.encode("utf-8", "replace")),
        }
        fields["response_body_policy"] = "compact_non_json"
    return trace_event("http.response", task_id=task_id,
                       level="warn" if is_error else "info", **fields)


def trace_requests_call(method: str, url: str, request_callable, *,
                        headers=None, params=None, data=None, json_body=None,
                        cookies=None, proxy=None, redact_values=(),
                        task_id: int | None = None):
    """Execute and trace one requests-style call only inside enabled tasks.

    The outbound event is emitted before the callable runs; the response (or
    transport failure) is emitted immediately afterwards. UI/background HTTP
    calls outside a Store task context are ignored by the configured sink.
    """
    if not _TRACE_ENABLED:
        return request_callable()
    request_id = f"requests-{_trace_request_id()}"
    # Capture before invoking the callable: it may mutate the caller's header
    # mapping after the outbound trace has been written.
    authorization_before = _header_value(headers, "Authorization")
    try:
        trace_http_request(
            method, url, headers=headers, params=params, data=data,
            json_body=json_body, cookies=cookies, proxy=proxy,
            request_id=request_id, task_id=task_id,
            redact_values=redact_values)
    except Exception as exc:  # noqa: BLE001
        log.debug("requests request trace failed: %s", type(exc).__name__)
    started = time.perf_counter()
    try:
        response = request_callable()
    except Exception as exc:  # noqa: BLE001
        try:
            trace_http_response(
                request_id, method, url, status=0, final_url=url,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 3),
                error=exc, task_id=task_id, redact_values=redact_values)
        except Exception as trace_exc:  # noqa: BLE001
            log.debug("requests failure trace failed: %s",
                      type(trace_exc).__name__)
        raise
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    try:
        body = getattr(response, "text", None)
        if body is None:
            body = getattr(response, "content", b"")
        trace_http_response(
            request_id, method, url,
            status=getattr(response, "status_code", 0),
            final_url=getattr(response, "url", "") or url,
            headers=getattr(response, "headers", {}) or {},
            authorization_before=authorization_before,
            body=body, elapsed_ms=elapsed_ms,
            task_id=task_id, redact_values=redact_values)
    except Exception as exc:  # noqa: BLE001
        log.debug("requests response trace failed: %s", type(exc).__name__)
    return response


def record(method: str, url: str, proxy: str = "", status: int = 0,
           headers=None, body=None, error: str = "",
           force: bool = False, context: dict | None = None,
           exit_ip: str = "") -> str:
    """
    Собрать и отправить одну строку подробного HTTP-лога.

    Возвращает собранную строку (удобно в тестах). Если тумблер выключен —
    ничего не делает и возвращает пустую строку.
    """
    if not _ENABLED and not force:
        return ""
    try:
        status_code = int(status or 0)
    except (TypeError, ValueError):
        status_code = 0
    full_failure = (bool(error) or status_code >= 400
                    or status_code in {301, 302, 303, 307, 308})
    parts = ["ПОДРОБНЫЕ ЛОГИ ·", str(method or "").upper(),
             str(url or "").split("?")[0]]
    line = " ".join(parts)
    if proxy:
        # Resolving this hostname gives the gateway's DNS address, not the
        # public egress IP. Label it as an exit IP only when a checker/session
        # has already supplied that actual address.
        line += f" · прокси {_proxy_label(proxy, exit_ip)}"
    if status:
        line += f" · HTTP {status}"
    # v2.1.8: признак и безопасная схема авторизации прямо в строке.
    # Сохраняем привычное `Bearer IGT:2`, но никогда не выводим первые
    # символы произвольного токена.
    auth = _header_value(headers, "Authorization")
    auth_text = auth.strip()
    auth_valid = _is_valid_ig_authorization(auth_text)
    auth_state = ("absent" if not auth_text else
                  "present" if auth_valid else
                  "stub" if _authorization_stub(auth_text) else "invalid")
    if auth:
        prefix = ("Bearer IGT:2"
                  if auth_text.lower().startswith("bearer igt:2:")
                  else auth_scheme(auth_text))
        line += f" · has_auth=True auth_prefix={prefix}"
    else:
        line += " · has_auth=False"
    line += (f" · authorization_state={auth_state}"
             f" authorization_length={len(auth_text)}")
    if auth_valid:
        line += f" authorization_sha8={_authorization_sha8(auth_text)}"
    if context:
        if "auth_mode" in context:
            line += f" · auth_mode={str(context.get('auth_mode') or 'none')}"
        if "has_cookie" in context:
            line += f" · Cookie={'present' if context['has_cookie'] else 'absent'}"
        for key, label in (
                ("response_x_fb_debug", "x-fb-debug"),
                ("response_www_authenticate", "www-authenticate"),
                ("response_content_type", "content-type")):
            if key in context:
                value = " ".join(str(context.get(key) or "—").split())
                if len(value) > _MAX_HEADER:
                    value = value[:_MAX_HEADER] + "…"
                line += f" · response_{label}={value}"
        for key in ("has_cookie_sessionid", "has_igt2_sessionid",
                    "has_www_claim", "has_rupload_offset",
                    "has_rupload_entity_length",
                    "has_rupload_entity_name", "has_rupload_entity_type",
                    "has_rupload_expect"):
            if key in context:
                line += f" · {key}={bool(context[key])}"
        if "ig-u-rur" in context:
            rur_present = bool(str(context.get("ig-u-rur") or "").strip())
            line += f" · ig-u-rur={'present' if rur_present else 'absent'}"
        if context.get("rupload_body_bytes") is not None:
            line += f" · rupload_body_bytes={int(context['rupload_body_bytes'])}"
        params = " ".join(mask_secrets(
            context.get("rupload_params") or "").split())
        if params:
            line += f" · x-instagram-rupload-params={params}"
        if context.get("www_claim_masked"):
            line += f" · x-ig-www-claim={context['www_claim_masked']}"
        if context.get("www_claim_kind"):
            line += f" · www_claim_kind={context['www_claim_kind']}"
        if context.get("www_claim_action"):
            action = str(context["www_claim_action"])
            if action in {
                    "unchanged", "empty_ignored_state_retained", "updated",
                    "zero_ignored_state_retained",
                    "invalid_ignored_state_retained"}:
                line += f" · www_claim_action={action}"
        if "fresh_www_claim_present" in context:
            line += (" · fresh_www_claim_present="
                     f"{'yes' if context['fresh_www_claim_present'] else 'no'}")
        if context.get("www_claim_kind") in {"hmac", "other"}:
            length = context.get("www_claim_length")
            if isinstance(length, int) and not isinstance(length, bool) and length > 0:
                line += f" · www_claim_length={length}"
            sha = str(context.get("www_claim_sha256_prefix") or "")
            if re.fullmatch(r"[0-9a-f]{12}", sha):
                line += f" · www_claim_sha256_prefix={sha}"
        set_header_states = context.get("response_set_header_states")
        if isinstance(set_header_states, (list, tuple)):
            safe_states = []
            allowed_set_headers = frozenset(
                (*_SET_AUTHORIZATION_HEADERS, *_SET_IG_U_HEADERS,
                 *_SET_SSO_HEADERS, *_SET_WWW_CLAIM_HEADERS))
            claim_set_headers = frozenset(_SET_WWW_CLAIM_HEADERS)
            for row in set_header_states:
                if not isinstance(row, dict):
                    continue
                header = str(row.get("header") or "").strip().lower()
                if header not in allowed_set_headers:
                    continue
                state = str(row.get("state") or "absent")
                if not re.fullmatch(
                        r"(?:absent|empty|zero|present(?:\(len=\d+\))?|"
                        r"stub(?:\(len=\d+\))?|invalid(?:\(len=\d+\))?)",
                        state):
                    state = "invalid"
                action = str(row.get("state_action") or "unchanged")
                allowed_actions = {
                    "unchanged", "empty_ignored_state_retained", "updated",
                    "zero_ignored_state_retained",
                    "stub_ignored_state_retained",
                    "invalid_ignored_state_retained",
                }
                if action not in allowed_actions:
                    action = "invalid_ignored_state_retained"
                safe_row = {"header": header, "state": state,
                            "state_action": action}
                if header in claim_set_headers:
                    kind = str(row.get("www_claim_kind") or "missing")
                    if kind not in {"missing", "zero", "hmac", "other"}:
                        kind = "missing"
                    claim_action = str(
                        row.get("www_claim_action") or action)
                    if claim_action not in allowed_actions:
                        claim_action = "invalid_ignored_state_retained"
                    safe_row["www_claim_kind"] = kind
                    safe_row["www_claim_action"] = claim_action
                    safe_row["fresh_www_claim_present"] = bool(
                        row.get("fresh_www_claim_present"))
                    if kind in {"hmac", "other"}:
                        length = row.get("www_claim_length")
                        if (isinstance(length, int)
                                and not isinstance(length, bool)
                                and length > 0):
                            safe_row["www_claim_length"] = length
                        sha = str(row.get("www_claim_sha256_prefix") or "")
                        if re.fullmatch(r"[0-9a-f]{12}", sha):
                            safe_row["www_claim_sha256_prefix"] = sha
                if header in _SET_AUTHORIZATION_HEADERS:
                    for key in ("old_length", "new_length"):
                        value = row.get(key)
                        if value is None or (isinstance(value, int)
                                             and not isinstance(value, bool)
                                             and value >= 0):
                            safe_row[key] = value
                    for key in ("old_sha8", "new_sha8"):
                        value = str(row.get(key) or "")
                        if re.fullmatch(r"[0-9a-f]{8}", value):
                            safe_row[key] = value
                safe_states.append(safe_row)
            if safe_states:
                line += " · response_set_header_states=" + json.dumps(
                    safe_states, ensure_ascii=False, separators=(",", ":"))
        diagnostics = context.get("response_diagnostics")
        if isinstance(diagnostics, dict):
            safe_diagnostics = mask_trace_text(diagnostics)
            line += f" · response_diagnostics={safe_diagnostics}"
    redact_avatar_private_headers = bool(
        status_code == 400 and is_change_profile_picture_url(url))
    head = _headers_line(
        headers, redact_private_values=redact_avatar_private_headers)
    if head:
        line += " · " + head
    if error:
        safe_error = mask_secrets(
            mask_trace_text(error),
            max_length=None if full_failure else 200)
        # The second credential scrub can consume the space repaired by
        # mask_trace_text after a redacted Cookie marker; restore it here so
        # adjacent response-header diagnostics remain parseable.
        safe_error = _COOKIE_JSON_JOIN.sub(r"\g<cookie> ", safe_error)
        line += f" · ошибка: {safe_error}"
    text = _body_line(body, full=full_failure)
    if text:
        line += f" · тело: {text}"
    log.info("%s", line)
    if _sink is not None:
        try:
            _sink("warn" if full_failure else "info", line)
        except Exception:  # noqa: BLE001
            pass
    return line
