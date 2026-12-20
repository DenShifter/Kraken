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

  • секретные значения не логируются — Authorization, Cookie, Set-Cookie,
    WWW-Claim (только masked/present и длина), ig-set-authorization,
    signed_body и всё, что похоже на токен, в строку не попадает (белый
    список заголовков, а не чёрный);
  • тело запроса не логируется (там подписи и куки); тело ответа при ошибке
    пишется полностью после маскировки секретов;
  • прокси-DSN очищается от логина/пароля;
  • строка уходит и в файл лога, и в ленту событий программы (вкладка
    «Логи»), откуда её можно скопировать.

Модуль намеренно не импортирует store: источник сообщений задаётся
`set_sink()` из api.py, поэтому транспорт остаётся независимым.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import threading
import time
from datetime import datetime
from itertools import count
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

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
    return _redact_embedded_urls(text, redact_values=redact_values)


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


def _headers_line(headers) -> str:
    out = []
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        name = str(key)
        low = name.lower()
        if low not in _ALLOWED_HEADERS:
            continue
        text = str(value)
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
                 cookie_jar=None, exit_ip: str = "") -> str:
    """
    Строка диагностики ИСХОДЯЩЕГО запроса — то, что реально ушло в сеть.

    Зачем: при `403 login_required` в логе задания не было ни одного из
    полей, по которым видно, ЧЕМ именно POST отличается от проходящего GET —
    наличием Bearer, типом тела и sessionid-cookie, применимой к URL. Теперь в строке:
    `req_auth`/`has_auth`/`auth_scheme`, `req_content_type`,
    `req_has_cookie`, `has_cookie_sessionid`, `has_www_claim`, `ig-u-rur`,
    `X-Mid` и `Accept-Language`.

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
    out.append(f"req_auth={bool(auth)}")
    out.append(f"has_auth={bool(auth)}")
    out.append(f"auth_scheme={scheme or '—'}")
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
        claim = _header_value(headers, "X-IG-WWW-Claim")
        out.append(f"has_cookie_sessionid={has_sessionid}")
        out.append(f"has_www_claim={bool(claim)}")
        out.append("x-ig-www-claim=" + (
            f"present(masked,len={len(claim)})" if claim else "absent"))
        out.append("ig-u-rur=" + (_header_value(headers, "ig-u-rur") or "—"))
    out.append("X-Mid=" + (_header_value(headers, "X-Mid")
                           or _header_value(headers, "X-MID") or "—"))
    out.append(f"has_www_claim={bool(_header_value(headers, 'X-IG-WWW-Claim'))}"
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
    "authorization_prefix", "authorization_present", "has_auth",
    "has_cookie", "has_cookie_sessionid", "cookie_present", "cookie_names",
    "request_cookie_names", "response_cookie_names", "user_field_states",
    "www_claim", "www_claim_kind", "timezone_name",
    "user_keys", "user_state", "xsharing_user_ids_count",
    "xsharing_user_ids_present", "sessionid_cookie_present",
})
_TRACE_SAFE_BODY_FIELDS = frozenset({
    "upload_id", "media_type", "source_type", "timezone_offset",
    "use_fbuploader",
    "offset", "x-entity-length", "upload_media_width",
    "upload_media_height", "upload_media_duration_ms",
})
_PROFILE_EDIT_FIELDS = (
    "username", "first_name", "biography", "external_url",
    "email", "phone_number", "gender",
)
_RESPONSE_DIAGNOSTIC_FIELDS = (
    "status", "message", "error_title", "error_body",
    "logout_reason", "logout_expectedness",
)
_SET_AUTHORIZATION_HEADERS = (
    "ig-set-authorization", "x-ig-set-authorization",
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
        preserve_names = allow_field_names or low == "user_field_states"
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


def _request_body_shape(*, data=None, json_body=None, content=None,
                        params=None, headers=None) -> dict:
    content_type = _header_value(headers, "Content-Type").lower()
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
                    safe_values[key] = str(value)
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
                safe_values[str(key)] = str(value)
    xsharing = rupload.get("xsharing_user_ids")
    result = {
        "request_body_bytes": body_size,
        "request_body_keys": sorted(key_names),
        "request_form_keys": form_keys,
        "request_param_keys": outer_keys,
        "request_body_safe_values": safe_values,
        "upload_ids": sorted(value for value in upload_ids if value),
        "retry_context_present": "retry_context" in key_names,
        "xsharing_user_ids_present": "xsharing_user_ids" in key_names,
    }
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


def _safe_request_headers(headers, cookie_names: list[str]) -> dict:
    names = []
    values = {}
    auth = _header_value(headers, "Authorization")
    claim = _header_value(headers, "X-IG-WWW-Claim")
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
        "authorization_prefix": (("Bearer IGT:2" if re.match(
            r"(?i)^Bearer\s+IGT:2:", auth) else auth_scheme(auth))
            if auth else ""),
        "auth_mode": ("igt2" if re.match(r"(?i)^Bearer\s+IGT:2:", auth)
                      else "bearer" if auth else
                      "cookie" if cookie_names else "none"),
        "has_auth": bool(auth),
        "has_cookie": bool(cookie_names),
        "request_cookie_names": cookie_names,
        "sessionid_cookie_present": any(
            str(name).strip().lower() == "sessionid" for name in cookie_names),
        "www_claim": (f"present(masked,len={len(claim)})" if claim else "absent"),
        "www_claim_kind": ("zero" if claim == "0" else
                           "real_hmac" if claim.lower().startswith("hmac.")
                           else "real" if claim else "absent"),
    }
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
    for name in ("content-type", "content-length", "x-fb-debug"):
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
    }


def response_set_header_states(headers) -> list[dict[str, str]]:
    """Describe response-issued auth/routing headers without their values."""
    raw_values = {}
    for key, value in _header_pairs(headers):
        name = str(key or "").strip().lower()
        if name:
            raw_values.setdefault(name, "" if value is None else str(value))

    result = []
    for name in (*_SET_AUTHORIZATION_HEADERS, *_SET_IG_U_HEADERS):
        if name not in raw_values:
            state = "absent"
            action = "unchanged"
        else:
            value = raw_values[name].strip()
            if not value:
                state = "empty"
                # sync_session_headers intentionally ignores empty values;
                # expose that behavior rather than implying that state cleared.
                action = "empty_ignored_state_retained"
            elif name in _SET_AUTHORIZATION_HEADERS:
                state = f"present(len={len(value)})"
                action = ("updated" if value.lower().startswith("bearer ")
                          else "ignored_invalid_scheme")
            else:
                state = "present"
                action = "updated"
        result.append({"header": name, "state": state,
                       "state_action": action})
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
        return path.endswith("/accounts/edit_profile")
    except Exception:  # noqa: BLE001
        return False


def is_profile_edit_url(url: str) -> bool:
    """True for either private profile read/write response endpoint."""
    return is_current_user_edit_url(url) or is_edit_profile_url(url)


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


def response_diagnostics_summary(body, *, url: str = "",
                                http_status: int | None = None) -> dict | None:
    """Return the requested error/logout fields, with credential-safe values."""
    payload = _json_parse(body)
    if not isinstance(payload, (dict, list)):
        return None
    logout_present, _logout_value = _find_json_field(payload, "logout_reason")
    is_edit_profile = is_edit_profile_url(url)
    status_code = None
    if http_status is not None:
        try:
            status_code = int(http_status or 0)
        except (TypeError, ValueError):
            status_code = 0
        edit_profile_error = is_edit_profile and status_code != 200
    else:
        found_status, response_status = _find_json_field(payload, "status")
        edit_profile_error = (
            is_edit_profile and found_status
            and str(response_status or "").strip().lower() in {"fail", "error"})
    if not logout_present and not edit_profile_error:
        return None

    result = {"http_status": status_code}
    for name in _RESPONSE_DIAGNOSTIC_FIELDS:
        found, value = _find_json_field(payload, name)
        # The diagnostic keys are allowlisted, but their values are server
        # supplied free text. Scrub credentials and profile identifiers before
        # any caller can send them to a task log or the regular HTTP logger.
        if found and isinstance(value, (str, dict, list)):
            value = mask_trace_text(value)
        result[name] = value if found else None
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


def current_user_edit_summary(body) -> dict:
    """Expose only schema keys and required-field states, never profile values."""
    payload = _json_parse(body)
    body_text = (body.decode("utf-8", "replace") if isinstance(body, bytes)
                 else str(body or ""))
    if not isinstance(payload, dict):
        return {"body_kind": "current_user_edit", "json_parse": "invalid",
                "body_bytes": len(body_text.encode("utf-8", "replace")),
                "json_keys": [], "user_keys": [],
                "user_field_states": {key: "missing"
                                       for key in _PROFILE_EDIT_FIELDS}}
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
        "user_field_states": states,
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
                    values[str(key)] = mask_secrets(str(value))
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
    safe_headers = _safe_request_headers(headers, cookie_names)
    shape = _request_body_shape(
        data=data, json_body=json_body, content=content, params=params,
        headers=headers)
    proxy_label = _proxy_label(proxy, exit_ip) if proxy else ""
    return trace_event(
        "http.request", task_id=task_id, level="info",
        request_id=rid, attempt=max(1, int(attempt or 1)),
        method=str(method or "GET").upper(),
        url=_trace_url(url, params=params, redact_values=redact_values),
        proxy=proxy_label or None,
        exit_ip=_normalize_exit_ip(exit_ip) or None,
        elapsed_ms=elapsed_ms,
        **safe_headers, **shape)


def trace_http_response(request_id: str, method: str, requested_url: str, *,
                        status: int = 0, final_url: str = "", headers=None,
                        body=None, http_version=None, elapsed_ms=None,
                        error: str = "", task_id: int | None = None,
                        redact_values=()) -> str:
    """Record one response; errors keep the full masked body, successes its schema."""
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
    set_header_states = response_set_header_states(headers)
    response_diagnostics = response_diagnostics_summary(
        body_text, url=response_url, http_status=status_code)
    fields = {
        "request_id": str(request_id or ""),
        "method": str(method or "GET").upper(),
        "requested_url": _trace_url(requested_url,
                                     redact_values=redact_values),
        "final_url": _trace_url(response_url,
                                 redact_values=redact_values),
        "status": status_code,
        "http_version": http_version,
        "elapsed_ms": elapsed_ms,
        **header_summary,
        "response_x_fb_debug": mask_trace_text(
            _header_value(headers, "x-fb-debug"),
            redact_values=redact_values) or "",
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
    if is_profile_edit:
        profile_url = (response_url if is_profile_edit_url(response_url)
                       else requested_url)
        fields["response_body_summary"] = profile_edit_response_summary(
            body_text, url=profile_url, http_status=status_code)
        fields["response_body_policy"] = "profile_values_omitted"
    elif is_error:
        # No maximum length here: the trace file and trace task_log are full
        # diagnostic sinks, unlike the UI-oriented detail logger.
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
    if auth:
        normalized_auth = auth.strip()
        prefix = ("Bearer IGT:2"
                  if normalized_auth.lower().startswith("bearer igt:2:")
                  else auth_scheme(normalized_auth))
        line += f" · has_auth=True auth_prefix={prefix}"
    else:
        line += " · has_auth=False"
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
            rur = " ".join(str(context.get("ig-u-rur") or "—").split())
            if len(rur) > _MAX_HEADER:
                rur = rur[:_MAX_HEADER] + "…"
            line += f" · ig-u-rur={rur}"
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
        set_header_states = context.get("response_set_header_states")
        if isinstance(set_header_states, (list, tuple)):
            safe_states = []
            allowed_set_headers = frozenset(
                (*_SET_AUTHORIZATION_HEADERS, *_SET_IG_U_HEADERS))
            for row in set_header_states:
                if not isinstance(row, dict):
                    continue
                header = str(row.get("header") or "").strip().lower()
                if header not in allowed_set_headers:
                    continue
                safe_states.append({
                    "header": header,
                    "state": str(row.get("state") or "absent"),
                    "state_action": str(row.get("state_action") or "unchanged"),
                })
            if safe_states:
                line += " · response_set_header_states=" + json.dumps(
                    safe_states, ensure_ascii=False, separators=(",", ":"))
        diagnostics = context.get("response_diagnostics")
        if isinstance(diagnostics, dict):
            safe_diagnostics = mask_trace_text(diagnostics)
            line += f" · response_diagnostics={safe_diagnostics}"
    head = _headers_line(headers)
    if head:
        line += " · " + head
    if error:
        safe_error = mask_secrets(
            mask_trace_text(error),
            max_length=None if full_failure else 200)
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
