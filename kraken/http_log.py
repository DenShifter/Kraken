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
  • тело запроса не логируется (там подписи и куки), только тело ОТВЕТА
    при ошибке и только первые 500 символов;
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
from urllib.parse import urlsplit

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
    r"signature|api[-_]?key|hmac|signed[-_]?body|www[-_]?claim|"
    r"x[-_]?ig[-_]?www[-_]?claim)",
    re.IGNORECASE)
_SECRET_FIELD_TEXT = re.compile(
    r"(?i)(?P<prefix>\b(?:authorization|proxy[-_]?authorization|"
    r"session[-_]?id|sessionid|csrftoken|csrf[-_]?token|access[-_]?token|"
    r"refresh[-_]?token|token|password|passwd|secret|signature|api[-_]?key|"
    r"hmac|signed[-_]?body|www[-_]?claim|x[-_]?ig[-_]?www[-_]?claim)"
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


def _redact_text(text: str) -> tuple[str, bool]:
    """Redact credential-shaped values while preserving ordinary raw text."""
    changed = False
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
    return text, changed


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


def _body_line(body) -> str:
    if body is None:
        return ""
    text = mask_secrets(body)
    if not text.strip():
        return ""
    text = " ".join(text.split())
    if len(text) > _MAX_BODY:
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
    head = _headers_line(headers)
    if head:
        line += " · " + head
    if error:
        safe_error = mask_secrets(error, max_length=200)
        line += f" · ошибка: {safe_error}"
    text = _body_line(body)
    if text:
        line += f" · тело: {text}"
    log.info("%s", line)
    if _sink is not None:
        try:
            _sink("info" if int(status or 0) < 400 else "warn", line)
        except Exception:  # noqa: BLE001
            pass
    return line
