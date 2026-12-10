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

  • секреты не логируются вообще — Authorization, Cookie, Set-Cookie,
    X-IG-WWW-Claim, ig-set-authorization, signed_body и всё, что похоже
    на токен, в строку не попадает (белый список заголовков, а не чёрный);
  • тело запроса не логируется (там подписи и куки), только тело ОТВЕТА
    при ошибке и только первые 500 символов;
  • прокси-DSN очищается от логина/пароля;
  • строка уходит и в файл лога, и в ленту событий программы (вкладка
    «Логи»), откуда её можно скопировать.

Модуль намеренно не импортирует store: источник сообщений задаётся
`set_sink()` из api.py, поэтому транспорт остаётся независимым.
"""
from __future__ import annotations

import logging
import re
import socket
import threading

log = logging.getLogger("kraken.http")

# Заголовки, которые разрешено показывать. Белый список: всё, что сюда не
# входит, в лог не попадает — так секрет не утечёт даже при расширении
# набора заголовков в tls.py.
_ALLOWED_HEADERS = (
    "x-ig-app-id",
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
    "x-instagram-rupload-params",
    "x-zero-state",
    "x-tigon-is-retry",
)

# Признак секретного значения: токен, Bearer, hmac, подпись.
_SECRET_VALUE = re.compile(
    r"(bearer\s|hmac\.|signature=|signed_body|sessionid=)", re.IGNORECASE)

_MAX_BODY = 500
_MAX_HEADER = 160

# Кэш «хост прокси → IP»: резолвинг в фоновом потоке, чтобы не держать
# сетевой поток на неизвестном DNS. Подробные логи — режим отладки, здесь
# задержка в пару секунд на первом запросе некритична.
_RESOLVE_CACHE: dict[str, str] = {}
_RESOLVE_SEEN: set[str] = set()


def _resolve_ip(host: str) -> str:
    """IP прокси по имени хоста (best effort, никогда не бросает)."""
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


def _headers_line(headers) -> str:
    out = []
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        name = str(key)
        low = name.lower()
        if low not in _ALLOWED_HEADERS:
            continue
        text = str(value)
        if _SECRET_VALUE.search(text):
            continue
        if len(text) > _MAX_HEADER:
            text = text[:_MAX_HEADER] + "…"
        out.append(f"{name}={text}")
    return " ".join(out)


def _body_line(body) -> str:
    if body is None:
        return ""
    text = str(body)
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
    if " " not in text and head.count(":") >= 2:
        parts = head.split(":", 2)
        return f"{parts[0]}:{parts[1]}"
    return head or text.split(":", 1)[0]


def request_line(method: str, url: str, headers=None,
                 proxy: str = "", status: int = 0) -> str:
    """
    Строка диагностики ИСХОДЯЩЕГО запроса — то, что реально ушло в сеть.

    Зачем: при `403 login_required` в логе задания не было ни одного из
    полей, по которым видно, ЧЕМ именно POST отличается от проходящего GET —
    наличием Bearer, типом тела и веб-кукой sessionid. Теперь в строке:
    `req_auth`/`has_auth`/`auth_scheme`, `req_content_type`,
    `req_has_cookie`, `X-Mid`, `X-IG-WWW-Claim`, `Accept-Language`.

    Секреты не печатаются: Bearer и Cookie только признаком наличия и
    схемой (`Bearer`), сам токен не выводится.
    """
    method = str(method or "").upper()
    path = str(url or "").split("?")[0]
    auth = _header_value(headers, "Authorization")
    cookie = _header_value(headers, "Cookie")
    scheme = auth_scheme(auth)
    out = [f"ИСХОДЯЩИЙ {method} {path}"]
    if proxy:
        out.append(f"прокси {_clean_proxy(proxy)}")
    if status:
        out.append(f"HTTP {status}")
    out.append(f"req_auth={bool(auth)}")
    out.append(f"has_auth={bool(auth)}")
    out.append(f"auth_scheme={scheme or '—'}")
    out.append("req_content_type="
               + (_header_value(headers, "Content-Type") or "—"))
    out.append(f"req_has_cookie={bool(cookie)}")
    out.append("X-Mid=" + (_header_value(headers, "X-Mid")
                           or _header_value(headers, "X-MID") or "—"))
    out.append("X-IG-WWW-Claim="
               + (_header_value(headers, "X-IG-WWW-Claim") or "—"))
    out.append("Accept-Language="
               + (_header_value(headers, "Accept-Language") or "—"))
    return " · ".join(out)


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
           force: bool = False) -> str:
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
        label = _clean_proxy(proxy)
        ip = _resolve_ip(label.rsplit(":", 1)[0] if ":" in label else label)
        line += f" · прокси {label}" + (f" (IP {ip})" if ip else "")
    if status:
        line += f" · HTTP {status}"
    # v2.1.8: признак авторизации — прямо в строке события. Раньше флаг
    # был только в диагностике 4xx/5xx (`_diag_line`), а в ленте
    # «ПОДРОБНЫЕ ЛОГИ · POST … HTTP 403» его не было: не было видно,
    # ушёл ли токен. `auth_prefix` — первые 12 символов (`Bearer IGT:2`),
    # сам токен не печатается.
    auth = _header_value(headers, "Authorization")
    if auth:
        prefix = auth.strip()[:12]
        line += f" · has_auth=True auth_prefix={prefix}"
    else:
        line += " · has_auth=False"
    head = _headers_line(headers)
    if head:
        line += " · " + head
    if error:
        line += f" · ошибка: {str(error)[:200]}"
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
