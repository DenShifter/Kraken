"""
KRAKEN · получение 2FA-кодов.

Два способа:
  local  — TOTP считается на месте (RFC 6238). Секрет никуда не уходит.
  remote — запрос к внешнему сервису (2fa.live, 2fa.fb.tools, свой URL).

ВАЖНО про remote: сервис получает твой TOTP-секрет, а это мастер-ключ от
аккаунта — по нему можно генерировать коды вечно. Кто владеет секретом,
владеет вторым фактором. Поэтому по умолчанию стоит local: тот же самый
алгоритм, что у Google Authenticator, но без сети и без третьих лиц.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import struct
import time

log = logging.getLogger("kraken.totp")


class TotpError(Exception):
    pass


def clean_secret(secret: str) -> str:
    """Убирает пробелы, дефисы, приводит к верхнему регистру."""
    s = re.sub(r"[\s\-_]", "", (secret or "").strip()).upper()
    # otpauth://totp/...?secret=XXXX&issuer=...
    if s.startswith("OTPAUTH://"):
        m = re.search(r"SECRET=([A-Z2-7]+)", s, re.IGNORECASE)
        if m:
            s = m.group(1).upper()
    return s


def validate_secret(secret: str) -> bool:
    s = clean_secret(secret)
    if len(s) < 16:
        return False
    try:
        base64.b32decode(s + "=" * (-len(s) % 8), casefold=True)
        return True
    except Exception:  # noqa: BLE001
        return False


def generate_local(secret: str, *, period: int = 30, digits: int = 6,
                   algorithm: str = "SHA1", offset: int = 0) -> dict:
    """
    TOTP по RFC 6238. Возвращает {code, remaining, period}.
    offset — сдвиг в периодах (0 = текущий, -1 = предыдущий).
    """
    s = clean_secret(secret)
    if not s:
        raise TotpError("пустой 2FA-секрет")
    try:
        key = base64.b32decode(s + "=" * (-len(s) % 8), casefold=True)
    except Exception as exc:  # noqa: BLE001
        raise TotpError(f"секрет не base32: {exc}") from exc
    if not key:
        raise TotpError("секрет пустой после декодирования")

    now = int(time.time())
    counter = (now // period) + offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, getattr(hashlib, algorithm.lower())).digest()
    pos = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[pos:pos + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10 ** digits)).zfill(digits)
    remaining = period - (now % period)
    return {"code": code, "remaining": remaining, "period": period,
            "source": "local"}


def generate_remote(secret: str, service: str = "2fa.live",
                    custom_url: str = "", api_key: str = "",
                    proxy_dsn: str | None = None, timeout: int = 20) -> dict:
    """
    Тянет код с внешнего сервиса.

    service:
      2fa.live        GET https://2fa.live/tok/{secret}
      fb.tools        GET https://2fa.fb.tools/api/{secret}
      2faotp.live     POST /api/2fa/generate  (нужен api_key)
      custom          свой шаблон, {secret} и {key} подставляются
    """
    import requests

    s = clean_secret(secret)
    if not s:
        raise TotpError("пустой 2FA-секрет")

    proxies = None
    if proxy_dsn:
        from .proxies import to_requests_proxy
        proxies = to_requests_proxy(proxy_dsn)

    def traced_call(method, url, request_callable, *, data=None):
        from . import http_log
        return http_log.trace_requests_call(
            method, url, request_callable, headers=headers, data=data,
            proxy=proxies, redact_values=(s, api_key))

    headers = {}
    if service == "2faotp.live":
        url = "https://2faotp.live/api/2fa/generate"
        headers["X-API-Key"] = api_key
        form = {"secret": s}
        resp = traced_call(
            "POST", url,
            lambda: requests.post(url, headers=headers, data=form,
                                  proxies=proxies, timeout=timeout),
            data=form)
    else:
        templates = {
            "2fa.live": "https://2fa.live/tok/{secret}",
            "fb.tools": "https://2fa.fb.tools/api/{secret}",
            "custom": custom_url,
        }
        tpl = templates.get(service, custom_url)
        if not tpl:
            raise TotpError(f"не задан URL для сервиса {service}")
        url = tpl.replace("{secret}", s).replace("{key}", api_key)
        resp = traced_call(
            "GET", url,
            lambda: requests.get(url, headers=headers, proxies=proxies,
                                 timeout=timeout))

    if resp.status_code != 200:
        raise TotpError(f"{service}: HTTP {resp.status_code}")

    text = resp.text.strip()
    code = ""
    try:
        data = resp.json()
        for path in (("token",), ("code",), ("data", "code"),
                     ("data", "token"), ("2fa",), ("otp",)):
            node = data
            for part in path:
                node = node.get(part) if isinstance(node, dict) else None
                if node is None:
                    break
            if isinstance(node, (str, int)) and node:
                code = str(node)
                break
    except Exception:  # noqa: BLE001
        pass

    if not code:
        m = re.search(r"\b(\d{6})\b", text)
        if m:
            code = m.group(1)
    if not code:
        raise TotpError(f"{service}: код не найден в ответе: {text[:120]}")

    code = re.sub(r"\D", "", code)
    if len(code) != 6:
        raise TotpError(f"{service}: код не 6 цифр: {code}")
    return {"code": code, "remaining": 30 - (int(time.time()) % 30),
            "period": 30, "source": service}


def get_code(secret: str, mode: str = "local", service: str = "2fa.live",
             custom_url: str = "", api_key: str = "",
             proxy_dsn: str | None = None, min_remaining: int = 5) -> dict:
    """
    Главная точка входа. Если код живёт меньше min_remaining секунд —
    ждём следующий, чтобы он не протух по дороге в Instagram.
    """
    if not secret:
        raise TotpError("2FA-секрет не задан")

    def _fetch() -> dict:
        if mode == "remote":
            return generate_remote(secret, service, custom_url, api_key,
                                   proxy_dsn)
        return generate_local(secret)

    result = _fetch()
    if result["remaining"] < min_remaining:
        wait = result["remaining"] + 1
        log.info("код живёт %ss, жду %ss до следующего",
                 result["remaining"], wait)
        time.sleep(wait)
        result = _fetch()
    return result


def preview(secret: str, mode: str = "local", **kw) -> dict:
    """Для GUI: показать текущий код, не тратя его."""
    try:
        if mode == "remote":
            return generate_remote(secret, **kw)
        return generate_local(secret)
    except TotpError as exc:
        return {"code": "", "error": str(exc), "remaining": 0}

def clock_skew(timeout: float = 8.0) -> dict:
    """
    Насколько наши часы расходятся с сервером Instagram.
    TOTP ломается при расхождении больше ~30 секунд — код просто не принимается.
    """
    import email.utils
    import requests
    for url in ("https://i.instagram.com/api/v1/accounts/current_user/",
                "https://www.instagram.com/"):
        try:
            before = time.time()
            r = requests.head(url, timeout=timeout, allow_redirects=True)
            after = time.time()
            date = r.headers.get("Date") or r.headers.get("date")
            if not date:
                continue
            server = email.utils.parsedate_to_datetime(date).timestamp()
            local = (before + after) / 2
            skew = local - server
            return {"ok": abs(skew) <= 25, "skew_sec": round(skew, 1),
                    "server_time": server, "local_time": local,
                    "source": url,
                    "message": ("часы в порядке" if abs(skew) <= 25 else
                                f"часы расходятся на {round(skew)}с — "
                                "2FA-коды будут отвергаться, синхронизируй время в ОС")}
        except Exception:  # noqa: BLE001
            continue
    return {"ok": True, "skew_sec": 0, "source": "",
            "message": "не удалось проверить часы (сеть), пропускаю"}
