"""Прокси: проверка, смена IP, распределение по аккаунтам."""
from __future__ import annotations

import logging
import random
import re
import threading
import time
from urllib.parse import parse_qsl, quote, unquote, urlsplit

import requests

log = logging.getLogger("igauto.proxies")


def _trace_http_call(method: str, url: str, request_callable, *,
                     headers=None, params=None, data=None, json_body=None,
                     proxies=None, redact_values=()):
    """Trace proxy/provider HTTP only when this thread belongs to a task."""
    try:
        from . import http_log
    except ImportError:  # pragma: no cover - normal package always has it
        return request_callable()
    return http_log.trace_requests_call(
        method, url, request_callable, headers=headers, params=params,
        data=data, json_body=json_body, proxy=proxies,
        redact_values=redact_values)


IP_SERVICES = [
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
]


def normalize_dsn(raw: str) -> str:
    """
    Поддерживает форматы:
      scheme://user:pass@host:port
      scheme://host:port:user:pass
      host:port:user:pass
      host:port
      user:pass@host:port
    """
    s = (raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        scheme, rest = s.split("://", 1)
    else:
        scheme, rest = "http", s

    if "@" in rest:
        creds, hostport = rest.rsplit("@", 1)
        if ":" in hostport and hostport.count(":") >= 2:
            parts = hostport.split(":")
            host, port = parts[0], parts[1]
            creds = creds + ":" + ":".join(parts[2:])
        else:
            host, port = (hostport.split(":") + [""])[:2]
        return f"{scheme}://{creds}@{host}:{port}"

    parts = rest.split(":")
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"{scheme}://{user}:{pwd}@{host}:{port}"
    if len(parts) == 2:
        return f"{scheme}://{parts[0]}:{parts[1]}"
    return s


def proxy_identity_key(dsn: str) -> str:
    """Return a canonical, credential-scoped key for one proxy DSN.

    A proxy endpoint is not identified by host and port alone: providers
    commonly route each username/session to a different exit IP. Keep the
    scheme and the complete user/password pair in the key as well. The
    returned string contains credentials, so callers must use it only for
    comparisons/dictionaries and must never log or display it.
    """
    normalized = normalize_dsn(dsn or "")
    if not normalized:
        return ""
    try:
        parsed = urlsplit(normalized)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").rstrip(".")
        port = parsed.port
    except ValueError:
        # Preserve malformed legacy entries without accidentally making two
        # different values collide on a partial host:port parse.
        return normalized
    if not scheme or not hostname:
        return normalized
    try:
        hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        hostname = hostname.lower()
    host = f"[{hostname}]" if ":" in hostname else hostname

    userinfo = ""
    if parsed.username is not None:
        userinfo = quote(unquote(parsed.username), safe="")
        if parsed.password is not None:
            userinfo += ":" + quote(unquote(parsed.password), safe="")
        userinfo += "@"
    port_text = str(port) if port is not None else ""
    return f"{scheme}://{userinfo}{host}:{port_text}"


def unique_proxy_pool(pool: list[dict]) -> list[dict]:
    """Keep the first row for each full normalized proxy address.

    Rows with a shared host:port but different scheme or credentials remain
    separate entries. Duplicate database rows for the exact same endpoint do
    not create artificial proxy capacity.
    """
    unique: list[dict] = []
    seen: set[str] = set()
    for proxy in pool or []:
        key = proxy_identity_key(proxy.get("dsn") or "")
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(proxy)
    return unique


def to_requests_proxy(dsn: str) -> dict[str, str]:
    d = normalize_dsn(dsn)
    scheme = urlsplit(d).scheme.lower()
    if scheme in {"socks5", "socks5h"}:
        # Requests/PySocks needs socks5h for target-name DNS at the proxy.
        rest = d.split("://", 1)[1] if "://" in d else d
        d = "socks5h://" + rest
    return {"http": d, "https": d}


def mask(dsn: str) -> str:
    """Прячет пароль для отображения в GUI."""
    if not dsn:
        return ""
    return re.sub(r"://([^:]+):([^@]+)@", r"://\1:***@", dsn)


def check(dsn: str, timeout: int = 20) -> dict:
    """Возвращает {ok, ip, latency_ms, error}."""
    if not dsn:
        return {"ok": False, "ip": "", "latency_ms": 0, "error": "пустой прокси"}
    started = time.time()
    last_err = ""
    for url in IP_SERVICES:
        try:
            proxy_map = to_requests_proxy(dsn)
            r = _trace_http_call(
                "GET", url,
                lambda: requests.get(url, proxies=proxy_map, timeout=timeout),
                proxies=proxy_map)
            r.raise_for_status()
            text = r.text.strip()
            ip = r.json().get("ip", "") if "json" in r.headers.get(
                "Content-Type", "") else text
            ip = ip.strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip) or ":" in ip:
                return {
                    "ok": True, "ip": ip,
                    "latency_ms": int((time.time() - started) * 1000),
                    "error": "",
                }
            last_err = f"неожиданный ответ: {text[:80]}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)[:200]
            # 407 — прокси живой, но не пускает: кончился трафик или
            # сменился логин/пароль. Это не «адрес умер» — оператору
            # надо обновить учётку, а не искать новый прокси.
            _low = last_err.lower()
            if "407" in _low or "proxy authentication required" in _low:
                return {"ok": False, "ip": "", "latency_ms": 0,
                        "auth_required": True,
                        "error": f"Прокси требует авторизации (407): "
                                 f"{last_err[:150]}"}
    return {"ok": False, "ip": "", "latency_ms": 0, "error": last_err}


def rotate(dsn: str, rotate_url: str, wait_sec: int = 8,
           tries: int = 3) -> dict:
    """
    Меняет IP мобильного прокси и ПРОВЕРЯЕТ, что адрес реально сменился.

    Ссылку смены дёргаем строго через сам этот прокси: у мобильных
    провайдеров запрос «снаружи» (напрямую) не меняет нужную сессию.
    Ждём до tries*(wait_sec) секунд — провайдеру нужно время.

    Возвращает {ok, old_ip, new_ip, changed, error, attempts}
    """
    before = check(dsn)
    old_ip = before.get("ip", "")

    if not rotate_url:
        return {"ok": before["ok"], "old_ip": old_ip, "new_ip": old_ip,
                "changed": False, "attempts": 0,
                "error": "у прокси не задана ссылка смены IP"}

    changed = False
    new_ip = old_ip
    last_err = ""
    attempts = 0
    try:
        # Provider rotation links commonly carry credentials as arbitrary
        # query values (not always under a recognizable ``token`` key).
        rotate_query_secrets = tuple(
            value for _key, value in parse_qsl(
                urlsplit(rotate_url).query, keep_blank_values=True) if value)
    except Exception:  # noqa: BLE001
        rotate_query_secrets = ()

    for attempts in range(1, tries + 1):
        try:
            proxies = to_requests_proxy(dsn) if dsn else None
            r = _trace_http_call(
                "GET", rotate_url,
                lambda: requests.get(rotate_url, proxies=proxies, timeout=30),
                proxies=proxies, redact_values=rotate_query_secrets)
            log.info("rotate #%s: %s %s", attempts,
                     r.status_code, r.text[:120])
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)[:200]
            log.warning("rotate_url не сработал (попытка %s): %s",
                        attempts, exc)

        time.sleep(wait_sec)
        after = check(dsn)
        new_ip = after.get("ip", "")
        if new_ip and new_ip != old_ip:
            changed = True
            break

    return {
        "ok": bool(new_ip),
        "old_ip": old_ip,
        "new_ip": new_ip,
        "changed": changed,
        "attempts": attempts,
        "error": "" if changed else (last_err or "IP не сменился"),
    }


def assign(stores_accounts: list[dict], pool: list[dict],
           mode: str = "sticky") -> dict[int, int | None]:
    """
    Раскидывает прокси по аккаунтам.
      sticky  — закреплённый прокси не трогаем, свободным даём из пула
      pool    — раздаём по кругу из пула всем
      rotate  — то же, но помечаем что нужна смена IP при старте
    """
    result: dict[int, int | None] = {}
    unique_pool = unique_proxy_pool(
        [p for p in pool if p.get("enabled", 1)])
    available = [p["id"] for p in unique_pool]
    if not available:
        return {a["id"]: a.get("proxy_id") for a in stores_accounts}

    idx = 0
    for acc in stores_accounts:
        if mode == "sticky" and acc.get("proxy_id"):
            result[acc["id"]] = acc["proxy_id"]
        else:
            result[acc["id"]] = available[idx % len(available)]
            idx += 1
    return result


class ProxyLeaseRegistry:
    """
    Реестр занятых прокси для параллельного залива.

    Зачем. Аккаунты получают прокси заранее (assign), но в момент, когда
    два потока реально работают одновременно, они могут оказаться на
    одном адресе: пул меньше конкуренции, per_proxy > 1, или прокси
    повторно выдали после смены списка. Два входа в Instagram с одного
    IP в одну секунду — самый заметный признак фермы.

    Что делает. Держит лизинги по полному нормализованному DSN под
    блокировкой, сохраняя proxy_id для совместимых логов/вызовов. Поток
    берёт прокси на всё время работы аккаунта (вход, уникализация,
    публикация) и отпускает в finally.

    Отличие от пула соединений: lease — это ПРАВО работать через адрес,
    а не открытое соединение. Живёт от claim() до release().

    Выдача:
      1. сначала свободный прокси из пула (round-robin без пересечений);
      2. если все заняты и разрешено делить (per_proxy > 1) — берём
         наименее загруженный;
      3. если делить нельзя — честно возвращаем None, вызывающий
         подождёт, вместо тихого дубля IP.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Keep the database row ID for compatibility and the full DSN key for
        # capacity/exclusion checks across aliases or duplicate rows.
        self._by_acc: dict[int, int] = {}
        self._key_by_acc: dict[int, str] = {}
        self._rr = 0
        self._failed_until: dict[str, float] = {}

    @staticmethod
    def _endpoint_key(dsn: str) -> str:
        """Compatibility name for the full credential-scoped proxy key."""
        return proxy_identity_key(dsn)

    def exclude_temporarily(self, dsn: str, seconds: float = 900) -> None:
        """Exclude one full proxy identity for the duration of the retry window."""
        key = self._endpoint_key(dsn)
        if key and not key.endswith(":"):
            with self._lock:
                self._failed_until[key] = time.time() + max(1.0, float(seconds))

    def _is_temporarily_failed(self, dsn: str, now: float) -> bool:
        key = self._endpoint_key(dsn)
        expired = [item for item, until in self._failed_until.items()
                   if until <= now]
        for item in expired:
            self._failed_until.pop(item, None)
        return self._failed_until.get(key, 0.0) > now

    def is_temporarily_excluded(self, dsn: str) -> bool:
        with self._lock:
            return self._is_temporarily_failed(dsn, time.time())

    # ---------- выдача ----------

    def claim(self, account_id: int, pool: list[dict],
              per_proxy: int = 1, prefer: int | None = None
              ) -> dict | None:
        """
        Занять прокси под аккаунт. Возвращает запись пула или None.

        prefer — прокси, уже закреплённый за аккаунтом: его пробуем первым,
        чтобы не менять IP при повторных запусках.
        """
        now = time.time()
        with self._lock:
            avail = unique_proxy_pool([
                p for p in pool if p.get("enabled", 1)
                and (p.get("dsn") or "").strip()
                and not self._is_temporarily_failed(p.get("dsn") or "", now)
            ])
        if not avail:
            return None
        per_proxy = max(1, int(per_proxy or 1))
        by_id = {int(p["id"]): p for p in avail}
        by_key = {proxy_identity_key(p.get("dsn") or ""): p for p in avail}

        with self._lock:
            # A repeated claim for this account returns its same identity,
            # even if a duplicate database row or refreshed pool is supplied.
            held_id = self._by_acc.get(account_id)
            held_key = self._key_by_acc.get(account_id, "")
            if held_id is not None:
                held_proxy = by_id.get(held_id)
                if (held_proxy is not None
                        and proxy_identity_key(held_proxy.get("dsn") or "")
                        == held_key):
                    return held_proxy
                matching = by_key.get(held_key) if held_key else None
                if matching is not None:
                    self._by_acc[account_id] = int(matching["id"])
                    return matching
                self._by_acc.pop(account_id, None)
                self._key_by_acc.pop(account_id, None)

            # 1) закреплённый за аккаунтом адрес, если он свободен
            if prefer is not None and prefer in by_id:
                preferred = by_id[prefer]
                key = proxy_identity_key(preferred.get("dsn") or "")
                if self._usage_locked(key) < per_proxy:
                    return self._take(account_id, preferred)

            # 2) полностью свободный адрес — строго без пересечений
            free = [p for p in avail
                    if self._usage_locked(
                        proxy_identity_key(p.get("dsn") or "")) == 0]
            if free:
                # round-robin over distinct full DSNs, not database row IDs.
                ids = [int(p["id"]) for p in avail]
                free_ids = {int(p["id"]) for p in free}
                start = self._rr % len(ids)
                for k in range(len(ids)):
                    pid = ids[(start + k) % len(ids)]
                    if pid in free_ids:
                        self._rr = (start + k + 1) % len(ids)
                        return self._take(account_id, by_id[pid])
                return self._take(account_id, free[0])

            # 3) все заняты: делим, только если разрешено
            if per_proxy > 1:
                cand = sorted(
                    avail,
                    key=lambda p: self._usage_locked(
                        proxy_identity_key(p.get("dsn") or "")))
                for p in cand:
                    key = proxy_identity_key(p.get("dsn") or "")
                    if self._usage_locked(key) < per_proxy:
                        log.warning("прокси: все адреса заняты, делю %s "
                                    "между аккаунтами (%s/%s)",
                                    p.get("name") or p["id"],
                                    self._usage_locked(key) + 1,
                                    per_proxy)
                        return self._take(account_id, p)
            return None

    def _usage_locked(self, proxy_key: str) -> int:
        """Сколько аккаунтов держит полный DSN (вызывать под блокировкой)."""
        return sum(1 for key in self._key_by_acc.values() if key == proxy_key)

    def _take(self, account_id: int, proxy: dict) -> dict:
        pid = int(proxy["id"])
        self._by_acc[account_id] = pid
        self._key_by_acc[account_id] = proxy_identity_key(
            proxy.get("dsn") or "")
        return proxy

    # ---------- освобождение ----------

    def release(self, account_id: int) -> None:
        with self._lock:
            self._by_acc.pop(account_id, None)
            self._key_by_acc.pop(account_id, None)

    # ---------- наблюдение ----------

    def held(self) -> dict[int, list[int]]:
        """{proxy_id: [account_id, ...]} — для логов и тестов."""
        with self._lock:
            out: dict[int, list[int]] = {}
            for acc, pid in self._by_acc.items():
                out.setdefault(pid, []).append(acc)
            return out

    def busy_proxy_ids(self) -> set[int]:
        with self._lock:
            return set(self._by_acc.values())

    def busy_proxy_keys(self) -> set[str]:
        """Return active full DSN identities; do not log or display these."""
        with self._lock:
            return set(self._key_by_acc.values())

    def clear(self) -> None:
        with self._lock:
            self._by_acc.clear()
            self._key_by_acc.clear()


# Один реестр на процесс: воркер и API видят одно состояние.
LEASES = ProxyLeaseRegistry()


def jitter_sleep(base: float = 1.0, spread: float = 0.5) -> None:
    time.sleep(max(0.1, base + random.uniform(-spread, spread)))


# ---------------- 9proxy: прокси напрямую из аккаунта ----------------
# Публичный API: https://api.9proxy.com, ключ передаётся параметром api-key.
# Документация: docs.9proxy.com/developers/public-api

PROXY9_API = "https://api.9proxy.com"


class Proxy9Error(Exception):
    pass


def _p9_get(path: str, api_key: str, params: dict | None = None,
            timeout: int = 30) -> dict:
    if not api_key:
        raise Proxy9Error("не указан API-ключ 9proxy")
    q = dict(params or {})
    q["api-key"] = api_key
    try:
        url = f"{PROXY9_API}{path}"
        r = _trace_http_call(
            "GET", url,
            lambda: requests.get(url, params=q, timeout=timeout), params=q)
    except Exception as exc:  # noqa: BLE001
        raise Proxy9Error(f"9proxy не отвечает: {str(exc)[:160]}") from exc
    if r.status_code == 403:
        raise Proxy9Error("9proxy не принял API-ключ (403). Проверь ключ "
                          "в кабинете 9proxy → My account → API key")
    if r.status_code >= 400:
        raise Proxy9Error(f"9proxy ответил {r.status_code}: {r.text[:160]}")
    try:
        return r.json()
    except Exception as exc:  # noqa: BLE001
        raise Proxy9Error(f"9proxy вернул не JSON: {r.text[:120]}") from exc


def proxy9_account(api_key: str) -> dict:
    """Баланс и данные аккаунта — проверка, что ключ работает."""
    info = _p9_get("/client/v1/account/get-info", api_key).get("result") or {}
    bal = _p9_get("/client/v1/account/get-balance-data", api_key).get("result") or {}
    ips = bal.get("ip_data") or []
    traffic = bal.get("traffic_data") or []
    return {
        "username": info.get("username", ""),
        "email": info.get("email", ""),
        "wallet": info.get("wallet_balance", 0),
        "ips_left": sum(int(i.get("amount") or 0) for i in ips),
        "traffic_left_gb": round(sum(int(t.get("amount") or 0)
                                     for t in traffic) / 1024 ** 3, 2),
    }


def proxy9_subusers(api_key: str) -> list[dict]:
    """Список sub-user (логин/пароль для прокси)."""
    data = _p9_get("/client/v1/user-passes/get-list", api_key,
                   {"limit": 100}).get("result") or {}
    return [{"username": u.get("user_name", ""),
             "password": u.get("use_key", ""),
             "status": u.get("status", 0)}
            for u in (data.get("items") or [])]


def proxy9_generate(api_key: str, quantity: int, country: str = "",
                    state: str = "", city: str = "", isp: str = "",
                    sticky_minutes: int = 30,
                    host: str = "gate.9proxy.com") -> list[str]:
    """Заказать N прокси-портов и вернуть готовые строки подключения.

    sticky_minutes=0 → ротация IP на каждый запрос (для Instagram не годится).
    """
    if quantity < 1:
        raise Proxy9Error("сколько прокси заказывать? укажи 1 или больше")
    body = {
        "quantity": int(quantity),
        "session_type": 2 if sticky_minutes else 1,
    }
    if sticky_minutes:
        body["session_time"] = int(sticky_minutes)
    for key, val in (("country_code", country), ("state_code", state),
                     ("city_code", city), ("isp_code", isp)):
        if val:
            body[key] = val

    if not api_key:
        raise Proxy9Error("не указан API-ключ 9proxy")
    try:
        url = f"{PROXY9_API}/client/v1/proxy-connection/create"
        params = {"api-key": api_key}
        r = _trace_http_call(
            "POST", url,
            lambda: requests.post(url, params=params, json=body, timeout=60),
            params=params, json_body=body)
    except Exception as exc:  # noqa: BLE001
        raise Proxy9Error(f"9proxy не отвечает: {str(exc)[:160]}") from exc
    if r.status_code == 402:
        raise Proxy9Error("на 9proxy закончился баланс — пополни или "
                          "закажи меньше прокси")
    if r.status_code >= 400:
        raise Proxy9Error(f"9proxy ответил {r.status_code}: {r.text[:200]}")
    res = (r.json() or {}).get("result") or {}

    start, end = res.get("start_port"), res.get("end_port")
    if not start or not end:
        raise Proxy9Error(f"9proxy не выдал порты: {str(res)[:200]}")

    users = proxy9_subusers(api_key)
    active = [u for u in users if u["status"] == 1] or users
    if not active:
        raise Proxy9Error("в аккаунте 9proxy нет sub-user. Создай его в "
                          "кабинете: Sub-Users → Create")
    u = active[0]

    out = []
    for port in range(int(start), int(end) + 1):
        out.append(f"http://{u['username']}:{u['password']}@{host}:{port}")
    return out


def proxy9_check(api_key: str, dsn: str) -> dict:
    """Проверить, что выданный прокси реально работает."""
    return check(dsn, timeout=25)


# ---------------- 9proxy: замена сгоревшего порта ----------------

def proxy9_split(dsn: str) -> dict:
    """
    Разбирает строку прокси 9proxy на части, чтобы подменить порт.

    Формат, который выдаёт proxy9_generate:
        http://subuser:key@gate.9proxy.com:12345
    Возвращает {scheme, user, password, host, port} или {} если не разобрали.
    """
    d = normalize_dsn(dsn or "")
    if "://" not in d:
        return {}
    scheme, rest = d.split("://", 1)
    if "@" not in rest:
        return {}
    creds, hostport = rest.rsplit("@", 1)
    if ":" not in creds or ":" not in hostport:
        return {}
    user, password = creds.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    if not port.isdigit():
        return {}
    return {"scheme": scheme, "user": user, "password": password,
            "host": host, "port": int(port)}


def proxy9_build(parts: dict, port: int) -> str:
    """Собирает строку прокси обратно с новым портом."""
    return (f"{parts['scheme']}://{parts['user']}:{parts['password']}"
            f"@{parts['host']}:{int(port)}")


def proxy9_filter_port(api_key: str, port: int) -> bool:
    """
    Помечает порт как «сгоревший» — 9proxy больше не будет его выдавать.

    Зачем: если Instagram отдал 429 на этот IP, повторять запросы с него
    бессмысленно, только сильнее закапываем аккаунт. Отфильтрованный порт
    провайдер исключит из выдачи.
    """
    if not api_key or not port:
        return False
    try:
        url = f"{PROXY9_API}/client/v1/proxy-connection/filter"
        params = {"api-key": api_key}
        body = {"port": int(port)}
        _trace_http_call(
            "POST", url,
            lambda: requests.post(url, params=params, json=body, timeout=30),
            params=params, json_body=body)
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("9proxy: не смог отфильтровать порт %s: %s", port, exc)
        return False


def proxy9_free_ports(api_key: str) -> list[int]:
    """Свободные порты в текущей подписке 9proxy."""
    try:
        data = _p9_get("/client/v1/proxy-connection/get-list", api_key,
                       {"limit": 100}).get("result") or {}
    except Proxy9Error as exc:
        log.warning("9proxy: список портов не получен: %s", exc)
        return []
    out = []
    for item in (data.get("items") or []):
        port = item.get("port")
        if port and not item.get("is_filtered"):
            out.append(int(port))
    return out


def proxy9_replace(api_key: str, old_dsn: str,
                   country: str = "") -> dict:
    """
    Меняет сгоревший порт 9proxy на свежий.

    Порядок:
      1) старый порт → в фильтр (чтобы не выдали повторно);
      2) ищем свободный порт в подписке;
      3) если свободных нет — заказываем новый через create;
      4) возвращаем новую строку прокси и проверяем, что она живая.

    Возвращает {ok, dsn, old_port, new_port, error}
    """
    parts = proxy9_split(old_dsn)
    if not parts:
        return {"ok": False, "dsn": old_dsn, "old_port": 0, "new_port": 0,
                "error": "не разобрал строку 9proxy (нужен вид "
                         "http://user:key@gate.9proxy.com:PORT)"}
    old_port = parts["port"]

    # 1) старый порт больше не выдавать
    proxy9_filter_port(api_key, old_port)

    # 2) свободный порт из подписки
    candidates = [p for p in proxy9_free_ports(api_key) if p != old_port]

    # 3) если свободных нет — заказываем новый
    if not candidates:
        try:
            new_dsns = proxy9_generate(api_key, 1, country=country,
                                       host=parts["host"])
            fresh = [proxy9_split(d) for d in new_dsns]
            candidates = [f["port"] for f in fresh
                          if f and f["port"] != old_port]
        except Proxy9Error as exc:
            return {"ok": False, "dsn": old_dsn, "old_port": old_port,
                    "new_port": 0, "error": f"9proxy не выдал новый порт: {exc}"}

    if not candidates:
        return {"ok": False, "dsn": old_dsn, "old_port": old_port,
                "new_port": 0, "error": "9proxy не вернул свободных портов"}

    # 4) проверяем кандидатов, берём первый живой
    last_err = ""
    for port in candidates[:5]:
        dsn = proxy9_build(parts, port)
        res = check(dsn, timeout=25)
        if res.get("ok"):
            log.info("9proxy: порт %s -> %s (IP %s)", old_port, port,
                     res.get("ip"))
            return {"ok": True, "dsn": dsn, "old_port": old_port,
                    "new_port": port, "ip": res.get("ip", ""), "error": ""}
        last_err = res.get("error", "")
        proxy9_filter_port(api_key, port)

    return {"ok": False, "dsn": old_dsn, "old_port": old_port,
            "new_port": 0, "error": f"новые порты не работают: {last_err[:120]}"}
