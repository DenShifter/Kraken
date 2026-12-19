"""Standalone proxy connectivity and public Exit IP checks.

Proxy credentials and check results are held in memory only. This module does
not add rows to the configured proxy pools or persist submitted proxy strings.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock, Thread
from urllib.parse import quote, urlsplit

import requests

IP_API_URL = (
    "http://ip-api.com/json/?fields=status,message,country,countryCode,"
    "city,timezone,isp,org,as,query"
)
IPINFO_URL = "https://ipinfo.io/json"
GEO_ENDPOINTS = (IP_API_URL, IPINFO_URL)
USER_AGENT = "KRAKEN-proxy-check/1.0"
MAX_PROXY_ROWS = 500
MAX_LINE_LENGTH = 4096
MAX_INPUT_CHARACTERS = 1_000_000
MAX_TIMEOUT_SECONDS = 60
MAX_WORKERS = 20
MAX_ACTIVE_JOBS = 3
JOB_TTL_SECONDS = 3600


def normalize_proxy(raw: str) -> str:
    """Validate a proxy line and return a requests-compatible proxy URL."""
    value = str(raw or "").strip()
    # Accept a pasted Markdown-style bracket around a complete URL without
    # confusing the brackets used by IPv6 URL literals.
    if value.startswith("[") and value.endswith("]") and "://" in value:
        value = value[1:-1].strip()
    if not value:
        raise ValueError("Пустая строка")

    if "://" not in value:
        ipv6_auth = re.match(r"^(\[[^\]]+\]):(\d+):([^:]*):(.*)$", value)
        if ipv6_auth:
            host, port, username, password = ipv6_auth.groups()
            value = (f"http://{quote(username, safe='')}:{quote(password, safe='')}"
                     f"@{host}:{port}")
        else:
            fields = value.split(":", 3)
            if (len(fields) == 4 and fields[1].isdigit()
                    and fields[0] and "@" not in fields[0]):
                host, port, username, password = fields
                hostpart = (host if not ":" in host or host.startswith("[")
                            else f"[{host}]")
                value = (f"http://{quote(username, safe='')}:{quote(password, safe='')}"
                         f"@{hostpart}:{port}")
            elif "@" in value:
                value = "http://" + value
            else:
                value = "http://" + value

    try:
        parsed = urlsplit(value)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Неверный адрес или порт прокси") from exc

    if scheme not in {"http", "https", "socks5", "socks5h"}:
        raise ValueError("Поддерживаются HTTP, HTTPS и SOCKS5")
    if not host or any(ch.isspace() for ch in host) or port is None:
        raise ValueError("Нужны адрес прокси и порт от 1 до 65535")
    if not 1 <= port <= 65535:
        raise ValueError("Нужен порт прокси от 1 до 65535")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("В строке прокси не должно быть пути или параметров")
    return parsed._replace(scheme=scheme).geturl()


def _requests_proxy_map(proxy_url: str) -> dict[str, str]:
    scheme = urlsplit(proxy_url).scheme.lower()
    if scheme == "socks5":
        # Resolve the proxy hostname through the SOCKS gateway when possible.
        proxy_url = "socks5h://" + proxy_url.split("://", 1)[1]
    return {"http": proxy_url, "https": proxy_url}


def _geo_fields(payload: object) -> dict:
    """Normalize the compatible ip-api/ipinfo JSON response shapes."""
    if not isinstance(payload, dict):
        raise ValueError("Некорректный ответ GeoIP API")
    if str(payload.get("status") or "").lower() == "fail":
        raise ValueError("GeoIP API не смог определить адрес")

    raw_ip = payload.get("query") or payload.get("ip")
    try:
        exit_ip = ipaddress.ip_address(str(raw_ip or "").strip()).compressed
    except ValueError as exc:
        raise ValueError("GeoIP API не вернул корректный IP") from exc

    country_raw = str(payload.get("country") or "").strip()
    country_code = str(payload.get("countryCode") or
                       payload.get("country_code") or "").strip().upper()
    if not country_code and len(country_raw) == 2:
        country_code = country_raw.upper()
    country = country_raw if len(country_raw) > 2 else country_code

    organization = str(payload.get("org") or "").strip()
    isp = str(payload.get("isp") or "").strip()
    as_raw = str(payload.get("as") or payload.get("asn") or "").strip()
    as_match = re.match(r"\s*(AS\d+)\b", as_raw, re.IGNORECASE)
    asn = as_match.group(1).upper() if as_match else as_raw
    if as_match and not organization:
        organization = as_raw[as_match.end():].strip(" -")
    org_as_match = re.match(r"\s*(AS\d+)\b", organization, re.IGNORECASE)
    if org_as_match and not as_raw:
        # ipinfo exposes an ASN prefix inside its organization field.
        asn = org_as_match.group(1).upper()
        organization = organization[org_as_match.end():].strip(" -")
    elif org_as_match and org_as_match.group(1).upper() == asn.upper():
        organization = organization[org_as_match.end():].strip(" -")

    iana_timezone = str(payload.get("timezone") or
                        payload.get("timezone_name") or "").strip()
    return {
        "exit_ip": exit_ip,
        "country": country,
        "country_code": country_code,
        "city": str(payload.get("city") or "").strip(),
        "iana_tz": iana_timezone,
        "timezone": iana_timezone,
        "isp": isp,
        "org": organization,
        "asn": asn,
    }


def _safe_request_error(exc: BaseException) -> str:
    """Return a user-facing error that can never disclose proxy credentials."""
    if isinstance(exc, (requests.Timeout, TimeoutError)):
        return "Таймаут запроса через прокси"
    if isinstance(exc, requests.exceptions.ProxyError):
        return "Не удалось подключиться через прокси"
    if isinstance(exc, requests.exceptions.SSLError):
        return "Ошибка TLS при проверке через прокси"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "Ошибка соединения с прокси или GeoIP API"
    if isinstance(exc, requests.exceptions.HTTPError):
        response = getattr(exc, "response", None)
        code = getattr(response, "status_code", None)
        if code == 429:
            return "GeoIP API временно ограничил число запросов"
        return f"GeoIP API ответил HTTP {code}" if code else "GeoIP API вернул ошибку"
    return "Не удалось проверить прокси: некорректный ответ GeoIP API"


def check_proxy(raw_proxy: str, timeout_seconds: float = 10) -> dict:
    """Request public GeoIP endpoints through the proxy and report its Exit IP."""
    try:
        proxy_url = normalize_proxy(raw_proxy)
    except ValueError as exc:
        return {"status": "error", "error": str(exc), "latency_ms": None,
                "exit_ip": "", "country": "", "country_code": "",
                "city": "", "iana_tz": "", "timezone": "",
                "isp": "", "org": "", "asn": ""}

    timeout = max(1.0, min(float(timeout_seconds or 10),
                           MAX_TIMEOUT_SECONDS))
    started = time.perf_counter()
    deadline = started + timeout
    last_error: BaseException | None = None
    proxy_map = _requests_proxy_map(proxy_url)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}

    for endpoint in GEO_ENDPOINTS:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        try:
            from . import http_log
            response = http_log.trace_requests_call(
                "GET", endpoint,
                lambda: requests.get(
                    endpoint, proxies=proxy_map,
                    timeout=max(0.1, remaining), headers=headers),
                headers=headers, proxy=proxy_map)
            response.raise_for_status()
            fields = _geo_fields(response.json())
            return {
                "status": "online",
                "error": "",
                "latency_ms": max(0, round((time.perf_counter() - started) * 1000)),
                **fields,
            }
        except (requests.RequestException, ValueError) as exc:
            last_error = exc

    return {
        "status": "error",
        "error": _safe_request_error(last_error or requests.Timeout()),
        "latency_ms": None,
        "exit_ip": "", "country": "", "country_code": "",
        "city": "", "iana_tz": "", "timezone": "",
        "isp": "", "org": "", "asn": "",
    }


def parse_proxy_lines(text: str) -> list[dict]:
    """Keep every non-empty input row, marking malformed rows as errors."""
    rows = []
    for raw in str(text or "").splitlines():
        line = raw.lstrip("\ufeff").strip()
        if not line or line.startswith("#"):
            continue
        row = {
            "id": len(rows) + 1,
            "proxy": line,
            "status": "pending",
            "error": "",
            "latency_ms": None,
            "exit_ip": "",
            "country": "",
            "country_code": "",
            "city": "",
            "iana_tz": "",
            "timezone": "",
            "isp": "",
            "org": "",
            "asn": "",
        }
        if len(line) > MAX_LINE_LENGTH:
            row["status"] = "error"
            row["error"] = "Строка прокси слишком длинная"
        else:
            try:
                row["_proxy_url"] = normalize_proxy(line)
            except ValueError as exc:
                row["status"] = "error"
                row["error"] = str(exc)
        rows.append(row)
    return rows


class ProxyCheckManager:
    """Bounded in-memory manager for concurrent proxy-check jobs."""

    def __init__(self, probe=check_proxy) -> None:
        self._probe = probe
        self._lock = Lock()
        self._jobs: dict[str, dict] = {}

    def start(self, text: str, timeout_seconds: int = 10,
              concurrency: int = 8) -> dict:
        if len(str(text or "")) > MAX_INPUT_CHARACTERS:
            raise ValueError("Список прокси слишком большой")
        rows = parse_proxy_lines(text)
        if not rows:
            raise ValueError("Вставь хотя бы одну строку прокси")
        if len(rows) > MAX_PROXY_ROWS:
            raise ValueError(f"За один запуск можно проверить не более {MAX_PROXY_ROWS} прокси")
        timeout = int(10 if timeout_seconds is None else timeout_seconds)
        workers = int(8 if concurrency is None else concurrency)
        if not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"Таймаут должен быть от 1 до {MAX_TIMEOUT_SECONDS} секунд")
        if not 1 <= workers <= MAX_WORKERS:
            raise ValueError(f"Число потоков должно быть от 1 до {MAX_WORKERS}")

        job_id = uuid.uuid4().hex
        now = time.time()
        valid_rows = [(index, row["_proxy_url"])
                      for index, row in enumerate(rows) if row.get("_proxy_url")]
        job = {
            "job_id": job_id,
            "state": "running" if valid_rows else "complete",
            "total": len(rows),
            "completed": sum(1 for row in rows if row["status"] == "error"),
            "progress": 0,
            "results": rows,
            "created_at": now,
            "updated_at": now,
        }
        job["progress"] = round(job["completed"] * 100 / job["total"])

        with self._lock:
            self._prune_locked(now)
            active = sum(1 for value in self._jobs.values()
                         if value["state"] == "running")
            if active >= MAX_ACTIVE_JOBS:
                raise RuntimeError("Уже выполняются проверки прокси. Дождись завершения текущей.")
            self._jobs[job_id] = job

        if valid_rows:
            thread = Thread(target=self._run, args=(job_id, valid_rows,
                                                    timeout, workers),
                            name=f"proxy-check-{job_id[:8]}", daemon=True)
            thread.start()
        return self.get(job_id) or {}

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            self._prune_locked(time.time())
            job = self._jobs.get(job_id)
            if job is None:
                return None
            public = copy.deepcopy(job)
        for row in public["results"]:
            row.pop("_proxy_url", None)
        return public

    def _run(self, job_id: str, tasks: list[tuple[int, str]],
             timeout_seconds: int, concurrency: int) -> None:
        try:
            with ThreadPoolExecutor(max_workers=concurrency,
                                    thread_name_prefix="proxy-check") as pool:
                futures = {
                    pool.submit(self._probe, proxy_url, timeout_seconds): index
                    for index, proxy_url in tasks
                }
                for future in as_completed(futures):
                    index = futures[future]
                    try:
                        result = future.result()
                    except Exception as exc:  # keep a worker bug isolated per row
                        result = {
                            "status": "error",
                            "error": _safe_request_error(exc),
                            "latency_ms": None,
                            "exit_ip": "", "country": "", "country_code": "",
                            "city": "", "iana_tz": "", "timezone": "",
                            "isp": "", "org": "", "asn": "",
                        }
                    self._record_result(job_id, index, result)
        finally:
            with self._lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["state"] = "complete"
                    job["updated_at"] = time.time()
                    job["progress"] = 100

    def _record_result(self, job_id: str, index: int, result: dict) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            row = job["results"][index]
            row.pop("_proxy_url", None)
            for key in ("status", "error", "latency_ms", "exit_ip", "country",
                        "country_code", "city", "iana_tz", "timezone", "isp",
                        "org", "asn"):
                if key in result:
                    row[key] = result[key]
            job["completed"] += 1
            job["updated_at"] = time.time()
            job["progress"] = round(job["completed"] * 100 / job["total"])

    def _prune_locked(self, now: float) -> None:
        expired = [job_id for job_id, job in self._jobs.items()
                   if job["state"] == "complete"
                   and now - job["updated_at"] > JOB_TTL_SECONDS]
        for job_id in expired:
            self._jobs.pop(job_id, None)


manager = ProxyCheckManager()
