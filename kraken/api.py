"""KRAKEN · FastAPI-бэкенд + GUI."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from fastapi import (FastAPI, File, Form, HTTPException, Request,
                     UploadFile)
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import (__version__, checker, folder_picker, media, proxies,
              proxy_precheck, tls, updater)
from .media_types import IMAGE_EXT, VIDEO_EXT
from .process import no_console_kwargs
from .engines import ENGINES, make_engine
from .paths import DATA_DIR, PROG_DIR, TMP_DIR, ensure_dirs, migrate_legacy_data
from .stats import StatsCollector
from .store import Store
from .telegram_bot import TelegramNotifier, TelegramPoller
from .account_readiness import (account_session_fields,
                                evaluate_account_readiness,
                                partition_runnable_accounts,
                                record_successful_account_check)
from .worker import Runner

# Код и данные разделены: в сборке KRAKEN.exe программа лежит в папке
# установки, а state.db/сессии/логи — в %LOCALAPPDATA%\KRAKEN. Обновление
# заменяет только файлы программы (см. kraken/updater.py).
ensure_dirs()
try:
    _moved = migrate_legacy_data()
    if _moved:
        logging.getLogger("kraken.api").warning(
            "данные перенесены из папки программы: %s", ", ".join(_moved))
except Exception as exc:  # noqa: BLE001
    logging.getLogger("kraken.api").warning(
        "не удалось перенести старые данные: %s", exc)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    handlers=[logging.StreamHandler(),
              logging.FileHandler(DATA_DIR / "logs" / "kraken.log",
                                  encoding="utf-8")])
log = logging.getLogger("kraken.api")

store = Store(DATA_DIR / "state.db")
collector = StatsCollector(store, DATA_DIR / "sessions")

# Подробный HTTP/TLS-лог. Тумблер «Подробные логи» включает запись адреса,
# прокси, статуса, разрешённых заголовков и тела ответа при ошибке —
# и в файл лога, ленту событий и, внутри задания, task log. Секреты
# (Authorization, Cookie, подписи) не пишутся.
from . import http_log  # noqa: E402


def _http_log_sink(level: str, message: str) -> None:
    # Keep the diagnostic in the global event feed and, when the request is
    # running inside a worker job, in that exact task's log as well. The HTTP
    # transport runs on the job thread, so Store's thread-local context safely
    # distinguishes parallel jobs without a shared "current task" pointer.
    try:
        store.log(None, level, message)
    except Exception as exc:  # noqa: BLE001
        log.debug("HTTP-лог не сохранён в SQLite: %s", exc)
    try:
        task_id = store.current_task_id()
        if task_id:
            store.task_log(task_id, level, message, is_detail=1)
    except Exception as exc:  # noqa: BLE001
        log.debug("HTTP-лог не добавлен к заданию: %s", exc)


_TRACE_FILE_LOCK = threading.RLock()


def _trace_log_sink(level: str, message: str,
                    task_id: int | None = None) -> None:
    """Write a full trace line to its task row and append-only JSONL file."""
    try:
        tid = int(task_id or store.current_task_id() or 0)
    except (TypeError, ValueError):
        tid = 0
    if not tid:
        return
    try:
        if not store.task(tid):
            return
    except Exception as exc:  # noqa: BLE001
        log.debug("trace task lookup failed: %s", type(exc).__name__)
        return

    try:
        store.task_log(tid, level, message, is_detail=1, is_trace=True)
    except Exception as exc:  # noqa: BLE001
        log.debug("trace row not saved to task_logs: %s", type(exc).__name__)
    try:
        trace_path = DATA_DIR / "logs" / f"trace_job_{tid}.log"
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        with _TRACE_FILE_LOCK:
            with trace_path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(str(message) + "\n")
    except Exception as exc:  # noqa: BLE001
        log.warning("trace file for task #%s was not saved (%s)",
                    tid, type(exc).__name__)


http_log.set_sink(_http_log_sink)
http_log.set_trace_sink(_trace_log_sink)
http_log.set_enabled(store.sbool("log_http_detail"))
http_log.set_trace_enabled(store.sbool("log_trace"))


def _notifier() -> TelegramNotifier:
    return TelegramNotifier(store.setting("telegram_token", ""),
                            store.setting("telegram_chat_id", ""),
                            store.sbool("telegram_enabled"))


notifier = _notifier()
runner = Runner(store, DATA_DIR, notifier)
poller = TelegramPoller(notifier, store, collector, runner)

# Воркер НЕ стартует сам: при запуске программа должна стоять и ждать,
# пока ты нажмёшь «Запустить». Автозапуск включается в настройках
# (autostart=1), но по умолчанию выключен — иначе программа при старте
# сразу лезет в аккаунты, хотя ты этого не просил.
store.set_setting("running", "0")
if str(store.setting("autostart", "0")) == "1":
    try:
        runner.start()
        log.info("🐙 воркер запущен автоматически (autostart=1)")
    except Exception as exc:  # noqa: BLE001
        log.warning("автостарт воркера не удалось: %s", exc)
else:
    log.info("⏸ воркер на паузе — нажми «▶ Запустить» в программе")

app = FastAPI(title="KRAKEN", version=__version__)
UPLOAD_DIR = DATA_DIR / "creatives"
UPLOAD_DIR.mkdir(exist_ok=True)


class AccountIn(BaseModel):
    # name необязателен: его присылает только форма «Аккаунты».
    # Массовые выгрузки и внешние скрипты шлют один username — без
    # умолчания FastAPI отвечал 422 и аккаунт не создавался вовсе.
    name: str = ""
    username: str
    password: str = ""
    proxy_id: int | None = None
    engine: str = "api"
    hashtags: str = ""
    rotate_proxy: int = 1
    enabled: int = 1
    cookies: str = ""
    totp_secret: str = ""
    auth_mode: str = "auto"
    batch_size: int = 0
    # Платформа устройства — жёсткое правило работы:
    # ios → только Base64 / Bearer IGT:2 (куки и пароль отключены).
    platform: str = "ios"
    list_id: int = 0
    note: str = ""


class AccountPatch(BaseModel):
    """
    Тело PUT /api/accounts/{id} — только то, что правится в модальном окне.

    Почему отдельная модель, а не AccountIn. AccountIn описывает
    СОЗДАНИЕ аккаунта и имеет умолчания (list_id=0, enabled=1,
    rotate_proxy=1). При обновлении эти умолчания затирали реальные
    значения: PUT без поля list_id присылал list_id=0, аккаунт выпадал
    из своего списка, а следующий сохранённый дубль ловил
    UNIQUE constraint failed: index 'idx_acc_list_name'.

    Здесь все поля None по умолчанию: «не передали» = «не менять».
    """
    name: str | None = None
    username: str | None = None
    password: str | None = None
    proxy_id: int | None = None
    engine: str | None = None
    hashtags: str | None = None
    rotate_proxy: int | None = None
    enabled: int | None = None
    cookies: str | None = None
    totp_secret: str | None = None
    auth_mode: str | None = None
    batch_size: int | None = None
    platform: str | None = None
    list_id: int | None = None
    note: str | None = None


class BulkAccounts(BaseModel):
    text: str
    engine: str = "api"
    batch_size: int = 0
    # «Платформа аккаунтов» при массовом добавлении.
    # По умолчанию Apple iPhone (iOS).
    platform: str = "ios"
    list_id: int = 0
    note: str = ""


class BatchIn(BaseModel):
    size: int | None = None
    account_ids: list[int] | None = None
    creative_ids: list[int] | None = None
    start: bool = True


class CookiesIn(BaseModel):
    cookies: str


class TotpIn(BaseModel):
    secret: str


class CaptionPreview(BaseModel):
    text: str
    account: str = "username"
    count: int = 5
    # чей пул тегов подставлять в {tags}; 0 = без тегов (старое поведение)
    preset_id: int = 0
    account_id: int = 0


class ProxyIn(BaseModel):
    name: str
    dsn: str
    rotate_url: str = ""
    country: str = ""


class ProxyCheckIn(BaseModel):
    text: str = ""
    timeout_seconds: int = 10
    concurrency: int = 8


class BulkProxies(BaseModel):
    text: str


class SettingsIn(BaseModel):
    values: dict


class CreateProfile(BaseModel):
    account_id: int
    name: str = ""


@app.get("/")
def index():
    return FileResponse(PROG_DIR / "web" / "index.html")


def _queue_wait() -> dict:
    """
    Причина простоя + живой обратный отсчёт для шапки задачи.

    Отдельно от лога: в task_logs причина пишется ОДИН раз при смене
    состояния, а здесь отдаётся актуальное «осталось N с», которое
    фронт обновляет каждую секунду сам.
    """
    try:
        st = dict(getattr(runner, "queue_status", {}) or {})
    except Exception as exc:  # noqa: BLE001
        log.debug("статус очереди недоступен: %s", exc)
        return {}
    if not st:
        return {}
    now = time.time()
    left = 0
    until = float(st.get("until") or 0)
    if until > now:
        left = int(until - now)
    return {
        "text": str(st.get("text") or ""),
        "until": until,
        "left": left,
        "pending": int(st.get("pending") or 0),
        "age": round(now - float(st.get("ts") or now), 1),
    }


@app.get("/api/state")
def state():
    return {
        "app": "KRAKEN", "version": __version__,
        # обновление: кеш последней проверки (при старте — фоновую)
        "update": updater.cached_status(),
        "running": store.sbool("running"),
        "busy": runner.busy_count,
        "busy_accounts": runner.busy_accounts,
        # Живой отсчёт простоя: в историю лога причина попадает один раз,
        # а тикающий счётчик фронт рисует из этой строки. Отсчёт
        # пересчитывается от абсолютного времени, поэтому не зависит от
        # того, как часто опрашивается /api/state.
        "queue_wait": _queue_wait(),
        "counts": store.counts(),
        "accounts": _accounts_with_published(),
        "proxies": [{**p, "dsn_masked": proxies.mask(p["dsn"])}
                    for p in store.proxies()],
        "creatives": store.creatives(),
        "jobs": store.jobs(limit=100),
        "batches": store.batch_progress(),
        "settings": store.settings(),
        "totals": store.stats_totals(),
        "engines": ENGINES,
        "ffmpeg": media.have_ffmpeg(),
        "account_lists": store.account_lists(),
        "proxy_lists": store.proxy_lists(),
        "tasks": store.tasks(limit=30),
        "presets": store.presets(),
        # версии эмуляции и состояние TLS — фронт рисует селекты по ним,
        # поэтому список в интерфейсе не может разойтись с движком
        "ig_versions": list(IG_VERSIONS),
        "ios_versions": list(IOS_VERSIONS),
        "android_versions": list(ANDROID_VERSIONS),
        "android_ig_builds": list(ANDROID_IG_BUILDS),
        # подписи для селекта: android15_pixel9 → «Android 15 · Pixel 9 Pro (API 35)»
        "android_models": {
            k: f"Android {v['android_release']} · {v['model']} (API {v['android_version']})"
            for k, v in _ANDROID_DEVICES.items()
        },
        "tls": tls.describe(),
    }


@app.get("/api/events")
def events(limit: int = 100):
    return store.events(limit)


# ---------------- аккаунты ----------------

@app.post("/api/accounts")
def add_account(body: AccountIn):
    """Добавить аккаунт через общий разборщик KODA/сессий и UPSERT."""
    from . import ios_session as iossess
    from . import parser as accparser

    username = (body.username or "").strip().lstrip("@")
    if not username:
        raise HTTPException(400, "нужен username")
    password = str(body.password or "").strip()
    cookies = str(body.cookies or "").strip()
    totp = str(body.totp_secret or "").strip()
    if cookies:
        raw_line = (f"{username}:{password}:{totp}::{cookies}"
                    if password and totp else
                    f"{username}:{password}::{cookies}" if password else
                    f"{username}::{cookies}")
    elif password:
        # Чистый KODA/Base64 или IGT-токен — это session dump, не пароль.
        is_dump = bool(iossess.extract_token(password)
                       or iossess.decode_dump(password).get("token")
                       or accparser.looks_like_base64(password))
        raw_line = (f"{username}::{password}" if is_dump
                    else f"{username}:{password}:{totp}" if totp
                    else f"{username}:{password}")
    elif totp:
        raw_line = f"{username}::{totp}"
    else:
        raw_line = username

    result = _save_imported_account(
        raw_line, list_id=body.list_id, platform=body.platform,
        engine=body.engine, batch_size=body.batch_size, note=body.note,
        default_proxy_id=body.proxy_id)
    if not result.get("ok"):
        raise HTTPException(400, result.get("error") or "не удалось сохранить аккаунт")
    aid = int(result["id"])
    patch = {"hashtags": body.hashtags,
             "rotate_proxy": body.rotate_proxy,
             "enabled": int(bool(body.enabled))}
    if result["platform"] != "ios":
        patch["auth_mode"] = body.auth_mode
        if body.totp_secret:
            # A separate cookie field plus a TOTP secret has no lossless
            # representation in the legacy colon-delimited import line.
            patch["totp_secret"] = body.totp_secret.strip()
    if display_name := (body.name or "").strip():
        if display_name != username:
            patch["name"] = display_name
    store.update_account(aid, **patch)
    return {"id": aid, "platform": result["platform"],
            "created": result["created"],
            "ios_session": result["ios_session"],
            "ios_model": result["ios_model"],
            "status": result["status"],
            "status_detail": result["status_detail"]}


@app.post("/api/accounts/bulk")
def bulk_accounts(body: BulkAccounts):
    """Массовый импорт через ту же нормализацию и UPSERT, что и одиночный."""
    added = refreshed = total = 0
    skipped: list[str] = []
    errors: list[str] = []
    by_source: dict[str, int] = {}
    for i, raw in enumerate((body.text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        total += 1
        result = _save_imported_account(
            line, list_id=body.list_id, platform=body.platform,
            engine=body.engine, batch_size=body.batch_size,
            note=body.note, default_proxy_id=None)
        if not result.get("ok"):
            message = f"строка {i}: {result.get('error') or 'ошибка импорта'}"
            skipped.append(message)
            errors.append(message)
            continue
        if result.get("created"):
            added += 1
        else:
            refreshed += 1
        source = str(result.get("source") or "импорт")
        by_source[source] = by_source.get(source, 0) + 1
        if result.get("platform") == "ios" and not result.get("ios_session"):
            skipped.append(
                f"{result['username']}: добавлен без iOS-сессии — "
                "нужна Base64 / Bearer IGT:2")

    return {"added": added, "refreshed": refreshed, "total": total,
            "skipped": skipped, "errors": errors, "sources": by_source}


# Хост — доменное имя, поддомен или IPv4. Провайдеры вроде niceproxy.io
# выдают именно домены, поэтому «только цифровой IP» здесь не годится.
_HOST = r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}"
_IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
_HOST_OR_IP = rf"(?:{_IPV4}|{_HOST})"
_PORT = r"\d{2,5}"

_RE_ROTATE = re.compile(r"@(https?://[^\s|;\"'`]+)")
_RE_URL_PROXY = re.compile(
    r"(?:socks5h|socks5|socks4a|socks4|https|http)://[^\s|;\"'`]+")
_RE_BARE = re.compile(rf"\b{_HOST_OR_IP}:{_PORT}\b")


def _proxy_from_line_impl(line: str) -> str:
    """Достаёт прокси из строки импорта.

    Порядок строго такой:

      1. ссылка ротации `@http://...` отделяется справа и в прокси не идёт;
      2. схема в начале (`http://`, `https://`, `socks5://`, `socks4://`)
         берётся как есть, иначе подставляется схема пула по умолчанию;
      3. если есть «@» — это `user:pass@host:port`;
         иначе режем по «:»: две части — `host:port`,
         четыре и больше — `host:port:user:pass`, где `pass` склеивается
         из всех остатков, чтобы двоеточия в пароле не ломали разбор.

    Хост — доменное имя, поддомен или IPv4 (niceproxy.io, gate.provider.com).
    """
    raw = (line or "").strip()
    if not raw:
        return ""

    # 1. ссылку ротации вправо и вон — это не прокси
    body = _RE_ROTATE.sub(" ", raw).strip()

    # 2a. явный прокси-URL в одном из полей (login:pass:socks5://...)
    # Перебираем поля, а не первое: в «nasa|pass|socks5://...|2fa» адрес
    # стоит третьим. Каждое поле ограничиваем разделителями, иначе из
    # «acc2|pass|5.6.7.8:8080:u:p|2fa|cookies» в кандидат уезжает весь хвост.
    for field in re.split(r"[|;\"'`]", body):
        field = field.strip()
        if not field:
            continue
        m = _RE_URL_PROXY.search(re.split(r"\s", field, maxsplit=1)[0])
        if m:
            return m.group(0)

    # 2b. схема в НАЧАЛЕ
    scheme = ""
    m = re.match(r"^(socks5h|socks5|socks4a|socks4|https|http)://", body,
                 re.IGNORECASE)
    if m:
        scheme = m.group(1).lower()
        body = body[m.end():]

    # отрезаем хвосты по пробелам/кавычкам, но НЕ по «|»:
    # «|» разделяет поля строки аккаунта, а прокси сидит в одном из них
    body = re.split(r"[\s;\"'`]", body, maxsplit=1)[0].strip().rstrip(",")
    if not body:
        return ""

    # 3. user:pass@host:port
    if "@" in body:
        cred, _, hostport = body.rpartition("@")
        hp = re.fullmatch(rf"({_HOST_OR_IP}):({_PORT})", hostport)
        if hp and cred:
            return (f"{scheme + '://' if scheme else ''}"
                    f"{cred}@{hostport}")

    # host:port[:user:pass] — берём ровно то поле, где стоит адрес
    for field in body.split("|"):
        field = field.strip()
        if not field:
            continue
        parts = field.split(":")
        if len(parts) >= 2 and re.fullmatch(_HOST_OR_IP, parts[0]) \
                and re.fullmatch(_PORT, parts[1] if len(parts) > 1 else ""):
            break
    else:
        parts = body.split(":")
    if len(parts) >= 2:
        host, port = parts[0], parts[1]
        if re.fullmatch(_HOST_OR_IP, host) and re.fullmatch(_PORT, port):
            if len(parts) == 2:
                return f"{scheme}://{host}:{port}" if scheme else f"{host}:{port}"
            user = parts[2]
            pwd = ":".join(parts[3:])
            prefix = scheme + "://" if scheme else ""
            if user:
                # оставляем исходный порядок host:port:user:pass —
                # normalize_dsn сам приведёт к виду user:pass@host:port
                return f"{prefix}{host}:{port}:{user}" + (f":{pwd}" if pwd else "")

    # 4. запасной путь: адрес приклеен к тексту
    m = _RE_BARE.search(body)
    if m:
        return f"{scheme}://{m.group(0)}" if scheme else m.group(0)
    return ""


def _looks_like_proxy(dsn: str) -> bool:
    """Отсечь чужие URL: ссылка на пост Instagram — не прокси."""
    if not dsn:
        return False
    low = dsn.lower()
    if any(x in low for x in ("instagram.com", "facebook.com", "t.me",
                              "google.com", "youtube.com")):
        return False
    return True


def _proxy_from_line(line: str) -> str:
    """Достаёт прокси из строки импорта и отсеивает чужие ссылки.

    Ссылка на пост Instagram или на mail-адрес не должна становиться
    прокси: аккаунт тогда пытается выйти через несуществующий сервер.
    """
    dsn = _proxy_from_line_impl(line)
    return dsn if _looks_like_proxy(dsn) else ""


def _rotate_from_line(line: str) -> str:
    """Достаёт ссылку смены IP: @https://... или отдельное поле."""
    m = _RE_ROTATE.search(line or "")
    return m.group(1) if m else ""


def _save_imported_account(raw_line: str, *, list_id: int, platform: str,
                           engine: str, batch_size: int, note: str,
                           default_proxy_id: int | None = None) -> dict:
    """Единая точка импорта/UPSERT для всех account-import endpoints.

    iOS-сессия считается валидной ровно по `status_for_ios`: KODA может
    держать ds_user_id только во вложенном session/token, поэтому пароль
    и верхнеуровневый sessionid не являются обязательными. Все известные
    блоки дампа (включая нестандартные) сохраняются в account JSON-полях.
    """
    from . import device as devmod
    from . import ios_session as iossess
    from . import parser as accparser

    line = str(raw_line or "").strip()
    if not line:
        return {"ok": False, "error": "пустая строка"}
    parsed = accparser.normalize(line)
    parsed["raw"] = line
    login = str(parsed.get("username") or "").strip().lstrip("@")
    if not login:
        hint = (parsed.get("error") or
                ("похоже на Base64, но внутри нет sessionid"
                 if accparser.looks_like_base64(line) else "не понял логин"))
        return {"ok": False, "error": hint}

    requested_platform = str(platform or "ios").strip().lower()
    if requested_platform not in ("ios", "android"):
        requested_platform = "ios"
    platform = accparser.platform_for(parsed, requested_platform)
    shaped = accparser.split_platform_session(parsed, platform)
    proxy_id = default_proxy_id
    proxy_dsn = _proxy_from_line(line)
    rotate_url = _rotate_from_line(line)
    if proxy_dsn:
        dsn = proxies.normalize_dsn(proxy_dsn)
        if dsn:
            identity = proxies.proxy_identity_key(dsn)
            existing_proxy = next(
                (p for p in store.proxies()
                 if proxies.proxy_identity_key(p.get("dsn") or "") == identity),
                None)
            if existing_proxy:
                proxy_id = int(existing_proxy["id"])
                if rotate_url and not existing_proxy.get("rotate_url"):
                    store.update_proxy(proxy_id, rotate_url=rotate_url)
            else:
                proxy_id = store.add_proxy(
                    f"{login}-proxy", dsn, rotate_url=rotate_url)
    elif rotate_url and proxy_id:
        existing_proxy = next(
            (p for p in store.proxies()
             if int(p.get("id") or 0) == int(proxy_id)), None)
        if existing_proxy and not existing_proxy.get("rotate_url"):
            store.update_proxy(int(proxy_id), rotate_url=rotate_url)

    status = "new"
    status_detail = ""
    session_ok = False
    ios_token = ""
    ios_model = ios_version = ""
    uuids_json = ""
    device_json = ua_json = app_json = meta_json = ""
    ds_user_id = str(parsed.get("ds_user_id") or "")

    if platform == "ios":
        dump = iossess.decode_dump(line)
        ios_token = (str(shaped.get("ios_token") or dump.get("token")
                     or iossess.extract_token(line)).strip())
        session_ok, why = iossess.status_for_ios(line)
        session_ok = bool(session_ok and ios_token)
        status = "new" if session_ok else "login_required"
        status_detail = "" if session_ok else (
            why or "Нужна iOS-сессия (Base64 / Bearer IGT:2)")

        # Сохраняем оригинальные поля каждого стандартного блока и
        # дополняем только отсутствующие канонические значения. Так
        # новые/неизвестные поля KODA не теряются при следующем запуске.
        dev_block = dict(dump.get("device") or {})
        for key, value in (iossess.device_from_dump(dump) or {}).items():
            if value and not dev_block.get(key):
                dev_block[key] = value
        ua_block = dict(dump.get("ua_profile") or {})
        for key, value in (iossess.ua_from_dump(dump) or {}).items():
            # Keep KODA's physical panel pixels in `resolution` and in the
            # native HTTP UA. Logical points are stored separately as
            # w_logical/h_logical viewport fields by the profile normalizer.
            if value and (key in {"resolution", "ua", "user_agent"}
                          or not ua_block.get(key)):
                ua_block[key] = value
        app_block = dict(dump.get("app") or {})
        for key, value in (iossess.app_from_dump(dump) or {}).items():
            if value and not app_block.get(key):
                app_block[key] = value
        session_block = dict(dump.get("session") or {})
        normalized_session = iossess.session_from_dump(dump) or {}
        for key, value in normalized_session.items():
            if value and not session_block.get(key):
                session_block[key] = value
        # Credentials outside the Base64 blob (e.g. username:password:2FA::)
        # are not present in decode_dump. Persist TOTP in the account column
        # and email/2FA metadata in ios_meta_json so re-imports retain them.
        imported_totp = str(parsed.get("totp_secret")
                            or parsed.get("totp_seed")
                            or session_block.get("totp_seed") or "").strip()
        imported_email = str(parsed.get("email")
                             or session_block.get("email") or "").strip()
        if imported_totp:
            session_block["totp_seed"] = imported_totp
        if imported_email:
            session_block["email"] = imported_email
        if ios_token and not session_block.get("authorization"):
            session_block["authorization"] = ios_token
        ds_user_id = str(
            session_block.get("ds_user_id")
            or (iossess.decode_token(ios_token) or {}).get("ds_user_id")
            or ds_user_id)

        # Остальные блоки и корневые/cookie данные также переживают
        # цикл БД → NativeIosClient. dump_from_account распакует их.
        extra_blocks = {
            key: value for key, value in dump.items()
            if key not in {"session", "device", "ua_profile", "app",
                           "token", "cookies", "_root"}
        }
        if extra_blocks:
            session_block["_dump_blocks"] = extra_blocks
        if isinstance(dump.get("_root"), dict) and dump["_root"]:
            session_block["_dump_root"] = dump["_root"]
        if dump.get("cookies"):
            session_block["_dump_cookies"] = dump["cookies"]

        model_data = (iossess.device_from_dump(dump) if dump else {})
        token_device = iossess.device_from_token(ios_token) if ios_token else {}
        ios_model = str(model_data.get("model") or token_device.get("model") or "")
        ios_version = str(model_data.get("ios_version")
                          or token_device.get("ios_version") or "")
        uuids = iossess.uuids_from_token(line) or {}
        for key in iossess.UUID_KEYS:
            value = dev_block.get(key)
            if value and not uuids.get(key):
                uuids[key] = str(value).strip()
        if ds_user_id and not uuids.get("ds_user_id"):
            uuids["ds_user_id"] = ds_user_id
        uuids = iossess.normalize_uuids(uuids)
        if ds_user_id:
            uuids, _ = devmod.ensure_deterministic(devmod.dump(uuids),
                                                   ds_user_id)
        uuids_json = devmod.dump(uuids) if uuids else ""
        device_json = json.dumps(dev_block, ensure_ascii=False)
        ua_json = json.dumps(ua_block, ensure_ascii=False)
        app_json = json.dumps(app_block, ensure_ascii=False)
        meta_json = json.dumps(session_block, ensure_ascii=False)
        fields = dict(
            password="", proxy_id=proxy_id, engine=engine,
            batch_size=batch_size, note=note, platform="ios",
            cookies="", totp_secret=imported_totp, auth_mode="cookies",
            ios_token=ios_token, ios_model=ios_model,
            ios_version=ios_version, status=status,
            status_detail=status_detail, uuids=uuids_json,
            ios_device_json=device_json, ios_ua_json=ua_json,
            ios_app_json=app_json, ios_meta_json=meta_json,
            _session_ok=session_ok,
        )
    else:
        password = str(parsed.get("password") or "")
        cookies = str(parsed.get("cookies") or "")
        totp_secret = str(parsed.get("totp_secret") or "")
        session_ok = bool(password or accparser.needs_password(parsed)
                          or cookies)
        status = "new" if session_ok else "login_required"
        status_detail = "" if session_ok else "нужен пароль или сессия"
        fields = dict(
            password=password, proxy_id=proxy_id, engine=engine,
            batch_size=batch_size, note=note, platform="android",
            cookies=cookies, totp_secret=totp_secret,
            auth_mode=accparser.auth_mode_for(parsed),
            status=status, status_detail=status_detail,
            _session_ok=session_ok,
        )

    try:
        aid, created = store.upsert_account(
            list_id=int(list_id or 0), username=login,
            name=login, **fields)
    except sqlite3.IntegrityError as exc:
        return {"ok": False, "error": str(exc)[:160], "username": login}

    if ds_user_id:
        store.update_account(aid, ig_user_id=ds_user_id)
    if platform == "ios":
        # Первый импорт может быть без id, поэтому UUID сохраняются
        # сразу; ensure_account_uuids ещё раз проверяет и дополняет старые
        # записи, не перезаписывая найденные значения.
        try:
            saved = store.account(aid) or {}
            iossess.ensure_account_uuids(saved, store)
        except Exception as exc:  # noqa: BLE001
            log.warning("UUID импортированного аккаунта %s не сохранены: %s",
                        login, exc)
    if (not created) or ios_token or fields.get("cookies"):
        # Each row now has an id-scoped directory. Clear only this account's
        # cache; purging by login used to erase a same-name account stored in
        # another list (and could erase a neighboring user's cache).
        try:
            from .session_files import purge_account_sessions
            purge_account_sessions(store.account(aid) or {
                "id": aid, "name": login, "username": login},
                remove_root=True)
        except Exception as exc:  # noqa: BLE001
            log.warning("кэш сессии аккаунта %s не очищен: %s", aid, exc)
    return {"ok": True, "id": aid, "username": login,
            "platform": platform, "created": bool(created),
            "refreshed": not bool(created),
            "ios_session": bool(ios_token and session_ok),
            "ios_model": ios_model, "status": status,
            "status_detail": status_detail,
            "source": parsed.get("source", "login:pass")}


@app.put("/api/accounts/{aid}")
def update_account(aid: int, body: AccountPatch):
    """
    Сохранение из окна «Изменить».

    Правила:
      • не переданное поле не трогаем (в первую очередь list_id —
        иначе аккаунт выпадает из списка и ловит UNIQUE-конфликт);
      • пустой пароль/куки/2FA-секрет означают «оставить как было»;
      • username обновляем только если он реально изменился;
      • конфликт уникальности (тот же логин уже есть в этом списке)
        возвращаем как 400 с понятным текстом, а не 500.
    """
    import sqlite3

    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")

    data = body.model_dump(exclude_unset=True)

    # пустые секреты = «не менять»
    for secret_field in ("password", "cookies", "totp_secret"):
        if secret_field in data and not data[secret_field]:
            data.pop(secret_field, None)

    # list_id: если не пришёл — сохраняем текущий
    if "list_id" in data and data["list_id"] is None:
        data.pop("list_id", None)

    # username: не трогаем, если не изменился (лишний UPDATE = лишний шанс
    # поймать UNIQUE по тому же значению при гонке)
    new_user = (data.get("username") or "").strip()
    if new_user and new_user == (acc.get("username") or "").strip():
        data.pop("username", None)

    # платформа: ios → режим входа один, пароль не сохраняем
    is_ios = (data.get("platform") or acc.get("platform") or "").lower() == "ios"
    if is_ios:
        if "auth_mode" in data:
            data["auth_mode"] = "cookies"
        data.pop("password", None)

    # iOS-аккаунт: строка сессии (Base64 / Bearer IGT:2) — это НЕ веб-куки.
    # Кладём её в ios_token и блоки дампа, иначе нативный iOS-клиент её не
    # увидит и аккаунт останется без сессии.
    if is_ios and data.get("cookies"):
        from . import ios_session as iossess
        if iossess.extract_token(data["cookies"]) or iossess.decode_dump(
                data["cookies"]):
            fields = _ios_session_fields(data["cookies"])
            if fields:
                data.pop("cookies", None)
                data.update(fields)

    try:
        store.update_account(aid, **data)
    except sqlite3.IntegrityError as exc:
        text = str(exc)
        if "idx_acc_list_name" in text or "accounts.list_id" in text \
                or "accounts.username" in text:
            same = store.account(aid) or {}
            list_name = ""
            try:
                lst = store.account_list(int(same.get("list_id") or 0))
                list_name = (lst or {}).get("name") or ""
            except Exception as exc:  # noqa: BLE001
                log.debug("имя списка аккаунта #%s не прочитано: %s", aid, exc)
            where = f" «{list_name}»" if list_name else " в этом списке"
            raise HTTPException(
                400, f"Аккаунт с таким логином уже есть{where}") from exc
        raise HTTPException(400, f"Конфликт данных: {text}") from exc
    # Новая строка сессии (Base64 / Bearer IGT:2 / куки) или смена логина:
    # старый кэш сессии на диске больше не соответствует аккаунту — убираем
    # его, чтобы движок не подхватил прежний session.json.
    if data.get("cookies") or data.get("ios_token") or (
            data.get("username")
            and data["username"] != acc.get("username")):
        try:
            from .session_files import purge_account_sessions
            purge_account_sessions(acc)
            if data.get("username"):
                purge_account_sessions(
                    {"username": data["username"], "name": data["username"]})
        except Exception as exc:  # noqa: BLE001
            log.warning("очистка кэша сессии после правки: %s", exc)
    return {"ok": True}


@app.post("/api/accounts/{aid}/engine")
def set_engine(aid: int, engine: str):
    if engine not in ("api",):
        raise HTTPException(400, "движок только api — браузерный режим убран")
    store.update_account(aid, engine=engine)
    return {"ok": True, "engine": engine}


@app.delete("/api/accounts/{aid}")
def delete_account(aid: int):
    store.delete_account(aid)
    return {"ok": True}


@app.post("/api/accounts/{aid}/enable")
def enable_account(aid: int, enabled: int = 1):
    store.update_account(aid, enabled=enabled)
    if enabled:
        store.update_account(aid, cooldown_until=0, errors_today=0,
                             status="new", status_detail="")
    return {"ok": True}


@app.post("/api/accounts/{aid}/test")
async def test_account(aid: int, engine: str = ""):
    return await asyncio.to_thread(_sync_test_account, aid, engine)


def _sync_test_account(aid: int, engine: str = ""):
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    kind = engine or acc.get("engine") or "api"
    session_failure = _session_fields_check_failure(acc)
    if session_failure:
        return {**session_failure, "engine": kind}
    eng = make_engine(kind, acc, DATA_DIR / "sessions", acc.get("proxy_dsn"),
                      store.settings())
    try:
        eng.login()
        health = eng.health()
        info = None
        try:
            info = eng.account_info()
        except Exception as exc:  # noqa: BLE001
            log.debug("account_info при проверке аккаунта #%s недоступен: %s",
                      aid, exc)
        saved = record_successful_account_check(
            store, acc, detail=f"{kind}: сессия жива",
            extra=({"ig_user_id": info.user_id,
                    "followers": info.followers} if info else {}))
        return {"ok": True, "engine": kind, "message": health.message,
                "followers": info.followers if info else 0,
                "username": info.username if info else acc["username"],
                "readiness": evaluate_account_readiness(saved)}
    except Exception as exc:  # noqa: BLE001
        from .engines import ErrorKind
        from .engines.base import classify_exception
        classified = classify_exception(exc)
        short = classified.short or str(classified).split("\n")[0]
        if classified.kind == ErrorKind.SESSION:
            state, label = "login_required", "Требуется перевход"
        elif classified.kind == ErrorKind.CHALLENGE:
            state, label = "checkpoint", "Чекпоинт"
        elif classified.kind == ErrorKind.BANNED:
            state, label = "banned", "Забанен"
        else:
            state, label = "error", "Ошибка"
        store.set_status(aid, state, f"{kind}: {short}"[:250])
        return {"ok": False, "engine": kind, "error": str(exc)[:600],
                "short": short, "status_label": label,
                "readiness": evaluate_account_readiness(
                    store.account(aid) or acc)}
    finally:
        eng.close()


# ---------------- прокси ----------------

@app.post("/api/proxies")
def add_proxy(body: ProxyIn):
    return {"id": store.add_proxy(body.name, proxies.normalize_dsn(body.dsn),
                                  body.rotate_url, body.country)}


@app.post("/api/proxies/bulk")
def bulk_proxies(body: BulkProxies):
    added = 0
    for i, raw in enumerate(body.text.strip().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            parts = [p.strip() for p in line.split("|")]
            name = parts[0]
            dsn = parts[1] if len(parts) > 1 else ""
            rotate = parts[2] if len(parts) > 2 else ""
        else:
            name, dsn, rotate = f"proxy-{i}", line, ""
        if dsn:
            store.add_proxy(name, proxies.normalize_dsn(dsn), rotate)
            added += 1
    return {"added": added}


@app.put("/api/proxies/{pid}")
def update_proxy(pid: int, body: ProxyIn):
    store.update_proxy(pid, name=body.name,
                       dsn=proxies.normalize_dsn(body.dsn),
                       rotate_url=body.rotate_url, country=body.country)
    return {"ok": True}


@app.delete("/api/proxies/{pid}")
def delete_proxy(pid: int):
    store.delete_proxy(pid)
    return {"ok": True}


@app.post("/api/proxies/{pid}/check")
async def check_proxy(pid: int):
    return await asyncio.to_thread(_sync_check_proxy, pid)


def _sync_check_proxy(pid: int):
    p = store.proxy(pid)
    if not p:
        raise HTTPException(404, "нет прокси")
    res = proxies.check(p["dsn"])
    store.update_proxy(pid, last_ip=res["ip"], last_check=time.time(),
                       status="ok" if res["ok"] else "dead",
                       latency_ms=res["latency_ms"])
    return res


@app.post("/api/proxies/{pid}/rotate")
def rotate_proxy(pid: int):
    p = store.proxy(pid)
    if not p:
        raise HTTPException(404, "нет прокси")
    res = proxies.rotate(p["dsn"], p.get("rotate_url") or "")
    store.update_proxy(pid, last_ip=res["new_ip"], last_check=time.time(),
                       status="ok" if res["ok"] else "dead")
    return res


@app.post("/api/proxies/check-all")
async def check_all_proxies():
    return await asyncio.to_thread(_sync_check_all_proxies)


def _sync_check_all_proxies():
    results = {}
    for p in store.proxies():
        res = proxies.check(p["dsn"], timeout=15)
        store.update_proxy(p["id"], last_ip=res["ip"], last_check=time.time(),
                           status="ok" if res["ok"] else "dead",
                           latency_ms=res["latency_ms"])
        results[p["name"]] = res
    return results


@app.post("/api/proxies/assign")
def assign_proxies(mode: str = "sticky"):
    mapping = proxies.assign(store.accounts(),
                             store.proxies(only_enabled=True), mode)
    for aid, pid in mapping.items():
        if pid:
            store.update_account(aid, proxy_id=pid)
    store.set_setting("proxy_assign_mode", mode)
    return {"assigned": len([v for v in mapping.values() if v])}


# ---------------- креативы ----------------

def _media_registration_log(task_id: int | None, level: str,
                            message: str) -> None:
    """Keep media-registration diagnostics visible in task or global logs."""
    if task_id:
        store.task_log(int(task_id), level, message, is_detail=0)
    else:
        store.log(None, level, message)


def _probe_creative_metadata(path: Path, *, task_id: int | None = None,
                             format_label: str = "media") -> dict:
    """Probe every registered asset and fall back without losing file size."""
    path = Path(path)
    probe_error = None
    try:
        info = media.probe(Path(path))
    except Exception as exc:  # noqa: BLE001 — missing tools vary by platform
        probe_error = exc
        # Missing FFmpeg/ffprobe must not block library registration. Images
        # still get dimensions from Pillow and fallback_probe tries standalone
        # ffprobe for videos before preserving their real filesystem size.
        info = media.fallback_probe(Path(path))

    try:
        stat = path.stat()
        actual_size_mb = stat.st_size / (1024 * 1024)
        have_actual_size = True
        if stat.st_size <= 0:
            raise media.MediaError(f"пустой файл, размер 0 байт: {path}")
    except OSError:
        actual_size_mb = 0.0
        have_actual_size = False
    metadata = {"duration": float(info.duration or 0),
                "width": int(info.width or 0),
                "height": int(info.height or 0),
                "size_mb": float(actual_size_mb if have_actual_size
                                  else info.size_mb or 0)}
    if probe_error is not None:
        _media_registration_log(
            task_id, "warn",
            f"формат {format_label}: метаданные {path} прочитаны не полностью "
            f"({str(probe_error)[:220]}); сохранён доступный fallback "
            f"(размер {metadata['size_mb']:.3f} МБ, "
            f"ширина {metadata['width']}, высота {metadata['height']}, "
            f"длительность {metadata['duration']:.3f} с)")
    return metadata


@app.post("/api/creatives/upload")
async def upload_creatives(files: list[UploadFile] = File(...),
                           caption: str = Form("")):
    added, skipped = [], []
    for f in files:
        if not f.filename:
            continue
        dest = UPLOAD_DIR / f.filename
        with dest.open("wb") as out:
            shutil.copyfileobj(f.file, out)
        try:
            if dest.suffix.lower() not in (VIDEO_EXT | IMAGE_EXT):
                raise ValueError(f"неподдерживаемый формат {dest.suffix or '?'}")
            h = media.file_hash(dest)
            metadata = _probe_creative_metadata(dest, format_label="library")
            cid = store.add_creative(
                f.filename, str(dest), h, caption, **metadata)
            if cid:
                added.append(cid)
            else:
                skipped.append(f.filename)
                dest.unlink(missing_ok=True)
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{f.filename}: {exc}")
            dest.unlink(missing_ok=True)
    return {"added": len(added), "skipped": skipped}


@app.put("/api/creatives/{cid}")
def update_creative(cid: int, caption: str = Form(...)):
    store.update_creative(cid, caption=caption)
    return {"ok": True}


@app.delete("/api/creatives/{cid}")
def delete_creative(cid: int):
    c = store.creative(cid)
    if c:
        Path(c["path"]).unlink(missing_ok=True)
        if c.get("uniq_path"):
            Path(c["uniq_path"]).unlink(missing_ok=True)
    store.delete_creative(cid)
    return {"ok": True}


@app.post("/api/creatives/{cid}/uniquify")
def uniquify_one(cid: int):
    from . import uniqueizer
    c = store.creative(cid)
    if not c:
        raise HTTPException(404, "нет креатива")
    out, status = uniqueizer.process(
        Path(c["path"]), DATA_DIR / "work", enabled=True, mode="command",
        command=store.setting("uniqueizer_cmd", ""),
        timeout=store.sint("uniqueizer_timeout", 900))
    store.update_creative(cid, uniq_path=str(out), uniq_status=status)
    return {"status": status, "path": str(out)}


# ---------------- задания ----------------

@app.post("/api/jobs/schedule")
def schedule():
    return runner.schedule_all()


@app.post("/api/jobs/now")
def run_now(account_id: int, creative_id: int):
    jid = store.add_job(account_id, creative_id, time.time())
    if not jid:
        raise HTTPException(400, "такая пара уже в очереди")
    return {"id": jid}


@app.delete("/api/jobs/{jid}")
def delete_job(jid: int):
    store._exec("DELETE FROM jobs WHERE id = ?", (jid,))
    return {"ok": True}


@app.post("/api/jobs/clear")
def clear_jobs(status: str = "pending", account_id: int | None = None):
    if account_id:
        store._exec("DELETE FROM jobs WHERE status = ? AND account_id = ?",
                    (status, account_id))
    else:
        store._exec("DELETE FROM jobs WHERE status = ?", (status,))
    return {"ok": True}


@app.get("/api/accounts/{aid}/can-post")
def can_post(aid: int):
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    ok, reason = runner.can_post(acc)
    return {"ok": ok, "reason": reason, "engine": runner.pick_engine(acc),
            "limit": runner._daily_limit(acc),
            "done_today": store.published_since(aid, runner._day_start())}


# ---------------- управление ----------------

@app.post("/api/start")
def start():
    runner.start()
    return {"running": True}


@app.post("/api/stop")
def stop():
    runner.stop()
    stopping = 0
    for task in store.tasks(limit=1000, recount=False):
        if str(task.get("status") or "").lower() != "running":
            continue
        tid = int(task.get("id") or 0)
        stop_info = store.request_task_stop(tid)
        if not stop_info.get("requested"):
            continue
        stopping += 1
        store.task_log(tid, "warn", "запрошена остановка фонового воркера")
        if not stop_info.get("running"):
            store.finalize_task(tid, forced_status="stopped")
    return {"running": False, "tasks_stopping": stopping}


@app.post("/api/settings")
def save_settings(body: SettingsIn):
    # сохраняем и честно сообщаем, что не принято: раньше неизвестные
    # ключи молча отбрасывались, а интерфейс получал {"ok": true}
    report = store.update_settings(body.values) or {}
    skipped = report.get("skipped") or []
    # Тумблер «Подробные логи» применяем сразу, не дожидаясь перезапуска:
    # иначе после включения в интерфейсе приходилось бы перезапускать
    # программу, чтобы увидеть первую же строку.
    if "log_http_detail" in (body.values or {}):
        http_log.set_enabled(store.sbool("log_http_detail"))
    if "log_trace" in (body.values or {}):
        http_log.set_trace_enabled(store.sbool("log_trace"))
    global notifier, poller
    if any(k.startswith("telegram") for k in body.values):
        poller.stop()
        notifier = _notifier()
        runner.notifier = notifier
        poller = TelegramPoller(notifier, store, collector, runner)
        if store.sbool("telegram_enabled"):
            poller.start()
    res = {"ok": not skipped, "saved": report.get("saved", [])}
    if skipped:
        res["skipped"] = skipped
        res["warning"] = ("не сохранено (неизвестные ключи): "
                          + ", ".join(skipped[:8]))
    return res


_FFMPEG_CHECK_SENTINEL = "KRAKEN_FFMPEG_CHECK_METADATA_SENTINEL"


def _ffmpeg_self_test(ffmpeg: str, ffprobe: str) -> dict:
    """Encode a 2-second synthetic clip through every built-in filter.

    Input video/audio are generated locally by testsrc2 and sine. The second
    pass also checks that -map_metadata -1 removes a known source tag. Paths
    are temporary and the function reports each capability independently.
    """
    import tempfile

    checks = {"filters": {"status": "skipped",
                           "detail": "FFmpeg-проверка не запускалась"},
              "metadata": {"status": "skipped",
                            "detail": "проверка метаданных не запускалась"}}
    if not ffmpeg:
        checks["filters"] = {"status": "failed",
                             "detail": "бинарник FFmpeg не найден"}
        checks["metadata"] = {"status": "skipped",
                              "detail": "нет входного файла для проверки"}
        return checks

    def run(cmd: list[str], timeout: int = 60):
        return subprocess.run(
            cmd, **no_console_kwargs(capture_output=True, text=True,
                                    timeout=timeout))

    try:
        with tempfile.TemporaryDirectory(prefix="kraken-ffmpeg-check-") as raw:
            root = Path(raw)
            source, rendered = root / "synthetic-input.mp4", root / "filters-output.mp4"
            generated = run([
                ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                "-f", "lavfi", "-i", "testsrc2=s=320x568:r=24:d=2",
                "-f", "lavfi", "-i",
                "sine=frequency=440:sample_rate=48000:duration=2",
                "-map", "0:v:0", "-map", "1:a:0", "-t", "2",
                "-c:v", "libx264", "-preset", "ultrafast",
                "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "96k",
                "-metadata", f"comment={_FFMPEG_CHECK_SENTINEL}",
                str(source)], timeout=45)
            if generated.returncode != 0 or not source.is_file():
                detail = (generated.stderr or "входной ролик не создан")[-700:]
                checks["filters"] = {
                    "status": "failed",
                    "detail": "не удалось создать testsrc2/sine-вход или "
                              f"закодировать libx264: {detail}"}
                checks["metadata"] = {
                    "status": "skipped",
                    "detail": "синтетический вход не создан"}
                return checks

            graph = (
                "[0:v]noise=alls=2:allf=t+u,"
                "eq=brightness=0.01:contrast=1.01,"
                "rotate=0.01:fillcolor=black,"
                "scale=iw*1.04:ih*1.04,crop=320:568,"
                "rgbashift=rh=1:bh=-1,unsharp=5:5:0.25:5:5:0,"
                "scale=288:512:force_original_aspect_ratio=decrease[fg];"
                "[2:v]scale=320:568:force_original_aspect_ratio=increase,"
                "crop=320:568,gblur=sigma=2[bg];"
                "[bg][fg]overlay=(W-w)/2:(H-h)/2[comp];"
                "[1:v]format=rgba,colorchannelmixer=aa=0.25[ovl];"
                "[comp][ovl]overlay=(W-w)/2:(H-h)/2:shortest=1,"
                "format=yuv420p[vout];"
                "[0:a]atempo=1.01[amain];"
                "anoisesrc=c=pink:r=48000:a=0.001:d=2[noise];"
                "[amain][noise]amix=inputs=2:duration=first:"
                "dropout_transition=0:normalize=0,"
                "asetpts=PTS-STARTPTS[aout]"
            )
            encoded = run([
                ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                "-i", str(source), "-f", "lavfi", "-i",
                "color=c=red@0.5:s=80x80:r=24:d=2,format=rgba",
                "-f", "lavfi", "-i", "color=c=blue:s=320x568:r=24:d=2",
                "-filter_complex", graph,
                "-map", "[vout]", "-map", "[aout]", "-t", "2",
                "-c:v", "libx264", "-preset", "ultrafast",
                "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "96k",
                "-map_metadata", "-1", "-map_chapters", "-1",
                "-shortest", str(rendered)], timeout=60)
            if encoded.returncode != 0 or not rendered.is_file() \
                    or rendered.stat().st_size < 2048:
                detail = (encoded.stderr or "выходной файл не создан")[-900:]
                checks["filters"] = {
                    "status": "failed",
                    "detail": "synthetic render не прошёл: " + detail}
                checks["metadata"] = {
                    "status": "skipped",
                    "detail": "рендер не завершился успешно"}
                return checks

            checks["filters"] = {
                "status": "ok",
                "detail": "testsrc2 + sine · 2 с · noise, eq, rotate, scale/crop, "
                          "rgbashift, unsharp, gblur, overlay, atempo, anoisesrc, "
                          "libx264/AAC"}

            if not ffprobe:
                checks["metadata"] = {
                    "status": "skipped",
                    "detail": "ffprobe не найден — очистку нельзя подтвердить"}
                return checks

            try:
                before = media.ffprobe_report(source)
                after = media.ffprobe_report(rendered)
            except Exception as exc:  # noqa: BLE001
                checks["metadata"] = {
                    "status": "failed",
                    "detail": f"ffprobe не смог проверить синтетические файлы: {exc}"}
                return checks
            source_tags = before.get("format_tags") or {}
            output_tags = after.get("format_tags") or {}
            sentinel_present = any(
                str(value) == _FFMPEG_CHECK_SENTINEL
                for value in source_tags.values())
            sentinel_removed = not any(
                str(value) == _FFMPEG_CHECK_SENTINEL
                for value in output_tags.values())
            metadata_ok = sentinel_present and sentinel_removed
            checks["metadata"] = {
                "status": "ok" if metadata_ok else "failed",
                "detail": ("контрольный исходный тег обнаружен ffprobe и "
                           "не попал в выходной файл" if metadata_ok else
                           "не удалось подтвердить удаление контрольного тега "
                           f"(вход есть: {sentinel_present}, удалён: "
                           f"{sentinel_removed})"),
                "source_tags": source_tags,
                "output_tags": output_tags,
            }
    except subprocess.TimeoutExpired as exc:
        checks["filters"] = {
            "status": "failed",
            "detail": f"synthetic test превысил таймаут {exc.timeout} с"}
        if checks["metadata"]["status"] == "skipped":
            checks["metadata"]["detail"] = "проверка прервана таймаутом"
    except Exception as exc:  # noqa: BLE001
        checks["filters"] = {"status": "failed", "detail": str(exc)[:700]}
        if checks["metadata"]["status"] == "skipped":
            checks["metadata"]["detail"] = "проверка не завершилась"
    return checks


@app.get("/api/uniq/check")
def uniq_check():
    """Проверяет оба бинарника, фильтры, libx264 и очистку тегов."""
    ffmpeg = media.ffmpeg_path()
    ffprobe = media._ffprobe_path()

    def inspect_binary(name: str, executable: str) -> dict:
        if not executable:
            return {"status": "failed", "detail": f"{name} не найден"}
        try:
            result = subprocess.run(
                [executable, "-version"],
                **no_console_kwargs(capture_output=True, text=True, timeout=12))
            if result.returncode != 0:
                return {"status": "failed",
                        "detail": (result.stderr or result.stdout or
                                   "ошибка запуска")[-400:]}
            first = (result.stdout or result.stderr or "").splitlines()
            return {"status": "ok",
                    "detail": first[0][:160] if first else f"{name}: доступен"}
        except Exception as exc:  # noqa: BLE001
            return {"status": "failed", "detail": str(exc)[:300]}

    ffmpeg_status = inspect_binary("FFmpeg", ffmpeg)
    ffprobe_status = inspect_binary("FFprobe", ffprobe)
    smoke = _ffmpeg_self_test(
        ffmpeg if ffmpeg_status["status"] == "ok" else "",
        ffprobe if ffprobe_status["status"] == "ok" else "")
    checks = [
        {"id": "ffmpeg", "label": "FFmpeg", **ffmpeg_status},
        {"id": "ffprobe", "label": "FFprobe", **ffprobe_status},
        {"id": "filters", "label": "Фильтры видео/аудио и libx264",
         **smoke["filters"]},
        {"id": "metadata", "label": "Очистка метаданных",
         **smoke["metadata"]},
    ]
    return {
        "ok": all(check["status"] == "ok" for check in checks),
        "checks": checks,
        "ffmpeg_path": ffmpeg or "",
        "ffprobe_path": ffprobe or "",
    }


# ================= ЗАДАНИЯ (ЗАЛИВ ПО КОНФИГУРАЦИИ) =================

class TaskStartIn(BaseModel):
    config_id: int = 0
    schedule_mode: str = "now"      # now | at | daily
    scheduled_at: str = ""          # ISO-строка или "HH:MM" для daily
    # «Запустить сейчас (без ожидания)»: обнуляет отложенный старт,
    # игнорирует рабочее окно для этой задачи и снимает сетевые паузы
    # аккаунтов. Паузы Instagram (throttle/challenge) НЕ снимает.
    force_now: bool = False


def _config_readiness(cfg: dict, *, allow_network_cooldown: bool = False) -> dict:
    """
    Проверяет, готова ли конфигурация к запуску.

    Жёсткие требования: пресет, список аккаунтов с живыми, прокси.
    Запуск без прокси невозможен — это не пожелание, а защита аккаунтов.
    """
    problems = []
    preset_id = int(cfg.get("preset_id") or 0)
    alist_id = int(cfg.get("account_list_id") or 0)
    plist_id = int(cfg.get("proxy_list_id") or 0)
    source = (cfg.get("proxy_source") or "list")

    pr = store.preset(preset_id) if preset_id else None
    if not pr:
        problems.append("не выбран пресет")

    accounts = []
    if alist_id:
        accounts = [a for a in store.accounts()
                    if a.get("list_id") == alist_id]
    # Конкретный выбор аккаунтов внутри списка — не расширяем молча до всего
    # списка, если выбранный набор сейчас пуст или не найден.
    pick = (cfg.get("account_ids") or "").strip()
    if pick:
        wanted = {int(x) for x in pick.split(",") if x.strip().isdigit()}
        accounts = [a for a in accounts if a["id"] in wanted]

    # Таблица, preflight и Runner читают одну офлайн-оценку: статус,
    # полноценность IGT:2, включённость и активную защитную паузу.
    live, blocked = partition_runnable_accounts(
        accounts, allow_network_cooldown=allow_network_cooldown,
        store=store)
    if not alist_id:
        problems.append("не выбран список аккаунтов")
    elif not live:
        message = "в списке нет аккаунтов, готовых к запуску"
        details = [f"{item['username']}: {item['reason']}"
                   for item in blocked[:5] if item.get("reason")]
        if details:
            message += " — " + "; ".join(details)
        problems.append(message)

    proxies_count = 0
    if source == "proxy9":
        if not store.setting("proxy9_key", ""):
            problems.append("автозаказ 9proxy: не задан API-ключ")
        else:
            proxies_count = -1      # закажем в момент запуска
    else:
        if not plist_id:
            problems.append("не выбран список прокси")
        else:
            proxies_count = len([p for p in store.proxies()
                                 if p.get("list_id") == plist_id
                                 and p.get("enabled")])
            if not proxies_count:
                problems.append("в списке прокси нет адресов")

    return {"ok": not problems, "problems": problems,
            "preset": pr.get("name") if pr else "",
            "preset_id": preset_id,
            "accounts_total": len(accounts), "accounts_live": len(live),
            "accounts_blocked": len(blocked),
            "account_issues": blocked[:20],
            "accounts": live,
            "proxies": proxies_count,
            "proxy_source": source,
            "account_list": (store.account_list(alist_id) or {}).get("name", ""),
            "proxy_list": (store.proxy_list(plist_id) or {}).get("name", "")}


@app.get("/api/configs/{cid}/readiness")
def config_readiness(cid: int):
    cfg = store.config(cid)
    if not cfg:
        raise HTTPException(404, "конфигурация не найдена")
    r = _config_readiness(cfg)
    r.pop("accounts", None)      # в ответе — только цифры
    return r


@app.get("/api/tasks")
def tasks_list(limit: int = 40):
    return {"items": store.tasks(limit=limit)}


@app.get("/api/tasks/{tid}")
def task_detail(tid: int):
    t = store.task(tid)
    if not t:
        raise HTTPException(404, "задание не найдено")
    return t


@app.get("/api/tasks/{tid}/logs")
def task_logs(tid: int, after_id: int = 0, limit: int = 2000):
    """
    Логи ТОЛЬКО этого задания. after_id — для живого терминала:
    фронт помнит последний id и забирает только новые строки.
    """
    if not store.task(tid):
        raise HTTPException(404, "задание не найдено")
    rows = store.task_logs(tid, after_id=after_id, limit=limit)
    return {"items": rows, "task": store.task(tid)}


@app.post("/api/tasks/start")
def task_start(body: TaskStartIn):
    """
    Запуск залива строго по конфигурации.

    Порядок: валидация конфигурации → создание задания → постановка
    аккаунтов в очередь → запись в лог задания.
    """
    cfg = store.config(body.config_id)
    if not cfg:
        raise HTTPException(400, "конфигурация не найдена — выбери её из списка")

    mode = body.schedule_mode if body.schedule_mode in (
        "now", "at", "daily") else "now"
    ready = _config_readiness(
        cfg, allow_network_cooldown=bool(body.force_now and mode == "now"))
    if not ready["ok"]:
        raise HTTPException(400, "Конфигурацию нельзя запустить: "
                            + "; ".join(ready["problems"]))

    if mode in ("at", "daily") and not (body.scheduled_at or "").strip():
        raise HTTPException(400, "укажи дату и время запуска")

    if mode != "now":
        # отложенный запуск: создаём задание в статусе ожидания,
        # планировщик поднимет его в нужное время
        tid = store.create_task(
            cfg["id"], cfg.get("name", ""), total=ready["accounts_live"],
            schedule_mode=mode,
            scheduled_at=_parse_schedule(body.scheduled_at, mode))
        store.update_task(tid, status="scheduled")
        store.task_log(tid, "info",
                       f"задание поставлено: {mode} → {body.scheduled_at}",
                       is_detail=0)
        store.log(None, "info", f"задание #{tid} поставлено в расписание "
                                f"({mode})")
        if ready["account_issues"]:
            details = "; ".join(
                f"{item['username']}: {item['reason']}"
                for item in ready["account_issues"][:5])
            store.task_log(
                tid, "warn",
                f"не готовы и пропущены аккаунты ({ready['accounts_blocked']}): "
                f"{details}", is_detail=0)
        return {"ok": True, "task_id": tid, "scheduled": True,
                "mode": mode, "at": body.scheduled_at,
                "accounts": ready["accounts_live"],
                "accounts_blocked": ready["accounts_blocked"],
                "account_issues": ready["account_issues"]}

    # --- запуск сейчас ---
    tid = _launch_config(cfg, ready, mode="now", force_now=body.force_now)
    return {"ok": True, "task_id": tid, "scheduled": False,
            "accounts": ready["accounts_live"],
            "accounts_blocked": ready["accounts_blocked"],
            "account_issues": ready["account_issues"],
            "force_now": bool(body.force_now)}


def _launch_config(cfg: dict, ready: dict | None = None,
                   mode: str = "now", force_now: bool = False) -> int:
    """
    Создаёт задание и запускает залив по конфигурации. Возвращает id задания.

    Одна точка входа для «Запустить сейчас» и для планировщика: иначе
    отложенные задания создавались бы, но никогда не стартовали.
    """
    if ready is None:
        ready = _config_readiness(cfg)

    # Гарантированный запуск фонового потока.
    # Раньше здесь только писалось running=1 в базу. Если воркер был
    # остановлен кнопкой «Стоп», поток _loop уже завершился, и задания
    # никто не забирал: в логе «задание #N запущено», а в jobs тишина.
    runner.start()
    if not runner.is_running():
        raise HTTPException(
            500, "фоновый воркер не запустился — перезапусти программу "
                 "и проверь logs\\startup-error.txt")

    tid = store.create_task(cfg["id"], cfg.get("name", ""),
                            total=ready["accounts_live"],
                            schedule_mode=mode)
    store.task_log(tid, "info",
                   f"старт конфигурации «{cfg.get('name')}»: "
                   f"пресет «{ready['preset']}», аккаунтов {ready['accounts_live']}, "
                   f"прокси: {ready['proxy_list'] or '9proxy'}")
    store.task_log(tid, "info",
                   "1 задание на 1 аккаунт (прогрев + профиль + N публикаций)")
    if ready.get("account_issues"):
        details = "; ".join(
            f"{item['username']}: {item['reason']}"
            for item in ready["account_issues"][:5])
        store.task_log(
            tid, "warn",
            f"не готовы и пропущены аккаунты ({ready.get('accounts_blocked', 0)}): "
            f"{details}", is_detail=0)
    store.log(None, "info", f"задание #{tid} запущено")

    # ставим в очередь аккаунты из списка конфигурации
    ids = [a["id"] for a in ready["accounts"]]
    preset_id = int(cfg.get("preset_id") or 0) or None
    pr = store.preset(preset_id) if preset_id else {}
    if force_now:
        store.task_log(tid, "info",
                       "режим «запустить сейчас»: отложенный старт "
                       "обнулён, рабочее окно игнорируется, "
                       "сетевые паузы снимаются")
    try:
        threading.Thread(
            target=_task_runner,
            args=(tid, cfg, ids, preset_id, pr, force_now),
            daemon=True, name=f"task-{tid}").start()
    except Exception as exc:  # noqa: BLE001
        store.record_task_outcome(
            tid, None, failed_step="task_runner",
            error_code="task_setup_failed", skipped_steps=("queue",))
        store.finalize_task(
            tid, forced_status="failed", failed_step="task_runner",
            error_code="task_setup_failed", skipped_steps=("queue",))
        log.error("поток задания #%s не создан (%s)", tid, type(exc).__name__)
        raise HTTPException(500, "фоновое задание не удалось запустить")
    return tid


def _parse_schedule(value: str, mode: str) -> float:
    """Разбирает «2026-11-05 14:30» или «14:30» (для daily)."""
    import datetime as _dt
    v = (value or "").strip()
    if not v:
        return 0.0
    try:
        if mode == "daily" and len(v) <= 5 and ":" in v:
            hh, mm = v.split(":")
            now = _dt.datetime.now()
            at = now.replace(hour=int(hh), minute=int(mm), second=0,
                             microsecond=0)
            if at <= now:
                at += _dt.timedelta(days=1)
            return at.timestamp()
        for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M:%S",
                    "%d.%m.%Y %H:%M"):
            try:
                return _dt.datetime.strptime(v, fmt).timestamp()
            except ValueError:
                continue
    except Exception as exc:  # noqa: BLE001
        log.debug("время запуска %r не разобрано: %s", value, exc)
        return 0.0
    return 0.0


def _wait_for_task_jobs(tid: int, max_wait: int = 60 * 60 * 6,
                        poll_interval: float = 2.0) -> str:
    """Wait for jobs to close before deriving a terminal task result.

    Once the queue budget expires, request a cooperative stop and keep
    monitoring the running rows. A timeout is an outcome, not permission to
    mark a task terminal while a worker can still publish or record metadata.
    """
    tid = int(tid)
    deadline = time.monotonic() + max(0.0, float(max_wait))
    poll_interval = max(0.01, float(poll_interval))
    timeout_requested = False
    while True:
        row = store._one(
            "SELECT COUNT(*) AS n FROM jobs WHERE task_id=?"
            " AND status IN ('pending','queued','running')", (tid,))
        active_jobs = int((row or {}).get("n") or 0)
        if not active_jobs:
            break

        current = store.task(tid) or {}
        current_status = str(current.get("status") or "").lower()
        if (not timeout_requested and current_status == "running"
                and time.monotonic() >= deadline):
            stop_info = store.request_task_stop(
                tid, failed_step="task_runner", error_code="task_timeout",
                skipped_steps=("remaining_steps",))
            timeout_requested = bool(stop_info.get("failure_recorded"))
        elif current_status not in {"running", "stopping", "scheduled"}:
            # A terminal task should have no active rows. If legacy or external
            # code left one behind, don't race it with another finalization.
            log.warning("задача #%s имеет активные jobs при статусе %s",
                        tid, current_status or "unknown")

        time.sleep(poll_interval)

    result = store.finalize_task(tid)
    return str((result or {}).get("final_task_status") or "failed")


def _monitor_task_jobs(tid: int) -> None:
    """Background monitor for config-backed /api/batch/run tasks."""
    try:
        _wait_for_task_jobs(tid)
    except Exception as exc:  # noqa: BLE001
        log.error("монитор задания #%s завершился ошибкой (%s)",
                  tid, type(exc).__name__)
        store.request_task_stop(
            int(tid), failed_step="task_runner", error_code="task_error",
            skipped_steps=("remaining_steps",))
        _wait_for_task_jobs(int(tid), max_wait=0)


def _task_runner(tid: int, cfg: dict, account_ids: list[int],
                 preset_id: int | None, preset: dict,
                 force_now: bool = False) -> None:
    """Фоновый запуск задания: залив + закрытие задания в конце."""
    try:
        initial = store.task(int(tid)) or {}
        if str(initial.get("status") or "").lower() in {"stopping", "stopped"}:
            _wait_for_task_jobs(int(tid), max_wait=0)
            return
        if str(initial.get("status") or "").lower() != "running":
            return
        creative_ids = None
        intro_creative_ids: list[int] = []
        intro_key = ""
        if preset_id:
            creative_ids = _register_preset_creatives(preset_id, task_id=tid)
            if not creative_ids:
                store.record_task_outcome(
                    tid, None, failed_step="queue", error_code="no_work",
                    skipped_steps=("publish",))
                store.finalize_task(
                    tid, forced_status="failed", failed_step="queue",
                    error_code="no_work", skipped_steps=("publish",))
                return
            try:
                intro_creative_ids, intro_key = _register_preset_intro(
                    preset_id, task_id=tid)
            except Exception as exc:  # noqa: BLE001
                # Intro is optional; leave the regular media queue intact.
                store.task_log(
                    tid, "warn",
                    f"интро пропущено, основная очередь продолжится: {str(exc)[:180]}")
        size = int(preset.get("posts_per_acc") or 0) or None
        res = runner.schedule_batch(
            size=size, account_ids=account_ids or None,
            creative_ids=creative_ids, task_id=tid,
            config_id=int(cfg["id"]), preset_id=preset_id,
            intro_creative_ids=intro_creative_ids, intro_key=intro_key,
            force_now=force_now)
        current = store.task(int(tid)) or {}
        if str(current.get("status") or "").lower() in {"stopping", "stopped"}:
            _wait_for_task_jobs(int(tid), max_wait=0)
            return
        created = int(res.get("created") or 0)
        store.update_task(tid, total_count=created or len(account_ids))
        if not created:
            reason = res.get("reason") or "ни одного задания не создано"
            code = "task_setup_failed" if res.get("proxy_error") else "no_work"
            store.task_log(tid, "error" if res.get("proxy_error") else "warn",
                           reason)
            store.record_task_outcome(
                tid, None, failed_step="queue", error_code=code,
                skipped_steps=("publish",))
            store.finalize_task(
                tid, forced_status="failed", failed_step="queue",
                error_code=code, skipped_steps=("publish",))
            if res.get("proxy_error"):
                store.log(None, "error", reason)
            return
        _wait_for_task_jobs(tid)
    except Exception as exc:  # noqa: BLE001
        current = store.task(int(tid)) or {}
        current_status = str(current.get("status") or "").lower()
        if current_status in {"stopping", "stopped"}:
            _wait_for_task_jobs(int(tid), max_wait=0)
            return
        if current_status in {"done", "failed", "partial_failed", "session_expired"}:
            return
        store.task_log(tid, "error",
                       f"задание упало ({type(exc).__name__})")
        stop_info = store.request_task_stop(
            int(tid), failed_step="task_runner",
            error_code="task_setup_failed", skipped_steps=("queue",))
        if (stop_info.get("failure_recorded")
                or stop_info.get("status") in {"stopping", "stopped"}):
            _wait_for_task_jobs(int(tid), max_wait=0)
        else:
            store.record_task_outcome(
                tid, None, failed_step="task_runner",
                error_code="task_setup_failed", skipped_steps=("queue",))
            store.finalize_task(
                tid, forced_status="failed", failed_step="task_runner",
                error_code="task_setup_failed", skipped_steps=("queue",))


def _task_scheduler() -> None:
    """
    Планировщик отложенных заданий.

    Раз в 15 секунд смотрит на задания в статусе scheduled и запускает те,
    чьё время пришло. Для «ежедневно» после запуска ставит следующий
    экземпляр на завтра — иначе расписание сработало бы один раз.

    Без этого потока «В заданное время» и «По расписанию» создавали бы
    задание, которое висело бы вечно — то есть были бы заглушкой.
    """
    import datetime as _dt
    log.info("планировщик заданий запущен")
    while True:
        try:
            time.sleep(15)
            now = time.time()
            for t in store.tasks(limit=200):
                if t.get("status") != "scheduled":
                    continue
                at = float(t.get("scheduled_at") or 0)
                if not at or at > now:
                    continue
                # Claim before doing readiness work so cancellation and
                # force-resume cannot race a stale scheduled-row snapshot.
                if not store.claim_scheduled_task(int(t["id"])):
                    continue
                cfg = store.config(t.get("config_id") or 0)
                if not cfg:
                    if str((store.task(int(t["id"])) or {}).get("status")
                           or "").lower() != "running":
                        continue
                    store.task_log(t["id"], "error",
                                   "конфигурация удалена — запускать нечего")
                    store.record_task_outcome(
                        t["id"], None, failed_step="schedule",
                        error_code="task_setup_failed", skipped_steps=("queue",))
                    store.finalize_task(
                        t["id"], forced_status="failed", failed_step="schedule",
                        error_code="task_setup_failed", skipped_steps=("queue",))
                    continue
                ready = _config_readiness(cfg)
                if not ready["ok"]:
                    if str((store.task(int(t["id"])) or {}).get("status")
                           or "").lower() != "running":
                        continue
                    store.task_log(
                        t["id"], "error",
                        "не готово к запуску: " + "; ".join(ready["problems"]))
                    store.record_task_outcome(
                        t["id"], None, failed_step="schedule",
                        error_code="task_setup_failed", skipped_steps=("queue",))
                    store.finalize_task(
                        t["id"], forced_status="failed", failed_step="schedule",
                        error_code="task_setup_failed", skipped_steps=("queue",))
                    continue

                if str((store.task(int(t["id"])) or {}).get("status")
                       or "").lower() != "running":
                    continue
                store.task_log(t["id"], "info", "время пришло — стартую")
                try:
                    if not store.sbool("running"):
                        store.set_setting("running", "1")
                    ids = [a["id"] for a in ready["accounts"]]
                    preset_id = int(cfg.get("preset_id") or 0) or None
                    pr = store.preset(preset_id) if preset_id else {}
                    threading.Thread(
                        target=_task_runner,
                        args=(t["id"], cfg, ids, preset_id, pr),
                        daemon=True, name=f"task-{t['id']}").start()
                    log.info("планировщик: задание #%s запущено", t["id"])
                except Exception as exc:  # noqa: BLE001
                    current = store.task(int(t["id"])) or {}
                    if str(current.get("status") or "").lower() == "running":
                        store.task_log(t["id"], "error",
                                       f"не запустилось ({type(exc).__name__})")
                        store.record_task_outcome(
                            t["id"], None, failed_step="schedule",
                            error_code="task_setup_failed",
                            skipped_steps=("queue",))
                        store.finalize_task(
                            t["id"], forced_status="failed",
                            failed_step="schedule",
                            error_code="task_setup_failed",
                            skipped_steps=("queue",))
                    continue

                # для ежедневного — поставить следующий на завтра
                if t.get("schedule_mode") == "daily":
                    nxt = _dt.datetime.fromtimestamp(at) + _dt.timedelta(days=1)
                    # если машина простояла несколько дней — не копим долг
                    while nxt.timestamp() < time.time():
                        nxt += _dt.timedelta(days=1)
                    nid = store.create_task(
                        cfg["id"], cfg.get("name", ""),
                        total=ready["accounts_live"],
                        schedule_mode="daily", scheduled_at=nxt.timestamp())
                    store.update_task(nid, status="scheduled")
                    store.task_log(
                        nid, "info",
                        "следующий запуск: "
                        + nxt.strftime("%d.%m.%Y %H:%M"))
        except Exception as exc:  # noqa: BLE001
            log.warning("планировщик: %s", exc)


@app.on_event("startup")
def _start_scheduler():
    # Задания, которые в момент прошлого запуска были в работе, после
    # перезапуска уже никто не ведёт: потоки умерли вместе с процессом.
    # Иначе они навсегда висели бы в «Выполняется»/«Останавливается».
    try:
        for t in store.tasks(limit=500):
            if t.get("status") not in ("running", "stopping"):
                continue
            tid = int(t["id"])
            active = store._one(
                "SELECT COUNT(*) AS n FROM jobs WHERE task_id=?"
                " AND status IN ('pending','queued','running')", (tid,))
            active_count = int((active or {}).get("n") or 0)
            if active_count:
                store._exec(
                    "UPDATE jobs SET status='failed', error=? WHERE task_id=?"
                    " AND status IN ('pending','queued','running')",
                    ("interrupted by application restart", tid))
                store.task_log(
                    tid, "warn",
                    "программа была перезапущена — незавершённые jobs прерваны")
                store.record_task_outcome(
                    tid, None, failed_step="task_runner",
                    error_code="task_interrupted",
                    skipped_steps=("remaining_steps",))
                store.finalize_task(
                    tid, forced_status="failed", failed_step="task_runner",
                    error_code="task_interrupted",
                    skipped_steps=("remaining_steps",))
            else:
                store.finalize_task(
                    tid, forced_status=("stopped" if t.get("status") == "stopping"
                                        else ""))
    except Exception as exc:  # noqa: BLE001
        log.warning("прибирание заданий завершилось ошибкой (%s)",
                    type(exc).__name__)
    threading.Thread(target=_task_scheduler, daemon=True,
                     name="task-scheduler").start()


@app.post("/api/tasks/{tid}/stop")
def task_stop(tid: int):
    """Atomically request a cooperative stop for one task."""
    stop_info = store.request_task_stop(int(tid))
    if not stop_info.get("exists"):
        raise HTTPException(404, "задание не найдено")
    if not stop_info.get("requested"):
        return {"ok": True, "status": stop_info.get("status"),
                "message": "задание уже не идёт"}

    prior_status = str(stop_info.get("prior_status") or "").lower()
    if not stop_info.get("running"):
        message = ("запланированное задание отменено"
                   if prior_status == "scheduled" else
                   "задание остановлено: активных потоков не было")
        store.task_log(int(tid), "warn", message)
        result = store.finalize_task(int(tid), forced_status="stopped")
        return {"ok": True,
                "status": (result or {}).get("final_task_status", "stopped"),
                "message": ("задание отменено" if prior_status == "scheduled"
                            else "задание остановлено")}

    store.task_log(int(tid), "warn", "запрошена плавная остановка")
    runner._explain_at = 0.0
    return {"ok": True, "status": "stopping"}


@app.delete("/api/tasks/{tid}")
def task_delete(tid: int):
    if not store.task(tid):
        raise HTTPException(404, "задание не найдено")
    store.delete_task(tid)
    try:
        runner.queue_status = {}
        runner._explain_at = 0.0
    except Exception as exc:  # noqa: BLE001
        log.debug("статус очереди после удаления задачи #%s не сброшен: %s",
                  tid, exc)
    return {"ok": True}


class ForceResumeIn(BaseModel):
    # False (по умолчанию) — снимаем только сетевые паузы.
    # True — «снять всё», включая паузы после throttle/challenge.
    # Оставлено явным флагом, чтобы случайным нажатием нельзя было
    # обойти ограничение Instagram: обход = бан.
    clear_all_cooldowns: bool = False


@app.post("/api/jobs/{job_id}/force_resume")
def job_force_resume(job_id: int, body: ForceResumeIn | None = None):
    """
    «Запустить сейчас» для ОДНОГО задания.

    Снимает отложенный старт, ставит force_now=1 (игнор рабочего окна)
    и убирает сетевые паузы аккаунта. Паузы Instagram остаются.
    """
    job = store.job(job_id)
    if not job:
        raise HTTPException(404, "задание не найдено")
    clear_all = bool(getattr(body, "clear_all_cooldowns", False))
    now = time.time()
    if job.get("status") != "pending":
        # running/published/failed двигать нечего — отвечаем честно,
        # а не «ок», иначе кнопка врёт
        return {"ok": False, "reason":
                f"задание в статусе «{job.get('status')}» — ускорить нечего",
                "cleared": [], "kept": [], "jobs": 0}
    store._exec(
        "UPDATE jobs SET scheduled_at = ?, force_now = 1"
        " WHERE id = ? AND status = 'pending'", (now, job_id))
    res = store.reset_cooldowns(
        [int(job["account_id"])], only_network=not clear_all,
        reason=f"кнопка «запустить сейчас» (задание #{job_id})")
    reset_errors = store.reset_error_limit([int(job["account_id"])])
    store.log(job["account_id"], "info",
              f"задание #{job_id}: отложенный старт снят, "
              f"рабочее окно игнорируется")
    if reset_errors:
        store.log(job["account_id"], "info",
                  "сброшена блокировка по лимиту ошибок")
    return {"ok": True, "reason": "", "job_id": job_id,
            "cleared": res["cleared"], "kept": res["kept"], "jobs": 1}


@app.post("/api/tasks/{tid}/force_resume")
def task_force_resume(tid: int, body: ForceResumeIn | None = None):
    """
    Кнопка «Запустить сейчас (сбросить паузы)» на карточке задачи.

    Именно её вызывает жёлтая плашка ожидания: не нужно останавливать и
    пересоздавать задачу — она снимает отложенный старт, разрешает
    игнорировать рабочее окно и убирает сетевые паузы аккаунтов.
    """
    existing_task = store.task(tid)
    if not existing_task:
        raise HTTPException(404, "задача не найдена")
    if str(existing_task.get("status") or "").lower() not in {"scheduled", "running"}:
        raise HTTPException(409, "ускорить можно только ожидающее или выполняющееся задание")
    clear_all = bool(getattr(body, "clear_all_cooldowns", False))
    res = runner.force_resume_task(tid, clear_all_cooldowns=clear_all)

    # Задача ещё не стояла в очереди (статус scheduled) — кнопка должна
    # её ЗАПУСТИТЬ, а не ответить «нечего ускорять». Иначе отложенный
    # запуск нельзя было ускорить вообще: пользователь видел кнопку в
    # плашке и получал 409.
    if res.get("not_started"):
        task = store.task(tid) or {}
        cfg = store.config(task.get("config_id") or 0)
        if not cfg:
            raise HTTPException(409, "конфигурация задачи удалена")
        ready = _config_readiness(cfg, allow_network_cooldown=True)
        if not ready["ok"]:
            raise HTTPException(409, "не готово к запуску: "
                                + "; ".join(ready["problems"]))
        ids = [a["id"] for a in ready["accounts"]]
        preset_id = int(cfg.get("preset_id") or 0) or None
        pr = store.preset(preset_id) if preset_id else {}
        if not store.claim_scheduled_task(int(tid)):
            latest = store.task(int(tid)) or {}
            raise HTTPException(
                409, f"задача уже не ожидает запуска (статус: "
                     f"{latest.get('status') or 'unknown'})")
        try:
            runner.start()
            if not runner.is_running():
                raise RuntimeError("background worker did not start")
        except Exception as exc:  # noqa: BLE001
            current = store.task(int(tid)) or {}
            if str(current.get("status") or "").lower() == "running":
                store.record_task_outcome(
                    int(tid), None, failed_step="task_runner",
                    error_code="task_setup_failed", skipped_steps=("queue",))
                store.finalize_task(
                    int(tid), forced_status="failed", failed_step="task_runner",
                    error_code="task_setup_failed", skipped_steps=("queue",))
            raise HTTPException(500, "фоновый воркер не запустился") from exc
        reset_errors = store.reset_error_limit(ids)
        store.task_log(tid, "info",
                       "принудительный запуск: стартую сейчас, "
                       "не дожидаясь назначенного времени", is_detail=0)
        if reset_errors:
            store.task_log(
                tid, "info", "сброшена блокировка по лимиту ошибок: "
                + ", ".join(reset_errors[:8]), is_detail=0)
        try:
            threading.Thread(
                target=_task_runner,
                args=(tid, cfg, ids, preset_id, pr, True),
                daemon=True, name=f"task-{tid}").start()
        except Exception as exc:  # noqa: BLE001
            current = store.task(int(tid)) or {}
            if current.get("status") == "running":
                store.record_task_outcome(
                    int(tid), None, failed_step="task_runner",
                    error_code="task_setup_failed", skipped_steps=("queue",))
                store.finalize_task(
                    int(tid), forced_status="failed", failed_step="task_runner",
                    error_code="task_setup_failed", skipped_steps=("queue",))
            raise HTTPException(500, "фоновое задание не удалось запустить") from exc
        return {"ok": True, "reason": "запущено сейчас", "started_now": True,
                "cleared": res.get("cleared") or [],
                "kept": res.get("kept") or [], "jobs": 0}

    if not res.get("ok") and not res.get("jobs"):
        raise HTTPException(409, res.get("reason") or "ускорять нечего")
    store.log(None, "info",
              f"задача #{tid}: принудительный запуск — снято пауз "
              f"{len(res.get('cleared') or [])}, "
              f"оставлено {len(res.get('kept') or [])}")
    return res


class ResetCooldownsIn(BaseModel):
    # Пусто — все аккаунты. Или конкретные id.
    account_ids: list[int] | None = None
    clear_all_cooldowns: bool = False


@app.post("/api/accounts/reset_cooldowns")
def accounts_reset_cooldowns(body: ResetCooldownsIn | None = None):
    """
    Сброс пауз у аккаунтов БЕЗ привязки к задаче.

    Нужен, когда прокси починили, а задачи уже нет: иначе аккаунты
    продолжают сидеть в паузе до 180 минут, и новый запуск стоит.
    По умолчанию снимаются только сетевые паузы.
    """
    ids = getattr(body, "account_ids", None)
    clear_all = bool(getattr(body, "clear_all_cooldowns", False))
    res = store.reset_cooldowns(ids, only_network=not clear_all,
                                reason="сброс пауз из интерфейса")
    if res["cleared"]:
        store.log(None, "info",
                  f"сняты паузы у {len(res['cleared'])} аккаунт(ов): "
                  + ", ".join(res["cleared"][:10]))
    if res["kept"]:
        store.log(None, "warn",
                  "паузы Instagram не тронуты (обход = бан): "
                  + ", ".join(res["kept"][:10]))
    return {"ok": True, **res}


class TaskLogIn(BaseModel):
    level: str = "info"
    message: str = ""
    account_login: str = ""
    is_detail: int = 0


@app.post("/api/tasks/{tid}/log")
def task_log_add(tid: int, body: TaskLogIn):
    """Ручная запись в лог задания (используется воркером)."""
    if not store.task(tid):
        raise HTTPException(404, "задание не найдено")
    store.task_log(tid, body.level, body.message, body.account_login,
                   body.is_detail)
    return {"ok": True}


# ================= СПИСКИ АККАУНТОВ =================

class ListIn(BaseModel):
    name: str = ""
    note: str = ""
    default_scheme: str = "http"


@app.get("/api/account-lists")
def account_lists():
    return {"items": store.account_lists()}


@app.post("/api/account-lists")
def account_list_create(body: ListIn):
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "название списка не может быть пустым")
    lid = store.add_account_list(name, body.note)
    return {"ok": True, "id": lid, "list": store.account_list(lid)}


@app.put("/api/account-lists/{lid}")
def account_list_rename(lid: int, body: ListIn):
    if not store.account_list(lid):
        raise HTTPException(404, "список не найден")
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "название не может быть пустым")
    store.rename_account_list(lid, name)
    return {"ok": True, "list": store.account_list(lid)}


@app.delete("/api/account-lists/{lid}")
def account_list_delete(lid: int):
    lst = store.account_list(lid)
    if not lst:
        raise HTTPException(404, "список не найден")
    n = len([a for a in store.accounts() if a.get("list_id") == lid])
    store.delete_account_list(lid)
    store.log(None, "warn", f"список «{lst['name']}» удалён вместе с {n} "
                            f"аккаунтами")
    return {"ok": True, "deleted_accounts": n}


@app.get("/api/account-lists/{lid}/accounts")
def account_list_accounts(lid: int, status: str = ""):
    """Аккаунты конкретного списка + фильтр по статусу."""
    rows = [a for a in store.accounts() if a.get("list_id") == lid]
    if status == "live":
        rows = [a for a in rows
                if (ready := evaluate_account_readiness(a))["ok"]
                and ready["status"] == "ok"]
    elif status == "errors":
        rows = [a for a in rows
                if not evaluate_account_readiness(a)["ok"]]
    elif status == "new":
        rows = [a for a in rows
                if evaluate_account_readiness(a)["status"]
                in ("new", "unchecked", "")]
    out = []
    for a in rows:
        pub = _public_account(a)
        pub["posted"] = store.published_for(a.get("username") or a["name"])
        pub["list_id"] = a.get("list_id") or 0
        out.append(pub)
    return {"items": out, "list": store.account_list(lid)}


@app.post("/api/account-lists/{lid}/dupes")
def account_list_dupes(lid: int):
    """
    Проверка списка на дубли и уже залитые.

    Три независимые проверки:
      1) дубли внутри этого списка (по login и по ds_user_id);
      2) аккаунты, которые уже есть в ДРУГИХ списках базы;
      3) аккаунты из published_history (уже заливались).

    Возвращает строки с причинами — фронт подсвечивает их бейджами.
    """
    from . import parser as accparser

    lst = store.account_list(lid)
    if not lst:
        raise HTTPException(404, "список не найден")

    mine = [a for a in store.accounts() if a.get("list_id") == lid]
    others = [a for a in store.accounts() if a.get("list_id") != lid]
    other_by_login: dict[str, str] = {}
    other_by_dsid: dict[str, str] = {}
    for a in others:
        lname = (a.get("username") or a.get("name") or "").lower()
        if lname:
            other_by_login[lname] = a.get("list_name") or f"список {a.get('list_id')}"
        sid = (a.get("ig_user_id") or "").strip()
        if sid:
            other_by_dsid[sid] = a.get("list_name") or f"список {a.get('list_id')}"

    # названия списков — чтобы в бейдже было «Есть в списке "X"»
    list_names = {l["id"]: l["name"] for l in store.account_lists()}
    for a in others:
        lname = (a.get("username") or a.get("name") or "").lower()
        if lname:
            other_by_login[lname] = list_names.get(a.get("list_id"), "другой список")

    published_logins = {x.lower() for x in store.published_logins()}
    published_dsids = store.published_dsids()

    seen_login: dict[str, int] = {}
    seen_dsid: dict[str, int] = {}
    rows = []
    for a in mine:
        login = (a.get("username") or a.get("name") or "")
        low = login.lower()
        reasons = []

        # ds_user_id из кук (если сохранены)
        dsid = (a.get("ig_user_id") or "").strip()
        if not dsid and a.get("cookies"):
            try:
                jar = accparser._cookie_part_to_dict(a["cookies"])
                dsid = (jar.get("ds_user_id") or "").strip()
            except Exception as exc:  # noqa: BLE001
                log.debug("куки аккаунта #%s не прочитаны для поиска дублей: %s",
                          a.get("id"), exc)
                dsid = ""

        # 1) дубли внутри списка
        if low and low in seen_login:
            reasons.append({"kind": "dup", "label": "Дубль в списке"})
        elif dsid and dsid in seen_dsid:
            reasons.append({"kind": "dup", "label": "Дубль в списке"})
        if low:
            seen_login.setdefault(low, a["id"])
        if dsid:
            seen_dsid.setdefault(dsid, a["id"])

        # 2) есть в другом списке
        if low and low in other_by_login:
            reasons.append({"kind": "other",
                            "label": f'Есть в списке «{other_by_login[low]}»'})
        elif dsid and dsid in other_by_dsid:
            reasons.append({"kind": "other",
                            "label": f'Есть в списке «{other_by_dsid[dsid]}»'})

        # 3) уже заливался
        if low in published_logins or (dsid and dsid in published_dsids):
            n = store.published_for(login)
            reasons.append({"kind": "published",
                            "label": f"Уже заливался ({n} постов)"})

        if reasons:
            rows.append({
                "id": a["id"], "login": login, "ds_user_id": dsid,
                "status": a.get("status"), "reasons": reasons,
                "most_severe": reasons[0]["kind"],
            })

    return {"list": lst, "found": len(rows), "total": len(mine),
            "rows": rows,
            "counts": {
                "dup": sum(1 for r in rows
                           if any(x["kind"] == "dup" for x in r["reasons"])),
                "other": sum(1 for r in rows
                             if any(x["kind"] == "other" for x in r["reasons"])),
                "published": sum(1 for r in rows
                                 if any(x["kind"] == "published"
                                        for x in r["reasons"])),
            }}


@app.post("/api/account-lists/{lid}/dupes/delete")
def account_list_dupes_delete(lid: int, body: dict | None = None):
    """
    Удаляет одной кнопкой всех найденных: дубли, чужие и уже заливавшихся.

    Дубли внутри списка оставляем ПО ОДНОМУ (первый по id), удаляем лишние.
    """
    data = body or {}
    kinds = set(data.get("kinds") or ["dup", "other", "published"])
    res = account_list_dupes(lid)
    to_delete: list[int] = []
    seen: set[str] = set()
    for r in res["rows"]:
        kinds_here = {x["kind"] for x in r["reasons"]}
        if not (kinds_here & kinds):
            continue
        key = (r["ds_user_id"] or r["login"] or "").lower()
        # дубль, который уже видели, — удаляем; первый оставляем
        if "dup" in kinds_here and key and key in seen:
            to_delete.append(r["id"])
            continue
        if key:
            seen.add(key)
        # «чужой» и «заливался» — удаляем всегда, это не наш список
        if kinds_here & ({"other", "published"} & kinds):
            to_delete.append(r["id"])
    for aid in set(to_delete):
        store.delete_account(aid)
    store.log(None, "info", f"список «{res['list']['name']}»: удалено "
                            f"{len(set(to_delete))} дублей/залитых")
    return {"ok": True, "deleted": len(set(to_delete))}


@app.post("/api/account-lists/{lid}/bulk")
def account_list_bulk(lid: int, body: dict | None = None):
    """Массовое добавление в список через общий импортёр/UPSERT."""
    data = body or {}
    text = str(data.get("text") or "").strip()
    if not store.account_list(lid):
        raise HTTPException(404, "список не найден")
    if not text:
        raise HTTPException(400, "пусто")

    added = refreshed = total = 0
    skipped: list[str] = []
    errors: list[str] = []
    by_source: dict[str, int] = {}
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        total += 1
        result = _save_imported_account(
            line, list_id=lid, platform=str(data.get("platform") or "ios"),
            engine=str(data.get("engine") or "api"),
            batch_size=int(data.get("batch_size") or 0),
            note=str(data.get("note") or ""),
            default_proxy_id=data.get("proxy_id"))
        if not result.get("ok"):
            message = f"строка {i}: {result.get('error') or 'ошибка импорта'}"
            skipped.append(message)
            errors.append(message)
            continue
        if result.get("created"):
            added += 1
        else:
            refreshed += 1
        source = str(result.get("source") or "импорт")
        by_source[source] = by_source.get(source, 0) + 1
        if result.get("platform") == "ios" and not result.get("ios_session"):
            skipped.append(
                f"{result['username']}: добавлен без iOS-сессии — "
                "нужна Base64 / Bearer IGT:2")

    return {"added": added, "refreshed": refreshed, "total": total,
            "skipped": skipped, "errors": errors, "sources": by_source}


# ================= ПРОВЕРКА ПРОКСИ =================

@app.post("/api/proxy-check/start")
def proxy_check_start(body: ProxyCheckIn):
    """Start an independent, in-memory connectivity/Exit IP check job."""
    try:
        return proxy_precheck.manager.start(
            body.text, timeout_seconds=body.timeout_seconds,
            concurrency=body.concurrency)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(429, str(exc)) from exc


@app.get("/api/proxy-check/{job_id}")
def proxy_check_status(job_id: str):
    job = proxy_precheck.manager.get(job_id)
    if job is None:
        raise HTTPException(404, "проверка не найдена или срок её хранения истёк")
    return job


# ================= СПИСКИ ПРОКСИ =================

class ProxyListIn(BaseModel):
    name: str = ""
    default_scheme: str = "http"
    note: str = ""


@app.get("/api/proxy-lists")
def proxy_lists():
    return {"items": store.proxy_lists()}


@app.post("/api/proxy-lists")
def proxy_list_create(body: ProxyListIn):
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "название списка не может быть пустым")
    scheme = (body.default_scheme or "http").lower()
    if scheme not in ("http", "https", "socks5", "socks4"):
        raise HTTPException(422, "схема: http / https / socks5 / socks4")
    lid = store.add_proxy_list(name, scheme, body.note)
    return {"ok": True, "id": lid, "list": store.proxy_list(lid)}


@app.put("/api/proxy-lists/{lid}")
def proxy_list_update(lid: int, body: ProxyListIn):
    if not store.proxy_list(lid):
        raise HTTPException(404, "список не найден")
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "название не может быть пустым")
    store.rename_proxy_list(lid, name,
                            (body.default_scheme or "").lower() or None)
    return {"ok": True, "list": store.proxy_list(lid)}


@app.delete("/api/proxy-lists/{lid}")
def proxy_list_delete(lid: int):
    lst = store.proxy_list(lid)
    if not lst:
        raise HTTPException(404, "список не найден")
    n = len([p for p in store.proxies() if p.get("list_id") == lid])
    store.delete_proxy_list(lid)
    return {"ok": True, "deleted_proxies": n}


@app.get("/api/proxy-lists/{lid}/proxies")
def proxy_list_proxies(lid: int):
    rows = [p for p in store.proxies() if p.get("list_id") == lid]
    out = [{**p, "dsn_masked": proxies.mask(p["dsn"])} for p in rows]
    return {"items": out, "list": store.proxy_list(lid),
            "analytics": _proxy_list_analytics(rows)}


def _proxy_list_analytics(rows: list[dict]) -> dict:
    """
    Аналитика отработки пула: сколько живых, сколько стран и провайдеров
    участвует в ротации. Нужна, чтобы видеть «разнообразие» пула —
    Instagram не любит, когда все аккаунты выходят из одной сети.
    """
    live = [p for p in rows if p.get("status") == "ok"]
    countries = {(p.get("country") or "").upper() for p in rows
                 if p.get("country")}
    asns = {(p.get("asn") or "") for p in rows if p.get("asn")}
    providers = {(p.get("provider") or "") for p in rows if p.get("provider")}
    lat = [int(p.get("latency_ms") or 0) for p in live
           if p.get("latency_ms")]
    return {
        "total": len(rows),
        "live": len(live),
        "errors": len(rows) - len(live),
        "countries": sorted(countries),
        "country_count": len(countries),
        "asn_count": len(asns),
        "provider_count": len(providers),
        "providers": sorted(providers),
        "avg_latency_ms": round(sum(lat) / len(lat)) if lat else 0,
        "unique_ips": len({p.get("last_ip") for p in rows if p.get("last_ip")}),
    }


class ProxyParseIn(BaseModel):
    text: str = ""
    default_scheme: str = "http"


@app.post("/api/proxy-lists/parse")
def proxy_list_parse(body: ProxyParseIn):
    """
    Предпросмотр разбора вставленных строк прокси.

    Ничего не сохраняет — только показывает, что KRAKEN понял:
    сколько валидных адресов, какая схема, какие хосты и ссылки смены IP.
    """
    items, bad = [], []
    for i, raw in enumerate((body.text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rotate_url = _rotate_from_line(line)
        dsn_raw = _proxy_from_line(line)
        if not dsn_raw:
            bad.append({"line": i, "raw": line[:80],
                        "why": "не нашёл адрес прокси"})
            continue
        dsn = _apply_default_scheme(dsn_raw, body.default_scheme)
        norm = proxies.normalize_dsn(dsn)
        scheme = norm.split("://", 1)[0] if "://" in norm else "?"
        hostport = norm.split("@")[-1] if "@" in norm else             norm.split("://")[-1]
        host, _, port = hostport.rpartition(":")
        items.append({
            "line": i, "dsn": norm, "scheme": scheme, "host": host,
            "port": port, "rotate_url": rotate_url,
            "masked": proxies.mask(norm),
        })
    schemes: dict[str, int] = {}
    for it in items:
        schemes[it["scheme"]] = schemes.get(it["scheme"], 0) + 1
    return {"ok": True, "valid": len(items), "invalid": len(bad),
            "items": items, "bad": bad, "schemes": schemes,
            "hosts": len({x["host"] for x in items})}


def _apply_default_scheme(dsn: str, default_scheme: str) -> str:
    """Если схемы нет — подставляет выбранную в списке (HTTP/SOCKS5)."""
    if "://" in dsn:
        return dsn
    scheme = (default_scheme or "http").lower()
    return f"{scheme}://{dsn}"


class ProxyBulkIn(BaseModel):
    text: str = ""
    default_scheme: str = "http"


@app.post("/api/proxy-lists/{lid}/bulk")
def proxy_list_bulk(lid: int, body: ProxyBulkIn):
    """Массовое добавление прокси в список."""
    lst = store.proxy_list(lid)
    if not lst:
        raise HTTPException(404, "список не найден")
    scheme = body.default_scheme or lst.get("default_scheme") or "http"
    existing = {proxies.proxy_identity_key(p.get("dsn") or "")
                for p in store.proxies()}
    added, skipped = 0, 0
    for raw in (body.text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rotate_url = _rotate_from_line(line)
        dsn_raw = _proxy_from_line(line)
        if not dsn_raw:
            skipped += 1
            continue
        dsn = proxies.normalize_dsn(_apply_default_scheme(dsn_raw, scheme))
        identity = proxies.proxy_identity_key(dsn)
        if identity in existing:
            skipped += 1
            continue
        existing.add(identity)
        port = dsn.rsplit(":", 1)[-1]
        store.add_proxy(f"proxy-{port}", dsn, rotate_url=rotate_url,
                        list_id=lid)
        added += 1
    return {"added": added, "skipped": skipped}


# ================= ЧЕКЕР АККАУНТОВ =================
# Массовая проверка пачкой: вставил текст или .txt — получил разбивку по
# статусам, статистику и кнопки переноса живых в базу.

class CheckerStart(BaseModel):
    text: str = ""
    threads: int = 5
    # прокси обязателен: use_proxy_pool=False больше не пропускается
    use_proxy_pool: bool = True
    proxy_list_id: int = 0          # обязателен для list; 0 для proxy9/all
    proxy_source: str = "list"      # list | proxy9 | all


_checker_state: dict = {"job": None}


def _checker_proxies() -> list[str]:
    """Рабочие прокси из базы для чекера (по кругу на потоки)."""
    out = []
    for p in store.proxies(only_enabled=True):
        if p.get("status") == "bad":
            continue
        if p.get("dsn"):
            out.append(p["dsn"])
    return out


checker.set_proxy_source(_checker_proxies)


@app.post("/api/checker/start")
def checker_start(body: CheckerStart):
    """
    Запускает проверку пачки.

    Принимает текст (строки аккаунтов). Для .txt файла фронт читает файл
    сам и присылает сюда текст — так не упираемся в лимиты загрузки
    и работаем одинаково с 10 и с 50 000 строк.
    """
    cur = _checker_state.get("job")
    if cur is not None and cur.progress().get("running"):
        raise HTTPException(409, "проверка уже идёт — сначала останови её")

    # Если прошлый прогон ещё добивает «висящие» строки — не стартуем новый:
    # иначе два чекера пишут в общий прогресс и счётчики складываются
    # («10 из 6» в интерфейсе).
    if cur is not None:
        cur.stop()
        for _ in range(40):
            if not cur.progress().get("running"):
                break
            time.sleep(0.25)

    text = (body.text or "").strip()
    if not text:
        raise HTTPException(400, "пусто: вставь строки аккаунтов")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) > 50000:
        raise HTTPException(400, f"слишком много строк: {len(lines)}. "
                                 f"Максимум 50 000 за один прогон.")

    # Источник выбирается явно. Не трактуем list + id=0 как «все» и не
    # подменяем недоступный 9proxy обычным пулом: это могло запустить
    # проверку через прокси, отличный от выбранного пользователем.
    proxy_source = str(getattr(body, "proxy_source", "list") or "list")
    proxy_source = proxy_source.strip().lower()
    try:
        proxy_list_id = int(getattr(body, "proxy_list_id", 0) or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "Некорректный ID списка прокси")
    if proxy_source not in ("list", "proxy9", "all"):
        raise HTTPException(400, "Источник прокси: list, proxy9 или all")
    if proxy_source == "list" and proxy_list_id <= 0:
        raise HTTPException(400, "Выбери список прокси")
    if proxy_source == "proxy9" and proxy_list_id != 0:
        raise HTTPException(400, "Для источника 9proxy ID списка должен быть 0")
    if proxy_source == "all" and proxy_list_id != 0:
        raise HTTPException(400, "Для источника all ID списка должен быть 0")
    if not body.use_proxy_pool:
        raise HTTPException(
            400, "Проверка без прокси запрещена: выбери рабочий список, "
                 "9proxy или все прокси.")

    # Резолвим ровно выбранный источник один раз и передаём его в job.
    # CheckerJob.start() не должен повторно подменять список глобальным пулом.
    proxy_dsns = _proxies_for_check(body)
    if not proxy_dsns:
        raise HTTPException(
            400, "В выбранном источнике нет рабочих прокси. Проверь список "
                 "и включённость прокси — с домашнего IP проверка запрещена.")

    rows = checker.parse_lines(text)
    if not rows:
        raise HTTPException(400, "ни одной понятной строки. Поддерживаются "
                                 "login:pass, login:pass:totp, "
                                 "login:pass::Bearer IGT:2:..., чистые куки")

    job = checker.CheckerJob(rows, threads=body.threads,
                             use_proxy_pool=body.use_proxy_pool,
                             proxies=proxy_dsns)
    _checker_state["job"] = job
    job.start()
    store.log(None, "info", f"чекер: старт, строк {len(rows)}, "
                            f"потоков {job.threads}")
    return {"started": True, "rows": len(rows), "threads": job.threads,
            "proxies": len(proxy_dsns)}


@app.get("/api/checker/progress")
def checker_progress():
    """Живой прогресс + разбивка по статусам."""
    job = _checker_state.get("job")
    if job is None:
        return {"running": False, "total": 0, "done": 0, "counts": {},
                "rows": []}
    data = job.progress()
    data["rows"] = [r.to_public() for r in job.rows]
    return data


@app.post("/api/checker/stop")
def checker_stop():
    """Плавная остановка: текущие строки доделываются."""
    job = _checker_state.get("job")
    if job is None:
        return {"stopped": False, "reason": "проверка не запущена"}
    job.stop()
    return {"stopped": True}


@app.post("/api/checker/import-live")
def checker_import_live(body: dict | None = None):
    """Импортировать живые строки чекера через общий UPSERT."""
    import base64

    job = _checker_state.get("job")
    if job is None:
        raise HTTPException(400, "нет результатов проверки")
    live = [r for r in job.rows if r.status == "live"]
    if not live:
        return {"added": 0, "refreshed": 0, "skipped": [], "errors": [],
                "reason": "живых нет"}

    added = refreshed = 0
    skipped: list[str] = []
    errors: list[str] = []
    for row in live:
        login = str(row.username or row.login or "").strip().lstrip("@")
        if not login:
            skipped.append("строка без логина")
            continue
        # На iOS передаём все сохранённые блоки вместе со свежим token.
        # Для обычного чекера восстанавливаем сырой формат с обновлёнными
        # cookies, а не импортируем устаревшее значение из исходной строки.
        if row.ios_token:
            def _json_dict(value):
                try:
                    parsed = json.loads(value or "{}")
                    return parsed if isinstance(parsed, dict) else {}
                except Exception as exc:  # noqa: BLE001
                    log.debug("JSON-блок native-сессии пропущен: %s", exc)
                    return {}
            session = _json_dict(row.ios_meta_json)
            session["authorization"] = row.ios_token
            if row.ds_user_id:
                session.setdefault("ds_user_id", row.ds_user_id)
            dump = {"session": session,
                    "device": _json_dict(row.ios_device_json),
                    "ua_profile": _json_dict(row.ios_ua_json),
                    "app": _json_dict(row.ios_app_json)}
            if row.uuids:
                dump["uuids"] = _json_dict(row.uuids)
            encoded = base64.b64encode(json.dumps(
                dump, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")).decode("ascii")
            raw_line = f"{login}::{encoded}"
            selected_platform = "ios"
        else:
            password = str(row.password or "")
            cookies = str(row.cookies or "")
            raw_line = (f"{login}:{password}::{cookies}" if cookies
                        else f"{login}:{password}" if password else login)
            selected_platform = "android"
        # CheckerRow.proxy is intentionally masked for display, so prefer
        # the original input line to recover proxy credentials and a rotate
        # URL. `_save_imported_account` will normalize/create the proxy.
        source_proxy = _proxy_from_line(row.raw or "")
        source_rotate = _rotate_from_line(row.raw or "")
        if source_proxy:
            raw_line += f"|{source_proxy}"
        elif row.proxy:
            raw_line += f"|{row.proxy}"
        if source_rotate:
            raw_line += f" @{source_rotate}"

        try:
            result = _save_imported_account(
                raw_line, list_id=int((body or {}).get("list_id") or 0),
                platform=selected_platform, engine="api", batch_size=0,
                note="", default_proxy_id=None)
            if not result.get("ok"):
                message = f"{login}: {result.get('error') or 'ошибка импорта'}"
                errors.append(message)
                continue
            aid = int(result["id"])
            if result.get("created"):
                added += 1
            else:
                refreshed += 1
            store.update_account(aid, followers=int(row.followers or 0),
                                 status="ok", status_detail="проверен чекером")
            try:
                store.save_account_stats(aid, {
                    "followers": row.followers,
                    "following": row.following,
                    "media_count": row.media_count,
                    "total_likes": row.reels_likes,
                    "total_views": row.reels_views,
                    "total_comments": 0,
                    "posts_24h": 0,
                })
            except Exception as exc:  # noqa: BLE001
                store.log(aid, "warn", f"статистика чекера не легла: {exc}")
            if result.get("platform") == "ios" and not result.get("ios_session"):
                skipped.append(f"{login}: добавлен без iOS-сессии")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{login}: {str(exc)[:120]}")

    store.log(None, "info", f"чекер: в базу добавлено {added}, обновлено {refreshed}")
    return {"added": added, "refreshed": refreshed,
            "skipped": skipped, "errors": errors,
            "total_live": len(live)}


@app.get("/api/checker/export/{kind}")
def checker_export(kind: str):
    """
    Скачать результат .txt:
      live  — живые (готовые строки login:pass или куки)
      bad   — забаненные + неверный пароль
      all   — все строки со статусом
    """
    job = _checker_state.get("job")
    if job is None:
        raise HTTPException(400, "нет результатов проверки")

    if kind == "live":
        rows = [r for r in job.rows if r.status == "live"]
    elif kind == "bad":
        rows = [r for r in job.rows if r.status in ("banned", "badpass")]
    else:
        rows = list(job.rows)

    lines = []
    for r in rows:
        if kind == "live" and r.cookies:
            lines.append(f"{r.login}:{r.password}:{r.cookies}")
        else:
            lines.append(r.raw)
    content = "\n".join(lines)

    out_dir = DATA_DIR / "storage"
    out_dir.mkdir(parents=True, exist_ok=True)
    fname = f"checker_{kind}_{int(time.time())}.txt"
    path = out_dir / fname
    path.write_text(content, encoding="utf-8")

    store.log(None, "info", f"чекер: экспорт {kind} — {len(rows)} строк")
    return FileResponse(path, filename=fname, media_type="text/plain")


@app.post("/api/checker/recheck-network")
def checker_recheck_network():
    """
    Перепроверка строк с сетевой ошибкой.

    Такие строки НЕ забанены — просто прокси не дал пройти. Прогоняем их
    заново, желательно на других прокси.
    """
    job = _checker_state.get("job")
    if job is None:
        raise HTTPException(400, "нет результатов проверки")

    net = [r for r in job.rows if r.status == "network"]
    if not net:
        return {"started": False, "reason": "нет строк с ошибкой сети"}

    for r in net:
        r.status = "pending"
        r.detail = ""
    sub = checker.CheckerJob(
        net, threads=job.threads, use_proxy_pool=job.use_proxy_pool,
        proxies=list(getattr(job, "_proxies", []) or []))
    _checker_state["job"] = sub
    sub.start()
    store.log(None, "info", f"чекер: перепроверка сети — {len(net)} строк")
    return {"started": True, "rows": len(net)}


# ---------------- статистика ----------------

@app.get("/api/stats")
def get_stats():
    return {"totals": store.stats_totals(),
            "accounts": store.latest_account_stats(),
            "top": store.top_media(20),
            "comparison": collector.engine_comparison()}


# состояние сбора статистики — GUI опрашивает его, чтобы показывать прогресс
# вместо того, чтобы кликнуть «Собрать» и строить на долговременную тишину.
_collect = {"running": False, "finished": False, "results": {}, "error": ""}


def _collect_runner(media_amount: int = 20) -> None:
    def report(msg, stage="", level="info"):
        # показываем то же самое, что и для залива: в ленте «Что происходит»
        store.step(None, msg, stage=stage or "stats", level=level)

    _collect["running"] = True
    _collect["finished"] = False
    _collect["error"] = ""
    try:
        _collect["results"] = collector.collect_all(media_amount, reporter=report)
    except Exception as exc:  # noqa: BLE001
        _collect["error"] = str(exc)[:300]
    finally:
        _collect["running"] = False
        _collect["finished"] = True
        store.step(None, "статистика: сбор завершён", stage="stats")


@app.post("/api/stats/collect")
def collect_stats(media_amount: int = 20):
    if _collect["running"]:
        return {"started": False, "message": "сбор уже идёт"}
    threading.Thread(target=_collect_runner, args=(media_amount,),
                     daemon=True).start()
    return {"started": True}


@app.get("/api/stats/status")
def collect_status():
    return {"running": _collect["running"], "finished": _collect["finished"],
            "error": _collect["error"], "results": _collect["results"]}


@app.get("/api/stats/report")
def stats_report():
    return {"text": collector.text_report()}


@app.get("/api/stats/comparison")
def stats_comparison():
    return collector.engine_comparison()


# ---------------- 9proxy: прокси прямо из аккаунта ----------------

@app.post("/api/proxy9/check")
def proxy9_check_key():
    """Проверить API-ключ 9proxy и показать баланс."""
    key = store.setting("proxy9_key", "")
    if not key:
        return {"ok": False, "error": "не указан API-ключ 9proxy",
                "hint": "Возьми ключ в кабинете 9proxy: My account → API key"}
    try:
        acc = proxies.proxy9_account(key)
        users = proxies.proxy9_subusers(key)
        return {"ok": True, "account": acc, "subusers": len(users),
                "subuser": users[0]["username"] if users else "",
                "hint": "" if users else
                ("В аккаунте нет sub-user — создай в кабинете 9proxy: "
                 "Sub-Users → Create (это логин/пароль для прокси)")}
    except proxies.Proxy9Error as exc:
        return {"ok": False, "error": str(exc), "hint":
                "Проверь ключ и что аккаунт 9proxy активен"}


class Proxy9GenIn(BaseModel):
    quantity: int = 5
    country: str = ""
    state: str = ""
    city: str = ""
    isp: str = ""
    sticky_minutes: int = 30
    check: bool = True
    add_to_list: bool = True


@app.post("/api/proxy9/generate")
def proxy9_generate(body: Proxy9GenIn):
    """Заказать прокси в 9proxy и сразу добавить их в список KRAKEN."""
    key = store.setting("proxy9_key", "")
    try:
        dsns = proxies.proxy9_generate(
            key, body.quantity, body.country, body.state, body.city,
            body.isp, body.sticky_minutes)
    except proxies.Proxy9Error as exc:
        raise HTTPException(400, str(exc)) from exc

    results = []
    for i, dsn in enumerate(dsns, 1):
        info = {"dsn": proxies.mask(dsn), "ok": None, "ip": "", "error": ""}
        if body.check:
            try:
                r = proxies.check(dsn, timeout=25)
                info["ok"] = bool(r.get("ok"))
                info["ip"] = r.get("ip", "")
                info["error"] = r.get("error", "")
            except Exception as exc:  # noqa: BLE001
                info["ok"] = False
                info["error"] = str(exc)[:120]
        if body.add_to_list:
            name = f"9proxy-{info['ip'] or i}"
            identity = proxies.proxy_identity_key(dsn)
            existing = {proxies.proxy_identity_key(p.get("dsn") or "")
                        for p in store.proxies()}
            if identity not in existing:
                store.add_proxy(name, dsn)
        results.append(info)
    store.step(None, f"9proxy: заказано {len(dsns)} прокси, рабочих "
                     f"{sum(1 for r in results if r['ok'])}", stage="proxy")
    return {"generated": len(dsns), "results": results}


@app.post("/api/proxy9/assign")
def proxy9_assign():
    """Раздать свободные прокси аккаунтам без прокси (по одному)."""
    proxies_all = store.proxies()
    taken = {a["proxy_id"] for a in store.accounts() if a.get("proxy_id")}
    taken_keys = {proxies.proxy_identity_key(p.get("dsn") or "")
                  for p in proxies_all if p.get("id") in taken}
    free = proxies.unique_proxy_pool([
        p for p in proxies_all
        if p.get("id") not in taken
        and proxies.proxy_identity_key(p.get("dsn") or "") not in taken_keys
    ])
    accs = [a for a in store.accounts(only_enabled=True) if not a.get("proxy_id")]
    if not free:
        return {"assigned": 0, "reason": "нет свободных прокси"}
    if not accs:
        return {"assigned": 0, "reason": "у всех аккаунтов уже есть прокси"}
    n = 0
    for acc, px in zip(accs, free):
        store.update_account(acc["id"], proxy_id=px["id"])
        n += 1
    return {"assigned": n}


def _acc_daily_limit(acc: dict) -> int:
    """Сколько публикаций в сутки разрешено этому аккаунту.

    Считается по пресету аккаунта: posts_per_acc × ожидаемые входы.
    Отдельного поля «постов в день» у аккаунта больше нет — лимит
    задаётся только в пресете, чтобы не было двух источников правды.
    """
    pid = acc.get("preset_id") or 0
    preset = store.preset(int(pid)) if pid else None
    if not preset:
        preset = next((p for p in store.presets()
                       if (p.get("preset_type") or "content") == "content"), None)
    if preset:
        try:
            return max(1, int(preset.get("posts_per_acc") or 1))
        except (TypeError, ValueError) as exc:
            log.debug("некорректный posts_per_acc в пресете #%s: %s",
                      preset.get("id"), exc)
    return 3


@app.get("/api/accounts/risk")
def accounts_risk():
    """Насколько безопасно лить с каждого аккаунта прямо сейчас."""
    out = []
    day_start = time.time() - (time.time() % 86400)
    for a in store.accounts():
        # лимит публикаций живёт в пресете, не в аккаунте
        limit = _acc_daily_limit(a)
        done = store.published_since(a["id"], day_start)
        left = max(0, limit - done)
        age = store.age_days(a["id"])
        warm_days = store.sint("warmup_days", 7)
        warming = store.sbool("warmup_enabled") and age < warm_days
        cd_left = max(0, int((a["cooldown_until"] or 0) - time.time()))
        errors_today = int(a.get("errors_today") or 0)
        max_err = store.sint("max_daily_errors", 3)

        level, why = "ok", "можно лить"
        if not a["enabled"]:
            level, why = "off", "аккаунт выключен"
        elif cd_left > 0:
            level, why = "pause", f"пауза ещё {cd_left // 60} мин"
        elif left == 0:
            level, why = "limit", f"дневной лимит {limit} выбран"
        elif warming:
            level, why = "warm", f"разминка: {age} из {warm_days} дней"
        elif errors_today >= max_err:
            level, why = "risk", f"ошибок сегодня {errors_today} из {max_err}"
        elif not a.get("proxy_id"):
            level, why = "noproxy", "нет прокси — лить опасно"

        out.append({"id": a["id"], "username": a["username"],
                    "level": level, "why": why, "done": done, "limit": limit,
                    "left": left, "age_days": age,
                    "warming": bool(warming), "cooldown_min": cd_left // 60})
    order = {"off": 0, "pause": 1, "limit": 2, "risk": 3, "noproxy": 4,
             "warm": 5, "ok": 6}
    out.sort(key=lambda x: order.get(x["level"], 9))
    return {"accounts": out,
            "ready": sum(1 for x in out if x["level"] in ("ok", "warm")),
            "blocked": sum(1 for x in out if x["level"] in
                           ("off", "pause", "limit", "risk"))}


# ---------------- telegram ----------------

@app.post("/api/telegram/test")
async def telegram_test():
    return await asyncio.to_thread(_sync_telegram_test)


def _sync_telegram_test():
    return _notifier().test()


@app.on_event("startup")
def on_startup():
    if store.sbool("telegram_enabled"):
        poller.start()
    # Проверка обновлений при запуске: в фоне, с таймаутом, падать не должна.
    # Кеш попадает в /api/state, интерфейс рисует плашку «Доступна версия …».
    if str(store.setting("update_auto_check", "1")) in ("1", "true", "True",
                                                        "on", "yes"):
        def _check_updates():
            try:
                info = updater.background_check()
                if info.get("available"):
                    log.info("доступно обновление KRAKEN %s (текущая %s) — %s",
                             info.get("latest"), info.get("current"),
                             updater.RELEASES_PAGE)
            except Exception as exc:  # noqa: BLE001
                log.warning("проверка обновлений при старте: %s", exc)
        threading.Thread(target=_check_updates, daemon=True).start()
    # порт может быть не 8000, если тот был занят — показываем настоящий
    port = 8000
    try:
        import os as _os
        port = int(_os.environ.get("KRAKEN_PORT", 8000))
    except (TypeError, ValueError) as exc:
        log.debug("KRAKEN_PORT некорректен, оставляю 8000: %s", exc)
    except Exception as exc:  # noqa: BLE001
        log.debug("не смог прочитать KRAKEN_PORT, оставляю 8000: %s", exc)
    log.info("🐙 KRAKEN готов: http://localhost:%s", port)


app.mount("/static", StaticFiles(directory=PROG_DIR / "web"), name="static")


# ---------------- пачка ----------------

def _accounts_with_published() -> list[dict]:
    """Аккаунты для GUI + счётчик залитых постов из published_history."""
    counts = store.published_counts()
    out = []
    for a in store.accounts():
        pub = _public_account(a)
        login = (a.get("username") or a.get("name") or "").lower()
        pub["posted_total"] = counts.get(login, 0)
        out.append(pub)
    return out


def _public_account(a: dict) -> dict:
    """
    Не отдаём в GUI пароли, куки и 2FA-секреты целиком.

    Плюс платформа:
      platform           — ios | android;
      has_ios_session    — есть ли пригодный Bearer IGT:2 (для бейджа);
      ios_model          — код Apple (iPhone17,2);
      ios_model_label    — человеческое имя («iPhone 16 Pro Max»);
      ios_version        — версия iOS из сессии.
    Токен наружу НЕ отдаётся: только факт его наличия и длина.
    """
    out = dict(a)
    out["has_password"] = bool(a.get("password"))
    out["has_cookies"] = bool(a.get("cookies"))
    out["has_totp"] = bool(a.get("totp_secret"))
    out["password"] = ""
    out["cookies"] = ""

    # ── платформа и iOS-сессия ──
    from . import ios_session as iossess
    platform = str(a.get("platform") or "ios").lower()
    if platform not in ("ios", "android"):
        platform = "ios"
    out["platform"] = platform
    # Длина/отпечаток токена полезны для диагностики, но бейдж «iOS-сессия»
    # означает именно пригодный IGT:2 с обязательными полями, а не просто
    # строку, в которой нашёлся префикс токена.
    token = iossess.extract_token(
        str(a.get("ios_token") or a.get("cookies") or ""))
    session_ok, session_reason = account_session_fields(a)
    readiness = evaluate_account_readiness(a)
    description = iossess.describe_account(a)
    out["has_ios_session"] = (bool(session_ok) if platform == "ios"
                              else bool(token))
    out["has_ios_token"] = bool(token)
    out["ios_session_reason"] = session_reason if platform == "ios" else ""
    out["ios_session_len"] = len(token)
    out["launch_ready"] = bool(readiness["ok"])
    out["launch_status"] = readiness["status"]
    out["launch_label"] = readiness["label"]
    out["launch_reason"] = readiness["reason"]
    device = description.get("device") or {}
    model = str(device.get("model") or a.get("ios_model") or "")
    out["ios_model"] = model
    out["ios_model_label"] = (description.get("model_label")
                              or (iossess.APPLE_CODES.get(model, model)
                                  if model else ""))
    out["ios_version"] = str(device.get("ios_version")
                             or a.get("ios_version") or "")
    out["ios_uuid_count"] = int(description.get("uuid_count") or 0)
    out["ios_ua_version"] = str(description.get("ua_version") or "")
    out["ios_build_number"] = str(description.get("build_number") or "")
    out["ios_app_id"] = str(description.get("app_id") or "")
    # Секреты, приватные профильные поля и устойчивые device identifiers
    # не нужны интерфейсу. `ios_meta_json` содержит authorization/sessionid/csrf,
    # а device JSON/uuids связывают запись с конкретным устройством.
    # До общего describe_account такие поля случайно уходили наружу через
    # `out = dict(a)` даже при замаскированном ios_token.
    for secret_key in ("ios_token", "ios_meta_json", "ios_device_json",
                       "ios_ua_json", "ios_app_json", "uuids",
                       "profile_fields_json"):
        out.pop(secret_key, None)
    if a.get("cookies"):
        try:
            from .cookies import parse, summary
            cookie_info = summary(parse(a["cookies"]))
            # The account list only renders the cookie count. Keep the stable
            # cookie-derived user ID available to the explicit check-cookies
            # flow, but don't duplicate it in public account serialization.
            cookie_info.pop("user_id", None)
            out["cookies_info"] = cookie_info
        except Exception as exc:  # noqa: BLE001
            out["cookies_info"] = {"valid": False, "message": str(exc)[:120]}
    return out


@app.post("/api/batch/preview")
def batch_preview(body: BatchIn):
    """Показывает план пачки, ничего не создавая."""
    candidates = [a for a in store.accounts()
                  if not body.account_ids or a["id"] in body.account_ids]
    accounts, account_issues = partition_runnable_accounts(
        candidates, store=store)
    pool = [c for c in store.creatives() if c["enabled"]]
    if body.creative_ids:
        pool = [c for c in pool if c["id"] in body.creative_ids]
    mode = store.setting("batch_creative_mode", "unique")
    size = body.size or store.sint("batch_size", 20)
    per = []
    need = 0
    for a in accounts:
        n = size if body.size else runner.batch_size(a)
        need += n
        platform = str(a.get("platform") or "ios").lower()
        auth = ("iOS IGT:2" if platform == "ios" else
                "куки" if a.get("cookies") else
                "пароль" if a.get("password") else "нет учётных данных")
        per.append({"account": a["username"], "videos": n,
                    "engine": a.get("engine", "api"), "auth": auth,
                    "totp": bool(a.get("totp_secret"))})
    enough = len(pool) >= need if mode == "unique" else len(pool) >= size
    return {"accounts": per, "account_issues": account_issues[:20],
            "accounts_total": len(candidates), "accounts_ready": len(accounts),
            "creatives_available": len(pool),
            "creatives_needed": need if mode == "unique" else size,
            "mode": mode, "enough": enough,
            "total_videos": sum(p["videos"] for p in per),
            "estimate_sec": sum(p["videos"] for p in per)
            * (store.sint("batch_gap_seconds", 45)
               + store.sint("batch_gap_jitter", 20) // 2)
            + len(per) * store.sint("batch_account_gap_seconds", 120)}


@app.post("/api/batch/schedule")
def batch_schedule(body: BatchIn):
    res = runner.schedule_batch(body.account_ids, body.creative_ids, body.size)
    if body.start and res.get("created"):
        runner.start()
        res["started"] = True
    return res


class BatchRunIn(BaseModel):
    size: int | None = None
    account_ids: list[int] = []
    preset_id: int | None = None
    config_id: int | None = None


def _apply_config(cfg: dict) -> dict:
    """
    Конфигурация запуска: темп, прокси, пресет.

    Настройки самой KRAKEN (дневной лимит, разминка, антибот-стоп) НЕ
    отключаются — конфигурация задаёт только то, чего в них нет.
    """
    notes = []
    if cfg.get("concurrency"):
        store.set_setting("concurrency", str(cfg["concurrency"]))
        notes.append(f"потоков: {cfg['concurrency']}")
    # какие аккаунты брать: пусто = все активные
    ids = (cfg.get("account_ids") or "").strip()
    if ids:
        notes.append(f"аккаунтов выбрано: {len([x for x in ids.split(',') if x.strip()])}")
    return {"applied": notes}


def _register_preset_creatives(preset_id: int,
                               task_id: int | None = None) -> list[int]:
    """Register only media matching this preset's publication format.

    All source selection lives in ``presets.preset_media_selection`` so the
    API and worker use the same folders, extensions, and legacy fallbacks.
    Existing rows are refreshed with probed metadata instead of returning
    stale zero-valued dimensions.
    """
    from . import presets as pmod

    pr = store.preset(int(preset_id))
    if not pr:
        _media_registration_log(
            task_id, "error",
            f"формат неизвестен: пресет #{preset_id} не найден; "
            "медиафайлы не зарегистрированы")
        return []

    selection = pmod.preset_media_selection(store, pr)
    fmt = str(selection["format"])
    warning = pmod.media_selection_warning(selection)
    if warning:
        _media_registration_log(
            task_id, "warn" if selection["files"] else "error", warning)

    # Stories may be an additional action after/before a Reels or photo post.
    # Validate its source now so an enabled but empty story folder is visible
    # in the task log before the worker reaches that stage.
    if pmod.flag_is_on(pr.get("stories_on")) and fmt != "stories":
        story_selection = pmod.preset_media_selection(store, pr, "stories")
        story_warning = pmod.media_selection_warning(story_selection)
        if story_warning:
            _media_registration_log(
                task_id, "warn", story_warning)

    files = list(selection["files"])
    if not files:
        return []
    if fmt == "carousel":
        min_slides, max_slides = pmod.carousel_slide_range(pr)
        if len(files) < min_slides:
            _media_registration_log(
                task_id, "warn",
                f"формат carousel: для слайдов настроено {min_slides}.."
                f"{max_slides}, но в папке {selection['folder'] or '—'} "
                f"найдено только {len(files)} подходящих изображений")

    existing_rows = store.creatives()
    existing_by_path: dict[str, dict] = {}
    for row in existing_rows:
        # Intro-only records are disabled in the general queue. If a user
        # later selects the same directory as the main source, register a
        # separate enabled media row instead of reusing that disabled intro.
        if str(row.get("source_kind") or "media").lower() == "intro":
            continue
        raw_path = str(row.get("path") or "")
        if not raw_path:
            continue
        try:
            key = str(Path(raw_path).expanduser().resolve())
        except OSError as exc:
            log.warning("путь креатива #%s не нормализован (%s): %s",
                        row.get("id"), raw_path, exc)
            key = os.path.abspath(os.path.expanduser(raw_path))
        existing_by_path[key] = row

    ids: list[int] = []
    seen: set[str] = set()
    for item in files:
        raw_path = str(item.get("path") or "")
        path = Path(raw_path).expanduser()
        try:
            path = path.resolve()
        except OSError as exc:
            _media_registration_log(
                task_id, "warn",
                f"формат {fmt}: путь медиа не разобран ({raw_path}): {exc}")
            continue
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        if not path.is_file():
            _media_registration_log(
                task_id, "warn",
                f"формат {fmt}: файл исчез или недоступен: {path}")
            continue

        try:
            metadata = _probe_creative_metadata(
                Path(path), task_id=task_id, format_label=fmt)
        except Exception as exc:  # noqa: BLE001
            _media_registration_log(
                task_id, "warn",
                f"формат {fmt}: метаданные файла не получены "
                f"({path}): {str(exc)[:220]}")
            continue
        existing = existing_by_path.get(key)
        if existing:
            # Preserve known probe values if a later registration happens in
            # an environment without FFmpeg; size still comes from the file.
            refreshed = {
                "duration": metadata["duration"] or float(existing.get("duration") or 0),
                "width": metadata["width"] or int(existing.get("width") or 0),
                "height": metadata["height"] or int(existing.get("height") or 0),
                "size_mb": metadata["size_mb"] or float(existing.get("size_mb") or 0),
            }
            store.update_creative(int(existing["id"]), **refreshed)
            ids.append(int(existing["id"]))
            continue

        # Uploaded preset files have a stable preset_files id; external folder
        # files use their canonical path as the stable de-duplication key.
        stable_key = item.get("id") or key
        cid = store.add_creative(
            filename=str(item.get("filename") or path.name),
            path=str(path),
            file_hash=f"preset:{preset_id}:{stable_key}",
            caption=pr.get("caption") or "",
            **metadata)
        if cid:
            ids.append(int(cid))
            existing_by_path[key] = {"id": int(cid), **metadata,
                                     "path": str(path)}
        else:
            _media_registration_log(
                task_id, "warn",
                f"формат {fmt}: файл не записался в creatives: {path}")

    if not ids:
        _media_registration_log(
            task_id, "error",
            f"формат {fmt}: подходящие медиа из папки "
            f"{selection['folder'] or '—'} не удалось зарегистрировать")
    return ids


def _register_preset_intro(preset_id: int,
                           task_id: int | None = None) -> tuple[list[int], str]:
    """Register optional intro videos, disabled in the general creative pool.

    Intro rows are made available to the preset scheduler by ID, but remain
    disabled for ordinary/global batches. The returned key identifies the
    selected folder so each account only receives its intro once per source.
    """
    from . import presets as pmod

    pr = store.preset(int(preset_id))
    if (not pr or not pmod.flag_is_on(pr.get("intro_on"))
            or pmod.publication_format(pr) != "reels"):
        return [], ""
    raw_folder = str(pr.get("intro_folder") or "").strip()
    if not raw_folder:
        return [], ""
    try:
        folder = Path(os.path.expandvars(os.path.expanduser(raw_folder))).resolve()
    except OSError as exc:
        _media_registration_log(
            task_id, "warn", f"интро: путь к папке не разобран: {exc}")
        return [], ""
    if not folder.is_dir():
        _media_registration_log(
            task_id, "warn", f"интро: папка недоступна: {folder}")
        return [], ""

    folder_key = hashlib.sha256(
        os.path.normcase(str(folder)).encode("utf-8", errors="surrogatepass")
    ).hexdigest()
    files = pmod.folder_files(str(folder), "reels")
    if not files:
        return [], ""

    existing_by_path: dict[str, dict] = {}
    for row in store.creatives():
        raw_path = str(row.get("path") or "")
        if not raw_path:
            continue
        try:
            key = str(Path(raw_path).expanduser().resolve())
        except OSError:
            key = os.path.abspath(os.path.expanduser(raw_path))
        existing_by_path[key] = row

    ids: list[int] = []
    seen: set[str] = set()
    for item in files:
        raw_path = str(item.get("path") or "")
        path = Path(raw_path).expanduser()
        try:
            path = path.resolve()
        except OSError as exc:
            _media_registration_log(
                task_id, "warn", f"интро: путь не разобран ({raw_path}): {exc}")
            continue
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        if not path.is_file() or path.suffix.lower() not in VIDEO_EXT:
            continue
        try:
            metadata = _probe_creative_metadata(
                path, task_id=task_id, format_label="intro")
        except Exception as exc:  # noqa: BLE001
            _media_registration_log(
                task_id, "warn",
                f"интро: метаданные {path.name} не получены: {str(exc)[:180]}")
            continue

        existing = existing_by_path.get(key)
        if existing:
            refreshed = {
                "duration": metadata["duration"] or float(existing.get("duration") or 0),
                "width": metadata["width"] or int(existing.get("width") or 0),
                "height": metadata["height"] or int(existing.get("height") or 0),
                "size_mb": metadata["size_mb"] or float(existing.get("size_mb") or 0),
            }
            store.update_creative(int(existing["id"]), **refreshed)
            ids.append(int(existing["id"]))
            continue

        file_key = hashlib.sha256(
            key.encode("utf-8", errors="surrogatepass")).hexdigest()
        cid = store.add_creative(
            filename=str(item.get("filename") or path.name),
            path=str(path),
            file_hash=f"preset:intro:{preset_id}:{file_key}",
            caption=pr.get("caption") or "",
            enabled=0, source_kind="intro", **metadata)
        if cid:
            ids.append(int(cid))
            existing_by_path[key] = {"id": int(cid), **metadata,
                                     "path": str(path),
                                     "source_kind": "intro", "enabled": 0}
        else:
            _media_registration_log(
                task_id, "warn", f"интро: файл не зарегистрирован: {path}")
    return (ids, folder_key) if ids else ([], "")


@app.post("/api/batch/run")
async def batch_run(body: BatchRunIn | None = None, size: int | None = None):
    """Залив пачки. account_ids пустой = все активные аккаунты."""
    ids = (body.account_ids if body else []) or []
    preset_id = (body.preset_id if body else None) or None
    config_id = (body.config_id if body else None) or None
    cfg = None
    extra = {}

    if config_id:
        cfg = store.config(int(config_id))
        if not cfg:
            raise HTTPException(400, "конфигурация не найдена — выбери её из списка")
        config_id = int(cfg["id"])
        extra["config"] = _apply_config(cfg)
        preset_id = preset_id or cfg.get("preset_id")
        # конфигурация может ограничить набор аккаунтов
        pick = (cfg.get("account_ids") or "").strip()
        if pick and not ids:
            ids = [int(x) for x in pick.split(",") if x.strip().isdigit()]
            extra["accounts_source"] = "конфигурация"

    creative_ids = None
    intro_creative_ids: list[int] = []
    intro_key = ""
    preset = store.preset(int(preset_id)) if preset_id else {}
    preset = preset or {}
    selected_candidates = [account for account in store.accounts()
                           if not ids or account["id"] in ids]
    selected, selected_issues = partition_runnable_accounts(
        selected_candidates, store=store)
    extra["account_issues"] = selected_issues[:20]

    # Create the run/task before touching preset folders. task_log() ignores
    # unknown IDs, so registration diagnostics would otherwise disappear.
    task_id = None
    if cfg is not None or preset_id:
        task_name = (cfg.get("name") if cfg else
                     f"Пресет «{preset.get('name') or preset_id}»")
        task_id = store.create_task(
            int(config_id or 0), task_name or "Залив пресета",
            total=len(selected), schedule_mode="now")
        if cfg is not None:
            store.task_log(
                task_id, "info",
                f"старт конфигурации «{cfg.get('name')}»: "
                f"пресет «{preset.get('name') or '—'}», "
                f"аккаунтов {len(selected)}")
            store.task_log(
                task_id, "info",
                "1 задание на 1 аккаунт (прогрев + профиль + N публикаций)")
        else:
            store.task_log(
                task_id, "info",
                f"старт пресета «{preset.get('name') or preset_id}»: "
                f"аккаунтов {len(selected)}")

    if preset_id:
        preset_id = int(preset_id)
        try:
            creative_ids = await asyncio.to_thread(
                _register_preset_creatives, preset_id, task_id)
        except Exception as exc:  # noqa: BLE001
            if task_id:
                store.task_log(
                    task_id, "error",
                    f"формат медиа: регистрация пресета #{preset_id} не удалась "
                    f"(путь: {preset.get('video_folder') or preset.get('photo_folder') or preset.get('story_folder') or '—'}): "
                    f"{str(exc)[:220]}")
                store.record_task_outcome(
                    task_id, None, failed_step="queue",
                    error_code="task_setup_failed", skipped_steps=("publish",))
                store.finalize_task(
                    task_id, forced_status="failed", failed_step="queue",
                    error_code="task_setup_failed", skipped_steps=("publish",))
            raise
        if not creative_ids:
            from . import presets as pmod
            selection = pmod.preset_media_selection(store, preset)
            reason = pmod.media_selection_warning(selection) or (
                f"формат {selection['format']}: в пресете "
                f"«{preset.get('name') or preset_id}» нет подходящих медиа "
                f"(путь: {selection['folder'] or '—'})")
            if task_id:
                store.record_task_outcome(
                    task_id, None, failed_step="queue", error_code="no_work",
                    skipped_steps=("publish",))
                store.finalize_task(
                    task_id, forced_status="failed", failed_step="queue",
                    error_code="no_work", skipped_steps=("publish",))
            return {"created": 0, "reason": reason, "task_id": task_id}
        extra["preset"] = preset.get("name")
        extra["preset_files"] = len(creative_ids)
        size = size or (body.size if body else None) or \
            int(preset.get("posts_per_acc") or 0) or None
        try:
            intro_creative_ids, intro_key = await asyncio.to_thread(
                _register_preset_intro, preset_id, task_id)
        except Exception as exc:  # noqa: BLE001
            # Intro is optional: a registration problem must not change the
            # regular queue or abort a valid preset run.
            if task_id:
                store.task_log(
                    task_id, "warn",
                    f"интро пропущено, основная очередь продолжится: {str(exc)[:180]}")

    try:
        res = await asyncio.to_thread(
            runner.schedule_batch,
            size=(body.size if body and body.size else size),
            account_ids=ids or None,
            creative_ids=creative_ids,
            task_id=task_id, config_id=config_id, preset_id=preset_id,
            intro_creative_ids=intro_creative_ids, intro_key=intro_key)
    except Exception as exc:  # noqa: BLE001
        if task_id:
            store.task_log(task_id, "error",
                           f"планирование завершилось ошибкой ({type(exc).__name__})")
            store.record_task_outcome(
                task_id, None, failed_step="queue",
                error_code="task_setup_failed", skipped_steps=("publish",))
            store.finalize_task(
                task_id, forced_status="failed", failed_step="queue",
                error_code="task_setup_failed", skipped_steps=("publish",))
        raise

    res.update(extra)
    created = int(res.get("created") or 0)
    if task_id:
        store.update_task(task_id, total_count=created or len(selected))
        if not created:
            reason = res.get("reason") or "ни одного задания не создано"
            proxy_error = bool(res.get("proxy_error"))
            code = "task_setup_failed" if proxy_error else "no_work"
            level = "error" if proxy_error else "warn"
            store.task_log(task_id, level, reason)
            store.record_task_outcome(
                task_id, None, failed_step="queue", error_code=code,
                skipped_steps=("publish",))
            store.finalize_task(
                task_id, forced_status="failed", failed_step="queue",
                error_code=code, skipped_steps=("publish",))

    if created:
        try:
            runner.start()
            if not runner.is_running():
                raise RuntimeError("worker did not start")
        except Exception as exc:  # noqa: BLE001
            if task_id:
                store._exec(
                    "UPDATE jobs SET status='failed', error=? WHERE task_id=?"
                    " AND status IN ('pending','queued')",
                    ("worker did not start", int(task_id)))
                store.record_task_outcome(
                    int(task_id), None, failed_step="task_runner",
                    error_code="task_setup_failed",
                    skipped_steps=("publish",))
                store.finalize_task(
                    int(task_id), forced_status="failed",
                    failed_step="task_runner", error_code="task_setup_failed",
                    skipped_steps=("publish",))
            log.error("воркер пачки не запустился (%s)", type(exc).__name__)
            raise HTTPException(
                500, "фоновый воркер не запустился — перезапусти программу")
        res["started"] = True
        if task_id:
            threading.Thread(
                target=_monitor_task_jobs, args=(task_id,), daemon=True,
                name=f"task-monitor-{task_id}").start()
    return res


# ---------------- папка креативов ----------------
# Пользователь держит папку с готовыми роликами и пополняет её.
# «Сканировать» добавляет в библиотеку всё новое, что появилось в папке.

# Расширения видео/картинок — из общего модуля kraken/media_types.py (см.
# импорт наверху файла). Проверка строго по конечному расширению:
# `clip.mp4.jpg` — это картинка, и в очередь на залив он не попадает.


def _scan_folder(folder: str) -> dict:
    src = Path(os.path.expandvars(os.path.expanduser(folder))).resolve()
    if not src.is_dir():
        raise HTTPException(400, f"папка не найдена: {src}")
    store.set_setting("creatives_folder", str(src))
    known = {c["file_hash"] for c in store.creatives()}
    known_paths = {str(Path(c["path"]).resolve()) for c in store.creatives()}
    added, skipped = [], []
    for f in sorted(src.iterdir()):
        if not f.is_file() or f.suffix.lower() not in VIDEO_EXT:
            continue
        if str(f.resolve()) in known_paths:
            skipped.append(f.name)
            continue
        try:
            h = media.file_hash(f)
            if h in known:
                skipped.append(f.name)
                continue
            metadata = _probe_creative_metadata(f, format_label="reels")
            cid = store.add_creative(f.name, str(f), h, "", **metadata)
            if cid:
                added.append(f.name)
                known.add(h)
            else:
                skipped.append(f.name)
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{f.name}: {str(exc)[:80]}")
    store.step(None, f"папка креативов: добавлено {len(added)}, "
                     f"пропущено {len(skipped)}", stage="creatives")
    return {"folder": str(src), "added": added, "skipped": skipped,
            "total": len(store.creatives())}


@app.post("/api/creatives/scan")
def scan_creatives_folder(folder: str = ""):
    target = folder or store.setting("creatives_folder", "")
    if not target:
        raise HTTPException(400, "укажи папку с роликами")
    return _scan_folder(target)


@app.get("/api/creatives/folder")
def get_creatives_folder():
    folder = store.setting("creatives_folder", "")
    exists = bool(folder) and Path(
        os.path.expandvars(os.path.expanduser(folder))).is_dir()
    count = 0
    if exists:
        count = sum(1 for f in Path(os.path.expandvars(
            os.path.expanduser(folder))).iterdir()
            if f.is_file() and f.suffix.lower() in VIDEO_EXT)
    return {"folder": folder, "exists": exists, "videos_in_folder": count,
            "in_library": len(store.creatives())}


# ---------------- выбор папки в системном окне ----------------
# Браузер не отдаёт путь к папке — поэтому окно выбора открывает сама
# программа на компьютере, где она запущена.

def _pick_windows(init: str, title: str = "Выбери папку") -> tuple[str, str]:
    """Совместимая обёртка — вся логика в kraken/folder_picker.py.

    Раньше эта функция звалась по несуществующему имени, и «Выбрать папку»
    отдавала голый Internal Server Error. Теперь любые сбои COM/Tk
    возвращаются текстом причины, а не исключением.
    """
    return folder_picker.pick_folder(init, title)


_PICK_LOCK = threading.Lock()


class PickFolderIn(BaseModel):
    # какое поле пресета заполняем — от этого зависит заголовок окна
    field: str = ""
    initial: str = ""
    title: str = ""


_PICK_TITLES = {
    "video_folder": "Папка с видео",
    "intro_folder": "Папка с интро-видео",
    "story_folder": "Папка со сторис",
    "avatar_folder": "Папка с аватарками",
    "photo_folder": "Папка с фото",
    "story_cover_folder": "Папка с обложками",
    "creatives_folder": "Папка с видео",
}


@app.post("/api/creatives/pick-folder")
async def pick_folder(body: PickFolderIn | None = None):
    """Открыть системное окно выбора папки на компьютере пользователя.

    Асинхронный маршрут: пока окно открыто, остальная программа работает.
    Никаких 500: при любом сбое возвращаем JSON с причиной, которую
    человек видит в тосте.

    Важно: диалог показывается в ОТДЕЛЬНОМ процессе (`powershell -STA`
    либо `python + tkinter`), а не в потоке Uvicorn. COM-диалог требует
    STA-квартиры, а MTA-поток веб-сервера роняет его с кодом 0x80010106 —
    именно это и давало Internal Server Error на Windows.
    """
    body = body or PickFolderIn()
    if not _PICK_LOCK.acquire(blocking=False):
        return {"ok": False, "folder": "", "field": body.field,
                "reason": "окно выбора уже открыто — закрой его"}
    try:
        initial = (body.initial or "").strip() or \
            (store.setting(body.field or "creatives_folder", "") or "")
        title = body.title or _PICK_TITLES.get(body.field, "Выбери папку")
        chosen, why = await asyncio.to_thread(
            folder_picker.pick_folder, folder_picker.normalize(initial), title)
    except Exception as exc:  # noqa: BLE001
        # сюда попадать не должны, но если попали — текст, а не 500
        log.exception("окно выбора папки упало")
        return {"ok": False, "folder": "", "field": body.field,
                "reason": f"окно выбора папки сломалось: {str(exc)[:160]}"}
    finally:
        _PICK_LOCK.release()

    if not chosen:
        return {"ok": False, "folder": "", "field": body.field,
                "reason": why or "окно закрыто без выбора"}

    folder = folder_picker.normalize(chosen)
    try:
        target = Path(folder).resolve()
    except OSError as exc:
        return {"ok": False, "folder": "", "field": body.field,
                "reason": f"путь не разобрался: {str(exc)[:140]}"}
    if not target.is_dir():
        return {"ok": False, "folder": "", "field": body.field,
                "reason": f"папка не найдена: {folder}"}

    chosen = str(target)
    if body.field and body.field != "creatives_folder":
        # выбор для конкретного поля пресета: сохраняет его сам фронт,
        # но общий путь для импорта обновляем, чтобы «папка по умолчанию»
        # вела туда, где человек реально работает
        store.set_setting("creatives_folder", chosen)
    else:
        store.set_setting("creatives_folder", chosen)
    return {"ok": True, "folder": chosen, "field": body.field}


def _import_one(path: Path, known: set, known_paths: set) -> tuple[str, str]:
    """Импорт одного файла. Возвращает (имя, 'added'|'dup'|'skip:причина')."""
    if not path.is_file() or path.suffix.lower() not in VIDEO_EXT:
        return path.name, "skip:не видео"
    if str(path.resolve()) in known_paths:
        return path.name, "dup"
    try:
        h = media.file_hash(path)
        if h in known:
            return path.name, "dup"
        metadata = _probe_creative_metadata(path, format_label="reels")
        cid = store.add_creative(path.name, str(path), h, "", **metadata)
    except Exception as exc:  # noqa: BLE001
        return path.name, f"skip:{str(exc)[:60]}"
    if not cid:
        return path.name, "skip:не записался в библиотеку"
    known.add(h)
    known_paths.add(str(path.resolve()))
    return path.name, "added"


def _known_sets() -> tuple[set, set]:
    rows = store.creatives()
    return ({c["file_hash"] for c in rows},
            {str(Path(c["path"]).resolve()) for c in rows})


@app.get("/api/creatives/list-folder")
def list_folder(folder: str = ""):
    """Быстро перечислить ролики в папке — без чтения содержимого."""
    target = (folder or store.setting("creatives_folder", "")).strip()
    if not target:
        raise HTTPException(400, "папка не выбрана")
    src = Path(os.path.expandvars(os.path.expanduser(target))).resolve()
    if not src.is_dir():
        raise HTTPException(400, f"папка не найдена: {src}")
    store.set_setting("creatives_folder", str(src))
    files = []
    try:
        with os.scandir(src) as it:
            for e in it:
                try:
                    if e.is_file() and Path(e.name).suffix.lower() in VIDEO_EXT:
                        st = e.stat()
                        files.append({"name": e.name, "path": e.path,
                                      "size_mb": round(st.st_size / 1048576, 1)})
                except OSError:
                    continue
    except PermissionError:
        raise HTTPException(400, f"нет доступа к папке: {src}")
    files.sort(key=lambda x: x["name"].lower())
    return {"folder": str(src), "files": files, "count": len(files)}


@app.post("/api/creatives/import-one")
def import_one(path: str = Form(...)):
    """Добавить ровно один файл — интерфейс зовёт по разу на каждый ролик."""
    p = Path(os.path.expandvars(os.path.expanduser(path))).resolve()
    if not p.is_file():
        raise HTTPException(400, "файл не найден")
    known, known_paths = _known_sets()
    name, status = _import_one(p, known, known_paths)
    return {"name": name, "status": status}


def _store_uploaded(path: Path, folder_name: str = "") -> str | None:
    """Добавить готовый файл в библиотеку. Возвращает id или None."""
    if not path.is_file() or path.suffix.lower() not in VIDEO_EXT:
        return None
    h = media.file_hash(path)
    metadata = _probe_creative_metadata(path, format_label="reels")
    return store.add_creative(path.name, str(path), h, "", **metadata)


@app.post("/api/creatives/import")
def import_from_folder(folder: str = ""):
    """Импорт всех роликов из папки — или только выбранных файлов."""
    target = (folder or store.setting("creatives_folder", "")).strip()
    if not target:
        raise HTTPException(400, "папка не выбрана")
    src = Path(os.path.expandvars(os.path.expanduser(target))).resolve()
    if not src.is_dir():
        raise HTTPException(400, f"папка не найдена: {src}")
    files = sorted(f for f in src.iterdir()
                   if f.is_file() and f.suffix.lower() in VIDEO_EXT)
    known = {c["file_hash"] for c in store.creatives()}
    known_paths = {str(Path(c["path"]).resolve()) for c in store.creatives()}
    added, skipped = [], []
    for f in files:
        if str(f.resolve()) in known_paths:
            skipped.append(f.name)
            continue
        h = media.file_hash(f)
        if h in known:
            skipped.append(f"{f.name} (уже есть)")
            continue
        metadata = _probe_creative_metadata(f, format_label="reels")
        cid = store.add_creative(f.name, str(f), h, "", **metadata)
        if cid:
            added.append(f.name)
            known.add(h)
        else:
            skipped.append(f.name)
    store.set_setting("creatives_folder", str(src))
    store.step(None, f"из папки взято роликов: {len(added)}"
                     + (f", пропущено {len(skipped)}" if skipped else ""),
               stage="creatives")
    return {"folder": str(src), "added": added, "skipped": skipped,
            "total": len(store.creatives())}


# Браузерный запасной путь: пользователь выбирает файлы, они приходят сюда.
@app.post("/api/creatives/import-upload")
async def import_uploaded(files: list[UploadFile] = File(...),
                          paths: str = Form("")):
    """Файлы, выбранные через окно браузера, кладём в папку креативов."""
    dest_root = Path(store.setting("creatives_folder", "") or
                     DATA_DIR / "creatives")
    dest_root.mkdir(parents=True, exist_ok=True)
    names = [n for n in paths.split("|") if n]
    added, skipped = [], []
    for i, up in enumerate(files):
        base = names[i] if i < len(names) else (up.filename or f"video{i}.mp4")
        name = Path(str(base).replace("\\", "/")).name or f"video{i}.mp4"
        if Path(name).suffix.lower() not in VIDEO_EXT:
            skipped.append(f"{name}: не видео")
            continue
        dest = dest_root / name
        k = 1
        while dest.exists():
            dest = dest_root / f"{Path(name).stem}_{k}{Path(name).suffix}"
            k += 1
        size = 0
        try:
            with dest.open("wb") as out:
                while chunk := await up.read(4 << 20):
                    out.write(chunk)
                    size += len(chunk)
            if size == 0:
                dest.unlink(missing_ok=True)
                skipped.append(f"{name}: пустой файл")
                continue
            cid = _store_uploaded(dest)
            (added if cid else skipped).append(dest.name)
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{name}: {str(exc)[:60]}")
    store.step(None, f"через окно выбора добавлено роликов: {len(added)}",
               stage="creatives")
    return {"folder": str(dest_root), "added": added, "skipped": skipped,
            "total": len(store.creatives())}


# ---------------- куки ----------------

def _purge_sessions_for(login: str) -> None:
    """Убрать файлы сессии на диске перед первым обращением к аккаунту.

    Общая точка для всех путей добавления/правки: импорт одного аккаунта,
    массовый импорт, список, окно «Изменить». Ошибка здесь не критична —
    лучше лишний старый файл, чем упавший импорт.
    """
    try:
        from .session_files import purge_login_sessions
        purge_login_sessions(str(login or "").strip())
    except Exception as exc:  # noqa: BLE001
        log.warning("очистка кэша сессии %s: %s", login, exc)


def _ios_session_fields(raw: str) -> dict:
    """
    Разбор строки iOS-сессии (Base64 / Bearer IGT:2) в поля аккаунта.

    Та же логика, что и при добавлении аккаунта, но для окна «Изменить»:
    иначе iOS-аккаунту нельзя было подсунуть новую сессию — строка
    воспринималась как веб-куки и оседала в колонке `cookies`, которую
    нативный iOS-клиент не читает вовсе. Возвращает пустой dict, если
    строка — не iOS-дамп (значит, это обычные веб-куки).
    """
    from . import ios_session as iossess
    dump = iossess.decode_dump(raw)
    token = dump.get("token") or iossess.extract_token(raw)
    if not token:
        return {}
    dev_full = iossess.device_from_dump(dump) if dump else {}
    dev = iossess.device_from_token(token)
    from . import device as devmod
    got = iossess.uuids_from_token(token)
    for key in iossess.UUID_KEYS:
        if dev_full.get(key) and not got.get(key):
            got[key] = dev_full[key]
    _dec = iossess.decode_token(token) or {}
    _ds = str(_dec.get("ds_user_id") or "")
    if _ds:
        got, _ = devmod.ensure_deterministic(devmod.dump(got), _ds)
    ok, why = iossess.status_for_ios(raw)
    return {
        "ios_token": token,
        "ios_model": dev_full.get("model") or dev.get("model", ""),
        "ios_version": dev_full.get("ios_version") or dev.get("ios_version", ""),
        "uuids": devmod.dump(got) if got else "",
        "ios_device_json": json.dumps(dev_full, ensure_ascii=False),
        "ios_ua_json": json.dumps(iossess.ua_from_dump(dump) or {},
                                  ensure_ascii=False),
        "ios_app_json": json.dumps(iossess.app_from_dump(dump) or {},
                                   ensure_ascii=False),
        "ios_meta_json": json.dumps(iossess.session_from_dump(dump) or {},
                                    ensure_ascii=False),
        "status": "" if ok else "login_required",
        "status_detail": ("" if ok else
                          (why or "Нужна iOS-сессия (Base64 / Bearer IGT:2)")),
        "cookies": "", "password": "", "totp_secret": "",
        "auth_mode": "cookies",
    }


@app.post("/api/accounts/{aid}/cookies")
def set_cookies(aid: int, body: CookiesIn):
    from .cookies import parse, summary, CookieError
    from . import ios_session as iossess
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    if not body.cookies.strip():
        store.update_account(aid, cookies="")
        return {"ok": True, "cleared": True}
    raw = body.cookies
    # iOS-аккаунт: строка сессии (Base64 / Bearer IGT:2) кладётся в
    # ios_token и блоки дампа, а не в веб-куки.
    if (acc.get("platform") or "ios").lower() == "ios" and (
            iossess.extract_token(raw) or iossess.decode_dump(raw)):
        fields = _ios_session_fields(raw)
        if fields:
            store.update_account(aid, **fields)
            try:
                from .session_files import purge_account_sessions
                purge_account_sessions(store.account(aid))
            except Exception as exc:  # noqa: BLE001
                log.warning("очистка кэша сессии после смены сессии: %s", exc)
            return {"ok": True, "ios_session": True,
                    "ios_model": fields["ios_model"],
                    "status_detail": fields["status_detail"]}
    try:
        jar = parse(raw)
    except CookieError as exc:
        raise HTTPException(400, str(exc)) from exc
    info = summary(jar)
    if not info["valid"]:
        raise HTTPException(400, info["message"])
    store.update_account(aid, cookies=raw)
    # старая сессия может конфликтовать с новыми куками — убираем ВСЕ файлы
    # сессии аккаунта (session.json, device.json, кэш устройства), а не
    # только session.json: иначе device.json доносит старый device_id.
    try:
        from .session_files import purge_account_sessions
        purge_account_sessions(store.account(aid))
    except Exception as exc:  # noqa: BLE001
        log.warning("очистка кэша сессии после смены кук: %s", exc)
    return {"ok": True, **info}


class CookiesCheckIn(BaseModel):
    """Предпроверка сессии ДО добавления аккаунта."""
    cookies: str
    proxy: str = ""


def _ios_session_precheck(raw: str, proxy: str = "") -> dict:
    """
    Предпроверка iOS-сессии (Base64 / Bearer IGT:2) до добавления аккаунта.

    Проверяются две вещи:

      1. сессия разбирается — есть токен и поля sessionid/ds_user_id;
      2. для неё применится РОВНО iOS-транспорт: `tls_applied: "ios"`,
         а не `normal`.

    Зачем второй пункт. Предпроверка кук раньше только разбирала строку и
    никак не касалась транспорта, поэтому отчёт мог остаться с
    `tls_applied: normal` — то есть сессия проверялась бы без отпечатка
    Safari iOS. Здесь используется тот же NativeIosClient и iOS-TLS, что
    в движке. Strict fingerprint не включаем: предпроверка также принимает
    token-only сессии, а выбор «из сессии» ещё не сделан; ApiEngine включает
    strict при явном выборе этого профиля.

    Сеть не используется: у добавляемого аккаунта ещё нет прокси, а цель —
    убедиться, что сессия разбирается и что для неё применится iOS-TLS.
    `ensure_transport` только проверяет/ставит транспорт и ничего не
    запрашивает. Файл сессии — временный, в TMP_DIR, и удаляется сразу.
    """
    from . import ios_session as iossess

    out = {"valid": False, "count": 0, "tls_applied": "",
           "ios_session": False, "message": ""}
    token = iossess.extract_token(raw) or \
        (iossess.decode_dump(raw) or {}).get("token", "")
    if not token:
        out["message"] = ("это не iOS-сессия: нужен Base64-дамп или "
                          "Bearer IGT:2")
        return out
    out["ios_session"] = True
    ok, why = iossess.status_for_ios(raw)
    if not ok:
        out["message"] = why or "Нужна iOS-сессия (Base64 / Bearer IGT:2)"
        return out

    fields = _ios_session_fields(raw)
    account = {"id": 0, "name": "precheck", "username": "precheck",
               "platform": "ios"}
    account.update(fields)
    session_file = TMP_DIR / "precheck" / (
        f"precheck-{abs(hash(raw)) % 10 ** 10}.json")
    cl = None
    try:
        from .tls import NativeIosClient, ensure_transport
        session_file.parent.mkdir(parents=True, exist_ok=True)
        # Прокси у нового аккаунта ещё нет: IosSession требует непустой
        # адрес только чтобы не уйти в прямой выход, соединения он не
        # создаёт. Подставляем заведомо недоступный локальный адрес.
        cl = NativeIosClient(session_file, account,
                             proxy=(proxy or "http://127.0.0.1:1"))
        applied = ensure_transport(cl)
        out["tls_applied"] = "ios" if applied else "normal"
        out["valid"] = bool(applied)
        if not applied:
            out["message"] = ("не удалось применить iOS-TLS: транспорт "
                              "недоступен (curl_cffi / профиль Safari iOS)")
    except Exception as exc:  # noqa: BLE001
        out["tls_applied"] = "normal"
        out["message"] = f"предпроверка не удалась: {exc}"
    finally:
        if cl is not None:
            try:
                cl.private.close()
            except Exception as exc:  # noqa: BLE001
                log.debug("не закрылся временный TLS-клиент: %s", exc)
        try:
            if session_file.exists():
                session_file.unlink()
            # пустую папку предпроверки тоже убираем — в TMP_DIR не должно
            # оставаться каталогов-сирот
            session_file.parent.rmdir()
        except OSError as exc:
            log.debug("временная сессия %s не очищена: %s", session_file, exc)
    return out


def _validate_cookies_raw(raw: str) -> dict:
    from .cookies import parse, summary, CookieError
    try:
        return summary(parse(raw))
    except CookieError as exc:
        return {"valid": False, "message": str(exc), "count": 0}


@app.post("/api/accounts/check-cookies")
def check_cookies(body: CookiesCheckIn):
    """
    Предпроверка сессии перед добавлением аккаунта.

    Для iOS-сессии (Base64 / Bearer IGT:2) отвечает ещё и тем, какой
    TLS-профиль будет применён: `tls_applied: "ios"`. Для веб-кук —
    обычный разбор (`/api/cookies/validate`).
    """
    from . import ios_session as iossess
    raw = (body.cookies or "").strip()
    if not raw:
        return {"valid": False, "count": 0, "tls_applied": "",
                "ios_session": False, "message": "вставь куки или сессию"}
    if iossess.extract_token(raw) or iossess.decode_dump(raw).get("token"):
        return _ios_session_precheck(raw, body.proxy)
    out = _validate_cookies_raw(raw)
    out["ios_session"] = False
    return out


@app.post("/api/cookies/validate")
def validate_cookies(body: CookiesIn):
    return _validate_cookies_raw(body.cookies)


@app.post("/api/accounts/{aid}/reset-session")
def reset_session(aid: int):
    """
    «Сбросить кэш сессии»: удалить файлы сессии с диска + статус «Не проверен».

    Нужно, когда сессия на диске расходится с базой (аккаунт подхватил чужой
    session.json после переимпорта) или когда Instagram отвечает
    login_required, а в базе лежит рабочий токен: сброс заставляет движок
    войти заново, а статус честно показывает, что аккаунт ещё не проверяли.
    """
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    removed = []
    try:
        from .session_files import purge_account_sessions
        # remove_root=True: чистим и саму папку аккаунта в sessions/. Раньше
        # оставались пустые каталоги-сироты (browser/, пустые вложенные),
        # и при следующем импорте сессия могла «подхватить» мусорный
        # session.json. Сами файлы сессии в %LOCALAPPDATA%\KRAKEN\sessions —
        # временные; исходная iOS-сессия хранится в базе.
        removed = purge_account_sessions(acc, remove_root=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("сброс кэша сессии %s: %s", aid, exc)
    store.update_account(aid, status="new", status_detail="",
                         cooldown_until=0)
    store.log(aid, "info", "кэш сессии сброшен"
                           + (f" (удалено файлов: {len(removed)})" if removed
                              else ""))
    return {"ok": True, "removed": len(removed)}


@app.post("/api/logs/open-folder")
def open_logs_folder():
    """Открыть папку логов в Проводнике/файловом менеджере."""
    import platform
    import subprocess
    folder = DATA_DIR / "logs"
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise HTTPException(500, f"нет папки логов: {exc}") from exc
    system = platform.system().lower()
    try:
        if system == "windows":
            os.startfile(str(folder))  # type: ignore[attr-defined]
        elif system == "darwin":
            subprocess.run(["open", str(folder)],
                           **no_console_kwargs(check=False))
        else:
            subprocess.run(["xdg-open", str(folder)],
                           **no_console_kwargs(check=False))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"не открылось: {exc}") from exc
    return {"ok": True, "folder": str(folder)}


# ---------------- 2FA ----------------

@app.post("/api/accounts/{aid}/totp")
def set_totp(aid: int, body: TotpIn):
    from .totp import validate_secret, clean_secret
    if not store.account(aid):
        raise HTTPException(404, "нет аккаунта")
    if not body.secret.strip():
        store.update_account(aid, totp_secret="")
        return {"ok": True, "cleared": True}
    if not validate_secret(body.secret):
        raise HTTPException(400, "секрет не похож на base32 TOTP (минимум 16 символов)")
    store.update_account(aid, totp_secret=clean_secret(body.secret))
    return {"ok": True, "secret_clean": clean_secret(body.secret)}


@app.post("/api/accounts/{aid}/totp/test")
async def test_totp(aid: int):
    return await asyncio.to_thread(_sync_test_totp, aid)


def _sync_test_totp(aid: int):
    from .totp import preview
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    if not acc.get("totp_secret"):
        raise HTTPException(400, "2FA-секрет не задан")
    return preview(acc["totp_secret"], mode=store.setting("totp_mode", "local"),
                   service=store.setting("totp_service", "2fa.live"),
                   custom_url=store.setting("totp_custom_url", ""),
                   api_key=store.setting("totp_api_key", ""),
                   proxy_dsn=acc.get("proxy_dsn"))


@app.post("/api/totp/preview")
def totp_preview(body: TotpIn):
    from .totp import preview, validate_secret
    if not validate_secret(body.secret):
        return {"code": "", "error": "секрет не base32", "remaining": 0}
    return preview(body.secret, mode=store.setting("totp_mode", "local"),
                   service=store.setting("totp_service", "2fa.live"),
                   custom_url=store.setting("totp_custom_url", ""),
                   api_key=store.setting("totp_api_key", ""))


# ---------------- массовая проверка ----------------

class AccCheckIn(BaseModel):
    proxy_list_id: int = 0      # ID списка при proxy_source=list
    proxy_source: str = "list"  # list | proxy9 (сохранённые) | all


def _proxies_for_check(body: AccCheckIn | None) -> list[str]:
    """Прокси для проверки аккаунтов. Пусто → проверять нельзя."""
    body = body or AccCheckIn()
    source = str(getattr(body, "proxy_source", "list") or "list")
    source = source.strip().lower()
    try:
        list_id = int(getattr(body, "proxy_list_id", 0) or 0)
    except (TypeError, ValueError):
        return []

    if source == "proxy9":
        # Автозаказ здесь не запускается: берём только уже сохранённые,
        # включённые и доступные прокси 9proxy. ID списка не применим.
        if list_id != 0:
            return []
        return [p["dsn"] for p in store.proxies(only_enabled=True)
                if p.get("dsn") and p.get("status") != "bad"
                and (p.get("provider") or "").strip().lower() == "9proxy"]
    if source == "list":
        if list_id <= 0:
            return []
        return [p["dsn"] for p in store.proxies(only_enabled=True)
                if int(p.get("list_id") or 0) == list_id
                and p.get("dsn") and p.get("status") != "bad"]
    if source == "all":
        if list_id != 0:
            return []
        return _checker_proxies()
    return []


def _check_settings() -> dict:
    """Настройки движка для ЛЮБОЙ проверки аккаунта.

    Проверка всегда идёт с iPhone и iOS TLS: смена «железа» между заливом
    и проверкой выглядит как вход с чужого устройства.
    """
    base = dict(store.settings())
    base.update({
        "device_platform": "ios",
        # «session» = устройство из Base64-сессии аккаунта. При «auto»
        # проверялся случайный телефон из генератора (iPhone17,2 /
        # iOS 18.3), а не родной iPhone11,6 — прямой признак подмены.
        "ios_version": "session",
        "ig_version": "session",
        "tls_mode": "ios",
        "checker": True,
        # Резидентские прокси (niceproxy и подобные) отвечают не сразу:
        # установка туннеля занимает 2-8 секунд. Дефолтные 2-3 с рвут
        # соединение до ответа, и это выглядело как «сеть упала».
        "proxy_connect_timeout": 15,
        "request_timeout": 30,
    })
    return base


@app.post("/api/accounts/{aid}/check")
async def check_one_account(aid: int, body: AccCheckIn | None = None):
    """Проверка ОДНОГО аккаунта. Без прокси не запускается."""
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "нет аккаунта")
    session_failure = _session_fields_check_failure(acc)
    if session_failure:
        return session_failure
    proxies_dsn = _proxies_for_check(body)
    if not proxies_dsn:
        raise HTTPException(
            400, "Выбери пул прокси или автозаказ 9proxy. Проверка "
                 "с домашнего IP запрещена — аккаунт сразу уйдёт в "
                 "подозрительные.")

    result = await asyncio.to_thread(
        _sync_check_one, acc, proxies_dsn[0])
    return result


def _short_ck(text: str) -> str:
    """Текст для UI без служебных префиксов движка."""
    out = str(text or "")
    for prefix in ("[challenge] ", "[auth] ", "[session] "):
        if out.startswith(prefix):
            out = out[len(prefix):]
    low = out.lower()
    if "checkpoint_required" in low or "чекпоинт" in low:
        return "подтверди вход с телефона, потом проверь снова"
    return out[:200]


def _session_fields_check_failure(acc: dict) -> dict | None:
    """Return/persist a clear local failure before a network check starts."""
    valid, reason = account_session_fields(acc)
    if valid:
        return None
    detail = reason or "Нужна полная iOS-сессия (Base64 / Bearer IGT:2)."
    store.set_status(int(acc["id"]), "login_required", detail[:250])
    readiness = evaluate_account_readiness(store.account(int(acc["id"])) or acc)
    return {"ok": False, "error": detail, "kind": "session_fields",
            "status_label": "Требуется перевход", "cookies_valid": False,
            "readiness": readiness}


def _sync_check_one(acc: dict, proxy_dsn: str) -> dict:
    session_failure = _session_fields_check_failure(acc)
    if session_failure:
        return session_failure
    eng = make_engine(acc.get("engine", "api"), acc, DATA_DIR / "sessions",
                      proxy_dsn, _check_settings())
    # без колбэка шаги движка (TLS, устройство, прокси) в лог не попадают
    eng.on_step = lambda msg, stage="", level="info": store.step(
        acc["id"], msg, stage=stage, level=level)
    out = {"ok": False, "device": "", "tls": "", "proxy": ""}
    try:
        out["device"] = getattr(eng, "device_label", "")
        out["proxy"] = proxies.mask(proxy_dsn)
        eng.login()
        # tls_applied выставляется в _build(), т.е. ещё до сетевых запросов.
        # Читаем его и после login — чтобы в логе было видно и при ошибке сети.
        out["tls"] = getattr(eng, "tls_applied", "") or out["tls"]
        out["proxy"] = proxies.mask(proxy_dsn) or out["proxy"]
        info = None
        try:
            info = eng.account_info()
        except Exception as exc:  # noqa: BLE001
            log.debug("account_info при проверке аккаунта #%s недоступен: %s",
                      acc["id"], exc)
        saved = record_successful_account_check(
            store, acc,
            detail=f"проверка пройдена · {out['device']} · "
                   f"tls_applied: {out['tls']}",
            extra=({"followers": info.followers, "ig_user_id": info.user_id}
                   if info else {}))
        store.step(acc["id"],
                   f"проверка: устройство {out['device']} · "
                   f"прокси {out['proxy']} · tls_applied: {out['tls']}",
                   stage="check")
        out.update({"ok": True,
                    "username": getattr(info, "username", "") or acc["username"],
                    "followers": getattr(info, "followers", 0) if info else 0,
                    "readiness": evaluate_account_readiness(saved)})
        return out
    except Exception as exc:  # noqa: BLE001
        from .engines import ErrorKind
        from .engines.base import classify_exception
        classified = classify_exception(exc)
        kind = classified.kind
        short = str(classified.short or str(classified).split("\n")[0])
        # при сетевой ошибке устройство и TLS уже известны — показываем их
        out["tls"] = getattr(eng, "tls_applied", "") or out["tls"]

        # --- СЕТЬ/ПРОКСИ: это НЕ проблема аккаунта ---
        # Раньше любая ошибка ставила status="error", и живой аккаунт
        # выглядел битым из-за медленного резидентского прокси. Плюс в UI
        # выводилось «куки не подошли». Теперь:
        #   • статус аккаунта не меняем на битый;
        #   • в текст идёт точная причина с классом исключения;
        #   • куки помечаются невалидными ТОЛЬКО при отказе Instagram.
        # --- ответ пришёл, но не разобрался: аккаунт и куки НЕ виноваты ---
        # «Status 200: JSONDecodeError ... >>> '@2)lZ...'» — это сжатие
        # (zstd/br) или битый поток, а не невалидные куки. Статус аккаунта
        # не меняем, куки не помечаем.
        if kind == ErrorKind.PARSE:
            _raw = str(exc)
            for _p in ("[parse] ",):
                if _raw.startswith(_p):
                    _raw = _raw[len(_p):]
            detail = _raw[:250]
            store.step(acc["id"], detail, stage="check", level="error")
            store.log(acc["id"], "warn", detail)
            out.update({"ok": False, "error": detail, "kind": "parse",
                        "parse_error": True, "cookies_valid": None})
            return out

        # ── ПРОКСИ ОТКАЗАЛ В АВТОРИЗАЦИИ (407) ──
        # Отдельно от «сеть»: причина конкретная и известно, что делать.
        # Главное — НЕ ставить «Сессия истекла» и не трогать cookies_valid:
        # сессия Instagram цела, виноват адрес прокси.
        if kind == ErrorKind.PROXY:
            _raw = str(exc)
            for _p in ("[proxy] ",):
                if _raw.startswith(_p):
                    _raw = _raw[len(_p):]
            detail = f"Прокси отказал (407): {_raw[:230]}"
            store.step(acc["id"], detail, stage="check", level="warn")
            store.log(acc["id"], "warn", detail)
            out.update({"ok": False, "error": detail, "kind": "proxy",
                        "proxy_error": True, "proxy_auth": True,
                        "status_label": "Прокси 407",
                        "cookies_valid": None})   # сессия не протухла
            return out

        if kind == ErrorKind.NETWORK:
            # текст EngineError уже начинается с «Ошибка прокси/сети:» —
            # не дублируем префикс в UI
            _raw = str(exc)
            for _p in ("[network] ", "Ошибка прокси/сети: "):
                if _raw.startswith(_p):
                    _raw = _raw[len(_p):]
            detail = f"Ошибка прокси/сети: {_raw[:250]}"
            store.step(acc["id"], detail, stage="check", level="error")
            store.log(acc["id"], "warn", detail)
            out.update({"ok": False, "error": detail,
                        "kind": "network", "proxy_error": True,
                        "cookies_valid": None})   # состояние кук НЕ меняем
            return out

        if kind == ErrorKind.BANNED:
            detail = str(classified)
            store.set_status(acc["id"], "banned", detail[:250])
            try:
                store.mark_exhausted(acc["id"], False)
            except Exception as exc:  # noqa: BLE001
                log.debug("сброс бейджа «отработан» у забаненного аккаунта: %s",
                          exc)
            store.step(acc["id"], detail, stage="check", level="error")
            out.update({"ok": False, "error": detail, "kind": "banned",
                        "banned": True, "status_label": "Забанен",
                        "cookies_valid": None})
            return out

        # ── ЧЕКПОИНТ: это НЕ «сессия истекла» и НЕ поломка ──
        # checkpoint_required означает «Instagram просит подтвердить
        # вход с телефона». Аккаунт и сессия ЖИВЫЕ: статус ставим
        # «чекпоинт», куки не обвиняем, повторную iOS-сессию не требуем.
        if kind == ErrorKind.CHALLENGE:
            detail = f"Чекпоинт (checkpoint_required): {_short_ck(short)}"
            store.set_status(acc["id"], "checkpoint", detail[:250])
            store.step(acc["id"], detail, stage="check", level="warn")
            out.update({"ok": False, "error": detail, "kind": "challenge",
                        "checkpoint": True, "status_label": "Чекпоинт",
                        "cookies_valid": None})   # сессия не протухла
            return out

        # ── сессия действительно истекла (явный login_required) ──
        if kind == ErrorKind.SESSION:
            store.set_status(acc["id"], "login_required",
                             f"Сессия истекла: {short}"[:250])
            out.update({"ok": False, "error": short, "kind": "session",
                        "status_label": "Требуется перевход",
                        "cookies_valid": False,
                        "readiness": evaluate_account_readiness(
                            store.account(acc["id"]) or acc)})
            return out

        if kind == ErrorKind.UNKNOWN and re.search(r"\b400\b", str(exc)):
            detail = short or "HTTP 400: некорректный запрос"
            store.step(acc["id"], detail, stage="check", level="error")
            store.log(acc["id"], "warn", detail)
            out.update({"ok": False, "error": detail, "kind": "request",
                        "status_label": "Ошибка запроса",
                        "cookies_valid": None})
            return out

        store.set_status(acc["id"], "error", f"проверка: {short}"[:250])
        out.update({"ok": False, "error": short,
                    "kind": kind.value if kind is not None else "",
                    "cookies_valid": (False if kind == ErrorKind.AUTH else None)})
        return out
    finally:
        try:
            eng.close()
        except Exception as exc:  # noqa: BLE001
            log.debug("движок проверки аккаунта #%s не закрылся: %s",
                      acc.get("id"), exc)


@app.post("/api/accounts/check-all")
async def check_all_accounts(body: AccCheckIn | None = None):
    return await asyncio.to_thread(_sync_check_all_accounts, body)


def _sync_check_all_accounts(body: AccCheckIn | None = None):
    if not _proxies_for_check(body):
        raise HTTPException(
            400, "Выбери пул прокси или автозаказ 9proxy. Массовая проверка "
                 "с домашнего IP запрещена.")

    def _run():
        proxies_dsn = _proxies_for_check(body)
        for i, acc in enumerate(store.accounts(only_enabled=True)):
            if _session_fields_check_failure(acc):
                continue
            # прокси по кругу: аккаунт никогда не выходит с IP машины
            px = proxies_dsn[i % len(proxies_dsn)] if proxies_dsn else ""
            eng = make_engine(acc.get("engine", "api"), acc, DATA_DIR / "sessions",
                              px, _check_settings())
            try:
                eng.login()
                info = None
                try:
                    info = eng.account_info()
                except Exception as exc:  # noqa: BLE001
                    log.debug("account_info для аккаунта #%s недоступен: %s",
                              acc["id"], exc)
                dev = getattr(eng, "device_label", "")
                tls = getattr(eng, "tls_applied", "")
                record_successful_account_check(
                    store, acc,
                    detail=f"проверка пройдена · {dev} · tls_applied: {tls}",
                    extra=({"followers": info.followers,
                            "ig_user_id": info.user_id} if info else {}))
            except Exception as exc:  # noqa: BLE001
                from .engines import ErrorKind as _EK
                from .engines.api_engine import _is_checkpoint as _is_ck
                from .engines.base import classify_exception as _classify
                classified = _classify(exc)
                kind = classified.kind
                short = classified.short or str(classified).split("\n")[0]

                if kind == _EK.BANNED:
                    store.set_status(acc["id"], "banned",
                                     str(classified)[:250])
                    try:
                        store.mark_exhausted(acc["id"], False)
                    except Exception as mark_exc:  # noqa: BLE001
                        log.debug("сброс бейджа «отработан» у забаненного "
                                  "аккаунта: %s", mark_exc)
                    continue

                if kind == _EK.SESSION:
                    store.set_status(
                        acc["id"], "login_required",
                        f"Сессия истекла (login_required): {short}"[:250])
                    continue

                # ЧЕКПОИНТ ≠ поломка: аккаунт живой, нужен вход с телефона.
                # Статус «checkpoint», аккаунт НЕ выключаем.
                if kind == _EK.CHALLENGE or _is_ck(short):
                    store.set_status(
                        acc["id"], "checkpoint",
                        "Чекпоинт (checkpoint_required): подтверди вход "
                        "с телефона, потом проверь снова")
                    continue

                store.set_status(acc["id"], "error", f"проверка: {short}"[:250])
                if kind is not None and kind.value == "login_delay":
                    # Instagram просит подождать — аккаунт НЕ выключаем и
                    # НЕ продолжаем: каждая следующая попытка с того же IP
                    # продлевает блокировку. Ставим паузу и выходим из цикла.
                    store.cooldown(acc["id"], 30)
                    store.set_status(acc["id"], "pause",
                                     "проверка остановлена: Instagram просит "
                                     "подождать 10–30 мин")
                    break
                # auto_disable_dead — только для настоящей смерти входа.
                # «challenge» отсюда убран: чекпоинт лечится подтверждением
                # входа, а не выключением аккаунта.
                if store.sbool("auto_disable_dead") and kind and \
                        kind.value == "auth":
                    store.update_account(acc["id"], enabled=0)
            finally:
                eng.close()
            # пауза между аккаунтами: 2с — это 20 входов в минуту с одного IP,
            # Instagram такое режет. 8–15с выглядят как живой человек.
            time.sleep(random.uniform(8, 15))
    threading.Thread(target=_run, daemon=True).start()
    return {"started": True, "count": len(store.accounts(only_enabled=True))}


# ---------------- пресеты ----------------

PRESET_ROOT = DATA_DIR / "storage" / "presets"
PRESET_ROOT.mkdir(parents=True, exist_ok=True)


class PresetIn(BaseModel):
    name: str = ""
    media_type: str = "reels"
    posts_per_acc: int = 4
    files_per_acc: int = 0
    pause_min: int = 240
    pause_max: int = 420
    caption: str = ""
    caption_on: int = 1
    delete_used: int = 0
    cover_on: int = 0
    covers_per_acc: int = 0
    delete_covers: int = 0
    uniq_on: int = 1
    uniq_policy: str = "always"
    # встроенная уникализация ffmpeg
    uniq_mode: str = "builtin"
    uniq_meta: int = 1
    uniq_noise: int = 1
    uniq_color: int = 1
    uniq_rgbshift: int = 1
    warmup_on: int = 1
    # новые поля: пресет указывает на папки на диске
    video_folder: str = ""
    intro_on: int = 0
    intro_folder: str = ""
    cover_folder: str = ""
    story_folder: str = ""
    # фото-посты и карусели: своя папка + число слайдов
    photo_folder: str = ""
    slides_count: int = 1
    # подложка и оверлей — дополнительные параметры FFmpeg
    bg_folder: str = ""
    # параметры подложки (рамка вокруг ролика)
    bg_on: int = 0
    bg_scale: int = 90          # масштаб ролика поверх фона, 85–95%
    bg_blur: int = 26           # размытие фона, 0–50
    bg_dark: int = 10           # затемнение фона, 0–50%
    # статический оверлей: размер, позиция и прозрачность фиксированы
    overlay_folder: str = ""
    overlay_on: int = 1
    overlay_opacity: int = 25  # 0–100%
    overlay_scale: int = 100    # 5–200%
    overlay_pos: str = "center"  # center | full | custom
    overlay_x: int = 0
    overlay_y: int = 0
    # отдельные слои уникализации
    uniq_rotate: int = 1
    uniq_speed: int = 1
    uniq_audio: int = 1
    delete_bg_used: int = 0
    delete_overlay_used: int = 0
    # явный тумблер обложек: единственный выключатель кастомного превью
    cover_enabled: int = 0
    shuffle_files: int = 0
    show_in_grid: int = 1
    warmup_posts: int = 5
    warmup_like: int = 50
    warmup_pause_min: int = 3
    warmup_pause_max: int = 8
    # карточка «Прогрев»: единый нативный iOS Reels-сценарий
    warmup_mode: str = "reels"
    warmup_source: str = "reels"
    warmup_tags: str = ""
    warmup_posts_min: int = 3
    warmup_posts_max: int = 7
    warmup_view_min: int = 4
    warmup_view_max: int = 10
    # пост-действия: сохранить в Избранное / скопировать ссылку
    post_save: int = 1
    post_share: int = 0
    # банк тегов
    tags_on: int = 1
    tags_mode: str = "random"        # random | queue
    tags_phrase: int = 1
    tags_norepeat: int = 1
    tags_position: str = "append"
    # ---------- Сторис и Актуальное (Highlights) ----------
    stories_on: int = 0
    stories_count: int = 1
    story_delete_used: int = 0
    story_uniq: int = 0
    story_order: str = "after"       # after | before | only
    story_links: str = ""
    story_link_on: int = 1
    story_link_text: str = ""
    story_link_count: int = 1
    story_highlight_on: int = 1
    story_highlight_name: str = ""
    story_cover_folder: str = ""
    # ---------- Упаковка и очистка профиля ----------
    clean_on: int = 0
    clean_posts: int = 0
    clean_posts_limit: int = 30
    clean_stories: int = 0
    avatar_on: int = 0
    avatar_folder: str = ""
    avatar_delete_used: int = 0
    profile_name_on: int = 0
    profile_name_template: str = ""
    bio_mode: str = "template"       # template | csv
    bio_on: int = 0
    bio_template: str = ""
    # ---------- первый комментарий (CTA) ----------
    cta_on: int = 0
    cta_text: str = ""
    # ================== Волна 6 ==================
    # тип пресета: content | sniper | farm | follow
    preset_type: str = "content"
    # ссылка в шапке профиля
    bio_link_on: int = 0
    bio_link_source: str = "csv"      # csv | preset
    bio_link_urls: str = ""
    bio_link_title: str = ""
    # перевод в профессиональный аккаунт (по умолчанию ВЫКЛ)
    pro_on: int = 0
    pro_type: str = "creator"         # creator | business
    pro_category: str = "Digital Creator"
    # формат публикации
    post_format: str = "reels"        # reels | photo | carousel
    carousel_min: int = 2
    carousel_max: int = 5
    carousel_order: str = "random"    # random | sequential
    photo_uniq: int = 1
    photo_delete_used: int = 0
    # геометки
    geo_on: int = 0
    geo_locations: str = ""
    # ---------- Снайпер ----------
    sn_mode: str = "fresh"            # fresh | posts
    sn_targets: str = ""
    sn_posts: str = ""
    sn_posts_per_target: int = 1
    sn_texts: str = ""
    sn_count_min: int = 3
    sn_count_max: int = 7
    sn_pause_min: int = 45
    sn_pause_max: int = 120
    sn_like_on: int = 1
    sn_like_chance: int = 60
    sn_nodup_farm: int = 1
    # ---------- Автономный фарм ----------
    farm_feed: int = 1
    farm_reels: int = 1
    farm_tags_on: int = 0
    farm_tags: str = ""
    farm_posts_min: int = 15
    farm_posts_max: int = 30
    farm_view_min: int = 4
    farm_view_max: int = 12
    farm_like: int = 30
    farm_save: int = 10
    farm_comment: int = 0
    farm_comment_texts: str = ""
    farm_pause_min: int = 8
    farm_pause_max: int = 25
    # ---------- Массфолловинг ----------
    fl_mode: str = "list"             # list | audience | unfollow
    fl_targets: str = ""
    fl_donors: str = ""
    fl_source: str = "followers"      # followers | likers
    fl_unfollow_mode: str = "ours"    # ours | nonmutual | all
    fl_whitelist: str = ""
    fl_prewarm_on: int = 0
    fl_prewarm_chance: int = 50
    fl_count_min: int = 5
    fl_count_max: int = 15
    fl_daily_limit: int = 25
    fl_pause_min: int = 45
    fl_pause_max: int = 110


def _preset_fields(body: PresetIn) -> dict:
    # Partial preset updates assign raw values after model construction, so
    # integer flags may still arrive here as strings such as "0".
    from .presets import flag_is_on

    # границы прогрева: максимум не может быть меньше минимума,
    # иначе движок получит пустой диапазон
    _wpmin = max(0, int(body.warmup_posts_min or 0))
    _wpmax = max(0, int(body.warmup_posts_max or 0))
    if _wpmax < _wpmin:
        _wpmax = _wpmin
    _wvmin = max(1, int(body.warmup_view_min or 1))
    _wvmax = max(1, int(body.warmup_view_max or 1))
    if _wvmax < _wvmin:
        _wvmax = _wvmin
    return {
        "media_type": body.media_type or "reels",
        "posts_per_acc": max(1, int(body.posts_per_acc or 1)),
        "files_per_acc": max(0, int(body.files_per_acc or 0)),
        "pause_min": max(1, int(body.pause_min or 50)),
        "pause_max": max(1, int(body.pause_max or 280)),
        "caption": body.caption or "",
        "caption_on": 1 if body.caption_on else 0,
        "delete_used": 1 if body.delete_used else 0,
        "covers_per_acc": max(0, int(body.covers_per_acc or 0)),
        "delete_covers": 1 if body.delete_covers else 0,
        "uniq_on": 1 if flag_is_on(body.uniq_on) else 0,
        "uniq_policy": body.uniq_policy or "always",
        "uniq_mode": body.uniq_mode if body.uniq_mode in (
            "builtin", "command", "python") else "builtin",
        "uniq_meta": 1 if flag_is_on(body.uniq_meta) else 0,
        "uniq_noise": 1 if flag_is_on(body.uniq_noise) else 0,
        "uniq_color": 1 if flag_is_on(body.uniq_color) else 0,
        "uniq_rgbshift": 1 if flag_is_on(body.uniq_rgbshift) else 0,
        "warmup_on": 1 if body.warmup_on else 0,
        "video_folder": (body.video_folder or "").strip(),
        "intro_on": 1 if flag_is_on(body.intro_on) else 0,
        "intro_folder": (body.intro_folder or "").strip(),
        "cover_folder": (body.cover_folder or "").strip(),
        "story_folder": (body.story_folder or "").strip(),
        # фото-посты/карусели — своя папка, чтобы видео и фото не смешивались
        "photo_folder": (body.photo_folder or "").strip(),
        "slides_count": max(1, min(10, int(body.slides_count or 1))),
        # подложка 9:16
        "bg_folder": (body.bg_folder or "").strip(),
        # --- подложка 9:16 ---
        # Тумблер уважаем всегда. Раньше здесь стояло «без папки в ЭТОМ
        # ЖЕ запросе подложку не включать», и PUT одного bg_on=1
        # возвращал 0, если интерфейс не прислал bg_folder тем же телом.
        # Проверка «есть ли папка» уже сделана в эндпоинте превью и в
        # воркере (там с предупреждением в лог), дублировать её здесь и
        # молча гаснуть тумблером нельзя.
        "bg_on": 1 if flag_is_on(body.bg_on) else 0,
        "bg_scale": max(85, min(95, int(body.bg_scale or 90))),
        "bg_blur": max(0, min(50, int(body.bg_blur if body.bg_blur is not None else 26))),
        "bg_dark": max(0, min(50, int(body.bg_dark if body.bg_dark is not None else 10))),
        # --- статический оверлей ---
        "overlay_folder": (body.overlay_folder or "").strip(),
        # то же правило: тумблер не гаснет из-за отсутствия папки
        # в конкретном запросе
        "overlay_on": 1 if flag_is_on(body.overlay_on) else 0,
        "overlay_opacity": max(0, min(100, int(body.overlay_opacity
                                              if body.overlay_opacity is not None else 25))),
        "overlay_scale": max(5, min(200, int(body.overlay_scale
                                            if body.overlay_scale is not None else 100))),
        # ВАЖНО: список должен совпадать с селектом в интерфейсе и с
        # _overlay_static_args в deep_unique. Раньше здесь было только
        # center/full/custom, и четыре позиции из UI (top, bottom,
        # top-left, top-right, bottom-left, bottom-right) молча
        # откатывались в center при сохранении.
        "overlay_pos": body.overlay_pos if body.overlay_pos in
                       ("center", "full", "custom", "manual", "top", "bottom",
                        "top-left", "top-right", "bottom-left",
                        "bottom-right") else "center",
        "overlay_x": int(body.overlay_x or 0),
        "overlay_y": int(body.overlay_y or 0),
        # --- слои уникализации ---
        "uniq_rotate": 1 if flag_is_on(body.uniq_rotate) else 0,
        "uniq_speed": 1 if flag_is_on(body.uniq_speed) else 0,
        "uniq_audio": 1 if flag_is_on(body.uniq_audio) else 0,
        "delete_bg_used": 1 if flag_is_on(body.delete_bg_used) else 0,
        "delete_overlay_used": 1 if flag_is_on(body.delete_overlay_used) else 0,
        # --- обложки: явный тумблер ---
        # cover_enabled = «Ставить свою обложку». При выключенном
        # кастомная обложка не ставится вообще; cover_on оставлен для
        # совместимости со старыми записями в базе.
        "cover_enabled": 1 if flag_is_on(body.cover_enabled) else 0,
        "cover_on": 1 if (flag_is_on(body.cover_enabled)
                            or flag_is_on(body.cover_on)) else 0,
        "shuffle_files": 1 if body.shuffle_files else 0,
        "show_in_grid": 1 if flag_is_on(body.show_in_grid) else 0,
        "warmup_posts": max(0, int(body.warmup_posts or 0)),
        "warmup_like": max(0, min(100, int(body.warmup_like or 0))),
        "warmup_pause_min": max(1, int(body.warmup_pause_min or 3)),
        "warmup_pause_max": max(1, int(body.warmup_pause_max or 8)),
        # карточка «Прогрев»: native Reels / clips-discover only.
        "warmup_mode": "reels",
        "warmup_source": "reels",
        "warmup_tags": (body.warmup_tags or "").strip(),
        "warmup_posts_min": _wpmin,
        "warmup_posts_max": _wpmax,
        "warmup_view_min": _wvmin,
        "warmup_view_max": _wvmax,
        # пост-действия после залива
        "post_save": 1 if body.post_save else 0,
        "post_share": 1 if body.post_share else 0,
        # банк тегов
        "tags_on": 1 if body.tags_on else 0,
        "tags_mode": body.tags_mode if body.tags_mode in (
            "random", "queue") else "random",
        "tags_phrase": 1 if body.tags_phrase else 0,
        "tags_norepeat": 1 if body.tags_norepeat else 0,
        "tags_position": body.tags_position or "append",
        # ---------- сторис и «Актуальное» ----------
        "stories_on": 1 if flag_is_on(body.stories_on) else 0,
        "stories_count": max(1, min(10, int(body.stories_count or 1))),
        "story_delete_used": 1 if body.story_delete_used else 0,
        "story_uniq": 1 if body.story_uniq else 0,
        "story_order": body.story_order if body.story_order in
                       ("after", "before", "only") else "after",
        "story_links": (body.story_links or "").strip(),
        "story_link_on": 1 if flag_is_on(body.story_link_on) else 0,
        "story_link_text": (body.story_link_text or "").strip(),
        "story_link_count": max(0, min(3, int(body.story_link_count or 1))),
        "story_highlight_on": 1 if body.story_highlight_on else 0,
        "story_highlight_name": (body.story_highlight_name or "").strip(),
        "story_cover_folder": (body.story_cover_folder or "").strip(),
        # ---------- упаковка и очистка профиля ----------
        "clean_on": 1 if body.clean_on else 0,
        "clean_posts": 1 if body.clean_posts else 0,
        "clean_posts_limit": max(0, min(500,
                                        int(body.clean_posts_limit or 30))),
        "clean_stories": 1 if body.clean_stories else 0,
        "avatar_on": 1 if body.avatar_on else 0,
        "avatar_folder": (body.avatar_folder or "").strip(),
        "avatar_delete_used": 1 if body.avatar_delete_used else 0,
        "profile_name_on": 1 if body.profile_name_on else 0,
        "profile_name_template": (body.profile_name_template or "").strip()[:30],
        "bio_mode": body.bio_mode if body.bio_mode in
                    ("template", "csv") else "template",
        "bio_on": 1 if flag_is_on(body.bio_on) else 0,
        "bio_template": (body.bio_template or "").strip()[:150],
        # ---------- первый комментарий ----------
        "cta_on": 1 if body.cta_on else 0,
        "cta_text": (body.cta_text or "").strip()[:500],
        **_preset_w6(body),
    }


def _preset_w6(body: PresetIn) -> dict:
    """Поля Волны 6. Отдельной функцией, чтобы не раздувать _preset_fields.

    Здесь же чистим значения: кривой запрос не должен доехать до воркера.
    Жёсткие потолки (200 действий, 25 подписок/сутки) не обходятся даже
    через API — это предохранители, а не настройки.
    """
    from . import scenarios as _sc
    from .presets import flag_is_on

    def clamp(v, a, b):
        try:
            return max(a, min(b, int(v)))
        except (TypeError, ValueError):
            return a

    def lo_hi(a, b, d1, d2):
        """Диапазон. Перевёрнутые значения меняем местами, а не схлопываем:
        если человек ввёл «30—15», он имел в виду 15—30."""
        try:
            lo = max(int(a if a is not None else d1), 0)
            hi = max(int(b if b is not None else d2), 0)
        except (TypeError, ValueError):
            lo, hi = d1, d2
        if hi < lo:
            lo, hi = hi, lo
        return lo, hi

    sn_c = lo_hi(body.sn_count_min, body.sn_count_max, 3, 7)
    sn_p = lo_hi(body.sn_pause_min, body.sn_pause_max, 45, 120)
    fm_c = lo_hi(body.farm_posts_min, body.farm_posts_max, 15, 30)
    fm_v = lo_hi(body.farm_view_min, body.farm_view_max, 4, 12)
    fm_p = lo_hi(body.farm_pause_min, body.farm_pause_max, 8, 25)
    fl_c = lo_hi(body.fl_count_min, body.fl_count_max, 5, 15)
    fl_p = lo_hi(body.fl_pause_min, body.fl_pause_max, 45, 110)
    ca = lo_hi(body.carousel_min, body.carousel_max, 2, 5)

    return {
        "preset_type": body.preset_type if body.preset_type in
        ("content", "sniper", "farm", "follow") else "content",
        # упаковка профиля
        "bio_link_on": 1 if flag_is_on(body.bio_link_on) else 0,
        "bio_link_source": body.bio_link_source
        if body.bio_link_source in ("csv", "preset") else "csv",
        "bio_link_urls": body.bio_link_urls or "",
        "bio_link_title": (body.bio_link_title or "").strip()[:60],
        "pro_on": 1 if body.pro_on else 0,
        "pro_type": body.pro_type if body.pro_type in
        ("creator", "business") else "creator",
        "pro_category": _sc.pro_category(
            body.pro_type or "creator", body.pro_category or ""),
        # формат публикации
        "post_format": body.post_format if body.post_format in
        ("reels", "photo", "carousel") else "reels",
        "photo_folder": (body.photo_folder or "").strip(),
        "carousel_min": max(2, min(10, ca[0])),
        "carousel_max": max(2, min(10, max(ca[0], ca[1]))),
        "carousel_order": body.carousel_order
        if body.carousel_order in ("random", "sequential") else "random",
        "photo_uniq": 1 if body.photo_uniq else 0,
        "photo_delete_used": 1 if body.photo_delete_used else 0,
        # геометки
        "geo_on": 1 if body.geo_on else 0,
        "geo_locations": body.geo_locations or "",
        # снайпер
        "sn_mode": body.sn_mode if body.sn_mode in ("fresh", "posts")
        else "fresh",
        "sn_targets": body.sn_targets or "",
        "sn_posts": body.sn_posts or "",
        "sn_posts_per_target": clamp(body.sn_posts_per_target or 1, 1, 3),
        "sn_texts": body.sn_texts or "",
        "sn_count_min": min(sn_c[0], _sc.HARD_MAX_ACTIONS),
        "sn_count_max": min(max(sn_c[0], sn_c[1]), _sc.HARD_MAX_ACTIONS),
        "sn_pause_min": sn_p[0],
        "sn_pause_max": max(sn_p[0], sn_p[1]),
        "sn_like_on": 1 if body.sn_like_on else 0,
        "sn_like_chance": clamp(body.sn_like_chance, 0, 100),
        "sn_nodup_farm": 1 if body.sn_nodup_farm else 0,
        # автономный фарм
        "farm_feed": 1 if body.farm_feed else 0,
        "farm_reels": 1 if body.farm_reels else 0,
        "farm_tags_on": 1 if body.farm_tags_on else 0,
        "farm_tags": body.farm_tags or "",
        "farm_posts_min": fm_c[0],
        "farm_posts_max": fm_c[1],
        "farm_view_min": fm_v[0],
        "farm_view_max": max(fm_v[0], fm_v[1]),
        "farm_like": clamp(body.farm_like, 0, 100),
        "farm_save": clamp(body.farm_save, 0, 50),
        "farm_comment": clamp(body.farm_comment, 0, 30),
        "farm_comment_texts": body.farm_comment_texts or "",
        "farm_pause_min": fm_p[0],
        "farm_pause_max": max(fm_p[0], fm_p[1]),
        # массфолловинг
        "fl_mode": body.fl_mode if body.fl_mode in
        ("list", "audience", "unfollow") else "list",
        "fl_targets": body.fl_targets or "",
        "fl_donors": body.fl_donors or "",
        "fl_source": body.fl_source if body.fl_source in
        ("followers", "likers") else "followers",
        "fl_unfollow_mode": body.fl_unfollow_mode
        if body.fl_unfollow_mode in ("ours", "nonmutual", "all") else "ours",
        "fl_whitelist": body.fl_whitelist or "",
        "fl_prewarm_on": 1 if body.fl_prewarm_on else 0,
        "fl_prewarm_chance": clamp(body.fl_prewarm_chance, 0, 100),
        "fl_count_min": fl_c[0],
        "fl_count_max": fl_c[1],
        # 25/сутки — жёсткий потолок, не настройка
        "fl_daily_limit": clamp(body.fl_daily_limit or 25, 1,
                                _sc.HARD_DAILY_FOLLOWS),
        "fl_pause_min": fl_p[0],
        "fl_pause_max": max(fl_p[0], fl_p[1]),
    }


@app.get("/api/presets")
def presets_list():
    """
    Список пресетов + живой счётчик файлов в его папке на диске.
    Именно это показывается в левой колонке: «Найдено: X видео».
    """
    from . import presets as pmod
    rows = store.presets()
    for r in rows:
        folder = (r.get("video_folder") or "").strip()
        r["media_count"] = (pmod.count_media(folder) if folder
                            else {"videos": (r.get("counts") or {})
                                  .get("media", {}).get("n", 0),
                                  "images": 0,
                                  "total": 0, "mb": 0})
        r["folder_ok"] = bool(folder and Path(folder).expanduser().exists())
    return {"presets": rows, "root": str(PRESET_ROOT)}


class BgGenIn(BaseModel):
    preset_id: int = 0
    folder: str = ""
    count: int = 100


@app.post("/api/presets/generate-backgrounds")
async def preset_generate_backgrounds(body: BgGenIn):
    """
    Локальная генерация вертикальных подложек 1080×1920 (Pillow).

    Интернет не нужен: градиенты со случайными пятнами рисуются на
    сервере. Подложки нейтральные, чтобы не спорить с роликом сверху.

    Папку можно не указывать: тогда берём ту, что в пресете, а если и
    там пусто — создаём backgrounds/ внутри папки пресета. Так кнопка
    «Сгенерировать 100 фонов» работает сразу, без предварительного
    выбора папки (иначе человек жмёт кнопку и получает 400).
    """
    from . import deep_unique as dq

    count = max(1, min(500, int(body.count or 100)))
    folder = (body.folder or "").strip()
    pres = store.preset(body.preset_id) if body.preset_id else None
    if not folder and pres:
        folder = (pres.get("bg_folder") or "").strip()
    if not folder and pres:
        # папка пресета (video или photo) → background/ рядом с media
        base = (pres.get("video_folder") or pres.get("photo_folder") or "").strip()
        if base:
            folder = str(Path(base).expanduser().parent / "backgrounds")
    if not folder:
        raise HTTPException(
            400, "укажи папку для подложек: в пресете не выбрана ни "
                 "папка с файлами, ни папка фонов")

    path = Path(folder).expanduser()
    try:
        path.mkdir(parents=True, exist_ok=True)
        started = time.time()
        made = await asyncio.to_thread(dq.generate_backgrounds, path, count)
        seconds = round(time.time() - started, 1)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"не сгенерировал подложки: {exc}") from exc

    # запоминаем папку в пресете: следующая генерация и залив возьмут её
    if pres and not (pres.get("bg_folder") or "").strip():
        try:
            store.update_preset(int(pres["id"]), bg_folder=str(path))
        except Exception as exc:  # noqa: BLE001
            store.log(None, "warn", f"папка фонов не сохранилась в пресете: {exc}")

    store.log(None, "info", f"подложки: создано {len(made)} шт в {path}")
    return {"ok": True, "count": len(made), "folder": str(path),
            "seconds": seconds,
            "sample": [Path(x).name for x in made[:5]]}


_PREVIEW_FILES: dict[str, Path] = {}
_PREVIEW_FILES_LOCK = threading.Lock()


_APP_EXPORT_TAGS = {
    "make", "model", "software", "creation_time",
    "com.apple.quicktime.creationdate",
}
_CONTAINER_GENERATED_TAGS = {
    "encoder", "major_brand", "minor_version", "compatible_brands",
}


def _preview_metadata_report(before: dict, after: dict,
                             *, metadata_rewrite: bool) -> dict:
    """Compare actual ffprobe container tags, accounting for muxer-owned tags."""
    source_tags = dict(before.get("format_tags") or {})
    output_tags = dict(after.get("format_tags") or {})
    source_norm = {str(key).casefold(): (str(key), str(value))
                   for key, value in source_tags.items()}
    output_norm = {str(key).casefold(): (str(key), str(value))
                   for key, value in output_tags.items()}
    removed, replaced, regenerated, retained = [], [], [], []
    for normalized, (key, value) in source_norm.items():
        current = output_norm.get(normalized)
        item = {"key": key, "before": value,
                "after": current[1] if current else None}
        if current is None:
            removed.append(item)
        elif current[1] != value:
            replaced.append(item)
        elif normalized in _CONTAINER_GENERATED_TAGS:
            regenerated.append({**item, "reason": "тег контейнера/мультиплексора"})
        elif metadata_rewrite and normalized in _APP_EXPORT_TAGS:
            regenerated.append({**item, "reason": "задан политикой экспорта KRAKEN"})
        else:
            retained.append(item)
    return {
        "source_tags": source_tags,
        "output_tags": output_tags,
        "removed": removed,
        "replaced": replaced,
        "regenerated": regenerated,
        "retained": retained,
        "clean": not retained,
    }


def _preview_technical_report(source: Path, output: Path,
                              *, metadata_rewrite: bool) -> dict:
    """Build before/after details strictly from ffprobe plus explicit checks."""
    try:
        before = media.ffprobe_report(source)
        after = media.ffprobe_report(output)
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "error": str(exc)[:500]}

    metadata = _preview_metadata_report(
        before, after, metadata_rewrite=metadata_rewrite)
    video = after.get("video") or {}
    audio = after.get("audio") or {}
    video_duration = video.get("duration_seconds")
    audio_duration = audio.get("duration_seconds")
    delta = (abs(float(video_duration) - float(audio_duration))
             if video_duration is not None and audio_duration is not None
             else None)
    sync_tolerance = 0.1
    sync = {
        "available": delta is not None,
        "video_duration_seconds": video_duration,
        "audio_duration_seconds": audio_duration,
        "delta_seconds": delta,
        "tolerance_seconds": sync_tolerance,
        "ok": delta is not None and delta <= sync_tolerance,
    }

    duration = (after.get("container_duration_seconds")
                or video.get("duration_seconds") or 0)
    borders = media.detect_black_borders(
        output, duration=float(duration or 0),
        width=int(video.get("width") or 0),
        height=int(video.get("height") or 0), samples=3)
    return {
        "available": True,
        "before": before,
        "after": after,
        "metadata": metadata,
        "av_sync": sync,
        "black_borders": borders,
    }


class PreviewIn(BaseModel):
    preset_id: int = 0
    kind: str = "video"          # video | photo
    # Поля ниже перекрывают пресет: интерфейс присылает ровно то, что
    # человек видит в форме, даже если он ещё не нажал «Сохранить».
    source: str | None = None
    uniq_on: int = -1
    uniq_mode: str = ""
    uniq_meta: int = -1
    uniq_noise: int = -1
    uniq_color: int = -1
    uniq_rgbshift: int = -1
    uniq_rotate: int = -1
    uniq_speed: int = -1
    uniq_audio: int = -1
    bg_folder: str | None = None
    bg_on: int = -1               # -1 = «как в пресете»
    bg_scale: float = -1.0
    bg_blur: float = -1.0
    bg_dark: float = -1.0
    # Оверлей: параметры формы перекрывают сохранённые значения.
    overlay_on: int = -1          # -1 = «как в пресете»
    overlay_folder: str | None = None
    overlay_scale: float = -1.0
    overlay_opacity: float = -1.0
    overlay_pos: str = ""
    overlay_x: float = -1.0
    overlay_y: float = -1.0


@app.post("/api/presets/preview")
async def preset_preview(body: PreviewIn):
    """
    Генерирует случайный тестовый образец из папки пресета.

    Видео сохраняется во временный файл, доступный встроенному плееру по
    одноразовому preview_id; закрытие панели удаляет этот файл. Параметры
    обработки берутся из пресета с учётом значений текущей формы.
    """
    from . import deep_unique as dq
    from . import photo_uniqueizer as pu

    pres = store.preset(body.preset_id) if body.preset_id else None
    if not pres:
        pres = next((p for p in store.presets() if p.get("show_in_grid")), None)
    if not pres:
        raise HTTPException(404, "нет пресета для образца")

    # Тестовый образец — временный файл, а не часть папки данных:
    # он нужен только чтобы посмотреть качество, и расти в data/ ему незачем.
    out_dir = TMP_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    if body.kind == "photo":
        folder = folder_picker.normalize(
            body.source if body.source is not None
            else pres.get("photo_folder") or "")
        files = sorted(Path(folder).glob("*")) if folder else []
        files = [f for f in files if f.suffix.lower() in IMAGE_EXT]
        if not files:
            raise HTTPException(400, "в папке с фото нет файлов")
        dst = out_dir / "preview_test_photo.jpg"
        res = await asyncio.to_thread(pu.uniqueize, files[0], dst)
        return {"ok": True, "path": str(dst), "out": str(dst),
                "mode": (f"поворот {res.get('angle')}°, "
                         f"{res.get('size')}"),
                "seconds": res.get("seconds", 0),
                "detail": res, "source": files[0].name}

    # Раньше здесь стоял `glob("*.mp4")` — все .mov/.m4v/.avi/.mkv из
    # папки молча выпадали, а файл с двойным расширением (clip.mp4.jpg)
    # мог уехать в конвейер как «видео». Теперь — единый список видео.
    folder = folder_picker.normalize(
        body.source if body.source is not None
        else pres.get("video_folder") or "")
    files = sorted(p for p in Path(folder).glob("*")
                   if p.is_file() and p.suffix.lower() in VIDEO_EXT) if folder else []
    if not files:
        raise HTTPException(400, "в папке с видео нет видеофайлов "
                                 "(.mp4/.mov/.m4v/.avi/.mkv/.webm): "
                                 f"{folder or '—'}")
    source_file = random.choice(files)
    preview_id = uuid.uuid4().hex
    dst = out_dir / f"preview_{preview_id}.mp4"

    from .worker import _deep_opts
    opts = _deep_opts(pres)
    preset_uniq = str(pres.get("uniq_on", 1) or 0).strip().casefold() in (
        "1", "true", "yes", "on")
    uniq_on = bool(body.uniq_on) if body.uniq_on >= 0 else preset_uniq
    uniq_mode = str(body.uniq_mode or pres.get("uniq_mode") or "builtin").strip()
    if uniq_on and uniq_mode != "builtin":
        raise HTTPException(
            400, "тестовый образец поддерживает встроенный режим FFmpeg; "
                 f"в пресете выбран uniq_mode={uniq_mode!r}")

    # ── ПОДЛОЖКА ──
    bg = ""
    bgf = folder_picker.normalize(
        body.bg_folder if body.bg_folder is not None
        else pres.get("bg_folder") or "")
    bg_wanted = (bool(body.bg_on) if body.bg_on >= 0
                 else bool(pres.get("bg_on")))
    if uniq_on and bgf and bg_wanted and Path(bgf).expanduser().is_dir():
        cands = sorted(p for p in Path(bgf).expanduser().iterdir()
                       if p.is_file() and p.suffix.lower() in IMAGE_EXT)
        bg = str(random.choice(cands)) if cands else ""

    # ── ОВЕРЛЕЙ ──
    ov = ""
    ovf = folder_picker.normalize(
        body.overlay_folder if body.overlay_folder is not None
        else pres.get("overlay_folder") or "")
    ov_wanted = (body.overlay_on >= 0 and bool(body.overlay_on)) or \
                (body.overlay_on < 0 and bool(pres.get("overlay_on")))
    if uniq_on and ovf and ov_wanted and Path(ovf).expanduser().is_dir():
        cands = sorted(
            p for p in Path(ovf).expanduser().iterdir()
            if p.is_file() and p.suffix.lower() in (IMAGE_EXT | VIDEO_EXT))
        if cands:
            ov = str(random.choice(cands))
        else:
            store.log(None, "warn",
                      f"оверлей включён, но в папке нет картинок или "
                      f"видео: {ovf}")
    elif uniq_on and ov_wanted and not ovf:
        store.log(None, "warn", "оверлей включён, но папка с оверлеями "
                                "не выбрана")

    # Настройки формы перекрывают значения пресета, даже если сохранение
    # поля ещё выполняется параллельно.
    for field, option in (
            ("uniq_meta", "meta"), ("uniq_noise", "noise"),
            ("uniq_color", "color"), ("uniq_rgbshift", "rgbshift"),
            ("uniq_rotate", "rotate"), ("uniq_speed", "speed"),
            ("uniq_audio", "audio_on")):
        value = getattr(body, field)
        if value >= 0:
            opts[option] = int(bool(value))
    if body.bg_on >= 0:
        opts["bg_on"] = int(bool(body.bg_on))
    if body.bg_scale >= 0:
        opts["bg_scale"] = float(body.bg_scale)
    if body.bg_blur >= 0:
        opts["bg_blur"] = float(body.bg_blur)
    if body.bg_dark >= 0:
        opts["bg_dark"] = float(body.bg_dark)
    if body.overlay_on >= 0:
        opts["overlay_on"] = int(bool(body.overlay_on))
    if body.overlay_scale >= 0:
        opts["overlay_scale"] = float(body.overlay_scale)
    if body.overlay_opacity >= 0:
        opts["overlay_opacity"] = float(body.overlay_opacity)
    if body.overlay_pos:
        opts["overlay_pos"] = body.overlay_pos
    if body.overlay_x >= 0:
        opts["overlay_x"] = int(body.overlay_x)
    if body.overlay_y >= 0:
        opts["overlay_y"] = int(body.overlay_y)
    # Нет выбранного ресурса — соответствующий слой не добавляем.
    if not bg:
        opts["bg_on"] = 0
    if not ov:
        opts["overlay_on"] = 0

    try:
        if uniq_on:
            res = await asyncio.to_thread(
                dq.process, source_file, dst,
                bg_image=Path(bg) if bg else None,
                overlay_file=Path(ov) if ov else None,
                opts=opts)
            if not isinstance(res, dict) or not res.get("ok"):
                raise RuntimeError("FFmpeg не подтвердил успешный рендер")
        else:
            started = time.time()
            await asyncio.to_thread(shutil.copy2, source_file, dst)
            res = {"ok": True,
                   "mode": "уникализация выключена — копия без обработки",
                   "seconds": round(time.time() - started, 1),
                   "layers": [], "used_bg": False, "used_overlay": False,
                   "command": [], "command_display": "Копирование исходного файла"}
    except Exception as exc:  # noqa: BLE001
        try:
            if dst.exists():
                dst.unlink()
        except OSError:
            pass
        raise HTTPException(500, f"образец не собрался: {exc}") from exc

    # Показываем только те файлы, которые реально подключились к графу.
    used_bg = bg if res.get("used_bg") else ""
    used_overlay = ov if res.get("used_overlay") else ""
    status_line = res.get("mode", "")
    if used_overlay:
        status_line += (f" · оверлей {Path(used_overlay).name} "
                        f"({opts.get('overlay_opacity', 25):g}%)")
    if used_bg:
        status_line += f" · фон {Path(used_bg).name}"

    technical_report = await asyncio.to_thread(
        _preview_technical_report, source_file, dst,
        metadata_rewrite=bool(opts.get("meta", 1)) and uniq_on)
    with _PREVIEW_FILES_LOCK:
        _PREVIEW_FILES[preview_id] = dst

    store.log(None, "info", f"тестовый образец: {dst.name} "
                            f"({status_line}, {res.get('seconds', 0)}с)")
    return {"ok": True, "preview_id": preview_id,
            "video_url": f"/api/presets/preview/{preview_id}/video",
            "path": str(dst), "out": str(dst), "output": dst.name,
            "mode": res.get("mode", ""), "status_line": status_line,
            "overlay": Path(used_overlay).name if used_overlay else "",
            "overlay_path": used_overlay,
            "bg": Path(used_bg).name if used_bg else "",
            "bg_path": used_bg, "layers": res.get("layers", []),
            "seconds": res.get("seconds", 0),
            "detail": res, "source": source_file.name,
            "technical_report": technical_report}


def _preview_path(preview_id: str) -> Path:
    if (len(preview_id) != 32
            or any(char not in "0123456789abcdef" for char in preview_id)):
        raise HTTPException(404, "предпросмотр не найден")
    with _PREVIEW_FILES_LOCK:
        path = _PREVIEW_FILES.get(preview_id)
    if not path or not path.is_file():
        raise HTTPException(404, "файл предпросмотра уже освобождён")
    return path


@app.get("/api/presets/preview/{preview_id}/video")
def preset_preview_video(preview_id: str):
    """Serve a registered preview file inline; Starlette supports byte ranges."""
    path = _preview_path(preview_id)
    return FileResponse(
        path, media_type="video/mp4",
        headers={"Cache-Control": "no-store", "Accept-Ranges": "bytes"})


@app.post("/api/presets/preview/{preview_id}/open-folder")
def preset_preview_open_folder(preview_id: str):
    """Open the system file manager on the generated sample."""
    path = _preview_path(preview_id).resolve()
    try:
        if os.name == "nt":
            subprocess.Popen(["explorer.exe", "/select,", str(path)],
                             **no_console_kwargs(show_gui=True))
            selected = True
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(path)],
                             **no_console_kwargs())
            selected = True
        else:
            selected = False
            managers = (
                ("nautilus", ["--select", str(path)]),
                ("dolphin", ["--select", str(path)]),
                ("caja", ["--select", str(path)]),
            )
            for executable, args in managers:
                found = shutil.which(executable)
                if found:
                    subprocess.Popen([found, *args], **no_console_kwargs())
                    selected = True
                    break
            if not selected:
                opener = shutil.which("xdg-open")
                if not opener:
                    raise FileNotFoundError("не найден системный файловый менеджер")
                subprocess.Popen([opener, str(path.parent)],
                                 **no_console_kwargs())
    except OSError as exc:
        raise HTTPException(500, f"не удалось открыть папку: {exc}") from exc
    return {"ok": True, "selected": selected,
            "message": ("файл выделен" if selected else
                        "открыта папка с видео; этот файловый менеджер "
                        "не поддерживает выделение")}


@app.delete("/api/presets/preview/{preview_id}")
def preset_preview_close(preview_id: str):
    """Release the sample produced for the preview panel."""
    if (len(preview_id) != 32
            or any(char not in "0123456789abcdef" for char in preview_id)):
        raise HTTPException(404, "предпросмотр не найден")
    with _PREVIEW_FILES_LOCK:
        path = _PREVIEW_FILES.get(preview_id)
    if not path:
        return {"ok": True, "deleted": False}
    root = TMP_DIR.resolve()
    try:
        resolved = path.resolve()
        if resolved.parent != root:
            raise HTTPException(403, "нельзя удалить файл вне временной папки")
        for attempt in range(5):
            try:
                resolved.unlink(missing_ok=True)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.1)
    except OSError as exc:
        # Сохраняем регистрационную запись, чтобы закрытие можно было
        # повторить после освобождения файла плеером или файловой системой.
        raise HTTPException(500, f"не удалось освободить образец: {exc}") from exc
    with _PREVIEW_FILES_LOCK:
        if _PREVIEW_FILES.get(preview_id) == path:
            _PREVIEW_FILES.pop(preview_id, None)
    return {"ok": True, "deleted": True}


@app.get("/api/presets/folder-field")
def preset_folder_field(media_type: str = "reels",
                        post_format: str = ""):
    """
    Какая папка нужна для выбранного формата публикации.

    Фронтенд спрашивает при переключении «Формат публикации»: для
    Фото/Карусели поле меняется с «Папка с видео» на «Папка с фото»,
    а для карусели появляется число слайдов.

    Принимаем и media_type, и post_format: в форме поле называется
    «post_format», а в старых вызовах — «media_type». Раньше запрос с
    post_format=photo возвращал video_folder — форма не переключалась.
    """
    mt = (post_format or media_type or "reels").lower()
    if mt in ("photo", "carousel", "карусель", "фото"):
        return {"field": "photo_folder", "label": "Папка с фото",
                "accept": "jpg,jpeg,png,webp",
                "slides": mt in ("carousel", "карусель")}
    return {"field": "video_folder", "label": "Папка с видео",
            "accept": "mp4,mov", "slides": False}


@app.get("/api/presets/scan-folder")
def preset_scan_folder(folder: str = "", kind: str = "media"):
    """
    Живой счётчик для формы пресета: сколько видео в выбранной папке.
    Ничего не пишет на диск, только читает.
    """
    from . import presets as pmod
    if not folder:
        return {"ok": False, "reason": "папка не указана",
                "count": {"videos": 0, "images": 0, "total": 0, "mb": 0}}
    path = Path(folder).expanduser()
    if not path.exists():
        return {"ok": False, "reason": f"папки нет: {folder}",
                "count": {"videos": 0, "images": 0, "total": 0, "mb": 0}}
    if not path.is_dir():
        return {"ok": False, "reason": "это файл, а не папка",
                "count": {"videos": 0, "images": 0, "total": 0, "mb": 0}}
    count = pmod.count_media(str(path))
    files = pmod.folder_files(str(path), kind)
    return {"ok": True, "count": count,
            "files": [{"filename": f["filename"], "size_mb": f["size_mb"]}
                      for f in files[:300]],
            "folder": str(path)}


@app.post("/api/presets")
def preset_create(body: PresetIn):
    from . import presets as pmod
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "у пресета должно быть название")
    if store.preset_by_name(pmod.safe_name(name)):
        raise HTTPException(400, f"пресет «{name}» уже есть")
    pid = store.add_preset(pmod.safe_name(name), **_preset_fields(body))
    if not pid:
        raise HTTPException(400, "не удалось создать пресет")
    pmod.preset_dir(PRESET_ROOT, name)
    return {"ok": True, "id": pid, "preset": store.preset(pid)}


@app.put("/api/presets/{pid}")
async def preset_update(pid: int, request: Request):
    """
    Частичное обновление пресета.

    Раньше тело читалось моделью PresetIn со значениями по умолчанию
    (posts_per_acc=3, pause_min=50 …), и _preset_fields() строил ПОЛНЫЙ
    набор полей. В итоге запрос из интерфейса, который менял один
    тумблер, затирал все остальные настройки пресета значениями по
    умолчанию: описание, паузы, папки, оверлей, прогрев. Поймано
    сквозной проверкой UI → API → SQLite: 22 поля, из них 4 откатились.

    Теперь в теле принимаем ТОЛЬКО присланные ключи: что не пришло —
    остаётся в базе как было.
    """
    if not store.preset(pid):
        raise HTTPException(404, "нет такого пресета")
    try:
        raw = await request.json()
    except Exception:  # noqa: BLE001
        raise HTTPException(400, "тело должно быть JSON-объектом")
    if not isinstance(raw, dict):
        raise HTTPException(400, "тело должно быть JSON-объектом")

    incoming = {k: v for k, v in raw.items() if v is not None}
    if not incoming:
        raise HTTPException(400, "нечего обновлять")
    preset_columns = {row["name"] for row in store._all(
        "PRAGMA table_info(presets)")}
    # Deprecated storage columns: old presets are migrated to the current
    # independent controls, but these legacy switches are no longer writable.
    allowed = preset_columns - {"id", "created_at", "updated_at",
                               "deep_uniq", "delete_render_assets"}
    unknown = sorted(set(incoming) - allowed)
    if unknown:
        raise HTTPException(400, "неизвестные поля пресета: "
                            + ", ".join(unknown[:8]))

    # нормализуем значения через ту же модель (типы, границы),
    # но берём результат ТОЛЬКО для присланных ключей
    model_defaults = PresetIn()
    for key, val in incoming.items():
        if hasattr(model_defaults, key):
            try:
                setattr(model_defaults, key, val)
            except Exception as exc:  # noqa: BLE001
                log.debug("поле пресета %s не нормализовано PresetIn: %s",
                          key, exc)
    try:
        normalized = _preset_fields(model_defaults)
    except Exception as exc:  # noqa: BLE001
        log.warning("не нормализованы поля пресета #%s: %s", pid, exc)
        normalized = {}

    fields = {}
    for key, val in incoming.items():
        if key == "name":
            from . import presets as pmod
            if str(val or "").strip():
                fields["name"] = pmod.safe_name(str(val))
            continue
        fields[key] = normalized.get(key, val)

    store.update_preset(pid, **fields)
    return {"ok": True, "updated": sorted(fields.keys()),
            "preset": store.preset(pid)}


@app.delete("/api/presets/{pid}")
def preset_delete(pid: int, wipe_files: int = 0):
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    if wipe_files:
        folder = PRESET_ROOT / pmod.safe_name(pr["name"])
        if folder.exists():
            shutil.rmtree(folder, ignore_errors=True)
    store.delete_preset(pid)
    return {"ok": True}


# ---------------- профили из CSV (био / ссылка / аватар) ----------------

class ProfilesIn(BaseModel):
    text: str = ""
    # если файл прислали multipart-ом, текст кладётся сюда же
    replace: int = 0


@app.post("/api/presets/{pid}/profiles")
def profiles_upload(pid: int, body: ProfilesIn):
    """Загрузить строки профилей (bio;story_link или avatar;bio;story_link)."""
    from . import stories as st
    if not store.preset(pid):
        raise HTTPException(404, "нет такого пресета")
    rows = st.parse_profile_csv(body.text or "")
    if not rows:
        raise HTTPException(400, "в файле не нашлось строк профиля")
    if body.replace:
        store.clear_profile_rows(pid)
    added = store.add_profile_rows(pid, rows)
    return {"ok": True, "added": added, "stats": store.profile_stats(pid)}


@app.post("/api/presets/{pid}/profiles/upload")
async def profiles_upload_file(pid: int, file: UploadFile = File(...),
                               replace: int = 0):
    """Загрузка .csv/.txt файлом — так удобнее, чем копировать текст."""
    if not store.preset(pid):
        raise HTTPException(404, "нет такого пресета")
    raw = await file.read()
    # UTF-8 основной; если файл из Excel — часто cp1251
    text = None
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise HTTPException(400, "не удалось прочитать файл: нужен UTF-8 или "
                                 "Windows-1251")
    from . import stories as st
    rows = st.parse_profile_csv(text)
    if not rows:
        raise HTTPException(400, "в файле не нашлось строк профиля")
    if replace:
        store.clear_profile_rows(pid)
    added = store.add_profile_rows(pid, rows)
    return {"ok": True, "added": added, "stats": store.profile_stats(pid)}


@app.get("/api/presets/{pid}/profiles")
def profiles_list(pid: int, limit: int = 200):
    return {"stats": store.profile_stats(pid),
            "rows": store.profile_rows(pid, limit=limit)}


@app.delete("/api/presets/{pid}/profiles")
def profiles_clear(pid: int, only_used: int = 0):
    n = store.clear_profile_rows(pid, only_used=bool(only_used))
    return {"ok": True, "deleted": n, "stats": store.profile_stats(pid)}


@app.get("/api/folders/scan")
def folders_scan(folder: str = "", kind: str = "stories"):
    """Живой счётчик файлов для поля «Папка со сторис» / обложек / аватарок."""
    from . import stories as st
    found = st.scan_folder(folder)
    return {"ok": bool(folder and Path(folder).expanduser().is_dir()),
            "photos": len(found["photos"]),
            "videos": len(found["videos"]),
            "total": found["total"],
            "preview": [Path(f).name for f in
                        (found["photos"] + found["videos"])[:8]]}


class FolderCheckIn(BaseModel):
    folder: str = ""
    field: str = ""          # video_folder | story_folder | avatar_folder | ...


# какие расширения считать для каждого поля
_FIELD_EXT = {
    "video_folder": ("videos",),
    "intro_folder": ("videos",),
    "story_folder": ("photos", "videos"),
    "story_cover_folder": ("photos",),
    "avatar_folder": ("photos",),
    "photo_folder": ("photos",),
    # Папка обложек: считаем ТОЛЬКО картинки. Раньше поле не было в списке,
    # и счётчик под ним говорил «Найдено: N» по всем файлам папки — включая
    # случайный ролик. Обложка из папки видео всё равно не уедет
    # (presets.pick_cover читает только cover_folder), но цифра в интерфейсе
    # должна быть честной.
    "cover_folder": ("photos",),
    "bg_folder": ("photos",),
}


@app.post("/api/folders/check")
def folders_check(body: FolderCheckIn):
    """Проверить путь, вставленный в поле руками.

    Зачем: путь копируют из проводника с кириллицей, иногда в кавычках и с
    прямыми слэшами. Сервер нормализует строку, проверяет папку и считает
    файлы — фронт показывает результат прямо под полем, без перезагрузки.
    """
    from . import stories as st

    raw = (body.folder or "").strip()
    if not raw:
        return {"ok": False, "folder": "", "total": 0, "photos": 0,
                "videos": 0, "reason": "путь не указан"}

    folder = folder_picker.normalize(raw)
    try:
        target = Path(folder).resolve()
    except OSError as exc:
        return {"ok": False, "folder": raw, "total": 0, "photos": 0,
                "videos": 0, "reason": f"путь не разобрался: {str(exc)[:140]}"}

    if not target.exists():
        return {"ok": False, "folder": str(target), "total": 0, "photos": 0,
                "videos": 0, "reason": "папки нет по этому пути"}
    if not target.is_dir():
        return {"ok": False, "folder": str(target), "total": 0, "photos": 0,
                "videos": 0, "reason": "это файл, а не папка"}

    found = st.scan_folder(target)
    photos, videos = len(found["photos"]), len(found["videos"])
    want = _FIELD_EXT.get(body.field, ("photos", "videos"))
    # «Найдено» считается по тому, что реально пойдёт в это поле: в папке
    # видео — только ролики, в папке обложек — только картинки.
    total = (videos if "videos" in want else 0) + \
            (photos if "photos" in want else 0)

    reason = ""
    if total == 0:
        reason = "папка пустая — подходящих файлов нет"
    return {"ok": True, "folder": str(target), "total": total,
            "photos": photos, "videos": videos, "reason": reason,
            "preview": [Path(f).name for f in (found["photos"] + found["videos"])[:8]]}


# ---------------- эффективность по пресетам (вкладка «Статистика») ----------------

@app.get("/api/stats/presets")
def stats_presets(preset_id: int = 0, account_list_id: int = 0):
    rows = store.preset_performance(preset_id=preset_id,
                                    account_list_id=account_list_id)
    return {"rows": rows}


@app.get("/api/stats/filtered")
def stats_filtered(account_list_id: int = 0, preset_id: int = 0):
    """Сводка «Сводка» + таблица аккаунтов с учётом фильтров вкладки."""
    rows = store.latest_account_stats()
    if account_list_id:
        allowed = {a["id"] for a in store.accounts(list_id=account_list_id)}
        rows = [r for r in rows if r.get("account_id") in allowed]
    elif preset_id:
        # пресет не привязан к аккаунту напрямую — показываем аккаунты,
        # которые по нему уже заливали
        logins = {h["account_login"] for h in store._all(
            "SELECT DISTINCT account_login FROM published_history"
            " WHERE preset_id = ? AND COALESCE(is_post,1)=1", (preset_id,))}
        low_logins = {str(login or "").lower() for login in logins}
        rows = [r for r in rows
                if str(r.get("username") or "").lower() in low_logins]
    return {"rows": rows}


# ---------------- резервная копия базы ----------------

@app.get("/api/backup")
def backup_db():
    """Скачать state.db одной кнопкой (согласованный снимок)."""
    import tempfile
    from datetime import datetime as _dt
    stamp = _dt.now().strftime("%Y%m%d-%H%M%S")
    tmp = Path(tempfile.gettempdir()) / f"kraken-backup-{stamp}.db"
    try:
        store.backup_to(tmp)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"не удалось сделать бэкап: {exc}") from exc
    return FileResponse(tmp, filename=f"kraken-{stamp}.db",
                        media_type="application/octet-stream")


@app.post("/api/accounts/{aid}/exhausted")
def account_exhausted(aid: int, body: dict | None = None):
    """Включить/снять бейдж «Отработан» вручную."""
    flag = bool((body or {}).get("flag", True))
    store.mark_exhausted(aid, flag)
    return {"ok": True, "exhausted": 1 if flag else 0}


@app.post("/api/presets/{pid}/files")
async def preset_upload(pid: int, kind: str = "media",
                        files: list[UploadFile] = File(...)):
    """Загрузка файлов в папку пресета (media / covers / avatars / stories)."""
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    if kind not in pmod.KINDS:
        raise HTTPException(400, f"неизвестная папка: {kind}")
    payload = []
    for f in files:
        data = await f.read()
        payload.append((f.filename or "file", data))
    res = await asyncio.to_thread(pmod.import_files, store, pr, PRESET_ROOT,
                                  kind, payload)
    return {"ok": True, **res, "preset": store.preset(pid)}


@app.post("/api/presets/{pid}/scan")
def preset_scan(pid: int, kind: str = "media"):
    """Пересобрать список файлов из папки (если положили руками)."""
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    folder = pmod.kind_dir(PRESET_ROOT, pr["name"], kind)
    known = {f["path"] for f in store.preset_files(pid, kind)}
    added = 0
    for item in pmod.scan(folder, kind):
        if item["path"] not in known:
            store.add_preset_file(pid, kind, item["filename"], item["path"],
                                  item["size_mb"])
            added += 1
    return {"ok": True, "added": added, "folder": str(folder),
            "preset": store.preset(pid)}


@app.post("/api/presets/{pid}/import-folder")
async def preset_import_folder(pid: int, kind: str = "media",
                               folder: str = "", move: int = 0):
    """Скопировать файлы из локальной папки ПК в папку пресета."""
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    path = Path(folder).expanduser()
    if not folder or not path.exists():
        raise HTTPException(400, f"папка не найдена: {folder}")
    res = await asyncio.to_thread(pmod.import_folder, store, pr, PRESET_ROOT,
                                  kind, path, bool(move))
    return {"ok": True, **res, "preset": store.preset(pid)}


@app.delete("/api/presets/{pid}/files/{fid}")
def preset_file_delete(pid: int, fid: int, disk: int = 1):
    row = store._one("SELECT * FROM preset_files WHERE id = ?", (fid,))
    if not row:
        raise HTTPException(404, "нет такого файла")
    if disk:
        try:
            Path(row["path"]).unlink(missing_ok=True)
        except OSError as exc:
            log.warning("файл пресета #%s не удалён с диска: %s", fid, exc)
    store.delete_preset_file(fid)
    return {"ok": True, "preset": store.preset(pid)}


@app.get("/api/presets/{pid}/open-folder")
def preset_open_folder(pid: int, kind: str = "media"):
    """Открыть папку пресета в Проводнике."""
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    folder = pmod.kind_dir(PRESET_ROOT, pr["name"], kind)
    try:
        if sys.platform.startswith("win"):
            os.startfile(folder)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(folder)], **no_console_kwargs())
        else:
            subprocess.Popen(["xdg-open", str(folder)], **no_console_kwargs())
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(500, f"не смог открыть папку: {exc}")
    return {"ok": True, "folder": str(folder)}


@app.get("/api/presets/{pid}/plan")
def preset_plan(pid: int, total: int = 0, unique: int = 1):
    """Предпросмотр: какие файлы пойдут в публикации."""
    from . import presets as pmod
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    n = total or int(pr["posts_per_acc"] or 1)
    plan = pmod.plan_files(store, pr, n, bool(unique))
    # файлы из папки на диске не имеют id в базе — отдаём путь как ключ
    return {"total": n,
            "files": [{"id": f.get("id"), "filename": f["filename"],
                       "path": f.get("path", "")} for f in plan],
            "pauses": [round(pmod.pause_between(pr), 1) for _ in range(min(n, 5))]}


# ---------------- конфигурации запуска ----------------

class ConfigIn(BaseModel):
    name: str = ""
    preset_id: int = 0
    # обязательные связи — список аккаунтов и список прокси
    account_list_id: int = 0
    proxy_list_id: int = 0
    proxy_source: str = "list"      # list | proxy9
    # эмуляция устройства
    device_platform: str = "ios"    # ios (по умолчанию) | android
    ig_version: str = "auto"
    ios_version: str = "auto"
    android_version: str = "auto"
    tls_mode: str = "ios"
    auth_mode: str = "auto"
    # сеть и темп
    proxy_shuffle: int = 0
    accs_per_proxy: int = 1
    concurrency: int = 1
    gap_min: int = 0
    gap_max: int = 0
    account_ids: str = ""   # конкретные аккаунты внутри списка


# Списки версий берём из движка — там же, где они реально применяются.
# Так не бывает расхождения «в интерфейсе выбрал одно, а движок знает другое».
from .engines.api_engine import (
    IOS_DEVICES as _IOS_DEVICES,
    IG_APP_VERSIONS as _IG_VERSIONS,
    ANDROID_DEVICES as _ANDROID_DEVICES,
    ANDROID_IG_VERSIONS as _ANDROID_IG_VERSIONS,
)

# Первый пункт любого списка — «Из сессии аккаунта». Он означает запрет
# подмены: параметры берутся из Base64-дампа каждого аккаунта, генератор
# «Авто» их не трогает. Без этой опции при 3+ потоках все аккаунты
# заливались с ОДНИМ телефоном из Конфигурации.
_SESSION_FIRST = ("session", "auto")
IG_VERSIONS = _SESSION_FIRST + tuple(_IG_VERSIONS.keys())
IOS_VERSIONS = _SESSION_FIRST + tuple(_IOS_DEVICES.keys())
ANDROID_VERSIONS = _SESSION_FIRST + tuple(_ANDROID_DEVICES.keys())
ANDROID_IG_BUILDS = _SESSION_FIRST + tuple(_ANDROID_IG_VERSIONS.keys())


def _config_fields(body: ConfigIn) -> dict:
    """Собирает поля конфигурации с жёсткой валидацией обязательных связей."""
    if not (body.name or "").strip():
        raise HTTPException(400, "название конфигурации обязательно")
    if not int(body.preset_id or 0):
        raise HTTPException(400, "пресет обязателен — выбери из списка пресетов")
    if not store._one("SELECT id FROM presets WHERE id = ?", (int(body.preset_id),)):
        raise HTTPException(400, f"пресета с id {body.preset_id} нет — обнови список")
    if not int(body.account_list_id or 0):
        raise HTTPException(400, "список аккаунтов обязателен")
    # Проверяем СУЩЕСТВОВАНИЕ списков, а не только «id > 0».
    # Раньше конфиг с account_list_id=1 при живых списках 2 и 3
    # сохранялся молча: связь указывала в пустоту, задача запускалась
    # с нулём аккаунтов, а в интерфейсе это выглядело как «нет аккаунтов».
    if not store._one("SELECT id FROM account_lists WHERE id = ?",
                      (int(body.account_list_id),)):
        raise HTTPException(
            400, f"списка аккаунтов с id {body.account_list_id} нет — "
                 "обнови список в Конфигурации")
    src = body.proxy_source if body.proxy_source in ("list", "proxy9") else "list"
    if src == "list" and not int(body.proxy_list_id or 0):
        raise HTTPException(
            400, "прокси обязателен: выбери список прокси или автозаказ 9proxy. "
                 "Запуск без прокси запрещён — аккаунты сгорят.")
    if src == "list" and not store._one(
            "SELECT id FROM proxy_lists WHERE id = ?",
            (int(body.proxy_list_id),)):
        raise HTTPException(
            400, f"списка прокси с id {body.proxy_list_id} нет — "
                 "обнови список в Конфигурации")
    platform = (body.device_platform or "ios").strip().lower()
    if platform not in ("ios", "android"):
        raise HTTPException(422, "платформа: ios / android")
    # «session» — «Из сессии аккаунта»: разрешаем наравне с «auto»,
    # иначе сохранение Конфигурации с этим пунктом падало бы с 422.
    from .engines.api_engine import is_from_session as _from_session

    ig = (body.ig_version or "auto").strip()
    if not _from_session(ig) and ig != "auto" \
            and ig not in IG_VERSIONS + ANDROID_IG_BUILDS:
        raise HTTPException(422, f"неизвестная версия Instagram: {ig}")
    ios = (body.ios_version or "auto").strip().lower()
    if not _from_session(ios) and ios != "auto" \
            and ios.replace(" ", "").lower() not in IOS_VERSIONS:
        raise HTTPException(422, f"неизвестная версия iOS: {ios}")
    android = (body.android_version or "auto").strip().lower()
    if not _from_session(android) and android != "auto" \
            and android not in ANDROID_VERSIONS:
        raise HTTPException(422, f"неизвестная версия Android: {android}")
    tls = (body.tls_mode or "ios").lower()
    if tls not in ("normal", "ios", "android"):
        raise HTTPException(422, "режим TLS: normal / ios / android")
    # платформа и TLS обязаны совпадать: Safari iOS при Android-профиле —
    # прямое расхождение ClientHello и User-Agent
    if platform == "android" and tls == "ios":
        raise HTTPException(422, "платформа Android не может использовать "
                                 "Safari iOS TLS — выбери android или normal")
    if platform == "ios" and tls == "android":
        raise HTTPException(422, "платформа iOS не может использовать "
                                 "Chrome/Android TLS — выбери ios или normal")
    auth = (body.auth_mode or "auto").lower()
    if auth not in ("auto", "cookies", "password"):
        raise HTTPException(422, "способ входа: auto / cookies / password")

    gmin = max(0, int(body.gap_min or 0))
    gmax = max(0, int(body.gap_max or 0))
    if gmax and gmax < gmin:
        gmax = gmin

    return {
        "name": body.name.strip(),
        "preset_id": int(body.preset_id),
        "account_list_id": int(body.account_list_id),
        "proxy_list_id": int(body.proxy_list_id) if src == "list" else 0,
        "proxy_source": src,
        "device_platform": platform,
        "ig_version": ig,
        "ios_version": ios,
        "android_version": android,
        "tls_mode": tls,
        "auth_mode": auth,
        "proxy_shuffle": 1 if body.proxy_shuffle else 0,
        "accs_per_proxy": max(1, int(body.accs_per_proxy or 1)),
        "concurrency": max(1, min(10, int(body.concurrency or 1))),
        "account_ids": (body.account_ids or "").strip(),
        "gap_min": gmin,
        "gap_max": gmax,
    }


@app.get("/api/configs")
def configs_list():
    rows = store.configs()
    for r in rows:
        pid = r.get("preset_id")
        r["preset_name"] = (store.preset(pid) or {}).get("name", "—") if pid else "—"
    return {"configs": rows}


@app.post("/api/configs")
def config_create(body: ConfigIn):
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "у конфигурации должно быть название")
    if store._one("SELECT id FROM configs WHERE name = ?", (name,)):
        raise HTTPException(400, f"конфигурация «{name}» уже есть")
    fields = _config_fields(body)
    fields.pop("name", None)          # add_config принимает name отдельно
    cid = store.add_config(name, **fields)
    return {"ok": True, "id": cid, "config": store.config(cid)}


@app.put("/api/configs/{cid}")
async def config_update(cid: int, request: Request):
    """
    Частичное обновление конфигурации.

    ТОТ ЖЕ БАГ, ЧТО БЫЛ У ПРЕСЕТОВ: здесь принимался ConfigIn, у которого
    все поля — с дефолтами (name="", preset_id=0, account_list_id=0…).
    Правишь один ползунок «потоков» — и валидатор видит name="" и отвечает
    «название конфигурации обязательно» (HTTP 400). То есть сохранить
    конфигурацию можно было только полной формой.

    Теперь берём СЫРОЙ JSON и пишем ровно присланные ключи.
    """
    cur = store.config(cid)
    if not cur:
        raise HTTPException(404, "нет такой конфигурации")
    try:
        raw = await request.json()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, f"тело запроса не JSON: {exc}")
    if not isinstance(raw, dict) or not raw:
        raise HTTPException(400, "пустое тело: нечего обновлять")

    # валидация только того, что реально прислали
    if "name" in raw and not str(raw.get("name") or "").strip():
        raise HTTPException(400, "название конфигурации не может быть пустым")
    if "preset_id" in raw:
        pid = int(raw.get("preset_id") or 0)
        if not pid:
            raise HTTPException(400, "пресет обязателен — выбери из списка")
        if not store._one("SELECT id FROM presets WHERE id = ?", (pid,)):
            raise HTTPException(400, f"пресета с id {pid} нет — обнови список")
    if "account_list_id" in raw:
        alid = int(raw.get("account_list_id") or 0)
        if alid and not store._one(
                "SELECT id FROM account_lists WHERE id = ?", (alid,)):
            raise HTTPException(400, f"списка аккаунтов с id {alid} нет")
    if "proxy_list_id" in raw:
        plid = int(raw.get("proxy_list_id") or 0)
        if plid and not store._one(
                "SELECT id FROM proxy_lists WHERE id = ?", (plid,)):
            raise HTTPException(400, f"списка прокси с id {plid} нет")
    if "device_platform" in raw:
        plat = str(raw.get("device_platform") or "").strip().lower()
        if plat not in ("ios", "android"):
            raise HTTPException(422, "платформа: ios / android")

    # Белый список колонок берём из ПОЛЕЙ МОДЕЛИ, а не из _config_fields():
    # та функция — валидатор, и на пустых дефолтах сама кидает 400
    # «название конфигурации обязательно». Именно на этом и падал
    # частичный PUT одного ползунка.
    allowed = set(ConfigIn.model_fields.keys()) | {"name"}
    fields = {k: v for k, v in raw.items() if k in allowed}
    dropped = sorted(set(raw) - allowed)
    if dropped:
        log.warning("конфигурация %s: неизвестные поля не сохранены: %s",
                    cid, ", ".join(dropped[:8]))
    if "name" in fields:
        fields["name"] = str(fields["name"]).strip()
    store.update_config(cid, **fields)
    res = {"ok": True, "config": store.config(cid), "updated": sorted(fields)}
    if dropped:
        res["skipped"] = dropped
    return res


@app.delete("/api/configs/{cid}")
def config_delete(cid: int):
    store.delete_config(cid)
    return {"ok": True}


# ---------------- подписи ----------------

@app.post("/api/captions/preview")
def captions_preview(body: CaptionPreview):
    """
    Предпросмотр подписи — с тегами, ровно как будет на заливе.

    Раньше здесь вызывался только captions.variants(): {tags} заменялся
    пустой строкой (это делает captions.macros), и в кнопке
    «Предпросмотр» теги никогда не появлялись — даже когда файл тегов
    загружен в пресет. Теперь пул собирается тем же tagbank.preset_tag_pool,
    что и в worker._apply_tags: один код — один результат.
    """
    from . import tagbank
    from .captions import variants

    text = body.text or ""
    pool: list[str] = []
    src = ""
    if body.preset_id:
        pr = store.preset(int(body.preset_id))
        pool, src = tagbank.preset_tag_pool(store, pr)
        # личные хэштеги аккаунта тоже участвуют (как на заливе)
        acc = None
        if body.account_id:
            try:
                acc = store.account(int(body.account_id))
            except Exception as exc:  # noqa: BLE001
                log.debug("аккаунт #%s не прочитан для предпросмотра тегов: %s",
                          body.account_id, exc)
                acc = None
        if acc and acc.get("hashtags"):
            pool = tagbank.pool_from_sources(pool, acc["hashtags"])

    out = []
    for i in range(max(1, min(int(body.count or 1), 20))):
        base = variants(text, 1, account=body.account, use_spintax=True)[0]
        if pool and tagbank.has_macro(text):
            line = tagbank.caption_tags(text, pool)
            base = captions_clean(tagbank.fill_tags_macro(base, line)
                                  .replace("{phrase}", ""))
        elif pool:
            # места под теги нет — показываем, что допишется в конец
            line = tagbank.caption_tags(text, pool)
            base = captions_clean(f"{base}\n\n{line}" if base.strip() else line)
        elif body.preset_id and tagbank.has_macro(text):
            # честно говорим, что тегов нет, вместо тихой пустой строки
            base = base.replace("{tags}", "[теги не заданы]")
        out.append(base)
    res = {"variants": out}
    if body.preset_id:
        res["tags_pool"] = len(pool)
        res["tags_source"] = src
        if not pool:
            res["warning"] = ("в пресете нет тегов: загрузи .txt с хэштегами "
                              "или добавь их в поле «Вставить наборы текстом»")
    return res


def captions_clean(text: str) -> str:
    """Чистка подписи (обёртка, чтобы не тянуть импорт в шапку файла)."""
    from .captions import clean
    return clean(text)


# ---------------- экспорт ----------------

@app.get("/api/export/csv")
def export_csv():
    import csv
    import io
    from fastapi.responses import StreamingResponse
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["аккаунт", "креатив", "движок", "статус", "проверено",
                "время_залива_сек", "опубликован", "ссылка", "ошибка"])
    for j in store.jobs(limit=10000):
        w.writerow([j["account_name"], j["filename"], j.get("engine", ""),
                    j["status"], "да" if j.get("verified") else "нет",
                    j.get("upload_sec", 0),
                    time.strftime("%Y-%m-%d %H:%M",
                                  time.localtime(j["published_at"]))
                    if j.get("published_at") else "",
                    f"https://instagram.com/reel/{j['media_code']}/"
                    if j.get("media_code") else "",
                    (j.get("error") or "")[:200]])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]), media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=kraken_results.csv"})


# ---------------- банк наборов тегов ----------------

class TagImport(BaseModel):
    text: str
    group: str = ""
    replace: bool = False
    preset_id: int = 0     # в какую изолированную базу пресета лить


class TagSetIn(BaseModel):
    phrase: str | None = None
    tags: str | None = None
    enabled: int | None = None
    grp: str | None = None


class TagPreview(BaseModel):
    caption: str = ""
    count: int = 5
    account: str = "username"
    preset_id: int = 0     # чей банк тегов показывать


class PresetTagsIn(BaseModel):
    """Настройки банка тегов — свои у каждого пресета."""
    tags_on: int | None = None
    tags_mode: str | None = None
    tags_phrase: int | None = None
    tags_norepeat: int | None = None
    tags_position: str | None = None


@app.get("/api/tagsets")
def tagsets_list(group: str = "", preset_id: int = -1):
    """
    Наборы тегов пресета. preset_id=-1 — все (для импорта и статистики),
    0 — старый банк без пресета, id>0 — изолированная база пресета.
    """
    from .tagbank import stats
    pid = None if preset_id is not None and int(preset_id) < 0 else int(preset_id)
    items = store.tagsets(group=group or None, preset_id=pid)
    return {"items": items, "stats": stats(items),
            "groups": store.tagset_groups(preset_id=pid),
            "preset_id": pid}


@app.post("/api/tagsets/import")
def tagsets_import(body: TagImport):
    from .tagbank import parse, stats
    items = parse(body.text, group=body.group.strip())
    if not items:
        raise HTTPException(400, "не нашёл ни одного набора с хэштегами")
    pid = int(getattr(body, "preset_id", 0) or 0)
    res = store.add_tagsets(items, replace=body.replace,
                            group=body.group.strip(), preset_id=pid)
    res["stats"] = stats(store.tagsets(preset_id=pid))
    log.info("банк тегов: +%s наборов (replace=%s)", res["added"], body.replace)
    return res


@app.post("/api/tagsets/upload")
async def tagsets_upload(file: UploadFile = File(...), group: str = Form(""),
                         replace: int = Form(0), preset_id: int = Form(0)):
    from .tagbank import parse, stats
    raw = await file.read()
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise HTTPException(400, "не могу прочитать файл — нужен UTF-8 или CP1251")
    grp = group.strip() or Path(file.filename or "").stem
    items = parse(text, group=grp)
    if not items:
        raise HTTPException(400, "в файле нет наборов с хэштегами")
    # параметр эндпоинта называется preset_id — pid здесь не существует.
    # Из-за опечатки загрузка файла с тегами падала с NameError (500).
    pid = int(preset_id or 0)
    res = store.add_tagsets(items, replace=bool(replace), group=grp,
                            preset_id=pid)
    res["group"] = grp
    res["stats"] = stats(store.tagsets(preset_id=pid))
    return res


@app.put("/api/tagsets/{tid}")
def tagsets_update(tid: int, body: TagSetIn):
    fields = {k: v for k, v in body.model_dump().items() if v is not None}
    if "tags" in fields and not fields["tags"].strip():
        raise HTTPException(400, "теги не могут быть пустыми")
    store.update_tagset(tid, **fields)
    return {"ok": True}


@app.post("/api/presets/{pid}/tags/import-old")
def preset_import_old_tags(pid: int):
    """
    Переносит банк тегов из старой вкладки «Теги» внутрь пресета.

    Старый банк — это наборы с preset_id=0 (или NULL). После импорта они
    принадлежат пресету и доступны только ему. Повторный импорт не создаёт
    дублей: совпадения по тексту тегов пропускаются.
    """
    from .tagbank import stats
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "нет такого пресета")
    old = store.tagsets(preset_id=0)
    if not old:
        return {"ok": True, "moved": 0,
                "reason": "в старом банке нет наборов — переносить нечего"}
    # копируем в пресет (add_tagsets сам отсеет дубли)
    items = [{"tags": it["tags"], "phrase": it.get("phrase") or "",
              "group": it.get("grp") or ""} for it in old]
    res = store.add_tagsets(items, preset_id=pid)
    return {"ok": True, "moved": res["added"], "skipped": res["skipped"],
            "total": len(store.tagsets(preset_id=pid)),
            "stats": stats(store.tagsets(preset_id=pid))}


@app.delete("/api/tagsets/{tid}")
def tagsets_delete(tid: int):
    store.delete_tagset(tid)
    return {"ok": True}


@app.post("/api/tagsets/clear")
def tagsets_clear(group: str = ""):
    return {"deleted": store.clear_tagsets(group)}


@app.post("/api/tagsets/reset-usage")
def tagsets_reset(group: str = ""):
    store.reset_tagset_usage(group)
    return {"ok": True}


@app.post("/api/presets/{pid}/tags/settings")
def preset_tags_settings(pid: int, body: PresetTagsIn):
    """
    Тумблеры банка тегов у конкретного пресета.

    Хранятся в самом пресете (tags_*), а не в общих настройках — иначе
    переключение «вставлять фразу» в одном пресете меняло бы поведение
    всех остальных, а банки у них разные.
    """
    pr = store.preset(pid)
    if not pr:
        raise HTTPException(404, "пресет не найден")
    data = {k: v for k, v in body.model_dump().items() if v is not None}
    if not data:
        return {"ok": True, "preset": pr}
    if "tags_mode" in data and data["tags_mode"] not in (
            "random", "even", "least_used"):
        raise HTTPException(422, "режим: random / even / least_used")
    if "tags_position" in data and data["tags_position"] not in (
            "append", "prepend", "placeholder"):
        raise HTTPException(422, "позиция: append / prepend / placeholder")
    for k in ("tags_on", "tags_phrase", "tags_norepeat"):
        if k in data:
            data[k] = 1 if str(data[k]).lower() in ("1", "true", "on", "yes") else 0
    store.update_preset(pid, **data)
    return {"ok": True, "preset": store.preset(pid)}


@app.post("/api/tagsets/preview")
def tagsets_preview(body: TagPreview):
    """Показывает, какие подписи получатся на следующих роликах."""
    from . import captions, tagbank
    s = store.settings()
    group = (s.get("tagbank_group") or "").strip()
    # берём банк конкретного пресета; если пусто — старый общий
    pid = int(getattr(body, "preset_id", 0) or 0)
    pool = (store.tagsets(group=group or None, enabled_only=True,
                          preset_id=pid) if pid else [])
    if not pool:
        pool = store.tagsets(group=group or None, enabled_only=True,
                             preset_id=0)
    if not pool:
        return {"variants": [], "message": "банк пуст — загрузи наборы"}
    # Настройки — из пресета (у каждого своя изолированная база),
    # глобальные tagbank_* только запасной вариант.
    pr = store.preset(pid) if pid else None

    def opt(pkey: str, gkey: str, default):
        if pr and pr.get(pkey) not in (None, ""):
            return pr.get(pkey)
        return s.get(gkey, default)

    def b(v) -> bool:
        return str(v).strip().lower() in ("1", "true", "yes", "on")

    mode = str(opt("tags_mode", "tagbank_mode", "random"))
    inc = b(opt("tags_phrase", "tagbank_include_phrase", "1"))
    pos = str(opt("tags_position", "tagbank_position", "append"))
    no_repeat = b(opt("tags_norepeat", "tagbank_no_repeat", "1"))
    out, used = [], set()
    for i in range(max(1, min(body.count, 20))):
        item = tagbank.pick(pool, mode=mode, used_ids=used if no_repeat else set())
        if not item:
            break
        base = captions.render(body.caption, account=body.account, index=i + 1,
                               use_spintax=store.sbool("caption_spintax"))
        out.append({"id": item["id"], "phrase": item.get("phrase", ""),
                    "tags": item["tags"],
                    "caption": captions.clean(
                        tagbank.apply(base, item, include_phrase=inc,
                                      position=pos))})
        used.add(item["id"])
        if no_repeat and len(used) >= len(pool):
            used.clear()
    return {"variants": out, "mode": mode, "pool": len(pool)}


@app.get("/api/tagsets/export")
def tagsets_export(group: str = ""):
    """Отдаёт банк текстом — чтобы сохранить или перенести."""
    from fastapi.responses import StreamingResponse
    items = store.tagsets(group=group or None)
    lines = []
    for it in items:
        if it.get("phrase"):
            lines.append(it["phrase"])
        lines.append(it["tags"])
        lines.append("")
    return StreamingResponse(
        iter(["\n".join(lines)]), media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=tagsets.txt"})


# ---------------- пошаговый лог ----------------

@app.get("/api/steps")
def steps_list(limit: int = 120, account_id: int = 0, since: float = 0):
    return {"items": store.steps(limit=limit, account_id=account_id or None,
                                 since=since)}


@app.post("/api/steps/clear")
def steps_clear():
    store.clear_steps()
    return {"ok": True}


@app.get("/api/totp/clock")
def totp_clock():
    from .totp import clock_skew
    return clock_skew()


# ---------------- вход через видимый браузер ----------------

class BrowserLoginIn(BaseModel):
    headless: int = 0
    timeout: int = 300
    autofill: int = 1
    keep_profile: int = 1


@app.post("/api/accounts/{aid}/browser-login")
def browser_login_start(aid: int, body: BrowserLoginIn | None = None):
    """Открывает НАСТОЯЩЕЕ окно браузера, ждёт входа, забирает куки в аккаунт."""
    from . import browser_login as bl
    acc = store.account(aid)
    if not acc:
        raise HTTPException(404, "аккаунт не найден")
    body = body or BrowserLoginIn()
    st = bl.status(aid)
    if st.get("state") == "running":
        raise HTTPException(400, "окно уже открыто — закончи вход или отмени")

    profile = (DATA_DIR / "sessions" / acc["name"] / "browser") if body.keep_profile else None

    def worker_thread():
        try:
            res = bl.login(
                aid, acc["username"], acc.get("password", ""),
                acc.get("proxy_dsn"),
                headless=bool(body.headless), timeout=body.timeout,
                profile_dir=profile, autofill=bool(body.autofill),
                on_step=lambda m, stage, lvl: store.step(aid, m, stage=stage,
                                                         level=lvl))
            store.update_account(aid, cookies=json.dumps(res["cookies"]),
                                 auth_mode="auto")
            # старая сессия может конфликтовать с новыми куками — убираем
            # все файлы сессии аккаунта (session.json, device.json, кэш)
            try:
                from .session_files import purge_account_sessions
                purge_account_sessions(acc)
            except Exception as exc:  # noqa: BLE001
                log.warning("очистка кэша сессии после браузерного входа: %s",
                            exc)
            store.set_status(aid, "ok", "вход через браузер, куки сохранены")
            store.step(aid, f"✅ куки сохранены в аккаунт ({res['count']} шт), "
                            "теперь залив пойдёт через API", stage="browser")
            log.info("[%s] браузерный вход: %d кук", acc["username"], res["count"])
        except Exception as exc:  # noqa: BLE001
            store.step(aid, f"❌ браузерный вход: {exc}", stage="browser",
                       level="error")
            # Чекпоинт — это НЕ мёртвый аккаунт: пользователю нужно пройти
            # проверку в браузере, а не менять куки или выбрасывать аккаунт.
            text = str(exc).lower()
            if "challenge" in text or "чекпоинт" in text or "проверк" in text:
                store.set_status(aid, "challenge",
                                 "нужно пройти проверку в браузере")
            else:
                store.set_status(aid, "error", str(exc)[:300])

    threading.Thread(target=worker_thread, daemon=True).start()
    return {"ok": True, "message": "окно браузера открывается"}


@app.get("/api/accounts/{aid}/browser-login/status")
def browser_login_status(aid: int):
    from . import browser_login as bl
    return bl.status(aid)


@app.post("/api/accounts/{aid}/browser-login/cancel")
def browser_login_cancel(aid: int):
    from . import browser_login as bl
    bl.cancel(aid)
    return {"ok": True}


# ================= ОБНОВЛЕНИЕ ИЗ GITHUB =================

@app.get("/api/update/check")
def update_check():
    """Проверить новую версию на GitHub (быстро, с таймаутом)."""
    return updater.check(force=True)


@app.get("/api/update/status")
def update_status():
    """Прогресс фонового обновления: idle/checking/downloading/…."""
    return updater.job_status()


@app.post("/api/update/apply")
def update_apply():
    """
    Скачать и установить обновление.

    Обновление завершает процесс и перезапускает программу: helper ждёт выхода
    и подменяет файлы. Поэтому во время залива обновляться нельзя — иначе
    оборвём публикацию на середине.
    """
    if runner.busy_count:
        raise HTTPException(status_code=409,
                            detail="Остановите залив перед обновлением")
    return updater.begin_update()
