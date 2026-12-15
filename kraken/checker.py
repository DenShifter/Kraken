"""
KRAKEN · массовый чекер аккаунтов.

Проверяет пачку аккаунтов (до 50 000 строк) в несколько потоков и раскладывает
их по статусам. Главный принцип — НЕ ВРАТЬ про баны:

    live        — профиль прочитался: сессия рабочая
    checkpoint  — Instagram просит подтверждение (2FA / SMS / e-mail)
    banned      — Instagram ЯВНО сказал: аккаунт заблокирован / удалён
    badpass     — Instagram ЯВНО сказал: неверный пароль
    network     — 429 / HTML-заглушка / прокси не отвечает — виноват прокси,
                  аккаунт НЕ наказан, предлагаем перепроверку на другом прокси

Пароль и куки нигде не логируются и не уходят в GUI целиком.
"""
from __future__ import annotations

import logging
import queue
import random
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("kraken.checker")

# Статусы и их человеческие подписи. Порядок = порядок в интерфейсе.
STATUSES = {
    "live": "Живой",
    "checkpoint": "Чекпоинт / 2FA",
    "banned": "Забанен",
    "badpass": "Неверный пароль",
    "network": "Лимит / Сеть (429)",
    "throttle": "Ограничение IG",
    "pending": "В очереди",
    "checked": "Проверен",
}


@dataclass
class Row:
    """Одна строка проверки."""
    idx: int
    raw: str
    login: str = ""
    password: str = ""
    totp: str = ""
    cookies: str = ""
    sessionid: str = ""
    ds_user_id: str = ""
    auth_mode: str = "auto"
    source: str = ""
    # результат
    status: str = "pending"
    detail: str = ""
    username: str = ""          # настоящий @username из профиля
    followers: int = 0
    following: int = 0
    media_count: int = 0
    reels_views: int = 0
    reels_likes: int = 0
    proxy: str = ""
    device: str = ""            # какое устройство применилось (iPhone 16 Pro)
    tls: str = ""               # какой TLS реально встал: ios | android | normal
    checked_at: float = 0.0
    # ── параметры из Base64-сессии ──
    # Нужны, чтобы чекер проверял РОДНОЙ телефон аккаунта, а не шаблон из
    # Конфигурации: иначе аккаунт с iPhone11,6 проверялся как iPhone17,2.
    platform: str = ""
    ios_token: str = ""
    ios_model: str = ""
    ios_version: str = ""
    ios_device_json: str = ""
    ios_ua_json: str = ""
    ios_app_json: str = ""
    ios_meta_json: str = ""
    uuids: str = ""

    def to_public(self) -> dict:
        """Отдаём в GUI без пароля и без кук."""
        return {
            "idx": self.idx,
            "raw": _mask_row(self.raw),
            "login": self.login,
            "status": self.status,
            "status_label": STATUSES.get(self.status, self.status),
            "detail": self.detail,
            "username": self.username,
            "followers": self.followers,
            "following": self.following,
            "media_count": self.media_count,
            "reels_views": self.reels_views,
            "reels_likes": self.reels_likes,
            "auth_mode": self.auth_mode,
            "source": self.source,
            "has_session": bool(self.sessionid),
            "has_totp": bool(self.totp),
            "proxy": self.proxy,
            "device": self.device,
            "tls": self.tls,
            "checked_at": self.checked_at,
        }


def _mask_row(raw: str) -> str:
    """Строка для показа: пароль заменён звёздочками."""
    try:
        from . import parser as accparser
        p = accparser.normalize(raw)
        login = p.get("username") or ""
        if not login:
            return raw[:40] + ("…" if len(raw) > 40 else "")
        return f"{login}:***"
    except Exception:  # noqa: BLE001
        return raw[:40]


class CheckerJob:
    """
    Один прогон проверки.

    Потоки берут строки из очереди и пишут результат обратно. Все счётчики
    обновляются под замком, чтобы прогресс-бар не «дёргался» и не терял строки.
    """

    # Проверка аккаунтов ВСЕГДА идёт с iPhone и iOS TLS.
    # Это не настройка: смена пароля и логин с Android-отпечатка на аккаунте,
    # который заливался с iPhone, выглядит как перехват сессии.
    # «session» = «Из сессии аккаунта»: чекер проверяет аккаунт с ТОГО
    # телефона, с которого живёт его Base64-сессия. При «auto» генератор
    # подставлял случайную пару (iPhone17,2 / iOS 18.3) поверх родной.
    CHECK_SETTINGS = {
        "device_platform": "ios",
        "ios_version": "session",
        "ig_version": "session",
        "tls_mode": "ios",
        "checker": True,
    }

    def __init__(self, rows: list[Row], threads: int = 5,
                 use_proxy_pool: bool = True, timeout: int = 45,
                 proxies: list[str] | None = None):
        self.rows = rows
        self.threads = max(1, min(20, int(threads or 1)))
        self.use_proxy_pool = use_proxy_pool
        self.timeout = timeout
        # An API request may select one particular proxy list/source. Keep
        # that resolved pool on the job instead of re-reading a global pool
        # later. ``None`` preserves the legacy callback fallback for callers
        # which do not provide a pool explicitly.
        self._provided_proxies = (None if proxies is None
                                  else list(proxies))
        self.started_at = time.time()
        self.finished_at = 0.0
        self.stop_flag = threading.Event()
        self._lock = threading.Lock()
        self._done = 0
        self._workers: list[threading.Thread] = []
        self._proxies: list[str] = []
        # Очередь, а не общий список: иначе каждый поток перебирает ВСЕ
        # строки, и одна строка проверяется столько раз, сколько потоков.
        self._queue: queue.Queue[Row | None] = queue.Queue()
        for row in rows:
            if row.status == "pending":
                self._queue.put(row)
        self.counts: dict[str, int] = {k: 0 for k in STATUSES}

    # ---------- прогресс ----------

    def progress(self) -> dict:
        with self._lock:
            done, total = self._done, len(self.rows)
            counts = dict(self.counts)
        elapsed = (self.finished_at or time.time()) - self.started_at
        rate = done / elapsed if elapsed > 0 and done else 0
        left = (len(self.rows) - done) / rate if rate > 0 else 0
        return {
            "running": bool(self._workers and any(w.is_alive()
                                                  for w in self._workers)),
            "total": total, "done": min(done, total) if total else done,
            "counts": counts,
            "percent": round(min(done, total) / total * 100, 1) if total else 0,
            "elapsed_sec": round(elapsed, 1),
            "rate_per_min": round(rate * 60, 1),
            "eta_sec": round(left, 0),
            "threads": self.threads,
        }

    # ---------- запуск ----------

    def start(self) -> None:
        if self.rows:
            if self._provided_proxies is not None:
                self._proxies = list(self._provided_proxies)
            else:
                self._proxies = _pick_proxies() if self.use_proxy_pool else []
            # ни одного запроса с домашнего IP: без прокси проверку не начинаем
            if not self._proxies:
                for row in self.rows:
                    if row.status == "pending":
                        row.status = "network"
                        row.detail = "проверка отменена: не выбран пул прокси"
                log.warning("checker: нет прокси — прогон отменён")
                return
        n = min(self.threads, max(1, len(self.rows)))
        for i in range(n):
            t = threading.Thread(target=self._worker, args=(i,), daemon=True,
                                 name=f"checker-{i}")
            t.start()
            self._workers.append(t)

    def stop(self) -> None:
        """Плавная остановка: текущие строки доделываются, новые не берутся."""
        self.stop_flag.set()

    def _worker(self, num: int) -> None:
        # разброс старта: 20 потоков одновременно = всплеск, который
        # Instagram любит показывать капчей
        time.sleep(random.uniform(0, 1.2))
        while not self.stop_flag.is_set():
            try:
                row = self._queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._check_row(row, num)
            except Exception as exc:  # noqa: BLE001
                # строка не должна «зависнуть» из-за ошибки в самой проверке
                log.warning("checker: строка %s упала: %s", row.idx, exc)
                row.status, row.detail = "network", f"{exc}"[:160]
                with self._lock:
                    self._done += 1
                    self.counts[row.status] = self.counts.get(row.status, 0) + 1
            finally:
                self._queue.task_done()
            time.sleep(random.uniform(0.4, 1.6))
        with self._lock:
            if not any(w.is_alive() and w is not threading.current_thread()
                       for w in self._workers):
                self.finished_at = self.finished_at or time.time()

    # ---------- проверка одной строки ----------

    def _check_row(self, row: Row, num: int) -> None:
        from .engines import make_engine

        proxy_dsn = self._proxies[num % len(self._proxies)] if self._proxies else ""
        row.proxy = proxy_dsn.split("@")[-1] if proxy_dsn else ""

        # Поля дампа обязаны доехать до движка: иначе для аккаунта с
        # Base64-сессией чекер строил клиента по шаблону из Конфигурации
        # (iPhone17,2 / iOS 18.3) и проверял НЕ тот телефон, с которого
        # сессия жила. session_device() в ApiEngine берёт их первыми.
        account = {
            "id": 0, "name": row.login or f"row{row.idx}",
            "username": row.login, "password": row.password,
            "totp_secret": row.totp, "cookies": row.cookies,
            "auth_mode": row.auth_mode, "proxy_dsn": proxy_dsn,
        }
        for key in ("platform", "ios_token", "ios_model", "ios_version",
                    "ios_device_json", "ios_ua_json", "ios_app_json",
                    "ios_meta_json", "uuids"):
            val = getattr(row, key, None)
            if val:
                account[key] = val

        engine = None
        try:
            engine = make_engine(
                "api", account,
                Path(tempfile.gettempdir()) / "kraken_checker_sessions",
                proxy_dsn, dict(self.CHECK_SETTINGS))
            # устройство известно сразу, TLS ставится в _build() — успей
            # записать их до login(), иначе при сетевой ошибке отчёт пустой
            row.device = getattr(engine, "device_label", "")
            try:
                engine.login()
            finally:
                # tls_applied выставляется внутри login()/_build(); при падении
                # сети он всё равно должен попасть в отчёт
                row.tls = getattr(engine, "tls_applied", "")

            # профиль = доказательство, что сессия рабочая
            info = engine.account_info()
            row.status = "live"
            row.username = info.username or row.login
            row.followers = info.followers or 0
            row.following = info.following or 0
            row.media_count = info.media_count or 0
            row.detail = "профиль прочитан"

            # свежая сессия после входа по паролю: сохраняем,
            # чтобы в базу ушёл готовый вход без пароля
            try:
                jar = engine.session_cookies() if hasattr(
                    engine, "session_cookies") else {}
                if jar.get("sessionid"):
                    row.cookies = "; ".join(f"{k}={v}" for k, v in jar.items())
                    row.sessionid = jar["sessionid"]
                    row.ds_user_id = jar.get("ds_user_id", "")
                    row.auth_mode = "cookies"
            except Exception as exc:  # noqa: BLE001
                # без cookies аккаунт останется «мёртвым» в базе, хотя
                # сессия жива — раньше это происходило без единой строки
                log.debug("чекер: cookies не извлечены (%s): %s",
                          getattr(row, "username", "?"), exc)

            # статистика Reels — не критична: аккаунт уже признан живым
            try:
                v, l = _reels_stats(engine)
                row.reels_views, row.reels_likes = v, l
            except Exception as exc:  # noqa: BLE001
                log.debug("чекер: статистика Reels недоступна (%s): %s",
                          getattr(row, "username", "?"), exc)

        except Exception as exc:  # noqa: BLE001
            self._classify(row, exc)
        finally:
            try:
                if engine:
                    engine.close()
            except Exception:  # noqa: BLE001
                pass
            row.checked_at = time.time()
            with self._lock:
                self._done += 1
                self.counts[row.status] = self.counts.get(row.status, 0) + 1

    def _classify(self, row: Row, exc: Exception) -> None:
        """Раскладывает ошибку по статусам — без ложных банов."""
        from .engines.base import ErrorKind, classify_exception

        err = classify_exception(exc)
        kind = getattr(err, "kind", None)
        text = str(exc).lower()

        # 1) сеть, прокси и 429 — виноват адрес, аккаунт не трогаем
        # Прокси 407 (Proxy Authentication Required) раньше сюда не
        # попадал: он шёл как UNKNOWN и ниже мог стать "auth". Чекер
        # записывал живой аккаунт в «мёртвые» из-за мёртвого адреса.
        if kind in (ErrorKind.NETWORK, ErrorKind.PROXY) \
                or "429" in text or "<!doctype" in text \
                or "response 407" in text or "407 proxy" in text:
            row.status = "network"
            row.detail = ("Прокси отказал в авторизации (407) — аккаунт НЕ "
                          "забанен, перепроверь на другом прокси"
                          if kind == ErrorKind.PROXY
                          else "Instagram ограничил запросы (429) или прокси "
                               "не ответил — аккаунт НЕ забанен, "
                               "перепроверь на другом прокси")
            return

        # 2) Instagram притормозил запросы (антибот): не бан, нужна пауза
        if kind == ErrorKind.THROTTLE:
            row.status = "throttle"
            row.detail = ("Instagram временно ограничил запросы с этого IP. "
                          "Аккаунт НЕ забанен — повтори через 15–60 мин на "
                          "другом прокси")
            return

        # 3) явно приостановленный аккаунт — отдельный статус, не checkpoint
        if kind == ErrorKind.BANNED:
            row.status = "banned"
            row.detail = "Instagram сообщил: аккаунт забанен (suspended)"
            return

        # 4) чекпоинт / двухфакторка
        if kind == ErrorKind.CHALLENGE:
            row.status = "checkpoint"
            row.detail = "Instagram требует подтверждение входа"
            return

        # 3) явный бан — только если Instagram правда так сказал
        banned_markers = (
            "user has been deleted", "account has been deleted",
            "your account has been disabled", "account disabled",
            "user deactivated", "account is deactivated",
            "we suspended", "suspended your account",
        )
        if any(m in text for m in banned_markers):
            row.status = "banned"
            row.detail = "Instagram сообщил: аккаунт удалён или заблокирован"
            return

        # 4) неверный пароль — Instagram ответил отказом авторизации
        badpass_markers = (
            "bad_password", "invalid_password", "incorrect password",
            "password you entered", "the password you entered",
            "неверный пароль",
        )
        if kind == ErrorKind.AUTH or any(m in text for m in badpass_markers):
            # «аут» без явного пароля может быть и протухшей сессией:
            # если вход шёл по кукам — это не бан и не неверный пароль
            if row.auth_mode == "cookies" or row.sessionid:
                row.status = "badpass"
                row.detail = ("сессия не принята — куки просрочены. "
                              "Аккаунт не забанен, попробуй вход по паролю")
            else:
                row.status = "badpass"
                row.detail = "Instagram не принял логин или пароль"
            return

        # 5) всё остальное: считаем сетью, не наказывая аккаунт.
        # Молча ставить «забанен» из-за таймаута — худшее, что можно
        # сделать: владелец выбросит живой аккаунт.
        row.status = "network"
        row.detail = f"не удалось проверить: {str(exc)[:160]}"


def _reels_stats(engine) -> tuple[int, int]:
    """
    Суммарные просмотры и лайки последних Reels.

    Берём 12 последних медиа: у Reels есть play_count / view_count,
    у обычных фото их нет.
    """
    medias = engine.user_medias(amount=12)
    views = likes = 0
    for m in medias:
        v = int(m.get("views") or 0)
        if v:
            views += v
            likes += int(m.get("likes") or 0)
    return views, likes


#: Заполняется API перед стартом: рабочие прокси из базы.
#: Чекер не открывает базу сам — он не должен зависеть от API-слоя.
_PROXY_SOURCE = None


def set_proxy_source(fn) -> None:
    """API передаёт сюда функцию, возвращающую список строк прокси."""
    global _PROXY_SOURCE
    _PROXY_SOURCE = fn


def _pick_proxies() -> list[str]:
    """Берём рабочие прокси из базы, чтобы не светить IP машины."""
    if _PROXY_SOURCE is None:
        return []
    try:
        return list(_PROXY_SOURCE() or [])
    except Exception as exc:  # noqa: BLE001
        log.warning("checker: прокси не получены: %s", exc)
        return []


def parse_lines(text: str) -> list[Row]:
    """
    Разбирает вставленный текст в строки проверки.

    Понимает все форматы:
        login:pass
        login:pass:totp
        login:pass::Bearer IGT:2:...:cookies
        login:pass:totp:cookies
        чистые куки (sessionid=...; ds_user_id=...)
    """
    from . import parser as accparser

    rows: list[Row] = []
    for i, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Чистые куки (без логина) проверяем ДО normalize: он принял бы
        # «sessionid=4%3Axyz» за логин и строку бы отбросило.
        pure_cookies = False
        if accparser.looks_like_cookies(line) and ":" not in line.split(";")[0]:
            pure_cookies = True

        try:
            p = accparser.normalize(line) if not pure_cookies else {}
        except Exception:  # noqa: BLE001
            p = {}

        if pure_cookies:
            try:
                from . import cookies as cookiemod
                jar = cookiemod.parse(line)
            except Exception as exc:  # noqa: BLE001
                jar = {}
                log.debug("checker: куки не разобраны: %s", exc)
            sid = jar.get("sessionid", "")
            if not sid:
                continue
            rows.append(Row(
                idx=i, raw=line, login=f"cookies_{i}", cookies=line,
                sessionid=sid, ds_user_id=jar.get("ds_user_id", ""),
                auth_mode="cookies", source="чистые куки",
            ))
            continue

        login = (p.get("username") or "").strip()
        cookies = p.get("cookies", "")
        sid = p.get("sessionid", "")
        if not login:
            continue

        # ── параметры устройства из Base64-дама ──
        # Разбираем строку так же, как массовый импорт: движку нужны
        # токен, модель и JSON-ы ua/app/device, иначе он построит клиента
        # по шаблону из Конфигурации.
        shaped: dict = {}
        try:
            plat = accparser.platform_for(p, "")
            if plat == "ios":
                p["raw"] = line
                shaped = accparser.split_platform_session(p, "ios")
        except Exception as exc:  # noqa: BLE001
            log.debug("checker: iOS-дамп не разобрался: %s", exc)
            shaped = {}

        import json as _json
        rows.append(Row(
            idx=i, raw=line, login=login,
            password=p.get("password", ""),
            totp=p.get("totp_secret", ""),
            cookies=cookies, sessionid=sid,
            ds_user_id=p.get("ds_user_id", ""),
            auth_mode=accparser.auth_mode_for(p) if sid else "auto",
            source=shaped.get("source") or p.get("source", ""),
            platform=("ios" if shaped.get("ios_token") else ""),
            ios_token=shaped.get("ios_token", "") or "",
            ios_model=shaped.get("ios_model", "") or "",
            ios_version=shaped.get("ios_version", "") or "",
            ios_device_json=_json.dumps(shaped.get("ios_device") or {},
                                        ensure_ascii=False),
            ios_ua_json=_json.dumps(shaped.get("ios_ua") or {},
                                    ensure_ascii=False),
            ios_app_json=_json.dumps(shaped.get("ios_app") or {},
                                     ensure_ascii=False),
            ios_meta_json=_json.dumps(shaped.get("ios_session_meta") or {},
                                      ensure_ascii=False),
        ))
    return rows
