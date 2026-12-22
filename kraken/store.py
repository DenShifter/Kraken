"""SQLite: аккаунты, прокси, креативы, задания, статистика, события."""
from __future__ import annotations

import json
import logging
import random
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, time as dt_time, timedelta, timezone
from pathlib import Path
from typing import Any


_LEGACY_MOJIBAKE_PAIR = re.compile(r"[РС][\u0400-\u04ff]")
_LEGACY_TEXT_FIELDS = frozenset({"message", "error", "status_detail", "detail"})


def _decode_legacy_text(value: Any) -> Any:
    """Decode strongly recognizable UTF-8-as-CP1251 text from old DB rows.

    This is intentionally a read-only compatibility shim. New log writes keep
    the caller's Unicode text unchanged; only legacy human-readable fields are
    repaired as rows are returned from SQLite.
    """
    if not isinstance(value, str):
        return value
    markers = len(_LEGACY_MOJIBAKE_PAIR.findall(value))
    if markers < 4:
        return value
    try:
        decoded = value.encode("cp1251").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return value
    if len(_LEGACY_MOJIBAKE_PAIR.findall(decoded)) >= markers:
        return value
    return decoded


def _decode_legacy_row(row: Any) -> dict:
    """Return one SQLite row with legacy log fields decoded on read."""
    data = dict(row)
    for field in _LEGACY_TEXT_FIELDS:
        if field in data:
            data[field] = _decode_legacy_text(data[field])
    return data


def _decode_task_row(row: Any) -> dict:
    """Decode additive task-result JSON while keeping legacy task rows readable."""
    data = _decode_legacy_row(row)
    raw = data.get("result_json")
    try:
        parsed = json.loads(str(raw or "{}")) if raw else {}
    except (TypeError, ValueError):
        parsed = {}
    if isinstance(parsed, dict) and parsed:
        try:
            from . import http_log
            parsed = http_log.sanitize_task_result(parsed)
        except Exception:  # noqa: BLE001
            parsed = {}
        data["result"] = parsed
        data.update(parsed)
    else:
        data["result"] = {}
    return data


log = logging.getLogger("kraken.store")

# Terminal tasks are immutable: a late runner/setup callback must not rewrite a
# completed result after a concurrent stop or monitor has already finalized it.
_TERMINAL_TASK_STATUSES = frozenset({
    "done", "complete", "completed", "failed", "partial_failed",
    "session_expired", "stopped", "cancelled", "error",
})
_TERMINAL_JOB_STATUSES = frozenset({
    "published", "failed", "error", "banned", "limited", "skipped",
    "stopped", "cancelled",
})
_TERMINAL_TASK_STATUS_LIST = tuple(sorted(_TERMINAL_TASK_STATUSES))


def _saved_ios_authorization(value: Any) -> str:
    """Normalize valid saved auth and reject empty/stub/malformed Bearer values."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        from . import ios_session
        if ios_session.is_valid_ig_authorization(raw):
            token = ios_session.extract_token(raw)
            return (token if token and ios_session.is_valid_ig_authorization(token)
                    else raw)
        # Do not salvage a malformed Bearer header by truncating at whitespace.
        if raw[:6].lower() == "bearer":
            return ""
        token = ios_session.extract_token(raw)
        return token if ios_session.is_valid_ig_authorization(token) else ""
    except Exception:  # noqa: BLE001
        return ""


def _sanitize_log_message(message: Any) -> str:
    """Apply the same private-value redaction at persistent log boundaries."""
    text = str(message or "")
    try:
        from . import http_log
        return http_log.mask_trace_text(text)
    except Exception as exc:  # noqa: BLE001
        # Logging is best-effort, but a sanitizer failure must not persist the
        # original untrusted message where it could contain credentials.
        log.debug("log message redaction failed: %s", type(exc).__name__)
        return "[сообщение скрыто: не удалось проверить чувствительные данные]"


def _is_full_http_diagnostic(message: str) -> bool:
    """Keep complete, redacted HTTP failures/redirects and rupload diagnostics."""
    text = str(message or "")
    if not text.startswith("ПОДРОБНЫЕ ЛОГИ ·"):
        return False
    low = text.lower()
    status_match = re.search(r"·\s*http\s+([0-9]{3})(?:\D|$)", low)
    http_status = int(status_match.group(1)) if status_match else 0
    http_failure = (http_status >= 400
                    or http_status in {301, 302, 303, 307, 308})
    transport_failure = " · ошибка:" in low
    rupload_diagnostic = (
        ("/rupload_igphoto/" in low or "/rupload_igvideo/" in low)
        and "x-instagram-rupload-params=" in low)
    return http_failure or transport_failure or rupload_diagnostic


from . import dbaudit

SCHEMA = """
CREATE TABLE IF NOT EXISTS proxies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    dsn         TEXT NOT NULL,
    rotate_url  TEXT,
    country     TEXT DEFAULT '',
    enabled     INTEGER DEFAULT 1,
    last_ip     TEXT,
    last_check  REAL,
    status      TEXT DEFAULT 'unknown',
    latency_ms  INTEGER,
    created_at  REAL
);

CREATE TABLE IF NOT EXISTS accounts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    -- name уникален В ПРЕДЕЛАХ СПИСКА (индекс idx_acc_list_name), а не глобально:
    -- один и тот же логин может лежать в двух списках, чтобы проверка
    -- «Есть в списке ...» находила межсписковые дубли
    name           TEXT NOT NULL,
    username       TEXT NOT NULL,
    password       TEXT NOT NULL DEFAULT '',
    proxy_id       INTEGER REFERENCES proxies(id) ON DELETE SET NULL,
    engine         TEXT DEFAULT 'api',
    anti_profile   TEXT DEFAULT '',
    enabled        INTEGER DEFAULT 1,
    posts_per_day  INTEGER DEFAULT 3,
    hashtags       TEXT DEFAULT '',
    rotate_proxy   INTEGER DEFAULT 1,
    cookies        TEXT DEFAULT '',
    totp_secret    TEXT DEFAULT '',
    auth_mode      TEXT DEFAULT 'auto',
    batch_size     INTEGER DEFAULT 0,
    -- Платформа аккаунта: ios | android.
    -- ios = СТРОГО нативный Apple iOS API: только Base64 / Bearer IGT:2,
    -- без веб-кук, без login_by_sessionid и без входа по паролю.
    platform       TEXT DEFAULT 'ios',
    ios_token      TEXT DEFAULT '',
    ios_model      TEXT DEFAULT '',
    ios_version    TEXT DEFAULT '',
    -- Полный дамп iOS-сессии: все поля device (guid, family_device_id,
    -- pigeon_session, fb_anon_id, cloud_trust…), ua_profile, app и мета
    -- сессии (mid, csrf, www_claim). Хранится как JSON: набор полей у
    -- разных дамперов разный, отдельными колонками он не влезает.
    ios_device_json TEXT DEFAULT '',
    ios_ua_json    TEXT DEFAULT '',
    ios_app_json   TEXT DEFAULT '',
    ios_meta_json  TEXT DEFAULT '',
    status         TEXT DEFAULT 'new',
    status_detail  TEXT DEFAULT '',
    cooldown_until REAL DEFAULT 0,
    errors_today   INTEGER DEFAULT 0,
    errors_date    TEXT,
    ig_user_id     TEXT,
    followers      INTEGER DEFAULT 0,
    first_seen     REAL,
    last_login     REAL,
    last_post      REAL,
    created_at     REAL,
    -- список аккаунтов (архитектура «списков»): колонка должна быть
    -- в базовой схеме, иначе на чистой базе падает add_account(list_id=)
    list_id        INTEGER DEFAULT 0,
    note           TEXT DEFAULT '',
    -- Волна 5: «Отработан» и привязка строки профиля из CSV
    exhausted      INTEGER DEFAULT 0,
    exhausted_at   REAL DEFAULT 0,
    profile_row    INTEGER DEFAULT 0,
    story_link     TEXT DEFAULT '',
    -- Явно изменённые edit_profile-поля после подтверждённого ответа API.
    -- Сырые значения не выдаются через публичный API/UI.
    profile_fields_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS creatives (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    filename     TEXT NOT NULL,
    path         TEXT NOT NULL,
    uniq_path    TEXT,
    file_hash    TEXT NOT NULL,
    caption      TEXT DEFAULT '',
    source_kind  TEXT DEFAULT 'media',
    duration     REAL DEFAULT 0,
    width        INTEGER DEFAULT 0,
    height       INTEGER DEFAULT 0,
    size_mb      REAL DEFAULT 0,
    uniq_status  TEXT DEFAULT 'raw',
    uniq_error   TEXT,
    enabled      INTEGER DEFAULT 1,
    created_at   REAL,
    UNIQUE (file_hash)
);

CREATE TABLE IF NOT EXISTS jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    -- Keep completed job history when a used creative is removed. The batch
    -- payload below is the authoritative list for multi-post jobs.
    creative_id  INTEGER REFERENCES creatives(id) ON DELETE SET NULL,
    creative_ids TEXT DEFAULT '[]',
    total_count  INTEGER DEFAULT 1,
    completed_count INTEGER DEFAULT 0,
    status       TEXT DEFAULT 'pending',
    attempts     INTEGER DEFAULT 0,
    scheduled_at REAL,
    started_at   REAL,
    published_at REAL,
    media_pk     TEXT,
    media_code   TEXT,
    engine       TEXT DEFAULT '',
    upload_sec   REAL DEFAULT 0,
    verified     INTEGER DEFAULT 0,
    config_id    INTEGER DEFAULT 0,
    preset_id    INTEGER DEFAULT 0,
    error        TEXT,
    created_at   REAL,
    -- к какому запуску относится задание: без этого счётчики
    -- в карточке задания не сверить с реальными статусами
    task_id       INTEGER DEFAULT 0,
    -- force_now = 1: «Запустить сейчас (без ожидания)». Задание с этим
    -- флагом игнорирует рабочее окно и отложенный старт. Флаг живёт В
    -- ЗАДАНИИ, а не в настройках, ровно потому, что это разовое «сейчас»,
    -- а не новый режим работы: следующий запуск пресета пойдёт по
    -- расписанию, как обычно.
    force_now     INTEGER DEFAULT 0,
    intro_creative_id INTEGER DEFAULT 0,
    intro_key     TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status, scheduled_at);

CREATE TABLE IF NOT EXISTS media_stats (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    job_id       INTEGER REFERENCES jobs(id) ON DELETE SET NULL,
    media_pk     TEXT NOT NULL,
    media_code   TEXT,
    caption      TEXT,
    taken_at     REAL,
    likes        INTEGER DEFAULT 0,
    comments     INTEGER DEFAULT 0,
    views        INTEGER DEFAULT 0,
    plays        INTEGER DEFAULT 0,
    shares       INTEGER DEFAULT 0,
    saves        INTEGER DEFAULT 0,
    engine       TEXT DEFAULT '',
    collected_at REAL,
    UNIQUE (media_pk, collected_at)
);

CREATE TABLE IF NOT EXISTS account_stats (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    followers    INTEGER DEFAULT 0,
    following    INTEGER DEFAULT 0,
    media_count  INTEGER DEFAULT 0,
    total_likes  INTEGER DEFAULT 0,
    total_views  INTEGER DEFAULT 0,
    total_comments INTEGER DEFAULT 0,
    posts_24h    INTEGER DEFAULT 0,
    collected_at REAL
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER,
    level      TEXT,
    message    TEXT,
    created_at REAL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS steps (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER,
    job_id     INTEGER,
    stage      TEXT DEFAULT '',
    message    TEXT,
    level      TEXT DEFAULT 'info',
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_steps_time ON steps (created_at DESC);

CREATE TABLE IF NOT EXISTS tagsets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    preset_id  INTEGER DEFAULT 0,
    grp        TEXT DEFAULT '',
    phrase     TEXT DEFAULT '',
    tags       TEXT NOT NULL,
    enabled    INTEGER DEFAULT 1,
    used       INTEGER DEFAULT 0,
    last_used  REAL,
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_tagsets_grp ON tagsets (grp, enabled);

CREATE TABLE IF NOT EXISTS presets (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL UNIQUE,
    -- публикация
    media_type     TEXT DEFAULT 'reels',
    posts_per_acc  INTEGER DEFAULT 4,
    files_per_acc  INTEGER DEFAULT 1,
    pause_min      INTEGER DEFAULT 240,
    pause_max      INTEGER DEFAULT 420,
    caption        TEXT DEFAULT '',
    caption_on     INTEGER DEFAULT 1,
    -- креативы
    delete_used    INTEGER DEFAULT 0,
    cover_on       INTEGER DEFAULT 0,
    covers_per_acc INTEGER DEFAULT 0,
    delete_covers  INTEGER DEFAULT 0,
    -- уникализация
    uniq_on        INTEGER DEFAULT 1,
    uniq_policy    TEXT DEFAULT 'always',
    -- папки на диске (главный способ работы: пресет указывает на папку)
    video_folder   TEXT DEFAULT '',
    intro_on       INTEGER DEFAULT 0,
    intro_folder   TEXT DEFAULT '',
    cover_folder   TEXT DEFAULT '',
    story_folder   TEXT DEFAULT '',
    -- фото-посты и карусели берут файлы из своей папки: держать их
    -- вперемешку с видео нельзя — движок открывает файл по расширению
    photo_folder   TEXT DEFAULT '',
    slides_count   INTEGER DEFAULT 1,
    -- подложки 9:16 под видео (глубокий конвейер накладывает ролик
    -- поверх размытого фона вместо микро-поворота)
    bg_folder      TEXT DEFAULT '',
    deep_uniq      INTEGER DEFAULT 0,
    -- параметры подложки: масштаб ролика, размытие и затемнение фона
    bg_on          INTEGER DEFAULT 0,
    bg_scale       INTEGER DEFAULT 90,
    bg_blur        INTEGER DEFAULT 26,
    bg_dark        INTEGER DEFAULT 10,
    -- статический оверлей поверх видео. Позиция/размер/прозрачность
    -- НЕ рандомизируются: иначе в ленте каждый ролик с оверлеем
    -- разного размера выглядит как брак
    overlay_folder  TEXT DEFAULT '',
    overlay_on      INTEGER DEFAULT 1,
    -- legacy combined deletion flag; copied once into independent fields
    delete_render_assets INTEGER DEFAULT 0,
    delete_bg_used  INTEGER DEFAULT 0,
    delete_overlay_used INTEGER DEFAULT 0,
    overlay_opacity INTEGER DEFAULT 25,
    overlay_scale   INTEGER DEFAULT 100,
    overlay_pos     TEXT DEFAULT 'center',
    overlay_x       INTEGER DEFAULT 0,
    overlay_y       INTEGER DEFAULT 0,
    -- тумблеры отдельных слоёв уникализации (были монолитом)
    uniq_rotate    INTEGER DEFAULT 1,
    uniq_speed     INTEGER DEFAULT 1,
    uniq_audio     INTEGER DEFAULT 1,
    uniq_rgbshift  INTEGER DEFAULT 1,
    -- тумблер обложек: единственный выключатель кастомного превью
    cover_enabled  INTEGER DEFAULT 0,
    shuffle_files  INTEGER DEFAULT 0,
    show_in_grid   INTEGER DEFAULT 1,
    -- прогрев/защита (наследуется от KRAKEN)
    warmup_on      INTEGER DEFAULT 1,
    warmup_posts   INTEGER DEFAULT 5,
    warmup_like    INTEGER DEFAULT 50,
    warmup_pause_min INTEGER DEFAULT 3,
    warmup_pause_max INTEGER DEFAULT 8,
    -- служебное
    created_at     REAL,
    updated_at     REAL
);

CREATE TABLE IF NOT EXISTS preset_files (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    preset_id  INTEGER NOT NULL REFERENCES presets(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL DEFAULT 'media',
    slot       TEXT DEFAULT 'media',
    filename   TEXT NOT NULL,
    path       TEXT NOT NULL,
    size_mb    REAL DEFAULT 0,
    used_count INTEGER DEFAULT 0,
    created_at REAL
);
CREATE INDEX IF NOT EXISTS idx_preset_files ON preset_files (preset_id, kind);

CREATE TABLE IF NOT EXISTS configs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    preset_id     INTEGER REFERENCES presets(id) ON DELETE SET NULL,
    proxy_list    TEXT DEFAULT 'all',
    proxy_shuffle INTEGER DEFAULT 0,
    accs_per_proxy INTEGER DEFAULT 1,
    auth_source   TEXT DEFAULT 'any',
    -- темп (наследует общие настройки, если 0)
    concurrency   INTEGER DEFAULT 0,
    gap_min       INTEGER DEFAULT 0,
    gap_max       INTEGER DEFAULT 0,
    -- учёт
    created_at    REAL,
    updated_at    REAL
);

-- ============ списки аккаунтов и прокси (архитектура «списков») ============
CREATE TABLE IF NOT EXISTS account_lists (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    note       TEXT DEFAULT '',
    created_at REAL
);

CREATE TABLE IF NOT EXISTS proxy_lists (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL,
    default_scheme TEXT DEFAULT 'http',
    note           TEXT DEFAULT '',
    created_at     REAL
);

-- ============ задания (каждый запуск — отдельная задача) ============
-- Задание = один прогон конфигурации. Все логи пишутся в task_logs
-- со ссылкой на task_id, поэтому прогоны не смешиваются.
CREATE TABLE IF NOT EXISTS tasks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    config_id     INTEGER,
    config_name   TEXT DEFAULT '',
    status        TEXT DEFAULT 'running',   -- running | scheduled | done | failed | partial_failed | session_expired | stopped
    result_json   TEXT DEFAULT '{}',        -- safe structured terminal outcome
    schedule_mode TEXT DEFAULT 'now',       -- now | at | daily
    scheduled_at  REAL DEFAULT 0,
    total_count   INTEGER DEFAULT 0,
    success_count INTEGER DEFAULT 0,
    error_count   INTEGER DEFAULT 0,
    ban_count     INTEGER DEFAULT 0,
    limit_count   INTEGER DEFAULT 0,
    skipped_count INTEGER DEFAULT 0,
    created_at    REAL,
    finished_at   REAL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS task_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id       INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    level         TEXT DEFAULT 'info',      -- info | success | warn | error
    account_login TEXT DEFAULT '',
    message       TEXT DEFAULT '',
    is_detail     INTEGER DEFAULT 0,        -- 1 = техническая подробность
    created_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_task_logs ON task_logs (task_id, id);

-- ============ история публикаций (защита от повторного залива) ============
CREATE TABLE IF NOT EXISTS published_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    account_login TEXT DEFAULT '',
    ds_user_id    TEXT DEFAULT '',
    media_code    TEXT DEFAULT '',
    preset_id     INTEGER DEFAULT 0,
    created_at    REAL,
    -- SHA-256 ГОТОВОГО файла после FFmpeg, а не исходника.
    -- По нему ловим повторный залив одной и той же уникализированной копии.
    ready_sha256  TEXT DEFAULT '',
    ready_phash   TEXT DEFAULT '',
    -- 1 = фактическая публикация; 0 = служебная строка дедупа
    -- (хеши отдельных слайдов/файла без media_code). Служебные записи
    -- участвуют в поиске дублей, но не считаются постами в статистике.
    is_post       INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_pub_login ON published_history (account_login);

-- Интро публикуется один раз на профиль/пресет/папку с интро.
-- Запись создаётся атомарно вместе с успешным прогрессом account-job.
CREATE TABLE IF NOT EXISTS preset_intro_history (
    account_id   INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    preset_id    INTEGER NOT NULL REFERENCES presets(id) ON DELETE CASCADE,
    intro_key    TEXT NOT NULL,
    task_id      INTEGER DEFAULT 0,
    creative_id  INTEGER DEFAULT 0,
    published_at REAL NOT NULL,
    PRIMARY KEY (account_id, preset_id, intro_key)
);
CREATE INDEX IF NOT EXISTS idx_intro_history_preset
    ON preset_intro_history (preset_id, account_id);

-- ============ Волна 6: кэш геометок ============
-- Поиск локации в Instagram — дорогой запрос. Кэшируем по строке запроса.
CREATE TABLE IF NOT EXISTS geotag_cache (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    query         TEXT NOT NULL UNIQUE,
    location_json TEXT DEFAULT '',
    updated_at    REAL
);

-- ============ Волна 6: история комментариев Снайпера ============
-- Антидубль: один пост не комментируем дважды (и одной фермой тоже).
CREATE TABLE IF NOT EXISTS sniper_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    account_login   TEXT DEFAULT '',
    media_code      TEXT NOT NULL,
    target_username TEXT DEFAULT '',
    comment_text    TEXT DEFAULT '',
    created_at      REAL
);
CREATE INDEX IF NOT EXISTS idx_sniper_media ON sniper_history (media_code);
CREATE INDEX IF NOT EXISTS idx_sniper_acc ON sniper_history (account_login);

-- ============ Волна 6: история подписок и отписок ============
CREATE TABLE IF NOT EXISTS follow_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    account_login   TEXT DEFAULT '',
    target_user_id  TEXT DEFAULT '',
    target_username TEXT DEFAULT '',
    status          TEXT DEFAULT 'followed',   -- followed | unfollowed | failed
    source          TEXT DEFAULT '',           -- list | followers | likers | unfollow
    created_at      REAL
);
CREATE INDEX IF NOT EXISTS idx_follow_acc ON follow_history (account_login, status);
CREATE INDEX IF NOT EXISTS idx_follow_target ON follow_history (target_username);

-- ============ профили из CSV (био + ссылка + аватар) ============
-- Строка выдаётся ОДНОМУ аккаунту и помечается used_at. Выдача идёт под
-- store._lock внутри одной транзакции, поэтому два потока никогда не
-- получат одну и ту же строку (см. Store.claim_profile_row).
CREATE TABLE IF NOT EXISTS preset_profiles (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    preset_id     INTEGER NOT NULL REFERENCES presets(id) ON DELETE CASCADE,
    avatar_name   TEXT DEFAULT '',
    bio           TEXT DEFAULT '',
    story_link    TEXT DEFAULT '',
    used_at       REAL DEFAULT 0,
    used_by       INTEGER DEFAULT 0,
    used_account  TEXT DEFAULT '',
    created_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_profiles_free
    ON preset_profiles (preset_id, used_at);

CREATE TABLE IF NOT EXISTS tagset_uses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tagset_id  INTEGER NOT NULL,
    account_id INTEGER NOT NULL,
    used_at    REAL,
    UNIQUE (tagset_id, account_id)
);
"""

# Legacy tables may exist without columns used by schema indexes. Create base
# tables first, run the additive migrations, then create the indexes.
_SCHEMA_INDEX_STATEMENT = re.compile(
    r"(?ims)^[ \t]*CREATE\s+(?:UNIQUE\s+)?INDEX\b.*?;")
_SCHEMA_TABLE_DDL = _SCHEMA_INDEX_STATEMENT.sub("", SCHEMA)
_SCHEMA_INDEX_DDL = "\n".join(
    match.group(0).strip()
    for match in _SCHEMA_INDEX_STATEMENT.finditer(SCHEMA))

DEFAULT_SETTINGS: dict[str, str] = {
    "concurrency": "2",
    "upload_mode": "clip",
    "normalize": "0",
    "rotate_proxy_on_start": "1",
    "proxy_assign_mode": "sticky",
    "posts_per_day": "3",
    "account_cooldown_seconds": "7200-14400",
    "max_tasks_per_account_per_day": "2",
    "min_gap_minutes": "90",
    "jitter_minutes": "40",
    "active_from": "9",
    "active_to": "23",
    "timezone": "Europe/Kyiv",
    "warmup_enabled": "1",
    "warmup_days": "7",
    "request_delay_min": "1",
    "request_delay_max": "3",
    "login_delay_min": "0.2",
    "login_delay_max": "0.7",
    "cooldown_minutes": "180",
    "max_daily_errors": "3",
    "max_attempts": "3",
    "uniqueizer_enabled": "0",
    # builtin — встроенный ffmpeg (из коробки, без внешних скриптов)
    # command — свой скрипт/ехе через шаблон команды
    # python  — плагин plugins/xxx.py
    "uniqueizer_mode": "builtin",
    "uniqueizer_cmd": "",
    "uniqueizer_plugin": "",
    "uniqueizer_timeout": "900",
    # тумблеры встроенной уникализации (по умолчанию всё включено)
    "uniq_meta": "1",
    "uniq_noise": "1",
    "uniq_color": "1",
    "proxy9_auto_replace": "1",
    "proxy9_key": "",
    "proxy9_country": "US",
    "proxy9_sticky_minutes": "30",
    "api_max_retries": "3",
    # П.1.3: 0 — нативная цепочка Reels без дополнительной проверки
    # видимости. 1 — отдельный GET после публикации (только для отладки:
    # даёт лишний запрос и фрод-скор на длинных пачках).
    "api_verify_upload": "0",
    "api_warmup_session": "1",
    "api_configure_timeout": "10",
    "share_to_feed": "1",
    "engine_default": "api",
    "ab_split_enabled": "0",
    "ab_split_percent": "50",
    "telegram_enabled": "0",
    "telegram_token": "",
    "telegram_chat_id": "",
    "stats_interval_hours": "6",
    "running": "0",
    "schedule_mode": "batch",
    "batch_size": "20",
    "batch_gap_seconds": "45",
    "batch_gap_jitter": "20",
    "batch_account_gap_seconds": "120",
    "batch_creative_mode": "unique",
    "batch_loop": "0",
    "batch_loop_pause_minutes": "60",
    "totp_mode": "local",
    "totp_service": "2fa.live",
    "totp_custom_url": "",
    "totp_api_key": "",
    "totp_min_remaining": "7",
    "caption_spintax": "1",
    "caption_rotate": "0",
    "auto_disable_dead": "1",
    "skip_duplicate_creative": "1",
    "tagbank_enabled": "1",
    "tagbank_mode": "random",
    "tagbank_group": "",
    "tagbank_include_phrase": "1",
    "tagbank_position": "append",
    "tagbank_no_repeat": "1",
    "verbose_steps": "1",
    "log_http": "0",
    # Подробные HTTP/TLS-логи: адрес, прокси, статус, разрешённые
    # заголовки, тело ответа при ошибке. Только по тумблеру, по умолчанию
    # выключено — иначе лента событий тонет в шум.
    "log_http_detail": "0",
    # Полная worker/HTTP trace: отдельный JSONL-файл на задачу и строки
    # без UI-лимитов. Отдельно от подробного HTTP-лога, выключено по умолчанию.
    "log_trace": "0",
    "totp_max_attempts": "2",
    "totp_clock_check": "1",
    "browser_login_headless": "0",
    "browser_login_timeout": "300",
    "autostart": "0",
    "auto_stats": "0",
    "creative_pick": "unique",
    "batch_upload_mode": "session",
    "creatives_folder": "",
    "delete_after_upload": "0",
    "make_thumbnail": "0",
    # Проверять обновления на GitHub при запуске (кнопка в настройках).
    # Выключается с интерфейса; само обновление по кнопке работает всегда.
    "update_auto_check": "1",
}


def photo_sig_ncc(a: str, b: str) -> float | None:
    """
    Косинусная близость двух подписей картинки (см. save_photo_sig).

    Подписи нормированы (среднее 0, std 1), поэтому NCC = среднее
    поэлементных произведений. Диапазон −1…1; None при битых данных.
    """
    import base64
    try:
        import numpy as np
    except ImportError:
        return None
    try:
        va = np.frombuffer(base64.b64decode(a), dtype=np.float32)
        vb = np.frombuffer(base64.b64decode(b), dtype=np.float32)
        if va.size != vb.size or va.size == 0:
            return None
        return float(np.dot(va, vb) / va.size)
    except Exception as exc:  # noqa: BLE001
        log.debug("сравнение подписи фото пропущено: %s", exc)
        return None

class Store:
    # Последний созданный Store — нужен тем, кто читает базу без своего
    # подключения (например, tls._proxy_country для локали по ГЕО прокси).
    _ACTIVE: "Store | None" = None

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._task_context_local = threading.local()
        Store._ACTIVE = self
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        with self._lock:
            # ---- АВТОЛЕЧЕНИЕ, ФАЗА 1 (до схемы) ----
            # Миграция могла переименовать accounts -> accounts_old и упасть
            # до создания новой таблицы. Возвращаем имя СЕЙЧАС: если сначала
            # прогнать SCHEMA, CREATE TABLE IF NOT EXISTS создаст пустую
            # accounts, и данные останутся в accounts_old.
            self.db_report = {"restored": dbaudit.restore_old_tables(self.conn)}
            self.conn.executescript(_SCHEMA_TABLE_DDL)

            # ---- АВТОЛЕЧЕНИЕ, ФАЗА 2 (после схемы) ----
            # Теперь все таблицы точно существуют: чиним FOREIGN KEY, которые
            # RENAME без legacy_alter_table переписал на «*_old». Пока они
            # битые, любая вставка в jobs падает с
            # «no such table: main.accounts_old».
            self.db_report.update(dbaudit.audit(self.conn, repair=True))
            if (self.db_report.get("repaired")
                    or self.db_report.get("removed_old")
                    or self.db_report.get("restored")):
                log.warning("БД вылечена при старте: %s", self.db_report)
            self._migrate()
            self.conn.executescript(_SCHEMA_INDEX_DDL)
            self.cleanup_orphaned_jobs()
            for k, v in DEFAULT_SETTINGS.items():
                self.conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, v),
                )
            self.conn.commit()

    def _safe_rename(self, old: str, new: str) -> None:
        """
        ALTER TABLE ... RENAME TO с защитой от переписывания внешних ключей.

        `legacy_alter_table = ON` возвращает поведение SQLite до 3.25: RENAME
        больше НЕ трогает `REFERENCES` в дочерних таблицах. Без этого флага
        переименование `accounts` → `accounts_old` превращает FK в jobs на
        «accounts_old», и после удаления старой таблицы вставка падает с
        `no such table: main.accounts_old` — ровно та ошибка, которую лечит
        dbaudit.
        """
        prev = self.conn.execute("PRAGMA foreign_keys").fetchone()[0]
        self.conn.execute("PRAGMA foreign_keys = OFF")
        self.conn.execute("PRAGMA legacy_alter_table = ON")
        try:
            self.conn.execute(f'ALTER TABLE "{old}" RENAME TO "{new}"')
            self.conn.commit()
        finally:
            self.conn.execute("PRAGMA legacy_alter_table = OFF")
            self.conn.execute(f"PRAGMA foreign_keys = {'ON' if prev else 'OFF'}")

    def _drop_name_unique(self) -> None:
        """
        Снимает ГЛОБАЛЬНЫЙ UNIQUE с accounts.name (базы до Волны 3).

        Раньше имя аккаунта было уникально на всю базу. Со списками это
        мешает: один логин должен мочь лежать в двух списках, иначе
        проверка «Есть в списке ...» никогда не сработает.

        SQLite не умеет DROP CONSTRAINT, поэтому таблицу пересобираем:
        новая → копия данных → удалить старую → переименовать.
        Всё в одной транзакции, данные не теряются.
        """
        try:
            row = self.conn.execute(
                "SELECT sql FROM sqlite_master "
                "WHERE type='table' AND name='accounts'").fetchone()
            if not row or not row[0]:
                return
            ddl = row[0]
            # UNIQUE уже снят или его не было
            if "name           TEXT NOT NULL UNIQUE" not in ddl and \
               "name TEXT NOT NULL UNIQUE" not in ddl:
                pass  # всё равно проверим индекс ниже
            else:
                self._rebuild_accounts_without_unique()
            # Пересборка уже закоммичена — начинаем отдельную транзакцию,
            # иначе индекс не увидит новую таблицу в старых версиях SQLite.
            self.conn.commit()
            if "list_id" in {r[1] for r in
                             self.conn.execute("PRAGMA table_info(accounts)")}:
                self.conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_acc_list_name "
                    "ON accounts(COALESCE(list_id, 0), LOWER(username))")
            self.conn.commit()
        except Exception as exc:  # noqa: BLE001
            log.warning("миграция accounts.name: %s", exc)
            try:
                self.conn.rollback()
            except Exception as rollback_exc:  # noqa: BLE001
                log.debug("rollback миграции accounts.name не выполнен: %s",
                          rollback_exc)

    def _rebuild_accounts_without_unique(self) -> None:
        """Пересобирает accounts без UNIQUE(name), сохраняя ВСЕ колонки.

        Берём настоящий DDL таблицы из sqlite_master и вырезаем из него
        слово UNIQUE — так в новой таблице остаются и типы, и значения по
        умолчанию, и все колонки, которые успели добавить миграции.
        Захардкоженный список колонок тут опасен: любая колонка, появившаяся
        в новой версии, при пересборке терялась вместе с данными.
        """
        row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table'"
            " AND name='accounts'").fetchone()
        if not row or not row[0]:
            return
        ddl = row[0]
        # CREATE TABLE accounts (...) -> CREATE TABLE accounts_new (...)
        # partition("(") отдаёт разделитель отдельно — без него получилось
        # бы "accounts_newid", поэтому скобку возвращаем на место.
        _head, sep, body = ddl.partition("(")
        new_ddl = "CREATE TABLE accounts_new" + sep + body
        # снимаем UNIQUE именно с name, не трогая UNIQUE в других местах
        new_ddl = new_ddl.replace("name           TEXT NOT NULL UNIQUE",
                                  "name           TEXT NOT NULL")
        new_ddl = new_ddl.replace("name TEXT NOT NULL UNIQUE",
                                  "name TEXT NOT NULL")
        new_ddl = new_ddl.replace("UNIQUE (name)", "")

        cols = [r[1] for r in self.conn.execute("PRAGMA table_info(accounts)")]
        collist = ", ".join(f'"{c}"' for c in cols)
        self.conn.execute("PRAGMA foreign_keys=OFF")
        # без этого RENAME ниже перепишет FK в jobs/media_stats на accounts_new
        self.conn.execute("PRAGMA legacy_alter_table=ON")
        self.conn.execute(new_ddl)
        self.conn.execute(
            f"INSERT INTO accounts_new ({collist}) "
            f"SELECT {collist} FROM accounts")
        n = self.conn.execute("SELECT COUNT(*) FROM accounts_new").fetchone()[0]
        self.conn.execute("DROP TABLE accounts")
        self.conn.execute("ALTER TABLE accounts_new RENAME TO accounts")
        self.conn.execute("PRAGMA legacy_alter_table=OFF")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.commit()
        log.info("accounts: снят глобальный UNIQUE с name, перенесено %s строк", n)

    def _migrate_lists(self) -> None:
        """
        Разово раскладывает старые данные по спискам.

        Логика: если в базе есть аккаунты с list_id=0 (или NULL) — значит
        база из версии до списков. Создаём «Основной список» (или берём
        самый первый) и привязываем их туда. То же для прокси.
        Повторный запуск ничего не меняет: условие «есть непривязанные».
        """
        try:
            for table, list_table, default_name in (
                    ("accounts", "account_lists", "Основной список"),
                    ("proxies", "proxy_lists", "Основной пул")):
                have = {r[1] for r in
                        self.conn.execute(f"PRAGMA table_info({table})")}
                if "list_id" not in have:
                    continue
                loose = self.conn.execute(
                    f"SELECT COUNT(*) FROM {table} "
                    f"WHERE COALESCE(list_id, 0) = 0").fetchone()[0]
                if not loose:
                    continue
                first = self.conn.execute(
                    f"SELECT id FROM {list_table} ORDER BY id LIMIT 1"
                ).fetchone()
                if first:
                    lid = int(first[0])
                else:
                    cur = self.conn.execute(
                        f"INSERT INTO {list_table} (name, created_at) "
                        f"VALUES (?, ?)", (default_name, time.time()))
                    lid = int(cur.lastrowid)
                self.conn.execute(
                    f"UPDATE {table} SET list_id = ? "
                    f"WHERE COALESCE(list_id, 0) = 0", (lid,))
            # конфигурации без списков — берём «Основные»
            cfg_cols = {r[1] for r in
                        self.conn.execute("PRAGMA table_info(configs)")}
            if "account_list_id" in cfg_cols:
                alist = self.conn.execute(
                    "SELECT id FROM account_lists ORDER BY id LIMIT 1"
                ).fetchone()
                plist = self.conn.execute(
                    "SELECT id FROM proxy_lists ORDER BY id LIMIT 1"
                ).fetchone()
                if alist:
                    self.conn.execute(
                        "UPDATE configs SET account_list_id = ? "
                        "WHERE COALESCE(account_list_id, 0) = 0", (alist[0],))
                if plist:
                    self.conn.execute(
                        "UPDATE configs SET proxy_list_id = ? "
                        "WHERE COALESCE(proxy_list_id, 0) = 0", (plist[0],))
            self.conn.commit()
        except sqlite3.Error as exc:  # noqa: BLE001
            log.warning("миграция списков: %s", exc)

    def _migrate(self) -> None:
        """Добавляет колонки, появившиеся в новых версиях KRAKEN."""
        wanted = {
            "tasks": {"result_json": "TEXT DEFAULT '{}'"},
            # ВСЕ новые колонки jobs — в ОДНОМ словаре.
            # Раньше их было два с ключом "jobs": второй литерал молча
            # затирал первый, и на чистой установке колонки engine,
            # upload_sec, verified, preset_id НЕ создавались — запись
            # результата залива падала на отсутствующей колонке.
            # task_id — защита от повторного залива одной и той же
            # уникализированной копии (SHA-256 готового файла).
            "jobs": {"status": "TEXT DEFAULT 'pending'",
                     "attempts": "INTEGER DEFAULT 0",
                     "scheduled_at": "REAL",
                     "started_at": "REAL",
                     "published_at": "REAL",
                     "media_pk": "TEXT",
                     "media_code": "TEXT",
                     "engine": "TEXT DEFAULT ''",
                     "upload_sec": "REAL DEFAULT 0",
                     "verified": "INTEGER DEFAULT 0",
                     "config_id": "INTEGER DEFAULT 0",
                     "preset_id": "INTEGER DEFAULT 0",
                     "task_id": "INTEGER DEFAULT 0",
                     "creative_ids": "TEXT DEFAULT '[]'",
                     "total_count": "INTEGER DEFAULT 1",
                     "completed_count": "INTEGER DEFAULT 0",
                     "error": "TEXT",
                     "created_at": "REAL",
            # force_now: ручной запуск без ожидания (см. CREATE TABLE)
                     "force_now": "INTEGER DEFAULT 0",
                     "intro_creative_id": "INTEGER DEFAULT 0",
                     "intro_key": "TEXT DEFAULT ''"},
            "creatives": {"source_kind": "TEXT DEFAULT 'media'"},
            "media_stats": {"engine": "TEXT DEFAULT ''"},
            "published_history": {"ready_sha256": "TEXT DEFAULT ''",
                                  # перцептивный хеш готового файла:
                                  # ловит почти-копии, где SHA-256 разный,
                                  # а картинка для глаза та же
                                  "ready_phash": "TEXT DEFAULT ''",
                                  # подпись картинки для дедупа ФОТО: 1024
                                  # float32 центрального кропа (base64).
                                  # pHash поворот на 1.5–3° сдвигает на
                                  # 30–90 бит при 1024-битном хеше, а NCC
                                  # по той же картинке расходится лишь
                                  # 0.87→1.0 — зазор 0.58 против 0.02.
                                  "ready_sig": "TEXT DEFAULT ''",
                                  "preset_id": "INTEGER DEFAULT 0",
                                  "is_post": "INTEGER DEFAULT 1"},
            "accounts": {"engine": "TEXT DEFAULT 'api'",
                         "password": "TEXT DEFAULT ''",
                         "proxy_id": "INTEGER REFERENCES proxies(id) ON DELETE SET NULL",
                         "enabled": "INTEGER DEFAULT 1",
                         "posts_per_day": "INTEGER DEFAULT 3",
                         "created_at": "REAL",
                         "cookies": "TEXT DEFAULT ''",
                         # Платформа аккаунта: ios | android.
                         # ios = СТРОГО нативный Apple iOS API: никаких
                         # веб-кук, никакого login_by_sessionid, никакого
                         # входа по паролю. Только Base64/Bearer IGT:2.
                         "platform": "TEXT DEFAULT 'ios'",
                         # Токен Authorization: Bearer IGT:2:...
                         # Хранится отдельно от cookies, чтобы его нельзя
                         # было потерять вместе с чисткой веб-кук.
                         "ios_token": "TEXT DEFAULT ''",
                         # Модель из Base64-сессии (iPhone16,2 /
                         # iPhone17,2) и версия iOS — 1-в-1 как пришло,
                         # без перегенерации.
                         "ios_model": "TEXT DEFAULT ''",
                         "ios_version": "TEXT DEFAULT ''",
                         # полный дамп: устройство, UA-профиль, приложение,
                         # мета сессии — отдельными JSON-колонками
                         "ios_device_json": "TEXT DEFAULT ''",
                         "ios_ua_json": "TEXT DEFAULT ''",
                         "ios_app_json": "TEXT DEFAULT ''",
                         "ios_meta_json": "TEXT DEFAULT ''",
                         "totp_secret": "TEXT DEFAULT ''",
                         "auth_mode": "TEXT DEFAULT 'auto'",
                         "batch_size": "INTEGER DEFAULT 0",
                         # списки аккаунтов: вместо одной общей кучи
                         "list_id": "INTEGER DEFAULT 0",
                         "note": "TEXT DEFAULT ''",
                         # поля, которых может не быть в очень старых базах:
                         # без них падают SELECT * и ORDER BY по статусу
                         "username": "TEXT DEFAULT ''",
                         "hashtags": "TEXT DEFAULT ''",
                         "rotate_proxy": "INTEGER DEFAULT 1",
                         "anti_profile": "TEXT DEFAULT ''",
                         "status": "TEXT DEFAULT 'new'",
                         "status_detail": "TEXT DEFAULT ''",
                         "cooldown_until": "REAL DEFAULT 0",
                         "errors_today": "INTEGER DEFAULT 0",
                         "errors_date": "TEXT",
                         "ig_user_id": "TEXT",
                         "followers": "INTEGER DEFAULT 0",
                         "first_seen": "REAL",
                         "last_login": "REAL",
                         "last_post": "REAL","exhausted": "INTEGER DEFAULT 0",
                         "exhausted_at": "REAL DEFAULT 0",
                         "profile_row": "INTEGER DEFAULT 0",
                         "story_link": "TEXT DEFAULT ''",
                         "profile_fields_json": "TEXT DEFAULT '{}'",
                         # Отпечаток устройства и uuids инстаграма.
                         # Без них каждый вход выглядит как НОВОЕ устройство:
                         # Instagram на свежем прокси отвечает
                         # challenge_required. Храним за аккаунтом и
                         # переиспользуем при каждом запуске.
                         "uuids": "TEXT DEFAULT ''",
                         "device_json": "TEXT DEFAULT ''",
                         # Платформа и iOS-сессия. Живые базы создавались
                         # раньше этих полей: без них падают INSERT с
                         # ios_device_json и сохранение полного дампа.
                         "platform": "TEXT DEFAULT 'ios'",
                         "ios_token": "TEXT DEFAULT ''",
                         "ios_model": "TEXT DEFAULT ''",
                         "ios_version": "TEXT DEFAULT ''",
                         # Полный дамп сессии 1-в-1: устройство, UA-профиль,
                         # приложение и мета (ds_user_id, mid, csrf, www_claim).
                         # Хранится отдельными JSON-колонками, чтобы модель
                         # iPhone11,6 (iOS 16.4.1) не подменялась шаблоном.
                         "ios_device_json": "TEXT DEFAULT ''",
                         "ios_ua_json": "TEXT DEFAULT ''",
                         "ios_app_json": "TEXT DEFAULT ''",
                         "ios_meta_json": "TEXT DEFAULT ''"
            },
            # пресет теперь указывает на папки на диске
            "configs": {"account_ids": "TEXT DEFAULT ''",
                        # обязательные связи: список аккаунтов и список прокси
                        "account_list_id": "INTEGER DEFAULT 0",
                        "proxy_list_id": "INTEGER DEFAULT 0",
                        "proxy_source": "TEXT DEFAULT 'list'",
                        # эмуляция устройства (iOS/Android, IG)
                        "device_platform": "TEXT DEFAULT 'ios'",
                        "ig_version": "TEXT DEFAULT 'auto'",
                        "ios_version": "TEXT DEFAULT 'auto'",
                        "android_version": "TEXT DEFAULT 'auto'",
                        "tls_mode": "TEXT DEFAULT 'normal'",
                        "auth_mode": "TEXT DEFAULT 'auto'"},
            # наборы тегов теперь живут внутри пресета
            "tagsets": {"preset_id": "INTEGER DEFAULT 0"},
            # proxies: не только поля Волны 3, но и всё, что появилось
            # раньше — базы из совсем старых версий не имеют этих колонок,
            # а запросы (accounts ORDER BY p.last_ip) на них падают
            "proxies": {"list_id": "INTEGER DEFAULT 0",
                        "asn": "TEXT DEFAULT ''",
                        "provider": "TEXT DEFAULT ''",
                        "rotate_url": "TEXT",
                        "country": "TEXT DEFAULT ''",
                        "enabled": "INTEGER DEFAULT 1",
                        "last_ip": "TEXT",
                        "last_check": "REAL",
                        "status": "TEXT DEFAULT 'unknown'",
                        "latency_ms": "INTEGER",
                        "created_at": "REAL"},
            "presets": {"media_type": "TEXT DEFAULT 'reels'",
                        "posts_per_acc": "INTEGER DEFAULT 4",
                        "files_per_acc": "INTEGER DEFAULT 1",
                        "pause_min": "INTEGER DEFAULT 240",
                        "pause_max": "INTEGER DEFAULT 420",
                        "caption": "TEXT DEFAULT ''",
                        "caption_on": "INTEGER DEFAULT 1",
                        "delete_used": "INTEGER DEFAULT 0",
                        "cover_on": "INTEGER DEFAULT 0",
                        "covers_per_acc": "INTEGER DEFAULT 0",
                        "delete_covers": "INTEGER DEFAULT 0",
                        "uniq_on": "INTEGER DEFAULT 1",
                        "uniq_policy": "TEXT DEFAULT 'always'",
                        "warmup_on": "INTEGER DEFAULT 1",
                        "created_at": "REAL",
                        "updated_at": "REAL",
                        "video_folder": "TEXT DEFAULT ''",
                        "intro_on": "INTEGER DEFAULT 0",
                        "intro_folder": "TEXT DEFAULT ''",
                        "cover_folder": "TEXT DEFAULT ''",
                        "story_folder": "TEXT DEFAULT ''",
                        # фото-посты / карусели: своя папка и число слайдов
                        "photo_folder": "TEXT DEFAULT ''",
                        "slides_count": "INTEGER DEFAULT 1",
                        # подложки 9:16 и глубокий 4-слойный конвейер
                        "bg_folder": "TEXT DEFAULT ''",
                        "deep_uniq": "INTEGER DEFAULT 0",
                        # параметры подложки
                        "bg_on": "INTEGER DEFAULT 0",
                        "bg_scale": "INTEGER DEFAULT 90",
                        "bg_blur": "INTEGER DEFAULT 26",
                        "bg_dark": "INTEGER DEFAULT 10",
                        # статический оверлей (позиция/размер фиксированы)
                        "overlay_folder": "TEXT DEFAULT ''",
                        "overlay_on": "INTEGER DEFAULT 1",
                        "delete_render_assets": "INTEGER DEFAULT 0",
                        "delete_bg_used": "INTEGER DEFAULT 0",
                        "delete_overlay_used": "INTEGER DEFAULT 0",
                        "overlay_opacity": "INTEGER DEFAULT 25",
                        "overlay_scale": "INTEGER DEFAULT 100",
                        "overlay_pos": "TEXT DEFAULT 'center'",
                        "overlay_x": "INTEGER DEFAULT 0",
                        "overlay_y": "INTEGER DEFAULT 0",
                        # отдельные слои уникализации
                        "uniq_rotate": "INTEGER DEFAULT 1",
                        "uniq_speed": "INTEGER DEFAULT 1",
                        "uniq_audio": "INTEGER DEFAULT 1",
                        "uniq_rgbshift": "INTEGER DEFAULT 1",
                        "cover_enabled": "INTEGER DEFAULT 0",
                        "shuffle_files": "INTEGER DEFAULT 0",
                        "show_in_grid": "INTEGER DEFAULT 1",
                        "warmup_posts": "INTEGER DEFAULT 5",
                        "warmup_like": "INTEGER DEFAULT 50",
                        "warmup_pause_min": "INTEGER DEFAULT 3",
                        "warmup_pause_max": "INTEGER DEFAULT 8",
                        # настройки банка тегов — свои у каждого пресета,
                        # чтобы один пресет не менял поведение другого
                        "tags_on": "INTEGER DEFAULT 1",
                        "tags_mode": "TEXT DEFAULT 'random'",
                        "tags_phrase": "INTEGER DEFAULT 1",
                        "tags_norepeat": "INTEGER DEFAULT 1",
                        "tags_position": "TEXT DEFAULT 'append'",
                        # встроенная уникализация ffmpeg — свои тумблеры
                        "uniq_meta": "INTEGER DEFAULT 1",
                        "uniq_noise": "INTEGER DEFAULT 1",
                        "uniq_color": "INTEGER DEFAULT 1",
                        "uniq_mode": "TEXT DEFAULT 'builtin'",
                        # прогрев по референсу: где греть, сколько смотреть
                         "warmup_source": "TEXT DEFAULT 'reels'",
                         "warmup_mode": "TEXT DEFAULT 'reels'",
                         "warmup_stories": "INTEGER DEFAULT 1",
                         "warmup_inter_post": "INTEGER DEFAULT 1",
                        "warmup_tags": "TEXT DEFAULT ''",
                        "warmup_posts_min": "INTEGER DEFAULT 3",
                        "warmup_posts_max": "INTEGER DEFAULT 7",
                        "warmup_view_min": "INTEGER DEFAULT 4",
                        "warmup_view_max": "INTEGER DEFAULT 10",
                        # пост-действия после залива
                        "post_save": "INTEGER DEFAULT 1",
                        "post_share": "INTEGER DEFAULT 0",
                        # ---------- Сторис + Актуальное (Волна 5) ----------
                        "stories_on": "INTEGER DEFAULT 0",
                        "stories_count": "INTEGER DEFAULT 1",
                        "story_delete_used": "INTEGER DEFAULT 0",
                        "story_uniq": "INTEGER DEFAULT 0",
                        "story_order": "TEXT DEFAULT 'after'",
                        "story_links": "TEXT DEFAULT ''",
                        "story_link_on": "INTEGER DEFAULT 1",
                        "story_link_text": "TEXT DEFAULT ''",
                        "story_link_count": "INTEGER DEFAULT 1",
                        "story_highlight_on": "INTEGER DEFAULT 1",
                        "story_highlight_name": "TEXT DEFAULT ''",
                        "story_cover_folder": "TEXT DEFAULT ''",
                        # ---------- Упаковка и очистка профиля ----------
                        "clean_on": "INTEGER DEFAULT 0",
                        "clean_posts": "INTEGER DEFAULT 0",
                        "clean_posts_limit": "INTEGER DEFAULT 30",
                        "clean_stories": "INTEGER DEFAULT 0",
                        "avatar_on": "INTEGER DEFAULT 0",
                        "avatar_folder": "TEXT DEFAULT ''",
                        "avatar_delete_used": "INTEGER DEFAULT 0",
                        "profile_name_on": "INTEGER DEFAULT 0",
                        "profile_name_template": "TEXT DEFAULT ''",
                        "bio_mode": "TEXT DEFAULT 'template'",
                        "bio_on": "INTEGER DEFAULT 0",
                        "bio_template": "TEXT DEFAULT ''",
                        # ---------- первый комментарий (Волна 5) ----------
                        "cta_on": "INTEGER DEFAULT 0",
                        "cta_text": "TEXT DEFAULT ''",
                        # ===== Волна 6 =====
                        # тип пресета: content | sniper | farm | follow
                        "preset_type": "TEXT DEFAULT 'content'",
                        # --- ссылка в шапке профиля ---
                        "bio_link_on": "INTEGER DEFAULT 0",
                        "bio_link_source": "TEXT DEFAULT 'csv'",   # csv | preset
                        "bio_link_urls": "TEXT DEFAULT ''",
                        "bio_link_title": "TEXT DEFAULT ''",
                        # --- перевод в Creator/Business ---
                        "pro_on": "INTEGER DEFAULT 0",             # выкл по умолчанию
                        "pro_type": "TEXT DEFAULT 'creator'",      # creator | business
                        "pro_category": "TEXT DEFAULT 'Digital Creator'",
                        # --- формат публикации ---
                        "post_format": "TEXT DEFAULT 'reels'",     # reels | photo | carousel
                        "carousel_min": "INTEGER DEFAULT 2",
                        "carousel_max": "INTEGER DEFAULT 5",
                        "carousel_order": "TEXT DEFAULT 'random'",  # random | sequential
                        "photo_uniq": "INTEGER DEFAULT 1",
                        "photo_delete_used": "INTEGER DEFAULT 0",
                        # --- геометки ---
                        "geo_on": "INTEGER DEFAULT 0",
                        "geo_locations": "TEXT DEFAULT ''",
                        # ---------- Снайпер ----------
                        "sn_mode": "TEXT DEFAULT 'fresh'",         # fresh | posts
                        "sn_targets": "TEXT DEFAULT ''",
                        "sn_posts": "TEXT DEFAULT ''",
                        "sn_posts_per_target": "INTEGER DEFAULT 1",
                        "sn_texts": "TEXT DEFAULT ''",
                        "sn_count_min": "INTEGER DEFAULT 3",
                        "sn_count_max": "INTEGER DEFAULT 7",
                        "sn_pause_min": "INTEGER DEFAULT 45",
                        "sn_pause_max": "INTEGER DEFAULT 120",
                        "sn_like_on": "INTEGER DEFAULT 1",
                        "sn_like_chance": "INTEGER DEFAULT 60",
                        "sn_nodup_farm": "INTEGER DEFAULT 1",
                        # ---------- Автономный фарм ----------
                        "farm_feed": "INTEGER DEFAULT 1",
                        "farm_reels": "INTEGER DEFAULT 1",
                        "farm_tags_on": "INTEGER DEFAULT 0",
                        "farm_tags": "TEXT DEFAULT ''",
                        "farm_posts_min": "INTEGER DEFAULT 15",
                        "farm_posts_max": "INTEGER DEFAULT 30",
                        "farm_view_min": "INTEGER DEFAULT 4",
                        "farm_view_max": "INTEGER DEFAULT 12",
                        "farm_like": "INTEGER DEFAULT 30",
                        "farm_save": "INTEGER DEFAULT 10",
                        "farm_comment": "INTEGER DEFAULT 0",
                        "farm_comment_texts": "TEXT DEFAULT ''",
                        "farm_pause_min": "INTEGER DEFAULT 8",
                        "farm_pause_max": "INTEGER DEFAULT 25",
                        # ---------- Массфолловинг ----------
                        "fl_mode": "TEXT DEFAULT 'list'",          # list | audience | unfollow
                        "fl_targets": "TEXT DEFAULT ''",
                        "fl_donors": "TEXT DEFAULT ''",
                        "fl_source": "TEXT DEFAULT 'followers'",   # followers | likers
                        "fl_unfollow_mode": "TEXT DEFAULT 'ours'", # ours | nonmutual | all
                        "fl_whitelist": "TEXT DEFAULT ''",
                        "fl_prewarm_on": "INTEGER DEFAULT 0",
                        "fl_prewarm_chance": "INTEGER DEFAULT 50",
                        "fl_count_min": "INTEGER DEFAULT 5",
                        "fl_count_max": "INTEGER DEFAULT 15",
                        "fl_daily_limit": "INTEGER DEFAULT 25",
                        "fl_pause_min": "INTEGER DEFAULT 45",
                        "fl_pause_max": "INTEGER DEFAULT 110"},
        }
        for table, cols in wanted.items():
            try:
                have = {r[1] for r in
                        self.conn.execute(f"PRAGMA table_info({table})")}
            except sqlite3.Error as exc:
                log.debug("схема %s недоступна при миграции колонок: %s",
                          table, exc)
                continue
            if not have:
                continue
            for col, decl in cols.items():
                if col not in have:
                    self.conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        # Переносим старый общий opt-in удаления в оба независимых флага
        # ровно один раз, сохраняя выбор существующих пресетов.
        try:
            self.conn.execute("""
                UPDATE presets SET
                    delete_bg_used = CASE
                        WHEN COALESCE(delete_bg_used, 0) = 0
                        THEN COALESCE(delete_render_assets, 0)
                        ELSE delete_bg_used END,
                    delete_overlay_used = CASE
                        WHEN COALESCE(delete_overlay_used, 0) = 0
                        THEN COALESCE(delete_render_assets, 0)
                        ELSE delete_overlay_used END,
                    delete_render_assets = 0
                WHERE COALESCE(delete_render_assets, 0) != 0
            """)
        except sqlite3.Error as exc:  # noqa: BLE001
            log.debug("миграция удаления ресурсов пресета: %s", exc)

        # Старые версии хранили ready-хеши слайдов в той же таблице,
        # что и факт публикации. Задаём им явную служебную метку, иначе
        # карусель из N кадров отображается как N+1 опубликованных постов.
        try:
            self.conn.execute(
                "UPDATE published_history SET is_post=0, preset_id=0"
                " WHERE COALESCE(is_post,1) != 0 AND ("
                " COALESCE(media_code,'') LIKE '%#%' OR"
                " (COALESCE(media_code,'') = '' AND ("
                "  COALESCE(ready_sha256,'') != '' OR"
                "  COALESCE(ready_phash,'') != '' OR"
                "  COALESCE(ready_sig,'') != '')))")
            # Earlier releases inserted one row for ready hashes and a
            # second row for add_published() under the same nonempty media
            # code. Mark the empty fingerprint-only row as helper, then keep
            # the latest remaining row as the post and merge its fingerprints.
            self.conn.execute("""
                UPDATE published_history SET is_post=0, preset_id=0
                WHERE COALESCE(is_post,1)=1
                  AND COALESCE(media_code,'')!=''
                  AND media_code NOT LIKE '%#%'
                  AND EXISTS (
                    SELECT 1 FROM published_history h
                    WHERE LOWER(h.account_login)=
                          LOWER(published_history.account_login)
                      AND h.media_code=published_history.media_code
                      AND h.id!=published_history.id
                      AND (COALESCE(h.ready_sha256,'')!=''
                           OR COALESCE(h.ready_sig,'')!=''
                           OR COALESCE(h.ready_phash,'')!='')
                      AND COALESCE(published_history.ready_sha256,'')=''
                      AND COALESCE(published_history.ready_sig,'')=''
                      AND COALESCE(published_history.ready_phash,'')='')
            """)
            self.conn.execute("""
                UPDATE published_history AS p SET
                    ds_user_id = CASE WHEN COALESCE(p.ds_user_id,'') = ''
                        THEN COALESCE((SELECT h.ds_user_id
                            FROM published_history h
                            WHERE LOWER(h.account_login)=LOWER(p.account_login)
                              AND h.media_code=p.media_code
                              AND COALESCE(h.is_post,1)=1
                              AND COALESCE(h.ds_user_id,'')!=''
                            ORDER BY h.id DESC LIMIT 1), '')
                        ELSE p.ds_user_id END,
                    preset_id = CASE WHEN COALESCE(p.preset_id,0) = 0
                        THEN COALESCE((SELECT h.preset_id
                            FROM published_history h
                            WHERE LOWER(h.account_login)=LOWER(p.account_login)
                              AND h.media_code=p.media_code
                              AND COALESCE(h.is_post,1)=1
                              AND COALESCE(h.preset_id,0)!=0
                            ORDER BY h.id DESC LIMIT 1), 0)
                        ELSE p.preset_id END,
                    ready_sha256 = CASE WHEN COALESCE(p.ready_sha256,'') = ''
                        THEN COALESCE((SELECT h.ready_sha256
                            FROM published_history h
                            WHERE LOWER(h.account_login)=LOWER(p.account_login)
                              AND h.media_code=p.media_code
                              AND COALESCE(h.is_post,1)=1
                              AND COALESCE(h.ready_sha256,'')!=''
                            ORDER BY h.id DESC LIMIT 1), '')
                        ELSE p.ready_sha256 END,
                    ready_phash = CASE WHEN COALESCE(p.ready_phash,'') = ''
                        THEN COALESCE((SELECT h.ready_phash
                            FROM published_history h
                            WHERE LOWER(h.account_login)=LOWER(p.account_login)
                              AND h.media_code=p.media_code
                              AND COALESCE(h.is_post,1)=1
                              AND COALESCE(h.ready_phash,'')!=''
                            ORDER BY h.id DESC LIMIT 1), '')
                        ELSE p.ready_phash END,
                    ready_sig = CASE WHEN COALESCE(p.ready_sig,'') = ''
                        THEN COALESCE((SELECT h.ready_sig
                            FROM published_history h
                            WHERE LOWER(h.account_login)=LOWER(p.account_login)
                              AND h.media_code=p.media_code
                              AND COALESCE(h.ready_sig,'')!=''
                            ORDER BY h.id DESC LIMIT 1), '')
                        ELSE p.ready_sig END
                WHERE p.id IN (
                    SELECT MAX(h.id) FROM published_history h
                    WHERE COALESCE(h.is_post,1)=1
                      AND COALESCE(h.media_code,'')!=''
                      AND h.media_code NOT LIKE '%#%'
                    GROUP BY LOWER(h.account_login), h.media_code)
            """)
            self.conn.execute("""
                UPDATE published_history SET is_post=0, preset_id=0
                WHERE COALESCE(is_post,1)=1
                  AND COALESCE(media_code,'')!=''
                  AND media_code NOT LIKE '%#%'
                  AND id NOT IN (
                    SELECT MAX(id) FROM published_history
                    WHERE COALESCE(is_post,1)=1
                      AND COALESCE(media_code,'')!=''
                      AND media_code NOT LIKE '%#%'
                    GROUP BY LOWER(account_login), media_code)
            """)
            self.conn.commit()
        except sqlite3.Error as exc:
            log.debug("миграция published_history.is_post: %s", exc)
        # --- привязать старые данные к «Основным» спискам ---
        # В базе могли остаться аккаунты/прокси из версии без списков.
        # Им нужен list_id, иначе они исчезнут из интерфейса.
        # индекс по list_id — только после того, как колонка точно есть
        # (на базе прошлой версии её добавляет блок ALTER выше)
        try:
            if "list_id" in {r[1] for r in
                             self.conn.execute("PRAGMA table_info(accounts)")}:
                self.conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_acc_list"
                    " ON accounts (list_id)")
                self.conn.commit()
        except sqlite3.Error as exc:
            log.debug("индекс idx_acc_list: %s", exc)

        self._migrate_lists()

        # --- снять глобальный UNIQUE(accounts.name) ---
        # Со списками один логин должен мочь лежать в двух списках:
        # иначе проверка «Есть в списке ...» нечего находить.
        self._drop_name_unique()

        # --- jobs: сохранить историю батчей и убрать связь creative_id CASCADE ---
        # Один account-level job содержит список креативов в creative_ids.
        # Удаление использованного креатива не должно удалять историю job;
        # миграцию делаем с сохранением внешних ссылок media_stats.job_id.
        row = self.conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='jobs'"
        ).fetchone()
        jobs_ddl = str(row[0] or "") if row else ""
        jobs_info = {r[1]: r for r in self.conn.execute(
            "PRAGMA table_info(jobs)")}
        jobs_fks = [dict(r) for r in self.conn.execute(
            "PRAGMA foreign_key_list(jobs)")]
        creative_fk = next((fk for fk in jobs_fks
                            if fk.get("from") == "creative_id"), {})
        rebuild_jobs = bool(row and row[0]) and (
            "UNIQUE (account_id, creative_id)" in jobs_ddl
            or bool(jobs_info.get("creative_id")
                    and int(jobs_info["creative_id"]["notnull"] or 0))
            or str(creative_fk.get("on_delete") or "").upper() != "SET NULL")
        if rebuild_jobs:
            cols = [r[1] for r in self.conn.execute("PRAGMA table_info(jobs)")]
            # Keep this DDL aligned with `supported` below. Older databases
            # may not have every newly introduced field yet.
            self.conn.execute(
                "CREATE TABLE jobs_new ("
                " id           INTEGER PRIMARY KEY AUTOINCREMENT,"
                " account_id   INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,"
                " creative_id  INTEGER REFERENCES creatives(id) ON DELETE SET NULL,"
                " creative_ids TEXT DEFAULT '[]',"
                " total_count  INTEGER DEFAULT 1,"
                " completed_count INTEGER DEFAULT 0,"
                " status       TEXT DEFAULT 'pending',"
                " attempts     INTEGER DEFAULT 0,"
                " scheduled_at REAL,"
                " started_at   REAL,"
                " published_at REAL,"
                " media_pk     TEXT,"
                " media_code   TEXT,"
                " engine       TEXT DEFAULT '',"
                " upload_sec   REAL DEFAULT 0,"
                " verified     INTEGER DEFAULT 0,"
                " config_id    INTEGER DEFAULT 0,"
                " preset_id    INTEGER DEFAULT 0,"
                " task_id      INTEGER DEFAULT 0,"
                " force_now    INTEGER DEFAULT 0,"
                " intro_creative_id INTEGER DEFAULT 0,"
                " intro_key   TEXT DEFAULT '',"
                " error        TEXT,"
                " created_at   REAL)")

            supported = {"id", "account_id", "creative_id", "creative_ids",
                         "total_count", "completed_count", "status",
                         "attempts", "scheduled_at", "started_at",
                         "published_at", "media_pk", "media_code", "engine",
                         "upload_sec", "verified", "config_id", "preset_id", "task_id",
                         "force_now", "intro_creative_id", "intro_key",
                         "error", "created_at"}
            copy_cols = [c for c in cols if c in supported]
            collist = ", ".join(f'"{c}"' for c in copy_cols)
            self.conn.execute(
                f"INSERT INTO jobs_new ({collist}) SELECT {collist} FROM jobs")
            self.conn.execute("DROP TABLE jobs")
            self.conn.execute("PRAGMA legacy_alter_table = ON")
            self.conn.execute("ALTER TABLE jobs_new RENAME TO jobs")
            self.conn.execute("PRAGMA legacy_alter_table = OFF")
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_jobs_status"
                " ON jobs(status, scheduled_at)")
            self.conn.commit()
            log.info("миграция jobs: восстановлена схема account-level batch")

        # Старые опубликованные jobs представляли ровно один пост.
        self.conn.execute(
            "UPDATE jobs SET creative_ids='[]' WHERE COALESCE(creative_ids,'')='' ")
        self.conn.execute(
            "UPDATE jobs SET total_count=1 WHERE COALESCE(total_count,0)<1")
        self.conn.execute(
            "UPDATE jobs SET completed_count=1 WHERE status='published'"
            " AND COALESCE(completed_count,0)=0")
        self.conn.commit()

        # добить битые внешние ключи на "jobs_old" (следы прежней миграции)
        for (name, sql) in self.conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table'"
                " AND sql LIKE '%jobs_old%'").fetchall():
            fixed = sql.replace('"jobs_old"', "jobs").replace("jobs_old", "jobs")
            fixed = fixed.replace(
                "CREATE TABLE media_stats", "CREATE TABLE media_stats_new", 1)
            self.conn.execute(fixed)
            cols = [r[1] for r in self.conn.execute(
                f"PRAGMA table_info({name})")]
            self.conn.execute(
                f"INSERT INTO {name}_new ({', '.join(cols)})"
                f" SELECT {', '.join(cols)} FROM {name}")
            self.conn.execute(f"DROP TABLE {name}")
            self.conn.execute("PRAGMA legacy_alter_table = ON")
            self.conn.execute(f"ALTER TABLE {name}_new RENAME TO {name}")
            self.conn.execute("PRAGMA legacy_alter_table = OFF")
            self.conn.commit()
            log.info("миграция: починен внешний ключ в %s", name)

        # --- часовой пояс: Europe/Kiev → Europe/Kyiv ---
        # В базе IANA зону переименовали; старый ключ на Windows без tzdata
        # вообще не находится. Чиним значение прямо в базе, чтобы интерфейс
        # показывал актуальный пояс, а не «не найдено».
        try:
            self.conn.execute(
                "UPDATE settings SET value = 'Europe/Kyiv'"
                " WHERE key = 'timezone' AND value IN"
                " ('Europe/Kiev', 'Europe/KIEV', 'Kiev', 'kiev')")
            self.conn.commit()
        except sqlite3.Error as exc:
            log.debug("миграция timezone: %s", exc)

        # новые настройки, которые появились в 2.1: дописываем недостающие,
        # не трогая то, что пользователь уже поменял сам
        have_keys = {r[0] for r in self.conn.execute("SELECT key FROM settings")}
        for key, value in DEFAULT_SETTINGS.items():
            if key not in have_keys:
                self.conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?)",
                    (key, value))
        # у старых баз batch_size остался "5" — поднимаем до 20 один раз
        row = self.conn.execute(
            "SELECT value FROM settings WHERE key='batch_size'").fetchone()
        if row and str(row[0]) == "5":
            self.conn.execute(
                "UPDATE settings SET value='20' WHERE key='batch_size'")

        # в 2.1 автозапуск был включён по умолчанию — из-за него программа
        # при старте сама лезла в аккаунты. Теперь по умолчанию выключен:
        # старым базам, где он остался "1" и его не меняли руками, гасим.
        # Метка autostart_v2 защищает выбор пользователя от повторного сброса.
        if not self.conn.execute(
                "SELECT 1 FROM settings WHERE key='autostart_v2'").fetchone():
            self.conn.execute(
                "UPDATE settings SET value='0' WHERE key='autostart'")
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES ('autostart_v2', '1')")

        # 2.2: перекодирование видео выключено — программа не должна
        # трогать файл, если её об этом не просили
        # 2.3: паузы 4–11 с перед КАЖДЫМ запросом делали вход 2 минуты
        if not self.conn.execute(
                "SELECT 1 FROM settings WHERE key='fast_login_v1'").fetchone():
            self.conn.execute(
                "UPDATE settings SET value='1' "
                "WHERE key='request_delay_min' AND CAST(value AS REAL) >= 4")
            self.conn.execute(
                "UPDATE settings SET value='3' "
                "WHERE key='request_delay_max' AND CAST(value AS REAL) >= 10")
            self.conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) "
                "VALUES ('login_delay_min', '0.2')")
            self.conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) "
                "VALUES ('login_delay_max', '0.7')")
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES ('fast_login_v1', '1')")

        if not self.conn.execute(
                "SELECT 1 FROM settings WHERE key='normalize_v2'").fetchone():
            self.conn.execute(
                "UPDATE settings SET value='0' WHERE key='normalize'")
            self.conn.execute(
                "INSERT INTO settings (key, value) VALUES ('normalize_v2', '1')")

        # движок теперь один — API. Старые записи (mobile/antidetect/adspower)
        # приводим к нему, чтобы аккаунты продолжили работать без правок.
        self.conn.execute(
            "UPDATE accounts SET engine='api' WHERE engine != 'api'")

    # ---------------- пошаговый лог ----------------

    def _task_context(self):
        """Thread-local routing for worker steps; never shared across jobs."""
        local = getattr(self, "_task_context_local", None)
        if local is None:
            local = threading.local()
            self._task_context_local = local
        return local

    def current_task_id(self) -> int:
        """Return this thread's active task ID, or 0 outside a task context."""
        local = self._task_context()
        if not getattr(local, "active", False):
            return 0
        try:
            return max(0, int(getattr(local, "task_id", 0) or 0))
        except (TypeError, ValueError):
            return 0

    @contextmanager
    def task_context(self, task_id: int | None):
        """Route implicit ``step`` log entries to this job's task only.

        The context is thread-local because Store is shared by the runner's
        worker pool. An active context with task_id 0 intentionally disables
        task-log routing for legacy/manual jobs instead of inheriting another
        worker's task ID.
        """
        local = self._task_context()
        was_active = bool(getattr(local, "active", False))
        previous_id = getattr(local, "task_id", 0)
        local.active = True
        local.task_id = int(task_id or 0)
        try:
            yield
        finally:
            if was_active:
                local.active = True
                local.task_id = previous_id
            else:
                for name in ("active", "task_id"):
                    if hasattr(local, name):
                        delattr(local, name)

    def trace_step(self, account_id: int | None, message: str, *,
                   stage: str = "", job_id: int | None = None,
                   level: str = "info", task_id: int | None = None) -> None:
        """Persist one full worker step to the opt-in per-task trace sinks."""
        try:
            from . import http_log
            if not http_log.is_trace_enabled():
                return
        except Exception:  # noqa: BLE001
            return
        if task_id is not None:
            try:
                tid = int(task_id or 0)
            except (TypeError, ValueError):
                tid = 0
        else:
            local = self._task_context()
            tid = (int(getattr(local, "task_id", 0) or 0)
                   if getattr(local, "active", False) else 0)
        if not tid or not self._task_exists(tid):
            return
        http_log.trace_event(
            "worker.step", task_id=tid, level=level,
            stage=str(stage or ""), job_id=int(job_id or 0) or None,
            account_id=int(account_id or 0) or None,
            message=str(message or ""))

    def step(self, account_id: int | None, message: str, *,
             stage: str = "", job_id: int | None = None,
             level: str = "info", task_id: int | None = None) -> None:
        """
        Мелкий шаг прогресса — виден в GUI в реальном времени.

        Если task_id передан явно или текущий поток воркера находится в
        task_context, строка дублируется в лог именно этого задания. Store
        не держит общий указатель «текущее задание»: параллельные jobs не
        должны направлять строки друг другу.
        """
        message = _sanitize_log_message(message)
        stored_message = (message if _is_full_http_diagnostic(message)
                          else message[:500])
        self._exec(
            "INSERT INTO steps (account_id, job_id, stage, message, level,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (account_id, job_id, stage, stored_message, level, time.time()))
        # держим последние 2000, чтобы база не пухла
        self._exec("DELETE FROM steps WHERE id < (SELECT MAX(id) - 2000 FROM steps)")

        if task_id is not None:
            tid = int(task_id or 0)
        else:
            local = self._task_context()
            tid = (int(getattr(local, "task_id", 0) or 0)
                   if getattr(local, "active", False) else 0)
        if tid and not self._task_exists(tid):
            log.warning("шаг не в лог задания: задания #%s больше нет", tid)
            tid = 0
        self.trace_step(account_id, message, stage=stage, job_id=job_id,
                        level=level, task_id=tid)
        if tid:
            login = ""
            if account_id:
                row = self.conn.execute(
                    "SELECT username, name FROM accounts WHERE id = ?",
                    (account_id,)).fetchone()
                if row:
                    login = row["username"] or row["name"] or ""
            # подробности (stage=gap/upload) помечаем is_detail=1 —
            # в терминале их можно скрыть фильтром «Без подробностей»
            detail = 1 if stage in ("gap", "upload", "proxy", "uniq") else 0
            lvl = level if level in ("info", "success", "warn", "error") else "info"
            self.task_log(int(tid), lvl, message, login, detail)

    def steps(self, limit: int = 120, account_id: int | None = None,
              since: float = 0) -> list[dict]:
        sql = ("SELECT s.*, a.name AS account_name FROM steps s"
               " LEFT JOIN accounts a ON a.id = s.account_id")
        cond, params = [], []
        if account_id:
            cond.append("s.account_id = ?")
            params.append(account_id)
        if since:
            cond.append("s.created_at > ?")
            params.append(since)
        if cond:
            sql += " WHERE " + " AND ".join(cond)
        sql += " ORDER BY s.id DESC LIMIT ?"
        return self._all(sql, (*params, limit))

    def clear_steps(self) -> None:
        self._exec("DELETE FROM steps")

    # ---------------- банк наборов тегов ----------------

    # ---------------- пресеты ----------------

    def add_preset(self, name: str, **fields) -> int | None:
        now = time.time()
        data = dict(fields)
        data["name"] = name
        data["created_at"] = now
        data["updated_at"] = now
        unknown = set(data) - (self._column_names("presets") - {"id"})
        if unknown:
            raise ValueError("unknown presets columns: " + ", ".join(sorted(unknown)))
        cols = ", ".join(data)
        marks = ", ".join("?" for _ in data)
        try:
            cur = self._exec(
                f"INSERT INTO presets ({cols}) VALUES ({marks})",
                tuple(data.values()))
            return int(cur.lastrowid) if cur and cur.lastrowid else None
        except sqlite3.IntegrityError as exc:
            # незакрытая транзакция заблокировала бы запись во всей базе
            self.conn.rollback()
            log.debug("конфликт данных при создании пресета %r: %s", name, exc)
            return None

    def presets(self) -> list[dict]:
        rows = self._all("SELECT * FROM presets ORDER BY name")
        for r in rows:
            r["files"] = self.preset_files(r["id"])
            r["counts"] = self.preset_counts(r["id"])
        return rows

    def preset(self, pid: int) -> dict | None:
        row = self._one("SELECT * FROM presets WHERE id = ?", (pid,))
        if row:
            row["files"] = self.preset_files(pid)
            row["counts"] = self.preset_counts(pid)
        return row

    def preset_by_name(self, name: str) -> dict | None:
        row = self._one("SELECT * FROM presets WHERE name = ?", (name,))
        return row

    def update_preset(self, pid: int, **fields) -> None:
        if not fields:
            return
        allowed = self._column_names("presets") - {"id", "created_at", "updated_at"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError("unknown presets columns: " + ", ".join(sorted(unknown)))
        fields["updated_at"] = time.time()
        sets = ", ".join(f"{k} = ?" for k in fields)
        self._exec(f"UPDATE presets SET {sets} WHERE id = ?",
                   tuple(fields.values()) + (pid,))

    def delete_preset(self, pid: int) -> None:
        self._exec("DELETE FROM preset_files WHERE preset_id = ?", (pid,))
        self._exec("DELETE FROM presets WHERE id = ?", (pid,))

    # ---------------- файлы пресета ----------------

    def add_preset_file(self, preset_id: int, kind: str, filename: str,
                        path: str, size_mb: float = 0.0,
                        slot: str = "media") -> int | None:
        row = self._one(
            "SELECT id FROM preset_files WHERE preset_id = ? AND path = ?",
            (preset_id, path))
        if row:
            return row["id"]
        # preset_files.preset_id — FK на presets(id). Пресет могли удалить
        # между запросом и вставкой: проверяем родителя, иначе вставка падает.
        preset_id = self._fk_or_none("presets", preset_id,
                                     "preset_files.preset_id")
        if preset_id is None:
            return None
        cur = self._exec(
            "INSERT INTO preset_files (preset_id, kind, slot, filename, path,"
            " size_mb, created_at) VALUES (?,?,?,?,?,?,?)",
            (preset_id, kind, slot, filename, path, size_mb, time.time()))
        return int(cur.lastrowid) if cur and cur.lastrowid else None

    def preset_files(self, preset_id: int, kind: str | None = None) -> list[dict]:
        if kind:
            return self._all(
                "SELECT * FROM preset_files WHERE preset_id = ? AND kind = ?"
                " ORDER BY used_count, id", (preset_id, kind))
        return self._all(
            "SELECT * FROM preset_files WHERE preset_id = ? ORDER BY kind, id",
            (preset_id,))

    def preset_counts(self, preset_id: int) -> dict:
        rows = self._all(
            "SELECT kind, COUNT(*) AS n, COALESCE(SUM(size_mb),0) AS mb"
            " FROM preset_files WHERE preset_id = ? GROUP BY kind", (preset_id,))
        return {r["kind"]: {"n": r["n"], "mb": round(r["mb"], 1)} for r in rows}

    def delete_preset_file(self, fid: int) -> None:
        self._exec("DELETE FROM preset_files WHERE id = ?", (fid,))

    def clear_preset_files(self, preset_id: int, kind: str = "") -> int:
        rows = (self._all("SELECT id FROM preset_files WHERE preset_id = ?"
                          + (" AND kind = ?" if kind else ""),
                          (preset_id,) + ((kind,) if kind else ())))
        for r in rows:
            self.delete_preset_file(r["id"])
        return len(rows)

    def take_preset_file(self, preset_id: int, kind: str,
                         mode: str = "rotate") -> dict | None:
        """
        Берёт файл из папки пресета под публикацию.

        rotate — по кругу с учётом used_count (равномерно по всем файлам),
        random — случайный.
        """
        rows = self.preset_files(preset_id, kind)
        if not rows:
            return None
        if mode == "random":
            import random as _r
            return _r.choice(rows)
        rows.sort(key=lambda r: (r["used_count"], r["id"]))
        return rows[0]

    def bump_preset_file(self, fid: int) -> None:
        self._exec("UPDATE preset_files SET used_count = used_count + 1"
                   " WHERE id = ?", (fid,))

    # ---------------- конфигурации запуска ----------------

    def configs(self) -> list[dict]:
        return self._all("SELECT * FROM configs ORDER BY name")

    def config(self, cid: int) -> dict | None:
        return self._one("SELECT * FROM configs WHERE id = ?", (cid,))

    def add_config(self, name: str, **fields) -> int | None:
        now = time.time()
        data = dict(fields)
        data["name"] = name
        data["created_at"] = now
        data["updated_at"] = now
        # configs.preset_id — необязательный FK на presets(id). 0 от UI
        # («пресет не выбран») — это NULL, иначе вставка падала на FK.
        if "preset_id" in data:
            data["preset_id"] = self._fk_or_none(
                "presets", data["preset_id"], "configs.preset_id")
        unknown = set(data) - (self._column_names("configs") - {"id"})
        if unknown:
            raise ValueError("unknown configs columns: " + ", ".join(sorted(unknown)))
        cols = ", ".join(data)
        marks = ", ".join("?" for _ in data)
        try:
            cur = self._exec(f"INSERT INTO configs ({cols}) VALUES ({marks})",
                             tuple(data.values()))
            return int(cur.lastrowid) if cur and cur.lastrowid else None
        except sqlite3.IntegrityError as exc:
            # без отката транзакция остаётся открытой и вешает запись в БД
            # до перезапуска процесса — вся программа делается «только для чтения»
            self.conn.rollback()
            log.debug("конфликт данных при создании конфигурации %r: %s",
                      name, exc)
            return None

    def update_config(self, cid: int, **fields) -> None:
        if not fields:
            return
        allowed = self._column_names("configs") - {"id", "created_at", "updated_at"}
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError("unknown configs columns: " + ", ".join(sorted(unknown)))
        fields["updated_at"] = time.time()
        if "preset_id" in fields:
            fields["preset_id"] = self._fk_or_none(
                "presets", fields["preset_id"], "configs.preset_id")
        sets = ", ".join(f"{k} = ?" for k in fields)
        self._exec(f"UPDATE configs SET {sets} WHERE id = ?",
                   tuple(fields.values()) + (cid,))

    def delete_config(self, cid: int) -> None:
        self._exec("DELETE FROM configs WHERE id = ?", (cid,))

    def add_tagsets(self, items: list[dict], *, replace: bool = False,
                    group: str = "", preset_id: int = 0) -> dict:
        """
        Загружает наборы в базу конкретного пресета (preset_id).

        replace=True — сначала чистит наборы этого пресета (или его группы).
        Дубли по тегам внутри пресета пропускаются: два одинаковых набора
        в одном пресете не нужны.
        """
        from .tagbank import normalize_tags
        now = time.time()
        pid = int(preset_id or 0)
        with self._lock:
            if replace:
                if group:
                    self.conn.execute(
                        "DELETE FROM tagsets WHERE grp = ? AND"
                        " COALESCE(preset_id, 0) = ?", (group, pid))
                else:
                    self.conn.execute(
                        "DELETE FROM tagsets WHERE COALESCE(preset_id, 0) = ?",
                        (pid,))
            added, skipped = 0, 0
            for it in items:
                tags = normalize_tags(it.get("tags", ""))
                if not tags:
                    skipped += 1
                    continue
                grp = it.get("group") or group or ""
                exists = self.conn.execute(
                    "SELECT id FROM tagsets WHERE grp = ? AND lower(tags) = ?"
                    " AND COALESCE(preset_id, 0) = ?",
                    (grp, tags.lower(), pid)).fetchone()
                if exists:
                    skipped += 1
                    continue
                self.conn.execute(
                    "INSERT INTO tagsets (preset_id, grp, phrase, tags,"
                    " enabled, used, created_at) VALUES (?, ?, ?, ?, 1, 0, ?)",
                    (pid, grp, (it.get("phrase") or "").strip(), tags, now))
                added += 1
            self.conn.commit()
        return {"added": added, "skipped": skipped,
                "total": len(self.tagsets(preset_id=pid))}

    def tagsets(self, group: str | None = None,
                enabled_only: bool = False,
                preset_id: int | None = None) -> list[dict]:
        """
        Наборы тегов. preset_id:
          None  — все наборы (для импорта/статистики),
          0     — «старый банк» без пресета,
          id>0  — наборы конкретного пресета.
        """
        sql = "SELECT * FROM tagsets"
        cond, params = [], []
        if group:
            cond.append("grp = ?")
            params.append(group)
        if preset_id is not None:
            cond.append("COALESCE(preset_id, 0) = ?")
            params.append(int(preset_id))
        if enabled_only:
            cond.append("enabled = 1")
        if cond:
            sql += " WHERE " + " AND ".join(cond)
        sql += " ORDER BY id"
        return self._all(sql, tuple(params))

    def tagset_groups(self, preset_id: int | None = None) -> list[dict]:
        sql = ("SELECT grp AS name, COUNT(*) AS count,"
               " SUM(enabled) AS enabled FROM tagsets")
        params: tuple = ()
        if preset_id is not None:
            sql += " WHERE COALESCE(preset_id, 0) = ?"
            params = (int(preset_id),)
        return self._all(sql + " GROUP BY grp ORDER BY grp", params)

    def update_tagset(self, tid: int, **fields) -> None:
        allowed = {"phrase", "tags", "enabled", "grp", "preset_id"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if not sets:
            return
        if "tags" in sets:
            from .tagbank import normalize_tags
            sets["tags"] = normalize_tags(sets["tags"])
        cols = ", ".join(f"{k} = ?" for k in sets)
        self._exec(f"UPDATE tagsets SET {cols} WHERE id = ?",
                   (*sets.values(), tid))

    def delete_tagset(self, tid: int) -> None:
        self._exec("DELETE FROM tagset_uses WHERE tagset_id = ?", (tid,))
        self._exec("DELETE FROM tagsets WHERE id = ?", (tid,))

    def clear_tagsets(self, group: str = "") -> int:
        with self._lock:
            if group:
                ids = [r[0] for r in self.conn.execute(
                    "SELECT id FROM tagsets WHERE grp = ?", (group,))]
                for tid in ids:
                    self.conn.execute(
                        "DELETE FROM tagset_uses WHERE tagset_id = ?", (tid,))
                cur = self.conn.execute("DELETE FROM tagsets WHERE grp = ?", (group,))
            else:
                self.conn.execute("DELETE FROM tagset_uses")
                cur = self.conn.execute("DELETE FROM tagsets")
            self.conn.commit()
            return cur.rowcount

    def reset_tagset_usage(self, group: str = "") -> None:
        with self._lock:
            if group:
                self.conn.execute(
                    "UPDATE tagsets SET used = 0, last_used = NULL WHERE grp = ?",
                    (group,))
                self.conn.execute(
                    "DELETE FROM tagset_uses WHERE tagset_id IN"
                    " (SELECT id FROM tagsets WHERE grp = ?)", (group,))
            else:
                self.conn.execute("UPDATE tagsets SET used = 0, last_used = NULL")
                self.conn.execute("DELETE FROM tagset_uses")
            self.conn.commit()

    def tagset_used_ids(self, account_id: int) -> set[int]:
        """Какие наборы уже уходили на этот аккаунт."""
        rows = self._all(
            "SELECT tagset_id FROM tagset_uses WHERE account_id = ?",
            (account_id,))
        return {r["tagset_id"] for r in rows}

    def mark_tagset_used(self, tid: int, account_id: int) -> None:
        now = time.time()
        with self._lock:
            self.conn.execute(
                "UPDATE tagsets SET used = used + 1, last_used = ? WHERE id = ?",
                (now, tid))
            self.conn.execute(
                "INSERT INTO tagset_uses (tagset_id, account_id, used_at)"
                " VALUES (?, ?, ?) ON CONFLICT (tagset_id, account_id)"
                " DO UPDATE SET used_at = excluded.used_at",
                (tid, account_id, now))
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()
        if Store._ACTIVE is self:
            Store._ACTIVE = None

    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._lock:
            return [_decode_legacy_row(r)
                    for r in self.conn.execute(sql, params).fetchall()]

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        with self._lock:
            row = self.conn.execute(sql, params).fetchone()
            return _decode_legacy_row(row) if row else None

    def _column_names(self, table: str) -> set[str]:
        """Return live schema columns for a fixed set of dynamic-write tables."""
        if table not in {"presets", "configs"}:
            raise ValueError(f"dynamic column lookup is not allowed for {table!r}")
        with self._lock:
            try:
                return {str(row[1]) for row in
                        self.conn.execute(f"PRAGMA table_info({table})")}
            except sqlite3.Error as exc:
                log.error("не смог прочитать колонки %s: %s", table, exc)
                raise

    # ------------------------------------------------------------
    # Внешние ключи: база не должна падать на НЕСУЩЕСТВУЮЩЕМ родителе.
    #
    # `PRAGMA foreign_keys = ON` (см. __init__) — это правильно, но любой
    # INSERT/UPDATE с несуществующим id теперь валится целиком, а не пишет
    # мусор молча. В живых сценариях такие id приходили двумя путями:
    #
    #   • `proxy_id = 0` — «прокси не выбран» приходило ЧИСЛОМ вместо NULL.
    #     В SQL 0 ≠ NULL: это ссылка на прокси с id=0, которого нет, и
    #     вставка падала с `FOREIGN KEY constraint failed`;
    #   • удалённый родитель: прокси удалили из списка, а аккаунт продолжал
    #     на него ссылаться (ON DELETE SET NULL спасает только при живом
    #     внешнем ключе; после пересборки таблицы в dbaudit ссылка могла
    #     остаться на уже удалённую запись).
    #
    # Поэтому необязательные FK нормализуются здесь, на входе в хранилище:
    # 0/пусто/нечисловое → NULL, а неизвестный id → NULL с предупреждением.
    # ------------------------------------------------------------
    @staticmethod
    def _fk_id(value: Any) -> int | None:
        """0/пустая строка/None у необязательного FK — это NULL, не 0."""
        if value is None:
            return None
        text = str(value).strip()
        if not text or text == "0":
            return None
        try:
            return int(text)
        except (TypeError, ValueError):
            return None

    def _parent_exists(self, table: str, row_id: int | None) -> bool:
        """Есть ли родительская запись. Известные таблицы — только свои."""
        if row_id is None:
            return True
        if table not in ("proxies", "accounts", "presets", "creatives",
                         "tasks", "jobs", "configs", "account_lists",
                         "proxy_lists"):
            return False
        try:
            return self.conn.execute(
                f"SELECT 1 FROM {table} WHERE id = ?", (int(row_id),)
            ).fetchone() is not None
        except sqlite3.Error as exc:
            log.debug("проверка FK %s#%s не удалась: %s", table, row_id, exc)
            return False

    def _fk_or_none(self, table: str, value: Any, label: str = "") -> int | None:
        """Приводит необязательный FK к существующему id или к NULL."""
        row_id = self._fk_id(value)
        if row_id is None:
            return None
        if self._parent_exists(table, row_id):
            return row_id
        log.warning("FK %s: родителя #%s нет в %s — пишу NULL",
                    label or table, row_id, table)
        return None

    def _task_exists(self, tid: Any) -> bool:
        """Живо ли задание. Нужно перед вставкой в task_logs (FK)."""
        row_id = self._fk_id(tid)
        if row_id is None:
            return False
        return self._parent_exists("tasks", row_id)

    # ---------------- settings ----------------

    def settings(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self._all("SELECT * FROM settings")}

    def setting(self, key: str, default: Any = None) -> Any:
        row = self._one("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row else default

    def set_setting(self, key: str, value: Any) -> None:
        self._exec(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )

    def update_settings(self, data: dict) -> dict:
        """
        Сохраняет настройки и ВОЗВРАЩАЕТ, что не принято.

        Раньше ключи, отсутствующие в DEFAULT_SETTINGS, молча игнорировались:
        эндпоинт отвечал {"ok": true}, интерфейс показывал «сохранено»,
        а в базе ничего не менялось. Поймано сквозной проверкой
        UI → API → SQLite: запись прошла «успешно», при чтении пусто.

        Неизвестный ключ по-прежнему не пишем (чтобы не мусорить базу
        опечатками), но теперь о нём честно сообщаем наверх.
        """
        skipped: list[str] = []
        for k, v in (data or {}).items():
            if k in DEFAULT_SETTINGS:
                self.set_setting(k, v)
            else:
                skipped.append(k)
        if skipped:
            log.warning("настройки: неизвестные ключи не сохранены: %s",
                        ", ".join(skipped[:10]))
        return {"saved": [k for k in (data or {}) if k in DEFAULT_SETTINGS],
                "skipped": skipped}

    def sint(self, key: str, default: int = 0) -> int:
        try:
            return int(self.setting(key, default))
        except (TypeError, ValueError):
            return default

    def sbool(self, key: str) -> bool:
        return str(self.setting(key, "0")) in ("1", "true", "True", "on", "yes")

    # ---------------- proxies ----------------

    def add_proxy(self, name: str, dsn: str, rotate_url: str = "",
                  country: str = "", list_id: int = 0, asn: str = "",
                  provider: str = "") -> int:
        cur = self._exec(
            "INSERT INTO proxies (name, dsn, rotate_url, country, created_at,"
            " list_id, asn, provider) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (name, dsn.strip(), rotate_url.strip(), country, time.time(),
             int(list_id or 0), asn, provider),
        )
        return int(cur.lastrowid)

    def update_proxy(self, pid: int, **fields) -> None:
        allowed = {"name", "dsn", "rotate_url", "country", "enabled",
                   "last_ip", "last_check", "status", "latency_ms",
                   "asn", "provider", "list_id"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if not sets:
            return
        if "dsn" in sets:
            current = self._one("SELECT dsn FROM proxies WHERE id = ?", (pid,))
            if current:
                from .proxies import proxy_identity_key
                if (proxy_identity_key(current.get("dsn") or "")
                        != proxy_identity_key(sets.get("dsn") or "")):
                    # last_ip is a cache for this exact endpoint identity. A
                    # changed username/password/scheme must not inherit the
                    # old route's IP; explicit new check results in this same
                    # update call still take precedence over the reset.
                    sets = {
                        "last_ip": "", "last_check": None,
                        "status": "unknown", "latency_ms": None,
                        **sets,
                    }
        clause = ", ".join(f"{k} = ?" for k in sets)
        self._exec(f"UPDATE proxies SET {clause} WHERE id = ?",
                   (*sets.values(), pid))

    def delete_proxy(self, pid: int) -> None:
        self._exec("DELETE FROM proxies WHERE id = ?", (pid,))

    # ================= задания (tasks) =================

    def create_task(self, config_id: int, config_name: str,
                    total: int = 0, schedule_mode: str = "now",
                    scheduled_at: float = 0) -> int:
        cur = self._exec(
            "INSERT INTO tasks (config_id, config_name, status, schedule_mode,"
            " scheduled_at, total_count, created_at)"
            " VALUES (?, ?, 'running', ?, ?, ?, ?)",
            (config_id, config_name, schedule_mode, scheduled_at, total,
             time.time()))
        task_id = int(cur.lastrowid)
        try:
            from . import http_log
            http_log.trace_event(
                "task.created", task_id=task_id, config_id=int(config_id or 0),
                schedule_mode=str(schedule_mode or "now"),
                scheduled=bool(scheduled_at), total=int(total or 0))
        except Exception:  # noqa: BLE001
            pass
        return task_id

    def task(self, tid: int) -> dict | None:
        r = self.conn.execute("SELECT * FROM tasks WHERE id = ?",
                              (tid,)).fetchone()
        return _decode_task_row(r) if r else None

    def tasks(self, limit: int = 50, recount: bool = True) -> list[dict]:
        """
        Задания с ПЕРЕСЧИТАННЫМИ счётчиками.

        Раньше здесь был простой SELECT: счётчики увеличивались через
        bump_task по ходу работы, но при падении потока, остановке или
        перезапуске сервера часть приращений терялась. В результате в
        шапке карточки висело «Всего 40 | Успешно 0», хотя в логе уже
        «[4/20] залито» — цифры в базе и реальность расходились.

        Теперь каждое чтение сверяется с фактическими статусами jobs:
          published            -> успешно
          failed / error       -> ошибки
          banned               -> баны
          limited / skipped    -> лимиты / пропущено
        Это единственный источник правды: задачи живут в jobs, а не в
        счётчиках.
        """
        rows = [_decode_task_row(r) for r in self.conn.execute(
            "SELECT * FROM tasks ORDER BY id DESC LIMIT ?",
            (int(limit),)).fetchall()]
        if not recount:
            return rows

        for row in rows:
            tid = int(row.get("id") or 0)
            if not tid:
                continue
            try:
                stats = self._one(
                    "SELECT"
                    " COUNT(*) AS total,"
                    " SUM(CASE WHEN status = 'published' THEN 1 ELSE 0 END)"
                    "   AS ok,"
                    " SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END)"
                    "   AS err,"
                    " SUM(CASE WHEN status = 'banned' THEN 1 ELSE 0 END)"
                    "   AS ban,"
                    " SUM(CASE WHEN status IN ('limited','skipped')"
                    "          THEN 1 ELSE 0 END) AS lim,"
                    " SUM(CASE WHEN status = 'skipped' THEN 1 ELSE 0 END)"
                    "   AS skip"
                    " FROM jobs WHERE task_id = ?", (tid,))
            except Exception as exc:  # noqa: BLE001
                log.debug("пересчёт задания #%s по jobs не выполнен: %s",
                          tid, exc)
                continue
            if not stats:
                continue
            total = int(stats["total"] or 0)
            if not total:
                # у задания ещё нет jobs — показываем сохранённый план
                continue
            ok = int(stats["ok"] or 0)
            err = int(stats["err"] or 0)
            ban = int(stats["ban"] or 0)
            lim = int(stats["lim"] or 0)
            skip = int(stats["skip"] or 0)
            # успешных больше, чем всего, быть не может — но если в базе
            # записан план больше фактического числа, показываем план
            row["total_count"] = max(total, int(row.get("total_count") or 0))
            row["success_count"] = ok
            row["error_count"] = err
            row["ban_count"] = ban
            row["limit_count"] = max(0, lim - skip)
            row["skipped_count"] = skip
        return rows

    @staticmethod
    def _task_json_payload(raw) -> dict:
        try:
            value = json.loads(str(raw or "{}")) if raw else {}
        except (TypeError, ValueError):
            value = {}
        return value if isinstance(value, dict) else {}

    def task_result(self, tid: int) -> dict:
        row = self._one("SELECT result_json FROM tasks WHERE id = ?", (int(tid),))
        if not row:
            return {}
        raw = self._task_json_payload(row.get("result_json"))
        try:
            from . import http_log
            safe = http_log.sanitize_task_result(raw)
        except Exception:  # noqa: BLE001
            safe = {}
        return safe if raw else {}

    def record_task_outcome(self, tid: int, account_id: int | None = None,
                            *, account_status: str | None = None,
                            completed_steps=(), skipped_steps=(),
                            requested_steps=(), failed_step=None,
                            http_status=None, error_code=None,
                            logout_reason=None, logout_expectedness=None,
                            avatar_update_status=None,
                            bio_update_status=None, ig_status=None,
                            job_id: int | None = None) -> dict:
        """Merge one account's safe step outcome into the task result JSON.

        The update is atomic under Store's lock and keyed by numeric account ID;
        parallel account workers therefore cannot leak state into one another.
        If ``job_id`` is supplied, only an active matching job can contribute,
        preventing a callback arriving after job closure from changing the
        account aggregate. Raw exception text, profile values, credentials,
        and account identifiers other than the internal integer ID are never
        accepted here.
        """
        try:
            from . import http_log
            safe = http_log.sanitize_task_result({
                "final_task_status": account_status or "running",
                "failed_step": failed_step,
                "http_status": http_status,
                "error_code": error_code,
                "logout_reason": logout_reason,
                "logout_expectedness": logout_expectedness,
                "completed_steps": list(completed_steps or ()),
                "skipped_steps": list(skipped_steps or ()),
                "requested_steps": list(requested_steps or ()),
                "avatar_update_status": avatar_update_status,
                "bio_update_status": bio_update_status,
                "ig_status": ig_status,
            })
        except Exception:  # noqa: BLE001
            safe = {}
        aid = None
        if account_id is not None:
            try:
                aid = int(account_id)
            except (TypeError, ValueError, OverflowError):
                aid = None
            if aid is not None and aid <= 0:
                aid = None
        jid = None
        if job_id is not None:
            try:
                jid = int(job_id)
            except (TypeError, ValueError, OverflowError):
                return {}
            if jid <= 0:
                return {}
        trace_outcome = safe
        with self._lock:
            row = self.conn.execute(
                "SELECT status, result_json FROM tasks WHERE id = ?", (int(tid),)
            ).fetchone()
            if not row:
                return {}
            if str(row["status"] or "").lower() in _TERMINAL_TASK_STATUSES:
                return self._task_json_payload(row["result_json"])
            if jid is not None:
                job = self.conn.execute(
                    "SELECT task_id, account_id, status FROM jobs WHERE id = ?",
                    (jid,)).fetchone()
                if (not job or aid is None
                        or int(job["task_id"] or 0) != int(tid)
                        or int(job["account_id"] or 0) != aid
                        or str(job["status"] or "").lower() != "running"):
                    return self._task_json_payload(row["result_json"])
            result = self._task_json_payload(row["result_json"])
            result.setdefault("final_task_status", "running")
            if aid is None:
                issue = {
                    key: safe.get(key) for key in (
                        "failed_step", "http_status", "error_code",
                        "logout_reason", "logout_expectedness")
                    if safe.get(key) is not None}
                if issue:
                    result["task_issue"] = issue
                result["completed_steps"] = list(dict.fromkeys(
                    (result.get("completed_steps") or [])
                    + safe.get("completed_steps", [])))
                result["skipped_steps"] = list(dict.fromkeys(
                    (result.get("skipped_steps") or [])
                    + safe.get("skipped_steps", [])))
                result["requested_steps"] = list(dict.fromkeys(
                    (result.get("requested_steps") or [])
                    + safe.get("requested_steps", [])))
            else:
                accounts = result.get("account_results")
                if not isinstance(accounts, list):
                    accounts = []
                current = next((item for item in accounts
                                if isinstance(item, dict)
                                and int(item.get("account_id") or 0) == aid), None)
                if current is None:
                    current = {"account_id": aid,
                               "account_status": "running",
                               "completed_steps": [], "skipped_steps": [],
                               "requested_steps": []}
                    accounts.append(current)
                new_status = safe.get("final_task_status")
                old_status = str(current.get("account_status") or "running")
                if new_status == "session_expired" or old_status not in {
                        "session_expired", "failed", "partial_failed"}:
                    current["account_status"] = new_status or old_status
                for key in ("completed_steps", "skipped_steps", "requested_steps"):
                    current[key] = list(dict.fromkeys(
                        (current.get(key) or []) + safe.get(key, [])))
                if (safe.get("error_code") == "session_expired"
                        or not current.get("error_code")):
                    for key in ("failed_step", "http_status", "error_code",
                                "logout_reason", "logout_expectedness"):
                        if safe.get(key) is not None:
                            current[key] = safe[key]
                for key in ("avatar_update_status", "bio_update_status",
                            "ig_status"):
                    if safe.get(key) is not None:
                        current[key] = safe[key]
                trace_outcome = dict(current)
                accounts.sort(key=lambda item: int(item.get("account_id") or 0))
                result["account_results"] = accounts
                result["completed_steps"] = list(dict.fromkeys(
                    (result.get("completed_steps") or [])
                    + safe.get("completed_steps", [])))
                result["skipped_steps"] = list(dict.fromkeys(
                    (result.get("skipped_steps") or [])
                    + safe.get("skipped_steps", [])))
                result["requested_steps"] = list(dict.fromkeys(
                    (result.get("requested_steps") or [])
                    + safe.get("requested_steps", [])))
            self.conn.execute(
                "UPDATE tasks SET result_json = ? WHERE id = ?",
                (json.dumps(result, ensure_ascii=False, separators=(",", ":")),
                 int(tid)))
            self.conn.commit()
        try:
            from . import http_log
            http_log.trace_event(
                "task.account_outcome", task_id=int(tid),
                account_id=aid,
                account_status=trace_outcome.get(
                    "account_status", trace_outcome.get("final_task_status")),
                failed_step=trace_outcome.get("failed_step"),
                http_status=trace_outcome.get("http_status"),
                error_code=trace_outcome.get("error_code"),
                completed_steps=trace_outcome.get("completed_steps", []),
                skipped_steps=trace_outcome.get("skipped_steps", []),
                avatar_update_status=trace_outcome.get("avatar_update_status"),
                bio_update_status=trace_outcome.get("bio_update_status"),
                ig_status=trace_outcome.get("ig_status"))
        except Exception:  # noqa: BLE001
            pass
        return result

    @staticmethod
    def _task_union_steps(*values) -> list[str]:
        combined = []
        for value in values:
            if not isinstance(value, (list, tuple, set)):
                continue
            for item in value:
                if item not in combined:
                    combined.append(item)
        return combined

    @staticmethod
    def _task_profile_status_failed(value) -> bool:
        return str(value or "").strip().lower() in {
            "failed", "mismatch", "unconfirmed"}

    def finalize_task(self, tid: int, *, forced_status: str = "",
                      failed_step=None, http_status=None, error_code=None,
                      logout_reason=None, logout_expectedness=None,
                      completed_steps=(), skipped_steps=(),
                      requested_steps=()) -> dict:
        """Derive and persist a terminal task status plus a safe structured result."""
        tid = int(tid)
        if any(value is not None for value in (
                failed_step, http_status, error_code, logout_reason,
                logout_expectedness)) or completed_steps or skipped_steps \
                or requested_steps:
            self.record_task_outcome(
                tid, None, failed_step=failed_step, http_status=http_status,
                error_code=error_code, logout_reason=logout_reason,
                logout_expectedness=logout_expectedness,
                completed_steps=completed_steps, skipped_steps=skipped_steps,
                requested_steps=requested_steps)

        with self._lock:
            task_row = self.conn.execute(
                "SELECT status, result_json FROM tasks WHERE id = ?", (tid,)
            ).fetchone()
            if not task_row:
                return {}
            prior_status = str(task_row["status"] or "running").lower()
            result = self._task_json_payload(task_row["result_json"])
            if prior_status in _TERMINAL_TASK_STATUSES:
                # Finalization is idempotent and terminal states cannot be
                # overwritten by a delayed setup/worker callback.
                result["final_task_status"] = prior_status
                return result
            job_rows = [dict(row) for row in self.conn.execute(
                "SELECT account_id, status FROM jobs WHERE task_id = ? ORDER BY id",
                (tid,)).fetchall()]
            task_issue = result.get("task_issue")
            task_issue = task_issue if isinstance(task_issue, dict) else {}
            account_results = result.get("account_results")
            account_results = (account_results if isinstance(account_results, list)
                               else [])
            account_map = {
                int(item.get("account_id") or 0): dict(item)
                for item in account_results if isinstance(item, dict)
                and int(item.get("account_id") or 0) > 0}
            jobs_by_account: dict[int, list[str]] = {}
            for job_row in job_rows:
                aid = int(job_row.get("account_id") or 0)
                jobs_by_account.setdefault(aid, []).append(
                    str(job_row.get("status") or "").lower())

            requested_steps = self._task_union_steps(
                result.get("requested_steps"), task_issue.get("requested_steps"))
            completed_steps = self._task_union_steps(
                result.get("completed_steps"),
                ["publish"] if "publish" in requested_steps and any(
                    str(row.get("status") or "").lower() == "published"
                    for row in job_rows) else [])
            skipped_steps = self._task_union_steps(
                result.get("skipped_steps"), task_issue.get("skipped_steps"))
            published_count = sum(
                1 for row in job_rows if str(row.get("status") or "").lower()
                == "published")
            terminal_job_failures = sum(
                1 for row in job_rows if str(row.get("status") or "").lower()
                in {"failed", "error", "banned", "limited", "skipped"})
            user_stops = sum(
                1 for row in job_rows if str(row.get("status") or "").lower()
                in {"stopped", "cancelled"})
            active_jobs = sum(
                1 for row in job_rows if str(row.get("status") or "").lower()
                in {"pending", "queued", "running"})
            if active_jobs:
                # A forced failure/stop (notably a timeout) is not permission
                # to finalize while a worker still owns a row. Keep the task
                # in its current nonterminal state; the lifecycle monitor will
                # aggregate again after the job closes.
                return {**result, "final_task_status": prior_status}

            # Per-account summaries are derived from that account's jobs and
            # thread-local worker metadata. No shared Runner flag can make one
            # account inherit another account's login/profile failure.
            finalized_accounts = []
            for aid in sorted(set(jobs_by_account) | set(account_map)):
                item = account_map.get(aid, {
                    "account_id": aid, "account_status": "running",
                    "completed_steps": [], "skipped_steps": [],
                    "requested_steps": []})
                account_jobs = jobs_by_account.get(aid, [])
                account_successes = sum(1 for status in account_jobs
                                        if status == "published")
                account_failures = sum(1 for status in account_jobs
                                       if status in {"failed", "error", "banned",
                                                     "limited", "skipped"})
                account_user_stops = sum(1 for status in account_jobs
                                         if status in {"stopped", "cancelled"})
                requested_for_account = self._task_union_steps(
                    item.get("requested_steps"))
                item["completed_steps"] = self._task_union_steps(
                    item.get("completed_steps"),
                    ["publish"] if "publish" in requested_for_account
                    and account_successes else [])
                missing_steps = [step for step in requested_for_account
                                 if step not in item["completed_steps"]]
                if (missing_steps and not account_failures
                        and not item.get("error_code")
                        and (prior_status in {"stopping", "stopped"}
                             or account_user_stops)):
                    item["skipped_steps"] = self._task_union_steps(
                        item.get("skipped_steps"), missing_steps)
                    missing_steps = []
                if missing_steps:
                    item["failed_step"] = (item.get("failed_step")
                                            or missing_steps[0])
                    item["error_code"] = (item.get("error_code")
                                           or ("profile_step_failed"
                                               if missing_steps[0] in {
                                                   "profile_clean",
                                                   "change_profile_picture",
                                                   "profile_name", "bio",
                                                   "bio_link",
                                                   "professional_account"}
                                               else "step_exception"))
                    item["skipped_steps"] = self._task_union_steps(
                        item.get("skipped_steps"), missing_steps[1:])
                has_missing_requested_step = bool(missing_steps)
                has_session_failure = (
                    item.get("account_status") == "session_expired"
                    or item.get("error_code") == "session_expired")
                has_profile_failure = (
                    self._task_profile_status_failed(
                        item.get("avatar_update_status"))
                    or self._task_profile_status_failed(
                        item.get("bio_update_status")))
                has_account_failure = bool(
                    has_session_failure or has_profile_failure or account_failures
                    or has_missing_requested_step or item.get("error_code"))
                account_work = bool(account_successes or set(
                    item.get("completed_steps") or ()) & {
                        "profile_clean", "avatar_upload", "change_profile_picture",
                        "profile_name", "bio", "bio_link",
                        "professional_account", "stories", "story_before",
                        "story_after", "publish", "sniper", "farm", "follow"})
                if has_session_failure:
                    account_status = "session_expired"
                elif has_account_failure:
                    account_status = ("partial_failed" if account_work
                                      else "failed")
                elif account_jobs and all(status == "published"
                                          for status in account_jobs):
                    # A task-level stop/timeout can race a job that has just
                    # completed. Preserve that account's success; only rows
                    # actually stopped (or not yet queued) inherit task stop.
                    account_status = "done"
                elif (prior_status in {"stopped", "stopping"}
                      or account_user_stops):
                    account_status = "stopped"
                elif account_jobs:
                    account_status = "failed"
                else:
                    account_status = str(item.get("account_status") or "failed")
                item["account_status"] = account_status
                finalized_accounts.append(item)
            completed_steps = self._task_union_steps(
                completed_steps, *(item.get("completed_steps")
                                   for item in finalized_accounts))
            skipped_steps = self._task_union_steps(
                skipped_steps, *(item.get("skipped_steps")
                                 for item in finalized_accounts))
            requested_steps = self._task_union_steps(
                requested_steps, *(item.get("requested_steps")
                                   for item in finalized_accounts))
            session_expired = any(
                item.get("account_status") == "session_expired"
                or item.get("error_code") == "session_expired"
                for item in finalized_accounts)
            profile_failure = any(
                self._task_profile_status_failed(item.get("avatar_update_status"))
                or self._task_profile_status_failed(item.get("bio_update_status"))
                for item in finalized_accounts)
            account_failure = any(
                item.get("account_status") in {
                    "failed", "partial_failed", "session_expired"}
                or item.get("error_code")
                for item in finalized_accounts)
            completed_work = bool(published_count or set(completed_steps) & {
                "profile_clean", "avatar_upload", "change_profile_picture",
                "profile_name", "bio", "bio_link", "professional_account",
                "stories", "story_before", "story_after", "publish",
                "sniper", "farm", "follow"})
            has_issue = bool(
                error_code or task_issue.get("error_code") or profile_failure
                or terminal_job_failures or account_failure
                or forced_status in {"failed", "error", "partial_failed",
                                     "session_expired"})
            stop_requested = bool(
                forced_status == "stopped"
                or prior_status in {"stopping", "stopped"} or user_stops)
            if session_expired or forced_status == "session_expired":
                final_status = "session_expired"
            elif active_jobs and not forced_status:
                final_status = "running"
            elif stop_requested and not has_issue:
                final_status = "stopped"
            elif not job_rows and not forced_status:
                final_status = "failed"
                task_issue.setdefault("error_code", "no_work")
                task_issue.setdefault("failed_step", "queue")
            elif has_issue:
                final_status = "partial_failed" if completed_work else "failed"
            elif job_rows and all(str(row.get("status") or "").lower()
                                  == "published" for row in job_rows):
                final_status = "done"
            elif forced_status in {"failed", "error", "partial_failed"}:
                final_status = "partial_failed" if completed_work else "failed"
            elif stop_requested:
                final_status = "stopped"
            else:
                final_status = "failed"
                task_issue.setdefault("error_code", "no_work")
                task_issue.setdefault("failed_step", "queue")

            # Final status for an account with successful posts plus a profile
            # failure is partial_failed even when the account job itself ended
            # published. Session expiry always wins and remains explicit.
            safe_account_rows = []
            for item in finalized_accounts:
                safe_account_rows.append({
                    "account_id": int(item.get("account_id") or 0),
                    "account_status": item.get("account_status", "failed"),
                    "failed_step": item.get("failed_step"),
                    "http_status": item.get("http_status"),
                    "error_code": item.get("error_code"),
                    "logout_reason": item.get("logout_reason"),
                    "logout_expectedness": item.get("logout_expectedness"),
                    "completed_steps": item.get("completed_steps", []),
                    "skipped_steps": item.get("skipped_steps", []),
                    "requested_steps": item.get("requested_steps", []),
                    "avatar_update_status": item.get("avatar_update_status"),
                    "bio_update_status": item.get("bio_update_status"),
                    "ig_status": item.get("ig_status"),
                })
            failed_account = next((item for item in finalized_accounts
                                   if item.get("account_status") == "session_expired"), None)
            if failed_account is None:
                failed_account = next((item for item in finalized_accounts
                                       if item.get("error_code")
                                       or item.get("account_status") in {
                                           "failed", "partial_failed"}), None)
            primary = failed_account or task_issue or {}
            # A task-level timeout/setup error may be recorded alongside an
            # account-level session rejection. Preserve the more actionable
            # session HTTP/logout facts when session_expired won aggregation.
            if task_issue.get("failed_step") and not session_expired:
                primary = task_issue
            if terminal_job_failures and not primary.get("failed_step"):
                primary = {**primary, "failed_step": "publish"}
            if terminal_job_failures and not primary.get("error_code"):
                primary = {**primary, "error_code": "step_exception"}
            resolved_steps = completed_steps
            safe_result = {
                "final_task_status": final_status,
                "failed_step": primary.get("failed_step"),
                "http_status": primary.get("http_status"),
                "error_code": ("session_expired" if final_status == "session_expired"
                               else primary.get("error_code")),
                "logout_reason": primary.get("logout_reason"),
                "logout_expectedness": primary.get("logout_expectedness"),
                "completed_steps": resolved_steps,
                "skipped_steps": skipped_steps,
                "requested_steps": requested_steps,
                "avatar_update_status": None,
                "bio_update_status": None,
                "ig_status": None,
                "account_results": safe_account_rows,
            }
            for field in ("avatar_update_status", "bio_update_status",
                          "ig_status"):
                values = list(dict.fromkeys(
                    item.get(field) for item in finalized_accounts
                    if item.get(field) is not None))
                if len(values) == 1:
                    safe_result[field] = values[0]
                elif len(values) > 1:
                    safe_result[field] = "mixed"
            if final_status == "failed" and safe_result["error_code"] is None:
                safe_result["error_code"] = task_issue.get("error_code") or (
                    "step_exception" if terminal_job_failures else "no_work")
            if final_status == "partial_failed" and safe_result["error_code"] is None:
                safe_result["error_code"] = "profile_step_failed" if profile_failure \
                    else "task_error"
            if final_status == "stopped" and safe_result["error_code"] is None:
                safe_result["error_code"] = "user_stopped"
            try:
                from . import http_log
                safe_result = http_log.sanitize_task_result(safe_result)
            except Exception:  # noqa: BLE001
                safe_result["final_task_status"] = final_status
            self.conn.execute(
                "UPDATE tasks SET status = ?, finished_at = ?, result_json = ?"
                " WHERE id = ?",
                (final_status, time.time(),
                 json.dumps(safe_result, ensure_ascii=False, separators=(",", ":")),
                 tid))
            self.conn.commit()

        try:
            from . import http_log
            http_log.trace_task_final_result(tid, safe_result)
            message = http_log.format_task_final_line(safe_result)
            level = "success" if final_status == "done" else (
                "warn" if final_status in {"partial_failed", "stopped"}
                else "error")
            self.task_log(tid, level, message)
        except Exception as exc:  # noqa: BLE001
            log.warning("итог задания #%s не записан: %s", tid, type(exc).__name__)
        return safe_result

    def update_task(self, tid: int, **fields) -> None:
        allowed = {"status", "total_count", "success_count", "error_count",
                   "ban_count", "limit_count", "skipped_count",
                   "finished_at", "config_name"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if not sets:
            return
        tid = int(tid)
        clause = ", ".join(f"{k} = ?" for k in sets)
        transitions = {
            "scheduled": {"running", "scheduled"},
            "running": {"scheduled", "running"},
            "stopping": {"scheduled", "running", "stopping"},
        }
        with self._lock:
            row = self.conn.execute(
                "SELECT status FROM tasks WHERE id = ?", (tid,)).fetchone()
            if not row:
                return
            current = str(row["status"] or "").lower()
            if current in _TERMINAL_TASK_STATUSES:
                return
            if "status" in sets:
                target = str(sets["status"] or "").lower()
                # Only lifecycle entry/transitional states may be written
                # here. Terminal results must go through finalize_task(),
                # which checks active jobs and persists the aggregate JSON.
                allowed_prior = transitions.get(target)
                if not allowed_prior or current not in allowed_prior:
                    return
                cur = self.conn.execute(
                    f"UPDATE tasks SET {clause} WHERE id = ?"
                    " AND LOWER(status) = ?",
                    (*sets.values(), tid, current))
            else:
                cur = self.conn.execute(
                    f"UPDATE tasks SET {clause} WHERE id = ?"
                    " AND LOWER(status) NOT IN (" + ",".join("?" for _ in
                        _TERMINAL_TASK_STATUS_LIST) + ")",
                    (*sets.values(), tid, *_TERMINAL_TASK_STATUS_LIST))
            if cur.rowcount:
                self.conn.commit()

    def bump_task(self, tid: int, field: str, delta: int = 1) -> None:
        """Increment a task counter only while its lifecycle is nonterminal."""
        allowed = {"total_count", "success_count", "error_count",
                   "ban_count", "limit_count", "skipped_count"}
        if field not in allowed:
            return
        with self._lock:
            row = self.conn.execute(
                "SELECT status FROM tasks WHERE id = ?", (int(tid),)
            ).fetchone()
            if not row or str(row["status"] or "").lower() in _TERMINAL_TASK_STATUSES:
                return
            self.conn.execute(
                f"UPDATE tasks SET {field} = COALESCE({field},0) + ?"
                " WHERE id = ? AND LOWER(status) NOT IN (" +
                ",".join("?" for _ in _TERMINAL_TASK_STATUS_LIST) + ")",
                (int(delta), int(tid), *_TERMINAL_TASK_STATUS_LIST))
            self.conn.commit()

    def delete_task(self, tid: int) -> None:
        """Удаляет задачу и безопасно убирает её jobs из очереди."""
        with self._lock:
            self.conn.execute(
                "UPDATE jobs SET status = 'cancelled' WHERE task_id = ?"
                " AND status IN ('running', 'queued')", (int(tid),))
            self.conn.execute(
                "DELETE FROM jobs WHERE task_id = ?"
                " AND status IN ('pending', 'queued')", (int(tid),))
            # task_id is a foreign key with CASCADE. Running jobs must remain
            # visible as cancelled long enough for their worker callbacks to
            # observe the cancellation, so detach them before deleting task.
            self.conn.execute(
                "UPDATE jobs SET task_id = 0 WHERE task_id = ?"
                " AND status = 'cancelled'", (int(tid),))
            self.conn.execute("DELETE FROM task_logs WHERE task_id = ?", (tid,))
            self.conn.execute("DELETE FROM tasks WHERE id = ?", (tid,))
            # Worker task routing is thread-local; deleting a task does not
            # mutate another worker's log context.
            self.conn.commit()

    def cleanup_orphaned_jobs(self) -> int:
        """Удаляет jobs без существующей родительской задачи."""
        with self._lock:
            cur = self.conn.execute(
                "DELETE FROM jobs WHERE (COALESCE(task_id, 0) = 0"
                " OR NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = jobs.task_id))"
                " AND status IN ('pending', 'queued', 'cancelled')")
            self.conn.execute(
                "UPDATE jobs SET status = 'cancelled', task_id = 0"
                " WHERE (COALESCE(task_id, 0) = 0"
                " OR NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id = jobs.task_id))"
                " AND status = 'running'")
            self.conn.commit()
            return cur.rowcount

    def claim_scheduled_task(self, tid: int) -> bool:
        """Atomically move one scheduled task to running exactly once."""
        with self._lock:
            cur = self.conn.execute(
                "UPDATE tasks SET status = 'running', finished_at = 0"
                " WHERE id = ? AND status = 'scheduled'", (int(tid),))
            self.conn.commit()
            return cur.rowcount == 1

    def request_task_stop(self, tid: int, *, failed_step=None,
                          error_code=None, skipped_steps=()) -> dict:
        """Atomically request a cooperative stop and close unclaimed jobs.

        Supplying failure metadata is used by a timeout/error monitor. Such a
        failure is recorded only if this call wins while the task is running
        and at least one job is still active; an already-requested user stop
        or a just-completed queue must not be relabelled as a timeout.
        """
        tid = int(tid)
        with self._lock:
            task = self.conn.execute(
                "SELECT status FROM tasks WHERE id = ?", (tid,)).fetchone()
            if not task:
                return {"exists": False, "requested": False,
                        "status": "", "running": 0,
                        "failure_recorded": False}
            prior_status = str(task["status"] or "running").lower()
            running = int(self.conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE task_id = ?"
                " AND status = 'running'", (tid,)).fetchone()[0] or 0)
            active_jobs = int(self.conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE task_id = ?"
                " AND status IN ('pending', 'queued', 'running')", (tid,)
            ).fetchone()[0] or 0)
            active = prior_status in {"running", "scheduled", "stopping"}
            has_failure = bool(failed_step or error_code)
            if not active:
                return {"exists": True, "requested": False,
                        "status": prior_status, "running": running,
                        "active_jobs": active_jobs,
                        "failure_recorded": False}
            if has_failure and (prior_status != "running" or active_jobs == 0):
                return {"exists": True, "requested": False,
                        "status": prior_status, "running": running,
                        "active_jobs": active_jobs,
                        "failure_recorded": False}

            if has_failure:
                self.record_task_outcome(
                    tid, None, failed_step=failed_step,
                    error_code=error_code, skipped_steps=skipped_steps)
            self.conn.execute(
                "UPDATE jobs SET status = 'stopped' WHERE task_id = ?"
                " AND status IN ('pending', 'queued')", (tid,))
            self.conn.execute(
                "UPDATE tasks SET status = 'stopping', finished_at = 0"
                " WHERE id = ? AND status IN ('running', 'scheduled', 'stopping')",
                (tid,))
            running = int(self.conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE task_id = ?"
                " AND status = 'running'", (tid,)).fetchone()[0] or 0)
            self.conn.commit()
            return {"exists": True, "requested": True,
                    "status": "stopping", "running": running,
                    "active_jobs": int(self.conn.execute(
                        "SELECT COUNT(*) FROM jobs WHERE task_id = ?"
                        " AND status IN ('pending', 'queued', 'running')",
                        (tid,)).fetchone()[0] or 0),
                    "prior_status": prior_status,
                    "failure_recorded": has_failure}

    def stop_task_jobs(self, tid: int) -> dict:
        """Backward-compatible queue cancellation; prefer request_task_stop."""
        with self._lock:
            self.conn.execute(
                "UPDATE jobs SET status = 'stopped' WHERE task_id = ?"
                " AND status IN ('pending', 'queued')", (int(tid),))
            running = self.conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE task_id = ?"
                " AND status = 'running'", (int(tid),)).fetchone()[0]
            self.conn.commit()
            return {"running": int(running)}

    # ================= логи задания =================

    def task_log(self, tid: int, level: str, message: str,
                 account_login: str = "", is_detail: int = 0,
                 is_trace: bool = False) -> None:
        """Строка лога строго для конкретного запуска (task_id)."""
        # task_logs.task_id — FK на tasks(id). Если задание уже удалили,
        # строка не пишется вовсе: падать на FOREIGN KEY нельзя, лог —
        # второстепенная часть, а проверка/залив должны продолжаться.
        if not self._task_exists(tid):
            return
        # Structured trace records have already passed through trace_event's
        # field-aware sanitizer; keep the exact JSON line so the task row and
        # append-only trace file remain byte-for-byte consistent.
        message = (str(message or "") if is_trace
                   else _sanitize_log_message(message))
        stored_message = (message if is_trace
                          or _is_full_http_diagnostic(message)
                          else message[:2000])
        self._exec(
            "INSERT INTO task_logs (task_id, level, account_login, message,"
            " is_detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (tid, level if level in ("info", "success", "warn", "error")
             else "info", account_login, stored_message,
             int(bool(is_detail or is_trace)), time.time()))

    def task_logs(self, tid: int, after_id: int = 0,
                  limit: int = 2000) -> list[dict]:
        """
        Логи одного задания.

        after_id — отдаём только новые строки (для живого терминала):
        фронт запоминает последний id и не перерисовывает весь список.
        """
        return self._all(
            "SELECT * FROM task_logs WHERE task_id = ? AND id > ?"
            " ORDER BY id LIMIT ?", (tid, int(after_id), int(limit)))

    def clear_task_logs(self, tid: int) -> None:
        self._exec("DELETE FROM task_logs WHERE task_id = ?", (tid,))

    # ================= история публикаций =================

    def published_counts(self) -> dict[str, int]:
        """
        Сколько постов залито по каждому логину — одним запросом.

        Нужно для колонки «Постов залито» в таблице аккаунтов: иначе на
        каждый аккаунт пришлось бы отдельно дёргать базу.
        """
        out: dict[str, int] = {}
        try:
            rows = self.conn.execute(
                "SELECT LOWER(account_login) AS l, COUNT(*) AS n "
                "FROM published_history WHERE COALESCE(is_post,1)=1 "
                "GROUP BY LOWER(account_login)"
            ).fetchall()
            for r in rows:
                if r["l"]:
                    out[r["l"]] = int(r["n"] or 0)
        except Exception as exc:  # noqa: BLE001
            log.warning("счётчики публикаций не прочитаны: %s", exc)
            return {}
        return out

    def add_published(self, account_login: str, ds_user_id: str = "",
                      media_code: str = "", preset_id: int = 0) -> None:
        """Запомнить факт публикации, не разорвав строку с ready-хешами.

        Worker сначала пишет ready_sha256/ready_phash, а затем общий факт
        публикации. Для известного media_code запись дедупа превращается
        в строку поста, сохраняя отпечатки. Служебные hash-only строки
        (включая слайды карусели и пустой media_code) остаются is_post=0
        и не завышают счётчик опубликованных публикаций.
        """
        login = account_login or ""
        code = media_code or ""
        row = (self._one(
            "SELECT id FROM published_history"
            " WHERE LOWER(account_login)=LOWER(?) AND media_code=?"
            " ORDER BY COALESCE(is_post,1) DESC, id DESC LIMIT 1",
            (login, code)) if code else None)
        if row:
            self._exec(
                "UPDATE published_history SET account_login=?, ds_user_id=?,"
                " preset_id=?, created_at=?, is_post=1 WHERE id=?",
                (login, ds_user_id or "", int(preset_id or 0), time.time(),
                 int(row["id"])))
            return
        self._exec(
            "INSERT INTO published_history (account_login, ds_user_id,"
            " media_code, preset_id, created_at, is_post)"
            " VALUES (?, ?, ?, ?, ?, 1)",
            (login, ds_user_id or "", code, int(preset_id or 0), time.time()))

    def published_logins(self) -> set[str]:
        """Все логины, которые уже когда-либо заливались."""
        return {r[0] for r in self.conn.execute(
            "SELECT DISTINCT account_login FROM published_history"
            " WHERE account_login != ''").fetchall()}

    def published_dsids(self) -> set[str]:
        """Все ds_user_id, с которых уже заливали."""
        return {r[0] for r in self.conn.execute(
            "SELECT DISTINCT ds_user_id FROM published_history"
            " WHERE ds_user_id != ''").fetchall()}

    def published_for(self, account_login: str) -> int:
        """Сколько постов залито с этого логина."""
        return int(self.conn.execute(
            "SELECT COUNT(*) FROM published_history"
            " WHERE LOWER(account_login)=LOWER(?) AND COALESCE(is_post,1)=1",
            (account_login,)).fetchone()[0])

    # ================= списки аккаунтов =================

    def account_lists(self) -> list[dict]:
        """All account lists with counts from the canonical readiness check."""
        from .account_readiness import evaluate_account_readiness

        rows = [dict(r) for r in self.conn.execute(
            "SELECT * FROM account_lists ORDER BY id").fetchall()]
        for row in rows:
            accounts = self._all(
                "SELECT * FROM accounts WHERE list_id = ?", (row["id"],))
            readiness = [evaluate_account_readiness(account)
                         for account in accounts]
            row["total"] = len(accounts)
            # The configuration picker uses `live` as its preflight count;
            # include structurally valid, not-yet-checked sessions too.
            row["live"] = sum(1 for result in readiness if result["ok"])
            row["bad"] = sum(1 for result in readiness if not result["ok"])
            row["unchecked"] = sum(
                1 for result in readiness
                if result["ok"]
                and result["status"] in ("", "new", "unchecked"))
        return rows

    def add_account_list(self, name: str, note: str = "") -> int:
        cur = self._exec(
            "INSERT INTO account_lists (name, note, created_at) VALUES (?, ?, ?)",
            (name.strip(), note, time.time()))
        return int(cur.lastrowid)

    def rename_account_list(self, lid: int, name: str) -> None:
        self._exec("UPDATE account_lists SET name = ? WHERE id = ?",
                   (name.strip(), lid))

    def delete_account_list(self, lid: int) -> None:
        """Удаляет список вместе с аккаунтами (они принадлежат списку)."""
        rows = [dict(r) for r in self.conn.execute(
            "SELECT * FROM accounts WHERE list_id = ?", (lid,)).fetchall()]
        self._exec("DELETE FROM accounts WHERE list_id = ?", (lid,))
        self._exec("DELETE FROM account_lists WHERE id = ?", (lid,))
        # файлы сессий — за тем же кругом: иначе папки остаются и потом
        # подсовываются новым аккаунтам с тем же логином
        try:
            from .session_files import purge_account_sessions
            for row in rows:
                purge_account_sessions(row)
        except Exception as exc:  # noqa: BLE001
            log.warning("сессии списка %s не подчищены: %s", lid, exc)

    def account_list(self, lid: int) -> dict | None:
        r = self.conn.execute("SELECT * FROM account_lists WHERE id = ?",
                              (lid,)).fetchone()
        return dict(r) if r else None

    # ================= списки прокси =================

    def proxy_lists(self) -> list[dict]:
        rows = [dict(r) for r in self.conn.execute(
            "SELECT * FROM proxy_lists ORDER BY id").fetchall()]
        for r in rows:
            st = self.conn.execute(
                "SELECT COUNT(*) AS total,"
                " SUM(CASE WHEN status='ok' THEN 1 ELSE 0 END) AS live,"
                " COUNT(DISTINCT NULLIF(country,'')) AS countries,"
                " COUNT(DISTINCT NULLIF(asn,'')) AS asn "
                "FROM proxies WHERE list_id = ?", (r["id"],)).fetchone()
            r["total"] = int(st["total"] or 0)
            r["live"] = int(st["live"] or 0)
            r["countries"] = int(st["countries"] or 0)
            r["asn_count"] = int(st["asn"] or 0)
        return rows

    def add_proxy_list(self, name: str, default_scheme: str = "http",
                       note: str = "") -> int:
        cur = self._exec(
            "INSERT INTO proxy_lists (name, default_scheme, note, created_at)"
            " VALUES (?, ?, ?, ?)",
            (name.strip(), (default_scheme or "http").lower(), note,
             time.time()))
        return int(cur.lastrowid)

    def rename_proxy_list(self, lid: int, name: str,
                          default_scheme: str | None = None) -> None:
        if default_scheme:
            self._exec("UPDATE proxy_lists SET name = ?, default_scheme = ?"
                       " WHERE id = ?", (name.strip(), default_scheme, lid))
        else:
            self._exec("UPDATE proxy_lists SET name = ? WHERE id = ?",
                       (name.strip(), lid))

    def delete_proxy_list(self, lid: int) -> None:
        self._exec("DELETE FROM proxies WHERE list_id = ?", (lid,))
        self._exec("DELETE FROM proxy_lists WHERE id = ?", (lid,))

    def proxy_list(self, lid: int) -> dict | None:
        r = self.conn.execute("SELECT * FROM proxy_lists WHERE id = ?",
                              (lid,)).fetchone()
        return dict(r) if r else None

    def proxies(self, only_enabled: bool = False) -> list[dict]:
        sql = "SELECT * FROM proxies"
        if only_enabled:
            sql += " WHERE enabled = 1"
        return self._all(sql + " ORDER BY id")

    def proxy(self, pid: int) -> dict | None:
        return self._one("SELECT * FROM proxies WHERE id = ?", (pid,))

    # ---------------- accounts ----------------

    def add_account(self, name: str, username: str, password: str = "",
                    proxy_id: int | None = None, engine: str = "api",
                    anti_profile: str = "",
                    hashtags: str = "", rotate_proxy: int = 1,
                    cookies: str = "", totp_secret: str = "",
                    auth_mode: str = "auto", batch_size: int = 0,
                    enabled: int = 1, list_id: int = 0,
                    note: str = "", platform: str = "ios",
                    ios_token: str = "", ios_model: str = "",
                    ios_version: str = "", status: str = "",
                    status_detail: str = "", uuids: str = "",
                    ios_device_json: str = "", ios_ua_json: str = "",
                    ios_app_json: str = "", ios_meta_json: str = "") -> int:
        """
        platform — ЖЁСТКОЕ ПРАВИЛО работы, а не профиль эмуляции.

        ios: аккаунт работает только через Base64 / Bearer IGT:2.
        Веб-куки отрезаются ДО записи, вход по паролю и вызов
        login_by_sessionid запрещены (см. parser.split_platform_session
        и ApiEngine.login; _login_ios оставлен только как совместимый алиас).

        android: обычный путь — куки, пароль, сессия.
        """
        # proxy_id — необязательный FK. 0/пусто → NULL (иначе вставка
        # падала с FOREIGN KEY constraint failed: прокси с id=0 не существует).
        proxy_id = self._fk_or_none("proxies", proxy_id, "accounts.proxy_id")
        ios_token = _saved_ios_authorization(ios_token)
        status_detail = _sanitize_log_message(status_detail)
        cur = self._exec(
            "INSERT INTO accounts (name, username, password, proxy_id, engine,"
            " anti_profile, hashtags, rotate_proxy, cookies,"
            " totp_secret, auth_mode, batch_size, enabled, first_seen,"
            " created_at, list_id, note, platform, ios_token, ios_model,"
            " ios_version, status, status_detail, uuids, ios_device_json,"
            " ios_ua_json, ios_app_json, ios_meta_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,"
            " ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (name, username, password, proxy_id, engine, anti_profile,
             hashtags, rotate_proxy, cookies, totp_secret,
             auth_mode, batch_size, int(enabled), time.time(), time.time(),
             int(list_id or 0), note, platform, ios_token, ios_model,
             ios_version, status, status_detail, uuids, ios_device_json,
             ios_ua_json, ios_app_json, ios_meta_json),
        )
        return int(cur.lastrowid)

    def update_account(self, aid: int, **fields) -> None:
        allowed = {
            "name", "username", "password", "proxy_id", "engine", "anti_profile",
            "enabled", "posts_per_day", "hashtags", "rotate_proxy", "status",
            "status_detail", "cooldown_until", "errors_today", "errors_date",
            "ig_user_id", "followers", "last_login", "last_post",
            "cookies", "totp_secret", "auth_mode", "batch_size",
            "list_id", "note",
            # Волна 5: бейдж «Отработан» и ссылка из CSV профиля
            "exhausted", "exhausted_at", "profile_row", "story_link",
            "profile_fields_json",
            # Стабильный отпечаток устройства. Раньше этих полей здесь
            # не было: update_account(uuids=...) молча отбрасывал значение
            # (фильтр по allowed), и при следующем входе генерировался
            # новый phone_id — Instagram видел новое устройство и отвечал
            # challenge_required.
            "uuids", "device_json",
            "platform", "ios_token", "ios_model", "ios_version",
            "ios_device_json", "ios_ua_json", "ios_app_json",
            "ios_meta_json",
        }
        sets = {k: v for k, v in fields.items() if k in allowed}
        # list_id=None означает «список не выбран» — это выкидывает
        # аккаунт из всех списков и провоцирует UNIQUE-конфликт при
        # следующем импорте. Такое значение просто не применяем.
        if "list_id" in sets and sets["list_id"] is None:
            sets.pop("list_id")
        if "ios_token" in sets:
            valid_token = _saved_ios_authorization(sets["ios_token"])
            if valid_token:
                sets["ios_token"] = valid_token
            else:
                # Empty or malformed response auth must not clear a known token.
                sets.pop("ios_token")
        # proxy_id — необязательный FK: 0 → NULL, неизвестный id → NULL.
        # Без этого `proxy_id=0` («прокси не выбран» из UI) валил UPDATE
        # целиком, и статус проверки аккаунта не сохранялся.
        if "proxy_id" in sets:
            sets["proxy_id"] = self._fk_or_none(
                "proxies", sets["proxy_id"], "accounts.proxy_id")
        if "status_detail" in sets:
            sets["status_detail"] = _sanitize_log_message(sets["status_detail"])
        if not sets:
            log.warning("update_account(%s): ни одно поле не разрешено: %s",
                        aid, sorted(fields))
            return
        clause = ", ".join(f"{k} = ?" for k in sets)
        self._exec(f"UPDATE accounts SET {clause} WHERE id = ?",
                   (*sets.values(), aid))

    def save_profile_fields(self, aid: int, fields: dict) -> bool:
        """Merge explicitly changed native profile values into the account row."""
        allowed = {"first_name", "full_name", "biography", "username",
                   "external_url", "email", "phone_number", "gender"}
        incoming = {}
        if isinstance(fields, dict):
            for raw_name, value in fields.items():
                name = str(raw_name or "").strip().lower()
                if name in allowed and value is not None:
                    incoming[name] = str(value)
        if not incoming:
            return False
        try:
            account_id = int(aid or 0)
        except (TypeError, ValueError):
            return False
        if account_id <= 0:
            return False

        with self._lock:
            row = self.conn.execute(
                "SELECT profile_fields_json FROM accounts WHERE id = ?",
                (account_id,)).fetchone()
            if row is None:
                return False
            try:
                saved = json.loads(row[0] or "{}")
            except (TypeError, ValueError):
                saved = {}
            if not isinstance(saved, dict):
                saved = {}
            saved.update(incoming)
            profile_json = json.dumps(
                saved, ensure_ascii=False, separators=(",", ":"))
            if incoming.get("username"):
                self.conn.execute(
                    "UPDATE accounts SET username = ?, profile_fields_json = ?"
                    " WHERE id = ?",
                    (incoming["username"], profile_json, account_id))
            else:
                self.conn.execute(
                    "UPDATE accounts SET profile_fields_json = ? WHERE id = ?",
                    (profile_json, account_id))
            self.conn.commit()
        return True

    def account_in_list(self, list_id: int, username: str) -> dict | None:
        """
        Аккаунт с таким логином в ЭТОМ списке (регистр не важен).

        Нужен для UPSERT при повторном импорте: уникальность держит
        индекс idx_acc_list_name по (COALESCE(list_id,0), LOWER(username)),
        поэтому искать надо ровно по этим двум полям.
        """
        login = (username or "").strip()
        if not login:
            return None
        row = self._one(
            "SELECT * FROM accounts"
            " WHERE COALESCE(list_id, 0) = ? AND LOWER(username) = LOWER(?)"
            " LIMIT 1", (int(list_id or 0), login))
        return dict(row) if row else None

    def upsert_account(self, *, list_id: int = 0, username: str,
                       **fields) -> tuple[int, bool]:
        """
        Создать аккаунт или обновить существующий в этом списке.

        Возвращает (id, создан_ли).

        Зачем: повторный массовый импорт той же строки раньше падал с
        `UNIQUE constraint failed: index 'idx_acc_list_name'`. Смысл
        повторного импорта — «освежить сессию», а не «создать дубль»:
        у существующей записи обновляются переданные поля (сессия, куки,
        модель, uuids), а пустые значения и note не затирают старое.

        Смена list_id здесь не выполняется: если запись нашлась в этом
        списке, её list_id уже верный.
        """
        session_ok_value = fields.pop("_session_ok", None)
        if session_ok_value is None:
            # UPSERT должен сам уметь восстановить статус аккаунта по
            # валидному native токену; вызывающий импортёр не обязан знать
            # внутренний флаг `_session_ok`. Проверка без сети.
            session_ok = False
            token = str(fields.get("ios_token") or "").strip()
            if token:
                try:
                    from . import ios_session as _ios_session
                    session_ok = bool(_ios_session.status_for_ios(token)[0])
                except Exception as exc:  # noqa: BLE001
                    log.debug("native-токен аккаунта %s не проверен: %s",
                              username, exc)
                    session_ok = False
        else:
            session_ok = bool(session_ok_value)
        # Валидная сессия перекрывает «Сессия истекла»: аккаунт снова
        # пригоден, и пауза/деталь статуса должны уйти. Делается одинаково
        # для нового аккаунта и повторного UPSERT.
        if session_ok:
            fields["status"] = "new"
            fields["status_detail"] = ""
            fields["enabled"] = 1
            fields["cooldown_until"] = 0
        existing = self.account_in_list(list_id, username)
        if existing:
            patch = {k: v for k, v in fields.items() if v not in (None, "")}
            # Пустые значения не затирают старое, но для статуса valid
            # session нужно явно очистить status_detail. Сохраняем именно
            # эту пустую строку (см. update patch ниже).
            if not (patch.get("note") or "").strip():
                patch.pop("note", None)
            if session_ok:
                patch["status_detail"] = ""
            if patch:
                self.update_account(int(existing["id"]), **patch)
            return int(existing["id"]), False
        # add_account первым аргументом ждёт name (человеческое имя
        # аккаунта в интерфейсе). Массовый импорт его не передаёт —
        # подставляем логин, иначе TypeError и 500 на весь импорт.
        fields.pop("title", None)
        # cooldown_until is an UPDATE-only field; newly inserted rows get
        # the schema default (0). It was temporarily added above for the
        # valid-session reset and must not leak into add_account kwargs.
        fields.pop("cooldown_until", None)
        if not (fields.get("name") or "").strip():
            fields["name"] = username
        aid = self.add_account(list_id=int(list_id or 0), username=username,
                               **fields)
        return aid, True

    def delete_account(self, aid: int) -> None:
        """
        Удалить аккаунт из базы вместе с его файлами сессии на диске.

        Раньше здесь был только SQL DELETE, и папка `<данные>/sessions/<имя>`
        оставалась. Следующий аккаунт с тем же логином подхватывал чужую
        сессию (`session.json`), либо рядом с новым токеном лежал старый
        кэш — движок читал его раньше нового. Теперь файлы сессии
        подчищаются теми же ключами (логин, ds_user_id, id), что и при
        смене сессии в окне «Изменить».
        """
        row = self.account(aid)
        self._exec("DELETE FROM accounts WHERE id = ?", (aid,))
        if row:
            try:
                from .session_files import purge_account_sessions
                purge_account_sessions(row)
            except Exception as exc:  # noqa: BLE001
                log.warning("сессия аккаунта %s не подчищена: %s", aid, exc)

    def accounts(self, only_enabled: bool = False,
                 list_id: int = 0) -> list[dict]:
        sql = (
            "SELECT a.*, p.name AS proxy_name, p.dsn AS proxy_dsn,"
            " p.status AS proxy_status, p.last_ip AS proxy_ip"
            " FROM accounts a LEFT JOIN proxies p ON p.id = a.proxy_id"
        )
        where = []
        params: list = []
        if only_enabled:
            where.append("a.enabled = 1")
        if list_id:
            where.append("a.list_id = ?")
            params.append(list_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        return self._all(sql + " ORDER BY a.id", tuple(params))

    def account(self, aid: int) -> dict | None:
        return self._one(
            "SELECT a.*, p.name AS proxy_name, p.dsn AS proxy_dsn,"
            " p.rotate_url AS proxy_rotate_url, p.last_ip AS proxy_ip"
            " FROM accounts a LEFT JOIN proxies p ON p.id = a.proxy_id"
            " WHERE a.id = ?", (aid,))

    def account_by_name(self, name: str) -> dict | None:
        return self._one("SELECT * FROM accounts WHERE name = ?", (name,))

    def set_status(self, aid: int, status: str, detail: str = "") -> None:
        self.update_account(aid, status=status, status_detail=detail[:500])
        self.log(aid, "info" if status == "ok" else "warning",
                 f"{status}: {detail}" if detail else status)

    def cooldown(self, aid: int, minutes: int, reason: str = "") -> None:
        # Preserve the reason written immediately before the pause. Callers
        # that know the classified cause can pass it explicitly so an old
        # network detail can never turn a new Instagram throttle releasable.
        current = self.account(aid) or {}
        reason = str(reason or current.get("status_detail") or "").strip()
        low = reason.lower()
        if low.startswith("пауза "):
            reason = reason.partition(" · ")[2].strip()
        elif low.startswith("пауза снята"):
            reason = ""
        detail = f"пауза {minutes} мин"
        if reason:
            detail += f" · {reason}"
        self.update_account(aid, cooldown_until=time.time() + minutes * 60,
                            status="cooldown", status_detail=detail[:500])

    # ═══════════════════════════════════════════════════════════════
    #  Ручной запуск: снятие сетевых пауз
    # ═══════════════════════════════════════════════════════════════
    #
    # Зачем это нужно.
    #
    # Когда падает ЛОКАЛЬНЫЙ прокси, воркер честно откладывает задания и
    # ставит аккаунтам паузу. Через полчаса прокси подняли, пользователь
    # жмёт «Запустить» — а аккаунты всё ещё сидят в паузе на 180 минут,
    # и запуск выглядит зависшим: «очередь стоит — пауза после ошибки,
    # ещё 172 мин».
    #
    # Но снимать паузу можно НЕ ВСЕГДА. Пауза после THROTTLE/CHALLENGE —
    # это решение Instagram, и обходить его кнопкой значит самому
    # подкладывать аккаунт под бан. Поэтому сбрасываем только те паузы,
    # где виновата инфраструктура, а не площадка.
    #
    # Чем определяется природа паузы: по тексту, который воркер записал в
    # accounts.status_detail в момент ошибки. Это надёжнее, чем угадывать
    # по времени: текст пишется ровно тем же кодом, что и классифицирует.

    # Признаки «виновата сеть/прокси/наш парсер» — такие паузы снимаем.
    NETWORK_COOLDOWN_MARKERS = (
        "сеть", "прокси", "proxy", "network", "таймаут", "timeout",
        "curl:", "connect", "туннел", "tunnel", "dns", "resolve",
        "обрыв", "соединен", "ssl", "tls", "html-заглушк", "заглушка",
        "parse", "разбор",
    )

    # Признаки антиспама Instagram — такие паузы НЕ снимаем.
    INSTAGRAM_COOLDOWN_MARKERS = (
        "throttle", "please wait", "login_delay", "challenge",
        "checkpoint", "consent", "sentry", "feedback_required",
        "требуется проверк", "подтвержден", "согласи", "бан",
        "rate limit", "too many",
    )

    def cooldown_nature(self, account: dict) -> str:
        """
        Природа текущей паузы аккаунта.

        Возвращает:
          "none"      — паузы нет
          "network"   — виновата сеть/прокси/наш парсер, можно снимать
          "instagram" — ограничение Instagram, снимать НЕЛЬЗЯ
          "unknown"   — текст не распознан; считаем «instagram»
                        (безопаснее оставить паузу, чем снять лишнюю)
        """
        try:
            until = float(account.get("cooldown_until") or 0)
        except (TypeError, ValueError):
            until = 0.0
        if until <= time.time():
            return "none"
        detail = str(account.get("status_detail") or "").lower()
        status = str(account.get("status") or "").lower()
        blob = f"{status} {detail}"
        # порядок важен: антиспам проверяем ПЕРВЫМ — если в тексте есть
        # и «сеть», и «please wait», это всё равно ограничение Instagram
        if any(m in blob for m in self.INSTAGRAM_COOLDOWN_MARKERS):
            return "instagram"
        if any(m in blob for m in self.NETWORK_COOLDOWN_MARKERS):
            return "network"
        return "unknown"

    def reset_cooldowns(self, account_ids: list[int] | None = None,
                        *, only_network: bool = True,
                        reason: str = "ручной запуск") -> dict:
        """
        Снимает паузы аккаунтов. По умолчанию — только сетевые.

        Возвращает {"cleared": [...логины], "kept": [...логины]} — что
        сняли и что осознанно оставили. Это идёт и в API-ответ, и в лог,
        чтобы «сбросил» не значило молча «ничего не сделал».

        only_network=False снимает ВСЁ. Используется ТОЛЬКО кнопкой
        «снять любые паузы» — там пользователь нажимает осознанно.
        """
        cleared: list[str] = []
        kept: list[str] = []

        if account_ids is None:
            rows = self.accounts()
        else:
            ids = [int(a) for a in account_ids if int(a or 0) > 0]
            if not ids:
                return {"cleared": [], "kept": []}
            rows = [self.account(i) for i in ids]
            rows = [r for r in rows if r]

        for acc in rows:
            nature = self.cooldown_nature(acc)
            name = acc.get("username") or f"#{acc.get('id')}"
            if nature == "none":
                continue
            if only_network and nature != "network":
                # THROTTLE/CHALLENGE и нераспознанные — не трогаем
                kept.append(name)
                continue
            try:
                self.update_account(
                    int(acc["id"]), cooldown_until=0,
                    status="ok",
                    status_detail=f"пауза снята: {reason}")
                cleared.append(name)
                self.log(int(acc["id"]), "info",
                         f"пауза после ошибки снята — {reason} "
                         f"(была: {acc.get('status_detail') or '—'})")
            except Exception as exc:  # noqa: BLE001
                log.warning("снять паузу у %s: %s", name, exc)
        return {"cleared": cleared, "kept": kept}

    def reset_account_cooldown(self, aid: int, reason: str = "ручной запуск",
                               *, only_network: bool = True) -> bool:
        """Снимает паузу одного аккаунта. True — пауза снята."""
        res = self.reset_cooldowns([aid], only_network=only_network,
                                   reason=reason)
        return bool(res["cleared"])

    def add_error(self, aid: int) -> int:
        today = datetime.now().strftime("%Y-%m-%d")
        acc = self.account(aid) or {}
        count = int(acc.get("errors_today") or 0) if acc.get("errors_date") == today else 0
        count += 1
        self.update_account(aid, errors_today=count, errors_date=today)
        return count

    def reset_error_limit(self, account_ids: list[int]) -> list[str]:
        """Сбрасывает дневной счётчик ошибок для выбранных аккаунтов."""
        names: list[str] = []
        today = datetime.now().strftime("%Y-%m-%d")
        for aid in sorted({int(x) for x in account_ids if int(x or 0) > 0}):
            acc = self.account(aid)
            if not acc:
                continue
            self.update_account(aid, errors_today=0, errors_date=today)
            names.append(acc.get("username") or acc.get("name") or f"#{aid}")
        return names

    def age_days(self, aid: int) -> int:
        acc = self.account(aid) or {}
        first = float(acc.get("first_seen") or time.time())
        return int((time.time() - first) / 86400)

    # ---------------- creatives ----------------

    def add_creative(self, filename: str, path: str, file_hash: str,
                     caption: str = "", duration: float = 0, width: int = 0,
                     height: int = 0, size_mb: float = 0, *,
                     enabled: int = 1,
                     source_kind: str = "media") -> int | None:
        try:
            cur = self._exec(
                "INSERT INTO creatives (filename, path, file_hash, caption,"
                " duration, width, height, size_mb, enabled, source_kind,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (filename, path, file_hash, caption, duration, width, height,
                 size_mb, int(bool(enabled)), str(source_kind or "media"),
                 time.time()),
            )
            return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            # незакрытая транзакция заблокировала бы запись во всей базе
            self.conn.rollback()
            log.debug("креатив %s уже есть или не прошёл проверку БД: %s",
                      str(file_hash or "")[:12], exc)
            return None

    def creatives(self) -> list[dict]:
        return self._all("SELECT * FROM creatives ORDER BY created_at DESC")

    def creative(self, cid: int) -> dict | None:
        return self._one("SELECT * FROM creatives WHERE id = ?", (cid,))

    def preset_intro_published(self, account_id: int, preset_id: int,
                               intro_key: str) -> bool:
        if not intro_key:
            return False
        return bool(self._one(
            "SELECT 1 AS found FROM preset_intro_history"
            " WHERE account_id=? AND preset_id=? AND intro_key=? LIMIT 1",
            (int(account_id), int(preset_id), str(intro_key))))

    def update_creative(self, cid: int, **fields) -> None:
        allowed = {"caption", "uniq_path", "uniq_status", "uniq_error",
                   "enabled", "source_kind", "duration", "width", "height",
                   "size_mb"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if not sets:
            return
        clause = ", ".join(f"{k} = ?" for k in sets)
        self._exec(f"UPDATE creatives SET {clause} WHERE id = ?",
                   (*sets.values(), cid))

    def delete_creative(self, cid: int) -> None:
        self._exec("DELETE FROM creatives WHERE id = ?", (cid,))

    # ---------------- jobs ----------------

    def add_job(self, account_id: int, creative_id: int | None,
                scheduled_at: float | None = None,
                preset_id: int = 0,
                task_id: int = 0,
                force_now: bool = False,
                creative_ids: list[int] | None = None,
                total_count: int | None = None,
                config_id: int = 0,
                intro_creative_id: int = 0,
                intro_key: str = "") -> int | None:
        """Create one queue row for an account, optionally containing a batch.

        ``creative_ids`` preserves the ordered N-post plan in one job row;
        ``creative_id`` remains the legacy/display pointer to the first item.
        A missing list denotes a legacy/manual single-post job.
        """
        batch_ids = None
        if creative_ids is not None:
            try:
                batch_ids = [int(value) for value in creative_ids]
            except (TypeError, ValueError):
                return None
            if not batch_ids:
                return None
            if creative_id is None:
                creative_id = batch_ids[0]
            if int(creative_id) != batch_ids[0]:
                # The list order is authoritative; keep the compatibility FK
                # pointing at its first creative.
                creative_id = batch_ids[0]

        account_id = self._fk_id(account_id)
        creative_id = self._fk_id(creative_id)
        if account_id is None or not self._parent_exists("accounts", account_id):
            log.warning("задание не создано: нет аккаунта %s", account_id)
            return None
        if creative_id is not None and not self._parent_exists("creatives", creative_id):
            log.warning("задание не создано: нет креатива %s", creative_id)
            return None
        if batch_ids is not None and any(
                not self._parent_exists("creatives", cid) for cid in batch_ids):
            log.warning("пакет не создан: один из креативов уже удалён")
            return None
        if creative_id is None:
            return None

        try:
            task_id = int(task_id or 0)
        except (TypeError, ValueError, OverflowError):
            return None
        ids_json = (json.dumps(batch_ids, separators=(",", ":"))
                    if batch_ids is not None else "[]")
        count = max(1, int(total_count or len(batch_ids or []) or 1))
        params = (
            account_id, creative_id, ids_json, count,
            scheduled_at if scheduled_at is not None else time.time(),
            int(config_id or 0), int(preset_id or 0), task_id,
            1 if force_now else 0, int(intro_creative_id or 0),
            str(intro_key or ""), time.time())
        try:
            with self._lock:
                if task_id:
                    task = self.conn.execute(
                        "SELECT status FROM tasks WHERE id = ?", (task_id,)
                    ).fetchone()
                    if (not task or str(task["status"] or "").lower()
                            not in {"running", "scheduled"}):
                        log.debug("job не создан: задание #%s уже не принимает очередь",
                                  task_id)
                        return None
                    # Exactly one active job per account in a task/run. The
                    # lookup and insert share the task-state lock so a stop
                    # cannot slip between validation and enqueue.
                    dup = self.conn.execute(
                        "SELECT id, task_id FROM jobs WHERE account_id = ?"
                        " AND status IN ('running', 'pending') LIMIT 1",
                        (account_id,)).fetchone()
                    if dup:
                        log.debug("job не создан: у аккаунта %s уже есть активное "
                                  "задание #%s (task #%s)",
                                  account_id, dup["id"], dup["task_id"])
                        return None
                cur = self.conn.execute(
                    "INSERT INTO jobs (account_id, creative_id, creative_ids,"
                    " total_count, completed_count, scheduled_at, config_id,"
                    " preset_id, task_id, force_now, intro_creative_id, intro_key,"
                    " created_at)"
                    " VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)", params)
                self.conn.commit()
                return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            with self._lock:
                self.conn.rollback()
            log.debug("job для аккаунта #%s не создана из-за конфликта FK: %s",
                      account_id, exc)
            return None

    def job(self, jid: int) -> dict | None:
        """
        Задание вместе с подписью креатива.

        ВНИМАНИЕ: здесь когда-то выбирались c.thumb_path и c.cover_path,
        а в таблице creatives таких колонок НЕТ (есть path, uniq_path,
        caption, file_hash, duration…). Запрос падал с
        «no such column: c.thumb_path» при КАЖДОМ вызове, а вызывают его
        после публикации (update_account last_post) и при повторе —
        то есть молча не обновлялся last_post и не считались попытки.
        """
        return self._one(
            "SELECT j.*, c.filename, c.path, c.caption FROM jobs j"
            " LEFT JOIN creatives c ON c.id = j.creative_id"
            " WHERE j.id = ?", (jid,))

    @staticmethod
    def job_creative_ids(job: dict | None) -> list[int]:
        """Ordered creative IDs for a batch job, with legacy single-job fallback."""
        row = dict(job or {})
        raw = row.get("creative_ids")
        if isinstance(raw, str) and raw.strip():
            try:
                raw = json.loads(raw)
            except (TypeError, ValueError):
                raw = []
        ids = []
        if isinstance(raw, (list, tuple)):
            for value in raw:
                try:
                    cid = int(value)
                except (TypeError, ValueError):
                    continue
                if cid > 0:
                    ids.append(cid)
        if ids:
            return ids
        try:
            cid = int(row.get("creative_id") or 0)
        except (TypeError, ValueError):
            cid = 0
        return [cid] if cid > 0 else []

    def jobs(self, status: str | None = None, limit: int = 200) -> list[dict]:
        sql = (
            "SELECT j.*, a.name AS account_name, a.username, a.engine AS acc_engine,"
            " c.filename, c.caption FROM jobs j"
            " JOIN accounts a ON a.id = j.account_id"
            " LEFT JOIN creatives c ON c.id = j.creative_id"
        )
        params: tuple = ()
        if status:
            sql += " WHERE j.status = ?"
            params = (status,)
        sql += " ORDER BY j.created_at DESC LIMIT ?"
        return self._all(sql, (*params, limit))

    def batch_progress(self) -> list[dict]:
        """Одна строка на аккаунт: сколько залито, сколько ждёт, сколько упало.

        GUI показывает именно это вместо простыни из 20 отдельных заданий.
        """
        rows = self._all(
            "SELECT j.account_id, a.username, a.status,"
            " SUM(COALESCE(j.completed_count,0)) AS done,"
            " SUM(CASE WHEN j.status='pending' THEN 1 ELSE 0 END) AS waiting,"
            " SUM(CASE WHEN j.status='running' THEN 1 ELSE 0 END) AS active,"
            " SUM(CASE WHEN j.status='failed' THEN 1 ELSE 0 END) AS failed,"
            " SUM(COALESCE(j.total_count,1)) AS total,"
            " MAX(j.published_at) AS last_at"
            " FROM jobs j JOIN accounts a ON a.id = j.account_id"
            " WHERE j.status IN ('pending','running','published','failed')"
            " GROUP BY j.account_id ORDER BY active DESC, waiting DESC, last_at DESC")
        out = []
        for r in rows:
            r = dict(r)
            if not (r["waiting"] or r["active"]) and not r["last_at"]:
                continue
            done, total = int(r["done"] or 0), int(r["total"] or 0)
            r["percent"] = int(done * 100 / total) if total else 0
            r["state"] = ("льётся" if r["active"]
                          else "ждёт" if r["waiting"]
                          else "готово")
            out.append(r)
        return out

    def pending_jobs(self, account_id: int) -> list[dict]:
        """Ожидающие задания аккаунта по порядку — это и есть его пачка."""
        return self._all(
            "SELECT j.* FROM jobs j"
            " WHERE j.account_id = ? AND j.status = 'pending'"
            " ORDER BY j.scheduled_at, j.id", (account_id,))

    def _settings_timezone(self):
        """Вернуть `settings[timezone]`; неверное/пустое значение → UTC."""
        name = str(self.setting("timezone", "UTC") or "UTC").strip()
        try:
            from zoneinfo import ZoneInfo
            return ZoneInfo(name)
        except Exception as exc:  # noqa: BLE001
            log.debug("часовой пояс %r недоступен, использую UTC: %s", name, exc)
            return timezone.utc

    def _day_bounds(self, now: float | None = None) -> tuple[float, float]:
        """Границы местных суток и следующих суток как Unix timestamps.

        Следующую границу считаем календарно в `ZoneInfo`, а не как
        `start + 86400`: при переходе DST сутки имеют 23 или 25 часов.
        Неверная timezone (включая отсутствующую) безопасно означает UTC.
        """
        now = time.time() if now is None else float(now)
        zone = self._settings_timezone()
        try:
            local_now = datetime.fromtimestamp(now, zone)
            midnight = datetime.combine(local_now.date(), dt_time.min,
                                        tzinfo=zone)
            next_midnight = datetime.combine(
                local_now.date() + timedelta(days=1), dt_time.min,
                tzinfo=zone)
            return midnight.timestamp(), next_midnight.timestamp()
        except Exception as exc:  # noqa: BLE001
            log.debug("границы дня в %s не вычислены, использую UTC: %s",
                      getattr(zone, "key", zone), exc)
            utc_now = datetime.fromtimestamp(now, timezone.utc)
            midnight = utc_now.replace(hour=0, minute=0, second=0,
                                       microsecond=0)
            next_midnight = midnight + timedelta(days=1)
            return midnight.timestamp(), next_midnight.timestamp()

    def _day_start_ts(self, now: float | None = None) -> float:
        """Начало местных суток для дневного лимита (настройка `timezone`)."""
        return self._day_bounds(now)[0]

    def next_job(self, exclude_accounts: set[int] | None = None) -> dict | None:
        """
        Следующее задание, пропуская аккаунты, которые уже в работе.

        Задание с force_now=1 берётся РАНЬШЕ остальных и без проверки
        своего scheduled_at: пользователь нажал «Запустить сейчас», значит
        ждать назначенного времени бессмысленно. Кулдаун аккаунта при
        ручном старте уже снят отдельно (reset_cooldowns) — здесь условие
        остаётся, чтобы force_now не превращался в «обойти любую паузу».
        """
        now = time.time()
        cooldown_setting = str(self.setting("account_cooldown_seconds", "7200-14400") or "7200-14400")
        try:
            if "-" in cooldown_setting:
                cd_min, cd_max = (int(x.strip()) for x in cooldown_setting.split("-", 1))
            else:
                cd_min = cd_max = int(cooldown_setting)
            cd_min, cd_max = max(0, cd_min), max(0, cd_max)
            if cd_max < cd_min:
                cd_min, cd_max = cd_max, cd_min
        except (TypeError, ValueError):
            cd_min, cd_max = 7200, 14400
        try:
            daily_limit = max(1, int(self.setting("max_tasks_per_account_per_day", "2") or 2))
        except (TypeError, ValueError):
            daily_limit = 2

        day_start, next_day_start = self._day_bounds(now)
        # Подсчёт дневного лимита в локальной календарной дате из
        # settings[timezone]. Force-now намеренно исключён: кнопка
        # «запустить сейчас» должна выбирать job независимо от расписания.
        today_rows = self._all(
            "SELECT account_id, SUM(COALESCE(completed_count,0)) AS n FROM jobs"
            " WHERE COALESCE(published_at,0)>=?"
            " AND COALESCE(completed_count,0)>0 GROUP BY account_id",
            (day_start,))
        today_by_account = {int(r["account_id"]): int(r["n"] or 0)
                            for r in today_rows}

        # Кулдаун применяется к публикации из ДРУГОГО task_id. Посты
        # внутри одной пачки не тормозят друг друга: второй job той же
        # задачи не должен уезжать на 2–4 часа после первого.
        published_rows = self._all(
            "SELECT account_id, COALESCE(task_id,0) AS task_id,"
            " MAX(COALESCE(published_at,0)) AS last_at FROM jobs"
            " WHERE COALESCE(completed_count,0)>0"
            " GROUP BY account_id, COALESCE(task_id,0)")
        published_by_account: dict[int, dict[int, float]] = {}
        for row in published_rows:
            aid = int(row["account_id"])
            published_by_account.setdefault(aid, {})[
                int(row["task_id"] or 0)] = float(row["last_at"] or 0)

        pending_rows = self._all(
            "SELECT id, account_id, COALESCE(task_id,0) AS task_id,"
            " COALESCE(scheduled_at,0) AS scheduled_at FROM jobs"
            " WHERE status='pending' AND COALESCE(force_now,0)=0")
        for row in pending_rows:
            aid = int(row["account_id"])
            task_id = int(row["task_id"] or 0)
            scheduled_at = float(row["scheduled_at"] or 0)
            if today_by_account.get(aid, 0) >= daily_limit:
                # Календарная граница — не 86400 секунд: сутки на DST
                # могут быть короче/длиннее. Не переписываем уже более
                # позднее расписание и не трогаем force_now.
                until = next_day_start
            else:
                previous = [
                    (other_task, last_at)
                    for other_task, last_at in
                    published_by_account.get(aid, {}).items()
                    if other_task != task_id and last_at > 0
                ]
                if not previous:
                    continue
                other_task, last_at = max(previous, key=lambda item: item[1])
                rng = random.Random(
                    f"{aid}:{task_id}:{other_task}:{last_at:.6f}")
                until = last_at + rng.randint(cd_min, cd_max)
            if until > scheduled_at:
                self._exec(
                    "UPDATE jobs SET scheduled_at=? WHERE id=?"
                    " AND status='pending' AND COALESCE(force_now,0)=0",
                    (until, int(row["id"])))

        # LEFT JOIN tasks: у ручной пачки задачи может не быть вовсе.
        # Раньше INNER JOIN молча не давал взять такое задание — пачка
        # висела «вечно запланированной», пока задача не появится.
        sql = ("SELECT j.* FROM jobs j JOIN accounts a ON a.id = j.account_id"
               " LEFT JOIN tasks t ON t.id = j.task_id"
               " WHERE j.status = 'pending'"
               " AND (COALESCE(j.task_id, 0) = 0"
               "      OR t.status IN ('running', 'scheduled'))"
               " AND (j.scheduled_at <= ? OR COALESCE(j.force_now, 0) = 1)"
               " AND a.enabled = 1 AND COALESCE(a.exhausted,0) = 0"
               " AND a.cooldown_until <= ?"
               " AND LOWER(COALESCE(a.status,'')) NOT IN"
               " ('error','challenge','checkpoint','ban','banned','suspended',"
               "  'login_required')")
        params: list = [time.time(), time.time()]
        if exclude_accounts:
            marks = ", ".join("?" for _ in exclude_accounts)
            sql += f" AND j.account_id NOT IN ({marks})"
            params.extend(exclude_accounts)
        sql += (" ORDER BY COALESCE(j.force_now, 0) DESC,"
                " j.scheduled_at, j.id LIMIT 1")
        return self._one(sql, tuple(params))

    def claim_job(self, jid: int) -> bool:
        with self._lock:
            cur = self.conn.execute(
                "UPDATE jobs SET status = 'running', started_at = ?"
                " WHERE id = ? AND status = 'pending'",
                (time.time(), jid),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def record_job_post(self, jid: int, *, media_pk: str = "",
                         media_code: str = "", engine: str = "",
                         upload_sec: float = 0, verified: int = 0,
                         creative_id: int | None = None) -> int:
        """Persist a successful post and, for intro, its profile marker atomically."""
        now = time.time()
        with self._lock:
            row = self.conn.execute(
                "SELECT account_id,preset_id,task_id,completed_count,"
                " intro_creative_id,intro_key FROM jobs"
                " WHERE id=? AND status='running'", (int(jid),)
            ).fetchone()
            if not row:
                return 0
            cur = self.conn.execute(
                "UPDATE jobs SET completed_count=COALESCE(completed_count,0)+1,"
                " media_pk=COALESCE(NULLIF(?,''),media_pk),"
                " media_code=COALESCE(NULLIF(?,''),media_code),"
                " engine=COALESCE(NULLIF(?,''),engine),"
                " upload_sec=COALESCE(upload_sec,0)+?,"
                " verified=MAX(COALESCE(verified,0),?), published_at=?"
                " WHERE id=? AND status='running'",
                (media_pk, media_code, engine, float(upload_sec or 0),
                 int(bool(verified)), now, int(jid)))
            if cur.rowcount != 1:
                self.conn.commit()
                return 0
            completed = int(row["completed_count"] or 0) + 1
            intro_id = int(row["intro_creative_id"] or 0)
            intro_key = str(row["intro_key"] or "")
            if (completed == 1 and creative_id is not None
                    and int(creative_id) == intro_id and intro_id > 0
                    and intro_key and int(row["preset_id"] or 0) > 0):
                self.conn.execute(
                    "INSERT OR IGNORE INTO preset_intro_history"
                    " (account_id,preset_id,intro_key,task_id,creative_id,published_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (int(row["account_id"]), int(row["preset_id"]), intro_key,
                     int(row["task_id"] or 0), intro_id, now))
            self.conn.execute("UPDATE accounts SET last_post=? WHERE id=?",
                              (now, int(row["account_id"])))
            self.conn.commit()
            return completed

    def finish_job(self, jid: int, status: str, *, media_pk: str = "",
                   media_code: str = "", error: str = "", engine: str = "",
                   upload_sec: float = 0, verified: int = 0) -> None:
        now = time.time()
        error = _sanitize_log_message(error)[:1000]
        target_status = str(status or "failed").lower()
        jid = int(jid)
        published = False
        with self._lock:
            row = self.conn.execute(
                "SELECT status, task_id FROM jobs WHERE id = ?", (jid,)
            ).fetchone()
            if not row:
                return
            current = str(row["status"] or "").lower()
            # Job outcomes are write-once. In particular, a late publish or
            # retry callback cannot turn a row already cancelled by stop into
            # success (or replace a previously confirmed success/failure).
            if current in _TERMINAL_JOB_STATUSES:
                return

            task_id = int(row["task_id"] or 0)
            task_status = ""
            if task_id:
                task = self.conn.execute(
                    "SELECT status FROM tasks WHERE id = ?", (task_id,)
                ).fetchone()
                task_status = (str(task["status"] or "").lower()
                               if task else "missing")
                # A terminal task's result is immutable against late worker
                # callbacks. A stopping task is different: its running worker
                # may still finish successfully before the monitor aggregates.
                if task_status in _TERMINAL_TASK_STATUSES:
                    return

            if (target_status == "pending" and task_id
                    and task_status not in {"running", "scheduled"}):
                # Never recreate queued work after a task-level stop/timeout.
                target_status = "stopped"
            if (task_id and task_status == "stopping" and current != "running"
                    and target_status not in {"stopped", "cancelled"}):
                return
            if (task_id and task_status == "stopping" and current == "running"
                    and target_status not in {
                        "published", "failed", "stopped", "cancelled"}):
                return

            cur = self.conn.execute(
                "UPDATE jobs SET status = ?,"
                " media_pk = COALESCE(NULLIF(?,''), media_pk),"
                " media_code = COALESCE(NULLIF(?,''), media_code),"
                " error = ?, engine = COALESCE(NULLIF(?,''), engine),"
                " upload_sec = CASE WHEN ? > 0 THEN ? ELSE upload_sec END,"
                " verified = MAX(COALESCE(verified,0), ?),"
                " completed_count = CASE WHEN ?='published'"
                "   AND COALESCE(completed_count,0)=0 THEN 1 ELSE completed_count END,"
                " total_count = CASE WHEN ?='published' AND COALESCE(total_count,0)<1"
                "   THEN 1 ELSE total_count END,"
                " published_at = CASE WHEN ?='published'"
                "   THEN COALESCE(published_at, ?) ELSE published_at END"
                " WHERE id = ? AND status = ?",
                (target_status, media_pk, media_code, error[:1000], engine,
                 float(upload_sec or 0), float(upload_sec or 0),
                 int(bool(verified)), target_status, target_status,
                 target_status, now, jid, current),
            )
            if cur.rowcount != 1:
                return
            self.conn.commit()
            published = target_status == "published"
        if published:
            row = self.job(jid)
            if row:
                self.update_account(row["account_id"], last_post=now)

    def reschedule_job(self, jid: int, scheduled_at: float, *,
                       force_now: int | None = None) -> bool:
        """Return an active job to the queue unless its task is stopping.

        The check and transition share Store's lock with request_task_stop,
        so a retry/deferred-start callback cannot recreate pending work after
        the task monitor has cancelled the queue.
        """
        jid = int(jid)
        with self._lock:
            row = self.conn.execute(
                "SELECT status, task_id FROM jobs WHERE id = ?", (jid,)
            ).fetchone()
            if not row:
                return False
            current = str(row["status"] or "").lower()
            if current not in {"pending", "queued", "running"}:
                return False
            task_id = int(row["task_id"] or 0)
            if task_id:
                task = self.conn.execute(
                    "SELECT status FROM tasks WHERE id = ?", (task_id,)
                ).fetchone()
                task_status = str(task["status"] or "").lower() if task else "missing"
                if task_status not in {"running", "scheduled"}:
                    self.conn.execute(
                        "UPDATE jobs SET status = 'stopped' WHERE id = ?"
                        " AND status IN ('pending','queued','running')", (jid,))
                    self.conn.commit()
                    return False
            if force_now is None:
                cur = self.conn.execute(
                    "UPDATE jobs SET status = 'pending', scheduled_at = ?"
                    " WHERE id = ? AND status IN ('pending','queued','running')",
                    (float(scheduled_at), jid))
            else:
                cur = self.conn.execute(
                    "UPDATE jobs SET status = 'pending', scheduled_at = ?,"
                    " force_now = ?"
                    " WHERE id = ? AND status IN ('pending','queued','running')",
                    (float(scheduled_at), int(bool(force_now)), jid))
            self.conn.commit()
            return cur.rowcount == 1

    def bump_job(self, jid: int, max_attempts: int, *,
                 defer_terminal: bool = False) -> str:
        """Advance retries without reopening jobs under a stopping task.

        Error handlers use ``defer_terminal`` so safe task metadata is stored
        before the row becomes inactive and can be observed by the aggregator.
        Returns ``terminal`` when another callback already closed the job.
        """
        jid = int(jid)
        with self._lock:
            job = self.conn.execute(
                "SELECT attempts, status, task_id FROM jobs WHERE id = ?",
                (jid,)).fetchone()
            if not job:
                return "stopped"
            current = str(job["status"] or "").lower()
            if current in _TERMINAL_JOB_STATUSES:
                return (current if current in {"stopped", "cancelled"}
                        else "terminal")
            task_id = int(job["task_id"] or 0)
            if task_id:
                task = self.conn.execute(
                    "SELECT status FROM tasks WHERE id = ?", (task_id,)
                ).fetchone()
                task_status = str(task["status"] or "").lower() if task else "missing"
                if task_status not in {"running", "scheduled"}:
                    self.conn.execute(
                        "UPDATE jobs SET status = 'stopped' WHERE id = ?"
                        " AND status IN ('pending','queued','running')", (jid,))
                    self.conn.commit()
                    return "stopped"
            attempts = int(job["attempts"] or 0) + 1
            status = "failed" if attempts >= int(max_attempts) else "pending"
            row_status = ("running" if defer_terminal and status == "failed"
                          else status)
            cur = self.conn.execute(
                "UPDATE jobs SET attempts = ?, status = ? WHERE id = ?"
                " AND status = ?", (attempts, row_status, jid, current))
            self.conn.commit()
            return status if cur.rowcount == 1 else "terminal"

    def ready_hash_used(self, account_login: str, sha256: str) -> bool:
        """Заливался ли уже на этот аккаунт файл с таким SHA-256."""
        if not sha256:
            return False
        row = self._one(
            "SELECT 1 AS x FROM published_history"
            " WHERE LOWER(account_login) = LOWER(?) AND ready_sha256 = ?"
            " LIMIT 1", (account_login, sha256))
        return bool(row)

    def remember_ready_sig(self, account_login: str, sig: str,
                           media_code: str = "") -> None:
        """Сохраняет NCC-подпись картинки рядом с SHA-256 и pHash."""
        if not sig:
            return
        row = (self._one(
            "SELECT id FROM published_history"
            " WHERE LOWER(account_login) = LOWER(?) AND media_code = ?"
            " ORDER BY COALESCE(is_post,1) DESC, id DESC LIMIT 1",
            (account_login, media_code)) if media_code else None)
        if row:
            self._exec("UPDATE published_history SET ready_sig = ?"
                       " WHERE id = ?", (sig, row["id"]))
            return
        self._exec(
            "INSERT INTO published_history (account_login, media_code,"
            " preset_id, created_at, ready_sig, is_post)"
            " VALUES (?,?,?,?,?,0)",
            (account_login, media_code, 0, time.time(), sig))

    def ready_sig_duplicate(self, account_login: str, sig: str,
                            min_ncc: float = 0.55) -> tuple[bool, float]:
        """
        Это фото уже уходило на этот аккаунт? Сравнение по NCC.

        Почему не pHash. Замеры на 6 сюжетах × 3 уникализации:
        pHash 1024 бита даёт у копий одного фото 4–92 бита (поворот
        1.5–3° двигает картинку сильнее, чем ожидалось), у разных
        сюжетов 100–140 — зазор 10 бит, порог ставить не на что.
        NCC по центральному кропу 32×32 того же кадра (30 замеров):
        копии 0.785–1.00, разные сюжеты −0.25…0.29. Порог 0.55 — в
        середине зазора с запасом в обе стороны: 0.78 стоял слишком
        близко к нижнему краю копий (одна из десяти копий дала 0.785)
        и часть честных перекопий уходила в отказ.
        """
        if not sig:
            return False, -1.0
        try:
            rows = self._all(
                "SELECT ready_sig FROM published_history"
                " WHERE LOWER(account_login) = LOWER(?) AND ready_sig != ''",
                (account_login,))
        except Exception as exc:  # noqa: BLE001
            log.warning("NCC-проверка дублей для %s не выполнена: %s",
                        account_login, exc)
            return False, -1.0
        best = -1.0
        for row in rows or []:
            other = (row["ready_sig"] if isinstance(row, dict) else row[0]) or ""
            if not other:
                continue
            v = photo_sig_ncc(sig, other)
            if v is None:
                continue
            if v > best:
                best = v
            if v >= min_ncc:
                return True, v
        return False, best

    def ready_sha_exists(self, account_login: str, sha256: str) -> bool:
        """
        Готовый файл с таким SHA-256 уже заливался на этот аккаунт?

        Проверка точная и дешёвая: SHA-256 — байты файла. Но у фото- и
        видео-уникализатора каждая копия даёт новый SHA, поэтому одна
        эта проверка дубль не ловит — она нужна как быстрый путь и как
        защита от повторной отправки ровно того же файла (например,
        после сбоя между отправкой и записью истории).
        """
        if not sha256:
            return False
        try:
            row = self._one(
                "SELECT id FROM published_history"
                " WHERE LOWER(account_login) = LOWER(?) AND ready_sha256 = ?"
                " LIMIT 1", (account_login, sha256))
        except Exception as exc:  # noqa: BLE001
            log.warning("SHA-проверка дублей для %s не выполнена: %s",
                        account_login, exc)
            return False
        return bool(row)

    def ready_phash_duplicate(self, account_login: str, phash: str,
                              max_distance: int = 32) -> tuple[bool, int]:
        """
        Близкий по картинке файл уже заливался на этот аккаунт?

        SHA-256 различает файлы по байтам: две уникализации одного
        ролика дают разные хеши, хотя для глаза это один и тот же клип.
        pHash (1024 бита: 4 кадра × 256) сравниваем по расстоянию
        Хэмминга. Порог 32 бита обоснован замерами: две честные
        уникализации одного ролика расходятся на 64–68 бит, а один и
        тот же кадр — на единицы бит.

        Возвращает (дубль?, минимальное_расстояние).
        """
        if not phash:
            return False, 1024
        try:
            rows = self._all(
                "SELECT ready_phash FROM published_history"
                " WHERE LOWER(account_login) = LOWER(?)"
                " AND ready_phash != '' ", (account_login,))
        except Exception as exc:  # noqa: BLE001
            log.warning("pHash-проверка дублей для %s не выполнена: %s",
                        account_login, exc)
            return False, 1024
        best = 1024
        for row in rows or []:
            other = (row["ready_phash"] if isinstance(row, dict)
                     else row[0]) or ""
            if not other:
                continue
            try:
                dist = bin(int(phash, 16) ^ int(other, 16)).count("1")
            except ValueError as exc:
                log.debug("повреждён pHash для %s пропущен: %s",
                          account_login, exc)
                continue
            best = min(best, dist)
            if dist <= max_distance:
                return True, dist
        return False, best

    def remember_ready_phash(self, account_login: str, phash: str,
                             media_code: str = "") -> None:
        """Сохраняет перцептивный хеш рядом с SHA-256."""
        if not phash:
            return
        row = (self._one(
            "SELECT id FROM published_history"
            " WHERE LOWER(account_login) = LOWER(?) AND media_code = ?"
            " ORDER BY COALESCE(is_post,1) DESC, id DESC LIMIT 1",
            (account_login, media_code)) if media_code else None)
        if row:
            self._exec("UPDATE published_history SET ready_phash = ?"
                       " WHERE id = ?", (phash, row["id"]))
            return
        self._exec(
            "INSERT INTO published_history (account_login, media_code,"
            " preset_id, created_at, ready_phash, is_post)"
            " VALUES (?,?,?,?,?,0)",
            (account_login, media_code, 0, time.time(), phash))

    def remember_ready_hash(self, account_login: str, sha256: str,
                            media_code: str = "", preset_id: int = 0) -> None:
        """Запомнить хэш залитого файла. Обновляет строку опубликованного поста."""
        if not sha256:
            return
        row = (self._one(
            "SELECT id FROM published_history"
            " WHERE LOWER(account_login) = LOWER(?) AND media_code = ?"
            " ORDER BY COALESCE(is_post,1) DESC, id DESC LIMIT 1",
            (account_login, media_code)) if media_code else None)
        if row:
            self._exec("UPDATE published_history SET ready_sha256 = ?"
                       " WHERE id = ?", (sha256, row["id"]))
            return
        # Before add_published confirms the post, this row is only a dedupe
        # fingerprint. It must not count toward per-preset post quotas.
        self._exec(
            "INSERT INTO published_history (account_login, media_code,"
            " preset_id, created_at, ready_sha256, is_post)"
            " VALUES (?, ?, 0, ?, ?, 0)",
            (account_login, media_code, time.time(), sha256))

    def published_since(self, aid: int, ts: float) -> int:
        """Number of individual posts completed on/after ``ts``."""
        row = self._one(
            "SELECT SUM(COALESCE(completed_count,0)) AS c FROM jobs"
            " WHERE account_id = ? AND COALESCE(published_at,0) >= ?",
            (aid, ts))
        return int(row["c"] or 0) if row else 0

    def last_post_ts(self, aid: int) -> float:
        row = self._one(
            "SELECT MAX(published_at) AS t FROM jobs"
            " WHERE account_id = ? AND COALESCE(completed_count,0)>0", (aid,))
        return float(row["t"] or 0) if row else 0.0

    def reset_stuck_jobs(self) -> int:
        """Recover jobs after process restart without reopening stopped tasks."""
        with self._lock:
            # Rows from a normal running/scheduled task (or a manual queue)
            # have no surviving worker and can be retried by startup recovery.
            requeued = self.conn.execute(
                "UPDATE jobs SET status = 'pending' WHERE status = 'running'"
                " AND (COALESCE(task_id,0) = 0 OR EXISTS ("
                "   SELECT 1 FROM tasks t WHERE t.id = jobs.task_id"
                "   AND t.status IN ('running','scheduled')))"
            )
            # A stop in progress is completed as stopped after restart; rows
            # attached to terminal/missing tasks must never become pending.
            closed = self.conn.execute(
                "UPDATE jobs SET status = 'stopped' WHERE status = 'running'"
                " AND COALESCE(task_id,0) != 0"
            )
            self.conn.commit()
            return int(requeued.rowcount) + int(closed.rowcount)

    def counts(self) -> dict:
        row = self._one(
            "SELECT SUM(status='published') AS published,"
            " SUM(status='pending' AND EXISTS (SELECT 1 FROM tasks t"
            "   WHERE t.id = jobs.task_id)) AS pending,"
            " SUM(status='running' AND EXISTS (SELECT 1 FROM tasks t"
            "   WHERE t.id = jobs.task_id)) AS running,"
            " SUM(status='failed') AS failed FROM jobs") or {}
        return {k: int(row.get(k) or 0) for k in
                ("published", "pending", "running", "failed")}

    # ---------------- stats ----------------

    def save_media_stats(self, account_id: int, media_pk: str, data: dict) -> None:
        # media_stats.account_id — обязательный FK, job_id — необязательный.
        # job_id приходит из статистики и мог быть 0 у поста без задания:
        # в SQL 0 ≠ NULL, и вставка падала на FOREIGN KEY.
        account_id = self._fk_id(account_id)
        if account_id is None or not self._parent_exists("accounts", account_id):
            return
        data = dict(data or {})
        data["job_id"] = self._fk_or_none("jobs", data.get("job_id"),
                                          "media_stats.job_id")
        self._exec(
            "INSERT OR REPLACE INTO media_stats (account_id, job_id, media_pk,"
            " media_code, caption, taken_at, likes, comments, views, plays,"
            " shares, saves, engine, collected_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (account_id, data.get("job_id"), media_pk, data.get("code", ""),
             data.get("caption", "")[:500], data.get("taken_at", 0),
             data.get("likes", 0), data.get("comments", 0),
             data.get("views", 0), data.get("plays", 0),
             data.get("shares", 0), data.get("saves", 0),
             data.get("engine", ""), time.time()),
        )

    def save_account_stats(self, account_id: int, data: dict) -> None:
        # account_stats.account_id — обязательный FK на accounts(id).
        account_id = self._fk_id(account_id)
        if account_id is None or not self._parent_exists("accounts", account_id):
            return
        self._exec(
            "INSERT INTO account_stats (account_id, followers, following,"
            " media_count, total_likes, total_views, total_comments, posts_24h,"
            " collected_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (account_id, data.get("followers", 0), data.get("following", 0),
             data.get("media_count", 0), data.get("total_likes", 0),
             data.get("total_views", 0), data.get("total_comments", 0),
             data.get("posts_24h", 0), time.time()),
        )
        self.update_account(account_id, followers=data.get("followers", 0))

    def latest_account_stats(self) -> list[dict]:
        return self._all(
            "SELECT a.name, a.username, s.* FROM account_stats s"
            " JOIN accounts a ON a.id = s.account_id"
            " WHERE s.id IN (SELECT MAX(id) FROM account_stats"
            " GROUP BY account_id) ORDER BY a.id")

    def stats_history(self, account_id: int, limit: int = 100) -> list[dict]:
        return self._all(
            "SELECT * FROM account_stats WHERE account_id = ?"
            " ORDER BY collected_at DESC LIMIT ?", (account_id, limit))

    def top_media(self, limit: int = 20) -> list[dict]:
        return self._all(
            "SELECT m.*, a.name AS account_name FROM media_stats m"
            " JOIN accounts a ON a.id = m.account_id"
            " WHERE m.id IN (SELECT MAX(id) FROM media_stats GROUP BY media_pk)"
            " ORDER BY (m.views + m.likes * 10) DESC LIMIT ?", (limit,))

    def engine_breakdown(self) -> list[dict]:
        return self._all(
            "SELECT engine, COUNT(*) AS posts, SUM(views) AS views,"
            " SUM(likes) AS likes, SUM(comments) AS comments,"
            " AVG(views) AS avg_views, AVG(likes) AS avg_likes"
            " FROM media_stats WHERE id IN"
            " (SELECT MAX(id) FROM media_stats GROUP BY media_pk)"
            " AND COALESCE(engine,'') != '' GROUP BY engine")

    def engine_speeds(self) -> list[dict]:
        return self._all(
            "SELECT engine, COUNT(*) AS n, AVG(upload_sec) AS avg_sec"
            " FROM jobs WHERE status='published'"
            " AND COALESCE(engine,'') != '' AND COALESCE(upload_sec,0) > 0"
            " GROUP BY engine")

    def stats_totals(self) -> dict:
        rows = self.latest_account_stats()
        return {
            "accounts": len(rows),
            "followers": sum(int(r.get("followers") or 0) for r in rows),
            "likes": sum(int(r.get("total_likes") or 0) for r in rows),
            "views": sum(int(r.get("total_views") or 0) for r in rows),
            "comments": sum(int(r.get("total_comments") or 0) for r in rows),
            "posts_24h": sum(int(r.get("posts_24h") or 0) for r in rows),
        }

    # ---------------- events ----------------

    def log(self, account_id: int | None, level: str, message: str) -> None:
        message = _sanitize_log_message(message)
        stored_message = (message if _is_full_http_diagnostic(message)
                          else message[:1000])
        self._exec(
            "INSERT INTO events (account_id, level, message, created_at)"
            " VALUES (?, ?, ?, ?)",
            (account_id, level, stored_message, time.time()))

    def events(self, limit: int = 100, account_id: int | None = None) -> list[dict]:
        if account_id:
            return self._all(
                "SELECT e.*, a.name AS account_name FROM events e"
                " LEFT JOIN accounts a ON a.id = e.account_id"
                " WHERE e.account_id = ? ORDER BY e.created_at DESC LIMIT ?",
                (account_id, limit))
        return self._all(
            "SELECT e.*, a.name AS account_name FROM events e"
            " LEFT JOIN accounts a ON a.id = e.account_id"
            " ORDER BY e.created_at DESC LIMIT ?", (limit,))

    # ============ профили из CSV: био, ссылка, аватар ============
    # Строка выдаётся ровно одному аккаунту. Выдача и пометка — одна
    # транзакция под self._lock, поэтому два потока физически не могут
    # получить одну строку: второй просто не увидит её как свободную.

    def add_profile_rows(self, preset_id: int, rows: list[dict]) -> int:
        """Загрузить строки профилей в базу. Возвращает сколько добавлено."""
        # preset_profiles.preset_id — обязательный FK на presets(id).
        preset_id = self._fk_or_none("presets", preset_id,
                                     "preset_profiles.preset_id")
        if preset_id is None:
            return 0
        now = time.time()
        added = 0
        with self._lock:
            for r in rows:
                bio = (r.get("bio") or "").strip()
                link = (r.get("story_link") or "").strip()
                avatar = (r.get("avatar_name") or "").strip()
                if not (bio or link or avatar):
                    continue
                self.conn.execute(
                    "INSERT INTO preset_profiles"
                    " (preset_id, avatar_name, bio, story_link, created_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (preset_id, avatar, bio, link, now))
                added += 1
            self.conn.commit()
        return added

    def profile_stats(self, preset_id: int) -> dict:
        rows = self._all(
            "SELECT COUNT(*) AS total,"
            " SUM(CASE WHEN used_at > 0 THEN 1 ELSE 0 END) AS used"
            " FROM preset_profiles WHERE preset_id = ?", (preset_id,))
        r = rows[0] if rows else {}
        total = int(r.get("total") or 0)
        used = int(r.get("used") or 0)
        return {"total": total, "used": used, "free": total - used}

    def profile_rows(self, preset_id: int, limit: int = 200) -> list[dict]:
        return self._all(
            "SELECT * FROM preset_profiles WHERE preset_id = ?"
            " ORDER BY used_at = 0 DESC, id LIMIT ?", (preset_id, limit))

    def clear_profile_rows(self, preset_id: int, only_used: bool = False) -> int:
        with self._lock:
            if only_used:
                cur = self.conn.execute(
                    "DELETE FROM preset_profiles WHERE preset_id = ?"
                    " AND used_at > 0", (preset_id,))
            else:
                cur = self.conn.execute(
                    "DELETE FROM preset_profiles WHERE preset_id = ?",
                    (preset_id,))
            self.conn.commit()
            return cur.rowcount or 0

    def claim_profile_row(self, preset_id: int, account_id: int,
                          account_name: str = "") -> dict | None:
        """Атомарно выдать одну свободную строку профиля и пометить её.

        Ключевой момент: SELECT и UPDATE идут в одной критической секции
        под self._lock. Два параллельных залива (потоки) не могут взять
        одну строку — второй увидит её уже занятой.
        """
        now = time.time()
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM preset_profiles"
                " WHERE preset_id = ? AND used_at = 0 ORDER BY id LIMIT 1",
                (preset_id,)).fetchone()
            if not row:
                return None
            self.conn.execute(
                "UPDATE preset_profiles SET used_at = ?, used_by = ?,"
                " used_account = ? WHERE id = ?",
                (now, account_id, account_name, row["id"]))
            self.conn.commit()
            out = dict(row)
            out["used_at"] = now
            out["used_by"] = account_id
            return out

    def release_profile_row(self, row_id: int) -> None:
        """Вернуть строку в пул (например, если смена био не удалась)."""
        self._exec(
            "UPDATE preset_profiles SET used_at = 0, used_by = 0,"
            " used_account = '' WHERE id = ?", (row_id,))

    # ============ эффективность по пресетам (вкладка «Статистика») ============

    def preset_performance(self, preset_id: int = 0,
                           account_list_id: int = 0) -> list[dict]:
        """Эффективность пресетов: сколько залито и как это отработало.

        Связь «пост ↔ пресет» хранит только published_history (media_code
        + preset_id), а просмотры/лайки лежат в media_stats по media_code.
        Поэтому соединяем именно по media_code — так цифры совпадут даже
        после пересбора статистики и чистки jobs.
        """
        params: list = []
        sql = ["SELECT p.id, p.name,",
               " (SELECT COUNT(*) FROM published_history h",
               "   WHERE h.preset_id = p.id AND COALESCE(h.is_post,1)=1) AS posted"]
        if account_list_id:
            sql += [", (SELECT COUNT(*) FROM published_history h",
                    "   JOIN accounts a ON LOWER(a.username) = LOWER(h.account_login)",
                    "   WHERE h.preset_id = p.id AND COALESCE(h.is_post,1)=1"
                    "     AND a.list_id = ?) AS posted_list"]
            params.append(account_list_id)
        sql += [", COALESCE((SELECT SUM(m.views) FROM media_stats m",
                "   WHERE m.id IN (SELECT MAX(id) FROM media_stats",
                "     GROUP BY media_pk)",
                "     AND m.media_code IN (SELECT media_code FROM",
                "       published_history WHERE preset_id = p.id"
                "         AND COALESCE(is_post,1)=1)), 0) AS views",
                ", COALESCE((SELECT SUM(m.likes) FROM media_stats m",
                "   WHERE m.id IN (SELECT MAX(id) FROM media_stats",
                "     GROUP BY media_pk)",
                "     AND m.media_code IN (SELECT media_code FROM",
                "       published_history WHERE preset_id = p.id"
                "         AND COALESCE(is_post,1)=1)), 0) AS likes",
                " FROM presets p WHERE 1=1"]
        if preset_id:
            sql.append(" AND p.id = ?")
            params.append(preset_id)

        rows = self._all(" ".join(sql), tuple(params))
        out = []
        for r in rows:
            posted = int(r.get("posted") or 0)
            views = int(r.get("views") or 0)
            likes = int(r.get("likes") or 0)
            out.append({
                "id": r["id"], "name": r["name"], "posted": posted,
                "views": views, "likes": likes,
                "avg_views": round(views / posted, 1) if posted else 0,
                "avg_likes": round(likes / posted, 1) if posted else 0,
                "er": round((likes / views) * 100, 2) if views else 0,
            })
        out.sort(key=lambda r: (r["avg_views"], r["views"]), reverse=True)
        return out

    # ============ резервная копия базы ============

    def backup_to(self, path: Path) -> None:
        """Согласованная копия SQLite-базы (без полузаписанных страниц)."""
        with self._lock:
            dest = sqlite3.connect(str(path))
            try:
                self.conn.backup(dest)
            finally:
                dest.close()

    def account_plans(self) -> list[dict]:
        """
        Сколько аккаунт уже залил и сколько ему ещё можно (для бейджа).

        ВАЖНО: колонки `a.posted_total` в таблице accounts НЕТ и никогда
        не было — запрос падал с «no such column», и весь блок статистики
        по аккаунтам не отрисовывался. Считаем на лету из двух реальных
        источников:
          • published_jobs — число публикаций, зафиксированных в заданиях
            (completed_count; одна account-level job может содержать пачку);
          • published_history — фактически опубликованные посты (туда
            попадает и то, что залито вне заданий).
        Берём большее из двух: если job закрыта, но история ещё не записана,
        число не должно «прыгать назад».
        """
        # LOWER() с обеих сторон: в published_history account_login
        # пишется как ввёл пользователь («Zoe_Bennett»), а username в
        # accounts приходит из сессии в другом регистре («zoe_bennett»).
        # Без нормализации счётчик показывал 0, и бейдж «исчерпан» не
        # появлялся даже после десятков постов.
        return self._all(
            "SELECT a.id, a.name, a.username, a.exhausted,"
            " COALESCE((SELECT SUM(CASE"
            "             WHEN COALESCE(j.completed_count,0)>0"
            "             THEN j.completed_count ELSE 1 END) FROM jobs j"
            "           WHERE j.account_id = a.id"
            "             AND j.status IN ('published','done')), 0)"
            "   AS published_jobs,"
            " COALESCE((SELECT COUNT(*) FROM published_history ph"
            "           WHERE LOWER(ph.account_login) = LOWER(a.username)"
            "             AND COALESCE(ph.is_post,1)=1), 0)"
            "   AS published_history,"
            " MAX("
            "   COALESCE((SELECT SUM(CASE"
            "               WHEN COALESCE(j2.completed_count,0)>0"
            "               THEN j2.completed_count ELSE 1 END) FROM jobs j2"
            "             WHERE j2.account_id = a.id"
            "               AND j2.status IN ('published','done')), 0),"
            "   COALESCE((SELECT COUNT(*) FROM published_history ph2"
            "             WHERE LOWER(ph2.account_login) = LOWER(a.username)"
            "               AND COALESCE(ph2.is_post,1)=1), 0)"
            " ) AS posted_total"
            " FROM accounts a")

    def mark_exhausted(self, account_id: int, flag: bool = True) -> None:
        self._exec(
            "UPDATE accounts SET exhausted = ?, exhausted_at = ? WHERE id = ?",
            (1 if flag else 0, time.time() if flag else 0, account_id))

    # ============ Волна 6: кэш геометок ============

    def geo_cached(self, query: str) -> dict | None:
        """Геометка из кэша. None — не искали ни разу."""
        row = self._one(
            "SELECT * FROM geotag_cache WHERE query = ?",
            ((query or "").strip().lower(),))
        if not row:
            return None
        try:
            import json as _json
            return _json.loads(row["location_json"] or "{}")
        except Exception as exc:  # noqa: BLE001
            log.debug("битая геометка в кэше для %r: %s", query, exc)
            return None

    def geo_store(self, query: str, location: dict) -> None:
        """Записать найденную геометку в кэш (upsert)."""
        import json as _json
        q = (query or "").strip().lower()
        if not q:
            return
        self._exec(
            "INSERT INTO geotag_cache (query, location_json, updated_at)"
            " VALUES (?, ?, ?)"
            " ON CONFLICT(query) DO UPDATE SET"
            " location_json = excluded.location_json,"
            " updated_at = excluded.updated_at",
            (q, _json.dumps(location, ensure_ascii=False), time.time()))

    def geo_size(self) -> int:
        rows = self._all("SELECT COUNT(*) AS n FROM geotag_cache")
        return int((rows[0] if rows else {}).get("n") or 0)

    # ============ Волна 6: антидубль Снайпера ============

    def sniper_seen(self, media_code: str, account_login: str = "",
                    farm_wide: bool = True) -> bool:
        """Комментировали ли этот пост.

        farm_wide=True  — проверяем всю ферму: один пост не трогаем дважды
                          никаким аккаунтом (защита от «ферма в одном посте»);
        farm_wide=False — смотрим только этот аккаунт: другой аккаунт фермы
                          может оставить свой комментарий.
        """
        if not media_code:
            return False
        if farm_wide:
            row = self._one(
                "SELECT id FROM sniper_history WHERE media_code = ? LIMIT 1",
                (media_code,))
        else:
            row = self._one(
                "SELECT id FROM sniper_history"
                " WHERE media_code = ? AND account_login = ? LIMIT 1",
                (media_code, account_login))
        return bool(row)

    def sniper_add(self, account_login: str, media_code: str,
                   target_username: str = "", comment_text: str = "") -> None:
        self._exec(
            "INSERT INTO sniper_history"
            " (account_login, media_code, target_username, comment_text,"
            " created_at) VALUES (?, ?, ?, ?, ?)",
            (account_login, media_code, target_username, comment_text[:500],
             time.time()))

    def sniper_stats(self) -> dict:
        rows = self._all(
            "SELECT COUNT(*) AS total, COUNT(DISTINCT media_code) AS posts,"
            " COUNT(DISTINCT account_login) AS accs FROM sniper_history")
        return rows[0] if rows else {"total": 0, "posts": 0, "accs": 0}

    # ============ Волна 6: история подписок ============

    def follow_add(self, account_login: str, target_user_id: str,
                   target_username: str, status: str = "followed",
                   source: str = "") -> None:
        self._exec(
            "INSERT INTO follow_history (account_login, target_user_id,"
            " target_username, status, source, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (account_login, str(target_user_id or ""), target_username,
             status, source, time.time()))

    def follow_set_status(self, account_login: str, target_username: str,
                          status: str) -> None:
        """Пометить последнюю запись по цели (followed -> unfollowed)."""
        self._exec(
            "UPDATE follow_history SET status = ?, created_at = ?"
            " WHERE account_login = ? AND target_username = ?",
            (status, time.time(), account_login, target_username))

    def follow_count_today(self, account_login: str, status: str) -> int:
        day = time.time() - 86400
        rows = self._all(
            "SELECT COUNT(*) AS n FROM follow_history"
            " WHERE account_login = ? AND status = ? AND created_at >= ?",
            (account_login, status, day))
        return int((rows[0] if rows else {}).get("n") or 0)

    def follow_ours(self, account_login: str) -> list[str]:
        """Кого этот аккаунт подписал через KRAKEN и ещё не отписал."""
        rows = self._all(
            "SELECT target_username FROM follow_history"
            " WHERE account_login = ? AND status = 'followed'"
            " ORDER BY id DESC", (account_login,))
        return [r["target_username"] for r in rows if r["target_username"]]

    def follow_stats(self) -> dict:
        rows = self._all(
            "SELECT status, COUNT(*) AS n FROM follow_history GROUP BY status")
        out = {r["status"]: int(r["n"] or 0) for r in rows}
        return {"followed": out.get("followed", 0),
                "unfollowed": out.get("unfollowed", 0),
                "failed": out.get("failed", 0),
                "total": sum(out.values())}

    def follow_history(self, limit: int = 100) -> list[dict]:
        return self._all(
            "SELECT * FROM follow_history ORDER BY id DESC LIMIT ?", (limit,))

    # ============ Волна 6: пресеты по типу ============

    def presets_by_type(self, preset_type: str) -> list[dict]:
        return self._all(
            "SELECT * FROM presets WHERE preset_type = ? ORDER BY id",
            (preset_type,))
