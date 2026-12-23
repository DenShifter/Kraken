"""KRAKEN · планировщик и исполнитель. Движок выбирается на аккаунт или A/B."""
from __future__ import annotations

import hashlib
import inspect
import logging
import random
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, tzinfo, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import (captions, media, photos, presets, proxies, scenarios, stories,
               tagbank, uniqueizer)
from . import scenarios as scenes
from .account_readiness import (evaluate_account_readiness,
                                partition_runnable_accounts)
from .build_identity import copy_identity_line
from .engines import (EngineError, ErrorKind, classify_exception, make_engine)
from .media_types import IMAGE_EXT, VIDEO_EXT
from .paths import TMP_DIR
from .process import no_console_kwargs
from .store import Store
from .warmup import IosWarmupEngine

log = logging.getLogger("kraken.worker")


def _should_persist_worker_step(verbose: bool, stage: str = "") -> bool:
    """Keep warmup and account-network diagnostics even in quiet task logs."""
    return bool(verbose) or str(stage or "") in {"warmup", "network"}


def _call_profile_edit(method, value, requested_field: str):
    """Pass explicit request scope when supported by a selected engine."""
    signature_target = getattr(method, "side_effect", None)
    if not callable(signature_target):
        signature_target = method
    try:
        parameters = inspect.signature(signature_target).parameters.values()
        accepts_scope = any(
            parameter.name == "requested_fields"
            or parameter.kind == inspect.Parameter.VAR_KEYWORD
            for parameter in parameters)
    except (TypeError, ValueError):
        accepts_scope = False
    if accepts_scope:
        return method(value, requested_fields=(requested_field,))
    return method(value)


# Shared by Runner instances: a file selected for deletion cannot disappear
# while another publication is still rendering or uploading with that asset.
_ASSET_RESERVATION_LOCK = threading.Lock()
_ASSET_RESERVATIONS: dict[str, int] = {}
_ASSET_DELETE_PENDING: set[str] = set()


def _asset_registry_key(path) -> str:
    try:
        return str(Path(path).resolve()) if path else ""
    except (OSError, RuntimeError, TypeError, ValueError):
        try:
            return str(Path(path).absolute()) if path else ""
        except (OSError, RuntimeError, TypeError, ValueError):
            return ""


def _path_is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _reserve_shared_asset(path) -> str:
    """Acquire a path reservation unless a successful publish queued deletion."""
    key = _asset_registry_key(path)
    if not key:
        return ""
    with _ASSET_RESERVATION_LOCK:
        if key in _ASSET_DELETE_PENDING:
            return ""
        _ASSET_RESERVATIONS[key] = _ASSET_RESERVATIONS.get(key, 0) + 1
    return key


def _release_shared_asset(path, *, delete: bool = False) -> tuple[bool, str]:
    """Release a reservation and perform queued deletion after the final user."""
    key = _asset_registry_key(path)
    if not key:
        return False, "invalid path"
    should_delete = False
    with _ASSET_RESERVATION_LOCK:
        if delete:
            _ASSET_DELETE_PENDING.add(key)
        count = _ASSET_RESERVATIONS.get(key, 0)
        if count > 1:
            _ASSET_RESERVATIONS[key] = count - 1
        else:
            _ASSET_RESERVATIONS.pop(key, None)
            should_delete = key in _ASSET_DELETE_PENDING
            _ASSET_DELETE_PENDING.discard(key)
    if not should_delete:
        return False, ""
    try:
        target = Path(key)
        if target.is_file():
            target.unlink()
            return True, ""
        return False, ""
    except OSError as exc:
        return False, str(exc)


def interruptible_wait(seconds: float, should_stop) -> bool:
    """Wait in short slices; return False as soon as cancellation is requested."""
    deadline = time.monotonic() + max(0.0, float(seconds))
    while True:
        if should_stop and should_stop():
            return False
        left = deadline - time.monotonic()
        if left <= 0:
            return True
        time.sleep(min(0.5, left))

# Нейтральные эмодзи для макроса {emoji} в описании профиля.
# Набор намеренно безобидный: без флагов, без символов рекламы.
EMOJI_POOL = ("✨", "🔥", "🌿", "⚡", "💫", "🎯", "📌", "🌙", "🩶", "🎬")

# Часовые пояса. На Windows у Python нет системной базы tzdata, поэтому
# ZoneInfo("Europe/Kyiv") падает с ZoneInfoNotFoundError, если пакет tzdata
# не установлен. Падение часового пояса не должно убивать задание: лучше
# работать по локальному времени машины, чем не работать вовсе.
DEFAULT_TZ = "Europe/Kyiv"
# старый ключ из баз прошлых версий: Киев переименовали в стандарте IANA
_TZ_ALIASES = {"Europe/Kiev": "Europe/Kyiv", "Europe/KIEV": "Europe/Kyiv"}

_tz_warned: set[str] = set()


def get_timezone(tz_name: str | None) -> tzinfo:
    """
    Часовой пояс по имени с безопасным откатом.

    Порядок: переданное имя → алиас (Europe/Kiev → Europe/Kyiv) → дефолт →
    локальное время системы. Никогда не бросает исключений: задание не должно
    умирать из-за отсутствия tzdata на Windows.
    """
    name = (tz_name or "").strip()
    if name in _TZ_ALIASES:
        name = _TZ_ALIASES[name]

    for candidate in (name, DEFAULT_TZ):
        if not candidate:
            continue
        try:
            return ZoneInfo(candidate)
        except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
            if candidate not in _tz_warned:
                _tz_warned.add(candidate)
                log.warning(
                    "часовой пояс «%s» недоступен (%s). %s",
                    candidate, exc,
                    "Ставлю локальное время системы. Установи пакет tzdata: "
                    "pip install tzdata — тогда пояса будут работать как надо."
                    if not HAVE_TZDATA else
                    "Ставлю локальное время системы.")

    if "local" not in _tz_warned:
        _tz_warned.add("local")
        log.warning("часовые пояса недоступны — работаю по локальному времени %s",
                    datetime.now().astimezone().tzinfo)
    return datetime.now().astimezone().tzinfo or timezone.utc


try:                                    # есть ли пакет tzdata в системе
    import tzdata as _tzdata           # noqa: F401
    HAVE_TZDATA = True
except Exception as exc:                # noqa: BLE001
    log.debug("пакет tzdata недоступен; использую системные пояса: %s", exc)
    HAVE_TZDATA = False


class _ScenarioStop(Exception):
    """Мягкая остановка аккаунта в сценарии (антиспам IG).

    НЕ бан: аккаунт живой, просто действие временно ограничено.
    Воркер по этому исключению переходит к следующему аккаунту.
    """


class Runner:
    def __init__(self, store: Store, root: Path, notifier=None):
        self.store = store
        self.root = root
        self.notifier = notifier
        self.sessions_dir = root / "sessions"
        self.work_dir = root / "work"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pool: ThreadPoolExecutor | None = None
        self._busy: set[int] = set()
        self._account_locks: dict[int, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._engines: dict[int, object] = {}
        # Пер-контекст job-поля находятся в threading.local (см. _CTX_DEFAULTS);
        # у Runner нет общего изменяемого task/config/preset состояния.
        self._explain_at = 0.0
        # Последняя записанная в лог ПРИЧИНА простоя. Нужна, чтобы не
        # повторять одну и ту же строку каждые 20 секунд: в историю
        # причина попадает один раз, при смене состояния, а тикающий
        # обратный отсчёт уходит в строку статуса (см. queue_status).
        self._queue_reason = ""
        # live-статус для шапки задачи: {"text": ..., "ts": ...}
        self.queue_status: dict = {}
        self._ready_hash = ""
        # Временные файлы текущего поста: уникальная копия ролика и
        # кадр-превью. Оба убираются в finally, независимо от исхода.
        self._temp_path: Path | None = None
        # pHash готового файла: считается вместе с SHA-256 и сбрасывается
        # перед каждым заданием, иначе хеш предыдущего поста уйдёт в
        # историю следующего (дубли «находились» бы там, где их нет)
        self._ready_phash = ""
        # ═══ ПОТОКО-ЛОКАЛЬНЫЙ КОНТЕКСТ ЗАДАНИЯ ═══
        # Раньше _temp_path / _ready_hash / _ready_phash /
        # _active_account_id / _photo_ready были обычными атрибутами
        # экземпляра Runner. При concurrency >= 2 потоки затирали друг
        # другу состояние:
        #   • хеш SHA-256 одного ролика попадал в published_history под
        #     post_id другого → «дубликат» находился там, где его нет;
        #   • _temp_path одного потока указывал на файл другого, и finally
        #     удалял ЧУЖУЮ временную копию прямо во время заливки;
        #   • _active_account_id мигал, и строки лога уходили не тому
        #     аккаунту.
        # Теперь состояние живёт в threading.local(): у каждого потока
        # свой контекст, а внешний код продолжает работать через те же
        # имена — ниже объявлены свойства-обёртки.
        self._tls = threading.local()
        self._lock = threading.RLock()
        self.store.reset_stuck_jobs()
        # подчищаем временные каталоги, оставшиеся от прошлых версий
        self._sweep_legacy_temp()

    def _get_account_lock(self, account_id: int) -> threading.Lock:
        with self._locks_guard:
            return self._account_locks.setdefault(int(account_id), threading.Lock())

    # ---------- уборка старых временных каталогов ----------

    LEGACY_TEMP_PREFIXES = ("kr_photo_", "kr_story_", "kr_post_")
    LEGACY_TEMP_MAX_AGE = 6 * 3600     # 6 часов — заведомо старше любого job

    def _sweep_legacy_temp(self) -> int:
        """
        Удаляет брошенные временные каталоги в системном TEMP.

        До этой правки photos.uniquify() / stories.uniquify() создавали
        kr_photo_* / kr_story_* через mkdtemp и никогда их не убирали.
        На боевой машине уже накоплены тысячи таких папок — одна уборка
        при старте воркера освобождает место, дальше каталоги удаляются
        сразу в тех же местах, где создаются.

        Удаляем ТОЛЬКО по префиксу и ТОЛЬКО старше 6 часов: файл,
        созданный минуту назад, может быть в работе у другого потока.
        """
        removed = 0
        try:
            root = Path(tempfile.gettempdir())
            now = time.time()
            for pref in self.LEGACY_TEMP_PREFIXES:
                for d in root.glob(pref + "*"):
                    try:
                        if not d.is_dir():
                            continue
                        if now - d.stat().st_mtime < self.LEGACY_TEMP_MAX_AGE:
                            continue
                        shutil.rmtree(d, ignore_errors=True)
                        removed += 1
                    except OSError as exc:
                        log.debug("не проверена временная папка %s: %s", d, exc)
                        continue
        except Exception as exc:  # noqa: BLE001
            log.debug("уборка временных каталогов: %s", exc)
        if removed:
            log.info("убрано брошенных временных каталогов: %d", removed)
        return removed

    # ---------- потокобезопасный контекст задания ----------
    # Правило простое: любой поток видит ТОЛЬКО своё состояние. Значения
    # создаются лениво при первом обращении — так же, как раньше они
    # инициализировались в __init__.
    _CTX_DEFAULTS = {
        "_temp_path": None,          # Path к временной копии ролика
        "_temp_thumb": None,         # превью/обложка текущего поста
        "_temp_render_paths": None,  # все временные render/cover/thumb файлы поста
        "_render_asset_context": None,  # выбранные/зарезервированные creative assets
        "_asset_scope_active": False,
        "_ready_hash": "",           # SHA-256 готового файла
        "_ready_phash": "",          # pHash готового файла
        "_active_account_id": None,  # аккаунт, который сейчас пишет лог
        "_photo_ready": None,        # [(sha256, sig), ...] для карусели
        # Пачка заданий текущего входа и признак её досрочной остановки.
        # Нужны, чтобы _handle_error мог погасить ОСТАТОК пачки ДО того,
        # как ниже по стеку запланирован таймер задержки (кулдаун/
        # scheduled_at): иначе в логе появлялось «очередь стоит —
        # отложенный старт» для заданий, которые уже никогда не поедут.
        "_batch_jobs": None,
        "_batch_aborted": False,
        "_job_task_id": 0,
        "_active_job_id": 0,
        "_job_config": None,
        "_job_preset": None,
        "_active_task_step": "",
    }

    def _ctx_local(self):
        """
        threading.local() этого экземпляра, создаётся при первом обращении.

        Ленивое создание важно для объектов, собранных через __new__ без
        __init__ (так делают тесты и внешние обёртки): раньше в этом
        случае _ctx_get возвращал None, и `self._photo_ready.append(...)`
        падал с AttributeError.
        """
        local = self.__dict__.get("_tls")
        if local is None:
            local = threading.local()
            self.__dict__["_tls"] = local
        return local

    def _ctx_get(self, name: str):
        """Значение из контекста текущего потока (с ленивым дефолтом)."""
        local = self._ctx_local()
        if not hasattr(local, name):
            default = type(self)._CTX_DEFAULTS.get(name)
            setattr(local, name, [] if name in {
                "_photo_ready", "_temp_render_paths"} else default)
        return getattr(local, name)

    def _ctx_set(self, name: str, value) -> None:
        setattr(self._ctx_local(), name, value)

    def _begin_publication_asset_scope(self, preset: dict | None) -> None:
        """Create thread-local cleanup/reservation state for one publication."""
        self._ctx_set("_temp_render_paths", [])
        self._ctx_set("_asset_scope_active", True)
        self._ctx_set("_render_asset_context", {
            "preset": dict(preset or {}),
            "render_result": None,
            "bg_path": None,
            "overlay_path": None,
            "cover_source": None,
            "reserved_assets": {},
            "delete_on_success": set(),
        })

    def _track_temp_copy(self, path) -> None:
        """Remember only generated files under work/ or data/tmp for final cleanup."""
        if not path:
            return
        try:
            candidate = Path(path)
            real = candidate.resolve()
            roots = (Path(self.work_dir).resolve(), TMP_DIR.resolve())
            if not any(_path_is_relative_to(real, root) for root in roots):
                return
            if real.suffix.lower() not in (VIDEO_EXT | IMAGE_EXT):
                return
        except (OSError, RuntimeError, TypeError, ValueError):
            return
        paths = self._ctx_get("_temp_render_paths")
        if not isinstance(paths, list):
            paths = []
            self._ctx_set("_temp_render_paths", paths)
        key = str(real)
        if not any(_asset_registry_key(existing) == key for existing in paths):
            paths.append(candidate)

    def _reserve_publication_asset(self, path, label: str) -> bool:
        """Reserve a deletion-enabled source for the render/upload lifetime."""
        if not path or not self._ctx_get("_asset_scope_active"):
            return False
        context = self._ctx_get("_render_asset_context")
        if not isinstance(context, dict):
            return False
        key = _asset_registry_key(path)
        if not key:
            return False
        reserved = context.setdefault("reserved_assets", {})
        if key in reserved:
            reserved[key]["labels"].add(str(label or "asset"))
            return True
        acquired = _reserve_shared_asset(path)
        if not acquired:
            return False
        reserved[acquired] = {
            "path": Path(acquired),
            "labels": {str(label or "asset")},
        }
        return True

    def _queue_publication_asset_deletion(self, path) -> None:
        context = self._ctx_get("_render_asset_context")
        if not isinstance(context, dict) or not path:
            return
        key = _asset_registry_key(path)
        if key in (context.get("reserved_assets") or {}):
            context.setdefault("delete_on_success", set()).add(key)

    @staticmethod
    def _publish_result_confirmed(result) -> bool:
        """Require an explicit configure success plus both media identifiers."""
        raw = getattr(result, "raw", None)
        return bool(
            getattr(result, "ok", False)
            and str(getattr(result, "media_pk", "") or "").strip()
            and str(getattr(result, "media_code", "") or "").strip()
            and isinstance(raw, dict)
            and str(raw.get("status") or "").strip().lower() == "ok")

    def _commit_render_asset_deletions(self, preset: dict | None) -> None:
        """Queue used backgrounds/overlays and one-shot cover after confirmed publish."""
        context = self._ctx_get("_render_asset_context")
        if not isinstance(context, dict):
            return
        for _label, path in _render_asset_delete_targets(
                preset, context.get("render_result"), context.get("bg_path"),
                context.get("overlay_path")):
            self._queue_publication_asset_deletion(path)
        p = preset or context.get("preset") or {}
        cover_source = context.get("cover_source")
        if cover_source and _int_flag((p or {}).get("delete_covers")):
            self._queue_publication_asset_deletion(cover_source)

    def _release_publication_assets(self, aid: int = 0, jid: int = 0) -> None:
        """Always release reservations; queued deletes wait for the last user."""
        context = self._ctx_get("_render_asset_context")
        if isinstance(context, dict):
            queued = context.get("delete_on_success") or set()
            for key, entry in (context.get("reserved_assets") or {}).items():
                path = entry.get("path") if isinstance(entry, dict) else Path(key)
                deleted, error = _release_shared_asset(
                    path, delete=key in queued)
                if deleted:
                    labels = ("/".join(sorted(entry.get("labels") or ()))
                              if isinstance(entry, dict) else "ресурс")
                    self._log_render_asset_cleanup(
                        aid, jid, labels, Path(key).name)
                elif error:
                    self._log_render_asset_cleanup(
                        aid, jid, "asset", Path(key).name, error=error)
        self._ctx_set("_render_asset_context", None)
        self._ctx_set("_asset_scope_active", False)

    def _log_render_asset_cleanup(self, aid: int, jid: int, label: str,
                                  filename: str, *, error: str = "") -> None:
        message = (f"не удалось удалить использованный {label} {filename}: {error}"
                   if error else f"удалён использованный {label}: {filename}")
        try:
            self.store.step(aid, message, stage="uniq", job_id=jid,
                            level="warn" if error else "info")
        except Exception as exc:  # noqa: BLE001
            log.debug("asset cleanup log: %s", type(exc).__name__)

    @property
    def _temp_path(self):
        return self._ctx_get("_temp_path")

    @_temp_path.setter
    def _temp_path(self, value):
        self._ctx_set("_temp_path", value)

    @property
    def _temp_thumb(self):
        return self._ctx_get("_temp_thumb")

    @_temp_thumb.setter
    def _temp_thumb(self, value):
        self._ctx_set("_temp_thumb", value)

    @property
    def _ready_hash(self) -> str:
        return self._ctx_get("_ready_hash")

    @_ready_hash.setter
    def _ready_hash(self, value: str):
        self._ctx_set("_ready_hash", value)

    @property
    def _ready_phash(self) -> str:
        return self._ctx_get("_ready_phash")

    @_ready_phash.setter
    def _ready_phash(self, value: str):
        self._ctx_set("_ready_phash", value)

    @property
    def _active_account_id(self):
        return self._ctx_get("_active_account_id")

    @_active_account_id.setter
    def _active_account_id(self, value):
        self._ctx_set("_active_account_id", value)

    @property
    def _batch_jobs(self):
        return self._ctx_get("_batch_jobs")

    @_batch_jobs.setter
    def _batch_jobs(self, value):
        self._ctx_set("_batch_jobs", list(value or []))

    @property
    def _batch_aborted(self):
        return bool(self._ctx_get("_batch_aborted"))

    @_batch_aborted.setter
    def _batch_aborted(self, value):
        self._ctx_set("_batch_aborted", bool(value))

    @property
    def _photo_ready(self) -> list:
        return self._ctx_get("_photo_ready")

    @_photo_ready.setter
    def _photo_ready(self, value):
        self._ctx_set("_photo_ready", list(value or []))

    # ---------- логирование шагов ----------

    def step(self, message: str, stage: str = "info",
             account_id: int | None = None, level: str = "info") -> None:
        """
        Шаг в ленту и в лог текущего задания (task_id).

        Нужен для мест, где нет локального `report()` — например при
        подготовке ролика. Без него `self.step(...)` падал бы AttributeError
        и валил задание вместо того, чтобы просто записать строку.
        """
        aid = account_id
        if aid is None:
            aid = self._active_account_id
        try:
            self.store.step(aid, message, stage=stage, level=level,
                            task_id=int(self._ctx_get("_job_task_id") or 0))
        except Exception as exc:  # noqa: BLE001
            # логирование не должно ломать публикацию
            log.warning("не записал шаг «%s»: %s", message[:60], exc)
        log.info("[%s] %s", aid or "-", message)

    # ---------- расписание ----------

    def _day_start(self) -> float:
        tz = get_timezone(self.store.setting("timezone", DEFAULT_TZ))
        return datetime.now(tz).replace(
            hour=0, minute=0, second=0, microsecond=0).timestamp()

    def _daily_limit(self, account: dict, preset: dict | None = None,
                     requested_posts: int = 0) -> int:
        """Суточный лимит публикаций аккаунта.

        Берётся из ПРЕСЕТА (posts_per_acc), а не из аккаунта: поле
        «постов в день» у аккаунта убрано, чтобы не было двух
        источников правды. У аккаунта остаётся только прогрев.
        """
        base = 3
        # The caller may supply the run's preset explicitly. Generic queue
        # checks fall back to the account's legacy preset (if any), then the
        # first content preset; no shared Runner state is consulted.
        if preset is None:
            pid = account.get("preset_id") or 0
            preset = self.store.preset(int(pid)) if pid else None
        if not preset:
            preset = next((p for p in self.store.presets()
                           if (p.get("preset_type") or "content") == "content"),
                          None)
        if preset:
            try:
                base = max(1, int(preset.get("posts_per_acc") or 1))
            except (TypeError, ValueError):
                base = 3
        if not self.store.sbool("warmup_enabled"):
            return base
        age = self.store.age_days(account["id"])
        warm = self.store.sint("warmup_days", 7)
        if age >= warm:
            return base

        # --- прогрев идёт из ПРЕСЕТА, а не из глобального тумблера ---
        # Раньше глобальный warmup_enabled=1 резал лимит любому новому
        # аккаунту до 1 поста в день. Для сценария «3 видео -> 20 постов
        # на аккаунт» это означало: 20 превращаются в 1, и юзер видел
        # «1 задание на аккаунт» без всякого объяснения.
        #
        # Теперь прогрев применяется, только если он включён В САМОМ
        # ПРЕСЕТЕ (warmup_on). Аккаунт, у которого пресет просит 20
        # публикаций, получает 20 — как и написано в настройках.
        preset_warmup = bool(preset and _int_flag(preset.get("warmup_on")))
        if not preset_warmup:
            return base

        # Рампа прогрева: от warmup_posts_min к posts_per_acc за warm дней.
        #
        # Если пользователь ЯВНО просит пачку больше, чем даёт прогрев,
        # прогрев не должен молча съедать пачку: иначе «20 публикаций»
        # превращаются в 3 без единого сообщения в интерфейсе. Ставим
        # жёсткий минимум — столько, сколько просили в пачке, но не
        # больше base (posts_per_acc).
        start = max(1, int(preset.get("warmup_posts_min") or 1))
        span = max(0, base - start)
        grown = start + int(span * age / max(1, warm))
        if requested_posts:
            grown = max(grown, min(base, int(requested_posts)))
        return max(1, min(base, grown))

    def _in_active_hours(self) -> bool:
        tz = get_timezone(self.store.setting("timezone", DEFAULT_TZ))
        hour = datetime.now(tz).hour
        return (self.store.sint("active_from", 9) <= hour
                < self.store.sint("active_to", 23))

    def _force_now_for(self, account_id: int) -> bool:
        """
        Есть ли у аккаунта задание с флагом «Запустить сейчас».

        Флаг живёт в задании, а can_post получает только аккаунт —
        поэтому спрашиваем базу. Вызов идёт раз на вход в аккаунт, не в
        цикле, так что нагрузка нулевая.
        """
        try:
            row = self.store._one(
                "SELECT 1 FROM jobs WHERE account_id = ?"
                " AND status = 'pending' AND COALESCE(force_now, 0) = 1"
                " LIMIT 1", (int(account_id),))
            return bool(row)
        except Exception as exc:  # noqa: BLE001
            log.warning("не удалось проверить force_now для аккаунта #%s: %s",
                        account_id, exc)
            return False

    def _job_should_stop(self, job: dict | None = None) -> bool:
        """Глобальная остановка плюс отмена текущей задачи/job."""
        if not self.store.sbool("running"):
            return True
        jid = int((job or {}).get("id") or 0)
        tid = int((job or {}).get("task_id") or 0)
        if jid:
            row = self.store.job(jid)
            if not row or row.get("status") in ("cancelled", "stopped"):
                return True
            tid = int(row.get("task_id") or tid)
        if tid:
            task = self.store.task(tid)
            if not task or task.get("status") in ("cancelled", "stopped", "stopping"):
                return True
        return False

    def _engine_stop_callback(self, job: dict | None = None):
        return lambda: self._job_should_stop(job)

    def is_batch(self) -> bool:
        return self.store.setting("schedule_mode", "batch") == "batch"

    def batch_size(self, account: dict) -> int:
        own = int(account.get("batch_size") or 0)
        return own if own > 0 else self.store.sint("batch_size", 20)

    def can_post(self, account: dict,
                 job: dict | None = None) -> tuple[bool, str]:
        readiness = evaluate_account_readiness(account)
        if not readiness["ok"]:
            return False, readiness["reason"] or readiness["label"]

        batch = self.is_batch()
        # в режиме пачки дневные лимиты и активные часы не мешают:
        # задача — залить N штук за раз, когда ты нажал кнопку
        # «Запустить сейчас» игнорирует РАБОЧЕЕ ОКНО этой задачи:
        # пользователь сам решил лить в 3 часа ночи, и это его решение,
        # а не сбой. Остальные проверки (кулдаун, дневной лимит, паузы
        # между постами) остаются в силе — они про безопасность аккаунта.
        force = self._force_now_for(int(account["id"]))
        if not batch:
            if not self._in_active_hours() and not force:
                return False, "вне активных часов"
            done = self.store.published_since(account["id"], self._day_start())
            limit = self._daily_limit(
                account, preset=self._preset_for(job) if job else None)
            if done >= limit:
                return False, f"дневной лимит {done}/{limit}"

        today = datetime.now().strftime("%Y-%m-%d")
        if (not force and account.get("errors_date") == today
                and int(account.get("errors_today") or 0)
                >= self.store.sint("max_daily_errors", 3)):
            return False, "много ошибок сегодня"
        last = self.store.last_post_ts(account["id"])
        if batch:
            gap_sec = self.store.sint("batch_gap_seconds", 45)
            if last and (time.time() - last) < gap_sec:
                left = int(gap_sec - (time.time() - last))
                return False, f"пауза между видео, {left}s"
        else:
            gap = self.store.sint("min_gap_minutes", 90)
            if last and (time.time() - last) < gap * 60:
                left = int((gap * 60 - (time.time() - last)) / 60)
                return False, f"рано, ждать {left} мин"
        return True, "готов"

    def pick_engine(self, account: dict) -> str:
        """
        Движок всегда API (legacy client).

        Раньше здесь был A/B-сплит на AdsPower. Браузерный движок убран:
        он в разы медленнее, требует запущенного AdsPower и внешних
        профилей, а для залива Reels ничего не добавляет.
        """
        return "api"

    def _config_settings(self, settings: dict,
                         config: dict | None = None) -> dict:
        """
        Пробрасывает параметры эмуляции конфигурации конкретной job в движок.

        Без этого выбор «Версия iOS / Версия Instagram / TLS-отпечаток /
        Способ входа» в конфигурации оставался бы только надписью в интерфейсе:
        движок читает эти значения из settings, а туда они не попадали.

        Ключи называются так же, как их ждёт api_engine:
          ig_version, ios_version, tls_mode, auth_mode.
        """
        cfg = config or {}
        if not cfg:
            return settings
        out = dict(settings)
        for key in ("ig_version", "ios_version", "tls_mode", "auth_mode"):
            val = cfg.get(key)
            if val:
                out[key] = val
        log.info("эмуляция из конфигурации «%s»: iOS %s · IG %s · TLS %s · вход %s",
                 cfg.get("name", "?"), out.get("ios_version", "auto"),
                 out.get("ig_version", "auto"), out.get("tls_mode", "normal"),
                 out.get("auth_mode", "auto"))
        return out

    def _warmup_settings(self, preset_id: int | None,
                         settings: dict, config: dict | None = None,
                         preset: dict | None = None) -> dict:
        """Resolve one canonical Reels warmup config for the account job."""
        settings = self._config_settings(settings, config)
        # The worker owns the one canonical warmup phase. Disable ApiEngine's
        # best-effort login warmup so enabled jobs do not warm twice and a
        # disabled preset cannot be bypassed during login.
        settings["api_warmup_session"] = "0"
        pr = (preset if preset is not None else
              self.store.preset(preset_id) if preset_id else None)
        out = dict(settings)
        # A preset's grid switch wins over the legacy global setting. Keep the
        # global value as the fallback for jobs without a preset field.
        if pr:
            preset_share = (pr.get("share_to_feed")
                            if "share_to_feed" in pr
                            else pr.get("show_in_grid"))
            if preset_share is not None:
                out["share_to_feed"] = "1" if _int_flag(preset_share) else "0"
        # The API engine receives settings, not the full preset. Carry the
        # preset's authoritative cover switch into that boundary so a generic
        # generated preview (`make_thumbnail`) cannot be mistaken for an
        # enabled custom Reels cover when the preset toggle is off.
        cover_enabled = bool(pr and (
            _int_flag(pr.get("cover_enabled"))
            or _int_flag(pr.get("cover_on"))))
        out["cover_enabled"] = int(cover_enabled)
        out["cover_on"] = int(cover_enabled)
        # This Reels phase follows the explicit per-preset switch, regardless
        # of preset_type. warmup_enabled remains the account-age posting ramp
        # switch and must not silently override the preset's warmup_on toggle.
        if pr and not _int_flag(pr.get("warmup_on", 1)):
            out["_warmup"] = {
                "enabled": False,
                "skip_reason": f"переключатель прогрева выключен в пресете #{preset_id}",
            }
            return out

        # Preset fields and the launch form use the same canonical names.
        # If a launch has no preset, keep warmup enabled with safe defaults;
        # a missing preset is not a reason to silently skip the Reels phase.
        def value(key, default):
            raw = (pr or {}).get(key, default)
            try:
                return int(raw)
            except (TypeError, ValueError):
                return int(default)

        pmin = max(0, min(50, value("warmup_posts_min", 3)))
        pmax = max(pmin, min(50, value("warmup_posts_max", 7)))
        vmin = max(1, min(120, value("warmup_view_min", 4)))
        vmax = max(vmin, min(120, value("warmup_view_max", 10)))
        out["_warmup"] = {
            "enabled": True,
            "warmup_mode": "reels",
            "warmup_source": "reels",
            "warmup_posts_min": pmin,
            "warmup_posts_max": pmax,
            "warmup_view_min": vmin,
            "warmup_view_max": vmax,
            "warmup_like": max(0, min(100, value("warmup_like", 50))),
        }
        return out

    def _task_count(self, account_id: int, posted: int = 0,
                    failed: int = 0) -> None:
        """
        Обновляет счётчики текущего задания.

        Считаем на уровне аккаунта: сколько залито, сколько упало.
        Баны и лимиты учитываются отдельно в _handle_error, потому что
        оттуда известно, ЧЕМ именно закончилась ошибка.
        """
        tid = int(self._ctx_get("_job_task_id") or 0)
        if not tid:
            return
        try:
            if posted:
                self.store.bump_task(tid, "success_count", posted)
            if failed:
                self.store.bump_task(tid, "error_count", failed)
        except Exception as exc:  # noqa: BLE001
            log.debug("счётчики задания: %s", exc)

    def _task_mark(self, kind: str, acc: dict, text: str = "") -> None:
        """Отмечает в текущем задании бан/лимит/пропуск."""
        tid = int(self._ctx_get("_job_task_id") or 0)
        if not tid:
            return
        field = {"ban": "ban_count", "limit": "limit_count",
                 "skip": "skipped_count", "session": "error_count"}.get(kind)
        if not field:
            return
        try:
            self.store.bump_task(tid, field)
        except Exception as exc:  # noqa: BLE001
            log.debug("метка задания: %s", exc)

    def _record_task_outcome(self, account_id: int | None = None, **fields) -> None:
        """Persist task-step metadata through Store's thread-safe account key."""
        tid = int(self._ctx_get("_job_task_id") or 0)
        if not tid:
            try:
                tid = int(self.store.current_task_id() or 0)
            except Exception:  # noqa: BLE001
                tid = 0
        if not tid:
            return
        active_job_id = int(self._ctx_get("_active_job_id") or 0)
        if active_job_id and account_id is not None:
            fields.setdefault("job_id", active_job_id)
        try:
            self.store.record_task_outcome(
                tid, account_id, **fields)
        except Exception as exc:  # noqa: BLE001
            log.debug("structured task outcome not saved: %s", type(exc).__name__)

    def _record_task_step(self, account_id: int | None, step: str) -> None:
        self._record_task_outcome(account_id, completed_steps=[step])
        self._ctx_set("_active_task_step", "")

    def _record_task_failure(self, account_id: int | None, exc: Exception | None = None, *,
                             failed_step: str = "", error_code: str = "",
                             account_status: str = "failed",
                             skipped_steps=(), session_expired: bool = False,
                             completed_steps=(), avatar_update_status=None,
                             bio_update_status=None, ig_status=None) -> None:
        """Store only allowlisted failure facts; never persist exception text."""
        step = (failed_step or getattr(exc, "_kraken_task_failed_step", "")
                or self._ctx_get("_active_task_step") or "publish")
        code = (error_code or getattr(exc, "_kraken_task_error_code", "")
                or ("session_expired" if session_expired else "step_exception"))
        try:
            from . import http_log
            metadata = http_log.task_error_metadata(
                exc, failed_step=step, error_code=code,
                session_expired=session_expired)
        except Exception:  # noqa: BLE001
            metadata = {"failed_step": step, "http_status": None,
                        "error_code": code,
                        "logout_reason": None,
                        "logout_expectedness": None}
        self._record_task_outcome(
            account_id, account_status=account_status,
            failed_step=metadata.get("failed_step"),
            http_status=metadata.get("http_status"),
            error_code=metadata.get("error_code"),
            logout_reason=metadata.get("logout_reason"),
            logout_expectedness=metadata.get("logout_expectedness"),
            completed_steps=list(completed_steps or ()),
            skipped_steps=list(skipped_steps or ()),
            avatar_update_status=avatar_update_status,
            bio_update_status=bio_update_status, ig_status=ig_status)

    @staticmethod
    def _profile_failure_code(step: str, status: str = "") -> str:
        status = str(status or "").strip().lower()
        if step in {"bio", "edit_profile"}:
            return {"mismatch": "bio_mismatch",
                    "unconfirmed": "bio_unconfirmed"}.get(
                        status, "bio_failed")
        if step in {"avatar", "change_profile_picture", "avatar_upload"}:
            return ("avatar_unconfirmed" if status == "unconfirmed"
                    else "avatar_update_failed")
        return "profile_step_failed"

    def _profile_stop_exception(self, failed_step: str, exc: Exception,
                                error_code: str) -> EngineError:
        """Wrap an opt-in profile fail-fast as a terminal worker error."""
        wrapped = EngineError(
            "A requested profile step was not confirmed; remaining account "
            "steps were stopped by the preset's fail-fast policy.",
            ErrorKind.UNKNOWN, retryable=False, raw=exc,
            short="profile_step_failed")
        wrapped._kraken_stop_task_after_step = True
        wrapped._kraken_task_failed_step = failed_step
        wrapped._kraken_task_error_code = error_code
        return wrapped

    def _persist_session(self, engine, acc: dict) -> None:
        """
        Кладёт свежие куки в базу сразу после успешного входа.

        Зачем: следующий запуск возьмёт готовую сессию и зайдёт БЕЗ
        запроса пароля — а именно эндпоинт логина Instagram и режет по 429.
        Ошибки тут не критичны: файловая сессия всё равно остаётся.
        """
        try:
            jar = engine.session_cookies() if hasattr(engine, "session_cookies") else {}
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] не прочитались cookies движка: %s",
                      acc.get("username"), exc)
            return
        sid = (jar.get("sessionid") or "").strip()
        ds = (jar.get("ds_user_id") or "").strip()
        if not (sid and ds):
            return
        try:
            import json as _json
            fields = {"cookies": _json.dumps(jar), "auth_mode": "cookies"}
            # uuids устройства сохраняем вместе с куками: при следующем
            # входе подставим те же phone_id/uuid/advertising_id, и
            # Instagram не увидит «новое устройство» (challenge_required).
            uuids = getattr(engine, "uuids", None)
            if uuids and getattr(engine, "_uuids_dirty", False):
                from . import device as _dev
                fields["uuids"] = _dev.dump(uuids)
            self.store.update_account(acc["id"], **fields)
            log.debug("[%s] сессия сохранена в базу%s",
                      acc.get("username"),
                      " (uuids тоже)" if "uuids" in fields else "")
            if "uuids" in fields:
                engine._uuids_dirty = False
        except Exception as exc:  # noqa: BLE001
            log.debug("сессия в базу не легла: %s", exc)

    def _config_for(self, job: dict | None) -> dict | None:
        """Return the SQLite config loaded for this job, without shared state."""
        row = job or {}
        if "_config" in row:
            return row.get("_config")
        config_id = int(row.get("config_id") or 0)
        return self.store.config(config_id)

    def _preset_for(self, job: dict | None) -> dict | None:
        """Return the SQLite preset selected by this job's own preset_id."""
        row = job or {}
        if "_preset" in row:
            return row.get("_preset")
        preset_id = int(row.get("preset_id") or 0)
        return self.store.preset(preset_id)

    def schedule_batch(self, account_ids: list[int] | None = None,
                       creative_ids: list[int] | None = None,
                       size: int | None = None,
                       preset_id: int | None = None,
                       force_now: bool = False,
                       task_id: int | None = None,
                       config_id: int | None = None,
                       intro_creative_ids: list[int] | None = None,
                       intro_key: str = "") -> dict:
        """
        Пачка: каждому аккаунту по N видиков, аккаунты идут по очереди.

        Режимы раздачи креативов:
          unique  — каждому аккаунту свои, без пересечений (безопаснее)
          shared  — все аккаунты получают один и тот же набор
          random  — случайные N для каждого
        """
        # Resolve configuration and preset from the IDs supplied for this
        # launch. No mutable Runner-wide context is consulted.
        cid = int(config_id or 0)
        cfg = self.store.config(cid) if cid else None
        if cid and cfg is None:
            return {"created": 0,
                    "reason": f"конфигурация #{cid} не найдена"}
        pid = int(preset_id or (cfg or {}).get("preset_id") or 0)
        pr = self.store.preset(pid) if pid else None

        candidates = [a for a in self.store.accounts()
                      if (not account_ids or a["id"] in account_ids)]
        accounts, blocked_accounts = partition_runnable_accounts(
            candidates, allow_network_cooldown=force_now, store=self.store)
        pool = [c for c in self.store.creatives() if c["enabled"]]
        if creative_ids:
            pool = [c for c in pool if c["id"] in creative_ids]
        pool.sort(key=lambda c: c["created_at"])

        # Intro creatives are kept outside the ordinary enabled pool and are
        # explicitly passed by a preset launch. Empty/invalid intro input is
        # deliberately a no-op: the main media plan remains unchanged.
        intro_pool: list[dict] = []
        if (pr and int(pid or 0) > 0 and intro_key and intro_creative_ids
                and presets.flag_is_on(pr.get("intro_on"))
                and presets.publication_format(pr) == "reels"):
            intro_seen: set[int] = set()
            for raw_id in intro_creative_ids:
                try:
                    intro_id = int(raw_id)
                except (TypeError, ValueError):
                    continue
                if intro_id <= 0 or intro_id in intro_seen:
                    continue
                intro_seen.add(intro_id)
                creative = self.store.creative(intro_id)
                if not creative:
                    continue
                try:
                    source = Path(str(creative.get("path") or "")).expanduser()
                    if source.is_file() and source.suffix.lower() in VIDEO_EXT:
                        intro_pool.append(creative)
                except OSError:
                    continue

        if not accounts:
            return {"created": 0,
                    "reason": "нет аккаунтов, готовых к запуску",
                    "account_issues": blocked_accounts[:20]}
        if not pool:
            return {"created": 0, "reason": "нет креативов"}

        # --- ПРОКСИ: без него залив не начинаем ---
        # Если в конфигурации выбран пул, но живых адресов нет, выходить
        # в сеть с домашнего IP нельзя: это подставит все аккаунты разом.
        # Раньше здесь ничего не проверялось, движок получал proxy_dsn=None
        # и молча ходил напрямую.
        if cfg:
            prx = self.assign_proxies(cfg, accounts)
            if not prx["ok"]:
                msg = f"залив отменён: {prx['reason']}"
                self.store.log(None, "error", msg)
                self._queue_note(msg)
                return {"created": 0, "reason": prx["reason"],
                        "proxy_error": True}

        mode = self.store.setting("batch_creative_mode", "unique")
        # «Как раздавать видео на пачку» — главный выбор в GUI.
        pick = self.store.setting("creative_pick", "unique")

        # --- приоритет пресета над глобальными полями ---
        # Если запуск идёт по пресету, его настройки главнее старых
        # глобальных (вкладки «Залив»/«Настройки»). Иначе пресет,
        # где явно сказано «случайный порядок», лился бы по алфавиту.
        if pr:
            if _int_flag(pr.get("shuffle_files")):
                pool = list(pool)
                random.shuffle(pool)
            pick = "unique"   # пресет всегда раздаёт разные ролики
            if not size:
                size = int(pr.get("posts_per_acc") or 0) or None
        requested_posts = int(size or 0)
        # --- ПАУЗА МЕЖДУ ПОСТАМИ ВНУТРИ ПАЧКИ ---
        # Приоритет: пресет → глобальная настройка → дефолт.
        #
        # Раньше бралось только из глобальных batch_gap_seconds (45 с),
        # и пауза из пресета (pause_min/pause_max) игнорировалась: при
        # 20 заданиях на аккаунт они уходили почти подряд, раз в 45 секунд.
        # Instagram такое читает как бота.
        gap = self.store.sint("batch_gap_seconds", 45)
        jitter = self.store.sint("batch_gap_jitter", 20)
        acc_gap = self.store.sint("batch_account_gap_seconds", 120)
        if pr:
            p_min = int(pr.get("pause_min") or 0)
            p_max = int(pr.get("pause_max") or 0)
            if p_max > 0:
                # pause_min/max в пресете — в секундах; разброс = max-min
                gap = max(1, p_min)
                jitter = max(0, p_max - p_min)
                if jitter == 0:
                    jitter = 1          # чтобы не было строго одинаковых сдвигов
        skip_dup = self.store.sbool("skip_duplicate_creative")

        # Не удаляем чужие ожидающие задания: у каждого аккаунта должна
        # оставаться одна очередь/одна batch-job, а повторы блокирует add_job.
        created, total_posts, plan, warnings = 0, 0, [], []
        if force_now:
            kept_pauses = [item.get("username") or f"#{item.get('id')}"
                           for item in blocked_accounts
                           if item.get("status") == "cooldown"]
            if kept_pauses:
                warnings.append(
                    "оставлены паузы Instagram/неизвестной природы: "
                    + ", ".join(kept_pauses[:8]))
        # ═══ РУЧНОЙ ЗАПУСК: СНЯТЬ СЕТЕВЫЕ ПАУЗЫ ═══
        # force_now = «Запустить сейчас (без ожидания)». Пользователь
        # нажал кнопку — значит ждать назначенное время и отсиживать
        # паузу после вчерашнего отказа прокси ему не нужно.
        #
        # Снимаем только паузы с явными сетевыми/прокси/parse-признаками.
        # Паузы после THROTTLE/LOGIN_DELAY/CHALLENGE — решение Instagram,
        # их обход кнопкой был бы прямым путём к бану; такие аккаунты
        # остаются в паузе, и это видно в ответе (kept) и в логе.
        if force_now:
            try:
                res = self.store.reset_cooldowns(
                    [a["id"] for a in accounts],
                    reason="ручной запуск «сейчас»")
                if res["cleared"]:
                    warnings.append(
                        f"сняты сетевые паузы: {len(res['cleared'])} "
                        f"аккаунт(ов)")
                    self.store.log(
                        None, "info",
                        "ручной запуск: снял паузы после сетевых ошибок у "
                        + ", ".join(res["cleared"][:8]))
                if res["kept"]:
                    warnings.append(
                        f"оставлены паузы Instagram (снимать нельзя): "
                        + ", ".join(res["kept"][:8]))
                    self.store.log(
                        None, "warn",
                        "ручной запуск: у "
                        f"{len(res['kept'])} аккаунт(ов) пауза от "
                        "Instagram — оставил как есть, обход паузы = бан")
            except Exception as exc:  # noqa: BLE001
                log.warning("сброс пауз перед ручным запуском: %s", exc)

        cursor = time.time() + 5
        # Сколько аккаунтов льём одновременно. Аккаунты запускаются ВОЛНАМИ:
        # первые N стартуют вместе, следующая N — когда эти закончили.
        # Раньше они шли строго друг за другом и параллельность не работала.
        parallel = max(1, self.store.sint("concurrency", 2))
        wave = 0
        wave_span = 0.0

        for pos, acc in enumerate(accounts):
            n = size if size else self.batch_size(acc)
            intro_creative_id = 0

            # что уже залито на этот аккаунт — не повторяем
            done_ids = set()
            if skip_dup:
                done_ids = {
                    cid for j in self.store.jobs(limit=5000)
                    if j["account_id"] == acc["id"]
                    and j["status"] in ("published", "pending", "running")
                    for cid in self.store.job_creative_ids(j)
                }

            if pick == "same":
                # Режим тестов: ОДИН ролик на все N постов. Файл не трогаем.
                picks = [pool[0]] * n if pool else []
            elif mode == "shared":
                # ═══ П.3: ЧЕРЕДОВАНИЕ, А НЕ БЛОКИ ═══
                # Раньше здесь стояло pool[:n] — первые n постов получали
                # ОДИН И ТОТ ЖЕ файл. На живом прогоне это дало
                # «1127(1).mp4» семь раз подряд, потом «1127(2).mp4»
                # семь раз подряд. KODA так не делает.
                picks = _shuffle_cycle(pool, n) if pool else []
            elif mode == "random":
                avail = [c for c in pool if c["id"] not in done_ids]
                # random.sample не повторяет внутри выборки, но на стыке
                # циклов даёт «два раза подряд». _shuffle_cycle это чинит.
                picks = (_shuffle_cycle(avail, n) if avail
                         else _shuffle_cycle(pool, n))
            elif pick == "rotate":
                # По кругу: каждый пост берёт следующий ролик, потом — снова первый.
                # Круг тоже перемешиваем, иначе порядок 1→2→3 повторяется
                # из пачки в пачку и читается как шаблон.
                picks = _shuffle_cycle(pool, n) if pool else []
            else:  # unique
                # «Уникальные» = не повторяются ВНУТРИ этого аккаунта.
                # Между аккаунтами ролик повторять можно и нужно: иначе
                # библиотека из 3 роликов не покрывает 4 аккаунта по 20.
                #
                # Если файлов меньше, чем публикаций, берём случайный
                # исходник С ВОЗВРАТОМ: каждый пост получает свой файл,
                # а уникальность обеспечивает FFmpeg (каждая копия —
                # отдельный файл с другим SHA-256).
                base = [c for c in pool if c["id"] not in done_ids] or list(pool)
                # перемешиваем базу: иначе «первые n без повторов» — это
                # всегда один и тот же порядок файлов
                base = list(base)
                random.shuffle(base)
                picks = base[:n]
                if len(picks) < n:
                    short = n - len(picks)
                    if len(base) == 1:
                        picks.extend([base[0]] * short)
                    else:
                        # РАВНОМЕРНАЯ РОТАЦИЯ (shuffle-cycle): проходим все
                        # ролики папки по одному разу, затем перетасовываем
                        # заново. Раньше здесь стоял random.choice с
                        # исключением только предыдущего — на 3 файлах это
                        # давало «1127(1).mp4» три раза подряд.
                        picks.extend(_shuffle_cycle(base, short, picks))
                    warnings.append(
                        f"{acc['username']}: в библиотеке {len(base)} роликов "
                        f"на {n} публикаций — добираю с возвратом, "
                        f"уникальность даст FFmpeg")

            if intro_pool and pid and intro_key:
                try:
                    intro_done = self.store.preset_intro_published(
                        int(acc["id"]), int(pid), intro_key)
                except Exception as exc:  # noqa: BLE001
                    # Fail closed: if profile history cannot be read, don't
                    # risk publishing a duplicate intro.
                    intro_done = True
                    log.warning("не прочитана отметка интро для аккаунта %s: %s",
                                acc.get("username") or acc["id"], exc)
                if intro_done:
                    warnings.append(
                        f"{acc['username']}: интро уже опубликовано — пропускаю")
                else:
                    main_ids = {int(c["id"]) for c in picks}
                    intro_candidates = [
                        c for c in intro_pool
                        if int(c["id"]) not in main_ids
                        and int(c["id"]) not in done_ids]
                    if not intro_candidates:
                        intro_candidates = [c for c in intro_pool
                                            if int(c["id"]) not in main_ids]
                    if not intro_candidates:
                        intro_candidates = list(intro_pool)
                    intro = random.choice(intro_candidates)
                    intro_creative_id = int(intro["id"])
                    picks = [intro] + picks

            # ГЛАВНАЯ ЗАЩИТА ОТ БАНА: дневной лимит.
            # Раньше пачка лила сколько задано, лимит игнорировался —
            # аккаунты и улетали в бан на 2-3 десятке за день.
            limit = self._daily_limit(
                acc, preset=pr, requested_posts=requested_posts)
            # The configured count describes the main folder; a requested
            # intro is one additional publication before those main items.
            if intro_creative_id:
                limit += 1
            done_today = self.store.published_since(
                acc["id"], self._day_start())
            left_today = max(0, limit - done_today)
            if left_today <= 0:
                warnings.append(
                    f"{acc['username']}: дневной лимит {limit} уже залит "
                    f"сегодня — пропускаю, чтобы не забанили")
                plan.append({"account": acc["username"], "videos": 0,
                             "start": cursor, "engine": "api",
                             "wave": wave + 1, "skipped": "дневной лимит"})
                continue
            if len(picks) > left_today:
                warnings.append(
                    f"{acc['username']}: просили {len(picks)}, но за сегодня "
                    f"можно ещё {left_today} (лимит {limit}) — режу пачку")
                picks = picks[:left_today]

            if not picks:
                warnings.append(f"{acc['username']}: нечего лить")
                continue

            # Один job на аккаунт: ordered creative_ids задаёт публикации,
            # а воркер выполнит весь цикл на одной подтверждённой сессии.
            ids = [int(creative["id"]) for creative in picks]
            when = time.time() if force_now else cursor
            jid = self.store.add_job(
                acc["id"], ids[0], when, preset_id=pid,
                task_id=int(task_id or 0), config_id=cid,
                force_now=force_now, creative_ids=ids,
                total_count=len(ids),
                intro_creative_id=intro_creative_id,
                intro_key=intro_key if intro_creative_id else "")
            if jid:
                created += 1
                total_posts += len(ids)
            else:
                warnings.append(
                    f"{acc['username']}: задание уже существует или креатив удалён")

            plan.append({"account": acc["username"], "videos": len(ids),
                         "jobs": 1 if jid else 0, "start": when,
                         "engine": "api", "wave": wave + 1})

            # Следующая волна планируется после оценочного времени цикла,
            # но публикации внутри текущего цикла идут только по одному job.
            if pr:
                pmin = max(0, int(pr.get("pause_min") or 0))
                pmax = max(pmin, int(pr.get("pause_max") or pmin))
                cycle_span = max(0, len(ids) - 1) * pmax
            else:
                cycle_span = max(0, len(ids) - 1) * (gap + max(0, jitter))
            wave_span = max(wave_span, float(cycle_span))
            at_wave_end = ((pos + 1) % parallel == 0) or (pos == len(accounts) - 1)
            if at_wave_end:
                cursor += wave_span + acc_gap
                wave += 1
                wave_span = 0.0

        return {"created": created, "total_posts": total_posts,
                "jobs_per_account": 1, "mode": mode, "plan": plan,
                "account_issues": blocked_accounts[:20],
                "warnings": warnings, "parallel": parallel,
                "waves": wave, "finish_estimate": cursor,
                "needed_creatives": (len(accounts) * (size or self.store.sint("batch_size", 20))
                                     if mode == "unique" else None)}

    # ---------- прокси из конфигурации ----------

    def assign_proxies(self, cfg: dict, accounts: list[dict]) -> dict:
        """
        Раздаёт аккаунтам прокси ИЗ ПУЛА КОНФИГУРАЦИИ перед заливом.

        Зачем это нужно. До сих пор прокси попадал в движок только через
        `accounts.proxy_id` (JOIN в store.account()). Конфигурация же
        хранит свой пул в `proxy_list_id` и НИКОГДА не проставляла
        proxy_id аккаунтам: привязка существовала лишь в ручном маршруте
        /api/proxy9/assign.

        Итог: в логе старт писал «прокси: nice», а движок получал
        proxy_dsn = None и выходил в сеть с ДОМАШНЕГО IP. Для массового
        залива это прямой путь к бану всех аккаунтов разом.

        Возвращает {"ok": bool, "assigned": int, "reason": str,
                    "map": {account_id: dsn}}.
        """
        source = (cfg.get("proxy_source") or "list")
        if source != "list":
            # 9proxy: адреса заказываются отдельно, здесь не трогаем
            return {"ok": True, "assigned": 0, "reason": "источник 9proxy",
                    "map": {}}

        plist_id = int(cfg.get("proxy_list_id") or 0)
        if not plist_id:
            return {"ok": False, "assigned": 0,
                    "reason": "в конфигурации не выбран список прокси",
                    "map": {}}

        pool = [p for p in self.store.proxies(only_enabled=True)
                if int(p.get("list_id") or 0) == plist_id
                and (p.get("dsn") or "").strip()]
        pool = proxies.unique_proxy_pool(pool)
        if not pool:
            return {"ok": False, "assigned": 0,
                    "reason": f"в пуле прокси #{plist_id} нет ни одного "
                              f"рабочего адреса", "map": {}}

        if self.store.sbool("proxy_shuffle") or _int_flag(cfg.get("proxy_shuffle")):
            pool = list(pool)
            random.shuffle(pool)

        # сколько аккаунтов можно повесить на один прокси
        per_proxy = max(1, int(cfg.get("accs_per_proxy") or 1))
        assigned: dict[int, str] = {}
        for i, acc in enumerate(accounts):
            px = pool[(i // per_proxy) % len(pool)]
            assigned[acc["id"]] = px["dsn"]
            if acc.get("proxy_id") != px["id"]:
                self.store.update_account(acc["id"], proxy_id=px["id"])
            acc["proxy_id"] = px["id"]
            acc["proxy_dsn"] = px["dsn"]
            acc["proxy_name"] = px.get("name") or ""
            acc["proxy_ip"] = px.get("last_ip") or ""

        self.store.log(None, "info",
                       f"прокси: выдано {len(assigned)} аккаунтам из пула "
                       f"#{plist_id} ({len(pool)} адресов, "
                       f"{per_proxy} акк./адрес)")
        return {"ok": True, "assigned": len(assigned), "reason": "",
                "map": assigned}

    def schedule_all(self, task_id: int | None = None,
                     config_id: int | None = None,
                     preset_id: int | None = None) -> dict:
        """Legacy single-post scheduler with explicit optional run IDs."""
        cid = int(config_id or 0)
        cfg = self.store.config(cid) if cid else None
        if cid and cfg is None:
            return {"created": 0,
                    "reason": f"конфигурация #{cid} не найдена"}
        pid = int(preset_id or (cfg or {}).get("preset_id") or 0)
        preset = self.store.preset(pid) if pid else None
        tid = int(task_id or 0)
        accounts, _blocked_accounts = partition_runnable_accounts(
            self.store.accounts(), store=self.store)
        creatives = [c for c in self.store.creatives() if c["enabled"]]
        if not accounts or not creatives:
            return {"created": 0, "reason": "нет аккаунтов или креативов"}

        created = 0
        gap = self.store.sint("min_gap_minutes", 90)
        jitter = self.store.sint("jitter_minutes", 40)
        tz = get_timezone(self.store.setting("timezone", DEFAULT_TZ))
        start_hour = self.store.sint("active_from", 9)

        for acc in accounts:
            limit = self._daily_limit(acc, preset=preset)
            done = self.store.published_since(acc["id"], self._day_start())
            slots = max(0, limit - done)
            base = datetime.now(tz).replace(
                hour=start_hour, minute=random.randint(0, 50),
                second=0, microsecond=0)
            if base.timestamp() < time.time():
                base = datetime.now(tz) + timedelta(minutes=random.randint(5, 30))
            offset = 0
            for creative in creatives:
                if slots <= 0:
                    break
                when = base + timedelta(minutes=offset)
                if self.store.add_job(acc["id"], creative["id"],
                                      when.timestamp(), preset_id=pid,
                                      task_id=tid, config_id=cid):
                    created += 1
                    slots -= 1
                    offset += gap + random.randint(0, max(1, jitter))

        self.store.log(None, "info", f"создано заданий: {created}")
        return {"created": created}

    # ---------- подготовка ----------

    def caption_diagnostics(self, preset: dict | None) -> str:
        """
        Одна строка «что у нас с подписью и тегами» — в лог при старте.

        Раньше понять, почему в посте нет текста, можно было только
        открыв базу: в логе было «подпись · 0 симв.» и всё. Теперь при
        старте залива печатается, откуда берутся подпись и теги.
        """
        if not preset:
            return "подпись: пресет не выбран — текст из карточки ролика"
        text = preset.get("caption") or ""
        cap_on = bool(_int_flag(preset.get("caption_on")))
        n_lines = len([ln for ln in text.splitlines() if ln.strip()])
        has_tags = "{tags}" in text or "{tagset}" in text
        try:
            pool, src = tagbank.preset_tag_pool(self.store, preset)
        except Exception as exc:  # noqa: BLE001
            pool, src = [], f"ошибка чтения банка: {exc}"
        pool_n = len(pool)
        if not cap_on and not pool_n:
            return ("подпись: выключена и тегов нет — посты уйдут без "
                    "подписи (включи «Подпись» в пресете)")
        bits = [f"подпись: {'вкл' if cap_on else 'выкл'}, "
                f"строк {n_lines}, симв. {len(text)}"]
        if has_tags:
            bits.append("{tags} в шаблоне")
        bits.append(f"тегов в пуле {pool_n}" + (f" ({src})" if src else ""))
        if cap_on and not text.strip() and not pool_n:
            bits.append("⚠ пусто и там и там — пост выйдет без подписи")
        return " · ".join(bits)

    def _apply_tags(self, caption: str, acc: dict, settings: dict,
                    preset: dict | None = None) -> str:
        """
        Подставляет теги вместо {tags} в подписи.

        Источник тегов (единый для превью и залива — tagbank.preset_tag_pool):
          1. загруженный в пресет файл тегов;
          2. поле хэштегов пресета;
          3. банк наборов tagsets пресета (и старый общий, если пусто).

        Берём СЛУЧАЙНЫЕ N тегов из пула (N — из настройки количества,
        по умолчанию 4–6) и вставляем через пробел на место {tags}.

        Раньше здесь брался НАБОР ЦЕЛИКОМ из тегового банка, а {tags} к
        этому моменту уже был заменён пустой строкой в captions.macros()
        — поэтому в логе появлялось «подпись · 130 симв.» без единого тега.

        ВТОРАЯ причина «подпись · 0 симв.»: здесь стоял ранний выход
        `if not caption: return caption`. Если у пресета заполнены ТОЛЬКО
        теги (основного текста нет — самый обычный случай), функция
        возвращала пустую строку, и пост уходил без подписи вообще.
        Теперь пустой текст — это нормальный вход: собираем подпись из
        одних тегов.
        """

        def sbool(key: str, default: str = "0") -> bool:
            return str(settings.get(key, default)).strip().lower() in (
                "1", "true", "yes", "on")

        def opt(pkey: str, gkey: str, default):
            if preset and preset.get(pkey) not in (None, ""):
                return preset.get(pkey)
            return settings.get(gkey, default)

        # Пул собираем ВСЕГДА: даже если тумблер банка выключен, у пресета
        # может быть файл тегов, и {tags} обязан заполниться, а не исчезнуть.
        pool, src = tagbank.preset_tag_pool(self.store, preset)
        if acc.get("hashtags"):
            pool = tagbank.pool_from_sources(pool, acc.get("hashtags"))

        tags_on = str(opt("tags_on", "tagbank_enabled", "1")).strip().lower() in (
            "1", "true", "yes", "on")

        if not pool:
            # Не «тихий сбой»: если в подписи есть {tags}, а тегов нет —
            # это надо видеть. И уж точно нельзя отправлять в пост сырой
            # текст «{tags}»: Instagram покажет его как есть.
            if tagbank.has_macro(caption):
                self.store.log(
                    acc.get("id"), "warn",
                    "теги: {tags} в подписи, но пул пуст — загрузи файл "
                    "тегов в пресет или добавь хэштеги")
                caption = (caption.replace("{tags}", "")
                                  .replace("{tagset}", "")
                                  .replace("{phrase}", ""))
            return captions.combine(captions.clean(caption),
                                    acc.get("hashtags", ""))

        # Сколько тегов брать: настройка пресета → глобальная → 4–6
        tmin = int(opt("tags_count_min", "tagbank_count_min", 0) or 0)
        tmax = int(opt("tags_count_max", "tagbank_count_max", 0) or 0)
        if not tmin and not tmax:
            # старое поле «сколько тегов» (одно число)
            one = int(opt("tags_count", "tagbank_count", 0) or 0)
            if one > 0:
                tmin = tmax = one
        if not tmin:
            tmin = tagbank.DEFAULT_TAGS_MIN
        if not tmax:
            tmax = tagbank.DEFAULT_TAGS_MAX
        if tmax < tmin:
            tmax = tmin

        tag_line = tagbank.caption_tags(caption, pool, count_min=tmin,
                                        count_max=tmax)

        # Если в подписи есть место под теги — ставим ровно туда.
        if tagbank.has_macro(caption) and tags_on:
            out = tagbank.fill_tags_macro(caption, tag_line)
            # {phrase} без набора заполняем пустым (фраза — из банка)
            out = out.replace("{phrase}", "")
            self.store.log(
                acc.get("id"), "info",
                f"теги: {len(tag_line.split())} шт"
                + (f" · источник: {src}" if src else ""))
            return captions.clean(out)

        if not tags_on:
            # Теги выключены пользователем — макрос всё равно убираем,
            # иначе в подписи останется литерал «{tags}».
            if tagbank.has_macro(caption):
                caption = (caption.replace("{tags}", "")
                                  .replace("{tagset}", "")
                                  .replace("{phrase}", ""))
            return captions.combine(captions.clean(caption),
                                    acc.get("hashtags", ""))

        # Места в подписи нет — дописываем теги в конец (прежнее поведение),
        # но теперь ещё и уважаем настройку количества.
        #
        # Если основного текста нет (пресет с ОДНИМИ тегами), подпись
        # состоит только из строки тегов — без ведущих пустых переносов.
        out = f"{caption.strip()}\n\n{tag_line}" if caption.strip() else tag_line
        self.store.log(
            acc.get("id"), "info",
            f"теги: {len(tag_line.split())} шт (дописаны в конец)"
            + (f" · источник: {src}" if src else ""))
        return captions.clean(out)

    def _prepare(self, creative: dict, account: dict,
                 job_id: int | None = None,
                 preset: dict | None = None,
                 idx: int = 0, should_stop=None) -> tuple[Path, Path | None]:
        """
        Готовит файл к заливке.

        Порядок: исходник из папки пресета -> временная копия ->
        уникализация (если включена В ПРЕСЕТЕ или в настройках) ->
        проверка -> обложка из папки обложек пресета.
        Оригинал на диске не трогается никогда.
        """
        src = Path(creative["path"])
        if self._ctx_get("_temp_render_paths") is None:
            self._ctx_set("_temp_render_paths", [])
        if not isinstance(self._ctx_get("_render_asset_context"), dict):
            self._ctx_set("_render_asset_context", {
                "preset": dict(preset or {}), "render_result": None,
                "bg_path": None, "overlay_path": None, "cover_source": None,
                "reserved_assets": {}, "delete_on_success": set(),
            })
        if not src.exists():
            raise FileNotFoundError(f"нет файла {src}")
        # Строгий фильтр по КОНЕЧНОМУ расширению. Имя креатива приходит из
        # папки/библиотеки и в общем случае может быть любым: файл
        # `clip.mp4.jpg` — это картинка, и в конвейер видео он не попадает.
        # Именно такие файлы и приводили к «залили не то».
        if src.suffix.lower() not in VIDEO_EXT:
            raise media.MediaError(
                f"файл не видео: {src.name} ({src.suffix.lower() or 'без расширения'})")

        # Уникализация: тумблер пресета главнее глобальной настройки.
        # Если пресет явно сказал «включить» — включаем даже при
        # выключенной глобальной настройке.
        uniq_on = self.store.sbool("uniqueizer_enabled")
        if preset is not None:
            uniq_on = bool(_int_flag(preset.get("uniq_on")))

        # Режим и тумблеры уникализации: пресет главнее глобальных.
        def uopt(pkey: str, gkey: str, default):
            if preset and preset.get(pkey) not in (None, ""):
                return preset.get(pkey)
            return self.store.setting(gkey, default)

        def uflag(pkey: str, gkey: str) -> bool:
            return str(uopt(pkey, gkey, "1")).strip().lower() in (
                "1", "true", "yes", "on")

        uniq_mode = str(uopt("uniq_mode", "uniqueizer_mode", "builtin"))
        uniq_meta = uflag("uniq_meta", "uniq_meta")
        uniq_noise = uflag("uniq_noise", "uniq_noise")
        uniq_color = uflag("uniq_color", "uniq_color")

        # Платформа нужна уже здесь: от неё зависит имя файла.
        is_ios = (str(account.get("platform") or "ios").strip().lower()
                  == "ios")

        # ═══ П.3: ИМЯ ФАЙЛА ДЛЯ iOS — БЕЗ ПРЕФИКСА ЗАДАЧИ ═══
        # Один исходник уникализируется N раз, и копиям нужно РАЗНОЕ имя,
        # иначе они затирают друг друга на диске. Раньше это решалось
        # префиксом "j{job_id}_" — и он же уходил в Instagram: на живой
        # сессии файл загружался как «j93_IMG_6346.mp4». В KODA имя
        # чистое: IMG_6346.mp4 / trim.UUID.MOV.
        #
        # Решение: для iOS префикса нет вовсе (уникальность даёт само
        # случайное IMG_NNNN), для остальных платформ прежний j<id>_.
        stamp = "" if is_ios else (f"j{job_id}_" if job_id else "")

        # ── ИМЯ ВЫХОДНОГО ФАЙЛА ──
        # Для iPhone — нативное имя камеры (IMG_1234.mp4), НОВОЕ на каждую
        # публикацию и не связанное ни с исходником, ни с хешем. Раньше все
        # копии получали один и тот же хвост «<исходник>_uniq_<время>»:
        # различался только префикс задачи (j95_ / j99_), а сам маркер
        # «_uniq_» и имя исходного ролика уходили в метаданные файла.
        if is_ios:
            out_name = uniqueizer.native_ios_name("ios", ".mp4")
        else:
            out_name = f"{src.stem}.mp4"

        # --- FFmpeg-пайплайн под единым переключателем uniq_on ---
        # При ошибке рендера сохраняем прежний uniqueizer как безопасный
        # fallback и пишем причину в лог, не останавливая всё задание.
        # Все слои FFmpeg подчиняются единому видимому master-тумблеру
        # uniq_on. deep_uniq оставлен только для совместимости данных.
        deep_on = bool(preset is not None and uniq_on and
                       uniq_mode == "builtin")
        video = None
        status = ""
        # Подложка/оверлей выбираются один раз на ролик. Их удаление
        # откладывается до завершения возможных повторных рендеров.
        bg_path = None
        ov_path = None
        deep_result = None
        if deep_on:
            from . import deep_unique as dq
            bg_folder = str((preset or {}).get("bg_folder") or "").strip()
            bg_on = bool(_int_flag((preset or {}).get("bg_on")))
            if bg_folder and bg_on:
                bg_dir = Path(bg_folder).expanduser()
                if bg_dir.is_dir():
                    cands = sorted(
                        p for p in bg_dir.iterdir()
                        if p.is_file() and not p.is_symlink()
                        and p.suffix.lower() in IMAGE_EXT)
                    if cands:
                        reserve_bg = bool(
                            _int_flag((preset or {}).get("delete_bg_used"))
                            and self._ctx_get("_asset_scope_active"))
                        if reserve_bg:
                            candidates = list(cands)
                            random.shuffle(candidates)
                            for candidate in candidates:
                                if self._reserve_publication_asset(
                                        candidate, "фон"):
                                    bg_path = candidate
                                    break
                        else:
                            bg_path = random.choice(cands)
            out = self.work_dir / f"{stamp}{out_name}"
            self._track_temp_copy(out)
            # оверлей: случайный файл из папки (статические параметры
            # берутся из пресета и НЕ рандомизируются)
            ov_folder = str((preset or {}).get("overlay_folder") or "").strip()
            ov_on = bool(_int_flag((preset or {}).get("overlay_on")))
            if ov_folder and ov_on:
                ov_dir = Path(ov_folder).expanduser()
                if ov_dir.is_dir():
                    # Поддерживаем регистр расширения, весь набор картинок
                    # и видео; выбор делается из файлов, не каталогов.
                    cands = sorted(
                        p for p in ov_dir.iterdir()
                        if p.is_file() and not p.is_symlink()
                        and p.suffix.lower() in (IMAGE_EXT | VIDEO_EXT))
                    if cands:
                        reserve_overlay = bool(
                            _int_flag((preset or {}).get("delete_overlay_used"))
                            and self._ctx_get("_asset_scope_active"))
                        if reserve_overlay:
                            candidates = list(cands)
                            random.shuffle(candidates)
                            for candidate in candidates:
                                if self._reserve_publication_asset(
                                        candidate, "оверлей"):
                                    ov_path = candidate
                                    break
                        else:
                            ov_path = random.choice(cands)
                    else:
                        self.step(f"оверлей включён, но в папке нет "
                                  f"картинок или видео: {ov_dir}", "uniq",
                                  "warn")
                else:
                    self.step(f"папка оверлеев не найдена: {ov_dir}",
                              "uniq", "warn")
            elif ov_on and not ov_folder:
                self.step("оверлей включён, но папка с оверлеями не выбрана",
                          "uniq", "warn")
            try:
                res = dq.process(src, out, bg_image=bg_path,
                                 overlay_file=ov_path,
                                 opts=_deep_opts(preset),
                                 should_stop=should_stop)
                if not isinstance(res, dict) or not res.get("ok"):
                    raise dq.DeepUniqError("FFmpeg не подтвердил успешный рендер")
                video, status = out, "deep"
                deep_result = res
                # в лог — какой именно файл лёг поверх и с какой
                # прозрачностью: иначе «оверлей исчез» не отличить от
                # «оверлей не выбрался»
                extra = ""
                if ov_path:
                    extra += f" · оверлей {ov_path.name}"
                if bg_path:
                    extra += f" · фон {bg_path.name}"
                self.step(
                    f"глубокий конвейер: {res['mode']}{extra}, "
                    f"CRF {res['crf']}, {res['seconds']}с", "uniq")
            except dq.DeepUniqCancelled as exc:
                raise EngineError(
                    "глубокий рендер остановлен пользователем",
                    ErrorKind.UNKNOWN, retryable=False, raw=exc,
                    short="рендер остановлен пользователем") from exc
            except Exception as exc:  # noqa: BLE001
                self.step(f"глубокий конвейер не собрался ({exc}) — "
                          f"откат на обычную уникализацию", "uniq", "warn")
                video = None

        if video is None:
            video, status = uniqueizer.process(
                src, self.work_dir, enabled=uniq_on, mode=uniq_mode,
                command=self.store.setting("uniqueizer_cmd", ""),
                plugin=self.store.setting("uniqueizer_plugin", ""),
                account=account["name"], stamp=stamp,
                platform="ios" if is_ios else "android",
                ios_name=is_ios,
                meta=uniq_meta, noise=uniq_noise, color=uniq_color,
                timeout=self.store.sint("uniqueizer_timeout", 900))
        self._track_temp_copy(video)
        if uniq_on:
            self.store.update_creative(creative["id"], uniq_path=str(video),
                                       uniq_status=status)

        # Перекодирование ВЫКЛЮЧЕНО по умолчанию: программа не должна
        # трогать видео, если её об этом не просили. Только проверка
        # и (если включено явно) уникализация.
        if self.store.sbool("normalize") and media.have_ffmpeg():
            norm = self.work_dir / f"{video.stem}_norm_{account['name']}.mp4"
            self._track_temp_copy(norm)
            if not norm.exists():
                try:
                    media.normalize(video, norm, {
                        "width": 1080, "height": 1920, "fps": 30,
                        "video_bitrate": "6M", "audio_bitrate": "128k",
                        "crf": 21, "pad_color": "black"})
                except media.MediaError as exc:
                    # перекодирование — вспомогательный шаг: если ffmpeg не
                    # справился, публикуем исходный файл, а причину пишем
                    # в лог задачи. Падать из-за этого всем заданием нельзя.
                    self.step(f"перекодирование пропущено: {exc}", "uniq")
                    norm = None
            if norm and norm.exists():
                video = norm

        try:
            media.validate(video, max_duration=90)
        except media.MediaError as exc:
            # битый файл: сообщаем понятно и уходим на следующий ролик
            self.step(f"ролик пропущен: {exc}", "uniq")
            raise

        # --- ОБЛОЖКА ---
        # Тумблер cover_enabled/cover_on управляет кастомной обложкой.
        # covers_per_acc=0 использует всю папку с round-robin ротацией;
        # N>0 ограничивает пул N наименее использованными файлами.
        # Выключатель обложек — оба поля: новое cover_enabled и старое
        # cover_on. Проверяли только cover_on, поэтому у пресетов, где
        # тумблер включён новым полем, обложка молча превращалась в кадр
        # из ролика, а папка обложек игнорировалась.
        cover_wanted = bool(preset and (
            _int_flag(preset.get("cover_enabled"))
            or _int_flag(preset.get("cover_on"))))
        cover = None
        cover_source = None
        if cover_wanted:
            from . import presets as pmod
            cv = None
            try:
                reserve_cover = bool(
                    _int_flag((preset or {}).get("delete_covers"))
                    and self._ctx_get("_asset_scope_active"))
                if reserve_cover:
                    cover_folder = str((preset or {}).get("cover_folder") or "")
                    candidates = [
                        row for row in pmod.folder_files(cover_folder, "covers")
                        if Path(row.get("path") or "").is_file()
                        and not Path(row.get("path") or "").is_symlink()]
                    while candidates:
                        cv = pmod.pick_cover(
                            self.store, preset, index=idx, covers=candidates)
                        if not cv:
                            break
                        candidate_path = Path(cv.get("path") or "")
                        if self._reserve_publication_asset(
                                candidate_path, "обложка"):
                            cover_source = candidate_path
                            break
                        candidate_key = _asset_registry_key(candidate_path)
                        candidates = [
                            row for row in candidates
                            if _asset_registry_key(row.get("path"))
                            != candidate_key]
                    else:
                        cv = None
                else:
                    cv = pmod.pick_cover(self.store, preset, index=idx)
            except Exception as exc:  # noqa: BLE001
                self.step(f"обложка не выбралась: {exc}", "uniq")
                cv = None
            if cv:
                try:
                    cp = Path(cv["path"])
                    if cover_source is None:
                        cover_source = cp
                    # Обложка — строго из папки обложек пресета и строго
                    # картинка. Если это ролик (кто-то положил .mp4 в
                    # cover_folder), молча уезжать на сервер нельзя.
                    if cp.exists() and cp.suffix.lower() in IMAGE_EXT:
                        # КАЖДАЯ копия проходит фото-уникализатор:
                        # 20 роликов одного аккаунта не должны получить
                        # одинаковый SHA-256 превью — Instagram видит
                        # такие превью как один и тот же файл.
                        from . import photo_uniqueizer as pu
                        # Отдельное имя на публикацию и повторную
                        # попытку: обложка всегда проходит uniqueizer,
                        # а файл предыдущего рендера не перезаписывается.
                        cover_nonce = uniqueizer.native_ios_name("ios", ".jpg")
                        dst = (self.work_dir /
                               f"{stamp}cover_{cover_nonce}")
                        self._track_temp_copy(dst)
                        try:
                            pu.uniqueize(cp, dst)
                            cover = dst
                            self.step(
                                f"обложка: {cp.name} → уникализирована "
                                f"({dst.stat().st_size // 1024} КБ)", "uniq")
                        except Exception as exc:  # noqa: BLE001
                            self.step(f"обложка не уникализировалась "
                                      f"({exc}) — беру как есть", "uniq")
                            cover = cp
                except Exception as exc:  # noqa: BLE001
                    log.debug("обложка не подготовлена, беру кадр видео: %s", exc)
                    cover = None
            if cover is None:
                self.step("обложка: своя не найдена — кадр из ролика "
                          "(ffmpeg)", "uniq")
        # Превью нужно только для браузерного движка (AdsPower).
        # Для API-движка это лишняя работа с файлом — не делаем.
        thumb = None
        if self.store.sbool("make_thumbnail"):
            # Кадр-превью — временный файл (data/tmp), а не папка работ:
            # он нужен одному посту и не должен копиться рядом с копиями.
            thumb = TMP_DIR / (
                f"{video.stem}_{video.stat().st_mtime_ns}_"
                f"{random.getrandbits(64):016x}.jpg")
            self._track_temp_copy(thumb)
            TMP_DIR.mkdir(parents=True, exist_ok=True)
            if not thumb.exists():
                try:
                    media.thumbnail(video, thumb, offset=1.0)
                except media.MediaError as exc:
                    log.debug("превью %s не создано: %s", video.name, exc)
                    thumb = None
            if thumb and not thumb.exists():
                thumb = None
        if cover:
            thumb = cover

        # --- ЗАЩИТА ОТ ПОВТОРНОГО ЗАЛИВА ОДНОЙ И ТОЙ ЖЕ КОПИИ ---
        # Считаем SHA-256 УЖЕ ГОТОВОГО файла (после FFmpeg-уникализации),
        # а не исходника и не по имени: из 3 исходных роликов делается 20
        # разных копий, и проверять надо именно их.
        #
        # Если хэш уже заливался на этот аккаунт — уникализируем ещё раз.
        # Так из 3 видео без остановки получаются все 20 публикаций, но
        # одна и та же копия дважды не уходит (Instagram это ловит).
        ready_hash = ""
        ready_phash = ""
        self._ready_hash = ""
        self._ready_phash = ""
        try:
            ready_hash = _sha256_file(video)
            ready_phash = _phash_file(video)
            login = account.get("username") or account.get("name") or ""
            for attempt in range(3):
                same_sha = self.store.ready_hash_used(login, ready_hash)
                # pHash ловит то, что SHA-256 пропускает: две разные
                # уникализации одного ролика — байты разные, картинка та же.
                same_look, dist = (False, 64)
                if ready_phash and not same_sha:
                    same_look, dist = self.store.ready_phash_duplicate(
                        login, ready_phash,
                        max_distance=PHASH_MAX_DISTANCE)
                if not same_sha and not same_look:
                    break
                reason = ("тот же файл (SHA-256)" if same_sha
                          else f"похожая картинка (pHash, {dist} бит)")
                self.step(
                    f"копия уже заливалась на этот аккаунт — {reason} — "
                    f"уникализирую заново ({attempt + 1}/3)", "uniq")
                # iOS: новой попытке — новое чистое нативное имя
                # (никаких "j93_r2_"), остальным — прежний префикс
                if is_ios:
                    stamp = ""
                else:
                    stamp = (f"j{job_id}_r{attempt + 1}_" if job_id
                             else f"r{attempt + 1}_")
                # При повторе гоним ТОТ ЖЕ глубокий конвейер, но с новым
                # seed: он рандомизирует угол, zoom, скорость и зерно,
                # поэтому вторая копия выходит заметно другой.
                video = None
                # A failed retry render falls back to the standard uniqueizer;
                # only the final successful render may mark assets as used.
                deep_result = None
                if deep_on and uniq_on and uniq_mode == "builtin":
                    from . import deep_unique as dq
                    out2 = self.work_dir / f"{stamp}{_retry_name(out_name)}"
                    self._track_temp_copy(out2)
                    try:
                        retry_result = dq.process(
                            src, out2, bg_image=bg_path, overlay_file=ov_path,
                            opts=_deep_opts(preset),
                            seed=int(time.time() * 1000) % 100000,
                            should_stop=(self._engine_stop_callback(job)
                                         if job else None))
                        if not isinstance(retry_result, dict) or not \
                                retry_result.get("ok"):
                            raise dq.DeepUniqError(
                                "FFmpeg не подтвердил успешный повторный рендер")
                        deep_result = retry_result
                        video, status = out2, "deep"
                    except dq.DeepUniqCancelled as exc:
                        raise EngineError(
                            "повторный глубокий рендер остановлен пользователем",
                            ErrorKind.UNKNOWN, retryable=False, raw=exc,
                            short="рендер остановлен пользователем") from exc
                    except Exception as exc:  # noqa: BLE001
                        self.step(f"повторный глубокий прогон не собрался "
                                  f"({exc}) — обычная уникализация", "uniq")
                        video = None
                if video is None:
                    video, status = uniqueizer.process(
                        src, self.work_dir, enabled=True, mode=uniq_mode,
                        command=self.store.setting("uniqueizer_cmd", ""),
                        plugin=self.store.setting("uniqueizer_plugin", ""),
                        account=account["name"], stamp=stamp,
                        meta=uniq_meta, noise=uniq_noise, color=uniq_color,
                        timeout=self.store.sint("uniqueizer_timeout", 900))
                self._track_temp_copy(video)
                ready_hash = _sha256_file(video)
                ready_phash = _phash_file(video)
            else:
                self.step("не смог получить новую копию — публикую как есть",
                          "uniq")
        except Exception as exc:  # noqa: BLE001
            # проверка хэшей — вспомогательная: если она упала, залив
            # продолжается, иначе одно исключение стопорило всю пачку
            self.step(f"проверка дублей пропущена: {exc}", "uniq")

        # Remember the final render inputs, but do not consume source assets
        # here. A successful FFmpeg render is not a successful publication;
        # deletion is queued only after configure_to_clips returns a complete
        # status/media identity acknowledgement in _post_one.
        render_context = self._ctx_get("_render_asset_context")
        if isinstance(render_context, dict):
            render_context.update({
                "render_result": deep_result,
                "bg_path": bg_path,
                "overlay_path": ov_path,
                "cover_source": cover_source,
            })

        if ready_hash:
            self._ready_hash = ready_hash
        if ready_phash:
            self._ready_phash = ready_phash
        return video, thumb

    # ---------- задание ----------

    # ---------- задание ----------

    def _process_job(self, job: dict) -> None:
        """Load immutable job context and process under its account lock."""
        job = dict(job)
        task_id = int(job.get("task_id") or 0)
        config_id = int(job.get("config_id") or 0)
        preset_id = int(job.get("preset_id") or 0)
        # The queue row is the source of truth. Read its config and preset
        # from SQLite here, at claim time, never from launch-thread globals.
        config = self.store.config(config_id)
        preset = self.store.preset(preset_id)
        job["_config"] = config
        job["_preset"] = preset

        local = self._ctx_local()
        missing = object()
        keys = ("_job_task_id", "_active_job_id", "_job_config", "_job_preset")
        previous = {key: getattr(local, key, missing) for key in keys}
        self._ctx_set("_job_task_id", task_id)
        self._ctx_set("_active_job_id", int(job.get("id") or 0))
        self._ctx_set("_job_config", config)
        self._ctx_set("_job_preset", preset)
        try:
            with self.store.task_context(task_id):
                with self._get_account_lock(int(job["account_id"])):
                    return self._process_job_locked_account(job)
        finally:
            for key, value in previous.items():
                if value is missing:
                    if hasattr(local, key):
                        delattr(local, key)
                else:
                    setattr(local, key, value)

    def _process_job_locked_account(self, job: dict) -> None:
        """Обработать задание. Если это первый ролик пачки — сразу всю пачку.

        Заходим на аккаунт ОДИН раз, льём все его ожидающие ролики и выходим.
        Так аккаунт не дёргается входом на каждый пост — это и по лимитам
        безопаснее, и в ленте видно одну строку на аккаунт, а не 20.
        """
        acc = self.store.account(job["account_id"])
        if not acc:
            self.store.finish_job(job["id"], "failed", error="нет аккаунта")
            return

        # --- ПРОКСИ ЗАКРЕПЛЯЕТСЯ ЗА АККАУНТОМ НА ВСЁ ВРЕМЯ РАБОТЫ ---
        # Реестр не даёт двум одновременно работающим потокам оказаться на
        # одном адресе. Держим прокси от входа до последней публикации
        # включительно: смена IP посреди пачки выглядит как переезд
        # аккаунта между странами и провоцирует чекпоинт.
        lease = proxies.LEASES
        config = self._config_for(job)
        leased = lease.claim(int(acc["id"]), self._lease_pool(acc, config),
                             per_proxy=self._lease_per_proxy(config),
                             prefer=acc.get("proxy_id"))
        if leased is not None and leased.get("dsn"):
            acc["proxy_dsn"] = leased["dsn"]
            acc["proxy_id"] = leased["id"]
            acc["proxy_name"] = leased.get("name") or ""
            acc["proxy_ip"] = leased.get("last_ip") or ""
        elif leased is None and acc.get("proxy_dsn"):
            # все адреса заняты и делить нельзя — ждём, а не дублируем IP
            self.store.step(acc["id"],
                            "ожидание: все прокси пула заняты другими "
                            "потоками", stage="proxy", level="warn",
                            job_id=job["id"])
            self.store.reschedule_job(
                int(job["id"]), time.time() + 60)
            with self._lock:
                self._busy.discard(acc["id"])
            return
        try:
            self._process_job_locked(job, acc)
        finally:
            if leased is not None:
                lease.release(int(acc["id"]))

    def _lease_pool(self, acc: dict,
                    config: dict | None = None) -> list[dict]:
        """
        Пул, из которого выдаётся прокси аккаунту.

        Берём список прокси активной конфигурации; если её нет — все
        включённые адреса. Пустой список означает «прокси не выдаём»
        (например, источник 9proxy: там адрес уже привязан к аккаунту).
        """
        cfg = config or {}
        plist_id = int(cfg.get("proxy_list_id") or 0)
        try:
            pool = self.store.proxies(only_enabled=True)
        except Exception as exc:  # noqa: BLE001
            log.warning("не удалось загрузить пул прокси: %s", exc)
            return []
        if plist_id:
            pool = [p for p in pool if int(p.get("list_id") or 0) == plist_id]
        return proxies.unique_proxy_pool(pool)

    def _lease_per_proxy(self, config: dict | None = None) -> int:
        """Сколько аккаунтов разрешено на один адрес в этой конфигурации."""
        cfg = config or {}
        try:
            return max(1, int(cfg.get("accs_per_proxy") or 1))
        except (TypeError, ValueError) as exc:
            log.debug("accs_per_proxy некорректен, использую 1: %s", exc)
            return 1

    def _process_job_locked(self, job: dict, acc: dict) -> None:
        """Тело _process_job: прокси уже закреплён за аккаунтом."""
        self._process_account_job_locked(job, acc)

    def _process_account_job_locked(self, job: dict, acc: dict) -> None:
        # Одна job уже содержит весь упорядоченный список N публикаций.
        # Нельзя дополнять её соседними legacy jobs: это нарушило бы
        # гарантию «одна очередь на аккаунт» и объединило разные запуски.
        jobs = [job]
        # Пачка этого входа — в поток-локальный контекст: _handle_error
        # сможет погасить её остаток при login_required/чекпоинте/бане
        # ДО планирования таймера задержки.
        self._batch_jobs = list(jobs)
        self._batch_aborted = False

        ok, reason = self.can_post(acc, job=job)
        if not ok:
            # ═══ П.5: ОТЛОЖЕННЫЙ СТАРТ НЕ СДВИГАЕТСЯ ═══
            # Раньше здесь безусловно писалось time.time() + 600, то есть
            # КАЖДЫЙ заход переносил старт ещё на 10 минут. Если очередь
            # опрашивается чаще, чем раз в 10 минут, задание не стартует
            # НИКОГДА — и в лог каждые 20 секунд уходит «отложенный старт
            # до 22:40 (через 275 с)» с растущим временем.
            #
            # Теперь: если отложенный старт уже назначен — не трогаем его.
            # Сдвигаем только если он в прошлом (то есть это первая
            # отсрочка по этой причине).
            cur_at = float(job.get("scheduled_at") or 0)
            now = time.time()
            deferred_at = now + 600 if cur_at <= now else cur_at
            if not self.store.reschedule_job(int(job["id"]), deferred_at):
                with self._lock:
                    self._busy.discard(acc["id"])
                return
            job["scheduled_at"] = deferred_at
            log.info("[%s] отложено до %s: %s", acc["name"],
                     _fmt_hm(job.get("scheduled_at") or now, self.store),
                     reason)
            self.store.step(acc["id"],
                            f"отложенный старт: {reason}", stage="wait",
                            level="warn", job_id=job["id"])
            with self._lock:
                self._busy.discard(acc["id"])
            return

        # Record the exact source/build copy only after the job is runnable,
        # and before creating an engine or making any network request.
        try:
            self.store.step(
                acc["id"], copy_identity_line(), stage="start",
                job_id=job.get("id"))
        except Exception as exc:  # noqa: BLE001
            log.debug("run-copy identity was not recorded: %s", exc)

        # ---- выбор пути по ТИПУ ПРЕСЕТА ----
        # Снайпер, Фарм и Массфолловинг идут через тот же воркер, тот же
        # прокси/TLS и свои логи по task_id — отличается только тело работы.
        preset = self._preset_for(job)
        ptype = (preset or {}).get("preset_type") or "content"
        if ptype in ("sniper", "farm", "follow"):
            self._run_scenario(acc, job, preset, ptype)
            return

        # One account job owns the complete N-publication cycle. Always keep
        # one engine/session from login through warmup, profile and last post;
        # the legacy batch_upload_mode="single" switch cannot split it.
        self._run_session(acc, jobs, claimed_id=job["id"])

    # ---------- сценарии: снайпер / фарм / массфолловинг ----------

    def _run_scenario(self, acc: dict, job: dict, preset: dict,
                      ptype: str) -> None:
        """Один прогон не-контентного сценария для одного аккаунта."""
        aid, jid = acc["id"], job["id"]
        kind = self.pick_engine(acc)
        engine = None
        self._ctx_set("_active_task_step", "")
        self._record_task_outcome(
            aid, account_status="running", requested_steps=[ptype])
        self._ctx_set("_active_task_step", "login")
        # У сценария пачка — одно задание: не даём _handle_error снести
        # чужие ожидающие задания аккаунта вместе с ним.
        self._batch_jobs = [job]
        self._batch_aborted = False
        titles = {"sniper": "Снайпер", "farm": "Автономный фарм",
                  "follow": "Массфолловинг"}
        try:
            settings = self._warmup_settings(
                int(preset.get("id") or 0), self.store.settings(),
                config=self._config_for(job), preset=preset)
            engine = make_engine(kind, acc, self.sessions_dir,
                                 acc.get("proxy_dsn"), settings)
            self._engines[aid] = engine
            engine.should_stop = self._engine_stop_callback(job)
            verbose = str(settings.get("verbose_steps", "1")) == "1"

            def report(msg, stage="", level="info"):
                # Прогрев и сетевую диагностику пишем даже в тихом логе.
                if _should_persist_worker_step(verbose, stage):
                    self.store.step(aid, msg, stage=stage, level=level,
                                    job_id=jid)
                else:
                    self.store.trace_step(aid, msg, stage=stage, level=level,
                                          job_id=jid)
                self.store.update_account(aid,
                                          status_detail=f"{stage}: {msg}"[:300])

            engine.on_step = report
            engine.should_stop = self._engine_stop_callback(job)
            self.store.set_status(aid, "working",
                                  f"{titles.get(ptype, ptype)} · 0 действий")
            self.store.step(aid, f"{titles.get(ptype, ptype)}: вход на аккаунт",
                            stage="start", job_id=jid)
            self._ctx_set("_active_task_step", "login")
            engine.login()
            self._record_task_step(aid, "login")
            self.store.update_account(aid, last_login=time.time())
            self._persist_session(engine, acc)

            self._ctx_set("_active_task_step", ptype)
            if ptype == "sniper":
                res = self.run_sniper(engine, acc, preset, jid)
                completed_actions = int(res.get("comments") or 0)
                summary = f"комментариев {completed_actions}"
            elif ptype == "farm":
                res = self.run_farm(engine, acc, preset, jid)
                completed_actions = int(res.get("viewed") or 0)
                summary = f"просмотрено {completed_actions}"
            else:
                res = self.run_follow(engine, acc, preset, jid)
                completed_actions = int(res.get("done") or 0)
                summary = f"действий {completed_actions}"

            blocked = bool(res.get("blocked"))
            requested_succeeded = completed_actions > 0 and not blocked
            if requested_succeeded:
                self._record_task_step(aid, ptype)
                self.store.finish_job(jid, "published", engine=kind,
                                      media_pk="", media_code="", upload_sec=0,
                                      verified=1)
            else:
                self._record_task_failure(
                    aid, failed_step=ptype,
                    error_code="http_error" if blocked else "no_work",
                    completed_steps=(ptype,) if completed_actions else (),
                    skipped_steps=() if completed_actions else (ptype,))
                self.store.finish_job(
                    jid, "failed",
                    error=("scenario stopped before requested work completed"
                           if blocked else "scenario produced no completed actions"),
                    engine=kind)
            account_status = ("ok" if requested_succeeded else
                              "cooldown" if blocked else "error")
            self.store.set_status(aid, account_status,
                                  f"{titles.get(ptype, ptype)}: {summary}")
            label = "завершён" if requested_succeeded else "не завершён"
            self.store.step(aid,
                            f"{titles.get(ptype, ptype)} {label} · {summary}",
                            stage="done" if requested_succeeded else "error",
                            level="info" if requested_succeeded else "warn",
                            job_id=jid)
            if self.notifier:
                mark = "✅" if requested_succeeded else "🟡" if blocked else "🔴"
                self.notifier.send(
                    f"{mark} *{acc['username']}* · {titles.get(ptype, ptype)}\n"
                    f"{summary}")
        except _ScenarioStop:
            # Антиспам: результат текущего шага неполный, аккаунт жив.
            self._record_task_failure(
                aid, failed_step=ptype, error_code="http_error",
                skipped_steps=(ptype,))
            self.store.finish_job(jid, "failed",
                                  error="scenario stopped before completion",
                                  engine=kind)
            self.store.set_status(aid, "cooldown",
                                  "временное ограничение действия IG")
        except Exception as exc:  # noqa: BLE001
            self._handle_error(job, acc, exc, kind)
        finally:
            if engine is not None:
                try:
                    engine.close()
                except Exception as exc:  # noqa: BLE001
                    log.debug("[%s] закрытие движка завершилось ошибкой: %s",
                              aid, exc)
            self._engines.pop(aid, None)
            with self._lock:
                self._busy.discard(aid)

    # ---------- пачка за один вход ----------

    def _run_session(self, acc: dict, jobs: list[dict],
                     claimed_id: int | None = None) -> None:
        aid = acc["id"]
        # Legacy databases may still have several single-post rows. New
        # account-level jobs carry an ordered creative_ids list and must not
        # be sorted: that order is the requested publication sequence.
        if len(jobs) > 1:
            order = {c["id"]: idx for idx, c in
                     enumerate(reversed(self.store.creatives()))}
            jobs = sorted(jobs, key=lambda j: (
                order.get(j.get("creative_id"), 10**6),
                j.get("scheduled_at") or 0, j["id"]))
        self._batch_jobs = list(jobs)
        self._ctx_set("_active_task_step", "")
        post_items = []
        total = 0
        already_done = 0
        for item in jobs:
            creative_ids = self.store.job_creative_ids(item)
            completed = max(0, int(item.get("completed_count") or 0))
            already_done += completed
            for post_number, creative_id in enumerate(creative_ids, 1):
                total += 1
                if post_number > completed:
                    post_items.append((item, int(creative_id), post_number))
        posted = failed = 0
        engine = None
        preset0 = self._preset_for(jobs[0] if jobs else None)
        kind = self.pick_engine(acc)
        self._record_task_outcome(
            aid, account_status="running",
            requested_steps=self._requested_task_steps(
                preset0, publish=bool(jobs)))
        self._ctx_set("_active_task_step", "login")
        try:
            if (self.store.sbool("rotate_proxy_on_start") and acc["rotate_proxy"]
                    and acc.get("proxy_dsn")):
                res = proxies.rotate(acc["proxy_dsn"],
                                     acc.get("proxy_rotate_url") or "")
                if res["ok"]:
                    self.store.update_proxy(
                        acc["proxy_id"], last_ip=res["new_ip"], status="ok",
                        last_check=time.time())
                    # Engine/client construction happens from this in-memory
                    # account row before the next DB reload; keep the known
                    # egress IP in sync with the rotated proxy.
                    acc["proxy_ip"] = res["new_ip"]
                    self.store.log(aid, "info",
                                   f"IP: {res['old_ip']} → {res['new_ip']}")
                    if not interruptible_wait(random.uniform(3, 8), lambda: not self.store.sbool("running")):
                        raise EngineError("операция остановлена пользователем", ErrorKind.UNKNOWN, retryable=False)

            _pid = int((preset0 or {}).get("id") or 0) or None
            config0 = self._config_for(jobs[0] if jobs else None)
            settings = self._warmup_settings(
                _pid, self.store.settings(), config=config0, preset=preset0)
            engine = make_engine(kind, acc, self.sessions_dir,
                                 acc.get("proxy_dsn"), settings)
            engine.should_stop = self._engine_stop_callback(jobs[0] if jobs else None)
            verbose = str(settings.get("verbose_steps", "1")) == "1"

            def report(msg, stage="", level="info"):
                if _should_persist_worker_step(verbose, stage):
                    self.store.step(aid, msg, stage=stage, level=level)
                else:
                    self.store.trace_step(aid, msg, stage=stage, level=level,
                                          job_id=(jobs[0].get("id") if jobs else None))
                self.store.update_account(aid, status_detail=f"{stage}: {msg}"[:300])

            engine.on_step = report
            self.store.set_status(aid, "working",
                                  f"залив · {kind} · 0/{total}")

            # ---- ОДИН вход на всю пачку ----
            self.store.step(aid, f"вход на аккаунт · роликов к заливу: {total}",
                            stage="start")
            # Диагностика подписи и тегов: одна строка на вход, чтобы
            # «подпись · 0 симв.» дальше не было загадкой. Берём пресет
            # первого задания пачки — он и определяет подписи.
            try:
                _diag_preset = self._preset_for(jobs[0]) if jobs else None
                self.store.step(aid, self.caption_diagnostics(_diag_preset),
                                stage="caption", level="info")
            except Exception as exc:  # noqa: BLE001
                log.debug("диагностика подписи: %s", exc)
            self._ctx_set("_active_task_step", "login")
            try:
                engine.login()
                self._record_task_step(aid, "login")
            except Exception as exc:  # noqa: BLE001
                # Вход не удался. НЕ пытаемся входить ещё 19 раз на каждый
                # ролик — это 20 неудачных логинов подряд и прямой риск бана.
                # Гасим всю пачку сразу и отдаём аккаунт обработчику ошибок.
                reason = getattr(exc, "kind", None)
                reason_name = getattr(reason, "value", str(reason or "?"))
                self.store.step(
                    aid, f"вход не удался [{reason_name}] · залив отменён, "
                         f"{total} роликов НЕ тронуты", stage="login",
                    level="error")
                # Record the structured outcome while the active job still
                # prevents a monitor from finalizing a generic failure.
                self._report_login_failure(acc, exc, kind,
                                           job=jobs[0] if jobs else None)
                # ВАЖНО: не зовём _handle_error — он через bump_job вернёт
                # задание в 'pending', и программа зайдёт в аккаунт ещё раз.
                # Именно из-за этого в логе было по два входа подряд.
                for item in jobs:
                    current_job = self.store.job(int(item["id"])) or {}
                    if current_job.get("status") in {"pending", "queued", "running"}:
                        self.store.finish_job(
                            item["id"], "failed",
                            error=f"вход не удался: {str(exc)[:200]}",
                            engine=kind)
                return

            self.store.update_account(aid, last_login=time.time())
            # Фаза 1 завершается лёгкой проверкой и короткой паузой перед
            # любым поведенческим трафиком.
            self._ctx_set("_active_task_step", "current_user")
            check = engine.soft_check() if hasattr(engine, "soft_check") else {"ok": True}
            if check.get("ok") is False:
                structured_error = getattr(
                    engine, "_kraken_soft_check_error", None)
                if isinstance(structured_error, Exception):
                    raise structured_error
                raise RuntimeError(check.get("error") or "soft_check не прошёл")
            self._record_task_step(aid, "current_user")
            if not interruptible_wait(random.uniform(3, 7), getattr(engine, "should_stop", None)):
                raise EngineError("залив остановлен пользователем", ErrorKind.UNKNOWN,
                                  retryable=False, short="остановлено пользователем")
            # сессию — в базу, чтобы следующий запуск не логинился паролем
            self._persist_session(engine, acc)
            self.store.step(aid, f"вошёл · начинаю залив {total} роликов",
                            stage="login")

            # Фаза 2: нативный iOS warmup полностью завершается до профиля
            # и до подготовки первого медиа.
            warm = settings.get("_warmup") or {}
            if warm.get("enabled") and getattr(engine, "platform", "") == "ios":
                started_warm = time.time()
                self.store.step(aid,
                    "[Фаза 1/3 · Прогрев] начинаю нативный iOS-прогрев Reels "
                    f"(просмотры {warm.get('warmup_posts_min', 3)}.."
                    f"{warm.get('warmup_posts_max', 7)}, пауза просмотра "
                    f"{warm.get('warmup_view_min', 4)}.."
                    f"{warm.get('warmup_view_max', 10)} с, лайк "
                    f"{warm.get('warmup_like', 50)}%)",
                    stage="warmup")
                try:
                    warm_engine = IosWarmupEngine(engine.cl, warm, report)
                    warm_engine.should_stop = getattr(engine, "should_stop", None)
                    self._ctx_set("_active_task_step", "warmup")
                    result_warm = warm_engine.run("startup")
                    self._record_task_step(aid, "warmup")
                except Exception as exc:
                    self.store.step(aid, f"прогрев остановлен с ошибкой: {exc}",
                                    stage="warmup", level="error")
                    raise
                self.store.step(aid,
                    "[Фаза 1/3 · Прогрев] завершён · "
                    f"загружено Reels {result_warm.get('feed', 0)}, "
                    f"просмотрено {result_warm.get('reels', 0)}, "
                    f"отмечено seen {result_warm.get('seen', 0)}, "
                    f"лайков {result_warm.get('likes', 0)} "
                    f"· за {time.time() - started_warm:.1f}с",
                    stage="warmup")
                if not interruptible_wait(random.uniform(10, 25), getattr(engine, "should_stop", None)):
                    raise EngineError("залив остановлен пользователем", ErrorKind.UNKNOWN,
                                      retryable=False, short="остановлено пользователем")
            elif not warm.get("enabled"):
                reason = str(warm.get("skip_reason") or
                             "конфигурация прогрева не сформирована")
                self.store.step(aid, _warmup_skip_message(reason),
                                stage="warmup", level="warn")
            else:
                reason = (f"выбранный движок {getattr(engine, 'platform', 'unknown')} "
                          "не поддерживает нативный iOS clips/discover")
                self.store.step(aid, _warmup_skip_message(reason),
                                stage="warmup", level="warn")

            # ---- упаковка и очистка профиля (до залива) ----
            if self._profile_prepare_requested(preset0):
                # This deliberately does not depend on preset_type: content
                # presets may also request profile preparation (avatar/bio).
                self._ctx_set("_active_task_step", "profile")
                self._profile_prepare(engine, acc, preset0,
                                      jobs[0]["id"] if jobs else 0)
                # перечитаем аккаунт: _profile_prepare мог обновить
                # ссылку из CSV — она нужна стикеру сторис
                fresh = self.store.account(aid)
                if fresh:
                    acc = fresh

            # ---- сторис «до Reels» ----
            if (preset0 and _int_flag(preset0.get("stories_on")) and
                    (preset0.get("story_order") or "after") == "before"):
                self._ctx_set("_active_task_step", "stories")
                story_pks = self._publish_stories(
                    engine, acc, preset0, jobs[0]["id"] if jobs else 0,
                    0, total)
                self._record_story_outcome(aid, preset0, story_pks)

            # П.4: причина досрочной остановки пачки.
            # Обычный break по «running=0» её не ставит — нам нужно
            # отличать остановку пользователем от бана/чекпоинта.
            stopped = ""
            stop_reason = ""
            retry_wait = False
            user_stopped = False
            idx = already_done
            for item, creative_id, post_number in post_items:
                idx = post_number
                if self._job_should_stop(item):
                    self.store.step(aid, "залив остановлен пользователем",
                                    stage="stop", level="warn")
                    user_stopped = True
                    break
                current = self.store.job(item["id"])
                if not current or current.get("status") in ("cancelled", "stopped"):
                    continue
                if item["id"] == claimed_id:
                    if current.get("status") != "running":
                        continue
                elif current.get("status") != "pending" or not self.store.claim_job(item["id"]):
                    continue
                creative = self.store.creative(creative_id)
                if not creative:
                    error = f"креатив {creative_id} удалён"
                    self._record_task_failure(
                        aid, failed_step="publish",
                        error_code="creative_missing",
                        skipped_steps=self._skipped_steps_after("publish"))
                    self.store.finish_job(item["id"], "failed", error=error)
                    self.store.update_account(
                        aid, cooldown_until=time.time() +
                        max(1, self.store.sint("cooldown_minutes", 180)) * 60)
                    failed += 1
                    retry_wait = True
                    stop_reason = error
                    break
                current_item = dict(item)
                current_item["creative_id"] = creative_id
                try:
                    self._ctx_set("_active_task_step", "publish")
                    uploaded = self._post_one(
                        engine, acc, creative, item["id"], idx, total, kind,
                        job=current_item, finalize_job=False)
                    if uploaded:
                        posted += 1
                        self._record_task_step(aid, "publish")
                except Exception as exc:  # noqa: BLE001
                    if self._job_should_stop(current_item):
                        user_stopped = True
                        self.store.step(
                            aid, "операция остановлена пользователем",
                            stage="stop", level="warn", job_id=item["id"])
                    else:
                        failed += 1
                        classified = classify_exception(exc)
                        self._handle_error(current_item, acc, classified, kind)
                        if classified.kind in (
                                ErrorKind.AUTH, ErrorKind.BANNED,
                                ErrorKind.CHALLENGE, ErrorKind.SESSION):
                            stopped = classified.kind.value
                            stop_reason = str(classified)[:300]
                        else:
                            # A failed publication is the retry cursor. Keep
                            # the completed_count and resume this same creative
                            # after scheduler retry/cooldown, never skip ahead.
                            retry_wait = True
                    break
                self.store.set_status(aid, "working",
                                      f"залив · {kind} · {idx}/{total}")
                if idx < total:
                    _pr = self._preset_for(item)
                    p_min = max(0, int((_pr or {}).get("pause_min") or 0))
                    p_max = max(p_min, int((_pr or {}).get("pause_max") or 0))
                    if _pr and p_max > 0:
                        pause = random.uniform(p_min, p_max)
                    else:
                        gap = max(0, self.store.sint("batch_gap_seconds", 45))
                        jitter = max(0, self.store.sint("batch_gap_jitter", 20))
                        pause = gap + random.uniform(0, jitter)
                    self.store.step(aid, f"пауза {pause:.0f}с перед следующим",
                                    stage="gap")
                    if not interruptible_wait(pause, getattr(engine, "should_stop", None)):
                        user_stopped = True
                        self.store.step(aid, "остановлено во время паузы",
                                        stage="stop", level="warn")
                        break

            # ---- Один вход и выход на всю account-level job ----
            if retry_wait:
                current = self.store.job(jobs[0]["id"]) if jobs else None
                state = (current or {}).get("status") or "failed"
                if state == "running":
                    if self.store.reschedule_job(
                            int(jobs[0]["id"]), time.time() + 60):
                        state = "pending"
                    else:
                        state = str((self.store.job(jobs[0]["id"]) or {}).get(
                            "status") or "failed")
                detail = stop_reason or (current or {}).get("error") or "публикация не прошла"
                self.store.step(
                    aid, f"цикл поставлен на паузу после {idx}/{total}: "
                         f"{detail[:180]}", stage="retry",
                    level="warn" if state == "pending" else "error",
                    job_id=jobs[0]["id"] if jobs else None)
                self.store.set_status(
                    aid, "ok" if state == "pending" else "error",
                    f"batch retry {idx}/{total}: {detail[:200]}")
                self._task_count(aid, posted=posted, failed=failed)
                return

            if user_stopped:
                for item in jobs:
                    current = self.store.job(item["id"])
                    if current and current.get("status") == "running":
                        self.store.finish_job(
                            item["id"], "stopped", error="остановлено пользователем")
                self._task_count(aid, posted=posted, failed=failed)
                return

            if stopped:
                # П.4: аккаунт забанен/чекпоинт/сессия истекла — НЕ ставим
                # «Отработан» и гасим остаток пачки.
                stop_kind = str(stopped).lower()
                kind_word = {"auth": "Бан", "banned": "Аккаунт забанен (suspended)",
                             "challenge": "Чекпоинт",
                             "session": "Сессия истекла"}.get(
                                 stop_kind, "Чекпоинт")
                if stop_kind == "banned":
                    stop_message = (
                        f"⛔ цикл прерван на {idx}/{total}: "
                        "Аккаунт забанен (suspended) — остальные ролики не заливаются")
                else:
                    stop_message = (
                        f"⛔ цикл прерван на {idx}/{total}: {kind_word} — "
                        "остальные ролики не заливаются")
                self.store.step(aid, stop_message, stage="error", level="error")
                status_word = {"auth": "ban", "banned": "banned",
                               "challenge": "challenge",
                               "session": "login_required"}.get(
                                   stop_kind, "challenge")
                self.store.set_status(aid, status_word, stop_reason)
                self._task_mark("session" if status_word == "login_required"
                                else "ban", acc, stop_reason)
                # остаток пачки снимаем с очереди: они не «ждут», они
                # больше не поедут на этот аккаунт
                # Снимаем и те задания, что ещё НЕ доехали до цикла: индекс
                # idx — позиция упавшего задания, а могли быть пропущены и
                # более ранние (чужой claimed_id, отменённые). Берём всё,
                # что ещё pending/running по этому аккаунту в этом списке.
                # Уже отработанные (или отменённые) задания не трогаем:
                # finish_job поверх 'published' превратил бы успешный пост в
                # ошибку. Берём всё, что ещё не закрыто — включая пропущенные
                # в цикле (чужой claimed_id) и те, что остались за кадром.
                # Остаток пачки гасят в _handle_error (до статуса и пауз).
                # Здесь — только добор того, что не попало в контекст
                # (например, задания, появившиеся после начала входа).
                try:
                    failed += self._cancel_batch(
                        acc, f"аккаунт: {kind_word} — пачка отменена")
                except Exception as exc:  # noqa: BLE001
                    log.debug("снятие остатка пачки: %s", exc)
            else:
                for item in jobs:
                    current = self.store.job(item["id"])
                    expected = len(self.store.job_creative_ids(item))
                    if (current and current.get("status") == "running"
                            and int(current.get("completed_count") or 0) >= expected):
                        self.store.finish_job(item["id"], "published", engine=kind)
                complete_count = sum(
                    int((self.store.job(item["id"]) or {}).get("completed_count") or 0)
                    for item in jobs)
                self.store.step(
                    aid, f"готово · залито {complete_count} из {total}"
                         + (f" · ошибок {failed}" if failed else ""),
                    stage="done")
                # план по пресету выполнен только после последней публикации
                if complete_count >= total:
                    self._maybe_mark_exhausted(acc, preset0, complete_count)
                self.store.set_status(
                    aid, "ok" if complete_count >= total and not failed else "error",
                    f"пачка: {complete_count}/{total}")
            self._task_count(aid, posted=posted, failed=failed)

        except Exception as exc:  # noqa: BLE001
            self._handle_error(jobs[0] if jobs else {"id": 0}, acc, exc, kind)
        finally:
            if engine:
                try:
                    engine.close()
                except Exception as exc:  # noqa: BLE001
                    log.debug("close engine: %s", exc)
            self._engines.pop(aid, None)
            with self._lock:
                self._busy.discard(aid)

    def _run_single(self, job: dict, acc: dict,
                    jobs: list[dict] | None = None) -> None:
        """Старый режим: один вход на один ролик (по умолчанию выключен)."""
        aid, jid = acc["id"], job["id"]
        kind = self.pick_engine(acc)
        engine = None
        # пачка может не прийти (прямой вызов) — тогда считаем её одним
        # текущим заданием: пресет всё равно нужен для настроек прогрева
        batch = list(jobs) if jobs else [job]
        self._batch_jobs = list(batch)
        self._batch_aborted = False
        self._ctx_set("_active_task_step", "login")
        try:
            _preset = self._preset_for(batch[0] if batch else job)
            self._record_task_outcome(
                aid, account_status="running",
                requested_steps=self._requested_task_steps(
                    _preset, publish=bool(batch)))
            _config = self._config_for(batch[0] if batch else job)
            _pid = int((_preset or {}).get("id") or 0) or None
            settings = self._warmup_settings(
                _pid, self.store.settings(), config=_config, preset=_preset)
            engine = make_engine(kind, acc, self.sessions_dir,
                                 acc.get("proxy_dsn"), settings)
            engine.should_stop = self._engine_stop_callback(job)
            verbose = str(settings.get("verbose_steps", "1")) == "1"

            def report(msg, stage="", level="info"):
                if _should_persist_worker_step(verbose, stage):
                    self.store.step(aid, msg, stage=stage, job_id=jid, level=level)
                else:
                    self.store.trace_step(aid, msg, stage=stage, level=level,
                                          job_id=jid)
                self.store.update_account(aid, status_detail=f"{stage}: {msg}"[:300])

            engine.on_step = report
            self.store.set_status(aid, "working", f"залив · {kind}")
            engine.login()
            self._record_task_step(aid, "login")
            self.store.update_account(aid, last_login=time.time())
            self._persist_session(engine, acc)
            creative = self.store.creative(job["creative_id"])
            if creative:
                self._ctx_set("_active_task_step", "publish")
                uploaded = self._post_one(engine, acc, creative, jid, 1, 1, kind,
                                          job=job)
                if uploaded:
                    self._record_task_step(aid, "publish")
            else:
                self._record_task_failure(
                    aid, failed_step="publish", error_code="creative_missing")
                self.store.finish_job(jid, "failed", error="creative missing")
        except Exception as exc:  # noqa: BLE001
            self._handle_error(job, acc, exc, kind)
        finally:
            if engine:
                try:
                    engine.close()
                except Exception as exc:  # noqa: BLE001
                    log.debug("close engine: %s", exc)
            self._engines.pop(aid, None)
            with self._lock:
                self._busy.discard(aid)

    def _log_media_selection_issue(self, aid: int, jid: int,
                                   message: str, level: str = "warn",
                                   stage: str = "media") -> None:
        """Write a source diagnostic to the task log and account timeline."""
        task_id = int(self._ctx_get("_job_task_id") or 0)
        if task_id:
            self.store.task_log(task_id, level, message, is_detail=0)
        else:
            self.store.log(aid, level, message)
        # Explicit task_id=0 avoids duplicating the task_log row above; the
        # account timeline still gets the same actionable warning.
        self.store.step(aid, message, stage=stage, job_id=jid,
                        level=level, task_id=0)

    def _post_one(self, engine, acc: dict, creative: dict, jid: int,
                  idx: int, total: int, kind: str,
                  job: dict | None = None,
                  finalize_job: bool = True) -> bool:
        """Подготовить файл, собрать подпись и опубликовать один элемент."""
        aid = acc["id"]
        preset = self._preset_for(job)
        fmt = presets.publication_format(preset)

        # Публикация сторис — отдельный формат: источник всегда story_folder,
        # а видео-креатив не прогоняется через Reels-подготовку.
        if fmt == "stories":
            self.store.step(aid, f"[{idx}/{total}] формат stories — "
                                 "Reels/photo публикация пропущена",
                            stage="story", job_id=jid)
            self._ctx_set("_active_task_step", "stories")
            story_pks = self._publish_stories(
                engine, acc, preset or {}, jid, idx, total)
            self._record_story_outcome(aid, preset or {}, story_pks)
            if not story_pks:
                self.store.finish_job(
                    jid, "failed",
                    error="requested story upload produced no confirmed stories",
                    engine=kind)
                self.store.set_status(aid, "error", "сторис не подтверждены")
                return False
            # В account-level batch отмечаем одну завершённую публикацию,
            # но сам job закрываем только после всех N элементов.
            if finalize_job:
                self.store.finish_job(jid, "published", engine=kind,
                                      media_pk="", media_code="", upload_sec=0,
                                      verified=1)
            else:
                self.store.record_job_post(
                    jid, engine=kind, verified=1,
                    creative_id=int(creative.get("id") or 0))
            self.store.set_status(aid, "ok", "сторис опубликованы")
            return True

        is_photo_post = fmt in ("photo", "carousel")
        video = None
        thumb = None
        try:
            self._temp_path = None
            self._temp_thumb = None
            self._ctx_set("_temp_render_paths", [])
            if is_photo_post:
                self._ctx_set("_render_asset_context", None)
                self._ctx_set("_asset_scope_active", False)
            else:
                self._begin_publication_asset_scope(preset)
            self._active_account_id = aid
            if is_photo_post:
                # Фото/карусель готовятся из своей папки ниже. Не передаём
                # JPEG в _prepare(), который намеренно принимает только видео.
                video = None
                self._temp_path = None
                self._temp_thumb = None
                self._ready_hash = ""
                self._ready_phash = ""
                self._photo_ready = []
                self.store.step(aid, f"[{idx}/{total}] {creative['filename']} · "
                                     "готовлю фото", stage="prepare", job_id=jid)
            else:
                self.store.step(aid, f"[{idx}/{total}] {creative['filename']} · "
                                     "готовлю файл", stage="prepare", job_id=jid)
                video, thumb = self._prepare(
                    creative, acc, job_id=jid, idx=idx, preset=preset,
                    should_stop=(self._engine_stop_callback(job)
                                 if job else None))
                self._temp_path = video
                self._temp_thumb = thumb
                self.store.step(aid, f"[{idx}/{total}] файл готов: {video.name}",
                                stage="prepare", job_id=jid)

            # Пресет главнее: у него своя подпись со спинтаксом и макросами.
            # Берём пресет ИЗ ЗАДАНИЯ — так при параллельном заливе двумя
            # пресетами каждый ролик получает свой, без гонки.
            text = (preset.get("caption") or "") if preset else (creative["caption"] or "")
            if preset and not _int_flag(preset.get("caption_on")):
                text = ""
            caption = captions.render(
                text,
                account=acc["username"],
                index=store_index(self.store, jid),
                filename=Path(creative["filename"]).stem,
                use_spintax=self.store.sbool("caption_spintax"))
            caption = self._apply_tags(caption, acc, self.store.settings(),
                                       preset=preset)
            self.store.step(aid, f"[{idx}/{total}] подпись · {len(caption)} симв.",
                            stage="caption", job_id=jid)

            # ---- геометка: из кэша или поиском один раз ----
            loc = self._geo_for(preset, engine, aid, jid)

            self.store.step(aid, f"[{idx}/{total}] заливаю в Instagram"
                            + (f" · геометка «{loc.get('name')}»" if loc else ""),
                            stage="upload", job_id=jid)

            # ---- формат публикации: Reels / фото / карусель ----
            if is_photo_post:
                result = self._upload_photo_post(engine, preset, caption,
                                                 loc, aid, jid, idx, total)
            else:
                result = engine.upload(video, caption, thumb)
                if self._publish_result_confirmed(result):
                    # The renderer's success is not the publish commit. Queue
                    # one-shot asset deletion only after configure returned a
                    # complete status/media identity acknowledgement.
                    self._commit_render_asset_deletions(preset)
            if not finalize_job:
                self.store.record_job_post(
                    jid, media_pk=result.media_pk, media_code=result.media_code,
                    engine=result.engine or kind,
                    upload_sec=result.duration_sec,
                    verified=int(result.verified),
                    creative_id=int(creative.get("id") or 0))
            # запоминаем SHA-256 ГОТОВОГО файла: по нему не дадим залить
            # эту же копию на этот же аккаунт второй раз
            try:
                rh = getattr(self, "_ready_hash", "")
                login = acc.get("username") or acc.get("name") or ""
                if rh:
                    self.store.remember_ready_hash(
                        login, rh, result.media_code or "",
                        int(preset.get("id") or 0) if preset else 0)
                    # pHash рядом с SHA-256: следующая копия того же
                    # ролика будет поймана по картинке, даже если байты
                    # окажутся другими
                    rp = getattr(self, "_ready_phash", "")
                    if rp:
                        self.store.remember_ready_phash(
                            login, rp, result.media_code or "")
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] хеш готового медиа не сохранён: %s", aid, exc)
            self.store.set_status(aid, "ok", result.url)
            self.store.step(aid, f"[{idx}/{total}] залито · {result.url}",
                            stage="upload", job_id=jid)

            # ---- первый комментарий (CTA-мостик в сторис) ----
            # Публикуем сразу после успешной верификации Reels, пока пост
            # свежий. Ошибка комментария не роняет залив.
            if (preset and _int_flag(preset.get("cta_on")) and preset.get("cta_text")
                    and result.media_pk):
                try:
                    cta = captions.render(
                        preset.get("cta_text") or "",
                        account=acc["username"],
                        index=store_index(self.store, jid),
                        filename=Path(creative["filename"]).stem,
                        use_spintax=self.store.sbool("caption_spintax"))
                    if cta:
                        engine.first_comment(result.media_pk, cta)
                        self.store.step(
                            aid, f"первый комментарий оставлен · "
                                 f"{len(cta)} симв.",
                            stage="comment", job_id=jid)
                except Exception as exc:  # noqa: BLE001
                    self._reraise_fatal(exc)
                    self.store.step(
                        aid, f"комментарий не оставлен: {str(exc)[:100]}",
                        stage="comment", level="warn", job_id=jid)

            # ---- сторис со стикером ссылки (только «после Reels») ----
            story_order = (preset or {}).get("story_order") or "after"
            if preset and _int_flag(preset.get("stories_on")) \
                    and story_order == "after":
                self._ctx_set("_active_task_step", "stories")
                story_pks = self._publish_stories(
                    engine, acc, preset, jid, idx, total)
                self._record_story_outcome(aid, preset, story_pks)

            # История публикаций: по ней проверка «уже заливался» в
            # вкладке «Аккаунты» и защита от повторного залива.
            try:
                jar_ds = ""
                if acc.get("cookies"):
                    from . import parser as _p
                    jar_ds = (_p._cookie_part_to_dict(acc["cookies"])
                              .get("ds_user_id") or "")
                ds = jar_ds or (acc.get("ig_user_id") or "")
                self.store.add_published(
                    account_login=acc.get("username") or acc.get("name") or "",
                    ds_user_id=str(ds), media_code=result.media_code or "",
                    preset_id=int((preset or {}).get("id") or 0))
            except Exception as exc:  # noqa: BLE001
                log.debug("история публикаций: %s", exc)

            # Reels-файл удаляем ТОЛЬКО после успешной публикации.
            # Фото и сторис имеют собственные переключатели удаления исходников
            # (_upload_photo_post / _publish_stories), поэтому сюда не попадают.
            if not is_photo_post:
                self._cleanup_after_upload(video, creative, acc, jid, idx, total,
                                           preset=preset)

            if self.notifier:
                flag = "✓" if result.verified else "?"
                try:
                    self.notifier.send(
                        f"✅ *{acc['username']}* `{result.engine}` {flag}\n"
                        f"{creative['filename']} · {result.duration_sec}s\n"
                        f"{result.url}")
                except Exception as exc:  # noqa: BLE001
                    log.debug("уведомление о публикации не отправлено: %s",
                              type(exc).__name__)
            # This is the terminal job transition. Keep it after all requested
            # follow-up work (especially after-Reels Stories outcomes) so the
            # task monitor cannot finalize from a prematurely published row.
            if finalize_job:
                self.store.finish_job(
                    jid, "published", media_pk=result.media_pk,
                    media_code=result.media_code, engine=result.engine or kind,
                    upload_sec=result.duration_sec, verified=int(result.verified))
            return True
        except Exception:
            raise
        finally:
            # Уборка временной копии — ВСЕГДА: и при успехе, и при ошибке.
            # Исходник из папки пресета не трогаем никогда: он лежит вне
            # work_dir, а _drop_temp_copy проверяет путь перед удалением.
            tmp = getattr(self, "_temp_path", None)
            # Убираем все render-артефакты (включая промежуточные рендеры),
            # созданные этим потоком; исходники ассетов лежат вне work/tmp и
            # сюда не попадают. Также сохраняем прежние fallback-пути.
            temp_paths = list(self._ctx_get("_temp_render_paths") or [])
            for generated in reversed(temp_paths):
                try:
                    self._drop_temp_copy(generated, aid, jid)
                except Exception as cleanup_exc:  # noqa: BLE001
                    log.debug("временный рендер не убран: %s",
                              type(cleanup_exc).__name__)
            if getattr(self, "_temp_thumb", None):
                self._drop_temp_copy(self._temp_thumb, aid, jid)
            if tmp:
                self._drop_temp_copy(
                    Path(tmp).with_suffix(".thumb.jpg"), aid, jid)
            self._drop_temp_copy(tmp, aid, jid)
            self._temp_path = None
            self._temp_thumb = None
            self._ctx_set("_temp_render_paths", [])
            self._release_publication_assets(aid, jid)

    def _drop_temp_copy(self, path, acc_id: int = 0, jid: int = 0) -> None:
        """
        Удаляет ВРЕМЕННУЮ копию (после FFmpeg-уникализации), не трогая
        исходник из папки пресета.

        Вызывается в finally после каждого job — и при успехе, и при ошибке.
        Раньше временные копии удалялись только при delete_used=1 и только
        после успешной публикации: при падении джобы work/ забивался
        гигабайтами мусора, а при delete_used=0 не чистился никогда.
        """
        try:
            p = Path(path) if path else None
        except Exception as exc:  # noqa: BLE001
            log.debug("путь временного файла не разобран: %s", exc)
            return
        if not p or not p.exists():
            return
        # Предохранители: не удаляем то, что лежит вне НАШИХ временных
        # каталогов (work/ и data/tmp), и не видео/картинку. Кадр-превью
        # теперь живёт в data/tmp, поэтому проверка «только work_dir»
        # оставляла бы мусор в tmp.
        real = None
        try:
            real = p.resolve()
            for root in (self.work_dir.resolve(), TMP_DIR.resolve()):
                try:
                    real.relative_to(root)
                    break
                except ValueError:
                    continue
            else:
                log.debug("временный файл %s расположен вне разрешённых каталогов",
                          p)
                return
        except (ValueError, OSError) as exc:
            log.debug("путь временного файла %s не проверен: %s", p, exc)
            return
        if real.suffix.lower() not in (VIDEO_EXT | IMAGE_EXT):
            return
        try:
            p.unlink()
        except OSError as exc:
            log.warning("не удалил временный файл %s: %s", p, exc)

    def _cleanup_after_upload(self, video, creative: dict, acc: dict,
                              jid: int, idx: int, total: int,
                              preset: dict | None = None) -> None:
        """Убрать залитый файл, если включено.

        Правило простое и одинаковое для папки и библиотеки:
          • уникализатор ВЫКЛЮЧЕН — залитый ролик удаляется целиком
            (и с диска, и из библиотеки), чтобы не заливать его второй раз;
          • уникализатор ВКЛЮЧЁН — удаляется только уникальная копия,
            исходник остаётся: из него режутся следующие копии.
        """
        src = Path(creative["path"])
        # Тумблер пресета «Удалять использованные файлы» главнее глобального.
        delete_it = self.store.sbool("delete_after_upload")
        if preset is not None:
            delete_it = bool(_int_flag(preset.get("delete_used")))
        if not delete_it:
            return
        pick_mode = self.store.setting("creative_pick", "same")
        uniq_on = self.store.sbool("uniqueizer_enabled")
        if preset is not None:
            uniq_on = bool(_int_flag(preset.get("uniq_on")))

        try:
            if uniq_on or video != src:
                # это копия от уникализатора — исходник не трогаем
                if video != src and video.exists():
                    video.unlink()
                    self.store.step(acc["id"], f"[{idx}/{total}] удалена "
                                               f"копия: {video.name}",
                                    stage="upload")
                return

            if pick_mode == "same":
                # один ролик на все N постов — файл нужен до конца пачки
                self.store.step(acc["id"], f"[{idx}/{total}] режим «один ролик "
                                           f"на все»: файл не трогаю",
                                stage="upload")
                return

            # уникализатора нет: удаляем сам ролик — и с диска, и из библиотеки
            if src.exists():
                try:
                    src.unlink()
                except OSError as exc:
                    # файл могут держать (открыт в плеере) — не роняем залив
                    log.warning("удалить файл не удалось: %s", exc)
                    self.store.step(
                        acc["id"],
                        f"[{idx}/{total}] файл занят другой программой — "
                        f"уберу из библиотеки, на диске останется",
                        stage="upload", level="warn")
            self.store._exec("DELETE FROM creatives WHERE id = ?",
                             (creative["id"],))
            self.store.step(acc["id"], f"[{idx}/{total}] удалён залитый ролик: "
                                       f"{creative['filename']}",
                            stage="upload")
        except Exception as exc:  # noqa: BLE001
            log.warning("уборка после залива: %s", exc)

    # ================= Волна 6: геометки и фото-посты =================

    def _geo_for(self, preset: dict | None, engine, aid: int,
                 jid: int) -> dict | None:
        """Выбрать геометку для поста.

        Порядок: случайная строка из списка пресета → кэш в SQLite →
        поиск в Instagram (один раз, потом в кэш). Так поиск локаций
        не дёргается на каждый пост.
        """
        if not preset or not _int_flag(preset.get("geo_on")):
            return None
        locs = photos.parse_locations(preset.get("geo_locations") or "")
        if not locs:
            return None
        query = photos.pick_location(locs)
        cached = self.store.geo_cached(query)
        if cached and cached.get("pk"):
            return cached
        try:
            found = engine.find_location(query)
            if found and found.get("pk"):
                self.store.geo_store(query, found)
                self.store.step(aid, f"геометка найдена и закэширована: "
                                     f"«{query}»", stage="upload", job_id=jid)
                return found
            self.store.step(aid, f"геометка «{query}» не найдена — пост без "
                                 f"метки", stage="upload", level="warn",
                            job_id=jid)
        except Exception as exc:  # noqa: BLE001
            log.debug("поиск геометки: %s", exc)
        return None

    def _prepare_photos_unique(self, picked, out_dir, login: str,
                               preset: dict, aid: int, jid: int,
                               idx: int, total: int) -> list:
        """
        Уникализирует пачку фото с дедупом по SHA-256 и pHash.

        Зачем дедуп. Уникализатор каждый раз даёт другие байты, поэтому
        SHA-256 у двух прогонов одного и того же файла всегда разный —
        по нему дубль не поймать. А pHash (картинка, а не байты) у
        копии одного фото почти не меняется. Поэтому:

          1. сравниваем SHA-256 готового файла с уже залитыми на этот
             аккаунт (поле ready_sha256 в published_history);
          2. сравниваем pHash с порогом Хэмминга < 6 — это «то же самое
             изображение»;
          3. если совпало — генерируем копию заново, до TRIES раз.

        Порог 6 (а не 32, как у видео) взят потому, что фото-уникализатор
        двигает картинку слабее видеоконвейера: микро-кроп 1.5–3% и
        поворот на доли градуса. Для одного и того же фото расстояние
        выходит 0–4 бита, для разных сюжетов — сотни. Порог 32 у фото
        склеил бы похожие кадры одной серии.
        """
        TRIES = 4
        out = []
        self._photo_ready = []   # [(sha256, sig), ...] — для записи после поста

        for src in picked:
            last = None          # последняя копия: её и возьмём, если упрёмся
            for attempt in range(TRIES):
                one = photos.prepare_batch([src], uniq=True,
                                           out_dir=out_dir)[0]
                if one is None:
                    continue
                try:
                    sha = hashlib.sha256(Path(one).read_bytes()).hexdigest()
                except OSError as exc:
                    log.debug("SHA-проверка фото %s не выполнена: %s", one, exc)
                    sha = ""

                # --- точный повтор: тот же файл уже уходил на аккаунт ---
                dup_sha = False
                if sha:
                    try:
                        dup_sha = bool(self.store.ready_sha_exists(login, sha))
                    except AttributeError as exc:
                        log.debug("проверка SHA недоступна в этом хранилище: %s",
                                  exc)
                        dup_sha = False

                # --- почти тот же файл по картинке ---
                # Порог 0.95, а не «середина зазора». Уникализатор каждый
                # раз собирает НОВЫЙ файл из того же сюжета, и копии одного
                # фото по NCC дают 0.785–1.00 — то есть честная копия и
                # технический дубль по картинке неразличимы, это же самое
                # изображение. Поэтому по картинке ловим только совсем
                # точное совпадение (0.95+), а основную работу делает SHA.
                sig = _photo_sig(one)
                dup_sig = False
                ncc = -1.0
                if sig:
                    try:
                        dup_sig, ncc = self.store.ready_sig_duplicate(
                            login, sig, min_ncc=0.95)
                    except Exception as exc:  # noqa: BLE001
                        log.warning("проверка фото-дубля для %s не выполнена: %s",
                                    login, exc)
                        dup_sig = False

                if not dup_sha and not dup_sig:
                    out.append(one)
                    self._photo_ready.append((sha, sig))
                    if attempt:
                        self.store.step(
                            aid, f"[{idx}/{total}] фото перегенерировано "
                                 f"({attempt} попыток: был дубль)",
                            stage="upload", job_id=jid)
                    last = None
                    break

                # дубль: прошлую недоделанную копию убираем сразу,
                # чтобы temp не копился, а эту держим как запасную
                if last:
                    try:
                        Path(last[0]).unlink()
                    except OSError as exc:
                        log.debug("[%s] временная копия %s не удалена: %s",
                                  aid, last[0], exc)
                last = (one, sha, sig)
                how = (f"похожесть {int(round(ncc * 100))}%"
                       if sig else "та же картинка")
                self.store.step(
                    aid, f"[{idx}/{total}] фото совпало с уже залитым "
                         f"({how}, SHA-совпадение {int(dup_sha)}) — "
                         f"перегенерация {attempt + 1}/{TRIES}",
                    stage="upload", job_id=jid)

            if last:
                # Все попытки дали совпадение. Публикуем последнюю копию:
                # пост важнее идеальной уникальности, а новый SHA у неё
                # уже есть — платформа увидит другой файл. В лог пишем,
                # чтобы было видно в отчёте.
                out.append(last[0])
                self._photo_ready.append((last[1], last[2]))
                self.store.step(
                    aid, f"[{idx}/{total}] все {TRIES} копии вышли похожими "
                         f"— беру последнюю, чтобы не терять пост",
                    stage="upload", job_id=jid)
        return out

    def _upload_photo_post(self, engine, preset: dict, caption: str,
                           loc: dict | None, aid: int, jid: int,
                           idx: int, total: int):
        """Опубликовать фото или карусель. Возвращает UploadResult."""
        from .engines.base import UploadResult
        preset = preset or {}
        fmt = presets.publication_format(preset)
        is_carousel = fmt == "carousel"
        selection = presets.preset_media_selection(
            self.store, preset, "carousel" if is_carousel else "photo")
        folder = str(selection.get("folder") or "")
        source_warning = presets.media_selection_warning(selection)
        if source_warning and selection.get("fallback_used"):
            self._log_media_selection_issue(aid, jid, source_warning,
                                            level="warn", stage="upload")
        if not selection["files"]:
            message = source_warning or (
                f"формат {fmt}: подходящие изображения не найдены "
                f"(путь: {folder or '—'})")
            self._log_media_selection_issue(aid, jid, message,
                                            level="error", stage="upload")
            raise RuntimeError(message)

        login = (preset.get("_acc_login") or preset.get("account_login")
                 or str(aid))
        uniq = bool(_int_flag(preset.get("photo_uniq")))
        order = preset.get("carousel_order") or "random"
        if is_carousel:
            lo, hi = presets.carousel_slide_range(preset)
            count = random.randint(lo, hi)
            if len(selection["files"]) < lo:
                self._log_media_selection_issue(
                    aid, jid,
                    f"формат carousel: настроено {lo}..{hi} слайдов, "
                    f"но по пути {folder or '—'} найдено только "
                    f"{len(selection['files'])} изображений",
                    level="warn", stage="upload")
            if len(selection["files"]) < 2:
                message = (f"формат carousel: требуется минимум 2 изображения, "
                           f"найдено {len(selection['files'])} "
                           f"(путь: {folder or '—'})")
                self._log_media_selection_issue(aid, jid, message,
                                                level="error", stage="upload")
                raise RuntimeError(message)
        else:
            count = 1

        picked_items = presets.pick_media_files(
            selection["files"], count, order=order)
        picked = [str(item.get("path") or item.get("filename") or "")
                  for item in picked_items]
        picked = [path for path in picked if path]
        if not picked:
            message = f"формат {fmt}: не удалось выбрать изображения " \
                       f"из папки {folder or '—'}"
            self._log_media_selection_issue(aid, jid, message,
                                            level="error", stage="upload")
            raise RuntimeError(message)
        self.store.step(aid, f"[{idx}/{total}] фото: выбрано {len(picked)} "
                             f"из папки", stage="upload", job_id=jid)

        started = time.time()
        prepared: list = []
        tmp_dir = None
        try:
            if uniq:
                import tempfile as _tf
                tmp_dir = _tf.mkdtemp(prefix="kr_post_")
                prepared = self._prepare_photos_unique(
                    picked, tmp_dir, login, preset, aid, jid, idx, total)
                self.store.step(aid, f"[{idx}/{total}] фото уникализированы "
                                     f"(EXIF, шум, кадрирование)",
                                stage="upload", job_id=jid)
            else:
                from pathlib import Path as _P
                prepared = [_P(x) for x in picked]

            if is_carousel:
                pk = engine.album_upload(prepared, caption, location=loc)
            else:
                pk = engine.photo_upload(prepared[0], caption, location=loc)

            took = time.time() - started
            self.store.step(aid, f"[{idx}/{total}] опубликовано "
                                 f"({'карусель' if is_carousel else 'фото'})",
                            stage="upload", job_id=jid)

            # Дедуп на будущее: привязываем SHA-256 и pHash каждой
            # отправленной картинки к аккаунту. Следующий пост с тем же
            # исходником будет поймал на шаге _prepare_photos_unique и
            # перегенерирован ДО отправки, а не после жалобы модерации.
            try:
                code = str(pk or "")
                # ВАЖНО: у карусели ВСЕ слайды имеют один media_code.
                # remember_ready_hash/sig ищут строку по media_code
                # (ORDER BY id DESC LIMIT 1), поэтому без суффикса каждый
                # следующий слайд перезаписывал предыдущий — в истории
                # оставался хеш ТОЛЬКО последней картинки, и дубли
                # первых слайдов не ловились.
                # Суффикс #i делает строки разными. На поиск дублей он не
                # влияет: ready_sha_exists/ready_sig_duplicate ищут по
                # аккаунту, а не по media_code.
                for i, (fsha, fph) in enumerate(
                        getattr(self, "_photo_ready", None) or []):
                    row_code = f"{code}#{i}" if code else f"#{i}"
                    if fsha:
                        self.store.remember_ready_hash(
                            login, fsha, row_code,
                            int(preset.get("id") or 0))
                    if fph:
                        self.store.remember_ready_sig(login, fph, row_code)
                self._photo_ready = []
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] хеши слайдов не сохранены: %s", aid, exc)

            # оригиналы удаляем ТОЛЬКО после подтверждённой публикации
            if _int_flag(preset.get("photo_delete_used")):
                from pathlib import Path as _P
                deleted_sources = 0
                for src in picked:
                    try:
                        _P(src).unlink()
                        deleted_sources += 1
                    except OSError as exc:
                        log.warning("[%s] исходник %s не удалён после публикации: %s",
                                    aid, src, exc)
                self.store.step(
                    aid, f"[{idx}/{total}] исходники удалены: "
                         f"{deleted_sources}/{len(picked)}", stage="upload",
                    level="info" if deleted_sources == len(picked) else "warn",
                    job_id=jid)

            return UploadResult(ok=True, media_pk=pk, media_code="",
                                url=f"https://instagram.com/p/{pk}" if pk else "",
                                engine="api", duration_sec=took, verified=True)
        finally:
            # временные копии убираем всегда — они больше не нужны
            if tmp_dir:
                from pathlib import Path as _P
                import shutil as _sh
                _sh.rmtree(tmp_dir, ignore_errors=True)

    # ==================================================================
    # Волна 6: сценарии (Снайпер / Фарм / Массфолловинг)
    # Каждый сценарий — отдельный прогон задачи с тем же аккаунтом,
    # прокси, TLS и своими логами по task_id. Общий предохранитель один:
    # ACTION_BLOCK от IG не помечает аккаунт баном, а мягко завершает
    # его в этой задаче и передаёт очередь следующему.
    # ==================================================================

    def _scenario_blocked(self, acc: dict, exc: Exception, what: str) -> None:
        """Мягко завершить аккаунт при антиспаме (аккаунт ЖИВОЙ)."""
        from .engines.base import ErrorKind as _EK
        if getattr(exc, "kind", None) == _EK.ACTION_BLOCK:
            self.store.step(
                acc["id"],
                f"{what}: временное ограничение действия IG (антиспам), "
                f"аккаунт жив — завершаю его в этой задаче",
                stage="limit", level="warn")
            # аккаунт не выключаем: ставим короткую паузу, чтобы не долбить
            self.store.update_account(
                acc["id"], cooldown_until=time.time() + 3600,
                status="cooldown", status_detail="антиспам на действие")
            raise _ScenarioStop("action_block") from exc
        raise exc

    # ---------------------------- СНАЙПЕР ----------------------------

    def run_sniper(self, engine, acc: dict, preset: dict, jid: int) -> dict:
        """Комментинг по целям. Возвращает {'comments': n, 'blocked': bool}."""
        aid = acc["id"]
        login = acc.get("username") or acc.get("name") or ""
        mode = preset.get("sn_mode") or "fresh"

        # --- собрать цели ---
        targets: list[dict] = []      # {'username','pk','code'}
        if mode == "posts":
            codes = scenarios.parse_post_links(preset.get("sn_posts") or "")
            self.store.step(aid, f"снайпер: постов по ссылкам {len(codes)}",
                            stage="sniper", job_id=jid)
            for code in codes:
                try:
                    pk = engine.media_pk_from_code(code)
                    targets.append({"username": "", "pk": pk, "code": code})
                except Exception as exc:  # noqa: BLE001
                    self.store.step(aid, f"снайпер: пост {code} не найден "
                                         f"({str(exc)[:60]})", stage="sniper",
                                    level="warn", job_id=jid)
        else:
            names = scenarios.parse_usernames(preset.get("sn_targets") or "")
            per = max(1, min(3, int(preset.get("sn_posts_per_target") or 1)))
            self.store.step(aid, f"снайпер: целей {len(names)} · "
                                 f"постов с каждой {per}",
                            stage="sniper", job_id=jid)
            for name in names:
                for m in engine.target_medias(name, amount=per):
                    targets.append({"username": name, "pk": m["pk"],
                                    "code": m["code"]})

        if not targets:
            self.store.step(aid, "снайпер: целей нет — нечего комментировать",
                            stage="sniper", level="warn", job_id=jid)
            return {"comments": 0, "blocked": False}

        # --- антидубль ---
        farm_wide = bool(_int_flag(preset.get("sn_nodup_farm")))
        fresh = []
        for t in targets:
            if self.store.sniper_seen(t["code"], login, farm_wide=farm_wide):
                continue
            fresh.append(t)
        if len(fresh) != len(targets):
            self.store.step(aid, f"снайпер: пропущено уже прокомментированных "
                                 f"{len(targets) - len(fresh)}", stage="sniper",
                            job_id=jid)
        targets = fresh
        if not targets:
            self.store.step(aid, "снайпер: все посты уже прокомментированы",
                            stage="sniper", level="warn", job_id=jid)
            return {"comments": 0, "blocked": False}

        texts = scenarios.parse_lines(preset.get("sn_texts") or "")
        if not texts:
            self.store.step(aid, "снайпер: не заданы тексты комментариев",
                            stage="sniper", level="warn", job_id=jid)
            return {"comments": 0, "blocked": False}

        lo, hi = scenarios.clamp_range(preset.get("sn_count_min") or 3,
                                       preset.get("sn_count_max") or 7)
        want = min(scenarios.plan_counts(lo, hi), len(targets))
        pmin = int(preset.get("sn_pause_min") or 45)
        pmax = max(pmin, int(preset.get("sn_pause_max") or 120))
        like_on = bool(_int_flag(preset.get("sn_like_on")))
        like_chance = int(preset.get("sn_like_chance") or 60)

        self.store.step(aid, f"снайпер: план {want} комментариев, "
                             f"пауза {pmin}–{pmax} с",
                        stage="sniper", job_id=jid)
        done = 0
        try:
            for i, t in enumerate(targets[:want]):
                if not self.store.sbool("running"):
                    break
                text = scenarios.pick_text(texts, account=login,
                                           target_username=t["username"] or "",
                                           index=i, emoji=random.choice(EMOJI_POOL))
                # лайк перед комментарием — по шансу
                if like_on and scenarios.roll(like_chance):
                    try:
                        engine.like_media(t["pk"])
                        self.store.step(aid, f"снайпер: лайк поста {t['code']}",
                                        stage="sniper", job_id=jid)
                        time.sleep(random.uniform(1.0, 3.0))
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "лайк")
                try:
                    engine.comment_media(t["pk"], text)
                    done += 1
                    self.store.sniper_add(login, t["code"], t["username"], text)
                    self.store.step(
                        aid, f"снайпер [{i+1}/{want}]: комментарий к "
                             f"{('@' + t['username']) if t['username'] else t['code']}",
                        stage="sniper", job_id=jid)
                except Exception as exc:  # noqa: BLE001
                    self._scenario_blocked(acc, exc, "комментарий")
                if i < want - 1:
                    pause = random.uniform(pmin, pmax)
                    self.store.step(aid, f"снайпер: пауза {pause:.0f}с",
                                    stage="sniper", job_id=jid)
                    time.sleep(pause)
        except _ScenarioStop:
            self.store.step(aid, f"снайпер: остановлен антиспамом, "
                                 f"комментариев за прогон {done}",
                            stage="limit", level="warn", job_id=jid)
            return {"comments": done, "blocked": True}
        return {"comments": done, "blocked": False}

    # ------------------------- АВТОНОМНЫЙ ФАРМ -------------------------

    def run_farm(self, engine, acc: dict, preset: dict, jid: int) -> dict:
        """Прогрев аккаунта без публикации."""
        aid = acc["id"]
        login = acc.get("username") or acc.get("name") or ""
        feed = bool(_int_flag(preset.get("farm_feed")))
        reels = bool(_int_flag(preset.get("farm_reels")))
        tags_on = bool(_int_flag(preset.get("farm_tags_on")))
        tags = [t.strip().lstrip("#") for t in
                (preset.get("farm_tags") or "").split(",") if t.strip()] \
            if tags_on else None
        if not (feed or reels or tags_on):
            self.store.step(aid, "фарм: не выбран ни один источник активности",
                            stage="farm", level="warn", job_id=jid)
            return {"viewed": 0, "blocked": False}

        lo, hi = scenarios.clamp_range(preset.get("farm_posts_min") or 15,
                                       preset.get("farm_posts_max") or 30,
                                       hard_max=120)
        want = scenarios.plan_counts(lo, hi)
        vmin = int(preset.get("farm_view_min") or 4)
        vmax = max(vmin, int(preset.get("farm_view_max") or 12))
        like = int(preset.get("farm_like") or 0)
        save = int(preset.get("farm_save") or 0)
        cmt = int(preset.get("farm_comment") or 0)
        texts = scenarios.parse_lines(preset.get("farm_comment_texts") or "")
        pmin = int(preset.get("farm_pause_min") or 8)
        pmax = max(pmin, int(preset.get("farm_pause_max") or 25))

        sources = [w for w, on in (("лента", feed), ("Reels", reels),
                                   ("хэштеги", tags_on)) if on]
        self.store.step(aid, f"фарм: источники {', '.join(sources)} · "
                             f"постов {want}", stage="farm", job_id=jid)

        items = engine.farm_medias(feed=feed, reels=reels, tags=tags,
                                   amount=max(want * 2, 30))
        if not items:
            self.store.step(aid, "фарм: лента пуста — нечего смотреть",
                            stage="farm", level="warn", job_id=jid)
            return {"viewed": 0, "blocked": False}

        random.shuffle(items)
        viewed = liked = saved = commented = 0
        try:
            for item in items[:want]:
                if not self.store.sbool("running"):
                    break
                media = item.get("media_or_ad") if isinstance(item, dict) else item
                pk = getattr(media, "pk", None) or (
                    media.get("pk") if isinstance(media, dict) else None)
                # просмотр — это пауза нужной длины
                time.sleep(random.uniform(vmin, vmax))
                viewed += 1
                if not pk:
                    continue
                if like and scenarios.roll(like):
                    try:
                        engine.like_media(str(pk))
                        liked += 1
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "лайк")
                if save and scenarios.roll(save):
                    try:
                        engine.save_media(str(pk))
                        saved += 1
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "сохранение")
                if cmt and texts and scenarios.roll(cmt):
                    try:
                        engine.comment_media(str(pk), scenarios.pick_text(
                            texts, account=login, emoji=random.choice(EMOJI_POOL)))
                        commented += 1
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "комментарий")
                if viewed % 5 == 0:
                    self.store.step(aid, f"фарм: просмотрено {viewed}/{want} · "
                                         f"лайков {liked}", stage="farm",
                                    job_id=jid)
                time.sleep(random.uniform(pmin, pmax))
        except _ScenarioStop:
            self.store.step(aid, f"фарм: остановлен антиспамом, просмотрено "
                                 f"{viewed}", stage="limit", level="warn",
                            job_id=jid)
            return {"viewed": viewed, "blocked": True}

        self.store.step(aid, f"фарм завершён: просмотрено {viewed} · "
                             f"лайков {liked} · сохранено {saved} · "
                             f"комментариев {commented}",
                        stage="farm", job_id=jid)
        return {"viewed": viewed, "blocked": False}

    # ---------------------- МАССФОЛЛОВИНГ ----------------------

    def run_follow(self, engine, acc: dict, preset: dict, jid: int) -> dict:
        """Подписка/отписка с жёсткими предохранителями."""
        aid = acc["id"]
        login = acc.get("username") or acc.get("name") or ""
        mode = preset.get("fl_mode") or "list"

        # --- дневной потолок (не даём превысить ни в каком режиме) ---
        done_today = self.store.follow_count_today(login, "followed") \
            if mode != "unfollow" else self.store.follow_count_today(login, "unfollowed")
        daily = int(preset.get("fl_daily_limit") or scenarios.HARD_DAILY_FOLLOWS)

        lo, hi = scenarios.clamp_range(preset.get("fl_count_min") or 5,
                                       preset.get("fl_count_max") or 15)
        want = scenarios.plan_counts(lo, hi)
        allowed = scenarios.in_daily_quota(done_today, want, daily)
        if allowed <= 0:
            self.store.step(aid, f"массфолловинг: дневной лимит "
                                 f"{done_today}/{daily} исчерпан — пропускаю",
                            stage="follow", level="warn", job_id=jid)
            return {"done": 0, "blocked": False, "quota": True}
        if allowed < want:
            self.store.step(aid, f"массфолловинг: лимит режет план "
                                 f"{want} → {allowed}", stage="follow",
                            job_id=jid)
        want = allowed

        pmin = int(preset.get("fl_pause_min") or 45)
        pmax = max(pmin, int(preset.get("fl_pause_max") or 110))
        whitelist = {n.lower() for n in
                     scenarios.parse_usernames(preset.get("fl_whitelist") or "")}

        # --- собираем список целей ---
        targets: list[dict] = []
        if mode == "list":
            for name in scenarios.parse_usernames(preset.get("fl_targets") or ""):
                targets.append({"username": name})
            action = "подписка по списку"
        elif mode == "audience":
            donors = scenarios.parse_usernames(preset.get("fl_donors") or "")
            source = preset.get("fl_source") or "followers"
            action = f"аудитория доноров ({'подписчики' if source == 'followers' else 'лайкнувшие'})"
            for d in donors:
                got = (engine.donor_followers(d, amount=60) if source == "followers"
                       else engine.donor_likers(d, amount=60))
                targets.extend(got)
            random.shuffle(targets)
        else:
            action = "отписка"
            unfollow_mode = preset.get("fl_unfollow_mode") or "ours"
            following = engine.my_following(amount=300)
            if unfollow_mode == "ours":
                ours = {n.lower() for n in self.store.follow_ours(login)}
                targets = [u for u in following
                           if (u.get("username") or "").lower() in ours]
            elif unfollow_mode == "nonmutual":
                targets = [u for u in following
                           if not engine.is_mutual(u["pk"])]
            else:
                targets = following[:]
            self.store.step(aid, f"массфолловинг: режим «{unfollow_mode}», "
                                 f"кандидатов {len(targets)}",
                            stage="follow", job_id=jid)

        # белый список и свои же аккаунты не трогаем
        targets = [t for t in targets
                   if (t.get("username") or "").lower() not in whitelist
                   and (t.get("username") or "").lower() != login.lower()]
        if not targets:
            self.store.step(aid, f"массфолловинг ({action}): целей нет",
                            stage="follow", level="warn", job_id=jid)
            return {"done": 0, "blocked": False}

        want = min(want, len(targets))
        prewarm = bool(_int_flag(preset.get("fl_prewarm_on")))
        prewarm_chance = int(preset.get("fl_prewarm_chance") or 50)
        self.store.step(aid, f"массфолловинг: {action} · план {want} · "
                             f"сегодня уже {done_today}/{daily}",
                        stage="follow", job_id=jid)

        done = 0
        try:
            for i, t in enumerate(targets[:want]):
                if not self.store.sbool("running"):
                    break
                username = t.get("username") or ""
                uid = t.get("pk") or (engine.user_id_by_username(username)
                                      if username else "")
                if not uid:
                    continue

                if mode == "unfollow":
                    try:
                        engine.unfollow_user(str(uid))
                        done += 1
                        self.store.follow_set_status(login, username, "unfollowed")
                        self.store.follow_add(login, str(uid), username,
                                              "unfollowed", "unfollow")
                        self.store.step(aid, f"отписка [{i+1}/{want}] @{username}",
                                        stage="follow", job_id=jid)
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "отписка")
                else:
                    # прогрев: лайк 1–2 последних постов перед подпиской
                    if prewarm and scenarios.needs_prewarm(prewarm_chance):
                        try:
                            medias = engine.target_medias(username, amount=2)
                            for m in medias[:2]:
                                engine.like_media(m["pk"])
                                time.sleep(random.uniform(1.0, 3.0))
                            self.store.step(aid, f"прогрев: лайк постов @{username}",
                                            stage="follow", job_id=jid)
                        except Exception as exc:  # noqa: BLE001
                            self._scenario_blocked(acc, exc, "лайк цели")
                    try:
                        engine.follow_user(str(uid))
                        done += 1
                        self.store.follow_add(login, str(uid), username,
                                              "followed", "list" if mode == "list" else "audience")
                        self.store.step(aid, f"подписка [{i+1}/{want}] @{username}",
                                        stage="follow", job_id=jid)
                    except Exception as exc:  # noqa: BLE001
                        self._scenario_blocked(acc, exc, "подписка")

                if i < want - 1:
                    pause = random.uniform(pmin, pmax)
                    self.store.step(aid, f"пауза {pause:.0f}с", stage="follow",
                                    job_id=jid)
                    time.sleep(pause)
        except _ScenarioStop:
            self.store.step(aid, f"массфолловинг: остановлен антиспамом, "
                                 f"сделано {done}", stage="limit",
                            level="warn", job_id=jid)
            return {"done": done, "blocked": True}

        self.store.step(aid, f"массфолловинг завершён: действий {done}, "
                             f"сегодня {done_today + done}/{daily}",
                        stage="follow", job_id=jid)
        return {"done": done, "blocked": False, "quota": done_today + done >= daily}

    # ================= сторис со стикером ссылки =================

    def _story_links_for(self, preset: dict, acc: dict,
                         idx: int = 0) -> list[dict]:
        """Собрать стикеры ссылки с рандомизированными координатами.

        Приоритет ссылки: своя у аккаунта (из CSV) -> список в пресете
        -> пусто (тогда стикер просто не ставим).
        """
        if not preset or not _int_flag(preset.get("story_link_on")):
            return []
        url = stories.normalize_url(
            stories.pick_link(preset.get("story_links") or "",
                              acc.get("story_link") or "", idx))
        if not url:
            return []
        # Instagram разрешает ровно один стикер ссылки на сторис
        # (legacy client берёт links[0], остальные отбрасывает).
        # Рандомизация — в координатах и размере этого стикера.
        return [stories.link_sticker(url)]

    def _publish_stories(self, engine, acc: dict, preset: dict,
                         jid: int, idx: int, total: int) -> list[str]:
        """Залить сторис из папки пресета. Возвращает pk залитых сторис."""
        if not preset:
            return []
        aid = acc["id"]
        selection = presets.preset_media_selection(self.store, preset, "stories")
        folder = str(selection.get("folder") or "")
        files = list(selection.get("files") or [])
        source_warning = presets.media_selection_warning(selection)
        if source_warning:
            self._log_media_selection_issue(
                aid, jid, source_warning,
                level="warn" if files else "error", stage="story")
        if not files:
            return []
        used: set[str] = set()
        count = max(1, int(preset.get("stories_per_acc") or 1))
        uniq_on = bool(_int_flag(preset.get("story_uniq")))
        delete_used = bool(_int_flag(preset.get("story_delete_used")))
        order = preset.get("story_order") or "after"
        pid = int(preset.get("id") or 0)

        # Сколько сторис лить.
        #
        # Раньше здесь безусловно перезаписывался `count`, посчитанный
        # выше из `stories_per_acc`, значением `stories_count` — и параметр
        # пресета «роликов сторис на аккаунт» не работал вообще:
        # сколько бы пользователь ни поставил, лилось stories_count (1).
        # Теперь stories_count используется ТОЛЬКО если stories_per_acc
        # не задан вовсе (старые пресеты), и оба значения проверяются.
        if not int(preset.get("stories_per_acc") or 0):
            try:
                count = max(1, int(preset.get("stories_count") or 1))
            except (TypeError, ValueError):
                count = 1

        pks: list[str] = []
        for n in range(count):
            choice = presets.pick_media_files(
                files, 1, order="random", avoid=used)
            path = str((choice[0].get("path") or choice[0].get("filename") or "")
                       if choice else "")
            if not path:
                message = (f"формат stories: не найдено подходящих медиа "
                           f"(путь: {folder or '—'})")
                self._log_media_selection_issue(
                    aid, jid, message, level="warn", stage="story")
                break
            used.add(path)

            work = path
            work_dir = None       # каталог kr_story_*, если создали мы
            try:
                if uniq_on:
                    work = str(stories.uniquify(path))
                    # файл удаляется в finally, но сам каталог
                    # kr_story_XXXX оставался навсегда — копил мегабайты
                    work_dir = Path(work).parent
                    self.store.step(aid, f"сторис: уникализирован "
                                         f"{Path(path).name}", stage="story",
                                    job_id=jid)

                links = self._story_links_for(preset, acc, idx + n)
                caption = ""
                if links:
                    text = preset.get("story_link_text") or ""
                    caption = captions.render(
                        text, account=acc["username"], index=idx + n,
                        filename=Path(path).stem,
                        use_spintax=self.store.sbool("caption_spintax"))
                pk = engine.story_upload(Path(work), links, caption)
                if pk:
                    pks.append(pk)
                    self.store.step(
                        aid, f"сторис {n + 1}/{count} залит"
                             + (f" · стикер ссылки ({len(links)})" if links else ""),
                        stage="story", job_id=jid)
            except Exception as exc:  # noqa: BLE001
                # A session/auth rejection is terminal even though stories are
                # normally auxiliary; do not continue profile/publish POSTs.
                self._reraise_fatal(exc)
                self.store.step(aid, f"сторис не залит: {str(exc)[:120]}",
                                stage="story", level="warn", job_id=jid)
            finally:
                if work != path and Path(work).exists():
                    try:
                        Path(work).unlink()
                    except OSError as exc:
                        log.debug("[%s] временный файл сторис %s не удалён: %s",
                                  aid, work, exc)
                if work_dir is not None:
                    # убираем опустевший kr_story_* (только свой: если в
                    # каталоге что-то осталось, rmdir его не тронет)
                    try:
                        work_dir.rmdir()
                    except OSError as exc:
                        log.debug("[%s] временная папка сторис %s не удалена: %s",
                                  aid, work_dir, exc)

            if delete_used:
                try:
                    Path(path).unlink()
                    self.store.step(aid, f"сторис: файл удалён {Path(path).name}",
                                    stage="story", job_id=jid)
                except OSError as exc:
                    self.store.step(aid, f"сторис: файл занят, не удалён "
                                         f"({exc})", stage="story",
                                    level="warn", job_id=jid)

        # закрепление в «Актуальное»
        if pks and _int_flag(preset.get("story_highlight_on")) and pid:
            try:
                title = captions.render(
                    preset.get("story_highlight_name") or "Info",
                    account=acc["username"], index=idx, filename="",
                    use_spintax=self.store.sbool("caption_spintax"))
                cover = stories.pick_media(preset.get("story_cover_folder") or "")
                hl_pk = engine.highlight_create(title, pks,
                                                Path(cover) if cover else None)
                if hl_pk:
                    self.store.step(aid, f"«Актуальное» создано: "
                                         f"«{title}» · сторис {len(pks)}",
                                    stage="story", job_id=jid)
            except Exception as exc:  # noqa: BLE001
                self._reraise_fatal(exc)
                self.store.step(aid, f"«Актуальное» не создано: "
                                     f"{str(exc)[:120]}", stage="story",
                                level="warn", job_id=jid)
        return pks

    def _profile_csv_needed(self, preset: dict | None) -> bool:
        """Whether this job needs to claim one row from preset profile CSV.

        Bio rows are consumed only for an enabled CSV bio, an enabled profile
        link sourced from CSV, or an enabled story sticker that can use the
        row's story_link. Merely selecting CSV mode must not consume data or
        change profile bio when the explicit bio toggle is off.
        """
        if not preset or not int(preset.get("id") or 0):
            return False
        mode = str(preset.get("bio_mode") or "template").strip().lower()
        bio_csv = _int_flag(preset.get("bio_on")) and mode == "csv"
        link_csv = (
            _int_flag(preset.get("bio_link_on"))
            and str(preset.get("bio_link_source") or "csv").strip().lower()
            == "csv")
        story_csv = (
            _int_flag(preset.get("stories_on"))
            and _int_flag(preset.get("story_link_on"))
            and mode == "csv")
        return bool(bio_csv or link_csv or story_csv)

    @staticmethod
    def _requested_task_steps(preset: dict | None, *, publish: bool = True) -> list[str]:
        """List configured, account-level actions without recording their values."""
        if not isinstance(preset, dict):
            return ["publish"] if publish else []
        requested = []
        if (_int_flag(preset.get("clean_on"))
                and (_int_flag(preset.get("clean_posts"))
                     or _int_flag(preset.get("clean_stories")))):
            requested.append("profile_clean")
        if _int_flag(preset.get("avatar_on")):
            requested.append("change_profile_picture")
        if _int_flag(preset.get("profile_name_on")):
            requested.append("profile_name")
        if _int_flag(preset.get("bio_on")):
            requested.append("bio")
        if _int_flag(preset.get("bio_link_on")):
            requested.append("bio_link")
        if _int_flag(preset.get("pro_on")):
            requested.append("professional_account")
        if _int_flag(preset.get("stories_on")):
            requested.append("stories")
        if publish:
            requested.append("publish")
        return requested

    @staticmethod
    def _story_requested_count(preset: dict | None) -> int:
        if not isinstance(preset, dict):
            return 1
        value = preset.get("stories_per_acc") or preset.get("stories_count") or 1
        try:
            return max(1, int(value))
        except (TypeError, ValueError, OverflowError):
            return 1

    def _record_story_outcome(self, account_id: int, preset: dict,
                              uploaded_pks) -> None:
        expected = self._story_requested_count(preset)
        completed = len(uploaded_pks or ())
        if completed >= expected:
            self._record_task_step(account_id, "stories")
        else:
            # A partial upload is still a failed story step; keep the actual
            # count out of the safe summary rather than labelling the requested
            # operation complete when fewer than the configured number landed.
            self._record_task_failure(
                account_id, failed_step="stories", error_code="step_exception")

    @staticmethod
    def _skipped_steps_after(failed_step: str) -> list[str]:
        step = str(failed_step or "").strip().lower()
        ordered = ["login", "current_user", "warmup", "profile_clean",
                   "change_profile_picture", "profile_name", "bio",
                   "bio_link", "professional_account", "stories", "publish"]
        if step in ordered:
            tail = ordered[ordered.index(step) + 1:]
            if step in {"profile_clean", "change_profile_picture", "profile_name",
                        "bio", "bio_link", "professional_account"}:
                return ["remaining_profile", *(
                    ["stories"] if "stories" in tail else []), "publish"]
            if step == "publish":
                return ["remaining_publish"]
            return tail
        if step == "profile":
            return ["remaining_profile", "stories", "publish"]
        if step == "stories":
            return ["publish"]
        return ["publish"]

    def _profile_prepare_requested(self, preset: dict | None) -> bool:
        """Whether the profile phase has work, for any preset type.

        Content presets are not exempt: avatar and biography toggles must run
        before their Reels batch just like other profile actions.
        """
        if not preset:
            return False
        return (any(_int_flag(preset.get(key)) for key in (
                    "clean_on", "avatar_on", "profile_name_on", "bio_on",
                    "bio_link_on", "pro_on"))
                or self._profile_csv_needed(preset))

    @staticmethod
    def _profile_http_status(exc: Exception) -> int:
        """Find an HTTP response status through normalized/raw exceptions."""
        pending = [exc]
        seen = set()
        while pending and len(seen) < 24:
            current = pending.pop()
            if current is None or id(current) in seen:
                continue
            seen.add(id(current))
            try:
                status = int(getattr(current, "status_code", 0) or 0)
            except (TypeError, ValueError, AttributeError):
                status = 0
            if status:
                return status
            for name in ("response", "raw", "__cause__", "__context__"):
                try:
                    nested = getattr(current, name, None)
                except Exception:  # noqa: BLE001
                    nested = None
                if nested is not None and id(nested) not in seen:
                    pending.append(nested)
        return 0

    def _profile_stop_requested(self, exc: Exception) -> bool:
        """Detect an explicit stop without confusing it with an IG refusal."""
        if bool(getattr(exc, "_kraken_user_stop", False)):
            return True
        try:
            tid = int(self._ctx_get("_job_task_id") or 0)
            if not tid:
                tid = int(self.store.current_task_id() or 0)
            task = self.store.task(tid) if tid else None
            return str((task or {}).get("status") or "").lower() in {
                "stopping", "stopped"}
        except Exception:  # noqa: BLE001
            return False

    def _check_profile_stop(self, exc: Exception) -> None:
        if not self._profile_stop_requested(exc):
            return
        classified = classify_exception(exc)
        # Keep an actual account/session refusal above a concurrent stop.
        # _reraise_profile_stop will route it to the normal fatal handler.
        if (classified.kind in self._FATAL_KINDS
                or self._profile_http_status(exc) in (401, 403, 429)):
            return
        raise exc

    def _reraise_profile_stop(self, exc: Exception) -> None:
        """Stop profile edits on user stop, account refusals, and auth/throttle HTTP."""
        self._reraise_fatal(exc)
        self._check_profile_stop(exc)
        classified = classify_exception(exc)
        status = self._profile_http_status(exc)
        if (classified.kind == ErrorKind.THROTTLE
                or status in (401, 403, 429)):
            if classified is exc:
                raise
            raise classified from exc

    def _profile_prepare(self, engine, acc: dict, preset: dict,
                         jid: int) -> None:
        """Упаковка профиля: очистка, аватар, био из CSV или шаблона.

        Порядок важен: сначала чистим старое, потом ставим новое —
        иначе удаление постов может зацепить только что залитое.
        """
        if not preset:
            return
        aid = acc["id"]
        avatar_updated = False
        clean_requested = bool(
            _int_flag(preset.get("clean_on"))
            and (_int_flag(preset.get("clean_posts"))
                 or _int_flag(preset.get("clean_stories"))))
        # The aggregate clean step is complete only if every enabled clean
        # sub-operation finishes; one successful branch must not hide another
        # requested branch's failure.
        clean_completed = True

        def raise_profile_stop() -> None:
            stopped = EngineError(
                "операция остановлена пользователем", ErrorKind.UNKNOWN,
                retryable=False)
            stopped._kraken_user_stop = True
            raise stopped

        def pause_before_profile_edit() -> None:
            nonlocal avatar_updated
            if not avatar_updated:
                return
            delay = random.uniform(5.0, 15.0)
            self.store.step(
                aid, f"профиль: пауза {delay:.1f}с после обновления аватара",
                stage="profile", job_id=jid)
            if not interruptible_wait(delay, getattr(engine, "should_stop", None)):
                raise_profile_stop()
            avatar_updated = False

        # ---- 1. очистка старых постов ----
        if (_int_flag(preset.get("clean_on"))
                and _int_flag(preset.get("clean_posts"))):
            limit = max(0, int(preset.get("clean_posts_limit") or 30))
            self._ctx_set("_active_task_step", "profile_clean")
            try:
                pks = engine.my_media_ids(limit=limit)
                self.store.step(aid, f"очистка: найдено постов {len(pks)}",
                                stage="clean", job_id=jid)
                deleted = 0
                for pk in pks:
                    if engine.delete_media(pk):
                        deleted += 1
                    # пауза, чтобы не упереться в лимиты Instagram
                    if not interruptible_wait(
                            random.uniform(float(preset.get("profile_pause_min", 2.5)),
                                           float(preset.get("profile_pause_max", 6.0))),
                            getattr(engine, "should_stop", None)):
                        raise_profile_stop()
                self.store.step(aid, f"очистка: удалено постов {deleted}",
                                stage="clean", job_id=jid)
            except Exception as exc:  # noqa: BLE001
                self._check_profile_stop(exc)
                clean_completed = False
                self._record_task_failure(
                    aid, exc, failed_step="profile_clean",
                    error_code="step_exception")
                self._reraise_profile_stop(exc)
                self.store.step(aid, f"очистка постов: {str(exc)[:120]}",
                                stage="clean", level="warn", job_id=jid)

        # ---- 2. очистка сторис и Highlights ----
        if (_int_flag(preset.get("clean_on"))
                and _int_flag(preset.get("clean_stories"))):
            self._ctx_set("_active_task_step", "profile_clean")
            try:
                hls = engine.my_highlight_ids()
                for pk in hls:
                    engine.delete_highlight(pk)
                    if not interruptible_wait(
                            random.uniform(float(preset.get("profile_pause_min", 1.5)),
                                           float(preset.get("profile_pause_max", 3.5))),
                            getattr(engine, "should_stop", None)):
                        raise_profile_stop()
                sts = engine.my_story_ids()
                for pk in sts:
                    engine.delete_story(pk)
                    if not interruptible_wait(
                            random.uniform(float(preset.get("profile_pause_min", 1.5)),
                                           float(preset.get("profile_pause_max", 3.5))),
                            getattr(engine, "should_stop", None)):
                        raise_profile_stop()
                self.store.step(aid, f"очистка: убрано Актуальных {len(hls)}, "
                                     f"сторис {len(sts)}",
                                stage="clean", job_id=jid)
            except Exception as exc:  # noqa: BLE001
                self._check_profile_stop(exc)
                clean_completed = False
                self._record_task_failure(
                    aid, exc, failed_step="profile_clean",
                    error_code="step_exception")
                self._reraise_profile_stop(exc)
                self.store.step(aid, f"очистка сторис: {str(exc)[:120]}",
                                stage="clean", level="warn", job_id=jid)

        if clean_requested and clean_completed:
            self._record_task_step(aid, "profile_clean")

        # ---- 3. аватар ----
        if _int_flag(preset.get("avatar_on")):
            self._ctx_set("_active_task_step", "change_profile_picture")
            folder = str(preset.get("avatar_folder") or "").strip()
            avatar_path = Path(folder).expanduser() if folder else None
            path = None
            reason = ""

            def avatar_ig_status(exc=None):
                value = getattr(exc, "avatar_ig_status", None) if exc else None
                return (value or getattr(engine, "_kraken_avatar_ig_status", None)
                        or None)

            def stop_after_avatar_failure(exc=None):
                failure = exc or RuntimeError("avatar source is unavailable")
                if exc is not None:
                    self._check_profile_stop(exc)
                failed_step = "change_profile_picture"
                error_code = "avatar_update_failed"
                skipped = self._skipped_steps_after(failed_step)
                ig_status = avatar_ig_status(failure) if exc is not None else None
                for name, value in (
                        ("avatar_update_status", "failed"),
                        ("_kraken_task_failed_step", failed_step),
                        ("_kraken_task_error_code", error_code),
                        ("_kraken_skipped_steps", skipped)):
                    try:
                        setattr(failure, name, value)
                    except Exception:  # noqa: BLE001
                        pass
                self._record_task_failure(
                    aid, failure, failed_step=failed_step,
                    error_code=error_code, skipped_steps=skipped,
                    avatar_update_status="failed", ig_status=ig_status)
                try:
                    from . import http_log
                    failure_reason = str(getattr(
                        failure, "avatar_update_reason", "") or failure)
                    failure_reason = http_log.mask_secrets(
                        http_log.mask_trace_text(failure_reason),
                        max_length=180)
                except Exception:  # noqa: BLE001
                    failure_reason = "ошибка загрузки аватара"
                self.store.step(
                    aid,
                    "аватарка не обновлена: avatar_update_status=failed · "
                    f"reason={failure_reason} · "
                    "подготовка публикации аккаунта остановлена",
                    stage="profile", level="warn", job_id=jid)

                # Preserve the established account/session/challenge handling.
                # Other failed avatar requests use the profile fail-fast;
                # Auth and HTTP 401/403/429 retain their established
                # session/throttle classification instead of being reclassified.
                if (classify_exception(failure).kind in self._FATAL_KINDS
                        or self._profile_http_status(failure) in (401, 403, 429)):
                    self._reraise_profile_stop(failure)

                wrapped = self._profile_stop_exception(
                    failed_step, failure, error_code)
                wrapped.avatar_update_status = "failed"
                wrapped._kraken_skipped_steps = skipped
                wrapped._kraken_task_failed_step = failed_step
                wrapped._kraken_task_error_code = error_code
                if ig_status:
                    wrapped.avatar_ig_status = ig_status
                try:
                    wrapped.avatar_update_http_status = int(
                        getattr(failure, "avatar_update_http_status", 0) or
                        getattr(getattr(failure, "response", None),
                                "status_code", 0) or 0)
                except (TypeError, ValueError):
                    pass
                raise wrapped from failure

            if not folder:
                reason = "папка с аватарками не задана"
            elif not avatar_path.is_dir():
                reason = "папка с аватарками недоступна"
            else:
                photos = stories.scan_folder(avatar_path).get("photos") or []
                if photos:
                    path = random.choice(photos)
                else:
                    reason = "в папке нет изображений JPG/JPEG/PNG/WEBP"

            if not path:
                self.store.step(aid, f"аватарка не обновлена: {reason}",
                                stage="profile", level="warn", job_id=jid)
                stop_after_avatar_failure()
            else:
                try:
                    ok_av = engine.change_avatar(Path(path))
                    if ok_av is False:
                        stop_after_avatar_failure(RuntimeError(
                            "avatar change was rejected by the client"))
                    elif ok_av is None:
                        self.store.step(
                            aid, "аватарка не обновлена: клиент не подтвердил "
                                 f"результат; {Path(path).name} оставлен",
                            stage="profile", level="warn", job_id=jid)
                        self._record_task_failure(
                            aid, failed_step="change_profile_picture",
                            error_code="avatar_unconfirmed",
                            avatar_update_status="unconfirmed",
                            ig_status=avatar_ig_status())
                    else:
                        avatar_updated = True
                        self._record_task_step(
                            aid, "change_profile_picture")
                        self._record_task_outcome(
                            aid, avatar_update_status="succeeded",
                            ig_status=avatar_ig_status())
                        self.store.step(
                            aid, f"аватарка обновлена: {Path(path).name}",
                            stage="profile", job_id=jid)
                        # удаляем ТОЛЬКО при подтверждённом успехе
                        if _int_flag(preset.get("avatar_delete_used")):
                            try:
                                Path(path).unlink()
                                self.store.step(
                                    aid, "аватар: использованный файл удалён",
                                    stage="profile", job_id=jid)
                            except OSError as exc:
                                self.store.step(
                                    aid, f"аватар: файл не удалён ({exc})",
                                    stage="profile", level="warn",
                                    job_id=jid)
                except Exception as exc:  # noqa: BLE001
                    avatar_status = str(getattr(
                        exc, "avatar_update_status", "failed") or "failed").lower()
                    if avatar_status not in {"failed", "unconfirmed"}:
                        avatar_status = "failed"
                    if avatar_status == "failed":
                        stop_after_avatar_failure(exc)
                    self._check_profile_stop(exc)
                    self._record_task_failure(
                        aid, exc,
                        failed_step="change_profile_picture",
                        error_code=self._profile_failure_code(
                            "change_profile_picture", avatar_status),
                        avatar_update_status=avatar_status,
                        ig_status=avatar_ig_status(exc))
                    self.store.step(
                        aid, "аватарка не обновлена: результат не подтверждён",
                        stage="profile", level="warn", job_id=jid)
                    self._reraise_profile_stop(exc)

        # ---- 4. имя профиля ----
        if _int_flag(preset.get("profile_name_on")):
            self._ctx_set("_active_task_step", "profile_name")
            name_template = (preset.get("profile_name_template") or "").strip()
            if name_template:
                display_name = captions.render(
                    name_template, account=acc.get("username") or acc.get("name") or "",
                    index=0, filename="",
                    use_spintax=self.store.sbool("caption_spintax"))[:30]
                try:
                    change_name = getattr(engine, "change_name", None)
                    if callable(change_name):
                        pause_before_profile_edit()
                        ok_name = _call_profile_edit(
                            change_name, display_name, "first_name")
                        confirmed = ok_name is True
                        self.store.step(
                            aid, ("имя профиля обновлено" if confirmed
                                  else "имя профиля не подтверждено")
                                 + f": {display_name}",
                            stage="profile",
                            level="info" if confirmed else "warn",
                            job_id=jid)
                        if confirmed:
                            self._record_task_step(aid, "profile_name")
                        else:
                            self._record_task_failure(
                                aid, failed_step="profile_name",
                                error_code="profile_step_failed")
                    else:
                        self.store.step(aid,
                            "смена имени не поддерживается выбранным движком",
                            stage="profile", level="warn", job_id=jid)
                        self._record_task_failure(
                            aid, failed_step="profile_name",
                            error_code="profile_step_failed")
                except Exception as exc:  # noqa: BLE001
                    self._check_profile_stop(exc)
                    self._record_task_failure(
                        aid, exc, failed_step="profile_name",
                        error_code="profile_step_failed")
                    self._reraise_profile_stop(exc)
                    self.store.step(aid, f"имя не изменено: {str(exc)[:120]}",
                                    stage="profile", level="warn", job_id=jid)
            else:
                self._record_task_failure(
                    aid, failed_step="profile_name",
                    error_code="profile_step_failed")
                self.store.step(aid, "имя профиля не изменено: шаблон пустой",
                                stage="profile", level="warn", job_id=jid)

        # ---- 5. био ----
        mode = str(preset.get("bio_mode") or "template").strip().lower()
        bio_on = _int_flag(preset.get("bio_on"))
        bio = ""
        row = None
        pid = int(preset.get("id") or 0)
        if self._profile_csv_needed(preset):
            # Атомарная выдача строки: два потока не возьмут одну и ту же.
            # Не получаем строку только из-за выбранного CSV-режима: для био
            # он действует лишь при bio_on=1; ссылка/сторис могут потребовать
            # ту же строку независимо от изменения описания.
            row = self.store.claim_profile_row(pid, aid,
                                               acc.get("username") or "")
            if row:
                if row.get("story_link") and not acc.get("story_link"):
                    acc["story_link"] = row["story_link"]
                self.store.update_account(aid, profile_row=int(row["id"]),
                                          story_link=row.get("story_link") or "")
                self.store.step(aid, f"профиль: взята строка #{row['id']} "
                                     f"из CSV", stage="profile", job_id=jid)
            else:
                self.store.step(aid, "профиль: свободных строк CSV нет — "
                                     "значения из CSV пропущены", stage="profile",
                                level="warn", job_id=jid)

        if bio_on:
            self._ctx_set("_active_task_step", "bio")
            if mode == "csv" and pid:
                bio = (row or {}).get("bio") or ""
            else:
                bio = preset.get("bio_template") or ""

        if bio_on and bio:
            text = captions.render(
                bio, account=acc["username"], index=0, filename="",
                use_spintax=self.store.sbool("caption_spintax"))
            # макросы профиля: {username} уже подставлен captions.render,
            # {emoji} — случайный из безопасного набора
            if "{emoji}" in text:
                text = text.replace("{emoji}", random.choice(EMOJI_POOL))
            if not text.strip():
                self.store.step(
                    aid, "био не обновлено: шаблон дал пустой текст",
                    stage="profile", level="warn", job_id=jid)
                self._record_task_failure(
                    aid, failed_step="bio", error_code="bio_failed",
                    bio_update_status="failed")
            else:
                try:
                    pause_before_profile_edit()
                    ok_bio = _call_profile_edit(
                        engine.change_bio, text, "biography")
                    bio_status = str(getattr(
                        engine, "_kraken_bio_update_status", "") or "").lower()
                    if bio_status not in {
                            "updated", "failed", "unconfirmed", "mismatch"}:
                        bio_status = ""
                    bio_step_emitted = bool(getattr(
                        engine, "_kraken_bio_update_step_emitted", False))
                    bio_ok = (ok_bio is True
                              and bio_status not in {
                                  "failed", "unconfirmed", "mismatch"})
                    if not bio_ok:
                        if bio_status not in {"failed", "unconfirmed", "mismatch"}:
                            bio_status = "unconfirmed"
                        self._record_task_failure(
                            aid, failed_step="bio",
                            error_code=self._profile_failure_code("bio", bio_status),
                            bio_update_status=bio_status)
                        if not bio_step_emitted:
                            self.store.step(
                                aid, "био не обновлено: клиент не подтвердил результат"
                                     f" · bio_update_status={bio_status}",
                                stage="profile", level="warn", job_id=jid)
                    elif getattr(engine, "_kraken_bio_update_changed", True) is False:
                        self._record_task_outcome(
                            aid, completed_steps=["bio"],
                            bio_update_status="updated")
                        if not bio_step_emitted:
                            self.store.step(
                                aid, "био уже совпадает с текущим",
                                stage="profile", job_id=jid)
                    else:
                        self._record_task_outcome(
                            aid, completed_steps=["bio"],
                            bio_update_status="updated")
                        if not bio_step_emitted:
                            self.store.step(
                                aid, f"био обновлено · {len(text)} симв.",
                                stage="profile", job_id=jid)
                except Exception as exc:  # noqa: BLE001
                    self._check_profile_stop(exc)
                    bio_status = str(getattr(
                        engine, "_kraken_bio_update_status", "") or "failed").lower()
                    if bio_status not in {"failed", "unconfirmed", "mismatch"}:
                        bio_status = "failed"
                    self._record_task_failure(
                        aid, exc, failed_step="bio",
                        error_code=self._profile_failure_code("bio", bio_status),
                        bio_update_status=bio_status)
                    safe_reason = (bio_status if bio_status in {
                        "failed", "unconfirmed", "mismatch"}
                        else type(exc).__name__)
                    self.store.step(
                        aid, f"био не обновлено: bio_update_status={safe_reason}",
                        stage="profile", level="warn", job_id=jid)
                    self._reraise_profile_stop(exc)
                    # строка не израсходована — вернём в пул
                    if row:
                        self.store.release_profile_row(row["id"])
        elif bio_on:
            reason = ("в CSV нет строки с непустым био" if mode == "csv"
                      else "шаблон био пустой")
            self.store.step(aid, f"био не обновлено: {reason}",
                            stage="profile", level="warn", job_id=jid)
            self._record_task_failure(
                aid, failed_step="bio", error_code="bio_failed",
                bio_update_status="failed")

        # ---- 5. ссылка в шапке профиля (Волна 6) ----
        # Отдельный тумблер: на iOS ссылка ставится и на личный профиль,
        # поэтому это не часть «био», а самостоятельное действие.
        if _int_flag(preset.get("bio_link_on")):
            self._ctx_set("_active_task_step", "bio_link")
            url = ""
            if (preset.get("bio_link_source") or "csv") == "csv":
                url = (row or {}).get("story_link") or acc.get("story_link") or ""
                if not url:
                    # запасная ссылка из пресета
                    url = stories.pick_link(preset.get("bio_link_urls") or "", "", 0)
            else:
                url = stories.pick_link(preset.get("bio_link_urls") or "", "",
                                        random.randint(0, 5))
            url = stories.normalize_url(url)
            if url:
                title = captions.render(
                    preset.get("bio_link_title") or "",
                    account=acc["username"], index=0, filename="",
                    use_spintax=self.store.sbool("caption_spintax"))
                try:
                    pause_before_profile_edit()
                    ok = engine.set_bio_link(url, title)
                    confirmed = ok is True
                    self.store.step(
                        aid, ("ссылка в шапке установлена" if confirmed
                              else "ссылка не подтвердилась после сохранения")
                             + f": {url}", stage="profile",
                        level="info" if confirmed else "warn", job_id=jid)
                    if confirmed:
                        self._record_task_step(aid, "bio_link")
                    else:
                        self._record_task_failure(
                            aid, failed_step="bio_link",
                            error_code="profile_step_failed")
                except Exception as exc:  # noqa: BLE001
                    self._check_profile_stop(exc)
                    self._record_task_failure(
                        aid, exc, failed_step="bio_link",
                        error_code="profile_step_failed")
                    self._reraise_profile_stop(exc)
                    self.store.step(aid, f"ссылка в шапке не поставлена: "
                                         f"{str(exc)[:120]}", stage="profile",
                                    level="warn", job_id=jid)
            else:
                self.store.step(aid, "ссылка в шапке: нет URL (CSV или пресет "
                                     "пусты)", stage="profile", level="warn",
                                job_id=jid)
                self._record_task_failure(
                    aid, failed_step="bio_link",
                    error_code="profile_step_failed")

        # ---- 6. перевод в Creator/Business (только при явном тумблере) ----
        if _int_flag(preset.get("pro_on")):
            self._ctx_set("_active_task_step", "professional_account")
            kind = preset.get("pro_type") or "creator"
            cat = scenes.pro_category(kind, preset.get("pro_category") or "")
            try:
                ok = engine.switch_professional(kind, cat)
                confirmed = ok is True
                self.store.step(
                    aid, f"перевод в {'Creator' if kind == 'creator' else 'Business'}"
                         f" ({cat}): " + ("выполнен" if confirmed else "не подтверждён"),
                    stage="profile", level="info" if confirmed else "warn",
                    job_id=jid)
                if confirmed:
                    self._record_task_step(aid, "professional_account")
                else:
                    self._record_task_failure(
                        aid, failed_step="professional_account",
                        error_code="profile_step_failed")
            except Exception as exc:  # noqa: BLE001
                self._check_profile_stop(exc)
                self._record_task_failure(
                    aid, exc, failed_step="professional_account",
                    error_code="profile_step_failed")
                self._reraise_profile_stop(exc)
                self.store.step(aid, f"перевод в профессиональный аккаунт не "
                                     f"удался: {str(exc)[:120]}", stage="profile",
                                level="warn", job_id=jid)

    def _maybe_mark_exhausted(self, acc: dict, preset: dict | None,
                              posted_now: int) -> None:
        """Пометить аккаунт «Отработан», если план по пресету выполнен.

        План — это posts_per_acc публикаций у этого аккаунта за всё время
        работы с пресетом. Считаем по истории публикаций: она не чистится
        вместе с jobs, поэтому счётчик стабильный.
        """
        if not preset:
            return
        plan = int(preset.get("posts_per_acc") or 0)
        if plan <= 0:
            return
        pid = int(preset.get("id") or 0)
        if not pid:
            return
        try:
            rows = self.store._all(
                "SELECT COUNT(*) AS n FROM published_history"
                " WHERE preset_id = ? AND LOWER(account_login) = LOWER(?)"
                " AND COALESCE(is_post,1)=1",
                (pid, acc.get("username") or acc.get("name") or ""))
            done = int((rows[0] or {}).get("n") or 0) if rows else 0
            if done >= plan and not acc.get("exhausted"):
                self.store.mark_exhausted(acc["id"], True)
                self.store.step(
                    acc["id"],
                    f"план пресета выполнен: {done}/{plan} — аккаунт "
                    f"помечен «Отработан»",
                    stage="done")
        except Exception as exc:  # noqa: BLE001
            log.debug("отметка «отработан»: %s", exc)

    def _report_login_failure(self, acc: dict, exc: Exception,
                              kind: str, job: dict | None = None) -> None:
        """Вход не удался. Аккаунт выключаем, задания НЕ возвращаем в очередь."""
        classified = classify_exception(exc)
        text = str(classified)[:400] or "без описания"
        ekind = classified.kind

        # ── ПРОКСИ 407: вход не состоялся, но аккаунт не виноват ──
        # Раньше этот случай шёл общим путём: статус «error», кулдаун на
        # 180 минут, плюс дневная ошибка аккаунту. Аккаунт с идеальной
        # сессией простаивал из-за мёртвого адреса.
        if ekind == ErrorKind.PROXY:
            self._record_task_failure(
                acc["id"], classified, failed_step="login",
                error_code="network_error", skipped_steps=(
                    "current_user", "warmup", "profile", "stories", "publish"))
            self.store.log(acc["id"], "warn",
                           f"[{kind}] вход: прокси отказал (407) — "
                           f"аккаунт не наказан")
            self.store.step(
                acc["id"], "прокси отказал в авторизации (407) — "
                           "сессия цела, меняю адрес", stage="proxy",
                level="warn")
            self.store.set_status(acc["id"], "ok",
                                  f"прокси 407: {text[:180]}")
            self._switch_proxy(acc, "HTTP 407", job=job)
            return

        if ekind == ErrorKind.BANNED:
            self._record_task_failure(
                acc["id"], classified, failed_step="login",
                error_code="step_exception", skipped_steps=(
                    "current_user", "warmup", "profile", "stories", "publish"))
            self.store.set_status(acc["id"], "banned", text[:300])
            self.store.step(
                acc["id"], "⛔ Аккаунт забанен (suspended) — вход прекращён",
                stage="ban", level="error",
                job_id=(job or {}).get("id"))
            self._task_mark("ban", acc, text)
            if self.notifier:
                self.notifier.send(
                    f"🔴 *{acc['username']}* аккаунт забанен (suspended):\n"
                    f"{text[:200]}")
            return

        # ── СЕССИЯ ИСТЕКЛА (login_required) ──
        # Вход по паролю у iOS-аккаунта невозможен, поэтому «перелогин»
        # здесь не помогает: нужна новая сессия. Статус — понятный, задания
        # не возвращаем в очередь (пачка уже погашена вызывающим кодом),
        # файл сессии не трогаем.
        if ekind == ErrorKind.SESSION:
            self._record_task_failure(
                acc["id"], classified, failed_step="login",
                error_code="session_expired", account_status="session_expired",
                session_expired=True, skipped_steps=(
                    "current_user", "warmup", "profile", "stories", "publish"))
            self._protect_account_cooldown(acc["id"], text)
            token_only = False
            if not str(acc.get("password") or "").strip():
                session_blob = str(acc.get("ios_token") or acc.get("cookies") or "")
                try:
                    from . import ios_session as iossess
                    token_only = bool(iossess.extract_token(session_blob))
                except Exception:  # noqa: BLE001
                    token_only = bool(acc.get("ios_token"))
            recovery = (
                "только iOS-токен, пароля нет — автоматический вход остановлен; "
                "импортируй новую сессию"
                if token_only else
                "нужна новая iOS-сессия; парольный fallback не выполняется")
            self.store.log(acc["id"], "error",
                           f"[{kind}] вход: сессия отклонена, причина: {text}")
            self.store.step(
                acc["id"], f"❌ сессия отклонена: {text[:300]} · {recovery}",
                stage="session", level="error",
                job_id=(job or {}).get("id"))
            self.store.set_status(acc["id"], "login_required",
                                  f"Сессия истекла (login_required): "
                                  f"{text[:200]}")
            # выключаем аккаунт: иначе следующая задача снова возьмёт его
            # в работу и снова упрётся в ту же мёртвую сессию
            try:
                self.store.update_account(acc["id"], enabled=0)
            except Exception as exc:  # noqa: BLE001
                log.debug("выключение аккаунта с истёкшей сессией: %s", exc)
            if self.notifier:
                self.notifier.send(
                    f"🔴 *{acc['username']}* сессия истекла "
                    f"(login_required).\nНужна новая iOS-сессия "
                    f"(Base64 / Bearer IGT:2).\n{text[:200]}")
            return

        if ekind != ErrorKind.PROXY:
            self._record_task_failure(
                acc["id"], classified, failed_step="login",
                error_code="step_exception", skipped_steps=(
                    "current_user", "warmup", "profile", "stories", "publish"))
        self.store.log(acc["id"], "error", f"[{kind}] вход: {text}")
        self.store.step(acc["id"], f"❌ вход не удался: {text}", stage="error",
                        level="error")
        self.store.set_status(acc["id"], "error", text[:300])
        self.store.add_error(acc["id"])
        # ставим аккаунт на паузу, чтобы цикл не рванул в него же через
        # полсекунды и не сделал второй вход подряд
        self.store.cooldown(acc["id"],
                            self.store.sint("cooldown_minutes", 180))

        # ── ЧЕКПОИНТ: сессия ЖИВАЯ, аккаунт НЕ выключаем ──
        # checkpoint_required = «подтверди вход с телефона». Это не смерть
        # аккаунта: после подтверждения он работает дальше с той же сессией.
        if ekind == ErrorKind.CHALLENGE:
            self.store.set_status(
                acc["id"], "checkpoint",
                f"Чекпоинт (checkpoint_required): подтверди вход "
                f"с телефона, потом проверь снова")
            if self.notifier:
                self.notifier.send(
                    f"🟠 *{acc['username']}* — чекпоинт (checkpoint_required)."
                    f"\nСессия живая: подтверди вход с телефона и проверь "
                    f"аккаунт снова.\n{text[:200]}")
            return

        # ── АВТОРИЗАЦИЯ: пароль/2FA — нужен ручной вход, ставим на паузу ──
        if ekind == ErrorKind.AUTH:
            self.store.set_status(acc["id"], "login_required", text[:300])
            self.store.update_account(acc["id"], enabled=0)
            if self.notifier:
                self.notifier.send(
                    f"🔴 *{acc['username']}* нужен вход вручную:\n{text}")
            return

        if ekind == ErrorKind.LOGIN_DELAY:
            # вход отложен (частые попытки, антибот). Аккаунт НЕ выключаем и
            # НЕ считаем пароль неверным — просто отдыхаем 30 минут и пробуем
            # снова. Иначе аккаунт выключался навсегда из-за временной помехи.
            mins = 30
            self.store.cooldown(acc["id"], mins)
            self.store.set_status(acc["id"], "pause",
                                  f"вход отложен на {mins} мин: частые попытки")
            if self.notifier:
                self.notifier.send(
                    f"🟡 *{acc['username']}* вход отложен на {mins} мин "
                    f"(Instagram просит подождать)")

        if ekind == ErrorKind.THROTTLE:
            mins = self.store.sint("cooldown_minutes", 180)
            self.store.cooldown(
                acc["id"], mins, reason=f"Instagram throttle: {text}")
            if self.notifier:
                self.notifier.send(f"🟡 *{acc['username']}* пауза {mins} мин")

    # ---------- 9proxy: замена сгоревшего порта ----------

    def _switch_proxy(self, acc: dict, reason: str = "",
                      job: dict | None = None) -> dict | None:
        """
        Переключает аккаунт на СЛЕДУЮЩИЙ рабочий прокси из пула.

        Когда вызывается: классификатор вернул ErrorKind.PROXY —
        прокси ответил 407 Proxy Authentication Required или не поднял
        CONNECT-туннель. Повторять задание через тот же адрес бессмысленно:
        у него кончился трафик либо неверные логин/пароль, и следующий
        заход упрётся в ту же стену.

        Что делает:
          • берёт пул конфигурации job (если ID сохранён в строке задания);
          • исключает текущий прокси аккаунта;
          • пробует адреса по кругу, пропуская занятые другими потоками;
          • привязывает найденный к аккаунту и отпускает прежний лизинг.

        Возвращает новый прокси-словарь или None, если менять не на что
        (единственный адрес в пуле / источник 9proxy / пул пуст).
        Причину пишет в лог задачи — молча не возвращаем.
        """
        try:
            pool = [p for p in self._lease_pool(
                        acc, self._config_for(job) if job else None)
                    if (p.get("dsn") or "").strip()]
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] пул прокси недоступен: %s",
                        acc.get("name"), exc)
            return None

        cur_dsn = (acc.get("proxy_dsn") or "").strip()
        cur_key = proxies.proxy_identity_key(cur_dsn)
        if cur_dsn:
            # Exclude only this full credential/session identity. Providers
            # may reuse host:port while routing distinct usernames separately.
            proxies.LEASES.exclude_temporarily(cur_dsn, seconds=1800)
        cur_id = int(acc.get("proxy_id") or 0)
        others = [p for p in pool
                  if int(p.get("id") or 0) != cur_id
                  and proxies.proxy_identity_key(p.get("dsn") or "") != cur_key
                  and not proxies.LEASES.is_temporarily_excluded(
                      p.get("dsn") or "")]

        if not others:
            self.store.step(
                acc["id"],
                "прокси отказал, но в пуле нет другого адреса — "
                "задание остаётся в очереди, пока не появится рабочий",
                stage="proxy", level="warn")
            self.store.log(
                acc["id"], "warn",
                "переключение прокси: в пуле нет альтернативы "
                f"(адресов {len(pool)}, текущий один)")
            return None

        # занятые другими потоками не трогаем: два аккаунта на одном
        # адресе в одну секунду — заметный признак фермы
        try:
            busy = proxies.LEASES.busy_proxy_ids()
            busy_keys = proxies.LEASES.busy_proxy_keys()
        except Exception as exc:  # noqa: BLE001
            log.warning("не удалось проверить занятые прокси при переключении: %s",
                        exc)
            busy = set()
            busy_keys = set()
        free = [p for p in others
                if int(p.get("id") or 0) not in busy
                and proxies.proxy_identity_key(p.get("dsn") or "")
                not in busy_keys]
        if not free:
            self.store.step(
                acc["id"],
                "прокси отказал, альтернативные адреса заняты другими "
                "потоками — задание остаётся в очереди",
                stage="proxy", level="warn")
            self.store.log(
                acc["id"], "warn",
                "переключение прокси: все альтернативные адреса "
                "заняты другими потоками")
            return None
        cand = free
        if self.store.sbool("proxy_shuffle"):
            cand = list(cand)
            random.shuffle(cand)
        new = cand[0]

        old_name = acc.get("proxy_name") or cur_dsn or "—"
        acc["proxy_id"] = int(new["id"])
        acc["proxy_dsn"] = new["dsn"]
        acc["proxy_name"] = new.get("name") or ""
        acc["proxy_ip"] = new.get("last_ip") or ""
        try:
            self.store.update_account(acc["id"], proxy_id=int(new["id"]))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] proxy_id не сохранился: %s",
                        acc.get("name"), exc)
        # прежний лизинг отпускаем, новый занимаем за этим аккаунтом
        try:
            proxies.LEASES.release(int(acc["id"]))
            proxies.LEASES.claim(int(acc["id"]),
                                 [new], per_proxy=1,
                                 prefer=int(new["id"]))
        except Exception as exc:  # noqa: BLE001
            log.debug("лизинг нового прокси: %s", exc)

        was = f" (#{cur_id})" if cur_id else ""
        now = f"#{new['id']} {acc['proxy_name'] or acc['proxy_dsn']}"
        self.store.log(
            acc["id"], "warn",
            f"прокси {old_name}{was} не пустил ({reason or 'ошибка прокси'}) "
            f"— переключаюсь на {now} и повторяю")
        self.store.step(
            acc["id"],
            f"прокси {old_name} не пустил — переключаюсь на "
            f"{acc['proxy_name'] or 'другой адрес'}",
            stage="proxy", level="warn")
        return new

    def _is_proxy9(self, acc: dict) -> bool:
        """Прокси выдан API 9proxy? (у него порт в подписке, его можно менять)"""
        dsn = acc.get("proxy_dsn") or ""
        return "9proxy.com" in dsn or "9proxy" in dsn

    def _replace_proxy9(self, acc: dict) -> dict:
        """
        Меняет сгоревший порт 9proxy на свежий и перепривязывает к аккаунту.

        Зачем: при 429 / HTML-заглушке виноват IP, а не аккаунт. Ретрай в тот
        же статический порт гарантированно упрётся в ту же стену, только
        усугубит. Поэтому порт идёт в фильтр провайдера, берём новый,
        проверяем, что он живой, и продолжаем.
        """
        aid = acc["id"]
        key = self.store.setting("proxy9_key", "")
        country = self.store.setting("proxy9_country", "")
        old = acc.get("proxy_dsn") or ""

        if not key:
            self.store.log(aid, "warn",
                           "9proxy: API-ключ не задан — порт заменить не могу")
            return {"ok": False, "reason": "нет ключа 9proxy"}

        self.store.step(aid, "9proxy: меняю сгоревший порт", stage="proxy")
        res = proxies.proxy9_replace(key, old, country=country)
        if not res.get("ok"):
            self.store.step(aid, f"9proxy: не вышло — {res.get('error')}",
                            stage="proxy", level="error")
            return res

        # перепривязка: строка прокси у аккаунта + запись в таблице прокси
        new_dsn = res["dsn"]
        self.store.update_account(aid, proxy_id=acc.get("proxy_id"))
        pid = acc.get("proxy_id")
        if pid:
            proxy_name = f"9proxy-{res.get('ip') or res['new_port']}"
            self.store.update_proxy(pid, dsn=new_dsn, name=proxy_name,
                                    last_ip=res.get("ip", ""), status="ok",
                                    last_check=time.time())
            acc["proxy_dsn"] = new_dsn
            acc["proxy_name"] = proxy_name
            acc["proxy_ip"] = res.get("ip", "")
        self.store.step(
            aid, f"9proxy: порт {res['old_port']} → {res['new_port']}"
                 f" (IP {res.get('ip') or '?'})", stage="proxy")
        self.store.log(aid, "info",
                       f"9proxy: порт {res['old_port']} заменён на "
                       f"{res['new_port']} после 429")
        return res

    def _cancel_batch(self, acc: dict, reason: str,
                      skip_ids=None) -> int:
        """
        Гасит ОСТАТОК пачки аккаунта — ДО планирования таймера задержки.

        Зачем именно здесь. При `login_required`/`checkpoint_required`
        пачку нельзя ни продолжать, ни возвращать в очередь: следующий заход
        на мёртвой сессии — прямой путь к бану. Раньше снятие остатка
        происходило ПОСЛЕ обработчика ошибки, а тот успевал поставить
        аккаунту кулдаун/отложенный старт. В итоге в логе было
        «очередь стоит — отложенный старт до 22:40» для заданий, которые
        уже отменены, — и непонятно, работает программа или зависла.

        Уже закрытые задания (published/failed/cancelled/stopped) не
        трогаем: `finish_job` поверх 'published' превратил бы успешный пост
        в ошибку.
        """
        skip = {int(x) for x in (skip_ids or []) if x}
        jobs = [j for j in (self._batch_jobs or []) if j]
        if not jobs:
            # Пачка не сохранена в контексте (прямой вызов) — берём всё
            # ожидающее по аккаунту: это и есть его невыполненная пачка.
            try:
                jobs = self.store.pending_jobs(acc["id"])
            except Exception as exc:  # noqa: BLE001
                log.error("[%s] не загружена пачка для отмены: %s",
                          acc.get("id"), exc)
                jobs = []
        cancelled = 0
        for item in jobs:
            jid = int((item or {}).get("id") or 0)
            if not jid or jid in skip:
                continue
            try:
                current = self.store.job(jid)
            except Exception as exc:  # noqa: BLE001
                log.error("[%s] статус job #%s не прочитан для отмены: %s",
                          acc.get("id"), jid, exc)
                continue
            if not current or current.get("status") in (
                    "cancelled", "stopped", "published", "failed"):
                continue
            try:
                self.store.finish_job(jid, "failed", error=reason[:1000])
                cancelled += 1
            except Exception as exc:  # noqa: BLE001
                log.error("[%s] job #%s не отменена после ошибки аккаунта: %s",
                          acc.get("id"), jid, exc)
                continue
        if cancelled:
            try:
                self.store.log(acc["id"], "warn",
                               f"остаток пачки отменён ({cancelled} заданий): "
                               f"{reason[:200]}")
                self.store.step(acc["id"],
                                f"⛔ остаток пачки отменён: {cancelled} заданий "
                                f"— {reason[:160]}", stage="stop", level="warn")
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] отменённые задания записаны без лога: %s",
                          acc.get("id"), exc)
        return cancelled

    # Профильная фаза глотала ЛЮБУЮ ошибку: 403 login_required от
    # set_biography превращался в «описание не изменено» (warn), и воркер
    # шёл дальше — залив обложки и ролика на аккаунте с мёртвой сессией.
    # Эти типы обязаны прерывать задачу: их гасит _handle_error.
    _FATAL_KINDS = (ErrorKind.SESSION, ErrorKind.AUTH, ErrorKind.CHALLENGE,
                    ErrorKind.BANNED)

    def _reraise_fatal(self, exc: Exception) -> None:
        """Пробрасывает исключение, если это мёртвая сессия/бан/чекпоинт."""
        kind = getattr(exc, "kind", None)
        if kind is None:
            try:
                from .engines.base import classify_exception
                kind = classify_exception(exc).kind
            except Exception as classify_exc:  # noqa: BLE001
                log.debug("классификация критической ошибки не удалась: %s",
                          classify_exc)
                kind = None
        if kind in self._FATAL_KINDS:
            raise

    def _protect_account_cooldown(self, account_id: int, reason: str = "") -> None:
        """Persist the configured account protection deadline after terminal errors."""
        try:
            minutes = max(1, self.store.sint("cooldown_minutes", 180))
            until = time.time() + minutes * 60
            current = self.store.account(int(account_id)) or {}
            until = max(until, float(current.get("cooldown_until") or 0))
            self.store.update_account(int(account_id), cooldown_until=until)
            self.store.log(int(account_id), "warn",
                           f"защитная пауза {minutes} мин: "
                           f"{str(reason or 'ошибка задания')[:180]}")
        except Exception as exc:  # noqa: BLE001
            log.warning("cooldown protection for account %s: %s", account_id, exc)

    def _handle_error(self, job: dict, acc: dict, exc: Exception,
                      kind: str) -> None:
        classified = classify_exception(exc)
        ekind = classified.kind
        retryable = classified.retryable
        text = str(classified)[:500]

        def task_error_attr(name, default=""):
            for target in (exc, classified, getattr(classified, "raw", None),
                           getattr(exc, "raw", None)):
                value = getattr(target, name, None) if target is not None else None
                if value not in (None, ""):
                    return value
            return default

        jid = int(job.get("id") or 0)
        try:
            current = self.store.job(jid) if jid else None
        except Exception as job_lookup_error:  # noqa: BLE001
            log.debug("не удалось прочитать job %s: %s",
                      jid, type(job_lookup_error).__name__)
            current = None
        if jid and not current:
            return
        current_status = str((current or {}).get("status") or "").lower()
        if jid and current_status != "running":
            return
        task_id = int((current or job).get("task_id") or 0)
        if task_id:
            try:
                task = self.store.task(task_id)
            except Exception as task_lookup_error:  # noqa: BLE001
                log.debug("не удалось прочитать task %s: %s",
                          task_id, type(task_lookup_error).__name__)
                task = None
            if str((task or {}).get("status") or "").lower() in {
                    "done", "complete", "completed", "failed", "partial_failed",
                    "session_expired", "stopped", "cancelled", "error"}:
                return
        stop_requested = False
        try:
            stop_requested = self._job_should_stop(job)
        except Exception as stop_check_error:  # noqa: BLE001
            log.debug("не удалось проверить stop для job %s: %s",
                      job.get("id"), type(stop_check_error).__name__)
        if (stop_requested and current
                and current_status in {"running", "stopped", "cancelled"}
                and ekind not in {
                    ErrorKind.SESSION, ErrorKind.AUTH, ErrorKind.CHALLENGE,
                    ErrorKind.BANNED}):
            if current.get("status") == "running":
                self.store.finish_job(
                    int(job["id"]), "stopped",
                    error="stopped by user", engine=kind)
            return
        self.store.log(acc["id"], "error", f"[{kind}] {text}")
        self.store.step(acc["id"], f"{text[:400]}", stage="error",
                        job_id=job.get("id"), level="error")

        # ═══ СЕССИЯ ИСТЕКЛА (HTTP 403 login_required) ═══
        # Отдельная ветка, а не «бан» и не «ошибка». У iOS-аккаунта нет
        # пароля, перелогин невозможен: пачку надо ОСТАНОВИТЬ, аккаунту —
        # статус «Сессия истекла», и ни в коем случае не крутить задание по
        # кругу (каждая повторная попытка на мёртвой сессии — прямой путь
        # к бану). Файл сессии не трогаем: пользователь может переимпортировать
        # ту же сессию или вставить новую.
        if ekind == ErrorKind.SESSION:
            failed_step = (task_error_attr("_kraken_task_failed_step")
                           or self._ctx_get("_active_task_step") or "publish")
            error_code = (task_error_attr("_kraken_task_error_code")
                          or "session_expired")
            self._record_task_failure(
                acc["id"], classified, failed_step=failed_step,
                error_code=error_code, account_status="session_expired",
                session_expired=True,
                skipped_steps=self._skipped_steps_after(failed_step))
            # Сначала гасим остаток пачки, потом — статус и выключение
            # аккаунта. Порядок важен: снятие с очереди должно произойти
            # ДО любого кулдауна/отложенного старта.
            self._batch_aborted = True
            self._cancel_batch(
                acc, f"сессия истекла (login_required): {text[:200]}",
                skip_ids=[job.get("id")])
            self.store.finish_job(job["id"], "failed", error=text, engine=kind)
            self._protect_account_cooldown(acc["id"], text)
            self.store.set_status(
                acc["id"], "login_required",
                f"Сессия истекла (login_required): {text[:200]}")
            self.store.log(acc["id"], "error",
                           "сессия истекла (login_required) — залив "
                           "остановлен; перелогин невозможен (нет пароля), "
                           "файл сессии не изменён")
            # и убираем аккаунт из очереди, чтобы он не повторял тот же
            # мёртвый вход в следующей задаче
            try:
                self.store.update_account(acc["id"], enabled=0)
            except Exception as exc:  # noqa: BLE001
                log.debug("выключение аккаунта с истёкшей сессией: %s", exc)
            self.store.step(acc["id"], "⛔ сессия истекла (login_required) — "
                                       "залив остановлен", stage="session",
                            level="error", job_id=job.get("id"))
            self._task_mark("session", acc, text)
            if self.notifier:
                self.notifier.send(
                    f"🔴 *{acc['username']}* сессия истекла "
                    f"(login_required):\n{text[:300]}\n"
                    f"Залив остановлен. Нужна новая iOS-сессия.")
            return

        if ekind in (ErrorKind.AUTH, ErrorKind.CHALLENGE, ErrorKind.BANNED):
            failed_step = (task_error_attr("_kraken_task_failed_step")
                           or self._ctx_get("_active_task_step") or "publish")
            error_code = (task_error_attr("_kraken_task_error_code")
                          or "step_exception")
            self._record_task_failure(
                acc["id"], classified, failed_step=failed_step,
                error_code=error_code,
                skipped_steps=self._skipped_steps_after(failed_step))
            # Бан/чекпоинт: пачку дальше не везём. Остаток снимаем ДО
            # статуса «Бан»/«Чекпоинт» и любых пауз — иначе отменённые
            # задания выглядят как «очередь стоит — отложенный старт».
            self._batch_aborted = True
            self._cancel_batch(
                acc, f"{'чекпоинт' if ekind == ErrorKind.CHALLENGE else 'бан (suspended)' if ekind == ErrorKind.BANNED else 'бан'}"
                     f": {text[:200]}",
                skip_ids=[job.get("id")])
            self.store.finish_job(job["id"], "failed", error=text, engine=kind)
            self._protect_account_cooldown(acc["id"], text)
            # ═══ П.4: ТОЧНЫЙ СТАТУС, А НЕ «challenge» НА ВСЁ ═══
            # Раньше ЛЮБАЯ AUTH-ошибка ставила статус «challenge» и
            # выключала аккаунт (enabled=0). Из-за этого забаненный
            # аккаунт выглядел как «нужен вход», а учебный прогон
            # продолжал лить ролики на мёртвый аккаунт.
            #
            # Теперь:
            #   чекпоинт → статус «Чекпоинт», аккаунт ОСТАЁТСЯ включён
            #             (в KODA после ручного входа он продолжает работу);
            #   бан      → статус «Бан»,   аккаунт НЕ выключается
            #             (выключение — отдельное решение оператора;
            #             главное — он больше не «Отработан» и не в очереди).
            is_challenge = (ekind == ErrorKind.CHALLENGE
                            or (ekind != ErrorKind.BANNED
                                and ("challenge" in text.lower()
                                     or "checkpoint" in text.lower()
                                     or "чекпоинт" in text.lower())))
            if is_challenge:
                self.store.set_status(acc["id"], "challenge", text[:300])
                self.store.log(
                    acc["id"], "warn",
                    "чекпоинт: аккаунт не выключен — войди вручную, "
                    "после входа он продолжит работу")
            else:
                terminal_status = ("banned" if ekind == ErrorKind.BANNED
                                   else "ban")
                self.store.set_status(acc["id"], terminal_status, text[:300])
                self.store.log(
                    acc["id"], "error",
                    "аккаунт забанен/разлогинен: залив остановлен, "
                    f"статус «{terminal_status}»")
                # снимаем бейдж «Отработан», если он был выставлен
                try:
                    self.store.mark_exhausted(acc["id"], False)
                except Exception as exc:  # noqa: BLE001
                    log.debug("сброс бейджа «отработан»: %s", exc)
            self._task_mark("ban", acc, text)
            if self.notifier:
                word = "Чекпоинт — нужен вход" if is_challenge else "Бан"
                self.notifier.send(f"🔴 *{acc['username']}* {word}:\n{text}")
            return

        stop_after_step = bool(
            getattr(exc, "_kraken_stop_task_after_step", False)
            or getattr(classified, "_kraken_stop_task_after_step", False)
            or getattr(getattr(classified, "raw", None),
                       "_kraken_stop_task_after_step", False))
        if stop_after_step:
            failed_step = (getattr(exc, "_kraken_task_failed_step", "")
                           or getattr(classified, "_kraken_task_failed_step", "")
                           or self._ctx_get("_active_task_step") or "profile")
            code = (getattr(exc, "_kraken_task_error_code", "")
                    or getattr(classified, "_kraken_task_error_code", "")
                    or "profile_step_failed")
            self._batch_aborted = True
            self._cancel_batch(
                acc, f"profile fail-fast at {failed_step}",
                skip_ids=[job.get("id")])
            self._record_task_failure(
                acc["id"], classified, failed_step=failed_step,
                error_code=code,
                skipped_steps=(getattr(exc, "_kraken_skipped_steps", ())
                               or getattr(classified, "_kraken_skipped_steps", ())),
                avatar_update_status=task_error_attr(
                    "avatar_update_status", None),
                ig_status=task_error_attr("avatar_ig_status", None))
            self.store.finish_job(job["id"], "failed", error=text, engine=kind)
            self.store.set_status(acc["id"], "error",
                                  f"остановлено после ошибки шага {failed_step}")
            self._task_count(acc["id"], failed=1)
            return

        if ekind == ErrorKind.THROTTLE:
            status = self.store.bump_job(
                job["id"], self.store.sint("max_attempts", 3),
                defer_terminal=True)
            if status not in {"pending", "failed"}:
                return
            if status == "failed":
                failed_step = self._ctx_get("_active_task_step") or "publish"
                self._record_task_failure(
                    acc["id"], classified, failed_step=failed_step,
                    error_code="http_error",
                    skipped_steps=self._skipped_steps_after(failed_step))
                self.store.finish_job(job["id"], "failed", error=text, engine=kind)
            mins = self.store.sint("cooldown_minutes", 180)
            self.store.cooldown(
                acc["id"], mins, reason=f"Instagram throttle: {text}")
            self._task_mark("limit", acc, text)
            if self.notifier:
                self.notifier.send(f"🟡 *{acc['username']}* пауза {mins} мин")
            return

        if ekind == ErrorKind.MEDIA:
            failed_step = self._ctx_get("_active_task_step") or "publish"
            self._record_task_failure(
                acc["id"], classified, failed_step=failed_step,
                error_code="step_exception",
                skipped_steps=self._skipped_steps_after(failed_step))
            self.store.finish_job(job["id"], "failed", error=text, engine=kind)
            self.store.update_creative(job["creative_id"], enabled=0)
            if self.notifier:
                self.notifier.send(f"🎬 *{acc['username']}* креатив забракован:\n{text}")
            return

        # --- ответ 200 не разобрался: виноват НЕ аккаунт ---
        # «Status 200: JSONDecodeError ... >>> '@2)lZ...'» — сжатие или
        # битый поток, а не мёртвые куки. Задание пробуем ещё раз, аккаунт
        # НЕ наказываем: ни статуса error, ни дневных ошибок, ни кулдауна.
        if ekind == ErrorKind.PARSE:
            status = self.store.bump_job(
                job["id"], self.store.sint("max_attempts", 3),
                defer_terminal=True)
            if status not in {"pending", "failed"}:
                return
            if status == "failed":
                failed_step = self._ctx_get("_active_task_step") or "publish"
                self._record_task_failure(
                    acc["id"], classified, failed_step=failed_step,
                    error_code="step_exception",
                    skipped_steps=self._skipped_steps_after(failed_step))
                self.store.finish_job(job["id"], "failed", error=text, engine=kind)
                self._protect_account_cooldown(acc["id"], text)
                self.store.set_status(acc["id"], "error",
                                      f"повторы исчерпаны: {text[:180]}")
            else:
                self.store.set_status(acc["id"], "ok",
                                      f"разбор ответа: {text[:200]}")
            self.store.log(acc["id"], "warn",
                           "ответ 200 не разобран (сжатие/битый поток) — "
                           "аккаунт жив, куки не трогаю")
            if self.notifier:
                self.notifier.send(
                    f"🧩 *{acc['username']}* ошибка разбора ответа:\n{text[:300]}")
            return

        # ═══ ПРОКСИ ОТКАЗАЛ В АВТОРИЗАЦИИ (407 / CONNECT) ═══
        # Отдельная ветка, а не «сеть»: здесь точно известно, что виноват
        # адрес прокси, и известно, что делать — переключиться на другой.
        # Аккаунт НЕ наказываем: ни статуса «error», ни дневных ошибок,
        # ни кулдауна, и уж точно не «Сессия истекла» — сессия цела.
        if ekind == ErrorKind.PROXY:
            # Старый transport нельзя оставлять жить после смены адреса:
            # curl_cffi держит HTTP/2/SOCKS connection pool с прежним proxy.
            old_engine = getattr(self, "_engines", {}).get(acc["id"]) if hasattr(self, "_engines") else None
            if old_engine is not None:
                try:
                    old_engine.close()
                except Exception as exc:  # noqa: BLE001
                    log.debug("закрытие engine перед proxy rotation: %s", exc)
            status = self.store.bump_job(
                job["id"], self.store.sint("max_attempts", 3),
                defer_terminal=True)
            if status not in {"pending", "failed"}:
                return
            if status == "failed":
                failed_step = self._ctx_get("_active_task_step") or "publish"
                self._record_task_failure(
                    acc["id"], classified, failed_step=failed_step,
                    error_code="network_error",
                    skipped_steps=self._skipped_steps_after(failed_step))
                self.store.finish_job(job["id"], "failed", error=text, engine=kind)
                self._protect_account_cooldown(acc["id"], text)
                self.store.set_status(acc["id"], "error",
                                      f"повторы прокси исчерпаны: {text[:160]}")
                return
            self.store.set_status(acc["id"], "ok",
                                  f"прокси 407: {text[:180]}")
            self.store.log(acc["id"], "warn",
                           "прокси отказал в авторизации (407) — "
                           "сессия Instagram цела, меняю адрес")
            # 9proxy: порт привязан к аккаунту, поэтому «следующий из
            # пула» не подходит — заказываем замену порта.
            switched = None
            if self._is_proxy9(acc) and self.store.sbool(
                    "proxy9_auto_replace", "1"):
                try:
                    self._replace_proxy9(acc)
                    switched = acc.get("proxy_dsn")
                except Exception as exc:  # noqa: BLE001
                    log.warning("[%s] замена порта 9proxy: %s",
                                acc.get("name"), exc)
            if not switched:
                switched = self._switch_proxy(acc, "HTTP 407", job=job)
            # Queue the retry only if the task still accepts work; a stop
            # request may have cancelled the pending row during proxy rotation.
            retry_at = time.time() if switched else time.time() + 120
            if not self.store.reschedule_job(int(job["id"]), retry_at):
                return
            if not switched:
                # менять не на что — откладываем, чтобы не долбить
                # один и тот же мёртвый адрес в цикле
                self.store.log(
                    acc["id"], "error",
                    "прокси 407: заменить нечем — добавь адреса в пул, "
                    "иначе аккаунт не выйдет в сеть")
            if self.notifier:
                self.notifier.send(
                    f"🔌 *{acc['username']}* прокси 407 — "
                    f"{'переключил адрес' if switched else 'замены нет'}")
            return

        # --- сеть/прокси: виноват НЕ аккаунт ---
        # Ставим задание обратно в очередь и не наказываем аккаунт:
        # ни статуса «error», ни дневных ошибок, ни кулдауна.
        # Иначе один мёртвый прокси помечал живой аккаунт баненным.
        if ekind == ErrorKind.NETWORK:
            status = self.store.bump_job(
                job["id"], self.store.sint("max_attempts", 3),
                defer_terminal=True)
            if status not in {"pending", "failed"}:
                return
            if status == "failed":
                failed_step = self._ctx_get("_active_task_step") or "publish"
                self._record_task_failure(
                    acc["id"], classified, failed_step=failed_step,
                    error_code="network_error",
                    skipped_steps=self._skipped_steps_after(failed_step))
                self.store.finish_job(job["id"], "failed", error=text, engine=kind)
                self._protect_account_cooldown(acc["id"], text)
                self.store.set_status(acc["id"], "error",
                                      f"повторы сети исчерпаны: {text[:160]}")
                return
            self.store.set_status(acc["id"], "ok",
                                  f"сеть/прокси: {text[:200]}")
            self.store.log(acc["id"], "warn",
                           "сетевая ошибка — аккаунт жив, менять надо прокси")
            # 429 или HTML-заглушка на прокси из 9proxy: порт сгорел.
            # Меняем его сразу, а не ретраим в тот же статический IP —
            # иначе следующий заход гарантированно упрётся в ту же стену.
            if self._is_proxy9(acc) and self.store.sbool("proxy9_auto_replace", "1"):
                self._replace_proxy9(acc)
            if self.notifier:
                self.notifier.send(
                    f"🌐 *{acc['username']}* сеть/прокси:\n{text[:300]}")
            return

        status = self.store.bump_job(
            job["id"], self.store.sint("max_attempts", 3),
            defer_terminal=True)
        if status not in {"pending", "failed"}:
            return
        if status == "failed":
            failed_step = self._ctx_get("_active_task_step") or "publish"
            self._record_task_failure(
                acc["id"], classified, failed_step=failed_step,
                error_code="step_exception",
                skipped_steps=self._skipped_steps_after(failed_step))
        self.store.finish_job(job["id"], status, error=text, engine=kind)
        if status == "failed":
            self._protect_account_cooldown(acc["id"], text)
        count = self.store.add_error(acc["id"])
        self.store.set_status(acc["id"], "error", text[:300])
        if count >= self.store.sint("max_daily_errors", 3):
            self.store.cooldown(acc["id"],
                                self.store.sint("cooldown_minutes", 180))
        if self.notifier and not retryable:
            self.notifier.send(f"🔴 *{acc['username']}*: {text}")

    # ---------- цикл ----------

    # ---------- принудительное возобновление задачи ----------

    def force_resume_task(self, tid: int,
                          *, clear_all_cooldowns: bool = False) -> dict:
        """
        «Запустить сейчас (сбросить паузы)» для конкретной задачи.

        Что делает, по порядку:
          1. находит задание воркера (job) по task_id;
          2. обнуляет его scheduled_at — отложенный старт больше не держит;
          3. ставит force_now=1 — задание перестанет ждать рабочего окна;
          4. снимает сетевые паузы у аккаунтов задачи.

        Чего НЕ делает: не снимает паузы Instagram (THROTTLE/CHALLENGE) и
        не трогает аккаунты, у которых уже идёт работа. Обойти паузу
        площадки кнопкой — это ускорить бан, а не запуск.

        Возвращает словарь для API: что именно снято и что осталось.
        """
        now = time.time()
        jobs = self.store._all(
            "SELECT id, account_id, status FROM jobs"
            " WHERE COALESCE(task_id, 0) = ?"
            " AND status IN ('pending', 'running')", (int(tid),))
        if not jobs:
            # Задача ещё в статусе scheduled: её никто не ставил в
            # очередь, поэтому снимать паузы нечего — но кнопку нажали
            # именно чтобы стартовать СЕЙЧАС, а не в назначенный час.
            # Сигналим наверх, эндпоинт выполнит немедленный запуск.
            return {"ok": False, "not_started": True,
                    "reason": "задача ещё не в очереди — запускаю сейчас",
                    "cleared": [], "kept": [], "jobs": 0}

        aids = sorted({int(j["account_id"]) for j in jobs
                       if j.get("account_id")})

        # 1-2-3: снять отложенный старт и поставить флаг «сейчас»
        moved = 0
        for j in jobs:
            if j.get("status") != "pending":
                # running уже работает — сдвигать нечего
                continue
            self.store._exec(
                "UPDATE jobs SET scheduled_at = ?, force_now = 1"
                " WHERE id = ? AND status = 'pending'", (now, int(j["id"])))
            moved += 1

        # 4: паузы аккаунтов
        res = self.store.reset_cooldowns(
            aids, only_network=not clear_all_cooldowns,
            reason=f"кнопка «запустить сейчас» (задача #{tid})")
        reset_errors = self.store.reset_error_limit(aids)

        try:
            self.store.task_log(
                tid, "info",
                f"принудительный запуск: снят отложенный старт у {moved} "
                f"заданий" +
                (f", сняты паузы: {', '.join(res['cleared'][:8])}"
                 if res["cleared"] else
                 ", пауз для снятия не было"),
                is_detail=0)
            if res["kept"]:
                self.store.task_log(
                    tid, "warn",
                    "паузы Instagram не сняты (обход = бан): "
                    + ", ".join(res["kept"][:8]), is_detail=0)
            if reset_errors:
                self.store.task_log(
                    tid, "info", "сброшена блокировка по лимиту ошибок: "
                    + ", ".join(reset_errors[:8]), is_detail=0)
        except Exception as exc:  # noqa: BLE001
            log.warning("журнал принудительного запуска %s: %s", tid, exc)

        if self.notifier:
            try:
                self.notifier.send(
                    f"⚡ Задача #{tid}: запуск без ожидания · старт снят у "
                    f"{moved} заданий · пауз снято {len(res['cleared'])}"
                    + (f" · оставлено {len(res['kept'])}" if res["kept"] else ""))
            except Exception as exc:  # noqa: BLE001
                log.debug("уведомление о принудительном запуске #%s не отправлено: %s",
                          tid, exc)

        # разбудить цикл: без этого следующий заход будет только через
        # time.sleep(5) — а пользователь ждёт «сейчас»
        self._explain_at = 0.0
        self.queue_status = {}
        return {"ok": True, "reason": "", "cleared": res["cleared"],
                "kept": res["kept"], "jobs": moved}

    def _loop(self) -> None:
        """
        Главный цикл воркера.

        Любое исключение внутри итерации НЕ должно убивать поток: раньше один
        сбой (`AttributeError` от пула) завершал цикл навсегда, при этом
        настройка `running` оставалась «1» — интерфейс показывал «В работе»,
        а очередь не двигалась. Теперь ошибка логируется, цикл продолжается.
        """
        log.info("KRAKEN runner запущен")
        last_stats = 0.0
        while not self._stop.is_set():
            try:
                last_stats = self._loop_step(last_stats)
            except Exception as exc:  # noqa: BLE001
                log.exception("сбой в цикле воркера: %s", exc)
                with self._lock:
                    self._busy.clear()
                time.sleep(5)

    def _explain_empty_queue(self) -> None:
        """
        Пишет в task_logs, ПОЧЕМУ очередь стоит. Не чаще раза в 20 секунд.

        Раньше при «jobs есть, но не берутся» в логе не было ни строчки:
        снаружи это выглядело как зависание без причины.
        """
        now = time.time()
        with self._lock:
            if now - self._explain_at < 20:
                return
            self._explain_at = now
        try:
            pend = int((self.store.counts().get("pending") or 0))
        except Exception as exc:  # noqa: BLE001
            log.debug("счётчик очереди недоступен для статуса ожидания: %s", exc)
            return
        if not pend:
            return

        reasons: list[str] = []
        try:
            rows = self.store._all(
                "SELECT j.id, j.account_id, j.scheduled_at, a.username,"
                " a.enabled, a.cooldown_until, a.status, a.exhausted"
                " FROM jobs j LEFT JOIN accounts a ON a.id = j.account_id"
                " JOIN tasks t ON t.id = j.task_id"
                " WHERE j.status = 'pending' ORDER BY j.scheduled_at LIMIT 5")
        except Exception as exc:  # noqa: BLE001
            self._queue_note(f"не смог разобрать очередь: {exc}")
            return

        soonest: float | None = None
        busy_same = 0
        busy_names: list[str] = []
        for r in rows:
            if not r.get("id"):
                continue
            at = float(r.get("scheduled_at") or 0)
            if at > now:
                if soonest is None or at < soonest:
                    soonest = at
                continue
            if not r.get("username"):
                reasons.append(f"#{r['id']}: аккаунт удалён")
                continue
            if not r.get("enabled"):
                reasons.append(f"#{r['id']} {r['username']}: аккаунт выключен")
                continue
            if (r.get("cooldown_until") or 0) > now:
                left = int((r["cooldown_until"] - now) / 60) + 1
                reasons.append(
                    f"#{r['id']} {r['username']}: пауза после ошибки, "
                    f"ещё {left} мин")
                continue
            if r.get("exhausted"):
                reasons.append(f"#{r['id']} {r['username']}: отработан по плану")
                continue
            if r["account_id"] in self._busy:
                # П.5: НЕ перечисляем чужие задачи по номерам.
                # Раньше сюда попадало «#94 zoey155346.bennett: аккаунт
                # уже в работе» — и это уходило в лог АКТИВНОЙ задачи,
                # где номер #94 не значит ничего.
                busy_same += 1
                if r["username"] not in busy_names:
                    busy_names.append(r["username"])
                continue
            reasons.append(f"#{r['id']} {r['username']}: не подошёл под фильтр")

        if busy_same and self.busy_count > 0:
            # одна строка вместо списка задач: «ещё N на аккаунтах,
            # которые уже в работе»
            reasons.insert(0, f"{busy_same} заданий ждут аккаунтов, "
                              f"которые уже в работе")
        if soonest is not None:
            left = int(soonest - now)
            reasons.insert(0, f"отложенный старт до "
                              f"{_fmt_hm(soonest, self.store)} (через {left} с)")

        if not reasons:
            reasons.append(f"{pend} заданий ждут, но ни одно не подошло "
                           f"под фильтр выборки")

        ok, why = True, ""
        try:
            accs = self.store.accounts(only_enabled=True)
            for a in accs:
                ok, why = self.can_post(a)
                if not ok:
                    break
        except Exception as exc:  # noqa: BLE001
            log.warning("проверка доступности публикации в очереди не удалась: %s",
                        exc)
            ok, why = False, "не удалось проверить условия публикации"
        if not ok and why:
            reasons.append(f"рабочее окно: {why}")

        # Все потоки заняты — это не простой, а работа. Пользователь
        # видел «очередь стоит» и думал, что программа зависла, хотя
        # аккаунты как раз заливались.
        busy = self.busy_count
        conc = max(1, min(20, self.store.sint("concurrency", 2)))
        if busy >= conc and not reasons:
            self.queue_status = {
                "text": f"заняты все потоки ({busy} из {conc}) — "
                        f"{pend} заданий в работе по очереди",
                "until": 0.0, "left": 0, "pending": pend, "ts": now,
            }
            key = f"очередь ждёт: заняты все потоки ({busy} из {conc})"
            if key != self._queue_reason:
                self._queue_reason = key
                self._queue_note(key + f" — {pend} заданий в работе по очереди")
            return
        if busy >= conc:
            reasons.insert(0, f"заняты все потоки ({busy} из {conc})")

        # ── ГЛАВНОЕ: не спамим историю ──
        # Раньше сюда приходили каждые 20 секунд, и в логе копились
        # десятки одинаковых строк «очередь стоит — отложенный старт до
        # 20:23 (через 175 с)». Отсчёт в них всё равно устаревал к моменту
        # прочтения. Теперь в историю уходит ОДНА строка при смене
        # состояния (причина изменилась), а живой отсчёт показывается в
        # строке статуса задачи.
        # живой статус для шапки: пересчитывается каждую итерацию,
        # в историю лога не попадает
        self.queue_status = {
            "text": "очередь стоит — " + "; ".join(reasons[:3]),
            "until": float(soonest) if soonest is not None else 0.0,
            "left": int(soonest - now) if soonest is not None else 0,
            "pending": pend,
            "ts": now,
        }
        reason_key = "очередь стоит — " + "; ".join(reasons[:3])
        # сравниваем без таймера: он меняется каждую секунду
        stable_key = _strip_countdown(reason_key)
        if stable_key != self._queue_reason:
            self._queue_reason = stable_key
            self._queue_note(reason_key)

    def _queue_note(self, text: str) -> None:
        """
        Причина простоя очереди — ТОЛЬКО в общий лог, НЕ в лог задачи.

        ═══ П.5: ПОЧЕМУ РАНЬШЕ БЫЛ СПАМ В ЧУЖОЙ ЗАДАЧЕ ═══
        Здесь стояло `store.task_log(current_task_id, ...)`. А
        current_task_id — это АКТИВНАЯ задача (на живой сессии — #4 на
        zoey155346.bennett). В результате в лог #4 каждые 20 секунд
        падали строки про СОВСЕМ ДРУГИЕ задачи:

            очередь стоит — отложенный старт до 22:40 (через 275 с);
            #94 zoey155346.bennett: аккаунт уже в работе

        Задача #4 при этом нормально заливала ролики, и её лог
        превращался в мусор.

        Теперь причина простоя идёт в общий лог программы (там её и
        ищут), а в карточке задачи показывается живая строка статуса
        (queue_status), которая не пишется в историю.
        """
        try:
            self.store.log(None, "info", text)
        except Exception as exc:  # noqa: BLE001
            log.debug("строка статуса очереди не записана в события: %s", exc)

    def _loop_step(self, last_stats: float) -> float:
        """Одна итерация цикла — вынесена, чтобы ловить её целиком."""
        if not self.store.sbool("running"):
            time.sleep(3)
            return last_stats

        concurrency = max(1, min(20, self.store.sint("concurrency", 2)))
        with self._lock:
            free = concurrency - len(self._busy)

        for _ in range(max(0, free)):
            # Ищем задание, аккаунт которого ещё НЕ в работе, и сразу
            # занимаем аккаунт под замком. Раньше проверка и занятие
            # были в разных критических секциях: два потока успевали
            # взять два разных задания одного аккаунта и входили в него
            # одновременно — отсюда двойной вход в логе.
            with self._lock:
                locked = {aid for aid, lock in self._account_locks.items()
                          if lock.locked()}
                job = self.store.next_job(exclude_accounts=set(self._busy) | locked)
                if not job:
                    # Задания есть, но фильтр их не пускает — молчать
                    # нельзя: интерфейс показывал «задание запущено», а в
                    # логе не было ни строки, и причину приходилось
                    # выяснять вручную по базе.
                    self._explain_empty_queue()
                    break
                self._busy.add(job["account_id"])
                # очередь пошла — следующая остановка снова попадёт в лог
                if self._queue_reason:
                    self._queue_reason = ""
                self.queue_status = {}
            if not self.store.claim_job(job["id"]):
                with self._lock:
                    self._busy.discard(job["account_id"])
                continue
            # пул мог не создаться (прямой вызов _loop, сбой start) —
            # без этой проверки поток падал с AttributeError: 'NoneType'
            # object has no attribute 'submit', и аккаунт навсегда
            # оставался в _busy, а задание — в 'running'
            if self._pool is None:
                workers = max(8, min(32, concurrency + 4))
                self._pool = ThreadPoolExecutor(
                    max_workers=workers, thread_name_prefix="kraken")
            try:
                self._pool.submit(self._process_job, job)
            except RuntimeError as exc:
                # пул уже закрыт (остановка) — возвращаем задание в очередь
                log.warning("не поставил задание %s в пул: %s", job["id"], exc)
                self.store.reschedule_job(int(job["id"]), time.time())
                with self._lock:
                    self._busy.discard(job["account_id"])

        # автосбор статистики НЕ должен пересекаться с заливом:
        # иначе в один аккаунт входят дважды — воркер льёт, а сборщик
        # статистики параллельно логинится, и это выглядит как два входа
        interval = self.store.sint("stats_interval_hours", 6) * 3600
        auto_stats_on = self.store.sbool("auto_stats")
        with self._lock:
            idle = not self._busy
        pend = self.store.counts().get("pending") or 0
        if (auto_stats_on and interval and idle and not pend
                and time.time() - last_stats > interval):
            last_stats = time.time()
            threading.Thread(target=self._auto_stats, daemon=True).start()
        time.sleep(5)
        return last_stats

    def _auto_stats(self) -> None:
        from .stats import StatsCollector
        try:
            c = StatsCollector(self.store, self.sessions_dir)
            c.collect_all()
            if self.notifier:
                self.notifier.send(c.text_report())
        except Exception as exc:  # noqa: BLE001
            log.warning("автостатистика: %s", exc)

    def start(self) -> None:
        """
        Запускает фоновый цикл.

        ВАЖНО: раньше здесь был только `if self._thread.is_alive()`, без
        повторного подъёма после остановки. Последовательность, которая
        ломала очередь:

            1. пользователь жмёт «Стоп» -> stop() ставит _stop и кладёт в
               базу running=0, поток _loop завершается;
            2. пользователь запускает конфигурацию -> _launch_config пишет
               running=1 В БАЗУ, но поток не поднимает;
            3. интерфейс показывает «В работе», в jobs появляются задания,
               а брать их некому — _loop мёртв.

        Отсюда ровно то, что видно в логе: «задание #3 запущено» и тишина
        дальше. Теперь start() всегда проверяет живость потока и поднимает
        его заново, если он завершился.
        """
        # --- Гонка «Стоп → Запуск» ---
        # stop() только СТАВИТ флаг: цикл выходит не мгновенно, ему надо
        # доиграть текущую итерацию и поспать. Если start() нажать в этот
        # промежуток, проверка is_alive() видела живой поток, start()
        # выходил по раннему return, НЕ сбрасывая _stop. Цикл после этого
        # завершался, флаг оставался поднятым, а в базе было running=1:
        # интерфейс показывал «В работе», задания копились, брать их было
        # некому. Воспроизводилось стабильно: start, stop, подождать 3 с,
        # start — и воркер мёртв.
        if self._thread and self._thread.is_alive():
            if not self._stop.is_set():
                self.store.set_setting("running", "1")
                return
            # поток уже получил стоп — даём ему выйти, и только потом
            # поднимаем заново
            self._thread.join(timeout=15)
            if self._thread.is_alive():
                # не вышел за 15 с (долгая ffmpeg-операция): снимаем флаг,
                # поток продолжит работу вместо того, чтобы умереть
                self._stop.clear()
                self.store.set_setting("running", "1")
                log.info("воркер: поток не успел выйти — снимаю стоп, "
                         "продолжаем в нём же")
                return
        # поток завершён (был stop) — поднимаем заново
        self._stop.clear()
        # потоков должно хватать на всю параллельность из ползунка,
        # иначе половина аккаунтов просто стояла бы в очереди пула
        workers = max(8, min(32, self.store.sint("concurrency", 2) + 4))
        self._pool = ThreadPoolExecutor(max_workers=workers,
                                        thread_name_prefix="kraken")
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        self.store.set_setting("running", "1")

    def stop(self) -> None:
        self._stop.set()
        self.store.set_setting("running", "0")

    def is_running(self) -> bool:
        """Жив ли фоновый поток. Нужен интерфейсу и запуску конфигурации."""
        return bool(self._thread and self._thread.is_alive()
                    and not self._stop.is_set())

    @property
    def busy_count(self) -> int:
        with self._lock:
            return len(self._busy)

    @property
    def busy_accounts(self) -> list[int]:
        with self._lock:
            return sorted(self._busy)


# Сколько бит pHash допускаем между «тем же самым видео».
# Замерено на реальных роликах (creatives/clip1-3.mp4, 6 с, 4 кадра ×
# 256 бит = 1024 бита), прогон через глубокий конвейер:
#     две копии ОДНОГО ролика (разный seed) .......... 64–68 бит
#     копия против своего исходника .................. 94–102 бита
#     копия против ЧУЖОГО исходника .................. 94–104 бита
# Порог 32 стоит вдвое ниже самого близкого «легального» случая:
# настоящий повтор одного файла (перекодированный, но тот же кадр)
# укладывается в единицы бит, а любая честная уникализация — за 60.
# Старый порог 6 при хеше 64 бита давал обратное: копии с одинаковым
# кадром (0–4 бита) считались дублем, а разные видео — тоже 0 бит,
# потому что 64-битный хеш на однотонном кадре вырождается.
PHASH_MAX_DISTANCE = 32


def _int_flag(value) -> int:
    """0/1 из значения пресета: в БД флаг может лежать как "1", True, 1."""
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return 1 if value else 0
    return int(str(value).strip().lower() in ("1", "true", "yes", "on"))


def _warmup_skip_message(reason: str) -> str:
    """Format a warmup skip reason without repeating its log prefix."""
    prefix = "прогрев пропущен:"
    text = str(reason or "конфигурация прогрева не сформирована").strip()
    return text if text.casefold().startswith(prefix) else f"{prefix} {text}"


def _deep_opts(preset: dict | None) -> dict:
    """
    Настройки слоёв уникализации из пресета — в том виде, который
    понимает deep_unique.process().

    Зачем отдельная функция: пресет хранит флаги в БД как 0/1, а
    конвейеру нужны и числа (масштаб подложки, прозрачность оверлея).
    Собираем один раз, чтобы воркер, API-превью и тесты считали
    одинаково.

    ВАЖНО про оверлей: файл выбирается случайно, а его размер, позиция
    и прозрачность берутся из пресета КАК ЕСТЬ — иначе в ленте каждый
    ролик получал бы оверлей разного размера и это выглядело бы браком.
    """
    p = dict(preset or {})

    def num(key, default):
        try:
            return float(p.get(key, default))
        except (TypeError, ValueError):
            return float(default)

    def flag(key, default=1):
        v = p.get(key, default)
        if v is None:
            return int(default)
        return int(str(v).strip().lower() in ("1", "true", "yes", "on"))

    opts = {
        # слои
        "rotate": flag("uniq_rotate", 1),
        "speed": flag("uniq_speed", 1),
        "color": flag("uniq_color", 1),
        "noise": flag("uniq_noise", 1),
        "rgbshift": flag("uniq_rgbshift", 1),
        "meta": flag("uniq_meta", 1),
        "audio_on": flag("uniq_audio", 1),
        # подложка
        "bg_on": flag("bg_on", 0),
        "bg_scale": num("bg_scale", 90),
        "bg_blur": num("bg_blur", 26),
        "bg_dark": num("bg_dark", 10),
        # оверлей
        "overlay_on": flag("overlay_on", 1),
        "overlay_opacity": num("overlay_opacity", 25),
        "overlay_scale": num("overlay_scale", 100),
        "overlay_pos": str(p.get("overlay_pos") or "center"),
        "overlay_x": int(num("overlay_x", 0)),
        "overlay_y": int(num("overlay_y", 0)),
        # качество
        "crf_min": int(num("crf_min", 18)),
        "crf_max": int(num("crf_max", 20)),
    }
    # подложки нет — подложку не включаем, даже если тумблер забыли снять
    if not str(p.get("bg_folder") or "").strip():
        opts["bg_on"] = 0
    if not str(p.get("overlay_folder") or "").strip():
        opts["overlay_on"] = 0
    return opts


def _render_asset_delete_targets(
        preset: dict | None, result: dict | None,
        bg_path: str | Path | None = None,
        overlay_path: str | Path | None = None) -> list[tuple[str, Path]]:
    """Return deletion-enabled sources proven to have reached the final render."""
    if not isinstance(result, dict) or not result.get("ok"):
        return []
    p = dict(preset or {})
    targets = []
    for flag_key, used_key, asset, label in (
            ("delete_bg_used", "used_bg", bg_path, "фон"),
            ("delete_overlay_used", "used_overlay", overlay_path, "оверлей")):
        if asset and _int_flag(p.get(flag_key)) and result.get(used_key):
            targets.append((label, Path(asset)))
    return targets


def _cleanup_used_render_assets(
        preset: dict | None, result: dict | None,
        bg_path: str | Path | None = None,
        overlay_path: str | Path | None = None
        ) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """Immediate cleanup helper for an isolated successful render."""
    removed: list[tuple[str, str]] = []
    failed: list[tuple[str, str, str]] = []
    for label, path in _render_asset_delete_targets(
            preset, result, bg_path, overlay_path):
        try:
            if path.is_file():
                path.unlink()
                removed.append((label, path.name))
        except OSError as exc:
            failed.append((label, path.name, str(exc)))
    return removed, failed


def _photo_sig(path) -> str:
    """
    Подпись картинки для дедупа фото: центральный кроп 32×32, base64.

    Почему не pHash. Замеры на 6 сюжетах × 3 уникализации показали:
    1024-битный pHash у копий одного фото расходится на 4–92 бита, а у
    разных сюжетов — на 100–140. Зазор 10 бит, надёжный порог поставить
    нельзя (при пороге 32 копии проскакивали как «разные»).
    Поворот 1.5–3° — это сильное преобразование для перцептивного хеша
    по всему кадру: он чувствителен к сдвигу границ.

    Центральный кроп (по 9% с каждой стороны) поворот не выносит за
    кадр, а нормировка яркости и контраста убирает цветокор и зерно.
    NCC по такому вектору: копии 0.87–1.00, разные сюжеты −0.25…0.29.
    Работает через numpy, которого нет — функция вернёт "" и дедуп
    откатится на pHash.
    """
    try:
        import base64
        import numpy as np
        from PIL import Image
    except ImportError:
        return ""
    try:
        with Image.open(path) as im:
            im = im.convert("L")
            w, h = im.size
            bx, by = int(w * 0.09), int(h * 0.09)
            im = im.crop((bx, by, w - bx, h - by)).resize((32, 32),
                                                          Image.LANCZOS)
        arr = np.asarray(im, dtype=np.float32).ravel()
        arr = arr - arr.mean()
        arr = arr / (arr.std() or 1.0)
        return base64.b64encode(arr.tobytes()).decode("ascii")
    except Exception as exc:  # noqa: BLE001
        log.debug("NCC-подпись фото %s не создана: %s", path, exc)
        return ""


def _phash_file(path) -> str:
    """
    Перцептивный хеш видео: 4 кадра × 256 бит, hex-строка на 1024 бита.

    Почему не 64 бита с одного кадра. Проверено замерами: 64-битный
    pHash одного кадра у двух разных уникализаций одного ролика совпал
    бит в бит (расстояние 0), а у двух РАЗНЫХ роликов тоже дал 0 —
    хеш не различал вообще ничего. Увеличение до 256 бит на кадр и
    четырёх кадров даёт рабочее разделение: копии одного ролика
    расходятся на 64–68 бит, чужие — на 94–104.

    Кадры берутся в 15/40/65/90% длительности: начало и конец часто
    заняты заставкой, а по одному кадру видео не опознать.

    Пустая строка = «посчитать не удалось»: проверка вспомогательная,
    залив из-за неё останавливать нельзя.
    """
    try:
        import imagehash
        from PIL import Image
    except ImportError:
        return ""
    import subprocess
    import tempfile
    from . import deep_unique as _dq

    path = Path(path)
    suffix = path.suffix.lower()
    try:
        if suffix in (".jpg", ".jpeg", ".png", ".webp"):
            with Image.open(path) as im:
                return str(imagehash.phash(im.convert("RGB").resize(
                    (256, 256)), hash_size=16))
        dur = float(_dq.probe_streams(path).get("duration") or 0)
        marks = ([dur * m for m in (0.15, 0.40, 0.65, 0.90)]
                 if dur > 1 else [0.0])
        parts = []
        with tempfile.TemporaryDirectory(prefix="kr_phash_") as tmp:
            for n, at in enumerate(marks):
                frame = Path(tmp) / f"f{n}.png"
                res = subprocess.run(
                    ["ffmpeg", "-v", "error", "-ss", f"{max(at, 0):.2f}",
                     "-i", str(path), "-frames:v", "1", "-y", str(frame)],
                    **no_console_kwargs(capture_output=True, timeout=120))
                if res.returncode != 0 or not frame.exists():
                    continue
                with Image.open(frame) as im:
                    parts.append(str(imagehash.phash(
                        im.convert("RGB").resize((256, 256)),
                        hash_size=16)))
        return "".join(parts)
    except Exception as exc:  # noqa: BLE001
        log.debug("pHash не посчитался для %s: %s", path, exc)
        return ""


def _sha256_file(path) -> str:
    """SHA-256 файла. Пустая строка, если прочитать не удалось."""
    try:
        import hashlib
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception as exc:  # noqa: BLE001
        log.debug("SHA-256 файла %s не посчитан: %s", path, exc)
        return ""


def _shuffle_cycle(pool: list[dict], need: int,
                   already: list[dict] | None = None) -> list[dict]:
    """
    Равномерная очередь без повторов: пока не пройдены ВСЕ элементы
    пула, ни один не берётся дважды.

    Каждый проход — свежая перетасовка, поэтому порядок от цикла к
    циклу меняется, но внутри цикла каждый файл встречается ровно раз.
    Последний элемент предыдущего прохода и первый следующего не должны
    совпасть — иначе на стыке получится «два раза подряд».
    """
    out: list[dict] = []
    prev = (already or [])[-1]["id"] if already else None
    while len(out) < need:
        cycle = list(pool)
        random.shuffle(cycle)
        if prev is not None and len(cycle) > 1 and cycle[0]["id"] == prev:
            # не начинаем новый круг с того же файла, на котором кончился
            cycle.append(cycle.pop(0))
        out.extend(cycle)
        prev = out[-1]["id"] if out else prev
    return out[:need]


def _ios_file_name(ext: str = ".mp4") -> str:
    """
    Нативное имя файла для iPhone-аккаунта.

    Формат камеры/галереи iOS — IMG_1234.MOV или IMG_1234.mp4. Никаких
    «uniq», «kraken» и имени исходника: по имени файла в метаданных
    видно, что ролик пересобран (в примере пользователя это выдавал
    хвост «_uniq_1796149651»).
    """
    n = random.randint(1000, 9999)
    return f"IMG_{n}{ext}"


def _ios_trim_name(ext: str = ".MOV") -> str:
    """Второй формат нативного имени: trim.<UUID>.MOV (обрезка видео)."""
    import uuid as _uuid
    return f"trim.{str(_uuid.uuid4()).upper()}{ext}"


def _retry_name(name: str) -> str:
    """
    Новое нативное имя для повторной попытки.

    Если исходник iOS-вида (IMG_1234.mp4), генерируем другой номер;
    иначе оставляем имя как есть.
    """
    import re as _re
    if _re.match(r"^IMG_\d{4}", name or ""):
        return _ios_file_name("".join(Path(name).suffixes) or ".mp4")
    return name


def _strip_countdown(text: str) -> str:
    """
    Убирает из причины простоя всё, что тикает каждую секунду.

    Нужно для сравнения «изменилось ли состояние»: «через 175 с» и
    «через 155 с» — это одна и та же ситуация, и вторая строка в логе
    не нужна. Оставляем только смысловую часть.
    """
    import re as _re
    out = text or ""
    # «(через 175 с)» — тикающий обратный отсчёт, ровно его и убираем.
    out = _re.sub(r"\(через\s+\d+\s*с\)", "", out)
    # «ещё 7 мин» — округление в минутах: само по себе тоже тикает
    out = _re.sub(r"ещё\s+\d+\s+мин", "ещё N мин", out)
    # Время старта (20:23) НЕ трогаем: если оно реально сместилось,
    # это уже смена состояния, и строка в логе нужна.
    return _re.sub(r"\s{2,}", " ", out).strip(" ;·—-")


def _fmt_hm(ts: float, store) -> str:
    """Время в формате ЧЧ:ММ в часовом поясе программы (по умолчанию Киев)."""
    try:
        tz = get_timezone(store.setting("timezone", DEFAULT_TZ))
        return datetime.fromtimestamp(float(ts), tz).strftime("%H:%M")
    except Exception as exc:  # noqa: BLE001
        log.debug("форматирование времени %r с часовым поясом не удалось: %s",
                  ts, exc)
        return datetime.fromtimestamp(float(ts)).strftime("%H:%M")


def store_index(store, job_id: int) -> int:
    """Порядковый номер задания внутри пачки аккаунта — для {n} в подписи."""
    row = store._one(
        "SELECT COUNT(*) AS c FROM jobs WHERE account_id ="
        " (SELECT account_id FROM jobs WHERE id = ?)"
        " AND status = 'published'", (job_id,))
    return int(row["c"]) + 1 if row else 1
