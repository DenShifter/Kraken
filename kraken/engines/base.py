"""Общий контракт движков: API и AdsPower взаимозаменяемы."""
from __future__ import annotations

import abc
import json
import re
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from ..session_files import account_session_dir

log = logging.getLogger("kraken.engine")


class ErrorKind(str, Enum):
    """Классификация ошибок — воркер решает по ней, что делать."""
    AUTH = "auth"              # пароль/2FA — нужно вмешательство
    BANNED = "banned"          # постоянная блокировка / accounts/suspended
    CHALLENGE = "challenge"    # recoverable challenge — подтвердить вход
    THROTTLE = "throttle"      # лимиты — cooldown
    LOGIN_DELAY = "login_delay"  # вход отложен: частые попытки, антибот
    NETWORK = "network"        # сеть/прокси — ретрай
    # Прокси сам отказал в авторизации/доступе: 407 Proxy Authentication
    # Required, CONNECT tunnel failed. Это НЕ аккаунт Instagram: его сессия
    # цела, статус «Сессия истекла» ставить нельзя. Воркер переключает
    # аккаунт на следующий адрес из пула и повторяет задание.
    PROXY = "proxy"
    MEDIA = "media"            # файл не подходит — не ретраить
    SESSION = "session"        # сессия умерла — перелогин
    BROWSER = "browser"        # антик не поднялся
    # Действие (лайк/коммент/подписка) заблокировано антиспамом IG.
    # Аккаунт при этом ЖИВОЙ — воркер мягко завершает его и идёт дальше.
    ACTION_BLOCK = "action_block"
    # Ответ пришёл (HTTP 200), но НЕ разобрался: битый JSON, zstd/br без
    # пакета, обрезанный поток. Аккаунт и куки тут не виноваты — воркер
    # должен просто повторить задание. Раньше значения не было вовсе:
    # api.py и worker.py уже проверяли ErrorKind.PARSE, но обращение к
    # отсутствующему атрибуту роняло обработчик AttributeError — вместо
    # «аккаунт жив, куки не трогаю» проверка падала.
    PARSE = "parse"
    UNKNOWN = "unknown"


class EngineError(Exception):
    def __init__(self, message: str, kind: ErrorKind = ErrorKind.UNKNOWN,
                 retryable: bool = True, raw: Any = None, short: str = ""):
        try:
            from .. import http_log
            safe_message = http_log.mask_secrets(message, max_length=2048)
        except Exception:  # noqa: BLE001
            safe_message = "Ошибка операции (подробности скрыты)"
        super().__init__(safe_message)
        self.kind = kind
        self.retryable = retryable
        self.raw = raw
        # короткий статус для таблицы аккаунтов (полный текст — в лог)
        safe_short = ""
        if short:
            try:
                from .. import http_log
                safe_short = http_log.mask_secrets(short, max_length=256)
            except Exception:  # noqa: BLE001
                safe_short = "Ошибка (подробности скрыты)"
        self.short = safe_short or safe_message.split("\n")[0][:60]

    def __str__(self) -> str:
        return f"[{self.kind.value}] {super().__str__()}"


@dataclass
class UploadResult:
    ok: bool
    media_pk: str = ""
    media_code: str = ""
    url: str = ""
    engine: str = ""
    duration_sec: float = 0
    verified: bool = False          # проверили, что пост реально виден
    warning: str = ""
    raw: dict = field(default_factory=dict)


@dataclass
class AccountInfo:
    user_id: str = ""
    username: str = ""
    followers: int = 0
    following: int = 0
    media_count: int = 0
    is_private: bool = False
    raw: dict = field(default_factory=dict)


@dataclass
class HealthStatus:
    ok: bool
    engine: str
    logged_in: bool = False
    proxy_ip: str = ""
    message: str = ""
    checked_at: float = field(default_factory=time.time)


class BaseEngine(abc.ABC):
    """
    Любой движок реализует эти методы. Воркер не знает, что под капотом —
    приватный API или настоящий браузер в AdsPower.
    """

    name: str = "base"
    supports_direct_upload: bool = True
    supports_stats: bool = True

    def __init__(self, account: dict, sessions_dir: Path,
                 proxy_dsn: str | None = None, settings: dict | None = None):
        self.account = account
        self.account_name = account.get("name", "unknown")
        self.username = account.get("username", "")
        self.password = account.get("password", "")
        self.sessions_dir = Path(sessions_dir)
        self.proxy_dsn = proxy_dsn
        self.settings = settings or {}
        self.dir = account_session_dir(self.sessions_dir, account)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.on_step = None          # callback(message, stage, level)
        self.job_id = None
        self.should_stop = None

    def is_stopped(self) -> bool:
        """Безопасно проверяет запрос на остановку движка."""
        return bool(callable(getattr(self, "should_stop", None))
                    and self.should_stop())

    def step(self, message: str, stage: str = "", level: str = "info") -> None:
        """Показывает шаг в GUI. Молча игнорит, если колбэк не задан."""
        log.info("[%s] %s", self.account_name, message)
        if self.on_step:
            try:
                self.on_step(message, stage, level)
            except Exception:  # noqa: BLE001
                pass

    @abc.abstractmethod
    def login(self) -> bool:
        """Логин или восстановление сессии. EngineError при проблеме."""

    @abc.abstractmethod
    def upload(self, video: Path, caption: str,
               thumb: Path | None = None) -> UploadResult:
        """Залив одного ролика."""

    @abc.abstractmethod
    def health(self) -> HealthStatus:
        """Жива ли сессия/профиль."""

    @abc.abstractmethod
    def close(self) -> None:
        """Освободить ресурсы, сохранить сессию."""

    def account_info(self) -> AccountInfo:
        raise EngineError(f"{self.name}: статистика не поддерживается",
                          ErrorKind.UNKNOWN, retryable=False)

    def user_medias(self, amount: int = 20) -> list[dict]:
        raise EngineError(f"{self.name}: список медиа не поддерживается",
                          ErrorKind.UNKNOWN, retryable=False)

    def verify_upload(self, result: UploadResult) -> bool:
        """Проверка, что пост реально появился. Переопределяется."""
        return result.ok

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _suspended_challenge_url(value: Any) -> str:
    """Return an explicit challenge/suspension path, never a free-text hit.

    Instagram can report the same challenge marker for a checkpoint and a
    suspended account. Only a structured challenge URL/API path whose *path*
    contains a suspended route is evidence of suspension; query text or an
    unrelated message that merely says "suspended" is not.
    """
    seen: set[int] = set()

    def suspended_path(candidate: Any) -> str:
        text = str(candidate or "").strip()
        if not text:
            return ""
        try:
            path = urlsplit(text).path if "://" in text else text
        except (TypeError, ValueError):
            path = text
        path = unquote(path.split("?", 1)[0].split("#", 1)[0]).lower()
        if (re.search(r"(?:^|/)accounts/suspended(?:/|$)", path)
                or re.search(r"(?:^|/)suspended(?:/|$)", path)):
            return text
        return ""

    def visit(node: Any, depth: int = 0) -> str:
        if depth > 12 or node is None:
            return ""
        if isinstance(node, dict):
            for key, child in node.items():
                key_lower = str(key).strip().lower()
                if key_lower in {"challenge_api_path", "challenge_url"}:
                    found = suspended_path(child)
                    if found:
                        return found
                if key_lower == "challenge" and isinstance(child, dict):
                    for path_key in ("url", "api_path", "challenge_api_path"):
                        found = suspended_path(next((item for name, item
                                                     in child.items()
                                                     if str(name).strip().lower()
                                                     == path_key), ""))
                        if found:
                            return found
                found = visit(child, depth + 1)
                if found:
                    return found
            return ""
        if isinstance(node, (list, tuple)):
            for child in node:
                found = visit(child, depth + 1)
                if found:
                    return found
            return ""
        if isinstance(node, BaseException):
            identity = id(node)
            if identity in seen:
                return ""
            seen.add(identity)
            for attr in ("_kraken_last_json", "raw", "data", "response",
                         "location", "final_url"):
                try:
                    child = getattr(node, attr, None)
                except Exception:  # noqa: BLE001
                    child = None
                found = visit(child, depth + 1)
                if found:
                    return found
            for child in getattr(node, "args", ()) or ():
                found = visit(child, depth + 1)
                if found:
                    return found
            return ""
        if isinstance(node, str):
            text = node.strip()
            if text.startswith(("{", "[", "(")):
                try:
                    parsed = json.loads(text)
                except (TypeError, ValueError):
                    try:
                        import ast
                        parsed = ast.literal_eval(text)
                    except (SyntaxError, ValueError):
                        parsed = None
                if parsed is not None:
                    return visit(parsed, depth + 1)
            # Legacy exceptions sometimes embed the challenge path in a URL
            # rather than retaining the decoded JSON or response object.
            for match in re.finditer(
                    r"(?:https?://[^\s\"'<>]+|/[^\s\"'<>]*)", text,
                    re.IGNORECASE):
                found = suspended_path(match.group(0).rstrip(",.;)"))
                if found:
                    return found
            return ""

        identity = id(node)
        if identity in seen:
            return ""
        seen.add(identity)
        try:
            text = getattr(node, "text", "")
        except Exception:  # noqa: BLE001
            text = ""
        found = visit(text, depth + 1)
        if found:
            return found
        try:
            json_method = getattr(node, "json", None)
        except Exception:  # noqa: BLE001
            json_method = None
        if callable(json_method):
            try:
                return visit(json_method(), depth + 1)
            except Exception:  # noqa: BLE001
                pass
        return ""

    return visit(value)


def _has_challenge_response(value: Any) -> bool:
    """Whether a response explicitly carries a challenge marker/block."""
    seen: set[int] = set()

    def visit(node: Any, depth: int = 0) -> bool:
        if depth > 12 or node is None:
            return False
        if isinstance(node, dict):
            for key, child in node.items():
                key_lower = str(key).strip().lower()
                if (key_lower == "message"
                        and str(child or "").strip().lower()
                        == "challenge_required"):
                    return True
                if (key_lower == "challenge_type"
                        and str(child or "").strip()):
                    return True
                if key_lower == "challenge_api_path":
                    path = str(child or "").lower().split("?", 1)[0]
                    if "challenge" in path or "checkpoint" in path:
                        return True
                if key_lower == "challenge" and child is not None:
                    return True
                if visit(child, depth + 1):
                    return True
            return False
        if isinstance(node, (list, tuple)):
            return any(visit(child, depth + 1) for child in node)
        if isinstance(node, BaseException):
            identity = id(node)
            if identity in seen:
                return False
            seen.add(identity)
            for attr in ("_kraken_last_json", "raw", "data", "response"):
                try:
                    child = getattr(node, attr, None)
                except Exception:  # noqa: BLE001
                    child = None
                if visit(child, depth + 1):
                    return True
            return any(visit(child, depth + 1)
                       for child in (getattr(node, "args", ()) or ()))
        if isinstance(node, str):
            text = node.strip()
            if text.startswith(("{", "[")):
                try:
                    parsed = json.loads(text)
                except (TypeError, ValueError):
                    try:
                        import ast
                        parsed = ast.literal_eval(text)
                    except (SyntaxError, ValueError):
                        return False
                return visit(parsed, depth + 1)
            return False

        identity = id(node)
        if identity in seen:
            return False
        seen.add(identity)
        try:
            text = getattr(node, "text", "")
        except Exception:  # noqa: BLE001
            text = ""
        if visit(text, depth + 1):
            return True
        try:
            json_method = getattr(node, "json", None)
        except Exception:  # noqa: BLE001
            json_method = None
        if callable(json_method):
            try:
                return visit(json_method(), depth + 1)
            except Exception:  # noqa: BLE001
                pass
        return False

    return visit(value)


_SUSPENDED_ERROR_VALUES = frozenset({
    "account_suspended", "accounts_suspended",
    "account_is_suspended", "account_was_suspended",
    "account_has_been_suspended", "your_account_is_suspended",
    "your_account_was_suspended", "your_account_has_been_suspended",
    "account_disabled", "account_is_disabled", "account_was_disabled",
    "your_account_is_disabled", "your_account_was_disabled",
    "account_deactivated", "account_is_deactivated", "user_suspended",
    "user_disabled", "user_inactive",
})


def _has_explicit_suspended_response(value: Any) -> bool:
    """Recognize only a structured suspended marker or suspended route."""
    if _suspended_challenge_url(value):
        return True
    seen: set[int] = set()

    def visit(node: Any, depth: int = 0) -> bool:
        if depth > 12 or node is None:
            return False
        if isinstance(node, dict):
            for key, child in node.items():
                key_lower = str(key).strip().lower()
                if key_lower in {
                        "status", "error_type", "error_code", "challenge_type",
                        "message", "reason", "error"}:
                    if isinstance(child, (str, int)) and not isinstance(child, bool):
                        normalized = re.sub(
                            r"[^a-z0-9]+", "_", str(child).strip().lower()
                        ).strip("_")
                        if (normalized == "suspended"
                                and key_lower in {"error_type", "error_code",
                                                  "challenge_type"}):
                            return True
                        if normalized in _SUSPENDED_ERROR_VALUES:
                            return True
                if visit(child, depth + 1):
                    return True
            return False
        if isinstance(node, (list, tuple)):
            return any(visit(child, depth + 1) for child in node[:32])
        if isinstance(node, BaseException):
            identity = id(node)
            if identity in seen:
                return False
            seen.add(identity)
            for attr in ("_kraken_last_json", "raw", "data", "response"):
                try:
                    child = getattr(node, attr, None)
                except Exception:  # noqa: BLE001
                    child = None
                if visit(child, depth + 1):
                    return True
            return any(visit(child, depth + 1)
                       for child in (getattr(node, "args", ()) or ()))
        if isinstance(node, str):
            text = node.strip()
            if text.startswith(("{", "[", "(")):
                try:
                    parsed = json.loads(text)
                except (TypeError, ValueError):
                    try:
                        import ast
                        parsed = ast.literal_eval(text)
                    except (SyntaxError, ValueError):
                        return False
                return visit(parsed, depth + 1)
            # Unstructured exception prose is not proof of a suspended
            # account, even when it consists of the word "suspended" alone.
            # Explicit markers are accepted only from parsed response fields.
            return False
        identity = id(node)
        if identity in seen:
            return False
        seen.add(identity)
        try:
            text = getattr(node, "text", "")
        except Exception:  # noqa: BLE001
            text = ""
        if visit(text, depth + 1):
            return True
        try:
            json_method = getattr(node, "json", None)
        except Exception:  # noqa: BLE001
            json_method = None
        if callable(json_method):
            try:
                return visit(json_method(), depth + 1)
            except Exception:  # noqa: BLE001
                pass
        return False

    return visit(value)


_RATE_LIMIT_MARKERS = (
    "feedback_required", "sentry_block", "too many requests", "too_many_requests",
    "rate limit", "rate_limit", "rate_limited", "try again later",
)


def _has_rate_limit_response(value: Any, *, include_status: bool = True) -> bool:
    """Detect rate-limit evidence; optionally include an HTTP 429 status."""
    seen: set[int] = set()

    def visit(node: Any, depth: int = 0) -> bool:
        if depth > 12 or node is None:
            return False
        if isinstance(node, dict):
            for key, child in node.items():
                low_key = str(key).strip().lower()
                if include_status and low_key in {"status_code", "http_status"}:
                    try:
                        if int(child) == 429:
                            return True
                    except (TypeError, ValueError):
                        pass
                if low_key in {
                        "message", "error_type", "error_code", "feedback_title",
                        "feedback_message", "reason", "error"}:
                    if any(marker in str(child or "").lower()
                           for marker in _RATE_LIMIT_MARKERS):
                        return True
                if visit(child, depth + 1):
                    return True
            return False
        if isinstance(node, (list, tuple)):
            return any(visit(child, depth + 1) for child in node[:32])
        if isinstance(node, BaseException):
            identity = id(node)
            if identity in seen:
                return False
            seen.add(identity)
            response = getattr(node, "response", None)
            if include_status:
                try:
                    if int(getattr(response, "status_code", 0) or 0) == 429:
                        return True
                except (TypeError, ValueError):
                    pass
            for attr in ("_kraken_last_json", "raw", "data", "response"):
                try:
                    child = getattr(node, attr, None)
                except Exception:  # noqa: BLE001
                    child = None
                if visit(child, depth + 1):
                    return True
            return any(visit(child, depth + 1)
                       for child in (getattr(node, "args", ()) or ()))
        if isinstance(node, str):
            text = node.strip()
            if text.startswith(("{", "[", "(")):
                try:
                    parsed = json.loads(text)
                except (TypeError, ValueError):
                    try:
                        import ast
                        parsed = ast.literal_eval(text)
                    except (SyntaxError, ValueError):
                        parsed = None
                if parsed is not None:
                    return visit(parsed, depth + 1)
            return any(marker in text.lower() for marker in _RATE_LIMIT_MARKERS)
        identity = id(node)
        if identity in seen:
            return False
        seen.add(identity)
        try:
            text = getattr(node, "text", "")
        except Exception:  # noqa: BLE001
            text = ""
        if visit(text, depth + 1):
            return True
        try:
            json_method = getattr(node, "json", None)
        except Exception:  # noqa: BLE001
            json_method = None
        if callable(json_method):
            try:
                return visit(json_method(), depth + 1)
            except Exception:  # noqa: BLE001
                pass
        return False

    return visit(value)


def _rate_limit_error(raw: Any) -> EngineError:
    status = 0
    response = getattr(raw, "response", None)
    try:
        status = int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError):
        status = 0
    status_note = f" (HTTP {status})" if status else ""
    return EngineError(
        "Instagram временно ограничил запрос"
        f"{status_note} (rate limit); аккаунт не помечается как заблокированный.",
        ErrorKind.THROTTLE, retryable=True, raw=raw,
        short=f"Instagram просит подождать{status_note}")


def _banned_suspended_error(raw: Any = None) -> EngineError:
    """Canonical, non-retryable error for Instagram's suspended endpoint."""
    return EngineError(
        "Аккаунт забанен Instagram (suspended)", ErrorKind.BANNED,
        retryable=False, raw=raw,
        short="Аккаунт забанен Instagram (suspended)")


def _checkpoint_error(raw: Any, detail: str = "") -> EngineError:
    """Canonical recoverable challenge error, distinct from suspension."""
    detail = str(detail or "").strip()
    suffix = f": {detail[:200]}" if detail else ""
    message = f"Чекпоинт (checkpoint_required){suffix}"
    return EngineError(
        message, ErrorKind.CHALLENGE, retryable=False, raw=raw,
        short="Чекпоинт (checkpoint_required): подтверди вход с телефона")


def _instagram_real_reason(raw: Any) -> tuple[str, str]:
    """
    Достаёт из ответа Instagram настоящую причину отказа.

    Зачем: legacy client сначала пробует новый вход (CAA). Если тот отвечает
    «Sorry, something went wrong» (частые попытки, грязный IP, антибот),
    библиотека откатывается на старый адрес входа, а тот всегда отвечает
    needs_upgrade — «версия приложения устарела». Эта заглушка ПЕРЕКРЫВАЕТ
    настоящую причину: «неверный пароль», «нет такого аккаунта», «подожди».
    Поэтому смотрим сырой ответ последнего запроса.

    Возвращает (короткий статус, подробное объяснение). Пусто — не разобрали.
    """
    if _suspended_challenge_url(raw):
        return ("аккаунт забанен Instagram (suspended)",
                "Аккаунт забанен Instagram (suspended)")
    try:
        blob = json.dumps(raw if raw is not None else {}, ensure_ascii=False)
    except Exception:  # noqa: BLE001
        return "", ""
    # Instagram отдаёт апострофы и как \', и как \u0027 — приводим к одному виду
    blob = blob.replace("\\'", "'").replace("\\u0027", "'")

    # 1) неверный пароль
    if "password you entered is incorrect" in blob.lower() or \
            "bad_password" in blob:
        return ("неверный пароль",
                "Instagram ответил: неверный пароль. Сам вход при этом пишет "
                "«версия приложения устарела» — это заглушка, она перекрывает "
                "настоящую причину. Проверь пароль в аккаунте.")
    # 2) нет такого аккаунта
    m = re.search(r"(?:Can|We can)'?t find an account with ([\w.\-]+)", blob)
    if m:
        return ("нет такого аккаунта",
                f"Instagram ответил: нет аккаунта с логином {m.group(1)}. "
                f"Проверь написание логина (не почту, если аккаунт на почте).")
    # 3) просят подождать / антибот
    if "please wait a few minutes" in blob.lower() or "feedback_required" in blob:
        return ("Instagram просит подождать", "подожди")
    # 4) подтверждение входа
    if "challenge_required" in blob or "checkpoint" in blob:
        return ("просит подтвердить вход",
                "Instagram требует подтвердить вход (challenge). Зайди в "
                "приложение Instagram с телефона, подтверди «это был я», "
                "потом повтори вход в KRAKEN.")
    # 5) CAA упал, причина не в пароле
    if "CAA_LOGIN_FALLBACK" in blob or "something went wrong" in blob.lower():
        return ("вход отложен — подожди 10–30 минут", "подожди")
    return "", ""


def _password_login_closed(raw: Any = None) -> EngineError:
    """
    needs_upgrade: сначала настоящая причина из ответа, иначе — честно
    «попробуй ещё раз». Вход по паролю НЕ отключён (проверено: тот же
    ответ приходит и на выдуманный логин, и на верный пароль).
    """
    if _suspended_challenge_url(raw):
        return _banned_suspended_error(raw)
    short, full = _instagram_real_reason(raw)
    if full == "подожди":
        # НЕ неверный пароль: Instagram просто просит подождать.
        # Отдельный тип, чтобы аккаунт не выключался, а ушёл на паузу.
        return EngineError(
            "Instagram временно не пускает вход: слишком много попыток с "
            "этого IP или антибот. Это НЕ пароль и НЕ бан аккаунта.\n"
            "Что делать: подожди 10–30 минут и запусти ещё раз — аккаунт "
            "сам попробует снова. Если повторяется часто — поставь аккаунту "
            "прокси или зайди кнопкой «🌐 Войти через браузер».",
            ErrorKind.LOGIN_DELAY, retryable=True, raw=raw,
            short="подожди 10–30 мин — вход отложен")
    if full:
        return EngineError(full, ErrorKind.AUTH, retryable=True,
                           raw=raw, short=short)
    return EngineError(
        "Instagram не пустил вход: первый шаг (CAA) ответил «что-то пошло "
        "не так», и библиотека откатилась на старый адрес, который отвечает "
        "«версия приложения устарела». Это заглушка — настоящая причина "
        "скрыта.\n"
        "Чаще всего: слишком много попыток входа с этого IP подряд, антибот "
        "или плохой прокси.\n"
        "Что делать: 1) подожди 10–30 минут и повтори; 2) проверь прокси "
        "аккаунта; 3) если не проходит — зайди кнопкой «🌐 Войти через "
        "браузер» или вставь куки.",
        ErrorKind.LOGIN_DELAY, retryable=True, raw=raw,
        short="вход отложен — подожди 10–30 минут")


_LOGOUT_REASON_2 = re.compile(
    r"[\"']?logout_reason[\"']?\s*[:=]\s*[\"']?2(?:\b|[\"'])",
    re.IGNORECASE)


def is_logout_reason_2(value: Any) -> bool:
    """Recognize Instagram's explicit ``logout_reason: 2`` response field."""
    if isinstance(value, dict):
        if str(value.get("logout_reason") or "").strip() == "2":
            return True
        try:
            value = json.dumps(value, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            value = str(value)
    return bool(_LOGOUT_REASON_2.search(str(value or "")))


def _logout_reason_2_error(exc: Exception) -> EngineError:
    detail = str(exc or "logout_reason: 2")[:240]
    return EngineError(
        "Instagram отклонил сессию (logout_reason: 2); нужна новая iOS-сессия. "
        f"Причина сервера: {detail}",
        ErrorKind.SESSION, retryable=False, raw=exc,
        short="logout_reason: 2 — сессия отклонена")


def classify_exception(exc: Exception) -> EngineError:
    """Превращает исключение legacy client/сети в EngineError с типом."""
    if isinstance(exc, EngineError):
        if exc.kind == ErrorKind.BANNED:
            return exc
        if (_suspended_challenge_url(exc.raw)
                or _has_explicit_suspended_response(exc.raw)
                or _suspended_challenge_url(str(exc))):
            return _banned_suspended_error(exc.raw or exc)
        if _has_rate_limit_response(exc.raw, include_status=False):
            if exc.kind == ErrorKind.THROTTLE and not exc.retryable:
                return exc
            return _rate_limit_error(exc.raw or exc)
        if _has_challenge_response(exc.raw):
            return _checkpoint_error(exc.raw, str(exc))
        if exc.kind == ErrorKind.CHALLENGE:
            return exc
        if any(marker in str(exc).lower() for marker in (
                "challenge_required", "checkpoint_required")):
            return _checkpoint_error(exc.raw or exc, str(exc))
        if is_logout_reason_2(str(exc)):
            # Keep the already-normalized session error stable when it passes
            # through worker/API classifiers more than once.
            if exc.kind == ErrorKind.SESSION and not exc.retryable:
                return exc
            return _logout_reason_2_error(exc)
        if exc.kind == ErrorKind.THROTTLE and not exc.retryable:
            # A bounded endpoint-specific retry loop has already exhausted
            # this outcome; preserve its terminal retry policy downstream.
            return exc
        if (exc.kind in (ErrorKind.UNKNOWN, ErrorKind.NETWORK, ErrorKind.THROTTLE)
                and _has_rate_limit_response(exc.raw)):
            return _rate_limit_error(exc.raw or exc)
        return exc

    name = type(exc).__name__
    text = str(exc).lower()
    # A structured challenge URL is the most specific signal: if it points
    # at suspension, that wins even when the payload also includes a logout
    # reason or generic checkpoint markers.
    if (_suspended_challenge_url(exc)
            or _has_explicit_suspended_response(exc)):
        return _banned_suspended_error(exc)

    # Rate-limit markers must win over an incidental challenge field in the
    # same HTTP 400 payload. The challenge key alone is not a suspension code.
    if _has_rate_limit_response(exc, include_status=False):
        return _rate_limit_error(exc)

    # A structured challenge message/block is more specific than a generic
    # logout reason. Only explicit suspended routes/codes were handled above.
    if _has_challenge_response(exc):
        return _checkpoint_error(exc, str(exc))

    # logout_reason is a concrete session rejection, not an account ban or a
    # generic HTTP 400. Handle it before broader text markers below.
    if is_logout_reason_2(text):
        return _logout_reason_2_error(exc)

    # instagrapi-исключения разбираем по ТИПУ, а не по тексту: у них
    # `str(exc)` — это сырой ответ сервера, поэтому у экземпляра из теста
    # или из обёртки там может быть заглушка («bad», «lg»). Раньше весь
    # блок ниже был в `try/except` с `ie = None`, и при любом сбое
    # импорта или аттрибута классификация молча пропускала типы:
    # BadPassword -> UNKNOWN, LoginRequired -> UNKNOWN. Воркер видел
    # «неизвестную ошибку» и менял прокси вместо того, чтобы сказать
    # «неверный пароль». Поэтому импорт снаружи, а проверки — по MRO.
    try:
        from instagrapi import exceptions as ie
    except Exception:  # noqa: BLE001
        ie = None
    ie_types = tuple(
        t for t in (
            getattr(ie, n, None) for n in (
                "TwoFactorRequired", "BadPassword", "BadCredentials",
                "ReloginAttemptExceeded", "SentryBlock",
                "PleaseWaitFewMinutes", "RateLimitError", "FeedbackRequired",
                "ClientThrottledError", "ProxyAddressIsBlocked",
                "LoginRequired", "ClientLoginRequired",
                "ClientUnauthorizedError", "ClientForbiddenError",
                "ChallengeRequired", "ChallengeError",
                "CaptchaChallengeRequired", "AccountSuspended",
                "VideoTooLongException", "ClipNotUpload",
                "VideoConfigureError", "ClipConfigureError", "ValidationError",
                "ClientConnectionError", "ClientRequestTimeout",
                "ClientIncompleteReadError",
            )) if isinstance(t, type))
    if ie_types and isinstance(exc, ie_types):
        t2fa = getattr(ie, "TwoFactorRequired", None)
        if t2fa is not None and isinstance(exc, t2fa):
            return EngineError(
                "Instagram требует код 2FA. Проверь секрет и время в системе.",
                ErrorKind.AUTH, retryable=False, raw=exc)
        if isinstance(exc, (getattr(ie, "BadPassword", type),
                            getattr(ie, "BadCredentials", type),
                            getattr(ie, "ReloginAttemptExceeded", type))):
            return EngineError(
                "Instagram не принял пароль или код. Проверь пароль, "
                "секрет 2FA и что метод — «приложение-аутентификатор».",
                ErrorKind.AUTH, retryable=False, raw=exc)
        if isinstance(exc, (getattr(ie, "SentryBlock", type),
                            getattr(ie, "PleaseWaitFewMinutes", type),
                            getattr(ie, "RateLimitError", type),
                            getattr(ie, "FeedbackRequired", type),
                            getattr(ie, "ClientThrottledError", type))):
            return EngineError(
                "Instagram временно притормозил этот IP/аккаунт (антибот). "
                "Не заходи 1–2 часа, потом пробуй снова. Смена IP помогает.",
                ErrorKind.THROTTLE, retryable=False, raw=exc)
        if isinstance(exc, (getattr(ie, "ProxyAddressIsBlocked", type),)):
            return EngineError(
                "Instagram блокирует прокси/IP. Смени прокси на мобильный "
                "или резидентский и попробуй снова.",
                ErrorKind.NETWORK, retryable=True, raw=exc)
        if isinstance(exc, (getattr(ie, "LoginRequired", type),
                            getattr(ie, "ClientLoginRequired", type),
                            getattr(ie, "ClientUnauthorizedError", type),
                            getattr(ie, "ClientForbiddenError", type))):
            return EngineError(
                "Сессия не действительна — нужен вход заново.",
                ErrorKind.SESSION, retryable=True, raw=exc)
        if isinstance(exc, getattr(ie, "AccountSuspended", type)):
            return _banned_suspended_error(exc)
        if isinstance(exc, (getattr(ie, "ChallengeRequired", type),
                            getattr(ie, "ChallengeError", type),
                            getattr(ie, "CaptchaChallengeRequired", type))):
            return _checkpoint_error(exc, str(exc))
        if isinstance(exc, (getattr(ie, "VideoTooLongException", type),
                            getattr(ie, "ClipNotUpload", type),
                            getattr(ie, "VideoConfigureError", type),
                            getattr(ie, "ClipConfigureError", type),
                            getattr(ie, "ValidationError", type))):
            return EngineError(str(exc), ErrorKind.MEDIA, retryable=False,
                               raw=exc)
        if isinstance(exc, (getattr(ie, "ClientConnectionError", type),
                            getattr(ie, "ClientRequestTimeout", type),
                            getattr(ie, "ClientIncompleteReadError", type))):
            return EngineError(str(exc), ErrorKind.NETWORK, retryable=True,
                               raw=exc)

    # Редирект Instagram — это ответ приложения, а не ошибка JSON/сжатия.
    # Два вида: `RedirectResponseError` от IosResponse и наша
    # `NativeRedirectError` (её IosResponse кидает до возврата наружу,
    # поэтому TLS-слой оборачивает и отдаёт с готовой категорией).
    if name in ("RedirectResponseError", "NativeRedirectError"):
        category = str(getattr(exc, "category", "redirect") or "redirect")
        category_lower = category.lower()
        location = str(getattr(exc, "location", "") or "")
        status = getattr(exc, "status_code", "?")
        final_url = str(getattr(exc, "final_url", "") or "")
        if category_lower == "unsupportedbrowser":
            message = (f"Instagram вернул HTTP {status}: неподходящий клиент. "
                       "Забракованы браузерные заголовки или TLS-профиль "
                       f"iOS-клиента. Location: {location or '<пустой>'}; "
                       f"final_url: {final_url}")
            kind = ErrorKind.NETWORK
        elif (category_lower == "suspended"
              or "accounts/suspended" in location.lower()):
            return _banned_suspended_error(exc)
        elif category_lower in ("challenge", "checkpoint", "consent"):
            return _checkpoint_error(
                exc, f"HTTP {status}: Location {location or '<пустой>'}")
        else:
            message = (f"Instagram вернул HTTP {status}: редирект {category}. "
                       f"Location: {location or '<пустой>'}; "
                       f"final_url: {final_url}")
            kind = (ErrorKind.SESSION if category_lower == "login"
                    else ErrorKind.UNKNOWN)
        return EngineError(message, kind, retryable=(kind == ErrorKind.UNKNOWN),
                           raw=exc, short=message)

    # Нативная ошибка HTTP от TLS: 407 — прокси, 401/403 с login_required —
    # сессия, challenge/checkpoint — чекпоинт, 429/антибот — троттлинг.
    # Раньше она падала в общий текстовый разбор, где 400 без признаков
    # читался как «некорректный запрос», а 407 — как неизвестная ошибка.
    if name == "NativeHttpError":
        response = getattr(exc, "response", None)
        status = int(getattr(response, "status_code", 0) or 0)
        body = str(getattr(response, "text", "") or "")
        low = f"{exc} {body}".lower()
        response_url = str(getattr(response, "url", "")
                           or getattr(exc, "_kraken_endpoint", "") or "")
        if status == 400:
            try:
                from .. import http_log
                contact_required = (
                    http_log.is_profile_edit_url(response_url)
                    and http_log.profile_contact_required(body))
            except Exception:  # noqa: BLE001
                contact_required = False
            if contact_required:
                error = EngineError(
                    "Instagram requires an email address or confirmed phone "
                    "number before this profile edit can be accepted.",
                    ErrorKind.UNKNOWN, retryable=False, raw=exc,
                    short="profile_contact_required")
                error._kraken_task_error_code = "profile_contact_required"
                return error
        # прокси: 407 и явные отказы туннеля
        if status == 407 or any(m in low for m in (
                "response 407", "407 proxy authentication required",
                "proxy authentication required", "tunnel connection failed",
                "proxy connect aborted", "socks5", "curl: (7)", "curl: (28)",
                "curl: (35)", "curl: (52)", "curl: (56)", "curl: (97)",
                "could not resolve host", "could not resolve proxy",
                "failed to connect to", "connection refused", "timed out")):
            return EngineError(
                f"Прокси не пускает запрос (HTTP {status}): {str(exc)[:220]}. "
                f"Аккаунт и сессия целы — до Instagram запрос не дошёл.",
                ErrorKind.PROXY, retryable=True, raw=exc,
                short="прокси отказал — нужен другой адрес")
        if any(m in low for m in ("challenge_required", "checkpoint_required",
                                  "consent_required", "чекпоинт")):
            return _checkpoint_error(
                exc, f"HTTP {status}: {str(exc)[:180]}")
        if any(m in low for m in ("login_required", "login required",
                                  "/accounts/login/", "user_has_logged_out")):
            return EngineError(
                f"Сессия не действительна (HTTP {status}): {str(exc)[:220]}",
                ErrorKind.SESSION, retryable=True, raw=exc,
                short="сессия истекла — нужен новый вход")
        if "please wait" in low:
            return _rate_limit_error(exc)
        if status == 429:
            return _rate_limit_error(exc)
        if status:
            return EngineError(str(exc), ErrorKind.UNKNOWN, retryable=True,
                               raw=exc, short=f"HTTP {status}: запрос отклонён")
        return EngineError(str(exc), ErrorKind.NETWORK, retryable=True,
                           raw=exc)

    # ═══ ПРОКСИ ОТКАЗАЛ В АВТОРИЗАЦИИ (HTTP 407) ═══
    # Самый коварный случай: `curl: (7) CONNECT tunnel failed, response 407`.
    # Здесь нет слова "proxy", поэтому прежние проверки его не ловили —
    # ошибка уходила в UNKNOWN. А в iOS-авторизации UNKNOWN попадал в
    # последнюю ветку и превращался в «iOS-сессия истекла»: аккаунт
    # получал статус «Сессия истекла» и требовал новую сессию, хотя
    # виноват был прокси, у которого кончился трафик или неверный логин.
    #
    # Проверка стоит ПЕРВОЙ: 407 — это ответ прокси на CONNECT, к
    # Instagram он отношения не имеет.
    proxy_auth_markers = (
        "response 407", "407 proxy authentication required",
        "proxy authentication required", "http 407", "status 407",
        "err_tunnel_connection_failed", "tunnel connection failed",
    )
    if any(m in text for m in proxy_auth_markers):
        return EngineError(
            f"Прокси отказал в авторизации (HTTP 407): {str(exc)[:200]}. "
            f"Аккаунт Instagram НЕ виноват — сессия цела. Причина на "
            f"стороне прокси: кончился трафик, неверный логин/пароль "
            f"или адрес запретил CONNECT-туннель.",
            ErrorKind.PROXY, retryable=True, raw=exc,
            short="прокси 407 — нужен другой адрес")

    # ═══ ПРОКСИ НЕ ПРИНЯЛ TCP-СОЕДИНЕНИЕ ═══
    # `curl: (7) Failed to connect to i.instagram.com:443 over proxy 127.0.0.1`
    # — локальный прокси (или удалённый) просто не слушает/умер.
    #
    # Раньше эта строка попадала в NETWORK: аккаунт получал статус
    # сетевой ошибки и штрафную паузу 180 минут (cooldown_until), хотя
    # Instagram тут вообще не участвовал. На локальном прокси это
    # выглядело как «всё висит»: пять аккаунтов по 3 часа паузы после
    # одного рестарта прокси-сервера.
    #
    # Признак «over proxy» обязателен: голый curl: (7) без него
    # означает, что не отвечает сам Instagram, — это честный NETWORK.
    if "curl: (7)" in text and "over proxy" in text:
        return EngineError(
            f"Прокси не принял соединение: {str(exc)[:200]}. "
            f"TCP до i.instagram.com даже не начался — аккаунт жив "
            f"и сессия цела, виноват адрес прокси.",
            ErrorKind.PROXY, retryable=True, raw=exc,
            short="прокси не слушает — нужен другой адрес")

    # тот же случай без префикса curl: (7)
    if "failed to connect to" in text and "over proxy" in text:
        return EngineError(
            f"Прокси не принял соединение: {str(exc)[:200]}. "
            f"До Instagram запрос не дошёл — аккаунт жив.",
            ErrorKind.PROXY, retryable=True, raw=exc,
            short="прокси не слушает — нужен другой адрес")

    # CONNECT-туннель не поднялся, но без явного 407. Отдаём прокси,
    # а не сессии: TLS до Instagram вообще не начинался.
    tunnel_markers = (
        "connect tunnel failed", "proxy connect aborted",
        "proxyerror", "cannot connect to proxy",
        "failed to connect to proxy",
        # голый curl: (7) — «не удалось подключиться»; в iOS-стеке это
        # почти всегда отказ прокси, а не Instagram
        "curl: (7)",
        # ── TLS-сбой НА ПУТИ, а не на аккаунте ──
        # `curl: (35) BoringSSL SSL_connect` — это обрыв рукопожатия
        # через прокси: socks5 с локальным DNS уводил на чужой IP, и
        # сертификат не сходился. Instagram тут вообще не участвовал.
        # Раньше эти строки уходили в общий NETWORK, и в логе рядом с
        # ними появлялось «сессия истекла» — лечили не ту болезнь.
        "curl: (35)", "ssl_connect error", "boringssl ssl_connect",
        "ssl connect error", "openssl ssl_connect",
        # DNS: адрес i.instagram.com не разобрал ПРОКСИ
        "could not resolve host", "could not resolve proxy",
        "curl: (5)", "curl: (6)",
        "curl: (97)", "failed to receive socks response",
        "proxy closed connection", "can't complete socks5 connection",
        "socks5",
    )
    if any(m in text for m in tunnel_markers) or (
            "curl: (52)" in text and "over proxy" in text):
        return EngineError(
            f"Прокси не поднял CONNECT-туннель: {str(exc)[:200]}. "
            f"До Instagram запрос не дошёл — аккаунт жив.",
            ErrorKind.PROXY, retryable=True, raw=exc,
            short="прокси не отвечает — нужен другой адрес")

    # HTML от Instagram должен дойти до UI с реальным URL/title, а не
    # попасть в общий текст про сжатие или потерянный JSON.
    if "получен html-ответ" in text:
        return EngineError(str(exc), ErrorKind.NETWORK, retryable=True, raw=exc)

    # --- прокси отдал HTML-заглушку или 429 ---
    # Такое приходит от провайдера/шлюза, а НЕ от Instagram. Раньше это
    # улетало в «неизвестную ошибку» и аккаунт могли пометить мёртвым.
    # Теперь это явная сетевая ошибка: воркер сменит прокси и продолжит.
    if ("<!doctype html" in text or "<html" in text
            or "<head>" in text or "<body" in text):
        return EngineError(
            "Прокси вернул HTML-страницу вместо ответа Instagram "
            "(заглушка провайдера). Аккаунт живой — нужно сменить прокси.",
            ErrorKind.NETWORK, retryable=True, raw=exc)

    if ("429" in text or "too many requests" in text
            or "rate limit" in text) and "instagram" not in text:
        return EngineError(
            "Прокси/шлюз ответил 429 (слишком много запросов). "
            "Это ограничение сети, а не аккаунта — меняю прокси.",
            ErrorKind.NETWORK, retryable=True, raw=exc)

    # ═══ П.4: БАН АККАУНТА — НЕМЕДЛЕННАЯ ОСТАНОВКА ═══
    # Instagram отвечает так, когда аккаунт заблокирован или разлогинен
    # безвозвратно:
    #   {"message":"This user is inactive so they cannot upload.",
    #    "status":"fail"}
    #   user_has_logged_out
    # Раньше этот текст уходил в общий разбор и считался обычной ошибкой:
    # воркер кодировал и пытался залить ОСТАВШИЕСЯ ролики (на живом
    # прогоне — ещё 9 из 20), а в конце ставил «план пресета выполнен:
    # 20/20 → Отработан». То есть забаненный аккаунт помечался как
    # успешно отработанный.
    #
    # Теперь это отдельный вид (AUTH, retryable=False): цикл роликов по
    # аккаунту прерывается сразу, статус — «Бан».
    # ═══ ВРЕМЕННЫЕ ОГРАНИЧЕНИЯ — ДО БАНА ═══
    # Эти фразы раньше лежали в ban_markers и давали AUTH («аккаунт
    # забанен»). Но это не бан: Instagram просит подождать или
    # подтвердить вход. Лечится паузой, а не пометкой аккаунта мёртвым.
    #
    # Порядок важен: проверка идёт ДО ban_markers, иначе строка
    # «please wait a few minutes before you try again and log in»
    # снова поймается как бан.
    if "please wait a few minutes" in text or "please wait few minutes" in text:
        return EngineError(
            f"Instagram просит подождать перед следующим входом: "
            f"{str(exc)[:200]}. Это НЕ бан и НЕ неверный пароль — "
            f"временное ограничение по IP/аккаунту.",
            ErrorKind.LOGIN_DELAY, retryable=True, raw=exc,
            short="вход отложен — Instagram просит подождать")

    if _has_explicit_suspended_response(exc):
        return _banned_suspended_error(exc)

    if _has_rate_limit_response(exc):
        return _rate_limit_error(exc)

    if "sentry_block" in text:
        return EngineError(
            f"Instagram заблокировал запрос антибот-системой (sentry_block): "
            f"{str(exc)[:200]}. Аккаунт не забанен — нужно сменить прокси "
            f"и повторить позже.",
            ErrorKind.THROTTLE, retryable=True, raw=exc,
            short="антибот-блок — нужен другой прокси")

    if "consent_required" in text:
        return EngineError(
            f"Instagram требует согласия в приложении (consent_required): "
            f"{str(exc)[:200]}. Вход заблокирован до подтверждения — "
            f"аккаунт живой, нужен ручной вход.",
            ErrorKind.CHALLENGE, retryable=False, raw=exc,
            short="нужно согласие в приложении")

    ban_markers = (
        "user is inactive", "cannot upload", "user_has_logged_out",
        "user has logged out", "account has been disabled",
        "account has been deactivated", "your account was disabled",
        "challenge_required", "checkpoint_required",
    )
    if any(m in text for m in ban_markers):
        # чекпоинт — отдельная история: аккаунт жив, нужен вход руками
        is_challenge = ("challenge" in text or "checkpoint" in text
                        or "consent" in text)
        if is_challenge:
            return _checkpoint_error(exc, str(exc))
        return EngineError(
            f"Аккаунт забанен / разлогинен безвозвратно: {str(exc)[:200]}",
            ErrorKind.AUTH, retryable=False, raw=exc,
            short="бан аккаунта")

    # --- ограничение конкретного ДЕЙСТВИЯ (лайк/коммент/подписка) ---
    # Instagram так отвечает на антиспам по действиям: аккаунт жив, но
    # действие временно недоступно. Это НЕ бан и НЕ повод выключать аккаунт.
    action_markers = (
        "feedback_required", "action_blocked", "action blocked",
        "you're temporarily blocked", "temporarily blocked from",
        "try again later", "we restrict certain activity",
    )
    if any(m in text for m in action_markers):
        return EngineError(
            "Временное ограничение действия IG (антиспам), аккаунт жив",
            ErrorKind.ACTION_BLOCK, retryable=False, raw=exc,
            short="антиспам на действие — аккаунт жив")

    # --- отказ Instagram на сам запрос (ClientGraphQLError и родня) ---
    # «field_exception», «A server error occurred», «severity: CRITICAL» —
    # это ответ Instagram, а не прокси и не пароль. Чаще всего так выглядит
    # антибот: IP «не понравился» либо аккаунт под временным ограничением.
    # Это НЕ бан и НЕ неверный пароль — поэтому THROTTLE (пауза + смена IP),
    # а не AUTH. Иначе чекер записал бы живой аккаунт в мусорку.
    graphq_markers = (
        "field_exception", "a server error occurred",
        "clientgraphqlerror", "severity: \"critical\"",
        "ig_precheck", "precheck_required",
    )
    if any(m in text for m in graphq_markers):
        return EngineError(
            "Instagram отклонил запрос (антибот/временное ограничение IP). "
            "Аккаунт НЕ забанен — подожди 15–60 минут и повтори с другого прокси.",
            ErrorKind.THROTTLE, retryable=True, raw=exc)

    # --- needs_upgrade от Instagram ---
    # Так Instagram отвечает, когда первый шаг входа (CAA) не прошёл, и
    # библиотека откатывается на старый адрес. Этот текст — ЗАГЛУШКА: она
    # перекрывает настоящую причину («неверный пароль», «нет аккаунта»,
    # «подожди»). Поэтому всегда передаём сырой ответ и разбираем его.
    # NB: раньше здесь было два блока, и второй вызывал разбор без сырого
    # ответа — из-за этого настоящая причина терялась.
    etype = str(getattr(exc, "error_type", "") or "").lower()
    if (etype == "needs_upgrade" or "app_out_of_date" in text
            or "out of date" in text or "needs_upgrade" in text
            or name == "ClientNeedsUpgradeError"):
        raw = (getattr(exc, "_kraken_last_json", None)
               or getattr(exc, "response", None)
               or (exc.args[0] if exc.args else None))
        return _password_login_closed(raw)

    # Авторизационный ответ имеет приоритет над типом исключения загрузки.
    # legacy client оборачивает HTTP 403 login_required в ClipNotUpload /
    # VideoConfigureError, поэтому проверять media-типы раньше нельзя.
    auth_markers = (
        "login_required", "login required", "user_has_logged_out",
        "challenge_required", "checkpoint_required", "sentry_block",
        "feedback_required",
    )
    if any(marker in text for marker in auth_markers):
        if "challenge" in text or "checkpoint" in text:
            return _checkpoint_error(exc, str(exc))
        if "feedback_required" in text or "sentry_block" in text:
            return EngineError(str(exc), ErrorKind.THROTTLE,
                               retryable=True, raw=exc)
        return EngineError(str(exc), ErrorKind.SESSION,
                           retryable=True, raw=exc)
    if re.search(r"\b(401|403)\b", text) and "proxy" not in text:
        return EngineError(str(exc), ErrorKind.SESSION,
                           retryable=True, raw=exc)
    # Empty HTTP 400 is usually malformed headers/query/body. It contains no
    # evidence that the Instagram session expired, so never classify it as
    # SESSION and never let account checkers mark cookies invalid.
    if re.search(r"\b400\b", text) and not any(marker in text for marker in (
            "login_required", "user_has_logged_out", "unauthorized")):
        return EngineError(str(exc), ErrorKind.UNKNOWN, retryable=True, raw=exc,
                           short="HTTP 400: некорректный запрос")

    # --- проблема с файлом, а не с Instagram ---
    # (частый случай: legacy client не смог сделать кадр-обложку без MoviePy)
    if ("thumbnail" in text or "moviepy" in text or "ffmpeg" in text
            or "video metadata" in text):
        hint = ""
        if "moviepy" in text or "thumbnail" in text:
            hint = (" Кадр-обложка не создался. Проверь, что ролик открывается "
                    "и что в системе есть ffmpeg, либо включи «Делать обложку» "
                    "в настройках.")
        return EngineError(
            f"Проблема с файлом ролика: {str(exc)[:220]}.{hint}",
            ErrorKind.MEDIA, retryable=False, raw=exc)

    # Типы instagrapi уже разобраны ВЫШЕ — по ним и решали. Здесь только
    # классификация по тексту (наши обёртки и «голые» Exception).
    if name in ("ClientGraphQLError", "ClientError", "GenericRequestError"):
        return EngineError(
            "Instagram отклонил запрос (антибот/временное ограничение). "
            "Аккаунт НЕ забанен — повтори с другого прокси позже.",
            ErrorKind.THROTTLE, retryable=True, raw=exc)


    if any(k in text for k in ("proxy", "timeout", "connection", "timed out",
                               "connectionerror", "ssl")):
        return EngineError(str(exc), ErrorKind.NETWORK, retryable=True, raw=exc)
    if "challenge" in text or "checkpoint" in text:
        return _checkpoint_error(exc, str(exc))
    if "login_required" in text or "login required" in text:
        return EngineError(str(exc), ErrorKind.SESSION, retryable=True, raw=exc)
    # 401/403 от Instagram — это отказ авторизации, а не «неизвестная
    # ошибка»: сессия перестала приниматься, нужен новый вход.
    if re.search(r"\b(401|403)\b", text) and "proxy" not in text:
        return EngineError(str(exc), ErrorKind.SESSION, retryable=True, raw=exc)
    if "feedback_required" in text or "wait a few minutes" in text:
        return EngineError(str(exc), ErrorKind.THROTTLE, retryable=False, raw=exc)

    # --- ответ 200 не разобрался: виноват формат, а не аккаунт ---
    # JSONDecodeError/UnicodeDecodeError/zstd без пакета — это сжатие или
    # битый поток от прокси. Раньше такие случаи падали в UNKNOWN и воркер
    # считал аккаунт проблемным. Проверяем ДО блока TypeError ниже.
    parse_markers = (
        "jsondecodeerror", "json.decoder", "unicodedecodeerror",
        "unexpected utf-8", "zstandard", "unknown compression method",
        "incorrect header check", "invalid header", "decompress",
        "cannot decode", "brotli", "content decoding",
    )
    if (isinstance(exc, (ValueError,)) and "json" in name.lower()) \
            or name in ("JSONDecodeError", "UnicodeDecodeError",
                        "ContentDecodingError", "DecodeError") \
            or any(m in text for m in parse_markers):
        return EngineError(
            f"Ошибка разбора ответа ({name}): {str(exc)[:220]}. "
            f"Ответ пришёл (HTTP 200), но не читается — это сжатие "
            f"(zstd/br) или битый поток от прокси. Аккаунт живой, "
            f"куки не виноваты: задание нужно просто повторить.",
            ErrorKind.PARSE, retryable=True, raw=exc)

    # ═══ ОШИБКИ В НАШЕМ КОДЕ — НЕ ПОВОД РОТИРОВАТЬ ПРОКСИ ═══
    # TypeError / AttributeError / KeyError / IndexError — это практически
    # всегда баг в разборе ответа или в наших обёртках, а НЕ сеть.
    #
    # Раньше они возвращались как NETWORK retryable=True, и воркер честно
    # делал то, что ему сказали: менял прокси, ставил задание в очередь,
    # повторял. На баге в коде это давало бесконечную ротацию всего пула
    # и «аккаунт не заливает» без единой внятной причины в логе.
    #
    # Теперь: похоже на разбор ответа → PARSE (видно в логе как проблема
    # формата), иначе UNKNOWN с retryable=False — задание останавливается
    # и причина остаётся человеку.
    if isinstance(exc, (TypeError, AttributeError, KeyError, IndexError)):
        parseish = any(m in text for m in parse_markers) or any(
            w in text for w in ("json", "response", "decode", "payload",
                                "dict", "substring", "not subscriptable"))
        if parseish:
            return EngineError(
                f"Ошибка разбора ответа ({name}): {str(exc)[:200]}. "
                f"Ответ пришёл, но структура не та — это формат, "
                f"а не аккаунт и не прокси.",
                ErrorKind.PARSE, retryable=True, raw=exc)
        return EngineError(
            f"Внутренняя ошибка кода ({name}): {str(exc)[:200]}. "
            f"Это баг в KRAKEN, а не проблема аккаунта: прокси менять "
            f"бессмысленно, повтор упадёт так же. Нужен разбор лога.",
            ErrorKind.UNKNOWN, retryable=False, raw=exc)

    # всё остальное — но с осмысленным текстом, а не «unknown»
    return EngineError(
        f"Вход не удался ({name}): {str(exc)[:300] or 'без описания'}",
        ErrorKind.UNKNOWN, retryable=True, raw=exc)
