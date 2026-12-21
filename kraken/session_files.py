"""
Очистка файлов сессии аккаунта на диске.

Зачем отдельный модуль. Сессия живёт не только в базе (`state.db`), но и в
папках на диске: `<данные>/sessions/<имя_аккаунта>/session.json`,
`device.json`, кэш устройства, а в старых сборках — ещё и
`<данные>/data/sessions/...`. При удалении аккаунта из базы файлы оставались:
следующий аккаунт с тем же логином подхватывал ЧУЖУЮ сессию, а при смене
сессии в окне «Изменить» рядом лежал старый `session.json` — движок читал
его раньше нового токена.

Поиск идёт по колонкам аккаунта: `username`/`name` (без учёта регистра),
`ds_user_id`/`ig_user_id` и `id`. Удаляются только файлы сессий
(`.json`, `.session`, кэш устройства), папки с другими данными не трогаются.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from .paths import DATA_DIR, PROG_DIR

log = logging.getLogger("kraken.sessions")

# Расширения, которые могут быть файлом сессии/устройства.
SESSION_SUFFIXES = {
    ".json", ".session", ".bin", ".dat", ".cache", ".cookie", ".txt",
    ".tmp", ".bak",
}

# Сколько байт читать из файла, чтобы решить, «наш» ли это файл сессии.
_MAX_CONTENT = 1024 * 1024


def _safe_component(value) -> str:
    """Return a portable directory component for account/session paths."""
    text = str(value or "").strip()
    component = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._")
    return component[:120] or "account"


def account_session_relpath(account: dict | None) -> Path:
    """Stable relative path for one account, independent of list/name.

    New account rows always have a database id. Put them below a dedicated
    namespace so an old name-only folder can never collide with an id folder.
    Keep the legacy name-only layout for callers without an id.
    """
    acc = dict(account or {})
    account_id = str(acc.get("id") or "").strip()
    if account_id:
        return Path("_accounts_by_id") / _safe_component(account_id)
    name = acc.get("name") or acc.get("username") or "unknown"
    return Path(_safe_component(name))


def account_session_dir(root: Path, account: dict | None) -> Path:
    """Return the account-isolated session directory below ``root``."""
    return Path(root) / account_session_relpath(account)


def session_roots() -> list[Path]:
    """
    Все папки, где могут лежать сессии.

    В замороженной сборке это `%LOCALAPPDATA%\\KRAKEN\\sessions`; из исходников —
    `<корень>/sessions`. Плюс легаси-вариант `<данные>/data/sessions`: он
    появлялся в ранних версиях, и файлы оттуда тоже надо подчищать.
    """
    candidates = [
        DATA_DIR / "sessions",
        PROG_DIR / "sessions",
        DATA_DIR / "data" / "sessions",
        PROG_DIR / "data" / "sessions",
    ]
    out: list[Path] = []
    seen: set[str] = set()
    for path in candidates:
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _json_block(raw: str) -> dict:
    try:
        data = json.loads(raw) if isinstance(raw, str) else {}
    except Exception:  # noqa: BLE001
        return {}
    return data if isinstance(data, dict) else {}


def _account_authorization(account: dict | None) -> str:
    """Return a validated saved iOS Authorization without parsing stubs."""
    acc = dict(account or {})
    raw = str(acc.get("ios_token") or "").strip()
    if not raw:
        return ""
    from . import ios_session
    if ios_session.is_valid_ig_authorization(raw):
        return raw
    # Historical records may contain the bare IGT token, but never salvage a
    # malformed Bearer header: doing so could truncate its payload at a space.
    if raw[:6].lower() == "bearer":
        return ""
    token = ios_session.extract_token(raw)
    return token if ios_session.is_valid_ig_authorization(token) else ""


def account_keys(account: dict | None) -> set[str]:
    """
    Строки, по которым ищем файлы сессии: логин, имя, ds_user_id, id.

    Значения приводятся к нижнему регистру и обрезаются. Пустые и слишком
    короткие (менее 3 символов) отбрасываются: «42» встречается в половине
    файлов и удаляло бы чужие сессии.
    """
    acc = dict(account or {})
    keys: set[str] = set()

    def add(value) -> None:
        text = str(value or "").strip().lower()
        if len(text) >= 3:
            keys.add(text)

    add(acc.get("username"))
    add(acc.get("name"))
    add(acc.get("ds_user_id"))
    add(acc.get("ig_user_id"))
    add(acc.get("id"))
    # ds_user_id бывает и внутри токена/мета — достаём оттуда же.
    for field in ("ios_meta_json", "ios_device_json"):
        block = _json_block(str(acc.get(field) or ""))
        for key in ("ds_user_id", "ig_user_id"):
            add(block.get(key))
    token = _account_authorization(acc)
    if token:
        from . import ios_session
        for key, value in (ios_session.decode_token(token) or {}).items():
            if key in ("ds_user_id", "ig_user_id"):
                add(value)
    return keys


def _session_relpaths(account: dict | None = None,
                      login: str = "") -> set[tuple[str, ...]]:
    """Exact modern and legacy directory paths that belong to one account."""
    acc = dict(account or {})
    paths: set[tuple[str, ...]] = set()
    if acc:
        account_id = str(acc.get("id") or "").strip()
        legacy_name = str(acc.get("name") or acc.get("username") or "").strip()
        if account_id or len(legacy_name) >= 3:
            paths.add(tuple(part.lower() for part in
                            account_session_relpath(acc).parts))
        # Older releases keyed folders by display name/login. Match these only
        # as exact root-level components; never use substring matching, which
        # made purging "alice" also delete "alice2" or another account's
        # account-id directory.
        for value in (acc.get("name"), acc.get("username")):
            text = str(value or "").strip()
            if len(text) >= 3:
                paths.add((_safe_component(text).lower(),))
    login_text = str(login or "").strip()
    if len(login_text) >= 3:
        paths.add((_safe_component(login_text).lower(),))
    return paths


def _account_ids(account: dict | None) -> set[str]:
    """Stable Instagram IDs usable to identify a misplaced session file."""
    acc = dict(account or {})
    values = {str(acc.get(key) or "").strip().lower()
              for key in ("ds_user_id", "ig_user_id")
              if str(acc.get(key) or "").strip()}
    for field in ("ios_meta_json", "ios_device_json"):
        block = _json_block(str(acc.get(field) or ""))
        for key in ("ds_user_id", "ig_user_id", "user_id"):
            value = str(block.get(key) or "").strip().lower()
            if value:
                values.add(value)
    token = _account_authorization(acc)
    if token:
        try:
            from . import ios_session
            payload = ios_session.decode_token(token)
            for key in ("ds_user_id", "ig_user_id", "user_id"):
                value = str((payload or {}).get(key) or "").strip().lower()
                if value:
                    values.add(value)
        except Exception:  # noqa: BLE001
            pass
    return {value for value in values if len(value) >= 3}


def _content_has_account_id(path: Path, account_ids: set[str]) -> bool:
    """Check structured session JSON for an exact IG user id, never substrings."""
    if not account_ids:
        return False
    try:
        if path.stat().st_size > _MAX_CONTENT:
            return False
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return False

    identity_keys = {"ds_user_id", "ig_user_id", "user_id", "pk"}
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if (str(key).strip().lower() in identity_keys
                        and not isinstance(value, (dict, list))
                        and str(value or "").strip().lower() in account_ids):
                    return True
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    return False


def _matches(path: Path, root: Path,
             relpaths: set[tuple[str, ...]],
             account_ids: set[str]) -> bool:
    """Match an exact account directory or a structured account ID."""
    if path.suffix.lower() not in SESSION_SUFFIXES:
        return False
    try:
        rel_parts = tuple(part.lower() for part in path.relative_to(root).parts)
    except ValueError:
        return False
    if any(len(rel_parts) > len(target)
           and rel_parts[:len(target)] == target for target in relpaths):
        return True
    return _content_has_account_id(path, account_ids)


def _prune_empty_dirs(root: Path,
                      relpaths: set[tuple[str, ...]]) -> None:
    """Remove empty subdirectories only beneath this account's session path."""
    if not root.is_dir() or not relpaths:
        return
    for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if not path.is_dir() or path == root:
            continue
        try:
            rel_parts = tuple(part.lower() for part in path.relative_to(root).parts)
        except ValueError:
            continue
        belongs = any(len(rel_parts) >= len(target)
                      and rel_parts[:len(target)] == target
                      for target in relpaths)
        if not belongs:
            continue
        try:
            if not any(path.iterdir()):
                path.rmdir()
        except OSError:
            pass


def purge_sessions(account: dict | None = None, *,
                   login: str = "", roots: list[Path] | None = None,
                   remove_root: bool = False) -> list[Path]:
    """
    Удалить файлы сессии аккаунта. Возвращает список удалённых путей.

    `account` — строка аккаунта из базы; `login` — отдельный логин (для
    очистки перед созданием аккаунта с тем же логином). `remove_root`
    вместе с файлами убирает и папку аккаунта (для полного сброса кэша).
    """
    relpaths = _session_relpaths(account, login)
    account_ids = _account_ids(account)
    if not relpaths and not account_ids:
        return []
    removed: list[Path] = []
    for root in (roots if roots is not None else session_roots()):
        if not root.is_dir():
            continue
        for path in list(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if not _matches(path, root, relpaths, account_ids):
                continue
            try:
                path.unlink()
                removed.append(path)
            except OSError as exc:
                log.debug("сессия не удалена %s: %s", path, exc)
        if remove_root:
            # Убираем только пустые каталоги внутри точных путей аккаунта.
            # Никогда не сканируем/удаляем пустые директории соседних
            # аккаунтов при сбросе одного account_id.
            for path in sorted(root.rglob("*"),
                               key=lambda p: len(p.parts), reverse=True):
                if path == root or not path.is_dir():
                    continue
                try:
                    rel_parts = tuple(
                        part.lower() for part in path.relative_to(root).parts)
                except ValueError:
                    continue
                belongs = any(len(rel_parts) >= len(target)
                              and rel_parts[:len(target)] == target
                              for target in relpaths)
                if not belongs:
                    continue
                try:
                    if not any(path.iterdir()):
                        path.rmdir()
                        removed.append(path)
                except OSError:
                    pass
        else:
            _prune_empty_dirs(root, relpaths)
    if removed:
        log.info("очистка сессии: удалено файлов %d (%s)",
                 len(removed), ", ".join(str(p) for p in removed[:5]))
    return removed


def purge_account_sessions(account: dict | None,
                           remove_root: bool = False) -> list[Path]:
    """Синоним для вызова из store/api."""
    return purge_sessions(account, remove_root=remove_root)


def purge_login_sessions(login: str) -> list[Path]:
    """Очистить кэш сессии перед созданием/правкой аккаунта с этим логином."""
    return purge_sessions(login=login)
