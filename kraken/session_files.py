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
    token = str(acc.get("ios_token") or "")
    if token:
        from . import ios_session
        for key, value in (ios_session.decode_token(token) or {}).items():
            if key in ("ds_user_id", "ig_user_id"):
                add(value)
    return keys


def _matches(path: Path, root: Path, keys: set[str]) -> bool:
    """Файл этой учётной записи? Смотрим имя/папку и содержимое."""
    if path.suffix.lower() not in SESSION_SUFFIXES:
        return False
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    parts = [part.lower() for part in rel.parts]
    for key in keys:
        for part in parts:
            if key in part:
                return True
    # Содержимое: session.json/device.json содержат ds_user_id и логин.
    try:
        if path.stat().st_size > _MAX_CONTENT:
            return False
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return False
    for key in keys:
        if key in text:
            return True
    return False


def _prune_empty_dirs(root: Path) -> None:
    """Убрать пустые папки сессий снизу вверх (саму папку сессий — нет)."""
    if not root.is_dir():
        return
    for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if not path.is_dir() or path == root:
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
    keys = account_keys(account)
    add_key = str(login or "").strip().lower()
    if len(add_key) >= 3:
        keys.add(add_key)
    if not keys:
        return []
    removed: list[Path] = []
    for root in (roots if roots is not None else session_roots()):
        if not root.is_dir():
            continue
        for path in list(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if not _matches(path, root, keys):
                continue
            try:
                path.unlink()
                removed.append(path)
            except OSError as exc:
                log.debug("сессия не удалена %s: %s", path, exc)
        if remove_root:
            # Убираем каталоги аккаунта, но ТОЛЬКО внутри папки сессий и
            # только пустые/содержащие наши файлы: `root` — это общая папка
            # sessions, её удалять нельзя (там лежат другие аккаунты).
            for path in sorted(root.rglob("*"),
                               key=lambda p: len(p.parts), reverse=True):
                if path == root or not path.is_dir():
                    continue
                try:
                    if not any(path.iterdir()):
                        path.rmdir()
                        removed.append(path)
                except OSError:
                    pass
        else:
            _prune_empty_dirs(root)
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
