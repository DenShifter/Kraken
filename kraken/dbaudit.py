"""
Аудит и автолечение схемы SQLite.

Зачем это нужно
---------------
Ошибка `no such table: main.accounts_old` появляется так: миграция переименовала
таблицу через `ALTER TABLE accounts RENAME TO accounts_old`, но не выключила
`PRAGMA legacy_alter_table`. Начиная с SQLite 3.25 RENAME переписывает ссылки
`FOREIGN KEY ... REFERENCES accounts` во ВСЕХ дочерних таблицах на новое имя.
После `DROP TABLE accounts_old` любая вставка в `jobs`/`media_stats`/
`account_stats` падает: SQLite не находит родительскую таблицу.

Что делает этот модуль
----------------------
1. Находит таблицы, в DDL которых остались ссылки на `*_old`.
2. Пересоздаёт их начиная с настоящим DDL (ссылки `*_old` → на реальное имя),
   перенося ВСЕ строки. Данные пользователя не теряются.
3. Удаляет «сиротские» `*_old`, если на них никто не ссылается (после переноса
   данных, если такие таблицы остались).
4. Проверяет `foreign_key_check` и `integrity_check`.
5. Включает `legacy_alter_table` на время ремонта и выключает `foreign_keys` —
   иначе пересборка таблицы сама упадёт на каскадах.

Модуль работает на обычном соединении sqlite3, поэтому им можно чинить базу
даже до создания `Store`.
"""
from __future__ import annotations

import logging
import re
import sqlite3

log = logging.getLogger("kraken.dbaudit")

# Ссылка на битую таблицу: только после REFERENCES, и имя НЕ должно
# продолжаться буквой. Без \b жадный [A-Za-z0-9_]* цепляет «ON D O W N _old»
# из «ON DELETE» — и замена уходила в никуда.
_OLD_REF = re.compile(
    r'(REFERENCES\s+"?)\[?\`?([A-Za-z_][A-Za-z0-9_]*_old)\b\]?\`?',
    re.IGNORECASE)

# служебные таблицы SQLite, их не трогаем никогда
_SYSTEM = {"sqlite_sequence", "sqlite_stat1", "sqlite_stat4"}


# --------------------------------------------------------------- helpers ---

def _tables(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    """
    Список таблиц с DDL.

    Важно: `sqlite_master` в WAL-режиме может НЕ видеть только что созданную
    таблицу, пока не сделан commit (SQLite держит её в приватной части схемы).
    Поэтому читаем имена через `PRAGMA table_list` — он показывает реальные
    таблицы соединения, — а DDL добираем из `sqlite_master`.
    """
    try:
        conn.commit()
    except sqlite3.Error as exc:
        log.debug("SQLite commit before table inventory failed: %s", exc)
    names: list[str] = []
    try:
        for row in conn.execute("PRAGMA table_list"):
            name = row[1]
            if name not in _SYSTEM and not name.startswith("sqlite_"):
                names.append(name)
    except sqlite3.Error as exc:
        log.debug("PRAGMA table_list unavailable; using sqlite_master: %s", exc)
        names = []
    if not names:
        names = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
    out: list[tuple[str, str]] = []
    for name in sorted(names):
        row = conn.execute(
            "SELECT COALESCE(sql, '') FROM sqlite_master WHERE name = ?",
            (name,)).fetchone()
        out.append((name, row[0] if row else ""))
    return out


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')]


def _strip_old_refs(sql: str, known: set[str]) -> tuple[str, list[str]]:
    """
    Заменяет ссылки на `*_old` реальными именами таблиц.

    `REFERENCES "accounts_old"(id)` → `REFERENCES "accounts"(id)`,
    `REFERENCES "jobs_old"` → `REFERENCES "jobs"`. Заодно чинит
    `ON DELETE ...` и прочие конструкции: меняется только имя таблицы.

    Возвращает (новый sql, список заменённых имён).
    """
    changed: list[str] = []

    def repl(match: re.Match) -> str:
        prefix, old = match.group(1), match.group(2)
        base = old[:-4] if old.lower().endswith("_old") else old
        same = {k.lower(): k for k in known}
        real = same.get(base.lower())
        if real:
            changed.append(f"{old}->{real}")
            return f"{prefix}{real}"
        changed.append(f"{old}->?")
        return match.group(0)

    return _OLD_REF.sub(repl, sql), changed


def _broken_tables(conn: sqlite3.Connection) -> dict[str, str]:
    """Таблицы, в DDL которых есть ссылка на несуществующую таблицу."""
    existing = {name for name, _ in _tables(conn)}
    broken: dict[str, str] = {}
    for name, sql in _tables(conn):
        if not sql:
            continue
        refs = re.findall(r'REFERENCES\s+(?:"|\[|`)?([A-Za-z_][A-Za-z0-9_]*)',
                          sql)
        if any(r not in existing for r in refs):
            broken[name] = sql
    return broken


# ------------------------------------------------------------- публичные ---

def repair_foreign_keys(conn: sqlite3.Connection) -> list[str]:
    """
    Пересоздаёт таблицы с битыми ссылками `*_old`, сохраняя ВСЕ строки.

    Возвращает список исправленных таблиц (для отчёта в лог).
    """
    existing = {name for name, _ in _tables(conn)}
    broken = _broken_tables(conn)
    if not broken:
        return []

    log.warning("БД: битые внешние ключи в %s — лечу", ", ".join(sorted(broken)))
    fixed: list[str] = []
    prev_fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("PRAGMA legacy_alter_table = ON")
    try:
        for name, sql in broken.items():
            try:
                new_sql, changed = _strip_old_refs(sql, existing)
                if "_old" in new_sql:
                    # ссылка ведёт на таблицу, которой нет и восстановить имя
                    # не из чего — оставляем как есть, чтобы не потерять данные,
                    # но сообщаем об этом громко
                    log.error("БД: в %s ссылка осталась битой: %s", name, changed)
                    continue

                tmp = f"__kraken_fix_{name}"
                conn.execute(f'DROP TABLE IF EXISTS "{tmp}"')
                # имя новой таблицы живёт отдельно: подменяем только заголовок
                head, sep, body = new_sql.partition("(")
                inner_head = re.sub(
                    r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?'
                    r'(?:"|\[|`)?[A-Za-z_][A-Za-z0-9_]*(?:"|\]|`)?',
                    f'CREATE TABLE "{tmp}"', head, count=1, flags=re.IGNORECASE)
                conn.execute(inner_head + sep + body)

                cols = _columns(conn, name)
                collist = ", ".join(f'"{c}"' for c in cols)
                conn.execute(
                    f'INSERT INTO "{tmp}" ({collist})'
                    f' SELECT {collist} FROM "{name}"')
                moved = conn.execute(
                    f'SELECT COUNT(*) FROM "{tmp}"').fetchone()[0]
                conn.execute(f'DROP TABLE "{name}"')
                conn.execute(f'ALTER TABLE "{tmp}" RENAME TO "{name}"')
                conn.commit()
                fixed.append(name)
                log.info("БД: %s пересоздана, перенесено %s строк (%s)",
                         name, moved, ", ".join(changed))
            except sqlite3.Error as exc:
                conn.rollback()
                log.error("БД: не смог починить %s: %s", name, exc)
    finally:
        conn.execute("PRAGMA legacy_alter_table = OFF")
        conn.execute(f"PRAGMA foreign_keys = {'ON' if prev_fk else 'OFF'}")
        conn.commit()
    return fixed


def drop_orphan_old_tables(conn: sqlite3.Connection) -> list[str]:
    """
    Удаляет таблицы `*_old`, на которые больше никто не ссылается.

    Осторожно: если в такой таблице есть строки, а одноимённой «живой» таблицы
    НЕТ — это единственная копия данных, её не удаляем, а переименовываем
    обратно в живое имя.
    """
    existing = {name for name, _ in _tables(conn)}
    removed: list[str] = []
    refs_all = " ".join(sql for _, sql in _tables(conn))

    for name, _sql in _tables(conn):
        if not name.endswith("_old"):
            continue
        base = name[:-4]
        # кто-то ещё ссылается на неё — сначала надо починить ссылки
        if re.search(rf'REFERENCES\s+(?:"|\[|`)?{re.escape(name)}\b', refs_all):
            log.warning("БД: %s ещё используется ссылками — пропускаю", name)
            continue
        try:
            count = conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
        except sqlite3.Error as exc:
            log.debug("не удалось посчитать строки %s: %s", name, exc)
            count = 0
        if base not in existing and count:
            # живой таблицы нет — это единственная копия, возвращаем имя
            try:
                conn.execute(f'ALTER TABLE "{name}" RENAME TO "{base}"')
                conn.commit()
                removed.append(f"{name}->{base}")
                log.warning("БД: %s возвращена как %s (%s строк)",
                            name, base, count)
            except sqlite3.Error as exc:
                log.error("БД: не смог вернуть %s: %s", name, exc)
            continue
        try:
            conn.execute(f'DROP TABLE "{name}"')
            conn.commit()
            removed.append(name)
            log.info("БД: удалена сиротская %s (%s строк)", name, count)
        except sqlite3.Error as exc:
            log.error("БД: не смог удалить %s: %s", name, exc)
    return removed


def restore_old_tables(conn: sqlite3.Connection) -> list[str]:
    """
    Фаза 1 (ДО создания схемы): вернуть `*_old` на их настоящие имена.

    Если миграция переименовала `accounts` → `accounts_old`, а новую таблицу
    создать не успела, то `accounts` в базе нет вовсе. Порядок важен: сначала
    возвращаем имя, иначе `CREATE TABLE IF NOT EXISTS accounts` из SCHEMA
    создаст ПУСТУЮ таблицу, и данные останутся в стороне.
    """
    out: list[str] = []
    existing = {n for n, _ in _tables(conn)}
    try:
        conn.commit()
    except sqlite3.Error as exc:
        log.debug("SQLite commit before restoring old tables failed: %s", exc)
    prev_fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("PRAGMA legacy_alter_table = ON")
    try:
        for name, _sql in _tables(conn):
            if not name.endswith("_old"):
                continue
            base = name[:-4]
            try:
                rows_old = conn.execute(
                    f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            except sqlite3.Error as exc:
                log.debug("не удалось посчитать строки %s при восстановлении: %s",
                          name, exc)
                rows_old = 0

            if base not in existing:
                # живой таблицы нет — возвращаем имя, данные остаются на месте
                try:
                    conn.execute(f'ALTER TABLE "{name}" RENAME TO "{base}"')
                    conn.commit()
                    existing.add(base)
                    out.append(f"{name}->{base} ({rows_old} строк)")
                    log.warning("БД: восстановлена таблица %s как %s, %s строк",
                                name, base, rows_old)
                except sqlite3.Error as exc:
                    log.error("БД: не смог вернуть %s: %s", name, exc)
                continue

            # живая таблица есть — переносим строки, которых в ней нет
            try:
                cols_live = _columns(conn, base)
                cols_old = _columns(conn, name)
                common = [c for c in cols_live if c in cols_old]
                if not common or not rows_old:
                    conn.execute(f'DROP TABLE "{name}"')
                    conn.commit()
                    out.append(f"{name} удалена (пустая)")
                    continue
                collist = ", ".join(f'"{c}"' for c in common)
                conn.execute(
                    f'INSERT OR IGNORE INTO "{base}" ({collist})'
                    f' SELECT {collist} FROM "{name}"')
                moved = conn.total_changes
                conn.execute(f'DROP TABLE "{name}"')
                conn.commit()
                out.append(f"{name}->{base} (слито {rows_old} строк)")
                log.warning("БД: данные из %s слиты в %s (%s строк)",
                            name, base, rows_old)
            except sqlite3.Error as exc:
                conn.rollback()
                log.error("БД: не смог слить %s: %s", name, exc)
    finally:
        conn.execute("PRAGMA legacy_alter_table = OFF")
        conn.execute(f"PRAGMA foreign_keys = {'ON' if prev_fk else 'OFF'}")
        try:
            conn.commit()
        except sqlite3.Error as exc:
            log.debug("SQLite commit after restoring old tables failed: %s", exc)
    return out


def check_consistency(conn: sqlite3.Connection) -> dict:
    """
    `foreign_key_check` + `integrity_check`. Возвращает словарь для отчёта.

    Не бросает исключений: аудит — это диагностика, а не повод не запуститься.
    """
    out = {"fk": [], "integrity": "ok", "ok": True}
    try:
        out["fk"] = [tuple(r) for r in conn.execute("PRAGMA foreign_key_check")]
    except sqlite3.Error as exc:
        out["integrity"] = f"foreign_key_check не выполнился: {exc}"
        out["ok"] = False
        log.error("БД: foreign_key_check не выполнился: %s", exc)
        return out
    try:
        rows = [r[0] for r in conn.execute("PRAGMA integrity_check")]
        out["integrity"] = rows[0] if rows else "ok"
    except sqlite3.Error as exc:
        out["integrity"] = f"integrity_check не выполнился: {exc}"
        out["ok"] = False
        log.error("БД: integrity_check не выполнился: %s", exc)
    if out["fk"]:
        out["ok"] = False
        log.warning("БД: foreign_key_check нашёл %s битых ссылок",
                    len(out["fk"]))
    if out["integrity"] != "ok":
        out["ok"] = False
        log.error("БД: integrity_check = %s", out["integrity"])
    return out


def audit(conn: sqlite3.Connection, *, repair: bool = True) -> dict:
    """
    Полный аудит базы: битые ссылки, `_old`-таблицы, консистентность.

    `repair=True` — чинит найденное. Результат пригоден для лога и для
    эндпоинта `/api/db/audit`.
    """
    report: dict = {}
    try:
        report["tables"] = len(_tables(conn))
        report["restored"] = restore_old_tables(conn) if repair else []
        report["broken_before"] = sorted(_broken_tables(conn))
        report["old_tables_before"] = sorted(
            n for n, _ in _tables(conn) if n.endswith("_old"))
        if repair:
            report["repaired"] = repair_foreign_keys(conn)
            report["removed_old"] = drop_orphan_old_tables(conn)
            report["broken_after"] = sorted(_broken_tables(conn))
        cons = check_consistency(conn)
        report.update(cons)
    except sqlite3.Error as exc:
        report["ok"] = False
        report["integrity"] = f"аудит не выполнился: {exc}"
        log.error("БД: аудит не выполнился: %s", exc)
    return report
