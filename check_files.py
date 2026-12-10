#!/usr/bin/env python3
"""KRAKEN — проверка целостности установки.

Запуск:  python check_files.py

Отвечает на один вопрос: все ли файлы на диске — от ЭТОЙ версии.

Типичная авария, которую ловит эта проверка:

    ModuleNotFoundError: No module named 'kraken.base'

Она означает, что при распаковке архива часть файлов НЕ перезаписалась
(в Windows Explorer бывает режим «не заменять существующие»). В итоге
kraken/__init__.py остаётся от прошлой сборки и тянет несуществующий
модуль. Проверка находит такие файлы по содержимому, а не по дате.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PKG = HERE / "kraken"

# Маркеры: чего НЕ должно быть в конкретном файле, и что обязано быть.
# Проверяем содержимое, а не хеши: хеши меняются от любой правки,
# а «в файле лежит код от другого модуля» — признак битой распаковки.
CHECKS: list[tuple[str, str, str]] = [
    # (файл, что обязано присутствовать, чего быть не должно)
    ("kraken/__init__.py", "from .store import Store", "from .base import"),
    ("kraken/engines/__init__.py", "from .base import", "from .store import Store"),
]

# Файлы, без которых программа не поднимется вообще.
REQUIRED: list[str] = [
    "run.py",
    "kraken/__init__.py",
    "kraken/store.py",
    "kraken/api.py",
    "kraken/worker.py",
    "kraken/engines/__init__.py",
    "kraken/engines/base.py",
    "kraken/engines/api_engine.py",
    "kraken/scenarios.py",
    "kraken/photos.py",
    "kraken/paths.py",
    "kraken/version.py",
    "kraken/updater.py",
    "web/index.html",
]


def read(rel: str) -> str | None:
    p = HERE / rel
    if not p.exists():
        return None
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def main() -> int:
    problems: list[str] = []
    warnings: list[str] = []

    print(f"Папка: {HERE}")
    print("-" * 62)

    # 1. обязательные файлы
    for rel in REQUIRED:
        if not (HERE / rel).exists():
            problems.append(f"НЕТ ФАЙЛА: {rel}")
    print(f"1. Обязательные файлы: "
          f"{len(REQUIRED) - len(problems)}/{len(REQUIRED)} на месте")

    # 2. перепутанное содержимое
    mismatched: list[str] = []
    for rel, must, must_not in CHECKS:
        txt = read(rel)
        if txt is None:
            continue
        # чужой маркер ВАЖНЕЕ своего: engines/__init__.py тоже содержит
        # 'from .base import', поэтому проверять надо в этом порядке
        if must_not in txt:
            mismatched.append(rel)
            problems.append(
                f"ПЕРЕПУТАНЫ ФАЙЛЫ: {rel} содержит код от другого модуля "
                f"(внутри '{must_not}')")
    print("2. Содержимое ключевых файлов: "
          + (f"ПЕРЕПУТАНО в {len(mismatched)} файл(ах)" if mismatched
             else "совпадает"))

    # 3. пустые файлы — признак оборванной распаковки
    empty = []
    for p in sorted(PKG.rglob("*.py")) if PKG.exists() else []:
        try:
            if p.stat().st_size == 0:
                empty.append(str(p.relative_to(HERE)))
        except OSError:
            pass
    if empty:
        for rel in empty:
            problems.append(f"ПУСТОЙ ФАЙЛ: {rel} (0 байт)")
    else:
        print("3. Пустых файлов: нет")

    # 4. импорт пакета
    sys.path.insert(0, str(HERE))
    try:
        import kraken  # noqa: F401
        from kraken import scenarios, photos  # noqa: F401
        from kraken.engines import base  # noqa: F401
        print("4. Импорт пакета: OK")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"ИМПОРТ НЕ УДАЛСЯ: {type(exc).__name__}: {exc}")
        print("4. Импорт пакета: ОШИБКА")

    # 5. версия
    try:
        import kraken as _k
        print(f"5. Версия: {getattr(_k, '__version__', '?')} "
              f"({getattr(_k, '__codename__', '?')})")
    except Exception:  # noqa: BLE001
        pass

    # 6. Pillow — нужен для уникализации фото
    try:
        import PIL
        print(f"6. Pillow: {PIL.__version__} — уникализация фото доступна")
    except ImportError:
        warnings.append("Pillow не установлен: уникализация фото работать "
                        "не будет (pip install Pillow)")

    # 7. распаковка ответов Instagram (zstd / brotli)
    # Без них ответ 200 приходит сжатым бинарным потоком, и падение
    # выглядит как «куки не сработали» — хотя виновато сжатие.
    for num, mod, human in (
            (7, "zstandard", "zstd"),
            (8, "brotli", "brotli")):
        try:
            m = __import__(mod)
            ver = getattr(m, "__version__", "") or getattr(m, "version", "")
            print(f"{num}. {mod}: {ver or 'ок'} — распаковка {human} доступна")
        except ImportError:
            alt = ""
            if mod == "brotli":
                try:
                    __import__("brotlicffi")
                    print(f"{num}. brotlicffi: ок — распаковка {human} доступна")
                    continue
                except ImportError:
                    alt = " или brotlicffi"
            warnings.append(
                f"{mod} не установлен: ответы Instagram в {human} не будут "
                f"распакованы (pip install {mod}{alt})")

    print("-" * 62)

    if not problems:
        print("РЕЗУЛЬТАТ: установка целая, можно запускать python run.py")
        for w in warnings:
            print(f"  предупреждение: {w}")
        return 0

    print(f"РЕЗУЛЬТАТ: найдено проблем — {len(problems)}")
    for x in problems:
        print(f"  • {x}")
    print()
    print("КАК ИСПРАВИТЬ:")
    print("  1. закрой KRAKEN (окно консоли и все python.exe);")
    print("  2. создай ПУСТУЮ папку, например C:\\KRAKEN;")
    print("  3. распакуй архив в неё заново — с заменой всех файлов;")
    print("     если архиватор спрашивает про существующие файлы,")
    print("     выбери «Заменить всё», а не «Пропустить»;")
    print("  4. запусти этот файл снова: python check_files.py")
    print()
    print("  ВАЖНО: папку state.db и папку sessions при переносе сохрани —")
    print("  там аккаунты и авторизации. Всё остальное можно заменить.")
    for w in warnings:
        print(f"  предупреждение: {w}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
