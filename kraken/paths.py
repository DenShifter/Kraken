"""Пути KRAKEN: папка программы и папка данных.

Зачем два пути:

  * обычный запуск (``python run.py``) — это один и тот же корень репозитория;
  * замороженная сборка (``KRAKEN.exe``) — программа лежит в папке установки
    (например ``C:\\KRAKEN``), а данные — в ``%LOCALAPPDATA%\\KRAKEN``.

Причины разделить данные и код в сборке:

  1. обновление заменяет файлы программы целиком и не должно затереть
     ``state.db``, сессии, логи и пользовательские пресеты;
  2. в Program Files нельзя писать без прав администратора, а KRAKEN
     пишет базу и сессии постоянно;
  3. переустановка/удаление программы не трогает аккаунты.

Переопределить можно переменными окружения ``KRAKEN_HOME`` и ``KRAKEN_DATA``
(полезно для тестов и переноса настроек).
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

APP_NAME = "KRAKEN"


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    if not value:
        return None
    return Path(value).expanduser().resolve()


def _prog_dir() -> Path:
    """Папка с программой: рядом с exe в сборке, корень репозитория из исходников."""
    forced = _env_path("KRAKEN_HOME")
    if forced:
        return forced
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _data_dir() -> Path:
    """Папка с данными: %LOCALAPPDATA%\\KRAKEN в сборке, корень репозитория из исходников."""
    forced = _env_path("KRAKEN_DATA")
    if forced:
        return forced
    if getattr(sys, "frozen", False):
        base = os.environ.get("LOCALAPPDATA")
        if not base:
            base = str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    return Path(__file__).resolve().parent.parent


PROG_DIR = _prog_dir()
DATA_DIR = _data_dir()

# Временные файлы программы (кадры-обложки, превью, черновики уникализатора).
# Раньше кадр писался рядом с роликом — то есть в ПОЛЬЗОВАТЕЛЬСКУЮ папку с
# видео, и там оставался мусор `<ролик>.thumb.jpg`. Теперь всё живёт здесь:
# в сборке это `%LOCALAPPDATA%\KRAKEN\tmp`, из исходников — `<корень>/tmp`.
TMP_DIR = DATA_DIR / "tmp"

# Что создаём в папке данных при первом запуске.
DATA_SUBDIRS = ("logs", "sessions", "work", "data", "creatives",
                "storage", "storage/presets", "tmp")


def ensure_dirs() -> None:
    """Создать папку данных и её подпапки. Идемпотентно."""
    for rel in DATA_SUBDIRS:
        try:
            (DATA_DIR / rel).mkdir(parents=True, exist_ok=True)
        except OSError:
            # нет прав / только чтение — приложение потом честно скажет,
            # что не смогло писать, а не упадёт на импорте
            pass


def migrate_legacy_data() -> list[str]:
    """
    Перенести данные из папки программы в папку данных (замороженная сборка).

    Так выглядит обновление с 2.0.0, где всё лежало в одной папке:
    ``state.db``, ``sessions``, ``work``, ``creatives``, ``storage`` и ``data``
    остаются на месте, а не теряются при первом запуске сборки.

    Логи не переносим: они могут быть большими и уже не нужны.
    """
    if PROG_DIR == DATA_DIR:
        return []
    moved: list[str] = []
    for name in ("state.db", "state.db-wal", "state.db-shm",
                 "sessions", "work", "creatives", "storage", "data"):
        src = PROG_DIR / name
        dst = DATA_DIR / name
        if not src.exists():
            continue
        try:
            if src.is_dir():
                if not dst.exists():
                    shutil.copytree(src, dst)
                    moved.append(name)
                elif not any(dst.iterdir()):
                    # ensure_dirs создал пустую папку заранее — наполняем её
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                    moved.append(name)
                else:
                    # обе папки непустые: докладываем только недостающее,
                    # ничего из нового не затирая
                    added = _merge_tree(src, dst)
                    if added:
                        moved.append(name)
            elif not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                moved.append(name)
        except OSError:
            # не критично: база останется в папке программы, приложение
            # продолжит работать, просто обновление её не подхватит
            continue
    return moved


def _merge_tree(src: Path, dst: Path) -> int:
    """Скопировать из src в dst только то, чего там ещё нет. Возвращает число файлов."""
    added = 0
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        if target.exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(item, target)
        added += 1
    return added
