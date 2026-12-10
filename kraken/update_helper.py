#!/usr/bin/env python3
"""Помощник установки обновления KRAKEN (запуск из исходников).

В замороженной сборке вместо этого файла работает KRAKENUpdater.exe —
он вызывает тот же ``kraken.updater.helper_main``. Здесь отдельная обёртка
только для запуска ``python kraken/update_helper.py`` без сборки.
"""
from __future__ import annotations

import sys
from pathlib import Path

# позволяем запускать файл напрямую: python kraken/update_helper.py
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kraken.updater import helper_main  # noqa: E402

if __name__ == "__main__":
    sys.exit(helper_main())
