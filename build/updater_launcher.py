"""Точка входа KRAKENUpdater.exe — отдельного помощника обновления.

Основной KRAKEN.exe во время обновления уже закрыт, поэтому файлы программы
никто не держит и их можно спокойно перезаписывать. В исходниках вместо
этого exe работает ``kraken/update_helper.py`` (та же функция helper_main).
"""
import sys
from pathlib import Path

# позволяет запускать файл и напрямую: python build/updater_launcher.py
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kraken.updater import helper_main  # noqa: E402

if __name__ == "__main__":
    sys.exit(helper_main())
