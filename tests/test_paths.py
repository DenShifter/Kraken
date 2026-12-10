"""Пути KRAKEN: папка программы vs папка данных, перенос старой базы.

Запуск: python3 tests/test_paths.py
"""
import importlib
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken import paths  # noqa: E402

FAIL = []


def chk(name, cond, detail=""):
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))
    if not cond:
        FAIL.append(name)


print("═" * 66)
print("ПУТИ: программа и данные раздельно")
print("═" * 66)

tmp = Path(tempfile.mkdtemp())
prog = tmp / "prog"
data = tmp / "data"
os.environ["KRAKEN_HOME"] = str(prog)
os.environ["KRAKEN_DATA"] = str(data)
paths = importlib.reload(paths)

chk("PROG_DIR из KRAKEN_HOME", paths.PROG_DIR == prog, str(paths.PROG_DIR))
chk("DATA_DIR из KRAKEN_DATA", paths.DATA_DIR == data, str(paths.DATA_DIR))

paths.ensure_dirs()
for rel in ("logs", "sessions", "work", "data", "creatives",
            "storage", "storage/presets"):
    chk(f"ensure_dirs: {rel}", (data / rel).is_dir())

print()
print("═" * 66)
print("ПЕРЕНОС ДАННЫХ ИЗ СТАРОЙ СБОРКИ 2.0.0")
print("═" * 66)

prog.mkdir(parents=True, exist_ok=True)
(prog / "state.db").write_text("OLD DB")
(prog / "sessions").mkdir()
(prog / "sessions" / "keep.txt").write_text("keep")
(prog / "logs").mkdir()
(prog / "logs" / "big.log").write_text("x" * 100)
(prog / "creatives").mkdir()
(prog / "creatives" / "clip.mp4").write_text("video")

moved = paths.migrate_legacy_data()
chk("state.db перенесена", "state.db" in moved and
    (data / "state.db").read_text() == "OLD DB")
chk("sessions перенесены", "sessions" in moved and
    (data / "sessions" / "keep.txt").read_text() == "keep")
chk("creatives перенесены", "creatives" in moved and
    (data / "creatives" / "clip.mp4").exists())
chk("logs НЕ переносим", "logs" not in moved and
    not (data / "logs" / "big.log").exists())

again = paths.migrate_legacy_data()
chk("повторный запуск ничего не ломает", again == [], str(again))

print()
print("═" * 66)
print("ИСХОДНИКИ: программа и данные совпадают")
print("═" * 66)

del os.environ["KRAKEN_HOME"]
del os.environ["KRAKEN_DATA"]
paths = importlib.reload(paths)
chk("source: PROG_DIR == DATA_DIR", paths.PROG_DIR == paths.DATA_DIR,
    str(paths.PROG_DIR))
chk("source: это корень репозитория", paths.PROG_DIR == ROOT,
    str(paths.PROG_DIR))

print()
print("─" * 66)
print(f"ИТОГ: {len(FAIL)} провалов")
if FAIL:
    for f in FAIL:
        print("  -", f)
    raise SystemExit(1)
print("ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ")
