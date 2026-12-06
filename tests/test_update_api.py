"""Эндпоинты обновления: /api/update/check, /status, /apply.

База уводится в временную папку (KRAKEN_DATA), сеть подменяется. Запуск:
python3 tests/test_update_api.py
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["KRAKEN_DATA"] = str(Path(tempfile.mkdtemp()) / "kraken-data")
sys.path.insert(0, str(ROOT))

from kraken import api, updater  # noqa: E402

FAIL = []


def chk(name, cond, detail=""):
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))
    if not cond:
        FAIL.append(name)


print("═" * 66)
print("ОБНОВЛЕНИЕ: эндпоинты API")
print("═" * 66)

state = api.state()
chk("state: содержит update", "update" in state)
# версия не зашита в тесте: иначе бамп релиза ломает набор.
from kraken.version import __version__ as _VER
chk(f"state: версия {_VER}", state.get("version") == _VER,
    str(state.get("version")))
chk("state: update — словарь", isinstance(state.get("update"), dict))

orig_check = updater.check
updater.check = lambda force=False, url=None: {
    "ok": True, "current": _VER, "latest": "9.9.9",
    "available": True, "notes": "тест", "error": "",
}
try:
    res = api.update_check()
finally:
    updater.check = orig_check
chk("GET /api/update/check: available", res.get("available") is True)
chk("GET /api/update/check: latest подхватился",
    res.get("latest") == "9.9.9", str(res.get("latest")))

orig_begin = updater.begin_update
updater.begin_update = lambda: {"ok": True, "state": "checking"}
try:
    res = api.update_apply()
finally:
    updater.begin_update = orig_begin
chk("POST /api/update/apply: запускает обновление",
    res.get("ok") is True and res.get("state") == "checking")


class _BusyRunner:
    busy_count = 1


orig_runner = api.runner
api.runner = _BusyRunner()
try:
    try:
        api.update_apply()
        chk("POST /api/update/apply: залив идёт — отказ", False)
    except Exception as exc:  # noqa: BLE001
        chk("POST /api/update/apply: залив идёт — отказ",
            getattr(exc, "status_code", None) == 409,
            f"{type(exc).__name__}: {exc}")
finally:
    api.runner = orig_runner

status = api.update_status()
chk("GET /api/update/status: state есть", "state" in status)
chk("GET /api/update/status: idle в покое", status.get("state") == "idle")

print()
print("─" * 66)
print(f"ИТОГ: {len(FAIL)} провалов")
if FAIL:
    for f in FAIL:
        print("  -", f)
    raise SystemExit(1)
print("ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ")
