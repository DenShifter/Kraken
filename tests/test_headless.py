"""
Оконный режим Windows: PyInstaller с console=False.

У такого процесса sys.stdout, sys.stderr и sys.stdin равны None — консоли
нет вовсе. Из-за этого KRAKEN.exe падал на старте:

  • uvicorn.Config падал в logging.py на sys.stdout.isatty()
    (ValueError: Unable to configure formatter 'default');
  • обработчик ошибок падал на input() с RuntimeError: lost sys.stdin;
  • трейсбек некуда было напечатать.

Здесь проверяем, что при None-консоли:
  1. redirect_console() подставляет файлы, а не оставляет None;
  2. uvicorn.Config с use_colors=False собирается без ошибок;
  3. _stdin_ready() честно говорит False и _wait_user() не зовёт input();
  4. аварийный лог пишется даже когда печатать некуда.

Запуск: python3 tests/test_headless.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken.process import no_console_kwargs

OK, FAIL = [], []


def chk(cond, name, detail=""):
    (OK if cond else FAIL).append(name)
    mark = "OK  " if cond else "ПРОВАЛ"
    print(f"  [{mark}] {name}" + (f" · {detail}" if detail else ""))
    return cond


# Сценарий в отдельном процессе: подменяем консоль ДО импорта run — именно
# так выглядит оконный exe. Результат отдаём файлом: печатать некуда.
HEADLESS = r'''
import json, os, sys
sys.stdout = sys.stderr = sys.stdin = None

import run
import uvicorn

res = {}
res["stdout"] = sys.stdout is not None
res["stderr"] = sys.stderr is not None
res["stdin"] = sys.stdin is not None
res["log_path"] = run._console_log_path()
res["log_exists"] = os.path.exists(run._console_log_path())

cfg = uvicorn.Config("kraken.api:app", host="127.0.0.1", port=8099,
                     log_level="info", access_log=True, use_colors=False)
res["config"] = cfg is not None
res["stdin_ready"] = run._stdin_ready()

run._wait_user("проверка оконного режима")
res["wait_user"] = True

try:
    run._emergency_log(RuntimeError("тестовая авария запуска"))
    res["emergency"] = True
except Exception as exc:  # noqa: BLE001
    res["emergency"] = f"{type(exc).__name__}: {exc}"

with open(os.environ["MARKER"], "w", encoding="utf-8") as fh:
    json.dump(res, fh, ensure_ascii=False)
'''

# Контрольный сценарий: тот же uvicorn БЕЗ use_colors=False. Он обязан
# упасть — иначе наш фикс не несёт нагрузки и проверять нечего.
NO_COLORS = r'''
import os, sys
sys.stdout = sys.stderr = sys.stdin = None
import uvicorn
try:
    uvicorn.Config("kraken.api:app", host="127.0.0.1", port=8099,
                   log_level="info", access_log=True)
    open(os.environ["MARKER"], "w", encoding="utf-8").write("no-crash")
except BaseException as exc:  # noqa: BLE001
    open(os.environ["MARKER"], "w", encoding="utf-8").write(type(exc).__name__)
'''


def _run_script(code: str, tmp: Path, marker: str) -> dict:
    """Запускает сценарий в отдельном процессе с временной папкой данных."""
    script = tmp / "scenario.py"
    script.write_text(code, encoding="utf-8")
    env = {**os.environ, "MARKER": marker,
           "KRAKEN_DATA": str(tmp / "data"),
           "PYTHONPATH": str(ROOT)}
    proc = subprocess.run(
        [sys.executable, str(script)],
        **no_console_kwargs(env=env, capture_output=True, text=True,
                            timeout=180))
    return proc


def main() -> int:
    print("=" * 74)
    print("ОКОННЫЙ РЕЖИМ: консоли нет (console=False)")
    print("=" * 74)

    src = (ROOT / "run.py").read_text(encoding="utf-8")
    chk("run.py подменяет консоль до импорта uvicorn",
        "redirect_console()" in src
        and src.index("redirect_console()") < src.index("import uvicorn"))
    chk("uvicorn.Config получает use_colors=False", "use_colors=False" in src)
    chk("обработчик ошибок проверяет консоль перед input()",
        "_stdin_ready()" in src and "input(" in src)
    chk("окно ошибки Windows через MessageBoxW", "MessageBoxW" in src)

    print("\n1. Подмена консоли в процессе")
    import run  # noqa: E402
    old = (sys.stdout, sys.stderr, sys.stdin)
    results = {}
    try:
        sys.stdout = sys.stderr = sys.stdin = None
        results["redirect"] = run.redirect_console()
        results["replaced"] = (sys.stdout is not None
                               and sys.stderr is not None
                               and sys.stdin is not None)
        try:
            sys.stdout.write(" ")
            results["writable"] = True
        except Exception as exc:  # noqa: BLE001
            results["writable"] = f"{type(exc).__name__}: {exc}"
        # возвращаем настоящую консоль, иначе проверки ниже уйдут в лог
        sys.stdout, sys.stderr, sys.stdin = old
        results["idempotent"] = run.redirect_console()
    finally:
        sys.stdout, sys.stderr, sys.stdin = old
    chk("redirect_console() сработал", results.get("redirect") is True)
    chk("stdout/stderr/stdin больше не None",
        results.get("replaced") is True)
    chk("в подставленный stdout можно писать",
        results.get("writable") is True, str(results.get("writable")))
    chk("повторный вызов ничего не ломает",
        results.get("idempotent") is False)

    print("\n2. Полный сценарий оконного exe (отдельный процесс)")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        marker = str(tmp / "marker.json")
        proc = _run_script(HEADLESS, tmp, marker)
        chk("сценарий прошёл без падения", proc.returncode == 0,
            f"rc={proc.returncode} {proc.stderr[:120]}")
        if not Path(marker).exists():
            chk("результат сценария получен", False, "маркера нет")
            res = {}
        else:
            res = json.loads(Path(marker).read_text(encoding="utf-8"))
            chk("результат сценария получен", True)

        chk("stdout подставлен", res.get("stdout") is True, str(res.get("stdout")))
        chk("stderr подставлен", res.get("stderr") is True, str(res.get("stderr")))
        chk("stdin подставлен", res.get("stdin") is True, str(res.get("stdin")))
        log_path = res.get("log_path") or ""
        chk("лог — в папке данных, а не в devnull",
            "data" in log_path.replace("\\", "/"), log_path)
        chk("лог создан", res.get("log_exists") is True)
        chk("uvicorn.Config собрался без консоли",
            res.get("config") is True)
        chk("_stdin_ready() = False при None-консоли",
            res.get("stdin_ready") is False)
        chk("_wait_user() не упал и не завис", res.get("wait_user") is True)
        chk("аварийный лог записан", res.get("emergency") is True)

        err_file = Path(res.get("log_path", "")).parent / "startup-error.txt"
        chk("startup-error.txt содержит трейсбек",
            err_file.is_file() and "RuntimeError" in err_file.read_text(
                encoding="utf-8", errors="replace"),
            str(err_file))

    print("\n3. Контроль: без use_colors=False uvicorn падает")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        marker = str(tmp / "marker.txt")
        proc = _run_script(NO_COLORS, tmp, marker)
        got = Path(marker).read_text(encoding="utf-8") if Path(marker).exists() else ""
        chk("авария воспроизводится (значит фикс нужен)",
            got != "no-crash", got or "маркера нет")

    print()
    print("-" * 74)
    print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
