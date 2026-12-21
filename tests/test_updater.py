"""Обновление KRAKEN из GitHub: версии, манифест, скачивание, распаковка.

Сеть здесь не используется: urlopen подменяется заглушкой, архивы собираются
локально. Так набор гоняется где угодно и не зависит от доступности GitHub.

Запуск: python3 tests/test_updater.py
"""
import hashlib
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken import updater  # noqa: E402
from kraken.process import no_console_kwargs  # noqa: E402

FAIL = []


def chk(name, cond, detail=""):
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))
    if not cond:
        FAIL.append(name)


def make_zip(path: Path, entries: dict) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


print("═" * 66)
print("ОБНОВЛЕНИЕ: версии и манифест")
print("═" * 66)

chk("parse_version: 2.1.0", updater.parse_version("2.1.0") == (2, 1, 0))
chk("parse_version: v3.0 и мусор", updater.parse_version("v3.0-beta") == (3, 0, 0))
chk("is_newer: 2.1.0 > 2.0.0", updater.is_newer("2.1.0", "2.0.0"))
chk("is_newer: 2.0.0 не больше 2.0.0",
    not updater.is_newer("2.0.0", "2.0.0"))
chk("is_newer: 2.0.10 > 2.0.9", updater.is_newer("2.0.10", "2.0.9"))
chk("текущая версия не пуста", bool(updater.current_version()))

manifest = {
    "version": "2.2.0",
    "notes": "тестовое обновление",
    "published_at": "2026-12-05",
    "assets": {
        "portable": {
            "url": "https://github.com/DenShifter/Kraken/releases/download/v2.2.0/KRAKEN-2.2.0-win64.zip",
            "sha256": "ab" * 32,
            "size": 12345,
        },
        "installer": {
            "url": "https://github.com/DenShifter/Kraken/releases/download/v2.2.0/KRAKEN-Setup-2.2.0.exe",
            "sha256": "cd" * 32,
        },
    },
}
ver, portable, installer = updater.validate_manifest(manifest)
chk("манифест: версия", ver == "2.2.0", ver)
chk("манифест: portable-ссылка и sha",
    "KRAKEN-2.2.0-win64.zip" in portable["url"] and portable["sha256"] == "ab" * 32)
chk("манифест: installer-ссылка", "Setup-2.2.0" in installer["url"])
try:
    updater.validate_manifest({"notes": "без version"})
    chk("манифест без version отвергнут", False)
except ValueError:
    chk("манифест без version отвергнут", True)
try:
    updater.validate_manifest({
        "version": "2.2.0",
        "assets": {"portable": {"url": "https://example.com/KRAKEN.zip"}},
    })
    chk("манифест без SHA256 отвергнут", False)
except ValueError:
    chk("манифест без SHA256 отвергнут", True)
try:
    updater.validate_manifest({
        "version": "../../evil",
        "assets": {"portable": {
            "url": "https://example.com/KRAKEN.zip", "sha256": "ab" * 32,
        }},
    })
    chk("манифест с небезопасной версией отвергнут", False)
except ValueError:
    chk("манифест с небезопасной версией отвергнут", True)

full_notes = (
    "## v2.2.0 — новая версия\n\n"
    "- Текущая функция готова.\n\n"
    "### Установка\n- Установить поверх 2.1.9.\n\n"
    "## v2.1.9 — старая версия\n\n"
    "- Старое исправление не должно попасть в диалог."
)
summary = updater.compact_release_notes(full_notes, "2.2.0")
chk("release notes: оставлена только текущая версия",
    "Текущая функция" in summary and "Старое исправление" not in summary)
chk("release notes: вложенный раздел установки сохранён",
    "Установить поверх 2.1.9" in summary)
chk("release notes: версия без секции использует первую",
    "Текущая функция" in updater.compact_release_notes(full_notes, "9.9.9"))
chk("release notes: длинный plain text ограничен",
    len(updater.compact_release_notes("x" * 10000))
    <= updater.MAX_RELEASE_NOTES_CHARS)

print()
print("═" * 66)
print("СКАЧИВАНИЕ И SHA256")
print("═" * 66)


class _FakeResp:
    def __init__(self, data: bytes):
        self._data = data
        self.headers = {"Content-Length": str(len(data))}

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            out, self._data = self._data, b""
            return out
        out, self._data = self._data[:n], self._data[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


tmp = Path(tempfile.mkdtemp())
payload = b"KRAKEN-update-payload" * 1000
good_hash = hashlib.sha256(payload).hexdigest()
orig_urlopen = updater.urllib.request.urlopen
updater.urllib.request.urlopen = lambda req, timeout=0: _FakeResp(payload)
try:
    dest = updater.download("https://example.com/k.zip", tmp / "ok.zip",
                            expected_sha256=good_hash)
    chk("download: файл записан", dest.read_bytes() == payload)
    chk("download: размер сошёлся", dest.stat().st_size == len(payload))
    try:
        updater.download("https://example.com/k.zip", tmp / "bad.zip",
                         expected_sha256="00" * 32)
        chk("download: битый SHA256 отвергнут", False)
    except ValueError:
        chk("download: битый SHA256 отвергнут", True)
    chk("download: битый файл удалён", not (tmp / "bad.zip").exists())
    try:
        updater.download("http://example.com/k.zip", tmp / "http.zip")
        chk("download: HTTP запрещён", False)
    except ValueError:
        chk("download: HTTP запрещён", True)
finally:
    updater.urllib.request.urlopen = orig_urlopen

chk("verify_sha256: совпал", updater.verify_sha256(tmp / "ok.zip", good_hash))
chk("verify_sha256: не совпал", not updater.verify_sha256(tmp / "ok.zip", "00" * 32))

print()
print("═" * 66)
print("РАСПАКОВКА И ЗАЩИТА ДАННЫХ")
print("═" * 66)

zpath = make_zip(tmp / "upd.zip", {
    "KRAKEN.exe": b"new exe",
    "_internal/base_library.zip": b"py",
    "web/index.html": b"<html>new</html>",
    "kraken/api.py": b"# new api",
    "state.db": b"USER DB - DO NOT TOUCH",
    "sessions/acc/session.json": b"USER SESSION",
    "storage/presets/mine/media/x.mp4": b"USER PRESET",
    "logs/kraken.log": b"USER LOG",
    "../evil.txt": b"attack",
    "D:/evil-drive.txt": b"absolute drive path",
    "D:evil-drive-relative.txt": b"drive-relative path",
    "//server/share/evil-unc.txt": b"UNC path",
})
target = tmp / "install"
target.mkdir()
(target / "state.db").write_bytes(b"OLD DB")
(target / "sessions").mkdir()
(target / "sessions" / "keep.txt").write_text("keep")
(target / "web").mkdir()
(target / "web" / "index.html").write_text("old page")
(target / "old-program.dll").write_text("удалится? нет — наложение")

applied = updater.apply_zip(zpath, target)
chk("apply_zip: только 4 безопасных файла записаны",
    applied == 4, f"{applied} файлов")
chk("apply_zip: код обновлён",
    (target / "web" / "index.html").read_text() == "<html>new</html>")
chk("apply_zip: state.db не тронут",
    (target / "state.db").read_bytes() == b"OLD DB")
chk("apply_zip: sessions не тронуты",
    (target / "sessions" / "keep.txt").read_text() == "keep")
chk("apply_zip: пользовательский пресет цел",
    not (target / "storage").exists() or
    not (target / "storage" / "presets" / "mine").exists())
chk("apply_zip: старый файл остался (наложение)",
    (target / "old-program.dll").exists())
chk("apply_zip: путь ../ отвергнут", not (tmp / "evil.txt").exists())
chk("apply_zip: drive-relative/absolute и UNC пути отвергнуты",
    not (target / "D:" / "evil-drive.txt").exists() and
    not (target / "D:evil-drive-relative.txt").exists() and
    not (target / "server" / "share" / "evil-unc.txt").exists())
outside = tmp / "outside-install"
outside.mkdir()
link = target / "external-dir"
try:
    link.symlink_to(outside, target_is_directory=True)
except (OSError, NotImplementedError):
    print("[SKIP] apply_zip: symlink containment (symlink creation unavailable)")
else:
    symlink_zip = make_zip(tmp / "symlink.zip", {
        "external-dir/escaped.txt": b"attack",
    })
    symlink_applied = updater.apply_zip(symlink_zip, target)
    chk("apply_zip: existing symlink outside install rejected",
        symlink_applied == 0 and not (outside / "escaped.txt").exists())

print()
print("═" * 66)
print("HELPER И ЗАПУСК")
print("═" * 66)

chk("pid_alive: 0 — не ждём", updater._pid_alive(0) is False)
chk("pid_alive: текущий процесс жив", updater._pid_alive(__import__("os").getpid()))

z2 = make_zip(tmp / "upd2.zip", {
    "run.py": b"print('new')", "kraken/x.py": b"x=1",
    "KRAKENUpdater.bootstrap.exe": b"fresh helper from verified ZIP",
})
t2 = tmp / "target2"
t2.mkdir()
original_data_dir = updater.DATA_DIR
updater.DATA_DIR = tmp / "helper-data"
try:
    rc = updater.helper_main(["--update-apply", "--zip", str(z2),
                              "--target", str(t2), "--no-relaunch"])
    chk("helper_main: legacy --update-apply флаг принят", rc == 0)
    chk("helper_main: файл установлен", (t2 / "run.py").exists())
    result_file = updater.DATA_DIR / "logs" / "update-helper-result.json"
    chk("helper_main: результат установки сохранён",
        result_file.exists() and '"status": "installed"' in
        result_file.read_text(encoding="utf-8"))
    legacy_target = tmp / "legacy-target"
    legacy_target.mkdir()
    legacy_rc = updater.helper_main([
        "--update-apply", str(z2), "--target", str(legacy_target),
        "--no-relaunch"])
    chk("helper_main: старый positional ZIP принимается",
        legacy_rc == 0 and (legacy_target / "run.py").exists())
finally:
    updater.DATA_DIR = original_data_dir

# Helper из папки программы не должен пытаться перезаписать собственный EXE.
live_target = tmp / "live-helper-target"
live_target.mkdir()
live_exe = live_target / "KRAKENUpdater.exe"
live_exe.write_bytes(b"running helper")
live_zip = make_zip(tmp / "live-helper.zip",
                    {"KRAKENUpdater.exe": b"new helper"})
original_executable = updater.sys.executable
had_frozen = hasattr(updater.sys, "frozen")
original_frozen = getattr(updater.sys, "frozen", None)
try:
    updater.sys.executable = str(live_exe)
    updater.sys.frozen = True
    skipped = updater.apply_zip(live_zip, live_target)
finally:
    updater.sys.executable = original_executable
    if had_frozen:
        updater.sys.frozen = original_frozen
    else:
        del updater.sys.frozen
chk("apply_zip: запущенный helper EXE пропущен",
    skipped == 0 and live_exe.read_bytes() == b"running helper")

captured = {}
orig_spawn = updater._spawn_detached
updater._spawn_detached = lambda cmd, **kwargs: captured.setdefault("cmd", cmd)
try:
    cmd = updater.schedule_apply(z2, t2, wait_pid=12345)
finally:
    updater._spawn_detached = orig_spawn
chk("schedule_apply: helper вызван", bool(captured.get("cmd")))
chk("schedule_apply: из исходников — python + update_helper.py",
    captured["cmd"][0] == sys.executable and
    captured["cmd"][1].endswith("update_helper.py"),
    " ".join(captured.get("cmd", [])[:2]))
chk("schedule_apply: ждёт PID и знает цель",
    "12345" in captured["cmd"] and str(t2) in captured["cmd"])

# Windows release: использовать bootstrap helper из portable ZIP, но сначала
# скопировать его в DATA_DIR, чтобы он мог безопасно обновить свой файл.
bootstrap = t2 / "KRAKENUpdater.bootstrap.exe"
bootstrap.write_bytes(b"portable helper")
(t2 / "KRAKENUpdater.exe").write_bytes(b"older installer helper")
staged_data = tmp / "updater-data"
staged_capture = {}
original_os = updater.os
original_data_dir = updater.DATA_DIR
orig_spawn = updater._spawn_detached
updater.os = SimpleNamespace(name="nt", getpid=original_os.getpid,
                             replace=original_os.replace)
updater.DATA_DIR = staged_data
updater._spawn_detached = lambda cmd, **kwargs: staged_capture.setdefault("cmd", cmd)
try:
    staged_cmd = updater.schedule_apply(z2, t2, wait_pid=67890)
finally:
    updater.os = original_os
    updater.DATA_DIR = original_data_dir
    updater._spawn_detached = orig_spawn
staged_helper = Path(staged_cmd[0])
chk("schedule_apply: helper из ZIP скопирован вне PROG_DIR",
    staged_helper.parent == staged_data / "update-helper" and
    staged_helper.name.startswith("KRAKENUpdater-") and
    staged_helper.read_bytes() == b"fresh helper from verified ZIP")
chk("schedule_apply: внешний helper ждёт тот же PID",
    "67890" in staged_cmd and str(t2) in staged_cmd)

# A timeout must not fall through to extraction (which can overwrite live EXEs).
timeout_target = tmp / "timeout-target"
timeout_target.mkdir()
original_wait = updater.wait_for_pid
original_data_dir = updater.DATA_DIR
updater.wait_for_pid = lambda pid, timeout=0: False
updater.DATA_DIR = tmp / "timeout-helper-data"
try:
    timeout_rc = updater.helper_main([
        "--zip", str(z2), "--target", str(timeout_target),
        "--wait-pid", "99999", "--no-relaunch"])
finally:
    updater.wait_for_pid = original_wait
    updater.DATA_DIR = original_data_dir
chk("helper_main: при таймауте не распаковывает ZIP",
    timeout_rc == 1 and not (timeout_target / "run.py").exists())
chk("helper_main: ошибка сохраняется в логе",
    (tmp / "timeout-helper-data" / "logs" / "update-helper.log").is_file())

print()
print("═" * 66)
print("ПРОВЕРКА ОБНОВЛЕНИЙ (fetch подменен)")
print("═" * 66)

orig_fetch = updater.fetch_manifest
updater.fetch_manifest = lambda url=None, timeout=10: manifest
try:
    res = updater.check()
finally:
    updater.fetch_manifest = orig_fetch
chk("check: ok и доступно", res.get("ok") and res.get("available"))
chk("check:  latest 2.2.0", res.get("latest") == "2.2.0")
chk("check: ссылка и sha разобраны",
    "KRAKEN-2.2.0-win64.zip" in res.get("portable_url", "") and
    res.get("sha256") == "ab" * 32)
chk("cached_status отдаёт тот же результат",
    updater.cached_status().get("latest") == "2.2.0")

long_manifest = dict(manifest)
long_manifest["notes"] = full_notes
updater.fetch_manifest = lambda url=None, timeout=10: long_manifest
try:
    summarized = updater.check()
finally:
    updater.fetch_manifest = orig_fetch
chk("check: в доступном обновлении только его release notes",
    "Текущая функция" in summarized.get("notes", "") and
    "Старое исправление" not in summarized.get("notes", ""))
chk("cached_status: не отправляет ссылки и хеши в каждый /api/state",
    not ({"portable_url", "installer_url", "sha256", "size"}
         & set(updater.cached_status())))

updater.fetch_manifest = lambda url=None, timeout=10: {
    "version": updater.current_version(),
    "assets": {"portable": {
        "url": "https://x/y.zip", "sha256": "aa" * 32,
    }},
}
try:
    same = updater.check()
finally:
    updater.fetch_manifest = orig_fetch
chk("check: та же версия — обновления нет",
    same.get("ok") and not same.get("available"))

updater.fetch_manifest = lambda url=None, timeout=10: (_ for _ in ()).throw(
    RuntimeError("нет сети"))
try:
    bad = updater.check()
finally:
    updater.fetch_manifest = orig_fetch
chk("check: сеть упала — понятная ошибка",
    not bad.get("ok") and "нет сети" in bad.get("error", ""))

print()
print("═" * 66)
print("ФОНОВОЕ ОБНОВЛЕНИЕ И ЗАПУСК HELPER СНАРУЖИ")
print("═" * 66)

import subprocess
import time

z3 = make_zip(tmp / "upd3.zip", {"kraken/new_module.py": b"x=1"})
t3 = tmp / "target3"
t3.mkdir()
helper_env = os.environ.copy()
helper_env["KRAKEN_DATA"] = str(t3 / "helper-data")
proc = subprocess.run(
    [sys.executable, str(ROOT / "kraken" / "update_helper.py"),
     "--zip", str(z3), "--target", str(t3), "--no-relaunch"],
    env=helper_env,
    **no_console_kwargs(capture_output=True, text=True, timeout=60))
chk("update_helper.py как процесс: код 0", proc.returncode == 0,
    (proc.stderr or proc.stdout)[-120:])
chk("update_helper.py установил файл",
    (t3 / "kraken" / "new_module.py").exists())

orig_check, orig_download, orig_schedule = (
    updater.check, updater.download, updater.schedule_apply)
updater.check = lambda force=False, url=None: {
    "ok": True, "current": "2.1.0", "latest": "2.2.0", "available": True,
    "notes": "", "portable_url": "https://example.com/k.zip", "sha256": "",
    "size": 10, "error": "",
}


def _fake_download(url, dest, expected_sha256="", progress=None, timeout=0):
    Path(dest).parent.mkdir(parents=True, exist_ok=True)
    Path(dest).write_bytes(b"zip")
    if progress:
        progress(10, 10)
    return Path(dest)


captured_apply = {}


def _fake_schedule(zip_path, target_dir, wait_pid=None):
    captured_apply.update(zip=Path(zip_path), target=Path(target_dir),
                          wait_pid=wait_pid)
    return ["fake-updater", str(zip_path)]


updater.download = _fake_download
updater.schedule_apply = _fake_schedule
try:
    started = updater.begin_update(apply=False, exit_process=False)
    chk("begin_update: принял работу", started.get("ok") is True)
    state = ""
    for _ in range(100):
        state = updater.job_status().get("state")
        if state in ("downloaded", "error"):
            break
        time.sleep(0.05)
    chk("begin_update: скачивание завершилось", state == "downloaded", state)
    updater._set_job(state="downloading")
    chk("begin_update: пока идёт — отказ",
        updater.begin_update(apply=False, exit_process=False).get("ok") is False)
    updater._set_job(state="idle")

    started_apply = updater.begin_update(apply=True, exit_process=False)
    chk("begin_update: принял установку", started_apply.get("ok") is True)
    state = ""
    for _ in range(100):
        state = updater.job_status().get("state")
        if state in ("restarting", "error"):
            break
        time.sleep(0.05)
    chk("begin_update: скачал и дошёл до перезапуска",
        state == "restarting", state)
    chk("begin_update: helper вызван с архивом и каталогом программы",
        bool(captured_apply.get("zip")) and
        captured_apply.get("zip").is_file() and
        captured_apply.get("target") == updater.PROG_DIR and
        captured_apply.get("wait_pid") == __import__("os").getpid())
    updater._set_job(state="idle")
finally:
    updater.check, updater.download, updater.schedule_apply = (
        orig_check, orig_download, orig_schedule)

print()
print("─" * 66)
print(f"ИТОГ: {len(FAIL)} провалов")
if FAIL:
    for f in FAIL:
        print("  -", f)
    raise SystemExit(1)
print("ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ")
