"""Обновление KRAKEN из GitHub Releases.

Схема работы
------------
1. В релиз кладётся манифест ``update.json`` (этим же скриптом сборки).
   Он доступен по стабильному адресу
   ``https://github.com/DenShifter/Kraken/releases/latest/download/update.json``.
2. При старте (если включена настройка «проверять при запуске») и по кнопке
   в интерфейсе — фоновый ``check()`` сравнивает версии.
3. Если версия новее, предлагаем обновиться: скачиваем portable-архив релиза,
   сверяем SHA256 из манифеста.
4. Запускается отдельный процесс ``KRAKENUpdater.exe`` (в сборке) или
   ``kraken/update_helper.py`` (из исходников). Он ждёт выхода основного
   процесса, распаковывает архив в папку программы и перезапускает её.

Данные не трогаем: ``state.db``, ``sessions``, ``logs``, ``work``, ``creatives``,
``storage`` и ``.env`` остаются на месте. В сборке они и так лежат в
``%LOCALAPPDATA%\\KRAKEN`` (см. ``kraken/paths.py``), поэтому обновление заменяет
только программу.

Безопасность: ссылку и хеш берём только из HTTPS-манифеста релиза, архив
проверяется по SHA256, в логи не попадают токены и cookie.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from pathlib import Path, PureWindowsPath

from .paths import DATA_DIR, PROG_DIR
from .version import __version__
from .process import no_console_kwargs

log = logging.getLogger("kraken.updater")

REPO = "DenShifter/Kraken"
MANIFEST_URL = f"https://github.com/{REPO}/releases/latest/download/update.json"
RELEASES_PAGE = f"https://github.com/{REPO}/releases"
USER_AGENT = f"KRAKEN-updater/{__version__}"

CHECK_TIMEOUT = 10       # сек: проверка не должна вешать интерфейс
DOWNLOAD_TIMEOUT = 600   # сек: архив может быть большим
APPLY_GRACE = 60         # сек: сколько helper ждёт выхода основного процесса

# То, что нельзя затирать при распаковке обновления.
PROTECTED_TOP = {
    "state.db", "state.db-wal", "state.db-shm",
    "sessions", "logs", "work", "data", "creatives", "storage",
    ".env", "node_modules", "__pycache__",
}

# ── кеш проверки и состояние фонового обновления ──────────────────
_LOCK = threading.Lock()
_LAST: dict | None = None
_JOB: dict = {
    "state": "idle",       # idle | checking | downloading | downloaded |
                           # applying | restarting | up-to-date | error
    "progress": 0,
    "downloaded": 0,
    "total": 0,
    "version": "",
    "zip": "",
    "error": "",
    "notes": "",
}


# ══════════════════════════════════════════════════════════════════
# Версии
# ══════════════════════════════════════════════════════════════════

def current_version() -> str:
    return __version__


def parse_version(text: object) -> tuple[int, int, int]:
    """『2.1.0』→ (2, 1, 0). Мусор и суффиксы («v2.1.0-beta») не роняют."""
    nums = re.findall(r"\d+", str(text or ""))
    vals = [int(x) for x in nums[:3]]
    while len(vals) < 3:
        vals.append(0)
    return vals[0], vals[1], vals[2]


def is_newer(latest: object, current: object) -> bool:
    return parse_version(latest) > parse_version(current)


MAX_RELEASE_NOTES_CHARS = 4000
_RELEASE_HEADING = re.compile(
    r"^(#{1,6})\s+v?(\d+(?:\.\d+){1,2})(?:\b|$)", re.IGNORECASE)


def compact_release_notes(notes: object, version: object = "") -> str:
    """Return only the requested release section, bounded for the GUI/API.

    The repository changelog contains the full history. Putting that entire
    file into ``update.json`` makes every ``/api/state`` poll carry tens of
    kilobytes and produces an unwieldy install confirmation. Keep a single
    version section when headings are present; accept plain-text notes too.
    """
    text = str(notes or "").strip()
    if not text:
        return ""

    lines = text.splitlines()
    headings = [(i, match) for i, line in enumerate(lines)
                if (match := _RELEASE_HEADING.match(line.strip()))]
    if headings:
        wanted = parse_version(version) if str(version or "").strip() else None
        selected = next((item for item in headings
                         if wanted is not None
                         and parse_version(item[1].group(2)) == wanted), None)
        # If an older manifest doesn't have a section for its advertised
        # version, prefer its newest section over leaking the entire history.
        start, match = selected or headings[0]
        level = len(match.group(1))
        end = next((i for i in range(start + 1, len(lines))
                    if (heading := re.match(r"^\s*(#{1,6})\s+", lines[i]))
                    and len(heading.group(1)) <= level), len(lines))
        lines = lines[start + 1:end]
        text = "\n".join(lines).strip()

    if len(text) > MAX_RELEASE_NOTES_CHARS:
        shortened = text[:MAX_RELEASE_NOTES_CHARS - 2]
        if "\n" in shortened:
            shortened = shortened.rsplit("\n", 1)[0] or shortened
        text = shortened.rstrip() + "\n…"
    return text


# ══════════════════════════════════════════════════════════════════
# Манифест и проверка
# ══════════════════════════════════════════════════════════════════

def _asset(manifest: dict, name: str) -> dict:
    assets = manifest.get("assets") or {}
    value = assets.get(name) or {}
    if isinstance(value, str):
        value = {"url": value}
    return value if isinstance(value, dict) else {}


def validate_manifest(manifest: object) -> tuple[str, dict, dict]:
    """Разобрать манифест. Возвращает (версия, portable, installer)."""
    if not isinstance(manifest, dict):
        raise ValueError("манифест не JSON-объект")
    version = str(manifest.get("version") or "").strip()
    if not re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version):
        raise ValueError("в манифесте некорректная version")
    portable = _asset(manifest, "portable")
    installer = _asset(manifest, "installer")
    url = str(portable.get("url") or manifest.get("url") or "").strip()
    if not url:
        raise ValueError("в манифесте нет ссылки на portable-архив")
    if not url.lower().startswith("https://"):
        raise ValueError("ссылка на portable-архив разрешена только по HTTPS")
    sha256 = str(portable.get("sha256") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError("в манифесте нет корректного SHA256 portable-архива")
    return version, portable, installer


def fetch_manifest(url: str | None = None,
                   timeout: int = CHECK_TIMEOUT) -> dict:
    """Скачать update.json. Только HTTPS, без редиректов на чужие схемы."""
    url = url or MANIFEST_URL
    if not url.lower().startswith("https://"):
        raise ValueError("манифест разрешён только по HTTPS")
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(1024 * 1024)          # манифест крошечный
    return json.loads(raw.decode("utf-8"))


def _set_cache(result: dict) -> None:
    global _LAST
    with _LOCK:
        _LAST = dict(result)


def cached_status() -> dict:
    """Small status payload for the GUI's frequent ``/api/state`` polling."""
    with _LOCK:
        if _LAST is None:
            return {
                "ok": False, "state": "idle", "current": current_version(),
                "latest": "", "available": False, "error": "",
                "notes": "", "checked_at": 0,
            }
        # URLs, hashes and asset sizes are only needed by the updater worker;
        # don't resend them to every UI client on its regular state poll.
        fields = ("ok", "current", "latest", "available", "notes",
                  "error", "checked_at")
        return {key: _LAST[key] for key in fields if key in _LAST}


def check(force: bool = False, url: str | None = None) -> dict:
    """Спросить GitHub, есть ли версия новее текущей."""
    result = {
        "ok": False,
        "current": current_version(),
        "latest": "",
        "available": False,
        "notes": "",
        "published_at": "",
        "manifest_url": url or MANIFEST_URL,
        "portable_url": "",
        "installer_url": "",
        "sha256": "",
        "size": 0,
        "error": "",
        "checked_at": time.time(),
    }
    try:
        manifest = fetch_manifest(url)
        latest, portable, installer = validate_manifest(manifest)
        available = is_newer(latest, current_version())
        result.update(
            ok=True,
            latest=latest,
            available=available,
            # Older published manifests contain the full project changelog.
            # Only the current release's bounded notes belong in the GUI.
            notes=(compact_release_notes(manifest.get("notes"), latest)
                   if available else ""),
            published_at=str(manifest.get("published_at") or ""),
            portable_url=str(portable.get("url") or ""),
            installer_url=str(installer.get("url") or ""),
            sha256=str(portable.get("sha256") or ""),
            size=int(portable.get("size") or 0),
        )
    except Exception as exc:  # noqa: BLE001 — сеть может быть любой
        # 404 — это не авария, а «релиза ещё не было». Показывать красную
        # ошибку до первого релиза незачем: отвечаем «обновлений нет».
        if getattr(exc, "code", None) == 404:
            result.update(ok=True, available=False,
                          notes="релизов пока нет — проверь позже")
        else:
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]
            log.warning("проверка обновлений не удалась: %s", exc)
    _set_cache(result)
    return result


def background_check() -> dict:
    """Обёртка для фонового потока при старте."""
    try:
        return check(force=True)
    except Exception as exc:  # noqa: BLE001
        log.warning("фоновая проверка обновлений: %s", exc)
        return {"ok": False, "error": str(exc)[:200]}


# ══════════════════════════════════════════════════════════════════
# Скачивание и проверка целостности
# ══════════════════════════════════════════════════════════════════

def verify_sha256(path: Path, expected: str) -> bool:
    expected = str(expected or "").strip().lower()
    if not expected:
        # хеша нет — считаем, что проверить нечем; вызывающий решает сам
        return True
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest() == expected


def download(url: str, dest: Path, expected_sha256: str = "",
             progress=None, timeout: int = DOWNLOAD_TIMEOUT) -> Path:
    """Скачать файл, посчитать SHA256 на лету, при несовпадении — удалить."""
    if not url.lower().startswith("https://"):
        raise ValueError("архив обновления разрешён только по HTTPS")
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    digest = hashlib.sha256()
    done = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        with open(dest, "wb") as fh:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                fh.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if progress:
                    try:
                        progress(done, total)
                    except Exception:  # noqa: BLE001
                        pass
    if expected_sha256 and digest.hexdigest() != expected_sha256.strip().lower():
        try:
            dest.unlink()
        except OSError:
            pass
        raise ValueError("SHA256 не совпал: архив повреждён или подменён")
    return dest


# ══════════════════════════════════════════════════════════════════
# Установка
# ══════════════════════════════════════════════════════════════════

def apply_zip(zip_path: Path, target_dir: Path) -> int:
    """
    Распаковать архив обновления в папку программы.

    Только наложение: существующие файлы заменяются, но ничего лишнего не
    удаляется. Пользовательские данные (``state.db``, ``sessions``, ``logs``,
    ``work``, ``creatives``, ``storage``, ``.env``) пропускаются полностью —
    обновление не имеет к ним отношения.
    """
    target = Path(target_dir).resolve()
    target.mkdir(parents=True, exist_ok=True)
    running_exe = ""
    if getattr(sys, "frozen", False):
        try:
            running_exe = os.path.normcase(os.path.abspath(sys.executable))
        except (OSError, TypeError):
            pass
    applied = 0
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                continue
            windows_name = PureWindowsPath(name)
            # ZIP entries can use Windows drive-relative paths (``D:foo``),
            # drive-absolute paths or UNC paths even when extraction runs on
            # POSIX. Reject those before constructing a destination path.
            if (name.startswith("/") or windows_name.is_absolute()
                    or windows_name.drive):
                continue
            raw_parts = name.split("/")
            if any(part.startswith("..") for part in raw_parts):
                continue
            parts = [p for p in raw_parts if p not in ("", ".")]
            if not parts or any(":" in part for part in parts):
                continue
            if parts[0] in PROTECTED_TOP:
                continue
            if "__pycache__" in parts:
                continue
            if parts[-1].endswith((".pyc", ".pyo")):
                continue
            out = target.joinpath(*parts)
            # Don't follow an existing symlink from the install tree outside
            # the target directory (including on Windows installations).
            try:
                out.resolve().relative_to(target)
            except (OSError, ValueError):
                continue
            # Не пытаться перезаписать образ, из которого запущен helper.
            # В штатном обновлении он копируется в DATA_DIR (вне программы),
            # но этот guard защищает старый/ручной запуск из папки установки.
            if running_exe and os.path.normcase(os.path.abspath(str(out))) == running_exe:
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(out, "wb") as fh:
                shutil.copyfileobj(src, fh)
            applied += 1
    return applied


def _pid_alive(pid: int) -> bool:
    """Жив ли процесс с таким PID (0/отрицательные — «не ждать»)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            # HANDLE is pointer-sized on 64-bit Windows. ctypes' implicit
            # c_int return type truncates handles, which can make a live app
            # look exited and let the helper overwrite files it still holds.
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            open_process = kernel.OpenProcess
            open_process.argtypes = [wintypes.DWORD, wintypes.BOOL,
                                     wintypes.DWORD]
            open_process.restype = wintypes.HANDLE
            get_exit_code = kernel.GetExitCodeProcess
            get_exit_code.argtypes = [wintypes.HANDLE,
                                      ctypes.POINTER(wintypes.DWORD)]
            get_exit_code.restype = wintypes.BOOL
            close_handle = kernel.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL

            handle = open_process(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                # Access denied is not proof that the process exited. Be
                # conservative: never overwrite a possibly-live installation.
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED
            try:
                code = wintypes.DWORD(0)
                if not get_exit_code(handle, ctypes.byref(code)):
                    return True
                return code.value == 259  # STILL_ACTIVE
            finally:
                close_handle(handle)
        except Exception:  # noqa: BLE001
            # Unknown process state is treated as alive; the caller will fail
            # safely on timeout instead of racing a running KRAKEN.exe.
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def wait_for_pid(pid: int, timeout: int = APPLY_GRACE) -> bool:
    """Дождаться выхода процесса. True — вышел (или уже не было)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return True
    if pid <= 0:
        return True
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        if not _pid_alive(pid):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.4, remaining))


def _spawn_detached(cmd: list[str], *, cwd: Path | str | None = None):
    kwargs = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                  stderr=subprocess.DEVNULL, close_fds=True)
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if os.name == "nt":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0)
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        kwargs["creationflags"] = flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **no_console_kwargs(show_gui=True, **kwargs))


def _relaunch(target: Path) -> None:
    """Перезапустить программу после обновления или явно сообщить об ошибке."""
    target = Path(target).resolve()
    if os.name == "nt":
        exe = target / "KRAKEN.exe"
        if exe.is_file():
            _spawn_detached([str(exe)], cwd=target)
            return
    bat = target / "start.bat"
    if bat.is_file():
        _spawn_detached(["cmd.exe", "/c", str(bat)], cwd=target)
        return
    sh = target / "start.sh"
    if sh.is_file():
        _spawn_detached(["bash", str(sh)], cwd=target)
        return
    py = target / "run.py"
    if py.is_file():
        _spawn_detached([sys.executable, str(py)], cwd=target)
        return
    raise FileNotFoundError(f"не найден KRAKEN.exe/start.bat/run.py в {target}")


def _stage_update_helper(zip_path: Path, target: Path) -> Path | None:
    """Stage a fresh helper from the verified update ZIP outside the app tree.

    This avoids both running/overwriting a locked helper in the install folder
    and depending on an older helper binary that may have a broken updater.
    """
    helper_dir = Path(DATA_DIR) / "update-helper"
    helper_dir.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if os.name == "nt" else ""
    staged = helper_dir / f"KRAKENUpdater-{os.getpid()}-{time.time_ns()}{suffix}"
    temp_path = staged.with_name(staged.name + ".tmp")
    try:
        if zip_path.is_file():
            with zipfile.ZipFile(zip_path) as zf:
                names = set(zf.namelist())
                candidates = (("KRAKENUpdater.bootstrap.exe", "KRAKENUpdater.exe")
                              if os.name == "nt" else
                              ("KRAKENUpdater.bootstrap", "KRAKENUpdater"))
                member = next((name for name in candidates if name in names), None)
                if member:
                    info = zf.getinfo(member)
                    if info.file_size <= 0 or info.file_size > 128 * 1024 * 1024:
                        raise ValueError("размер helper в ZIP вне допустимого диапазона")
                    with zf.open(info) as src, open(temp_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    os.replace(temp_path, staged)
                    return staged
    except zipfile.BadZipFile:
        raise ValueError("архив обновления повреждён") from None
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass

    # Compatibility with older portable archives without a bundled bootstrap.
    helper_names = (("KRAKENUpdater.bootstrap.exe", "KRAKENUpdater.exe")
                    if os.name == "nt" else
                    ("KRAKENUpdater.bootstrap", "KRAKENUpdater"))
    existing = next((target / name for name in helper_names
                     if (target / name).is_file()), None)
    if existing is None:
        return None
    shutil.copy2(existing, staged)
    return staged


def schedule_apply(zip_path: Path, target_dir: Path,
                   wait_pid: int | None = None) -> list[str]:
    """
    Запустить helper, который подождёт выхода основного процесса и обновит файлы.

    Helper извлекается из уже проверенного ZIP в DATA_DIR и запускается оттуда:
    файлы установки не блокируются, а старая версия updater.exe не может
    незаметно сорвать обновление.
    """
    zip_path = Path(zip_path).resolve()
    target = Path(target_dir).resolve()
    if wait_pid is None:
        wait_pid = os.getpid()

    if os.name == "nt":
        staged_helper = _stage_update_helper(zip_path, target)
        if staged_helper is not None:
            cmd = [str(staged_helper), "--zip", str(zip_path),
                   "--target", str(target), "--wait-pid", str(wait_pid)]
        elif getattr(sys, "frozen", False):
            # Compatibility with old installations that have no helper file.
            cmd = [str(Path(sys.executable).resolve()), "--update-apply",
                   "--zip", str(zip_path), "--target", str(target),
                   "--wait-pid", str(wait_pid)]
        else:
            helper = PROG_DIR / "kraken" / "update_helper.py"
            cmd = [sys.executable, str(helper), "--zip", str(zip_path),
                   "--target", str(target), "--wait-pid", str(wait_pid)]
    else:
        helper = PROG_DIR / "kraken" / "update_helper.py"
        cmd = [sys.executable, str(helper), "--zip", str(zip_path),
               "--target", str(target), "--wait-pid", str(wait_pid)]

    _spawn_detached(cmd, cwd=Path(DATA_DIR))
    log.info("helper обновления запущен: %s", " ".join(cmd))
    return cmd


def _configure_helper_logging() -> Path:
    """Attach the detached updater's output to a persistent UTF-8 log."""
    candidates = (
        Path(DATA_DIR) / "logs" / "update-helper.log",
        Path(tempfile.gettempdir()) / "KRAKEN-update-helper.log",
    )
    for path in candidates:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(path, encoding="utf-8")
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(name)s: %(message)s"))
            logging.basicConfig(level=logging.INFO, handlers=[handler],
                                force=True)
            return path
        except OSError:
            continue
    logging.basicConfig(level=logging.INFO, force=True)
    return Path(os.devnull)


def _write_helper_result(status: str, *, target: Path, log_path: Path,
                         message: str = "", applied: int | None = None) -> None:
    """Persist the helper outcome so a detached failure is never invisible."""
    result_path = Path(DATA_DIR) / "logs" / "update-helper-result.json"
    payload = {
        "status": str(status),
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": str(target),
        "message": str(message)[:1000],
        "applied_files": applied,
        "log": str(log_path),
    }
    try:
        result_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = result_path.with_name(result_path.name + ".tmp")
        temp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2)
                             + "\n", encoding="utf-8")
        os.replace(temp_path, result_path)
    except OSError:
        log.exception("не удалось записать результат обновления: %s", result_path)


def _show_helper_error(log_path: Path) -> None:
    """Show a visible error because this process has no console or parent UI."""
    if os.name != "nt":
        return
    message = (
        "Не удалось завершить обновление KRAKEN. "
        "При повторном запуске приложение может остаться на прежней версии.\n\n"
        f"Диагностический файл: {log_path}"
    )
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(
            None, message, "KRAKEN — ошибка обновления", 0x10 | 0x1000)
    except Exception:  # noqa: BLE001
        log.exception("не удалось показать сообщение об ошибке updater")


def helper_main(argv: list[str] | None = None) -> int:
    """Точка входа KRAKENUpdater.exe / update_helper.py."""
    import argparse
    log_path = _configure_helper_logging()
    parser = argparse.ArgumentParser(description="Установка обновления KRAKEN")
    # Старые сборки запускают главный exe с этим dispatch-флагом, после чего
    # передают все аргументы сюда. Он не влияет на установку, только снимается
    # argparse, чтобы legacy fallback не завершался с «unrecognized argument».
    parser.add_argument("--update-apply", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--zip", dest="zip_path")
    # Старый --update-apply launcher передавал ZIP позиционно.
    parser.add_argument("legacy_zip_path", nargs="?", help=argparse.SUPPRESS)
    parser.add_argument("--target", default=str(PROG_DIR))
    parser.add_argument("--wait-pid", type=int, default=0)
    parser.add_argument("--no-relaunch", action="store_true")
    args = parser.parse_args(argv)
    args.zip_path = args.zip_path or args.legacy_zip_path
    if not args.zip_path:
        parser.error("нужен --zip <archive.zip>")

    target = Path(args.target).resolve()
    zip_path = Path(args.zip_path).resolve()
    log.info("updater стартовал: target=%s zip=%s wait_pid=%s",
             target, zip_path, args.wait_pid)
    try:
        if args.wait_pid > 0:
            if not wait_for_pid(args.wait_pid):
                raise TimeoutError(
                    f"процесс KRAKEN {args.wait_pid} не завершился за "
                    f"{APPLY_GRACE} секунд; файлы не заменялись")

        # A Windows update archive always contains the root executable; check
        # it before extraction, so a wrong/incomplete package cannot be called
        # a successful update.
        if os.name == "nt":
            with zipfile.ZipFile(zip_path) as zf:
                if "KRAKEN.exe" not in zf.namelist():
                    raise ValueError("в архиве обновления нет KRAKEN.exe")

        applied = apply_zip(zip_path, target)
        if applied <= 0:
            raise RuntimeError("архив не установил ни одного файла")
        if os.name == "nt" and not (target / "KRAKEN.exe").is_file():
            raise RuntimeError("после распаковки не найден KRAKEN.exe")

        log.info("обновление установлено: файлов записано — %d", applied)
        if not args.no_relaunch:
            _relaunch(target)
        _write_helper_result("installed", target=target, log_path=log_path,
                             message="Обновление установлено.", applied=applied)
        print(f"KRAKEN: обновление установлено ({applied} файлов)", flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001
        log.exception("установка обновления не удалась")
        _write_helper_result("error", target=target, log_path=log_path,
                             message=f"{type(exc).__name__}: {exc}")
        print(f"KRAKEN: обновление НЕ удалось: {exc}", flush=True)
        _show_helper_error(log_path)
        return 1


# ══════════════════════════════════════════════════════════════════
# Фоновое обновление из интерфейса
# ══════════════════════════════════════════════════════════════════

def job_status() -> dict:
    with _LOCK:
        return dict(_JOB)


def _set_job(**fields) -> None:
    with _LOCK:
        _JOB.update(fields)


def begin_update(apply: bool = True, exit_process: bool = True) -> dict:
    """Начать проверку/скачивание/установку в фоновом потоке."""
    with _LOCK:
        if _JOB["state"] in ("checking", "downloading", "applying", "restarting"):
            return {"ok": False, "error": "обновление уже идёт",
                    "state": _JOB["state"]}
        _JOB.update({
            "state": "checking", "progress": 0, "downloaded": 0,
            "total": 0, "version": "", "zip": "", "error": "", "notes": "",
        })
    threading.Thread(target=_update_worker, args=(apply, exit_process),
                     daemon=True).start()
    return {"ok": True, "state": "checking"}


def _update_worker(apply: bool, exit_process: bool) -> None:
    try:
        _set_job(state="checking")
        info = check(force=True)
        if not info.get("ok"):
            _set_job(state="error",
                     error=info.get("error") or "проверка не удалась")
            return
        if not info.get("available"):
            _set_job(state="up-to-date", version=info.get("current"))
            return

        url = info.get("portable_url") or ""
        if not url:
            _set_job(state="error", error="в манифесте нет ссылки на архив")
            return

        version = str(info.get("latest") or "unknown")
        dest_dir = Path(tempfile.gettempdir()) / "KRAKEN-update"
        dest = dest_dir / f"KRAKEN-{version}.zip"
        expected = str(info.get("sha256") or "")
        total = int(info.get("size") or 0)

        def progress(done: int, size: int) -> None:
            _set_job(downloaded=done, total=size or total,
                     progress=int(done * 100 / (size or total or 1)))

        _set_job(state="downloading", version=version,
                 notes=info.get("notes") or "", total=total)
        download(url, dest, expected_sha256=expected, progress=progress)

        if not apply:
            _set_job(state="downloaded", zip=str(dest), progress=100)
            return

        _set_job(state="applying", zip=str(dest), progress=100)
        schedule_apply(dest, PROG_DIR, wait_pid=os.getpid())
        _set_job(state="restarting")
        # даём браузеру узнать статус и завершаем процесс: helper ждёт наш PID
        time.sleep(0.5)
        if exit_process:
            os._exit(0)
    except Exception as exc:  # noqa: BLE001
        log.exception("обновление не удалось")
        _set_job(state="error",
                 error=f"{type(exc).__name__}: {exc}"[:300])
