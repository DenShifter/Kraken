#!/usr/bin/env python3
"""
Сборка релиза KRAKEN под Windows: KRAKEN.exe + KRAKENUpdater.exe + установщик.

Запуск на Windows (из корня репозитория):
    python build/build_windows.py

Что получается в build/dist:
    KRAKEN-Setup-<версия>.exe      — установщик с выбором папки
    KRAKEN-<версия>-win64.zip      — портативный архив (для обновления)
    update.json                    — манифест для проверки обновлений

Требования: Python 3.10+, pip install -r requirements.txt pyinstaller,
Inno Setup 6 (iscc) в PATH. Сборку тоже запускает GitHub Actions
(.github/workflows/release.yml) — на обычной машине этот скрипт не обязателен.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from kraken.process import no_console_kwargs  # noqa: E402

BUILD = ROOT / "build"
DIST = BUILD / "dist"
APP = DIST / "KRAKEN"
HERE = Path(__file__).resolve().parent


def fail(message: str) -> None:
    print(f"[ERROR] {message}")
    raise SystemExit(1)


def run(cmd: list[str], **kwargs) -> None:
    print("  $ " + " ".join(str(c) for c in cmd))
    kwargs.setdefault("cwd", str(ROOT))
    proc = subprocess.run(cmd, **no_console_kwargs(**kwargs))
    if proc.returncode != 0:
        fail(f"команда вернула {proc.returncode}: {' '.join(map(str, cmd))}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_version() -> str:
    text = (ROOT / "kraken" / "version.py").read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    if not m:
        fail("не нашёл __version__ в kraken/version.py")
    return m.group(1)


def write_build_info(version: str) -> Path:
    """Write the source revision and build timestamp for the frozen app."""
    DIST.mkdir(parents=True, exist_ok=True)
    git_hash = "unknown"
    tree_state = "unknown"
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"], cwd=str(ROOT),
            **no_console_kwargs(
                capture_output=True, text=True, timeout=2, check=False))
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=str(ROOT), **no_console_kwargs(
                capture_output=True, text=True, timeout=3, check=False))
        if head.returncode == 0:
            git_hash = str(head.stdout or "").strip()[:12] or "unknown"
        if status.returncode == 0:
            tree_state = "dirty" if str(status.stdout or "").strip() else "clean"
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[WARN] build identity unavailable: {type(exc).__name__}")

    output = DIST / "kraken_build_info.json"
    metadata = {
        "git_hash": git_hash,
        "tree_state": tree_state,
        "built_at": _now_iso(),
        "version": str(version or "").strip(),
    }
    output.write_text(json.dumps(metadata, ensure_ascii=False, indent=2),
                      encoding="utf-8")
    return output


def copy_program_files() -> None:
    """Складываем то, что должно лежать рядом с KRAKEN.exe."""
    for rel in ("run.py", "check_files.py", "start.bat", "start.sh",
                "README.md", "INSTALL.md", "requirements.txt",
                ".env.example"):
        src = ROOT / rel
        if src.exists():
            shutil.copy2(src, APP / rel)
    # веб-GUI читается с диска (PROG_DIR/web/index.html), поэтому копируем
    # целиком и обновление может его заменить
    shutil.copytree(ROOT / "web", APP / "web")
    # минимальный лаунчер для установленной программы (без venv и pip)
    (APP / "start.bat").write_text(
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        'title KRAKEN\r\n'
        'cd /d "%~dp0"\r\n'
        'start "" "%~dp0KRAKEN.exe"\r\n',
        encoding="utf-8")


def build_executables(version: str | None = None) -> None:
    import importlib.util
    if importlib.util.find_spec("PyInstaller") is None:
        fail("PyInstaller не установлен: pip install pyinstaller")
    write_build_info(version or read_version())
    prepare_brand()

    py = sys.executable
    # --specpath с .spec не сочетается (это опция makespec), поэтому спеки
    # лежат в build/pyinstaller и передаются путём — PyInstaller сам их найдёт
    common = ["--clean", "--noconfirm",
              "--workpath", str(DIST / "work")]

    run([py, "-m", "PyInstaller", *common,
         "--distpath", str(DIST / "py"),
         str(BUILD / "pyinstaller" / "kraken.spec")])

    built = DIST / "py" / "KRAKEN"
    if not (built / "KRAKEN.exe").exists():
        fail(f"PyInstaller не создал {built / 'KRAKEN.exe'}")
    # содержимое _internal и exe — в общую папку программы
    for item in built.iterdir():
        dest = APP / item.name
        if item.is_dir():
            shutil.copytree(item, dest, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dest)

    run([py, "-m", "PyInstaller", *common,
         "--distpath", str(DIST / "upd"),
         str(BUILD / "pyinstaller" / "updater.spec")])
    updater = DIST / "upd" / "KRAKENUpdater.exe"
    if not updater.exists():
        fail("PyInstaller не создал KRAKENUpdater.exe")
    shutil.copy2(updater, APP / "KRAKENUpdater.exe")


def make_portable(version: str) -> Path:
    """Собрать portable ZIP с bootstrap-именем отдельного updater exe.

    Не кладём helper под его обычным именем: старые версии KRAKEN запускают
    KRAKENUpdater.exe прямо из папки установки. Windows блокирует этот файл,
    поэтому старый helper не смог бы заменить сам себя и оборвал бы установку
    до перезапуска. Совместимое имя bootstrap позволяет обновить старую
    установку; новая версия затем запускает helper из DATA_DIR-копии.
    """
    name = f"KRAKEN-{version}-win64"
    archive = DIST / f"{name}.zip"
    helper = APP / "KRAKENUpdater.exe"
    if not helper.is_file():
        fail(f"portable archive требует helper: {helper}")

    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(APP.rglob("*")):
            if not item.is_file():
                continue
            relative = item.relative_to(APP)
            arcname = relative.as_posix()
            if relative == Path("KRAKENUpdater.exe"):
                arcname = "KRAKENUpdater.bootstrap.exe"
            zf.write(item, arcname)
    return archive


def make_installer(version: str) -> Path:
    prepare_brand()
    iscc = shutil.which("iscc")
    if not iscc:
        for cand in (Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
                     Path(r"C:\Program Files\Inno Setup 6\ISCC.exe")):
            if cand.exists():
                iscc = str(cand)
                break
    if not iscc:
        fail("Inno Setup 6 не найден: поставь его или добавь ISCC.exe в PATH")
    run([iscc, str(BUILD / "installer" / "KRAKEN.iss"),
         f"/DMyAppVersion={version}"])
    out = DIST / f"KRAKEN-Setup-{version}.exe"
    if not out.exists():
        fail(f"установщик не создан: {out}")
    return out


def _release_notes_for_version(text: str, version: str) -> str:
    """Return only the changelog section matching this build's version."""
    version = str(version or "").strip().removeprefix("v")
    if not version:
        return ""
    heading = re.compile(
        rf"(?m)^##\s+v?{re.escape(version)}(?=\s|$)[^\r\n]*(?:\r?\n|$)")
    match = heading.search(str(text or ""))
    if match is None:
        return ""
    next_heading = re.search(r"(?m)^##\s+v?\d", str(text or "")[match.end():])
    end = (match.end() + next_heading.start()
           if next_heading is not None else len(str(text or "")))
    return str(text or "")[match.start():end].strip()


def make_manifest(version: str, installer: Path, portable: Path) -> Path:
    notes_file = BUILD / "release_notes.md"
    notes = ""
    if notes_file.exists():
        notes = _release_notes_for_version(
            notes_file.read_text(encoding="utf-8"), version)
    if not notes:
        notes = "Обновление KRAKEN. Подробности — на вкладке «Обновление»."

    base = f"https://github.com/DenShifter/Kraken/releases/download/v{version}"
    manifest = {
        "version": version,
        "tag": f"v{version}",
        "published_at": _now_iso(),
        "notes": notes,
        "assets": {
            "installer": {
                "url": f"{base}/{installer.name}",
                "sha256": sha256(installer),
                "size": installer.stat().st_size,
            },
            "portable": {
                "url": f"{base}/{portable.name}",
                "sha256": sha256(portable),
                "size": portable.stat().st_size,
            },
        },
    }
    out = DIST / "update.json"
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    # и внутрь портативного приложения: приложение может показать версию офлайн
    shutil.copy2(out, APP / "update.json")
    return out


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Шаги сборки. Отдельный запуск (`--step <имя>`) нужен CI: падение видно
# по названию шага, а не по общей команде «python build/build_windows.py».
STEPS = ("pyinstaller", "files", "zip", "installer", "manifest")


def parse_step() -> str:
    argv = sys.argv[1:]
    for i, arg in enumerate(argv):
        if arg == "--step" and i + 1 < len(argv):
            return argv[i + 1].strip()
        if arg.startswith("--step="):
            return arg.split("=", 1)[1].strip()
    return ""


def parse_debug_console() -> bool:
    """--debug-console: окно консоли у exe (по умолчанию скрыта)."""
    return "--debug-console" in sys.argv[1:]


def prepare_brand() -> None:
    """
    Генерирует иконки/логотип из исходников в build/ и кладёт иконку в APP.

    Без этого PyInstaller собирал бы exe со стандартной иконкой, а в
    Inno-установщике не было бы картинок: спеки и .iss ссылаются на
    конкретные файлы, которые должны существовать до сборки.
    """
    brand = HERE / "brand.py"
    if not brand.exists():
        fail(f"нет генератора брендинга: {brand}")
    run([sys.executable, str(brand)])
    icon = BUILD / "icon.ico"
    if not icon.exists():
        fail("brand.py не создал build/icon.ico")
    APP.mkdir(parents=True, exist_ok=True)
    shutil.copy2(icon, APP / "icon.ico")


def run_step(step: str, version: str) -> None:
    # папка программы создаётся и при пошаговом запуске: шаг pyinstaller
    # копирует в неё собранный exe, и без папки падает shutil.copy2
    APP.mkdir(parents=True, exist_ok=True)
    if step == "pyinstaller":
        build_executables(version)
    elif step == "files":
        copy_program_files()
    elif step == "zip":
        print(f"  {make_portable(version)}")
    elif step == "installer":
        print(f"  {make_installer(version)}")
    elif step == "manifest":
        installer = DIST / f"KRAKEN-Setup-{version}.exe"
        portable = DIST / f"KRAKEN-{version}-win64.zip"
        print(f"  {make_manifest(version, installer, portable)}")
    else:
        fail(f"неизвестный шаг: {step!r} (есть {', '.join(STEPS)})")


def main() -> int:
    if os.name != "nt":
        fail("сборка Windows-релиза — только на Windows: "
             "запусти этот скрипт на своей машине или используй GitHub Actions")

    version = read_version()

    if parse_debug_console():
        os.environ["KRAKEN_CONSOLE"] = "1"

    step = parse_step()
    if step:
        print(f"[START] {step} - KRAKEN {version}")
        run_step(step, version)
        print(f"[DONE] {step}")
        return 0

    print("=" * 66)
    print(f"  KRAKEN {version}")
    print("=" * 66)

    if DIST.exists():
        shutil.rmtree(DIST)
    APP.mkdir(parents=True)

    print("\n[1/5] PyInstaller: KRAKEN.exe + KRAKENUpdater.exe")
    build_executables(version)

    print("\n[2/5] Program files (web, scripts, docs)")
    copy_program_files()

    print("\n[3/5] Portable archive")
    portable = make_portable(version)
    print(f"  {portable}")

    print("\n[4/5] Inno Setup installer")
    installer = make_installer(version)
    print(f"  {installer}")

    print("\n[5/5] Manifest update.json")
    manifest = make_manifest(version, installer, portable)
    print(f"  {manifest}")

    print()
    print("=" * 66)
    print("  DONE")
    print("=" * 66)
    for item in sorted(DIST.iterdir()):
        if item.is_file():
            size = item.stat().st_size / 1048576
            print(f"  {item.name:42s} {size:8.1f} MB")
    print()
    print("  Next: create a GitHub release and upload these three files.")
    print("  GitHub Actions does this on tag push: v" + version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
