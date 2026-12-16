"""Portable ZIP keeps a bootstrap helper name for safe self-update."""
import importlib.util
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from kraken import updater  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "kraken_build_windows_test", ROOT / "build" / "build_windows.py")
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load build/build_windows.py")
build_windows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_windows)

FAIL = []


def chk(name, condition, detail=""):
    print(f"[{'OK  ' if condition else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))
    if not condition:
        FAIL.append(name)


with tempfile.TemporaryDirectory(prefix="kraken-portable-test-") as raw:
    tmp = Path(raw)
    app = tmp / "KRAKEN"
    dist = tmp / "dist"
    (app / "web").mkdir(parents=True)
    dist.mkdir()
    (app / "KRAKEN.exe").write_bytes(b"app exe")
    (app / "KRAKENUpdater.exe").write_bytes(b"updater exe")
    (app / "web" / "index.html").write_text("ui", encoding="utf-8")

    old_app, old_dist = build_windows.APP, build_windows.DIST
    build_windows.APP, build_windows.DIST = app, dist
    try:
        archive = build_windows.make_portable("2.1.10")
    finally:
        build_windows.APP, build_windows.DIST = old_app, old_dist

    with zipfile.ZipFile(archive) as zf:
        names = set(zf.namelist())
        chk("portable ZIP renames running helper",
            "KRAKENUpdater.exe" not in names and
            "KRAKENUpdater.bootstrap.exe" in names)
        chk("bootstrap helper payload is intact",
            zf.read("KRAKENUpdater.bootstrap.exe") == b"updater exe")
        chk("main exe and UI remain in portable ZIP",
            {"KRAKEN.exe", "web/index.html"}.issubset(names))

    # Имитация старого установленного updater: он извлекает файлы прямо
    # в папку установки, не зная о bootstrap-имени. Старый EXE не затрагивается.
    old_install = tmp / "old-install"
    old_install.mkdir()
    old_helper = old_install / "KRAKENUpdater.exe"
    old_helper.write_bytes(b"currently running old helper")
    applied = updater.apply_zip(archive, old_install)
    chk("архив обновляет старую установку без перезаписи старого helper",
        applied == 3 and
        old_helper.read_bytes() == b"currently running old helper" and
        (old_install / "KRAKENUpdater.bootstrap.exe").read_bytes() ==
        b"updater exe")

print()
if FAIL:
    print(f"FAILED: {len(FAIL)} checks")
    for item in FAIL:
        print(" -", item)
    raise SystemExit(1)
print("portable update packaging checks: PASS")
