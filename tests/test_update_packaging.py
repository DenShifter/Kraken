"""Portable ZIP keeps a bootstrap helper name for safe self-update."""
import importlib.util
import json
import sys
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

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


def test_update_manifest_uses_only_matching_release_notes(tmp_path):
    build_root = tmp_path / "build"
    dist = build_root / "dist"
    app = tmp_path / "app"
    dist.mkdir(parents=True)
    app.mkdir()
    (build_root / "release_notes.md").write_text(
        "## v2.1.11 — исправления\n\n"
        "- Краткие заметки этого релиза.\n\n"
        "### Установка\n- Установить поверх 2.1.10.\n\n"
        "## v2.1.10 — предыдущая версия\n\n"
        "- Не включать это в диалог обновления.",
        encoding="utf-8")
    installer = dist / "KRAKEN-Setup-2.1.11.exe"
    portable = dist / "KRAKEN-2.1.11-win64.zip"
    installer.write_bytes(b"installer")
    portable.write_bytes(b"portable archive")

    with patch.object(build_windows, "BUILD", build_root), \
            patch.object(build_windows, "DIST", dist), \
            patch.object(build_windows, "APP", app):
        manifest_path = build_windows.make_manifest(
            "2.1.11", installer, portable)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "Краткие заметки этого релиза" in manifest["notes"]
    assert "Установить поверх 2.1.10" in manifest["notes"]
    assert "предыдущая версия" not in manifest["notes"]
    assert (app / "update.json").read_bytes() == manifest_path.read_bytes()


# Keep the standalone packaging audit inert during pytest collection.
def main():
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

        # Новая update.json не должна нести в UI весь исторический changelog.
        build_root = tmp / "build"
        dist2 = build_root / "dist"
        app2 = tmp / "manifest-app"
        dist2.mkdir(parents=True)
        app2.mkdir()
        (build_root / "release_notes.md").write_text(
            "## v2.1.11 — исправления\n\n"
            "- Краткие заметки этого релиза.\n\n"
            "### Установка\n- Установить поверх 2.1.10.\n\n"
            "## v2.1.10 — предыдущая версия\n\n"
            "- Не включать это в диалог обновления.",
            encoding="utf-8")
        installer = dist2 / "KRAKEN-Setup-2.1.11.exe"
        portable = dist2 / "KRAKEN-2.1.11-win64.zip"
        installer.write_bytes(b"installer")
        portable.write_bytes(b"portable archive")

        old_build, old_dist, old_app = (build_windows.BUILD,
                                        build_windows.DIST, build_windows.APP)
        build_windows.BUILD, build_windows.DIST, build_windows.APP = (
            build_root, dist2, app2)
        try:
            manifest_path = build_windows.make_manifest("2.1.11", installer, portable)
        finally:
            build_windows.BUILD, build_windows.DIST, build_windows.APP = (
                old_build, old_dist, old_app)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        chk("update.json содержит только заметки текущей версии",
            "Краткие заметки этого релиза" in manifest["notes"] and
            "предыдущая версия" not in manifest["notes"])
        chk("update.json portable asset имеет проверяемый SHA256",
            updater.validate_manifest(manifest)[1].get("sha256")
            == build_windows.sha256(portable))
        chk("update.json копируется в пакет программы",
            (app2 / "update.json").read_bytes() == manifest_path.read_bytes())

    print()
    if FAIL:
        print(f"FAILED: {len(FAIL)} checks")
        for item in FAIL:
            print(" -", item)
        raise SystemExit(1)
    print("portable update packaging checks: PASS")


if __name__ == "__main__":
    main()
