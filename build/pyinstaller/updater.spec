# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller-спека KRAKENUpdater.exe (onefile).

Маленький помощник: ждёт выхода основного процесса, распаковывает архив
обновления в папку программы и перезапускает KRAKEN.exe.

Отдельный exe, а не флаг у основного, чтобы не перезаписывать работающий
файл: на Windows он заблокирован процессом, даже если процесс уже ушёл —
помощник всё ещё держит свой собственный образ.
"""
import os

ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))

# Консоль помощника обновления: по умолчанию скрыта.
CONSOLE = os.environ.get("KRAKEN_CONSOLE") == "1"

a = Analysis(
    [os.path.join(ROOT, "build", "updater_launcher.py")],
    pathex=[ROOT],
    binaries=[],
    datas=[],
    hiddenimports=[
        "kraken.updater",
        "kraken.paths",
        "kraken.version",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "PyQt5", "PyQt6", "PySide2", "PySide6"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    name="KRAKENUpdater",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=CONSOLE,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
