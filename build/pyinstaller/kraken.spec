# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller-спека KRAKEN.exe (onedir).

Запускать НЕ напрямую, а через ``python build/build_windows.py`` — там правильные
--distpath/--workpath и сборка вспомогательного KRAKENUpdater.exe.

onedir, а не onefile, специально: обновление заменяет файлы программы в папке
установки, и с одним большим exe это было бы больно (пришлось бы переименовывать
работающий файл и ждать перезагрузки). Здесь же рядом лежат _internal/ и web/.
"""
import os
import sys

from PyInstaller.utils.hooks import collect_all

# SPECPATH — папка самого .spec (build/pyinstaller); корень репозитория —
# на два уровня выше. Без этого PyInstaller ищет run.py рядом со спекой.
ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
sys.path.insert(0, ROOT)

# весь пакет kraken: модули + данные (на будущее, если появятся .json/.png)
datas, binaries, hiddenimports = collect_all("kraken")

a = Analysis(
    [os.path.join(ROOT, "run.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports + [
        "kraken.api",
        "kraken.updater",
        "kraken.paths",
        "kraken.version",
        "kraken.update_helper",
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
    [],
    exclude_binaries=True,
    name="KRAKEN",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,          # консоль нужна: в ней виден залив и ошибки
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="KRAKEN",
)
