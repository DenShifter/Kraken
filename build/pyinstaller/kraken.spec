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

# Консоль по умолчанию скрыта: приложение — окно, а не терминал.
# Включить: python build/build_windows.py --debug-console
CONSOLE = os.environ.get("KRAKEN_CONSOLE") == "1"

# SPECPATH — папка самого .spec (build/pyinstaller); корень репозитория —
# на два уровня выше. Без этого PyInstaller ищет run.py рядом со спекой.
ROOT = os.path.abspath(os.path.join(SPECPATH, "..", ".."))
sys.path.insert(0, ROOT)

# весь пакет kraken: модули + данные (на будущее, если появятся .json/.png)
datas, binaries, hiddenimports = collect_all("kraken")

# Exact source revision and release build timestamp are included in the frozen
# copy so worker logs identify which installed folder started a job. The file
# is generated immediately before this PyInstaller invocation.
BUILD_INFO = os.path.join(ROOT, "build", "dist", "kraken_build_info.json")
if os.path.isfile(BUILD_INFO):
    datas.append((BUILD_INFO, "."))

# pywebview тянет за собой .NET-обёртку и нативные библиотеки: без них
# окно молча уходит в устаревший MSHTML-движок. Пакет может отсутствовать
# (нет в requirements) — тогда окно просто использует fallback msedge.
try:
    wv_datas, wv_binaries, wv_hidden = collect_all("webview")
    datas += wv_datas
    binaries += wv_binaries
    hiddenimports += wv_hidden
except Exception:  # noqa: BLE001
    pass


a = Analysis(
    [os.path.join(ROOT, "run.py")],
    pathex=[ROOT],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports + [
        "kraken.api",
        "kraken.build_identity",
        "kraken.updater",
        "kraken.paths",
        "kraken.version",
        "kraken.update_helper",
        "kraken.window",
        # импортируются локально внутри функций/обработчиков ошибок:
        # без явного упоминания modulegraph может их пропустить
        "kraken.http_log",
        "kraken.session_files",
        # локаль/зона по ГЕО и общий список расширений медиа
        "kraken.geo_locale",
        "kraken.media_types",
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
    icon=os.path.join(ROOT, "build", "icon.ico"),
    console=CONSOLE,       # по умолчанию окно; консоль — только для отладки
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
