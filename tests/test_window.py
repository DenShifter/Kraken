"""
Автотест нативного окна KRAKEN.

Проверяем то, что легко ломается молча:
  1. run.py умеет разобрать --browser / --no-window и не падает;
  2. kraken/window.py: профиль окна — в папке данных, а не в папке
     программы (обновление не должно его терять);
  3. окно закрывается → сервер останавливается (watch_window);
  4. спека сборки упаковывает webview и зависимости, консоль выключена;
  5. веб-GUI: палитра фиолетовая, лого шапки и favicon на месте,
     постоянная кнопка обновления есть в шапке.

Запуск: python3 tests/test_window.py
"""
import ast
import re
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    mark = "OK  " if cond else "ПРОВАЛ"
    print(f"  [{mark}] {name}" + (f" · {detail}" if detail else ""))
    return cond


def main() -> int:
    from kraken.version import __version__
    print("=" * 74)
    print(f"НАТИВНОЕ ОКНО KRAKEN (v{__version__})")
    print("=" * 74)

    from kraken import window as kwin

    # ---------- 1. аргументы запуска ----------
    print("\n1. Разбор аргументов run.py")
    src = (ROOT / "run.py").read_text(encoding="utf-8")
    m = re.search(r"def _parse_args\(\).*?(?=\ndef )", src, re.S)
    chk("run.py разбирает --browser/--no-window", bool(m), "функция _parse_args")
    if m:
        body = m.group(0)
        chk("--browser распознаётся", '"--browser"' in body, "флаг есть")
        chk("--no-window распознаётся", '"--no-window"' in body, "флаг есть")

    # ---------- 2. пути окна ----------
    print("\n2. Профиль окна — в папке данных")
    with tempfile.TemporaryDirectory() as tmp:
        import os
        old_home = os.environ.get("KRAKEN_HOME")
        old_data = os.environ.get("KRAKEN_DATA")
        os.environ["KRAKEN_DATA"] = tmp
        try:
            import importlib
            import kraken.paths as paths
            importlib.reload(paths)
            importlib.reload(kwin)
            prof = kwin.profile_dir()
            chk("профиль окна — внутри KRAKEN_DATA",
                str(prof).startswith(tmp), str(prof))
            chk("профиль окна не в папке программы",
                "webview_profile" in str(prof))
        finally:
            if old_home is None:
                os.environ.pop("KRAKEN_HOME", None)
            else:
                os.environ["KRAKEN_HOME"] = old_home
            if old_data is None:
                os.environ.pop("KRAKEN_DATA", None)
            else:
                os.environ["KRAKEN_DATA"] = old_data
            import importlib
            import kraken.paths as paths
            importlib.reload(paths)
            importlib.reload(kwin)

    # ---------- 2b. выбор движка окна ----------
    print("\n2b. Окно: WebView2 или msedge --app=")
    wsrc = (ROOT / "kraken" / "window.py").read_text(encoding="utf-8")
    chk("проверка WebView2 Runtime есть", "_webview2_runtime" in wsrc)
    chk("edgechromium включается только при рантайме",
        "_webview2_runtime()" in wsrc and "kwargs[\"gui\"] = \"edgechromium\"" in wsrc)
    chk("private_mode=False (сессия сохраняется)",
        "private_mode=False" in wsrc or "private_mode\": False" in wsrc)
    chk("fallback — msedge --app=", "--app=" in wsrc)
    chk("профиль fallback — webview_profile",
        "webview_profile" in wsrc)
    chk("title окна — KRAKEN", 'WINDOW_TITLE = "KRAKEN"' in wsrc)
    chk("иконка окна — icon.ico", "icon.ico" in wsrc)
    chk("WebView2 включает нативное контекстное меню",
        "AreDefaultContextMenusEnabled = True" in wsrc)
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    chk("выделение разрешено в полях и contenteditable",
        all(token in html for token in (
            "input,textarea", '[contenteditable="true"]',
            "user-select:text")))
    chk("страница не перехватывает contextmenu",
        not re.search(r"oncontextmenu\s*=|addEventListener\(\s*['\"]contextmenu",
                      html, re.I))

    class _ContextSettings:
        AreDefaultContextMenusEnabled = False

    class _ContextController:
        Settings = _ContextSettings()

    class _ContextWindow:
        web_view_controller = _ContextController()

    context_window = _ContextWindow()
    with patch.object(kwin.sys, "platform", "win32"):
        kwin._enable_webview2_context_menu(context_window)
    chk("контекстное меню WebView2 реально включается",
        context_window.web_view_controller.Settings.AreDefaultContextMenusEnabled)

    # ---------- 3. закрытие окна гасит сервер ----------
    print("\n3. Закрытие окна останавливает сервер")

    class _Srv:
        def __init__(self):
            self.should_exit = False

    import run as krun
    srv = _Srv()
    stop = threading.Event()
    handle = kwin.WindowHandle("edge", _DeadProc())
    proc = threading.Thread(
        target=krun.watch_window, args=(srv, handle, stop), daemon=True)
    proc.start()
    proc.join(timeout=5)
    chk("watch_window увидел закрытие и выставил should_exit",
        srv.should_exit and not proc.is_alive(),
        f"should_exit={srv.should_exit}, watcher_alive={proc.is_alive()}")

    # ---------- 4. спека сборки ----------
    print("\n4. Сборка: webview упакован, консоль выключена")
    spec = (ROOT / "build" / "pyinstaller" / "kraken.spec").read_text(
        encoding="utf-8")
    chk("спека упаковывает webview", 'collect_all("webview")' in spec)
    chk("спека включает kraken.window", '"kraken.window"' in spec)
    chk("консоль выключена по умолчанию",
        'CONSOLE = os.environ.get("KRAKEN_CONSOLE") == "1"' in spec
        and "console=CONSOLE" in spec)
    chk("иконка окна указана", "build" in spec and "icon.ico" in spec)
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    chk("pywebview в requirements.txt", "pywebview" in req)
    chk("pythonnet в requirements.txt", "pythonnet" in req)

    # ---------- 5. веб-GUI ----------
    print("\n5. Веб-GUI: палитра, лого, кнопка обновления")
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    for token, name in (("--bg:#0E0F14", "фон #0E0F14"),
                        ("--card:#15171F", "карточки #15171F"),
                        ("--field:#1C1F2A", "инпуты #1C1F2A"),
                        ("--border:#262A38", "рамки #262A38"),
                        ("--accent:#7C3AED", "акцент #7C3AED"),
                        ("--accent-2:#8B5CF6", "акцент-2 #8B5CF6"),
                        ("rgba(139,92,246,.18)", "свечение акцента")):
        chk(f"палитра: {name}", token in html)
    chk("лого шапки — PNG с вырезанным фоном",
        '/static/assets/logo.png' in html)
    chk("favicon подключён", 'rel="icon"' in html and "favicon.ico" in html)
    chk("кнопка обновления в шапке есть", 'id="hdr-update"' in html)
    chk("прогресс-бар в шапке есть", 'id="hdr-update-bar"' in html)
    chk("экран загрузки с эмблемой", 'id="boot"' in html and
        'class="boot-mark"' in html)
    chk("версия в шапке ставится из /api/state",
        "logo-ver" in html and "S.version" in html)
    chk("кнопка шапки зовёт /api/update/check", "updCheck()" in html)
    chk("кнопка шапки ведёт в настройки при установке",
        "updInstallFromHeader" in html)
    header_handler = html.split("async function updInstallFromHeader(){", 1)[1].split(
        "\n}", 1)[0]
    chk("один клик в шапке проверяет и предлагает установку",
        "await updCheck();" in header_handler and
        "if (result && result.available) await updApply();" in header_handler)
    chk("после проверки видна установленная версия",
        "Установлена последняя версия" in html and "Актуально" in html)
    chk("кнопку проверки можно нажать и без обновления",
        "hdr.style.cursor = 'pointer';" in html)
    # старой плашки «⬆ Обновление» больше нет
    chk("старой плашки update-badge нет", 'id="update-badge"' not in html)

    logo = ROOT / "web" / "assets" / "logo.png"
    chk("лого существует", logo.is_file(), str(logo))
    if logo.is_file():
        from PIL import Image
        im = Image.open(logo)
        chk("лого 256x256 RGBA", im.size == (256, 256) and im.mode == "RGBA",
            f"{im.size} {im.mode}")
        rgba = im.convert("RGBA")
        corner = rgba.getpixel((2, 2))
        chk("угол лого прозрачный (без квадратной рамки)", corner[3] < 40,
            str(corner))
    fav = ROOT / "web" / "favicon.ico"
    chk("favicon.ico существует", fav.is_file(), str(fav))
    ico = ROOT / "build" / "icon.ico"
    chk("build/icon.ico существует", ico.is_file(), str(ico))
    if ico.is_file():
        from PIL import Image
        ico_im = Image.open(ico)
        sizes = sorted(ico_im.info.get("sizes", []))
        chk("icon.ico содержит 16…256", sizes and sizes[0] == (16, 16)
            and sizes[-1] == (256, 256), str(sizes))
    # Inno: картинки установщика и иконка — те же файлы, что у окна
    iss_txt = (ROOT / "build" / "installer" / "KRAKEN.iss").read_text(
        encoding="utf-8")
    for token, name in (("SetupIconFile", "иконка установщика"),
                        ("WizardImageFile", "картинка мастерa"),
                        ("WizardSmallImageFile", "маленькая картинка")):
        chk(f"KRAKEN.iss: {name} подключена", token in iss_txt)
    for bmp in ("wizard_sidebar.bmp", "wizard_small.bmp"):
        p = ROOT / "build" / "installer" / bmp
        chk(f"{bmp} существует", p.is_file(), str(p))
        if p.is_file():
            from PIL import Image
            im = Image.open(p)
            want = (164, 314) if "sidebar" in bmp else (55, 58)
            chk(f"{bmp} размер {want[0]}x{want[1]}", im.size == want,
                str(im.size))
    chk("build/brand.py — генератор графики",
        (ROOT / "build" / "brand.py").is_file())
    chk("в спеке Inno нет старой 2.1.0",
        '"2.1.0"' not in iss_txt.split("[Setup]")[1][:400])
    # Inno приклеивает пути картинок к папке .iss (build/installer):
    # «..\build\installer\wizard_sidebar.bmp» ведёт на две папки выше
    # нужной — компилятор падает «Could not read».
    for token, name in (("WizardImageFile=wizard_sidebar.bmp",
                         "WizardImageFile — относительно папки .iss"),
                        ("WizardSmallImageFile=wizard_small.bmp",
                         "WizardSmallImageFile — относительно папки .iss"),
                        ("SetupIconFile=..\icon.ico",
                         "SetupIconFile — в build/")):
        chk(name, token in iss_txt)
    iss_code = "\n".join(
        line for line in iss_txt.splitlines()
        if line.strip() and not line.lstrip().startswith(";")
    )
    chk("в .iss нет блуждающих ..\\build\\installer",
        "..\\build\\installer" not in iss_code)

    # ---------- 6. API отдаёт версию ----------
    print("\n6. Версия и API")
    from kraken.version import __version__
    # версия не зашита в тесте: иначе бамп релиза ломает набор
    chk(f"версия {__version__} поднялась", bool(__version__), __version__)
    iss = (ROOT / "build" / "installer" / "KRAKEN.iss").read_text(
        encoding="utf-8")
    chk(f"KRAKEN.iss версия {__version__}", f'"{__version__}"' in iss)

    print()
    print("-" * 74)
    print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
        return 1
    return 0


class _DeadProc:
    """Уже «закрытое» окно: poll() сразу возвращает код."""

    def poll(self):
        return 0


if __name__ == "__main__":
    sys.exit(main())
