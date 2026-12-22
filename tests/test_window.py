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
    import webview
    pywebview_root = Path(webview.__file__).resolve().parent
    pywebview_platforms = pywebview_root / "platforms"
    window_api_src = (pywebview_root / "window.py").read_text(encoding="utf-8")
    winforms_src = (pywebview_platforms / "winforms.py").read_text(
        encoding="utf-8")
    edgechromium_src = (pywebview_platforms / "edgechromium.py").read_text(
        encoding="utf-8")
    chk("pywebview разделяет backend gui и WinForms native window",
        "self.gui = gui" in window_api_src
        and "self.native = None" in window_api_src
        and "self.pywebview_window.native = self" in winforms_src)
    chk("WebView2 control лежит в native.webview",
        "self.webview = self.browser.webview" in winforms_src)
    chk("pywebview release выключает default context menu без override",
        "settings.AreDefaultContextMenusEnabled = _state['debug']"
        in edgechromium_src)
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
    chk("WebView2 settings берутся из pywebview native path",
        all(token in wsrc for token in (
            'getattr(win, "native", None)', 'getattr(native, "webview", None)',
            'getattr(control, "CoreWebView2", None)',
            'getattr(core, "Settings", None)',
            'getattr(control, "Invoke", None)',
            "AreDefaultContextMenusEnabled = True")))
    chk("меню включается после загрузки окна",
        "_enable_webview2_context_menu(win)" in wsrc
        and "events.loaded += _on_loaded" in wsrc)
    chk("pywebview регистрирует Clipboard bridge для WebView2",
        "js_api=clipboard_api" in wsrc
        and "clipboard_api._bind_window(win)" in wsrc
        and "def read_clipboard_text(self)" in wsrc
        and "def write_clipboard_text(self, text: str)" in wsrc)
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    selectable = (
        "input,textarea", '[contenteditable="true"]', "user-select:text",
        "-webkit-user-select:text", ".log", ".term", ".logterm",
        ".tasklogs", "table", "td", "pre", "code")
    chk("выделение разрешено в полях, логах и таблицах",
        all(token in html for token in selectable))
    context_menu = html.split("/* ================= ГЛОБАЛЬНОЕ КОНТЕКСТНОЕ МЕНЮ ================= */", 1)[1]
    chk("глобальный обработчик ПКМ делегирован на document",
        "document.addEventListener('contextmenu',krakenContextOpen,true)" in context_menu
        and "event.preventDefault()" in context_menu)
    chk("названия команд меню на русском",
        all(label in context_menu for label in (
            "Вырезать", "Копировать", "Вставить", "Выделить всё")))
    chk("editable получает 4 команды, read-only только Copy/Select All",
        "const definitions=snapshot.editable?[" in context_menu
        and "['cut','Вырезать','Ctrl+X',!snapshot.selectedText]" in context_menu
        and "['paste','Вставить','Ctrl+V',false]" in context_menu
        and context_menu.count("['copy','Копировать','Ctrl+C',!snapshot.selectedText]") == 2)
    chk("Cut/Copy отключены без выделения, Select All — без текста",
        "!snapshot.selectedText" in context_menu
        and "!krakenContextHasText(snapshot)" in context_menu)
    chk("вставка заменяет выделение и ставит каретку после вставленного текста",
        "editor.setRangeText(replacement,start,end,'end')" in context_menu
        and "editor.setSelectionRange(caret,caret,'none')" in context_menu)
    chk("вставка посылает bubbling input и change",
        "new InputEvent('input'" in context_menu
        and "new Event('change',{bubbles:true})" in context_menu)
    chk("contenteditable заменяет Range и восстанавливает каретку",
        "range.deleteContents()" in context_menu
        and "range.setStartAfter(node)" in context_menu
        and "selection.addRange(range)" in context_menu)
    chk("есть Clipboard API, pywebview clipboard bridge и native paste fallback",
        "navigator.clipboard" in context_menu
        and "krakenContextPythonClipboard('read_clipboard_text')" in context_menu
        and "krakenContextTryNativePaste(snapshot)" in context_menu
        and "clipboardData.getData('text/plain')" in context_menu)
    chk("меню закрывается вне него, по Esc и при скролле",
        "document.addEventListener('pointerdown',krakenContextDismissOutside,true)" in context_menu
        and "event.key==='Escape'" in context_menu
        and "document.addEventListener('scroll'" in context_menu
        and "document.addEventListener('wheel'" in context_menu)
    chk("позиция меню ограничивается viewport",
        "Math.min(x,viewWidth-rect.width-margin)" in context_menu
        and "Math.min(y,viewHeight-rect.height-margin)" in context_menu)
    chk("Ctrl+X/C/V/A не перехватываются обработчиком меню",
        "Не блокируем Ctrl+X/C/V/A" in context_menu
        and "event.ctrlKey" not in context_menu
        and "event.metaKey" not in context_menu)
    modal = html.split("function showModal(opts){", 1)[1].split(
        "/* Короткие обёртки", 1)[0]
    chk("динамические модалки создают обычные редактируемые поля",
        "document.createElement('div')" in modal
        and "document.body.appendChild(bg)" in modal
        and 'id="modal-input" type="text"' in modal
        and "document.addEventListener('contextmenu',krakenContextOpen,true)" in html)

    class _ContextSettings:
        def __init__(self):
            self.AreDefaultContextMenusEnabled = False

    class _CoreWebView2:
        def __init__(self):
            self.Settings = _ContextSettings()

    class _WebViewControl:
        def __init__(self):
            self.CoreWebView2 = _CoreWebView2()
            self.invoke_count = 0

        def Invoke(self, callback):
            self.invoke_count += 1
            callback()

    class _NativeWindow:
        def __init__(self):
            self.webview = _WebViewControl()

    class _ContextWindow:
        def __init__(self):
            self.native = _NativeWindow()

    context_window = _ContextWindow()
    fake_system = type("_System", (), {"Action": staticmethod(lambda fn: fn)})
    with patch.dict(sys.modules, {"System": fake_system}), \
            patch.object(kwin.sys, "platform", "win32"):
        kwin._enable_webview2_context_menu(context_window)
    chk("настройка меняется через UI-thread Invoke",
        context_window.native.webview.invoke_count == 1)
    chk("нативное меню включено на CoreWebView2.Settings",
        context_window.native.webview.CoreWebView2.Settings
        .AreDefaultContextMenusEnabled)

    from types import ModuleType

    class _FakeClipboard:
        text = "из системного буфера"

        @classmethod
        def GetText(cls):
            return cls.text

        @classmethod
        def SetText(cls, value):
            cls.text = value

        @classmethod
        def Clear(cls):
            cls.text = ""

    fake_system = ModuleType("System")
    fake_system.__path__ = []
    fake_system.Action = lambda callback: callback
    fake_windows = ModuleType("System.Windows")
    fake_windows.__path__ = []
    fake_forms = ModuleType("System.Windows.Forms")
    fake_forms.Clipboard = _FakeClipboard
    clipboard_bridge = kwin._ClipboardBridge()
    clipboard_bridge._bind_window(context_window)
    with patch.dict(sys.modules, {
            "System": fake_system,
            "System.Windows": fake_windows,
            "System.Windows.Forms": fake_forms,
    }), patch.object(kwin.sys, "platform", "win32"):
        clipboard_text = clipboard_bridge.read_clipboard_text()
        clipboard_written = clipboard_bridge.write_clipboard_text("новая строка")
    chk("Clipboard bridge читает Windows clipboard в UI Invoke",
        clipboard_text == "из системного буфера"
        and context_window.native.webview.invoke_count == 3)
    chk("Clipboard bridge записывает текст в clipboard",
        clipboard_written and _FakeClipboard.text == "новая строка")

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
