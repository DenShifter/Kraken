"""
KRAKEN — нативное окно программы (Windows).

Раньше программа открывалась во вкладке браузера. Для пользователя это
неудобно: вкладку легко закрыть вместе с заливом, а адрес с портом ещё и
выглядит как «что-то техническое». Здесь вместо вкладки — отдельное окно
с заголовком KRAKEN и иконкой программы.

Два способа показать окно, по убыванию предпочтительности:

  1. pywebview + WebView2 (движок Edge) — настоящее окно без браузерной
     панели;
  2. fallback через ``msedge.exe --app=…`` (или ``chrome.exe --app=…``) —
     если WebView2 Runtime на машине нет или pythonnet не встал.

Оба способа обязаны соблюдать правило «закрыл окно — умер процесс»: окно
гасит и сервер, и приложение. Иначе после закрытия остаётся висящий uvicorn,
который держит порт и файлы.

``webview.start()`` блокирует вызывающий поток (это требование pywebview:
GUI-цикл должен жить в главном потоке). Поэтому схема такая: сервер
поднимается в фоновом потоке, а окно — в главном.

Запуск из исходников (``python run.py``) — то же самое, но без насильного
окна: если pywebview/pythonnet не встали, честно открываем обычный
браузер, чтобы разработка не ломалась из-за отсутствующих зависимостей.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from pathlib import Path

from .paths import DATA_DIR, PROG_DIR
from .process import no_console_kwargs

log = logging.getLogger("kraken.window")

# Размеры окна. 1360x860 — рабочий стол для всех вкладок; 1024x680 —
# минимальный, ниже которого таблицы превращаются в кашу.
WINDOW_WIDTH = 1360
WINDOW_HEIGHT = 860
WINDOW_MIN = (1024, 680)

WINDOW_TITLE = "KRAKEN"


def profile_dir() -> Path:
    """
    Профиль окна (кэш WebView2/Edge). В сборке — в %LOCALAPPDATA%\\KRAKEN.

    Не в папке программы: она обновляется целиком, и кэш не должен оттуда
    исчезать. Не в профиле пользователя: там чужие куки и настройки.
    """
    if getattr(sys, "frozen", False):
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "KRAKEN" / "webview_profile"
    return DATA_DIR / "webview_profile"


def icon_path() -> Path:
    """Иконка окна. В сборке — рядом с exe, из исходников — build/icon.ico."""
    candidates = [
        PROG_DIR / "icon.ico",
        PROG_DIR / "build" / "icon.ico",
        Path(__file__).resolve().parent.parent / "build" / "icon.ico",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


def pywebview_available() -> bool:
    """
    Можно ли поднять pywebview.

    Проверяем именно модуль: pythonnet/CLR — деталь платформы, и если он не
    встал, `import webview` падает с ImportError. Так решается, идти в
    нативное окно или в запасной `msedge --app=`.
    """
    try:
        import importlib.util
        return importlib.util.find_spec("webview") is not None
    except Exception:  # noqa: BLE001
        return False


def _webview2_runtime() -> bool:
    """
    Стоит ли WebView2 Runtime на этой машине.

    pywebview ищет его в реестре (EdgeUpdate\Clients\{F3017226-…}) и
    требует .NET >= 4.6.2. Если рантайма нет — pywebview молча уходит в
    MSHTML (deprecated, движок IE): окно откроется, но современный
    веб-GUI в нём работать не будет, и пользователь об этом не узнает.
    Такая же проверка живёт в pywebview/platforms/winforms.py.
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        import winreg
    except ImportError:
        return False
    for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for wow in ("", "WOW6432Node\\"):
            path = ("SOFTWARE\\" + wow + "Microsoft\\EdgeUpdate\\Clients\\"
                    "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}")
            try:
                with winreg.OpenKey(root, path) as key:
                    build, _ = winreg.QueryValueEx(key, "pv")
                    parts = str(build).split(".")
                    if len(parts) >= 3 and int(parts[0] or 0) >= 86:
                        return True
            except OSError:
                continue
            except Exception:  # noqa: BLE001
                continue
    return False


def _arm_text_select(win) -> None:
    """
    Настроить выделение текста на окне pywebview.

    Правила CSS вставляем на событии ``loaded``: до загрузки страницы
    ``evaluate_js`` выполнять негде (и вставка потерялась бы при первой же
    перерисовке), а само окно к этому моменту уже существует.

    На уровне контрола ничего форсировать не нужно: WebView2 выделяет текст,
    если страница это разрешает. Задача — снять запрет с блоков, где он стоит
    по невнимательности (кнопки — да, логи и таблицы — нет).
    """
    def _on_loaded():
        try:
            _inject_select_css()
        except Exception as exc:  # noqa: BLE001
            log.debug("CSS выделения текста не вставлен: %s", exc)
        try:
            _enable_webview2_context_menu(win)
        except Exception as exc:  # noqa: BLE001
            log.debug("контекстное меню WebView2 не включено: %s", exc)

    try:
        events = getattr(win, "events", None)
        if events is not None and hasattr(events, "loaded"):
            events.loaded += _on_loaded
        else:  # запасной путь: окно уже загружено (например, about:blank)
            _on_loaded()
    except Exception as exc:  # noqa: BLE001
        log.debug("обработчик loaded не назначен: %s", exc)


def _enable_text_select() -> None:
    """Совместимость: настроить выделение на активном окне pywebview."""
    win = _active_window()
    if win is not None:
        _arm_text_select(win)


_SELECT_CSS = """
(function(){
  var css = document.createElement('style');
  css.textContent = [
    'input,textarea,[contenteditable="true"],.log,.term,.logterm,.tasklogs,',
    'table,td,.toast,#toasts,.filelist,.filerow,.path-box,pre,code,',
    '.acc-modal-card,.sub,.logrow,.ln,.waitline,.queue-panel-text{',
    'user-select:text !important;',
    '-webkit-user-select:text !important;}'
  ].join('\\n');
  (document.head || document.documentElement).appendChild(css);
})();
"""


def _inject_select_css(win=None) -> None:
    """Вставить правила CSS после загрузки страницы (через JS-мост)."""
    win = win or _active_window()
    if win is None:
        return
    win.evaluate_js(_SELECT_CSS)


def _enable_webview2_context_menu(win=None) -> None:
    """
    Включить нативное меню WebView2 (pythonnet, только Windows).

    pywebview ``Window.gui`` — это модуль backend; WinForms-окно хранится в
    ``Window.native``, WebView2-контрол — в ``native.webview``, настройки — в
    ``CoreWebView2.Settings``.
    EdgeChromium backend pywebview связывает это меню с ``debug`` (в релизе
    выключено), поэтому переопределяем настройку после события ``loaded``,
    когда CoreWebView2 уже создан. События pywebview вызываются из рабочего
    потока, поэтому setter выполняется через WinForms ``Control.Invoke``.
    """
    if not sys.platform.startswith("win"):
        return
    win = win or _active_window()
    if win is None:
        return
    try:
        native = getattr(win, "native", None)
        control = getattr(native, "webview", None)

        def enable():
            core = getattr(control, "CoreWebView2", None)
            settings = getattr(core, "Settings", None)
            if settings is None:
                raise RuntimeError("CoreWebView2.Settings ещё не доступен")
            settings.AreDefaultContextMenusEnabled = True

        invoke = (getattr(control, "Invoke", None)
                  or getattr(native, "Invoke", None))
        if callable(invoke):
            # pywebview's `events.loaded` callback runs on a worker thread;
            # WebView2 properties must be mutated on the WinForms UI thread.
            from System import Action
            invoke(Action(enable))
        else:
            raise RuntimeError("WinForms Control.Invoke ещё не доступен")
    except Exception as exc:  # noqa: BLE001
        # Отдельные renderer/fallback-окна могут не иметь WebView2 API.
        # Не ломаем окно; в обычном Edge --app нативное меню включено само.
        log.debug("WebView2 default context menu не удалось включить: %s", exc)


class _ClipboardBridge:
    """Windows Clipboard bridge for WebView2 clipboard-permission fallbacks."""

    def __init__(self) -> None:
        self._window = None

    def _bind_window(self, win) -> None:
        self._window = win

    def _on_ui_thread(self, callback):
        if not sys.platform.startswith("win"):
            raise RuntimeError("Системный буфер pywebview доступен только в Windows")
        native = getattr(self._window, "native", None)
        control = getattr(native, "webview", None)
        invoke = (getattr(control, "Invoke", None)
                  or getattr(native, "Invoke", None))
        if not callable(invoke):
            raise RuntimeError("WinForms UI thread ещё не доступен")
        from System import Action
        result = []
        invoke(Action(lambda: result.append(callback())))
        return result[0] if result else None

    def read_clipboard_text(self) -> str:
        """Read plain text from the Windows clipboard on the WinForms STA thread."""
        from System.Windows.Forms import Clipboard
        value = self._on_ui_thread(lambda: Clipboard.GetText())
        return str(value or "")

    def write_clipboard_text(self, text: str) -> bool:
        """Write plain text to the Windows clipboard on the WinForms STA thread."""
        from System.Windows.Forms import Clipboard
        value = str(text or "")

        def write():
            if value:
                Clipboard.SetText(value)
            else:
                Clipboard.Clear()
            return True

        return bool(self._on_ui_thread(write))


def _active_window():
    """Активное окно pywebview или None."""
    try:
        import webview
        windows = getattr(webview, "windows", None) or []
        return windows[0] if windows else None
    except Exception:  # noqa: BLE001
        return None


def _pywebview_import_error() -> str:
    """Причина, по которой pywebview не поднялся (для лога)."""
    try:
        import webview  # noqa: F401
        del webview
        return ""
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"[:200]


def open_pywebview(url: str, text_select: bool = True) -> bool:
    """
    Окно через pywebview. Блокирует вызывающий поток до закрытия окна.

    Возвращает True, только если окно реально открывалось этим способом:
    вызывающий код по False уйдёт на fallback (Edge ``--app=…``).

    ``text_select`` — разрешить выделять и копировать текст (логи, таблицы,
    сообщения). По умолчанию включено: без этого в окне нельзя было ни
    скопировать строку лога, ни выделить логин из таблицы, а это первое,
    что просит пользователь, когда что-то не работает.
    """
    try:
        import webview

        profile = profile_dir()
        profile.mkdir(parents=True, exist_ok=True)

        clipboard_api = _ClipboardBridge()
        win = webview.create_window(
            WINDOW_TITLE,
            url=url,
            width=WINDOW_WIDTH,
            height=WINDOW_HEIGHT,
            min_size=WINDOW_MIN,
            resizable=True,
            confirm_close=False,
            background_color="#0E0F14",
            js_api=clipboard_api,
        )
        clipboard_api._bind_window(win)
        if text_select:
            _arm_text_select(win)
        # storage_path — куда WebView2 кладёт профиль; без него pywebview
        # свалдует всё в %APPDATA%\pywebview, а нам нужен профиль KRAKEN.
        # Порядок важен: storage_path задаёт профиль WebView2, а private_mode
        # по умолчанию True — тогда куки и сессия не сохраняются между
        # запусками, и пользователю пришлось бы логиниться заново.
        kwargs = {
            "storage_path": str(profile),
            "private_mode": False,
            "icon": str(icon_path()),
        }
        # gui принимает только строки из списка; None — «выбери сам».
        # На Windows форсируем edgechromium, но ТОЛЬКО когда WebView2 Runtime
        # реально стоит: pywebview проверяет это по реестру. Если рантайма
        # нет, принудительный «edgechromium» уронит запуск — а у нас есть
        # запасной путь msedge --app=.
        if sys.platform.startswith("win") and _webview2_runtime():
            kwargs["gui"] = "edgechromium"
        webview.start(**kwargs)
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("окно pywebview не открылось: %s: %s",
                    type(exc).__name__, exc)
        return False


def find_browser() -> str:
    """Путь к msedge.exe / chrome.exe для запасного варианта ``--app=``."""
    local = os.environ.get("LOCALAPPDATA", "")
    program_files = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    program_files_x86 = os.environ.get("PROGRAMFILES(X86)",
                                       r"C:\Program Files (x86)")
    candidates = [
        os.path.join(program_files_x86, "Microsoft", "Edge", "Application",
                     "msedge.exe"),
        os.path.join(program_files, "Microsoft", "Edge", "Application",
                     "msedge.exe"),
        os.path.join(program_files, "Google", "Chrome", "Application",
                     "chrome.exe"),
        os.path.join(program_files_x86, "Google", "Chrome", "Application",
                     "chrome.exe"),
        os.path.join(local, "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return ""


def open_app_window(url: str) -> "subprocess.Popen | None":
    """
    Запасной вариант: ``msedge.exe --app=<url>``.

    Окно без панелей браузера — выглядит почти как настоящее приложение.
    Профиль — отдельный, в %LOCALAPPDATA%\\KRAKEN, чтобы не трогать
    профиль пользователя и не подхватить чужие куки.

    Возвращает Popen, чтобы вызывающий код мог понять, что окно закрыли
    (``poll()`` перестанет быть None), и остановить сервер.
    """
    exe = find_browser()
    if not exe:
        return None
    profile = profile_dir()
    try:
        profile.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    cmd = [exe, f"--app={url}", f"--user-data-dir={profile}",
           "--no-first-run", "--no-default-browser-check",
           "--disable-features=Translate,BackForwardCache",
           f"--window-size={WINDOW_WIDTH},{WINDOW_HEIGHT}"]
    try:
        # DETACHED_PROCESS: окно живёт своей жизнью и не умирает вместе с
        # нашим процессом. Наш процесс при этом завершается сам — см.
        # run.py: окно закрыли → закрываем и сервер.
        kwargs = dict(close_fds=True, stdin=subprocess.DEVNULL,
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.name == "nt":
            flags = getattr(subprocess, "DETACHED_PROCESS", 0)
            flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            kwargs["creationflags"] = flags
        else:
            kwargs["start_new_session"] = True
        return subprocess.Popen(cmd, **no_console_kwargs(show_gui=True, **kwargs))
    except Exception as exc:  # noqa: BLE001
        log.warning("окно %s --app= не открылось: %s", exe, exc)
        return None


def open_browser(url: str) -> bool:
    """Обычная вкладка браузера — последний запасной путь."""
    try:
        import webbrowser
        webbrowser.open(url)
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("не смог открыть браузер: %s", exc)
        return False


class WindowHandle:
    """
    Чем именно открыто окно и как понять, что его закрыли.

    ``kind``: ``webview`` | ``edge`` | ``browser``.
    ``closed()`` → True, когда окно пора закрыть вместе с процессом.
    """

    def __init__(self, kind: str, process: "subprocess.Popen | None" = None):
        self.kind = kind
        self.process = process

    def closed(self) -> bool:
        if self.kind == "webview":
            # pywebview блокирует главный поток, поэтому сюда мы попадаем
            # только после закрытия окна — сам вызов open_window вернётся.
            return True
        if self.kind == "edge":
            return bool(self.process is not None and
                        self.process.poll() is not None)
        return False

    def __repr__(self) -> str:  # pragma: no cover — отладка
        return f"WindowHandle(kind={self.kind!r})"


def open_window(url: str, *, browser: bool = False,
                force_native: bool = True,
                text_select: bool = True) -> WindowHandle | None:
    """
    Показать программу в отдельном окне.

    ``browser=True`` — принудительно обычный браузер (флаг ``--browser``).
    ``force_native=False`` — не настаивать на нативном окне: если pywebview
    не встал, просто браузер (режим разработки).
    ``text_select`` — разрешить выделять/копировать текст в нативном окне
    (логи, таблицы). В обычном браузере это работает само.

    Возвращает handle окна или None, если ничего не открылось.
    """
    if browser:
        return WindowHandle("browser") if open_browser(url) else None

    if sys.platform.startswith("win"):
        if pywebview_available():
            if open_pywebview(url, text_select=text_select):
                return WindowHandle("webview")
        proc = open_app_window(url)
        if proc is not None:
            return WindowHandle("edge", proc)

    # Linux/macOS и запасной путь: pywebview тоже умеет (GTK/Qt), но без
    # дисплея это падает — тогда просто браузер.
    if pywebview_available():
        try:
            if open_pywebview(url, text_select=text_select):
                return WindowHandle("webview")
        except Exception:  # noqa: BLE001
            log.info("нативное окно не поднялось: %s", _pywebview_import_error())

    if force_native and sys.platform.startswith("win"):
        # на Windows обязаны показать хоть что-то
        if open_browser(url):
            return WindowHandle("browser")
        return None
    return WindowHandle("browser") if open_browser(url) else None


def wait_for_server(server, timeout: float = 30.0) -> bool:
    """Дождаться, пока uvicorn начнёт слушать. Возвращает успех."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if getattr(server, "started", False):
            return True
        time.sleep(0.2)
    return False
