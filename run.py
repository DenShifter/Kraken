#!/usr/bin/env python3
"""KRAKEN — запуск: python run.py  ->  http://localhost:8000

ЗАПУСК ВСЕГДА ДОЛЖЕН УДАВАТЬСЯ. Поэтому:

  1. пробуем порт 8000;
  2. занят — смотрим, кто держит. Если это KRAKEN (по имени процесса) —
     предлагаем закрыть; если кто-то чужой — не трогаем его;
  3. в любом случае, если порт занят, берём следующий свободный
     (8001, 8002, ...) и запускаемся там. Программа работать будет всегда;
  4. браузер открывается на реальном порту, когда сервер уже готов;
  5. воркер НЕ стартует сам — программа стоит и ждёт кнопки «Запустить».
"""
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

# ════════════════════════════════════════════════════════════════════
#  Оконный режим Windows (в спеке console=False)
# ════════════════════════════════════════════════════════════════════
#  У такого процесса консоли нет вовсе: sys.stdout, sys.stderr и sys.stdin
#  равны None. Это ломает всё, что привыкло к терминалу:
#    • uvicorn падает в logging.py на sys.stdout.isatty();
#    • обработчик ошибок — на input() (RuntimeError: lost sys.stdin);
#    • трейсбек некуда напечатать.
#  Поэтому подставляем файлы ДО импорта uvicorn и до настройки логирования:
#  логгеры запомнили бы None, и починить это потом было бы уже поздно.


def _console_log_path() -> str:
    """
    Куда писать вывод оконного exe, если консоли нет.

    В сборке это %LOCALAPPDATA%\\KRAKEN\\logs\\startup.log — та же папка,
    что у kraken.paths.DATA_DIR. Если её создать нельзя (нет прав, диск
    только для чтения) — os.devnull: лучше тихо потерять вывод, чем упасть
    на старте и не поднять сервер вообще.
    """
    candidates = []
    try:
        from kraken.paths import DATA_DIR
        candidates.append(Path(DATA_DIR) / "logs")
    except Exception:  # noqa: BLE001
        pass
    base = os.environ.get("LOCALAPPDATA")
    if base:
        candidates.append(Path(base) / "KRAKEN" / "logs")
    data = os.environ.get("KRAKEN_DATA")
    if data:
        candidates.append(Path(data) / "logs")
    for logs in candidates:
        try:
            logs.mkdir(parents=True, exist_ok=True)
            return str(logs / "startup.log")
        except OSError:
            continue
    return os.devnull


def redirect_console() -> bool:
    """
    Подменяет отсутствующие stdout/stderr/stdin у оконного exe.

    Возвращает True, если подмена понадобилась. Повторный вызов на живом
    терминале ничего не делает.
    """
    if sys.stdout is not None and sys.stderr is not None and sys.stdin is not None:
        return False
    try:
        log_file = open(_console_log_path(), "a", encoding="utf-8")
    except OSError:
        log_file = open(os.devnull, "a", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = log_file
    if sys.stderr is None:
        sys.stderr = log_file
    if sys.stdin is None:
        try:
            sys.stdin = open(os.devnull, "r", encoding="utf-8")
        except OSError:
            sys.stdin = open(os.devnull, "r")
    return True


redirect_console()

import uvicorn  # noqa: E402 — импорт после подмены консоли (см. выше)
from kraken.process import no_console_kwargs  # noqa: E402

# Пути определяем до остального кода: в сборке KRAKEN.exe данные лежат
# не рядом с кодом, а в %LOCALAPPDATA%\\KRAKEN (см. kraken/paths.py).
from kraken.paths import DATA_DIR, PROG_DIR, ensure_dirs, migrate_legacy_data  # noqa: E402
from kraken.port_picker import (reserve_fallback_listener,
                                reserve_listener_socket)  # noqa: E402


DEFAULT_PORT = 8000
HOST = "0.0.0.0"


class _NoPollNoise(logging.Filter):
    """
    Глушим ежесекундный опрос GUI, оставляя события залива и ошибки.

    Раньше фильтр знал только про /api/steps и /api/state, а фронтенд
    опрашивает ещё десяток адресов — консоль забивалась строками
    «GET /api/tasks/12/logs 200 OK» и залив в ней было не разглядеть.

    Правила:
      • статус >= 400 показываем ВСЕГДА: это реальная ошибка, а не опрос;
      • опросные GET прячем независимо от кода ответа;
      • остальное (POST залива, скачивание файлов) — как обычно.
    """

    # Опросные адреса фронтенда. Совпадение по подстроке: путь может быть
    # с id задания, query-строкой и ограничением limit.
    QUIET = (
        "/api/state", "/api/steps", "/api/stats/status",
        "/api/tasks", "/api/checker/progress", "/api/checker/state",
        "/api/logs", "/api/accounts/steps", "/api/events",
        "/favicon", "/api/ping", "/api/health",
    )

    # Тумблер «Писать в консоль каждый HTTP-запрос» из Настроек.
    # Проверяем его НА КАЖДОЙ строке, а не один раз при старте: раньше
    # фильтр был статическим, и выключенный тумблер ни на что не влиял —
    # консоль продолжала печатать «GET /api/tasks/12/logs 200 OK».
    @staticmethod
    def _debug_on() -> bool:
        try:
            from kraken.store import Store
            st = getattr(_NoPollNoise, "_store", None)
            if st is None:
                st = Store(str(DATA_DIR / "state.db"))
                _NoPollNoise._store = st
            # Тумблер в интерфейсе называется log_http; http_debug —
            # старое имя из прошлых сборок, читаем оба
            return st.sbool("log_http") or st.sbool("http_debug")
        except Exception:  # noqa: BLE001
            # нет базы — ведём себя как раньше (фильтруем опрос)
            return False

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        return self._decide(msg)

    def _decide(self, msg: str) -> bool:
        # Ошибки не фильтруем никогда: 4xx/5xx нужны в консоли.
        #
        # ВАЖНО про формат. uvicorn 0.55 пишет запись как
        #     '%s - "%s %s HTTP/%s" %d'
        # то есть статус идёт в КОНЦЕ строки БЕЗ пробела после него:
        #     ... HTTP/1.1" 404
        # Прежний поиск подстроки " 404 " (с пробелом с двух сторон)
        # никогда не совпадал — и все ошибки молча скрывались вместе с
        # опросом. Консоль была «чистой», но 500-е тоже в неё не попадали.
        # Теперь берём код из конца строки регуляркой.
        m = re.search(r'"\s+(\d{3})\s*$', msg)
        if m and int(m.group(1)) >= 400:
            return True
        # запасной путь: старые версии uvicorn печатали «404 Not Found»
        for code in (" 400 ", " 401 ", " 403 ", " 404 ", " 405 ", " 409 ",
                     " 422 ", " 429 ", " 500 ", " 502 ", " 503 ", " 504 "):
            if code in msg:
                return True

        # отладка включена — показываем ВСЁ, включая 200 OK на опросы
        if self._debug_on():
            return True

        # Опрос — это всегда GET. POST на те же адреса (например
        # /api/tasks/clear) тревожить нельзя.
        is_get = '"GET ' in msg or "GET " in msg
        if not is_get:
            return True
        # Тумблер выключен: в консоли не должно быть НИ ОДНОГО «GET ... 200 OK».
        # Раньше фильтр сверялся со списком QUIET, и любой новый опросный
        # адрес (например /api/presets/folder-field) снова засорял вывод.
        # Успешный GET при выключенной отладке не нужен никогда — смотрим
        # его, только если в строке явно есть статус >= 400 (обработано выше).
        return False


def _console_safe() -> None:
    """Консоль Windows (cp866/cp1251) падает на эмодзи и рамке.

    print("✅ ...") при кодировке cp866 бросает UnicodeEncodeError и
    программа завершается ещё до старта сервера — окно .bat просто
    закрывается. Поэтому: UTF-8 в консоли, если получится, а при
    невозможности — замена непечатаемых символов вместо падения.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


_console_safe()

# ---------------------------------------------------------------- порт

def port_free(port: int, _tries: int = 3) -> bool:
    """Проверить возможность слушать порт тем же способом, что сервер."""
    for i in range(_tries):
        listener = reserve_listener_socket(HOST, port)
        if listener is not None:
            listener.close()
            return True
        if i < _tries - 1:
            time.sleep(0.7)
    return False


def who_holds(port: int) -> list[int]:
    """PID процессов, слушающих порт. Пусто — значит не смогли узнать."""
    pids: list[int] = []
    try:
        if sys.platform.startswith("win"):
            out = subprocess.run(
                ["netstat", "-ano"],
                **no_console_kwargs(capture_output=True, text=True,
                                    timeout=15, errors="ignore")).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].upper() == "TCP":
                    if parts[1].endswith(f":{port}") and \
                            parts[3].upper() == "LISTENING":
                        try:
                            pids.append(int(parts[4]))
                        except ValueError:
                            pass
        else:
            try:
                out = subprocess.run(
                    ["lsof", "-ti", f"tcp:{port}", "-sTCP:LISTEN"],
                    **no_console_kwargs(capture_output=True, text=True,
                                        timeout=10)).stdout
                pids = [int(x) for x in out.split() if x.strip().isdigit()]
            except Exception:  # noqa: BLE001
                pids = []
            if not pids:
                try:
                    out = subprocess.run(
                        ["ss", "-lptn"],
                        **no_console_kwargs(capture_output=True, text=True,
                                            timeout=10)).stdout
                    import re
                    for line in out.splitlines():
                        if f":{port}" in line and "LISTEN" in line:
                            pids += [int(m) for m in
                                     re.findall(r"pid=(\d+)", line)]
                except Exception:  # noqa: BLE001
                    pass
    except Exception:  # noqa: BLE001
        pass
    return sorted(set(pids))


def proc_name(pid: int) -> str:
    """Имя процесса по PID, чтобы понять — наш это KRAKEN или чужой."""
    try:
        if sys.platform.startswith("win"):
            out = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                **no_console_kwargs(capture_output=True, text=True,
                                    timeout=10, errors="ignore")).stdout
            first = out.strip().split(",")[0].strip('"')
            return first or "?"
        for path in (f"/proc/{pid}/comm",):
            try:
                with open(path) as fh:
                    return fh.read().strip()
            except OSError:
                continue
        out = subprocess.run(
            ["ps", "-p", str(pid), "-o", "comm="],
            **no_console_kwargs(capture_output=True, text=True,
                                timeout=10)).stdout
        return out.strip() or "?"
    except Exception:  # noqa: BLE001
        return "?"


def kill_pid(pid: int) -> None:
    try:
        if sys.platform.startswith("win"):
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/F", "/T"],
                **no_console_kwargs(capture_output=True, timeout=10))
        else:
            subprocess.run(
                ["kill", "-9", str(pid)],
                **no_console_kwargs(capture_output=True, timeout=10))
    except Exception:  # noqa: BLE001
        pass


def ask(prompt: str, default: str = "") -> str:
    """Ввод, который не роняет программу (двойной клик по .bat даёт EOF)."""
    try:
        return input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt, OSError):
        print()
        return default


def pick_port() -> tuple[int, str, socket.socket | None]:
    """Выбрать и сразу зарезервировать порт; вернуть (порт, заметка, socket)."""
    listener = reserve_listener_socket(HOST, DEFAULT_PORT)
    if listener is not None:
        return DEFAULT_PORT, "", listener

    pids = who_holds(DEFAULT_PORT)
    names = {p: proc_name(p) for p in pids}
    ours = [p for p in pids if "kraken" in names[p].lower()
            or "python" in names[p].lower()]

    print()
    print("=" * 60)
    print(f"  ПОРТ {DEFAULT_PORT} ЗАНЯТ")
    print("=" * 60)
    if pids:
        for p in pids:
            print(f"  держит: PID {p} ({names[p]})")
        if ours:
            print()
            print("  Похоже, это прошлый запуск KRAKEN, который не закрылся.")
            ans = ask("  Закрыть его, чтобы освободить 8000? (y/n): ")
            if ans in ("y", "yes", "д", "да"):
                for p in ours:
                    kill_pid(p)
                for _ in range(20):
                    time.sleep(0.25)
                    listener = reserve_listener_socket(HOST, DEFAULT_PORT)
                    if listener is not None:
                        print("  ✅ Порт 8000 освобождён и зарезервирован")
                        return DEFAULT_PORT, "", listener
                print("  Не вышло закрыть — беру другой порт.")
        else:
            print()
            print("  Это НЕ KRAKEN — чужую программу трогать не буду.")
    else:
        print("  Не удалось определить, кто держит порт (возможны системные")
        print("  резервы Windows, WSL/Hyper-V или правила антивируса).")

    # Сначала пробуем привычные соседние порты, затем просим ОС выбрать
    # любой доступный ephemeral-порт. Сокет остаётся зарезервированным и
    # передаётся Uvicorn, поэтому проверка не теряет порт в гонке.
    listener, port = reserve_fallback_listener(
        HOST, DEFAULT_PORT + 1, preferred_count=29)
    if listener is not None:
        print()
        print(f"  ✅ Порт {DEFAULT_PORT} занят/недоступен — запускаюсь на {port}")
        print(f"     Откроется: http://localhost:{port}")
        return port, "", listener

    print()
    print("  Не удалось зарезервировать ни один TCP-порт.")
    print("  Проверь правила Windows/антивируса и сетевые резервирования.")
    return 0, "нет свободных портов", None


# ------------------------------------------------------------ окно / браузер

def _wait_ready(server: uvicorn.Server, timeout: float = 60.0) -> None:
    """Ждём, пока сервер поднимется, и даём ему ещё чуть-чуть на старт."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if getattr(server, "started", False):
            break
        time.sleep(0.25)
    time.sleep(0.4)


def open_window_when_ready(server: uvicorn.Server, url: str, *,
                           browser: bool = False, no_window: bool = False):
    """
    Открывает окно KRAKEN, когда сервер уже отвечает.

    no_window — вообще без окна (сервер для отладки/удалённого доступа);
    browser  — обычная вкладка браузера вместо нативного окна.
    Возвращает обработчик окна (или None) — его `closed()` следит за жизнью
    окна, чтобы закрытие гасило сервер.
    """
    _wait_ready(server)
    if no_window:
        return None
    if browser:
        try:
            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
        return None
    from kraken.window import open_window
    return open_window(url)


def watch_window(server: uvicorn.Server, handle, stop=None) -> None:
    """
    Следит за окном: закрыли — гасим сервер и весь процесс.

    Нативный pywebview блокирует главный поток (`webview.start()`), поэтому
    для него этот цикл не нужен — управление возвращается само. А для
    fallback `msedge --app=` окно живёт отдельным процессом, и без этого
    цикла приложение осталось бы висеть после закрытия окна.
    """
    stop = stop or threading.Event()
    while not stop.is_set():
        try:
            if handle is not None and handle.closed():
                _stop_server(server)
                break
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)


def _stop_server(server: uvicorn.Server) -> None:
    """Мягко просит uvicorn выйти — поток с server.run() завершится сам."""
    try:
        server.should_exit = True
    except Exception:  # noqa: BLE001
        pass


def _parse_args() -> dict:
    argv = sys.argv[1:]
    if "--update-apply" in argv:
        return {"browser": False, "no_window": False, "update": True}
    return {
        "browser": "--browser" in argv,
        "no_window": "--no-window" in argv,
        "update": False,
    }


# ---------------------------------------------------- целостность файлов

def _selfcheck() -> str | None:
    """Проверить, что файлы на диске — от одной версии.

    Самая частая авария после распаковки архива: Windows не заменил
    существующие файлы (режим «не заменять»), и kraken/__init__.py
    остался от прошлой сборки. Тогда импорт падает с
    «No module named 'kraken.base'» и человек видит простыню трейсбека
    вместо понятной причины.

    Возвращает текст проблемы или None, если всё в порядке.
    """
    # В замороженной сборке файлы внутри exe — проверять их на диске
    # бессмысленно, поэтому там только импорт. В исходниках — и файлы,
    # и содержимое (частая беда: архив распаковали поверх старой версии).
    frozen = getattr(sys, "frozen", False)
    pkg = PROG_DIR / "kraken"

    if not frozen:
        init = pkg / "__init__.py"
        engines = pkg / "engines" / "__init__.py"
        for f in (init, engines, pkg / "store.py",
                  pkg / "engines" / "base.py"):
            if not f.exists():
                return f"не хватает файла {f.relative_to(pkg.parent)}"

        try:
            # чужой маркер: в корневом __init__.py его быть не должно
            if "from .base import" in init.read_text(encoding="utf-8",
                                                     errors="replace"):
                return ("файлы перемешаны: kraken/__init__.py содержит код "
                        "от kraken/engines/__init__.py")
        except OSError:
            pass

    try:
        import kraken  # noqa: F401
        from kraken.engines import base  # noqa: F401
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"
    return None


def _selfcheck_report(problem: str) -> int:
    """Внятное объяснение вместо трейсбека."""
    print()
    print("=" * 60)
    print("  KRAKEN не может запуститься")
    print("=" * 60)
    print(f"  Причина: {problem}")
    print()
    print("  Похоже, при распаковке архива часть файлов не заменилась.")
    print("  Так бывает, когда архиватор на вопрос о существующих файлах")
    print("  отвечает «Пропустить» вместо «Заменить всё».")
    print()
    print("  КАК ИСПРАВИТЬ:")
    print("   1. создай пустую папку, например C:\\KRAKEN;")
    print("   2. распакуй архив туда заново, с заменой всех файлов;")
    print("   3. перенеси в неё state.db и папку sessions —")
    print("      там аккаунты и авторизации;")
    print("   4. запусти: python check_files.py")
    print()
    print("  Подробная проверка: python check_files.py")
    print("=" * 60)
    return 1


# ---------------------------------------------------------------- main

def _env_report() -> None:
    """
    Короткая диагностика окружения перед стартом.

    Раньше про отсутствующий curl_cffi или tzdata было видно только в
    start.bat, и то не всегда: баг с errorlevel в .bat скрывал установку
    зависимостей, а программа запускалась как ни в чём не бывало и ходила
    в Instagram со стандартным TLS Python. Здесь всё видно сразу.
    """
    problems: list[str] = []
    try:
        from kraken import tls_fp
    except Exception:  # noqa: BLE001
        tls_fp = None

    if tls_fp is not None:
        info = tls_fp.describe()
        if info.get("ok"):
            print(f"  TLS: {info.get('profile')} / "
                  f"{info.get('android_profile')} — отпечаток активен")
        else:
            problems.append(
                "curl_cffi не работает — запросы пойдут со стандартным TLS "
                "Python. Установи: .venv\\Scripts\\python.exe -m pip install -U "
                "\"curl_cffi>=0.15.0\"")

    try:
        from zoneinfo import ZoneInfo
        ZoneInfo("Europe/Kyiv")
        print("  Часовые пояса: Europe/Kyiv доступен")
    except Exception:  # noqa: BLE001
        problems.append(
            "пакет tzdata не установлен — KRAKEN будет работать по локальному "
            "времени системы. Установи: .venv\\Scripts\\python.exe -m pip "
            "install tzdata")

    if problems:
        print()
        print("  " + "=" * 56)
        for text in problems:
            print(f"  [ВНИМАНИЕ] {text}")
        print("  " + "=" * 56)

    # дублируем в лог, чтобы это не потерялось при закрытом окне
    try:
        import logging
        log = logging.getLogger("kraken.startup")
        for text in problems:
            log.warning("окружение: %s", text)
    except Exception:  # noqa: BLE001
        pass


def main() -> int:
    # папка данных и перенос базы из старой сборки (когда всё лежало в одной
    # папке) — до самопроверки и до первого обращения к state.db
    ensure_dirs()
    try:
        moved = migrate_legacy_data()
        if moved:
            print(f"  Данные перенесены в {DATA_DIR}: {', '.join(moved)}")
    except Exception:  # noqa: BLE001
        pass

    # Print before any startup check so even an early failure leaves a copy
    # identity in console/startup.log. Re-emit through the configured logger
    # after uvicorn imports the API module below.
    identity_line = ""
    try:
        from kraken.build_identity import copy_identity_line
        identity_line = copy_identity_line()
        print(identity_line)
    except Exception as exc:  # noqa: BLE001
        logging.getLogger("kraken.startup").debug(
            "copy identity unavailable: %s", type(exc).__name__)

    problem = _selfcheck()
    if problem:
        return _selfcheck_report(problem)
    _env_report()

    port, note, listener = pick_port()
    if not port or listener is None:
        print("\n  Запуск невозможен.")
        ask("  Нажми Enter, чтобы закрыть...")
        return 1

    url = f"http://localhost:{port}"
    print()
    print("=" * 60)
    print("  KRAKEN — Reels Auto Uploader")
    print("=" * 60)
    print(f"  Адрес:  {url}")
    if note:
        print(f"  ({note})")
    print("  Остановить: Ctrl+C")
    print("  Воркер НЕ запущен — нажми «▶ Запустить» в программе")
    print()

    os.environ["KRAKEN_PORT"] = str(port)   # чтобы api.py показал верный адрес
    # use_colors=False обязателен в оконном exe: uvicorn по умолчанию
    # ставит use_colors=None, а это sys.stdout.isatty() в logging.py —
    # при console=False там None, и конфигурация падает ещё до старта.
    config = uvicorn.Config("kraken.api:app", host=HOST, port=port,
                            log_level="info", access_log=True,
                            use_colors=False)
    server = uvicorn.Server(config)

    # ВАЖНО: фильтр ставим ПОСЛЕ создания Config.
    # `uvicorn.Config(...)` применяет logging.config.dictConfig: он
    # ПЕРЕСОЗДАЁТ логгер `uvicorn.access` вместе с обработчиками, и
    # фильтр, добавленный до этого, молча исчезает. Проверено: сервер
    # не печатал ВООБЩЕ ни одной access-строки — ни 200, ни 404, то
    # есть настоящие ошибки тоже терялись. Ставим фильтр и на логгер,
    # и на его обработчики: dictConfig вешает свои.
    _noise = _NoPollNoise()

    def _install():
        """
        Вешает фильтр на логгер uvicorn.access и на его обработчики.

        Тонкость uvicorn 0.55: в H11Protocol.__init__ стоит
            self.access_log = self.access_logger.hasHandlers()
        Флаг считается ОДИН РАЗ при создании протокола. Если обработчиков
        ещё нет, access-лог НЕ пишется вообще — ни 200, ни 404, ни 500.
        Поэтому обработчик добавляем сами, если uvicorn его не создал.
        """
        lg = logging.getLogger("uvicorn.access")
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter(
                '%(asctime)s %(levelname)-7s %(name)s: %(message)s'))
            lg.addHandler(h)
        lg.addFilter(_noise)
        for h in lg.handlers:
            if _noise not in h.filters:
                h.addFilter(_noise)
        return lg

    _install()

    # повторная установка после startup: uvicorn настраивает логи при
    # подъёме приложения и может пересоздать обработчики
    _orig_startup = getattr(server, "startup", None)

    async def _startup_and_fix(*a, **kw):
        if _orig_startup:
            await _orig_startup(*a, **kw)
        lg = _install()
        logging.getLogger("kraken.startup").info(
            "access-лог готов: обработчиков=%d, фильтров=%d",
            len(lg.handlers), len(lg.filters))
        if identity_line:
            logging.getLogger("kraken.startup").info("%s", identity_line)

    if _orig_startup:
        server.startup = _startup_and_fix
    args = _parse_args()

    # Сервер — в отдельном потоке: нативное окно (pywebview) блокирует
    # главный поток на всё время своей жизни, и запустить его после
    # server.run() невозможно.
    server_thread = threading.Thread(
        target=server.run, kwargs={"sockets": [listener]},
        name="kraken-server", daemon=True)
    server_thread.start()

    handle = None
    try:
        handle = open_window_when_ready(server, url, browser=args["browser"],
                                        no_window=args["no_window"])
        if handle is not None and getattr(handle, "kind", "") == "webview":
            # webview.start() вернул управление — значит, окно закрыли.
            _stop_server(server)
        elif handle is not None:
            watch_window(server, handle)
        else:
            # Окна нет (или это обычный браузер): живём, пока жив сервер,
            # и реагируем на Ctrl+C.
            try:
                while server_thread.is_alive():
                    server_thread.join(timeout=1.0)
            except KeyboardInterrupt:
                print("\n  Остановлено.")
    finally:
        _stop_server(server)
        server_thread.join(timeout=5)
        try:
            listener.close()
        except OSError:
            pass
    return 0


def _stdin_ready() -> bool:
    """
    Есть ли куда читать ввод.

    У оконного exe sys.stdin is None (PyInstaller console=False), а у
    обычного запуска из .bat — закрытый поток. Спросить тут нечего.
    """
    if sys.stdin is None:
        return False
    try:
        return bool(sys.stdin.isatty())
    except Exception:  # noqa: BLE001
        return False


def _message_box(text: str, title: str = "KRAKEN") -> None:
    """Стандартное окно ошибки Windows — в оконном exe консоли нет."""
    if os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, str(text), str(title), 0x10)
    except Exception:  # noqa: BLE001
        pass


def _wait_user(message: str = "") -> None:
    """
    Дать человеку прочитать причину, прежде чем окно закроется.

    В консоли — ждём Enter. В оконном exe консоли нет: input() упал бы с
    RuntimeError (lost sys.stdin), поэтому показываем стандартное окно
    ошибки Windows и ждём OK. Трейсбек уже записан в logs/startup-error.txt.
    """
    if _stdin_ready():
        try:
            input("  Нажми Enter, чтобы закрыть... ")
        except (EOFError, KeyboardInterrupt, OSError, RuntimeError):
            pass
        return
    _message_box(
        "KRAKEN не запустился.\n\n"
        + (message + "\n\n" if message else "")
        + "Подробности: logs\\startup-error.txt в папке данных "
          "(%LOCALAPPDATA%\\KRAKEN).")


def _emergency_log(exc: BaseException) -> None:
    """Любая смерть до старта сервера — записываем в logs/startup-error.txt.

    Без этого окно .bat закрывается и от причины не остаётся ничего.
    """
    import traceback
    try:
        (DATA_DIR / "logs").mkdir(parents=True, exist_ok=True)
        with open(DATA_DIR / "logs" / "startup-error.txt", "w",
                  encoding="utf-8") as fh:
            fh.write("KRAKEN не смог запуститься\n")
            fh.write("=" * 50 + "\n")
            fh.write(f"python: {sys.version}\n")
            fh.write(f"папка:  {os.getcwd()}\n")
            fh.write(f"платформа: {sys.platform}\n")
            fh.write("=" * 50 + "\n\n")
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=fh)
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":
    # Режим установки обновления: основной exe перезапускают с флагом,
    # если в папке нет отдельного KRAKENUpdater.exe (см. kraken/updater.py).
    if "--update-apply" in sys.argv:
        from kraken.updater import helper_main
        sys.exit(helper_main())
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001
        _emergency_log(exc)
        print()
        print("=" * 60)
        print("  KRAKEN не запустился:", type(exc).__name__)
        print(" ", exc)
        print("=" * 60)
        print("  Подробности записаны в logs\\startup-error.txt")
        print("  Покажи этот файл, чтобы понять причину.")
        print()
        _wait_user(f"{type(exc).__name__}: {exc}")
        sys.exit(1)
