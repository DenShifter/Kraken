"""
KRAKEN · вход через ВИДИМЫЙ браузер.

Зачем: приватный API не имеет окна — это HTTP-запросы, и если Instagram
упёрся в 2FA/челлендж, ты видишь только сухие строки в логе. Здесь открывается
настоящее окно Chromium: видно каждый шаг, можно руками ввести код, пройти
челлендж, нажать «Доверять устройству». После входа программа снимает куки
и передаёт их API-движку — дальше залив идёт быстрый, без браузера.

Запуск: нужен `playwright install chromium`.
"""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

log = logging.getLogger("kraken.browser_login")

# что считаем признаком успешного входа
LOGIN_COOKIE = "sessionid"
IG_URL = "https://www.instagram.com/"
LOGIN_URL = "https://www.instagram.com/accounts/login/"

_sessions: dict[int, dict] = {}
_lock = threading.RLock()


class BrowserLoginError(Exception):
    pass


def _pw():
    try:
        from playwright.sync_api import sync_playwright
        return sync_playwright
    except ImportError as exc:
        raise BrowserLoginError(
            "не установлен playwright. Выполни: pip install playwright "
            "&& playwright install chromium") from exc


def _proxy_cfg(dsn: str | None) -> dict | None:
    """socks5://user:pass@host:port -> конфиг Playwright."""
    if not dsn:
        return None
    from urllib.parse import urlparse
    if "://" not in dsn:
        dsn = "http://" + dsn
    u = urlparse(dsn)
    if not u.hostname or not u.port:
        return None
    cfg = {"server": f"{u.scheme}://{u.hostname}:{u.port}"}
    if u.username:
        cfg["username"] = u.username
    if u.password:
        cfg["password"] = u.password
    return cfg


def status(account_id: int) -> dict:
    with _lock:
        s = _sessions.get(account_id)
        return dict(s) if s else {"state": "idle"}


def cancel(account_id: int) -> None:
    with _lock:
        s = _sessions.get(account_id)
        if s:
            s["cancel"] = True


def _set(account_id: int, **kw) -> None:
    with _lock:
        cur = _sessions.setdefault(account_id, {})
        cur.update(kw)
        cur["updated_at"] = time.time()


def login(account_id: int, username: str, password: str = "",
          proxy_dsn: str | None = None, *, headless: bool = False,
          timeout: int = 300, profile_dir: Path | None = None,
          autofill: bool = True, on_step=None) -> dict:
    """
    Открывает окно браузера и ждёт, пока пользователь войдёт.
    Возвращает {"ok": True, "cookies": [...], "sessionid": ..., "user_id": ...}.
    """
    def step(msg: str, level: str = "info") -> None:
        log.info("[%s] %s", username, msg)
        _set(account_id, message=msg, level=level)
        if on_step:
            try:
                on_step(msg, "browser", level)
            except Exception:  # noqa: BLE001
                pass

    with _lock:
        existing = _sessions.get(account_id)
        if existing and existing.get("state") == "running":
            raise BrowserLoginError("окно уже открыто для этого аккаунта")
        _sessions[account_id] = {"state": "running", "cancel": False,
                                 "message": "запускаю браузер",
                                 "started_at": time.time()}

    sync_playwright = _pw()
    pw = browser = ctx = None
    try:
        step("запускаю Chromium" + (" (скрыто)" if headless else " — окно сейчас откроется"))
        pw = sync_playwright().start()
        args = ["--disable-blink-features=AutomationControlled",
                "--no-first-run", "--no-default-browser-check"]
        proxy = _proxy_cfg(proxy_dsn)
        if proxy:
            step(f"прокси: {proxy['server']}")

        if profile_dir:
            profile_dir = Path(profile_dir)
            profile_dir.mkdir(parents=True, exist_ok=True)
            ctx = pw.chromium.launch_persistent_context(
                str(profile_dir), headless=headless, args=args,
                proxy=proxy, viewport={"width": 1280, "height": 900},
                locale="ru-RU")
            browser = None
            step(f"профиль браузера: {profile_dir.name}")
        else:
            browser = pw.chromium.launch(headless=headless, args=args, proxy=proxy)
            ctx = browser.new_context(viewport={"width": 1280, "height": 900},
                                      locale="ru-RU")

        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        step("открываю instagram.com")
        page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=60000)

        # закрываем баннер куки, если вылез
        for text in ("Разрешить все cookie", "Allow all cookies",
                     "Только необходимые cookie", "Decline optional cookies"):
            try:
                btn = page.get_by_role("button", name=text).first
                if btn.is_visible(timeout=1500):
                    btn.click()
                    step("закрыл баннер cookie")
                    break
            except Exception:  # noqa: BLE001
                continue

        if autofill and username and password:
            try:
                u = page.locator('input[name="username"], input[name="email"]').first
                p = page.locator('input[name="password"], input[name="pass"]').first
                if u.is_visible(timeout=8000):
                    step("подставляю логин и пароль")
                    u.fill(username)
                    time.sleep(0.6)
                    p.fill(password)
                    time.sleep(0.6)
                    page.locator('button[type="submit"]').first.click()
                    step("отправил форму — если нужен код 2FA, введи его в окне")
            except Exception as exc:  # noqa: BLE001
                step(f"автозаполнение не сработало ({str(exc)[:60]}) — "
                     "войди руками в окне", "warn")
        else:
            step("войди в аккаунт в открывшемся окне")

        step("жду входа в окне браузера — код 2FA и челлендж решай там же")
        deadline = time.time() + timeout
        last_hint = 0.0
        while time.time() < deadline:
            if status(account_id).get("cancel"):
                raise BrowserLoginError("отменено пользователем")

            cookies = ctx.cookies()
            sid = next((c["value"] for c in cookies
                        if c["name"] == LOGIN_COOKIE and c.get("value")), "")
            if sid and len(sid) > 20:
                uid = next((c["value"] for c in cookies
                            if c["name"] == "ds_user_id"), "")
                step(f"✅ вход обнаружен, снимаю куки ({len(cookies)} шт)")
                jar = [{"name": c["name"], "value": c["value"],
                        "domain": c.get("domain", ""), "path": c.get("path", "/")}
                       for c in cookies
                       if "instagram.com" in (c.get("domain") or "")
                       or "facebook.com" in (c.get("domain") or "")]
                _set(account_id, state="done", ok=True)
                return {"ok": True, "cookies": jar, "sessionid": sid,
                        "user_id": uid, "count": len(jar)}

            # подсказки, что происходит на странице
            if time.time() - last_hint > 20:
                last_hint = time.time()
                try:
                    url = page.url
                    if "challenge" in url:
                        step("на странице челлендж — пройди проверку в окне", "warn")
                    elif "two_factor" in url or "two_step" in url:
                        step("Instagram просит код 2FA — введи его в окне", "warn")
                    else:
                        left = int(deadline - time.time())
                        step(f"жду входа… осталось {left}с")
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(2)

        raise BrowserLoginError(
            f"за {timeout}с вход не завершён. Окно закрываю. "
            "Попробуй снова и войди до конца.")

    except BrowserLoginError as exc:
        _set(account_id, state="error", ok=False, message=str(exc))
        raise
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        if "Executable doesn't exist" in msg or "playwright install" in msg:
            msg = ("браузер не скачан. Выполни: playwright install chromium")
        _set(account_id, state="error", ok=False, message=msg)
        raise BrowserLoginError(msg) from exc
    finally:
        for obj, name in ((ctx, "context"), (browser, "browser")):
            try:
                if obj:
                    obj.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            if pw:
                pw.stop()
        except Exception:  # noqa: BLE001
            pass
        with _lock:
            s = _sessions.get(account_id, {})
            if s.get("state") == "running":
                s["state"] = "closed"
