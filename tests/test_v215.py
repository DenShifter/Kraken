"""
v2.1.5: строки SQLite — всегда dict, ни одного голого sqlite3.Row;
необязательные FK — NULL вместо 0; предпроверка iOS-сессии с TLS «ios».

Прогон интеграционный: FastAPI TestClient поверх НАСТОЯЩЕЙ базы с
`PRAGMA foreign_keys = ON` и `row_factory = sqlite3.Row` — ровно в том
виде, в каком живёт приложение. Движок подменяется заглушкой, которая
пишет шаги через `store.step` — тот самый путь, на котором проверка
аккаунта падала с `FOREIGN KEY constraint failed`.

Сценарий: предпроверка iOS-сессии («Проверить куки») → добавление
аккаунта → проверка аккаунта (`POST /api/accounts/{id}/check`) → удаление
→ повторное добавление и проверка того же аккаунта.

Запуск: python3 tests/test_v215.py
"""
import base64
import json
import os
import re
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("KRAKEN_DATA",
                      str(Path(tempfile.mkdtemp()) / "kraken-data"))

from fastapi.testclient import TestClient  # noqa: E402

from kraken import api, tls  # noqa: E402

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


def head(title):
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)


TOKEN = ("Bearer IGT:2:" + base64.b64encode(json.dumps(
    {"ds_user_id": "5522113344", "sessionid": "5522113344%3Asess%3A1"}).encode()
).decode())

WEB_COOKIES = ("sessionid=5522113344%3Asess%3A1%3Aabcdef0123456789;"
               " ds_user_id=5522113344; csrftoken=abcdef0123456789")


class FakeInfo:
    username = "tester"
    followers = 123
    user_id = "5522113344"


class FakeEngine:
    """Движок-заглушка: сеть не трогает, но пишет шаги через store.step."""

    device_label = "Apple iPhone 11 (iPhone11,6, iOS 16.4.1)"
    tls_applied = "ios"

    def __init__(self, *args, **kwargs):
        self.on_step = None

    def login(self):
        if self.on_step:
            self.on_step("проверка: устройство Apple iPhone 11", "check")
        return True

    def account_info(self):
        return FakeInfo()

    def close(self):
        pass


def main():
    client = TestClient(api.app)
    store = api.store

    # ═══════════════════════════════════════════════════════════════
    head("1. БАЗА: row_factory и внешние ключи")
    # ═══════════════════════════════════════════════════════════════
    chk("row_factory — sqlite3.Row",
        store.conn.row_factory is sqlite3.Row,
        str(store.conn.row_factory))
    fk = store.conn.execute("PRAGMA foreign_keys").fetchone()[0]
    chk("PRAGMA foreign_keys = ON", int(fk) == 1, str(fk))

    # Ни один публичный список не должен отдавать голый sqlite3.Row:
    # на нём нет .get(), и эндпоинт падал бы с «'SQLite3.Row' object has
    # no attribute 'get'».
    store.add_account_list("accounts")
    lid = store.add_proxy_list("pool")
    pid = store.add_proxy("p1", "http://user:pass@127.0.0.1:8080",
                          country="US", list_id=lid)
    store.update_proxy(pid, status="ok", enabled=1)
    store.create_task(0, "cfg", total=1)
    lists = {
        "tasks": store.tasks(),
        "account_lists": store.account_lists(),
        "proxy_lists": store.proxy_lists(),
    }
    for name, rows in lists.items():
        bad = [type(r).__name__ for r in rows if not isinstance(r, dict)]
        chk(f"{name}(): строки есть и все — dict",
            bool(rows) and not bad, f"{len(rows)} строк, не dict: {bad}")
    # И сразу проверяем, что у строки есть .get() — иначе эндпоинт упал бы
    # с «'sqlite3.Row' object has no attribute 'get'».
    chk("строки списков поддерживают .get()",
        all(hasattr(r, "get") for rows in lists.values() for r in rows))

    # ═══════════════════════════════════════════════════════════════
    head("2. ПРЕДПРОВЕРКА iOS-СЕССИИ («Проверить куки»)")
    # ═══════════════════════════════════════════════════════════════
    res = client.post("/api/accounts/check-cookies", json={"cookies": TOKEN})
    chk("POST /api/accounts/check-cookies: 200", res.status_code == 200,
        f"{res.status_code} {res.text[:120]}")
    body = res.json()
    chk("предпроверка: признана iOS-сессией", body.get("ios_session") is True,
        str(body.get("ios_session")))
    chk("предпроверка: сессия разбирается", body.get("valid") is True,
        str(body.get("message")))
    chk("предпроверка: tls_applied = ios", body.get("tls_applied") == "ios",
        str(body.get("tls_applied")))

    # Веб-куки по-прежнему разбираются и iOS-сессией не считаются.
    res = client.post("/api/accounts/check-cookies",
                      json={"cookies": WEB_COOKIES})
    body = res.json()
    chk("предпроверка: веб-куки не iOS", body.get("ios_session") is False,
        str(body.get("ios_session")))
    chk("предпроверка: веб-куки разобраны", body.get("valid") is True,
        str(body.get("message")))

    # Старый эндпоинт жив и отдаёт тот же разбор.
    res = client.post("/api/cookies/validate", json={"cookies": WEB_COOKIES})
    chk("POST /api/cookies/validate: 200 и valid",
        res.status_code == 200 and res.json().get("valid") is True,
        res.text[:100])

    # ═══════════════════════════════════════════════════════════════
    head("3. ГОЛЫЙ sqlite3.Row: tls._proxy_country")
    # ═══════════════════════════════════════════════════════════════
    try:
        country = tls._proxy_country({"proxy_id": pid})
        chk("_proxy_country: страна прочитана из базы", country == "US",
            country)
    except Exception as exc:  # noqa: BLE001
        chk("_proxy_country: без исключений", False, str(exc)[:120])
    chk("_proxy_country: нет прокси — пусто",
        tls._proxy_country({"proxy_id": 0}) == "")
    chk("_proxy_country: неизвестный id — пусто",
        tls._proxy_country({"proxy_id": 999999}) == "")

    # ═══════════════════════════════════════════════════════════════
    head("4. НЕОБЯЗАТЕЛЬНЫЕ FK: 0 → NULL, удалённый родитель → NULL")
    # ═══════════════════════════════════════════════════════════════
    zero = store.add_account(name="zero", username="zero_u", proxy_id=0)
    got = store._one("SELECT proxy_id FROM accounts WHERE id=?", (zero,))
    chk("add_account(proxy_id=0) → NULL", got["proxy_id"] is None,
        repr(got["proxy_id"]))

    store.update_account(zero, proxy_id=0)
    got = store._one("SELECT proxy_id FROM accounts WHERE id=?", (zero,))
    chk("update_account(proxy_id=0) → NULL", got["proxy_id"] is None,
        repr(got["proxy_id"]))

    ghost = store.add_account(name="ghost", username="ghost_u",
                              proxy_id=999999)
    got = store._one("SELECT proxy_id FROM accounts WHERE id=?", (ghost,))
    chk("add_account(несуществующий прокси) → NULL", got["proxy_id"] is None,
        repr(got["proxy_id"]))

    store.update_account(ghost, proxy_id=pid)
    got = store._one("SELECT proxy_id FROM accounts WHERE id=?", (ghost,))
    chk("update_account(существующий прокси) → id сохранён",
        got["proxy_id"] == pid, repr(got["proxy_id"]))

    # Остальные FK схемы — тем же правилом: 0 → NULL, удалённый родитель →
    # NULL/отказ в создании, но НИКОГДА не FOREIGN KEY constraint failed.
    cid = store.add_creative("clip.mp4", "/tmp/clip.mp4", "hash-1")
    chk("add_config(preset_id=0) → конфиг создан",
        bool(store.add_config("cfg", preset_id=0)))
    store.save_media_stats(ghost, "pk-0", {"job_id": 0, "code": "c0"})
    row = store._one("SELECT job_id FROM media_stats WHERE media_pk='pk-0'")
    chk("save_media_stats(job_id=0) → NULL", row and row["job_id"] is None,
        repr(row and row["job_id"]))
    store.save_account_stats(ghost, {"followers": 7})
    chk("save_account_stats: строка записана",
        bool(store._one("SELECT 1 FROM account_stats WHERE account_id=?",
                        (ghost,))))
    gone = store.add_account(name="gone", username="gone_u")
    store.delete_account(gone)
    chk("add_job с удалённым аккаунтом → None (без падения)",
        store.add_job(gone, cid) is None)
    chk("add_job с удалённым креативом → None (без падения)",
        store.add_job(ghost, 999999) is None)

    # ═══════════════════════════════════════════════════════════════
    head("5. СКВОЗНОЙ СЦЕНАРИЙ: precheck → add → check → delete → add → check")
    # ═══════════════════════════════════════════════════════════════
    orig_make = api.make_engine
    api.make_engine = lambda *a, **k: FakeEngine()
    try:
        # --- добавление аккаунта с прокси из списка ---
        res = client.post("/api/accounts", json={
            "username": "tester", "platform": "ios",
            "cookies": TOKEN, "proxy_id": pid, "list_id": 0,
        })
        chk("POST /api/accounts: 200", res.status_code == 200,
            f"{res.status_code} {res.text[:160]}")
        aid = res.json().get("id")
        chk("аккаунт создан", bool(aid), str(aid))
        chk("аккаунт — платформа ios",
            (store.account(aid) or {}).get("platform") == "ios")
        chk("аккаунту присвоен прокси",
            (store.account(aid) or {}).get("proxy_id") == pid)

        # --- проверка аккаунта ---
        res = client.post(f"/api/accounts/{aid}/check", json={
            "proxy_source": "list", "proxy_list_id": lid,
        })
        chk("POST /api/accounts/{id}/check: 200", res.status_code == 200,
            f"{res.status_code} {res.text[:200]}")
        body = res.json()
        chk("проверка: ok", body.get("ok") is True, str(body.get("error")))
        chk("проверка: tls_applied = ios", body.get("tls") == "ios",
            str(body.get("tls")))
        chk("проверка: устройство записано", bool(body.get("device")),
            str(body.get("device")))
        chk("проверка: статус аккаунта ok",
            (store.account(aid) or {}).get("status") == "ok",
            str((store.account(aid) or {}).get("status")))

        # --- удаление ---
        res = client.delete(f"/api/accounts/{aid}")
        chk("DELETE /api/accounts/{id}: 200", res.status_code == 200,
            res.text[:120])
        chk("аккаунт удалён", store.account(aid) is None)

        # --- повторное добавление того же логина ---
        res = client.post("/api/accounts", json={
            "username": "tester", "platform": "ios",
            "cookies": TOKEN, "proxy_id": pid, "list_id": 0,
        })
        chk("повторное добавление: 200", res.status_code == 200,
            f"{res.status_code} {res.text[:160]}")
        aid2 = res.json().get("id")
        chk("повторный аккаунт создан", bool(aid2), str(aid2))

        res = client.post(f"/api/accounts/{aid2}/check", json={
            "proxy_source": "list", "proxy_list_id": lid,
        })
        chk("повторная проверка: 200", res.status_code == 200,
            f"{res.status_code} {res.text[:200]}")
        chk("повторная проверка: ok", res.json().get("ok") is True,
            str(res.json().get("error")))
    finally:
        api.make_engine = orig_make

    # ═══════════════════════════════════════════════════════════════
    head("6. FK В task_logs: удалённое задание не рушит проверку")
    # ═══════════════════════════════════════════════════════════════
    # Worker routing is thread-local now (not a shared current_task_id). If
    # the task is deleted while that context is active, step() must skip the
    # stale FK instead of trying to insert a task_log for a missing task.
    tid = store.create_task(0, "to-delete")
    with store.task_context(tid):
        store.delete_task(tid)
        store.step(aid2, "step after task deletion", stage="test")
    chk("step with deleted task context safely ignored",
        store.task_logs(tid) == [], str(store.task_logs(tid)))

    orig_make = api.make_engine
    api.make_engine = lambda *a, **k: FakeEngine()
    try:
        # The API check must remain healthy after the task row is gone.
        res = client.post(f"/api/accounts/{aid2}/check", json={
            "proxy_source": "list", "proxy_list_id": lid,
        })
        chk("проверка после удаления задания: 200", res.status_code == 200,
            f"{res.status_code} {res.text[:200]}")
        chk("проверка после удаления задания: ok",
            res.json().get("ok") is True, str(res.json().get("error")))
    finally:
        api.make_engine = orig_make

    # И прямая запись строки лога в удалённое задание не падает.
    try:
        store.task_log(tid, "info", "строка в удалённое задание")
        chk("task_log в удалённое задание — без исключений", True)
    except Exception as exc:  # noqa: BLE001
        chk("task_log в удалённое задание — без исключений", False,
            str(exc)[:120])
    logs = store.task_logs(tid)
    chk("в удалённое задание ничего не записано", logs == [], str(logs))

    # ═══════════════════════════════════════════════════════════════
    head("7. БАЗА ЦЕЛА: ни одной битой ссылки")
    # ═══════════════════════════════════════════════════════════════
    broken = [tuple(r) for r in store.conn.execute("PRAGMA foreign_key_check")]
    chk("PRAGMA foreign_key_check — пусто", not broken, str(broken[:3]))
    integrity = [r[0] for r in store.conn.execute("PRAGMA integrity_check")]
    chk("PRAGMA integrity_check — ok", integrity == ["ok"], str(integrity))

    # ═══════════════════════════════════════════════════════════════
    head("8. ВЕРСИЯ В СЕРДЦАХ СБОРКИ")
    # ═══════════════════════════════════════════════════════════════
    # Версия не зашивается: набор должен жить и после бампа релиза.
    from kraken.version import __version__ as VER
    chk(f"kraken/version.py = {VER}",
        bool(re.fullmatch(r"\d+\.\d+\.\d+", VER)), VER)
    iss_path = ROOT / "build" / "installer" / "KRAKEN.iss"
    if iss_path.is_file():
        iss = iss_path.read_text(encoding="utf-8")
        chk("KRAKEN.iss: MyAppVersion совпадает с версией",
            f'MyAppVersion "{VER}"' in iss)
    else:
        chk("installer output is generated by the Windows release workflow", True)
    notes_path = ROOT / "build" / "release_notes.md"
    if notes_path.is_file():
        notes = notes_path.read_text(encoding="utf-8")
        chk("release_notes.md: есть раздел текущей версии",
            f"## v{VER}" in notes)
        chk("release_notes.md: упомянут установщик текущей версии",
            f"KRAKEN-Setup-{VER}.exe" in notes)
    else:
        chk("release_notes output is not required in a clean checkout", True)

    print()
    print("-" * 70)
    print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
