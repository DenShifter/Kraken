"""
v2.1.3: очистка файлов сессии, подробные HTTP/TLS-логи, iOS-заголовки,
остановка пачки на login_required и выделение текста в окне.

Набор проверяет именно поведение, а не текст исходников, где это возможно:
  • файлы сессии реально удаляются при удалении аккаунта/списка и при
    смене сессии (и НЕ удаляются у других аккаунтов);
  • подробный лог не содержит секретов и пароля прокси;
  • signed_body приходит URL-кодированным (как у instagrapi);
  • заголовки состояния из дампа попадают в X-MID / ig-u-* / Bloks;
  • login_required останавливает задачу и ставит «Сессия истекла»,
    не пытаясь перелогиниться.

Запуск: python3 tests/test_v213.py
"""
import base64
import json
import os
import sys
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
# база и сессии — во временной папке, до импорта пакета
os.environ.setdefault("KRAKEN_DATA",
                      str(Path(tempfile.mkdtemp()) / "kraken-data"))

from kraken import api, http_log, session_files, tls  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.worker import Runner  # noqa: E402

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


def src(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def dump_session_block(**extra):
    """Минимальный iOS-дамп: токен + session + app (bloks) + device."""
    token = "Bearer IGT:2:" + base64.b64encode(json.dumps(
        {"ds_user_id": extra.pop("ds_user_id", "5522113344"),
         "sessionid": "sess-abc"}).encode()).decode()
    app = {"app_id": "124024574287414", "version": "456.0.0.36.62",
           "build_number": "1114925422", "bloks_version": "BLOKS-TEST"}
    app.update(extra.pop("app", {}))
    meta = {"ds_user_id": extra.pop("ds_user_id", "5522113344"),
            "mid": "Xk9pQwABAAH8zYvN", "www_claim": "hmac.AR2XyZ",
            "rur": "RVA\\,5522113344\\,1733400000\\,0\\,true\\,0000"}
    meta.update(extra.pop("session", {}))
    dev = {"device_id": "DEV-1", "phone_id": "PH-1", "guid": "GUID-1",
           "model": "iPhone11,6", "ios_version": "16.4.1"}
    dev.update(extra.pop("device", {}))
    return {
        "token": token,
        "ios_device_json": json.dumps(dev),
        "ios_ua_json": json.dumps({"device_model": "iPhone11,6",
                                   "os_version": "16.4.1"}),
        "ios_app_json": json.dumps(app),
        "ios_meta_json": json.dumps(meta),
    }


def body(**kw):
    base = dict(name="", username="user1", password="", cookies="",
                totp_secret="", auth_mode="cookies", engine="api",
                enabled=1, proxy_id=None, batch_size=0, rotate_proxy=1,
                hashtags="", note="", platform="ios", list_id=0)
    base.update(kw)
    return types.SimpleNamespace(**base)


def make_account(store, login="user1", name=None, **fields):
    name = name or login
    return store.add_account(name=name, username=login, **fields)


def write_session(data_root, login, name=None, extra=None):
    """Положить session.json + device.json в папку сессии аккаунта."""
    name = name or login
    d = Path(data_root) / "sessions" / name
    d.mkdir(parents=True, exist_ok=True)
    payload = {"authorization": "Bearer IGT:2:abc",
               "user_agent": "Instagram 456.0.0.36.62 (iPhone11,6; iOS 16.4.1)",
               "uuids": {"device_id": "DEV-1"}}
    if extra:
        payload.update(extra)
    (d / "session.json").write_text(json.dumps(payload), encoding="utf-8")
    (d / "device.json").write_text(json.dumps({"model": "iPhone11,6"}),
                                   encoding="utf-8")
    return d


# ═══════════════════════════════════════════════════════════════

# Keep this legacy audit executable only when run directly.
def main():
    print("=" * 70)
    print("1. ОЧИСТКА ФАЙЛОВ СЕССИИ: удаление аккаунта и списка")
    print("=" * 70)

    data = api.DATA_DIR
    root = data / "sessions"
    root.mkdir(parents=True, exist_ok=True)
    d1 = write_session(data, "user1")
    d2 = write_session(data, "user2")
    (root / "user1" / "notes.md").write_text("не трогать", encoding="utf-8")

    st = api.store
    a1 = make_account(st, "user1")
    a2 = make_account(st, "user2")

    removed = session_files.purge_account_sessions(st.account(a1))
    chk("purge: session.json и device.json удалены",
        not (d1 / "session.json").exists() and not (d1 / "device.json").exists(),
        str([p.name for p in removed]))
    chk("purge: чужой аккаунт не тронут",
        (d2 / "session.json").exists() and (d2 / "device.json").exists())
    chk("purge: папка аккаунта с посторонним файлом осталась",
        d1.is_dir() and (d1 / "notes.md").exists())

    write_session(data, "user2")
    before = (d2 / "session.json").read_text(encoding="utf-8")
    st.delete_account(a2)
    chk("delete_account: файлы сессии удалены",
        not (d2 / "session.json").exists() and not (d2 / "device.json").exists())
    chk("delete_account: аккаунт исчез из базы", st.account(a2) is None)

    # список
    lid = st.add_account_list("тест")
    la = st.add_account(name="user1", username="user1", list_id=lid)
    write_session(data, "user1")
    st.delete_account_list(lid)
    chk("delete_account_list: файлы сессии аккаунтов списка удалены",
        not (root / "user1" / "session.json").exists())
    chk("delete_account_list: аккаунт и список удалены",
        st.account(la) is None and st.account_list(lid) is None)

    # поиск по ds_user_id и регистронезависимому логину
    d3 = write_session(data, "MixedCase")
    acc3 = {"username": "mixedcase", "name": "mixedcase",
            "ds_user_id": "5522113344", "id": 999}
    removed = session_files.purge_account_sessions(acc3)
    chk("purge: поиск без регистра + по ds_user_id",
        not (d3 / "session.json").exists(), str([p.name for p in removed]))

    # не удаляем лишнее: короткие ключи отбрасываются
    d4 = root / "keepme"
    d4.mkdir(parents=True, exist_ok=True)
    (d4 / "session.json").write_text('{"ds_user_id": "42"}', encoding="utf-8")
    session_files.purge_account_sessions({"username": "ab", "id": 7})
    chk("purge: короткие ключи не удаляют чужие сессии",
        (d4 / "session.json").exists())
    import shutil
    shutil.rmtree(d4, ignore_errors=True)

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("2. ОЧИСТКА КЭША ПРИ ДОБАВЛЕНИИ / ПРАВКЕ / СБРОСЕ")
    print("=" * 70)

    d5 = write_session(data, "dupuser")
    b = body(username="dupuser", cookies="Bearer IGT:2:" + base64.b64encode(
        json.dumps({"ds_user_id": "1", "sessionid": "x"}).encode()).decode())
    api.add_account(b)
    chk("POST /api/accounts: старая сессия подчищена при новом iOS-токене",
        not (d5 / "session.json").exists())

    # повторный импорт того же логина
    d6 = write_session(data, "dupuser")
    b2 = body(username="dupuser", cookies="Bearer IGT:2:" + base64.b64encode(
        json.dumps({"ds_user_id": "1", "sessionid": "x"}).encode()).decode())
    api.add_account(b2)
    chk("POST /api/accounts: повторный импорт логина чистит кэш",
        not (d6 / "session.json").exists())

    # PUT с новой сессией
    acc = st.account_in_list(0, "dupuser")
    d7 = write_session(data, "dupuser")
    api.update_account(acc["id"], api.AccountPatch(username="dupuser", cookies=""))
    # пустые куки = «не менять» → кэш НЕ чистим
    chk("PUT: пустые куки не чистят кэш", (d7 / "session.json").exists())

    d8 = write_session(data, "dupuser")
    api.update_account(acc["id"], api.AccountPatch(
        username="dupuser",
        cookies="Bearer IGT:2:" + base64.b64encode(
            json.dumps({"ds_user_id": "2", "sessionid": "y"}).encode()).decode()))
    chk("PUT: новая iOS-сессия кладётся в ios_token и чистит кэш",
        not (d8 / "session.json").exists()
        and st.account(acc["id"]).get("ios_token"))

    # PUT со сменой логина
    d9 = write_session(data, "dupuser")
    api.update_account(acc["id"], api.AccountPatch(username="renamed"))
    chk("PUT: смена логина чистит кэш старого логина",
        not (d9 / "session.json").exists())

    # reset-session
    d10 = write_session(data, "renamed")
    r = api.reset_session(acc["id"])
    chk("reset-session: файлы удалены", not (d10 / "session.json").exists()
        and r.get("removed", 0) >= 1, str(r))
    row = st.account(acc["id"])
    chk("reset-session: статус «Не проверен»",
        row.get("status") in ("new", ""), str(row.get("status")))

    # куки-эндпоинт для iOS-аккаунта
    d11 = write_session(data, "renamed")
    api.set_cookies(acc["id"], types.SimpleNamespace(cookies="Bearer IGT:2:"
        + base64.b64encode(json.dumps({"ds_user_id": "3",
                                       "sessionid": "z"}).encode()).decode()))
    chk("POST /cookies: iOS-сессия кладётся в ios_token и чистит кэш",
        not (d11 / "session.json").exists()
        and st.account(acc["id"]).get("ios_token"))
    chk("POST /cookies: веб-куки у iOS-аккаунта не сохраняются",
        not (st.account(acc["id"]).get("cookies") or ""))

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("3. ПОДРОБНЫЕ HTTP/TLS-ЛОГИ")
    print("=" * 70)

    http_log.set_enabled(False)
    chk("подробные логи по умолчанию выключены", not http_log.is_enabled())
    chk("выключенный лог ничего не пишет", http_log.record(
        "GET", "https://i.instagram.com/x/", status=200) == "")

    http_log.set_enabled(True)
    line = http_log.record(
        "POST", "https://i.instagram.com/api/v1/media/configure_to_clips/",
        proxy="http://user:pa55@185.194.63.10:8080", status=403,
        headers={"X-IG-App-ID": "124024574287414",
                 "Authorization": "Bearer IGT:2:SECRET",
                 "Cookie": "sessionid=SECRET",
                 "Content-Type": "application/json",
                 "X-MID": "MID-1"},
        body='{"message":"login_required"}')
    chk("лог содержит метод и адрес", "POST" in line and "configure_to_clips" in line)
    chk("лог содержит прокси без пароля",
        "185.194.63.10:8080" in line and "pa55" not in line, line[:120])
    chk("лог содержит статус", "HTTP 403" in line)
    chk("лог содержит тело ответа", "login_required" in line)
    chk("секреты не попадают в лог",
        "SECRET" not in line and "sessionid" not in line)
    chk("посторонний заголовок не попадает в лог", "Cookie" not in line)
    http_log.set_enabled(False)

    # настройка прокачивается в модуль
    st.set_setting("log_http_detail", "1")
    api.save_settings(types.SimpleNamespace(
        values={"log_http_detail": "1"}))
    chk("тумблер настройки включает подробные логи", http_log.is_enabled())
    api.save_settings(types.SimpleNamespace(values={"log_http_detail": "0"}))
    chk("тумблер выключает подробные логи", not http_log.is_enabled())

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("4. iOS-ЗАГОЛОВКИ СОСТОЯНИЯ И ПОДПИСЬ ТЕЛА")
    print("=" * 70)

    fields = dump_session_block()
    acc_ios = dict(id=1, name="huser", username="huser", platform="ios",
                   ios_token=fields["token"],
                   ios_device_json=fields["ios_device_json"],
                   ios_ua_json=fields["ios_ua_json"],
                   ios_app_json=fields["ios_app_json"],
                   ios_meta_json=fields["ios_meta_json"])

    tmp = Path(tempfile.mkdtemp())
    cl = tls.NativeIosClient(tmp / "session.json", acc_ios,
                             proxy="http://u:p@127.0.0.1:8000")
    h = cl.headers
    chk("X-MID из дампа", h.get("X-MID") == "Xk9pQwABAAH8zYvN", str(h.get("X-MID")))
    chk("X-IG-WWW-Claim из дампа", h.get("X-IG-WWW-Claim") == "hmac.AR2XyZ")
    chk("ig-u-ds-user-id из дампа",
        h.get("ig-u-ds-user-id") == "5522113344", str(h.get("ig-u-ds-user-id")))
    chk("ig-u-rur из дампа", "RVA" in str(h.get("ig-u-rur", "")))
    chk("X-Bloks-Version-Id из дампа",
        h.get("X-Bloks-Version-Id") == "BLOKS-TEST", str(h.get("X-Bloks-Version-Id")))
    chk("X-IG-App-ID из дампа",
        h.get("X-IG-App-ID") == "124024574287414")

    # состояние сохраняется в файл сессии и не теряется
    cl._save_state()
    saved = json.loads((tmp / "session.json").read_text(encoding="utf-8"))
    chk("_save_state: X-MID в файле сессии", saved.get("x-mid") == "Xk9pQwABAAH8zYvN")
    chk("_save_state: X-Bloks-Version-Id в файле сессии",
        saved.get("x-bloks-version-id") == "BLOKS-TEST")

    # пустое состояние не затирает живой файл
    cl.headers.pop("Authorization", None)
    cl.uuids.clear()
    cl._save_state()
    saved2 = json.loads((tmp / "session.json").read_text(encoding="utf-8"))
    chk("_save_state: пустое состояние не затирает живой файл",
        bool(saved2.get("authorization")) or bool(saved2.get("uuids")),
        str(sorted(saved2)[:6]))

    # signed_body — URL-кодированный JSON
    cl2 = tls.NativeIosClient(tmp / "session2.json", acc_ios,
                              proxy="http://u:p@127.0.0.1:8000")
    # This check is scoped to signed-form encoding after successful login.
    cl2._kraken_current_user_live = True
    cl2._kraken_current_user_checked_at = tls.time.time()
    captured = {}


    class _Resp:
        status_code = 200
        headers = {}
        text = "{}"
        url = "https://i.instagram.com/"

        def json(self, **kw):
            return {"ok": True}


    class _Private:
        headers = {}
        cookies = types.SimpleNamespace(
            pop=lambda *a, **k: None, set=lambda *a, **k: None,
            get_dict=lambda: {})

        def request(self, method, url, **kw):
            captured["method"] = method
            captured["url"] = url
            captured["data"] = kw.get("data")
            return _Resp()


    cl2.private = _Private()
    cl2._form("/api/v1/media/configure_to_clips/?video=1",
              {"caption": "привет", "upload_id": "123"})
    body_sent = captured.get("data") or ""
    chk("_form: тело начинается с signed_body=SIGNATURE.",
        body_sent.startswith("signed_body=SIGNATURE."), body_sent[:40])
    from urllib.parse import parse_qsl, unquote
    flat = dict(parse_qsl(body_sent, keep_blank_values=True))
    signed = flat.get("signed_body", "")
    raw = signed.split(".", 1)[1] if "." in signed else signed
    parsed = None
    try:
        parsed = json.loads(unquote(raw))
    except Exception:  # noqa: BLE001
        parsed = None
    chk("_form: JSON внутри signed_body разбирается (quote_plus)",
        isinstance(parsed, dict) and parsed.get("caption") == "привет",
        str(parsed)[:60])
    wire = body_sent.split("signed_body=SIGNATURE.", 1)[1]
    chk("_form: спецсимволы тела закодированы",
        "{" not in wire and "%7B" in wire, wire[:40])

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("5. login_required: пачка останавливается, перелогина нет")
    print("=" * 70)

    src_api = src("kraken/engines/api_engine.py")
    chk("upload(): SESSION не перелогинивается",
        "сессия истекла (login_required)" in src_api
        and "self.login()" not in src_api.split(
            "if last_err.kind == ErrorKind.SESSION:")[1][:900])

    src_w = src("kraken/worker.py")
    chk("worker: есть ветка ErrorKind.SESSION",
        "if ekind == ErrorKind.SESSION:" in src_w)
    chk("worker: статус «Сессия истекла (login_required)»",
        "Сессия истекла (login_required)" in src_w)
    chk("batch: stopped берётся из нормализованного ErrorKind.value",
        "stopped = classified.kind.value" in src_w
        and "ErrorKind.BANNED" in src_w)
    ios_src2 = Path("kraken/ios_session.py").read_text(encoding="utf-8")
    chk("state_headers_from_dump не читает ios_meta_json напрямую",
        "meta.get(" not in ios_src2.split("def state_headers_from_dump")[1])
    batch_stop_branch = src_w.split(
        "if classified.kind in (", 1)[1].split("):", 1)[0]
    chk("пачка прерывается и на SESSION",
        "ErrorKind.CHALLENGE" in batch_stop_branch
        and "ErrorKind.SESSION" in batch_stop_branch)

    # поведение: _handle_error на SESSION
    class _FakeStore:
        def __init__(self):
            self.status = None
            self.detail = ""
            self.logs = []
            self.jobs = {}
            self.steps = []

        def finish_job(self, jid, status, error="", engine="", **kw):
            self.jobs[jid] = status

        def job(self, jid):
            return {"id": jid, "task_id": 0,
                    "status": self.jobs.get(jid, "running")}

        def set_status(self, aid, status, detail=""):
            self.status = (status, detail)

        def log(self, aid, level, message):
            self.logs.append((level, message))

        def step(self, aid, message, stage="", level="info", job_id=None):
            self.steps.append((stage, message))

        def bump_task(self, tid, field, delta=1):
            pass


    r = Runner.__new__(Runner)
    r.store = _FakeStore()
    r.notifier = None
    r._task_mark = lambda *a, **k: None
    exc = EngineError("HTTP 403 login_required", ErrorKind.SESSION, False)

    # Keep this legacy audit executable only when run directly.
    r._handle_error({"id": 1}, {"id": 1, "username": "u"}, exc, "api")
    chk("_handle_error: задание закрыто как failed",
        r.store.jobs.get(1) == "failed", str(r.store.jobs))
    chk("_handle_error: статус login_required",
        r.store.status[0] == "login_required"
        and "Сессия истекла (login_required)" in r.store.status[1],
        str(r.store.status))
    chk("_handle_error: в лог ушла причина",
        any("login_required" in m for _, m in r.store.logs))

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("6. GUI: выделение текста, кнопки логов, тумблер")
    print("=" * 70)

    html = src("web/index.html")
    selection_rule = html.split("user-select:text", 1)[0].rsplit("}", 1)[-1]
    chk("user-select: text для логов и таблиц",
        "user-select:text" in html and ".logterm" in selection_rule
        and "table" in selection_rule)
    chk("выделение разрешено в textarea/contenteditable",
        "textarea" in selection_rule and '[contenteditable="true"]' in selection_rule)
    chk("кнопка «Скопировать лог» в карточке задания", "tkCopyLog(" in html)
    chk("кнопка «Скопировать лог» на вкладке «Логи»", "copyStepsLog(" in html)
    chk("кнопка «Открыть папку логов»", "openLogsFolder(" in html)
    chk("переключатель «Подробные логи (HTTP/TLS)»",
        'set-log_http_detail' in html and "Подробные логи" in html)
    chk("кнопка «Сбросить кэш сессии» в окне аккаунта",
        "resetSessionCache(" in html and "Сбросить кэш сессии" in html)
    chk("настройка log_http_detail сохраняется/загружается",
        html.count("'log_http_detail'") >= 2)

    win = src("kraken/window.py")
    chk("open_pywebview принимает text_select", "text_select" in win)
    chk("open_window пробрасывает text_select", "text_select=text_select" in win)
    chk("правила выделения вставляются в окно",
        "user-select:text" in win and "_arm_text_select" in win)

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print(f"ИТОГ: {len(OK)} OK, {len(FAIL)} провалов")
    print("=" * 70)
    for f in FAIL:
        print("  · " + f)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
