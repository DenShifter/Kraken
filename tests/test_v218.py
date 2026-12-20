"""
v2.1.8: полный дамп сессии в БД, автогенерация UUID, неизменность
Authorization/ig-u-rur после пересборки заголовков, has_auth в логе,
остановка задачи на 403 login_required.

Живой лог v2.1.7: на POST (`set_biography`, `rupload_igphoto`) уходили
пустые `x-ig-device-id=`/`x-ig-family-device-id=`, зашитый UA и пропавший
`ig-u-rur`. Причины:
  • у старых аккаунтов в базе только `Bearer IGT:2:…` без блока `device`;
  • `prepare_ios_client` вызывал `_build_headers()`, который затирал
    уже выставленные заголовки;
  • в строке «ПОДРОБНЫЕ ЛОГИ» не было признака авторизации;
  • профильная фаза галала 403 и воркер шёл заливать дальше.

Запуск: python3 tests/test_v218.py
"""
import base64
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("KRAKEN_DATA",
                      str(Path(tempfile.mkdtemp()) / "kraken-data"))

from kraken import device as devmod  # noqa: E402
from kraken import http_log, ios_upload, tls  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402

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


DUMP = {
    "session": {
        "authorization": "Bearer IGT:2:eyJkc191c2VyX2lkIjoiNTUyMjExMzM0NCJ9",
        "ds_user_id": "5522113344", "mid": "Xk9pQwABAAH8zYvN",
        "csrf": "aBcD1234EfGh5678", "www_claim": "hmac.AR2XyZ",
    },
    "device": {
        "guid": "KODA-GUID-0001", "family_device_id": "KODA-FAM-0001",
        "phone_id": "11111111-2222-3333-4444-555555555555",
        "device_id": "UUID-DEV-1", "pigeon_session": "KODA-PS-1",
        "fb_anon_id": "KODA-FB-1", "waterfall_id": "KODA-WF-1",
        "machine_id": "KODA-MACH-1", "cloud_trust": "KODA-CT-1",
    },
    "ua_profile": {
        "device_model": "iPhone11,6", "os_version": "16.4.1",
        "os_build": "20E252", "resolution": "1242x2688", "scale": "3.00",
        "locale": "en_US", "tz_name": "America/New_York",
        "ua_version": "456.0.0.36.62", "build_number": "1114925422",
    },
    "app": {
        "app_id": "124024574287414", "version": "456.0.0.36.62",
        "build_number": "1114925422", "bloks_version": "KODA-BLOKS",
    },
    "cookies": [],
}
B64 = base64.b64encode(json.dumps(DUMP).encode()).decode()
LINE = "koda_acc:pass12345::" + B64
TOKEN = "Bearer IGT:2:eyJkc191c2VyX2lkIjoiNTUyMjExMzM0NCJ9"


class FakeResp:
    def __init__(self, status=200, payload=None, headers=None):
        self.status_code = status
        self._p = payload if payload is not None else {"status": "ok"}
        self.text = json.dumps(self._p)
        self.headers = dict(headers or {})
        self.reason = "OK" if status < 400 else "FAIL"
        self.http_version = 3
        self.url = "https://i.instagram.com/"

    def json(self):
        return self._p


class Recorder:
    def __init__(self, respond=None):
        self.calls = []
        self._respond = respond or self._default_response

    @staticmethod
    def _default_response(method, url, **_kw):
        if method.upper() == "GET" and "current_user" in url:
            return FakeResp(payload={"user": {
                "pk": "5522113344", "username": "ios-user"}})
        return FakeResp()

    def __call__(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, "kw": kw})
        return self._respond(method, url, **kw)


def hdr(call, name):
    headers = call["kw"].get("headers") or {}
    want = name.lower()
    for key, value in headers.items():
        if str(key).lower() == want:
            return str(value)
    return ""


tmp = Path(tempfile.mkdtemp(prefix="kr_v218_"))

# ═══════════════════════════════════════════════════════════════
head("1. ПОЛНЫЙ ДАМП СОХРАНЯЕТСЯ ЧЕРЕЗ POST /api/accounts")
# ═══════════════════════════════════════════════════════════════

from fastapi.testclient import TestClient  # noqa: E402

from kraken import api as kapi  # noqa: E402

client = TestClient(kapi.app)


def dump_cols(acc):
    def load(key):
        raw = acc.get(key) or ""
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}
    return (load("ios_device_json"), load("ios_ua_json"),
            load("ios_app_json"), load("ios_meta_json"))


r = client.post("/api/accounts", json={
    "username": "koda_acc", "password": "pass12345",
    "cookies": LINE, "platform": "ios"})

# Keep this standalone version audit import-safe for pytest.
def main():
    chk("POST /api/accounts: 200", r.status_code == 200, str(r.status_code))
    aid = (r.json() or {}).get("id")
    acc = kapi.store.account(aid) if aid else {}
    dev, ua, app, meta = dump_cols(acc)
    chk("ios_device_json заполнен (не обрезан до токена)", bool(dev),
        str(dev)[:70])
    chk("ios_ua_json заполнен", bool(ua), str(ua)[:60])
    chk("ios_app_json заполнен", bool(app), str(app)[:60])
    chk("ios_meta_json заполнен", bool(meta), str(meta)[:60])
    chk("device_id из блока device в БД",
        dev.get("device_id") == "UUID-DEV-1", str(dev.get("device_id")))
    chk("guid из блока device в БД",
        dev.get("guid") == "KODA-GUID-0001", str(dev.get("guid")))
    chk("family_device_id из блока device в БД",
        dev.get("family_device_id") == "KODA-FAM-0001",
        str(dev.get("family_device_id")))
    chk("модель из ua_profile в БД",
        acc.get("ios_model") == "iPhone11,6", str(acc.get("ios_model")))
    chk("версия iOS из ua_profile в БД",
        acc.get("ios_version") == "16.4.1", str(acc.get("ios_version")))
    chk("ua_profile.ua_version в БД",
        ua.get("ua_version") == "456.0.0.36.62", str(ua.get("ua_version")))
    chk("app.build_number в БД",
        app.get("build_number") == "1114925422", str(app.get("build_number")))
    chk("mid/www_claim из session в БД",
        meta.get("mid") == "Xk9pQwABAAH8zYvN"
        and meta.get("www_claim") == "hmac.AR2XyZ", str(meta)[:70])
    chk("ios_token — это Bearer IGT:2",
        str(acc.get("ios_token") or "").startswith("Bearer IGT:2:"),
        str(acc.get("ios_token"))[:24])
    chk("в колонке cookies НЕ остался дамп",
        "KODA-GUID" not in str(acc.get("cookies") or ""),
        str(acc.get("cookies"))[:30])
    chk("UUID дописаны в accounts.uuids",
        "UUID-DEV-1" in str(acc.get("uuids") or ""),
        str(acc.get("uuids"))[:80])

    # ── чистый Base64 в поле пароля ──────────────────────────────────
    r2 = client.post("/api/accounts", json={
        "username": "koda_b64", "password": B64, "platform": "ios"})
    chk("чистый Base64 в пароле: 200", r2.status_code == 200, str(r2.status_code))
    a2 = kapi.store.account((r2.json() or {}).get("id")) or {}
    d2, u2, ap2, m2 = dump_cols(a2)
    chk("чистый Base64: дамп разобран и сохранён",
        bool(d2) and d2.get("device_id") == "UUID-DEV-1"
        and u2.get("device_model") == "iPhone11,6",
        f"device={bool(d2)} ua={bool(u2)}")

    # ── массовый импорт ──────────────────────────────────────────────
    r3 = client.post("/api/accounts/bulk", json={
        "text": LINE, "platform": "ios"})
    chk("bulk: 200", r3.status_code == 200, str(r3.status_code))
    a3 = None
    for row in kapi.store.accounts():
        if row.get("username") == "koda_acc":
            a3 = row
    d3, u3, ap3, m3 = dump_cols(a3 or {})
    chk("bulk: полный дамп сохранён",
        bool(d3) and d3.get("guid") == "KODA-GUID-0001"
        and u3.get("ua_version") == "456.0.0.36.62",
        f"device={bool(d3)} ua={bool(u3)}")

    # ── PUT: новое поле сессии обновляет блоки ───────────────────────
    DUMP2 = json.loads(json.dumps(DUMP))
    DUMP2["device"]["device_id"] = "UUID-DEV-2"
    DUMP2["device"]["guid"] = "KODA-GUID-0002"
    DUMP2["ua_profile"]["device_model"] = "iPhone12,1"
    LINE2 = "koda_acc:pass999::" + base64.b64encode(
        json.dumps(DUMP2).encode()).decode()
    r4 = client.put(f"/api/accounts/{aid}", json={"cookies": LINE2})
    chk("PUT: 200", r4.status_code == 200, str(r4.status_code))
    a4 = kapi.store.account(aid) or {}
    d4, u4, ap4, m4 = dump_cols(a4)
    chk("PUT: блок device обновился",
        d4.get("device_id") == "UUID-DEV-2", str(d4.get("device_id")))
    chk("PUT: блок ua_profile обновился",
        u4.get("device_model") == "iPhone12,1", str(u4.get("device_model")))
    chk("PUT: модель аккаунта обновилась",
        a4.get("ios_model") == "iPhone12,1", str(a4.get("ios_model")))

    # ═══════════════════════════════════════════════════════════════
    head("2. АВТОГЕНЕРАЦИЯ UUID, ЕСЛИ В БАЗЕ ТОЛЬКО Bearer IGT:2")
    # ═══════════════════════════════════════════════════════════════

    d1 = devmod.derive("5522113344")
    d2_ = devmod.derive("5522113344")
    chk("derive: детерминирован (два вызова → одно)", d1 == d2_)
    chk("derive: device_id/family_device_id/phone_id заполнены",
        all(d1.get(k) for k in ("device_id", "family_device_id", "phone_id")),
        str(d1)[:80])
    chk("derive: другой ds_user_id → другой набор",
        devmod.derive("1111111111").get("device_id") != d1.get("device_id"))
    chk("derive: пустой ds_user_id → пусто", devmod.derive("") == {})
    changed = devmod.ensure_deterministic(json.dumps({"ds_user_id": "5522113344"}),
                                         "5522113344")
    chk("ensure_deterministic: недостающие дописаны",
        changed[1] and changed[0].get("device_id") == d1.get("device_id"),
        str(changed[0])[:70])
    kept = devmod.ensure_deterministic(
        json.dumps({"device_id": "РОДНОЙ", "ds_user_id": "5522113344"}),
        "5522113344")
    chk("ensure_deterministic: родные значения не меняются",
        kept[0].get("device_id") == "РОДНОЙ",
        str(kept[0])[:70])

    bare = {"id": 9, "name": "bare", "username": "bare", "platform": "ios",
            "ios_token": TOKEN}
    cl_bare = tls.NativeIosClient(tmp / "bare.json", bare,
                                  proxy="http://127.0.0.1:8000")
    ios_upload.prepare_ios_client(cl_bare, TOKEN, account=dict(bare))
    cl_bare.user_id = "5522113344"
    dev_id = cl_bare.headers.get("X-IG-Device-ID")
    fam_id = cl_bare.headers.get("X-IG-Family-Device-ID")
    chk("нет блока device: X-IG-Device-ID НЕ пустой", bool(dev_id), str(dev_id))
    chk("нет блока device: X-IG-Family-Device-ID НЕ пустой", bool(fam_id),
        str(fam_id))
    chk("нет блока device: значение = derive(ds_user_id)",
        dev_id == d1.get("device_id"), str(dev_id))

    cl_bare2 = tls.NativeIosClient(tmp / "bare2.json", bare,
                                   proxy="http://127.0.0.1:8000")
    ios_upload.prepare_ios_client(cl_bare2, TOKEN, account=dict(bare))
    cl_bare2.user_id = "5522113344"
    chk("нет блока device: при пересоздании значение то же",
        cl_bare2.headers.get("X-IG-Device-ID") == dev_id,
        str(cl_bare2.headers.get("X-IG-Device-ID")))
    chk("сгенерированные uuids лежат в state клиента",
        cl_bare.state.get("uuids", {}).get("device_id") == dev_id,
        str(cl_bare.state.get("uuids", {}).get("device_id")))

    # ═══════════════════════════════════════════════════════════════
    head("3. _build_headers НЕ ЗАТИРАЕТ Authorization/ig-u-rur/UA")
    # ═══════════════════════════════════════════════════════════════

    acc_full = dict(bare)
    acc_full.update({
        "ios_device_json": json.dumps(DUMP["device"], ensure_ascii=False),
        "ios_ua_json": json.dumps(DUMP["ua_profile"], ensure_ascii=False),
        "ios_app_json": json.dumps(DUMP["app"], ensure_ascii=False),
        "ios_meta_json": json.dumps(DUMP["session"], ensure_ascii=False)})
    cl = tls.NativeIosClient(tmp / "full.json", acc_full,
                             proxy="http://127.0.0.1:8000")
    cl._capture_state_headers(FakeResp(200, {"status": "ok"}, headers={
        "ig-set-ig-u-rur": "RVA,1", "x-ig-set-www-claim": "hmac.FRESH",
        "ig-set-x-mid": "MID-FRESH"}))
    ios_upload.prepare_ios_client(cl, TOKEN, account=dict(acc_full))
    cl.user_id = "5522113344"
    before = {k: cl.headers.get(k) for k in
              ("Authorization", "ig-u-rur", "X-MID", "X-IG-WWW-Claim",
               "User-Agent", "X-IG-Device-ID")}
    cl._build_headers()
    after = {k: cl.headers.get(k) for k in before}
    for key in before:
        chk(f"пересборка не изменила {key}", before[key] == after[key],
            f"{before[key]!r} → {after[key]!r}")
    chk("ig-u-rur из ответа current_user уцелел",
        after.get("ig-u-rur") == "RVA,1", str(after.get("ig-u-rur")))
    chk("Authorization остался Bearer IGT:2",
        str(after.get("Authorization") or "").startswith("Bearer IGT:2:"),
        str(after.get("Authorization"))[:20])
    chk("UA остался из дампа", "iPhone11,6" in str(after.get("User-Agent") or ""),
        str(after.get("User-Agent"))[:50])
    chk("X-IG-Device-ID остался из дампа",
        after.get("X-IG-Device-ID") == "UUID-DEV-1",
        str(after.get("X-IG-Device-ID")))

    # повторный prepare_ios_client — тоже ничего не затирает
    ios_upload.prepare_ios_client(cl, TOKEN, account=dict(acc_full))
    chk("повторный prepare_ios_client не затирает ig-u-rur",
        cl.headers.get("ig-u-rur") == "RVA,1", str(cl.headers.get("ig-u-rur")))

    # ═══════════════════════════════════════════════════════════════
    head("4. request(): Authorization гарантирован, дубли убраны")
    # ═══════════════════════════════════════════════════════════════

    cl_r = tls.NativeIosClient(tmp / "req.json", acc_full,
                               proxy="http://127.0.0.1:8000")
    ios_upload.prepare_ios_client(cl_r, TOKEN, account=dict(acc_full))
    cl_r.user_id = "5522113344"
    rec = Recorder()
    cl_r.private.request = rec

    # заголовки без Authorization — клиент обязан подставить из state
    cl_r.headers.pop("Authorization", None)
    cl_r.request("POST", "/api/v1/accounts/set_biography/", data="signed_body=x")
    call = rec.calls[-1]
    sent = call["kw"].get("headers") or {}
    keys = [str(k) for k in sent]
    auth_keys = [k for k in keys if k.lower() == "authorization"]
    chk("Authorization подставлен из state, хотя в headers его не было",
        len(auth_keys) == 1
        and str(sent.get(auth_keys[0]) or "").startswith("Bearer IGT:2:"),
        f"{auth_keys} → {str(sent.get(auth_keys[0]) if auth_keys else '')[:20]}")
    chk("дублей authorization в другом регистре нет",
        len(auth_keys) == 1, str(auth_keys))

    # токен без Bearer — приводится к виду
    cl_r.state["authorization"] = TOKEN.split("Bearer ", 1)[-1]
    cl_r.headers.pop("Authorization", None)
    cl_r.request("GET", "/api/v1/accounts/current_user/?edit=true")
    sent2 = rec.calls[-1]["kw"].get("headers") or {}
    auth2 = [str(v) for k, v in sent2.items()
             if str(k).lower() == "authorization"]
    chk("голый IGT:2 приведён к Bearer IGT:2",
        auth2 == ["Bearer " + TOKEN.split("Bearer ", 1)[-1]],
        str(auth2)[:40])

    # ═══════════════════════════════════════════════════════════════
    head("5. ПОДРОБНЫЕ ЛОГИ: has_auth И auth_prefix")
    # ═══════════════════════════════════════════════════════════════

    line = http_log.record(
        "POST", "https://i.instagram.com/api/v1/accounts/set_biography/",
        proxy="http://user:pass@185.194.63.10:8080", status=403,
        headers={"Authorization": "Bearer IGT:2:SECRET-TOKEN",
                 "Content-Type": "application/x-www-form-urlencoded"},
        body='{"message":"login_required"}', force=True)
    chk("лог: has_auth=True", "has_auth=True" in line, line[:110])
    chk("лог: auth_prefix=Bearer IGT:2", "auth_prefix=Bearer IGT:2" in line,
        line[:130])
    chk("лог: сам токен не напечатан", "SECRET-TOKEN" not in line, line[:130])
    chk("лог: прокси без пароля", "user:pass" not in line, line[:130])
    empty_line = http_log.record(
        "GET", "https://i.instagram.com/api/v1/accounts/current_user/",
        status=200, headers={}, force=True)
    chk("лог без авторизации: has_auth=False", "has_auth=False" in empty_line,
        empty_line[:90])

    # на реальном запросе клиента: в строке лога есть признак авторизации
    real = http_log.record(
        "POST", "https://i.instagram.com/rupload_igphoto/x_0_y",
        status=403, headers=dict(cl.headers or {}), force=True)
    chk("лог реального rupload: has_auth=True",
        "has_auth=True" in real, real[:110])

    # ═══════════════════════════════════════════════════════════════
    head("6. ОСТАНОВКА НА 403 login_required (профильная фаза)")
    # ═══════════════════════════════════════════════════════════════

    from kraken.store import Store  # noqa: E402
    from kraken.worker import Runner  # noqa: E402

    wtmp = Path(tempfile.mkdtemp(prefix="kr_v218w_"))
    wstore = Store(wtmp / "state.db")
    runner = Runner(wstore, wtmp)

    raised = False
    try:
        runner._reraise_fatal(EngineError("HTTP 403 login_required",
                                          ErrorKind.SESSION, True))
    except Exception:  # noqa: BLE001
        raised = True
    chk("403 login_required → исключение пробрасывается", raised)

    raised = False
    try:
        runner._reraise_fatal(EngineError("checkpoint_required",
                                          ErrorKind.CHALLENGE, False))
    except Exception:  # noqa: BLE001
        raised = True
    chk("чекпоинт → исключение пробрасывается", raised)

    raised = False
    try:
        runner._reraise_fatal(EngineError("неверный пароль", ErrorKind.AUTH,
                                          False))
    except Exception:  # noqa: BLE001
        raised = True
    chk("неверный пароль → исключение пробрасывается", raised)

    raised = False
    try:
        runner._reraise_fatal(EngineError("curl: (28) timeout",
                                          ErrorKind.NETWORK, True))
    except Exception:  # noqa: BLE001
        raised = True
    chk("сетевая ошибка НЕ пробрасывается (не повод гасить пачку)",
        not raised)

    raised = False
    try:
        runner._reraise_fatal(RuntimeError("login_required"))
    except Exception:  # noqa: BLE001
        raised = True
    chk("голый RuntimeError с login_required распознан как SESSION",
        raised)

    # Every profile-operation exception passes through the shared helper,
    # which preserves fatal classes and also stops on explicit 401/403/429.
    wsrc = (ROOT / "kraken" / "worker.py").read_text(encoding="utf-8")
    start = wsrc.index("def _profile_prepare(")
    end = wsrc.index("\n    def ", start + 10)
    body = wsrc[start:end]
    stop_calls = body.count("self._reraise_profile_stop(exc)")
    except_blocks = body.count("except Exception as exc:  # noqa: BLE001")
    chk("профильная фаза: каждый except сохраняет fatal/status stop policy",
        stop_calls >= except_blocks,
        f"{stop_calls} вызовов для {except_blocks} except-блоков")

    # ═══════════════════════════════════════════════════════════════
    print()
    print("-" * 70)
    print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
    sys.exit(0 if not FAIL else 1)


if __name__ == "__main__":
    main()
