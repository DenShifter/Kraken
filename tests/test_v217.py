"""
v2.1.7: нативная загрузка Reels (rupload video/cover без preflight GET),
Authorization на каждом POST, устройство и User-Agent строго из дампа.

Живой HTTP-лог v2.1.6 дал четыре точные причины `403 login_required` на
ВСЕХ POST:

  1. перед заливом уходил JSON-запрос на `/rupload_igvideo/{id}` с
     `content-type=application/json`, `x-entity-type=application/json` и
     пустым `x-instagram-rupload-params` — в API Instagram такой
     инициализации нет, адрес принимает только байты медиа;
  2. `Authorization: Bearer IGT:2:…` не был виден в логе — нельзя было
     отличить «токен не ушёл» от «токен отвергнут»;
  3. `x-ig-device-id` и `x-ig-family-device-id` уходили ПУСТЫМИ, а
     User-Agent подменялся на шаблон `iPhone15,4; iOS 17_4_1`;
  4. в теле POST могли оказаться не те `_uuid`/`device_id`.

Что проверяется здесь (поведением, через мок транспорта):
  • `set_biography`, `rupload_igphoto`, `rupload_igvideo` и
    `media/configure_to_clips` реально отправляют непустой
    `Authorization: Bearer IGT:2:…`;
  • непустые `X-IG-Device-ID` / `X-IG-Family-Device-ID` из блока `device`
    дампа (с фолбэком на верхний уровень);
  • `User-Agent` собран из `ua_profile` (модель, iOS, разрешение, масштаб)
    и `app.build_number`, а не из шаблона;
  • `rupload_igvideo` несёт бинарный `video/mp4`, без JSON-инициализации;
  • `http_log.request_line` печатает `has_auth=True` и `auth_scheme=Bearer`.

Запуск: python3 tests/test_v217.py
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

from kraken import http_log, ios_upload, tls  # noqa: E402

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


# Keep this historical auth-header suite IGT:2-only; cookie-mode routing and
# identity checks are covered by the current Step 8 pipeline regressions.
TOKEN = ("Bearer IGT:2:" + base64.b64encode(json.dumps(
    {"ds_user_id": "5522113344", "uuid": "UUID-TOK",
     "device_id": "DEV-TOK", "phone_id": "PH-TOK"}
).encode()).decode())

META = {"width": 1080, "height": 1920, "duration_sec": 12.5,
        "duration_ms": 12500, "size": 2048000, "fps": 30}

# ── Дамп сессии: блоки device / ua_profile / app ───────────────────
DUMP_DEVICE = {
    "device_id": "DEV-DUMP",
    "family_device_id": "FAM-DUMP",
    "guid": "GUID-DUMP",
    "phone_id": "PHONE-DUMP",
    "uuid": "UUID-DUMP",
    "advertising_id": "ADV-DUMP",
    "pigeon_session": "PIGEON-DUMP",
    "waterfall_id": "WF-DUMP",
    "machine_id": "MACH-DUMP",
    "cloud_trust": "CT-DUMP",
    "fb_anon_id": "FBANON-DUMP",
}
DUMP_UA = {
    "device_model": "iPhone14,5",
    "os_version": "17.4.1",
    "os_build": "21E237",
    "resolution": "1170x2532",
    "scale": "3.00",
    "locale": "en_US",
    "ua_version": "361.0.0.35.96",
    "build_number": "361000035",
}
DUMP_APP = {
    "app_id": "124024574287414",
    "build_number": "361000035",
    "bloks_version": "BLOKS-DUMP",
    "locale": "en_US",
}


class FakeResp:
    """Ответ транспорта: только то, что читает NativeIosClient.request."""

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
    """Подменяет private.request и запоминает все исходящие вызовы."""

    def __init__(self, respond=None):
        self.calls = []
        self._respond = respond or self._default_response

    @staticmethod
    def _default_response(method, url, **_kw):
        if method.upper() == "GET" and "current_user" in url:
            return FakeResp(payload={"user": {
                "pk": "5522113344", "username": "ios-user",
                "first_name": "", "biography": "", "external_url": "",
                "email": "", "phone_number": "", "gender": 0}},
                headers={"ig-set-ig-u-rur": "RVA,1"})
        return FakeResp()

    def __call__(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, "kw": kw})
        return self._respond(method, url, **kw)

    def find(self, part):
        return [c for c in self.calls if part in c["url"]]


def hdr(call, name):
    headers = call["kw"].get("headers") or {}
    want = name.lower()
    for key, value in headers.items():
        if str(key).lower() == want:
            return str(value)
    return ""


def parse_signed(body):
    from urllib.parse import parse_qsl, unquote
    flat = dict(parse_qsl(str(body), keep_blank_values=True))
    signed = flat.get("signed_body", "")
    raw = signed.split(".", 1)[1] if "." in signed else signed
    try:
        return json.loads(unquote(raw))
    except Exception:  # noqa: BLE001
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}


tmp = Path(tempfile.mkdtemp(prefix="kr_v217_"))


def make_account(**extra):
    acc = {"id": 1, "name": "t", "username": "t", "platform": "ios",
           "ios_token": TOKEN,
           "ios_device_json": json.dumps(DUMP_DEVICE, ensure_ascii=False),
           "ios_ua_json": json.dumps(DUMP_UA, ensure_ascii=False),
           "ios_app_json": json.dumps(DUMP_APP, ensure_ascii=False),
           "ios_meta_json": json.dumps({"ds_user_id": "5522113344",
                                        "mid": "MID-DUMP",
                                        "www_claim": "hmac.DUMP"})}
    acc.update(extra)
    return acc


def make_client(account=None, state=None):
    acc = account if account is not None else make_account()
    sf = tmp / f"s{len(list(tmp.glob('s*.json')))}.json"
    if state:
        sf.write_text(json.dumps(state), encoding="utf-8")
    return tls.NativeIosClient(sf, acc, proxy="http://127.0.0.1:8000")


def check_post(call, label, expect_device=True):
    """Общие проверки исходящего POST: авторизация, устройство, UA."""
    auth = hdr(call, "Authorization")
    chk(f"{label}: Authorization непустой", bool(auth),
        auth[:12] + "…" if auth else "НЕТ")
    chk(f"{label}: Authorization = Bearer IGT:2:",
        auth.startswith("Bearer IGT:2:"), auth[:18])
    chk(f"{label}: Authorization — не веб-кука sessionid",
        "sessionid=" not in auth.lower())
    if expect_device:
        chk(f"{label}: X-IG-Device-ID непустой",
            bool(hdr(call, "X-IG-Device-ID")), hdr(call, "X-IG-Device-ID"))
        chk(f"{label}: X-IG-Family-Device-ID непустой",
            bool(hdr(call, "X-IG-Family-Device-ID")),
            hdr(call, "X-IG-Family-Device-ID"))
    ua = hdr(call, "User-Agent")
    chk(f"{label}: User-Agent из профиля сессии",
        ua.startswith("Instagram ") and "iPhone14,5" in ua
        and "iOS 17.4.1" in ua, ua[:60])
    chk(f"{label}: Accept-Encoding = gzip, deflate, br",
        hdr(call, "Accept-Encoding") == "gzip, deflate, br",
        hdr(call, "Accept-Encoding") or "—")
    return auth


# ═══════════════════════════════════════════════════════════════

# Keep this standalone version audit import-safe for pytest.
def main():
    head("1. МАСКА КЛИЕНТА: УСТРОЙСТВО И UA СТРОГО ИЗ ДАМПА")
    # ═══════════════════════════════════════════════════════════════

    cl = make_client()
    mask = ios_upload.prepare_ios_client(cl, TOKEN, account=make_account())
    cl.user_id = "5522113344"

    chk("маска: модель из дампа", mask.get("model") == "iPhone14,5",
        str(mask.get("model")))
    chk("маска: UA собран из ua_profile",
        "iPhone14,5" in mask.get("ua", "") and "iOS 17.4.1" in mask.get("ua", ""),
        mask.get("ua", "")[:70])
    chk("маска: в UA версия приложения из дампа",
        "361.0.0.35.96" in mask.get("ua", ""), mask.get("ua", "")[:70])
    chk("маска: device_id из блока device",
        mask.get("uuids", {}).get("device_id") == "DEV-DUMP",
        str(mask.get("uuids", {}).get("device_id")))
    chk("маска: family_device_id из блока device",
        mask.get("uuids", {}).get("family_device_id") == "FAM-DUMP",
        str(mask.get("uuids", {}).get("family_device_id")))
    chk("маска: pigeon_session из блока device",
        mask.get("uuids", {}).get("pigeon_session") == "PIGEON-DUMP",
        str(mask.get("uuids", {}).get("pigeon_session")))
    chk("маска: waterfall_id из блока device",
        mask.get("uuids", {}).get("waterfall_id") == "WF-DUMP",
        str(mask.get("uuids", {}).get("waterfall_id")))

    h = cl.headers
    chk("заголовок X-IG-Device-ID = значение из дампа",
        h.get("X-IG-Device-ID") == "DEV-DUMP", str(h.get("X-IG-Device-ID")))
    chk("заголовок X-IG-Family-Device-ID = значение из дампа",
        h.get("X-IG-Family-Device-ID") == "FAM-DUMP",
        str(h.get("X-IG-Family-Device-ID")))
    chk("заголовок X-Pigeon-Session-Id = pigeon_session из дампа",
        h.get("X-Pigeon-Session-Id") == "PIGEON-DUMP",
        str(h.get("X-Pigeon-Session-Id")))
    chk("заголовок X-Bloks-Version-Id из дампа",
        h.get("X-Bloks-Version-Id") == "BLOKS-DUMP",
        str(h.get("X-Bloks-Version-Id")))
    chk("Accept-Encoding = gzip, deflate, br",
        h.get("Accept-Encoding") == "gzip, deflate, br",
        str(h.get("Accept-Encoding")))
    chk("User-Agent в заголовках = UA из дампа",
        "iPhone14,5" in str(h.get("User-Agent", "")),
        str(h.get("User-Agent", ""))[:60])

    # ── фолбэк на верхний уровень дампа (без блока device) ────────────
    flat = make_account()
    flat["ios_device_json"] = json.dumps(
        {"device_id": "DEV-FLAT", "family_device_id": "FAM-FLAT",
         "guid": "GUID-FLAT", "phone_id": "PHONE-FLAT"})
    flat["ios_ua_json"] = json.dumps(DUMP_UA)
    flat["ios_app_json"] = json.dumps(DUMP_APP)
    cl_flat = make_client(flat)
    ios_upload.prepare_ios_client(cl_flat, TOKEN, account=flat)
    cl_flat.user_id = "5522113344"
    chk("фолбэк: device_id с верхнего уровня дампа",
        cl_flat.headers.get("X-IG-Device-ID") == "DEV-FLAT",
        str(cl_flat.headers.get("X-IG-Device-ID")))
    chk("фолбэк: family_device_id с верхнего уровня",
        cl_flat.headers.get("X-IG-Family-Device-ID") == "FAM-FLAT",
        str(cl_flat.headers.get("X-IG-Family-Device-ID")))

    # ── дамп без блока device вовсе: guid читается как device_id ──────
    minimal = make_account()
    minimal["ios_device_json"] = "{}"
    minimal["ios_ua_json"] = "{}"
    minimal["ios_app_json"] = "{}"
    minimal["ios_token"] = TOKEN
    cl_min = make_client(minimal)
    ios_upload.prepare_ios_client(cl_min, TOKEN, account=minimal)
    cl_min.user_id = "5522113344"
    chk("нет блока device: X-IG-Device-ID всё равно заполнен",
        bool(cl_min.headers.get("X-IG-Device-ID")),
        str(cl_min.headers.get("X-IG-Device-ID")))

    # ═══════════════════════════════════════════════════════════════
    head("2. POST-ПАЙПЛАЙН: АВТОРИЗАЦИЯ НА КАЖДОМ ЗАПРОСЕ")
    # ═══════════════════════════════════════════════════════════════

    cl2 = make_client()
    ios_upload.prepare_ios_client(cl2, TOKEN, account=make_account())
    cl2.user_id = "5522113344"
    rec = Recorder()
    cl2.private.request = rec

    cl2.set_biography("привет")
    bio = rec.find("/api/v1/accounts/edit_profile/")
    chk("set_biography: один POST в accounts/edit_profile",
        len(bio) == 1 and bio[0]["method"] == "POST",
        str([(c["method"], c["url"]) for c in bio]))
    chk("set_biography: предварительно загружены актуальные поля",
        len(rec.find("/api/v1/accounts/current_user/?edit=true")) == 1,
        str([c["url"] for c in rec.calls]))
    if bio:
        check_post(bio[0], "set_biography")
        body = parse_signed(bio[0]["kw"].get("data"))
        chk("set_biography: _uid/_uuid/device_id из дампа",
            str(body.get("_uid")) == "5522113344"
            and body.get("_uuid") == "DEV-DUMP"
            and body.get("device_id") == "PHONE-DUMP", str(body)[:110])
        chk("set_biography: biography на месте",
            body.get("biography") == "привет", str(body.get("biography")))
        chk("set_biography: тело signed_body=SIGNATURE.<json>",
            str(bio[0]["kw"].get("data", "")).startswith("signed_body=SIGNATURE."))
        chk("set_biography: Content-Type form-urlencoded",
            hdr(bio[0], "Content-Type")
            == "application/x-www-form-urlencoded; charset=UTF-8",
            hdr(bio[0], "Content-Type"))

    # ═══════════════════════════════════════════════════════════════
    head("3. НАТИВНАЯ ЦЕПОЧКА REELS: POST ВИДЕО + POST ОБЛОЖКИ + CONFIGURE")
    # ═══════════════════════════════════════════════════════════════

    cl3 = make_client()
    ios_upload.prepare_ios_client(cl3, TOKEN, account=make_account())
    cl3.user_id = "5522113344"
    rec3 = Recorder()
    cl3.private.request = rec3

    video_bytes = b"\x00\x01\x02video-mp4-bytes\xff"
    cover_bytes = b"\xff\xd8cover-jpeg-bytes\xff\xd9"
    upload_id = "1760000000000"
    res = ios_upload.upload_reel(
        cl3, upload_id=upload_id, video_bytes=video_bytes,
        cover_bytes=cover_bytes, caption="подпись", video_meta=META,
        transcode_wait=(0, 0))
    chk("upload_reel: ответ configure возвращён", isinstance(res, dict),
        str(res)[:60])

    post_calls = [c for c in rec3.calls if c["method"].upper() == "POST"]
    urls = [c["url"] for c in post_calls]
    methods = [c["method"] for c in post_calls]
    chk("цепочка: видео POST → обложка POST → configure",
        methods == ["POST", "POST", "POST"]
        and "rupload_igvideo/" in urls[0]
        and "rupload_igphoto/" in urls[1]
        and "configure_to_clips" in urls[2],
        str([f"{c['method']} {c['url'].split('i.instagram.com')[-1][:40]}"
             for c in rec3.calls]))
    chk("цепочка: JSON-инициализации загрузки НЕТ",
        not any("upload_settings" in u for u in urls), str(urls)[:90])
    chk("цепочка: ни одного JSON-тела на rupload",
        all("application/json" not in hdr(c, "Content-Type")
            for c in rec3.calls if "rupload_" in c["url"]),
        str([hdr(c, "Content-Type") for c in rec3.calls])[:90])

    # ── шаг 1: обложка ────────────────────────────────────────────────
    cov = rec3.find("/rupload_igphoto/")
    chk("обложка: новая загрузка — один POST без preflight GET",
        len(cov) == 1 and [x["method"] for x in cov] == ["POST"],
        str([x["method"] for x in cov]))
    if cov:
        c = cov[0]
        name = c["url"].rsplit("/", 1)[-1]
        chk("обложка: URL совпадает с X-Entity-Name",
            name == hdr(c, "X-Entity-Name"),
            f"{name} != {hdr(c, 'X-Entity-Name')}")
        chk("обложка: fb_uploader_{upload_id} entity без расширения",
            name == "fb_uploader_" + upload_id
            and not name.endswith((".jpg", ".jpeg", ".png")), name)
        check_post(c, "обложка")
        chk("обложка: X-Entity-Type image/jpeg",
            hdr(c, "X-Entity-Type") == "image/jpeg", hdr(c, "X-Entity-Type"))
        chk("обложка: тело — сырые байты JPEG",
            c["kw"].get("data") == cover_bytes, str(type(c["kw"].get("data"))))
        chk("обложка: Content-Type application/octet-stream",
            hdr(c, "Content-Type") == "application/octet-stream",
            hdr(c, "Content-Type"))
        chk("обложка: Offset=0", hdr(c, "Offset") == "0", hdr(c, "Offset"))
        p = json.loads(hdr(c, "X-Instagram-Rupload-Params") or "{}")
        chk("обложка: params media_type=2 + dimensions/compression/retry",
            p.get("media_type") == "2" and p.get("upload_id") == upload_id
            and p.get("upload_media_width") == "1080"
            and p.get("upload_media_height") == "1920"
            and "image_compression" in p and "retry_context" in p, str(p)[:160])

    # ── шаг 2: видео ─────────────────────────────────────────────────
    vid = rec3.find("/rupload_igvideo/")
    chk("видео: новая загрузка — один POST без preflight GET", len(vid) == 1,
        str([c["method"] for c in vid]))
    if vid:
        post_c = vid[0]
        chk("видео: метод POST", post_c["method"] == "POST", post_c["method"])
        video_entity_name = hdr(post_c, "X-Entity-Name")
        chk("видео: URL посимвольно совпадает с entity без расширения",
            post_c["url"].rsplit("/", 1)[-1] == video_entity_name
            and video_entity_name == "fb_uploader_" + upload_id
            and not video_entity_name.endswith(".mp4"),
            f"{post_c['url']} ; {video_entity_name}")
        check_post(post_c, "видео POST")
        chk("видео POST: X-Entity-Type video/mp4",
            hdr(post_c, "X-Entity-Type") == "video/mp4", hdr(post_c, "X-Entity-Type"))
        p = json.loads(hdr(post_c, "X-Instagram-Rupload-Params") or "{}")
        chk("видео POST: params с duration/xsharing/retry/extract",
            p.get("media_type") == "2"
            and p.get("upload_media_duration_ms") == "12500"
            and p.get("is_clips_video") == "1"
            and p.get("xsharing_user_ids") == "[]"
            and "retry_context" in p
            and p.get("extract_audio_chunk") == "0", str(p)[:120])
        chk("видео POST: тело — бинарный mp4, НЕ JSON",
            post_c["kw"].get("data") == video_bytes,
            str(type(post_c["kw"].get("data"))))
        chk("видео POST: Content-Type application/octet-stream",
            hdr(post_c, "Content-Type") == "application/octet-stream",
            hdr(post_c, "Content-Type"))
        chk("видео POST: X-Entity-Length = размер тела",
            hdr(post_c, "X-Entity-Length") == str(len(video_bytes)),
            hdr(post_c, "X-Entity-Length"))

    # ── шаг 3: публикация ────────────────────────────────────────────
    conf = rec3.find("configure_to_clips")
    chk("публикация: ровно один POST", len(conf) == 1, str(len(conf)))
    if conf:
        c = conf[0]
        check_post(c, "configure_to_clips")
        body = parse_signed(c["kw"].get("data"))
        chk("configure: upload_id на месте",
            str(body.get("upload_id")) == upload_id, str(body.get("upload_id")))
        chk("configure: caption на месте",
            body.get("caption") == "подпись", str(body.get("caption")))
        chk("configure: source_type=4",
            str(body.get("source_type")) == "4", str(body.get("source_type")))
        chk("configure: _uid из токена",
            str(body.get("_uid")) == "5522113344", str(body.get("_uid")))
        chk("configure: _uuid/device_id из дампа",
            body.get("_uuid") == "DEV-DUMP"
            and body.get("device_id") == "PHONE-DUMP", str(body)[:110])
        chk("configure: тело signed_body + form-urlencoded",
            str(c["kw"].get("data", "")).startswith("signed_body=SIGNATURE.")
            and hdr(c, "Content-Type")
            == "application/x-www-form-urlencoded; charset=UTF-8")

    # ═══════════════════════════════════════════════════════════════
    head("4. HTTP-ЛОГ: has_auth И auth_scheme")
    # ═══════════════════════════════════════════════════════════════

    line = http_log.request_line(
        "POST", "https://i.instagram.com/api/v1/accounts/set_biography/",
        headers={"Authorization": "Bearer IGT:2:SECRET", "Content-Type":
                 "application/x-www-form-urlencoded; charset=UTF-8",
                 "Cookie": "sessionid=SECRET", "X-MID": "MID-1",
                 "Accept-Language": "de-DE;q=1"},
        proxy="http://user:pass@185.194.63.10:8080", status=403)
    chk("лог: есть флаг has_auth=True", "has_auth=True" in line, line)
    chk("лог: есть флаг req_auth=True", "req_auth=True" in line, line)
    chk("лог: auth_scheme=Bearer", "auth_scheme=Bearer" in line, line)
    chk("лог: сам токен НЕ напечатан", "SECRET" not in line, line)
    chk("лог: кука только признаком", "req_has_cookie=True" in line, line)
    chk("лог: прокси без логина/пароля", "user:pass" not in line, line)
    chk("лог: есть X-Mid и Accept-Language",
        "X-Mid=MID-1" in line and "Accept-Language=de-DE" in line, line)

    empty = http_log.request_line(
        "GET", "https://i.instagram.com/api/v1/accounts/current_user/",
        headers={})
    chk("лог без авторизации: has_auth=False", "has_auth=False" in empty, empty)
    chk("лог без авторизации: auth_scheme=—", "auth_scheme=—" in empty, empty)
    chk("auth_scheme: IGT:2 без Bearer",
        http_log.auth_scheme("IGT:2:abc") == "IGT:2", http_log.auth_scheme("IGT:2:abc"))
    chk("auth_scheme: пустая строка", http_log.auth_scheme("") == "",
        repr(http_log.auth_scheme("")))

    # строка лога на реальном вызове цепочки — на каждом POST has_auth=True
    bad = [c for c in rec3.calls
           if "has_auth=True" not in http_log.request_line(
               c["method"], c["url"], c["kw"].get("headers") or {})]
    chk("все запросы цепочки несут has_auth=True в строке лога",
        not bad, str([c["url"][-30:] for c in bad]))

    # ═══════════════════════════════════════════════════════════════
    head("5. ЧТО НЕ ДОЛЖНО ВОЗВРАЩАТЬСЯ")
    # ═══════════════════════════════════════════════════════════════

    src_tls = (ROOT / "kraken" / "tls.py").read_text(encoding="utf-8")
    src_ios = (ROOT / "kraken" / "ios_upload.py").read_text(encoding="utf-8")
    src_eng = (ROOT / "kraken" / "engines" / "api_engine.py").read_text(
        encoding="utf-8")
    chk("init_upload_settings удалён из клиента",
        "def init_upload_settings" not in src_tls)
    chk("init_upload_settings не вызывается из движка",
        "init_upload_settings" not in src_eng)
    chk("нет веб-адреса /upload_settings/",
        '"/upload_settings/' not in src_tls)
    chk("нет JSON-типа сущности на rupload",
        'X-Entity-Type": "application/json"' not in src_tls)
    chk("видео URL строится из caller-supplied entity_name (включая .mp4)",
        'url = f"/rupload_igvideo/{entity_name}"' in src_tls)
    chk("обложка уходит на /rupload_igphoto/{entity_name}",
        'f"/rupload_igphoto/{entity_name}"' in src_tls)
    chk("в цепочке три шага", all(
        f"def {name}(" in src_ios for name in
        ("upload_cover", "upload_video_native", "publish_reel", "upload_reel")))
    chk("сжатие просим как у iPhone",
        'DEFAULT_ACCEPT_ENCODING = "gzip, deflate, br"' in src_tls)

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
