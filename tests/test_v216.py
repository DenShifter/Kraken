"""
v2.1.6: нативная загрузка видео, заголовки состояния из current_user,
строгий iOS POST, locale KODA с GeoIP fallback, лог прогрева, отмена пачки до
планирования таймера задержки.

Проверяется поведение, а не текст исходников, где это возможно:
  • `upload_settings` не зовётся — новая загрузка идёт полным бинарным
    POST сразу на rupload; GET разрешён только как resume fallback после обрыва;
  • `x-ig-set-www-claim` / `ig-set-x-mid` / `ig-set-ig-u-rur` из ответа
    current_user попадают в состояние клиента и в файл сессии (в дампе
    `www_claim` бывает пустым);
  • каждый POST в /api/v1/ — `signed_body=SIGNATURE.<json>` с
    form-urlencoded и `_uid` = ds_user_id из токена;
  • локаль: KODA-дамп → страна прокси → en_US;
  • прогрев пишет в лог старт, число рилсов и причину HTTP-ошибки;
  • при login_required/чекпоинте остаток пачки гаснет ДО кулдауна.

Запуск: python3 tests/test_v216.py
"""
import base64
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("KRAKEN_DATA",
                      str(Path(tempfile.mkdtemp()) / "kraken-data"))

from kraken import geo_locale, tls  # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402
from kraken.store import Store  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402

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


# These v2.1.6 wire-shape checks exercise the IGT:2-only route; routed Cookie
# auth and same-account identity validation have dedicated Step 8 regressions.
TOKEN = ("Bearer IGT:2:" + base64.b64encode(json.dumps(
    {"ds_user_id": "5522113344",
     "uuid": "UUID-1", "device_id": "DEV-1", "phone_id": "PH-1",
     "mid": "MID-DUMP", "www_claim": ""}).encode()).decode())

# Токен без mid/www_claim — дамп «пустой» целиком, как у покупной сессии.
TOKEN_EMPTY = ("Bearer IGT:2:" + base64.b64encode(json.dumps(
    {"ds_user_id": "5522113344", "sessionid": "5522113344%3Asess%3A1",
     "uuid": "UUID-1", "device_id": "DEV-1", "phone_id": "PH-1"}).encode()
).decode())

META = {"width": 1080, "height": 1920, "duration_sec": 12.5,
        "duration_ms": 12500, "size": 2048000, "fps": 30}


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
        self._respond = respond or (lambda method, url, **kw: FakeResp())

    def __call__(self, method, url, **kw):
        self.calls.append({"method": method, "url": url, "kw": kw})
        return self._respond(method, url, **kw)

    def find(self, part):
        return [c for c in self.calls if part in c["url"]]


def make_client(tmp, account_extra=None, state=None):
    acc = {"id": 1, "name": "t", "username": "t", "platform": "ios",
           "ios_token": TOKEN}
    acc.update(account_extra or {})
    sf = tmp / f"s{len(list(tmp.glob('s*.json')))}.json"
    if state:
        sf.write_text(json.dumps(state), encoding="utf-8")
    client = tls.NativeIosClient(sf, acc, proxy="http://127.0.0.1:8000")
    # Wire-shape checks begin after the login/current_user preflight. The
    # separate Step 8 regression test exercises the required first-POST GET.
    client._kraken_current_user_live = True
    client._kraken_current_user_checked_at = tls.time.time()
    return client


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


tmp = Path(tempfile.mkdtemp(prefix="kr_v216_"))

# ═══════════════════════════════════════════════════════════════
head("1. ЗАГРУЗКА REELS — ТРИ БИНАРНЫХ POST, БЕЗ PREFLIGHT GET")
# ═══════════════════════════════════════════════════════════════

tls_src = (ROOT / "kraken" / "tls.py").read_text(encoding="utf-8")
ios_src = (ROOT / "kraken" / "ios_upload.py").read_text(encoding="utf-8")
chk("в коде нет адреса /upload_settings/",
    '"/upload_settings/' not in tls_src,
    "старый веб-адрес убран" if '"/upload_settings/' not in tls_src
    else "СТАРЫЙ АДРЕС ОСТАЛСЯ")
chk("JSON-инициализации загрузки больше НЕТ",
    "init_upload_settings" not in tls_src
    and "upload_setting_properties" not in tls_src,
    "init_upload_settings удалён" if "init_upload_settings" not in tls_src
    else "МЕТОД ОСТАЛСЯ")
chk("нет JSON-тела на rupload_igvideo",
    'X-Entity-Type": "application/json"' not in tls_src,
    "JSON-тип сущности убран")
chk("в ios_upload есть полная цепочка upload_reel",
    "def upload_reel(" in ios_src and "def upload_cover(" in ios_src
    and "def upload_video_native(" in ios_src,
    "видео → обложка → публикация")

cl = make_client(tmp, {"proxy_country": "DE"})
cl.user_id = "5522113344"
cl.uuids.update({"uuid": "UUID-1", "device_id": "DEV-1",
                 "family_device_id": "FAM-1", "phone_id": "PH-1",
                 "guid": "GUID-1", "pigeon_session": "PIGEON-1"})
cl.state.update({"mid": "MID-DUMP", "www_claim": "hmac.DUMP",
                 "rur": "RVA,1", "ds_user_id": "5522113344"})
cl._build_headers()

# ── ШАГ 1: обложка ────────────────────────────────────────────────
rec = Recorder()
cl.private.request = rec
cover_bytes = b"\xff\xd8cover-jpeg-bytes\xff\xd9"
cover_name = "fb_uploader_1760000000000"
cl.upload_photo(cover_name, cover_bytes, "1760000000000", META)
cov = rec.find("/rupload_igphoto/")
chk("обложка: новый upload — один POST без preflight GET",
    len(cov) == 1 and [x["method"] for x in cov] == ["POST"],
    f"{[x['method'] for x in cov]}")
if cov:
    c = cov[0]
    chk("обложка: URL совпадает с X-Entity-Name",
        c["url"].rsplit("/", 1)[-1] == hdr(c, "X-Entity-Name"),
        f"{c['url']} ; {hdr(c, 'X-Entity-Name')}")
    chk("обложка: адрес /rupload_igphoto/fb_uploader_{upload_id}",
        c["url"].endswith("/rupload_igphoto/" + cover_name), c["url"])
    chk("обложка: X-Entity-Type image/jpeg",
        hdr(c, "X-Entity-Type") == "image/jpeg", hdr(c, "X-Entity-Type"))
    chk("обложка: тело — сырые байты JPEG",
        c["kw"].get("data") == cover_bytes, str(type(c["kw"].get("data"))))
    chk("обложка: Content-Type application/octet-stream",
        hdr(c, "Content-Type") == "application/octet-stream",
        hdr(c, "Content-Type"))
    chk("обложка: Offset=0", hdr(c, "Offset") == "0", hdr(c, "Offset"))
    chk("обложка: X-Entity-Length = размер тела",
        hdr(c, "X-Entity-Length") == str(len(cover_bytes)),
        hdr(c, "X-Entity-Length"))
    params = json.loads(hdr(c, "X-Instagram-Rupload-Params") or "{}")
    chk("обложка: в params media_type=2 (Reels cover)",
        params.get("media_type") == "2", str(params.get("media_type")))
    chk("обложка: upload_id, размеры, compression и retry_context",
        params.get("upload_id") == "1760000000000"
        and params.get("upload_media_width") == "1080"
        and params.get("upload_media_height") == "1920"
        and "image_compression" in params
        and "retry_context" in params, str(params)[:160])
    chk("обложка: Authorization Bearer IGT:2",
        hdr(c, "Authorization").startswith("Bearer IGT:2:"),
        hdr(c, "Authorization")[:18])
    chk("обложка: X-IG-Device-ID из дампа",
        hdr(c, "X-IG-Device-ID") == "DEV-1", hdr(c, "X-IG-Device-ID"))
    chk("обложка: X-IG-Family-Device-ID из дампа",
        hdr(c, "X-IG-Family-Device-ID") == "FAM-1",
        hdr(c, "X-IG-Family-Device-ID"))

# ── ШАГ 2: сам ролик ──────────────────────────────────────────────
rec2 = Recorder()
cl.private.request = rec2
payload = b"\x00" * 4096
cl.upload_video("fb_uploader_1760000000000", payload,
                "1760000000000", "wf-1", META)
up = rec2.find("/rupload_igvideo/fb_uploader_1760000000000")
chk("видео: новый upload — один POST без preflight GET", len(up) == 1,
    f"{[c['method'] for c in up]}")
if up:
    post = up[0]
    chk("видео: метод POST", post["method"] == "POST", post["method"])
    chk("видео: entity fb_uploader без .mp4 в URL и заголовке",
        post["url"].rsplit("/", 1)[-1] == hdr(post, "X-Entity-Name")
        == "fb_uploader_1760000000000"
        and not post["url"].endswith(".mp4"),
        f"{post['url']} ; {hdr(post, 'X-Entity-Name')}")
    chk("POST: X-Entity-Type video/mp4",
        hdr(post, "X-Entity-Type") == "video/mp4", hdr(post, "X-Entity-Type"))
    chk("POST: X-Entity-Length = размер тела",
        hdr(post, "X-Entity-Length") == "4096", hdr(post, "X-Entity-Length"))
    chk("POST: Offset=0", hdr(post, "Offset") == "0", hdr(post, "Offset"))
    chk("POST: Segment-Type отсутствует при Offset=0",
        not hdr(post, "Segment-Type"), str(post["kw"].get("headers")))
    chk("POST: Authorization Bearer IGT:2",
        hdr(post, "Authorization").startswith("Bearer IGT:2:"))
    chk("POST: X-IG-Device-ID из дампа",
        hdr(post, "X-IG-Device-ID") == "DEV-1", hdr(post, "X-IG-Device-ID"))
    p = json.loads(hdr(post, "X-Instagram-Rupload-Params") or "{}")
    chk("POST: Reels params media_type/duration/clips/xsharing/retry",
        p.get("media_type") == "2"
        and p.get("upload_media_duration_ms") == "12500"
        and p.get("is_clips_video") == "1"
        and p.get("xsharing_user_ids") == "[]"
        and "retry_context" in p
        and p.get("extract_audio_chunk") == "0", str(p)[:160])
    chk("POST: тело — байты ролика, НЕ JSON",
        post["kw"].get("data") == payload, str(type(post["kw"].get("data"))))
    chk("POST: Content-Type application/octet-stream",
        hdr(post, "Content-Type") == "application/octet-stream",
        hdr(post, "Content-Type"))

# ── полная цепочка через ios_upload ───────────────────────────────
from kraken import ios_upload  # noqa: E402

cl3 = make_client(tmp, {"proxy_country": "DE"})
cl3.user_id = "5522113344"
cl3.uuids.update({"uuid": "UUID-1", "device_id": "DEV-1",
                  "family_device_id": "FAM-1", "phone_id": "PH-1"})
cl3._build_headers()
rec3 = Recorder()
cl3.private.request = rec3
res3 = ios_upload.upload_reel(
    cl3, upload_id="1760000000001", video_bytes=payload,
    cover_bytes=cover_bytes, caption="подпись", video_meta=META,
    transcode_wait=(0, 0))
chk("upload_reel: ответ configure возвращён",
    isinstance(res3, dict), str(res3)[:60])
urls3 = [c["url"] for c in rec3.calls]
paths3 = [u.split("i.instagram.com")[-1] for u in urls3]
chk("upload_reel: видео POST → обложка POST → configure",
    [c["method"] for c in rec3.calls] == ["POST", "POST", "POST"]
    and "rupload_igvideo/" in paths3[0]
    and "rupload_igphoto/" in paths3[1]
    and "configure_to_clips" in paths3[2],
    str([(c["method"], p[:40]) for c, p in zip(rec3.calls, paths3)]))
chk("upload_reel: JSON-инициализации загрузки НЕТ",
    not any("upload_settings" in u for u in urls3), str(urls3)[:90])

head("2. ЗАГОЛОВКИ СОСТОЯНИИ ИЗ ОТВЕТА current_user")
# ═══════════════════════════════════════════════════════════════

IG_SET = {"x-ig-set-www-claim": "hmac.FRESHCLAIM",
          "ig-set-x-mid": "MID-FRESH", "ig-set-ig-u-rur": "RVA,1",
          "content-type": "application/json"}


def respond_ig(method, url, **kw):
    if "current_user" in url:
        return FakeResp(200, {"status": "ok", "user": {"pk": 5522113344,
                                                       "username": "t"}},
                        headers=IG_SET)
    return FakeResp(200, {"status": "ok"})


# дамп с ПУСТЫМ www_claim — самый неудачный случай
empty_claim = make_client(
    tmp, {"proxy_country": "DE", "ios_token": TOKEN_EMPTY,
          "ios_meta_json": json.dumps(
              {"ds_user_id": "5522113344", "mid": "", "www_claim": ""})},
    state={"www_claim": "", "mid": "", "rur": ""})
empty_claim.user_id = "5522113344"
rec3 = Recorder(respond_ig)
empty_claim.private.request = rec3
empty_claim.get_current_user()
st = empty_claim.state
chk("пустой www_claim из дампа заменён свежим",
    st.get("www_claim") == "hmac.FRESHCLAIM", str(st.get("www_claim")))
chk("X-Mid из ответа сохранён", st.get("mid") == "MID-FRESH",
    str(st.get("mid")))
chk("ig-u-rur из ответа сохранён", st.get("rur") == "RVA,1",
    str(st.get("rur")))
h = empty_claim.headers
chk("заголовок X-IG-WWW-Claim выставлен",
    h.get("X-IG-WWW-Claim") == "hmac.FRESHCLAIM", str(h.get("X-IG-WWW-Claim")))
chk("заголовок X-MID выставлен", h.get("X-MID") == "MID-FRESH",
    str(h.get("X-MID")))
chk("заголовок ig-u-rur выставлен", h.get("ig-u-rur") == "RVA,1",
    str(h.get("ig-u-rur")))
saved = json.loads(empty_claim.session_file.read_text(encoding="utf-8"))
chk("www_claim записан в файл сессии",
    saved.get("www_claim") == "hmac.FRESHCLAIM", str(saved.get("www_claim")))
chk("mid/rur записаны в файл сессии",
    saved.get("mid") == "MID-FRESH" and saved.get("rur") == "RVA,1",
    f'{saved.get("mid")}/{saved.get("rur")}')

# перезапуск: новый клиент из того же файла обязан поднять заголовки
reborn = make_client(tmp, {"proxy_country": "DE",
                           "ios_token": TOKEN_EMPTY})
reborn.session_file = empty_claim.session_file
reborn.state = reborn._load_state()
reborn.uuids = dict(reborn.state.get("device_settings") or {})
reborn.uuids.update(dict(reborn.state.get("uuids") or {}))
reborn.headers = tls.CaseInsensitiveDict()
reborn._build_headers()
chk("после перезапуска X-IG-WWW-Claim вернулся",
    reborn.headers.get("X-IG-WWW-Claim") == "hmac.FRESHCLAIM",
    str(reborn.headers.get("X-IG-WWW-Claim")))
chk("после перезапуска X-MID вернулся",
    reborn.headers.get("X-MID") == "MID-FRESH",
    str(reborn.headers.get("X-MID")))
chk("после перезапуска ig-u-rur вернулся",
    reborn.headers.get("ig-u-rur") == "RVA,1",
    str(reborn.headers.get("ig-u-rur")))

# ═══════════════════════════════════════════════════════════════
head("3. POST В /api/v1/: signed_body + form-urlencoded + _uid")
# ═══════════════════════════════════════════════════════════════

cl2 = make_client(tmp, {"proxy_country": "DE"})
cl2.user_id = "5522113344"
cl2.uuids.update({"uuid": "UUID-1", "device_id": "DEV-1", "phone_id": "PH-1"})
cl2.state.update({"mid": "MID-DUMP", "www_claim": "hmac.DUMP",
                  "rur": "RVA,1", "ds_user_id": "5522113344"})
cl2._build_headers()
cl2.headers["X-Bloks-Version-Id"] = "BLOKS-1"

def profile_response(method, url, **kwargs):
    if "current_user" in url:
        return FakeResp(200, {"status": "ok", "user": {
            "pk": 5522113344, "username": "t", "first_name": "Live Name",
            "biography": "Live biography",
            "external_url": "https://example.test/profile",
            "email": "t@example.test", "phone_number": "+38160000000",
            "gender": "2",
        }})
    return FakeResp(200, {"status": "ok"})


rec4 = Recorder(profile_response)
cl2.private.request = rec4


def post_call(fn, name):
    before = len(rec4.calls)
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        chk(f"{name}: вызов прошёл", False, f"{type(exc).__name__}: {exc}")
        return None
    calls = rec4.calls[before:]
    posts = [call for call in calls if call["method"] == "POST"]
    gets = [call for call in calls if call["method"] == "GET"]
    chk(f"{name}: ровно один POST", len(posts) == 1,
        str([c["method"] for c in calls]))
    if name == "set_biography":
        chk("set_biography: current_user прочитан перед первым edit_profile",
            len(gets) == 1 and "current_user/?edit=true" in gets[0]["url"])
    elif name in ("account_edit", "profile_name"):
        chk(f"{name}: используется свежий account-bound cache без лишнего GET",
            len(gets) == 0)
    if not posts:
        return None
    c = posts[0]
    chk(f"{name}: строгий form-urlencoded",
        hdr(c, "Content-Type")
        == "application/x-www-form-urlencoded; charset=UTF-8",
        hdr(c, "Content-Type"))
    chk(f"{name}: НЕ application/json",
        "application/json" not in hdr(c, "Content-Type").lower())
    body = parse_signed(c["kw"].get("data"))
    chk(f"{name}: тело signed_body=SIGNATURE.<json>",
        str(c["kw"].get("data", "")).startswith("signed_body=SIGNATURE."),
        str(c["kw"].get("data", ""))[:32])
    chk(f"{name}: _uid = ds_user_id из токена",
        str(body.get("_uid")) == "5522113344", str(body.get("_uid")))
    chk(f"{name}: Authorization Bearer IGT:2",
        hdr(c, "Authorization").startswith("Bearer IGT:2:"))
    chk(f"{name}: User-Agent iOS",
        hdr(c, "User-Agent").startswith("Instagram "))
    chk(f"{name}: X-IG-App-ID iOS",
        hdr(c, "X-IG-App-ID") == tls.NativeIosClient.APP_ID,
        hdr(c, "X-IG-App-ID"))
    chk(f"{name}: X-Bloks-Version-Id из дампа",
        hdr(c, "X-Bloks-Version-Id") == "BLOKS-1",
        hdr(c, "X-Bloks-Version-Id"))
    return body


body = post_call(lambda: cl2.set_biography("привет"), "set_biography")
if body is not None:
    chk("set_biography: нативный путь accounts/edit_profile",
        rec4.calls[-1]["url"].endswith("/api/v1/accounts/edit_profile/"),
        rec4.calls[-1]["url"])
    chk("set_biography: biography на месте",
        body.get("biography") == "привет", str(body.get("biography")))
    chk("set_biography: только явно запрошенная biography плюс native IDs",
        set(body) == {"_uid", "_uuid", "device_id", "biography"}
        and body.get("biography") == "привет")
body = post_call(lambda: cl2.configure_clips(
    "1760000000000", "подпись", META, cl2.uuids), "configure_to_clips")
if body is not None:
    chk("configure_to_clips: _uid добавлен даже без явного вызова",
        str(body.get("_uid")) == "5522113344", str(body.get("_uid")))
    chk("configure_to_clips: upload_id на месте",
        str(body.get("upload_id")) == "1760000000000", str(body.get("upload_id")))
body = post_call(lambda: cl2.account_edit(biography="x"), "account_edit")
if body is not None:
    chk("account_edit: путь edit_profile",
        rec4.calls[-1]["url"].endswith("/api/v1/accounts/edit_profile/"),
        rec4.calls[-1]["url"])
    chk("account_edit: _uid/_uuid/device_id на месте",
        str(body.get("_uid")) == "5522113344"
        and body.get("_uuid") and body.get("device_id"), str(body)[:120])
    chk("account_edit: biography-only не добавляет не запрошенные поля",
        body.get("biography") == "x"
        and not set(body).intersection({
            "first_name", "full_name", "username", "email", "gender",
            "phone_number", "external_url"}))
body = post_call(lambda: cl2.account_edit(first_name="New Display Name"),
                 "profile_name")
if body is not None:
    chk("profile_name: отправлен только явно запрошенный first_name",
        body.get("first_name") == "New Display Name"
        and set(body) == {"_uid", "_uuid", "device_id", "first_name"})

# ═══════════════════════════════════════════════════════════════
head("4. ПРИОРИТЕТ ЛОКАЛИ: KODA-ДАМП → ПРОКСИ → en_US")
# ═══════════════════════════════════════════════════════════════

loc, src = geo_locale.resolve_locale(country="DE", dump={
    "ua_profile": {"locale": "en_US"}})
chk("KODA locale en_US важнее прокси DE", (loc, src) == ("en_US", "dump"),
    f"{loc}/{src}")
loc, src = geo_locale.resolve_locale(country="", dump={
    "ua_profile": {"locale": "en_US"}})
chk("нет ГЕО — дамп решает", (loc, src) == ("en_US", "dump"), f"{loc}/{src}")
loc, src = geo_locale.resolve_locale(country="", dump={})
chk("ничего нет — en_US", (loc, src) == ("en_US", "default"), f"{loc}/{src}")

# на живом клиенте: KODA locale pt_BR + прокси DE
br_dump = {"app": {"app_id": "124024574287414", "locale": "pt_BR",
                   "bloks_version": "BLOKS-1"},
           "session": {"ds_user_id": "5522113344"}}
de_cl = make_client(tmp, {"proxy_country": "DE",
                          "ios_app_json": json.dumps(br_dump["app"],
                                                     ensure_ascii=False)})
chk("KODA locale pt_BR сохраняется при прокси DE",
    de_cl.headers.get("X-IG-App-Locale") == "pt_BR"
    and de_cl.headers.get("Accept-Language", "").startswith("pt-BR"),
    f'{de_cl.state.get("locale")}/{de_cl.state.get("locale_source")}')
no_geo = make_client(tmp, {"proxy_country": "",
                           "ios_app_json": json.dumps(br_dump["app"],
                                                      ensure_ascii=False)})
chk("нет ГЕО прокси → локаль из дампа pt_BR",
    no_geo.headers.get("X-IG-App-Locale") == "pt_BR",
    f'{no_geo.state.get("locale")}/{no_geo.state.get("locale_source")}')
chk("UA и заголовки согласованы по локали",
    "pt_BR" in de_cl.headers.get("User-Agent", "")
    and "; pt_BR; pt;" in de_cl.headers.get("User-Agent", "")
    and de_cl.headers.get("Accept-Language", "").startswith("pt-BR"),
    f'{de_cl.headers.get("User-Agent", "")[:60]} / '
    f'{de_cl.headers.get("Accept-Language")}')

# ═══════════════════════════════════════════════════════════════
head("5. ПРОГРЕВ REELS: ИСПРАВЛЕННЫЙ POST И ЛОГ ВСЕГДА")
# ═══════════════════════════════════════════════════════════════


class WarmClient:
    """Клиент с нативным _form — как NativeIosClient."""

    def __init__(self, payload=None, exc=None):
        self.calls = []
        self.gets = []
        self.payload = payload
        self.exc = exc
        self._kraken_ios_uuids = {"uuid": "UUID-1", "device_id": "DEV-1"}

    @property
    def private(self):
        # у NativeIosClient private — транспорт; прогрев дёргает и GET
        # комментариев, поэтому отдаём себя с тем же интерфейсом
        return self

    def get(self, url, **kw):
        self.gets.append(url)
        return FakeResp(200, {"status": "ok", "items": []})

    def _form(self, endpoint, payload):
        self.calls.append(("form", endpoint, dict(payload)))
        if self.exc:
            raise self.exc
        return self.payload or {}


class RawClient:
    """Клиент без _form: только private.post, отдаёт HTTP-ошибку."""

    def __init__(self, status, payload):
        self.status = status
        self.payload = payload
        self.posts = []
        self._kraken_ios_uuids = {"uuid": "UUID-1", "device_id": "DEV-1"}

    @property
    def private(self):
        return self

    def post(self, url, **kw):
        self.posts.append({"url": url, "kw": kw})
        return FakeResp(self.status, self.payload)


def warm_cfg():
    return {"warmup_source": "clips", "warmup_posts_min": 2,
            "warmup_posts_max": 2, "warmup_view_min": 0.001,
            "warmup_view_max": 0.002, "warmup_like": 0}


FEED = {"status": "ok", "items": [
    {"media": {"pk": "9001", "media_type": 2, "code": "Caaa"}},
    {"media": {"pk": "9002", "media_type": 2, "code": "Cbbb"}}]}

steps = []
wc = WarmClient(FEED)
eng = IosWarmupEngine(wc, warm_cfg(), on_step=lambda m, s, l: steps.append(
    (s, l, m)))
res = eng.run("startup")

# Keep this standalone version audit import-safe for pytest.
def main():
    chk("прогрев: результат ok", bool(res.get("ok")), str(res))
    chk("прогрев: просмотрено 2 рилса", res.get("reels") == 2, str(res.get("reels")))
    chk("прогрев: discovery и write_seen_state через нативный _form",
        len(wc.calls) == 3 and all(call[0] == "form" for call in wc.calls)
        and [call[1] for call in wc.calls] == [
            "clips/discover/", "clips/write_seen_state/",
            "clips/write_seen_state/"],
        str([c[1] for c in wc.calls]))
    chk("прогрев: POST clips/discover имеет точные iOS-поля",
        wc.calls and wc.calls[0][2].get("container_module")
        == "clips_viewer_clips_tab"
        and wc.calls[0][2].get("seen_reels") == "[]",
        str(wc.calls[0][2]) if wc.calls else "нет")
    chk("прогрев: write_seen_state отмечает оба просмотра",
        res.get("seen") == 2 and all(
            call[2].get("impressions") in ('["9001"]', '["9002"]')
            for call in wc.calls[1:]), str(res.get("seen")))
    chk("прогрев: в логе есть старт",
        any("старт" in m for _, _, m in steps),
        next((m for _, _, m in steps if "старт" in m), "нет"))
    chk("прогрев: в логе есть число полученных рилсов",
        any("получено Reels 2" in m for _, _, m in steps),
        next((m for _, _, m in steps if "получено Reels" in m), "нет"))
    chk("прогрев: в логе есть число просмотренных",
        any("просмотрено 2" in m for _, _, m in steps),
        next((m for _, _, m in steps if "просмотрено" in m), "нет"))

    # ошибка сети на _form — причина в логе, а не молчание
    steps2 = []
    wc2 = WarmClient(exc=RuntimeError("curl: (28) timeout"))
    eng2 = IosWarmupEngine(wc2, warm_cfg(), on_step=lambda m, s, l: steps2.append(
        (s, l, m)))
    try:
        eng2.run("startup")
        chk("прогрев: сбой сети проброшен", False, "исключения не было")
    except Exception:  # noqa: BLE001
        chk("прогрев: сбой сети проброшен", True)
    chk("сетевой сбой: старт записан ДО ошибки",
        any("старт" in m for _, _, m in steps2),
        next((m for _, _, m in steps2 if "старт" in m), "нет"))

    # HTTP 403 от обычного POST — конкретный код в логе
    steps3 = []
    rc = RawClient(403, {"message": "login_required", "status": "fail"})
    eng3 = IosWarmupEngine(rc, warm_cfg(), on_step=lambda m, s, l: steps3.append(
        (s, l, m)))
    try:
        eng3.run("startup")
        chk("прогрев: HTTP 403 проброшен", False, "исключения не было")
    except Exception:  # noqa: BLE001
        chk("прогрев: HTTP 403 проброшен", True)
    chk("HTTP 403: в логе есть старт",
        any("старт" in m for _, _, m in steps3),
        next((m for _, _, m in steps3 if "старт" in m), "нет"))
    chk("HTTP 403: в логе есть конкретный код причины",
        any("403" in m for _, _, m in steps3),
        next((m for _, _, m in steps3 if "403" in m), "нет"))

    # ═══════════════════════════════════════════════════════════════
    head("6. ОЧЕРЕДЬ: ОТМЕНА ПАЧКИ ДО ТАЙМЕРА ЗАДЕРЖКИ")
    # ═══════════════════════════════════════════════════════════════

    from kraken.worker import Runner  # noqa: E402

    wtmp = Path(tempfile.mkdtemp(prefix="kr_v216w_"))
    store = Store(wtmp / "state.db")
    runner = Runner(store, wtmp)
    aid = store.add_account(name="batch", username="batch", password="",
                            engine="api", platform="ios", ios_token=TOKEN,
                            proxy_id=None)
    cids = [store.add_creative(filename=f"v{i}.mp4",
                               path=str(wtmp / f"v{i}.mp4"),
                               file_hash=f"h{i}", duration=10)
            for i in range(3)]
    tid = store.create_task(0, "t", "now", 0, 3)
    jid = store.add_job(aid, cids[0], scheduled_at=time.time(), preset_id=0,
                        task_id=tid, force_now=True,
                        creative_ids=cids, total_count=len(cids))
    job = store.job(jid)
    acc = store.account(aid)
    store.claim_job(jid)
    job = store.job(jid)
    chk("3 публикации хранятся в одной account-level job",
        len(store.job_creative_ids(job)) == 3 and job["total_count"] == 3,
        str(store.job_creative_ids(job)))
    duplicate = store.add_job(aid, cids[0], scheduled_at=time.time(),
                              task_id=tid, creative_ids=cids, total_count=3)
    chk("дубликат job аккаунта в том же запуске отклонён", duplicate is None)

    runner._batch_jobs = [job]
    runner._batch_aborted = False
    runner._handle_error(
        job, acc,
        EngineError("Сессия истекла (login_required)",
                    ErrorKind.SESSION, False, short="login_required"), "api")

    after = store.job(jid)
    chk("account-level job после критической ошибки закрыт failed",
        after["status"] == "failed", after["status"])
    chk("план из N публикаций сохранён при остановке",
        store.job_creative_ids(after) == cids and after["completed_count"] == 0,
        str(store.job_creative_ids(after)))
    chk("признак отмены пачки выставлен", runner._batch_aborted is True)
    fresh = store.account(aid)
    chk("критическая ошибка ставит cooldown_until",
        float(fresh.get("cooldown_until") or 0) > time.time(),
        str(fresh.get("cooldown_until")))
    chk("аккаунт выключен после login_required (enabled=0)",
        int(fresh.get("enabled") or 0) == 0, str(fresh.get("enabled")))

    # тот же сценарий для чекпоинта
    store2 = Store(wtmp / "state2.db")
    runner2 = Runner(store2, wtmp / "w2")
    aid2 = store2.add_account(name="batch2", username="batch2", password="",
                              engine="api", platform="ios", ios_token=TOKEN)
    cids2 = [store2.add_creative(filename=f"v{i}.mp4",
                                path=str(wtmp / f"v{i}.mp4"),
                                file_hash=f"h2-{i}", duration=10)
             for i in range(2)]
    tid2 = store2.create_task(0, "t", "now", 0, 2)
    jid2 = store2.add_job(aid2, cids2[0], scheduled_at=time.time(),
                          preset_id=0, task_id=tid2, force_now=True,
                          creative_ids=cids2, total_count=2)
    store2.claim_job(jid2)
    job2 = store2.job(jid2)
    runner2._batch_jobs = [job2]
    runner2._batch_aborted = False
    runner2._handle_error(
        job2, store2.account(aid2),
        EngineError("checkpoint_required", ErrorKind.CHALLENGE, False,
                    short="checkpoint_required"), "api")
    after2 = store2.job(jid2)
    chk("чекпоинт: account-level batch закрыт",
        after2["status"] == "failed"
        and store2.job_creative_ids(after2) == cids2,
        str(after2))
    chk("чекпоинт: аккаунт на cooldown_until",
        float(store2.account(aid2).get("cooldown_until") or 0) > time.time(),
        str(store2.account(aid2).get("cooldown_until")))

    # Ошибка после первого успешного поста сохраняет completed_count внутри
    # той же account-level job — повтор не должен публиковать уже готовый креатив.
    store3 = Store(wtmp / "state3.db")
    runner3 = Runner(store3, wtmp / "w3")
    aid3 = store3.add_account(name="batch3", username="batch3", password="",
                              engine="api", platform="ios", ios_token=TOKEN)
    cids3 = [store3.add_creative(filename=f"v{i}.mp4",
                                 path=str(wtmp / f"v{i}.mp4"),
                                 file_hash=f"h3-{i}", duration=10)
             for i in range(3)]
    tid3 = store3.create_task(0, "t", "now", 0, 3)
    jid3 = store3.add_job(aid3, cids3[0], scheduled_at=time.time(),
                          preset_id=0, task_id=tid3, force_now=True,
                          creative_ids=cids3, total_count=3)
    job3 = store3.job(jid3)
    store3.claim_job(jid3)
    store3.record_job_post(jid3, media_pk="PK", media_code="C")
    runner3._batch_jobs = [job3]
    runner3._handle_error(
        job3, store3.account(aid3),
        EngineError("login_required", ErrorKind.SESSION, False), "api")
    mid = store3.job(jid3)
    chk("успешный пост остаётся учтённым после фатальной ошибки",
        mid["status"] == "failed" and mid["completed_count"] == 1
        and store3.job_creative_ids(mid) == cids3,
        str(mid))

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
