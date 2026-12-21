"""
v2.1.4: локаль по ГЕО прокси, единые заголовки GET/POST, строгий фильтр
видео/обложек, временные файлы вне папки пользователя, прогрев на ленту
Reels, отмена остатка пачки.

Проверяется поведение, а не текст исходников, где это возможно:
  • локаль и Accept-Language вычисляются от страны прокси (US→en_US,
    DE→de_DE, …), а зашитый id-ID больше не подставляется;
  • заголовки локали и локаль внутри User-Agent совпадают;
  • POST set_biography несёт raw_text/_uid/_uuid/device_id;
  • на POST уходят те же заголовки состояния, что и на GET;
  • `clip.mp4.jpg` не считается видео, обложка берётся только из
    cover_folder, временные кадры пишутся в tmp, а не рядом с роликом.

Запуск: python3 tests/test_v214.py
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

from kraken import geo_locale, media_types, presets, tls  # noqa: E402
from kraken.warmup import IosWarmupEngine  # noqa: E402

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


def src(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


TOKEN = ("Bearer IGT:2:" + base64.b64encode(json.dumps(
    {"ds_user_id": "5522113344", "sessionid": "sess"}).encode()).decode())


def ios_account(**extra):
    acc = {"id": 1, "name": "t", "username": "t", "platform": "ios",
           "ios_token": TOKEN}
    acc.update(extra)
    return acc


# ═══════════════════════════════════════════════════════════════
print("=" * 70)
print("1. ЛОКАЛЬ И ЧАСОВОЙ ПОЯС ПО ГЕО ПРОКСИ")
print("=" * 70)

table = {"US": "en_US", "DE": "de_DE", "GB": "en_GB", "FR": "fr_FR",
         "PL": "pl_PL", "UA": "uk_UA", "ID": "id_ID"}
for code, want in table.items():
    got = geo_locale.locale_for_country(code)
    chk(f"{code} → {want}", got == want, got)

chk("US: Accept-Language en-US,en;q=0.9",
    geo_locale.accept_language_for("en_US") == "en-US,en;q=0.9",
    geo_locale.accept_language_for("en_US"))
chk("DE: Accept-Language de-DE,de;q=0.9,en;q=0.8",
    geo_locale.accept_language_for("de_DE") == "de-DE,de;q=0.9,en;q=0.8",
    geo_locale.accept_language_for("de_DE"))
chk("UA → uk_UA (не ru_RU)", geo_locale.locale_for_country("UA") == "uk_UA")

# Часовой пояс — в секундах и ненулевой у стран с отличной от UTC зоной
chk("US: смещение ненулевое", geo_locale.timezone_offset_for("en_US", "US") != 0,
    str(geo_locale.timezone_offset_for("en_US", "US")))
chk("DE: +3600 (зима)", geo_locale.timezone_offset_for("de_DE", "DE") == 3600,
    str(geo_locale.timezone_offset_for("de_DE", "DE")))
chk("неизвестная страна → 0, а не чужая зона",
    geo_locale.timezone_offset_for("", "XX") == 0)

# Приоритет: явная KODA locale > прокси GeoIP > default.
loc, source = geo_locale.resolve_locale(country="US", dump={
    "ua_profile": {"locale": "de_DE"}})
chk("locale из дампа важнее страны прокси",
    (loc, source) == ("de_DE", "dump"), f"{loc}/{source}")
loc, source = geo_locale.resolve_locale(country="", dump={
    "ua_profile": {"locale": "de_DE"}})
chk("нет прокси — локаль из дампа", (loc, source) == ("de_DE", "dump"),
    f"{loc}/{source}")
loc, source = geo_locale.resolve_locale(country="US", dump={})
chk("нет дампа — локаль по стране прокси", (loc, source) == ("en_US", "proxy"),
    f"{loc}/{source}")
loc, source = geo_locale.resolve_locale(country="", dump={})
chk("ничего не известно — нейтральный en_US", (loc, source) == ("en_US", "default"),
    f"{loc}/{source}")

# User-Agent: локаль приводится к вычисленной
ua_in = ("Instagram 457.0.0.34.70 (iPhone11,8; iOS 16.4.1; id_ID; en; "
         "scale=3.00; 1170x2532)")
ua_out = geo_locale.apply_to_user_agent(ua_in, "en_US")
chk("UA: id_ID заменён на en_US", "id_ID" not in ua_out and "en_US" in ua_out,
    ua_out[:90])
chk("UA: формат не развалился", "iPhone11,8; iOS 16.4.1; en_US; en;" in ua_out)
ua_de = geo_locale.apply_to_user_agent(ua_in, "de_DE")
chk("UA: язык совпадает с locale de_DE",
    "iPhone11,8; iOS 16.4.1; de_DE; de;" in ua_de, ua_de[:90])
chk("UA: чужую строку не трогаем",
    geo_locale.apply_to_user_agent("curl/8.0", "en_US") == "curl/8.0")

hdr = geo_locale.locale_headers("de_DE", "DE")
chk("заголовки локали согласованы",
    hdr["X-IG-App-Locale"] == hdr["X-IG-Device-Locale"] == "de_DE"
    and hdr["X-IG-Timezone-Offset"] == "3600"
    and hdr["Accept-Language"].startswith("de-DE"),
    json.dumps(hdr, ensure_ascii=False))

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 70)
print("2. ЗАГОЛОВКИ: НИКАКОГО ЗАШИТОГО id-ID")
print("=" * 70)

tls_src = src("kraken/tls.py")
ios_src = src("kraken/ios_upload.py")
chk("в tls.py нет дефолта «id-ID»", '"id-ID' not in tls_src)
chk("в ios_upload.py нет дефолта «id-ID»", '"id-ID' not in ios_src)
chk("в tls.py нет дефолта «id_ID»", 'or "id_ID"' not in tls_src)

tmp = Path(tempfile.mkdtemp())
cl = tls.NativeIosClient(tmp / "s.json", ios_account(proxy_country="US"),
                         proxy="http://127.0.0.1:8000")
h = cl.headers
chk("US-прокси: Accept-Language en-US", h.get("Accept-Language") == "en-US,en;q=0.9",
    str(h.get("Accept-Language")))
chk("US-прокси: X-IG-Device-Locale en_US", h.get("X-IG-Device-Locale") == "en_US")
chk("US-прокси: зона в секундах",
    str(h.get("X-IG-Timezone-Offset", "")).lstrip("-").isdigit()
    and h.get("X-IG-Timezone-Offset") != "0",
    str(h.get("X-IG-Timezone-Offset")))
chk("US-прокси: в UA та же локаль", "en_US" in h.get("User-Agent", ""))
chk("US-прокси: Authorization есть", str(h.get("Authorization", "")).startswith("Bearer "))

de = tls.NativeIosClient(tmp / "s2.json", ios_account(proxy_country="DE"),
                         proxy="http://127.0.0.1:8000")
chk("DE-прокси: de_DE и de-DE", de.headers.get("X-IG-App-Locale") == "de_DE"
    and de.headers.get("Accept-Language", "").startswith("de-DE"),
    f'{de.headers.get("X-IG-App-Locale")} / {de.headers.get("Accept-Language")}')

# Явная locale KODA сохраняется даже при GeoIP другой страны.
dump_acc = ios_account(proxy_country="US", ios_meta_json=json.dumps(
    {"ds_user_id": "5522113344", "mid": "MID1",
     "timezone_offset": "3600"},
    ensure_ascii=False), ios_app_json=json.dumps(
    {"app_id": "124024574287414", "bloks_version": "BLOKS",
     "locale": "fr_FR"}))
fr = tls.NativeIosClient(tmp / "s3.json", dump_acc, proxy="http://127.0.0.1:8000")
chk("KODA locale=fr_FR сохраняется при US-прокси",
    fr.headers.get("X-IG-App-Locale") == "fr_FR"
    and fr.headers.get("Accept-Language", "").startswith("fr-FR"),
    f'{fr.state.get("locale")}/{fr.state.get("locale_source")}')
chk("KODA timezone offset overrides US GeoIP",
    fr.headers.get("X-IG-Timezone-Offset") == "3600",
    str(fr.headers.get("X-IG-Timezone-Offset")))
chk("Accept-Language проверяет регион локали",
    tls._language_matches("en-US,en;q=0.9", "en_US")
    and not tls._language_matches("en-GB,en;q=0.9", "en_US"))
koda_lang = "pt-BR,pt;q=0.9,en;q=0.8"
koda_lang_client = tls.NativeIosClient(
    tmp / "koda-language.json",
    ios_account(proxy_country="US", ios_ua_json=json.dumps(
        {"locale": "pt_BR", "accept_language": koda_lang})),
    proxy="http://127.0.0.1:8000")
chk("KODA Accept-Language сохраняется дословно при US-прокси",
    koda_lang_client.headers.get("X-IG-App-Locale") == "pt_BR"
    and koda_lang_client.headers.get("Accept-Language") == koda_lang,
    str(koda_lang_client.headers.get("Accept-Language")))
# Без страны прокси дамп снова решает сам
no_proxy = ios_account(proxy_country="", ios_app_json=json.dumps(
    {"app_id": "124024574287414", "locale": "fr_FR"}, ensure_ascii=False))
fr2 = tls.NativeIosClient(tmp / "s3b.json", no_proxy,
                          proxy="http://127.0.0.1:8000")
chk("нет ГЕО прокси — локаль из дампа (fr_FR)",
    fr2.headers.get("X-IG-App-Locale") == "fr_FR",
    f'{fr2.state.get("locale")}/{fr2.state.get("locale_source")}')

# Старый accept_language из файла сессии не должен разъезжаться с заголовками
state_file = tmp / "s4.json"
state_file.write_text(json.dumps({"accept_language": "id-ID, en-US",
                                  "locale": "en_US"}), encoding="utf-8")
old = tls.NativeIosClient(state_file, ios_account(proxy_country="US"),
                          proxy="http://127.0.0.1:8000")
chk("старый id-ID из файла сессии не проходит",
    old.headers.get("Accept-Language") == "en-US,en;q=0.9",
    str(old.headers.get("Accept-Language")))
state_file2 = tmp / "s5.json"
state_file2.write_text(json.dumps({"accept_language": "en-US,en;q=0.9",
                                   "locale": "en_US"}), encoding="utf-8")
keep = tls.NativeIosClient(state_file2, ios_account(proxy_country="US"),
                           proxy="http://127.0.0.1:8000")
chk("согласованный Accept-Language сохраняется",
    keep.headers.get("Accept-Language") == "en-US,en;q=0.9")

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 70)
print("3. ЕДИНЫЕ ЗАГОЛОВКИ GET/POST + ТЕЛО set_biography")
print("=" * 70)


class _Resp:
    status_code = 200
    headers = {}
    text = '{"status":"ok"}'

    def json(self):
        return {"status": "ok", "user": {
            "pk": "5522113344", "username": "account",
            "first_name": "Ada", "biography": "Old biography",
            "external_url": "https://example.test/profile",
            "email": "ada@example.test", "phone_number": "+38160000000",
            "gender": "2",
        }}


def capture(cl, call):
    got = {}

    def fake(method, path, **kw):
        got["method"] = method
        got["path"] = path
        got["headers"] = kw.get("headers") or {}
        got["data"] = kw.get("data")
        return _Resp()

    cl.private.request = fake
    call()
    return got


cl = tls.NativeIosClient(tmp / "s6.json", ios_account(proxy_country="US"),
                         proxy="http://u:p@127.0.0.1:8000")
cl.user_id = "5522113344"
cl.uuids.update({"device_id": "DEV-1", "phone_id": "PH-1"})
cl.state.update({"mid": "MID1", "www_claim": "hmac.X", "rur": "RVA,1",
                 "ds_user_id": "5522113344"})
cl._build_headers()
cl.state["mid"] = "MID1"
cl.headers["X-MID"] = "MID1"
cl.headers["X-IG-WWW-Claim"] = "hmac.X"
cl.headers["ig-u-ds-user-id"] = "5522113344"
cl.headers["ig-u-rur"] = "RVA,1"

get_call = capture(cl, lambda: cl.get_current_user())
chk("GET: тот же Authorization",
    str(get_call["headers"].get("Authorization", "")).startswith("Bearer "))
chk("GET: X-MID/ig-u-* на месте",
    get_call["headers"].get("X-MID") == "MID1"
    and get_call["headers"].get("ig-u-ds-user-id") == "5522113344"
    and get_call["headers"].get("ig-u-rur") == "RVA,1")
chk("GET: веб-кук нет", not get_call["headers"].get("Cookie"))

post_call = capture(cl, lambda: cl.set_biography("привет"))
chk("POST: путь edit_profile",
    post_call["path"].endswith("/api/v1/accounts/edit_profile/"), post_call["path"])
chk("POST: те же заголовки состояния, что у GET",
    post_call["headers"].get("X-MID") == "MID1"
    and post_call["headers"].get("ig-u-ds-user-id") == "5522113344"
    and str(post_call["headers"].get("Authorization", "")).startswith("Bearer "),
    str({k: post_call["headers"].get(k) for k in
         ("X-MID", "ig-u-ds-user-id", "Authorization")}))
chk("POST: веб-кук нет", not post_call["headers"].get("Cookie"))
chk("POST: signed_body=SIGNATURE.*", str(post_call["data"]).startswith(
    "signed_body=SIGNATURE."))
body = json.loads(__import__("urllib.parse", fromlist=["unquote_plus"])
                  .unquote_plus(str(post_call["data"]).split(".", 1)[1]))
chk("POST: тело содержит biography", body.get("biography") == "привет", str(body)[:120])
chk("POST: тело содержит _uid/_uuid/device_id",
    body.get("_uid") == "5522113344" and body.get("_uuid") == "DEV-1"
    and body.get("device_id"), str(body)[:160])

edit_call = capture(cl, lambda: cl.account_edit(biography="x"))
chk("account_edit → edit_profile",
    edit_call["path"].endswith("/api/v1/accounts/edit_profile/"), edit_call["path"])

# Диагностика 4xx/5xx
class _Bad(_Resp):
    status_code = 403
    text = '{"message":"login_required","status":"fail"}'
    headers = {"x-mid": "MID1"}


def fake_bad(method, path, **kw):
    return _Bad()


cl.private.request = fake_bad
line = ""
try:
    cl.request("POST", "/api/v1/accounts/set_biography/", data="signed_body=x")
except Exception as exc:  # noqa: BLE001
    line = str(exc)
diag = [t for t in []]
# строку диагностики берём напрямую из метода
line = cl._diag_line("POST", "/api/v1/accounts/set_biography/",
                     dict(cl.headers), _Bad())
for token in ("HTTP 403", "set_biography", "Accept-Language=",
              "X-IG-Device-Locale=", "Authorization=", "IP прокси=",
              "login_required"):
    chk(f"диагностика содержит «{token}»", token in line)
# v2.1.7: схема авторизации (`auth_scheme=Bearer`) в строке ДОПУСТИМА —
# это не секрет. Запрещено само значение токена: `IGT:2:<…>`.
chk("диагностика не печатает сам токен IGT:2:",
    "IGT:2:" not in line, line[:120])
chk("диагностика печатает схему auth_scheme=",
    "auth_scheme=" in line, line[:160])

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 70)
print("4. ФИЛЬТР ВИДЕО И ОБЛОЖЕК")
print("=" * 70)

chk("clip.mp4.jpg — не видео", media_types.is_video("clip.mp4.jpg") is False)
chk("clip.mp4 — видео", media_types.is_video("clip.mp4") is True)
chk(".avi/.mkv/.webm признаются",
    all(media_types.is_video(f"v{e}") for e in
        (".avi", ".mkv", ".webm", ".mov", ".m4v")))
chk("IMAGE_EXT: jpg/png/webp", media_types.is_image("a.JPG") is True)
chk(" VIDEO_EXT и MEDIA_EXT — один список", media_types.MEDIA_EXT is media_types.VIDEO_EXT)

pres = {"id": 7, "cover_enabled": 1, "covers_per_acc": 0,
        "cover_folder": str(tmp / "covers")}
(tmp / "covers").mkdir(parents=True, exist_ok=True)
for name in ("a.jpg", "b.png", "c.webp", "d.mp4", "e.txt"):
    (tmp / "covers" / name).write_text("x", encoding="utf-8")
picks = [presets.pick_cover(None, pres, i) for i in range(4)]
names = [p["filename"] for p in picks if p]
chk("обложка только из cover_folder", all(n in ("a.jpg", "b.png", "c.webp")
                                          for n in names), str(names))
chk("обложки чередуются, а не одна на все",
    len(set(names)) > 1, str(names))
chk("без cover_folder обложки нет",
    presets.pick_cover(None, {"id": 1, "cover_enabled": 1}, 0) is None)
chk("тумблер выключен — обложки нет",
    presets.pick_cover(None, {"id": 1, "cover_on": 0, "cover_enabled": 0,
                               "cover_folder": str(tmp / "covers")}, 0) is None)
chk("старое поле cover_on всё ещё работает",
    presets.pick_cover(None, {"id": 1, "cover_on": 1,
                               "cover_folder": str(tmp / "covers")}, 0) is not None)

# воркер: не-видео не попадает в конвейер
ws = src("kraken/worker.py")
chk("worker: строгая проверка расширения в _prepare",
    "not in VIDEO_EXT" in ws and "_prepare" in ws)
chk("worker: обложка — только IMAGE_EXT", "cp.suffix.lower() in IMAGE_EXT" in ws)
chk("worker: выключатель cover_enabled и cover_on",
    '_int_flag(preset.get("cover_enabled"))' in ws
    and '_int_flag(preset.get("cover_on"))' in ws)
preview_branch = ws.split(
    'if self.store.sbool("make_thumbnail"):', 1)[1].split(
        "if cover:", 1)[0]
chk("worker: превью-кадр в TMP_DIR",
    "thumb = TMP_DIR / (" in preview_branch
    and "{video.stem}_" in preview_branch
    and "media.thumbnail(video, thumb" in preview_branch)

api_src = src("kraken/api.py")
chk("api: список видео — из media_types", "from .media_types import IMAGE_EXT, VIDEO_EXT" in api_src)
chk("api: превью-образец в TMP_DIR", 'out_dir = TMP_DIR' in api_src)
chk("api: счётчик папки обложек считает только картинки",
    '"cover_folder": ("photos",)' in api_src)

html = src("web/index.html")
chk("UI: у папки обложек есть счётчик", "cover_folder: 'pr-cfcount'" in html)
chk("UI: нет самовызова prCountFolder",
    "prCountFolder(field, folder); return;" not in html)

# ═══════════════════════════════════════════════════════════════
print()
print("=" * 70)
print("5. ПРОГРЕВ НА ЛЕНТУ REELS")
print("=" * 70)

eng_src = src("kraken/engines/api_engine.py")
warm_src = src("kraken/warmup.py")
chk("WARM_SOURCES: только clips/discover",
    "clips/discover/" in eng_src
    and "feed/reels_tray" not in eng_src.split("WARM_SOURCES")[-1][:900]
    and "topical_explore" not in eng_src.split("WARM_SOURCES")[-1][:900])
chk("прогрев больше не зовёт feed/reels_tray",
    'self._get("feed/reels_tray/"' not in warm_src)
chk("прогрев больше не зовёт topical_explore",
    'self._get("discover/topical_explore/' not in warm_src)
chk("лента Reels — POST clips/discover с seen_reels=[]",
    '"clips/discover/"' in warm_src and '"seen_reels": "[]"' in warm_src
    and "clips_viewer_clips_tab" in warm_src)

# Поведенчески: IosWarmupEngine для clips делает POST
class _Cl:
    BASE_URL = "https://i.instagram.com"

    def __init__(self):
        self.calls = []
        self.private = self

    def post(self, url, data=None, headers=None):
        self.calls.append(("POST", url, data))
        return _Resp()

    def get(self, url, params=None):
        self.calls.append(("GET", url, params))
        return _Resp()

    _kraken_ios_uuids = {}


clw = _Cl()
engw = IosWarmupEngine(clw, {"warmup_posts_max": 1}, lambda *a, **k: None)
try:
    engw.run("startup")
except Exception as exc:  # noqa: BLE001
    print("   (прогрев упал на пустом ответе — это ожидаемо):", str(exc)[:80])
posts = [c for c in clw.calls if c[0] == "POST"]

# Keep this standalone version audit import-safe for pytest.
def main():
    chk("warmup: хоть один POST ушёл", len(posts) > 0, str([c[1] for c in clw.calls][:3]))
    chk("warmup: POST именно в clips/discover",
        any("clips/discover" in c[1] for c in posts), str(posts[:1])[:120])

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("6. ОТМЕНА ОСТАТКА ПАЧКИ И СБРОС КЭША")
    print("=" * 70)

    chk("остаток пачки снимается со статусом «пачка отменена»",
        "_cancel_batch" in ws and "пачка отменена" in ws)
    chk("снятие остатка не трогает уже закрытые задания",
        'current.get("status") in (' in ws and '"published", "failed"' in ws)
    # v2.1.6: остаток гасится в _handle_error ДО статуса/кулдауна — иначе
    # отменённые задания выглядят как «очередь стоит — отложенный старт».
    _h = ws.find("def _handle_error")
    _start = ws.find("if ekind == ErrorKind.SESSION:", _h)
    _end = ws.find("if ekind in (ErrorKind.AUTH", _start)
    _session_branch = ws[_start:_end] if _start != -1 and _end != -1 else ""
    chk("ветка SESSION найдена в _handle_error", bool(_session_branch))
    if _session_branch:
        chk("отмена пачки стоит раньше статуса и кулдауна",
            _session_branch.find("_cancel_batch")
            < _session_branch.find("set_status("),
            f'cancel={_session_branch.find("_cancel_batch")} '
            f'status={_session_branch.find("set_status(")}')
    throttle_branch = ws.split("if ekind == ErrorKind.THROTTLE:", 1)[1].split(
        "if ekind == ErrorKind.MEDIA:", 1)[0]
    run_session = ws.split("def _run_session(", 1)[1].split(
        "def _run_single(", 1)[0]
    chk("429 ставит cooldown с причиной throttle и помечает лимит",
        "self.store.cooldown(" in throttle_branch
        and 'reason=f"Instagram throttle: {text}"' in throttle_branch
        and 'self._task_mark("limit"' in throttle_branch)
    chk("ошибка публикации останавливает текущую пачку до повтора",
        "retry_wait = True" in run_session and "break" in run_session)
    chk("reset-session вызывает purge с remove_root=True",
        "purge_account_sessions(acc, remove_root=True)" in api_src)

    sf_src = src("kraken/session_files.py")
    chk("purge_sessions умеет remove_root", "remove_root: bool = False" in sf_src
        and "if remove_root:" in sf_src)

    # ═══════════════════════════════════════════════════════════════
    print()
    print("=" * 70)
    print("7. ВЕРСИЯ")
    print("=" * 70)

    # Версия не зашивается в наборе: иначе каждый бамп релиза ломает его.
    # Сравниваем с фактической версией проекта.
    from kraken.version import __version__ as VER  # noqa: E402

    ver = src("kraken/version.py")
    chk(f"версия {VER}", f'__version__ = "{VER}"' in ver)
    iss_path = ROOT / "build" / "installer" / "KRAKEN.iss"
    if iss_path.is_file():
        chk(f"установщик {VER}",
            f'MyAppVersion "{VER}"' in iss_path.read_text(encoding="utf-8"))
    else:
        chk("локальный установщик ещё не собран", True,
            "генерируется Windows release workflow")
    notes_path = ROOT / "build" / "release_notes.md"
    if notes_path.is_file():
        notes = notes_path.read_text(encoding="utf-8")
        chk(f"заметки о выпуске v{VER}", f"## v{VER}" in notes)
    else:
        chk("локальный release_notes ещё не сгенерирован", True,
            "релизные заметки не являются исходным файлом checkout")

    print()
    print("=" * 70)
    print(f"ИТОГ: {len(OK)} OK, {len(FAIL)} провалов")
    if FAIL:
        print("ПРОВАЛЫ:")
        for f in FAIL:
            print("  -", f)
    print("=" * 70)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
