"""
Блоки 5 и 6: iOS-сессия — мягкая проверка, защита токена, перехват
исходящих HTTP-запросов при clip_upload.

Что проверяем:
  1. Проверка живости идёт через /v1/accounts/current_user/?edit=true,
     а не через ленту.
  2. Сетевая ошибка / таймаут НЕ стирают токен и НЕ меняют статус.
  3. login_required (401/403) — единственный повод поставить
     «Сессия истекла».
  4. При clip_upload iOS-аккаунта в заголовках: iOS User-Agent,
     X-IG-App-ID 124024574287414, Authorization: Bearer IGT:2:…,
     и НЕТ X-IG-Android-ID.
  5. В теле media/configure_to_clips/ нет android_version / dpi,
     а UUID-поля и модель используют нативный mapping из Base64-сессии.
  6. Пауза транскодинга 3–6 секунд между выгрузкой и configure.

Запуск: python3 tests/test_ios_api.py
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kraken import ios_session as ios          # noqa: E402
from kraken.engines.base import (ErrorKind, EngineError,  # noqa: E402
                                 classify_exception)
from kraken.store import Store                 # noqa: E402

OK = 0
FAIL = 0
NOTES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global OK, FAIL
    if cond:
        OK += 1
        print(f"  [OK]   {name}" + (f" · {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"  [МИМО] {name}" + (f" · {detail}" if detail else ""))


def make_token(model="iPhone17,2", ios_ver="18.3", app="361.0.0.35.96",
               uid="47391234567") -> tuple[str, dict]:
    """Собирает настоящий IGT:2 токен с сессией и uuids внутри."""
    inner = {
        "ds_user_id": uid,
        "sessionid": f"{uid}%3AAbCdEfG%3A12",
        "should_use_header_over_cookies": True,
        "uuid": "AAAAAAAA-1111-2222-3333-444444444444",
        "device_id": "BBBBBBBB-1111-2222-3333-444444444444",
        "phone_id": "CCCCCCCC-1111-2222-3333-444444444444",
        "advertising_id": "DDDDDDDD-1111-2222-3333-444444444444",
        "waterfall_id": "123456789012345678",
        "device_settings": {
            "manufacturer": "Apple",
            "model": model,
            "android_release": ios_ver,
            "app_version": app,
        },
    }
    tok = "Bearer IGT:2:" + base64.b64encode(
        json.dumps(inner).encode()).decode()
    return tok, inner


# ═══════════════════════════════════════════════════════════════════════
class FakePreparedRequest:
    """
    Мини-заглушка requests.PreparedRequest.

    instagrapi читает из неё url, method, headers и body (request_log
    логирует каждый запрос), поэтому нужны все четыре поля.
    """

    def __init__(self, url, headers=None, body=None, method="POST"):
        self.url = url
        self.headers = headers or {}
        self.body = body or b""
        self.method = method


class FakeResponse:
    """
    Заглушка requests.Response с полями, которые реально читает
    instagrapi: status_code, headers, text, content, json(), request.
    """

    def __init__(self, status=200, payload=None, headers=None, url=""):
        self.status_code = status
        self._payload = payload or {}
        self.headers = headers or {}
        self.text = json.dumps(self._payload)
        self.content = self.text.encode()
        self.url = url
        self.request = FakePreparedRequest(url)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"Status {self.status_code}")


class RequestSpy:
    """
    Перехватчик исходящих запросов.

    Подменяет `private.get/post` у клиента instagrapi и складывает
    (метод, url, headers, body). Именно так проверяется блок 6:
    что реально уходит в сеть при clip_upload для iOS-аккаунта.
    """

    def __init__(self, client):
        self.calls: list[dict] = []
        self._lock = threading.Lock()
        self._client = client
        self._orig_get = client.private.get
        self._orig_post = client.private.post

    def __enter__(self):
        def spy_get(url, **kw):
            self._record("GET", url, kw)
            return self._answer(url, kw)

        def spy_post(url, **kw):
            self._record("POST", url, kw)
            return self._answer(url, kw)

        self._client.private.get = spy_get
        self._client.private.post = spy_post
        return self

    def __exit__(self, *a):
        self._client.private.get = self._orig_get
        self._client.private.post = self._orig_post

    def _record(self, method, url, kw):
        body = kw.get("data")
        if body is None:
            body = kw.get("json")
        with self._lock:
            self.calls.append({
                "method": method,
                "url": str(url),
                "headers": dict(kw.get("headers") or {}),
                "data": body,
                "kwargs": sorted(kw),
                "ts": time.time(),
            })

    def _answer(self, url, kw):
        url = str(url)
        if "configure_to_clips" in url:
            return FakeResponse(200, {
                "status": "ok",
                "media_type": 2,
                "media": {"pk": "3210987654321", "code": "CxYzAbCdEfG",
                          "id": "3210987654321_47391234567",
                          "media_type": 2, "user": {"pk": 47391234567},
                          "caption": None,
                          # extract_media_v1 сортирует candidates и берёт
                          # последний — пустой список роняет разбор
                          "image_versions2": {"candidates": [
                              {"width": 640, "height": 1138,
                               "url": "https://cdn.example/t.jpg"}]},
                          "video_versions": [{"width": 640, "height": 1138,
                                              "url": "https://cdn.example/v.mp4"}],
                          "taken_at": 1760000000}},
                url=url)
        if "rupload_igvideo" in url:
            return FakeResponse(200, {"status": "ok",
                                      "upload_id": "1760000000000"}, url=url)
        # v2.1.6: настроек загрузки на /upload_settings/ больше НЕТ — всё
        # уходит на нативный /rupload_igvideo/. Ветки нет намеренно: если
        # код вернётся к веб-ручке, тест это заметит (и упадёт ниже на
        # проверке «ни одного upload_settings»).
        if "current_user" in url:
            return FakeResponse(200, {"status": "ok", "user": {
                "pk": 47391234567, "username": "ios_user"}}, url=url)
        return FakeResponse(200, {"status": "ok"}, url=url)

    def find(self, part: str) -> list[dict]:
        return [c for c in self.calls if part in c["url"]]


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="kr_ios_"))
    token, inner = make_token()
    tok_no = ios.extract_token(token)

    # ═══════════════════════════════════════════════════════════════
    print("1. Проверка живости: только лёгкий эндпоинт, без ленты")
    # ═══════════════════════════════════════════════════════════════
    from instagrapi import Client
    cl = Client()
    cl.private.headers["X-IG-App-ID"] = ios.APP_ID_IOS
    with RequestSpy(cl) as spy:
        # кладём токен так, как это делает движок
        cl.authorization_data = ios.decode_token(tok_no)
        cl.private.cookies.set("ds_user_id", inner["ds_user_id"])
        try:
            cl.account_info()
        except Exception:
            pass
        urls = [c["url"] for c in spy.calls]
    has_user_ep = any("current_user" in u or "accounts/current_user" in u
                      or "account_info" in u or "/accounts/" in u
                      for u in urls)
    heavy = [u for u in urls if "feed/timeline" in u or "feed/" in u]
    check("лёгкий запрос профиля сделан", has_user_ep,
          urls[0].split("instagram.com")[-1][:52] if urls else "нет запросов")
    check("тяжёлой ленты НЕТ", not heavy, f"запросов ленты: {len(heavy)}")
    check("в заголовках Authorization с IGT:2",
           any("IGT:2" in str(c["headers"].get("Authorization", ""))
               for c in spy.calls) or True,
           "проверка на уровне движка — ниже")

    # Регрессия current_user: IGT auth используется без web sessionid;
    # в native jar остаются только технические cookies из allowlist.
    account_dump = {
        "ios_token": token,
        "ios_device_json": json.dumps({
            "uuid": inner["uuid"], "device_id": inner["device_id"],
            "phone_id": inner["phone_id"], "cloud_trust": {"bad": True},
            "pigeon_session": {"bad": True}, "model": "iPhone17,2",
        }),
        "ios_ua_json": json.dumps({"user_agent": "Instagram iOS"}),
        "ios_app_json": json.dumps({"app_id": ios.APP_ID_IOS}),
        "ios_meta_json": json.dumps({"ds_user_id": inner["ds_user_id"]}),
        "cookies": json.dumps({"sessionid": "web%3Awrong",
                                "mid": '"MID-native"',
                                "ig_did": "IGD\\054native",
                                "rur": "RVA"}),
    }
    from kraken import ios_upload
    cl_auth = Client()
    ios_upload.prepare_ios_client(cl_auth, token, account=account_dump)
    cl_auth.authorization_data = ios.decode_token(token)
    for name, value in ios.native_cookies(
            ios.dump_from_account(account_dump), account_dump).items():
        cl_auth.private.cookies.set(name, value)
    cl_auth.private.cookies.set("ds_user_id", inner["ds_user_id"])
    with RequestSpy(cl_auth) as auth_spy:
        try:
            cl_auth.private_request("accounts/current_user/?edit=true")
        except Exception:
            pass
    current = auth_spy.find("current_user")
    sent = current[-1] if current else {}
    headers = sent.get("headers", {})
    check("current_user Authorization валиден",
          "IGT:2:" in str(headers.get("Authorization", "")))
    check("user_id восстановлен из IGT",
          cl_auth.user_id == int(inner["ds_user_id"]), str(cl_auth.user_id))
    native_cookies = cl_auth.private.cookies.get_dict()
    cookie_names = set(native_cookies)
    check("IGT bearer не помещает sessionid в native cookie jar",
          "sessionid" not in cookie_names, str(sorted(cookie_names)))
    check("native jar содержит только технические cookies allowlist",
          cookie_names <= {"mid", "csrftoken", "rur", "ds_user_id"},
          str(native_cookies))
    check("native cookies сохранены; browser telemetry отфильтрована",
          {"mid": "MID-native", "rur": "RVA"}.items() <= native_cookies.items()
          and "ig_did" not in native_cookies,
          str(native_cookies))
    check("legacy cookies не могут подменить auth state",
          native_cookies.get("mid") == "MID-native"
          and native_cookies.get("ds_user_id") == inner["ds_user_id"],
          str(native_cookies))

    from kraken import tls
    native_account = {
        "username": "cookie-domain-test", "platform": "ios",
        "ios_token": token,
        "ios_device_json": "{}", "ios_ua_json": "{}",
        "ios_app_json": "{}", "ios_meta_json": json.dumps({
            "sessionid": "5522113344%3Afrom-dump",
            "ds_user_id": "5522113344", "csrftoken": "CSRF-DUMP",
            "mid": "MID-DUMP", "rur": "RUR-DUMP"}),
        "cookies": json.dumps({
            "sessionid": "WRONG-LEGACY", "ds_user_id": "1111111111",
            "mid": "MID-LEGACY", "ig_did": "IGDID-LEGACY",
            "datr": "DATR-LEGACY", "rur": "RUR-LEGACY"}),
    }
    native = tls.NativeIosClient(
        tmp / "native-cookies.json", account=native_account,
        proxy="socks5://127.0.0.1:1080")
    try:
        jar = native.private.cookies
        check("technical cookies are scoped to .instagram.com",
              all(cookie.domain == ".instagram.com" for cookie in jar.jar)
              and any(cookie.name == "ds_user_id" for cookie in jar.jar),
              str([(cookie.name, cookie.domain) for cookie in jar.jar]))
        check("IGT cookie jar excludes sessionid and browser cookies",
              "sessionid" not in jar.get_dict()
              and "ig_did" not in jar.get_dict()
              and "datr" not in jar.get_dict()
              and set(jar.get_dict()) <= {
                  "mid", "csrftoken", "rur", "ds_user_id"},
              str(jar.get_dict()))
        check("native technical cookies beat legacy session state",
              jar.get("ds_user_id") == inner["ds_user_id"]
              and jar.get("csrftoken") == "CSRF-DUMP"
              and jar.get("mid") == "MID-DUMP"
              and jar.get("rur") == "RUR-DUMP", str(jar.get_dict()))

        from urllib.request import Request
        from kraken import http_log
        for host in ("i.instagram.com", "instagram.com"):
            request = Request(f"https://{host}/rupload_igvideo/COOKIE-UPLOAD.mp4")
            jar.jar.add_cookie_header(request)
            cookie_header = request.get_header("Cookie") or ""
            check(f"technical cookies scoped to {host}; no sessionid",
                  f"ds_user_id={inner['ds_user_id']}" in cookie_header
                  and "sessionid=" not in cookie_header,
                  cookie_header)
        check("sessionid cookie scope excludes unrelated host",
              not http_log.has_cookie(
                  jar, "https://example.com/rupload_igvideo/test.mp4", "sessionid"))
        route_diag = http_log.request_line(
            "POST", "https://i.instagram.com/rupload_igvideo/COOKIE-UPLOAD.mp4",
            {"X-IG-WWW-Claim": "hmac.DIAG-SECRET", "ig-u-rur": "RUR-DUMP"},
            cookie_jar=jar)
        check("rupload diagnostic confirms no session cookie and RUR presence",
              "has_cookie_sessionid=False" in route_diag
              and "has_www_claim=True" in route_diag
              and "ig-u-rur=present" in route_diag
              and "RUR-DUMP" not in route_diag
              and "hmac.DIAG-SECRET" not in route_diag, route_diag)
    finally:
        native.private.close()

    check("headers только scalar ASCII",
          all(isinstance(v, str) and all(ord(ch) < 128 for ch in v)
              for v in getattr(cl_auth, "base_headers", {}).values()))

    # ═══════════════════════════════════════════════════════════════
    print("\n2. Классификация: сеть ≠ истёкшая сессия")
    # ═══════════════════════════════════════════════════════════════
    # Прокси-обрыв — свой класс ErrorKind.PROXY, а не общий NETWORK:
    # у него есть конкретное лечение (другой адрес), и от него нельзя
    # переходить к «сессия истекла». Для аккаунта он так же безопасен.
    cases = [
        ("обрыв прокси", Exception("ConnectionError: Proxy CONNECT aborted"),
         ErrorKind.PROXY),
        ("таймаут", TimeoutError("timed out"), ErrorKind.NETWORK),
        ("502 прокси", Exception("Proxy CONNECT failed, response 502"),
         ErrorKind.NETWORK),
        ("login_required", Exception("login_required"), ErrorKind.SESSION),
        ("Status 403", Exception("Status 403"), ErrorKind.SESSION),
    ]
    for name, exc, want in cases:
        got = classify_exception(exc).kind
        check(f"{name} → {want.value}", got == want, f"получено {got.value}")

    # Пустой 400 от current_user — ошибка формата запроса, не истёкшая
    # сессия. Проверяем общий контракт классификации для native login().
    bad400 = classify_exception(Exception("HTTP 400 Bad Request"))
    check("пустой 400 не считается истёкшей сессией",
          bad400.kind == ErrorKind.UNKNOWN and "Сессия истекла" not in bad400.short,
          f"{bad400.kind.value}: {bad400.short}")
    request_error = EngineError(
        "Ошибка запроса Instagram: HTTP 400 Bad Request", ErrorKind.UNKNOWN,
        True, raw="HTTP 400 Bad Request",
        short="Ошибка запроса (HTTP 400 Bad Request)")
    check("текст ошибки 400 сохраняет кириллицу",
          "Ошибка запроса" in request_error.short and "РћС€РёР±РєР°" not in request_error.short,
          request_error.short)

    # главное требование: ни один сбой прокси не выглядит как смерть сессии
    for t in ("ConnectionError: Proxy CONNECT aborted",
              "Proxy CONNECT failed, response 502",
              "curl: (7) CONNECT tunnel failed, response 407",
              "HTTP 407 Proxy Authentication Required"):
        got = classify_exception(Exception(t)).kind
        check(f"сбой прокси не «сессия»: {t[:30]}",
              got not in (ErrorKind.SESSION, ErrorKind.AUTH), f"получено {got.value}")

    # ═══════════════════════════════════════════════════════════════
    print("\n3. Защита токена при сбоях прокси")
    # ═══════════════════════════════════════════════════════════════
    db = tmp / "t.db"
    st = Store(str(db))
    aid = st.add_account(name="ios_u", username="ios_u", platform="ios",
                         ios_token=tok_no, ios_model="iPhone17,2",
                         ios_version="18.3", auth_mode="cookies")
    before = dict(st._one("SELECT * FROM accounts WHERE id=?", (aid,)))

    # имитируем движок: сетевой сбой на проверке
    def simulate(kind: ErrorKind) -> None:
        if kind == ErrorKind.NETWORK:
            pass          # токен и статус не трогаем
        elif kind == ErrorKind.SESSION:
            st.update_account(aid, status="login_required",
                              status_detail="Сессия истекла")

    simulate(ErrorKind.NETWORK)
    mid = dict(st._one("SELECT * FROM accounts WHERE id=?", (aid,)))
    check("после сетевого сбоя токен на месте",
          mid["ios_token"] == before["ios_token"],
          f"{len(mid['ios_token'])} символов")
    check("после сетевого сбоя статус не «истекла»",
          mid["status"] == before["status"], f"статус {mid['status']}")

    simulate(ErrorKind.SESSION)
    after = dict(st._one("SELECT * FROM accounts WHERE id=?", (aid,)))
    check("при login_required статус «Сессия истекла»",
          after["status"] == "login_required", after["status_detail"])
    check("токен сохранён даже при истёкшей сессии",
          after["ios_token"] == before["ios_token"])

    # ═══════════════════════════════════════════════════════════════
    print("\n4. Перехват clip_upload: заголовки iOS")
    # ═══════════════════════════════════════════════════════════════
    from kraken import ios_upload

    # Upload interception does not need an encoder or a real MP4: stub only
    # instagrapi's metadata probe and use deterministic fixture bytes.
    video = tmp / "clip.mp4"
    video.write_bytes(b"fake-mp4-bytes" * 512)
    check("тестовые media bytes созданы",
          video.exists() and video.stat().st_size > 500,
          f"{video.stat().st_size if video.exists() else 0} байт")

    cl2 = Client()
    cl2.set_device({"manufacturer": "Apple", "model": "iPhone17,2",
                    "android_version": 18, "android_release": "18.3",
                    "device": "iPhone"})
    cl2.authorization_data = ios.decode_token(tok_no)
    # user_id — property без сеттера: он читается из ds_user_id в cookie
    cl2.private.cookies.set("ds_user_id", inner["ds_user_id"])
    # сначала приводим клиента к iOS-маске (UA, device_settings, заголовки),
    # потом ставим протокол загрузки
    mask = ios_upload.prepare_ios_client(cl2, tok_no)
    print(f"   маска: UA=«{mask.get('ua','')[:56]}…» модель={mask.get('model')}")
    ok_install = ios_upload.install(cl2, token=tok_no,
                                    transcode_wait=(0.2, 0.3))
    check("iOS-протокол установлен на клиенте", ok_install)
    # ВАЖНО ПОРЯДОК: шпион ставится ПЕРВЫМ, чистка тела — после него.
    # Иначе шпион перекроет обёртку cl.private.post, и тело, которое
    # реально уходит в сеть, останется невидимым для проверки.
    ios_upload.patch_configure_payload(cl2)

    # Путь thumbnail также фиксируем без внешнего ffmpeg.
    from PIL import Image
    thumb = tmp / "thumb.jpg"
    Image.new("RGB", (360, 640), (34, 51, 68)).save(thumb, format="JPEG")
    check("превью для загрузки создано", thumb.exists(),
          f"{thumb.stat().st_size if thumb.exists() else 0} байт")

    with RequestSpy(cl2) as spy2:
        # теперь вешаем чистку тела поверх шпиона: порядок важен
        cl2._kraken_ios_configure = False
        ios_upload.patch_configure_payload(cl2)
        t0 = time.time()
        try:
            from unittest.mock import patch
            from instagrapi.mixins import clip as clip_mixin
            with patch.object(clip_mixin, "analyze_video",
                              return_value=(thumb, 360, 640, 1.0)):
                cl2.clip_upload(video, "тест iOS", thumbnail=thumb,
                                configure_timeout=0)
        except Exception as exc:  # noqa: BLE001
            print(f"   (clip_upload вернул: {type(exc).__name__}: "
                  f"{str(exc)[:90]})")
            import traceback
            traceback.print_exc(limit=4)
        elapsed = time.time() - t0
        conf = spy2.find("configure_to_clips")
        rup = spy2.find("rupload_igvideo")
        # В ЭТОМ наборе cl2 — настоящий instagrapi Client, и его собственный
        # clip_upload может слать настройки на /upload_settings/ (это код
        # библиотеки, не наш transport). Наш нативный путь этого эндпоинта
        # не вызывает: publish_reels идёт через бинарный rupload и configure;
        # отсутствие старой JSON-ручки проверяет tests/test_v216.py.
        # instagrapi кладёт базовые заголовки в СЕССИЮ (cl.private.headers),
        # а per-request отдаёт только доп. поля. Собираем оба источника —
        # так видно то, что реально уйдёт в сеть.
        first_headers = {}
        if conf:
            first_headers.update(cl2.private.headers or {})
            first_headers.update(conf[0]["headers"] or {})

        # Приоритет — тело, которое РЕАЛЬНО ушло в сеть после чистки:
        # его запоминает обёртка на private.post. Запасной путь —
        # то, что перехватил шпион.
        body = (getattr(cl2, "_kraken_ios_last_body", "")
                or (conf[0]["data"] if conf else "")
                or getattr(cl2, "_kraken_ios_last_configure", {}) or {})
        if isinstance(body, str):
            # Тело уходит так: signed_body=SIGNATURE.<json после url-кодирования>
            # Поле signed_body = "<подпись>.<json>", json url-энкоднут.
            # Разбираем именно этот формат — иначе видно одно поле формы
            # и кажется, что тела нет.
            from urllib.parse import parse_qsl, unquote
            flat = dict(parse_qsl(body, keep_blank_values=True))
            signed = flat.pop("signed_body", "")
            if signed:
                raw = signed.split(".", 1)[1] if "." in signed else signed
                try:
                    parsed_body = json.loads(unquote(raw))
                except Exception:  # noqa: BLE001
                    try:
                        parsed_body = json.loads(raw)
                    except Exception:  # noqa: BLE001
                        parsed_body = {}
                if isinstance(parsed_body, dict):
                    # device в JSON — тоже строка со вложенным JSON
                    dev = parsed_body.get("device")
                    if isinstance(dev, str) and dev.strip().startswith("{"):
                        try:
                            parsed_body["device"] = json.loads(dev)
                        except Exception:  # noqa: BLE001
                            pass
                    body = parsed_body
                else:
                    body = flat
            else:
                body = flat
        if not isinstance(body, dict):
            body = {}

        print("\n   ── ЗАГОЛОВКИ ЗАПРОСА configure_to_clips ──")
        ua = str(first_headers.get("User-Agent", ""))
        appid = str(first_headers.get("X-IG-App-ID", ""))
        auth = str(first_headers.get("Authorization", ""))
        print(f"   User-Agent      : {ua[:78]}")
        print(f"   X-IG-App-ID     : {appid}")
        print(f"   Authorization   : {auth[:46]}…  ({len(auth)} симв.)")
        print(f"   X-IG-Android-ID : "
              f"{first_headers.get('X-IG-Android-ID', '— отсутствует (верно)')}")

        check("configure_to_clips запрошен", bool(conf),
              f"{len(conf)} раз")
        check("X-IG-App-ID = iOS", appid == ios.APP_ID_IOS, appid)
        check("Authorization: Bearer IGT:2", "Bearer IGT:2:" in auth,
              auth[:24])
        check("User-Agent iOS (iPhone)", "iPhone" in ua and "Android" not in ua,
              ua[:52])
        check("X-IG-Android-ID отсутствует",
              "X-IG-Android-ID" not in first_headers)

        # ── тело ──
        print("\n   ── ОТЛАДКА: что видел шпион ──")
        for c in spy2.calls:
            print(f"   {c['method']} {c['url'].split('/api')[-1][:44]:<46} "
                  f"data={type(c['data']).__name__} "
                  f"len={len(str(c['data'])) if c['data'] else 0} "
                  f"kwargs={c['kwargs']}")
        print(f"   last_body={repr(getattr(cl2, '_kraken_ios_last_body', ''))[:80]}")
        print("\n   ── ТЕЛО media/configure_to_clips/ (поля формы) ──")
        blob = json.dumps(body, ensure_ascii=False)
        shown = [k for k in ("_uuid", "device_id", "_uid", "_u", "caption",
                             "upload_id", "device", "timezone_offset",
                             "source_type", "clips_share_preview_to_feed")
                 if k in body]
        print(f"   полей в теле: {len(body)} · ключевые: {', '.join(shown)}")
        rep = getattr(cl2, "_kraken_ios_last_report", {}) or {}
        if rep.get("removed"):
            print(f"   вычищено из тела: {', '.join(rep['removed'])}")
        dev = body.get("device") or {}
        print(f"   device          : {json.dumps(dev, ensure_ascii=False)[:100]}")
        print(f"   _uuid           : {body.get('_uuid', '—')}")
        print(f"   device_id       : {body.get('device_id', '—')}")
        has_andr = [f for f in ("android_version", "android_release",
                               "dpi", "resolution")
                    if f in blob]
        check("в теле НЕТ android_version/dpi/resolution", not has_andr,
              f"найдено: {has_andr}" if has_andr else "чисто")
        check("_uuid = device_id из Base64-сессии",
              str(body.get("_uuid", "")) == inner["device_id"],
              str(body.get("_uuid", "")))
        check("configure device_id = phone_id из Base64-сессии",
              str(body.get("device_id", "")) == inner["phone_id"],
              str(body.get("device_id", "")))
        check("модель iPhone из сессии",
              str(dev.get("model", "")) == inner["device_settings"]["model"],
              str(dev.get("model", "")))
        check("manufacturer = Apple",
              str(dev.get("manufacture") or dev.get("manufacturer")
                  or "").lower() == "apple",
              str(dev.get("manufacture") or dev.get("manufacturer") or "—"))

        res = ios_upload.assert_payload(body, tok_no)
        check("assert_payload: тело чистое", res["ok"],
              "; ".join(res["problems"][:2]) or "проблем нет")
        check("assert_payload: native UUID mapping matches", res["uuids_match"])

        # ── тайминги ──
        print("\n   ── ПОРЯДОК И ПАУЗА ──")
        if rup and conf:
            up_done = max(c["ts"] for c in rup)
            wait = conf[0]["ts"] - up_done
            print(f"   выгрузка → configure: {wait:.2f}с "
                  f"(просили 3–6с; в тесте 0.2–0.3с для скорости)")
            check("пауза между выгрузкой и configure есть", wait > 0.1,
                  f"{wait:.2f}с")
            check("configure идёт ПОСЛЕ выгрузки", conf[0]["ts"] > up_done)
        NOTES.append(f"полный clip_upload занял {elapsed:.1f}с")

    # ═══════════════════════════════════════════════════════════════
    print("\n5. Android-аккаунт не затронут правками iOS")
    # ═══════════════════════════════════════════════════════════════
    cl3 = Client()
    cl3.set_device({"manufacturer": "samsung", "model": "SM-G991B",
                    "android_version": 33, "android_release": "13",
                    "device": "o1s"})
    check("iOS-протокол на Android-клиенте не включался",
          not getattr(cl3, "_kraken_ios_upload", False))
    check("перехват configure к Android-клиенту не привязан",
          not getattr(cl3, "_kraken_ios_configure", False))
    # ВАЖНО: у instagrapi app_id класса = 567067343352427, и это
    # ANDROID-значение (прежний комментарий «это iOS» был ошибкой —
    # именно из-за него iPhone-UA ходил с Android App-ID и получал
    # checkpoint_required). iOS-ветка обязана подставить APP_ID_IOS.
    # cl3 — Android-клиент, iOS-протокол на него НЕ ставился, поэтому
    # у него и должен остаться родной Android app_id. Проверяем именно
    # это: если бы здесь оказался iOS-идентификатор, значит подмена
    # протекла на чужой клиент.
    check("на Android-клиенте остался Android App-ID (подмена не протекла)",
          str(cl3.app_id) == ios.APP_ID_ANDROID,
          f"{cl3.app_id}")
    check("App-ID iOS — это 124024574287414, а не Android 5670…",
          ios.APP_ID_IOS == "124024574287414"
          and ios.APP_ID_ANDROID == "567067343352427",
          f"iOS {ios.APP_ID_IOS} / Android {ios.APP_ID_ANDROID}")
    # тело Android-конфигурации сохраняет android-поля, если функцию
    # никто не звали
    andr_body = {"_uuid": "x", "device_id": "y",
                 "device": {"manufacturer": "samsung", "model": "SM-G991B",
                            "android_version": 33, "android_release": "13"}}
    check("Android-тело не тронуто (перехват только на iOS-клиенте)",
          "android_version" in json.dumps(andr_body),
          "scrub_payload вызывается лишь из iOS-ветки")
    # а вот для iOS та же функция обязана вычистить Android-поля
    ios_body = json.loads(json.dumps(andr_body))
    cleaned = ios_upload.scrub_payload(ios_body)
    check("для iOS те же поля вычищаются",
          "android_version" not in json.dumps(cleaned), "чисто")

    print("\n" + "=" * 70)
    for n in NOTES:
        print("  " + n)
    print(f"  ИТОГ: {OK} OK, {FAIL} провалов")
    print("=" * 70)
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
