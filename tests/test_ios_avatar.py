"""
Тест: установка аватарки нативным iOS-протоколом.

Требования ТЗ (модуль 3.2):
  • одна попытка перед первым роликом пачки;
  • rupload_igphoto БЕЗ Android-полей (retry_context, xsharing_user_ids);
  • POST /api/v1/accounts/change_profile_picture/ с upload_id;
  • явный результат в лог: ✅ установлена / ⚠️ не установлена.

Запуск: python3 tests/test_ios_avatar.py
"""
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

OK, FAIL = [], []


def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"[{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f"   ({detail})" if detail else ""))


class FakeResp:
    def __init__(self, status=200, payload=None, text=""):
        self.status_code = status
        self._payload = payload or {}
        self.text = text or json.dumps(self._payload)

    def json(self):
        return self._payload


class FakeCookie:
    def __init__(self, name, value):
        self.name, self.value = name, value
        self.domain, self.path = ".instagram.com", "/"


class FakeCookieJar(list):
    def clear(self, domain, path, name):
        self[:] = [cookie for cookie in self
                   if not (cookie.domain == domain and cookie.path == path
                           and cookie.name == name)]


class FakeSession:
    """Запоминает всё, что уходит в сеть."""

    def __init__(self, status=200, payload=None):
        self.calls = []
        self.status = status
        self.payload = payload if payload is not None else {"status": "ok"}
        self.headers = {
            "Authorization": "Bearer IGT:2:avatar-test",
            "X-IG-WWW-Claim": "hmac.avatar-claim",
            "ig-u-rur": "RVA,AVATAR",
        }
        self.cookies = FakeCookieJar([
            FakeCookie("sessionid", "must-not-send"),
            FakeCookie("mid", "MID-AVATAR"),
            FakeCookie("csrftoken", "CSRF-AVATAR"),
            FakeCookie("rur", "RVA,AVATAR"),
            FakeCookie("ds_user_id", "5522113344"),
        ])

    def post(self, url, **kw):
        self.calls.append({"url": url, "kw": kw})
        return FakeResp(self.status, self.payload)


class FakeClient:
    def __init__(self, session):
        self.private = session
        self.app_id = "124024574287414"
        self.authorization_data = {"authorization":
                                   "Bearer IGT:2:avatar-test"}
        self._kraken_ios_uuids = {"uuid": "U-1", "device_id": "D-2"}


from kraken import ios_avatar  # noqa: E402

# ── готовим картинку ──
tmp = Path("/tmp/kraken_avatar_test")
tmp.mkdir(parents=True, exist_ok=True)
img = tmp / "аватар.jpg"
from PIL import Image  # noqa: E402
Image.new("RGB", (1600, 1200), (30, 140, 200)).save(img, quality=95)

print("=" * 74)
print("1. R UPLOAD ФОТО: ЧИСТЫЕ iOS-ПАРАМЕТРЫ")
print("=" * 74)

sess = FakeSession()
client = FakeClient(sess)
steps = []
res = ios_avatar.set_profile_picture(
    client, img, on_step=lambda t, lv="info": steps.append(t), dump=False)

chk("результат ok", res["ok"] is True, str(res))
chk("upload_id получен", bool(res["upload_id"]), res["upload_id"])
chk("сделано 2 запроса (фото + смена)", len(sess.calls) == 2,
    f"{len(sess.calls)}")

up = sess.calls[0]
chk("первый запрос — rupload_igphoto",
    "rupload_igphoto" in up["url"], up["url"][:60])
hdrs = up["kw"]["headers"]
chk("Content-Length соответствует rupload bytes",
    hdrs.get("Content-Length") == str(len(up["kw"]["data"])))
rup = json.loads(hdrs["X-Instagram-Rupload-Params"])
chk("в Rupload-Params НЕТ retry_context", "retry_context" not in rup, str(rup))
chk("в Rupload-Params НЕТ xsharing_user_ids",
    "xsharing_user_ids" not in rup, str(rup))
chk("в Rupload-Params НЕТ is_sidecar", "is_sidecar" not in rup, str(rup))
chk("upload_id и media_type на месте",
    rup.get("upload_id") and rup.get("media_type") == "1", str(rup))
chk("X-IG-App-ID = iOS", hdrs.get("X-IG-App-ID") == "124024574287414",
    str(hdrs.get("X-IG-App-ID")))
chk("X_Entity-Type = image/jpeg", hdrs.get("X-Entity-Type") == "image/jpeg",
    str(hdrs.get("X-Entity-Type")))
chk("X_FB_PHOTO_WATERFALL_ID есть", bool(hdrs.get("X_FB_PHOTO_WATERFALL_ID")))
chk("Offset = 0", hdrs.get("Offset") == "0")
chk("rupload использует Bearer IGT:2",
    hdrs.get("Authorization") == "Bearer IGT:2:avatar-test",
    str(hdrs.get("Authorization")))
chk("rupload передаёт актуальный claim и RUR",
    hdrs.get("X-IG-WWW-Claim") == "hmac.avatar-claim"
    and hdrs.get("ig-u-rur") == "RVA,AVATAR",
    f"{hdrs.get('X-IG-WWW-Claim')} / {hdrs.get('ig-u-rur')}")
chk("sessionid не отправлен и удалён из cookie jar",
    "sessionid" not in {cookie.name for cookie in sess.cookies}
    and "Cookie" not in hdrs,
    str([cookie.name for cookie in sess.cookies]))

# Android-заголовков нет в наборе заголовков загрузки
chk("нет X-IG-Android-ID в заголовках загрузки",
    "X-IG-Android-ID" not in hdrs)
chk("нет X-IG-Capabilities", "X-IG-Capabilities" not in hdrs)
chk("нет X-FB-HTTP-Engine", "X-FB-HTTP-Engine" not in hdrs)

print()
print("=" * 74)
print("2. СМЕНА АВАТАРКИ: ПРЯМОЙ iOS-ЭНДПОИНТ")
print("=" * 74)

ch = sess.calls[1]
chk("второй запрос — change_profile_picture",
    "/api/v1/accounts/change_profile_picture/" in ch["url"], ch["url"])
raw_form = ch["kw"]["data"]
form = parse_qs(raw_form, keep_blank_values=True)
signed_body = form.get("signed_body", [""])[0]
body = json.loads(signed_body.split(".", 1)[1])
chk("тело signed_body закодировано как URL-form",
    raw_form.startswith("signed_body=SIGNATURE.")
    and "%7B" in raw_form and "%22" in raw_form,
    raw_form[:90])
chk("change_profile_picture использует Bearer и без sessionid",
    ch["kw"]["headers"].get("Authorization") == "Bearer IGT:2:avatar-test"
    and "sessionid" not in {cookie.name for cookie in sess.cookies}
    and "Cookie" not in ch["kw"]["headers"])
chk("upload_id в теле", body.get("upload_id") == res["upload_id"], str(body))
chk("родной _uuid в теле", body.get("_uuid") == "U-1", str(body))
chk("родной device_id в теле", body.get("device_id") == "D-2", str(body))
chk("use_fbuploader", str(body.get("use_fbuploader")).lower() == "true")

print()
print("=" * 74)
print("3. ЯВНЫЙ РЕЗУЛЬТАТ В ЛОГ (запрет тихого пропуска)")
print("=" * 74)

chk("успех записан в шаги",
    any("✅ аватарка установлена" in t and img.name in t for t in steps),
    steps[-1] if steps else "шагов нет")

# неудача: Instagram ответил 400
bad = FakeSession(status=400, payload={"status": "fail",
                                       "message": "invalid upload"})
steps2 = []
res2 = ios_avatar.set_profile_picture(
    FakeClient(bad), img,
    on_step=lambda t, lv="info": steps2.append(t), dump=False)
chk("неудача → ok=False", res2["ok"] is False, str(res2))
chk("rupload HTTP error sets avatar_update_status=failed",
    res2["avatar_update_status"] == "failed", str(res2))
chk("неудача содержит HTTP-код", "400" in res2["error"], res2["error"])
chk("неудача записана в лог с ⚠️",
    any("⚠️ аватарка не установлена" in t for t in steps2),
    steps2[-1] if steps2 else "нет")

# Instagram ответил 200, но status=fail
soft = FakeSession(status=200, payload={"status": "fail",
                                        "message": "try again later"})
res3 = ios_avatar.set_profile_picture(FakeClient(soft), img, dump=False)
chk("status=fail тоже считается неудачей", res3["ok"] is False, str(res3))
chk("rupload status=fail sets avatar_update_status=failed",
    res3["avatar_update_status"] == "failed", str(res3))

# файла нет — не тихий пропуск, а явная причина
res4 = ios_avatar.set_profile_picture(FakeClient(FakeSession()),
                                      tmp / "нет_такого.jpg", dump=False)
chk("нет файла → ok=False с причиной", res4["ok"] is False, res4["error"][:50])

print()
print("=" * 74)
print("4. КАРТИНКА: ASPECT RATIO СОХРАНЯЕТСЯ, EDGE ≤1080")
print("=" * 74)

from kraken import ios_avatar as ia  # noqa: E402
data, mime = ia._image_bytes(img)
chk("отдано JPEG", mime == "image/jpeg", mime)
import io  # noqa: E402
out = Image.open(io.BytesIO(data))
chk("исходное соотношение сторон сохранено",
    out.size[0] * 1200 == out.size[1] * 1600, str(out.size))
chk("не больше 1080", max(out.size) <= 1080, str(out.size))

print()
print("-" * 74)
print(f"ИТОГ: {len(OK)}/{len(OK) + len(FAIL)} проверок пройдено")
if FAIL:
    print("ПРОВАЛЫ:")
    for f in FAIL:
        print("  -", f)
    sys.exit(1)
