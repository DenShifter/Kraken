"""
Доработка 2: жёсткий приоритет телефона и версий из Base64-сессии.

Проверяем то, что ломалось: при 3+ потоках каждый аккаунт заливался с ОДНИМ
телефоном из Конфигурации («Авто» → iPhone17,2 / iOS 18.3), хотя в его
Base64-сессии лежал родной iPhone11,6 на iOS 16.4.1.

Тест поднимает два потока ОДНОВРЕМЕННО на аккаунтах с разными моделями,
ставит настройки «Авто» (худший случай — генератор включён) и проверяет
по перехвату заголовков и по device_settings, что каждый поток ушёл со
своим родным User-Agent и своими uuids.
"""
import base64
import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken.engines.api_engine import (  # noqa: E402
    ApiEngine, FROM_SESSION, apply_device_emulation, is_from_session,
)
from kraken import parser as accparser  # noqa: E402

OK, FAIL = [], []


def check(cond, name, detail=""):
    (OK if cond else FAIL).append(name)
    mark = "OK  " if cond else "ПРОВАЛ"
    print(f"  [{mark}] {name}" + (f" · {detail}" if detail else ""))
    return cond


def make_dump(model, os_version, os_build, resolution, scale,
              ua_version, build_number, app_id, tz_name, locale,
              phone_id, device_id, guid, family_id, machine_id):
    """Base64-дамп ровно в том формате, в каком его присылают селлеры."""
    return {
        "session": {
            "authorization": ("Bearer IGT:2:eyJkc191c2VyX2lkIjoiNTUyMjExMzM0"
                              "NCIsInNlc3Npb25pZCI6Ijc4OTBhYmNkZWYifQ=="),
            "ds_user_id": "5522113344",
            "mid": "Xk9pQwABAAH8zYvN1t2b3c4d5e6f7g8h",
            "csrf": "aBcD1234EfGh5678IjKl9012MnOp3456",
            "www_claim": "hmac.AR2XyZdef",
        },
        "device": {
            "guid": guid, "family_device_id": family_id,
            "phone_id": phone_id, "device_id": device_id,
            "pigeon_session": "PS-1", "fb_anon_id": "FB-1",
            "waterfall_id": "WF-1", "reg_flow_id": "RF-1",
            "aac_jid": 123456, "machine_id": machine_id,
            "cloud_trust": "CT-1",
        },
        "ua_profile": {
            "device_model": model, "os_version": os_version,
            "os_build": os_build, "resolution": resolution, "scale": scale,
            "locale": locale, "tz_name": tz_name, "ua_version": ua_version,
            "build_number": build_number,
        },
        "app": {
            "app_id": app_id, "version": ua_version,
            "build_number": build_number, "bloks_version": "bloks-abc123",
        },
        "cookies": [],
    }


def account_from_dump(login, dump, acc_id):
    """Строка импорта → поля аккаунта, как их сохраняет api.py."""
    line = f"{login}:pass12345::" + base64.b64encode(
        json.dumps(dump).encode()).decode()
    p = accparser.normalize(line)
    p["raw"] = line
    shaped = accparser.split_platform_session(p, "ios")
    return {
        "id": acc_id, "name": login, "username": login,
        "platform": "ios", "ios_token": shaped["ios_token"],
        "ios_model": shaped["ios_model"],
        "ios_version": shaped["ios_version"],
        "ios_device_json": json.dumps(shaped.get("ios_device") or {},
                                      ensure_ascii=False),
        "ios_ua_json": json.dumps(shaped.get("ios_ua") or {},
                                  ensure_ascii=False),
        "ios_app_json": json.dumps(shaped.get("ios_app") or {},
                                   ensure_ascii=False),
        "ios_meta_json": json.dumps(shaped.get("ios_session_meta") or {},
                                    ensure_ascii=False),
        "cookies": "", "password": "", "auth_mode": "cookies",
    }, line


# ═══════════════════════════════════════════════════════════════════
#  1. Значение «Из сессии аккаунта» само по себе
# ═══════════════════════════════════════════════════════════════════

# Keep the standalone concurrency audit inert during pytest collection.
def main():
    print("\n1. Значение селекта «Из сессии аккаунта»")
    check(is_from_session(FROM_SESSION) and FROM_SESSION == "session",
          "константа = 'session'", FROM_SESSION)
    check(is_from_session("session") and not is_from_session("auto")
          and not is_from_session("ios18.3"),
          "распознаётся только 'session'")

    dev = {"model": "iPhone11,6", "android_release": "16.4.1",
           "app_version": "456.0.0.36.62", "version_code": "1114925422"}
    keep = apply_device_emulation(dev, "session", "session", "ios")
    check(keep.get("model") == "iPhone11,6", "генератор не тронул модель",
          keep.get("model"))
    check(keep.get("android_release") == "16.4.1", "генератор не тронул iOS",
          keep.get("android_release"))
    check(keep.get("app_version") == "456.0.0.36.62",
          "генератор не тронул версию IG", keep.get("app_version"))

    auto = apply_device_emulation(dev, "auto", "auto", "ios")
    check(auto.get("model") != "iPhone11,6" or auto.get("android_release") != "16.4.1",
          "«Авто» действительно подменяет (контроль)", f"{auto.get('model')} / {auto.get('android_release')}")


    # ═══════════════════════════════════════════════════════════════════
    #  2. Два аккаунта с разными моделями в Base64
    # ═══════════════════════════════════════════════════════════════════
    print("\n2. Разбор двух дампов с разными моделями")
    d1 = make_dump("iPhone11,6", "16.4.1", "20E252", "1242x2688", "3.00",
                   "456.0.0.36.62", "1114925422", "124024574287414",
                   "America/New_York", "en_US",
                   "11111111-2222-3333-4444-555555555555",
                   "android-aaaa1111bbbb2222", "GUID-AAAA", "FAM-AAAA", "MACH-AAAA")
    d2 = make_dump("iPhone10,6", "16.7.2", "20H115", "1125x2436", "3.00",
                   "449.0.0.52.84", "347086690", "124024574287414",
                   "Europe/Kyiv", "ru_RU",
                   "99999999-8888-7777-6666-555555555555",
                   "android-cccc3333dddd4444", "GUID-BBBB", "FAM-BBBB", "MACH-BBBB")

    acc1, line1 = account_from_dump("phone_11_6", d1, 101)
    acc2, line2 = account_from_dump("phone_10_6", d2, 102)
    check(acc1["ios_model"] == "iPhone11,6" and acc1["ios_version"] == "16.4.1",
          "дамп 1 → iPhone11,6 / 16.4.1", f"{acc1['ios_model']} / {acc1['ios_version']}")
    check(acc2["ios_model"] == "iPhone10,6" and acc2["ios_version"] == "16.7.2",
          "дамп 2 → iPhone10,6 / 16.7.2", f"{acc2['ios_model']} / {acc2['ios_version']}")


    # ═══════════════════════════════════════════════════════════════════
    #  3. Движок: конфигурация «Авто», а устройство — из сессии
    # ═══════════════════════════════════════════════════════════════════
    print("\n3. session_device(): «Авто» в настройках не перебивает сессию")
    settings_auto = {
        "device_platform": "ios",
        "ios_version": "auto",      # худший случай: генератор включён
        "ig_version": "auto",
        "tls_mode": "ios",
    }
    sessions_tmp = tempfile.TemporaryDirectory(prefix="kr_test_session_device_")
    sessions = Path(sessions_tmp.name)

    e1 = ApiEngine(acc1, sessions / "a1",
                   "http://u:p@127.0.0.1:8000", dict(settings_auto))
    e2 = ApiEngine(acc2, sessions / "a2",
                   "http://u:p@127.0.0.1:8000", dict(settings_auto))
    dev1, dev2 = e1.session_device(), e2.session_device()

    check(dev1.get("model") == "iPhone11,6", "движок 1: модель из сессии",
          dev1.get("model"))
    check(dev1.get("android_release") == "16.4.1", "движок 1: iOS из сессии",
          dev1.get("android_release"))
    check(dev1.get("app_version") == "456.0.0.36.62", "движок 1: IG из сессии",
          dev1.get("app_version"))
    check(dev1.get("phone_id") == "11111111-2222-3333-4444-555555555555",
          "движок 1: phone_id 1-в-1", str(dev1.get("phone_id"))[:20])
    check(dev1.get("device_id") == "GUID-AAAA"
          and not str(dev1.get("device_id") or "").lower().startswith("android-"),
          "движок 1: Android device_id отброшен, сохранён iOS guid",
          dev1.get("device_id"))
    check(dev1.get("resolution") == "1242x2688",
          "движок 1: физическое разрешение из сессии",
          dev1.get("resolution"))
    check(dev1.get("tz_name") == "America/New_York", "движок 1: таймзона",
          dev1.get("tz_name"))

    check(dev2.get("model") == "iPhone10,6", "движок 2: модель из сессии",
          dev2.get("model"))
    check(dev2.get("android_release") == "16.7.2", "движок 2: iOS из сессии",
          dev2.get("android_release"))
    check(dev2.get("app_version") == "449.0.0.52.84", "движок 2: IG из сессии",
          dev2.get("app_version"))
    check(dev2.get("phone_id") == "99999999-8888-7777-6666-555555555555",
          "движок 2: phone_id 1-в-1", str(dev2.get("phone_id"))[:20])
    check(dev2.get("resolution") == "1125x2436",
          "движок 2: физическое разрешение из сессии",
          dev2.get("resolution"))

    check(dev1.get("model") != dev2.get("model"),
          "две модели не схлопнулись в одну",
          f"{dev1.get('model')} vs {dev2.get('model')}")

    # _device() обязан отдать то же самое даже при «Авто» в настройках
    full1, full2 = e1._device(), e2._device()
    check(full1.get("model") == "iPhone11,6" and full1.get("android_release") == "16.4.1",
          "_device(): подмена «Авто» заблокирована (1)",
          f"{full1.get('model')} / {full1.get('android_release')}")
    check(full2.get("model") == "iPhone10,6" and full2.get("android_release") == "16.7.2",
          "_device(): подмена «Авто» заблокирована (2)",
          f"{full2.get('model')} / {full2.get('android_release')}")


    # ═══════════════════════════════════════════════════════════════════
    #  4. Два потока ОДНОВРЕМЕННО: перехват User-Agent каждого
    # ═══════════════════════════════════════════════════════════════════
    print("\n4. Два потока одновременно: у каждого свой User-Agent")
    captured = {}
    lock = threading.Lock()


    def run_thread(engine, key, barrier):
        """
        Собирает NativeIosClient и снимает его заголовки.

        Текущий `ApiEngine.login()` использует собственную гидратацию
        NativeIosClient; здесь дополнительно проверяется helper-маска
        (`prepare_ios_client`) для совместимых вызовов. Без явного вызова helper
        тест проверил бы только заголовки, собранные из колонок аккаунта.
        """
        barrier.wait(timeout=10)
        cl = engine._build(for_login=True)
        try:
            from kraken import ios_session as ios
            from kraken import ios_upload
            token = ios.extract_token(
                str(engine.account.get("ios_token") or "")) or ""
            if token:
                ios_upload.prepare_ios_client(
                    cl, token, account=dict(engine.account))
        except Exception as exc:  # noqa: BLE001
            print(f"     маска не встала ({key}): {type(exc).__name__}: {exc}")
        with lock:
            captured[key] = {
                "ua": cl.user_agent,
                "private_ua": cl.private.headers.get("User-Agent", ""),
                "app_id": cl.private.headers.get("X-IG-App-ID", ""),
                "android_id": cl.private.headers.get("X-IG-Android-ID", ""),
                "device": dict(cl.device_settings or {}),
                "model": (cl.device_settings or {}).get("model"),
                "os": (cl.device_settings or {}).get("android_release"),
                "app_version": (cl.device_settings or {}).get("app_version"),
                "phone_id": (cl.device_settings or {}).get("phone_id"),
                "resolution": (cl.device_settings or {}).get("resolution"),
            }
        try:
            engine.close()
        except Exception:  # noqa: BLE001
            pass


    barrier = threading.Barrier(2)
    t1 = threading.Thread(target=run_thread, args=(e1, "11,6", barrier))
    t2 = threading.Thread(target=run_thread, args=(e2, "10,6", barrier))
    t1.start(); t2.start()
    t1.join(60); t2.join(60)

    c1, c2 = captured.get("11,6"), captured.get("10,6")
    check(c1 and c2, "оба потока дошли до сборки клиента",
          f"{len(captured)} из 2")

    if c1 and c2:
        print(f"\n     поток 1 UA: {c1['ua']}")
        print(f"     поток 2 UA: {c2['ua']}\n")

        check("iPhone11,6" in c1["ua"], "поток 1: UA от iPhone11,6", c1["ua"][:60])
        check("16.4.1" in c1["ua"], "поток 1: UA с iOS 16.4.1")
        check("456.0.0.36.62" in c1["ua"], "поток 1: UA с IG из сессии")
        check("iPhone17,2" not in c1["ua"], "поток 1: шаблона iPhone17,2 нет")
        check("18.3" not in c1["ua"], "поток 1: шаблона iOS 18.3 нет")

        check("iPhone10,6" in c2["ua"], "поток 2: UA от iPhone10,6", c2["ua"][:60])
        check("16.7.2" in c2["ua"], "поток 2: UA с iOS 16.7.2")
        check("449.0.0.52.84" in c2["ua"], "поток 2: UA с IG из сессии")
        check("iPhone17,2" not in c2["ua"], "поток 2: шаблона iPhone17,2 нет")

        check(c1["ua"] != c2["ua"], "UA потоков РАЗНЫЕ (не слились в один)")

        # заголовки HTTP-сессии, а не только свойство клиента
        check("iPhone11,6" in c1["private_ua"],
              "поток 1: UA в заголовках запросов", c1["private_ua"][:50])
        check("iPhone10,6" in c2["private_ua"],
              "поток 2: UA в заголовках запросов", c2["private_ua"][:50])
        check(c1["private_ua"] != c2["private_ua"],
              "заголовки потоков не совпадают")

        check(not c1["android_id"] and not c2["android_id"],
              "X-IG-Android-ID отсутствует у обоих")

        # device_settings
        check(c1["model"] == "iPhone11,6" and c1["os"] == "16.4.1",
              "поток 1: device_settings из сессии",
              f"{c1['model']} / {c1['os']}")
        check(c2["model"] == "iPhone10,6" and c2["os"] == "16.7.2",
              "поток 2: device_settings из сессии",
              f"{c2['model']} / {c2['os']}")
        check(c1["resolution"] == "1242x2688",
              "поток 1: device_settings сохраняет физические пиксели",
              str(c1["resolution"]))
        check(c2["resolution"] == "1125x2436",
              "поток 2: device_settings сохраняет физические пиксели",
              str(c2["resolution"]))
        check("scale=3.00; 1242x2688;" in c1["private_ua"],
              "поток 1: HTTP User-Agent сохраняет физические пиксели",
              c1["private_ua"])
        check("scale=3.00; 1125x2436;" in c2["private_ua"],
              "поток 2: HTTP User-Agent сохраняет физические пиксели",
              c2["private_ua"])
        check(c1["app_version"] == "456.0.0.36.62",
              "поток 1: версия IG в клиенте", str(c1["app_version"]))
        check(c2["app_version"] == "449.0.0.52.84",
              "поток 2: версия IG в клиенте", str(c2["app_version"]))

        # uuids из device, 1-в-1
        u1 = json.loads(acc1.get("ios_device_json") or "{}")
        check(c1["phone_id"] == u1.get("phone_id"),
              "поток 1: phone_id из дампа не перегенерирован",
              f"{c1['phone_id']}")


    # ═══════════════════════════════════════════════════════════════════
    #  5. Аккаунт БЕЗ сессии — генератор обязан работать как раньше
    # ═══════════════════════════════════════════════════════════════════
    print("\n5. Аккаунт без Base64-сессии: генератор работает как раньше")
    plain = {"id": 103, "name": "plain", "username": "plain",
             "platform": "ios", "ios_token": "", "cookies": ""}
    e3 = ApiEngine(plain, sessions / "a3",
                   "http://u:p@127.0.0.1:8002", dict(settings_auto))
    check(not e3.session_device(), "session_device() пуст — сессии нет")
    d3 = e3._device()
    check(bool(d3.get("model")), "устройство всё равно собрано (шаблон)", d3.get("model"))


    print("\n" + "=" * 70)
    print(f"  ИТОГ: {len(OK)} OK, {len(FAIL)} провалов")
    if FAIL:
        print("  Провалено:")
        for f in FAIL:
            print(f"    · {f}")
    print("=" * 70)
    sessions_tmp.cleanup()
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
