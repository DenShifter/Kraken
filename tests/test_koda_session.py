"""
KODA Base64-сессия: точная версия IG и ВСЕ uuid из блока device.

Проверяем две неточности, которые были видны в логе импорта `login:pass::eyJ…`:
  1. «IG 449.0.0.52.84» вместо реального ua_profile.ua_version (456.0.0.36.62);
  2. «uuids из сессии: 1» — вместо всех идентификаторов блока device.

Плюс проверяем, что при проверке аккаунта нет `NameError: name 'ios' is not defined`
(это был вызов ios.APP_ID_IOS в _install_ios_upload без импорта ios_session).
"""
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import ios_session as ios  # noqa: E402
from kraken import ios_upload  # noqa: E402
from kraken import parser as accparser  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402

OK, FAIL = [], []


def check(cond, name, detail=""):
    (OK if cond else FAIL).append(name)
    print(f"  [{'OK  ' if cond else 'ПРОВАЛ'}] {name}"
          + (f" · {detail}" if detail else ""))


DUMP = {
    "session": {
        "authorization": "Bearer IGT:2:eyJkc191c2VyX2lkIjoiNTUyMjExMzM0NCJ9",
        "ds_user_id": "5522113344", "mid": "Xk9pQwABAAH8zYvN",
        "csrf": "aBcD1234EfGh5678", "www_claim": "hmac.AR2XyZ",
    },
    "device": {
        "guid": "KODA-GUID-0001", "family_device_id": "KODA-FAM-0001",
        "phone_id": "11111111-2222-3333-4444-555555555555",
        "device_id": "android-koda11112222", "pigeon_session": "KODA-PS-1",
        "fb_anon_id": "KODA-FB-1", "waterfall_id": "KODA-WF-1",
        "reg_flow_id": "KODA-RF-1", "aac_jid": 987654,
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
LINE = "koda_acc:pass12345::" + base64.b64encode(
    json.dumps(DUMP).encode()).decode()

DEV_KEYS = ("device_id", "phone_id", "guid", "family_device_id",
            "machine_id", "cloud_trust", "pigeon_session", "fb_anon_id",
            "waterfall_id", "reg_flow_id", "aac_jid")


# ═══════════════════════════════════════════════════════════════

# Keep the standalone audit inert when pytest imports this module.
def main():
    print("\n1. describe() по полной строке импорта")
    # ═══════════════════════════════════════════════════════════════
    d = ios.describe(LINE)
    check(d["device"]["model"] == "iPhone11,6", "модель iPhone11,6",
          d["device"]["model"])
    check(d["device"]["ios_version"] == "16.4.1", "iOS 16.4.1",
          d["device"]["ios_version"])
    check(d["ua_version"] == "456.0.0.36.62", "IG из ua_profile.ua_version",
          d["ua_version"])
    check(d["ua_version"] != "449.0.0.52.84", "шаблон 449.0.0.52.84 не подставлен")
    check(d["build_number"] == "1114925422", "build из app.build_number",
          d["build_number"])
    check(d["app_id"] == "124024574287414", "app_id из app", d["app_id"])

    print("\n2. Все UUID из блока device")
    u = d["uuids"]
    for key in DEV_KEYS:
        check(key in u, f"uuid {key}", str(u.get(key, ""))[:28])
    check(u.get("guid") == DUMP["device"]["guid"], "guid 1-в-1", u.get("guid", ""))
    check(u.get("aac_jid") == "987654", "aac_jid строкой", u.get("aac_jid", ""))
    check(d["uuid_count"] >= 12, "uuids всего >= 12", str(d["uuid_count"]))


    # ═══════════════════════════════════════════════════════════════
    print("\n3. uuids_from_token понимает и дамп, и плоский токен")
    # ═══════════════════════════════════════════════════════════════
    u_dump = ios.uuids_from_token(LINE)
    check(len(u_dump) >= 12, "из дампа — полный набор", str(len(u_dump)))
    for key in DEV_KEYS:
        check(key in u_dump, f"дамп → {key}")

    u_flat = ios.uuids_from_token("Bearer IGT:2:eyJkc191c2VyX2lkIjoiNTUyMjExMzM0NCJ9")
    check(u_flat.get("ds_user_id") == "5522113344",
          "плоский токен → ds_user_id (без рекурсии)", str(u_flat))


    # ═══════════════════════════════════════════════════════════════
    print("\n4. describe_account(): источник — колонки аккаунта, не один токен")
    # ═══════════════════════════════════════════════════════════════
    p = accparser.normalize(LINE)
    p["raw"] = LINE
    shaped = accparser.split_platform_session(p, "ios")
    acc = {
        "id": 7, "name": "koda_acc", "username": "koda_acc", "platform": "ios",
        "ios_token": shaped["ios_token"], "ios_model": shaped["ios_model"],
        "ios_version": shaped["ios_version"],
        "ios_device_json": json.dumps(shaped.get("ios_device") or {},
                                      ensure_ascii=False),
        "ios_ua_json": json.dumps(shaped.get("ios_ua") or {}, ensure_ascii=False),
        "ios_app_json": json.dumps(shaped.get("ios_app") or {},
                                   ensure_ascii=False),
        "ios_meta_json": json.dumps(shaped.get("ios_session_meta") or {},
                                    ensure_ascii=False),
    }
    da = ios.describe_account(acc)
    check(da["ua_version"] == "456.0.0.36.62", "IG из колонок аккаунта",
          da["ua_version"])
    check(da["uuid_count"] >= 12, "uuids из колонок аккаунта",
          str(da["uuid_count"]))
    check(len(acc["ios_token"]) < 120,
          "в ios_token лежит только плоский IGT:2 — поэтому и нужен дамп",
          f"{len(acc['ios_token'])} симв.")


    # ═══════════════════════════════════════════════════════════════
    print("\n5. Проверка аккаунта: нет NameError, верные строки лога")
    # ═══════════════════════════════════════════════════════════════
    settings = {"device_platform": "ios", "ios_version": "session",
                "ig_version": "session", "tls_mode": "ios", "checker": True}
    eng = ApiEngine(acc, ROOT / "tests" / "_koda_sess",
                   "http://u:p@127.0.0.1:8000", dict(settings))
    steps = []
    eng.on_step = lambda msg, stage="", level="info": steps.append((stage, msg))

    cl = None
    try:
        cl = eng._build(for_login=True)
        built = True
    except Exception as exc:  # noqa: BLE001
        built = False
        check(False, "клиент собран без ошибок", f"{type(exc).__name__}: {exc}")
    if built:
        check(True, "клиент собран без ошибок")

    # _build создаёт нативного клиента с гидратированным дампом; ниже
    # отдельно проверяем prepare_ios_client на этом же объекте как helper.
    if built:
        try:
            token = ios.extract_token(str(acc.get("ios_token") or "")) or ""
            if token:
                ios_upload.prepare_ios_client(cl, token, account=dict(acc))
        except Exception as exc:  # noqa: BLE001
            print(f"     iOS-маска не встала: {type(exc).__name__}: {exc}")

    # именно тот вызов, который падал с NameError
    if built:
        try:
            eng._install_ios_upload(cl)
            check(True, "_install_ios_upload без NameError: name 'ios'")
        except NameError as exc:
            check(False, "_install_ios_upload без NameError", str(exc))
        except Exception as exc:  # noqa: BLE001
            check(True, "_install_ios_upload выполнен",
                  f"({type(exc).__name__} — не NameError)")

    if built:
        ua = cl.user_agent
        print(f"\n     UA: {ua}\n")
        check("456.0.0.36.62" in ua, "UA: IG 456.0.0.36.62", ua[:52])
        check("449.0.0.52.84" not in ua, "UA: шаблона 449.0.0.52.84 нет")
        check("iPhone11,6" in ua, "UA: iPhone11,6")
        check("16.4.1" in ua, "UA: iOS 16.4.1")
        check("1114925422" in ua, "UA: build 1114925422")
        check("iPhone17,2" not in ua, "UA: шаблона iPhone17,2 нет")
        check(not cl.private.headers.get("X-IG-Android-ID"),
              "X-IG-Android-ID отсутствует")
        dev = dict(cl.device_settings or {})
        check(dev.get("model") == "iPhone11,6", "device_settings: модель",
              str(dev.get("model")))
        check(dev.get("android_release") == "16.4.1", "device_settings: iOS",
              str(dev.get("android_release")))
        check(dev.get("app_version") == "456.0.0.36.62",
              "device_settings: версия IG", str(dev.get("app_version")))
        check(dev.get("version_code") == "1114925422",
              "device_settings: build", str(dev.get("version_code")))
        check(dev.get("phone_id") == DUMP["device"]["phone_id"],
              "device_settings: phone_id 1-в-1", str(dev.get("phone_id")))

    # строка лога ровно в том виде, что просят.
    # Печатает её iOS-протокол загрузки (install → prepare_ios_client):
    # в проверке аккаунта она встаёт позже — после входа.
    install_steps = []
    if built:
        try:
            ios_upload.install(cl, token=ios.extract_token(
                str(acc.get("ios_token") or "")) or "", account=dict(acc),
                on_step=lambda text, level="info": install_steps.append(text))
        except Exception as exc:  # noqa: BLE001
            print(f"     iOS-протокол: {type(exc).__name__}: {exc}")
        log_lines = [m for _, m in steps] + list(install_steps)
        want = "устройство из сессии: iPhone11,6 · iOS 16.4.1 · IG 456.0.0.36.62"
        check(any(want in ln for ln in log_lines),
              "лог: «устройство из сессии: iPhone11,6 · iOS 16.4.1 · IG 456.0.0.36.62»")
    else:
        print("     iOS-протокол пропущен: нативный клиент не собран")

    # статическая проверка: имя ios определено во всех .py
    import ast
    bad = []
    for f in (ROOT / "kraken").rglob("*.py"):
        if "__pycache__" in str(f):
            continue
        try:
            tree = ast.parse(f.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            assigned = set()
            for n in ast.walk(fn):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    assigned.add(n.id)
                elif isinstance(n, (ast.Import, ast.ImportFrom)):
                    for a in n.names:
                        assigned.add(a.asname or a.name.split(".")[0])
                elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    assigned.update(a.arg for a in n.args.args)
            used = {n.id for n in ast.walk(fn)
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            if "ios" in used and "ios" not in assigned:
                # имя может быть глобальным (импорт на уровне модуля)
                mod_names = {a.asname or a.name.split(".")[0]
                             for n in tree.body
                             if isinstance(n, (ast.Import, ast.ImportFrom))
                             for a in n.names}
                if "ios" not in mod_names:
                    bad.append(f"{f.name}:{fn.lineno} {fn.name}()")
    check(not bad, "статическая проверка: имя ios везде определено",
          "; ".join(bad[:3]) if bad else "неопределённых нет")

    print("\n" + "=" * 70)
    print(f"  ИТОГ: {len(OK)} OK, {len(FAIL)} провалов")
    for f in FAIL:
        print(f"    · {f}")
    print("=" * 70)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
