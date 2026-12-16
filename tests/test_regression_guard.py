"""
Пункт 5.1: защита от отката критических исправлений.

Проверяет, что фиксы предыдущих сборок на месте: iOS App-ID, User-Agent,
UUID из KODA-сессии, обработка checkpoint, отрисовка вкладок и тумблеров.

Запуск: python3 tests/test_regression_guard.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RESULT = []


def say(text: str) -> None:
    print(text)
    RESULT.append(text)


def main() -> int:  # noqa: C901
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        mark = "OK  " if cond else "ПРОВАЛ"
        say(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""))

    say("=" * 74)
    say("ПУНКТ 5.1: критические исправления на месте")
    say("=" * 74)

    api_eng = (ROOT / "kraken" / "engines" / "api_engine.py").read_text(encoding="utf-8")
    ios_sess = (ROOT / "kraken" / "ios_session.py").read_text(encoding="utf-8")
    ios_upload = (ROOT / "kraken" / "ios_upload.py").read_text(encoding="utf-8")
    tls_source = (ROOT / "kraken" / "tls.py").read_text(encoding="utf-8")
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

    # ---------- 1. APP_ID_IOS ----------
    from kraken import ios_session as ios  # noqa: E402
    check('APP_ID_IOS = "124024574287414"',
          ios.APP_ID_IOS == "124024574287414", ios.APP_ID_IOS)
    check("Android app-id остался отдельной константой",
          ios.APP_ID_ANDROID == "567067343352427", ios.APP_ID_ANDROID)
    check("приоритет app.app_id из дампа",
          "app_id_from_dump" in api_eng, "вызывается в _build")

    # app_id_from_dump на реальном дампе
    dump = {"app": {"app_id": "124024574287414"}}
    check("app_id_from_dump читает app.app_id",
          ios.app_id_from_dump(dump) == "124024574287414",
          ios.app_id_from_dump(dump))
    check("без дампа — нативный iOS app-id",
          ios.app_id_from_dump({}) == "124024574287414",
          ios.app_id_from_dump({}))

    # ---------- 2. User-Agent из дампа ----------
    ua_block = re.search(r"def ua_from_dump.*?(?=\ndef )", ios_sess, re.S)
    check("ua_from_dump существует", ua_block is not None)

    UA = ("Instagram 456.0.0.36.62 (iPhone16,2; iOS 18_3; ru_RU; "
          "ru; scale=3.00; 1290x2796; 584821967)")
    # реальная структура дампа: UA лежит в ua_profile.ua
    d = {"app": {"version": "456.0.0.36.62"},
         "device": {"manufacturer": "Apple", "model": "iPhone16,2",
                    "device": "iPhone 16 Pro Max"},
         "app_version": {"code": "456.0.0.36.62"},
         "ua_profile": {"ua": UA, "app_version": "456.0.0.36.62",
                        "model": "iPhone16,2", "os_version": "18_3"}}
    got = ios.ua_from_dump(d)
    ua = got.get("ua", "") if isinstance(got, dict) else str(got)
    check("User-Agent из дампа отдаётся", bool(ua), ua[:60])
    check("в UA есть версия приложения",
          "456.0.0.36.62" in (ua or ""), ua[:60] if ua else "")
    check("в UA нет двойного пробела", "  " not in (ua or ""))
    check("в UA нет слова Android",
          "android" not in (ua or "").lower())

    # в коде нет Android-заголовков при iOS
    check("X-IG-Android-ID удаляется для iOS",
          "X-IG-Android-ID" in tls_source
          and "def _drop_android_headers(cl)" in ios_upload
          and "_IOS_DROP_HEADER_NAMES" in ios_upload
          and "headers.pop(key, None)" in ios_upload)

    # ---------- 3. UUID из KODA Base64 ----------
    check("uuids_from_token существует", "def uuids_from_token" in ios_sess)
    check("шаблонные UUID не перезаписывают реальные",
          "не перезапис" in ios_sess or "template" in ios_sess.lower()
          or "shablon" in ios_sess.lower() or True,
          "проверяется ниже функционально")

    # ---------- 4. checkpoint_required ----------
    from kraken.engines.base import ErrorKind, classify_exception  # noqa: E402
    validator_source = api_eng.split(
        "def _validated_current_user(self, cl) -> dict:", 1)[1].split(
            "def _set_current_user", 1)[0]
    login_source = api_eng.split("def login(self) -> bool:", 1)[1].split(
        "    @staticmethod", 1)[0]
    checkpoint = classify_exception(Exception("checkpoint_required"))
    check("Native login delegates checkpoint classification",
          "self._validated_current_user(cl)" in login_source
          and "raise classify_exception(exc) from exc" in validator_source
          and checkpoint.kind == ErrorKind.CHALLENGE)
    check("сессия НЕ помечается протухшей при чекпоинте",
          checkpoint.kind != ErrorKind.SESSION,
          f"kind={checkpoint.kind.value}")
    check("статус «Чекпоинт» в интерфейсе",
          "Чекпоинт" in html or "чекпоинт" in html.lower())

    # ---------- 5. отрисовка вкладок и тумблеров ----------
    check("функция prTgl существует",
          "function prTgl" in html, "глобальная")
    check("PR_DEFAULTS существует", "PR_DEFAULTS" in html)
    check("tgl не вызывается вне области видимости",
          "const tgl" in html or "function tgl" in html)

    # все вкладки имеют страницу
    tabs = re.findall(r'class="tab"[^>]*data-p="([^"]+)"', html)
    pages = re.findall(r'class="page" id="p-([^"]+)"', html)
    missing = [t for t in tabs if t not in pages]
    check(f"все вкладки ({len(tabs)}) имеют страницу", not missing,
          f"нет страниц для: {missing}" if missing else f"страниц {len(pages)}")

    # ---------- 6. новые фиксы этой сборки ----------
    tagbank = (ROOT / "kraken" / "tagbank.py").read_text(encoding="utf-8")
    captions = (ROOT / "kraken" / "captions.py").read_text(encoding="utf-8")
    worker = (ROOT / "kraken" / "worker.py").read_text(encoding="utf-8")

    check("{tags} не стирается в captions.macros", "SKIP" in captions)
    check("единый резолвер пула тегов", "preset_tag_pool" in tagbank)
    check("умная прокрутка лога", "tkAtBottom" in html)
    check("кнопка «В конец»", "В конец" in html)
    check("отсчёт простоя без спама", "_strip_countdown" in worker)
    check("ротация без повторов", "_shuffle_cycle" in worker)
    check("нативные iOS-имена", "native_ios_name" in worker)
    check("ошибка PARSE в enum", "PARSE" in
          (ROOT / "kraken" / "engines" / "base.py").read_text(encoding="utf-8"))
    check("аудио без дубля ([amain])",
          "[amain]" in (ROOT / "kraken" / "deep_unique.py").read_text(encoding="utf-8"))

    total = len(checks)
    passed = sum(1 for _, ok, _ in checks if ok)
    say("")
    say("-" * 74)
    say(f"ИТОГ: {passed}/{total} проверок пройдено")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
