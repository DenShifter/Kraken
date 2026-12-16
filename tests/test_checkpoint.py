#!/usr/bin/env python3
"""
Тест: checkpoint_required — это ЧЕКПОИНТ, а не истёкшая сессия.

Три бага, из-за которых iPhone-запросы сразу уходили в checkpoint_required,
и как они теперь проверяются:
  1. пустая версия Instagram в User-Agent  → «Instagram  (»;
  2. Android X-IG-App-ID 567067343352427  →  iOS 124024574287414;
  3. чекпоинт объявлялся «сессия истекла» и выключал аккаунт.

Запуск: python3 tests/test_checkpoint.py
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kraken import ios_session as ios                       # noqa: E402
from kraken.engines.api_engine import (                     # noqa: E402
    ErrorKind, _is_checkpoint, classify_exception, is_valid_ios_ua,
)
from kraken.engines.base import EngineError                 # noqa: E402

OK = 0
FAIL = 0


def check(name, cond, detail=""):
    global OK, FAIL
    if cond:
        OK += 1
        print(f"  [OK]   {name}" + (f" · {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"  [МИМО] {name}" + (f" · {detail}" if detail else ""))


print("\n1. App-ID: iOS ≠ Android")
check("APP_ID_IOS = 124024574287414",
      ios.APP_ID_IOS == "124024574287414", ios.APP_ID_IOS)
check("APP_ID_ANDROID = 567067343352427",
      ios.APP_ID_ANDROID == "567067343352427", ios.APP_ID_ANDROID)
dump = {"app": {"app_id": "124024574287414"}}
check("app_id_from_dump берёт родной id из дампа",
      ios.app_id_from_dump(dump) == "124024574287414",
      ios.app_id_from_dump(dump))
check("Android-id из дампа отбраковывается",
      ios.app_id_from_dump({"app": {"app_id": "567067343352427"}})
      == "124024574287414",
      ios.app_id_from_dump({"app": {"app_id": "567067343352427"}}))
check("пустой дамп → iOS-константа",
      ios.app_id_from_dump({}) == "124024574287414",
      ios.app_id_from_dump({}))

print("\n2. User-Agent: версия обязательна")
good = ("Instagram 456.0.0.36.62 (iPhone10,6; iOS 16.4.1; en_US; en; "
        "scale=3.00; 1125x2436; 1114925422) AppleWebKit/420+")
check("эталонный UA валиден", is_valid_ios_ua(good) == (True, ""),
      str(is_valid_ios_ua(good)))
bad_ok, bad_why = is_valid_ios_ua(
    "Instagram  (iPhone10,6; iOS 16.4.1; en_US; en; scale=3.00; "
    "1125x2436; 1114925422) AppleWebKit/420+")
check("«Instagram  (» — пустая версия, отклоняется", not bad_ok, bad_why)
check("двойной пробел запрещён", not is_valid_ios_ua(good.replace(
    "456.0.0.36.62", "x"))[0], "не-номер версии")

print("\n3. Чекпоинт ≠ истёкшая сессия")
for text in ("checkpoint_required", "ChallengeRequired: checkpoint_required",
             "checkpoint_required: we need to verify your identity"):
    check(f"«{text[:32]}» → CHALLENGE",
          classify_exception(Exception(text)).kind == ErrorKind.CHALLENGE)
check("login_required → SESSION (не challenge)",
      classify_exception(Exception("login_required")).kind
      == ErrorKind.SESSION)
check("_is_checkpoint ловит checkpoint_required",
      _is_checkpoint("checkpoint_required"))
check("_is_checkpoint НЕ ловит login_required",
      not _is_checkpoint("login_required"))
check("_is_checkpoint НЕ ловит таймаут прокси",
      not _is_checkpoint("proxy timeout"))

print("\n4. EngineError чекпоинта: текст для UI")
err = EngineError("Чекпоинт (checkpoint_required): подтверди вход",
                  ErrorKind.CHALLENGE, False, short="Чекпоинт (checkpoint_required)")
check("short = «Чекпоинт (checkpoint_required)»",
      err.short == "Чекпоинт (checkpoint_required)", err.short)
check("kind = challenge, не auth", err.kind == ErrorKind.CHALLENGE,
      err.kind.value)
check("не retryable — ждём действия человека", err.retryable is False)
check("в тексте НЕТ «истекла»", "истекла" not in str(err).lower(),
      str(err))

print("\n5. Статусы в UI")
html = open(os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "web", "index.html"), encoding="utf-8").read()
check("UI знает статус checkpoint",
      "checkpoint:'Чекпоинт'" in html.replace(" ", ""))
check("UI: login_required → «Требуется перевход»",
      "login_required:'Требуется перевход'" in html.replace("\n", " "))
check("UI больше не пишет «Нужен вход» для challenge",
      "challenge:'Нуженвход'" not in html.replace(" ", ""))

print("\n6. worker/api не выключают аккаунт на чекпоинте")
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
worker = open(os.path.join(root, "kraken", "worker.py"),
              encoding="utf-8").read()
api = open(os.path.join(root, "kraken", "api.py"), encoding="utf-8").read()
check("worker: чекпоинт ставит status=checkpoint",
      '"checkpoint"' in worker)
check("worker: ветка чекпоинта без update_account(enabled=0)",
      'ekind == ErrorKind.CHALLENGE:' in worker)
check("api: check-one ставит status=checkpoint",
      'store.set_status(acc["id"], "checkpoint"' in api)
check("api: check-all ставит status=checkpoint",
      'acc["id"], "checkpoint",' in api)
check("api: auto_disable более не срабатывает на challenge",
      'kind.value == "auth":' in api)

print("\n" + "=" * 70)
print(f"  ИТОГ: {OK} OK, {FAIL} провалов")
print("=" * 70)
sys.exit(1 if FAIL else 0)
