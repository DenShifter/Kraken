"""
iOS-сессия Instagram: разбор Base64-дампа и жёсткие правила Apple API.

Зачем отдельный модуль. Аккаунт с платформой `ios` работает ТОЛЬКО через
нативный Apple iOS API: заголовок `Authorization: Bearer IGT:2:<base64>`.
С ним могут сосуществовать только allowlisted cookies из IGT/KODA или
проверенного same-account native cache. Generic web-cookie поле аккаунта и
приклеенные к токену web-куки не должны подменять этот state; парольный вход
для этого клиента запрещён.

Что умеет:
  • вытащить токен `Bearer IGT:2:...` из строки любого вида;
  • отрезать приклеенные web-куки (`sessionid=...; csrftoken=...`) при разборе токена;
  • достать из токена uuids (device_id, phone_id, uuid, advertising_id),
    модель iPhone и версию iOS;
  • разложить `device_settings` в формат legacy client;
  • сказать, годится ли сессия для Apple API.
"""
from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any

log = logging.getLogger("kraken.ios")

# Префикс токена. В заголовке Authorization он выглядит так:
#   Authorization: Bearer IGT:2:eyJkc191c2VyX2lkIjoi...
TOKEN_PREFIX = "Bearer IGT:2:"

# X-IG-App-ID мобильного клиента Instagram.
#
# 124024574287414 — нативный клиент iOS (com.instagram.ios).
# 567067343352427 — клиент ANDROID (com.instagram.android). Именно его
#                   legacy client ставит по умолчанию, и раньше он уходил
#                   вместе с iPhone User-Agent. Такое расхождение
#                   («телефон Apple + app-id Android») Instagram видит
#                   сразу и отвечает checkpoint_required.
# 936619743392459 — веб-клиент.
#
# Значение можно переопределить полем app.app_id из дампа сессии: если
# продавец положил туда свой app_id, он главнее константы.
APP_ID_IOS = "124024574287414"
APP_ID_ANDROID = "567067343352427"
APP_ID_WEB = "936619743392459"


def app_id_from_dump(dump: dict | None) -> str:
    """
    X-IG-App-ID из дампа сессии (блоки app.app_id и app_id).

    Дамп главнее константы: в нём лежит ровно тот app_id, с которым
    сессия жила. Возвращает APP_ID_IOS, если в дампе ничего нет или
    значение подозрительное (Android/веб).
    """
    if not isinstance(dump, dict):
        return APP_ID_IOS
    app = dump.get("app") if isinstance(dump.get("app"), dict) else {}
    ua = dump.get("ua_profile") if isinstance(dump.get("ua_profile"), dict) else {}
    for candidate in (app.get("app_id"), dump.get("app_id"),
                      ua.get("app_id"), app.get("application_id")):
        val = str(candidate or "").strip()
        if not val.isdigit():
            continue
        # Android/веб в iOS-сессии — это и есть та самая подмена
        if val in (APP_ID_ANDROID, APP_ID_WEB):
            continue
        return val
    return APP_ID_IOS

# Модели, которые Instagram знает как iPhone. Нужны, чтобы отличить
# настоящую модель из сессии (iPhone16,2) от мусора.
_RE_MODEL = re.compile(r"iPhone\s?(\d{1,2})\s?,\s?(\d{1,2})", re.I)

# Откуда начинается «хвост» веб-кук после токена.
_RE_COOKIE_TAIL = re.compile(
    r"(?:[;|,]\s*|\s+)(?:sessionid|csrftoken|ds_user_id|mid|ig_did|"
    r"rur|datr|ig_nrcb|wd)\s*=", re.I)

# Что вообще считается токеном IGT:2 (до разделителя).
_RE_TOKEN = re.compile(r"IGT:2:([A-Za-z0-9+/=_\-]+)")


class IOSSessionError(ValueError):
    """Строка не содержит пригодной iOS-сессии."""


# ─────────────────────────── извлечение токена ───────────────────────────

def extract_token(text: str) -> str:
    """
    Достаёт из строки `Bearer IGT:2:<base64>` и отрезает хвост веб-кук.

    Понимает все формы, которые присылают селлеры и дамперы:

      API_SESSION::Bearer IGT:2:eyJ...
      acc:pass::Bearer IGT:2:eyJ...:sessionid=1%3Aabc; csrftoken=x
      Bearer IGT:2:eyJ...; sessionid=1%3Aabc; ds_user_id=1
      Authorization: Bearer IGT:2:eyJ...
      голый base64-блок {"ds_user_id": ..., "sessionid": ...}

    Возвращает токен вида `Bearer IGT:2:<base64>` или "" если токена нет.
    """
    raw = (text or "").strip()
    if not raw:
        return ""

    m = _RE_TOKEN.search(raw)
    if m:
        b64 = m.group(1)
        # обрезаем по хвосту веб-кук, если он приклеен без разделителя
        b64 = re.split(r"[;|,\s]", b64, maxsplit=1)[0].rstrip("=")
        # base64 иногда приходит без padding — добиваем при декодировании,
        # а в токене сохраняем как есть (Instagram padding не требует)
        if b64:
            return TOKEN_PREFIX + b64
        return ""

    # Голый base64, внутри которого лежит authorization_data.
    # Пробуем и ВСЮ строку, и фрагменты: строка импорта обычно выглядит
    # как «login:pass::eyJ…» или «login:pass:totp::eyJ…», и декодировать
    # её целиком бессмысленно — base64 начинается только после «::».
    candidates = [raw] + list(_base64_candidates(raw))
    for candidate in candidates:
        dec = _decode_any_json(candidate)
        if not isinstance(dec, dict):
            continue
        # ── формат дампа: {"session": {"authorization": "Bearer IGT:2:…"}} ──
        # В такой строке литерала «Bearer IGT:2:» в открытом виде НЕТ:
        # он лежит внутри base64, поэтому поиск по подстроке выше его не
        # видит, и аккаунт получал «Нужна iOS-сессия» при живой сессии.
        sess = dec.get("session")
        if isinstance(sess, dict):
            for key in ("authorization", "authorization_data", "auth",
                        "token", "authorization_header"):
                val = sess.get(key)
                if isinstance(val, str) and val.strip():
                    tok = extract_token(val)
                    if tok:
                        return tok
        tok = _find_token_in_obj(dec)
        if tok:
            return tok
    return ""


def _find_token_in_obj(node: Any, depth: int = 0) -> str:
    """Ищет строку «Bearer IGT:2:...» на любой глубине JSON."""
    if depth > 6:
        return ""
    if isinstance(node, str):
        if "IGT:2:" in node:
            return extract_token(node)
        return ""
    if isinstance(node, dict):
        for key in ("authorization", "authorization_data", "auth",
                    "token", "headers", "session"):
            if key in node:
                got = _find_token_in_obj(node[key], depth + 1)
                if got:
                    return got
        for v in node.values():
            got = _find_token_in_obj(v, depth + 1)
            if got:
                return got
    elif isinstance(node, list):
        for v in node:
            got = _find_token_in_obj(v, depth + 1)
            if got:
                return got
    return ""


def strip_web_cookies(text: str) -> str:
    """
    Убирает из строки веб-куки, оставляя только iOS-токен.

    Нужна для жёсткого правила: аккаунт `ios` не должен получить
    `sessionid`, даже если он приклеен к токену через `;` или `::`.
    Если токена в строке нет — возвращает пустую строку: хранить голые
    куки для iOS-аккаунта нельзя, это прямой путь к веб-входу.
    """
    token = extract_token(text)
    return token            # только токен, никаких кук


# ─────────────────────────── разбор токена ───────────────────────────

def decode_token(token: str) -> dict:
    """
    Разбирает `Bearer IGT:2:<base64>` в dict.

    Внутри base64 — JSON с полями сессии:
      ds_user_id, sessionid, should_use_header_over_cookies и т.п.
    Возвращает {} при любой ошибке, никогда не бросает.
    """
    raw = (token or "").strip()
    if not raw:
        return {}
    m = _RE_TOKEN.search(raw)
    blob = m.group(1) if m else raw
    for cand in (blob, blob.replace("-", "+").replace("_", "/")):
        pad = "=" * (-len(cand) % 4)
        try:
            data = base64.b64decode(cand + pad, validate=False)
            obj = json.loads(data.decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(obj, dict):
            return obj
    return {}


def _decode_any_json(text: str) -> Any:
    """Декодирует base64 в JSON-объект (или возвращает None)."""
    t = (text or "").strip()
    for cand in (t, t.replace("-", "+").replace("_", "/")):
        pad = "=" * (-len(cand) % 4)
        try:
            data = base64.b64decode(cand + pad, validate=False)
            out = data.decode("utf-8", errors="replace").strip()
        except Exception:  # noqa: BLE001
            continue
        if out.startswith(("{", "[")):
            try:
                return json.loads(out)
            except Exception:  # noqa: BLE001
                continue
    return None


# Идентификаторы устройства, которые обязаны кочевать из дампа 1-в-1.
# ds_user_id — не UUID устройства, но аккаунт-скоуп, он тоже нужен.
UUID_KEYS = (
    "device_id", "phone_id", "uuid", "guid", "advertising_id",
    "family_device_id", "machine_id", "cloud_trust", "pigeon_session",
    "pigeon_session_id", "fb_anon_id", "waterfall_id", "reg_flow_id",
    "aac_jid", "ds_user_id", "idfa", "adid",
)

# Алиасы дамперов → канонические имена. KODA и другие дамперы кладут
# те же значения под другими ключами; без этой таблицы поле
# терялось (например `pigeon_session_id` не превращался в
# `pigeon_session`, и в заголовок уходил новый случайный id).
UUID_ALIASES = {
    "pigeon_session_id": "pigeon_session",
    "idfa": "advertising_id",
    "adid": "advertising_id",
    "ad_id": "advertising_id",
    "user_uuid": "uuid",
    "family_device": "family_device_id",
    "android_device_id": "device_id",
    "device": "device_id",
}


def normalize_uuids(raw: dict | None) -> dict[str, str]:
    """
    Приводит произвольный набор UUID к каноническим именам.

    Делает три вещи:
      • алиасы (`pigeon_session_id`, `idfa`, `adid`, …) → канонические;
      • `guid` ↔ `device_id` ↔ `uuid`: если есть один, остальные
        дозаполняются из него (это одно и то же железо под разными
        именами — так делает и само приложение);
      • пустые и нестроковые значения отбрасываются.

    Найденные в дампе значения НЕ перезаписываются случайными: здесь
    только чтение и нормализация.
    """
    out: dict[str, str] = {}
    if isinstance(raw, str):
        # В колонке `accounts.uuids` лежит JSON-строка, а не dict.
        try:
            raw = json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}
    for key, value in dict(raw or {}).items():
        name = UUID_ALIASES.get(str(key), str(key))
        text = str(value or "").strip()
        if not text:
            continue
        if name not in out:
            out[name] = text
    # guid — это device_id в терминах Instagram. Если в дампе есть
    # только guid, заголовок X-IG-Device-ID и _uuid в теле обязаны
    # получить его же, а не случайное значение.
    if out.get("guid"):
        for key in ("device_id", "uuid"):
            out.setdefault(key, out["guid"])
    if out.get("uuid"):
        out.setdefault("guid", out["uuid"])
    if out.get("device_id"):
        out.setdefault("guid", out["device_id"])
        out.setdefault("uuid", out["device_id"])
    return out


def uuids_from_token(token: str) -> dict[str, str]:
    """
    Достаёт из сессии uuids, зашитые в неё.

    Принимает И токен `Bearer IGT:2:…`, И полный KODA-дамп в Base64:
    в токене устройства обычно нет вовсе (там ds_user_id и sessionid),
    а весь блок `device` лежит в дампе. Раньше дамп сюда попадал, но
    разбирался как токен — на выходе оставался один ds_user_id, и в логе
    было «uuids из сессии: 1» вместо полного набора.

    Возвращает только реально найденные ключи (см. UUID_KEYS).
    Пустые значения не возвращаем — их дополнит device.py, но уже
    найденные НИКОГДА не перезаписываем.
    """
    raw = (token or "").strip()
    if not raw:
        return {}
    # Дамп: внутри лежат session/device/ua_profile/app — берём device.
    # decode_dump() возвращает {} (не None) для плоского токена, поэтому
    # проверяем именно наличие блоков дампа. Иначе extract_token(raw) == raw
    # и функция уходит в бесконечную рекурсию сама на себя.
    dump = decode_dump(raw)
    is_dump = bool(dump) and any(
        isinstance(dump.get(k), dict) for k in ("device", "ua_profile", "app"))
    if is_dump:
        # сам токен разбираем НАПРЯМУЮ (decode_token), без рекурсивного
        # вызова: так плоский IGT:2 внутри дампа тоже отдаёт ds_user_id
        tok = dump.get("token") or ""
        out = _uuids_from_payload(decode_token(tok)) if tok else {}
        dev = device_from_dump(dump) or {}
        for key in UUID_KEYS:
            if dev.get(key) and not out.get(key):
                out[key] = str(dev[key]).strip()
        # guid и uuid — одно и то же железо под двумя именами
        return normalize_uuids(out)

    return normalize_uuids(_uuids_from_payload(decode_token(raw)))


def _uuids_from_payload(data: dict) -> dict[str, str]:
    """UUID из уже декодированного JSON токена IGT:2."""
    if not data:
        return {}
    out: dict[str, str] = {}
    # поля сессии IGT:2 — краткие имена
    direct = {
        "device_id": ("device_id", "device"),
        "phone_id": ("phone_id",),
        "uuid": ("uuid", "user_uuid"),
        "advertising_id": ("advertising_id", "ad_id"),
        "waterfall_id": ("waterfall_id",),
        "ds_user_id": ("ds_user_id", "user_id"),
        "machine_id": ("machine_id",),
    }
    for target, keys in direct.items():
        for k in keys:
            v = data.get(k)
            if isinstance(v, (str, int)) and str(v).strip():
                if target == "device_id" and str(v).lower().startswith("android-"):
                    continue        # Android-мусор в iOS-сессии не берём
                out[target] = str(v).strip()
                break
    # uuids бывают вложены в словарь
    nested = data.get("uuids")
    if isinstance(nested, dict):
        for k, v in nested.items():
            if k in UUID_KEYS and k not in out:
                s = str(v or "").strip()
                if s:
                    out[k] = s
    return out


def device_from_token(token: str) -> dict[str, str]:
    """
    Достаёт из сессии модель iPhone, версию iOS и версию приложения.

    Возвращает dict с ключами (только найденные):
      model        — iPhone16,2 (как есть, 1-в-1)
      ios_version  — 18.3
      app_version  — 361.0.0.35.96 (если есть)
      manufacturer — Apple (если нашлась модель Apple)

    Если в дампе модели нет — ничего не выдумываем: пусть решает
    профиль устройства, иначе подменим чужое железо своим.
    """
    data = decode_token(token)
    out: dict[str, str] = {}
    if not data:
        return out

    # 1) модель в явных полях
    for key in ("device_model", "model", "phone_model"):
        v = data.get(key)
        if isinstance(v, str) and _RE_MODEL.search(v):
            out["model"] = _RE_MODEL.search(v).group(0).replace(" ", "")
            break

    # 2) модель внутри device_settings / device
    for holder in ("device_settings", "device", "android_device"):
        block = data.get(holder)
        if isinstance(block, dict):
            m = _RE_MODEL.search(str(block.get("model") or ""))
            if m and "model" not in out:
                out["model"] = m.group(0).replace(" ", "")
            man = str(block.get("manufacturer") or "")
            if man and "manufacturer" not in out:
                out["manufacturer"] = man
            rel = str(block.get("android_release") or "")
            if rel and "ios_version" not in out:
                out["ios_version"] = rel
            av = str(block.get("app_version") or "")
            if av and "app_version" not in out:
                out["app_version"] = av
        elif isinstance(block, str):
            m = _RE_MODEL.search(block)
            if m and "model" not in out:
                out["model"] = m.group(0).replace(" ", "")

    # 3) версия iOS из строки вида «iOS 18.3» или «iPhone OS 18.3»
    for key in ("ios_version", "os_version", "device_os"):
        v = data.get(key)
        if isinstance(v, str):
            # сначала пробуем «iOS 18.3», иначе — просто первое число
            m = (re.search(r"(?:iOS|iPhone OS)[^\d]{0,4}"
                           r"(\d{1,2}(?:\.\d{1,2}){0,2})", v, re.I)
                 or re.search(r"(\d{1,2}(?:\.\d{1,2}){0,2})", v))
            if m:
                out.setdefault("ios_version", m.group(1))
                break
    if "ios_version" not in out:
        blob = json.dumps(data, ensure_ascii=False)
        m = re.search(r"(?:iOS|iPhone OS)[^\d]{0,4}(\d{1,2}(?:\.\d{1,2}){0,2})",
                      blob, re.I)
        if m:
            out["ios_version"] = m.group(1)

    # 4) версия приложения Instagram
    for key in ("app_version", "app_version_name", "instagram_version"):
        v = data.get(key)
        if isinstance(v, str) and v.strip():
            out["app_version"] = v.strip()
            break

    if out.get("model") and "manufacturer" not in out:
        out["manufacturer"] = "Apple"
    return out


def model_label(token: str) -> str:
    """
    Человеческое имя модели для бейджа в таблице.

    В сессии лежит код Apple (`iPhone16,2`), а людям понятнее
    `iPhone 16 Pro`. Неизвестные коды возвращаем как есть — лучше код,
    чем ничего.
    """
    dev = device_from_token(token)
    code = dev.get("model", "")
    if not code:
        return ""
    return APPLE_CODES.get(code, code)


# Коды Apple → маркетинговые имена. Небольшая таблица: нужны только
# свежие модели, которые реально встречаются в сессиях 2024–2026.
APPLE_CODES = {
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
    "iPhone17,5": "iPhone 16e",
    "iPhone18,1": "iPhone 17 Pro",
    "iPhone18,2": "iPhone 17 Pro Max",
    "iPhone18,3": "iPhone 17",
}


def device_settings_from_token(token: str) -> dict:
    """
    Собирает device_settings для legacy client из iOS-сессии.

    legacy client ждёт в device_settings ключи android_version /
    android_release (так исторически называется поле версии ОС), поэтому
    сюда кладём версию iOS — именно она уходит в body конфигурации и в
    User-Agent. Поля Android (dpi, resolution) НЕ добавляем вовсе:
    в iOS-пейлоаде их нет, а лишнее поле — лишний признак.
    """
    dev = device_from_token(token)
    code = dev.get("model") or ""
    ios_ver = dev.get("ios_version") or ""
    app_ver = dev.get("app_version") or ""
    out: dict[str, str] = {}
    if code:
        out["model"] = code
        out["manufacturer"] = "Apple"
    if ios_ver:
        out["android_release"] = ios_ver      # имя ключа — контракт legacy client
        out["android_version"] = "18" if ios_ver.startswith("18") else ios_ver.split(".")[0]
    if app_ver:
        out["app_version"] = app_ver
    return out


# ─────────────────────────── полный дамп ───────────────────────────

# Поля, которые сохраняются 1-в-1. Ключи — как в дампе, значения —
# как их зовут в базе.
DEVICE_KEYS = ("guid", "family_device_id", "phone_id", "device_id",
               "pigeon_session", "pigeon_session_id", "fb_anon_id",
               "waterfall_id", "reg_flow_id", "aac_jid", "machine_id",
               "cloud_trust", "idfa", "adid", "uuid", "advertising_id",
               "ds_user_id")

UA_KEYS = ("device_model", "os_version", "os_build", "resolution", "scale",
           "locale", "tz_name", "timezone_offset", "accept_language",
           "ua_version", "ua", "user_agent", "app_version", "build_number")

APP_KEYS = ("app_id", "build_number", "ua_version", "version", "app_version",
            "version_code", "bloks_version")


def _dump_blocks(dump: dict, names: tuple[str, ...]) -> list[dict]:
    """
    Блоки дампа в порядке приоритета.

    Дамперы кладут одни и те же поля в разные места: KODA — в
    `ua_profile`, другие — в `ua`, `profile`, `app`, `session` или прямо
    в корень. Ищем во всех, первое найденное значение побеждает.
    """
    out: list[dict] = []
    for name in names:
        block = (dump or {}).get(name)
        if isinstance(block, dict):
            out.append(block)
    root = {k: v for k, v in (dump or {}).items()
            if isinstance(v, (str, int)) and str(v).strip()}
    if root:
        out.append(root)
    return out


def _base64_candidates(text: str):
    """
    Кандидаты на base64-дамп внутри строки импорта.

    Порядок: вся строка (чистый eyJ…) → куски после «::» → самый длинный
    фрагмент из букв base64. Дамп всегда начинается с eyJ (это «{"» в
    base64), поэтому фрагменты фильтруем по этому признаку — так
    «login:pass» никогда не примется за дамп.
    """
    raw = (text or "").strip()
    if not raw:
        return
    seen: set[str] = set()

    def push(value: str):
        v = (value or "").strip().strip(";,")
        if len(v) >= 24 and v not in seen:
            seen.add(v)
            return v
        return None

    # 1) вся строка
    if raw.startswith("eyJ"):
        got = push(raw)
        if got:
            yield got

    # 2) куски после «::» и по разделителям
    for part in raw.replace("::", "\n").split("\n"):
        part = part.strip()
        if part.startswith("eyJ"):
            got = push(part)
            if got:
                yield got

    # 3) длинные base64-фрагменты внутри строки
    for m in re.finditer(r"eyJ[A-Za-z0-9+/=_\-]{40,}", raw):
        got = push(m.group(0))
        if got:
            yield got


def decode_dump(text: str) -> dict:
    """
    Разбирает base64-дамп сессии в структуру с блоками.

    Поддерживает обе формы:
      1. полный дамп: {"session": {...}, "device": {...}, "app": {...},
         "ua_profile": {...}, "cookies": []}
      2. «плоский» токен IGT:2 — тогда session собирается из его JSON.

    Возвращает {"session": {}, "device": {}, "app": {}, "ua_profile": {},
    "cookies": [], "token": "Bearer IGT:2:…"}.
    Пустые блоки — пустые словари, никогда None.
    """
    out = {"session": {}, "device": {}, "app": {}, "ua_profile": {},
           "cookies": [], "token": ""}

    raw = (text or "").strip()
    if not raw:
        return out

    # Строка импорта — это «login:pass::<base64>» или «login:pass:totp::<base64>».
    # Целиком её base64-декодировать нельзя: префикс ломает декодер.
    # Поэтому сначала ищем длинный base64-блок в строке.
    obj = None
    for candidate in _base64_candidates(raw):
        blob = _decode_any_json(candidate)
        if isinstance(blob, dict):
            obj = blob
            break

    if not isinstance(obj, dict):
        # возможно, это «плоский» токен вида …::Bearer IGT:2:…
        tok = extract_token(raw)
        if tok:
            out["token"] = tok
            out["session"] = dict(decode_token(tok))
        return out

    # ── блоки ──
    known = ("session", "device", "app", "ua_profile", "ua", "profile")
    for name in known:
        node = obj.get(name)
        if isinstance(node, dict):
            target = "ua_profile" if name in ("ua", "profile") else name
            out[target].update(node)

    # ═══ П.2: НЕ ТЕРЯЕМ ПРОЧИЕ БЛОКИ ДАМПА ═══
    # Раньше сюда попадали только шесть известных блоков, а всё
    # остальное молча выбрасывалось. Именно поэтому на живом прогоне
    # было «uuids из сессии: 0»: KODA кладёт поля устройства в блок
    # `uuids` (и/или `device_settings`), а decode_dump его отбрасывал —
    # device_from_dump получал пустой device, и uuids подменялись
    # случайными.
    #
    # Сохраняем любой блок-словарь верхнего уровня, которого нет в
    # списке известных: uuids, device_settings, device_info, misc и т.п.
    for name, node in obj.items():
        if name in known or name in out:
            continue
        if isinstance(node, dict):
            out[name] = dict(node)
    # то же для верхнего уровня: ключи-идентификаторы могут лежать прямо
    # в корне дампа (guid / phone_id / device_id и т.д.)
    flat = {k: v for k, v in obj.items()
            if isinstance(v, (str, int)) and str(v).strip()}
    if flat:
        out.setdefault("_root", {}).update(flat)

    # ── cookies: ВСЕГДА список или dict, никогда не падаем ──
    # Приходит и [], и [{"name":..,"value":..}], и {..}; приводим к dict
    # имя→значение: на нём потом не должно быть .items() от списка.
    raw_cookies = obj.get("cookies")
    jar: dict[str, str] = {}
    if isinstance(raw_cookies, dict):
        jar = {str(k): str(v) for k, v in raw_cookies.items()}
    elif isinstance(raw_cookies, list):
        for item in raw_cookies:
            if isinstance(item, dict):
                n = item.get("name") or item.get("Name")
                v = item.get("value") or item.get("Value")
                if n is not None and v is not None:
                    jar[str(n)] = str(v)
            elif isinstance(item, str) and "=" in item:
                k, _, v = item.partition("=")
                jar[k.strip()] = v.strip()
    out["cookies"] = jar

    # ── токен ──
    sess = out["session"]
    token = ""
    for key in ("authorization", "authorization_data", "auth", "token",
                "authorization_header"):
        val = sess.get(key)
        if isinstance(val, str) and val.strip():
            token = extract_token(val)
            if token:
                break
    if not token:
        token = _find_token_in_obj(obj)
    out["token"] = token

    # если session пуст, а токен есть — добираем поля из его JSON
    if not sess and token:
        out["session"] = dict(decode_token(token))
    elif token and not sess.get("ds_user_id"):
        for k, v in (decode_token(token) or {}).items():
            out["session"].setdefault(k, v)

    # sessionid может лежать в cookies — переносим в session
    if jar.get("sessionid") and not out["session"].get("sessionid"):
        out["session"]["sessionid"] = jar["sessionid"]
    return out


def device_from_dump(dump: dict) -> dict[str, str]:
    """
    Все поля устройства из дампа, 1-в-1.

    Возвращает словарь с ключами DEVICE_KEYS (только найденные) плюс
    вычисленные model / ios_version — их берём из ua_profile.
    """
    out: dict[str, str] = {}

    # ═══ П.2: UUID ЧИТАЕМ ИЗ ВСЕХ ВАРИАНТОВ ВЛОЖЕННОСТИ ═══
    # Раньше здесь стояло просто dump.get("device"), и если KODA положила
    # блок устройства в device_settings, uuids или на верхний уровень
    # JSON — из сессии считывалось «uuids из сессии: 0», а на их место
    # вставали случайные значения. Живой прогон: zoey155346.bennett
    # («iPhone · uuids из сессии: 0»).
    #
    # Порядок поиска: сначала специализированные блоки (в них поля
    # принадлежат устройству), затем вложенный device внутри них, и
    # только в конце — верхний уровень дампа. Первое найденное
    # значение побеждает: оно и есть «родное» из сессии.
    candidates: list[dict] = []
    for holder in ("device", "uuids", "device_settings", "ios_device",
                   "android_device", "device_info", "phone", "_root",
                   "misc", "extra"):
        block = dump.get(holder)
        if isinstance(block, dict):
            candidates.append(block)
            # внутри блока тоже может быть свой device
            inner = block.get("device")
            if isinstance(inner, dict):
                candidates.append(inner)
    # верхний уровень — последним
    candidates.append(dump)

    for block in candidates:
        for key in DEVICE_KEYS:
            if out.get(key):
                continue
            val = block.get(key)
            if isinstance(val, (str, int)) and str(val).strip():
                out[key] = str(val).strip()

    # расширенный набор ключей (UUID_KEYS): uuid / advertising_id и др.
    for block in candidates:
        for key in UUID_KEYS:
            if out.get(key):
                continue
            val = block.get(key)
            if isinstance(val, (str, int)) and str(val).strip():
                out[key] = str(val).strip()

    ua = dict(dump.get("ua_profile") or {})
    model = str(ua.get("device_model") or "").strip()
    if model:
        out["model"] = model
    os_ver = str(ua.get("os_version") or "").strip()
    if os_ver:
        out["ios_version"] = os_ver
    os_build = str(ua.get("os_build") or "").strip()
    if os_build:
        out["os_build"] = os_build

    if out.get("model"):
        out.setdefault("manufacturer", "Apple")

    # guid — это device_id в терминах Instagram; если отдельного device_id
    # в дампе нет, используем guid (так делает и само приложение).
    # Плюс алиасы дамперов (pigeon_session_id, idfa, adid) приводятся
    # к каноническим именам.
    return normalize_uuids(out)


def ua_from_dump(dump: dict) -> dict[str, str]:
    """
    Параметры User-Agent из дампа — из любого блока, где они лежат.

    Источники по приоритету: `ua_profile`, `ua`, `profile`, `app`,
    `session`, затем корень дампа. Раньше читался только `ua_profile`,
    и дамперы, которые кладут поля в `ua`/`profile`, давали пустую
    строку — в User-Agent подставлялся шаблон вместо родного телефона.
    """
    out: dict[str, str] = {}
    for block in _dump_blocks(dump, ("ua_profile", "ua", "profile", "app",
                                     "session")):
        for key in UA_KEYS:
            if out.get(key):
                continue
            val = block.get(key)
            if isinstance(val, (str, int)) and str(val).strip():
                out[key] = str(val).strip()
    # готовая строка UA: `ua`, затем `user_agent` (как в дампе)
    for block in _dump_blocks(dump, ("ua_profile", "ua", "profile", "app",
                                     "session")):
        for key in ("ua", "user_agent"):
            val = block.get(key)
            if isinstance(val, str) and val.strip():
                out["ua"] = val.strip()
                break
        if out.get("ua"):
            break
    return out


def accept_language_from_dump(dump: dict) -> str:
    """
    Accept-Language, согласованный с локалью сессии.

    Раньше движок подставлял жёсткое «ru-RU;q=1, en-US;q=0.9» для всех.
    У настоящего iPhone заголовок выводится из локали приложения
    (ua_profile.locale), и русский Accept-Language при `en_US` в сессии —
    заметная нестыковка: одно и то же устройство не может иметь разную
    языковую настройку в UA и в заголовке.

    Соответствие: en_US → «en-US;q=1, en;q=0.9», ru_RU → «ru-RU;q=1,
    ru;q=0.9». Без локали в дампе оставляем en-US (значение по умолчанию
    у Instagram-приложения на iPhone).
    """
    ua = dict(dump.get("ua_profile") or {})
    # Явное значение из дампа — главнее вычисленного из локали: это ровно
    # та строка, которой жило устройство.
    for holder in (ua, dump.get("session") or {}, dump.get("app") or {},
                   dump):
        val = holder.get("accept_language") or ""
        if isinstance(val, str) and val.strip():
            return val.strip()
    loc = ""
    for holder in (ua, dump.get("session") or {}, dump.get("app") or {}):
        val = holder.get("locale") or holder.get("language") or ""
        if isinstance(val, str) and val.strip():
            loc = val.strip()
            break
    if not loc:
        return "en-US;q=1, en;q=0.9"
    # en_US / en-US / en_US.UTF-8 → en-US
    norm = loc.replace("_", "-").split(".")[0].split("@")[0].strip()
    parts = [p for p in norm.split("-") if p]
    if not parts:
        return "en-US;q=1, en;q=0.9"
    lang = parts[0].lower()
    full = f"{lang}-{parts[1].upper()}" if len(parts) > 1 else lang
    if full == lang:
        return f"{lang};q=1"
    return f"{full};q=1, {lang};q=0.9"


def app_from_dump(dump: dict) -> dict[str, str]:
    """
    Параметры приложения Instagram: версия, build, app_id, bloks.

    Источники: блок `app`, затем `ua_profile` и корень дампа — часть
    дамперов кладёт `build_number`/`version` не в `app`.
    """
    out: dict[str, str] = {}
    for block in _dump_blocks(dump, ("app", "ua_profile", "session")):
        for key in APP_KEYS:
            if out.get(key):
                continue
            val = block.get(key)
            if isinstance(val, (str, int)) and str(val).strip():
                out[key] = str(val).strip()
    # `version` — это и есть версия клиента; `ua_version` из него берём,
    # если отдельного поля нет.
    if not out.get("ua_version"):
        v = out.get("version") or out.get("app_version")
        if v:
            out["ua_version"] = v
    if not out.get("build_number") and out.get("version_code"):
        out["build_number"] = out["version_code"]
    return out


# Поля сессии, которые обязаны попасть в `ios_meta_json`.
# Заголовки маршрутизации (`ig-u-*`) Instagram выдаёт вместе с сессией;
# без них POST выглядит как «новый клиент» и получает login_required.
SESSION_KEYS = (
    "ds_user_id", "mid", "csrf", "www_claim", "sessionid", "authorization",
    "rur", "shbid", "shbts", "direct_region_hint", "timezone_offset",
    "accept_language",
)

# Алиасы: дамперы кладут те же значения под именами заголовков.
# Сравниваем по lower-case: KODA может сохранить исходный регистр HTTP-поля.
SESSION_ALIASES = {
    "ig-u-ds-user-id": "ds_user_id",
    "ig_u_ds_user_id": "ds_user_id",
    "ig-u-rur": "rur",
    "ig_u_rur": "rur",
    "ig-u-shbid": "shbid",
    "ig-u-shbts": "shbts",
    "ig-u-ig-direct-region-hint": "direct_region_hint",
    "ig_direct_region_hint": "direct_region_hint",
    "x-mid": "mid",
    "x_mid": "mid",
    "ig_www_claim": "www_claim",
    "x-ig-www-claim": "www_claim",
    "csrftoken": "csrf",
    "auth": "authorization",
    "authorization_data": "authorization",
    "authorization_header": "authorization",
    "token": "authorization",
}


def session_from_dump(dump: dict) -> dict[str, str]:
    """
    Поля сессии и заголовки маршрутизации из дампа.

    Источники: `session`, `headers`, корень дампа. Алиасы приводятся к
    каноническим именам (`ig-u-rur` → `rur`, `csrftoken` → `csrf`,
    `X-MID` → `mid`). Сам `Bearer IGT:2:…` сохраняется в `authorization`.
    """
    out: dict[str, str] = {}
    blocks = _dump_blocks(dump, ("session", "headers", "meta", "auth"))
    for block in blocks:
        for raw_key, value in block.items():
            raw_name = str(raw_key).strip().lower()
            name = SESSION_ALIASES.get(raw_name, raw_name)
            if name not in SESSION_KEYS or out.get(name):
                continue
            text = str(value or "").strip()
            if not text:
                continue
            if name == "authorization":
                token = extract_token(text)
                if token:
                    out[name] = token
                elif text.lower().startswith(("bearer ", "igt:2:")):
                    out[name] = text
                continue
            out[name] = text
    return out


def clean_cookie_value(value: object) -> str:
    """Return an HTTP-safe native cookie value without web encoding noise."""
    text = str(value or "").strip().strip('"').replace("\\054", ",")
    text = text.replace("\r", "").replace("\n", "")
    return "".join(ch for ch in text if ord(ch) < 128 and ch not in "\r\n")


NATIVE_COOKIE_ALLOWLIST = frozenset({
    "mid", "csrftoken", "rur", "ds_user_id"})


def prune_cookie_jar(jar, allowlist=NATIVE_COOKIE_ALLOWLIST) -> None:
    """Remove cookies outside an allowlist from requests/curl cookie jars.

    curl_cffi's ``Cookies`` iterates cookie *names* and exposes the actual
    CookieJar as ``.jar``; requests CookieJar iterates Cookie objects itself.
    Support both so browser cookies/sessionid cannot slip through merely
    because the transport uses a different cookie container interface.
    """
    if jar is None:
        return
    allowed = {str(name).strip().lower() for name in (allowlist or ())}
    source = getattr(jar, "jar", None) or jar
    try:
        entries = list(source)
    except Exception:  # noqa: BLE001
        entries = []
    cookies = [item for item in entries if hasattr(item, "name")]
    for cookie in cookies:
        name = str(getattr(cookie, "name", "") or "").strip().lower()
        if not name or name in allowed:
            continue
        domain = str(getattr(cookie, "domain", "") or "")
        path = str(getattr(cookie, "path", "/") or "/")
        try:
            source.clear(domain, path, cookie.name)
            continue
        except Exception:  # noqa: BLE001
            pass
        delete = getattr(jar, "delete", None)
        if callable(delete):
            try:
                delete(cookie.name, domain=domain, path=path)
            except Exception:  # noqa: BLE001
                try:
                    delete(cookie.name)
                except Exception:  # noqa: BLE001
                    pass

    # Dict-like and curl Cookies fallback for containers without iterable
    # Cookie objects. Delete by name, including every domain variant when the
    # API supports it.
    if cookies:
        return
    try:
        values = jar.get_dict()
    except Exception:  # noqa: BLE001
        values = jar if isinstance(jar, dict) else {}
    if not isinstance(values, dict):
        return
    for name in list(values):
        if str(name).strip().lower() in allowed:
            continue
        delete = getattr(jar, "delete", None)
        if callable(delete):
            try:
                delete(name)
                continue
            except Exception:  # noqa: BLE001
                pass
        pop = getattr(jar, "pop", None)
        if callable(pop):
            try:
                pop(name, None)
                continue
            except Exception:  # noqa: BLE001
                pass
        if isinstance(jar, dict):
            jar.pop(name, None)


def native_cookies(dump: dict | None, account: dict | None = None) -> dict[str, str]:
    """Return only technical cookies for an iOS IGT bearer session.

    The IGT:2 token is sent in ``Authorization`` and is the sole auth
    credential. ``sessionid`` must never enter the native cookie jar; retain
    only ``mid``, ``csrftoken``, ``rur`` and ``ds_user_id``.
    """
    out: dict[str, str] = {}
    dump = dump if isinstance(dump, dict) else {}
    session = dump.get("session")
    session = session if isinstance(session, dict) else {}

    def cookie_map(source):
        if isinstance(source, list):
            source = {str(item.get("name") or item.get("Name") or ""):
                      item.get("value", item.get("Value"))
                      for item in source if isinstance(item, dict)}
        if not isinstance(source, dict):
            return {}
        return {str(name).strip().lower(): value
                for name, value in source.items()}

    def add(source, *, auxiliary_only=False):
        source = cookie_map(source)
        aliases = {
            "csrf": "csrftoken",
            "ig-u-ds-user-id": "ds_user_id",
            "ig_u_ds_user_id": "ds_user_id",
            "ig-u-rur": "rur",
            "ig_u_rur": "rur",
            "x-mid": "mid",
            "x_mid": "mid",
        }
        for raw_name, raw_value in source.items():
            name = aliases.get(raw_name, raw_name)
            # account.cookies is auxiliary-only, but all sources share the
            # strict native allowlist; no sessionid (or browser telemetry)
            # may be emitted beside the IGT:2 Authorization header.
            if name not in NATIVE_COOKIE_ALLOWLIST:
                continue
            value = clean_cookie_value(raw_value)
            if value:
                out[name] = value

    # Low → high priority: generic web cookies, KODA cookie jar, native
    # session metadata, and finally the bearer payload.
    if isinstance(account, dict):
        raw = account.get("cookies")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:  # noqa: BLE001
                raw = {}
        add(raw, auxiliary_only=True)
    add(dump.get("cookies"))
    add(session)

    auth = (dump.get("token") or session.get("authorization")
            or session.get("authorization_data") or "")
    token = extract_token(str(auth or ""))
    if token:
        add(decode_token(token))
    return out


# ─────────────────────────── правила платформы ───────────────────────────

def is_ios_session(raw: str) -> bool:
    """Есть ли в строке пригодный токен IGT:2."""
    return bool(extract_token(raw))


def status_for_ios(raw: str) -> tuple[bool, str]:
    """
    Можно ли пускать iOS-аккаунт в работу.

    Возвращает (ок?, причина). Причина нужна для статуса в интерфейсе:
    `Нужна iOS-сессия (Base64 / Bearer IGT:2)`.

    Смотрим на токен и на поля сессии ВМЕСТЕ. В дампе формата
    {"session": {"authorization": …}} литерала «Bearer IGT:2:» в
    открытом виде нет, а `"cookies": []` — пустой список. Раньше
    проверка шла по подстроке и по cookies, поэтому живая сессия
    получала статус «Нужна iOS-сессия». Теперь достаточно
    session.authorization или ds_user_id внутри токена.
    """
    token = extract_token(raw)
    if not token:
        return False, "Нужна iOS-сессия (Base64 / Bearer IGT:2)"
    data = decode_token(token)
    if data.get("sessionid") or data.get("ds_user_id"):
        return True, ""

    # токен не разобрался как JSON — смотрим блок session дампа
    dump = decode_dump(raw)
    sess = dump.get("session") or {}
    if dump.get("token") and (sess.get("ds_user_id")
                              or sess.get("sessionid")):
        return True, ""
    return False, "Нужна iOS-сессия (Base64 / Bearer IGT:2)"


def app_id_for(platform: str) -> str:
    """X-IG-App-ID по платформе аккаунта."""
    return APP_ID_ANDROID if (platform or "").strip().lower() == "android" \
        else APP_ID_IOS


def dump_from_account(account: dict) -> dict:
    """
    Собирает дамп из сохранённых колонок аккаунта.

    В базе лежат `ios_device_json`, `ios_ua_json`, `ios_app_json`,
    `ios_meta_json`, а в `ios_token` — ТОЛЬКО плоский `Bearer IGT:2:…`
    (49 символов: ds_user_id + sessionid). Поэтому разбор одной лишь
    колонки ios_token не видит ни модели, ни UUID, ни версии Instagram —
    в логе получалось «uuids из сессии: 1» и IG из шаблона.

    Возвращает словарь той же формы, что и decode_dump(): с блоками
    device / ua_profile / app / session.
    """
    def load(key: str) -> dict:
        raw = (account or {}).get(key) or ""
        if not raw:
            return {}
        try:
            data = json.loads(raw) if isinstance(raw, str) else dict(raw)
        except Exception:  # noqa: BLE001
            return {}
        return data if isinstance(data, dict) else {}

    dev = load("ios_device_json")
    ua = load("ios_ua_json")
    app = load("ios_app_json")
    meta = load("ios_meta_json")

    # Даже если разложенные JSON-блоки отсутствуют, ниже добавляем токен,
    # сохранённые UUID и ig_user_id. Ранний return терял единственный
    # доступный источник идентичности у старых/ручных iOS-аккаунтов.
    dump: dict = {}
    if dev:
        dump["device"] = dict(dev)
    if ua:
        dump["ua_profile"] = dict(ua)
    if app:
        dump["app"] = dict(app)
    if meta:
        session = dict(meta)
        extra = session.pop("_dump_blocks", {})
        root = session.pop("_dump_root", {})
        raw_cookies = session.pop("_dump_cookies", None)
        dump["session"] = session
        # Неизвестные для текущей версии KRAKEN блоки сохраняются в
        # ios_meta_json и возвращаются наверх без потери. Новые поля KODA
        # можно будет разобрать после обновления приложения.
        if isinstance(extra, dict):
            for name, block in extra.items():
                if isinstance(block, (dict, list)):
                    dump.setdefault(str(name), block)
        if isinstance(root, dict) and root:
            dump["_root"] = root
        if raw_cookies is not None:
            dump["cookies"] = raw_cookies
    # account["cookies"] is the legacy/web cookie column. When an IGT:2
    # Authorization token exists, importing it beside the native token can
    # produce a gateway 400. Native cookies must come from the KODA dump
    # fields (session/meta), never from this generic web-cookie column.
    token = extract_token((account or {}).get("ios_token") or "")
    if token:
        dump["token"] = token
    # сохранённый словарь uuids — теми же ключами, что блок device
    saved_uuids = load("uuids")
    if saved_uuids:
        dump["uuids"] = dict(saved_uuids)
    # ig_user_id — ds_user_id аккаунта (заполняется при импорте)
    ig_uid = str((account or {}).get("ig_user_id") or "").strip()
    if ig_uid:
        sess = dict(dump.get("session") or {})
        sess.setdefault("ds_user_id", ig_uid)
        dump["session"] = sess
    return dump


def state_headers_from_dump(account: dict) -> dict:
    """
    Заголовки состояния сессии — то, что Instagram выдал вместе с дампом.

    На iOS POST без этих заголовлов Instagram отвечает `login_required`:
    запрос выглядит как от нового клиента, у которого ещё нет ни `X-MID`,
    ни `ig-u-ds-user-id`, ни `X-Bloks-Version-Id`. Раньше они подтягивались
    только из `session.json` (а туда попадали лишь при `ig-set-*` от самого
    Instagram), поэтому после переимпорта/сброса кэша первый же POST шёл
    «пустым» и получал 403.

    Источник — блоки дампа аккаунта (`ios_meta_json`, `ios_app_json`,
    `ios_device_json`) и токен. Возвращает только заполненные поля.
    """
    dump = dump_from_account(account or {})
    token_data = decode_token(extract_token(
        (account or {}).get("ios_token") or "") or "")
    # нормализованные ключи: `ig-u-rur` → `rur`, `csrftoken` → `csrf`,
    # `X-MID` → `mid`. Без этого заголовки маршрутизации из дампа
    # не попадали в состояние клиента.
    sess = session_from_dump(dump) if dump else {}
    app = dict(dump.get("app") or {})
    dev = dict(dump.get("device") or {})

    out: dict[str, str] = {}

    def put(key: str, *values) -> None:
        for value in values:
            text = str(value or "").strip()
            if text:
                out[key] = text
                return

    put("mid", sess.get("mid"), token_data.get("mid"), dev.get("mid"))
    put("www_claim", sess.get("www_claim"), token_data.get("www_claim"))
    put("ds_user_id", sess.get("ds_user_id"), token_data.get("ds_user_id"),
        dev.get("ds_user_id"))
    put("rur", sess.get("rur"), token_data.get("rur"))
    put("shbid", sess.get("shbid"), token_data.get("shbid"))
    put("shbts", sess.get("shbts"), token_data.get("shbts"))
    put("direct_region_hint", sess.get("direct_region_hint"),
        token_data.get("direct_region_hint"))
    ua_prof = dict(dump.get("ua_profile") or {})
    put("timezone_offset", sess.get("timezone_offset"),
        ua_prof.get("timezone_offset"))
    put("accept_language", sess.get("accept_language"),
        ua_prof.get("accept_language"))
    put("bloks_version", app.get("bloks_version"))
    put("app_id", app.get("app_id"))
    put("locale", app.get("locale"))
    # сам Bearer IGT:2 из дампа — в state.authorization: без него
    # клиент собирал бы заголовок из ios_token, но терял свежий токен,
    # присланный дампером.
    put("authorization", sess.get("authorization"))
    return out


def describe_account(account: dict) -> dict:
    """
    То же, что describe(), но по ПОЛЯМ АККАУНТА из базы.

    Источник — сохранённые JSON-колонки дампа: там родное железо
    (iPhone11,6, iOS 16.4.1), все UUID из блока device и точная версия
    приложения из ua_profile.ua_version / app.build_number.
    """
    account = dict(account or {})
    dump = dump_from_account(account)
    token = extract_token(account.get("ios_token")
                          or account.get("cookies") or "")
    out: dict = {
        "ok": bool(token or dump),
        "token_len": len(token),
        "token_head": token[:24] + "…" if token else "",
        "uuids": {},
        "device": {},
        "device_full": {},
        "ua_version": "",
        "build_number": "",
        "app_id": "",
        "model_label": "",
    }
    # UUID: сначала из дампа (полный блок device), потом из токена
    dev_full = device_from_dump(dump) if dump else {}
    uuids = uuids_from_token(token) if token else {}
    for key in UUID_KEYS:
        if dev_full.get(key) and not uuids.get(key):
            uuids[key] = str(dev_full[key]).strip()
    if uuids.get("guid") and not uuids.get("uuid"):
        uuids["uuid"] = uuids["guid"]
    if uuids.get("uuid") and not uuids.get("guid"):
        uuids["guid"] = uuids["uuid"]

    ua_prof = dump.get("ua_profile") or {}
    app_blk = dump.get("app") or {}
    model = (str(ua_prof.get("device_model") or dev_full.get("model")
                 or account.get("ios_model") or ""))
    ios_ver = (str(ua_prof.get("os_version") or dev_full.get("ios_version")
                   or account.get("ios_version") or ""))
    out.update({
        "uuids": uuids,
        "uuid_count": len(uuids),
        "device": {**dev_full, "model": model, "ios_version": ios_ver},
        "device_full": dev_full,
        "ua_version": str(ua_prof.get("ua_version")
                          or app_blk.get("ua_version")
                          or app_blk.get("version") or ""),
        "build_number": str(app_blk.get("build_number")
                            or ua_prof.get("build_number") or ""),
        "app_id": str(app_blk.get("app_id") or ""),
        "model_label": APPLE_CODES.get(model, model) if model else "",
    })
    return out


def ensure_account_uuids(account: dict, store=None) -> tuple[dict[str, str], bool]:
    """
    Гарантирует полный набор UUID у аккаунта — и сохраняет его в базу.

    Зачем: у старого аккаунта в базе мог остаться только
    `Bearer IGT:2:…` без блока `device`. Пустые
    `x-ig-device-id=`/`x-ig-family-device-id=` давали `403 login_required`
    на каждом POST. Недостающие значения выводятся из `ds_user_id`
    (`device.derive` — UUID5), поэтому одинаковы при каждом запуске.

    Уже сохранённые значения не меняются. При первом изменении набор
    дописывается в `accounts.uuids` и `accounts.ios_device_json` —
    больше генерировать не придётся.
    """
    from . import device as devmod

    account = dict(account or {})
    dump = dump_from_account(account)
    token = extract_token(account.get("ios_token") or "")
    merged = normalize_uuids(account.get("uuids") or {})
    for source in (device_from_dump(dump) if dump else {},
                   uuids_from_token(token) if token else {}):
        for key, value in (source or {}).items():
            if value and not merged.get(key):
                merged[key] = str(value)
    ds = str(merged.get("ds_user_id") or "").strip()
    if not ds:
        ds = str(account.get("ig_user_id") or "").strip()
    if not ds and token:
        ds = str((decode_token(token) or {}).get("ds_user_id") or "").strip()
    if not ds:
        return merged, False

    fixed, changed = devmod.ensure_deterministic(devmod.dump(merged), ds)
    if not changed:
        return merged, False

    if store is None:
        try:
            from .store import Store
            holder = getattr(Store, "_ACTIVE", None)
            store = holder
        except Exception:  # noqa: BLE001
            store = None
    if store is not None and account.get("id"):
        try:
            dev = {}
            raw_dev = account.get("ios_device_json") or ""
            if raw_dev:
                try:
                    dev = json.loads(raw_dev) if isinstance(raw_dev, str) \
                        else dict(raw_dev)
                except Exception:  # noqa: BLE001
                    dev = {}
            for key in UUID_KEYS:
                if fixed.get(key) and not dev.get(key):
                    dev[key] = fixed[key]
            store.update_account(
                int(account["id"]), uuids=devmod.dump(fixed),
                ios_device_json=json.dumps(dev, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001
            log.warning("UUID аккаунта %s не сохранены: %s",
                        account.get("id"), exc)
    return fixed, True


def describe(raw: str) -> dict:
    """
    Полное описание сессии — для логов и интерфейса.

    Не содержит сам токен целиком: только его длину и начало, чтобы
    в логе не оказалось живой сессии.
    """
    token = extract_token(raw)
    if not token:
        return {"ok": False, "reason": status_for_ios(raw)[1]}
    uuids = uuids_from_token(token)
    dev = device_from_token(token)
    data = decode_token(token)

    # дополняем из полного дампа: там модель (iPhone11,6) и все uuids,
    # которых нет в JSON токена
    dump = decode_dump(raw)
    dump_dev = device_from_dump(dump) if dump else {}
    model = dump_dev.get("model") or dev.get("model") or ""
    ios_ver = dump_dev.get("ios_version") or dev.get("ios_version") or ""
    # Все идентификаторы из блока `device` — 1-в-1. Раньше здесь был
    # короткий список из пяти ключей, и в лог уходило «uuids из сессии: 1»
    # при том, что в дампе лежало 12.
    merged_uuids = dict(uuids)
    for key in UUID_KEYS:
        if dump_dev.get(key) and not merged_uuids.get(key):
            merged_uuids[key] = str(dump_dev[key]).strip()

    # Версия Instagram и билд — из ua_profile/app, а не из шаблона.
    # В токене их нет, поэтому раньше подставлялось значение по умолчанию
    # (449.0.0.52.84) вместо реального 456.0.0.36.62 из дампа.
    ua_prof = (dump.get("ua_profile") or {}) if dump else {}
    app_blk = (dump.get("app") or {}) if dump else {}
    ua_version = str(ua_prof.get("ua_version")
                     or app_blk.get("ua_version")
                     or app_blk.get("version") or "")
    build_number = str(app_blk.get("build_number")
                       or ua_prof.get("build_number") or "")

    return {
        "ok": True,
        "token_len": len(token),
        "token_head": token[:24] + "…",
        "ds_user_id": str(data.get("ds_user_id")
                          or (dump.get("session") or {}).get("ds_user_id")
                          or ""),
        "sessionid": bool(data.get("sessionid")),
        "uuids": merged_uuids,
        "uuid_count": len(merged_uuids),
        "device": {**dev, "model": model, "ios_version": ios_ver},
        "device_full": dump_dev,
        "ua_version": ua_version,
        "build_number": build_number,
        "app_id": str(app_blk.get("app_id") or ""),
        "model_label": APPLE_CODES.get(model, model) if model else "",
    }
