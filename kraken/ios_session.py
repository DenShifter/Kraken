"""
iOS-сессия Instagram: разбор Base64-дампа и жёсткие правила Apple API.

Зачем отдельный модуль. Аккаунт с платформой `ios` работает ТОЛЬКО через
нативный Apple iOS API: заголовок `Authorization: Bearer IGT:2:<base64>`.
Веб-куки (`sessionid`, `csrftoken`) и вход по логину/паролю для него
запрещены — это другой клиент, другой TLS-отпечаток и другая манера
запросов. Если смешать их, Instagram видит одну и ту же сессию то из
веба, то из приложения, и это самый понятный признак автоматизации.

Что умеет:
  • вытащить токен `Bearer IGT:2:...` из строки любого вида;
  • отрезать приклеенные веб-куки (`sessionid=...; csrftoken=...`);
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
    "fb_anon_id", "waterfall_id", "reg_flow_id", "aac_jid",
    "ds_user_id",
)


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
        if out.get("guid") and not out.get("uuid"):
            out["uuid"] = out["guid"]
        if out.get("uuid") and not out.get("guid"):
            out["guid"] = out["uuid"]
        return out

    return _uuids_from_payload(decode_token(raw))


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
               "pigeon_session", "fb_anon_id", "waterfall_id",
               "reg_flow_id", "aac_jid", "machine_id", "cloud_trust")

UA_KEYS = ("device_model", "os_version", "os_build", "resolution", "scale",
           "locale", "tz_name", "ua_version")

APP_KEYS = ("app_id", "build_number", "ua_version", "version",
            "bloks_version")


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
    # в дампе нет, используем guid (так делает и само приложение)
    if "device_id" not in out and out.get("guid"):
        out["device_id"] = out["guid"]
    if "uuid" not in out and out.get("guid"):
        out["uuid"] = out["guid"]
    return out


def ua_from_dump(dump: dict) -> dict[str, str]:
    """Строка ua_profile и параметры User-Agent — как есть."""
    ua = dict(dump.get("ua_profile") or {})
    out: dict[str, str] = {}
    for key in UA_KEYS:
        val = ua.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            out[key] = str(val).strip()
    # готовая строка UA, если дамп её содержит
    full = ua.get("ua") or ua.get("user_agent")
    if isinstance(full, str) and full.strip():
        out["ua"] = full.strip()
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
    """Параметры приложения Instagram: версия, build, app_id, bloks."""
    app = dict(dump.get("app") or {})
    out: dict[str, str] = {}
    for key in APP_KEYS:
        val = app.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            out[key] = str(val).strip()
    if not out.get("ua_version"):
        v = out.get("version")
        if v:
            out["ua_version"] = v
    return out


def session_from_dump(dump: dict) -> dict[str, str]:
    """Поля сессии: ds_user_id, mid, csrf, www_claim, sessionid."""
    sess = dict(dump.get("session") or {})
    out: dict[str, str] = {}
    for key in ("ds_user_id", "mid", "csrf", "www_claim", "sessionid"):
        val = sess.get(key)
        if isinstance(val, (str, int)) and str(val).strip():
            out[key] = str(val).strip()
    return out


def clean_cookie_value(value: object) -> str:
    """Return an HTTP-safe native cookie value without web encoding noise."""
    text = str(value or "").strip().strip('"').replace("\\054", ",")
    text = text.replace("\r", "").replace("\n", "")
    return "".join(ch for ch in text if ord(ch) < 128 and ch not in "\r\n")


def native_cookies(dump: dict | None, account: dict | None = None) -> dict[str, str]:
    """Collect only auxiliary iOS cookies; sessionid belongs in IGT auth."""
    out: dict[str, str] = {}
    sources = []
    if isinstance(dump, dict):
        sources.extend((dump.get("session"), dump.get("cookies")))
    if isinstance(account, dict):
        raw = account.get("cookies")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:
                raw = {}
        sources.append(raw)
    for source in sources:
        if isinstance(source, list):
            source = {str(x.get("name")): x.get("value") for x in source
                      if isinstance(x, dict) and x.get("name")}
        if not isinstance(source, dict):
            continue
        for name in ("mid", "ig_did", "datr", "rur"):
            if name in source:
                value = clean_cookie_value(source[name])
                if value:
                    out[name] = value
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
    if not (dev or ua or app or meta):
        return {}

    dump: dict = {}
    if dev:
        dump["device"] = dict(dev)
    if ua:
        dump["ua_profile"] = dict(ua)
    if app:
        dump["app"] = dict(app)
    if meta:
        dump["session"] = dict(meta)
    # account["cookies"] is the legacy/web cookie column. When an IGT:2
    # Authorization token exists, importing it beside the native token can
    # produce a gateway 400. Native cookies must come from the KODA dump
    # fields (session/meta), never from this generic web-cookie column.
    token = extract_token((account or {}).get("ios_token") or "")
    if token:
        dump["token"] = token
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
    sess = dict(dump.get("session") or {})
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
    put("bloks_version", app.get("bloks_version"))
    put("app_id", app.get("app_id"))
    put("locale", app.get("locale"))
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
