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
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import unquote

log = logging.getLogger("kraken.ios")

# Префикс токена. В заголовке Authorization он выглядит так:
#   Authorization: Bearer IGT:2:eyJkc191c2VyX2lkIjoi...
TOKEN_PREFIX = "Bearer IGT:2:"


def is_valid_ig_authorization(value: str | None) -> bool:
    """Return whether an Authorization value has a non-empty, whitespace-free payload.

    Header values may have harmless whitespace around them, and the Bearer
    scheme is case-insensitive. Newlines inside the value are rejected even
    when they appear between the scheme and payload. The native IGT stub
    ``Bearer IGT:2:`` is not a credential: it has no IGT payload.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or "\r" in text or "\n" in text:
        return False
    match = re.fullmatch(r"(?i)Bearer[ \t]+(\S+)", text)
    if not match:
        return False
    payload = match.group(1)
    return payload.lower() not in {"igt:2", "igt:2:"}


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


def is_ios_app_id(value: object) -> bool:
    """Whether an app ID is a numeric native-app ID rather than Android/web."""
    text = str(value or "").strip()
    return text.isdigit() and text not in (APP_ID_ANDROID, APP_ID_WEB)


def app_id_from_dump(dump: dict | None) -> str:
    """
    X-IG-App-ID из дампа сессии (блоки app.app_id и app_id).

    Дамп главнее константы: в нём лежит ровно тот app_id, с которым
    сессия жила. Возвращает APP_ID_IOS, если в дампе ничего нет или
    значение подозрительное (Android/веб).
    """
    if not isinstance(dump, dict):
        return APP_ID_IOS
    blocks = _dump_blocks(dump, _DUMP_APP_BLOCKS)
    for candidate in (value for block in blocks
                      for key, value in block.items()
                      if str(key).strip().lower() in ("app_id", "application_id")):
        val = str(candidate or "").strip()
        if not is_ios_app_id(val):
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
                    tok = _validated_authorization_source(val)
                    if tok:
                        return tok
        tok = _find_token_in_obj(dec)
        if tok:
            return tok
    return ""


def _validated_authorization_source(value: object) -> str:
    """Normalize one stored authorization source, failing closed on bad Bearer values."""
    if not isinstance(value, str):
        return ""
    raw = value.strip()
    if not raw:
        return ""

    # Import strings can append a recognized cookie tail after a complete
    # Authorization value. Remove only that known tail before validating;
    # arbitrary whitespace or extra payload text remains invalid.
    if raw[:6].lower() == "bearer":
        tail = _RE_COOKIE_TAIL.search(raw)
        candidate = raw[:tail.start()].strip() if tail else raw
        if not is_valid_ig_authorization(candidate):
            return ""
        token = extract_token(candidate)
        return token if token and is_valid_ig_authorization(token) else candidate

    token = extract_token(raw)
    return token if token and is_valid_ig_authorization(token) else ""


def _find_token_in_obj(node: Any, depth: int = 0) -> str:
    """Ищет строку «Bearer IGT:2:...» на любой глубине JSON."""
    if depth > 6:
        return ""
    if isinstance(node, str):
        if "IGT:2:" in node:
            return _validated_authorization_source(node)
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
    token = _validated_authorization_source(text)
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
    if raw[:6].lower() == "bearer":
        raw = _validated_authorization_source(raw)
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


def encode_token(payload: dict) -> str:
    """Encode an IGT:2 authorization payload as a canonical Bearer token."""
    if not isinstance(payload, dict):
        return ""
    raw = json.dumps(payload, ensure_ascii=False,
                     separators=(",", ":")).encode("utf-8")
    return TOKEN_PREFIX + base64.b64encode(raw).decode("ascii")


def has_igt2_sessionid(token: object) -> bool:
    """Whether the decoded IGT:2 payload itself contains a non-empty SID."""
    normalized = _validated_authorization_source(token)
    payload = decode_token(normalized) if normalized else {}
    return bool(_scalar_text(payload.get("sessionid")))


def _www_claim_raw_text(value) -> str:
    """Return a claim scalar without stripping bytes that signal invalid input."""
    if value is None or isinstance(value, (bool, dict, list, tuple, set)):
        return ""
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    return str(value)


def normalize_www_claim(value) -> str:
    """Return a valid, trimmed WWW-Claim or ``""`` for missing/invalid input.

    Instagram-issued ``hmac.`` values and other opaque nonzero claim values
    are accepted only when they contain no whitespace or control characters.
    Leading/trailing ordinary whitespace is trimmed, but CR/LF and other
    controls are rejected even at the edges so a response cannot smuggle a
    second header or turn a malformed value into a valid one by stripping it.
    """
    raw = _www_claim_raw_text(value)
    if not raw or any(unicodedata.category(char) == "Cc" for char in raw):
        return ""
    text = raw.strip()
    if not text or any(char.isspace() for char in text):
        return ""
    if text.lower().startswith("hmac.") and len(text) == len("hmac."):
        return ""
    return text


def classify_www_claim(value) -> str:
    """Classify valid WWW-Claim values as missing, zero, hmac, or other."""
    claim = normalize_www_claim(value)
    if not claim:
        return "missing"
    if claim == "0":
        return "zero"
    if claim.lower().startswith("hmac."):
        return "hmac"
    return "other"


def is_invalid_www_claim(value) -> bool:
    """Whether a present non-blank value is malformed rather than empty."""
    raw = _www_claim_raw_text(value)
    if not raw:
        return False
    if any(unicodedata.category(char) == "Cc" for char in raw):
        return True
    if not raw.strip():
        return False
    return not bool(normalize_www_claim(raw))


def www_claim_response_update(fresh_value, saved_value, *,
                              header_present: bool) -> tuple[str, str]:
    """Resolve one response claim without allowing empty/zero to erase a real one.

    Returns ``(effective_value, action)``. ``saved_value`` may be the wire
    fallback ``0``; invalid saved values are treated as missing and are never
    propagated by this helper.
    """
    saved = normalize_www_claim(saved_value)
    if classify_www_claim(saved) == "zero":
        saved = ""
    if not header_present:
        return saved, "unchanged"
    raw = _www_claim_raw_text(fresh_value)
    if not raw or (not raw.strip() and not is_invalid_www_claim(raw)):
        return saved, "empty_ignored_state_retained"
    fresh = normalize_www_claim(raw)
    if not fresh:
        return saved, "invalid_ignored_state_retained"
    if classify_www_claim(fresh) == "zero":
        return saved, "zero_ignored_state_retained"
    return fresh, "updated"


def www_claim_from_sources(*sources, include_zero: bool = False) -> str:
    """Find a valid WWW-Claim in account metadata, dumps, headers, or IGT:2.

    ``0`` is a wire fallback, not a claim issued by Instagram, so it never
    wins over a nonzero source. Set ``include_zero`` only when resolving the
    effective pre-response wire state; ordinary callers should keep the
    default so stale zero placeholders cannot hide a real claim.
    """
    claim_keys = (
        "www-claim", "x-ig-www-claim", "ig-www-claim",
        "x-ig-set-www-claim", "ig-set-www-claim",
        "response-x-ig-set-www-claim", "response-ig-set-www-claim",
    )
    saw_zero = False

    def normalized(value) -> str:
        nonlocal saw_zero
        raw = _www_claim_raw_text(value)
        # Legacy JSON fields sometimes wrap values in one matching quote pair.
        # Reject controls before trimming so CR/LF cannot be normalized away.
        if any(unicodedata.category(char) == "Cc" for char in raw):
            return ""
        text = raw.strip()
        if (len(text) >= 2 and text[0] in ('"', "'")
                and text[-1] == text[0]):
            text = text[1:-1]
        claim = normalize_www_claim(text)
        if claim == "0":
            saw_zero = True
            return ""
        return claim

    def find(node, depth=0):
        nonlocal saw_zero
        if depth > 10 or node is None:
            return ""
        if isinstance(node, dict):
            # Prefer direct fields at this level before traversing nested
            # session/meta containers. A zero placeholder is remembered but
            # never hides a real claim in another source or nested block.
            for wanted in claim_keys:
                for key, value in node.items():
                    name = str(key).strip().lower().replace("_", "-")
                    if name == wanted:
                        claim = normalized(value)
                        if claim:
                            return claim
            for value in node.values():
                claim = find(value, depth + 1)
                if claim:
                    return claim
            return ""
        if isinstance(node, (list, tuple)):
            for value in node:
                claim = find(value, depth + 1)
                if claim:
                    return claim
            return ""
        if isinstance(node, str):
            text = node.strip()
            if not text:
                return ""
            if text[:1] in ("{", "["):
                try:
                    claim = find(json.loads(text), depth + 1)
                    if claim:
                        return claim
                except (TypeError, ValueError):
                    pass
            token = _validated_authorization_source(text)
            if token:
                payload = decode_token(token)
                return find(payload, depth + 1) if payload else ""
        return ""

    for source in sources:
        claim = find(source)
        if claim:
            return claim
    return "0" if include_zero and saw_zero else ""


def account_auth_from_record(account: dict) -> tuple[str, str]:
    """Return the normalized IGT:2 token and best claim from a persisted row.

    This is intentionally called at runtime as well as during import: older
    DB rows may have been saved before their cookie SID/claim was copied into
    the token. ``cookies_json`` is accepted for rows produced by older schema
    variants even though the current accounts table uses ``cookies``.
    """
    row = account if isinstance(account, dict) else {}
    dump = dump_from_account(row)

    def token_from(value) -> str:
        if isinstance(value, str):
            return _validated_authorization_source(value)
        if isinstance(value, (dict, list, tuple)):
            token = _find_token_in_obj(value)
            return token if is_valid_ig_authorization(token) else ""
        return ""

    token = (token_from(row.get("ios_token"))
             or token_from(dump.get("token"))
             or token_from(row.get("session"))
             or token_from(row.get("cookies"))
             or token_from(row.get("cookies_json")))
    if token:
        token = enrich_token_sessionid(
            token, dump, row, row.get("session"), row.get("ios_meta_json"),
            row.get("cookies"), row.get("cookies_json"),
            row.get("sessionid"))
    claim = www_claim_from_sources(
        row.get("session"), row.get("ios_meta_json"), row,
        dump.get("session"), token)
    return token, claim


def sessionid_from_sources(*sources) -> str:
    """Find a sessionid in cookie strings, cookie maps, or nested session data.

    Account cookie fields are not normally copied to the native cookie jar,
    but a sessionid there can complete an IGT:2 payload. Accept the common
    serialized forms as well as KODA/session metadata without requiring a
    particular key casing.
    """
    cookie_re = re.compile(
        r"(?:^|[;,:|\s])sessionid\s*[=:]\s*([^;,|\s]+)",
        re.IGNORECASE)
    containers = frozenset({
        "cookie", "cookies", "jar", "session", "session_data",
        "session_meta", "session_metadata", "session_state", "auth",
        "auth_state", "authorization", "authorization_data", "headers",
        "state", "meta", "metadata", "ios_meta_json", "cookies_json",
        "_dump_blocks", "_dump_cookies", "_dump_root", "_root", "data", "payload",
        "misc", "extra",
    })

    def find(node, depth=0):
        if depth > 8 or node is None:
            return ""
        if isinstance(node, dict):
            # Cookie-editor arrays and Playwright-style cookie objects.
            cookie_name = str(node.get("name") or node.get("Name") or "").strip()
            if cookie_name.lower() == "sessionid":
                value = node.get("value", node.get("Value"))
                text = _scalar_text(value)
                if text:
                    return text.strip().strip('"').strip("'")
            for key, value in node.items():
                if str(key).strip().lower() == "sessionid":
                    text = _scalar_text(value)
                    if text:
                        return text.strip().strip('"').strip("'")
            for key, value in node.items():
                if str(key).strip().lower() not in containers:
                    continue
                found = find(value, depth + 1)
                if found:
                    return found
            return ""
        if isinstance(node, (list, tuple)):
            for value in node:
                found = find(value, depth + 1)
                if found:
                    return found
            return ""
        if isinstance(node, str):
            text = node.strip()
            if not text:
                return ""
            if text[:1] in ("{", "["):
                try:
                    found = find(json.loads(text), depth + 1)
                    if found:
                        return found
                except (TypeError, ValueError):
                    pass
            match = cookie_re.search(text)
            if match:
                return next((value for value in match.groups()
                             if value is not None), "").strip().strip('"').strip("'")
        return ""

    for source in sources:
        found = find(source)
        if found:
            return found
    return ""


def enrich_token_sessionid(token: str, *sources) -> str:
    """Add a missing IGT:2 sessionid from session/cookie sources and re-encode.

    A sessionid already present in the token remains authoritative. Values
    obtained from cookies/metadata are URL-decoded once, as Instagram's
    session cookie is often persisted with ``%3A`` escapes.
    """
    normalized = _validated_authorization_source(token)
    if not normalized:
        return ""
    payload = decode_token(normalized)
    if not payload:
        return normalized
    if _scalar_text(payload.get("sessionid")):
        return normalized
    sessionid = sessionid_from_sources(*sources)
    if not sessionid:
        return normalized
    sessionid = unquote(str(sessionid).strip().strip('"').strip("'"))
    if not sessionid:
        return normalized
    token_user_id = _scalar_text(
        payload.get("ds_user_id") or payload.get("user_id")).strip()
    session_user = re.match(r"^(\d+):", sessionid)
    if token_user_id and (
            not session_user or session_user.group(1) != token_user_id):
        log.warning(
            "IGT:2 sessionid source ignored because its account identity "
            "does not match the token")
        return normalized
    payload["sessionid"] = sessionid
    payload["should_use_header_over_cookies"] = True
    return encode_token(payload)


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
    "user_id": "ds_user_id",
    "family_device": "family_device_id",
    "android_device_id": "device_id",
    "device": "device_id",
}


def normalize_uuids(raw: dict | str | None) -> dict[str, str]:
    """
    Приводит произвольный набор UUID к каноническим именам.

    Канонический ключ имеет приоритет над алиасом независимо от порядка
    полей в JSON. `guid`/`device_id`/`uuid` дополняются друг из друга только
    при отсутствии явного значения; остальные session IDs сохраняются
    1-в-1 и не заменяются сгенерированными значениями.
    """
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}
    if not isinstance(raw, dict):
        return {}

    def scalar(value) -> str:
        if value is None or isinstance(value, (bool, dict, list, tuple, set)):
            return ""
        return str(value).strip()

    # First copy exact canonical fields, then fill gaps from aliases. This
    # keeps a genuine device_id even if a stale android_device_id is also
    # present in an older device.json.
    out: dict[str, str] = {}
    for key, value in raw.items():
        name = str(key).strip().lower()
        if name in UUID_ALIASES:
            continue
        text = scalar(value)
        if (name in ("device_id", "guid", "uuid")
                and text.lower().startswith("android-")):
            continue
        if text:
            out.setdefault(name, text)
    for key, value in raw.items():
        raw_name = str(key).strip().lower()
        name = UUID_ALIASES.get(raw_name, raw_name)
        text = scalar(value)
        if (name in ("device_id", "guid", "uuid")
                and text.lower().startswith("android-")):
            continue
        if text:
            out.setdefault(name, text)

    # guid is the Instagram device identifier when no explicit device_id
    # exists. Keep explicit values untouched when both forms were saved.
    if out.get("guid"):
        out.setdefault("device_id", out["guid"])
        out.setdefault("uuid", out["guid"])
    if out.get("device_id"):
        out.setdefault("guid", out["device_id"])
        out.setdefault("uuid", out["device_id"])
    if out.get("uuid"):
        out.setdefault("guid", out["uuid"])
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
    if not isinstance(data, dict) or not data:
        return {}
    out = normalize_uuids(data)
    nested = next((value for key, value in data.items()
                   if str(key).strip().lower() == "uuids"), None)
    if isinstance(nested, dict):
        nested_ids = normalize_uuids(nested)
        for key, value in nested_ids.items():
            if key in UUID_KEYS and value and not out.get(key):
                out[key] = value
    return {key: value for key, value in out.items()
            if key in UUID_KEYS and value}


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

# Поля, которые сохраняются из JSON-колонок, device.json и Base64-дампов.
# DEVICE_KEYS остаётся совместимым со старыми импортёрами, а профильные
# ключи ниже нормализуются к одному каноническому имени.
DEVICE_KEYS = (
    "guid", "uuid", "family_device_id", "phone_id", "device_id",
    "pigeon_session", "pigeon_session_id", "fb_anon_id", "waterfall_id",
    "reg_flow_id", "aac_jid", "machine_id", "cloud_trust", "idfa", "adid",
    "advertising_id", "ds_user_id", "model", "device_model", "ios_version",
    "android_release", "os_version", "os_build", "resolution", "scale",
    "w_logical", "h_logical",
    "manufacturer", "platform", "locale", "tz_name", "app_version",
    "build_number", "version_code", "app_id", "bloks_version",
    "bloks_versioning_id",
)

UA_KEYS = (
    "device_model", "model", "phone_model", "os_version", "ios_ver",
    "ios_version", "android_release", "os_build", "resolution", "scale",
    "manufacturer", "manufacture", "platform", "locale", "language",
    "tz_name", "timezone_name", "time_zone", "timezone",
    "timezone_offset", "accept_language", "ua_version", "ua",
    "user_agent", "app_version", "ig_version", "build_number",
    "version_code",
)

APP_KEYS = (
    "app_id", "application_id", "build_number", "version_code", "ua_version",
    "version", "app_version", "ig_version", "bloks_version",
    "bloks_versioning_id",
)

DEVICE_PROFILE_ALIASES = {
    "model": ("model", "device_model", "phone_model"),
    "ios_version": ("ios_ver", "ios_version", "os_version", "android_release"),
    "os_build": ("os_build", "build_id", "system_build"),
    "resolution": ("resolution", "screen_resolution"),
    "w_logical": ("w_logical", "wlogical", "logical_width",
                  "width_points", "viewport_width", "bounds_width"),
    "h_logical": ("h_logical", "hlogical", "logical_height",
                  "height_points", "viewport_height", "bounds_height"),
    "scale": ("scale", "display_scale"),
    "manufacturer": ("manufacturer", "manufacture", "brand"),
    "platform": ("platform", "os_type"),
    "locale": ("locale", "device_locale", "app_locale", "language"),
    "tz_name": ("tz_name", "timezone_name", "time_zone", "timezone"),
    "app_version": ("app_version", "ua_version", "ig_version",
                    "instagram_version"),
    "build_number": ("build_number", "version_code", "app_build"),
    "app_id": ("app_id", "application_id"),
    "bloks_version": ("bloks_version", "bloks_versioning_id"),
}

DEVICE_PROFILE_KEYS = tuple(DEVICE_PROFILE_ALIASES)
DEVICE_PROFILE_KEYS += (
    "android_release", "version_code", "bloks_versioning_id", "ua",
    "user_agent", "timezone_offset", "accept_language",
)

_DUMP_PROFILE_BLOCKS = (
    "ua_profile", "ua", "profile", "device", "ios_device", "device_settings",
    "device_info", "phone", "app", "session", "_root", "misc", "extra",
    "android_device", "uuids",
)
_DUMP_APP_BLOCKS = (
    "app", "ua_profile", "ua", "profile", "session", "device",
    "ios_device", "device_settings", "device_info", "phone", "_root",
    "misc", "extra",
)
_DUMP_DEVICE_BLOCKS = (
    "device", "uuids", "device_settings", "ios_device", "android_device",
    "device_info", "phone", "session", "_root", "misc", "extra",
    "ua_profile", "ua", "profile", "app",
)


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


def _scalar_text(value) -> str:
    """A non-empty JSON scalar as text (including numeric zero)."""
    if value is None or isinstance(value, (bool, dict, list, tuple, set)):
        return ""
    return str(value).strip()


def _first_field(blocks, aliases) -> str:
    """Read the first matching scalar, comparing field names case-insensitively."""
    aliases = tuple(str(name).lower() for name in aliases)
    for block in blocks:
        if not isinstance(block, dict):
            continue
        values = {str(key).strip().lower(): value
                  for key, value in block.items()}
        for alias in aliases:
            value = _scalar_text(values.get(alias))
            if value:
                return value
    return ""


def ios_logical_viewport_dimensions(resolution, scale, model):
    """Return logical iPhone viewport dimensions derived from pixel resolution.

    ``resolution`` is the physical panel size and must remain unchanged for
    the native HTTP User-Agent.  This helper is only for explicit logical-size
    fields such as ``w_logical``/``h_logical`` (or viewport/bounds aliases).
    Values that already look like points are retained; incomplete or
    non-integral conversions return ``None`` instead of guessing.
    """
    raw = _scalar_text(resolution)
    if not raw or not str(model or "").strip().lower().startswith("iphone"):
        return None
    match = re.fullmatch(r"\s*(\d{2,5})\s*[x×]\s*(\d{2,5})\s*", raw,
                         re.IGNORECASE)
    if not match:
        return None
    width, height = int(match.group(1)), int(match.group(2))
    # Short edges below 500 px are already logical iPhone point dimensions.
    if min(width, height) < 500:
        return width, height
    try:
        factor = Decimal(_scalar_text(scale).replace(",", "."))
        if not factor.is_finite() or factor <= 1:
            return None
        width_points = Decimal(width) / factor
        height_points = Decimal(height) / factor
        if (width_points != width_points.to_integral_value()
                or height_points != height_points.to_integral_value()):
            return None
        return int(width_points), int(height_points)
    except (InvalidOperation, ValueError, TypeError):
        return None


def ios_resolution_for_user_agent(resolution, scale=None, model=None) -> str:
    """Compatibility helper: preserve native physical pixels in the iOS UA.

    Screen ``resolution`` is expressed in physical pixels in imported KODA
    and device profiles.  Point conversion belongs only in logical viewport
    or bounds fields, never in this HTTP header value.
    """
    return _scalar_text(resolution)


def normalize_ios_user_agent_resolution(user_agent) -> str:
    """Compatibility helper: do not rewrite physical dimensions in a UA."""
    return str(user_agent or "")


def _normalized_cookie_value(name: object, value: object) -> str:
    """Decode an imported sessionid once; leave other cookies for their client."""
    text = _scalar_text(value).strip().strip('"').strip("'")
    if (not text or "%" not in text
            or str(name or "").strip().lower() != "sessionid"):
        return text
    decoded = unquote(text)
    # Do not turn a malformed/partial value into the account's session.
    # Instagram accepts both the encoded and decoded colon delimiters.
    if not re.match(r"^\d+:[^;\s]+$", decoded):
        return text
    return decoded


def normalize_cookie_jar(raw) -> dict[str, str]:
    """Normalize dictionary and Cookie-Editor list formats to name/value pairs."""
    if isinstance(raw, dict):
        # Some exporters wrap each cookie value as {"value": "..."}.
        if any(str(key).strip().lower() in ("name", "key") for key in raw):
            name = next((value for key, value in raw.items()
                         if str(key).strip().lower() in ("name", "key")), "")
            value = next((value for key, value in raw.items()
                          if str(key).strip().lower() == "value"), None)
            entries = [(name, value)]
        else:
            entries = list(raw.items())
    elif isinstance(raw, list):
        entries = []
        for item in raw:
            if isinstance(item, dict):
                values = {str(key).strip().lower(): value
                          for key, value in item.items()}
                name = values.get("name") or values.get("key")
                value = values.get("value")
                if name is not None and value is not None:
                    entries.append((name, value))
            elif isinstance(item, str) and "=" in item:
                name, _, value = item.partition("=")
                entries.append((name, value))
    else:
        return {}

    out: dict[str, str] = {}
    for name, value in entries:
        cookie_name = _scalar_text(name).strip()
        if isinstance(value, dict):
            wrapped = {str(key).strip().lower(): item
                       for key, item in value.items()}
            value = wrapped.get("value")
        cookie_value = _normalized_cookie_value(cookie_name, value)
        if cookie_name and cookie_value:
            out[cookie_name.lower()] = cookie_value
    return out


def normalize_device_profile(raw: dict | str | None) -> dict[str, str]:
    """Normalize device.json/DB fields to the shared iOS fingerprint shape."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:  # noqa: BLE001
            return {}
    if not isinstance(raw, dict):
        return {}

    out: dict[str, str] = {}
    for target, aliases in DEVICE_PROFILE_ALIASES.items():
        value = _first_field((raw,), aliases)
        if value:
            out[target] = value

    # Keep both the iOS name and legacy client's OS-version alias, and both
    # app-build names. The aliases are internal only; request-body scrubbers
    # prevent Android-shaped device fields from leaking into native forms.
    if out.get("ios_version"):
        out["android_release"] = out["ios_version"]
    if out.get("app_version"):
        out["ua_version"] = out["app_version"]
    if out.get("build_number"):
        out["version_code"] = out["build_number"]
    if out.get("bloks_version"):
        out["bloks_versioning_id"] = out["bloks_version"]
    app_id = next((_scalar_text(value) for key, value in raw.items()
                   if (str(key).strip().lower() in ("app_id", "application_id")
                       and is_ios_app_id(value))), "")
    if app_id:
        out["app_id"] = app_id
    else:
        out.pop("app_id", None)

    for key in ("ua", "user_agent", "timezone_offset", "accept_language"):
        value = _first_field((raw,), (key,))
        if value:
            out[key] = value
    for key, value in normalize_uuids(raw).items():
        if key in UUID_KEYS and value:
            out[key] = value

    model = out.get("model", "")
    platform = str(out.get("platform") or "").strip().lower()
    if model.lower().startswith("iphone"):
        platform = platform or "ios"
        out.setdefault("manufacturer", "Apple")
    elif platform == "ios":
        out.setdefault("manufacturer", "Apple")
    if platform:
        out["platform"] = platform

    # Keep the panel's physical ``resolution`` untouched.  If a profile needs
    # a logical viewport/bounds size, expose it in the explicitly logical
    # fields instead of overloading the UA's physical resolution field.
    logical_size = ios_logical_viewport_dimensions(
        out.get("resolution"), out.get("scale"), model)
    if logical_size:
        out.setdefault("w_logical", str(logical_size[0]))
        out.setdefault("h_logical", str(logical_size[1]))
    return out


def _base64_candidates(text: str):
    """Yield base64/URL-safe base64 segments embedded in import text.

    Seller formats are colon-delimited and may contain any number of empty
    fields (``login:pass::::<base64>``). Candidates are validated by the JSON
    decoder rather than being restricted to the familiar ``eyJ`` object prefix.
    """
    raw = (text or "").strip()
    if not raw:
        return

    candidates: set[str] = set()

    def push(value: str) -> None:
        value = (value or "").strip().strip(";,|:")
        if len(value) < 16:
            return
        if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", value):
            return
        candidates.add(value)

    # A plain base64 dump is the common standalone form.
    push(raw)

    # Colon/pipes delimit credentials, including empty and optional fields.
    # Whitespace and commas are accepted around export separators as well.
    for part in re.split(r"[:|,;\s]+", raw):
        push(part)

    # Also inspect embedded fragments where a seller has added a label or
    # another non-base64 prefix around the encoded JSON.
    for match in re.finditer(r"[A-Za-z0-9+/_-]{16,}={0,2}", raw):
        push(match.group(0))

    # Prefer the longest candidate: an outer session dump normally contains
    # a smaller token payload, and should win over it.
    yield from sorted(candidates, key=len, reverse=True)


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
        # Возможно, это «плоский» токен вида …::Bearer IGT:2:…; хвост с
        # cookie/sessionid остаётся отдельным источником для payload.
        tok = _validated_authorization_source(raw)
        if tok:
            tok = enrich_token_sessionid(tok, raw)
            out["token"] = tok
            out["session"] = dict(decode_token(tok))
        return out

    # ── блоки ──
    known_targets = {
        "session": "session", "device": "device", "app": "app",
        "ua_profile": "ua_profile", "ua": "ua_profile",
        "profile": "ua_profile",
    }
    known = set(known_targets)
    for raw_name, node in obj.items():
        name = str(raw_name).strip().lower()
        target = known_targets.get(name)
        if target and isinstance(node, dict):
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
    for raw_name, node in obj.items():
        name = str(raw_name).strip().lower()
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

    # ── cookies: list/словарь → единый name/value jar ──
    raw_cookies = next((value for key, value in obj.items()
                        if str(key).strip().lower() == "cookies"), None)
    jar = normalize_cookie_jar(raw_cookies)
    out["cookies"] = jar

    # ── токен ──
    sess = out["session"]
    token = ""
    for key in ("authorization", "authorization_data", "auth", "token",
                "authorization_header"):
        val = sess.get(key)
        if isinstance(val, str) and val.strip():
            token = _validated_authorization_source(val)
            if token:
                break
    if not token:
        token = (_find_token_in_obj(obj)
                 or _validated_authorization_source(raw))
    out["token"] = token

    # если session пуст, а токен есть — добираем поля из его JSON
    if not sess and token:
        out["session"] = dict(decode_token(token))
    elif token and not sess.get("ds_user_id"):
        for k, v in (decode_token(token) or {}).items():
            out["session"].setdefault(k, v)

    # sessionid может лежать в cookie jar, хвосте импорта или metadata.
    # Добавляем его в payload токена, если сам токен пришёл без этого поля.
    if jar.get("sessionid") and not out["session"].get("sessionid"):
        out["session"]["sessionid"] = jar["sessionid"]
    if token:
        normalized = enrich_token_sessionid(
            token, out.get("session"), jar, obj, raw)
        if normalized:
            out["token"] = normalized
            if normalized != token:
                payload = decode_token(normalized)
                sid = _scalar_text(payload.get("sessionid"))
                out["session"]["sessionid"] = sid
                out["session"]["should_use_header_over_cookies"] = True
                out["session"]["authorization"] = normalized
    return out


def device_from_dump(dump: dict) -> dict[str, str]:
    """Extract the complete canonical device/app fingerprint from a dump."""
    if not isinstance(dump, dict):
        return {}

    # Profile blocks retain source priority (KODA's ua_profile first); device
    # identity blocks are ordered with the canonical `device` section first.
    profile_blocks = _dump_blocks(dump, _DUMP_PROFILE_BLOCKS)
    id_blocks: list[dict] = []
    for holder in _DUMP_DEVICE_BLOCKS:
        block = dump.get(holder)
        if not isinstance(block, dict):
            continue
        id_blocks.append(block)
        inner = block.get("device")
        if isinstance(inner, dict):
            id_blocks.append(inner)
    id_blocks.extend(profile_blocks)
    id_blocks.append(dump)

    raw_ids: dict[str, str] = {}
    id_names = set(UUID_KEYS) | set(UUID_ALIASES) | {
        "pigeon_session_id", "user_uuid", "family_device", "android_device_id",
        "device", "ad_id",
    }
    for block in id_blocks:
        for raw_name, value in block.items():
            name = str(raw_name).strip().lower()
            if name not in id_names or name in raw_ids:
                continue
            text = _scalar_text(value)
            canonical = UUID_ALIASES.get(name, name)
            if (text and canonical in ("device_id", "guid", "uuid")
                    and text.lower().startswith("android-")):
                continue
            if text:
                raw_ids[name] = text
    out = normalize_uuids(raw_ids)

    # Resolve device/OS/locale fields across device.json-style blocks and
    # KODA's ua_profile aliases. `app_from_dump` handles app-specific version,
    # build, app_id and Bloks aliases separately to avoid treating an app
    # version as an iOS version (or vice versa).
    profile: dict[str, str] = {}
    for target, aliases in DEVICE_PROFILE_ALIASES.items():
        value = _first_field(profile_blocks, aliases)
        if value:
            profile[target] = value
    ua = ua_from_dump(dump)
    app = app_from_dump(dump)
    for key in ("ua", "user_agent", "timezone_offset", "accept_language"):
        value = ua.get(key)
        if value:
            profile[key] = value
    if profile.get("app_id") and not is_ios_app_id(profile["app_id"]):
        profile.pop("app_id", None)
    for target, sources in (
            ("app_version", (app.get("app_version"), app.get("ua_version"),
                             ua.get("app_version"), ua.get("ua_version"))),
            ("build_number", (app.get("build_number"), app.get("version_code"),
                              ua.get("build_number"), ua.get("version_code"))),
            ("app_id", (app.get("app_id"),)),
            ("bloks_version", (app.get("bloks_version"),
                                app.get("bloks_versioning_id")))):
        if not profile.get(target):
            value = next((str(item).strip() for item in sources if item), "")
            if value:
                profile[target] = value

    normalized = normalize_device_profile(profile)
    out.update(normalized)
    if out.get("model", "").lower().startswith("iphone"):
        out.setdefault("manufacturer", "Apple")
        out.setdefault("platform", "ios")
    return out


def ua_from_dump(dump: dict) -> dict[str, str]:
    """Return UA fields from known blocks and synthesize a missing UA."""
    if not isinstance(dump, dict):
        return {}
    blocks = _dump_blocks(dump, _DUMP_PROFILE_BLOCKS)
    out: dict[str, str] = {}
    for key in UA_KEYS:
        value = _first_field(blocks, (key,))
        if value:
            out[key] = value

    # Retain the old KODA names used by database/UI consumers, and add the
    # canonical aliases used by device.json and the native client.
    normalized = normalize_device_profile(out)
    for key in ("model", "ios_version", "os_build", "resolution", "scale",
                "w_logical", "h_logical", "manufacturer", "platform", "locale",
                "tz_name", "app_version",
                "build_number", "app_id", "bloks_version", "android_release",
                "version_code", "bloks_versioning_id", "ua", "user_agent",
                "timezone_offset", "accept_language"):
        if normalized.get(key):
            out.setdefault(key, normalized[key])
    if out.get("model"):
        out.setdefault("device_model", out["model"])
    if out.get("ios_version"):
        out.setdefault("os_version", out["ios_version"])
    if out.get("app_version"):
        out.setdefault("ua_version", out["app_version"])
    # App exporters disagree about where the version/build live. Keep the
    # canonical values beside the profile and use them to construct a native
    # User-Agent when the dump does not already contain one.
    app = app_from_dump(dump)
    app_version = (app.get("app_version") or app.get("ua_version")
                   or out.get("app_version") or out.get("ua_version") or "")
    build_number = (app.get("build_number") or app.get("version_code")
                    or out.get("build_number") or out.get("version_code") or "")
    if app_version:
        out.setdefault("app_version", app_version)
        out.setdefault("ua_version", app_version)
    if build_number:
        out.setdefault("build_number", build_number)
        out.setdefault("version_code", build_number)

    ready_ua = str(out.get("user_agent") or out.get("ua") or "").strip()
    if not ready_ua:
        # KODA's older profiles use os_version (e.g. 17.4.1) rather than
        # ios_ver. Preserve that dotted iOS version in the native UA.
        ios_ver = _first_field(blocks, ("ios_ver", "ios_version"))
        if not ios_ver:
            ios_ver = _first_field(blocks, ("os_version", "android_release"))
        device = {
            "model": (out.get("device_model") or out.get("model") or ""),
            "ios_version": ios_ver,
            "app_version": app_version,
            "build_number": build_number,
            "locale": out.get("locale") or "",
            "scale": out.get("scale") or "",
            "resolution": out.get("resolution") or "",
        }
        # Don't manufacture missing fingerprint fields here: this profile is
        # also used by strict session hydration, which must report omissions.
        # The request layer can still build its regular fallback UA later.
        complete_profile = all(str(device.get(key) or "").strip() for key in (
            "model", "ios_version", "app_version", "build_number",
            "locale", "scale", "resolution"))
        if complete_profile:
            try:
                from .engines.api_engine import ios_user_agent
                ready_ua = ios_user_agent(device, locale=device["locale"],
                                          strict=True)
            except Exception as exc:  # noqa: BLE001
                log.debug("iOS UA из профиля не собран: %s", exc)
            if ready_ua:
                out["ua"] = ready_ua
                out["user_agent"] = ready_ua
    if ready_ua:
        out["ua"] = ready_ua
        out["user_agent"] = ready_ua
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
    """Extract app identity/version aliases without conflating OS versions."""
    if not isinstance(dump, dict):
        return {}
    blocks = _dump_blocks(dump, _DUMP_APP_BLOCKS)
    out: dict[str, str] = {}
    for key in APP_KEYS:
        value = _first_field(blocks, (key,))
        if value:
            out[key] = value

    # App dumps use both version / ua_version / app_version / ig_version.
    # Prefer the explicit app/UA version keys before the generic app.version.
    app_blocks = _dump_blocks(dump, ("app", "ua_profile", "ua", "profile",
                                     "session", "_root"))
    app_version = _first_field(
        app_blocks, ("app_version", "ua_version", "ig_version",
                     "instagram_version", "version"))
    if app_version:
        out["app_version"] = app_version
        out["ua_version"] = app_version
    build = _first_field(app_blocks, ("build_number", "version_code", "app_build"))
    if build:
        out["build_number"] = build
        out["version_code"] = build
    app_id = next((str(value or "").strip()
                   for block in blocks
                   for key, value in block.items()
                   if (str(key).strip().lower() in ("app_id", "application_id")
                       and is_ios_app_id(value))), "")
    if app_id:
        out["app_id"] = app_id
    else:
        out.pop("app_id", None)
    bloks = _first_field(app_blocks, ("bloks_version", "bloks_versioning_id"))
    if bloks:
        out["bloks_version"] = bloks
        out["bloks_versioning_id"] = bloks
    return out


# Поля сессии, которые обязаны попасть в `ios_meta_json`.
# Заголовки маршрутизации (`ig-u-*`) Instagram выдаёт вместе с сессией;
# без них POST выглядит как «новый клиент» и получает login_required.
SESSION_KEYS = (
    "ds_user_id", "mid", "csrf", "www_claim", "sessionid", "authorization",
    "rur", "shbid", "shbts", "direct_region_hint", "timezone_offset",
    "accept_language", "locale", "country", "tz_name", "email",
    "totp_seed",
)

# Алиасы: дамперы кладут те же значения под именами заголовков и профилей.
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
    "www-claim": "www_claim",
    "ig-www-claim": "www_claim",
    "ig_www_claim": "www_claim",
    "x_ig_www_claim": "www_claim",
    "x-ig-www-claim": "www_claim",
    "ig-set-www-claim": "www_claim",
    "ig_set_www_claim": "www_claim",
    "x-ig-set-www-claim": "www_claim",
    "x_ig_set_www_claim": "www_claim",
    "response-ig-set-www-claim": "www_claim",
    "response-x-ig-set-www-claim": "www_claim",
    "csrftoken": "csrf",
    "auth": "authorization",
    "authorization_data": "authorization",
    "authorization_header": "authorization",
    "token": "authorization",
    "email_address": "email",
    "totp_secret": "totp_seed",
    "two_factor_secret": "totp_seed",
    "two_factor_auth": "totp_seed",
    "app_locale": "locale",
    "device_locale": "locale",
    "language": "locale",
    "country_code": "country",
    "country_name": "country",
    "timezone_name": "tz_name",
    "time_zone": "tz_name",
    "timezone": "tz_name",
    "x-ig-timezone-offset": "timezone_offset",
}


def session_from_dump(dump: dict) -> dict[str, str]:
    """Extract canonical session fields from root, session, and cookie blocks."""
    if not isinstance(dump, dict):
        return {}
    out: dict[str, str] = {}
    blocks = _dump_blocks(dump, (
        "session", "headers", "meta", "auth", "state", "session_state",
        "auth_state", "ua_profile", "ua", "profile", "device", "ios_device",
        "app", "cookies", "_root", "misc", "extra"))
    for block in blocks:
        for raw_key, value in block.items():
            raw_name = str(raw_key).strip().lower()
            name = SESSION_ALIASES.get(raw_name, raw_name)
            if name not in SESSION_KEYS or out.get(name):
                continue
            if name == "www_claim":
                claim = normalize_www_claim(value)
                if (claim and classify_www_claim(claim)
                        in {"hmac", "other"}):
                    out[name] = claim
                continue
            text = _scalar_text(value)
            if not text:
                continue
            if name == "authorization":
                token = _validated_authorization_source(text)
                if token:
                    out[name] = token
                continue
            out[name] = clean_rur_value(text) if name == "rur" else text

    token = _validated_authorization_source(dump.get("token"))
    if token and not out.get("authorization"):
        out["authorization"] = token
    if token:
        payload = decode_token(token)
        for raw_key, value in payload.items():
            raw_name = str(raw_key).strip().lower()
            name = SESSION_ALIASES.get(raw_name, raw_name)
            if name not in SESSION_KEYS or out.get(name):
                continue
            if name == "www_claim":
                claim = normalize_www_claim(value)
                if (claim and classify_www_claim(claim)
                        in {"hmac", "other"}):
                    out[name] = claim
                continue
            text = _scalar_text(value)
            if text:
                out[name] = clean_rur_value(text) if name == "rur" else text

    # Normalize locale/country metadata and provide a country-based timezone
    # when the dump has no explicit zone/offset. Offsets are seconds, matching
    # X-IG-Timezone-Offset. An explicit valid zero offset remains authoritative.
    try:
        from .geo_locale import (COUNTRY_TIMEZONES, norm_country, norm_locale,
                                 timezone_offset_for)
        locale = norm_locale(out.get("locale") or "")
        if locale:
            out["locale"] = locale
        raw_country = str(out.get("country") or "").strip()
        country = norm_country(raw_country)
        if country:
            out["country"] = country
        locale_country = norm_country(locale.split("_", 1)[1]) \
            if "_" in locale else ""
        country_for_timezone = country or locale_country
        tz_name = str(out.get("tz_name") or "").strip()
        if not tz_name and country_for_timezone:
            tz_name = COUNTRY_TIMEZONES.get(country_for_timezone, "")
            if tz_name:
                out["tz_name"] = tz_name

        valid_offset = ""
        raw_offset = str(out.get("timezone_offset") or "").strip()
        if raw_offset:
            try:
                valid_offset = str(int(float(raw_offset)))
            except (TypeError, ValueError, OverflowError):
                valid_offset = ""
        if valid_offset:
            out["timezone_offset"] = valid_offset
        elif tz_name:
            try:
                from datetime import datetime
                from zoneinfo import ZoneInfo
                now = datetime.now(ZoneInfo(tz_name))
                delta = now.utcoffset()
                if delta is not None:
                    out["timezone_offset"] = str(int(delta.total_seconds()))
            except Exception:  # noqa: BLE001
                pass
        if not out.get("timezone_offset") and country_for_timezone:
            out["timezone_offset"] = str(
                timezone_offset_for(locale, country_for_timezone))
    except Exception as exc:  # noqa: BLE001
        log.debug("iOS metadata locale/timezone normalization skipped: %s", exc)

    return out


def clean_rur_value(value: object) -> str:
    """Normalize RUR routing values from cookies, headers, or session metadata."""
    text = str(value or "").strip()
    if (len(text) >= 2 and text[0] in ('"', "'")
            and text[-1] == text[0]):
        text = text[1:-1]
    text = unquote(text.replace(r"\054", ",")).strip()
    if (len(text) >= 2 and text[0] in ('"', "'")
            and text[-1] == text[0]):
        text = text[1:-1]
    text = text.replace("\r", "").replace("\n", "")
    return "".join(ch for ch in text if ord(ch) < 128 and ch not in "\r\n")


def clean_cookie_value(value: object) -> str:
    """Return an HTTP-safe native cookie value without URL-encoding noise."""
    text = str(value or "").strip().strip('"').replace(r"\054", ",")
    text = unquote(text)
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

    The IGT:2 token is sent in ``Authorization`` and is the primary auth
    credential. Account/session sessionids are first copied into that token;
    this hydration helper retains only ``mid``, ``csrftoken``, ``rur`` and
    ``ds_user_id``. A live transport sessionid is preserved separately when
    neither the token nor its account sources contain one.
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
            value = (clean_rur_value(raw_value) if name == "rur"
                     else clean_cookie_value(raw_value))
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
    token = _validated_authorization_source(auth)
    if token:
        add(decode_token(token))
    return out


# ─────────────────────────── правила платформы ───────────────────────────

def is_ios_session(raw: str) -> bool:
    """Есть ли в строке пригодный токен IGT:2."""
    return bool(_validated_authorization_source(raw))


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
    token = _validated_authorization_source(raw)
    if not token:
        return False, "Нужна iOS-сессия (Base64 / Bearer IGT:2)"
    data = session_from_dump({"session": decode_token(token)})
    if data.get("sessionid") or data.get("ds_user_id"):
        return True, ""

    # токен не разобрался как JSON — смотрим нормализованный блок session.
    # session_from_dump также принимает варианты регистра/алиасы экспортера.
    dump = decode_dump(raw)
    sess = session_from_dump(dump)
    if dump.get("token") and (sess.get("ds_user_id") or sess.get("sessionid")):
        return True, ""
    return False, "Нужна iOS-сессия (Base64 / Bearer IGT:2)"


def app_id_for(platform: str) -> str:
    """X-IG-App-ID по платформе аккаунта."""
    return APP_ID_ANDROID if (platform or "").strip().lower() == "android" \
        else APP_ID_IOS


def dump_from_account(account: dict) -> dict:
    """Reassemble a normalized dump from the four persisted iOS JSON columns."""
    account = account if isinstance(account, dict) else {}

    def load(key: str) -> dict:
        raw = account.get(key) or ""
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

    # Some older rows kept the only model/OS fields in the scalar columns.
    # Fill the profile block without overriding values that were explicitly
    # saved in ios_ua_json.
    if account.get("ios_model"):
        ua.setdefault("device_model", str(account["ios_model"]).strip())
    if account.get("ios_version"):
        ua.setdefault("os_version", str(account["ios_version"]).strip())
    if account.get("platform"):
        dev.setdefault("platform", str(account["platform"]).strip())

    dump: dict = {}
    if dev:
        dump["device"] = dict(dev)
    if ua:
        dump["ua_profile"] = dict(ua)
    if app:
        dump["app"] = dict(app)

    # ios_meta_json is primarily session state, but older importers also
    # stored nested device/UA/app blocks there. Route known blocks back to
    # their canonical homes and leave every other scalar in session metadata.
    session: dict = {}
    extra = meta.pop("_dump_blocks", {})
    root = meta.pop("_dump_root", {})
    raw_cookies = meta.pop("_dump_cookies", None)
    for name, value in meta.items():
        low = str(name).strip().lower()
        target = ("ua_profile" if low in ("ua", "profile", "ua_profile") else
                  "device" if low in ("ios_device", "device_settings",
                                      "device_info", "phone", "device") else
                  "app" if low == "app" else
                  "session" if low == "session" else "")
        if target and isinstance(value, dict):
            current = dict(dump.get(target) or {})
            # The dedicated DB column is the higher-priority source.
            for key, item in value.items():
                current.setdefault(key, item)
            dump[target] = current
        else:
            session[name] = value
    if session:
        dump["session"] = {**session, **dict(dump.get("session") or {})}
    if isinstance(extra, dict):
        for name, block in extra.items():
            if isinstance(block, (dict, list)):
                dump.setdefault(str(name), block)
    if isinstance(root, dict) and root:
        dump["_root"] = root
    if raw_cookies is not None:
        dump["cookies"] = raw_cookies

    # Generic cookies are web state and must not be mixed into native IGT
    # authentication; only token/session fields from the dedicated columns
    # are retained here.
    token = _validated_authorization_source(account.get("ios_token"))
    if not token:
        sess = dump.get("session") or {}
        token = _validated_authorization_source(
            sess.get("authorization") or sess.get("authorization_data")
            or sess.get("token") or "")
    if token:
        token = enrich_token_sessionid(
            token, dump.get("session"), dump.get("cookies"),
            account.get("ios_meta_json"), account.get("sessionid"),
            account.get("cookies"), account.get("cookies_json"))
        dump["token"] = token
        token_data = decode_token(token)
        token_sessionid = _scalar_text(token_data.get("sessionid"))
        token_claim = www_claim_from_sources(token_data)
        if token_sessionid or token_claim:
            sess = dict(dump.get("session") or {})
            if token_sessionid and not _scalar_text(sess.get("sessionid")):
                sess["sessionid"] = token_sessionid
            if token_claim and not www_claim_from_sources(sess):
                sess["www_claim"] = token_claim
            if token != _validated_authorization_source(
                    account.get("ios_token")):
                if token_sessionid:
                    sess["should_use_header_over_cookies"] = True
            sess["authorization"] = token
            dump["session"] = sess

    saved_uuids = load("uuids")
    if saved_uuids:
        dump["uuids"] = dict(saved_uuids)
    ig_uid = str(account.get("ig_user_id") or "").strip()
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
    token_value = _validated_authorization_source(dump.get("token"))
    token_value = (token_value or _validated_authorization_source(
        (account or {}).get("ios_token")))
    token_data = decode_token(token_value)
    # нормализованные ключи: `ig-u-rur` → `rur`, `csrftoken` → `csrf`,
    # `X-MID` → `mid`. Без этого заголовки маршрутизации из дампа
    # не попадали в состояние клиента.
    sess = session_from_dump(dump) if dump else {}
    app = app_from_dump(dump) if dump else {}
    dev = device_from_dump(dump) if dump else {}
    ua_prof = ua_from_dump(dump) if dump else {}

    out: dict[str, str] = {}

    def put(key: str, *values) -> None:
        for value in values:
            text = _scalar_text(value)
            if text:
                out[key] = text
                return

    put("mid", sess.get("mid"), token_data.get("mid"), dev.get("mid"))
    claim = www_claim_from_sources(
        account.get("session"), account.get("ios_meta_json"), account,
        sess, token_data)
    if claim:
        out["www_claim"] = claim
    put("ds_user_id", sess.get("ds_user_id"), token_data.get("ds_user_id"),
        dev.get("ds_user_id"))
    put("rur", sess.get("rur"), clean_rur_value(token_data.get("rur")))
    put("shbid", sess.get("shbid"), token_data.get("shbid"))
    put("shbts", sess.get("shbts"), token_data.get("shbts"))
    put("direct_region_hint", sess.get("direct_region_hint"),
        token_data.get("direct_region_hint"))
    put("timezone_offset", sess.get("timezone_offset"),
        ua_prof.get("timezone_offset"), dev.get("timezone_offset"))
    put("accept_language", sess.get("accept_language"),
        ua_prof.get("accept_language"), dev.get("accept_language"))
    put("bloks_version", app.get("bloks_version"),
        app.get("bloks_versioning_id"), dev.get("bloks_version"))
    put("app_id", app.get("app_id"), dev.get("app_id"))
    put("locale", dev.get("locale"), ua_prof.get("locale"), app.get("locale"))
    put("tz_name", dev.get("tz_name"), ua_prof.get("tz_name"))
    put("model", dev.get("model"))
    put("ios_version", dev.get("ios_version"))
    put("os_build", dev.get("os_build"))
    put("scale", dev.get("scale"))
    put("resolution", dev.get("resolution"))
    put("manufacturer", dev.get("manufacturer"))
    put("platform", dev.get("platform"))
    put("app_version", app.get("app_version"), app.get("ua_version"),
        dev.get("app_version"))
    put("build_number", app.get("build_number"), app.get("version_code"),
        dev.get("build_number"), dev.get("version_code"))
    # сам Bearer IGT:2 из дампа — в state.authorization: без него
    # клиент собирал бы заголовок из ios_token, но терял свежий токен,
    # присланный дампером.
    authorization = _validated_authorization_source(
        sess.get("authorization"))
    if authorization:
        out["authorization"] = authorization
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
    token = _validated_authorization_source(
        account.get("ios_token") or account.get("cookies") or "")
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
    token = _validated_authorization_source(account.get("ios_token"))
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
    token = _validated_authorization_source(raw)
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
