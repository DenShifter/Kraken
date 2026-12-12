"""
KRAKEN · нормализатор аккаунтов из маркетплейсных выгрузок.

Продавцы аккаунтов отдают строки в куче форматов. Раньше KRAKEN понимал
только «логин|пароль|прокси|2FA|куки». Теперь понимает и такие:

    login:pass
    login:pass:totp
    login:pass::Bearer IGT:2:eyJ...:cookies
    login:pass:totp:csrftoken=...; sessionid=...; ds_user_id=...
    login:pass:totp:{"sessionid": "...", "ds_user_id": "..."}

и достаёт из них sessionid / токен авторизации, чтобы зайти БЕЗ пароля
(Instagram такие сессии принимает, а вход по паролю режет антибот).
"""
from __future__ import annotations

import base64
import json
import logging
import re

from . import cookies as cookiemod

log = logging.getLogger("kraken.parser")

# Поля, которые реально нужны для входа по кукам.
NEEDED = ("sessionid", "ds_user_id", "csrftoken", "mid", "ig_did")

# Токен вида «Bearer IGT:2:eyJ...» — это тот же авторизационный заголовок,
# который Instagram шлёт в Authorization. Внутри — base64 JSON с ds_user_id
# и sessionid, то есть полноценная сессия без пароля.
TOKEN_RE = re.compile(r"(?:Bearer\s+)?IGT:2:(?P<body>[A-Za-z0-9_\-+/=\.]+)")
SESSIONID_RE = re.compile(
    r"sessionid[=:]\s*\"?(?P<sid>\d+%3A[A-Za-z0-9_%\-]+|\d+:[A-Za-z0-9_%\-:]+)")
DS_USER_RE = re.compile(r"ds_user_id[=:]\s*\"?(?P<uid>\d+)")


def _b64pad(s: str) -> str:
    return s + "=" * (-len(s) % 4)


def token_to_cookies(token_body: str) -> dict[str, str]:
    """
    Разбирает тело «IGT:2:...» в куки.

    Тело — base64(JSON) вида
    {"ds_user_id": "123", "sessionid": "123%3Aabc", "should_use_header_over_cookies": true}
    """
    out: dict[str, str] = {}
    body = (token_body or "").strip()
    if not body:
        return out
    for variant in (body, body.replace("-", "+").replace("_", "/")):
        try:
            raw = base64.b64decode(_b64pad(variant)).decode("utf-8", "ignore")
            data = json.loads(raw)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, (str, int)):
                    out[str(k)] = str(v)
            if out.get("sessionid") or out.get("ds_user_id"):
                return out
        out = {}
    return out


def _from_bearer(text: str) -> dict[str, str]:
    """Достаёт куки из Bearer-токена внутри строки (если он там есть)."""
    m = TOKEN_RE.search(text or "")
    if not m:
        return {}
    return token_to_cookies(m.group("body"))


def merge_token_and_cookies(text: str) -> dict[str, str]:
    """
    Склеивает обрезанный Bearer-токен с текстовым хвостом кук.

    Живой формат селлеров (9proxy, аккаунт-шопы):

        login:pass::Bearer IGT:2:eyJ...:ds_user_id=123; sessionid=123%3Aabc

    В base64-токене лежит только ds_user_id, а сам sessionid — в хвосте
    после двоеточия. По отдельности ни то, ни другое не годится:
    без sessionid вход не сделать, без ds_user_id Instagram не поймёт,
    чей это sessionid.

    Правила склейки:
      • хвост главнее по sessionid (он там настоящий);
      • из токена добираем недостающие поля;
      • если sessionid есть с двух сторон и они разные — верим хвосту,
        он «свежее» выгружен селлером.
    """
    out: dict[str, str] = {}

    m = TOKEN_RE.search(text or "")
    if m:
        try:
            out.update(token_to_cookies(m.group("body")))
        except Exception:  # noqa: BLE001
            pass

    # хвост: всё, что не токен
    tail = TOKEN_RE.sub(" ", text or "") if m else (text or "")
    tail = tail.replace("Bearer", " ")
    # распознаём пары «ключ=значение»
    pairs: dict[str, str] = {}
    for km in re.finditer(
            r"(sessionid|ds_user_id|csrftoken|mid|ig_did|datr|rur|"
            r"shbid|shbts|ps_l|ps_n|dpr)\s*[=:]\s*"
            r"\"?(?P<val>[^;\s\"}]+)", tail):
        key = km.group(1)
        val = km.group("val").strip().strip("\"'")
        if key not in pairs:
            pairs[key] = val
    # JSON-хвост (бывает, что после токена идёт JSON от Cookie-Editor)
    if "{" in tail and "}" in tail:
        try:
            a, b = tail.index("{"), tail.rindex("}") + 1
            obj = json.loads(tail[a:b])
            for k, v in (obj.items() if isinstance(obj, dict) else []):
                if isinstance(v, (str, int)) and str(k) not in pairs:
                    pairs[str(k)] = str(v)
        except Exception:  # noqa: BLE001
            pass

    for k, v in pairs.items():
        if v:
            out[k] = v
    return {k: v for k, v in out.items() if v}


def _cookie_part_to_dict(part) -> dict[str, str]:
    """Куки могут прийти строкой, JSON-объектом или JSON-массивом."""
    if isinstance(part, dict):
        return {str(k): str(v) for k, v in part.items()
                if isinstance(v, (str, int))}
    if isinstance(part, list):
        out: dict[str, str] = {}
        for item in part:
            if isinstance(item, dict) and item.get("name"):
                out[str(item["name"])] = str(item.get("value", ""))
        return out
    text = str(part or "").strip()
    if not text:
        return {}
    # Bearer IGT:2 — это не куки, сначала пробуем токен
    bearer = _from_bearer(text)
    if bearer:
        return bearer
    try:
        return cookiemod.parse(text)
    except Exception:  # noqa: BLE001
        pass
    # вытаскиваем по кусочку регулярками — бывает полубитый текст
    out: dict[str, str] = {}
    m = SESSIONID_RE.search(text)
    if m:
        out["sessionid"] = m.group("sid")
    m = DS_USER_RE.search(text)
    if m:
        out["ds_user_id"] = m.group("uid")
    return out


def looks_like_totp(text: str) -> bool:
    """2FA-секрет: base32, 16–64 символа (JBSWY3DPEHPK3PXP и т.п.)."""
    t = (text or "").strip().replace(" ", "").upper()
    return bool(re.fullmatch(r"[A-Z2-7]{16,64}", t))


def looks_like_cookies(text: str) -> bool:
    """Похоже ли поле на куки/токен, а не на пароль."""
    t = (text or "").strip()
    if not t:
        return False
    low = t.lower()
    if low.startswith(("sessionid=", "{", "[")):
        return True
    if "sessionid" in low or "ds_user_id" in low:
        return True
    if "bearer igt" in low or low.startswith("igt:2"):
        return True
    if "csrftoken" in low:
        return True
    return False


def looks_like_base64(text: str, min_len: int = 40) -> bool:
    """Похоже ли на чистую Base64-сессию без префикса login:pass:.

    Формат хранения сессий у ботов: длинная base64-строка, внутри
    которой JSON с username/sessionid. Признаки: только base64-алфавит,
    ни одного разделителя, длина заметно больше логина.

    Порог 40, а не 100: настоящая сессия Instagram почти всегда длиннее
    сотни символов, но обрезанные и url-safe варианты бывают короче.
    Окончательное решение принимает не длина, а успешное декодирование
    в JSON с sessionid — мусор отсеивается там.
    """
    t = (text or "").strip()
    if len(t) < min_len:
        return False
    if any(ch in t for ch in (":", ";", " ", "\t", '"', "'")):
        return False
    # padding только в конце
    body = t.rstrip("=")
    return bool(re.fullmatch(r"[A-Za-z0-9+/_-]+", body))


_SESSION_KEYS = ("session", "authorization_data", "cookies", "data", "auth",
                 "storage_state", "session_data")


def _has_nested_session(obj: dict) -> bool:
    """Есть ли внутри вложенная сессия (токен или куки на другом уровне)."""
    def walk(node, depth=0):
        if depth > 5:
            return False
        if isinstance(node, dict):
            for k, v in node.items():
                if str(k).lower() in _SESSION_KEYS and isinstance(v, (dict, list)):
                    return True
                if isinstance(v, (dict, list)) and walk(v, depth + 1):
                    return True
        elif isinstance(node, list):
            return any(walk(v, depth + 1) for v in node)
        return False
    return walk(obj)


def decode_base64_session(text: str) -> dict:
    """Декодировать Base64 в JSON и вынуть из него поля сессии.

    Возвращает dict с username / sessionid / ds_user_id / jar или {} если
    не получилось. Base64 бывает url-safe (дефис и подчёркивание вместо
    + и /) и без padding — поддерживаем оба варианта.
    """
    import base64

    t = (text or "").strip()
    if not t:
        return {}

    # пробуем оба алфавита и добиваем padding
    candidates = [t]
    if "-" in t or "_" in t:
        candidates.append(t.replace("-", "+").replace("_", "/"))
    blob = None
    for cand in candidates:
        pad = "=" * (-len(cand) % 4)
        try:
            raw = base64.b64decode(cand + pad, validate=False)
            decoded = raw.decode("utf-8", errors="replace").strip()
        except Exception:  # noqa: BLE001
            continue
        if decoded.startswith(("{", "[")):
            blob = decoded
            break

    if not blob:
        return {}

    try:
        obj = json.loads(blob)
    except Exception:  # noqa: BLE001
        return {}

    # ---- структура селлера: сессия лежит во вложенном "session" ----
    # {"username": "...", "session": {"authorization_data": "Bearer IGT:2:...",
    #                                 "cookies": {...}}}
    if isinstance(obj, dict) and _has_nested_session(obj):
        try:
            from .cookies import parse as _cookie_parse
            jar = _cookie_parse(blob)
        except Exception:  # noqa: BLE001
            jar = {}
        if jar.get("sessionid"):
            username = (str(obj.get("username") or "").strip().lstrip("@")
                        or jar.get("username", ""))
            uid = jar.get("ds_user_id", "")
            clean = {k: v for k, v in jar.items() if k != "username"}
            return {
                "username": username or uid,
                "ds_user_id": uid,
                "sessionid": jar["sessionid"],
                "jar": clean,
                "password": str(obj.get("password") or ""),
                "totp_seed": str(obj.get("totp_seed") or ""),
            }

    # внутри бывает и объект, и список объектов, и вложенность
    def walk(node, depth=0):
        if depth > 6:
            return {}
        if isinstance(node, dict):
            found = {}
            for k, v in node.items():
                lk = str(k).lower()
                if lk in ("sessionid", "ds_user_id", "username", "user_id"):
                    found[lk] = v if isinstance(v, str) else str(v)
            if found.get("sessionid"):
                return found
            for v in node.values():
                got = walk(v, depth + 1)
                if got.get("sessionid"):
                    return got
        elif isinstance(node, list):
            for v in node:
                got = walk(v, depth + 1)
                if got.get("sessionid"):
                    return got
        return {}

    found = walk(obj)
    if not found.get("sessionid"):
        return {}

    username = (found.get("username") or "").strip().lstrip("@")
    uid = (found.get("ds_user_id") or found.get("user_id") or "").strip()
    jar = {"sessionid": found["sessionid"]}
    if uid:
        jar["ds_user_id"] = uid
    if username:
        jar["username"] = username
    return {
        "username": username,
        "ds_user_id": uid,
        "sessionid": found["sessionid"],
        "jar": jar,
    }


def normalize(line: str) -> dict:
    """
    Разбирает одну строку в поля аккаунта.

    Порядок важен: сначала вынимаем JSON-куки целиком (в нём есть «:»),
    потом режем остаток по разделителям. Иначе JSON разваливается на части.

    Возвращает dict:
      username, password, totp_secret, cookies, sessionid, ds_user_id,
      jar, source (как разобрали — для лога)
    """
    raw = (line or "").strip()
    if not raw:
        return {}

    # --- 0. чистая Base64-сессия без префикса login:pass: ---
    # Проверяем ДО всего остального: такая строка не содержит «:»,
    # поэтому обычный разбор принял бы её за логин без пароля.
    if looks_like_base64(raw):
        dec = decode_base64_session(raw)
        if not dec.get("sessionid"):
            # строка выглядит как сессия, но внутри нет sessionid —
            # говорим об этом прямо, а не «не понял логин»
            return {
                "username": "", "password": "", "totp_secret": "",
                "cookies": "", "sessionid": "", "ds_user_id": "", "jar": {},
                "source": "base64-без-sessionid",
                "error": "строка похожа на Base64, но внутри нет sessionid",
            }
        if dec.get("sessionid"):
            login = dec.get("username") or dec.get("ds_user_id") or ""
            if login:
                cookieraw = "; ".join(f"{k}={v}" for k, v in dec["jar"].items()
                                     if k != "username")
                return {
                    "username": login,
                    # пароль из структуры селлера — запасной путь:
                    # режим всё равно cookies, но если сессия истечёт,
                    # вход останется возможным
                    "password": dec.get("password", ""),
                    "totp_secret": dec.get("totp_seed", ""),
                    "cookies": cookieraw,
                    "sessionid": dec["sessionid"],
                    "ds_user_id": dec.get("ds_user_id", ""),
                    "jar": dec["jar"],
                    "source": ("base64-сессия (вложенная)"
                               if dec.get("nested") else "base64-сессия"),
                }

    # --- 1. JSON-куки вынимаем ДО разбора по разделителям ---
    json_cookies = ""
    if "{" in raw and "}" in raw:
        a, b = raw.index("{"), raw.rindex("}") + 1
        candidate = raw[a:b]
        try:
            obj = json.loads(candidate)
            if isinstance(obj, (dict, list)):
                json_cookies = candidate
                raw = (raw[:a] + raw[b:]).strip().rstrip(":|,")
        except Exception:  # noqa: BLE001
            pass

    # --- 2. старый формат KRAKEN через «|» приводим к «:» ---
    # Признак: «|» больше, чем «:», ЛИБО первое поле до «|» без «:».
    # Дальше «:» внутри прокси-URL (socks5://host:port) не должен мешать.
    if "|" in raw:
        first = raw.split("|", 1)[0]
        if ":" not in first and raw.count("|") >= 1:
            raw = raw.replace("|", ":")

    # --- 3. «login:pass::хвост» ---
    if "::" in raw:
        head, tail = raw.split("::", 1)
        parts = head.split(":")
        extra = [tail]
    else:
        parts = raw.split(":")
        extra = []

    username = parts[0].strip().lstrip("@")
    password = parts[1].strip() if len(parts) > 1 else ""
    rest = [x.strip() for x in parts[2:]] + [x.strip() for x in extra]
    rest = [x for x in rest if x]

    totp, cookieraw = "", ""
    for chunk in rest:
        if not chunk:
            continue
        if not totp and looks_like_totp(chunk):
            totp = chunk.upper()
            continue
        if looks_like_cookies(chunk):
            cookieraw = (cookieraw + " " + chunk).strip()
            continue
        # неизвестный хвост: если похоже на куки — берём как куки
        if ";" in chunk or "=" in chunk:
            cookieraw = (cookieraw + " " + chunk).strip()

    # JSON-куки главнее текстовых
    if json_cookies:
        cookieraw = json_cookies

    jar = _cookie_part_to_dict(cookieraw) if cookieraw else {}
    jar = {k: v for k, v in jar.items() if v}

    # --- склейка обрезанного Bearer + текстового хвоста ---
    # Частый формат: в токене только ds_user_id, sessionid — после
    # двоеточия. По отдельности это бесполезно, вместе — готовая сессия.
    if "IGT:" in raw or "bearer" in raw.lower():
        merged = merge_token_and_cookies(raw)
        for k, v in merged.items():
            if v and not jar.get(k):
                jar[k] = v
        # sessionid из хвоста главнее (в токене его может не быть вовсе)
        if merged.get("sessionid"):
            jar["sessionid"] = merged["sessionid"]
            if not cookieraw:
                cookieraw = "; ".join(f"{k}={v}" for k, v in merged.items())

    source = "login:pass"
    if jar.get("sessionid"):
        source = ("куки/токен (склейка Bearer+хвост)"
                  if "IGT:" in raw and ";" in raw else "куки/токен")
    elif totp:
        source = "login:pass + 2FA"

    # Если собрали сессию — отдаём её строкой кук в поле cookies,
    # чтобы при сохранении в базу не пришлось разбирать токен заново.
    if jar.get("sessionid"):
        cookieraw = "; ".join(f"{k}={v}" for k, v in jar.items())

    return {
        "username": username,
        "password": password,
        "totp_secret": totp,
        "cookies": cookieraw,
        "sessionid": jar.get("sessionid", ""),
        "ds_user_id": jar.get("ds_user_id", ""),
        "jar": jar,
        "source": source,
    }


def needs_password(parsed: dict) -> bool:
    """Можно ли зайти без пароля (есть рабочая сессия)."""
    return bool(parsed.get("sessionid") and parsed.get("ds_user_id"))


def auth_mode_for(parsed: dict) -> str:
    """
    Какой режим входа ставить аккаунту.

    Есть sessionid+ds_user_id → 'cookies' (без обращения к accounts/login,
    а именно его Instagram и режет). Иначе — 'auto' (сессия → куки → пароль).
    """
    return "cookies" if needs_password(parsed) else "auto"


def platform_for(parsed: dict, forced: str = "") -> str:
    """
    Платформа аккаунта: ios | android.

    Приоритет:
      1. явный выбор пользователя (переключатель в интерфейсе);
      2. наличие iOS-сессии в строке (Bearer IGT:2 / Base64 с токеном) —
         такой аккаунт по определению iOS;
      3. иначе Android для login:password/web-cookie строк. Массовый импорт
         отдельно передаёт выбранную платформу (по умолчанию iOS).
    """
    forced = (forced or "").strip().lower()
    if forced in ("ios", "android"):
        return forced
    from . import ios_session
    raw = (parsed.get("ios_token") or parsed.get("cookies")
           or parsed.get("raw") or "")
    if ios_session.extract_token(raw):
        return "ios"
    # ═══ ВСЁ, ЧТО НЕ iOS-ТОКЕН, — ANDROID ═══
    # Раньше здесь стоял второй `return "ios"`, и функция ВСЕГДА отвечала
    # ios. Последствие было тяжёлым: split_platform_session() для ios
    # вырезает пароль, TOTP и все веб-куки, оставляя только IGT:2. Для
    # обычного аккаунта с `login:pass` или cookie-строкой токена нет, и
    # после разбора у аккаунта оставались ПУСТЫЕ пароль и куки — войти он
    # не мог уже никогда, а в логе было «пароль не подошёл».
    return "android"


def split_platform_session(parsed: dict, platform: str) -> dict:
    """
    Приводит разобранную строку к правилам платформы.

    Для ios:
      • оставляем ТОЛЬКО токен IGT:2 — веб-куки (sessionid, csrftoken,
        mid, rur...) отрезаются, даже если приклеены через `;` или `::`;
      • режим входа принудительно sys-токен (cookies в терминах базы,
        но фактически это iOS-сессия и пароль не используется);
      • пароль и TOTP не сохраняем: вход по паролю для iPhone запрещён.

    Для android — строка не меняется.

    Возвращает изменённую копию parsed.
    """
    out = dict(parsed)
    out["platform"] = platform
    if platform != "ios":
        return out

    from . import ios_session
    raw = (parsed.get("ios_token") or parsed.get("raw")
           or parsed.get("cookies") or "")

    # ── полный разбор дампа ──
    # Дамп формата {"session","device","app","ua_profile","cookies":[]}
    # несёт в себе не только токен, но и родное железо: guid, phone_id,
    # machine_id, модель iPhone11,6, версию iOS 16.4.1. Раньше отсюда
    # брался только токен, и все эти поля терялись — модель потом
    # подставлялась шаблоном iPhone17,2.
    dump = ios_session.decode_dump(raw)
    token = dump.get("token") or ios_session.extract_token(raw)
    if token:
        token = ios_session.enrich_token_sessionid(
            token, parsed.get("sessionid"), parsed.get("jar"),
            parsed.get("cookies"), parsed, dump.get("session"),
            dump.get("cookies"))
    out["ios_token"] = token
    if token:
        # веб-куки не сохраняются вообще — ни одной
        out["cookies"] = ""
        out["jar"] = {}
        out["password"] = ""
        out["totp_secret"] = ""
        out["auth_mode"] = "cookies"      # «только сессия», без пароля

        dec = ios_session.decode_token(token)
        sess = ios_session.session_from_dump(dump) or {}
        if dec.get("sessionid") and not sess.get("sessionid"):
            sess["sessionid"] = str(dec["sessionid"])
        if token:
            sess["authorization"] = token
        if not out.get("ds_user_id"):
            out["ds_user_id"] = str(dec.get("ds_user_id")
                                    or sess.get("ds_user_id") or "")
        if not out.get("sessionid"):
            out["sessionid"] = str(dec.get("sessionid")
                                   or sess.get("sessionid") or "")

        # ── устройство 1-в-1 из дампа ──
        dev_full = ios_session.device_from_dump(dump) if dump else {}
        dev_tok = ios_session.device_from_token(token)
        out["ios_model"] = dev_full.get("model") or dev_tok.get("model", "")
        out["ios_version"] = (dev_full.get("ios_version")
                              or dev_tok.get("ios_version", ""))
        out["ios_device"] = dev_full          # все поля device
        out["ios_ua"] = ios_session.ua_from_dump(dump) if dump else {}
        out["ios_app"] = ios_session.app_from_dump(dump) if dump else {}
        out["ios_session_meta"] = sess        # mid, csrf, www_claim, ds_user_id

        # UUID — из токена, затем ВСЁ, что есть в блоке device.
        # Раньше здесь был короткий список из четырёх ключей, и в базу
        # попадало 4 записи из 12: family_device_id, machine_id,
        # cloud_trust, pigeon_session, fb_anon_id, waterfall_id,
        # reg_flow_id и aac_jid терялись.
        uuids = ios_session.uuids_from_token(token)
        for key in ios_session.UUID_KEYS:
            if dev_full.get(key) and not uuids.get(key):
                uuids[key] = str(dev_full[key]).strip()
        # guid и uuid — одно железо под двумя именами
        if uuids.get("guid") and not uuids.get("uuid"):
            uuids["uuid"] = uuids["guid"]
        if uuids.get("uuid") and not uuids.get("guid"):
            uuids["guid"] = uuids["uuid"]
        out["uuids_from_token"] = uuids
        out["source"] = ("iOS-сессия (полный дамп)"
                         if dump and dump.get("device")
                         else "iOS-сессия (Bearer IGT:2)")
    else:
        # токена нет: чистим куки, чтобы аккаунт нельзя было пустить
        # веб-входом, и помечаем статус
        out["cookies"] = ""
        out["jar"] = {}
        out["ios_token"] = ""
        out["auth_mode"] = "cookies"
        out["status"] = "login_required"
        out["status_detail"] = ("Нужна iOS-сессия "
                                "(Base64 / Bearer IGT:2)")
    return out
