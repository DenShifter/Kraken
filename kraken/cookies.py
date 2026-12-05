"""
KRAKEN · разбор кук аккаунта.

Понимает форматы, в которых аккаунты обычно продают/экспортируют:
  • JSON-массив из EditThisCookie / Cookie-Editor
  • JSON-объект {"sessionid": "...", "ds_user_id": "..."}
  • строка заголовка:  sessionid=xxx; ds_user_id=123; csrftoken=yyy
  • Netscape cookies.txt (Mozilla format)
  • просто sessionid
  • base64 от любого из вышеперечисленных
"""
from __future__ import annotations

import base64
import json
import logging
import re

log = logging.getLogger("kraken.cookies")

# что реально нужно Instagram
IMPORTANT = ("sessionid", "ds_user_id", "csrftoken", "mid", "ig_did",
             "rur", "datr", "shbid", "shbts", "ps_l", "ps_n")


class CookieError(Exception):
    pass


def parse(raw: str) -> dict[str, str]:
    """Возвращает плоский dict {имя: значение}. Пустой dict, если ничего нет."""
    text = (raw or "").strip()
    if not text:
        return {}

    # Bearer-токен Instagram (IGT:2:...).
    # ВАЖНО: проверяем ДО base64 — сама строка «Bearer IGT:2:...» выглядит
    # как base64 и иначе декодируется в мусор.
    m = re.search(r"IGT:\d*:?([A-Za-z0-9+/\-_=]+)", text)
    if m or text.upper().startswith("BEARER "):
        from .parser import token_to_cookies
        body = m.group(1) if m else text.split(" ", 1)[-1]
        got = token_to_cookies(body)
        if got.get("sessionid"):
            return got
        if got:
            raise CookieError(
                "в токене есть только ds_user_id, но нет sessionid — "
                "нужна полная сессия (sessionid+ds_user_id)")
        raise CookieError("токен не разобрался — вставь куки строкой "
                          "sessionid=...; ds_user_id=...")

    # base64? пробовать, если строка похожа на base64 и это не заголовок кук
    if not text.startswith(("{", "[")) and ";" not in text:
        looks_b64 = re.fullmatch(r"[A-Za-z0-9+/\-_]+={0,2}", text) is not None
        if looks_b64 and len(text) > 24:
            try:
                candidate = text.replace("-", "+").replace("_", "/")
                decoded = base64.b64decode(
                    candidate + "=" * (-len(candidate) % 4)).decode("utf-8")
                if any(c in decoded for c in "{[=;"):
                    text = decoded.strip()
            except Exception:  # noqa: BLE001
                pass

    # JSON
    if text.startswith(("{", "[")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CookieError(f"битый JSON кук: {exc}") from exc
        return _from_json(data)

    # Netscape cookies.txt
    if "\t" in text and ("# Netscape" in text or text.count("\t") >= 5):
        return _from_netscape(text)

    # строка заголовка
    if "=" in text:
        return _from_header(text)

    # голый sessionid
    if re.match(r"^\d+%3A[\w%]+", text) or re.match(r"^\d+:[\w:]+", text):
        return {"sessionid": text}

    raise CookieError("не понял формат кук")


# ключи, внутри которых лежит сама сессия у разных селлеров
_SESSION_KEYS = ("session", "authorization_data", "cookies", "data", "auth",
                 "storage_state", "origins", "session_data")


def _iter_bearers(node, depth=0):
    """Все Bearer-токены внутри вложенной структуры, на любом уровне."""
    if depth > 6:
        return
    if isinstance(node, dict):
        for v in node.values():
            yield from _iter_bearers(v, depth + 1)
    elif isinstance(node, list):
        for v in node:
            yield from _iter_bearers(v, depth + 1)
    elif isinstance(node, str):
        if "IGT:" in node or node.upper().startswith("BEARER "):
            yield node


def _from_nested_session(data: dict) -> dict[str, str]:
    """Собирает куки из структуры вида

        {"saved_at":..., "username":..., "session": {
            "authorization_data": "Bearer IGT:2:eyJ...",
            "cookies": {...}}}

    Раньше поиск шёл только по верхнему уровню, поэтому sessionid
    не находился и интерфейс писал «куки пустые». Теперь обходим
    вложенность, декодируем токен и склеиваем его с вложенными cookies.
    """
    from .parser import token_to_cookies

    out: dict[str, str] = {}

    # 1. вложенные cookies (любой глубины)
    def collect_cookies(node, depth=0):
        if depth > 6:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                lk = str(k).lower()
                if lk in ("cookies", "storage_state") and isinstance(v, (dict, list)):
                    for kk, vv in _from_json(v).items():
                        out.setdefault(kk, vv)
                elif isinstance(v, (dict, list)):
                    collect_cookies(v, depth + 1)
                elif isinstance(v, str) and lk in (
                        "sessionid", "ds_user_id", "csrftoken", "mid",
                        "ig_did", "rur", "datr", "shbid", "shbts",
                        "ps_l", "ps_n"):
                    out.setdefault(str(k), v)

    collect_cookies(data)

    # 2. токен авторизации — он главнее всего остального
    for token in _iter_bearers(data):
        body = token
        m = re.search(r"IGT:\d*:?([A-Za-z0-9+/\-_=]+)", token)
        if m:
            body = m.group(1)
        elif token.upper().startswith("BEARER "):
            body = token.split(" ", 1)[-1]
        got = token_to_cookies(body)
        if got.get("sessionid"):
            # токен главнее для sessionid/ds_user_id, но не затирает
            # csrftoken, mid и прочее, что пришло из cookies
            out.update({k: v for k, v in got.items() if v})
            break

    # 3. логин из верхнего уровня — пригодится как имя аккаунта
    if isinstance(data.get("username"), str) and data["username"].strip():
        out.setdefault("username", data["username"].strip().lstrip("@"))
    return out


def _from_json(data) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(data, dict):
        # структура с вложенной сессией — разбираем отдельно и раньше всего
        if any(k in data for k in _SESSION_KEYS):
            nested = _from_nested_session(data)
            if nested.get("sessionid"):
                return nested
        # {"cookies": [...]} или {"sessionid": "..."}
        if "cookies" in data and isinstance(data["cookies"], (list, dict)):
            return _from_json(data["cookies"])
        for k, v in data.items():
            if isinstance(v, (str, int)):
                out[str(k)] = str(v)
            elif isinstance(v, dict) and "value" in v:
                out[str(k)] = str(v["value"])
        return out

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("key")
            value = item.get("value")
            if name and value is not None:
                domain = str(item.get("domain", ""))
                if domain and "instagram" not in domain and "facebook" not in domain:
                    continue
                out[str(name)] = str(value)
        return out

    raise CookieError("неподдерживаемая структура JSON кук")


def _from_netscape(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            domain, _, _, _, _, name, value = parts[:7]
            if "instagram" in domain or "facebook" in domain or not domain:
                out[name] = value
    return out


def _from_header(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    text = text.strip()
    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if "=" not in chunk:
            continue
        name, _, value = chunk.partition("=")
        name, value = name.strip(), value.strip().strip('"')
        if name and value:
            out[name] = value
    return out


def sessionid(cookies: dict[str, str]) -> str:
    return cookies.get("sessionid", "")


def user_id(cookies: dict[str, str]) -> str:
    uid = cookies.get("ds_user_id", "")
    if uid:
        return uid
    sid = sessionid(cookies)
    m = re.match(r"^(\d+)", sid)
    return m.group(1) if m else ""


def validate(cookies: dict[str, str]) -> tuple[bool, str]:
    """Проверяет, что куки пригодны для входа."""
    if not cookies:
        return False, "куки пустые"
    sid = sessionid(cookies)
    if not sid:
        return False, "нет sessionid — это главная кука"
    if len(sid) < 30:
        return False, f"sessionid слишком короткий ({len(sid)} символов)"
    if not re.match(r"^\d+", sid):
        return False, "sessionid должен начинаться с ID пользователя"
    return True, "ок"


def summary(cookies: dict[str, str]) -> dict:
    """Для GUI: что распознано, без раскрытия значений."""
    ok, msg = validate(cookies)
    return {
        "valid": ok, "message": msg,
        "count": len(cookies),
        "names": sorted(cookies.keys()),
        "has_sessionid": bool(sessionid(cookies)),
        "user_id": user_id(cookies),
        "important_present": [k for k in IMPORTANT if k in cookies],
        "important_missing": [k for k in ("sessionid", "ds_user_id", "csrftoken")
                              if k not in cookies],
    }


def to_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def apply(client, cookies: dict[str, str], device: dict | None = None,
          user_agent: str = "") -> None:
    """
    Вливает куки в legacy client-клиент.
    Порядок важен: settings -> init() -> authorization.

    ВАЖНО про устройство. client.init() внутри вызывает set_device(),
    а тот в конце делает set_user_agent() — и сбрасывает iOS-профиль на
    дефолтный Android-UA. Если передали device/user_agent, возвращаем их
    после init(): иначе в сеть уйдёт Android-строка при выбранном iPhone.
    """
    ok, msg = validate(cookies)
    if not ok:
        raise CookieError(msg)

    client.settings["cookies"] = dict(cookies)
    client.init()

    # init() перетёр устройство и UA — возвращаем выбранную эмуляцию
    if device:
        try:
            client.set_device(device)
            if user_agent:
                client.set_user_agent(user_agent)
                for sess_name in ("private", "public"):
                    sess = getattr(client, sess_name, None)
                    hdrs = getattr(sess, "headers", None)
                    if hdrs is not None:
                        hdrs["User-Agent"] = user_agent
        except Exception:  # noqa: BLE001
            pass

    uid = user_id(cookies)
    sid = sessionid(cookies)
    client.authorization_data = {
        "ds_user_id": uid,
        "sessionid": sid,
        "should_use_header_over_cookies": True,
    }
    if uid:
        client.private.cookies.set("ds_user_id", uid)
    if cookies.get("csrftoken"):
        client.private.cookies.set("csrftoken", cookies["csrftoken"])
    client.private.headers.update(client.base_headers)
    try:
        client.private.headers.update({"Authorization": client.authorization})
    except Exception as exc:  # noqa: BLE001
        log.debug("authorization header: %s", exc)
