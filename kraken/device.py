"""
KRAKEN · стабильный отпечаток устройства и uuids аккаунта.

Зачем это нужно
---------------
legacy client генерирует `phone_id`, `uuid` и `advertising_id` заново при
каждом создании Client:

    phone_id = 46fb33f4-...   (новый при каждом запуске)
    uuid     = 5ec6213b-...   (новый при каждом запуске)

Для Instagram это означает НОВОЕ УСТРОЙСТВО на каждый запуск. На свежем
резидентском прокси такой вход почти гарантированно упирается в
`challenge_required`: аккаунт «переезжает» на новое железо из новой
страны каждые несколько минут.

Решение: генерируем uuids ОДИН раз и храним в accounts.uuids. При каждом
следующем входе подставляем те же значения, что и в прошлый раз.

Формат UUID для iOS
-------------------
iOS-приложения используют UUID в верхнем регистре. Android-поле
`android_device_id` в виде `android-<hex>` при iOS-профиле — прямой
признак подмены: у настоящего iPhone такого идентификатора не бывает.
Для iOS генерируем честный UUID (без префикса `android-`).
"""
from __future__ import annotations

import json
import logging
import uuid as _uuid

log = logging.getLogger("kraken.device")

# Все session/device IDs, которые нельзя терять между импортом и запросом.
UUID_KEYS = (
    "device_id", "phone_id", "uuid", "guid", "family_device_id",
    "advertising_id", "pigeon_session", "fb_anon_id", "waterfall_id",
    "reg_flow_id", "aac_jid", "machine_id", "cloud_trust",
)

_UUID_ALIASES = {
    "pigeon_session_id": "pigeon_session",
    "family_device": "family_device_id",
    "user_uuid": "uuid",
    "android_device_id": "device_id",
    "device": "device_id",
    "idfa": "advertising_id",
    "adid": "advertising_id",
    "ad_id": "advertising_id",
}


def _complete_device_ids(values: dict[str, str], ios: bool = True
                         ) -> dict[str, str]:
    """Normalize legacy aliases and fill guid/device_id/uuid only if absent."""
    out = {
        str(key).strip().lower(): str(value).strip()
        for key, value in (values or {}).items()
        if value is not None and not isinstance(value, (bool, dict, list, tuple, set))
        and str(value).strip()
    }
    for alias, canonical in _UUID_ALIASES.items():
        if out.get(alias) and not out.get(canonical):
            out[canonical] = str(out[alias])
    if ios:
        for key in ("device_id", "guid", "uuid", "android_device_id"):
            if str(out.get(key) or "").lower().startswith("android-"):
                out.pop(key, None)
    if out.get("guid"):
        out.setdefault("device_id", out["guid"])
        out.setdefault("uuid", out["guid"])
    if out.get("device_id"):
        out.setdefault("guid", out["device_id"])
        out.setdefault("uuid", out["device_id"])
    if out.get("uuid"):
        out.setdefault("guid", out["uuid"])
    return out


def _new_uuid(ios: bool = True) -> str:
    """
    Новый UUID. Для iOS — заглавными буквами, как отдаёт NSUUID.

    Формат одинаковый (RFC 4122 v4), различие только в регистре:
    приложение Instagram на iPhone присылает UUID4 в верхнем регистре.
    """
    value = str(_uuid.uuid4())
    return value.upper() if ios else value


def generate(ios: bool = True) -> dict[str, str]:
    """
    Новый набор uuids.

    device_id для iOS — тоже UUID: legacy client подставляет туда
    `android-<hex>` (см. auth.py:1466), и это единственное поле, которое
    выдаёт Android даже при iOS-профиле.
    """
    # Все ключи из UUID_KEYS, а не «известные пять»: сессия из дампа
    # содержит и family_device_id, и machine_id, и если генератор их не
    # отдаёт, они молча перегенерируются при каждом запуске — а для
    # Instagram это скачок девайса на живом аккаунте.
    out = {key: _new_uuid(ios) for key in UUID_KEYS}
    # Instagram's guid/device_id/uuid are aliases for the same handset ID.
    out["guid"] = out["device_id"]
    out["uuid"] = out["device_id"]
    # waterfall_id у Instagram числовой, стабильный на устройство
    out["waterfall_id"] = str(_uuid.uuid4().int % (10 ** 18))
    return out


def load(raw: str) -> dict[str, str]:
    """Разбирает сохранённый JSON. Битые данные — пустой набор."""
    text = (raw or "").strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        log.warning("device: битый JSON uuids, генерирую заново")
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items()
            if v is not None and not isinstance(v, (dict, list, tuple, set))
            and str(v).strip()}


def dump(uuids: dict[str, str]) -> str:
    """Сериализация для accounts.uuids."""
    return json.dumps(dict(sorted(uuids.items())), ensure_ascii=False)


def ensure(raw: str, ios: bool = True) -> tuple[dict[str, str], bool]:
    """
    Возвращает (uuids, изменились_ли).

    Если в базе пусто — генерирует новый набор. Если часть ключей
    потерялась (старая база) — дописывает недостающие, СОХРАНЯЯ старые:
    менять уже выданный Instagram идентификатор нельзя, это снова
    «новое устройство».
    """
    current = load(raw)
    if not current:
        return generate(ios), True

    normalized = _complete_device_ids(current, ios=ios)
    changed = normalized != current
    current = normalized
    for key in UUID_KEYS:
        if not current.get(key):
            current[key] = (str(_uuid.uuid4().int % (10 ** 18))
                            if key == "waterfall_id" else _new_uuid(ios))
            changed = True
    return current, changed


def derive(ds_user_id, ios: bool = True) -> dict[str, str]:
    """
    Детерминированный набор UUID по ds_user_id — без случайности.

    Зачем: у старого аккаунта в базе мог остаться только `Bearer IGT:2:…`,
    без блока `device`. Тогда `x-ig-device-id`/`x-ig-family-device-id`
    уходили ПУСТЫМИ, и POST получал `403 login_required` при живом
    current_user. Случайная генерация тут не годится: на следующем запуске
    вышло бы «новое устройство». UUID5 от строки `kraken:device:<uid>`
    даёт одно и то же значение всегда — и при этом не совпадает с чужим.
    """
    seed = str(ds_user_id or "").strip()
    if not seed:
        return {}
    base = f"kraken:device:{seed}"
    out: dict[str, str] = {}
    for key in UUID_KEYS:
        value = _uuid.uuid5(_uuid.NAMESPACE_URL, f"{base}:{key}")
        if key == "waterfall_id":
            out[key] = str(value.int % (10 ** 18))
        else:
            text = str(value)
            out[key] = text.upper() if ios else text
    out["guid"] = out["device_id"]
    out["uuid"] = out["device_id"]
    return out


def ensure_deterministic(raw: str, ds_user_id, ios: bool = True
                         ) -> tuple[dict[str, str], bool]:
    """
    Как `ensure`, но недостающие UUID выводятся из ds_user_id, а не случайно.

    Уже сохранённые значения не меняются: смена выданного Instagram
    идентификатора — это «переезд на новое устройство».
    """
    current = load(raw)
    normalized = _complete_device_ids(current, ios=ios)
    changed = normalized != current
    current = normalized
    derived = derive(ds_user_id, ios)
    if not derived:
        ensured, did_change = ensure(raw, ios)
        return ensured, changed or did_change
    if not current:
        return dict(derived), True
    for key in UUID_KEYS:
        if not current.get(key) and derived.get(key):
            current[key] = derived[key]
            changed = True
        elif current.get(key) and derived.get(key):
            # «РОДНОЙ» не меняем, но тип приводим: в сессии поле может
            # прийти числом, а UUID_KEYS — только строки.
            current[key] = str(current[key])
    return _complete_device_ids(current, ios=ios), changed


def is_android_id(value: str) -> bool:
    """Похоже ли значение на Android-идентификатор из legacy client."""
    return (value or "").lower().startswith("android-")


def apply_to_client(cl, uuids: dict[str, str]) -> bool:
    """Attach preserved device identifiers to a native client."""
    if not uuids:
        return False
    native = {str(k): str(v) for k, v in uuids.items()
              if v is not None and not isinstance(v, (dict, list, tuple, set))}
    try:
        cl.uuids.update(native)
        cl.state["uuids"] = dict(cl.uuids)
        return bool(native)
    except AttributeError:
        return False
