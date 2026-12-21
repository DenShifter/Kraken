"""
Чистый протокол загрузки Reels под нативный Apple iOS API.

Зачем переопределять загрузку. legacy client собирает тело
`media/configure_to_clips/` из `self.device` — словаря, куда попадают
`manufacturer, model, android_version, android_release`
(mixins/auth.py:1081). Для iOS-аккаунта поля `android_version` и
`android_release` в теле — прямой маркер: приложение Instagram на
iPhone не отправляет Android-ключи. Плюс legacy client ставит
`X-IG-App-ID` Android-значением и добавляет `X-IG-Android-ID`.

Что делает этот модуль:
  • собирает тело конфигурации заново — только iOS-поля, без Android;
  • ставит iOS `X-IG-App-ID: 124024574287414` (app.app_id из дампа,
    иначе APP_ID_IOS); 567067343352427 — это Android и больше не
    подставляется к iPhone-User-Agent;
  • проверяет, что `_uuid` / `device_id` в теле — РОДНЫЕ из Base64;
  • держит паузу транскодинга 4–6 с между концом выгрузки в
    `rupload_igvideo` и `media/configure_to_clips/`.

Как встраивается. `install(cl, ...)` правит экземпляр клиента, а не
класс: Android-аккаунты в том же процессе продолжают работать как
раньше. Метод `clip_upload` подменяется на обёртку, которая зовёт
родной legacy client и перехватывает только `configure`.
"""
from __future__ import annotations

import hashlib
import json
import logging
import random
import re
import time
import uuid
from pathlib import Path
from typing import Any

from . import ios_session as ios
from .engines.api_engine import ios_user_agent
from .tls import (FORBIDDEN_HEADERS as _FORBIDDEN_IOS_HEADERS,
                 normalize_request_payload as _normalize_request_payload)
from .geo_locale import (apply_to_user_agent, locale_headers, norm_locale,
                         resolve_locale)
from .egress_locale import validate_timezone_offset_seconds

log = logging.getLogger("kraken.ios_upload")

# Поля, которых в iOS-теле быть не должно.
ANDROID_FIELDS = ("android_version", "android_release", "dpi", "resolution",
                  "android_device_id", "machine_id_android")
_ANDROID_FIELD_NAMES = frozenset(field.lower() for field in ANDROID_FIELDS)

# Сколько ждём транскодинг перед первым configure.
# Между окончанием rupload последнего медиа (видео/обложка) и configure.
TRANSCODE_WAIT = (4.0, 6.0)

# Фиксированные интервалы bounded retry для configure. Медиа при этом
# повторно не загружаются, а upload_id остаётся исходным.
CONFIGURE_RETRY_DELAYS = (6.0, 10.0, 15.0)


def _app_version_from_user_agent(value: object) -> str:
    match = re.match(r"^Instagram\s+(\d+(?:\.\d+)+)\s+\(",
                     str(value or "").strip())
    return match.group(1) if match else ""


def ios_configure_device(cl, token: str = "") -> dict:
    """
    Блок `device` для тела configure без Android-полей.

    ПРИОРИТЕТ ИСТОЧНИКОВ — сессия, потом клиент. Модель из Base64-дампа
    (iPhone17,2) — это железо владельца сессии. Если брать её из
    device_settings клиента, туда может попасть профиль по умолчанию
    (legacy client выдаёт Pixel 8 Pro / Google, а не Apple) — и в теле
    уйдёт чужое устройство рядом с родными uuids.

    Формат как у iOS-клиента: manufacture / model / version.
    Ключ в теле называется `manufacture` (так его присылает приложение),
    поэтому пишем и его, и `manufacturer` для совместимости.
    """
    from_tok = ios.device_from_token(token) if token else {}
    dev = dict(getattr(cl, "device_settings", {}) or {})

    model = str(dev.get("model") or from_tok.get("model") or "")
    version = str(dev.get("ios_version") or dev.get("android_release")
                  or from_tok.get("ios_version") or "")
    out = {
        "manufacture": "Apple",
        "manufacturer": "Apple",
        "model": model,
        "version": version,
    }
    return {k: v for k, v in out.items() if k not in ANDROID_FIELDS and v}


def scrub_payload(payload: dict) -> dict:
    """
    Убирает Android-поля из готового тела на любой глубине.

    Нужна как последний рубеж: даже если поле пришло из extra_data или
    из будущей версии legacy client, в iOS-запросе его не будет.
    """
    def clean(node: Any, depth: int = 0) -> Any:
        if depth > 8:
            return node
        if isinstance(node, dict):
            return {k: clean(v, depth + 1) for k, v in node.items()
                    if str(k).strip().lower() not in _ANDROID_FIELD_NAMES}
        if isinstance(node, list):
            return [clean(v, depth + 1) for v in node]
        return node
    return _normalize_request_payload(clean(payload), encoding="json")


def device_from_stored(account: dict) -> dict:
    """
    Устройство из СОХРАНЁННОГО дампа аккаунта (поля ios_*_json).

    Зачем: у аккаунта в базе может лежать полный дамп с родным железом
    (iPhone11,6, iOS 16.4.1, разрешение 1242x2688, локаль en_US, зона
    America/New_York), а в токене этих полей нет вовсе — только
    ds_user_id и sessionid. Если брать устройство из токена, всё это
    подменяется шаблоном по умолчанию (iPhone17,2 / iOS 18.3), и
    клиент представляется не тем телефоном, с которого сессия жила.

    Возвращает плоский dict: model, ios_version, os_build, resolution,
    scale, locale, tz_name, app_version, build_number, app_id,
    bloks_version, manufacturer — только найденное.
    """
    out: dict[str, str] = {}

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
    try:
        account_dump = ios.dump_from_account(dict(account or {}))
        out.update(ios.device_from_dump(account_dump))
        token = str(account_dump.get("token") or (account or {}).get("ios_token") or "")
        for key, value in ios.device_from_token(token).items():
            if value and not out.get(key):
                out[key] = value
        for key, value in ios.uuids_from_token(token).items():
            if value and not out.get(key):
                out[key] = value
    except Exception as exc:  # noqa: BLE001
        log.debug("iOS: профиль устройства из нормализованного дампа не прочитан: %s",
                  exc)

    # модель и версия ОС: сначала ua_profile, потом device, потом колонки
    model = (str(ua.get("device_model") or "").strip()
             or str((account or {}).get("ios_model") or "").strip())
    if model:
        out["model"] = model
    ios_ver = (str(ua.get("os_version") or "").strip()
               or str((account or {}).get("ios_version") or "").strip())
    if ios_ver:
        out["ios_version"] = ios_ver
    for src_key, dst_key in (("os_build", "os_build"),
                             ("resolution", "resolution"),
                             ("scale", "scale"),
                             ("locale", "locale"),
                             ("tz_name", "tz_name")):
        val = str(ua.get(src_key) or "").strip()
        if val:
            out[dst_key] = val

    # ── ВЕРСИЯ ПРИЛОЖЕНИЯ ──
    # В KODA-дампе ua_version лежит в ua_profile, а в app — только
    # build_number. Раньше смотрели ИСКЛЮЧИТЕЛЬНО в app, и в User-Agent
    # получалось «Instagram  (iPhone10,6; …)» — с пустой версией и
    # двойным пробелом. Instagram на такое сразу отвечает
    # checkpoint_required: у настоящего клиента версия есть всегда.
    app_ver = str(
        ua.get("ua_version") or ua.get("app_version")
        or app.get("ua_version") or app.get("app_version")
        or app.get("version") or app.get("ig_version") or ""
    ).strip()
    if app_ver:
        out["app_version"] = app_ver
    for key in ("build_number", "bloks_version"):
        val = str(app.get(key) or "").strip()
        if val:
            out[key] = val
    saved_app_id = str(app.get("app_id") or app.get("application_id") or "").strip()
    if ios.is_ios_app_id(saved_app_id):
        out["app_id"] = saved_app_id
    # билд бывает только в ua_profile
    if not out.get("build_number"):
        val = str(ua.get("build_number") or "").strip()
        if val:
            out["build_number"] = val

    if model:
        out.setdefault("manufacturer", "Apple")
    # служебные поля устройства — 1-в-1 из дампа, без перегенерации.
    # Раньше отсюда брались только guid/pigeon_session/machine_id, и
    # phone_id/device_id/family_device_id терялись: клиент затем получал
    # сгенерированные значения, хотя в сессии лежали родные.
    for key, val in ios.normalize_uuids(dev).items():
        if key in ios.UUID_KEYS and val:
            out[key] = val
    return out


def ua_from_stored(account: dict, fallback_device: dict | None = None, *,
                   strict: bool = False) -> str:
    """
    Строка User-Agent ровно из сохранённого ua_profile.

    Приоритет: готовая строка из дампа → собранная по полям дампа →
    пустая строка (тогда вызывающий берёт обычный шаблон).
    """
    raw = (account or {}).get("ios_ua_json") or ""
    ua: dict = {}
    if raw:
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else dict(raw)
            ua = parsed if isinstance(parsed, dict) else {}
        except Exception:  # noqa: BLE001
            ua = {}
    full = str(ua.get("ua") or ua.get("user_agent") or "").strip()
    if full:
        return full

    dev = dict(fallback_device or {})
    for key, src in (("model", "device_model"), ("ios_version", "os_version"),
                     ("resolution", "resolution"), ("scale", "scale"),
                     ("locale", "locale")):
        if not dev.get(key) and ua.get(src):
            dev[key] = ua[src]
    app = {}
    try:
        app_raw = (account or {}).get("ios_app_json") or "{}"
        app = json.loads(app_raw) if isinstance(app_raw, str) else dict(app_raw)
    except Exception:  # noqa: BLE001
        app = {}
    # ios_user_agent читает версию ОС из android_release (имя ключа
    # досталось от legacy client) — без этого перевода в UA попадал шаблон
    if dev.get("ios_version") and not dev.get("android_release"):
        dev["android_release"] = dev["ios_version"]
    # ВАЖНО: не setdefault, а явная проверка на пустоту.
    # device_from_stored() уже мог положить app_version="" — setdefault
    # такой ключ считает существующим и версию не подставляет.
    if not str(dev.get("app_version") or "").strip():
        dev["app_version"] = str(
            ua.get("ua_version") or ua.get("app_version")
            or app.get("ua_version") or app.get("app_version")
            or app.get("version") or app.get("ig_version") or "")
    if not str(dev.get("version_code") or "").strip():
        dev["version_code"] = str(app.get("build_number")
                                  or ua.get("build_number") or "")
    if not dev.get("model"):
        return ""
    from .engines.api_engine import ios_user_agent, UserAgentError
    try:
        ua = ios_user_agent(dev, locale=str(dev.get("locale") or "en_US"),
                            strict=strict)
    except UserAgentError:
        # версии приложения нет ни в одном поле — вызывающий возьмёт
        # готовый шаблон через _ua_with_fallback(), но в лог это попадёт
        return ""
    return ua


# ═══════════════════════════════════════════════════════════════════
#  iOS-заголовки: единственная точка, где Android-следы режутся навсегда
# ═══════════════════════════════════════════════════════════════════
# Почему патчится МИКСИН, а не класс клиента.
#
# legacy client собирает заголовки в свойстве legacy header mixin.base_headers
# и в КАЖДОМ native request() делает headers.update(self.base_headers).
# Значит, вычистить Android-заголовки из sessions.headers один раз мало:
# к следующему запросу они возвращаются. Резать надо само свойство —
# тогда это работает для любого клиента процесса без повторных вызовов.
#
# Патч ставится на legacy header mixin.__dict__, а не на type(cl):
# у Client свой base_headers не определён, он наследуется от миксина.
_IOS_HEADERS_PATCHED = False

# The transport's final denylist is also applied at the legacy base-header
# boundary. Native capabilities, connection type, and Liger remain allowed.
IOS_DROP_HEADERS = tuple(_FORBIDDEN_IOS_HEADERS)
_IOS_DROP_HEADER_NAMES = frozenset(name.lower() for name in IOS_DROP_HEADERS)


def _patch_ios_base_headers() -> bool:
    """
    Ставит iOS-свойство `base_headers` на legacy header mixin.

    Почему свойство, а не `sessions.headers`: legacy client в КАЖДОМ
    `private_request()` делает `headers.update(self.base_headers)`, поэтому
    вычищенный из сессии `X-IG-Android-ID` возвращался к следующему
    запросу. Патчится класс, но только заголовки — это переживает
    переинициализацию сессий и не ломает `isinstance` (в отличие от
    динамического подкласса через `cl.__class__ =`).

    Патч идемпотентен: повторный вызов не накладывает второй слой.
    """
    global _IOS_HEADERS_PATCHED
    if _IOS_HEADERS_PATCHED:
        return True
    try:
        from instagrapi.mixins.private import PrivateRequestMixin
    except Exception as exc:  # noqa: BLE001
        log.warning("iOS: mixin legacy client недоступен: %s", exc)
        return False
    original = getattr(PrivateRequestMixin, "base_headers", None)
    fget = getattr(original, "fget", None)
    if fget is None:
        return False

    def _ios_base_headers(self):
        try:
            headers = dict(fget(self))
        except Exception:  # noqa: BLE001
            return {}
        headers = {key: value for key, value in headers.items()
                   if str(key).strip().lower() not in _IOS_DROP_HEADER_NAMES}
        # None-значения (например X-MID до входа) не должны уходить в сеть
        # и ломать проверку «заголовки — scalar ASCII».
        clean = {}
        for key, value in headers.items():
            if value is None:
                continue
            clean[str(key)] = str(value)
        # Берём только СОБСТВЕННЫЙ app_id экземпляра: классовый — это
        # Android 567067343352427, и под iPhone-UA он даёт checkpoint.
        app_id = str(self.__dict__.get("app_id") or "").strip()
        clean["X-IG-App-ID"] = app_id or ios.APP_ID_IOS
        clean["X-IG-Capabilities"] = "3brTv10="
        clean["X-IG-Connection-Type"] = "WIFI"
        clean["X-FB-HTTP-Engine"] = "Liger"
        return clean

    try:
        PrivateRequestMixin.base_headers = property(_ios_base_headers)
        _IOS_HEADERS_PATCHED = True
        return True
    except Exception as exc:  # noqa: BLE001
        log.warning("iOS: патч base_headers не встал: %s", exc)
        return False


def _drop_android_headers(cl) -> None:
    """Вычищает Android-заголовки из живых сессий клиента (private/public/graphql)."""
    for sess_name in ("private", "public", "graphql"):
        headers = getattr(getattr(cl, sess_name, None), "headers", None)
        if not headers:
            continue
        try:
            for key in tuple(headers):
                if str(key).strip().lower() in _IOS_DROP_HEADER_NAMES:
                    headers.pop(key, None)
        except Exception:  # noqa: BLE001
            pass
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        for key in tuple(own):
            try:
                if str(key).strip().lower() in _IOS_DROP_HEADER_NAMES:
                    own.pop(key, None)
            except Exception:  # noqa: BLE001
                pass


def _set_app_id(cl, app_id: str) -> None:
    """Ставит X-IG-App-ID в клиента и во все его сессии."""
    app_id = str(app_id or "").strip()
    if not app_id:
        return
    try:
        cl.app_id = app_id
    except Exception:  # noqa: BLE001
        pass
    for sess_name in ("private", "public", "graphql"):
        headers = getattr(getattr(cl, sess_name, None), "headers", None)
        if headers is None:
            continue
        try:
            headers["X-IG-App-ID"] = app_id
        except Exception:  # noqa: BLE001
            pass
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        try:
            own["X-IG-App-ID"] = app_id
        except Exception:  # noqa: BLE001
            pass


_UUID_ATTRS = {
    "uuid": "uuid",
    "device_id": "android_device_id",
    "phone_id": "phone_id",
    "advertising_id": "advertising_id",
    "family_device_id": "family_device_id",
}


def _apply_uuids(cl, uuids: dict) -> None:
    """Apply native session IDs, removing Android-prefixed device aliases."""
    native = {str(k): str(v) for k, v in (uuids or {}).items()
              if v is not None and not isinstance(v, (dict, list, tuple, set))}
    native = ios.normalize_uuids(native)

    current = getattr(cl, "uuids", None)
    if isinstance(current, dict):
        device_aliases = {"device_id", "guid", "uuid", "android_device_id"}
        for key in tuple(current):
            if (str(key).strip().lower() in device_aliases
                    and str(current.get(key) or "").lower().startswith("android-")):
                current.pop(key, None)
        state = getattr(cl, "state", None)
        if isinstance(state, dict):
            state["uuids"] = dict(current)
    for attr in ("android_device_id", "device_id", "guid", "uuid"):
        current_id = str(getattr(cl, attr, "") or "")
        if current_id.lower().startswith("android-"):
            try:
                setattr(cl, attr, "")
            except Exception:  # noqa: BLE001
                pass
    header_bags = [getattr(cl, "headers", None)]
    header_bags.extend(getattr(getattr(cl, name, None), "headers", None)
                       for name in ("private", "public", "graphql"))
    for headers in header_bags:
        if headers is None:
            continue
        try:
            for name in tuple(headers):
                low_name = str(name).strip().lower()
                value = str(headers.get(name) or "")
                if (low_name == "x-ig-android-id"
                        or (low_name in ("x-ig-device-id",
                                         "x-ig-family-device-id",
                                         "x-pigeon-session-id")
                            and value.lower().startswith("android-"))):
                    headers.pop(name, None)
        except Exception:  # noqa: BLE001
            pass
    if not native:
        return
    # NativeIosClient: uuids лежат в cl.uuids и state
    try:
        if hasattr(cl, "uuids") and hasattr(cl, "state"):
            cl.uuids.update(native)
            if isinstance(cl.state, dict):
                cl.state["uuids"] = dict(cl.uuids)
    except Exception:  # noqa: BLE001
        pass
    # legacy client: идентификаторы — атрибуты экземпляра
    for key, attr in _UUID_ATTRS.items():
        value = native.get(key)
        if not value:
            continue
        try:
            if hasattr(cl, attr):
                setattr(cl, attr, value)
        except Exception:  # noqa: BLE001
            pass


def _apply_device_headers(cl, uuids: dict) -> None:
    """
    Родные id устройства — в заголовки клиента и в его HTTP-сессии.

    Заголовки состояния (`X-IG-Device-ID`, `X-IG-Family-Device-ID`,
    `X-Pigeon-Session-Id`) обязаны совпадать с uuids из дампа: сервер
    сверяет их с `_uuid`/`device_id` в теле POST. Пустое значение — это
    «новое устройство», и Instagram отвечает login_required.
    """
    if not uuids:
        return
    device_id = str(uuids.get("device_id") or uuids.get("guid") or "").strip()
    family = str(uuids.get("family_device_id")
                 or uuids.get("family_device") or "").strip()
    pigeon = str(uuids.get("pigeon_session")
                 or uuids.get("pigeon_session_id") or "").strip()
    values = {}
    if device_id:
        values["X-IG-Device-ID"] = device_id
    if family:
        values["X-IG-Family-Device-ID"] = family
    if pigeon:
        values["X-Pigeon-Session-Id"] = pigeon
    if not values:
        return
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        try:
            own.update(values)
        except Exception:  # noqa: BLE001
            pass
    for sess_name in ("private", "public", "graphql"):
        node = getattr(getattr(cl, sess_name, None), "headers", None)
        if node is None:
            continue
        try:
            node.update(values)
        except Exception:  # noqa: BLE001
            pass


def _apply_device_settings(cl, settings: dict) -> None:
    if not settings:
        return
    setter = getattr(cl, "set_device", None)
    if callable(setter):
        try:
            current = dict(getattr(cl, "device_settings", {}) or {})
            current.update(settings)
            setter(current)
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        current = dict(getattr(cl, "device_settings", {}) or {})
        current.update(settings)
        cl.device_settings = current
    except Exception:  # noqa: BLE001
        pass
    try:
        if hasattr(cl, "state") and isinstance(cl.state, dict):
            dev = dict(cl.state.get("device_settings") or {})
            dev.update(settings)
            cl.state["device_settings"] = dev
    except Exception:  # noqa: BLE001
        pass


def _apply_locale_headers(cl, headers: dict) -> None:
    """
    Локаль и зона — во все живые заголовки клиента.

    Иначе UA приводится к новой локали, а `Accept-Language`/`X-IG-App-Locale`
    остаются старыми (или зашитыми id-ID) — ровно тот раскол, из-за которого
    Instagram отвечал «Anda Sudah Logout» и отвергал POST.
    """
    if not headers:
        return
    for sess_name in ("private", "public", "graphql"):
        node = getattr(getattr(cl, sess_name, None), "headers", None)
        if node is None:
            continue
        try:
            node.update(headers)
        except Exception:  # noqa: BLE001
            pass
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        try:
            own.update(headers)
        except Exception:  # noqa: BLE001
            pass


def _apply_user_agent(cl, ua: str) -> None:
    if not ua:
        return
    setter = getattr(cl, "set_user_agent", None)
    if callable(setter):
        try:
            setter(ua)
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        cl.user_agent = ua
    except Exception:  # noqa: BLE001
        pass
    for sess_name in ("private", "public"):
        headers = getattr(getattr(cl, sess_name, None), "headers", None)
        if headers is None:
            continue
        try:
            headers["User-Agent"] = ua
        except Exception:  # noqa: BLE001
            pass
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        try:
            own["User-Agent"] = ua
        except Exception:  # noqa: BLE001
            pass


def _apply_bloks_version(cl, value: str) -> None:
    """Keep X-Bloks-Version-Id in the same live header copies as the UA."""
    value = str(value or "").strip()
    for sess_name in ("private", "public", "graphql"):
        headers = getattr(getattr(cl, sess_name, None), "headers", None)
        if headers is None:
            continue
        try:
            if value:
                headers["X-Bloks-Version-Id"] = value
            else:
                headers.pop("X-Bloks-Version-Id", None)
        except Exception:  # noqa: BLE001
            pass
    own = getattr(cl, "headers", None)
    if isinstance(own, dict):
        try:
            if value:
                own["X-Bloks-Version-Id"] = value
            else:
                own.pop("X-Bloks-Version-Id", None)
        except Exception:  # noqa: BLE001
            pass
    state = getattr(cl, "state", None)
    if isinstance(state, dict):
        if value:
            state["bloks_version"] = value
            state.pop("x-bloks-version-id", None)
        else:
            state.pop("bloks_version", None)
            state.pop("x-bloks-version-id", None)


def prepare_ios_client(cl, token: str, account: dict | None = None,
                       app_id: str = "") -> dict:
    """
    Полная iOS-маска клиента: UA и железо из дампа, iOS App-ID, без Android.

    Приоритет источников — дамп аккаунта, потом токен, потом текущее
    устройство клиента. Модель из дампа (iPhone11,6) — это железо владельца
    сессии; шаблон клиента (Pixel 8 Pro / iPhone17,2) не подставляем.

    Возвращает dict с ключами `ua`, `model`, `app_id`, `device`, `uuids` —
    его читает движок для лога и проверок.
    """
    token = ios.extract_token(token) or str(token or "")
    account = account or {}
    strict_profile = bool(getattr(cl, "strict_fingerprint", False))
    dump = ios.dump_from_account(account)
    stored = device_from_stored(account)
    tok_dev = ios.device_from_token(token)

    # Приоритет — ДАМП СЕССИИ, потом токен. Блок `device` дампа это родное
    # железо владельца сессии; токен IGT:2 содержит только то, что попало в
    # его payload, и его device_id легко оказывается сгенерированным. Живой лог
    # v2.1.6: `x-ig-device-id=` уходил пустым, а `_uuid` в теле не совпадал
    # с дампом — 403 login_required.
    _UUID_FIELDS = ("guid", "family_device_id", "phone_id", "device_id",
                    "uuid", "advertising_id", "pigeon_session", "fb_anon_id",
                    "waterfall_id", "reg_flow_id", "aac_jid", "machine_id",
                    "cloud_trust", "ds_user_id")
    uuids: dict[str, str] = {}
    stored_uuids = {k: stored[k] for k in _UUID_FIELDS if stored.get(k)}
    for source in (ios.device_from_dump(dump) if dump else {},
                   stored_uuids,
                   ios.uuids_from_token(token)):
        for key, value in (source or {}).items():
            if value and not uuids.get(key):
                uuids[key] = str(value)
    uuids = ios.normalize_uuids(uuids)

    model = str(stored.get("model") or tok_dev.get("model") or "").strip()
    ios_ver = str(stored.get("ios_version") or tok_dev.get("ios_version") or "").strip()
    app_ver = str(stored.get("app_version") or tok_dev.get("app_version") or "").strip()
    build = str(stored.get("build_number") or "").strip()
    ua_profile = dump.get("ua_profile") if isinstance(dump.get("ua_profile"), dict) else {}
    locale = str(stored.get("locale") or ua_profile.get("locale") or "")
    if strict_profile and not norm_locale(locale):
        candidate_ua = str(ios.ua_from_dump(dump).get("ua")
                           or getattr(cl, "user_agent", "") or "")
        match = re.search(
            r";\s*iOS\s+[^;]+;\s*([^;]+);", candidate_ua,
            re.IGNORECASE)
        if match:
            locale = norm_locale(match.group(1))
        if not norm_locale(locale):
            raise ValueError(
                "неполный fingerprint iOS-сессии: отсутствует locale")
    # Локаль из KODA — настройка этого устройства и приоритетнее GeoIP.
    # Страну прокси используем только если в дампе locale отсутствует;
    # заголовки и User-Agent всегда согласуются с выбранным значением.
    from . import tls as _tls
    try:
        country = _tls._proxy_country(account)
    except Exception:  # noqa: BLE001
        country = ""
    locale, locale_source = resolve_locale(country=country, dump=dump,
                                           explicit=locale)
    locale = norm_locale(locale) or "en_US"
    loc_headers = locale_headers(
        locale, country if locale_source == "proxy" else "")
    if locale_source == "dump":
        # Preserve KODA's exact Accept-Language when it matches the saved
        # locale; otherwise synthesize a consistent value from that locale.
        try:
            from .tls import _language_matches
            for name in ("ua_profile", "session", "app", "device", "_root"):
                block = dump.get(name)
                if not isinstance(block, dict):
                    continue
                candidate = str(block.get("accept_language") or "").strip()
                if candidate and _language_matches(candidate, locale):
                    loc_headers["Accept-Language"] = candidate
                    break
        except Exception as exc:  # noqa: BLE001
            log.debug("iOS: Accept-Language из KODA не применился: %s", exc)

    try:
        state_profile = ios.state_headers_from_dump(account)
    except Exception:  # noqa: BLE001
        state_profile = {}
    saved_timezone = state_profile.get("timezone_offset")
    if saved_timezone is None or not str(saved_timezone).strip():
        saved_timezone = stored.get("timezone_offset")
    client_state = getattr(cl, "state", None)
    if ((saved_timezone is None or not str(saved_timezone).strip())
            and isinstance(client_state, dict)):
        saved_timezone = client_state.get("timezone_offset")
    profile = getattr(cl, "_kraken_egress_locale_profile", {}) or {}
    profile_offset = None
    profile_timezone = ""
    if isinstance(profile, dict):
        profile_offset = validate_timezone_offset_seconds(
            profile.get("resolved_timezone_offset"))
        if profile_offset is None:
            profile_offset = validate_timezone_offset_seconds(
                profile.get("tz_offset_sec"))
        profile_timezone = str(
            profile.get("resolved_timezone") or profile.get("iana_tz")
            or "").strip()
    tz_name = str(stored.get("tz_name")
                   or ios.ua_from_dump(dump).get("tz_name") or "").strip()
    if profile_timezone:
        tz_name = profile_timezone
    if profile_offset is not None:
        # Do not let ios_meta_json/session-file values overwrite the resolved
        # task profile after the client has been constructed.
        loc_headers["X-IG-Timezone-Offset"] = str(profile_offset)
    else:
        saved_offset = validate_timezone_offset_seconds(saved_timezone)
        if saved_timezone is not None and saved_offset is None:
            if strict_profile and not tz_name:
                raise ValueError(
                    "невалидный timezone_offset в iOS fingerprint")
            log.warning(
                "iOS: невалидный timezone_offset в fingerprint; значение игнорируется")
        if saved_offset is not None:
            loc_headers["X-IG-Timezone-Offset"] = str(saved_offset)
        elif tz_name:
            offset_resolver = getattr(cl, "_resolved_timezone_offset", None)
            if callable(offset_resolver):
                offset = offset_resolver(
                    tz_name, loc_headers.get("X-IG-Timezone-Offset"))
            else:
                offset = _tls.NativeIosClient._timezone_offset(
                    tz_name, loc_headers.get("X-IG-Timezone-Offset"))
            loc_headers["X-IG-Timezone-Offset"] = str(offset)
        elif strict_profile:
            raise ValueError(
                "неполный fingerprint iOS-сессии: отсутствует timezone")

    candidate_app_id = str(app_id or "").strip()
    if not ios.is_ios_app_id(candidate_app_id):
        candidate_app_id = ios.app_id_from_dump(dump)
    aid = candidate_app_id or ios.APP_ID_IOS

    ua = ua_from_stored(account, stored, strict=strict_profile)
    if not ua:
        ua = str(ios.ua_from_dump(dump).get("ua") or "").strip()
    ua_version = _app_version_from_user_agent(ua)
    if not app_ver and ua_version:
        app_ver = ua_version
    use_default_pair = not bool(app_ver)
    if strict_profile and use_default_pair:
        raise ValueError(
            "неполный fingerprint iOS-сессии: отсутствует версия Instagram")
    if use_default_pair:
        # No version exists in KODA, the token, or its full UA: use Kraken's
        # existing native iOS app profile. The Bloks ID is not verified for
        # that build, so any orphaned value is deliberately not carried over.
        app_ver = _tls.DEFAULT_IOS_APP_VERSION
        build = _tls.DEFAULT_IOS_VERSION_CODE
    elif ua and ua_version and ua_version != app_ver:
        # Preserve the device details from the KODA UA while aligning its app
        # version to the authoritative app/version fields in the same dump.
        ua = re.sub(r"^(Instagram\s+)\S+(?=\s+\()",
                    lambda match: match.group(1) + app_ver, ua, count=1)
    elif ua and not ua_version:
        ua = ""

    if not ua:
        device_for_ua = {
            "model": model or ("" if strict_profile else "iPhone14,5"),
            "android_release": ios_ver or ("" if strict_profile else "17.5.1"),
            "app_version": app_ver,
            "resolution": stored.get("resolution") or
                          ("" if strict_profile else "1170x2532"),
            "scale": stored.get("scale") or ("" if strict_profile else "3.00"),
            "locale": locale,
            "version_code": (build or (_tls.DEFAULT_IOS_VERSION_CODE
                                        if use_default_pair and not strict_profile
                                        else "")),
        }
        try:
            ua = ios_user_agent(device_for_ua, locale=locale,
                                strict=strict_profile)
        except Exception as exc:  # noqa: BLE001
            if strict_profile:
                raise
            log.debug("iOS: UA из дампа не собрался (%s)", exc)
            # Keep the selected app version even if KODA device fields are
            # incomplete; never fall back to a different app version.
            ua = re.sub(r"^(Instagram\s+)\S+",
                        lambda match: match.group(1) + app_ver,
                        _tls.DEFAULT_IOS_USER_AGENT, count=1)
    # UA из дампа может нести старую локаль (id_ID) — приводим её к той,
    # что уйдёт в заголовках. Иначе User-Agent и Accept-Language разъезжаются.
    ua = apply_to_user_agent(ua, locale)

    state = getattr(cl, "state", None)
    state = state if isinstance(state, dict) else {}
    state_bloks = str(state.get("bloks_version")
                      or state.get("x-bloks-version-id") or "").strip()
    if use_default_pair:
        bloks_version = _tls.DEFAULT_IOS_BLOKS_VERSION_ID
    else:
        bloks_version = str(stored.get("bloks_version") or state_bloks).strip()
        if (not stored.get("bloks_version")
                and bloks_version == _tls.DEFAULT_IOS_BLOKS_VERSION_ID
                and app_ver != _tls.DEFAULT_IOS_APP_VERSION):
            bloks_version = ""
        if not bloks_version and app_ver == _tls.DEFAULT_IOS_APP_VERSION:
            bloks_version = _tls.DEFAULT_IOS_BLOKS_VERSION_ID

    settings: dict[str, str] = {}
    if model:
        settings["model"] = model
        settings["manufacturer"] = "Apple"
    if ios_ver:
        settings["android_release"] = ios_ver
        settings["android_version"] = ios_ver.split(".")[0]
    if app_ver:
        settings["app_version"] = app_ver
    if build:
        settings["version_code"] = build
    for key in ("resolution", "os_build", "scale", "locale", "tz_name", "dpi"):
        if stored.get(key):
            settings[key] = stored[key]
    for key in ("phone_id", "device_id", "uuid", "family_device_id",
                "advertising_id", "guid", "machine_id", "pigeon_session",
                "fb_anon_id", "waterfall_id", "reg_flow_id", "aac_jid",
                "cloud_trust"):
        if uuids.get(key):
            settings[key] = uuids[key]

    _apply_device_settings(cl, settings)
    _apply_user_agent(cl, ua)
    _apply_locale_headers(cl, loc_headers)
    _apply_uuids(cl, uuids)
    _set_app_id(cl, aid)
    _drop_android_headers(cl)
    _patch_ios_base_headers()

    # App version comes from the same KODA/token fingerprint as the UA.
    # Bloks is only retained when the dump/session supplies it; no fallback
    # identifier is fabricated for an app version with no verified iOS ID.
    if isinstance(state, dict):
        state["ua_version"] = app_ver
        if build:
            state["build_number"] = build
    _apply_bloks_version(cl, bloks_version)
    try:
        cl._kraken_ios_uuids = dict(uuids)
    except Exception:  # noqa: BLE001
        pass

    # ── ЗАГОЛОВКИ УСТРОЙСТВА — ПОСЛЕ ПРИМЕНЕНИЯ UUID ──────────────────
    # `_build_headers()` отработал в __init__ клиента ДО того, как дамп
    # был прочитан, поэтому X-IG-Device-ID / X-IG-Family-Device-ID /
    # X-Pigeon-Session-Id остались пустыми. Живой HTTP-лог v2.1.6 это
    # показал дословно: `x-ig-device-id=` и `x-ig-family-device-id=` ушли
    # пустыми — и POST получил 403 login_required при живом current_user.
    rebuild = getattr(cl, "_build_headers", None)
    if callable(rebuild):
        try:
            rebuild()
        except Exception as exc:  # noqa: BLE001
            log.debug("iOS: пересборка заголовков не удалась: %s", exc)
    else:
        _apply_device_headers(cl, uuids)
    # `_build_headers` пересчитывает UA/локаль/app_id из state — возвращаем
    # те значения, которые вычислены здесь (они главнее).
    _apply_user_agent(cl, ua)
    _apply_bloks_version(cl, bloks_version)
    _apply_locale_headers(cl, loc_headers)
    _set_app_id(cl, aid)
    _apply_device_headers(cl, uuids)
    try:
        for sess_name in ("private", "public", "graphql"):
            node = getattr(getattr(cl, sess_name, None), "headers", None)
            if node is None:
                continue
            node["Accept-Encoding"] = "gzip, deflate, br"
        own = getattr(cl, "headers", None)
        if isinstance(own, dict):
            own["Accept-Encoding"] = "gzip, deflate, br"
    except Exception:  # noqa: BLE001
        pass

    return {"ua": ua, "model": model, "app_id": aid,
            "device": settings, "uuids": dict(uuids),
            "locale": locale, "locale_source": locale_source,
            "locale_headers": dict(loc_headers)}


# ═══════════════════════════════════════════════════════════════════
#  Дамп исходящих iOS-запросов
# ═══════════════════════════════════════════════════════════════════
_DUMP_SECRET_KEYS = ("authorization", "cookie", "password", "sessionid",
                     "csrftoken", "token", "signed_body", "ds_user_id")

_ANDROID_TRACE_MARKERS = ("x-ig-android-id", "android_version", "android_release")


def _redact(value, key: str = ""):
    """Маскирует секреты и длинные тела — дамп читает человек."""
    if any(secret in str(key).lower() for secret in _DUMP_SECRET_KEYS):
        return "***"
    if isinstance(value, bytes):
        return f"<{len(value)} байт sha256={hashlib.sha256(value).hexdigest()[:16]}>"
    if isinstance(value, str):
        return value if len(value) <= 400 else value[:400] + f"…<{len(value)} симв.>"
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    return value


def dump_ios_request(url, method: str = "GET", headers=None, params=None,
                     body=None, tag: str = "", path=None) -> None:
    """
    Дописывает исходящий iOS-запрос в `data/last_ios_requests.log`.

    Нужен для приёмки: в дампе видно ровно то, что уходит в сеть — адрес,
    заголовки, параметры и тело. Секреты (Authorization, cookie, пароль)
    маскируются; тело-байты — только длина и хеш.
    """
    try:
        from .paths import DATA_DIR
        target = Path(path) if path else (DATA_DIR / "data" / "last_ios_requests.log")
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = [f"=== {time.strftime('%Y-%m-%d %H:%M:%S')} | {tag or method}"]
        lines.append(f"{method} {url}")
        if headers:
            for key, value in (headers.items() if hasattr(headers, "items") else []):
                lines.append(f"  {key}: {_redact(value, str(key))}")
        if params:
            lines.append(f"params: {_redact(params, 'params')}")
        if body is not None:
            lines.append(f"body: {_redact(body, 'body')}")
        blob = "\n".join(lines).lower()
        traces = sorted({m for m in _ANDROID_TRACE_MARKERS if m in blob})
        if traces:
            lines.append("android_traces: ЕСТЬ! " + ", ".join(traces))
        else:
            lines.append("android_traces: НЕТ")
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")
    except Exception as exc:  # noqa: BLE001
        log.debug("дамп iOS-запроса не записан: %s", exc)


# ═══════════════════════════════════════════════════════════════════
#  Перехват тела configure_to_clips
# ═══════════════════════════════════════════════════════════════════
def _clean_json_node(node, depth: int = 0):
    """Рекурсивно вычищает Android-поля из JSON на любую глубину."""
    if depth > 12:
        return node
    if isinstance(node, dict):
        return {k: _clean_json_node(v, depth + 1) for k, v in node.items()
                if str(k).strip().lower() not in _ANDROID_FIELD_NAMES}
    if isinstance(node, list):
        return [_clean_json_node(v, depth + 1) for v in node]
    return node


def _restore_uuids(node: dict, token: str, cl=None) -> None:
    """Restore account-session IDs, preferring the normalized client profile."""
    tok = ios.extract_token(token) or str(token or "")
    native = ios.uuids_from_token(tok) if tok else {}
    saved = getattr(cl, "_kraken_ios_uuids", {}) if cl is not None else {}
    if isinstance(saved, dict):
        native.update(ios.normalize_uuids(saved))
    native = ios.normalize_uuids(native)
    if not isinstance(node, dict):
        return
    device_id = (native.get("device_id") or native.get("guid")
                 or native.get("uuid"))
    phone_id = native.get("phone_id") or device_id
    if device_id:
        node["_uuid"] = str(device_id)
    if phone_id:
        node["device_id"] = str(phone_id)


def _removed_fields(before: dict, after: dict) -> list[str]:
    old = json.dumps(before, ensure_ascii=False).lower()
    new = json.dumps(after, ensure_ascii=False).lower()
    return [f for f in ANDROID_FIELDS
            if f'"{f.lower()}"' in old and f'"{f.lower()}"' not in new]


def _clean_encoded_body(body: str, cl, token: str):
    """
    Чистит `signed_body=SIGNATURE.<urlencoded JSON>&ig_sig_key_version=4`.

    Префикс `SIGNATURE.` и параметр `ig_sig_key_version` сохраняются, а сам
    JSON перекодируется один раз (sentinel-трюк с urlencode давал `%257B` —
    Instagram видел битый JSON).
    """
    from urllib.parse import quote, unquote
    pairs = []
    for part in body.split("&"):
        if "=" in part:
            key, value = part.split("=", 1)
        else:
            key, value = part, None
        pairs.append([key, value])
    removed: list[str] = []
    for pair in pairs:
        key, value = pair
        if key != "signed_body" or not value:
            continue
        decoded = unquote(value)
        prefix = ""
        payload_str = decoded
        if decoded.startswith("SIGNATURE."):
            prefix = "SIGNATURE."
            payload_str = decoded[len(prefix):]
        try:
            obj = json.loads(payload_str)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(obj, dict):
            continue
        before = json.dumps(obj, ensure_ascii=False)
        obj = _normalize_request_payload(
            _clean_json_node(obj), encoding="signed_body")
        try:
            obj["device"] = ios_configure_device(cl, token)
        except Exception:  # noqa: BLE001
            pass
        _restore_uuids(obj, token, cl)
        removed.extend(_removed_fields(json.loads(before), obj))
        new_json = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        pair[1] = prefix + quote(new_json, safe="")
    cleaned = "&".join(f"{k}={v}" if v is not None else k for k, v in pairs)
    return cleaned, sorted(set(removed))


def _clean_body(data, cl, token: str):
    """Возвращает (очищенное тело, список вычищенных полей) или (None, [])."""
    if isinstance(data, dict):
        cleaned = _clean_json_node(dict(data))
        try:
            cleaned["device"] = ios_configure_device(cl, token)
        except Exception:  # noqa: BLE001
            pass
        _restore_uuids(cleaned, token, cl)
        return cleaned, _removed_fields(data, cleaned)
    if isinstance(data, str) and "=" in data:
        return _clean_encoded_body(data, cl, token)
    return None, []


def _parse_signed_body(body: str) -> dict:
    from urllib.parse import parse_qsl, unquote
    try:
        flat = dict(parse_qsl(body, keep_blank_values=True))
    except Exception:  # noqa: BLE001
        return {}
    signed = flat.get("signed_body", "")
    if not signed:
        return {}
    raw = signed.split(".", 1)[1] if "." in signed else signed
    try:
        parsed = json.loads(unquote(raw))
    except Exception:  # noqa: BLE001
        return {}
    return parsed if isinstance(parsed, dict) else {}


def patch_configure_payload(cl, on_step=None) -> None:
    """
    Перехватывает тело `media/configure_to_clips/` и чистит его.

    Обёртка стоит на `cl.private.post` — видит тело ПОСЛЕ чистки, то самое,
    что уходит в сеть. Чистится любое тело с `=` (не только configure):
    так Android-поле не просочится и в другие запросы.

    Идемпотентно: повторный вызов поверх шпиона перевешивает обёртку на
    текущий `private.post` (так делает тест перехвата).
    """
    if getattr(cl, "_kraken_ios_configure", False):
        return None
    private = getattr(cl, "private", None)
    post = getattr(private, "post", None)
    if not callable(post):
        return None

    token = str(getattr(cl, "_kraken_ios_token", "") or "")
    if not token:
        account = getattr(cl, "account", None) or {}
        try:
            token = ios.extract_token(str(account.get("ios_token") or "") or "")
        except Exception:  # noqa: BLE001
            token = ""

    def _wrapped(url, *args, **kwargs):
        data = kwargs.get("data")
        if data is None and args:
            data = args[0]
        if data is not None:
            try:
                cleaned, removed = _clean_body(data, cl, token)
            except Exception as exc:  # noqa: BLE001
                log.debug("iOS: чистка тела не удалась: %s", exc)
                cleaned, removed = None, []
            if cleaned is not None and cleaned != data:
                if "data" in kwargs:
                    kwargs["data"] = cleaned
                elif args:
                    args = (cleaned,) + args[1:]
                try:
                    cl._kraken_ios_scrubbed = int(
                        getattr(cl, "_kraken_ios_scrubbed", 0)) + 1
                except Exception:  # noqa: BLE001
                    pass
            if isinstance(cleaned, (str, dict)):
                try:
                    cl._kraken_ios_last_body = cleaned
                except Exception:  # noqa: BLE001
                    pass
                if "configure_to_clips" in str(url):
                    try:
                        cl._kraken_ios_last_configure = (
                            _parse_signed_body(cleaned) if isinstance(cleaned, str)
                            else cleaned)
                    except Exception:  # noqa: BLE001
                        pass
            try:
                cl._kraken_ios_last_report = {"removed": removed, "url": str(url)}
            except Exception:  # noqa: BLE001
                pass
        return post(url, *args, **kwargs)

    try:
        private.post = _wrapped
        cl._kraken_ios_configure = True
    except Exception as exc:  # noqa: BLE001
        log.debug("iOS: перехват configure не встал: %s", exc)
    return None


def _wrap_clip_upload(cl, transcode_wait, should_stop=None, on_step=None) -> None:
    """Пауза транскодинга перед первым configure (как у нативного iPhone)."""
    original = getattr(cl, "clip_upload", None)
    if not callable(original) or getattr(cl, "_kraken_ios_clip_wrapped", False):
        return
    try:
        low = float(transcode_wait[0])
        high = float(transcode_wait[1])
    except (TypeError, ValueError, IndexError):
        low, high = TRANSCODE_WAIT

    def _clip_upload(*args, **kwargs):
        if callable(should_stop) and should_stop():
            raise RuntimeError("операция остановлена пользователем")
        delay = random.uniform(low, high)
        try:
            current = float(kwargs.get("configure_timeout") or 0)
        except (TypeError, ValueError):
            current = 0.0
        kwargs["configure_timeout"] = max(current, delay)
        return original(*args, **kwargs)

    try:
        cl.clip_upload = _clip_upload
        cl._kraken_ios_clip_wrapped = True
    except Exception as exc:  # noqa: BLE001
        log.debug("iOS: обёртка clip_upload не встала: %s", exc)


def install(cl, *, token: str, transcode_wait=TRANSCODE_WAIT,
            app_id: str = "", should_stop=None, on_step=None,
            account: dict | None = None) -> bool:
    """
    Включает нативный iOS-протокол загрузки на КОНКРЕТНОМ клиенте.

    Правки только на экземпляре: Android-аккаунты в том же процессе
    продолжают работать как раньше. Возвращает True, если протокол встал.
    """
    account = (account if isinstance(account, dict) and account
               else getattr(cl, "account", {}))
    account = account if isinstance(account, dict) else {}
    stored_account_token = str(account.get("ios_token") or "")
    raw_token = ios.extract_token(str(token or ""))
    if not raw_token:
        raw_token, _claim = ios.account_auth_from_record(account)
    token = ios.enrich_token_sessionid(
        raw_token, ios.dump_from_account(account), account,
        account.get("cookies"), account.get("cookies_json")) if raw_token else ""
    if token and token != stored_account_token:
        account["ios_token"] = token
        client_account = getattr(cl, "account", None)
        if isinstance(client_account, dict):
            client_account["ios_token"] = token
        state = getattr(cl, "state", None)
        if isinstance(state, dict):
            state["authorization"] = token
        for owner in (cl, getattr(cl, "private", None)):
            headers = getattr(owner, "headers", None)
            if headers is not None:
                try:
                    headers["Authorization"] = token
                except Exception:  # noqa: BLE001
                    pass
        callback = getattr(cl, "_on_state_update", None)
        if callable(callback):
            try:
                callback({"Authorization": token})
            except Exception as exc:  # noqa: BLE001
                log.debug("iOS token hydration was not persisted: %s", exc)
    try:
        mask = prepare_ios_client(cl, token, account=account, app_id=app_id)
    except Exception as exc:  # noqa: BLE001
        log.warning("iOS: протокол загрузки не встал: %s", exc)
        return False

    _wrap_clip_upload(cl, transcode_wait, should_stop=should_stop, on_step=on_step)

    try:
        cl._kraken_ios_upload = True
        cl._kraken_ios_token = token
    except Exception:  # noqa: BLE001
        pass

    if on_step:
        device = mask.get("device") or {}
        model = mask.get("model") or "?"
        ios_ver = device.get("android_release") or "?"
        ig_ver = device.get("app_version") or ""
        text = f"устройство из сессии: {model} · iOS {ios_ver}"
        if ig_ver:
            text += f" · IG {ig_ver}"
        try:
            on_step(text)
        except Exception:  # noqa: BLE001
            pass
    return True


def assert_payload(payload: dict, token: str = "") -> dict:
    """
    Проверяет тело configure перед отправкой.

    Возвращает `{"ok", "problems", "uuids_match"}`: ok — тела без
    Android-полей и с родными UUID-значениями; `_uuid` берётся из device_id,
    а configure `device_id` — из phone_id (если он есть), с fallback на guid.
    """
    problems: list[str] = []
    blob = json.dumps(payload, ensure_ascii=False).lower()
    for field in ANDROID_FIELDS:
        if f'"{field.lower()}"' in blob:
            problems.append(f"в теле осталось поле {field}")

    tok = ios.extract_token(token) or str(token or "")
    native = ios.uuids_from_token(tok) if tok else {}
    uuids_match = True
    expected_fields = (
        ("_uuid", ("device_id", "guid", "uuid")),
        ("device_id", ("phone_id", "device_id", "guid", "uuid")),
    )
    for body_key, token_keys in expected_fields:
        want = next((native.get(key) for key in token_keys
                     if native.get(key)), None)
        got = payload.get(body_key)
        if not got:
            problems.append(f"в теле нет {body_key}")
        elif want and str(got) != str(want):
            uuids_match = False
            problems.append(f"{body_key} не совпал с сессией")
    return {"ok": not problems, "problems": problems, "uuids_match": uuids_match}


# ═══════════════════════════════════════════════════════════════════
#  Нативная iOS-цепочка загрузки Reels: видео → обложка → публикация
# ═══════════════════════════════════════════════════════════════════
#
# Живой HTTP-лог v2.1.6 показал, откуда брался `403 login_required` на
# ВСЕХ POST: перед заливом уходил JSON-запрос на `/rupload_igvideo/{id}`
# с `content-type=application/json`, `x-entity-type=application/json` и
# ПУСТЫМ `x-instagram-rupload-params`. В API Instagram такой
# инициализации нет — адрес принимает только бинарные байты медиа.
# Цепочка публикации делает два бинарных POST (видео, затем обложка) и
# POST configure. GET к rupload разрешён только как resume fallback после
# сетевого обрыва; новую загрузку начинаем сразу с полного тела и Offset=0.
# Пустой Expect не является частью нативного протокола и не должен попадать
# в headers этих POST; NativeIosClient удаляет его на последней границе.


def _flag_is_on(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def cover_entity_name(upload_id: str, rand: str = "") -> str:
    """Use the same extension-free rupload entity for video and cover."""
    del rand  # retained for callers of the older helper signature
    return f"fb_uploader_{upload_id}"


def _tag_rupload_failure(exc: Exception, endpoint: str) -> None:
    """Retain the rupload stage for the engine's follow-up session check."""
    try:
        setattr(exc, "_kraken_rupload_endpoint", endpoint)
    except Exception:  # noqa: BLE001
        pass


def _apply_live_www_claim(cl) -> None:
    """Use the newest current_user claim on both binary rupload requests.

    NativeIosClient captures ``x-ig-set-www-claim`` into session state. Copy
    that canonical value back to the request/session header maps immediately
    before video and photo uploads so neither request can reuse a stale claim.
    """
    state = getattr(cl, "state", None)
    state = state if isinstance(state, dict) else {}
    account = getattr(cl, "account", None)
    account = account if isinstance(account, dict) else {}
    try:
        claim = ios.www_claim_from_sources(
            state, account.get("session"), account.get("ios_meta_json"),
            account, getattr(cl, "_kraken_ios_token", ""),
            getattr(cl, "headers", None),
            getattr(getattr(cl, "private", None), "headers", None))
    except Exception:  # noqa: BLE001
        claim = ""
    if claim:
        state["www_claim"] = claim
        state.pop("x-ig-www-claim", None)
    else:
        state.pop("www_claim", None)
        state.pop("x-ig-www-claim", None)
    claim = claim or "0"
    for owner in (cl, getattr(cl, "private", None)):
        headers = getattr(owner, "headers", None)
        if headers is None:
            continue
        try:
            for key in tuple(headers):
                if str(key).strip().lower() == "x-ig-www-claim":
                    headers.pop(key, None)
            headers["X-IG-WWW-Claim"] = claim
        except Exception as exc:  # noqa: BLE001
            log.debug("iOS rupload: не удалось обновить www-claim: %s", exc)


def _rupload_bytes(payload, label: str) -> bytes:
    """Materialize a bytes-like media body; never pass a stream to curl_cffi."""
    if isinstance(payload, bytes):
        return payload
    if isinstance(payload, (bytearray, memoryview)):
        return bytes(payload)
    raise TypeError(f"{label} rupload payload must be bytes-like")


def _require_rupload_ack(result, label: str, upload_id: str) -> dict:
    """Require an explicit same-upload rupload acknowledgement before next step."""
    from .engines.base import EngineError, ErrorKind
    status = (str(result.get("status") or "").strip().lower()
              if isinstance(result, dict) else "")
    if status != "ok":
        raise EngineError(
            f"{label} rupload не подтвердил загрузку "
            f"(status={status or 'missing'})",
            ErrorKind.MEDIA, retryable=False, raw=result)
    acknowledged = str(result.get("upload_id") or "").strip()
    if acknowledged and acknowledged != str(upload_id):
        raise EngineError(
            f"{label} rupload подтвердил другой upload_id",
            ErrorKind.PARSE, retryable=False, raw=result)
    return result


def upload_cover(cl, upload_id: str, image_bytes: bytes,
                 video_meta: dict | None = None) -> dict:
    """Шаг 2 — обложка Reels: бинарный POST `/rupload_igphoto/{entity}`."""
    image_bytes = _rupload_bytes(image_bytes, "photo")
    _apply_live_www_claim(cl)
    name = cover_entity_name(upload_id)
    # Passing even an empty metadata dict marks this as a Reel cover (rather
    # than a standalone photo upload) for the native rupload parameter schema.
    try:
        return cl.upload_photo(name, image_bytes, upload_id,
                               dict(video_meta or {}))
    except Exception as exc:  # noqa: BLE001
        _tag_rupload_failure(exc, "rupload_igphoto")
        raise


def upload_video_native(cl, upload_id: str, video_bytes: bytes,
                        video_meta: dict,
                        waterfall_id: str = "") -> dict:
    """
    Шаг 1 — binary POST `/rupload_igvideo/fb_uploader_{upload_id}`.

    URL and `X-Entity-Name` use the same entity without a file extension.
    The body is the full raw MP4 byte stream; resume GET is only a fallback
    after a transport interruption.
    """
    video_bytes = _rupload_bytes(video_bytes, "video")
    _apply_live_www_claim(cl)
    entity = f"fb_uploader_{upload_id}"
    wf = str(waterfall_id or "").strip()
    if not wf:
        wf = str((getattr(cl, "uuids", {}) or {}).get("waterfall_id")
                 or upload_id)
    try:
        return cl.upload_video(entity, video_bytes, upload_id, wf, video_meta)
    except Exception as exc:  # noqa: BLE001
        _tag_rupload_failure(exc, "rupload_igvideo")
        raise


def publish_reel(cl, upload_id: str, caption: str, video_meta: dict,
                 session_uuids: dict | None = None, show_in_grid=None,
                 tz_name: str = "", *, num_step_manual_retry: int = 0,
                 force_igt2: bool = False) -> dict:
    """Шаг 3 — публикация: `POST /api/v1/media/configure_to_clips/?video=1`."""
    u = session_uuids
    if u is None:
        u = dict(getattr(cl, "uuids", {}) or {})
    return cl.configure_clips(
        upload_id, caption, video_meta, u,
        show_in_grid=show_in_grid, tz_name=tz_name,
        num_step_manual_retry=num_step_manual_retry, force_igt2=force_igt2)


def make_upload_id() -> str:
    """Единый `upload_id` на все шаги залива — строкой миллисекунд."""
    return str(int(time.time() * 1000))


def extract_cover_frame(video_bytes: bytes) -> bytes:
    """
    Первый кадр ролика в JPEG — если своей обложки нет.

    Обложка для Reels обязательна: без неё `configure_to_clips`
    отклоняет клип. Кадр берём через ffmpeg (тот же путь, что и
    `_ensure_thumb` в движке).
    """
    if not video_bytes:
        return b""
    import shutil
    import tempfile
    from . import media as _media
    tmp = Path(tempfile.mkdtemp(prefix="kr_cover_"))
    try:
        src = tmp / "src.mp4"
        src.write_bytes(video_bytes)
        dst = tmp / "cover.jpg"
        path, _how = _media.frame_for_upload(src, dst, 0.0)
        data = Path(path).read_bytes()
        return data if data else b""
    except Exception as exc:  # noqa: BLE001
        log.debug("обложка из кадра не собралась: %s", exc)
        return b""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Признаки «видео ещё транскодируется» — такие ответы не роняют задачу,
# а заставляют подождать и повторить configure.
_TRANSCODE_MARKERS = (
    "transcode not finished",
    "transcode_not_finished",
    "media_needs_reupload",
    "please wait a few minutes",
    "video not finished",
    "not finished processing",
    "processing",
)


def _exception_response(exc: Exception):
    """Return (HTTP status, full response body) when an exception has one."""
    response = getattr(exc, "response", None)
    try:
        status = int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError):
        status = 0
    body = str(getattr(response, "text", "") or "")
    return status, body


def _is_transcode_pending(exc: Exception) -> bool:
    text = f"{type(exc).__name__}: {exc}".lower()
    if any(marker in text for marker in _TRANSCODE_MARKERS):
        return True
    status, body = _exception_response(exc)
    body = body.lower()
    if status == 202:
        return True
    if status == 400 and any(marker in body for marker in _TRANSCODE_MARKERS):
        return True
    return False


def _is_configure_publish_500(exc: Exception) -> bool:
    status, body = _exception_response(exc)
    if status != 500:
        return False
    marker = "something went wrong during media publish"
    return marker in (body + " " + str(exc)).lower()


def _is_configure_retryable(exc: Exception) -> bool:
    """Retry configure transcode/rate-limit responses, not terminal accounts."""
    try:
        from .engines.base import ErrorKind, classify_exception
        if classify_exception(exc).kind in (
                ErrorKind.BANNED, ErrorKind.CHALLENGE,
                ErrorKind.SESSION, ErrorKind.AUTH):
            return False
    except Exception:  # noqa: BLE001
        pass
    status, _body = _exception_response(exc)
    return (status == 429
            or _is_transcode_pending(exc)
            or _is_configure_publish_500(exc))


def publish_reels(cl, *, video_bytes: bytes, caption: str, video_meta: dict,
                  cover_bytes: bytes = b"", cover_enabled: bool | None = None,
                  upload_id: str = "", waterfall_id: str = "",
                  session_uuids: dict | None = None,
                  transcode_wait=TRANSCODE_WAIT,
                  configure_attempts: int = len(CONFIGURE_RETRY_DELAYS) + 1,
                  show_in_grid=None, tz_name: str = "") -> dict:
    """
    Полный нативный конвейер Reels.

    Порядок:
      1. `upload_id` = строка миллисекунд, `waterfall_id` = uuid4;
      2. полный бинарный POST видео с Offset=0;
      3. централизованный auth routing отправляет rupload с account
         Cookie/sessionid первым только после проверки live current_user и
         совпадения cookie identity; иначе используется IGT:2 без cookie jar.
         Смена режима допустима только после HTTP 401/403;
      4. обложка проходит через тот же проверяемый rupload-маршрут, а
         configure_to_clips начинает с Bearer IGT:2 и использует Cookie
         только как fallback на 401/403; cover rupload отправляется только
         если cover toggle on;
      5. GET к rupload возможен только как resume fallback после сетевого обрыва;
      6. пауза транскодинга 4–6 с, затем configure и до трёх ретраев
         с интервалами 6, 10 и 15 с; загрузки видео/обложки не повторяются.

    JSON-ручка `/upload_settings/` не вызывается; NativeIosClient обновляет
    account-bound routing state лёгким current_user GET перед самым первым
    POST. Если `cover_enabled` не задан, наличие `cover_bytes` трактуется как
    включённый cover toggle.
    """
    uid = str(upload_id or "").strip() or make_upload_id()
    wf = str(waterfall_id or "").strip() or str(uuid.uuid4())
    meta = dict(video_meta or {})
    cover_wanted = (bool(cover_bytes) if cover_enabled is None
                    else _flag_is_on(cover_enabled))
    cover = cover_bytes or b""
    if cover_wanted and not cover:
        cover = extract_cover_frame(video_bytes)
    if cover_wanted and not cover:
        raise ValueError("cover toggle is on, but no cover image is available")

    # Сначала отправляем само видео, затем — только включённую обложку,
    # связанную тем же upload_id. Не отправляем следующий шаг, пока rupload
    # явно не подтвердил предыдущий; HTTP 200 с пустым/ошибочным JSON не
    # считается успешной загрузкой. Ни один шаг не использует веб-ручку.
    video_ack = upload_video_native(cl, uid, video_bytes, meta, wf)
    _require_rupload_ack(video_ack, "видео", uid)
    if cover_wanted:
        cover_ack = upload_cover(cl, uid, cover, meta)
        _require_rupload_ack(cover_ack, "обложка", uid)

    try:
        low = float(transcode_wait[0])
        high = float(transcode_wait[1])
    except (TypeError, ValueError, IndexError):
        low, high = TRANSCODE_WAIT
    if high > 0:
        time.sleep(random.uniform(low, high))

    try:
        requested_attempts = int(configure_attempts or
                                 (len(CONFIGURE_RETRY_DELAYS) + 1))
    except (TypeError, ValueError):
        requested_attempts = len(CONFIGURE_RETRY_DELAYS) + 1
    # configure_attempts includes the initial call. Never exceed the protocol's
    # three retries, even if an older caller still passes the previous default.
    attempts = min(len(CONFIGURE_RETRY_DELAYS) + 1,
                   max(1, requested_attempts))
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = publish_reel(
                cl, uid, caption, meta, session_uuids,
                show_in_grid=show_in_grid, tz_name=tz_name,
                num_step_manual_retry=attempt - 1)
            if isinstance(result, dict):
                from .engines.base import _has_challenge_response
                result_status = str(result.get("status") or "").lower()
                has_challenge = _has_challenge_response(result)
            else:
                result_status = ""
                has_challenge = False
            if (isinstance(result, dict)
                    and (result_status in {"fail", "error"} or has_challenge)):
                # The configure endpoint can return an application-level
                # challenge with HTTP 200. Classify its complete JSON here so
                # challenge.url=/accounts/suspended/ is never mistaken for a
                # media error or an ordinary recoverable checkpoint.
                from .engines.base import ErrorKind, classify_exception
                raw_response = json.dumps(result, ensure_ascii=False)
                classified = classify_exception(RuntimeError(raw_response))
                if classified.kind in (
                        ErrorKind.BANNED, ErrorKind.CHALLENGE,
                        ErrorKind.SESSION, ErrorKind.AUTH,
                        ErrorKind.THROTTLE, ErrorKind.LOGIN_DELAY):
                    raise classified
            return result
        except Exception as exc:  # noqa: BLE001
            last = exc
            if not _is_configure_retryable(exc) or attempt >= attempts:
                break
            delay = CONFIGURE_RETRY_DELAYS[attempt - 1]
            log.info("configure_to_clips требует локального повтора "
                     "— жду %.1fс (retry %d/%d, upload_id=%s)",
                     delay, attempt, attempts - 1, uid)
            time.sleep(delay)

    if last is not None:
        # NativeIosClient already applies the centralized IGT:2-first,
        # cookie-fallback route within each configure call. Keep transcode and
        # publish retries here, but do not let ApiEngine restart the whole
        # video/cover chain after the configure outcome becomes ambiguous.
        from .engines.base import EngineError, ErrorKind, classify_exception
        classified = classify_exception(last)
        if (classified.kind == ErrorKind.THROTTLE
                and _exception_response(last)[0] == 429):
            # This was already retried on the configure-only path. Propagate
            # the throttle classification for account/UI policy, but prevent
            # ApiEngine.upload from restarting video and cover ruploads.
            classified.retryable = False
        if classified.kind in (
                ErrorKind.BANNED, ErrorKind.CHALLENGE, ErrorKind.SESSION,
                ErrorKind.AUTH, ErrorKind.THROTTLE, ErrorKind.LOGIN_DELAY):
            # Keep the classifier's canonical account/limit error intact for
            # worker policy and UI; wrapping it obscures the actionable status
            # and duplicates its kind prefix.
            if classified is last:
                raise classified
            raise classified from last
        raise EngineError(
            "configure_to_clips завершился без подтверждённой публикации: "
            + str(classified),
            classified.kind, retryable=False, raw=last,
            short=(getattr(classified, "short", "")
                   or "configure_to_clips не подтвердил публикацию")) from last
    raise RuntimeError("configure_to_clips не выполнен")





def upload_reel(cl, *, upload_id: str, video_bytes: bytes,
                caption: str, video_meta: dict, cover_bytes: bytes = b"",
                cover_enabled: bool | None = None,
                transcode_wait=TRANSCODE_WAIT, show_in_grid=None,
                tz_name: str = "") -> dict:
    """
    Полная нативная цепочка Reels (ролик → обложка → публикация).

    Возвращает тело ответа `configure_to_clips` (в нём `media_id`/`code`
    опубликованного ролика). Между выгрузками видео/обложки и configure —
    пауза 4–6 с; на обработку даётся до трёх повторов с интервалами 6/10/15 с.
    """
    return publish_reels(cl, video_bytes=video_bytes, caption=caption,
                         video_meta=video_meta, cover_bytes=cover_bytes,
                         cover_enabled=cover_enabled, upload_id=upload_id,
                         transcode_wait=transcode_wait,
                         show_in_grid=show_in_grid, tz_name=tz_name)
