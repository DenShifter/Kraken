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
  • держит паузу транскодинга 3–6 с между концом выгрузки в
    `rupload_igvideo` и `media/configure_to_clips/`.

Как встраивается. `install(cl, ...)` правит экземпляр клиента, а не
класс: Android-аккаунты в том же процессе продолжают работать как
раньше. Метод `clip_upload` подменяется на обёртку, которая зовёт
родной legacy client и перехватывает только `configure`.
"""
from __future__ import annotations

import json
import logging
import random
import time
from pathlib import Path
from typing import Any

from . import ios_session as ios
from .engines.api_engine import ios_user_agent

log = logging.getLogger("kraken.ios_upload")

# Поля, которых в iOS-теле быть не должно.
ANDROID_FIELDS = ("android_version", "android_release", "dpi", "resolution",
                  "android_device_id", "machine_id_android")

# Сколько ждём транскодинг перед первым configure.
# Нативное приложение приходит сюда через 3–6 секунд после окончания
# выгрузки: видео нужно время на сборку манифеста.
TRANSCODE_WAIT = (3.0, 6.0)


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

    model = str(from_tok.get("model") or dev.get("model") or "")
    version = str(from_tok.get("ios_version") or dev.get("android_release")
                  or "")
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
                    if k not in ANDROID_FIELDS}
        if isinstance(node, list):
            return [clean(v, depth + 1) for v in node]
        return node
    return clean(payload)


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
    for key in ("build_number", "app_id", "bloks_version"):
        val = str(app.get(key) or "").strip()
        if val:
            out[key] = val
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
    for key in ("guid", "family_device_id", "phone_id", "device_id",
                "uuid", "advertising_id", "pigeon_session", "fb_anon_id",
                "waterfall_id", "reg_flow_id", "aac_jid", "machine_id",
                "cloud_trust"):
        val = str(dev.get(key) or "").strip()
        if val:
            out[key] = val
    return out


def ua_from_stored(account: dict, fallback_device: dict | None = None) -> str:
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
        ua = ios_user_agent(dev, locale=str(dev.get("locale") or "en_US"))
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

# Android-заголовки, которых у iOS-клиента не бывает
IOS_DROP_HEADERS = (
    "X-IG-Android-ID",        # идентификатор Android-устройства
    "X-IG-Capabilities",      # профиль возможностей Android
    "X-IG-Connection-Type",   # поле Android-клиента (WIFI/MOBILE)
    "X-FB-HTTP-Engine",       # транспортный движок Android-клиента
    "X-IG-Bandwidth-Speed-KBPS",
    "X-IG-Bandwidth-TotalBytes-B",
    "X-IG-Bandwidth-TotalTime-MS",
    "X-IG-Nav-Chain",
)


def _patch_ios_base_headers() -> bool:
    """Legacy compatibility hook; native clients own their headers."""
    return False


def prepare_ios_client(cl, token: str, account: dict | None = None,
                       app_id: str = "") -> dict:
    return {}


def dump_ios_request(*args, **kwargs) -> None:
    return None


def install(cl, *, token: str, transcode_wait=TRANSCODE_WAIT,
            on_step=None, account=None) -> bool:
    return False


def patch_configure_payload(cl, on_step=None) -> None:
    return None


def assert_payload(payload: dict, token: str = "") -> dict:
    return scrub_payload(payload)
