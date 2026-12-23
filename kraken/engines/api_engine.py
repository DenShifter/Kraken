"""
KRAKEN · API-движок (legacy client).

Доведён до продакшена:
  • стабильный отпечаток устройства на аккаунт (не меняется между запусками)
  • сессия живёт месяцами, пароль дёргается только при реальном протухании
  • умные ретраи с экспоненциальным backoff по типу ошибки
  • верификация: после залива проверяем, что пост реально виден
  • корректная классификация ошибок -> воркер знает, ретраить или стопать
  • прогрев сессии перед заливом (лайк/просмотр ленты как живой юзер)
"""
from __future__ import annotations

import json
import logging
import random
import re
import tempfile
import time
import uuid
from pathlib import Path

from .. import http_log, tls
from ..egress_locale import (
    EgressLocaleResolver, apply_profile_to_account, apply_profile_to_client,
    manual_overrides,
)

from ..paths import TMP_DIR
from ..media_types import IMAGE_EXT
from .base import (
    AccountInfo, BaseEngine, EngineError, ErrorKind, HealthStatus, UploadResult,
    _has_challenge_response, _suspended_challenge_url, classify_exception,
    is_logout_reason_2,
)

log = logging.getLogger("kraken.api")

# Устройства, которые выглядят естественно. Выбирается один раз на аккаунт
# по хешу имени и больше не меняется — Instagram не любит скачки девайсов.
#
# ВАЖНО: app_version и version_code обязательны. Без них Instagram отвечает
# «Your version of Instagram is out of date» и отказывает во входе —
# именно из-за этого раньше «вход не удался: unknown».
# VERIFIED_APP = то, что ставит сама legacy client: заведомо живая версия.

def _current_app() -> dict:
    return {"app_version": "457.0.0.34.70",
            "version_code": "394815438", "bloks_versioning_id": ""}


VERIFIED_APP = _current_app()


def _dev(**kw) -> dict:
    d = dict(kw)
    d.update(VERIFIED_APP)
    return d


DEVICES = [
    _dev(manufacturer="samsung", model="SM-G991B", device="o1s",
         android_version=31, android_release="12", dpi="420dpi",
         resolution="1080x2400", cpu="exynos2100"),
    _dev(manufacturer="samsung", model="SM-S908B", device="b0s",
         android_version=33, android_release="13", dpi="450dpi",
         resolution="1440x3088", cpu="exynos2200"),
    _dev(manufacturer="Xiaomi", model="2201123G", device="cupid",
         android_version=32, android_release="12", dpi="440dpi",
         resolution="1080x2400", cpu="qcom"),
    _dev(manufacturer="OnePlus", model="LE2123", device="OnePlus9Pro",
         android_version=31, android_release="11", dpi="525dpi",
         resolution="1440x3216", cpu="qcom"),
    _dev(manufacturer="Google", model="Pixel 7", device="panther",
         android_version=33, android_release="13", dpi="420dpi",
         resolution="1080x2400", cpu="tensor"),
]


# ---- эмуляция iOS (выбор в конфигурации) ----
# Instagram по-разному смотрит на Android и iOS. Часть аккаунтов из
# выгрузок «родом» с iOS — такая эмуляция делает отпечаток правдоподобнее.
#
# ВАЖНО: подбираем не только «версию iOS», но и подходящий ей телефон.
# iPhone 16 не может работать на iOS 16, а iPhone 13 не бывает на iOS 18 —
# такая нестыковка сама по себе выдаёт подделку.
IOS_DEVICES = {
    # версия iOS → железо, которое реально её поддерживает
    "ios16.4.1": {"manufacturer": "Apple", "model": "iPhone14,7",
                  "device": "iPhone 14", "android_version": 16,
                  "android_release": "16.4.1", "dpi": "460dpi",
                  "resolution": "1170x2532", "cpu": "apple-a15"},
    "ios16.6.1": {"manufacturer": "Apple", "model": "iPhone15,2",
                  "device": "iPhone 14 Pro", "android_version": 16,
                  "android_release": "16.6.1", "dpi": "460dpi",
                  "resolution": "1179x2556", "cpu": "apple-a16"},
    "ios17.2.1": {"manufacturer": "Apple", "model": "iPhone14,5",
                  "device": "iPhone 13", "android_version": 17,
                  "android_release": "17.2.1", "dpi": "460dpi",
                  "resolution": "1170x2532", "cpu": "apple-a15"},
    "ios17.4.1": {"manufacturer": "Apple", "model": "iPhone15,4",
                  "device": "iPhone 15", "android_version": 17,
                  "android_release": "17.4.1", "dpi": "460dpi",
                  "resolution": "1179x2556", "cpu": "apple-a16"},
    "ios17.5.1": {"manufacturer": "Apple", "model": "iPhone15,3",
                  "device": "iPhone 14 Pro Max", "android_version": 17,
                  "android_release": "17.5.1", "dpi": "460dpi",
                  "resolution": "1290x2796", "cpu": "apple-a16"},
    "ios17.6.1": {"manufacturer": "Apple", "model": "iPhone16,1",
                  "device": "iPhone 15 Pro", "android_version": 17,
                  "android_release": "17.6.1", "dpi": "460dpi",
                  "resolution": "1179x2556", "cpu": "apple-a17pro"},
    "ios18.0.1": {"manufacturer": "Apple", "model": "iPhone16,2",
                  "device": "iPhone 15 Pro Max", "android_version": 18,
                  "android_release": "18.0.1", "dpi": "460dpi",
                  "resolution": "1290x2796", "cpu": "apple-a17pro"},
    "ios18.1.1": {"manufacturer": "Apple", "model": "iPhone17,3",
                  "device": "iPhone 16", "android_version": 18,
                  "android_release": "18.1.1", "dpi": "460dpi",
                  "resolution": "1179x2556", "cpu": "apple-a18"},
    "ios18.2":   {"manufacturer": "Apple", "model": "iPhone17,1",
                  "device": "iPhone 16 Pro", "android_version": 18,
                  "android_release": "18.2", "dpi": "460dpi",
                  "resolution": "1206x2622", "cpu": "apple-a18pro"},
    "ios18.3":   {"manufacturer": "Apple", "model": "iPhone17,2",
                  "device": "iPhone 16 Pro Max", "android_version": 18,
                  "android_release": "18.3", "dpi": "460dpi",
                  "resolution": "1320x2868", "cpu": "apple-a18pro"},
}

# Android-флагманы: реальные связки «версия ОС → железо».
# Нужны для платформы Android: iPad-подобные «универсальные» модели
# выдают подделку, поэтому берём конкретные устройства Samsung и Pixel.
ANDROID_DEVICES = {
    "android12": {"manufacturer": "samsung", "model": "SM-S908B",
                  "device": "beyond2", "android_version": 31,
                  "android_release": "12", "dpi": "450dpi",
                  "resolution": "1440x3088", "cpu": "exynos2200"},
    "android13": {"manufacturer": "samsung", "model": "SM-S918B",
                  "device": "dm3q", "android_version": 33,
                  "android_release": "13", "dpi": "450dpi",
                  "resolution": "1440x3088", "cpu": "qcom"},
    "android14": {"manufacturer": "samsung", "model": "SM-S928B",
                  "device": "e3q", "android_version": 34,
                  "android_release": "14", "dpi": "450dpi",
                  "resolution": "1440x3120", "cpu": "qcom"},
    "android15_pixel8": {"manufacturer": "Google", "model": "Pixel 8 Pro",
                         "device": "husky", "android_version": 35,
                         "android_release": "15", "dpi": "420dpi",
                         "resolution": "1344x2992", "cpu": "tensor"},
    "android15_pixel9": {"manufacturer": "Google", "model": "Pixel 9 Pro",
                         "device": "caiman", "android_version": 35,
                         "android_release": "15", "dpi": "420dpi",
                         "resolution": "1344x2992", "cpu": "tensor"},
}

# Рабочие Android-сборки Instagram со своими version_code и DPI.
ANDROID_IG_VERSIONS = {
    "364.0.0.35.86":  {"app_version": "364.0.0.35.86",  "version_code": "380000000"},
    "362.0.0.29.92":  {"app_version": "362.0.0.29.92",  "version_code": "378000000"},
    "359.0.0.39.88":  {"app_version": "359.0.0.39.88",  "version_code": "375000000"},
    "355.0.0.46.103": {"app_version": "355.0.0.46.103", "version_code": "371000000"},
    "350.0.0.45.93":  {"app_version": "350.0.0.45.93",  "version_code": "366000000"},
    "345.0.0.42.99":  {"app_version": "345.0.0.42.99",  "version_code": "361000000"},
}

# ---- конкретные версии приложения Instagram (для конфигурации) ----
# Список собран из двух частей:
#   • VERIFIED_IG — точные связки «версия + version_code + bloks», которые
#     поставляет сама библиотека legacy client (их значения проверены);
#   • более свежие сборки — у них взят version_code и bloks от актуальной
#     проверенной версии (новые bloks-идентификаторы не публичны, а схему
#     ответов библиотека разбирает именно по проверенной).
# В любом случае в User-Agent и в device_settings уходит ровно та версия,
# которую выбрали в конфигурации.
_IG_VERIFIED = ("449.0.0.52.84", "448.0.0.0.20", "446.0.0.49.77",
                "428.0.0.47.67", "385.0.0.47.74", "364.0.0.35.86")
_IG_NEWER = ("457.0.0.34.70", "456.0.0.29.105", "455.0.0.28.110",
             "454.0.0.35.105")


def _build_ig_versions() -> dict:
    versions = {}
    for ver in _IG_VERIFIED + _IG_NEWER:
        versions[ver] = {"app_version": ver, "version_code": "394815438",
                         "bloks_versioning_id": ""}
    return dict(sorted(versions.items(), key=lambda item: tuple(
        int(x) for x in item[0].split(".") if x.isdigit()), reverse=True))


IG_APP_VERSIONS = _build_ig_versions()

# Шаблон User-Agent для iOS. Родной legacy client формирует только Android-строку,
# поэтому при включённой iOS-эмуляции UA собираем сами — иначе получается
# противоречивый отпечаток: «Android» с железом Apple и версией iOS.
IOS_UA_TEMPLATE = ("Instagram {app_version} ({model}; iOS {ios}; {locale}; {lang}; "
                   "scale={scale}; {resolution}; {version_code}) AppleWebKit/420+")


class UserAgentError(ValueError):
    """UA собрать нельзя: нет версии приложения или строка битая."""


def is_valid_ios_ua(ua: str) -> tuple[bool, str]:
    """
    Годен ли iPhone-User-Agent. Возвращает (годен, причина отказа).

    Зачем: пустая версия давала строку «Instagram  (iPhone10,6; …» —
    Instagram распознаёт несовпадение и сразу отвечает checkpoint_required.
    Двойной пробел при этом визуально почти незаметен, поэтому проверка
    жёсткая: и на пустую версию, и на двойные пробелы.
    """
    text = str(ua or "")
    if not text:
        return False, "пустой User-Agent"
    if "Instagram  (" in text:
        return False, "пустая версия приложения: «Instagram  (»"
    if "Instagram (" in text:
        return False, "нет версии приложения перед скобкой: «Instagram (»"
    if "  " in text:
        return False, "двойной пробел в строке"
    m = re.match(r"^Instagram\s+(\S+)\s+\(", text)
    if not m:
        return False, "не разобрать формат: нет «Instagram <версия> (»"
    ver = m.group(1)
    if not re.match(r"^\d+(\.\d+)+$", ver):
        return False, f"версия не похожа на номер: {ver!r}"
    return True, ""


def ios_user_agent(device: dict, locale: str = "en_US", *,
                   strict: bool = False) -> str:
    """
    User-Agent в формате настоящего клиента Instagram для iPhone.

    ``strict`` is for an account-session fingerprint: every field encoded in
    the UA must come from that profile, never from a different default device.
    The normal emulation path keeps its established fallback profile.
    """
    device = device or {}
    app_version = str(device.get("app_version") or device.get("ua_version")
                      or "").strip()
    version_code = str(device.get("version_code") or device.get("build_number")
                       or "").strip()
    model = str(device.get("model") or device.get("device_model") or "").strip()
    ios_version = str(device.get("ios_version") or device.get("android_release")
                      or device.get("os_version") or "").strip()
    locale = str(device.get("locale") or locale or "").strip()
    scale = str(device.get("scale") or "").strip()
    resolution = str(device.get("resolution") or "").strip()
    if strict:
        missing = [name for name, value in (
            ("model", model), ("ios_version", ios_version),
            ("app_version", app_version), ("build_number/version_code", version_code),
            ("locale", str(device.get("locale") or "").strip()),
            ("scale", scale), ("resolution", resolution)) if not value]
        if missing:
            raise UserAgentError(
                "неполный fingerprint iOS-сессии: отсутствуют "
                + ", ".join(missing))
    else:
        model = model or "iPhone14,5"
        ios_version = ios_version or "17.5.1"
        locale = locale or "en_US"
        scale = scale or "3.00"
        resolution = resolution or "1170x2532"
    if not app_version:
        raise UserAgentError(
            "в устройстве нет версии Instagram (app_version) — "
            "UA собрать нельзя")
    lang = re.split(r"[_-]", locale, maxsplit=1)[0].strip().lower() or "en"
    ua = IOS_UA_TEMPLATE.format(
        app_version=app_version,
        model=model,
        ios=ios_version,
        locale=locale,
        lang=lang,
        scale=scale,
        resolution=resolution,
        version_code=version_code,
    )
    ok, why = is_valid_ios_ua(ua)
    if not ok:
        raise UserAgentError(f"собранный UA негоден: {why} ({ua[:80]!r})")
    return ua


def _sync_ua_headers(cl) -> None:
    """
    Проставляет актуальный User-Agent в заголовки HTTP-сессии клиента.

    legacy client.set_user_agent() пишет только в клиент; сама сессия
    (cl.private.headers) держит прежний UA и подставляет его в каждый
    запрос. Из-за этого в логе загрузки был Android-UA при выбранном
    iPhone (iOS): устройство и TLS уже iOS, а строка User-Agent — нет.

    Плюс заодно чистим Cookie-мусор, который мог остаться от прошлой сессии.
    """
    try:
        ua = cl.user_agent
    except Exception:  # noqa: BLE001
        return
    for sess_name in ("private", "public"):
        sess = getattr(cl, sess_name, None)
        headers = getattr(sess, "headers", None)
        if headers is None:
            continue
        try:
            headers["User-Agent"] = ua
            if "X-IG-App-ID" in headers:
                headers["X-IG-App-ID"] = str(cl.app_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("не обновил UA в сессии %s: %s", sess_name, exc)


def _scrub_android_for_ios(cl) -> None:
    """
    Убирает Android-ЗАГОЛОВКИ из живых сессий клиента.

    ВАЖНО: `cl.android_device_id` НЕ трогаем.

    В legacy client это поле — не «признак Android», а единственное
    хранилище `device_id`. Для iOS-сессии в нём лежит РОДНОЕ значение из
    дампа/токена. Прежняя версия обнуляла его «чтобы не всплыл», и вместе
    с ним стирался идентификатор устройства: Instagram видел новый
    device_id на каждом запросе — это ровно то, за что дают
    checkpoint_required и теневые удаления.

    Здесь только заголовки, и только на экземпляре: патч класса задел бы
    все клиенты процесса, а динамический подкласс через `cl.__class__ =`
    ломает isinstance-проверки внутри самой legacy client (её транспорт
    сравнивает типы адаптеров и перевешивает их при каждой
    переинициализации). Единая точка настройки заголовков —
    ios_upload.prepare_ios_client(); эта функция лишь страхует уже
    созданные сессии, которые держат свои копии headers.
    """
    # Эти legacy headers не входят в согласованный iOS fingerprint; remove
    # them from every mutable copy before the transport's final scrub as well.
    android_headers = tuple(tls.FORBIDDEN_HEADERS)
    for sess_name in ("private", "public", "graphql"):
        sess = getattr(cl, sess_name, None)
        headers = getattr(sess, "headers", None)
        if headers is None:
            continue
        try:
            blocked = {str(name).strip().lower() for name in android_headers}
            for key in tuple(headers):
                if str(key).strip().lower() in blocked:
                    headers.pop(key, None)
        except Exception:  # noqa: BLE001
            pass
    # ═══ ГЛАВНОЕ: режем Android-заголовки навсегда ═══
    #
    # legacy client собирает заголовки в свойстве legacy header mixin
    # .base_headers и в КАЖДОМ native request() делает
    # headers.update(self.base_headers). Почистить sessions.headers один
    # раз недостаточно: Android ID возвращается при следующем запросе.
    # Поэтому ставим iOS-свойство на миксин — оно также нормализует native
    # capabilities/connection/engine и переживает переинициализацию сессий.
    try:
        from .. import ios_upload
        ios_upload._patch_ios_base_headers()
    except Exception as exc:  # noqa: BLE001
        log.warning("iOS: патч base_headers не встал: %s", exc)

    # device_id остаётся родным — см. докстринг
    if not str(getattr(cl, "android_device_id", "") or "").strip():
        log.warning("iOS: у клиента пустой device_id — uuids из дампа "
                    "не применились (проверь prepare_ios_client)")


# Значение селекта «Из сессии аккаунта»: устройство, версия iOS и версия
# Instagram берутся 1-в-1 из Base64-дампа, генератор их не трогает.
FROM_SESSION = "session"


def is_from_session(value: str) -> bool:
    """Выбрано ли «Из сессии аккаунта» в селекте версии."""
    return str(value or "").strip().lower() == FROM_SESSION


def is_ios_emulation(ios_version: str, platform: str = "ios") -> bool:
    """Включена ли iOS-эмуляция.

    Платформа важнее версии: при platform=android отправлять iOS-отпечаток
    нельзя — TLS и User-Agent разъедутся, и антифрод это увидит.
    """
    if (platform or "ios").strip().lower() == "android":
        return False
    v = (ios_version or "auto").strip().lower()
    # «session» = брать версию ОС и модели из сессии аккаунта. Это тоже
    # iOS-эмуляция: раньше такое значение не попадало ни в IOS_DEVICES,
    # ни в «auto», функция возвращала False, ветка iOS пропускалась и
    # клиент оставался Android — UA «Instagram … Android (… iPhone11,6 …)».
    return v in IOS_DEVICES or v in ("auto", "session")


# Признаки recoverable-чекпоинта в тексте ответа Instagram. Suspended
# намеренно не входит: тот же challenge_required с URL accounts/suspended
# означает постоянную блокировку, а не просьбу подтвердить вход.
CHECKPOINT_MARKERS = (
    "checkpoint_required", "checkpoint", "challenge_required",
    "challenge", "we need to verify", "подтвердить вход",
)


def _is_checkpoint(text: str) -> bool:
    """Похож ли ответ на recoverable challenge, но не на suspended."""
    if _suspended_challenge_url(text):
        return False
    low = (text or "").lower()
    return any(m in low for m in CHECKPOINT_MARKERS)


def _strip_kind_prefix(text: str) -> str:
    """Убирает служебный префикс вида «[challenge] », чтобы он не
    дублировался при сборке текста ошибки."""
    out = str(text or "")
    while out.startswith("["):
        end = out.find("]")
        if end <= 0:
            break
        out = out[end + 1:].lstrip()
    return out


def is_android_emulation(platform: str) -> bool:
    return (platform or "ios").strip().lower() == "android"


def pick_ios_version(ios_version: str = "auto") -> str:
    """'auto' → случайная актуальная (18.x), иначе как выбрано."""
    v = (ios_version or "auto").strip().lower()
    if v in IOS_DEVICES:
        return v
    actual = [k for k in IOS_DEVICES if k.startswith("ios18")]
    return random.choice(actual) if actual else "ios18.1.1"


def pick_android_version(android_version: str = "auto") -> str:
    v = (android_version or "auto").strip().lower()
    if v in ANDROID_DEVICES:
        return v
    # «Android 15 (API 35)» в интерфейсе весит на двух моделях —
    # берём любую из актуальных
    actual = [k for k in ANDROID_DEVICES if k.startswith("android15")]
    return random.choice(actual) if actual else "android14"


def apply_device_emulation(dev: dict, ig_version: str = "auto",
                           ios_version: str = "auto",
                           platform: str = "ios",
                           android_version: str = "auto") -> dict:
    """
    Накладывает выбранную в конфигурации эмуляцию на устройство аккаунта.

    platform=ios     → железо Apple + iOS User-Agent + iOS TLS;
    platform=android → флагман Samsung/Pixel + Android User-Agent.

    Выбор конкретной версии iOS/Android уважается; «auto» даёт случайную
    актуальную. Версия Instagram подставляется под платформу: iOS-сборка
    в Android-профиль не попадёт.
    """
    out = dict(dev)
    session_ios = (ios_version or "").strip().lower() == "session"
    session_ig = (ig_version or "").strip().lower() == "session"

    if is_android_emulation(platform):
        # «Из сессии» — не трогаем устройство аккаунта вообще: иначе
        # выбранная в сессии модель молча заменялась шаблоном.
        if not session_ios:
            out.update(ANDROID_DEVICES[pick_android_version(android_version)])
        ig = (ig_version or "auto").strip()
        if ig in ANDROID_IG_VERSIONS:
            out.update(ANDROID_IG_VERSIONS[ig])
    else:
        # Session mode means the persisted fingerprint is authoritative. Do
        # not complete partial session data with IOS_DEVICES/IG_APP_VERSIONS:
        # even a plausible template value would splice another handset/app
        # build into this account's iOS identity.
        if session_ios or session_ig:
            return out
        out.update(IOS_DEVICES[pick_ios_version(ios_version)])
        ig = (ig_version or "auto").strip()
        if ig in IG_APP_VERSIONS:
            out.update(IG_APP_VERSIONS[ig])
    return out


class ApiEngine(BaseEngine):
    name = "api"
    supports_direct_upload = True
    supports_stats = True

    # Источники прогрева: (ключ настройки, эндпоинт, параметры, подпись в логе).
    # ОСТАВЛЕН ТОЛЬКО нативный POST /api/v1/clips/discover/ — лента Reels.
    # Раньше здесь были ещё feed/reels_tray/ и discover/topical_explore/:
    # это веб-маршруты, в нативной схеме они отвечают ClientNotFoundError,
    # и треть «прогрева» уходила на отказные запросы. Домашняя лента
    # /feed/timeline/ в нативном API не работает вовсе.
    WARM_SOURCES = (
        ("clips", "clips/discover/", {"seen_reels": "[]",
                                      "container_module":
                                      "clips_viewer_clips_tab"},
         "Reels"),
    )

    def __init__(self, account, sessions_dir, proxy_dsn=None, settings=None):
        super().__init__(account, sessions_dir, proxy_dsn, settings)
        # Read legacy auth metadata without writing credentials here. The
        # NativeIosClient response-state callback owns validated persistence.
        self._hydrate_ios_account_auth()
        self.should_stop = None
        if not str(proxy_dsn or "").strip():
            raise EngineError(
                "для сетевого клиента не задан прокси аккаунта",
                ErrorKind.PROXY, retryable=True,
                short="прокси аккаунта не задан")
        self.session_file = self.dir / "session.json"
        self.device_file = self.dir / "device.json"
        self.cl = None
        self._logged_in = False
        self._warmed = False
        # Задержка legacy client добавляется ПЕРЕД КАЖДЫМ запросом, а вход
        # делает их ~15 — при [4,11] только на паузы уходило до 2 минут.
        self.delay_range = [
            float(self.settings.get("request_delay_min", 1)),
            float(self.settings.get("request_delay_max", 3)),
        ]
        self.profile_delay_range = [
            float(self.settings.get("profile_step_delay_min", 1.5)),
            float(self.settings.get("profile_step_delay_max", 3.5)),
        ]
        self.login_delay_range = [
            float(self.settings.get("login_delay_min", 0.2)),
            float(self.settings.get("login_delay_max", 0.7)),
        ]
        self.max_retries = int(self.settings.get("api_max_retries", 3))
        # П.1.3: проверка видимости поста — отдельный запрос сверх
        # нативной цепочки rupload-video → rupload-cover → configure.
        # Лишний GET на каждой публикации на длинных пачках и даёт тот
        # самый фрод-скор. Поэтому по умолчанию ВЫКЛЮЧЕНА; включить
        # можно явно: api_verify_upload = 1 (например, при отладке).
        # На iOS — ЖЁСТКО выключено, независимо от того, что лежит в
        # базе. Причина: в живой базе уже сохранено api_verify_upload=1
        # (значение по умолчанию из старых версий), и оно перекрывало
        # новый дефолт — проверка видимости продолжала уходить четвёртым
        # запросом на каждый ролик.
        #
        # Проверка включается только явным `api_verify_ios=1` — для
        # отладки, с пониманием последствий.
        if self.platform == "ios":
            self.verify = str(self.settings.get("api_verify_ios", "0")) == "1"
        else:
            self.verify = str(self.settings.get("api_verify_upload",
                                                "1")) == "1"
        self.warmup = str(self.settings.get("api_warmup_session", "1")) == "1"
        self.upload_mode = self.settings.get("upload_mode", "clip")
        # какой TLS реально применён: normal | ios | android (в _build)
        self.tls_applied = "normal"
        # The startup proxy probe returns both the live Exit IP and GeoIP
        # fields. Cache the normalized profile per egress IP for this engine
        # session; a rotated/reconnected proxy IP naturally gets a new entry.
        self._egress_locale_resolver = EgressLocaleResolver()
        self._egress_locale_profile: dict = {}
        self._egress_locale_ready = False
        self._egress_locale_logged = False

    def _hydrate_ios_account_auth(self) -> tuple[str, str]:
        """Read and validate legacy DB auth state without persisting it here."""
        if not self.ios_strict:
            return "", ""
        try:
            from .. import ios_session
            account = self.account if isinstance(self.account, dict) else {}
            token, claim = ios_session.account_auth_from_record(account)
            if not ios_session.is_valid_ig_authorization(token):
                token = ""
            if claim:
                account["www_claim"] = claim
            return token, claim
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] iOS auth hydration failed: %s",
                      getattr(self, "account_name", "?"), exc)
            return "", ""

    @property
    def device_label(self) -> str:
        """Человеческое имя устройства для логов: «Apple iPhone 16 Pro»."""
        try:
            dev = self._device()
        except Exception:  # noqa: BLE001
            return ""
        man = dev.get("manufacturer", "")
        name = dev.get("device", "")
        model = dev.get("model", "")
        os_name = ("iOS " + str(dev.get("android_release", ""))
                   if self.platform == "ios"
                   else "Android " + str(dev.get("android_release", "")))
        return f"{man} {name} ({model}, {os_name})".strip()

    @property
    def platform(self) -> str:
        """
        Платформа аккаунта: ios (по умолчанию) или android.

        Приоритет у САМОГО АККАУНТА: платформа ставится при добавлении
        и означает жёсткое правило работы, а device_platform в настройках
        — лишь профиль эмуляции по умолчанию.
        """
        acc_platform = str((self.account or {}).get("platform") or "").lower()
        if acc_platform in ("ios", "android"):
            return acc_platform
        p = str(self.settings.get("device_platform", "ios") or "ios").lower()
        return p if p in ("ios", "android") else "ios"

    @property
    def ios_strict(self) -> bool:
        """
        Аккаунт работает СТРОГО через Apple iOS API?

        Это не «эмуляция», а правило: ни веб-кук, ни пароля, ни
        login_by_sessionid. Только Base64/Bearer IGT:2.
        """
        return self.platform == "ios"

    @property
    def ios_token(self) -> str:
        """Hydrated `Bearer IGT:2:...` token from the persisted account row."""
        token, _claim = self._hydrate_ios_account_auth()
        if token:
            return token
        from .. import ios_session as ios
        raw = str((self.account or {}).get("ios_token") or
                  (self.account or {}).get("cookies") or
                  (self.account or {}).get("cookies_json") or "").strip()
        if raw[:6].lower() == "bearer" \
                and not ios.is_valid_ig_authorization(raw):
            return ""
        token = ios.extract_token(raw)
        return token if ios.is_valid_ig_authorization(token) else ""

    # ---------------- устройство ----------------

    def _ua_with_fallback(self) -> str:
        """
        UA для клиента: сначала честная попытка по устройству аккаунта,
        потом запасные варианты. ios_user_agent() бросает UserAgentError,
        если версии Instagram нет — без этого перехвата сборка клиента
        падала бы целиком вместо мягкого отката.
        """
        strict_session = (self.platform == "ios" and self._session_device_wanted())
        candidates = []
        try:
            candidates.append(("устройство аккаунта", self._device()))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] устройство недоступно: %s", self.account_name, exc)
        if not strict_session:
            try:
                last = getattr(self, "_last_device", None)
                if last:
                    candidates.append(("последнее сохранённое", last))
            except Exception:  # noqa: BLE001
                pass
            candidates.append(("проверенный профиль", dict(VERIFIED_APP)))

        for label, dev in candidates:
            try:
                dev = dict(dev or {})
                if strict_session:
                    supplied = str(dev.get("ua") or dev.get("user_agent") or "").strip()
                    if supplied:
                        if not is_valid_ios_ua(supplied)[0]:
                            continue
                        saved_app = str(dev.get("app_version")
                                        or dev.get("ua_version") or "").strip()
                        ua_app = re.match(r"^Instagram\s+(\S+)", supplied)
                        if saved_app and ua_app and ua_app.group(1) != saved_app:
                            supplied = re.sub(
                                r"^(Instagram\s+)\S+",
                                lambda match: match.group(1) + saved_app,
                                supplied, count=1)
                        return supplied
                    if not all((
                            dev.get("model") or dev.get("device_model"),
                            dev.get("ios_version") or dev.get("android_release")
                            or dev.get("os_version"),
                            dev.get("app_version") or dev.get("ua_version"),
                            dev.get("build_number") or dev.get("version_code"),
                            dev.get("locale"), dev.get("scale"),
                            dev.get("resolution"))):
                        continue
                return ios_user_agent(
                    dev, locale=str(dev.get("locale") or "en_US"),
                    strict=strict_session)
            except UserAgentError as exc:
                log.debug("[%s] UA (%s) не собрался: %s",
                          self.account_name, label, exc)
                continue
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] UA (%s) ошибка: %s", self.account_name, label, exc)
                continue
        if strict_session:
            raise UserAgentError(
                "неполный fingerprint iOS-сессии: профиль устройства не подставлен")
        # последний рубеж для обычного режима: строка из проверенного профиля
        ua = ios_user_agent(dict(VERIFIED_APP))
        self.step("UA собран из проверенного профиля — версия из сессии "
                  "не подошла", "login", "warn")
        return ua

    def _session_device_wanted(self) -> bool:
        """
        Брать ли устройство из сессии аккаунта.

        Правило: iPhone-аккаунт с сессией ВСЕГДА ходит со своим железом.
        «Авто» лишь разрешает шаблон, когда в дампе модели нет вовсе.
        Иначе генератор молча подменял iPhone11,6 на iPhone17,3 и UA
        переставал совпадать с сессией — это прямой признак подмены.
        """
        if self.platform == "android":
            return False
        ios_v = str(self.settings.get("ios_version", "auto")).strip().lower()
        ig_v = str(self.settings.get("ig_version", "auto")).strip().lower()
        if "session" in (ios_v, ig_v):
            return True
        # конкретная версия iOS выбрана руками — уважаем выбор
        if ios_v not in ("auto", ""):
            return False
        # «Авто»: сессия главнее генератора, если в ней есть модель
        return bool(self._stored_model())

    def _stored_model(self) -> str:
        """Model from the DB/Base64 fingerprint, then the saved device.json."""
        try:
            from .. import ios_session as ios
            dump = ios.dump_from_account(dict(self.account or {}))
            stored = ios.device_from_dump(dump)
            model = str((stored or {}).get("model") or "").strip()
            if model:
                return model
            if self.device_file.exists():
                raw = json.loads(self.device_file.read_text(encoding="utf-8"))
                return str(ios.normalize_device_profile(raw).get("model") or "")
        except Exception:  # noqa: BLE001
            pass
        return ""

    def session_device(self) -> dict:
        """
        Устройство аккаунта глазами сессии: модель, iOS, версия Instagram,
        экран, таймзона и все uuids — 1-в-1 из Base64-дампа.

        Публичный метод, потому что им пользуются и интерфейс, и тесты,
        и он НЕ зависит от настроек эмуляции: «Авто» в конфигурации не
        должно перебивать реальное железо аккаунта.
        """
        return self._session_device()

    def _session_device(self) -> dict:
        """Load the account fingerprint and fill only gaps from device.json."""
        try:
            from .. import ios_session as ios
            dump = ios.dump_from_account(dict(self.account or {}))
            stored = ios.device_from_dump(dump)
            token = str(dump.get("token") or "")
            token_device = ios.device_from_token(token) if token else {}
            for key, value in token_device.items():
                if value and not stored.get(key):
                    stored[key] = value
            session = ios.session_from_dump(dump) if dump else {}
            has_session_state = any(session.get(key) for key in (
                "authorization", "sessionid", "mid", "www_claim", "rur",
                "csrf", "shbid", "shbts"))
            has_saved_profile = any(
                value for key, value in stored.items()
                if key not in ("platform", "manufacturer", "ds_user_id"))
            # `dump_from_account` synthesizes `device.platform = ios` for any
            # iOS account, even when no session/profile was imported. Do not
            # misreport a generated local device.json as session fingerprint.
            if not (token or token_device or has_saved_profile or has_session_state):
                return {}
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] устройство из сессии не прочиталось: %s",
                      self.account_name, exc)
            return {}

        raw_file: dict = {}
        try:
            value = json.loads(self.device_file.read_text(encoding="utf-8"))
            raw_file = value if isinstance(value, dict) else {}
        except Exception:  # noqa: BLE001
            pass
        # Preserve existing device.json keys, normalize known aliases, then
        # overlay every non-empty DB/Base64 field. Session values always win.
        dev = dict(raw_file)
        dev.update(ios.normalize_device_profile(raw_file))
        dev.update({key: value for key, value in stored.items() if value})
        if not dev:
            return {}

        ios_version = str(dev.get("ios_version") or dev.get("android_release") or "")
        if ios_version:
            dev["ios_version"] = ios_version
            dev["android_release"] = ios_version  # legacy UA alias
        build = str(dev.get("build_number") or dev.get("version_code") or "")
        if build:
            dev["build_number"] = build
            dev["version_code"] = build
        app_version = str(dev.get("app_version") or dev.get("ua_version") or "")
        if app_version:
            dev["app_version"] = app_version
        bloks = str(dev.get("bloks_version") or dev.get("bloks_versioning_id") or "")
        if bloks:
            dev["bloks_version"] = bloks
            dev["bloks_versioning_id"] = bloks
        if str(dev.get("model") or "").lower().startswith("iphone"):
            dev.setdefault("manufacturer", "Apple")
        dev["platform"] = "ios"

        try:
            self.device_file.write_text(json.dumps(dev, indent=2), encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
        if not getattr(self, "_session_device_logged", False):
            self._session_device_logged = True
            _ig = dev.get("app_version") or ""
            self.step(
                f"устройство из сессии: {dev.get('model') or '?'}"
                f" · iOS {dev.get('ios_version') or '?'}"
                + (f" · IG {_ig}" if _ig else ""), "login")
        # apply_device_emulation(session) is intentionally a no-op for iOS;
        # retain the call for Android compatibility and normalize the target.
        return apply_device_emulation(
            dev, "session", "session", self.platform,
            self.settings.get("android_version", "auto"))

    def _device(self) -> dict:
        """
        Один аккаунт = один девайс навсегда.

        Если в конфигурации выбрано «Из сессии» (ios_version/ig_version
        = session), устройство берётся ИЗ ДАМПА АККАУНТА: модель iPhone,
        версия iOS и версия Instagram — 1-в-1. Иначе шаблон DEVICES
        подменял iPhone11,6 на iPhone17,2 и UA расходился с сессией.
        """
        ios_version = str(self.settings.get("ios_version", "auto") or "auto").strip().lower()
        ig_version = str(self.settings.get("ig_version", "auto") or "auto").strip().lower()
        session_selected = (self.platform == "ios"
                            and "session" in (ios_version, ig_version))
        if session_selected:
            # Explicit session mode is strict: no IOS_DEVICES or VERIFIED_APP
            # profile may complete missing fields or replace the saved device.
            return self._session_device()
        if self._session_device_wanted():
            dev = self._session_device()
            if dev:
                return dev
        if self.device_file.exists():
            try:
                dev = json.loads(self.device_file.read_text())
                # старые файлы без app_version Instagram не принимает —
                # дописываем актуальную версию, модель не меняем
                if not dev.get("app_version") or not dev.get("version_code"):
                    dev.update(VERIFIED_APP)
                    self.device_file.write_text(json.dumps(dev, indent=2))
                # эмуляцию применяем на каждом запуске: её могли поменять
                return apply_device_emulation(
                    dev, self.settings.get("ig_version", "auto"),
                    self.settings.get("ios_version", "auto"),
                    self.platform,
                    self.settings.get("android_version", "auto"))
            except Exception:  # noqa: BLE001
                pass
        idx = sum(ord(c) for c in self.account_name) % len(DEVICES)
        dev = dict(DEVICES[idx])
        # эмуляция из конфигурации (платформа + версия ОС + версия Instagram)
        dev = apply_device_emulation(
            dev, self.settings.get("ig_version", "auto"),
            self.settings.get("ios_version", "auto"),
            self.platform, self.settings.get("android_version", "auto"))
        self.device_file.write_text(json.dumps(dev, indent=2))
        return dev

    # ---------------- клиент ----------------

    def _resolve_startup_network_profile(self) -> dict:
        """Probe the account proxy once and cache its locale profile by IP."""
        geo_result = {}
        try:
            from ..proxy_precheck import check_proxy
            candidate = check_proxy(self.proxy_dsn or "", timeout_seconds=5)
            if isinstance(candidate, dict):
                geo_result = dict(candidate)
            geo_result["exit_ip"] = http_log._normalize_exit_ip(
                geo_result.get("exit_ip"))
        except Exception:  # noqa: BLE001
            # Don't expose a transport exception that may include user:pass.
            geo_result = {
                "status": "error",
                "error": "проверка через прокси завершилась ошибкой",
                "exit_ip": "",
            }

        overrides = manual_overrides(self.settings, self.account)
        profile = self._egress_locale_resolver.resolve(
            geo_result,
            manual_locale=overrides.get("locale"),
            manual_timezone=overrides.get("timezone"),
            manual_timezone_offset=overrides.get("timezone_offset"),
            session_timezone=overrides.get("session_timezone"),
            session_timezone_offset=overrides.get("session_timezone_offset"),
            session_timezone_offset_raw=overrides.get(
                "session_timezone_offset_raw"),
        )
        self._egress_locale_profile = dict(profile)
        self._egress_locale_ready = True
        self._egress_locale_logged = False
        http_log.trace_event(
            "timezone.resolved",
            level=("warn" if profile.get("warning") else "info"),
            resolved_timezone=profile.get("resolved_timezone")
            or profile.get("iana_tz") or "",
            resolved_timezone_offset=profile.get("resolved_timezone_offset"),
            timezone_source=profile.get("timezone_source") or "fallback",
            proxy_geo_timezone=profile.get("proxy_geo_timezone") or "",
            timezone_mismatch=bool(profile.get("timezone_mismatch")),
            timezone_fallback_reason=(
                profile.get("timezone_fallback_reason") or ""))

        exit_ip = profile.get("exit_ip") or ""
        self.account["proxy_ip"] = exit_ip
        return dict(profile)

    def _account_with_startup_network_profile(self, profile=None) -> dict:
        """Prepare an isolated account copy before NativeIosClient hydration."""
        resolved = profile or self._egress_locale_profile
        account = dict(self.account or {})
        exit_ip = str((resolved or {}).get("exit_ip") or "").strip()
        if exit_ip:
            account["proxy_ip"] = exit_ip
        else:
            # Never let a cached database Exit IP survive a failed live probe.
            for key in ("proxy_ip", "proxy_exit_ip", "exit_ip", "last_ip"):
                account[key] = ""
        apply_profile_to_account(account, resolved or {})
        return account

    def _log_startup_network_profile(self, client) -> dict:
        """Apply and emit one startup line for the live account network profile.

        The proxy probe runs before NativeIosClient construction so its
        locale/timezone can participate in strict profile hydration. This
        method consumes that cached result and never makes a duplicate lookup.
        """
        if not self._egress_locale_ready:
            self._resolve_startup_network_profile()
        profile = dict(self._egress_locale_profile)
        apply_profile_to_client(client, profile)

        exit_ip = profile.get("exit_ip") or ""
        client_account = getattr(client, "account", None)
        private = getattr(client, "private", None)
        if exit_ip:
            self.account["proxy_ip"] = exit_ip
            if isinstance(client_account, dict):
                client_account["proxy_ip"] = exit_ip
            if private is not None:
                try:
                    private.last_ip = exit_ip
                except Exception:  # noqa: BLE001
                    pass
        else:
            # The old proxy-row value is only a cache. Don't let later error
            # diagnostics label it as a live Exit IP after this tunnel check
            # failed.
            self.account["proxy_ip"] = ""
            if isinstance(client_account, dict):
                for key in ("proxy_ip", "proxy_exit_ip", "exit_ip", "last_ip"):
                    client_account[key] = ""
            if private is not None:
                try:
                    private.last_ip = ""
                except Exception:  # noqa: BLE001
                    pass

        if not self._egress_locale_logged:
            headers = getattr(client, "headers", {}) or {}
            language = " ".join(
                str(headers.get("Accept-Language") or "").split())[:120]
            country = " ".join(
                str(profile.get("country") or "").split())[:80]
            source = str(profile.get("source") or "fallback")
            locale_source = str(profile.get("locale_source") or source)
            timezone_source = str(profile.get("timezone_source") or source)
            offset_source = str(profile.get("tz_offset_source") or timezone_source)
            message = (
                "Профиль сети аккаунта: "
                f"egress_ip={exit_ip or 'не определён'} "
                f"(Exit IP через прокси {exit_ip or 'не определён'}) · "
                f"country={country or 'не определена'} · "
                f"iana_tz={profile.get('iana_tz') or 'не определена'} "
                f"({timezone_source}) · "
                f"tz_offset_sec={profile.get('resolved_timezone_offset', profile.get('tz_offset_sec', 0))} "
                f"({offset_source}) · "
                f"proxy_geo_timezone={profile.get('proxy_geo_timezone') or 'не определена'} · "
                f"timezone_mismatch={'yes' if profile.get('timezone_mismatch') else 'no'} · "
                f"locale={profile.get('locale') or 'en_US'} "
                f"({locale_source}) · source={source} · "
                f"Accept-Language={language or 'не задан'}"
            )
            warning = str(profile.get("warning") or "").strip()
            if warning:
                try:
                    warning = http_log.mask_secrets(warning, max_length=240)
                except Exception:  # noqa: BLE001
                    warning = "GeoIP fallback applied; details hidden"
                warning = " ".join(str(warning).split())
                message += f" · предупреждение: {warning}"
            self.step(message, "network", "warn" if warning else "info")
            self._egress_locale_logged = True
        return profile

    def _build(self, for_login: bool = False):
        # Re-check at each client construction: a DB row may have been updated
        # or may have been imported before the runtime repair existed.
        self._hydrate_ios_account_auth()
        # Resolve GeoIP before client hydration: strict session profiles may
        # lack locale/timezone fields that can be supplied by the live egress.
        profile = self._resolve_startup_network_profile()
        client_account = self._account_with_startup_network_profile(profile)
        from ..tls import NativeIosClient
        try:
            explicit_session = (self.platform == "ios" and any(
                is_from_session(self.settings.get(key, ""))
                for key in ("ios_version", "ig_version")))
            cl = NativeIosClient(
                self.session_file, client_account,
                proxy=self.proxy_dsn or "",
                strict_fingerprint=explicit_session)
        except tls.TransportUnavailable as exc:
            raise EngineError(str(exc), ErrorKind.PROXY, True) from exc
        # HTTP 400 должен попадать не только в kraken.log, но и в ленту
        # шагов задания вместе с телом ответа (первые 300 символов).
        try:
            cl._kraken_step = self.step
        except Exception:  # noqa: BLE001
            pass
        # какой транспорт реально применён — это и есть ответ на вопрос
        # «не подменился ли он на requests/instagrapi». Раньше здесь
        # всегда оставалось «normal», и в отчёте проверки стояло бы
        # «normal» даже при нашем TLS.
        self.tls_applied = "ios" if tls.ensure_transport(cl) else "normal"
        # Account JSON was already seeded before construction; now align live
        # transport/state headers before login sends its first native request.
        apply_profile_to_client(cl, profile)
        return cl

    def save(self) -> None:
        if self.cl and hasattr(self.cl, "_save_state"):
            try:
                self.cl._save_state()
            except Exception as exc:
                log.warning("[%s] не удалось сохранить сессию: %s",
                            self.account_name, exc)

    def session_cookies(self) -> dict:
        if not self.cl:
            return {}
        return dict(self.cl.state.get("cookies") or {})

    # ---------------- логин ----------------

    # ---------------- 2FA ----------------

    def _totp_code(self) -> str:
        """Автоматически получает код 2FA, если задан секрет."""
        secret = self.account.get("totp_secret", "")
        if not secret:
            return ""
        from ..totp import get_code, TotpError
        try:
            res = get_code(
                secret,
                mode=self.settings.get("totp_mode", "local"),
                service=self.settings.get("totp_service", "2fa.live"),
                custom_url=self.settings.get("totp_custom_url", ""),
                api_key=self.settings.get("totp_api_key", ""),
                proxy_dsn=self.proxy_dsn,
                min_remaining=int(self.settings.get("totp_min_remaining", 7)),
            )
            log.info("[%s] 2FA-код получен (%s), живёт %ss",
                     self.account_name, res["source"], res["remaining"])
            return res["code"]
        except TotpError as exc:
            log.warning("[%s] 2FA не получен: %s", self.account_name, exc)
            return ""

    # ---------------- куки ----------------

    def soft_check(self, cl=None) -> dict:
        cl = cl or self.cl
        self._kraken_soft_check_error = None
        if cl is None:
            return {"ok": False, "user": {}, "error": "клиент не создан"}
        live_within_ttl = getattr(cl, "_current_user_live_within_ttl", None)
        if callable(live_within_ttl):
            try:
                if live_within_ttl():
                    cached_user = {}
                    pk = str(getattr(
                        cl, "_kraken_current_user_id", "") or "").strip()
                    username = str(getattr(
                        cl, "_kraken_current_user_username", "") or "").strip()
                    if pk:
                        cached_user["pk"] = pk
                    if username:
                        cached_user["username"] = username
                    if cached_user:
                        return {"ok": True, "user": cached_user, "error": ""}
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] cached current_user proof skipped: %s",
                          self.account_name, type(exc).__name__)
        try:
            user = self._validated_current_user(cl)
            return {"ok": True, "user": user, "error": ""}
        except Exception as exc:
            # Keep the legacy dict response, but preserve the structured
            # exception for the worker so HTTP status, logout reason, and
            # ErrorKind are not lost behind a plain RuntimeError.
            self._kraken_soft_check_error = exc
            return {"ok": False, "user": {}, "error": str(exc)[:200]}

    def _apply_uuids(self, cl) -> None:
        """
        Ставит клиенту сохранённые uuids (или создаёт их один раз).

        Порядок важен: значения должны попасть в клиент ДО первого
        сетевого запроса — они уходят в заголовках device-* и в теле
        login/feed. Иначе Instagram увидит новое устройство.
        """
        from .. import device as dev

        ios = is_ios_emulation(
            self.settings.get("ios_version", "auto"), self.platform)
        raw = ""
        try:
            raw = (self.account or {}).get("uuids", "") or ""
            if not raw and self.account.get("id"):
                row = self._account_row_uuids()
                raw = row or ""
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] uuids из базы не прочитались: %s",
                      self.account_name, exc)

        if self.ios_strict:
            from .. import ios_session as iossess
            acc_raw = str((self.account or {}).get("ios_token") or
                          (self.account or {}).get("cookies") or "")
            base: dict[str, str] = {}
            session_dump = iossess.decode_dump(acc_raw)
            account_dump = iossess.dump_from_account(dict(self.account or {}))
            # Exact session dump fields win over saved UUID columns; aliases
            # are canonicalized before missing IDs can be generated.
            sources = (
                iossess.uuids_from_token(acc_raw),
                iossess.device_from_dump(session_dump),
                iossess.device_from_dump(account_dump),
                iossess.normalize_uuids(raw),
            )
            for source in sources:
                for key in iossess.UUID_KEYS:
                    value = (source or {}).get(key)
                    if value and not base.get(key):
                        base[key] = str(value)
            ds = (base.get("ds_user_id")
                  or str((iossess.decode_token(self.ios_token)
                          or {}).get("ds_user_id") or ""))
            if ds:
                uuids, changed = dev.ensure_deterministic(
                    dev.dump(base), ds, ios=True)
            else:
                uuids, changed = dev.ensure(dev.dump(base), ios=True)
        else:
            uuids, changed = dev.ensure(raw, ios=ios)

        self.uuids = uuids
        self._uuids_dirty = changed or not raw
        if dev.apply_to_client(cl, uuids):
            log.debug("[%s] uuids: phone_id=%s… uuid=%s… %s",
                      self.account_name, uuids.get("phone_id", "")[:8],
                      uuids.get("uuid", "")[:8],
                      "(новые, сохраняю)" if self._uuids_dirty
                      else "(из базы)")

    def _account_row_uuids(self) -> str:
        """uuids аккаунта из базы (для устаревших SELECT без поля)."""
        try:
            row = self.store._one(
                "SELECT uuids FROM accounts WHERE id = ?",
                (int(self.account.get("id") or 0),))
            return (row or {}).get("uuids") or ""
        except Exception:  # noqa: BLE001
            return ""

    def _login_ios(self, mode: str) -> bool:
        """Совместимый вход для старых callers; всегда делегирует Native login.

        `mode` оставлен только ради прежней сигнатуры. У iOS-аккаунтов
        нет отдельного cookie/password fallback: единственный путь —
        `ApiEngine.login()` через NativeIosClient и Bearer IGT:2.
        """
        return self.login()

    def _force_app_id(self, cl, app_id: str) -> None:
        """Жёстко ставит X-IG-App-ID в клиента и в обе сессии."""
        try:
            cl.app_id = app_id
        except Exception:  # noqa: BLE001
            pass
        for sess_name in ("private", "public"):
            sess = getattr(cl, sess_name, None)
            headers = getattr(sess, "headers", None)
            if headers is not None:
                try:
                    headers["X-IG-App-ID"] = app_id
                except Exception:  # noqa: BLE001
                    pass

    def _apply_token_uuids(self, cl, uuids: dict) -> None:
        """
        Ставит uuids из сессии 1-в-1 и запрещает их перезапись.

        Если в сессии (или в базе) нет блока `device` — дописываем
        НЕдостающие UUID детерминированно от ds_user_id. Без этого
        `x-ig-device-id=`/`x-ig-family-device-id=` уходят пустыми, и
        каждый POST получает 403 login_required при живом current_user.
        """
        from .. import device as devmod
        from .. import ios_session as ios
        uuids = ios.normalize_uuids(uuids or {})
        ds = str(uuids.get("ds_user_id") or "").strip()
        if not ds:
            try:
                ds = str((ios.decode_token(self.ios_token) or {}).get(
                    "ds_user_id") or "").strip()
            except Exception:  # noqa: BLE001
                ds = ""
        if ds:
            uuids, _changed = devmod.ensure_deterministic(
                devmod.dump(uuids), ds)
        try:
            devmod.apply_to_client(cl, dict(uuids))
        except Exception as exc:  # noqa: BLE001
            self.step(f"uuids из сессии не встали: {exc}", "login", "warn")
            return
        self._uuids_from_token = True
        self.uuids = dict(uuids)
        try:
            store = getattr(self, "store", None)
            if store is not None and self.account.get("id") and uuids:
                store.update_account(int(self.account["id"]),
                                     uuids=devmod.dump(uuids))
                self.account["uuids"] = devmod.dump(uuids)
        except Exception:  # noqa: BLE001
            pass
        self.step("uuids из сессии закреплены: "
                  + ", ".join(sorted(uuids)) + " (перезапись запрещена)",
                  "login")

    def _apply_token_device(self, cl, dev: dict) -> None:
        """Apply the persisted iOS fingerprint without template substitutions."""
        from .. import ios_session as ios

        account_dump = ios.dump_from_account(dict(self.account or {}))
        stored = ios.device_from_dump(account_dump)
        token_device = ios.device_from_token(self.ios_token)
        settings = ios.normalize_device_profile(dict(dev or {}))
        for source in (token_device, stored):
            for key, value in (source or {}).items():
                if value:
                    settings[key] = value
        settings = ios.normalize_device_profile(settings)
        if not settings:
            return

        strict_session = (self.platform == "ios" and self._session_device_wanted())
        try:
            current = dict(cl.device_settings or {})
            current.update(settings)
            cl.set_device(current)

            supplied_ua = str(ios.ua_from_dump(account_dump).get("ua") or "").strip()
            if supplied_ua:
                ua = supplied_ua
                saved_app = str(settings.get("app_version")
                                or settings.get("ua_version") or "").strip()
                ua_app = re.match(r"^Instagram\s+(\S+)", ua)
                if saved_app and ua_app and ua_app.group(1) != saved_app:
                    ua = re.sub(r"^(Instagram\s+)\S+",
                                lambda match: match.group(1) + saved_app,
                                ua, count=1)
            else:
                if strict_session and not all((
                        settings.get("model"), settings.get("ios_version"),
                        settings.get("app_version"),
                        settings.get("build_number") or settings.get("version_code"),
                        settings.get("locale"), settings.get("scale"),
                        settings.get("resolution"))):
                    raise UserAgentError(
                        "неполный fingerprint iOS-сессии: UA из профиля не подставлен")
                ua = ios_user_agent(
                    settings, locale=str(settings.get("locale") or "en_US"),
                    strict=strict_session)
            if not is_valid_ios_ua(ua)[0]:
                raise UserAgentError("UA из iOS fingerprint не прошёл проверку")
            cl.set_user_agent(ua)
            _sync_ua_headers(cl)
            _scrub_android_for_ios(cl)
        except Exception as exc:  # noqa: BLE001
            self.step(f"устройство из сессии не встало: {exc}", "login", "warn")
            return
        model = settings.get("model") or dev.get("model")
        version = settings.get("ios_version") or settings.get("android_release")
        ig_ver = settings.get("app_version") or ""
        log.debug("[%s] device применён: %s · iOS %s · IG %s",
                  self.account_name, model, version, ig_ver)

    def _install_ios_upload(self, cl) -> None:
        """Включает нативный iOS-протокол загрузки на этом клиенте."""
        from .. import ios_session as ios
        from .. import ios_upload
        token = self.ios_token
        if not token:
            return
        try:
            wait = (
                float(self.settings.get("ios_transcode_wait_min", 4.0)),
                float(self.settings.get("ios_transcode_wait_max", 6.0)),
            )
        except (TypeError, ValueError):
            wait = ios_upload.TRANSCODE_WAIT
        app_id = ios.app_id_from_dump(
            ios.dump_from_account(dict(self.account or {})))
        ok = ios_upload.install(
            cl, token=token, transcode_wait=wait, app_id=app_id,
            should_stop=getattr(self, "should_stop", None),
            on_step=lambda text, level="info": self.step(text, "upload", level),
            account=dict(self.account or {}))
        if ok:
            try:
                cl._kraken_ios_token = token
                ios_upload.patch_configure_payload(
                    cl, on_step=lambda text, level="info":
                    self.step(text, "upload", level))
            except Exception:  # noqa: BLE001
                pass
            self.step("протокол загрузки: нативный Apple iOS "
                      f"(X-IG-App-ID {app_id}, без Android-полей)",
                      "upload")

    def _login_cookies(self, cl) -> bool:
        raw = self.account.get("cookies", "")
        if not raw:
            return False
        from ..cookies import parse, apply, validate, CookieError
        try:
            jar = parse(raw)
            ok, msg = validate(jar)
            if not ok:
                raise CookieError(msg)
            # передаём устройство и UA: client.init() внутри apply()
            # сбрасывает их на дефолтный Android-профиль
            ua = cl.user_agent if is_ios_emulation(
                self.settings.get("ios_version", "auto"), self.platform) else ""
            apply(cl, jar, device=self._device(), user_agent=ua)
            _sync_ua_headers(cl)
            cl.get_timeline_feed()
            self.cl = cl
            self._logged_in = True
            self.save()
            self.step(f"куки приняты ({len(jar)} шт), сессия рабочая", "cookies")
            return True
        except CookieError as exc:
            raise EngineError(f"куки: {exc}", ErrorKind.AUTH, False) from exc
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            log.info("[%s] куки не сработали: %s", self.account_name, err.kind.value)
            # PARSE сюда ОБЯЗАТЕЛЬНО входит: ответ пришёл (HTTP 200), просто
            # не разобрался — сжатие zstd/br или битый поток от прокси. Куки
            # при этом могут быть совершенно живыми. Пока PARSE глотался и
            # возвращался False, вызывающий код видел «куки не подошли» и
            # помечал живые куки невалидными. Пробрасываем, чтобы наверху
            # сработала ветка ErrorKind.PARSE: аккаунт жив, задание повторяем.
            if err.kind in (ErrorKind.BANNED, ErrorKind.CHALLENGE,
                            ErrorKind.THROTTLE, ErrorKind.PARSE):
                raise err
            return False

    # ---------------- логин и живая проверка сессии ----------------

    def _validated_current_user(self, cl) -> dict:
        """Прочитать current_user и принять только пользователя с pk/username."""
        try:
            res = cl.get_current_user()
        except Exception as exc:
            raise classify_exception(exc) from exc
        if is_logout_reason_2(res):
            detail = "logout_reason: 2"
            if isinstance(res, dict):
                message = str(res.get("message") or res.get("error") or "").strip()
                if message and "logout_reason" not in message.lower():
                    detail += f" · {message[:180]}"
            raise classify_exception(RuntimeError(detail))
        user = res.get("user") if isinstance(res, dict) else {}
        pk = str(user.get("pk") or "").strip() if isinstance(user, dict) else ""
        username = (str(user.get("username") or "").strip()
                    if isinstance(user, dict) else "")
        if not isinstance(user, dict) or not (pk or username):
            # HTTP 200 без идентифицируемого пользователя не подтверждает
            # сессию. Явный login_required/checkpoint сохраняет свою категорию.
            detail = ""
            if isinstance(res, dict):
                for key in ("message", "error_type", "error", "reason"):
                    if res.get(key):
                        detail = str(res[key]).strip()
                        break
            if isinstance(res, dict):
                # Keep the full response: message=challenge_required alone is
                # not enough to tell a recoverable checkpoint from
                # challenge.url=/accounts/suspended/. A challenge block can
                # also arrive without a separate message field.
                raw_response = json.dumps(res, ensure_ascii=False, default=str)
                classified = classify_exception(RuntimeError(raw_response))
                if classified.kind != ErrorKind.UNKNOWN:
                    raise classified
            message = "Native API не вернул пользователя с pk/username"
            if detail:
                message += f": {detail[:160]}"
            raise EngineError(
                message, ErrorKind.UNKNOWN, True, raw=res,
                short="Native API не подтвердил пользователя")
        return user

    def _set_current_user(self, cl, user: dict) -> None:
        """Сохранить подтверждённый user id и состояние ответа current_user."""
        pk = str(user.get("pk") or "").strip()
        if pk:
            cl.user_id = pk
        # NativeIosClient uses this account-bound confirmation before routed
        # POSTs and before any initial Cookie-only compatibility request.
        try:
            cl._kraken_current_user_live = bool(
                user.get("pk") or user.get("username"))
            cl._kraken_current_user_id = str(user.get("pk") or "").strip()
            cl._kraken_current_user_username = str(
                user.get("username") or "").strip()
            cl._kraken_current_user_checked_at = time.time()
        except Exception:  # noqa: BLE001
            pass
        state = getattr(cl, "state", None)
        if isinstance(state, dict) and getattr(cl, "user_id", None):
            state["user_id"] = str(cl.user_id)
        save_state = getattr(cl, "_save_state", None)
        if callable(save_state):
            save_state()

    def check_session(self) -> bool:
        """Refresh account-bound current_user state after a profile mutation."""
        cl = self.cl
        if cl is None:
            raise EngineError("Native API клиент отсутствует",
                              ErrorKind.SESSION, False)
        user = self._validated_current_user(cl)
        self._set_current_user(cl, user)
        self.save()
        self.step("iOS-сессия повторно подтверждена после смены аватара", "login")
        return True

    def login(self) -> bool:
        if not self.ios_strict:
            raise EngineError(
                "NativeIosClient принимает только iOS-сессии",
                ErrorKind.AUTH, False)
        if self._logged_in and self.cl:
            user = self._validated_current_user(self.cl)
            self._set_current_user(self.cl, user)
            self.save()
            return True
        cl = self._build(for_login=True)
        self._log_startup_network_profile(cl)
        user = self._validated_current_user(cl)
        self._set_current_user(cl, user)
        self.cl = cl
        self._logged_in = True
        self.save()
        self.step("iOS-сессия NativeIosClient жива", "login")
        # Startup current_user proof is reused by the TTL-guarded NativeIosClient
        # preflight. Reels do not force another check after local media prep.
        try:
            self._warm_session(self.settings)
        except Exception as exc:  # noqa: BLE001
            classified = classify_exception(exc)
            if classified.kind in (ErrorKind.BANNED, ErrorKind.CHALLENGE,
                                   ErrorKind.SESSION):
                raise classified
            log.debug("[%s] прогрев не удался: %s", self.account_name, exc)
            self.step(f"прогрев: не удался — {str(exc)[:160]}", "warmup", "warn")
        return True

    @staticmethod
    def _extract_media(node, out: list, depth: int = 0) -> None:
        """Извлекает media из ответов feed/clips для legacy consumers."""
        if depth > 12 or node is None:
            return
        if isinstance(node, list):
            for item in node:
                ApiEngine._extract_media(item, out, depth + 1)
            return
        if not isinstance(node, dict):
            return
        if any(node.get(key) for key in ("pk", "id", "code")) and (
                node.get("media_type") is not None
                or "image_versions2" in node
                or "video_versions" in node
                or "carousel_media" in node
                or node.get("code")):
            out.append(node)
        for value in node.values():
            if isinstance(value, (dict, list)):
                ApiEngine._extract_media(value, out, depth + 1)

    @staticmethod
    def _media_pk(item) -> str:
        """pk медиа из любого формата ответа (dict/объект/вложенность)."""
        if item is None:
            return ""
        if isinstance(item, list):
            for x in item:
                got = ApiEngine._media_pk(x)
                if got:
                    return got
            return ""
        if isinstance(item, dict):
            for key in ("pk", "id", "media_pk", "media_id"):
                val = item.get(key)
                if val:
                    return str(val).split("_")[0]
            for key in ("media", "media_or_ad", "node"):
                if key in item:
                    got = ApiEngine._media_pk(item[key])
                    if got:
                        return got
            return ""
        for attr in ("pk", "id", "media_id"):
            val = getattr(item, attr, None)
            if val:
                return str(val).split("_")[0]
        return ""

    @staticmethod
    def _media_code(item) -> str:
        """Extract Instagram's shortcode from a configure/media response."""
        if item is None:
            return ""
        if isinstance(item, list):
            for value in item:
                code = ApiEngine._media_code(value)
                if code:
                    return code
            return ""
        if isinstance(item, dict):
            for key in ("media_code", "code", "shortcode"):
                value = item.get(key)
                if value:
                    return str(value)
            for key in ("media", "media_or_ad", "node"):
                if key in item:
                    code = ApiEngine._media_code(item[key])
                    if code:
                        return code
            return ""
        for attr in ("media_code", "code", "shortcode"):
            value = getattr(item, attr, None)
            if value:
                return str(value)
        return ""

    # ---------------- прогрев сессии ----------------

    def _ios_native_post(self, endpoint, payload, *, label=""):
        """
        Нативный POST к iOS Mobile API — через ту же подпись, что и залив.

        Лента Reels (`clips/discover/`) принимает только POST; общий заголовочный
        набор и `signed_body` берутся из `NativeIosClient._form()`, поэтому
        GET-цепочка сюда не примешивается.
        """
        payload = tls.normalize_request_payload(
            dict(payload or {}), encoding="signed_body")
        form = getattr(self.cl, "_form", None)
        if callable(form):
            return form(endpoint, payload)
        # Compatibility clients still go through their public request method;
        # never bypass NativeIosClient auth/cookie routing with private.post.
        request = getattr(self.cl, "request", None)
        if not callable(request):
            raise RuntimeError(
                "Native iOS warmup requires a client request() transport")
        payload = dict(payload or {})
        uid = str(getattr(self.cl, "user_id", "") or "").strip()
        if uid:
            payload.setdefault("_uid", uid)
        body = tls.encode_signed_form(payload)
        url = tls.build_native_api_url(
            getattr(self.cl, "BASE_URL", "https://i.instagram.com"), endpoint)
        resp = request(
            "POST", url, data=body,
            headers={"Content-Type": tls.FORM_CONTENT_TYPE},
            timeout=(10, 30))
        try:
            return resp.json()
        except Exception:  # noqa: BLE001
            return {}

    def _ios_native_get(self, endpoint, params=None, *, label="",
                        version="v1"):
        """
        Нативный GET к iOS Mobile API без instagrapi-подписи.

        Запрос уходит обычным GET с заголовками окна. Подпись и служебные
        поля Android-клиента не добавляются: у iOS-клиента их нет, а чужая
        подпись для нативного вызова всё равно не подходит.
        """
        url = tls.build_native_api_url(
            getattr(self.cl, "BASE_URL", "https://i.instagram.com"),
            endpoint, api_version=version)
        request = getattr(self.cl, "request", None)
        if not callable(request):
            raise RuntimeError(
                "Native iOS API reads require a client request() transport")
        resp = request("GET", url, params=params or {}, timeout=(10, 30),
                       with_signature=False)
        try:
            return resp.json()
        except Exception:  # noqa: BLE001
            return {}

    def _warm_session(self, cfg=None) -> bool:
        """
        Прогрев сессии перед заливом: смотрим ленту/Explore/Reels и лайкаем
        часть постов, как живой юзер. Возвращает True, если хоть что-то
        просмотрели.
        """
        if not self.warmup or self._warmed:
            return False
        cfg = dict(cfg or {})
        if self.platform == "ios":
            return self._warm_medias_ios(cfg)
        return False

    def _warm_medias_ios(self, cfg) -> bool:
        """Нативный прогрев: только iOS-клиент, только iOS-заголовки."""
        # «clips» — лента Reels (clips/discover/). Ключ «feed» у пресетов
        # остался с тех пор, когда список был длиннее: теперь он тоже
        # означает ленту Reels, а «tags» (по хэштегам) — отдельный сценарий,
        # которого в списке нативных источников нет.
        source = str(cfg.get("warmup_source") or "clips").strip()
        if source in ("feed", ""):
            source = "clips"
        try:
            want_min = int(cfg.get("warmup_posts_min") or 3)
            want_max = int(cfg.get("warmup_posts_max") or want_min)
        except (TypeError, ValueError):
            want_min = want_max = 3
        want_max = max(1, int(want_max))
        try:
            like_chance = float(cfg.get("warmup_like", 100) or 0)
        except (TypeError, ValueError):
            like_chance = 100.0
        try:
            view_min = float(cfg.get("warmup_view_min", 0.3))
            view_max = float(cfg.get("warmup_view_max", 1.2))
        except (TypeError, ValueError):
            view_min, view_max = 0.3, 1.2
        if view_max < view_min:
            view_min, view_max = view_max, view_min

        watched = 0
        liked = 0
        seen: set[str] = set()
        # Старт прогрева — в лог задания всегда. Без этой строки тумблер
        # «прогрев» выглядел включённым, а в логе не было ни одного шага.
        self.step(f"прогрев: старт · источник «{source}» · лимит "
                  f"{want_max}", "warmup")
        for key, endpoint, params, label in self.WARM_SOURCES:
            if watched >= want_max:
                break
            if source and key != source:
                continue
            try:
                if endpoint == "clips/discover/":
                    # Лента Reels — POST, как в приложении: seen_reels=[]
                    # и container_module=clips_viewer_clips_tab.
                    payload = self._ios_native_post(endpoint, params,
                                                    label=label)
                else:
                    payload = self._ios_native_get(endpoint, params=params,
                                                   label=label)
            except Exception as exc:  # noqa: BLE001
                classified = classify_exception(exc)
                if classified.kind in (ErrorKind.BANNED, ErrorKind.CHALLENGE,
                                       ErrorKind.SESSION):
                    raise classified
                self.step(f"прогрев: {label} не ответил — {exc}",
                          "warmup", "warn")
                continue
            if not isinstance(payload, dict):
                payload = {}
            result_status = str(payload.get("status", "")).lower()
            if (result_status in {"fail", "error"}
                    or _has_challenge_response(payload)):
                raw_response = json.dumps(payload, ensure_ascii=False)
                classified = classify_exception(RuntimeError(raw_response))
                if classified.kind != ErrorKind.UNKNOWN:
                    raise classified
                msg = str(payload.get("message") or payload.get("error") or
                          payload.get("status") or "")
                self.step(f"прогрев: {label} отказал — {msg[:120]}",
                          "warmup", "warn")
                continue
            medias: list = []
            self._extract_media(payload, medias)
            if not medias:
                self.step(f"прогрев: {label} не отдал ни одной media",
                          "warmup", "warn")
                continue
            for item in medias:
                if watched >= want_max:
                    break
                pk = self._media_pk(item)
                if not pk or pk in seen:
                    continue
                seen.add(pk)
                watched += 1
                try:
                    time.sleep(random.uniform(view_min, view_max))
                except Exception:  # noqa: BLE001
                    pass
                if like_chance > 0 and random.uniform(0, 100) < like_chance:
                    try:
                        self.cl.media_like(pk)
                        liked += 1
                    except Exception as exc:  # noqa: BLE001
                        classified = classify_exception(exc)
                        if classified.kind in (ErrorKind.BANNED,
                                               ErrorKind.CHALLENGE,
                                               ErrorKind.SESSION):
                            raise classified
                        self.step(f"прогрев: лайк {pk} не прошёл — "
                                  f"{str(exc)[:100]}", "warmup", "warn")
        if not watched:
            self.step("прогрев: ни один эндпоинт не отдал media — "
                      "сессия осталась холодной", "warmup", "warn")
            return False
        self._warmed = True
        self.step(f"прогрев: просмотрено {watched}, лайков {liked}", "warmup")
        return True

    # ---------------- залив ----------------

    @staticmethod
    def _flag_is_on(value) -> bool:
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)

    def _cover_toggle_enabled(self, thumb: Path | None) -> bool:
        """Resolve the explicit preset toggle, falling back to supplied cover."""
        settings = dict(getattr(self, "settings", {}) or {})
        values = [settings[key] for key in ("cover_enabled", "cover_on")
                  if key in settings]
        if values:
            return any(self._flag_is_on(value) for value in values)
        # Worker passes a thumb only for a selected/active cover path. This
        # fallback keeps the existing engine API usable outside the worker.
        return bool(thumb)

    @staticmethod
    def _discard_generated_thumb(path) -> None:
        """Delete only generated image files inside the application's tmp dir."""
        if not path:
            return
        try:
            candidate = Path(path)
            if candidate.is_symlink() or candidate.suffix.lower() not in IMAGE_EXT:
                return
            resolved = candidate.resolve()
            resolved.relative_to(TMP_DIR.resolve())
            if candidate.is_file():
                candidate.unlink()
        except ValueError:
            return
        except (OSError, RuntimeError, TypeError) as exc:
            log.debug("temporary cover cleanup skipped: %s", type(exc).__name__)

    def _ensure_thumb(self, video: Path, thumb: Path | None) -> Path:
        """Prepare a cover only when the caller's cover toggle is enabled."""
        from .. import media as _media
        if thumb and Path(thumb).exists() and Path(thumb).stat().st_size > 0:
            self.step(f"обложка готова: {Path(thumb).name}", "upload")
            return Path(thumb)
        # Кадр-обложка — ВРЕМЕННЫЙ файл (data/tmp), а не рядом с роликом.
        # Раньше получалось `<ролик>.thumb.jpg` в папке пресета: в папке
        # пользователя оставался мусор, а сам файл потом выглядел как
        # отдельный креатив (clip.mp4.jpg — «почти видео»).
        dst = TMP_DIR / (
            f"{video.stem}_{video.stat().st_mtime_ns}_"
            f"{uuid.uuid4().hex}.thumb.jpg")
        TMP_DIR.mkdir(parents=True, exist_ok=True)
        probe = None
        try:
            if _media.have_ffmpeg():
                probe = _media.probe(video)
        except Exception:  # noqa: BLE001
            probe = None
        try:
            path, how = _media.frame_for_upload(
                video, dst, probe.duration if probe else 0)
        except Exception as exc:  # noqa: BLE001
            self._discard_generated_thumb(dst)
            raise EngineError(
                f"не смог сделать кадр для обложки: {str(exc)[:160]} "
                f"— залив отменён", ErrorKind.MEDIA, False) from exc
        note = {"ffmpeg": "из ролика (ffmpeg)",
                "windows": "из ролика (средствами Windows)",
                "заглушка": "заглушка — кадр из ролика сделать не удалось"}[how]
        self.step(f"обложка: {note}", "upload")
        return path

    @staticmethod
    def _is_rupload_login_rejection(exc: Exception) -> bool:
        """Probe a rupload 401 or explicit login_required 403 once."""
        if not isinstance(exc, tls.NativeHttpError):
            return False
        response = getattr(exc, "response", None)
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        endpoint = str(getattr(exc, "_kraken_rupload_endpoint", "")
                       or getattr(response, "url", "") or "").lower()
        if (status not in (401, 403)
                or not any(marker in endpoint for marker in (
                    "rupload_igvideo", "rupload_igphoto"))):
            return False
        body = str(getattr(response, "text", "") or "")
        payload = getattr(exc, "_kraken_last_json", None)
        # An explicit logout_reason:2 is already a concrete session rejection;
        # don't delay its existing classification with a control request.
        if (is_logout_reason_2(body) or is_logout_reason_2(str(exc))
                or is_logout_reason_2(payload)):
            return False
        try:
            classified = classify_exception(exc)
            if classified.kind in (ErrorKind.BANNED, ErrorKind.CHALLENGE):
                return False
        except Exception:  # noqa: BLE001
            pass
        text = f"{exc} {body}".lower()
        return status == 401 or any(marker in text for marker in (
            "login_required", "login required", "user_has_logged_out"))

    @staticmethod
    def _is_edit_profile_forbidden(exc: Exception) -> bool:
        """Whether an exception represents HTTP 403 from edit_profile."""
        if not isinstance(exc, tls.NativeHttpError):
            return False
        response = getattr(exc, "response", None)
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        endpoint = str(getattr(exc, "_kraken_endpoint", "")
                       or getattr(response, "url", "") or "")
        return status == 403 and http_log.is_edit_profile_url(endpoint)

    @staticmethod
    def _fallback_requires_session_stop(exc: Exception) -> bool:
        """Whether NativeIosClient exhausted/skipped its sole profile fallback."""
        state = str(getattr(exc, "_kraken_auth_mode_fallback", "") or "")
        return bool(
            getattr(exc, "_kraken_auth_mode_fallback_session_expired", False)
            or state in {"skipped_no_sessionid",
                         "skipped_cookie_identity_unverified"})

    def _account_edit_with_control_get(self, **fields):
        """Run edit_profile and probe current_user after any HTTP 403."""
        try:
            return self.cl.account_edit(**fields)
        except Exception as exc:  # noqa: BLE001
            if self._is_edit_profile_forbidden(exc):
                raise self._control_edit_profile_session(exc) from exc
            raise

    def _trace_edit_profile_control_get(self, *, path: str, status: int,
                                        response, user_pk: str,
                                        request_authorization: str | None = None,
                                        request_cookie_names=None) -> None:
        """Trace only auth/cookie metadata and response-header state flags."""
        headers = getattr(self.cl, "headers", {}) or {}
        authorization = (http_log._header_value(headers, "Authorization")
                         if request_authorization is None
                         else str(request_authorization))
        auth_valid = False
        try:
            from .. import ios_session
            auth_valid = ios_session.is_valid_ig_authorization(authorization)
        except Exception:  # noqa: BLE001
            pass
        if auth_valid:
            auth_token = (authorization.split(None, 1)[1]
                          if authorization.lower().startswith("bearer ")
                          else authorization)
            auth_mode = ("igt2" if auth_token.upper().startswith("IGT:2:")
                         else "bearer")
        else:
            auth_mode = "invalid" if authorization else "none"
        private = getattr(self.cl, "private", None)
        cookie_jar = getattr(private, "cookies", None)
        try:
            url = self.cl.build_url(path)
        except Exception:  # noqa: BLE001
            url = path
        if request_cookie_names is not None:
            cookie_names = list(request_cookie_names)
        else:
            try:
                cookie_names = http_log._cookie_names_from_sources(
                    headers, cookie_jar, url=url)
            except Exception:  # noqa: BLE001
                cookie_names = []
        if not auth_valid and cookie_names:
            auth_mode = "cookie"
        response_headers = getattr(response, "headers", {}) or {}
        try:
            header_summary = http_log._response_header_summary(response_headers)
            set_header_states = http_log.response_set_header_states(
                response_headers, authorization_before=authorization)
        except Exception:  # noqa: BLE001
            header_summary = {"response_header_names": [],
                              "response_cookie_names": []}
            set_header_states = []
        try:
            http_log.trace_event(
                "edit_profile.control_get", method="GET", path=path,
                status=int(status or 0), auth_mode=auth_mode,
                authorization_present=bool(authorization),
                authorization_length=(len(authorization) if auth_valid else 0),
                authorization_sha8=(
                    http_log._authorization_sha8(authorization)
                    if auth_valid else ""),
                has_cookie=bool(cookie_names),
                request_cookie_names=cookie_names,
                sessionid_cookie_present=any(
                    str(name).strip().lower() == "sessionid"
                    for name in cookie_names),
                response_header_names=header_summary.get(
                    "response_header_names", []),
                response_cookie_names=header_summary.get(
                    "response_cookie_names", []),
                response_set_header_states=set_header_states,
                user_pk_present=bool(user_pk))
        except Exception:  # noqa: BLE001
            pass

    def _control_edit_profile_session(self, edit_exc: Exception) -> EngineError:
        """Check current_user after edit_profile 403 before expiring the session."""
        path = "/api/v1/accounts/current_user/"
        response = None
        control_status = 0
        control_body = ""
        control_error = ""
        control_exception = None
        payload = None
        user = None
        user_pk = ""
        control_request_headers = getattr(self.cl, "headers", {}) or {}
        control_request_auth = http_log._header_value(
            control_request_headers, "Authorization")
        try:
            control_request_url = self.cl.build_url(path)
        except Exception:  # noqa: BLE001
            control_request_url = path
        control_private = getattr(self.cl, "private", None)
        try:
            control_request_cookie_names = http_log._cookie_names_from_sources(
                control_request_headers,
                getattr(control_private, "cookies", None),
                url=control_request_url)
        except Exception:  # noqa: BLE001
            control_request_cookie_names = []

        invalidate_profile_cache = getattr(
            self.cl, "_invalidate_current_edit_fields_cache", None)
        if callable(invalidate_profile_cache):
            try:
                invalidate_profile_cache()
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] edit_profile cache invalidation: %s",
                          self.account_name, type(exc).__name__)

        for name, value in (("_kraken_current_user_live", False),
                            ("_kraken_current_user_id", ""),
                            ("_kraken_current_user_checked_at", 0.0)):
            try:
                setattr(self.cl, name, value)
            except Exception:  # noqa: BLE001
                pass

        try:
            request = getattr(self.cl, "request", None)
            if callable(request):
                response = request("GET", path)
                try:
                    control_status = int(
                        getattr(response, "status_code", 0) or 0)
                except (TypeError, ValueError):
                    control_status = 0
                control_body = str(getattr(response, "text", "") or "")
                try:
                    payload = response.json()
                except Exception:  # noqa: BLE001
                    payload = None
            else:
                # Compatibility for wrappers exposing only the convenience GET.
                payload = self.cl.get_current_user()
                control_status = 200 if isinstance(payload, dict) else 0
        except Exception as exc:  # noqa: BLE001
            control_exception = exc
            control_error = str(exc or "")
            response = getattr(exc, "response", None)
            if response is not None:
                try:
                    control_status = int(
                        getattr(response, "status_code", 0) or 0)
                except (TypeError, ValueError):
                    control_status = 0
                control_body = str(getattr(response, "text", "") or "")
                try:
                    payload = response.json()
                except Exception:  # noqa: BLE001
                    payload = None

        if response is not None:
            capture = getattr(self.cl, "_capture_state_headers", None)
            if callable(capture):
                try:
                    capture(response)
                except Exception as exc:  # noqa: BLE001
                    log.debug("[%s] edit_profile control headers: %s",
                              self.account_name, type(exc).__name__)
        user = payload.get("user") if isinstance(payload, dict) else None
        if isinstance(user, dict):
            user_pk = str(user.get("pk") or "").strip()
        confirmed_live = control_status == 200 and bool(user_pk)
        if confirmed_live:
            try:
                self._set_current_user(self.cl, user)
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] edit_profile control state: %s",
                          self.account_name, type(exc).__name__)
        self._trace_edit_profile_control_get(
            path=path, status=control_status, response=response,
            user_pk=user_pk,
            request_authorization=control_request_auth,
            request_cookie_names=control_request_cookie_names)

        diagnostic = (
            f"post-edit_profile control GET current_user HTTP "
            f"{control_status or 'no-response'} · "
            f"user.pk={'present' if user_pk else 'absent'}")
        log.warning("[%s] %s", self.account_name, diagnostic)
        self.step(diagnostic, "network",
                  "info" if confirmed_live else "warn")

        edit_response = getattr(edit_exc, "response", None)
        try:
            edit_payload = (edit_response.json()
                            if edit_response is not None else None)
        except Exception:  # noqa: BLE001
            edit_payload = None
        if isinstance(payload, dict) and _has_challenge_response(payload):
            return classify_exception(RuntimeError(json.dumps(
                payload, ensure_ascii=False, default=str)))
        if is_logout_reason_2(edit_payload):
            return classify_exception(RuntimeError(json.dumps(
                edit_payload, ensure_ascii=False, default=str)))
        if (is_logout_reason_2(payload)
                or is_logout_reason_2(control_body)
                or is_logout_reason_2(control_error)):
            return classify_exception(RuntimeError(
                control_body or control_error or json.dumps(
                    payload, ensure_ascii=False, default=str)))

        fallback_state = str(getattr(
            edit_exc, "_kraken_auth_mode_fallback", "") or "")
        fallback_session_expired = bool(getattr(
            edit_exc, "_kraken_auth_mode_fallback_session_expired", False))
        if (fallback_session_expired
                or fallback_state in {
                    "skipped_no_sessionid",
                    "skipped_cookie_identity_unverified"}):
            return EngineError(
                "Native edit_profile was rejected after the single allowed "
                "auth-mode attempt. The Cookie fallback was rejected or "
                "skipped, so profile changes are stopped and the iOS session "
                "must be refreshed; a successful control current_user GET "
                "does not convert the edit into success.",
                ErrorKind.SESSION, retryable=False, raw=edit_exc,
                short="auth_mode_fallback_failed: session_expired")

        # These are explicit Instagram HTTP responses, not evidence that the
        # proxy failed. Keep platform throttles/server errors out of PROXY,
        # whose worker handler rotates the account's egress route.
        if control_status == 429:
            return EngineError(
                "Instagram returned HTTP 429 from the post-failure control "
                "current_user GET; this is an Instagram throttle, not a proxy "
                "failure.",
                ErrorKind.THROTTLE, retryable=True, raw=edit_exc,
                short="Instagram current_user ответил HTTP 429")
        if 500 <= control_status <= 599:
            return EngineError(
                f"Instagram returned HTTP {control_status} from the "
                "post-failure control current_user GET; this upstream server "
                "error is not a proxy failure.",
                ErrorKind.UNKNOWN, retryable=True, raw=edit_exc,
                short=f"Instagram current_user HTTP {control_status}")

        control_text = f"{control_error} {control_body}".lower()
        login_required = any(marker in control_text for marker in (
            "login_required", "login required", "user_has_logged_out"))
        if control_status in (401, 403) or login_required:
            return EngineError(
                "Native edit_profile returned HTTP 403 and the post-failure "
                "control current_user also rejected the session; a fresh "
                "iOS session is required.",
                ErrorKind.SESSION, retryable=False, raw=edit_exc,
                short="edit_profile 403 и контрольный current_user отклонил сессию")

        if confirmed_live:
            return EngineError(
                "Native edit_profile returned HTTP 403, but the post-failure "
                "control current_user GET returned HTTP 200 with a user; this "
                "does not confirm an expired session. Preserve account status "
                "and inspect the response diagnostics and requested profile fields.",
                ErrorKind.PROXY, retryable=True, raw=edit_exc,
                short="edit_profile 403; контрольный current_user подтвердил живую сессию")

        if control_status == 407:
            if control_exception is not None:
                classified_control = classify_exception(control_exception)
                if classified_control.kind == ErrorKind.PROXY:
                    return classified_control
            return EngineError(
                "The post-failure current_user GET received HTTP 407 from the "
                "proxy; this is a proxy authentication failure, not an IG "
                "session response.",
                ErrorKind.PROXY, retryable=True, raw=control_exception or edit_exc,
                short="control current_user: proxy HTTP 407")

        if control_status and control_status != 200:
            return EngineError(
                f"Instagram returned HTTP {control_status} from the "
                "post-failure control current_user GET; an explicit "
                "Instagram response does not by itself indicate a proxy failure.",
                ErrorKind.UNKNOWN, retryable=True, raw=edit_exc,
                short=f"Instagram current_user HTTP {control_status}")

        if control_status == 200:
            return EngineError(
                "Instagram returned HTTP 200 from the post-failure control "
                "current_user GET, but its payload did not confirm a user.pk; "
                "preserving account status without treating the response as "
                "a proxy failure.",
                ErrorKind.UNKNOWN, retryable=True, raw=edit_exc,
                short="edit_profile 403; current_user 200 without user.pk")

        if control_exception is not None:
            # Only concrete transport classifications (not a missing/invalid
            # current_user payload) may route this failure through PROXY.
            return classify_exception(control_exception)

        return EngineError(
            "Native edit_profile returned HTTP 403, but the post-failure "
            "control current_user check produced no HTTP response; the account "
            "is preserved and the control failure is not assumed to be a proxy error.",
            ErrorKind.UNKNOWN, retryable=True, raw=edit_exc,
            short="edit_profile 403; current_user control GET had no response")

    def _control_rupload_session(self, rupload_exc: Exception) -> EngineError:
        """GET current_user after a rupload 401/login_required rejection."""
        rupload_response = getattr(rupload_exc, "response", None)
        try:
            rupload_status = int(
                getattr(rupload_response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            rupload_status = 0
        rupload_signal = (
            f"HTTP {rupload_status} authentication rejection"
            if rupload_status in (401, 403) else "login_required rejection")
        path = "/api/v1/accounts/current_user/"
        response = None
        control_status = 0
        control_body = ""
        control_error = ""
        control_exception = None
        payload = None
        user = None
        user_pk = ""

        # Invalidate the pre-upload proof first. A post-failure result must come
        # from this control request, not the earlier current_user preflight.
        for name, value in (("_kraken_current_user_live", False),
                            ("_kraken_current_user_id", ""),
                            ("_kraken_current_user_checked_at", 0.0)):
            try:
                setattr(self.cl, name, value)
            except Exception:  # noqa: BLE001
                pass

        try:
            response = self.cl.request("GET", path)
            try:
                control_status = int(getattr(response, "status_code", 0) or 0)
            except (TypeError, ValueError):
                control_status = 0
            control_body = str(getattr(response, "text", "") or "")
        except Exception as exc:  # noqa: BLE001
            control_exception = exc
            control_error = str(exc or "")
            response = getattr(exc, "response", None)
            if response is not None:
                try:
                    control_status = int(
                        getattr(response, "status_code", 0) or 0)
                except (TypeError, ValueError):
                    control_status = 0
                control_body = str(getattr(response, "text", "") or "")

        if response is not None:
            capture = getattr(self.cl, "_capture_state_headers", None)
            if callable(capture):
                try:
                    capture(response)
                except Exception as exc:  # noqa: BLE001
                    log.debug("[%s] control current_user headers: %s",
                              self.account_name, type(exc).__name__)
            try:
                payload = response.json()
            except Exception:
                # Only this post-failure current_user response can prove the
                # session is alive; never reuse the earlier rupload payload.
                payload = None
            user = payload.get("user") if isinstance(payload, dict) else None
            if isinstance(user, dict):
                user_pk = str(user.get("pk") or "").strip()

        header_present, fresh_claim_raw, matched_claim_name = (
            tls._response_header_entry(
                response, "x-ig-set-www-claim", "ig-set-www-claim",
                "x-ig-www-claim", "ig-www-claim"))
        client_state = getattr(self.cl, "state", {}) or {}
        client_headers = getattr(self.cl, "headers", {}) or {}
        private_headers = getattr(getattr(self.cl, "private", None),
                                  "headers", {}) or {}
        try:
            from .. import ios_session as _ios_session
            saved_claim = _ios_session.www_claim_from_sources(
                client_state, client_headers, private_headers)
            fresh_claim = _ios_session.normalize_www_claim(fresh_claim_raw)
        except Exception:  # noqa: BLE001
            saved_claim = ""
            fresh_claim = ""
        claim_metadata = tls._www_claim_response_metadata(
            response, saved_value=saved_claim, present=header_present,
            raw_value=fresh_claim_raw, matched_name=matched_claim_name)

        def claim_label(value: str) -> str:
            try:
                from .. import ios_session as _ios_session
                value = _ios_session.normalize_www_claim(value)
                kind = _ios_session.classify_www_claim(value)
            except Exception:  # noqa: BLE001
                value = str(value or "").strip()
                kind = ("missing" if not value else "zero" if value == "0"
                        else "hmac" if value.lower().startswith("hmac.")
                        else "other")
            if kind == "missing":
                return "absent"
            if kind == "zero":
                return "0"
            label = "real_hmac" if kind == "hmac" else "real"
            return f"{label}(len={len(value)})"

        # Rupture classification requires the exact account identity from the
        # fresh control GET, not merely a username or a stale preflight bit.
        confirmed_live = control_status == 200 and bool(user_pk)
        if confirmed_live:
            try:
                self._set_current_user(self.cl, user)
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] control current_user state: %s",
                          self.account_name, type(exc).__name__)
        endpoint_text = str(
            getattr(rupload_exc, "_kraken_rupload_endpoint", "")
            or getattr(getattr(rupload_exc, "response", None), "url", "")
            or "").lower()
        rupload_endpoint = next((name for name in (
            "rupload_igphoto", "rupload_igvideo")
            if name in endpoint_text), "rupload")
        diagnostic_parts = [
            f"post-{rupload_endpoint} control GET current_user HTTP "
            f"{control_status or 'no-response'}",
            f"user_state={'present' if user_pk else 'absent'}",
            f"fresh_claim_summary={claim_label(fresh_claim)}",
            f"saved_claim_summary={claim_label(saved_claim)}",
            f"www_claim_kind={claim_metadata['www_claim_kind']}",
            f"www_claim_action={claim_metadata['www_claim_action']}",
            "fresh_www_claim_present="
            f"{'yes' if claim_metadata['fresh_www_claim_present'] else 'no'}",
        ]
        if "www_claim_length" in claim_metadata:
            diagnostic_parts.extend((
                f"www_claim_length={claim_metadata['www_claim_length']}",
                "www_claim_sha256_prefix="
                f"{claim_metadata['www_claim_sha256_prefix']}"))
        diagnostic = " · ".join(diagnostic_parts)
        log.warning("[%s] %s", self.account_name, diagnostic)
        # Worker keeps `network` stage lines even when verbose task logging is
        # disabled; this post-rejection evidence must remain visible in task_logs.
        self.step(diagnostic, "network",
                  "info" if confirmed_live else "warn")

        control_text = f"{control_error} {control_body}".lower()
        if (isinstance(payload, dict)
                and _has_challenge_response(payload)):
            classified = classify_exception(RuntimeError(
                json.dumps(payload, ensure_ascii=False, default=str)))
            if classified.kind in (ErrorKind.BANNED, ErrorKind.CHALLENGE):
                return classified
        if (is_logout_reason_2(payload) or is_logout_reason_2(control_text)):
            return classify_exception(RuntimeError(
                control_body or control_error or "logout_reason: 2"))

        if control_status == 429:
            return EngineError(
                "Instagram returned HTTP 429 from the post-rupload control "
                "current_user GET; this is an Instagram throttle, not a proxy "
                "failure.",
                ErrorKind.THROTTLE, retryable=True, raw=rupload_exc,
                short="Instagram current_user ответил HTTP 429")
        if 500 <= control_status <= 599:
            return EngineError(
                f"Instagram returned HTTP {control_status} from the "
                "post-rupload control current_user GET; this upstream server "
                "error is not a proxy failure.",
                ErrorKind.UNKNOWN, retryable=True, raw=rupload_exc,
                short=f"Instagram current_user HTTP {control_status}")

        login_required = any(marker in control_text for marker in (
            "login_required", "login required", "user_has_logged_out"))
        if control_status in (401, 403) or login_required:
            detail = f"HTTP {control_status}" if control_status else "login_required"
            message = (
                f"Native rupload returned {rupload_signal} and the "
                f"post-failure control current_user also rejected the session ({detail}).")
            try:
                from .. import http_log
                safe_body = http_log.mask_secrets(
                    control_body or control_error, max_length=1000)
            except Exception:  # noqa: BLE001
                safe_body = "<control response redacted>"
            log.error("[%s] %s · control response=%s",
                      self.account_name, message, safe_body or "<empty>")
            self.step(f"rupload {rupload_signal}: post-failure current_user "
                      f"отклонил сессию ({detail})", "session", "error")
            return EngineError(
                message, ErrorKind.SESSION, retryable=False,
                raw=rupload_exc,
                short="контрольный current_user подтвердил login_required")

        if control_status == 407:
            if control_exception is not None:
                classified_control = classify_exception(control_exception)
                if classified_control.kind == ErrorKind.PROXY:
                    return classified_control
            return EngineError(
                "The post-rupload current_user GET received HTTP 407 from the "
                "proxy; this is a proxy authentication failure, not an IG "
                "session response.",
                ErrorKind.PROXY, retryable=True,
                raw=control_exception or rupload_exc,
                short="rupload control current_user: proxy HTTP 407")

        if confirmed_live:
            message = (
                f"Native rupload returned {rupload_signal}, but the "
                "post-failure current_user GET confirmed user_state=present "
                "with HTTP 200; this rupload rejection is not proof that the "
                "account session expired. Try a rotating-proxy IP change; if "
                "the egress IP is unchanged, check the proxy ASN and "
                "datacenter-proxy policy.")
            log.warning("[%s] %s", self.account_name, message)
            self.step(
                f"rupload {rupload_signal}, но контрольный GET current_user "
                "HTTP 200 подтвердил user_state=present; сессия жива, "
                "180-минутная пауза по одному rupload rejection не ставится",
                "proxy", "warn")
            return EngineError(
                message, ErrorKind.PROXY, retryable=True,
                raw=rupload_exc,
                short="rupload отклонён, current_user подтверждает живую сессию")

        detail = (f"HTTP {control_status}" if control_status else
                  "без подтверждённого HTTP-ответа")
        if control_status == 200:
            detail += " (user.pk отсутствует)"
        message = (
            f"Native rupload returned {rupload_signal}, but the "
            f"post-failure current_user check was inconclusive ({detail}); "
            "preserving account status without assuming this was a proxy failure.")
        log.warning("[%s] %s", self.account_name, message)
        self.step(f"rupload {rupload_signal}: post-failure current_user не "
                  "подтвердил истечение сессии — статус аккаунта сохраняется",
                  "network", "warn")

        if control_status and control_status != 200:
            return EngineError(
                f"Instagram returned HTTP {control_status} from the "
                "post-rupload control current_user GET; an explicit "
                "Instagram response does not by itself indicate a proxy failure.",
                ErrorKind.UNKNOWN, retryable=True,
                raw=control_exception or rupload_exc,
                short=f"Instagram current_user HTTP {control_status}")
        if control_status == 200:
            return EngineError(
                message, ErrorKind.UNKNOWN, retryable=True,
                raw=rupload_exc,
                short="rupload rejection; current_user 200 without user.pk")
        if control_exception is not None:
            return classify_exception(control_exception)
        return EngineError(
            message, ErrorKind.UNKNOWN, retryable=True,
            raw=rupload_exc,
            short="rupload rejection; current_user control GET had no response")

    def upload(self, video: Path, caption: str,
               thumb: Path | None = None) -> UploadResult:
        started = time.time()
        should_stop = getattr(self, "should_stop", None)
        if callable(should_stop) and should_stop():
            raise EngineError("залив остановлен пользователем", ErrorKind.UNKNOWN,
                              retryable=False, short="остановлено пользователем")
        if not self._logged_in:
            self.login()

        video = Path(video)
        if not video.exists():
            raise EngineError(f"файл не найден: {video}", ErrorKind.MEDIA, False)

        caption = self._clean_caption(caption)
        size_mb = video.stat().st_size / 1024 / 1024
        self.step(f"файл {video.name} · {size_mb:.1f} МБ · "
                  f"подпись {len(caption)} симв.", "upload")

        # Native configure can choose a poster frame itself. Upload a separate
        # cover rupload only when its preset toggle is enabled; a disabled
        # cover must not be synthesized/uploaded as a custom cover.
        cover_enabled = self._cover_toggle_enabled(thumb)
        cover_raw = b""
        if cover_enabled:
            supplied_thumb = Path(thumb) if thumb else None
            try:
                supplied_thumb_valid = bool(
                    supplied_thumb is not None
                    and supplied_thumb.is_file()
                    and supplied_thumb.stat().st_size > 0)
            except OSError:
                supplied_thumb_valid = False
            generated_thumb_path = None
            try:
                thumb = self._ensure_thumb(video, thumb)
                cover_path = Path(thumb) if thumb else None
                if not supplied_thumb_valid:
                    generated_thumb_path = cover_path
                if cover_path is not None and cover_path.is_file():
                    cover_raw = cover_path.read_bytes()
                if not cover_raw:
                    raise EngineError(
                        "не смог прочитать включённую обложку — залив отменён",
                        ErrorKind.MEDIA, False, short="нет обложки для залива")
            finally:
                # Once materialized as bytes the generated frame is no longer
                # needed. Worker-provided covers are left to its scope cleanup.
                self._discard_generated_thumb(generated_thumb_path)

        from .. import ios_upload
        from .. import media as _media
        prepared_media: tuple[bytes, dict, bool] | None = None
        last_err: EngineError | None = None
        for attempt in range(1, self.max_retries + 1):
            if callable(should_stop) and should_stop():
                raise EngineError("залив остановлен пользователем", ErrorKind.UNKNOWN,
                                  retryable=False, short="остановлено пользователем")
            try:
                self.step(f"загружаю видео в Instagram · попытка "
                          f"{attempt}/{self.max_retries}", "upload")

                # Reels requires H.264 + yuv420p + AAC. Prepare once per
                # publication, not once per network retry: a failed rupload
                # must not trigger another full transcode of the same video.
                if prepared_media is None:
                    try:
                        with tempfile.TemporaryDirectory(
                                prefix="kr_reels_media_") as media_tmp:
                            prepared_video, probe_info, transcoded = (
                                _media.prepare_reels_video(
                                    video, Path(media_tmp) / "reels-compatible.mp4"))
                            raw = prepared_video.read_bytes()
                            meta = {
                                "width": probe_info.width,
                                "height": probe_info.height,
                                "duration_sec": probe_info.duration,
                                "duration_ms": int(probe_info.duration * 1000),
                                "size": len(raw),
                                "fps": getattr(probe_info, "fps", 0) or 0,
                            }
                        prepared_media = (raw, meta, transcoded)
                    except _media.MediaError as exc:
                        raise EngineError(
                            f"видео несовместимо с Reels: {exc}", ErrorKind.MEDIA,
                            retryable=False, raw=exc,
                            short="неподходящий формат видео") from exc
                raw, meta, transcoded = prepared_media
                if transcoded and attempt == 1:
                    self.step("видео приведено к H.264/yuv420p/AAC для Reels",
                              "upload")

                upload_id = str(int(time.time() * 1000))
                # Native chain: video rupload → optional cover rupload →
                # configure_to_clips. A disabled cover toggle never causes a
                # synthesized image upload; Instagram uses poster_frame_index.
                try:
                    tw = (float(self.settings.get("ios_transcode_wait_min",
                                                  4.0)),
                          float(self.settings.get("ios_transcode_wait_max",
                                                  6.0)))
                except (TypeError, ValueError):
                    tw = ios_upload.TRANSCODE_WAIT
                # Обложка уходит одним готовым JPEG: ffmpeg-кадр и
                # перекомпилированный mp4 — не один и тот же кадр.
                from .. import ios_session as _ios_meta
                _acc = dict(self.account or {})
                network_profile = (getattr(self, "_egress_locale_profile", {})
                                   or {})
                profile_tz = str(
                    network_profile.get("resolved_timezone")
                    or network_profile.get("iana_tz") or "").strip()
                manual_fixed_offset = (
                    network_profile.get("tz_offset_source") == "manual"
                    and network_profile.get("timezone_source") != "manual")
                tz_name = ("" if manual_fixed_offset else profile_tz or str(
                    ((_ios_meta.dump_from_account(_acc) or {})
                     .get("ua_profile") or {}).get("tz_name") or ""))
                # Reuse the task-start account proof. NativeIosClient refreshes
                # routing state only when its TTL expires or after a real auth
                # rejection; do not force current_user once per Reel.
                result_body = ios_upload.publish_reels(
                    self.cl, video_bytes=raw, caption=caption,
                    video_meta=meta, cover_bytes=cover_raw,
                    cover_enabled=cover_enabled,
                    upload_id=upload_id, waterfall_id=str(uuid.uuid4()),
                    transcode_wait=tw,
                    show_in_grid=self._share_to_feed(), tz_name=tz_name)
                if not isinstance(result_body, dict):
                    raise EngineError(
                        "configure_to_clips вернул некорректный ответ",
                        ErrorKind.PARSE, retryable=True, raw=result_body)
                result_status = str(result_body.get("status") or "").lower()
                has_challenge = _has_challenge_response(result_body)
                if result_status in {"fail", "error"} or has_challenge:
                    raw_response = json.dumps(result_body, ensure_ascii=False)
                    safe_response = http_log.mask_secrets(
                        raw_response, max_length=8192)
                    log.error("configure_to_clips returned status=%s Instagram response=%s",
                              result_status, safe_response)
                    classified = classify_exception(RuntimeError(raw_response))
                    if classified.kind in (
                            ErrorKind.BANNED, ErrorKind.CHALLENGE,
                            ErrorKind.SESSION, ErrorKind.AUTH,
                            ErrorKind.THROTTLE, ErrorKind.LOGIN_DELAY):
                        raise classified
                    if result_status not in {"fail", "error"}:
                        raise EngineError(
                            f"configure_to_clips вернул challenge: "
                            f"{safe_response[:500]}",
                            ErrorKind.UNKNOWN, retryable=False, raw=result_body)
                    raise EngineError(
                        f"configure_to_clips отказал: {safe_response[:500]}",
                        ErrorKind.MEDIA, retryable=False, raw=result_body)
                if result_status != "ok":
                    raw_response = json.dumps(result_body, ensure_ascii=False)
                    safe_response = http_log.mask_secrets(
                        raw_response, max_length=8192)
                    log.error("configure_to_clips did not confirm status=ok; "
                              "Instagram response=%s", safe_response)
                    # A successful-looking but unrecognized/empty response may
                    # still mean the Reel was committed. Never re-upload the
                    # video or cover on this ambiguous outcome.
                    raise EngineError(
                        "configure_to_clips не подтвердил публикацию "
                        f"(status={result_status or 'missing'})",
                        ErrorKind.PARSE, retryable=False, raw=result_body)
                pk = self._media_pk(result_body)
                code = self._media_code(result_body)
                if not pk or not code:
                    raw_response = json.dumps(result_body, ensure_ascii=False)
                    safe_response = http_log.mask_secrets(
                        raw_response, max_length=8192)
                    log.error("configure_to_clips returned incomplete media identity; "
                              "Instagram response=%s", safe_response)
                    raise EngineError(
                        "configure_to_clips не подтвердил публикацию "
                        "(требуются media.pk и media.code)", ErrorKind.PARSE,
                        retryable=False, raw=result_body)

                self.step("видео принято, публикую", "publish")
                self.save()
                kind_path = "reel" if self.upload_mode == "clip" else "p"
                result = UploadResult(
                    ok=True, media_pk=pk, media_code=code,
                    url=f"https://www.instagram.com/{kind_path}/{code}/",
                    engine=self.name,
                    duration_sec=round(time.time() - started, 1),
                    raw=result_body,
                )

                if self.verify:
                    self.step("проверяю, что пост реально виден", "verify")
                    result.verified = self.verify_upload(result)
                    if not result.verified:
                        result.warning = "залито, но проверку не подтвердило"
                        self.step("⚠️ пост не подтвердился проверкой",
                                  "verify", "warn")

                self.step(f"✅ залито за {result.duration_sec}с · {result.url}",
                          "done")
                return result

            except Exception as exc:  # noqa: BLE001
                try:
                    if getattr(self, "_saved_delay_x", None) is not None:
                        self.cl.delay_range = self._saved_delay_x
                except Exception:  # noqa: BLE001
                    pass
                if self._is_rupload_login_rejection(exc):
                    # The upload may only be classified as SESSION after a
                    # fresh post-rejection current_user GET, even if an earlier
                    # preflight did not set the local confirmation flag.
                    last_err = self._control_rupload_session(exc)
                else:
                    last_err = classify_exception(exc)
                self.step(f"попытка {attempt} упала: {last_err.kind.value} · "
                          f"{str(exc)[:120]}", "upload", "warn")

                if not last_err.retryable:
                    raise last_err

                if last_err.kind == ErrorKind.SESSION:
                    # Control current_user rejected the session. Перелогиниваться
                    # НЕЛЬЗЯ: у iOS-аккаунта нет пароля — login() просто
                    # пересоберёт тот же клиент с тем же мёртвым токеном, и
                    # пачка поедет по кругу (3 попытки × N роликов), а
                    # Instagram за такие повторы выдаёт бан. Сразу отдаём
                    # управление воркеру: тот пометит аккаунт и остановит
                    # задачу. Файл сессии при этом НЕ затираем.
                    self.step("⛔ сессия истекла (login_required) — залив "
                              "остановлен, перелогин невозможен", "session",
                              "error")
                    raise EngineError(
                        f"Сессия истекла (login_required): "
                        f"{_strip_kind_prefix(str(exc))[:200]}",
                        ErrorKind.SESSION, False, raw=exc,
                        short="Сессия истекла (login_required)")

                if attempt < self.max_retries:
                    delay = min(120, (2 ** attempt) * 10 + random.uniform(0, 15))
                    self.step(f"жду {delay:.0f}с перед повтором", "retry")
                    deadline = time.monotonic() + delay
                    while time.monotonic() < deadline:
                        if callable(should_stop) and should_stop():
                            raise EngineError("залив остановлен пользователем",
                                              ErrorKind.UNKNOWN, retryable=False,
                                              short="остановлено пользователем")
                        time.sleep(min(0.5, deadline - time.monotonic()))

        raise last_err or EngineError("залив не удался", ErrorKind.UNKNOWN, True)

    def _share_to_feed(self) -> bool:
        """Показывать превью Reels в сетке профиля."""
        return self._flag_is_on(self.settings.get("share_to_feed", "1"))

    @staticmethod
    def _clean_caption(caption: str) -> str:
        """Instagram: 2200 символов, 30 хэштегов, 20 упоминаний."""
        caption = (caption or "").strip()
        if len(caption) > 2200:
            caption = caption[:2197] + "..."
        tags = [w for w in caption.split() if w.startswith("#")]
        if len(tags) > 30:
            keep, seen = [], 0
            for word in caption.split():
                if word.startswith("#"):
                    seen += 1
                    if seen > 30:
                        continue
                keep.append(word)
            caption = " ".join(keep)
        return caption

    def verify_upload(self, result: UploadResult) -> bool:
        """Confirm the published media by its returned ID and/or shortcode."""
        if not result.media_pk or not self.cl:
            return False
        for attempt in range(3):
            try:
                time.sleep(3 + attempt * 4)
                info = self._unsupported_native(
                    "media_info", result.media_pk, use_cache=False)
                if not info:
                    continue
                got_pk = self._media_pk(info)
                got_code = self._media_code(info)
                if (result.media_pk and got_pk == result.media_pk) or (
                        result.media_code and got_code == result.media_code):
                    return True
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] верификация %d: %s",
                          self.account_name, attempt + 1, exc)
        return False

    # ---------------- здоровье ----------------

    def health(self) -> HealthStatus:
        try:
            if not self._logged_in:
                self.login()
            self._unsupported_native("get_timeline_feed", )
            ip = ""
            if self.proxy_dsn:
                from ..proxies import check
                ip = check(self.proxy_dsn, timeout=12).get("ip", "")
            return HealthStatus(True, self.name, True, ip, "сессия жива")
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            return HealthStatus(False, self.name, False, "", str(err))

    def close(self) -> None:
        """Persist this account's state and close its private HTTP transport."""
        client = self.cl
        try:
            self.save()
        finally:
            self.cl = None
            self._logged_in = False
            transport = getattr(client, "private", None)
            close = getattr(transport, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as exc:  # noqa: BLE001
                    log.debug("[%s] закрытие HTTP-транспорта: %s",
                              self.account_name, exc)

    # ---------------- статистика ----------------

    def account_info(self) -> AccountInfo:
        if not self._logged_in:
            self.login()
        try:
            info = self.cl.get_current_user()
            info = info.get("user") if isinstance(info, dict) else {}
            return AccountInfo(
                user_id=str(info.get("pk") or info.get("id") or self.cl.user_id),
                username=str(info.get("username") or self.username),
                followers=int(info.get("follower_count") or 0),
                following=int(info.get("following_count") or 0),
                media_count=int(info.get("media_count") or 0),
                is_private=bool(info.get("is_private", False)),
            )
        except Exception as exc:  # noqa: BLE001
            raise classify_exception(exc) from exc

    def user_medias(self, amount: int = 20) -> list[dict]:
        raise EngineError("Native API: media listing is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def insights(self, media_pk: str) -> dict:
        """Только для профессиональных аккаунтов, иначе пусто."""
        try:
            if not self._logged_in:
                self.login()
            data = self._unsupported_native("insights_media", media_pk)
            if isinstance(data, list) and data:
                data = data[0]
            values = {}
            if isinstance(data, dict):
                for item in data.get("values", []):
                    values[item.get("name")] = item.get("value")
            return {"shares": values.get("shares", 0),
                    "saves": values.get("saved", 0),
                    "reach": values.get("reach", 0),
                    "plays": values.get("plays", 0)}
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] insights недоступны: %s", self.account_name, exc)
            return {}

    # ================= сторис со стикером ссылки =================
    # Сетевые вызовы Instagram. Всё, что связано с подготовкой файла
    # и расчётом координат, лежит в kraken/stories.py — здесь только сеть.

    def story_upload(self, path: Path, links: list | None = None,
                     caption: str = "") -> str:
        raise EngineError("Native API: story upload is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def highlight_create(self, title: str, story_ids: list[str],
                         cover_path: Path | None = None) -> str:
        """Создать «Актуальное» из залитых сторис. Возвращает pk."""
        if not self._logged_in:
            self.login()
        if not story_ids:
            return ""
        # Обложку ставим из папки с обложками: заливаем её как сторис
        # и берём её pk — так Instagram принимает crop_rect.
        cover_id = ""
        if cover_path and Path(cover_path).exists():
            try:
                cover_story = self._unsupported_native("photo_upload_to_story", Path(cover_path))
                cover_id = str(getattr(cover_story, "pk", "") or "")
            except Exception as exc:  # noqa: BLE001
                log.warning("[%s] обложка Highlights не залита: %s",
                            self.account_name, exc)
        hl = self._unsupported_native("highlight_create",
            title=title or "Info", story_ids=story_ids,
            cover_story_id=cover_id)
        return str(getattr(hl, "pk", "") or "")

    # ================= упаковка и очистка профиля =================

    def change_avatar(self, path: Path) -> bool:
        """Set a profile photo through the native iOS upload protocol."""
        self._kraken_avatar_ig_status = ""
        if not self._logged_in:
            self.login()
        path = Path(path)
        if not path.is_file():
            raise FileNotFoundError(f"файл аватарки не найден: {path}")

        from .. import ios_avatar
        private_session = getattr(self.cl, "private", None)
        has_avatar_fallback = callable(
            getattr(private_session, "post", None))
        if isinstance(self.cl, tls.NativeIosClient) or has_avatar_fallback:
            # NativeIosClient handles both steps directly. A legacy wrapper
            # with a private transport uses ios_avatar's manual iOS rupload
            # and signed bind; both preserve rupload auth rejections for a
            # post-failure current_user control.
            try:
                result = ios_avatar.set_profile_picture(
                    self.cl, path, dump=False,
                    raise_native_http_errors=True)
                self._kraken_avatar_ig_status = (
                    (result.get("ig_status") if isinstance(result, dict) else None)
                    or getattr(self.cl, "_kraken_avatar_ig_status", "") or "")
            except Exception as exc:  # noqa: BLE001
                self._kraken_avatar_ig_status = (
                    getattr(exc, "avatar_ig_status", None)
                    or getattr(self.cl, "_kraken_avatar_ig_status", "") or "")
                response = getattr(exc, "response", None)
                try:
                    status = int(getattr(response, "status_code", 0) or 0)
                except (TypeError, ValueError):
                    status = 0
                endpoint = (getattr(exc, "_kraken_endpoint", "")
                            or getattr(exc, "_kraken_request_path", "")
                            or getattr(response, "url", ""))
                if (status == 400
                        and http_log.is_change_profile_picture_url(endpoint)):
                    reason = str(getattr(exc, "avatar_update_reason", "") or
                                 http_log.change_profile_picture_failure_reason(
                                     getattr(response, "text", ""),
                                     url=endpoint, http_status=status))
                    try:
                        exc.avatar_update_status = "failed"
                        exc.avatar_update_reason = reason
                        exc._kraken_endpoint = endpoint
                        exc._kraken_request_path = endpoint
                    except Exception:  # noqa: BLE001
                        pass
                if self._is_rupload_login_rejection(exc):
                    raise self._control_rupload_session(exc) from exc
                if self._fallback_requires_session_stop(exc):
                    raise EngineError(
                        "Native avatar profile change exhausted or skipped "
                        "its single auth-mode fallback; profile changes are "
                        "stopped until the iOS session is refreshed.",
                        ErrorKind.SESSION, retryable=False, raw=exc,
                        short="auth_mode_fallback_failed: session_expired") from exc
                raise
            if not result.get("ok"):
                error = RuntimeError(
                    result.get("error") or "Native iOS не подтвердил смену аватарки")
                try:
                    error.avatar_update_status = str(
                        result.get("avatar_update_status") or "failed").lower()
                    error.avatar_update_reason = str(
                        result.get("avatar_update_reason") or "")
                    status = int(result.get("avatar_update_http_status") or 0)
                    if 100 <= status <= 599:
                        error.avatar_update_http_status = status
                    ig_status = (result.get("ig_status")
                                 or self._kraken_avatar_ig_status)
                    if ig_status:
                        error.avatar_ig_status = ig_status
                    error._kraken_endpoint = (
                        "/api/v1/accounts/change_profile_picture/")
                    error._kraken_request_path = error._kraken_endpoint
                except (TypeError, ValueError, AttributeError):
                    pass
                raise error
        else:
            # Keep simple legacy clients that expose only this convenience
            # method compatible, while still checking a response-bearing
            # rupload auth rejection before classifying it.
            image_bytes, _mime = ios_avatar._image_bytes(path)
            upload_id = str(int(time.time() * 1000))
            try:
                result = self.cl.change_profile_picture(image_bytes, upload_id)
                self._kraken_avatar_ig_status = (
                    str(result.get("status") or "")
                    if isinstance(result, dict) else "")
            except Exception as exc:  # noqa: BLE001
                self._kraken_avatar_ig_status = (
                    getattr(exc, "avatar_ig_status", None)
                    or getattr(self.cl, "_kraken_avatar_ig_status", "") or "")
                if self._is_rupload_login_rejection(exc):
                    raise self._control_rupload_session(exc) from exc
                raise
            if (result is False
                    or (isinstance(result, dict)
                        and str(result.get("status") or "").lower()
                        in {"fail", "error"})):
                detail = (result.get("message") or result
                          if isinstance(result, dict)
                          else "клиент вернул отказ")
                raise RuntimeError(
                    "Instagram rejected avatar change: " + str(detail)[:200])
        self.save()
        return True

    @staticmethod
    def _profile_edit_failure(result) -> str:
        """Return a redacted diagnostic unless edit_profile explicitly says ok."""
        if (isinstance(result, dict)
                and str(result.get("status") or "").strip().lower() == "ok"):
            return ""
        if isinstance(result, dict):
            detail = result.get("message") or result
        else:
            detail = "edit_profile response did not confirm status=ok"
        try:
            return http_log.mask_trace_text(detail)[:200]
        except Exception:  # noqa: BLE001
            return "edit_profile response was rejected"

    @staticmethod
    def _edit_profile_bio_response(result):
        """Return (present, value) for the response's actual biography field."""
        if not isinstance(result, dict):
            return False, None
        user = result.get("user")
        if isinstance(user, dict) and "biography" in user:
            return True, user.get("biography")
        if "biography" in result:
            return True, result.get("biography")
        return False, None

    @classmethod
    def _bio_update_response_status(cls, result, requested_bio):
        if (not isinstance(result, dict)
                or str(result.get("status") or "").strip().lower() != "ok"):
            return "failed", False, None
        if result.get("skipped"):
            # account_edit only skips after a live profile read matched the
            # requested value; this is verified current state, not a new POST.
            return "updated", False, None
        present, returned = cls._edit_profile_bio_response(result)
        if not present:
            return "unconfirmed", False, None
        if returned == requested_bio:
            return "updated", True, returned
        return "mismatch", True, returned

    def _trace_edit_profile_bio_result(self, requested_bio, result, status,
                                       *, changed: bool) -> None:
        present, returned = self._edit_profile_bio_response(result)
        returned_length = (len(str(returned)) if present and returned is not None
                           else 0 if present else None)
        metadata = getattr(
            getattr(self, "cl", None), "_kraken_last_edit_profile_metadata", {})
        metadata = metadata if isinstance(metadata, dict) else {}
        try:
            http_log.trace_edit_profile_fields(
                stage="result",
                requested_fields=metadata.get("requested_fields", ["biography"]),
                sent_fields=metadata.get("sent_fields", ["biography"]),
                skipped_missing_fields=metadata.get(
                    "skipped_missing_fields", []),
                name_source=metadata.get("name_source", "missing"),
                bio_update_status=status,
                bio_len_requested=len(requested_bio),
                bio_len_returned=returned_length,
                bio_returned_present=present,
                changed=changed,
                changed_fields=metadata.get("changed_fields", []))
        except Exception as exc:  # noqa: BLE001
            log.debug("edit_profile bio result trace skipped: %s",
                      type(exc).__name__)
        self._kraken_bio_update_status = status
        self._kraken_bio_update_changed = bool(changed)

    def change_bio(self, bio: str, *, requested_fields=None) -> bool:
        """Update biography and accept success only when the server confirms it."""
        if not self._logged_in:
            self.login()
        bio = str(bio or "")[:150]
        requested = ("biography",) if requested_fields is None else requested_fields
        self._kraken_bio_update_status = ""
        self._kraken_bio_update_changed = False
        self._kraken_bio_update_step_emitted = False
        try:
            result = self._account_edit_with_control_get(
                requested_fields=requested, biography=bio)
        except Exception:
            self._trace_edit_profile_bio_result(
                bio, {}, "failed", changed=False)
            raise

        status, returned_present, returned = self._bio_update_response_status(
            result, bio)
        verification_result = result
        verified_by_get = False
        if status == "unconfirmed":
            getter = getattr(self.cl, "get_current_user", None)
            if callable(getter):
                try:
                    verification_result = getter()
                except Exception as exc:  # noqa: BLE001
                    log.debug("bio confirmation current_user GET failed: %s",
                              type(exc).__name__)
                else:
                    returned_present, returned = self._edit_profile_bio_response(
                        verification_result)
                    if returned_present:
                        verified_by_get = True
                        status = ("updated" if returned == bio else "mismatch")

        if status == "updated" and verified_by_get:
            persist = getattr(
                self.cl, "_persist_profile_fields_to_store", None)
            if callable(persist):
                try:
                    persist({"biography": bio}, ("biography",))
                except Exception:
                    self._trace_edit_profile_bio_result(
                        bio, verification_result, "failed", changed=False)
                    raise

        changed = bool(status == "updated" and not (
            isinstance(result, dict) and result.get("skipped")))
        self._trace_edit_profile_bio_result(
            bio, verification_result, status, changed=changed)
        if status == "failed":
            failure = self._profile_edit_failure(result)
            raise RuntimeError("Instagram rejected bio update: " + failure)
        if status in {"unconfirmed", "mismatch"}:
            invalidate = getattr(
                self.cl, "_invalidate_current_edit_fields_cache", None)
            if callable(invalidate):
                invalidate()
            message = ("bio_update_status=mismatch" if status == "mismatch"
                       else "bio_update_status=unconfirmed")
            self._kraken_bio_update_step_emitted = True
            self.step(message + " · био не подтверждено", "profile", "warn")
            return False

        self.save()
        if isinstance(result, dict) and result.get("skipped"):
            self._kraken_bio_update_step_emitted = True
            self.step("био уже совпадает с текущим", "profile")
            return True
        self._kraken_bio_update_step_emitted = True
        self.step(f"био обновлено · {len(bio)} симв.", "profile")
        return True

    def change_name(self, first_name: str, *, requested_fields=None) -> bool:
        """Update the display name while preserving live account-edit fields."""
        if not self._logged_in:
            self.login()
        name = str(first_name or "").strip()[:30]
        requested = ("first_name",) if requested_fields is None else requested_fields
        result = self._account_edit_with_control_get(
            requested_fields=requested, first_name=name)
        failure = self._profile_edit_failure(result)
        if failure:
            raise RuntimeError("Instagram rejected name update: " + failure)
        self.save()
        if isinstance(result, dict) and result.get("skipped"):
            self.step("имя профиля уже совпадает с текущим", "profile")
            return True
        self.step(f"имя профиля обновлено · {len(name)} симв.", "profile")
        return True

    def my_media_ids(self, limit: int = 30) -> list[str]:
        """Свои посты для очистки профиля (только фото/видео, не reels-архив)."""
        if not self._logged_in:
            self.login()
        medias = self._unsupported_native("user_medias", self.cl.user_id, amount=limit)
        return [str(m.pk) for m in medias]

    def delete_media(self, media_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            return bool(self._unsupported_native("media_delete", media_pk))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] удалить пост %s: %s", self.account_name,
                        media_pk, exc)
            return False

    def my_story_ids(self) -> list[str]:
        """Свои активные сторис (архив Instagram не трогаем)."""
        if not self._logged_in:
            self.login()
        try:
            stories = self._unsupported_native("user_stories", self.cl.user_id)
            return [str(s.pk) for s in stories]
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] список сторис: %s", self.account_name, exc)
            return []

    def delete_story(self, story_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            return bool(self._unsupported_native("story_delete", story_pk))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] удалить сторис %s: %s", self.account_name,
                        story_pk, exc)
            return False

    def my_highlight_ids(self) -> list[str]:
        if not self._logged_in:
            self.login()
        try:
            hls = self._unsupported_native("user_highlights", self.cl.user_id)
            return [str(h.pk) for h in hls]
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] список Highlights: %s", self.account_name, exc)
            return []

    def delete_highlight(self, highlight_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            return bool(self._unsupported_native("highlight_delete", highlight_pk))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] удалить Highlight %s: %s", self.account_name,
                        highlight_pk, exc)
            return False

    def first_comment(self, media_pk: str, text: str) -> bool:
        """Первый комментарий под своим Reels (CTA-мостик в сторис)."""
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("media_comment", media_pk, text)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] первый комментарий: %s", self.account_name, exc)
            return False

    # ==================================================================
    # Волна 6: действия сценариев (Снайпер / Фарм / Массфолловинг)
    # Все методы возвращают результат, а при антиспаме БРОСАЮТ EngineError
    # с kind=ACTION_BLOCK — воркер по нему мягко завершает аккаунт.
    # ==================================================================

    def _unsupported_native(self, method: str, *args, **kwargs):
        raise EngineError(f"Native API: {method} is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def _raise_if_blocked(self, exc: Exception):
        """Превратить антиспам Instagram в ACTION_BLOCK, остальное — выше."""
        from ..engines.base import classify_exception
        err = classify_exception(exc)
        raise err from exc

    # ---------- подготовка фото и каруселей ----------

    def photo_upload(self, path: Path, caption: str,
                     location: dict | None = None) -> str:
        """Одиночный фото-пост. Возвращает media_pk."""
        if not self._logged_in:
            self.login()
        data = Path(path).read_bytes()
        upload_id = str(int(time.time() * 1000))
        try:
            self.cl.upload_photo(Path(path).name, data, upload_id)
        except Exception as exc:  # noqa: BLE001
            if self._is_rupload_login_rejection(exc):
                raise self._control_rupload_session(exc) from exc
            raise
        result = self.cl._form("/api/v1/media/configure/?photo=1", {
            "upload_id": upload_id, "caption": caption or "",
            "device_id": self.cl.uuids.get("device_id", "")})
        return self._media_pk(result)

    def album_upload(self, paths: list[Path], caption: str,
                     location: dict | None = None) -> str:
        """Фото-карусель (2–10 фото). Возвращает media_pk."""
        if not self._logged_in:
            self.login()
        if not paths:
            return ""
        raise EngineError("Native API: album upload is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def _location_obj(self, location: dict | None):
        """Normalize cached location data for native payloads."""
        if not location:
            return None
        try:
            return {"pk": str(location["pk"]), "name": location.get("name", ""),
                    "lat": float(location.get("lat") or 0),
                    "lng": float(location.get("lng") or 0)}
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] геометка не собрана: %s", self.account_name, exc)
            return None

    def find_location(self, query: str) -> dict | None:
        """Найти локацию по названию. Возвращает dict для кэша."""
        if not self._logged_in:
            self.login()
        try:
            found = self._unsupported_native("location_search_name", query)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] поиск локации «%s»: %s", self.account_name,
                      query, exc)
            return None
        if not found:
            return None
        best = found[0]
        return {"pk": str(best.pk), "name": best.name,
                "lat": float(best.lat or 0), "lng": float(best.lng or 0)}

    # ---------- ссылка в шапке профиля ----------

    def set_bio_link(self, url: str, title: str = "") -> bool:
        """Проверить ссылку в описании после сохранения.

        Instagram на iOS-API принимает ссылку в биографии и на личный
        профиль. Порядок: сохраняем описание со ссылкой, затем читаем
        профиль и убеждаемся, что ссылка на месте.
        """
        if not self._logged_in:
            self.login()
        bio = self._bio_with_link(url, title)
        # Через нативный POST edit_profile — тот же заголовочный набор, что
        # у остальных POST. Раньше здесь был _unsupported_native, то есть
        # тихий отказ: ссылка в описании не ставилась, а лог обещал успех.
        try:
            result = self._account_edit_with_control_get(
                requested_fields=("biography",), biography=bio)
        except Exception:
            self._trace_edit_profile_bio_result(
                bio, {}, "failed", changed=False)
            raise
        status, _returned_present, _returned = self._bio_update_response_status(
            result, bio)
        changed = bool(status == "updated" and not (
            isinstance(result, dict) and result.get("skipped")))
        self._trace_edit_profile_bio_result(
            bio, result, status, changed=changed)
        if status == "failed":
            failure = self._profile_edit_failure(result)
            raise RuntimeError("Instagram rejected bio link update: " + failure)
        if status in {"unconfirmed", "mismatch"}:
            invalidate = getattr(
                self.cl, "_invalidate_current_edit_fields_cache", None)
            if callable(invalidate):
                invalidate()
            return False
        # проверка после сохранения: Instagram мог обрезать или отклонить
        try:
            me = self.cl.get_current_user()
            me = me.get("user") if isinstance(me, dict) else {}
            got = (me.get("biography", "") or "")
            if url and url not in got:
                log.warning("[%s] ссылка не появилась в описании",
                            self.account_name)
                return False
        except Exception:  # noqa: BLE001
            # не смогли проверить — не считаем провалом, сохранили же
            pass
        return True

    def _bio_with_link(self, url: str, title: str = "") -> str:
        """Собрать описание: текущее + строка со ссылкой в конце."""
        try:
            me = self.cl.get_current_user()
            me = me.get("user") if isinstance(me, dict) else {}
            current = me.get("biography", "") or ""
        except Exception:  # noqa: BLE001
            current = ""
        # ссылку ставим отдельной строкой в конце — так её видно в шапке
        line = f"{title} {url}".strip() if title else url
        # убираем прежние ссылки, чтобы не копились дубли
        keep = [ln for ln in current.splitlines()
                if "http://" not in ln and "https://" not in ln]
        merged = "\n".join(keep + [line]).strip()
        return merged[:150]

    # ---------- перевод в профессиональный аккаунт ----------

    def switch_professional(self, kind: str = "creator",
                            category: str = "Digital Creator") -> bool:
        """Перевод в Creator/Business — ТОЛЬКО при явном тумблере.

        Instagram принимает это отдельным запросом; библиотека
        пробрасывает его через native request. Ошибку не роняем —
        возвращаем False, чтобы залив продолжился.
        """
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("account_edit", professional_account=True,
                                 account_type=kind, category=category)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] перевод в %s не удался: %s", self.account_name,
                        kind, exc)
            return False

    # ---------- Снайпер ----------

    def target_medias(self, username: str, amount: int = 1) -> list[dict]:
        """Последние посты цели: [{'pk','code'}]."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", username)
            medias = self._unsupported_native("user_medias", uid, amount=max(1, amount))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] посты @%s: %s", self.account_name, username, exc)
            return []
        return [{"pk": str(m.pk), "code": m.code} for m in medias]

    def media_pk_from_code(self, code: str) -> str:
        if not self._logged_in:
            self.login()
        return str(self._unsupported_native("media_pk_from_code", code))

    def current_username(self) -> str:
        """Логин, под которым реально вошли."""
        if not self._logged_in:
            self.login()
        try:
            return self.cl.username or ""
        except Exception:  # noqa: BLE001
            return ""

    def like_media(self, media_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("media_like", media_pk)
            return True
        except Exception as exc:  # noqa: BLE001
            self._raise_if_blocked(exc)
            return False

    def save_media(self, media_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("media_save", media_pk)
            return True
        except Exception as exc:  # noqa: BLE001
            self._raise_if_blocked(exc)
            return False

    def comment_media(self, media_pk: str, text: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("media_comment", media_pk, text)
            return True
        except Exception as exc:  # noqa: BLE001
            self._raise_if_blocked(exc)
            return False

    # ---------- Фарм ----------

    def farm_medias(self, feed: bool = True, reels: bool = True,
                    tags: list[str] | None = None, amount: int = 30) -> list:
        """Собрать посты для просмотра из выбранных источников."""
        if not self._logged_in:
            self.login()
        items: list = []
        if reels:
            try:
                items.extend(self._unsupported_native("reels", amount=max(1, amount // 2)))
            except Exception:  # noqa: BLE001
                pass
        if feed:
            try:
                data = self._unsupported_native("get_timeline_feed", )
                items.extend(data.get("feed_items", []) or [])
            except Exception:  # noqa: BLE001
                pass
        if tags:
            for tag in tags[:3]:
                try:
                    items.extend(self._unsupported_native("hashtag_medias_top", tag,
                                                            amount=max(1, amount // 6)))
                except Exception:  # noqa: BLE001
                    continue
        return items

    # ---------- Массфолловинг ----------

    def user_id_by_username(self, username: str) -> str:
        if not self._logged_in:
            self.login()
        try:
            return str(self._unsupported_native("user_id_from_username", username))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] id @%s: %s", self.account_name, username, exc)
            return ""

    def follow_user(self, user_id: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("user_follow", user_id)
            return True
        except Exception as exc:  # noqa: BLE001
            self._raise_if_blocked(exc)
            return False

    def unfollow_user(self, user_id: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("user_unfollow", user_id)
            return True
        except Exception as exc:  # noqa: BLE001
            self._raise_if_blocked(exc)
            return False

    def donor_followers(self, donor: str, amount: int = 50) -> list[dict]:
        """Подписчики донора: [{'pk','username'}]."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", donor)
            users = self._unsupported_native("user_followers", uid, amount=amount)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] подписчики @%s: %s", self.account_name, donor, exc)
            return []
        out = []
        if isinstance(users, dict):
            for pk, u in users.items():
                out.append({"pk": str(getattr(u, "pk", pk)),
                            "username": getattr(u, "username", "")})
        return out

    def donor_likers(self, donor: str, amount: int = 50) -> list[dict]:
        """Кто лайкнул последний пост донора."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", donor)
            medias = self._unsupported_native("user_medias", uid, amount=1)
            if not medias:
                return []
            likers = self._unsupported_native("media_likers", medias[-1].pk)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] лайкнувшие @%s: %s", self.account_name, donor, exc)
            return []
        return [{"pk": str(u.pk), "username": u.username} for u in likers][:amount]

    def my_following(self, amount: int = 200) -> list[dict]:
        """На кого подписан сам аккаунт: [{'pk','username'}]."""
        if not self._logged_in:
            self.login()
        try:
            users = self._unsupported_native("user_following", self.cl.user_id, amount=amount)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] подписки: %s", self.account_name, exc)
            return []
        out = []
        if isinstance(users, dict):
            for pk, u in users.items():
                out.append({"pk": str(getattr(u, "pk", pk)),
                            "username": getattr(u, "username", "")})
        return out

    def is_mutual(self, user_id: str) -> bool:
        """Взаимная ли подписка: подписан ли он на меня.

        user_info() этого не знает — там только счётчики. Нужен отдельный
        запрос отношений friendships/show, он отдаёт followed_by/following.
        """
        if not self._logged_in:
            self.login()
        try:
            rel = self._unsupported_native("user_friendship_v1", user_id)
            return bool(getattr(rel, "followed_by", False))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] взаимность %s: %s", self.account_name, user_id, exc)
            return False
