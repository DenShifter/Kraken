"""
KRAKEN В· API-РґРІРёР¶РѕРє (legacy client).

Р”РѕРІРµРґС‘РЅ РґРѕ РїСЂРѕРґР°РєС€РµРЅР°:
  вЂў СЃС‚Р°Р±РёР»СЊРЅС‹Р№ РѕС‚РїРµС‡Р°С‚РѕРє СѓСЃС‚СЂРѕР№СЃС‚РІР° РЅР° Р°РєРєР°СѓРЅС‚ (РЅРµ РјРµРЅСЏРµС‚СЃСЏ РјРµР¶РґСѓ Р·Р°РїСѓСЃРєР°РјРё)
  вЂў СЃРµСЃСЃРёСЏ Р¶РёРІС‘С‚ РјРµСЃСЏС†Р°РјРё, РїР°СЂРѕР»СЊ РґС‘СЂРіР°РµС‚СЃСЏ С‚РѕР»СЊРєРѕ РїСЂРё СЂРµР°Р»СЊРЅРѕРј РїСЂРѕС‚СѓС…Р°РЅРёРё
  вЂў СѓРјРЅС‹Рµ СЂРµС‚СЂР°Рё СЃ СЌРєСЃРїРѕРЅРµРЅС†РёР°Р»СЊРЅС‹Рј backoff РїРѕ С‚РёРїСѓ РѕС€РёР±РєРё
  вЂў РІРµСЂРёС„РёРєР°С†РёСЏ: РїРѕСЃР»Рµ Р·Р°Р»РёРІР° РїСЂРѕРІРµСЂСЏРµРј, С‡С‚Рѕ РїРѕСЃС‚ СЂРµР°Р»СЊРЅРѕ РІРёРґРµРЅ
  вЂў РєРѕСЂСЂРµРєС‚РЅР°СЏ РєР»Р°СЃСЃРёС„РёРєР°С†РёСЏ РѕС€РёР±РѕРє -> РІРѕСЂРєРµСЂ Р·РЅР°РµС‚, СЂРµС‚СЂР°РёС‚СЊ РёР»Рё СЃС‚РѕРїР°С‚СЊ
  вЂў РїСЂРѕРіСЂРµРІ СЃРµСЃСЃРёРё РїРµСЂРµРґ Р·Р°Р»РёРІРѕРј (Р»Р°Р№Рє/РїСЂРѕСЃРјРѕС‚СЂ Р»РµРЅС‚С‹ РєР°Рє Р¶РёРІРѕР№ СЋР·РµСЂ)
"""
from __future__ import annotations

import json
import logging
import os
import random
import re
import tempfile
import time
from pathlib import Path

from .. import tls
from .base import (
    AccountInfo, BaseEngine, EngineError, ErrorKind, HealthStatus, UploadResult,
    classify_exception,
)

log = logging.getLogger("kraken.api")

# РЈСЃС‚СЂРѕР№СЃС‚РІР°, РєРѕС‚РѕСЂС‹Рµ РІС‹РіР»СЏРґСЏС‚ РµСЃС‚РµСЃС‚РІРµРЅРЅРѕ. Р’С‹Р±РёСЂР°РµС‚СЃСЏ РѕРґРёРЅ СЂР°Р· РЅР° Р°РєРєР°СѓРЅС‚
# РїРѕ С…РµС€Сѓ РёРјРµРЅРё Рё Р±РѕР»СЊС€Рµ РЅРµ РјРµРЅСЏРµС‚СЃСЏ вЂ” Instagram РЅРµ Р»СЋР±РёС‚ СЃРєР°С‡РєРё РґРµРІР°Р№СЃРѕРІ.
#
# Р’РђР–РќРћ: app_version Рё version_code РѕР±СЏР·Р°С‚РµР»СЊРЅС‹. Р‘РµР· РЅРёС… Instagram РѕС‚РІРµС‡Р°РµС‚
# В«Your version of Instagram is out of dateВ» Рё РѕС‚РєР°Р·С‹РІР°РµС‚ РІРѕ РІС…РѕРґРµ вЂ”
# РёРјРµРЅРЅРѕ РёР·-Р·Р° СЌС‚РѕРіРѕ СЂР°РЅСЊС€Рµ В«РІС…РѕРґ РЅРµ СѓРґР°Р»СЃСЏ: unknownВ».
# VERIFIED_APP = С‚Рѕ, С‡С‚Рѕ СЃС‚Р°РІРёС‚ СЃР°РјР° legacy client: Р·Р°РІРµРґРѕРјРѕ Р¶РёРІР°СЏ РІРµСЂСЃРёСЏ.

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


# ---- СЌРјСѓР»СЏС†РёСЏ iOS (РІС‹Р±РѕСЂ РІ РєРѕРЅС„РёРіСѓСЂР°С†РёРё) ----
# Instagram РїРѕ-СЂР°Р·РЅРѕРјСѓ СЃРјРѕС‚СЂРёС‚ РЅР° Android Рё iOS. Р§Р°СЃС‚СЊ Р°РєРєР°СѓРЅС‚РѕРІ РёР·
# РІС‹РіСЂСѓР·РѕРє В«СЂРѕРґРѕРјВ» СЃ iOS вЂ” С‚Р°РєР°СЏ СЌРјСѓР»СЏС†РёСЏ РґРµР»Р°РµС‚ РѕС‚РїРµС‡Р°С‚РѕРє РїСЂР°РІРґРѕРїРѕРґРѕР±РЅРµРµ.
#
# Р’РђР–РќРћ: РїРѕРґР±РёСЂР°РµРј РЅРµ С‚РѕР»СЊРєРѕ В«РІРµСЂСЃРёСЋ iOSВ», РЅРѕ Рё РїРѕРґС…РѕРґСЏС‰РёР№ РµР№ С‚РµР»РµС„РѕРЅ.
# iPhone 16 РЅРµ РјРѕР¶РµС‚ СЂР°Р±РѕС‚Р°С‚СЊ РЅР° iOS 16, Р° iPhone 13 РЅРµ Р±С‹РІР°РµС‚ РЅР° iOS 18 вЂ”
# С‚Р°РєР°СЏ РЅРµСЃС‚С‹РєРѕРІРєР° СЃР°РјР° РїРѕ СЃРµР±Рµ РІС‹РґР°С‘С‚ РїРѕРґРґРµР»РєСѓ.
IOS_DEVICES = {
    # РІРµСЂСЃРёСЏ iOS в†’ Р¶РµР»РµР·Рѕ, РєРѕС‚РѕСЂРѕРµ СЂРµР°Р»СЊРЅРѕ РµС‘ РїРѕРґРґРµСЂР¶РёРІР°РµС‚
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

# Android-С„Р»Р°РіРјР°РЅС‹: СЂРµР°Р»СЊРЅС‹Рµ СЃРІСЏР·РєРё В«РІРµСЂСЃРёСЏ РћРЎ в†’ Р¶РµР»РµР·РѕВ».
# РќСѓР¶РЅС‹ РґР»СЏ РїР»Р°С‚С„РѕСЂРјС‹ Android: iPad-РїРѕРґРѕР±РЅС‹Рµ В«СѓРЅРёРІРµСЂСЃР°Р»СЊРЅС‹РµВ» РјРѕРґРµР»Рё
# РІС‹РґР°СЋС‚ РїРѕРґРґРµР»РєСѓ, РїРѕСЌС‚РѕРјСѓ Р±РµСЂС‘Рј РєРѕРЅРєСЂРµС‚РЅС‹Рµ СѓСЃС‚СЂРѕР№СЃС‚РІР° Samsung Рё Pixel.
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

# Р Р°Р±РѕС‡РёРµ Android-СЃР±РѕСЂРєРё Instagram СЃРѕ СЃРІРѕРёРјРё version_code Рё DPI.
ANDROID_IG_VERSIONS = {
    "364.0.0.35.86":  {"app_version": "364.0.0.35.86",  "version_code": "380000000"},
    "362.0.0.29.92":  {"app_version": "362.0.0.29.92",  "version_code": "378000000"},
    "359.0.0.39.88":  {"app_version": "359.0.0.39.88",  "version_code": "375000000"},
    "355.0.0.46.103": {"app_version": "355.0.0.46.103", "version_code": "371000000"},
    "350.0.0.45.93":  {"app_version": "350.0.0.45.93",  "version_code": "366000000"},
    "345.0.0.42.99":  {"app_version": "345.0.0.42.99",  "version_code": "361000000"},
}

# ---- РєРѕРЅРєСЂРµС‚РЅС‹Рµ РІРµСЂСЃРёРё РїСЂРёР»РѕР¶РµРЅРёСЏ Instagram (РґР»СЏ РєРѕРЅС„РёРіСѓСЂР°С†РёРё) ----
# РЎРїРёСЃРѕРє СЃРѕР±СЂР°РЅ РёР· РґРІСѓС… С‡Р°СЃС‚РµР№:
#   вЂў VERIFIED_IG вЂ” С‚РѕС‡РЅС‹Рµ СЃРІСЏР·РєРё В«РІРµСЂСЃРёСЏ + version_code + bloksВ», РєРѕС‚РѕСЂС‹Рµ
#     РїРѕСЃС‚Р°РІР»СЏРµС‚ СЃР°РјР° Р±РёР±Р»РёРѕС‚РµРєР° legacy client (РёС… Р·РЅР°С‡РµРЅРёСЏ РїСЂРѕРІРµСЂРµРЅС‹);
#   вЂў Р±РѕР»РµРµ СЃРІРµР¶РёРµ СЃР±РѕСЂРєРё вЂ” Сѓ РЅРёС… РІР·СЏС‚ version_code Рё bloks РѕС‚ Р°РєС‚СѓР°Р»СЊРЅРѕР№
#     РїСЂРѕРІРµСЂРµРЅРЅРѕР№ РІРµСЂСЃРёРё (РЅРѕРІС‹Рµ bloks-РёРґРµРЅС‚РёС„РёРєР°С‚РѕСЂС‹ РЅРµ РїСѓР±Р»РёС‡РЅС‹, Р° СЃС…РµРјСѓ
#     РѕС‚РІРµС‚РѕРІ Р±РёР±Р»РёРѕС‚РµРєР° СЂР°Р·Р±РёСЂР°РµС‚ РёРјРµРЅРЅРѕ РїРѕ РїСЂРѕРІРµСЂРµРЅРЅРѕР№).
# Р’ Р»СЋР±РѕРј СЃР»СѓС‡Р°Рµ РІ User-Agent Рё РІ device_settings СѓС…РѕРґРёС‚ СЂРѕРІРЅРѕ С‚Р° РІРµСЂСЃРёСЏ,
# РєРѕС‚РѕСЂСѓСЋ РІС‹Р±СЂР°Р»Рё РІ РєРѕРЅС„РёРіСѓСЂР°С†РёРё.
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

# РЁР°Р±Р»РѕРЅ User-Agent РґР»СЏ iOS. Р РѕРґРЅРѕР№ legacy client С„РѕСЂРјРёСЂСѓРµС‚ С‚РѕР»СЊРєРѕ Android-СЃС‚СЂРѕРєСѓ,
# РїРѕСЌС‚РѕРјСѓ РїСЂРё РІРєР»СЋС‡С‘РЅРЅРѕР№ iOS-СЌРјСѓР»СЏС†РёРё UA СЃРѕР±РёСЂР°РµРј СЃР°РјРё вЂ” РёРЅР°С‡Рµ РїРѕР»СѓС‡Р°РµС‚СЃСЏ
# РїСЂРѕС‚РёРІРѕСЂРµС‡РёРІС‹Р№ РѕС‚РїРµС‡Р°С‚РѕРє: В«AndroidВ» СЃ Р¶РµР»РµР·РѕРј Apple Рё РІРµСЂСЃРёРµР№ iOS.
IOS_UA_TEMPLATE = ("Instagram {app_version} ({model}; iOS {ios}; {locale}; en; "
                   "scale=3.00; {resolution}; {version_code}) AppleWebKit/420+")


class UserAgentError(ValueError):
    """UA СЃРѕР±СЂР°С‚СЊ РЅРµР»СЊР·СЏ: РЅРµС‚ РІРµСЂСЃРёРё РїСЂРёР»РѕР¶РµРЅРёСЏ РёР»Рё СЃС‚СЂРѕРєР° Р±РёС‚Р°СЏ."""


def is_valid_ios_ua(ua: str) -> tuple[bool, str]:
    """
    Р“РѕРґРµРЅ Р»Рё iPhone-User-Agent. Р’РѕР·РІСЂР°С‰Р°РµС‚ (РіРѕРґРµРЅ, РїСЂРёС‡РёРЅР° РѕС‚РєР°Р·Р°).

    Р—Р°С‡РµРј: РїСѓСЃС‚Р°СЏ РІРµСЂСЃРёСЏ РґР°РІР°Р»Р° СЃС‚СЂРѕРєСѓ В«Instagram  (iPhone10,6; вЂ¦В» вЂ”
    Instagram СЂР°СЃРїРѕР·РЅР°С‘С‚ РЅРµСЃРѕРІРїР°РґРµРЅРёРµ Рё СЃСЂР°Р·Сѓ РѕС‚РІРµС‡Р°РµС‚ checkpoint_required.
    Р”РІРѕР№РЅРѕР№ РїСЂРѕР±РµР» РїСЂРё СЌС‚РѕРј РІРёР·СѓР°Р»СЊРЅРѕ РїРѕС‡С‚Рё РЅРµР·Р°РјРµС‚РµРЅ, РїРѕСЌС‚РѕРјСѓ РїСЂРѕРІРµСЂРєР°
    Р¶С‘СЃС‚РєР°СЏ: Рё РЅР° РїСѓСЃС‚СѓСЋ РІРµСЂСЃРёСЋ, Рё РЅР° РґРІРѕР№РЅС‹Рµ РїСЂРѕР±РµР»С‹.
    """
    text = str(ua or "")
    if not text:
        return False, "РїСѓСЃС‚РѕР№ User-Agent"
    if "Instagram  (" in text:
        return False, "РїСѓСЃС‚Р°СЏ РІРµСЂСЃРёСЏ РїСЂРёР»РѕР¶РµРЅРёСЏ: В«Instagram  (В»"
    if "Instagram (" in text:
        return False, "РЅРµС‚ РІРµСЂСЃРёРё РїСЂРёР»РѕР¶РµРЅРёСЏ РїРµСЂРµРґ СЃРєРѕР±РєРѕР№: В«Instagram (В»"
    if "  " in text:
        return False, "РґРІРѕР№РЅРѕР№ РїСЂРѕР±РµР» РІ СЃС‚СЂРѕРєРµ"
    m = re.match(r"^Instagram\s+(\S+)\s+\(", text)
    if not m:
        return False, "РЅРµ СЂР°Р·РѕР±СЂР°С‚СЊ С„РѕСЂРјР°С‚: РЅРµС‚ В«Instagram <РІРµСЂСЃРёСЏ> (В»"
    ver = m.group(1)
    if not re.match(r"^\d+(\.\d+)+$", ver):
        return False, f"РІРµСЂСЃРёСЏ РЅРµ РїРѕС…РѕР¶Р° РЅР° РЅРѕРјРµСЂ: {ver!r}"
    return True, ""


def ios_user_agent(device: dict, locale: str = "en_US") -> str:
    """
    User-Agent РІ С„РѕСЂРјР°С‚Рµ РЅР°СЃС‚РѕСЏС‰РµРіРѕ РєР»РёРµРЅС‚Р° Instagram РґР»СЏ iPhone.

    Р‘СЂРѕСЃР°РµС‚ UserAgentError, РµСЃР»Рё РІРµСЂСЃРёРё РїСЂРёР»РѕР¶РµРЅРёСЏ РЅРµС‚: Р»СѓС‡С€Рµ СЏРІРЅР°СЏ РѕС€РёР±РєР°
    РЅР°РІРµСЂС…Сѓ, С‡РµРј С‚РёС…Рѕ СѓС€РµРґС€РёР№ РІ СЃРµС‚СЊ Р±РёС‚С‹Р№ UA СЃ РґРІРѕР№РЅС‹Рј РїСЂРѕР±РµР»РѕРј.
    """
    device = device or {}
    app_version = str(device.get("app_version") or "").strip()
    version_code = str(device.get("version_code") or "").strip()
    if not app_version:
        raise UserAgentError(
            "РІ СѓСЃС‚СЂРѕР№СЃС‚РІРµ РЅРµС‚ РІРµСЂСЃРёРё Instagram (app_version) вЂ” "
            "UA СЃРѕР±СЂР°С‚СЊ РЅРµР»СЊР·СЏ")
    ua = IOS_UA_TEMPLATE.format(
        app_version=app_version,
        model=device.get("model", "iPhone14,5"),
        ios=device.get("android_release", "17.5.1"),
        locale=locale,
        resolution=device.get("resolution", "1170x2532"),
        version_code=version_code,
    )
    ok, why = is_valid_ios_ua(ua)
    if not ok:
        raise UserAgentError(f"СЃРѕР±СЂР°РЅРЅС‹Р№ UA РЅРµРіРѕРґРµРЅ: {why} ({ua[:80]!r})")
    return ua


def _sync_ua_headers(cl) -> None:
    """
    РџСЂРѕСЃС‚Р°РІР»СЏРµС‚ Р°РєС‚СѓР°Р»СЊРЅС‹Р№ User-Agent РІ Р·Р°РіРѕР»РѕРІРєРё HTTP-СЃРµСЃСЃРёРё РєР»РёРµРЅС‚Р°.

    legacy client.set_user_agent() РїРёС€РµС‚ С‚РѕР»СЊРєРѕ РІ РєР»РёРµРЅС‚; СЃР°РјР° СЃРµСЃСЃРёСЏ
    (cl.private.headers) РґРµСЂР¶РёС‚ РїСЂРµР¶РЅРёР№ UA Рё РїРѕРґСЃС‚Р°РІР»СЏРµС‚ РµРіРѕ РІ РєР°Р¶РґС‹Р№
    Р·Р°РїСЂРѕСЃ. РР·-Р·Р° СЌС‚РѕРіРѕ РІ Р»РѕРіРµ Р·Р°РіСЂСѓР·РєРё Р±С‹Р» Android-UA РїСЂРё РІС‹Р±СЂР°РЅРЅРѕРј
    iPhone (iOS): СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Рё TLS СѓР¶Рµ iOS, Р° СЃС‚СЂРѕРєР° User-Agent вЂ” РЅРµС‚.

    РџР»СЋСЃ Р·Р°РѕРґРЅРѕ С‡РёСЃС‚РёРј Cookie-РјСѓСЃРѕСЂ, РєРѕС‚РѕСЂС‹Р№ РјРѕРі РѕСЃС‚Р°С‚СЊСЃСЏ РѕС‚ РїСЂРѕС€Р»РѕР№ СЃРµСЃСЃРёРё.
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
            log.warning("РЅРµ РѕР±РЅРѕРІРёР» UA РІ СЃРµСЃСЃРёРё %s: %s", sess_name, exc)


def _scrub_android_for_ios(cl) -> None:
    """
    РЈР±РёСЂР°РµС‚ Android-Р—РђР“РћР›РћР’РљР РёР· Р¶РёРІС‹С… СЃРµСЃСЃРёР№ РєР»РёРµРЅС‚Р°.

    Р’РђР–РќРћ: `cl.android_device_id` РќР• С‚СЂРѕРіР°РµРј.

    Р’ legacy client СЌС‚Рѕ РїРѕР»Рµ вЂ” РЅРµ В«РїСЂРёР·РЅР°Рє AndroidВ», Р° РµРґРёРЅСЃС‚РІРµРЅРЅРѕРµ
    С…СЂР°РЅРёР»РёС‰Рµ `device_id`. Р”Р»СЏ iOS-СЃРµСЃСЃРёРё РІ РЅС‘Рј Р»РµР¶РёС‚ Р РћР”РќРћР• Р·РЅР°С‡РµРЅРёРµ РёР·
    РґР°РјРїР°/С‚РѕРєРµРЅР°. РџСЂРµР¶РЅСЏСЏ РІРµСЂСЃРёСЏ РѕР±РЅСѓР»СЏР»Р° РµРіРѕ В«С‡С‚РѕР±С‹ РЅРµ РІСЃРїР»С‹Р»В», Рё РІРјРµСЃС‚Рµ
    СЃ РЅРёРј СЃС‚РёСЂР°Р»СЃСЏ РёРґРµРЅС‚РёС„РёРєР°С‚РѕСЂ СѓСЃС‚СЂРѕР№СЃС‚РІР°: Instagram РІРёРґРµР» РЅРѕРІС‹Р№
    device_id РЅР° РєР°Р¶РґРѕРј Р·Р°РїСЂРѕСЃРµ вЂ” СЌС‚Рѕ СЂРѕРІРЅРѕ С‚Рѕ, Р·Р° С‡С‚Рѕ РґР°СЋС‚
    checkpoint_required Рё С‚РµРЅРµРІС‹Рµ СѓРґР°Р»РµРЅРёСЏ.

    Р—РґРµСЃСЊ С‚РѕР»СЊРєРѕ Р·Р°РіРѕР»РѕРІРєРё, Рё С‚РѕР»СЊРєРѕ РЅР° СЌРєР·РµРјРїР»СЏСЂРµ: РїР°С‚С‡ РєР»Р°СЃСЃР° Р·Р°РґРµР» Р±С‹
    РІСЃРµ РєР»РёРµРЅС‚С‹ РїСЂРѕС†РµСЃСЃР°, Р° РґРёРЅР°РјРёС‡РµСЃРєРёР№ РїРѕРґРєР»Р°СЃСЃ С‡РµСЂРµР· `cl.__class__ =`
    Р»РѕРјР°РµС‚ isinstance-РїСЂРѕРІРµСЂРєРё РІРЅСѓС‚СЂРё СЃР°РјРѕР№ legacy client (РµС‘ С‚СЂР°РЅСЃРїРѕСЂС‚
    СЃСЂР°РІРЅРёРІР°РµС‚ С‚РёРїС‹ Р°РґР°РїС‚РµСЂРѕРІ Рё РїРµСЂРµРІРµС€РёРІР°РµС‚ РёС… РїСЂРё РєР°Р¶РґРѕР№
    РїРµСЂРµРёРЅРёС†РёР°Р»РёР·Р°С†РёРё). Р•РґРёРЅР°СЏ С‚РѕС‡РєР° РЅР°СЃС‚СЂРѕР№РєРё Р·Р°РіРѕР»РѕРІРєРѕРІ вЂ”
    ios_upload.prepare_ios_client(); СЌС‚Р° С„СѓРЅРєС†РёСЏ Р»РёС€СЊ СЃС‚СЂР°С…СѓРµС‚ СѓР¶Рµ
    СЃРѕР·РґР°РЅРЅС‹Рµ СЃРµСЃСЃРёРё, РєРѕС‚РѕСЂС‹Рµ РґРµСЂР¶Р°С‚ СЃРІРѕРё РєРѕРїРёРё headers.
    """
    # Android-Р·Р°РіРѕР»РѕРІРєРё: РёС… РЅРµ РѕС‚РїСЂР°РІР»СЏРµС‚ РЅРё РѕРґРёРЅ iPhone
    android_headers = ("X-IG-Android-ID", "X-IG-Capabilities",
                       "X-IG-Connection-Type", "X-FB-HTTP-Engine")
    for sess_name in ("private", "public", "graphql"):
        sess = getattr(cl, sess_name, None)
        headers = getattr(sess, "headers", None)
        if headers is None:
            continue
        try:
            for bad in android_headers:
                headers.pop(bad, None)
        except Exception:  # noqa: BLE001
            pass
    # в•ђв•ђв•ђ Р“Р›РђР’РќРћР•: СЂРµР¶РµРј Android-Р·Р°РіРѕР»РѕРІРєРё РЅР°РІСЃРµРіРґР° в•ђв•ђв•ђ
    #
    # legacy client СЃРѕР±РёСЂР°РµС‚ Р·Р°РіРѕР»РѕРІРєРё РІ СЃРІРѕР№СЃС‚РІРµ legacy header mixin
    # .base_headers Рё РІ РљРђР–Р”РћРњ native request() РґРµР»Р°РµС‚
    # headers.update(self.base_headers). РџРѕС‡РёСЃС‚РёС‚СЊ sessions.headers РѕРґРёРЅ
    # СЂР°Р· РЅРµРґРѕСЃС‚Р°С‚РѕС‡РЅРѕ: Рє СЃР»РµРґСѓСЋС‰РµРјСѓ Р·Р°РїСЂРѕСЃСѓ X-IG-Android-ID,
    # X-IG-Capabilities, X-IG-Connection-Type Рё X-FB-HTTP-Engine
    # РІРѕР·РІСЂР°С‰Р°СЋС‚СЃСЏ. РџРѕСЌС‚РѕРјСѓ СЃС‚Р°РІРёРј iOS-СЃРІРѕР№СЃС‚РІРѕ РЅР° РјРёРєСЃРёРЅ вЂ” СЌС‚Рѕ СЂР°Р±РѕС‚Р°РµС‚
    # РґР»СЏ РІСЃРµС… РєР»РёРµРЅС‚РѕРІ РїСЂРѕС†РµСЃСЃР° Рё РїРµСЂРµР¶РёРІР°РµС‚ РїРµСЂРµРёРЅРёС†РёР°Р»РёР·Р°С†РёСЋ СЃРµСЃСЃРёР№.
    try:
        from .. import ios_upload
        ios_upload._patch_ios_base_headers()
    except Exception as exc:  # noqa: BLE001
        log.warning("iOS: РїР°С‚С‡ base_headers РЅРµ РІСЃС‚Р°Р»: %s", exc)

    # device_id РѕСЃС‚Р°С‘С‚СЃСЏ СЂРѕРґРЅС‹Рј вЂ” СЃРј. РґРѕРєСЃС‚СЂРёРЅРі
    if not str(getattr(cl, "android_device_id", "") or "").strip():
        log.warning("iOS: Сѓ РєР»РёРµРЅС‚Р° РїСѓСЃС‚РѕР№ device_id вЂ” uuids РёР· РґР°РјРїР° "
                    "РЅРµ РїСЂРёРјРµРЅРёР»РёСЃСЊ (РїСЂРѕРІРµСЂСЊ prepare_ios_client)")


# Р—РЅР°С‡РµРЅРёРµ СЃРµР»РµРєС‚Р° В«РР· СЃРµСЃСЃРёРё Р°РєРєР°СѓРЅС‚Р°В»: СѓСЃС‚СЂРѕР№СЃС‚РІРѕ, РІРµСЂСЃРёСЏ iOS Рё РІРµСЂСЃРёСЏ
# Instagram Р±РµСЂСѓС‚СЃСЏ 1-РІ-1 РёР· Base64-РґР°РјРїР°, РіРµРЅРµСЂР°С‚РѕСЂ РёС… РЅРµ С‚СЂРѕРіР°РµС‚.
FROM_SESSION = "session"


def is_from_session(value: str) -> bool:
    """Р’С‹Р±СЂР°РЅРѕ Р»Рё В«РР· СЃРµСЃСЃРёРё Р°РєРєР°СѓРЅС‚Р°В» РІ СЃРµР»РµРєС‚Рµ РІРµСЂСЃРёРё."""
    return str(value or "").strip().lower() == FROM_SESSION


def is_ios_emulation(ios_version: str, platform: str = "ios") -> bool:
    """Р’РєР»СЋС‡РµРЅР° Р»Рё iOS-СЌРјСѓР»СЏС†РёСЏ.

    РџР»Р°С‚С„РѕСЂРјР° РІР°Р¶РЅРµРµ РІРµСЂСЃРёРё: РїСЂРё platform=android РѕС‚РїСЂР°РІР»СЏС‚СЊ iOS-РѕС‚РїРµС‡Р°С‚РѕРє
    РЅРµР»СЊР·СЏ вЂ” TLS Рё User-Agent СЂР°Р·СЉРµРґСѓС‚СЃСЏ, Рё Р°РЅС‚РёС„СЂРѕРґ СЌС‚Рѕ СѓРІРёРґРёС‚.
    """
    if (platform or "ios").strip().lower() == "android":
        return False
    v = (ios_version or "auto").strip().lower()
    # В«sessionВ» = Р±СЂР°С‚СЊ РІРµСЂСЃРёСЋ РћРЎ Рё РјРѕРґРµР»Рё РёР· СЃРµСЃСЃРёРё Р°РєРєР°СѓРЅС‚Р°. Р­С‚Рѕ С‚РѕР¶Рµ
    # iOS-СЌРјСѓР»СЏС†РёСЏ: СЂР°РЅСЊС€Рµ С‚Р°РєРѕРµ Р·РЅР°С‡РµРЅРёРµ РЅРµ РїРѕРїР°РґР°Р»Рѕ РЅРё РІ IOS_DEVICES,
    # РЅРё РІ В«autoВ», С„СѓРЅРєС†РёСЏ РІРѕР·РІСЂР°С‰Р°Р»Р° False, РІРµС‚РєР° iOS РїСЂРѕРїСѓСЃРєР°Р»Р°СЃСЊ Рё
    # РєР»РёРµРЅС‚ РѕСЃС‚Р°РІР°Р»СЃСЏ Android вЂ” UA В«Instagram вЂ¦ Android (вЂ¦ iPhone11,6 вЂ¦)В».
    return v in IOS_DEVICES or v in ("auto", "session")


# РџСЂРёР·РЅР°РєРё С‡РµРєРїРѕРёРЅС‚Р° РІ С‚РµРєСЃС‚Рµ РѕС‚РІРµС‚Р° Instagram. Р­С‚Рѕ РќР• РёСЃС‚С‘РєС€Р°СЏ СЃРµСЃСЃРёСЏ:
# Р°РєРєР°СѓРЅС‚ Р¶РёРІ, Instagram РїСЂРѕСЃС‚Рѕ РїСЂРѕСЃРёС‚ РїРѕРґС‚РІРµСЂРґРёС‚СЊ РІС…РѕРґ СЃ С‚РµР»РµС„РѕРЅР°.
CHECKPOINT_MARKERS = (
    "checkpoint_required", "checkpoint", "challenge_required",
    "challenge", "suspended", "we need to verify",
    "РїРѕРґС‚РІРµСЂРґРёС‚СЊ РІС…РѕРґ",
)


def _is_proxy_auth_error(text: str) -> bool:
    """
    РўРµРєСЃС‚ РѕС€РёР±РєРё вЂ” СЌС‚Рѕ РѕС‚РєР°Р· РџР РћРљРЎР (HTTP 407 / CONNECT tunnel failed)?

    РСЃРїРѕР»СЊР·СѓРµС‚СЃСЏ РєР°Рє РїРѕСЃР»РµРґРЅРёР№ Р±Р°СЂСЊРµСЂ РІ iOS-Р°РІС‚РѕСЂРёР·Р°С†РёРё: С‚Р°РєРѕР№ С‚РµРєСЃС‚
    РЅРё РїСЂРё РєР°РєРёС… РѕР±СЃС‚РѕСЏС‚РµР»СЊСЃС‚РІР°С… РЅРµ РґРѕР»Р¶РµРЅ РїСЂРµРІСЂР°С‰Р°С‚СЊСЃСЏ РІ В«СЃРµСЃСЃРёСЏ
    РёСЃС‚РµРєР»Р°В».
    """
    low = str(text or "").lower()
    return any(m in low for m in (
        "response 407", "407 proxy authentication required",
        "proxy authentication required", "http 407", "status 407",
        "connect tunnel failed", "proxy connect aborted",
        "cannot connect to proxy", "failed to connect to proxy",
    ))


def _is_checkpoint(text: str) -> bool:
    """РџРѕС…РѕР¶ Р»Рё РѕС‚РІРµС‚ РЅР° С‡РµРєРїРѕРёРЅС‚ (С‚СЂРµР±РѕРІР°РЅРёРµ РїРѕРґС‚РІРµСЂРґРёС‚СЊ РІС…РѕРґ)?"""
    low = (text or "").lower()
    return any(m in low for m in CHECKPOINT_MARKERS)


def _strip_kind_prefix(text: str) -> str:
    """РЈР±РёСЂР°РµС‚ СЃР»СѓР¶РµР±РЅС‹Р№ РїСЂРµС„РёРєСЃ РІРёРґР° В«[challenge] В», С‡С‚РѕР±С‹ РѕРЅ РЅРµ
    РґСѓР±Р»РёСЂРѕРІР°Р»СЃСЏ РїСЂРё СЃР±РѕСЂРєРµ С‚РµРєСЃС‚Р° РѕС€РёР±РєРё."""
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
    """'auto' в†’ СЃР»СѓС‡Р°Р№РЅР°СЏ Р°РєС‚СѓР°Р»СЊРЅР°СЏ (18.x), РёРЅР°С‡Рµ РєР°Рє РІС‹Р±СЂР°РЅРѕ."""
    v = (ios_version or "auto").strip().lower()
    if v in IOS_DEVICES:
        return v
    actual = [k for k in IOS_DEVICES if k.startswith("ios18")]
    return random.choice(actual) if actual else "ios18.1.1"


def pick_android_version(android_version: str = "auto") -> str:
    v = (android_version or "auto").strip().lower()
    if v in ANDROID_DEVICES:
        return v
    # В«Android 15 (API 35)В» РІ РёРЅС‚РµСЂС„РµР№СЃРµ РІРµСЃРёС‚ РЅР° РґРІСѓС… РјРѕРґРµР»СЏС… вЂ”
    # Р±РµСЂС‘Рј Р»СЋР±СѓСЋ РёР· Р°РєС‚СѓР°Р»СЊРЅС‹С…
    actual = [k for k in ANDROID_DEVICES if k.startswith("android15")]
    return random.choice(actual) if actual else "android14"


def apply_device_emulation(dev: dict, ig_version: str = "auto",
                           ios_version: str = "auto",
                           platform: str = "ios",
                           android_version: str = "auto") -> dict:
    """
    РќР°РєР»Р°РґС‹РІР°РµС‚ РІС‹Р±СЂР°РЅРЅСѓСЋ РІ РєРѕРЅС„РёРіСѓСЂР°С†РёРё СЌРјСѓР»СЏС†РёСЋ РЅР° СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Р°РєРєР°СѓРЅС‚Р°.

    platform=ios     в†’ Р¶РµР»РµР·Рѕ Apple + iOS User-Agent + iOS TLS;
    platform=android в†’ С„Р»Р°РіРјР°РЅ Samsung/Pixel + Android User-Agent.

    Р’С‹Р±РѕСЂ РєРѕРЅРєСЂРµС‚РЅРѕР№ РІРµСЂСЃРёРё iOS/Android СѓРІР°Р¶Р°РµС‚СЃСЏ; В«autoВ» РґР°С‘С‚ СЃР»СѓС‡Р°Р№РЅСѓСЋ
    Р°РєС‚СѓР°Р»СЊРЅСѓСЋ. Р’РµСЂСЃРёСЏ Instagram РїРѕРґСЃС‚Р°РІР»СЏРµС‚СЃСЏ РїРѕРґ РїР»Р°С‚С„РѕСЂРјСѓ: iOS-СЃР±РѕСЂРєР°
    РІ Android-РїСЂРѕС„РёР»СЊ РЅРµ РїРѕРїР°РґС‘С‚.
    """
    out = dict(dev)
    session_ios = (ios_version or "").strip().lower() == "session"
    session_ig = (ig_version or "").strip().lower() == "session"

    if is_android_emulation(platform):
        # В«РР· СЃРµСЃСЃРёРёВ» вЂ” РЅРµ С‚СЂРѕРіР°РµРј СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Р°РєРєР°СѓРЅС‚Р° РІРѕРѕР±С‰Рµ: РёРЅР°С‡Рµ
        # РІС‹Р±СЂР°РЅРЅР°СЏ РІ СЃРµСЃСЃРёРё РјРѕРґРµР»СЊ РјРѕР»С‡Р° Р·Р°РјРµРЅСЏР»Р°СЃСЊ С€Р°Р±Р»РѕРЅРѕРј.
        if not session_ios:
            out.update(ANDROID_DEVICES[pick_android_version(android_version)])
        ig = (ig_version or "auto").strip()
        if ig in ANDROID_IG_VERSIONS:
            out.update(ANDROID_IG_VERSIONS[ig])
    else:
        if not session_ios:
            out.update(IOS_DEVICES[pick_ios_version(ios_version)])
        elif not (out.get("model") or "").startswith("iPhone"):
            # СЃРµСЃСЃРёСЏ РїСЂРѕСЃРёС‚ В«РєР°Рє РІ Р°РєРєР°СѓРЅС‚РµВ», РЅРѕ РјРѕРґРµР»Рё РЅРµС‚ вЂ” С‚РѕРіРґР° С€Р°Р±Р»РѕРЅ
            out.update(IOS_DEVICES[pick_ios_version("auto")])
        ig = (ig_version or "auto").strip()
        if ig in IG_APP_VERSIONS:
            out.update(IG_APP_VERSIONS[ig])
        elif session_ig and out.get("app_version"):
            # РІРµСЂСЃРёСЏ IG РёР· СЃРµСЃСЃРёРё РіР»Р°РІРЅРµРµ С€Р°Р±Р»РѕРЅР° вЂ” РѕСЃС‚Р°РІР»СЏРµРј РєР°Рє РµСЃС‚СЊ
            pass
    return out


class ApiEngine(BaseEngine):
    name = "api"
    supports_direct_upload = True
    supports_stats = True

    def __init__(self, account, sessions_dir, proxy_dsn=None, settings=None):
        super().__init__(account, sessions_dir, proxy_dsn, settings)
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
        # Р—Р°РґРµСЂР¶РєР° legacy client РґРѕР±Р°РІР»СЏРµС‚СЃСЏ РџР•Р Р•Р” РљРђР–Р”Р«Рњ Р·Р°РїСЂРѕСЃРѕРј, Р° РІС…РѕРґ
        # РґРµР»Р°РµС‚ РёС… ~15 вЂ” РїСЂРё [4,11] С‚РѕР»СЊРєРѕ РЅР° РїР°СѓР·С‹ СѓС…РѕРґРёР»Рѕ РґРѕ 2 РјРёРЅСѓС‚.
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
        # Рџ.1.3: РЅР° iOS РїСЂРѕРІРµСЂРєР° РІРёРґРёРјРѕСЃС‚Рё РїРѕСЃС‚Р° вЂ” Р§Р•РўР’РЃР РўР«Р™ Р·Р°РїСЂРѕСЃ,
        # РєРѕС‚РѕСЂРѕРіРѕ РІ KODA РЅРµС‚. РќР° РѕРґРёРЅ СЂРѕР»РёРє РґРѕР»Р¶РЅС‹ СѓС…РѕРґРёС‚СЊ СЂРѕРІРЅРѕ С‚СЂРё
        # С†РµР»РµРІС‹С…: rupload_igvideo в†’ rupload_igphoto в†’ configure_to_clips.
        # Р›РёС€РЅРёР№ GET РЅР° РєР°Р¶РґРѕР№ РїСѓР±Р»РёРєР°С†РёРё РЅР° РґР»РёРЅРЅС‹С… РїР°С‡РєР°С… Рё РґР°С‘С‚ С‚РѕС‚
        # СЃР°РјС‹Р№ С„СЂРѕРґ-СЃРєРѕСЂ. РџРѕСЌС‚РѕРјСѓ РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ Р’Р«РљР›Р®Р§Р•РќРђ; РІРєР»СЋС‡РёС‚СЊ
        # РјРѕР¶РЅРѕ СЏРІРЅРѕ: api_verify_upload = 1 (РЅР°РїСЂРёРјРµСЂ, РїСЂРё РѕС‚Р»Р°РґРєРµ).
        # РќР° iOS вЂ” Р–РЃРЎРўРљРћ РІС‹РєР»СЋС‡РµРЅРѕ, РЅРµР·Р°РІРёСЃРёРјРѕ РѕС‚ С‚РѕРіРѕ, С‡С‚Рѕ Р»РµР¶РёС‚ РІ
        # Р±Р°Р·Рµ. РџСЂРёС‡РёРЅР°: РІ Р¶РёРІРѕР№ Р±Р°Р·Рµ СѓР¶Рµ СЃРѕС…СЂР°РЅРµРЅРѕ api_verify_upload=1
        # (Р·РЅР°С‡РµРЅРёРµ РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ РёР· СЃС‚Р°СЂС‹С… РІРµСЂСЃРёР№), Рё РѕРЅРѕ РїРµСЂРµРєСЂС‹РІР°Р»Рѕ
        # РЅРѕРІС‹Р№ РґРµС„РѕР»С‚ вЂ” РїСЂРѕРІРµСЂРєР° РІРёРґРёРјРѕСЃС‚Рё РїСЂРѕРґРѕР»Р¶Р°Р»Р° СѓС…РѕРґРёС‚СЊ С‡РµС‚РІС‘СЂС‚С‹Рј
        # Р·Р°РїСЂРѕСЃРѕРј РЅР° РєР°Р¶РґС‹Р№ СЂРѕР»РёРє.
        #
        # KODA РґРµР»Р°РµС‚ СЂРѕРІРЅРѕ С‚СЂРё Р·Р°РїСЂРѕСЃР°: rupload_igvideo в†’ rupload_igphoto
        # в†’ configure_to_clips. Р’РєР»СЋС‡Р°РµС‚СЃСЏ С‚РѕР»СЊРєРѕ СЏРІРЅС‹Рј
        # `api_verify_ios=1` вЂ” РґР»СЏ РѕС‚Р»Р°РґРєРё, СЃ РїРѕРЅРёРјР°РЅРёРµРј РїРѕСЃР»РµРґСЃС‚РІРёР№.
        if self.platform == "ios":
            self.verify = str(self.settings.get("api_verify_ios", "0")) == "1"
        else:
            self.verify = str(self.settings.get("api_verify_upload",
                                                "1")) == "1"
        self.warmup = str(self.settings.get("api_warmup_session", "1")) == "1"
        self.upload_mode = self.settings.get("upload_mode", "clip")
        # РєР°РєРѕР№ TLS СЂРµР°Р»СЊРЅРѕ РїСЂРёРјРµРЅС‘РЅ: normal | ios | android (РІ _build)
        self.tls_applied = "normal"

    @property
    def device_label(self) -> str:
        """Р§РµР»РѕРІРµС‡РµСЃРєРѕРµ РёРјСЏ СѓСЃС‚СЂРѕР№СЃС‚РІР° РґР»СЏ Р»РѕРіРѕРІ: В«Apple iPhone 16 ProВ»."""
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
        РџР»Р°С‚С„РѕСЂРјР° Р°РєРєР°СѓРЅС‚Р°: ios (РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ) РёР»Рё android.

        РџСЂРёРѕСЂРёС‚РµС‚ Сѓ РЎРђРњРћР“Рћ РђРљРљРђРЈРќРўРђ: РїР»Р°С‚С„РѕСЂРјР° СЃС‚Р°РІРёС‚СЃСЏ РїСЂРё РґРѕР±Р°РІР»РµРЅРёРё
        Рё РѕР·РЅР°С‡Р°РµС‚ Р¶С‘СЃС‚РєРѕРµ РїСЂР°РІРёР»Рѕ СЂР°Р±РѕС‚С‹, Р° device_platform РІ РЅР°СЃС‚СЂРѕР№РєР°С…
        вЂ” Р»РёС€СЊ РїСЂРѕС„РёР»СЊ СЌРјСѓР»СЏС†РёРё РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ.
        """
        acc_platform = str((self.account or {}).get("platform") or "").lower()
        if acc_platform in ("ios", "android"):
            return acc_platform
        p = str(self.settings.get("device_platform", "ios") or "ios").lower()
        return p if p in ("ios", "android") else "ios"

    @property
    def ios_strict(self) -> bool:
        """
        РђРєРєР°СѓРЅС‚ СЂР°Р±РѕС‚Р°РµС‚ РЎРўР РћР“Рћ С‡РµСЂРµР· Apple iOS API?

        Р­С‚Рѕ РЅРµ В«СЌРјСѓР»СЏС†РёСЏВ», Р° РїСЂР°РІРёР»Рѕ: РЅРё РІРµР±-РєСѓРє, РЅРё РїР°СЂРѕР»СЏ, РЅРё
        login_by_sessionid. РўРѕР»СЊРєРѕ Base64/Bearer IGT:2.
        """
        return self.platform == "ios"

    @property
    def ios_token(self) -> str:
        """РўРѕРєРµРЅ `Bearer IGT:2:...` Р°РєРєР°СѓРЅС‚Р° (РёР· Р±Р°Р·С‹ РёР»Рё РёР· cookies)."""
        from .. import ios_session as ios
        raw = str((self.account or {}).get("ios_token") or
                  (self.account or {}).get("cookies") or "")
        return ios.extract_token(raw)

    # ---------------- СѓСЃС‚СЂРѕР№СЃС‚РІРѕ ----------------

    def _ua_with_fallback(self) -> str:
        """
        UA РґР»СЏ РєР»РёРµРЅС‚Р°: СЃРЅР°С‡Р°Р»Р° С‡РµСЃС‚РЅР°СЏ РїРѕРїС‹С‚РєР° РїРѕ СѓСЃС‚СЂРѕР№СЃС‚РІСѓ Р°РєРєР°СѓРЅС‚Р°,
        РїРѕС‚РѕРј Р·Р°РїР°СЃРЅС‹Рµ РІР°СЂРёР°РЅС‚С‹. ios_user_agent() Р±СЂРѕСЃР°РµС‚ UserAgentError,
        РµСЃР»Рё РІРµСЂСЃРёРё Instagram РЅРµС‚ вЂ” Р±РµР· СЌС‚РѕРіРѕ РїРµСЂРµС…РІР°С‚Р° СЃР±РѕСЂРєР° РєР»РёРµРЅС‚Р°
        РїР°РґР°Р»Р° Р±С‹ С†РµР»РёРєРѕРј РІРјРµСЃС‚Рѕ РјСЏРіРєРѕРіРѕ РѕС‚РєР°С‚Р°.
        """
        candidates = []
        for label, dev in (("СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Р°РєРєР°СѓРЅС‚Р°", None),
                           ("РїРѕСЃР»РµРґРЅРµРµ СѓСЃС‚СЂРѕР№СЃС‚РІРѕ", None)):
            try:
                d = self._device() if dev is None else dev
                candidates.append((label, d))
                break
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РЅРµРґРѕСЃС‚СѓРїРЅРѕ: %s", self.account_name, exc)
        try:
            last = getattr(self, "_last_device", None)
            if last:
                candidates.append(("РїРѕСЃР»РµРґРЅРµРµ СЃРѕС…СЂР°РЅС‘РЅРЅРѕРµ", last))
        except Exception:  # noqa: BLE001
            pass
        candidates.append(("РїСЂРѕРІРµСЂРµРЅРЅС‹Р№ РїСЂРѕС„РёР»СЊ", dict(VERIFIED_APP)))

        for label, dev in candidates:
            try:
                return ios_user_agent(dev or {})
            except UserAgentError as exc:
                log.debug("[%s] UA (%s) РЅРµ СЃРѕР±СЂР°Р»СЃСЏ: %s",
                          self.account_name, label, exc)
                continue
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] UA (%s) РѕС€РёР±РєР°: %s", self.account_name, label, exc)
                continue
        # РїРѕСЃР»РµРґРЅРёР№ СЂСѓР±РµР¶: СЃС‚СЂРѕРєР° РёР· РїСЂРѕРІРµСЂРµРЅРЅРѕРіРѕ РїСЂРѕС„РёР»СЏ
        ua = ios_user_agent(dict(VERIFIED_APP))
        self.step("UA СЃРѕР±СЂР°РЅ РёР· РїСЂРѕРІРµСЂРµРЅРЅРѕРіРѕ РїСЂРѕС„РёР»СЏ вЂ” РІРµСЂСЃРёСЏ РёР· СЃРµСЃСЃРёРё "
                  "РЅРµ РїРѕРґРѕС€Р»Р°", "login", "warn")
        return ua

    def _session_device_wanted(self) -> bool:
        """
        Р‘СЂР°С‚СЊ Р»Рё СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРµСЃСЃРёРё Р°РєРєР°СѓРЅС‚Р°.

        РџСЂР°РІРёР»Рѕ: iPhone-Р°РєРєР°СѓРЅС‚ СЃ СЃРµСЃСЃРёРµР№ Р’РЎР•Р“Р”Рђ С…РѕРґРёС‚ СЃРѕ СЃРІРѕРёРј Р¶РµР»РµР·РѕРј.
        В«РђРІС‚РѕВ» Р»РёС€СЊ СЂР°Р·СЂРµС€Р°РµС‚ С€Р°Р±Р»РѕРЅ, РєРѕРіРґР° РІ РґР°РјРїРµ РјРѕРґРµР»Рё РЅРµС‚ РІРѕРІСЃРµ.
        РРЅР°С‡Рµ РіРµРЅРµСЂР°С‚РѕСЂ РјРѕР»С‡Р° РїРѕРґРјРµРЅСЏР» iPhone11,6 РЅР° iPhone17,3 Рё UA
        РїРµСЂРµСЃС‚Р°РІР°Р» СЃРѕРІРїР°РґР°С‚СЊ СЃ СЃРµСЃСЃРёРµР№ вЂ” СЌС‚Рѕ РїСЂСЏРјРѕР№ РїСЂРёР·РЅР°Рє РїРѕРґРјРµРЅС‹.
        """
        if self.platform == "android":
            return False
        ios_v = str(self.settings.get("ios_version", "auto")).strip().lower()
        ig_v = str(self.settings.get("ig_version", "auto")).strip().lower()
        if "session" in (ios_v, ig_v):
            return True
        # РєРѕРЅРєСЂРµС‚РЅР°СЏ РІРµСЂСЃРёСЏ iOS РІС‹Р±СЂР°РЅР° СЂСѓРєР°РјРё вЂ” СѓРІР°Р¶Р°РµРј РІС‹Р±РѕСЂ
        if ios_v not in ("auto", ""):
            return False
        # В«РђРІС‚РѕВ»: СЃРµСЃСЃРёСЏ РіР»Р°РІРЅРµРµ РіРµРЅРµСЂР°С‚РѕСЂР°, РµСЃР»Рё РІ РЅРµР№ РµСЃС‚СЊ РјРѕРґРµР»СЊ
        return bool(self._stored_model())

    def _stored_model(self) -> str:
        """РњРѕРґРµР»СЊ iPhone РёР· СЃРѕС…СЂР°РЅС‘РЅРЅРѕРіРѕ РґР°РјРїР° ('' РµСЃР»Рё РЅРµС‚)."""
        try:
            from .. import ios_upload
            stored = ios_upload.device_from_stored(dict(self.account or {}))
            return str((stored or {}).get("model") or "")
        except Exception:  # noqa: BLE001
            return ""

    def session_device(self) -> dict:
        """
        РЈСЃС‚СЂРѕР№СЃС‚РІРѕ Р°РєРєР°СѓРЅС‚Р° РіР»Р°Р·Р°РјРё СЃРµСЃСЃРёРё: РјРѕРґРµР»СЊ, iOS, РІРµСЂСЃРёСЏ Instagram,
        СЌРєСЂР°РЅ, С‚Р°Р№РјР·РѕРЅР° Рё РІСЃРµ uuids вЂ” 1-РІ-1 РёР· Base64-РґР°РјРїР°.

        РџСѓР±Р»РёС‡РЅС‹Р№ РјРµС‚РѕРґ, РїРѕС‚РѕРјСѓ С‡С‚Рѕ РёРј РїРѕР»СЊР·СѓСЋС‚СЃСЏ Рё РёРЅС‚РµСЂС„РµР№СЃ, Рё С‚РµСЃС‚С‹,
        Рё РѕРЅ РќР• Р·Р°РІРёСЃРёС‚ РѕС‚ РЅР°СЃС‚СЂРѕРµРє СЌРјСѓР»СЏС†РёРё: В«РђРІС‚РѕВ» РІ РєРѕРЅС„РёРіСѓСЂР°С†РёРё РЅРµ
        РґРѕР»Р¶РЅРѕ РїРµСЂРµР±РёРІР°С‚СЊ СЂРµР°Р»СЊРЅРѕРµ Р¶РµР»РµР·Рѕ Р°РєРєР°СѓРЅС‚Р°.
        """
        return self._session_device()

    def _session_device(self) -> dict:
        """РЈСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРѕС…СЂР°РЅС‘РЅРЅРѕРіРѕ РґР°РјРїР° Р°РєРєР°СѓРЅС‚Р° (РёР»Рё {})."""
        try:
            from .. import ios_upload
            stored = ios_upload.device_from_stored(dict(self.account or {}))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРµСЃСЃРёРё РЅРµ РїСЂРѕС‡РёС‚Р°Р»РѕСЃСЊ: %s",
                      self.account_name, exc)
            return {}
        if not stored or not stored.get("model"):
            return {}
        dev = {}
        try:
            dev = json.loads(self.device_file.read_text())
        except Exception:  # noqa: BLE001
            dev = {}
        # Р¶РµР»РµР·Рѕ, РІРµСЂСЃРёСЏ РћРЎ Рё Р’РЎР• РёРґРµРЅС‚РёС„РёРєР°С‚РѕСЂС‹ вЂ” 1-РІ-1 РёР· СЃРµСЃСЃРёРё:
        # phone_id/device_id/family_device_id/guid вЂ” СЂРѕРґРЅС‹Рµ Р·РЅР°С‡РµРЅРёСЏ
        # Instagram. Р•СЃР»Рё РёС… РЅРµ РїРµСЂРµРЅРµСЃС‚Рё, РєР»РёРµРЅС‚ СЃРіРµРЅРµСЂРёСЂСѓРµС‚ РЅРѕРІС‹Рµ, Рё
        # СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РїРµСЂРµСЃС‚Р°РЅРµС‚ СЃРѕРІРїР°РґР°С‚СЊ СЃ С‚РµРј, С‡С‚Рѕ РІ РґР°РјРїРµ.
        for key in ("model", "ios_version", "os_build", "resolution", "scale",
                    "locale", "tz_name", "app_version", "build_number",
                    "app_id", "bloks_version",
                    "guid", "family_device_id", "phone_id", "device_id",
                    "uuid", "advertising_id", "pigeon_session", "fb_anon_id",
                    "waterfall_id", "reg_flow_id", "aac_jid", "machine_id",
                    "cloud_trust"):
            if stored.get(key):
                dev[key] = stored[key]
        if stored.get("ios_version"):
            dev["android_release"] = stored["ios_version"]
            dev["android_version"] = str(stored["ios_version"]).split(".")[0]
        if stored.get("build_number"):
            dev["version_code"] = stored["build_number"]
        if stored.get("app_version"):
            dev["app_version"] = stored["app_version"]
        dev.setdefault("manufacturer", "Apple")
        dev["platform"] = "ios"
        try:
            self.device_file.write_text(json.dumps(dev, indent=2))
        except Exception:  # noqa: BLE001
            pass
        # РѕРґРЅР° СЃС‚СЂРѕРєР° РЅР° РІС…РѕРґ: СЂР°РЅСЊС€Рµ РґСѓР±Р»РёСЂРѕРІР°Р»Р°СЃСЊ РёР· _login_ios,
        # _apply_token_device Рё _build
        if not getattr(self, "_session_device_logged", False):
            self._session_device_logged = True
            _ig = stored.get("app_version") or ""
            self.step(
                f"СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРµСЃСЃРёРё: {stored.get('model') or '?'}"
                f" В· iOS {stored.get('ios_version') or '?'}"
                + (f" В· IG {_ig}" if _ig else ""), "login")
        return apply_device_emulation(
            dev, "session", "session", self.platform,
            self.settings.get("android_version", "auto"))

    def _device(self) -> dict:
        """
        РћРґРёРЅ Р°РєРєР°СѓРЅС‚ = РѕРґРёРЅ РґРµРІР°Р№СЃ РЅР°РІСЃРµРіРґР°.

        Р•СЃР»Рё РІ РєРѕРЅС„РёРіСѓСЂР°С†РёРё РІС‹Р±СЂР°РЅРѕ В«РР· СЃРµСЃСЃРёРёВ» (ios_version/ig_version
        = session), СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Р±РµСЂС‘С‚СЃСЏ РР— Р”РђРњРџРђ РђРљРљРђРЈРќРўРђ: РјРѕРґРµР»СЊ iPhone,
        РІРµСЂСЃРёСЏ iOS Рё РІРµСЂСЃРёСЏ Instagram вЂ” 1-РІ-1. РРЅР°С‡Рµ С€Р°Р±Р»РѕРЅ DEVICES
        РїРѕРґРјРµРЅСЏР» iPhone11,6 РЅР° iPhone17,2 Рё UA СЂР°СЃС…РѕРґРёР»СЃСЏ СЃ СЃРµСЃСЃРёРµР№.
        """
        if self._session_device_wanted():
            dev = self._session_device()
            if dev:
                return dev
        if self.device_file.exists():
            try:
                dev = json.loads(self.device_file.read_text())
                # СЃС‚Р°СЂС‹Рµ С„Р°Р№Р»С‹ Р±РµР· app_version Instagram РЅРµ РїСЂРёРЅРёРјР°РµС‚ вЂ”
                # РґРѕРїРёСЃС‹РІР°РµРј Р°РєС‚СѓР°Р»СЊРЅСѓСЋ РІРµСЂСЃРёСЋ, РјРѕРґРµР»СЊ РЅРµ РјРµРЅСЏРµРј
                if not dev.get("app_version") or not dev.get("version_code"):
                    dev.update(VERIFIED_APP)
                    self.device_file.write_text(json.dumps(dev, indent=2))
                # СЌРјСѓР»СЏС†РёСЋ РїСЂРёРјРµРЅСЏРµРј РЅР° РєР°Р¶РґРѕРј Р·Р°РїСѓСЃРєРµ: РµС‘ РјРѕРіР»Рё РїРѕРјРµРЅСЏС‚СЊ
                return apply_device_emulation(
                    dev, self.settings.get("ig_version", "auto"),
                    self.settings.get("ios_version", "auto"),
                    self.platform,
                    self.settings.get("android_version", "auto"))
            except Exception:  # noqa: BLE001
                pass
        idx = sum(ord(c) for c in self.account_name) % len(DEVICES)
        dev = dict(DEVICES[idx])
        # СЌРјСѓР»СЏС†РёСЏ РёР· РєРѕРЅС„РёРіСѓСЂР°С†РёРё (РїР»Р°С‚С„РѕСЂРјР° + РІРµСЂСЃРёСЏ РћРЎ + РІРµСЂСЃРёСЏ Instagram)
        dev = apply_device_emulation(
            dev, self.settings.get("ig_version", "auto"),
            self.settings.get("ios_version", "auto"),
            self.platform, self.settings.get("android_version", "auto"))
        self.device_file.write_text(json.dumps(dev, indent=2))
        return dev

    # ---------------- РєР»РёРµРЅС‚ ----------------

    def _build(self, for_login: bool = False):
        from ..tls import NativeIosClient
        try:
            return NativeIosClient(self.session_file, self.account,
                                   proxy=self.proxy_dsn or "")
        except tls.TransportUnavailable as exc:
            raise EngineError(str(exc), ErrorKind.PROXY, True) from exc

    def save(self) -> None:
        if self.cl and hasattr(self.cl, "_save_state"):
            try:
                self.cl._save_state()
            except Exception as exc:
                log.warning("[%s] ?? ???????? ??????: %s", self.account_name, exc)

    def session_cookies(self) -> dict:
        if not self.cl:
            return {}
        return dict(self.cl.state.get("cookies") or {})

    # ---------------- Р»РѕРіРёРЅ ----------------

    # ---------------- 2FA ----------------

    def _totp_code(self) -> str:
        """РђРІС‚РѕРјР°С‚РёС‡РµСЃРєРё РїРѕР»СѓС‡Р°РµС‚ РєРѕРґ 2FA, РµСЃР»Рё Р·Р°РґР°РЅ СЃРµРєСЂРµС‚."""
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
            log.info("[%s] 2FA-РєРѕРґ РїРѕР»СѓС‡РµРЅ (%s), Р¶РёРІС‘С‚ %ss",
                     self.account_name, res["source"], res["remaining"])
            return res["code"]
        except TotpError as exc:
            log.warning("[%s] 2FA РЅРµ РїРѕР»СѓС‡РµРЅ: %s", self.account_name, exc)
            return ""

    # ---------------- РєСѓРєРё ----------------

    def soft_check(self, cl=None) -> dict:
        cl = cl or self.cl
        if cl is None:
            return {"ok": False, "user": {}, "error": "??? ???????"}
        try:
            data = cl.get_current_user()
            user = data.get("user") if isinstance(data, dict) else {}
            return {"ok": bool(user), "user": user or {}, "error": ""}
        except Exception as exc:
            return {"ok": False, "user": {}, "error": str(exc)[:200]}

    def _apply_uuids(self, cl) -> None:
        """
        РЎС‚Р°РІРёС‚ РєР»РёРµРЅС‚Сѓ СЃРѕС…СЂР°РЅС‘РЅРЅС‹Рµ uuids (РёР»Рё СЃРѕР·РґР°С‘С‚ РёС… РѕРґРёРЅ СЂР°Р·).

        РџРѕСЂСЏРґРѕРє РІР°Р¶РµРЅ: Р·РЅР°С‡РµРЅРёСЏ РґРѕР»Р¶РЅС‹ РїРѕРїР°СЃС‚СЊ РІ РєР»РёРµРЅС‚ Р”Рћ РїРµСЂРІРѕРіРѕ
        СЃРµС‚РµРІРѕРіРѕ Р·Р°РїСЂРѕСЃР° вЂ” РѕРЅРё СѓС…РѕРґСЏС‚ РІ Р·Р°РіРѕР»РѕРІРєР°С… device-* Рё РІ С‚РµР»Рµ
        login/feed. РРЅР°С‡Рµ Instagram СѓРІРёРґРёС‚ РЅРѕРІРѕРµ СѓСЃС‚СЂРѕР№СЃС‚РІРѕ.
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
            log.debug("[%s] uuids РёР· Р±Р°Р·С‹ РЅРµ РїСЂРѕС‡РёС‚Р°Р»РёСЃСЊ: %s",
                      self.account_name, exc)

        uuids, changed = dev.ensure(raw, ios=ios)

        # Р РћР”РќР«Р• uuids РР— Р”РђРњРџРђ РќР• РџР•Р Р•Р—РђРџРРЎР«Р’РђР®РўРЎРЇ
        if self.ios_strict:
            from .. import ios_session as iossess
            acc_raw = str((self.account or {}).get("ios_token") or
                          (self.account or {}).get("cookies") or "")
            tok = iossess.extract_token(acc_raw) or (
                iossess.decode_dump(acc_raw) or {}).get("token", "")
            native = iossess.uuids_from_token(tok)
            dump = iossess.decode_dump(acc_raw)
            dev_full = iossess.device_from_dump(dump) if dump else {}
            for key in ("device_id", "phone_id", "uuid", "advertising_id"):
                if dev_full.get(key) and not native.get(key):
                    native[key] = dev_full[key]
            if native:
                merged = dict(uuids)
                for key in ("device_id", "phone_id", "uuid",
                            "advertising_id"):
                    if native.get(key):
                        merged[key] = native[key]
                uuids = merged
                changed = (uuids != dev.load(raw))

        self.uuids = uuids
        self._uuids_dirty = changed or not raw
        if dev.apply_to_client(cl, uuids):
            log.debug("[%s] uuids: phone_id=%sвЂ¦ uuid=%sвЂ¦ %s",
                      self.account_name, uuids.get("phone_id", "")[:8],
                      uuids.get("uuid", "")[:8],
                      "(РЅРѕРІС‹Рµ, СЃРѕС…СЂР°РЅСЏСЋ)" if self._uuids_dirty
                      else "(РёР· Р±Р°Р·С‹)")

    def _account_row_uuids(self) -> str:
        """uuids Р°РєРєР°СѓРЅС‚Р° РёР· Р±Р°Р·С‹ (РґР»СЏ СѓСЃС‚Р°СЂРµРІС€РёС… SELECT Р±РµР· РїРѕР»СЏ)."""
        try:
            row = self.store._one(
                "SELECT uuids FROM accounts WHERE id = ?",
                (int(self.account.get("id") or 0),))
            return (row or {}).get("uuids") or ""
        except Exception:  # noqa: BLE001
            return ""

    def _login_ios(self, mode: str) -> bool:
        """
        Р’С…РѕРґ РІ Р°РєРєР°СѓРЅС‚ Apple iPhone СЃС‚СЂРѕРіРѕ С‡РµСЂРµР· iOS-СЃРµСЃСЃРёСЋ.

        РќРёС‡РµРіРѕ РєСЂРѕРјРµ `Authorization: Bearer IGT:2:` РЅРµ РёСЃРїРѕР»СЊР·СѓРµС‚СЃСЏ:
        РІРµР±-РєСѓРєРё РЅРµ РїРѕРґР°СЋС‚СЃСЏ РІРѕРѕР±С‰Рµ, login_by_sessionid РЅРµ РІС‹Р·С‹РІР°РµС‚СЃСЏ
        РќРРљРћР“Р”Рђ, РІС…РѕРґ РїРѕ РїР°СЂРѕР»СЋ РЅРµРІРѕР·РјРѕР¶РµРЅ РґР°Р¶Рµ РїСЂРё Р·Р°РїРёСЃР°РЅРЅРѕРј РїР°СЂРѕР»Рµ.
        """
        from .. import ios_session as ios

        raw = str(self.account.get("ios_token") or
                  self.account.get("cookies") or "")
        token = ios.extract_token(raw) or (
            ios.decode_dump(raw) or {}).get("token", "")
        if not token:
            self.step("в›” РЅРµС‚ iOS-СЃРµСЃСЃРёРё (Base64 / Bearer IGT:2) вЂ” "
                      "РІ Р·Р°Р»РёРІ РЅРµ РїСѓСЃРєР°СЋ", "login", "error")
            try:
                self.store.set_status(
                    int(self.account.get("id") or 0), "login_required",
                    "РќСѓР¶РЅР° iOS-СЃРµСЃСЃРёСЏ (Base64 / Bearer IGT:2)")
            except Exception:  # noqa: BLE001
                pass
            raise EngineError(
                "Р°РєРєР°СѓРЅС‚Сѓ Apple iPhone РЅСѓР¶РЅР° iOS-СЃРµСЃСЃРёСЏ "
                "(Base64 / Bearer IGT:2); РІРµР±-РєСѓРєРё Рё РїР°СЂРѕР»СЊ РѕС‚РєР»СЋС‡РµРЅС‹",
                ErrorKind.AUTH, False,
                short="РќСѓР¶РЅР° iOS-СЃРµСЃСЃРёСЏ (Base64 / Bearer IGT:2)")

        # РџРѕР»РЅС‹Р№ РґР°РјРї СЃРѕР±РёСЂР°РµРј РёР· РІСЃРµС… РєРѕР»РѕРЅРѕРє Р°РєРєР°СѓРЅС‚Р°. ios_token СЃРѕРґРµСЂР¶РёС‚
        # С‚РѕР»СЊРєРѕ ds_user_id/sessionid Рё РЅРµ СЏРІР»СЏРµС‚СЃСЏ РёСЃС‚РѕС‡РЅРёРєРѕРј device UUID.
        dump = ios.dump_from_account(dict(self.account or {}))
        if not dump:
            dump = ios.decode_dump(raw)
        desc = ios.describe_account(dict(self.account or {}))
        uuids = dict(desc.get("uuids") or {})
        for source in (ios.device_from_dump(dump), ios.uuids_from_token(token)):
            for key, value in source.items():
                if value and not uuids.get(key):
                    uuids[key] = str(value)
        dev_full = ios.device_from_dump(dump) if dump else {}
        model = dev_full.get("model") or (desc.get("device") or {}).get("model")
        ios_ver = (dev_full.get("ios_version")
                   or (desc.get("device") or {}).get("ios_version"))
        self.step(
            "iOS-СЃРµСЃСЃРёСЏ: " + (model or "iPhone")
            + (f" В· iOS {ios_ver}" if ios_ver else "")
            + f" В· uuids РёР· СЃРµСЃСЃРёРё: {len(uuids)}", "login")

        cl = self._build(for_login=True)

        # uuids РёР· СЃРµСЃСЃРёРё вЂ” СЂР°РЅСЊС€Рµ Р»СЋР±С‹С… Р·Р°РїСЂРѕСЃРѕРІ Рё РќРђР’РЎР•Р“Р”Рђ (1-РІ-1)
        if uuids:
            self._apply_token_uuids(cl, uuids)
        self._apply_token_device(cl, {"model": model or "",
                                      "ios_version": ios_ver or ""})

        # РїРѕР»РЅР°СЏ iOS-РјР°СЃРєР° РєР»РёРµРЅС‚Р°: UA РёР· РґР°РјРїР°, Р±РµР· Android-Р·Р°РіРѕР»РѕРІРєРѕРІ
        try:
            from .. import ios_upload
            mask = ios_upload.prepare_ios_client(
                cl, token, account=dict(self.account or {}))
            if mask.get("ua"):
                self.step(f"UA РёР· СЃРµСЃСЃРёРё: {mask['ua'][:64]}вЂ¦", "login")
        except Exception as exc:  # noqa: BLE001
            self.step(f"iOS-РјР°СЃРєР° РЅРµ РІСЃС‚Р°Р»Р°: {str(exc)[:120]}", "login", "warn")

        # СЃР°Рј С‚РѕРєРµРЅ
        data = ios.decode_token(token)
        if not data.get("ds_user_id"):
            raise EngineError("РІ iOS-СЃРµСЃСЃРёРё РЅРµС‚ ds_user_id вЂ” С‚РѕРєРµРЅ Р±РёС‚С‹Р№",
                              ErrorKind.AUTH, False,
                              short="Р±РёС‚С‹Р№ IGT:2 (РЅРµС‚ ds_user_id)")
        try:
            user_id = str(data.get("ds_user_id") or "").strip()
            if not user_id.isdigit():
                raise EngineError("в iOS-сессии некорректный ds_user_id",
                                  ErrorKind.AUTH, False,
                                  short="битый IGT:2 (некорректный ds_user_id)")
            # native request берёт Authorization из authorization_data. Ставим
            # полный IGT payload до любого current_user/account_info вызова.
            cl.authorization_data = dict(data)
            cl.authorization_data["ds_user_id"] = user_id
            # sessionid остаётся только внутри IGT:2. Его cookie вместе с
            # Bearer Instagram принимает как конфликтующий web-auth сигнал.
            # При IGT:2 generic account["cookies"] может быть web-контекстом.
            # Используем только cookies, реально пришедшие из native dump.
            for name, value in ios.native_cookies(dump, None).items():
                cl.private.cookies.set(name, value)
            for name in ("sessionid", "csrftoken", "authorization"):
                try:
                    cl.private.cookies.pop(name, None)
                except Exception:
                    pass
            cl.private.cookies.set("ds_user_id", user_id)
            log.debug("[%s] iOS current_user auth: user_id=%s auth=%s cookies=%s",
                      self.account_name, user_id,
                      "Bearer IGT:2:*" if token.startswith("Bearer IGT:2:") else "INVALID",
                      sorted(cl.private.cookies.get_dict()))
        except Exception:  # noqa: BLE001
            raise

        # РїСЂРѕС‚РѕРєРѕР» Р·Р°РіСЂСѓР·РєРё (РїР°СѓР·Р° С‚СЂР°РЅСЃРєРѕРґРёРЅРіР°, С‡РёСЃС‚РєР° С‚РµР»Р°)
        self._install_ios_upload(cl)

        # X-IG-App-ID iOS
        if hasattr(self, "_force_app_id"):
            # app_id вЂ” РёР· РґР°РјРїР° (app.app_id), РёРЅР°С‡Рµ РЅР°С‚РёРІРЅС‹Р№ iOS.
            # Р Р°РЅСЊС€Рµ СЃСЋРґР° РІСЃРµРіРґР° СѓС…РѕРґРёР»Р° РєРѕРЅСЃС‚Р°РЅС‚Р° 567067343352427 вЂ” СЌС‚Рѕ
            # Android app-id: iPhone-UA + Android X-IG-App-ID Instagram
            # СЂР°СЃРїРѕР·РЅР°С‘С‚ СЃСЂР°Р·Сѓ Рё РѕС‚РґР°С‘С‚ checkpoint_required.
            dump = ios.dump_from_account(dict(self.account or {})) or ios.decode_dump(raw)
            self._force_app_id(cl, ios.app_id_from_dump(dump))

        # Р»С‘РіРєР°СЏ РїСЂРѕРІРµСЂРєР° Р¶РёРІРѕСЃС‚Рё
        try:
            try:
                request_headers = cl.private_headers() if hasattr(cl, "private_headers") else dict(getattr(cl, "base_headers", {}) or {})
                safe_headers = {}
                for key, value in (request_headers or {}).items():
                    safe_headers[str(key)] = "Bearer IGT:2:*" if str(key).lower() == "authorization" else str(value)
                log.debug("[%s] current_user request headers=%s cookies=%s",
                          self.account_name, sorted(safe_headers.items()),
                          sorted(cl.private.cookies.get_dict()))
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] current_user request snapshot failed: %s",
                          self.account_name, exc)
            res = self.soft_check(cl)
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            if err.kind in (ErrorKind.NETWORK, ErrorKind.PROXY):
                # РџСЂРѕРєСЃРё РѕС‚РєР°Р·Р°Р» (407 Рё С‚.Рї.) вЂ” СЃРµСЃСЃРёСЏ С‚СѓС‚ РЅРё РїСЂРё С‡С‘Рј,
                # С‚РѕРєРµРЅ С†РµР». РџСЂРѕР±СЂР°СЃС‹РІР°РµРј РєР°Рє РµСЃС‚СЊ, РІРѕСЂРєРµСЂ СЃРјРµРЅРёС‚ Р°РґСЂРµСЃ.
                word = ("РїСЂРѕРєСЃРё 407 вЂ” РЅСѓР¶РµРЅ РґСЂСѓРіРѕР№ Р°РґСЂРµСЃ"
                        if err.kind == ErrorKind.PROXY
                        else "СЃРµС‚СЊ/РїСЂРѕРєСЃРё")
                self.step(f"{word}: {str(err)[:140]} вЂ” С‚РѕРєРµРЅ С†РµР»",
                          "login", "warn")
                raise err
            # С‡РµРєРїРѕРёРЅС‚ вЂ” РЅРµ В«СЃРµСЃСЃРёСЏ РѕС‚РєР»РѕРЅРµРЅР°В»: Р°РєРєР°СѓРЅС‚ Р¶РёРІ, С‚СЂРµР±СѓРµС‚
            # РїРѕРґС‚РІРµСЂР¶РґРµРЅРёСЏ РІС…РѕРґР° СЃ С‚РµР»РµС„РѕРЅР°
            if err.kind == ErrorKind.CHALLENGE or _is_checkpoint(str(err)):
                self.step("С‡РµРєРїРѕРёРЅС‚: Instagram РїСЂРѕСЃРёС‚ РїРѕРґС‚РІРµСЂРґРёС‚СЊ РІС…РѕРґ вЂ” "
                          "СЃРµСЃСЃРёСЏ РќР• РїСЂРѕС‚СѓС…Р»Р°", "login", "warn")
                raise EngineError(
                    f"Р§РµРєРїРѕРёРЅС‚ (checkpoint_required): "
                    f"{_strip_kind_prefix(str(err))[:160]}",
                    ErrorKind.CHALLENGE, False, raw=exc,
                    short="Р§РµРєРїРѕРёРЅС‚ (checkpoint_required)")
            self.step(f"iOS-СЃРµСЃСЃРёСЏ РѕС‚РєР»РѕРЅРµРЅР°: {err.kind.value}",
                      "login", "warn")
            raise err

        if not res.get("ok"):
            why = str(res.get("error") or "")
            # soft_check may return an empty 400 body; keep a useful reason
            # without inventing a login expiration.
            if not why and res.get("status_code"):
                why = f"HTTP {res['status_code']} Bad Request"
            kind = classify_exception(Exception(why))
            # в”Ђв”Ђ РЎР•РўР¬/РџР РћРљРЎР: Р°РєРєР°СѓРЅС‚ Рё С‚РѕРєРµРЅ РЅРµ РІРёРЅРѕРІР°С‚С‹ в”Ђв”Ђ
            # РЎСЋРґР° Р¶Рµ 407 Рё CONNECT tunnel failed: СЌС‚Рѕ РѕС‚РєР°Р· РџР РћРљРЎР, Р° РЅРµ
            # Instagram. Р Р°РЅСЊС€Рµ С‚Р°РєРѕР№ С‚РµРєСЃС‚ РЅРµ СЂР°СЃРїРѕР·РЅР°РІР°Р»СЃСЏ, РїР°РґР°Р» РІ
            # UNKNOWN Рё РЅРёР¶Рµ РїСЂРµРІСЂР°С‰Р°Р»СЃСЏ РІ В«iOS-СЃРµСЃСЃРёСЏ РёСЃС‚РµРєР»Р°В».
            if kind.kind in (ErrorKind.NETWORK, ErrorKind.PROXY):
                self.step("СЃРµС‚СЊ/РїСЂРѕРєСЃРё РЅР° РїСЂРѕРІРµСЂРєРµ вЂ” С‚РѕРєРµРЅ С†РµР»",
                          "login", "warn")
                raise EngineError(why or "СЃРµС‚СЊ", kind.kind, True,
                                  raw=kind.raw, short=kind.short)

            # в”Ђв”Ђ Р§Р•РљРџРћРРќРў: СЌС‚Рѕ РќР• РёСЃС‚С‘РєС€Р°СЏ СЃРµСЃСЃРёСЏ в”Ђв”Ђ
            # checkpoint_required / ChallengeRequired = В«РїРѕРґС‚РІРµСЂРґРё РІС…РѕРґВ».
            # РЎРµСЃСЃРёСЏ Р–РР’РђРЇ: РµС‘ РЅРµР»СЊР·СЏ РїРѕРјРµС‡Р°С‚СЊ РїСЂРѕС‚СѓС…С€РµР№ Рё С‚СЂРµР±РѕРІР°С‚СЊ РЅРѕРІСѓСЋ.
            if kind.kind == ErrorKind.CHALLENGE or _is_checkpoint(why):
                self.step("С‡РµРєРїРѕРёРЅС‚: Instagram РїСЂРѕСЃРёС‚ РїРѕРґС‚РІРµСЂРґРёС‚СЊ РІС…РѕРґ вЂ” "
                          "СЃРµСЃСЃРёСЏ РќР• РїСЂРѕС‚СѓС…Р»Р°", "login", "warn")
                raise EngineError(
                    f"Р§РµРєРїРѕРёРЅС‚ (checkpoint_required): "
                    f"{_strip_kind_prefix(why)[:160]}",
                    ErrorKind.CHALLENGE, False, raw=why,
                    short="Р§РµРєРїРѕРёРЅС‚ (checkpoint_required)")

            # в”Ђв”Ђ РѕРіСЂР°РЅРёС‡РµРЅРёРµ/Р°РЅС‚РёР±РѕС‚: С‚РѕР¶Рµ РЅРµ В«РёСЃС‚РµРєР»Р°В» в”Ђв”Ђ
            if kind.kind in (ErrorKind.THROTTLE, ErrorKind.ACTION_BLOCK,
                             ErrorKind.LOGIN_DELAY):
                self.step(f"РѕРіСЂР°РЅРёС‡РµРЅРёРµ Instagram: {why[:120]}",
                          "login", "warn")
                raise EngineError(
                    f"РћРіСЂР°РЅРёС‡РµРЅРёРµ Instagram ({kind.kind.value}): {why[:160]}",
                    kind.kind, False, raw=why, short=kind.short)

            # в”Ђв”Ђ РџРћРЎР›Р•Р”РќРР™ Р‘РђР Р¬Р•Р : 407 РІ С‚РµРєСЃС‚Рµ = РїСЂРѕРєСЃРё, РЅРµ СЃРµСЃСЃРёСЏ в”Ђв”Ђ
            # Р”Р°Р¶Рµ РµСЃР»Рё РѕС€РёР±РєР° РїСЂРёС€Р»Р° СЃСЋРґР° РЅРµРєР»Р°СЃСЃРёС„РёС†РёСЂРѕРІР°РЅРЅРѕР№ (РЅР°РїСЂРёРјРµСЂ,
            # РґРІРёР¶РѕРє РѕР±РµСЂРЅСѓР» РµС‘ РІ СЃРІРѕР№ С‚РµРєСЃС‚), РѕС‚РІРµС‚ РїСЂРѕРєСЃРё 407 РЅРµР»СЊР·СЏ
            # РІС‹РґР°РІР°С‚СЊ Р·Р° РїСЂРѕС‚СѓС…С€СѓСЋ СЃРµСЃСЃРёСЋ: Р°РєРєР°СѓРЅС‚ РїРѕР»СѓС‡РёР» Р±С‹ СЃС‚Р°С‚СѓСЃ
            # В«РЎРµСЃСЃРёСЏ РёСЃС‚РµРєР»Р°В» Рё СѓС€С‘Р» Р±С‹ РЅР° РїРѕРІС‚РѕСЂРЅС‹Р№ РІС…РѕРґ, РєРѕС‚РѕСЂРѕРіРѕ РЅРµ
            # С‚СЂРµР±СѓРµС‚ Instagram.
            if _is_proxy_auth_error(why):
                self.step(f"РїСЂРѕРєСЃРё РѕС‚РєР°Р·Р°Р» РІ Р°РІС‚РѕСЂРёР·Р°С†РёРё (407): "
                          f"{why[:120]} вЂ” СЃРµСЃСЃРёСЏ С†РµР»Р°", "login", "warn")
                raise EngineError(
                    f"РџСЂРѕРєСЃРё РѕС‚РєР°Р·Р°Р» РІ Р°РІС‚РѕСЂРёР·Р°С†РёРё (HTTP 407): {why[:160]}",
                    ErrorKind.PROXY, True, raw=why,
                    short="РїСЂРѕРєСЃРё 407 вЂ” РЅСѓР¶РµРЅ РґСЂСѓРіРѕР№ Р°РґСЂРµСЃ")

            if kind.kind == ErrorKind.SESSION:
                self.step(f"сессия истекла: {why[:120]}", "login", "warn")
                raise EngineError(
                    f"iOS-сессия истекла ({why[:120]})", ErrorKind.SESSION, False,
                    short="Сессия истекла — нужна новая iOS-сессия")
            # A malformed/empty 400 is a request problem. Do not turn it into
            # a false expired-session result or invalidate the account.
            raise EngineError(
                f"Ошибка запроса Instagram: {why[:160]}", ErrorKind.UNKNOWN, True,
                raw=why, short=f"Ошибка запроса ({why[:60]})")

        self.cl = cl
        self._logged_in = True
        try:
            self.save()
        except Exception:  # noqa: BLE001
            pass
        user = res.get("user") or {}
        self.step("вњ… iOS-СЃРµСЃСЃРёСЏ Р¶РёРІР°"
                  + (f" В· @{user.get('username')}"
                     if user.get("username") else ""), "login")
        return True

    def _force_app_id(self, cl, app_id: str) -> None:
        """Р–С‘СЃС‚РєРѕ СЃС‚Р°РІРёС‚ X-IG-App-ID РІ РєР»РёРµРЅС‚Р° Рё РІ РѕР±Рµ СЃРµСЃСЃРёРё."""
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
        """РЎС‚Р°РІРёС‚ uuids РёР· СЃРµСЃСЃРёРё 1-РІ-1 Рё Р·Р°РїСЂРµС‰Р°РµС‚ РёС… РїРµСЂРµР·Р°РїРёСЃСЊ."""
        from .. import device as devmod
        try:
            devmod.apply_to_client(cl, dict(uuids))
        except Exception as exc:  # noqa: BLE001
            self.step(f"uuids РёР· СЃРµСЃСЃРёРё РЅРµ РІСЃС‚Р°Р»Рё: {exc}", "login", "warn")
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
        self.step("uuids РёР· СЃРµСЃСЃРёРё Р·Р°РєСЂРµРїР»РµРЅС‹: "
                  + ", ".join(sorted(uuids)) + " (РїРµСЂРµР·Р°РїРёСЃСЊ Р·Р°РїСЂРµС‰РµРЅР°)",
                  "login")

    def _apply_token_device(self, cl, dev: dict) -> None:
        """
        РЎС‚Р°РІРёС‚ РјРѕРґРµР»СЊ iPhone Рё РІРµСЂСЃРёСЋ iOS 1-РІ-1.

        РСЃС‚РѕС‡РЅРёРє вЂ” СЃРѕС…СЂР°РЅС‘РЅРЅС‹Р№ РґР°РјРї Р°РєРєР°СѓРЅС‚Р° (ios_ua_json /
        ios_device_json), Р° РЅРµ С€Р°Р±Р»РѕРЅ: РІ С‚РѕРєРµРЅРµ РјРѕРґРµР»Рё РѕР±С‹С‡РЅРѕ РЅРµС‚, Рё
        iPhone11,6 РїСЂРµРІСЂР°С‰Р°Р»СЃСЏ РІ iPhone17,2 РїСЂРё РєР°Р¶РґРѕР№ РїСЂРѕРІРµСЂРєРµ.
        """
        from .. import ios_session as ios
        from .. import ios_upload

        tok = self.ios_token
        settings = ios.device_settings_from_token(tok)
        stored = ios_upload.device_from_stored(dict(self.account or {}))
        if stored:
            merged = dict(settings or {})
            if stored.get("model"):
                merged["model"] = stored["model"]
            if stored.get("ios_version"):
                merged["android_release"] = stored["ios_version"]
                merged["android_version"] = stored["ios_version"].split(".")[0]
            for key, target in (("resolution", "resolution"),
                                ("os_build", "os_build"),
                                ("app_version", "app_version"),
                                ("build_number", "version_code")):
                if stored.get(key):
                    merged[target] = stored[key]
            settings = merged
        if not settings:
            return
        try:
            current = dict(cl.device_settings or {})
            current.update(settings)
            cl.set_device(current)
            ua = ios_upload.ua_from_stored(dict(self.account or {}), stored)
            if ua:
                ok_ua, why_ua = is_valid_ios_ua(ua)
                if not ok_ua:
                    self.step(f"UA РёР· СЃРµСЃСЃРёРё РѕС‚Р±СЂР°РєРѕРІР°РЅ ({why_ua}) вЂ” "
                              f"СЃРѕР±РёСЂР°СЋ Р·Р°РЅРѕРІРѕ", "login", "warn")
                    ua = ""
            cl.set_user_agent(ua or self._ua_with_fallback())
            _sync_ua_headers(cl)
            _scrub_android_for_ios(cl)
        except Exception as exc:  # noqa: BLE001
            self.step(f"СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРµСЃСЃРёРё РЅРµ РІСЃС‚Р°Р»Рѕ: {exc}", "login", "warn")
            return
        model = settings.get("model") or dev.get("model")
        version = settings.get("android_release") or dev.get("ios_version")
        ig_ver = (settings.get("app_version") or dev.get("app_version")
                  or stored.get("app_version") or "")
        # СЃС‚СЂРѕРєР° В«СѓСЃС‚СЂРѕР№СЃС‚РІРѕ РёР· СЃРµСЃСЃРёРёВ» РїРµС‡Р°С‚Р°РµС‚СЃСЏ РІ _device() вЂ” Р·РґРµСЃСЊ
        # С‚РѕР»СЊРєРѕ debug, РёРЅР°С‡Рµ РІ Р»РѕРіРµ Р±С‹Р»Рѕ С‚СЂРё РѕРґРёРЅР°РєРѕРІС‹Рµ СЃС‚СЂРѕРєРё
        log.debug("[%s] device РїСЂРёРјРµРЅС‘РЅ: %s В· iOS %s В· IG %s",
                  self.account_name, model, version, ig_ver)

    def _install_ios_upload(self, cl) -> None:
        """Р’РєР»СЋС‡Р°РµС‚ РЅР°С‚РёРІРЅС‹Р№ iOS-РїСЂРѕС‚РѕРєРѕР» Р·Р°РіСЂСѓР·РєРё РЅР° СЌС‚РѕРј РєР»РёРµРЅС‚Рµ."""
        from .. import ios_session as ios
        from .. import ios_upload
        token = self.ios_token
        if not token:
            return
        try:
            wait = (
                float(self.settings.get("ios_transcode_wait_min", 3.0)),
                float(self.settings.get("ios_transcode_wait_max", 6.0)),
            )
        except (TypeError, ValueError):
            wait = ios_upload.TRANSCODE_WAIT
        app_id = ios.app_id_from_dump(
            ios.dump_from_account(dict(self.account or {})))
        ok = ios_upload.install(
            cl, token=token, transcode_wait=wait, app_id=app_id,
            should_stop=getattr(self, "should_stop", None),
            on_step=lambda text, level="info": self.step(text, "upload", level))
        if ok:
            try:
                cl._kraken_ios_token = token
                ios_upload.patch_configure_payload(
                    cl, on_step=lambda text, level="info":
                    self.step(text, "upload", level))
            except Exception:  # noqa: BLE001
                pass
            self.step("РїСЂРѕС‚РѕРєРѕР» Р·Р°РіСЂСѓР·РєРё: РЅР°С‚РёРІРЅС‹Р№ Apple iOS "
                      f"(X-IG-App-ID {app_id}, Р±РµР· Android-РїРѕР»РµР№)",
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
            # РїРµСЂРµРґР°С‘Рј СѓСЃС‚СЂРѕР№СЃС‚РІРѕ Рё UA: client.init() РІРЅСѓС‚СЂРё apply()
            # СЃР±СЂР°СЃС‹РІР°РµС‚ РёС… РЅР° РґРµС„РѕР»С‚РЅС‹Р№ Android-РїСЂРѕС„РёР»СЊ
            ua = cl.user_agent if is_ios_emulation(
                self.settings.get("ios_version", "auto"), self.platform) else ""
            apply(cl, jar, device=self._device(), user_agent=ua)
            _sync_ua_headers(cl)
            cl.get_timeline_feed()
            self.cl = cl
            self._logged_in = True
            self.save()
            self.step(f"РєСѓРєРё РїСЂРёРЅСЏС‚С‹ ({len(jar)} С€С‚), СЃРµСЃСЃРёСЏ СЂР°Р±РѕС‡Р°СЏ", "cookies")
            return True
        except CookieError as exc:
            raise EngineError(f"РєСѓРєРё: {exc}", ErrorKind.AUTH, False) from exc
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            log.info("[%s] РєСѓРєРё РЅРµ СЃСЂР°Р±РѕС‚Р°Р»Рё: %s", self.account_name, err.kind.value)
            # PARSE СЃСЋРґР° РћР‘РЇР—РђРўР•Р›Р¬РќРћ РІС…РѕРґРёС‚: РѕС‚РІРµС‚ РїСЂРёС€С‘Р» (HTTP 200), РїСЂРѕСЃС‚Рѕ
            # РЅРµ СЂР°Р·РѕР±СЂР°Р»СЃСЏ вЂ” СЃР¶Р°С‚РёРµ zstd/br РёР»Рё Р±РёС‚С‹Р№ РїРѕС‚РѕРє РѕС‚ РїСЂРѕРєСЃРё. РљСѓРєРё
            # РїСЂРё СЌС‚РѕРј РјРѕРіСѓС‚ Р±С‹С‚СЊ СЃРѕРІРµСЂС€РµРЅРЅРѕ Р¶РёРІС‹РјРё. РџРѕРєР° PARSE РіР»РѕС‚Р°Р»СЃСЏ Рё
            # РІРѕР·РІСЂР°С‰Р°Р»СЃСЏ False, РІС‹Р·С‹РІР°СЋС‰РёР№ РєРѕРґ РІРёРґРµР» В«РєСѓРєРё РЅРµ РїРѕРґРѕС€Р»РёВ» Рё
            # РїРѕРјРµС‡Р°Р» Р¶РёРІС‹Рµ РєСѓРєРё РЅРµРІР°Р»РёРґРЅС‹РјРё. РџСЂРѕР±СЂР°СЃС‹РІР°РµРј, С‡С‚РѕР±С‹ РЅР°РІРµСЂС…Сѓ
            # СЃСЂР°Р±РѕС‚Р°Р»Р° РІРµС‚РєР° ErrorKind.PARSE: Р°РєРєР°СѓРЅС‚ Р¶РёРІ, Р·Р°РґР°РЅРёРµ РїРѕРІС‚РѕСЂСЏРµРј.
            if err.kind in (ErrorKind.CHALLENGE, ErrorKind.THROTTLE,
                            ErrorKind.PARSE):
                raise err
            return False

    # ---------------- Р»РѕРіРёРЅ ----------------

    def login(self) -> bool:
        if self._logged_in and self.cl:
            return True
        if not self.ios_strict:
            raise EngineError("NativeIosClient ???????????? ?????? iOS-??????",
                              ErrorKind.AUTH, False)
        cl = self._build(for_login=True)
        try:
            res = cl.get_current_user()
        except Exception as exc:
            raise classify_exception(exc) from exc
        user = res.get("user") if isinstance(res, dict) else {}
        if not isinstance(user, dict):
            raise EngineError("Native API ?? ?????? ???????? ????????????",
                              ErrorKind.SESSION, False)
        cl.user_id = str(user.get("pk") or user.get("id") or cl.user_id)
        cl.state["user_id"] = cl.user_id
        cl._save_state()
        self.cl = cl
        self._logged_in = True
        self.save()
        self.step("iOS-?????? NativeIosClient ???????", "login")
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
        """pk РјРµРґРёР° РёР· Р»СЋР±РѕРіРѕ С„РѕСЂРјР°С‚Р° РѕС‚РІРµС‚Р° (dict/РѕР±СЉРµРєС‚/РІР»РѕР¶РµРЅРЅРѕСЃС‚СЊ)."""
        if item is None:
            return ""
        if isinstance(item, list):
            for x in item:
                got = ApiEngine._media_pk(x)
                if got:
                    return got
            return ""
        if isinstance(item, dict):
            for key in ("pk", "id", "media_pk"):
                val = item.get(key)
                if val:
                    return str(val).split("_")[0]
            for key in ("media", "media_or_ad", "node"):
                if key in item:
                    got = ApiEngine._media_pk(item[key])
                    if got:
                        return got
            return ""
        for attr in ("pk", "id"):
            val = getattr(item, attr, None)
            if val:
                return str(val).split("_")[0]
        return ""

    # ---------------- Р·Р°Р»РёРІ ----------------

    def _ensure_thumb(self, video: Path, thumb: Path | None) -> Path:
        """РљР°РґСЂ-РѕР±Р»РѕР¶РєР°: Р±РµР· РЅРµРіРѕ legacy client РїР°РґР°РµС‚ РЅР° MoviePy."""
        from .. import media as _media
        if thumb and Path(thumb).exists() and Path(thumb).stat().st_size > 0:
            self.step(f"РѕР±Р»РѕР¶РєР° РіРѕС‚РѕРІР°: {Path(thumb).name}", "upload")
            return Path(thumb)
        dst = video.with_suffix(".thumb.jpg")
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
            raise EngineError(
                f"РЅРµ СЃРјРѕРі СЃРґРµР»Р°С‚СЊ РєР°РґСЂ РґР»СЏ РѕР±Р»РѕР¶РєРё: {str(exc)[:160]} "
                f"вЂ” Р·Р°Р»РёРІ РѕС‚РјРµРЅС‘РЅ", ErrorKind.MEDIA, False) from exc
        note = {"ffmpeg": "РёР· СЂРѕР»РёРєР° (ffmpeg)",
                "windows": "РёР· СЂРѕР»РёРєР° (СЃСЂРµРґСЃС‚РІР°РјРё Windows)",
                "Р·Р°РіР»СѓС€РєР°": "Р·Р°РіР»СѓС€РєР° вЂ” РєР°РґСЂ РёР· СЂРѕР»РёРєР° СЃРґРµР»Р°С‚СЊ РЅРµ СѓРґР°Р»РѕСЃСЊ"}[how]
        self.step(f"РѕР±Р»РѕР¶РєР°: {note}", "upload")
        return path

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
            raise EngineError(f"С„Р°Р№Р» РЅРµ РЅР°Р№РґРµРЅ: {video}", ErrorKind.MEDIA, False)

        caption = self._clean_caption(caption)
        size_mb = video.stat().st_size / 1024 / 1024
        self.step(f"С„Р°Р№Р» {video.name} В· {size_mb:.1f} РњР‘ В· "
                  f"РїРѕРґРїРёСЃСЊ {len(caption)} СЃРёРјРІ.", "upload")

        # legacy client Р±РµР· РіРѕС‚РѕРІРѕРіРѕ РєР°РґСЂР° Р»РµР·РµС‚ РІ MoviePy Рё РїР°РґР°РµС‚ вЂ”
        # РїРѕСЌС‚РѕРјСѓ РєР°РґСЂ РґРµР»Р°РµРј СЃР°РјРё Рё РІСЃРµРіРґР° РїРµСЂРµРґР°С‘Рј РµРіРѕ СЏРІРЅРѕ
        thumb = self._ensure_thumb(video, thumb)

        last_err: EngineError | None = None
        for attempt in range(1, self.max_retries + 1):
            if callable(should_stop) and should_stop():
                raise EngineError("залив остановлен пользователем", ErrorKind.UNKNOWN,
                                  retryable=False, short="остановлено пользователем")
            try:
                self.step(f"Р·Р°РіСЂСѓР¶Р°СЋ РІРёРґРµРѕ РІ Instagram В· РїРѕРїС‹С‚РєР° "
                          f"{attempt}/{self.max_retries}", "upload")

                from .. import media as _media
                probe = _media.probe(video)
                upload_id = str(int(time.time() * 1000))
                entity_name = f"{upload_id}.mp4"
                meta = {"width": probe.width, "height": probe.height,
                        "duration_sec": probe.duration,
                        "duration_ms": int(probe.duration * 1000),
                        "size": video.stat().st_size,
                        "fps": getattr(probe, "fps", 0) or 0}
                raw = video.read_bytes()
                self.cl.init_upload_settings(upload_id, meta, self.cl.user_id)
                uploaded = self.cl.upload_video(
                    entity_name, raw, upload_id,
                    self.cl.uuids.get("waterfall_id", upload_id), meta)
                result_body = self.cl.configure_clips(
                    upload_id, caption, meta, self.cl.uuids)
                pk = self._media_pk(result_body) or str(
                    result_body.get("media_id") or upload_id)
                code = str(result_body.get("code") or pk)

                self.step("РІРёРґРµРѕ РїСЂРёРЅСЏС‚Рѕ, РїСѓР±Р»РёРєСѓСЋ", "publish")
                self.save()
                kind_path = "reel" if self.upload_mode == "clip" else "p"
                result = UploadResult(
                    ok=True, media_pk=pk, media_code=code,
                    url=f"https://www.instagram.com/{kind_path}/{code}/",
                    engine=self.name,
                    duration_sec=round(time.time() - started, 1),
                )

                if self.verify:
                    self.step("РїСЂРѕРІРµСЂСЏСЋ, С‡С‚Рѕ РїРѕСЃС‚ СЂРµР°Р»СЊРЅРѕ РІРёРґРµРЅ", "verify")
                    result.verified = self.verify_upload(result)
                    if not result.verified:
                        result.warning = "Р·Р°Р»РёС‚Рѕ, РЅРѕ РїСЂРѕРІРµСЂРєСѓ РЅРµ РїРѕРґС‚РІРµСЂРґРёР»Рѕ"
                        self.step("вљ пёЏ РїРѕСЃС‚ РЅРµ РїРѕРґС‚РІРµСЂРґРёР»СЃСЏ РїСЂРѕРІРµСЂРєРѕР№",
                                  "verify", "warn")

                self.step(f"вњ… Р·Р°Р»РёС‚Рѕ Р·Р° {result.duration_sec}СЃ В· {result.url}",
                          "done")
                return result

            except Exception as exc:  # noqa: BLE001
                try:
                    if getattr(self, "_saved_delay_x", None) is not None:
                        self.cl.delay_range = self._saved_delay_x
                except Exception:  # noqa: BLE001
                    pass
                last_err = classify_exception(exc)
                self.step(f"РїРѕРїС‹С‚РєР° {attempt} СѓРїР°Р»Р°: {last_err.kind.value} В· "
                          f"{str(exc)[:120]}", "upload", "warn")

                if not last_err.retryable:
                    raise last_err

                if last_err.kind == ErrorKind.SESSION:
                    self.step("СЃРµСЃСЃРёСЏ СѓРјРµСЂР»Р°, РїРµСЂРµР»РѕРіРёРЅРёРІР°СЋСЃСЊ", "session", "warn")
                    self._logged_in = False
                    self.cl = None
                    self.login()

                if attempt < self.max_retries:
                    delay = min(120, (2 ** attempt) * 10 + random.uniform(0, 15))
                    self.step(f"Р¶РґСѓ {delay:.0f}СЃ РїРµСЂРµРґ РїРѕРІС‚РѕСЂРѕРј", "retry")
                    deadline = time.monotonic() + delay
                    while time.monotonic() < deadline:
                        if callable(should_stop) and should_stop():
                            raise EngineError("залив остановлен пользователем",
                                              ErrorKind.UNKNOWN, retryable=False,
                                              short="остановлено пользователем")
                        time.sleep(min(0.5, deadline - time.monotonic()))

        raise last_err or EngineError("Р·Р°Р»РёРІ РЅРµ СѓРґР°Р»СЃСЏ", ErrorKind.UNKNOWN, True)

    def _share_to_feed(self) -> bool:
        """РџРѕРєР°Р·С‹РІР°С‚СЊ РїСЂРµРІСЊСЋ Reels РІ СЃРµС‚РєРµ РїСЂРѕС„РёР»СЏ."""
        return str(self.settings.get("share_to_feed", "1")) == "1"

    @staticmethod
    def _clean_caption(caption: str) -> str:
        """Instagram: 2200 СЃРёРјРІРѕР»РѕРІ, 30 С…СЌС€С‚РµРіРѕРІ, 20 СѓРїРѕРјРёРЅР°РЅРёР№."""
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
        """Р РµР°Р»СЊРЅРѕ РїСЂРѕРІРµСЂСЏРµРј, С‡С‚Рѕ РјРµРґРёР° РґРѕСЃС‚СѓРїРЅРѕ."""
        if not result.media_pk or not self.cl:
            return False
        for attempt in range(3):
            try:
                time.sleep(3 + attempt * 4)
                info = self._unsupported_native("media_info", result.media_pk, use_cache=False)
                return bool(info and str(info.pk) == result.media_pk)
            except Exception as exc:  # noqa: BLE001
                log.debug("[%s] РІРµСЂРёС„РёРєР°С†РёСЏ %d: %s",
                          self.account_name, attempt + 1, exc)
        return False

    # ---------------- Р·РґРѕСЂРѕРІСЊРµ ----------------

    def health(self) -> HealthStatus:
        try:
            if not self._logged_in:
                self.login()
            self._unsupported_native("get_timeline_feed", )
            ip = ""
            if self.proxy_dsn:
                from ..proxies import check
                ip = check(self.proxy_dsn, timeout=12).get("ip", "")
            return HealthStatus(True, self.name, True, ip, "СЃРµСЃСЃРёСЏ Р¶РёРІР°")
        except Exception as exc:  # noqa: BLE001
            err = classify_exception(exc)
            return HealthStatus(False, self.name, False, "", str(err))

    def close(self) -> None:
        self.save()
        self.cl = None
        self._logged_in = False

    # ---------------- СЃС‚Р°С‚РёСЃС‚РёРєР° ----------------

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
        """РўРѕР»СЊРєРѕ РґР»СЏ РїСЂРѕС„РµСЃСЃРёРѕРЅР°Р»СЊРЅС‹С… Р°РєРєР°СѓРЅС‚РѕРІ, РёРЅР°С‡Рµ РїСѓСЃС‚Рѕ."""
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
            log.debug("[%s] insights РЅРµРґРѕСЃС‚СѓРїРЅС‹: %s", self.account_name, exc)
            return {}

    # ================= СЃС‚РѕСЂРёСЃ СЃРѕ СЃС‚РёРєРµСЂРѕРј СЃСЃС‹Р»РєРё =================
    # РЎРµС‚РµРІС‹Рµ РІС‹Р·РѕРІС‹ Instagram. Р’СЃС‘, С‡С‚Рѕ СЃРІСЏР·Р°РЅРѕ СЃ РїРѕРґРіРѕС‚РѕРІРєРѕР№ С„Р°Р№Р»Р°
    # Рё СЂР°СЃС‡С‘С‚РѕРј РєРѕРѕСЂРґРёРЅР°С‚, Р»РµР¶РёС‚ РІ kraken/stories.py вЂ” Р·РґРµСЃСЊ С‚РѕР»СЊРєРѕ СЃРµС‚СЊ.

    def story_upload(self, path: Path, links: list | None = None,
                     caption: str = "") -> str:
        raise EngineError("Native API: story upload is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def highlight_create(self, title: str, story_ids: list[str],
                         cover_path: Path | None = None) -> str:
        """РЎРѕР·РґР°С‚СЊ В«РђРєС‚СѓР°Р»СЊРЅРѕРµВ» РёР· Р·Р°Р»РёС‚С‹С… СЃС‚РѕСЂРёСЃ. Р’РѕР·РІСЂР°С‰Р°РµС‚ pk."""
        if not self._logged_in:
            self.login()
        if not story_ids:
            return ""
        # РћР±Р»РѕР¶РєСѓ СЃС‚Р°РІРёРј РёР· РїР°РїРєРё СЃ РѕР±Р»РѕР¶РєР°РјРё: Р·Р°Р»РёРІР°РµРј РµС‘ РєР°Рє СЃС‚РѕСЂРёСЃ
        # Рё Р±РµСЂС‘Рј РµС‘ pk вЂ” С‚Р°Рє Instagram РїСЂРёРЅРёРјР°РµС‚ crop_rect.
        cover_id = ""
        if cover_path and Path(cover_path).exists():
            try:
                cover_story = self._unsupported_native("photo_upload_to_story", Path(cover_path))
                cover_id = str(getattr(cover_story, "pk", "") or "")
            except Exception as exc:  # noqa: BLE001
                log.warning("[%s] РѕР±Р»РѕР¶РєР° Highlights РЅРµ Р·Р°Р»РёС‚Р°: %s",
                            self.account_name, exc)
        hl = self._unsupported_native("highlight_create", 
            title=title or "Info", story_ids=story_ids,
            cover_story_id=cover_id)
        return str(getattr(hl, "pk", "") or "")

    # ================= СѓРїР°РєРѕРІРєР° Рё РѕС‡РёСЃС‚РєР° РїСЂРѕС„РёР»СЏ =================

    def change_avatar(self, path: Path) -> bool:
        """
        РЎРјРµРЅРёС‚СЊ Р°РІР°С‚Р°СЂ РќРђРўРР’РќР«Рњ iOS-РїСЂРѕС‚РѕРєРѕР»РѕРј.

        РџРѕС‡РµРјСѓ РЅРµ cl.account_change_picture: РІРЅСѓС‚СЂРё legacy client СЌС‚Рѕ
        photo_rupload, РєРѕС‚РѕСЂС‹Р№ РєР»Р°РґС‘С‚ РІ X-Instagram-Rupload-Params
        Android-РїРѕР»СЏ (retry_context, xsharing_user_ids) вЂ” РЅР° iOS-СЃРµСЃСЃРёРё
        РѕРЅРё СЃСЂР°Р·Сѓ РІС‹РґР°СЋС‚ РїРѕРґРјРµРЅСѓ. РџР»СЋСЃ СЂРµР·СѓР»СЊС‚Р°С‚ РІРѕР·РІСЂР°С‰Р°Р»СЃСЏ РјРѕР»С‡Р°.

        Р РµР·СѓР»СЊС‚Р°С‚ РІСЃРµРіРґР° РїРёС€РµС‚СЃСЏ РІ Р»РѕРі С€Р°РіРѕРІ: СѓСЃРїРµС… РёР»Рё С‚РѕС‡РЅР°СЏ РїСЂРёС‡РёРЅР°.
        """
        if not self._logged_in:
            self.login()
        path = Path(path)
        if not path.exists():
            self.step(f"вљ пёЏ Р°РІР°С‚Р°СЂРєР° РЅРµ СѓСЃС‚Р°РЅРѕРІР»РµРЅР°: РЅРµС‚ С„Р°Р№Р»Р° {path.name}",
                      stage="profile", level="warn")
            return False
        upload_id = str(int(time.time() * 1000))
        self.cl.change_profile_picture(path.read_bytes(), upload_id)
        self.save()
        return True

    def change_bio(self, bio: str) -> bool:
        """РЎРјРµРЅРёС‚СЊ РѕРїРёСЃР°РЅРёРµ РїСЂРѕС„РёР»СЏ.

        Р’РђР–РќРћ: account_edit РјРµРЅСЏРµС‚ С‚РѕР»СЊРєРѕ С‚РµРєСЃС‚РѕРІС‹Рµ РїРѕР»СЏ РїСЂРѕС„РёР»СЏ.
        РќРёРєР°РєРѕРіРѕ РїРµСЂРµРІРѕРґР° РІ Creator/Business Рё РЅРёРєР°РєРёС… СЃСЃС‹Р»РѕРє РІ С€Р°РїРєРµ вЂ”
        СЃСЃС‹Р»РєРё Р¶РёРІСѓС‚ РІ СЃС‚РёРєРµСЂРµ СЃС‚РѕСЂРёСЃ, Р° РЅРµ РІ bio.
        """
        if not self._logged_in:
            self.login()
        bio = (bio or "")[:150]     # Р»РёРјРёС‚ Instagram РЅР° РѕРїРёСЃР°РЅРёРµ
        self.cl.set_biography(bio)
        self.save()
        return True

    def my_media_ids(self, limit: int = 30) -> list[str]:
        """РЎРІРѕРё РїРѕСЃС‚С‹ РґР»СЏ РѕС‡РёСЃС‚РєРё РїСЂРѕС„РёР»СЏ (С‚РѕР»СЊРєРѕ С„РѕС‚Рѕ/РІРёРґРµРѕ, РЅРµ reels-Р°СЂС…РёРІ)."""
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
            log.warning("[%s] СѓРґР°Р»РёС‚СЊ РїРѕСЃС‚ %s: %s", self.account_name,
                        media_pk, exc)
            return False

    def my_story_ids(self) -> list[str]:
        """РЎРІРѕРё Р°РєС‚РёРІРЅС‹Рµ СЃС‚РѕСЂРёСЃ (Р°СЂС…РёРІ Instagram РЅРµ С‚СЂРѕРіР°РµРј)."""
        if not self._logged_in:
            self.login()
        try:
            stories = self._unsupported_native("user_stories", self.cl.user_id)
            return [str(s.pk) for s in stories]
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] СЃРїРёСЃРѕРє СЃС‚РѕСЂРёСЃ: %s", self.account_name, exc)
            return []

    def delete_story(self, story_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            return bool(self._unsupported_native("story_delete", story_pk))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] СѓРґР°Р»РёС‚СЊ СЃС‚РѕСЂРёСЃ %s: %s", self.account_name,
                        story_pk, exc)
            return False

    def my_highlight_ids(self) -> list[str]:
        if not self._logged_in:
            self.login()
        try:
            hls = self._unsupported_native("user_highlights", self.cl.user_id)
            return [str(h.pk) for h in hls]
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] СЃРїРёСЃРѕРє Highlights: %s", self.account_name, exc)
            return []

    def delete_highlight(self, highlight_pk: str) -> bool:
        if not self._logged_in:
            self.login()
        try:
            return bool(self._unsupported_native("highlight_delete", highlight_pk))
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] СѓРґР°Р»РёС‚СЊ Highlight %s: %s", self.account_name,
                        highlight_pk, exc)
            return False

    def first_comment(self, media_pk: str, text: str) -> bool:
        """РџРµСЂРІС‹Р№ РєРѕРјРјРµРЅС‚Р°СЂРёР№ РїРѕРґ СЃРІРѕРёРј Reels (CTA-РјРѕСЃС‚РёРє РІ СЃС‚РѕСЂРёСЃ)."""
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("media_comment", media_pk, text)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] РїРµСЂРІС‹Р№ РєРѕРјРјРµРЅС‚Р°СЂРёР№: %s", self.account_name, exc)
            return False

    # ==================================================================
    # Р’РѕР»РЅР° 6: РґРµР№СЃС‚РІРёСЏ СЃС†РµРЅР°СЂРёРµРІ (РЎРЅР°Р№РїРµСЂ / Р¤Р°СЂРј / РњР°СЃСЃС„РѕР»Р»РѕРІРёРЅРі)
    # Р’СЃРµ РјРµС‚РѕРґС‹ РІРѕР·РІСЂР°С‰Р°СЋС‚ СЂРµР·СѓР»СЊС‚Р°С‚, Р° РїСЂРё Р°РЅС‚РёСЃРїР°РјРµ Р‘Р РћРЎРђР®Рў EngineError
    # СЃ kind=ACTION_BLOCK вЂ” РІРѕСЂРєРµСЂ РїРѕ РЅРµРјСѓ РјСЏРіРєРѕ Р·Р°РІРµСЂС€Р°РµС‚ Р°РєРєР°СѓРЅС‚.
    # ==================================================================

    def _unsupported_native(self, method: str, *args, **kwargs):
        raise EngineError(f"Native API: {method} is not supported",
                          ErrorKind.UNKNOWN, retryable=False)

    def _raise_if_blocked(self, exc: Exception):
        """РџСЂРµРІСЂР°С‚РёС‚СЊ Р°РЅС‚РёСЃРїР°Рј Instagram РІ ACTION_BLOCK, РѕСЃС‚Р°Р»СЊРЅРѕРµ вЂ” РІС‹С€Рµ."""
        from ..engines.base import classify_exception
        err = classify_exception(exc)
        raise err from exc

    # ---------- РїРѕРґРіРѕС‚РѕРІРєР° С„РѕС‚Рѕ Рё РєР°СЂСѓСЃРµР»РµР№ ----------

    def photo_upload(self, path: Path, caption: str,
                     location: dict | None = None) -> str:
        """РћРґРёРЅРѕС‡РЅС‹Р№ С„РѕС‚Рѕ-РїРѕСЃС‚. Р’РѕР·РІСЂР°С‰Р°РµС‚ media_pk."""
        if not self._logged_in:
            self.login()
        data = Path(path).read_bytes()
        upload_id = str(int(time.time() * 1000))
        self.cl.upload_photo(Path(path).name, data, upload_id)
        result = self.cl._form("/api/v1/media/configure/?photo=1", {
            "upload_id": upload_id, "caption": caption or "",
            "device_id": self.cl.uuids.get("device_id", "")})
        return self._media_pk(result)

    def album_upload(self, paths: list[Path], caption: str,
                     location: dict | None = None) -> str:
        """Р¤РѕС‚Рѕ-РєР°СЂСѓСЃРµР»СЊ (2вЂ“10 С„РѕС‚Рѕ). Р’РѕР·РІСЂР°С‰Р°РµС‚ media_pk."""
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
            log.debug("[%s] РіРµРѕРјРµС‚РєР° РЅРµ СЃРѕР±СЂР°РЅР°: %s", self.account_name, exc)
            return None

    def find_location(self, query: str) -> dict | None:
        """РќР°Р№С‚Рё Р»РѕРєР°С†РёСЋ РїРѕ РЅР°Р·РІР°РЅРёСЋ. Р’РѕР·РІСЂР°С‰Р°РµС‚ dict РґР»СЏ РєСЌС€Р°."""
        if not self._logged_in:
            self.login()
        try:
            found = self._unsupported_native("location_search_name", query)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] РїРѕРёСЃРє Р»РѕРєР°С†РёРё В«%sВ»: %s", self.account_name,
                      query, exc)
            return None
        if not found:
            return None
        best = found[0]
        return {"pk": str(best.pk), "name": best.name,
                "lat": float(best.lat or 0), "lng": float(best.lng or 0)}

    # ---------- СЃСЃС‹Р»РєР° РІ С€Р°РїРєРµ РїСЂРѕС„РёР»СЏ ----------

    def set_bio_link(self, url: str, title: str = "") -> bool:
        """РџСЂРѕРІРµСЂРёС‚СЊ СЃСЃС‹Р»РєСѓ РІ РѕРїРёСЃР°РЅРёРё РїРѕСЃР»Рµ СЃРѕС…СЂР°РЅРµРЅРёСЏ.

        Instagram РЅР° iOS-API РїСЂРёРЅРёРјР°РµС‚ СЃСЃС‹Р»РєСѓ РІ Р±РёРѕРіСЂР°С„РёРё Рё РЅР° Р»РёС‡РЅС‹Р№
        РїСЂРѕС„РёР»СЊ. РџРѕСЂСЏРґРѕРє: СЃРѕС…СЂР°РЅСЏРµРј РѕРїРёСЃР°РЅРёРµ СЃРѕ СЃСЃС‹Р»РєРѕР№, Р·Р°С‚РµРј С‡РёС‚Р°РµРј
        РїСЂРѕС„РёР»СЊ Рё СѓР±РµР¶РґР°РµРјСЃСЏ, С‡С‚Рѕ СЃСЃС‹Р»РєР° РЅР° РјРµСЃС‚Рµ.
        """
        if not self._logged_in:
            self.login()
        bio = self._bio_with_link(url, title)
        self._unsupported_native("account_edit", biography=bio)
        # РїСЂРѕРІРµСЂРєР° РїРѕСЃР»Рµ СЃРѕС…СЂР°РЅРµРЅРёСЏ: Instagram РјРѕРі РѕР±СЂРµР·Р°С‚СЊ РёР»Рё РѕС‚РєР»РѕРЅРёС‚СЊ
        try:
            me = self.cl.get_current_user()
            me = me.get("user") if isinstance(me, dict) else {}
            got = (me.get("biography", "") or "")
            if url and url not in got:
                log.warning("[%s] СЃСЃС‹Р»РєР° РЅРµ РїРѕСЏРІРёР»Р°СЃСЊ РІ РѕРїРёСЃР°РЅРёРё", 
                            self.account_name)
                return False
        except Exception:  # noqa: BLE001
            # РЅРµ СЃРјРѕРіР»Рё РїСЂРѕРІРµСЂРёС‚СЊ вЂ” РЅРµ СЃС‡РёС‚Р°РµРј РїСЂРѕРІР°Р»РѕРј, СЃРѕС…СЂР°РЅРёР»Рё Р¶Рµ
            pass
        return True

    def _bio_with_link(self, url: str, title: str = "") -> str:
        """РЎРѕР±СЂР°С‚СЊ РѕРїРёСЃР°РЅРёРµ: С‚РµРєСѓС‰РµРµ + СЃС‚СЂРѕРєР° СЃРѕ СЃСЃС‹Р»РєРѕР№ РІ РєРѕРЅС†Рµ."""
        try:
            me = self.cl.get_current_user()
            me = me.get("user") if isinstance(me, dict) else {}
            current = me.get("biography", "") or ""
        except Exception:  # noqa: BLE001
            current = ""
        # СЃСЃС‹Р»РєСѓ СЃС‚Р°РІРёРј РѕС‚РґРµР»СЊРЅРѕР№ СЃС‚СЂРѕРєРѕР№ РІ РєРѕРЅС†Рµ вЂ” С‚Р°Рє РµС‘ РІРёРґРЅРѕ РІ С€Р°РїРєРµ
        line = f"{title} {url}".strip() if title else url
        # СѓР±РёСЂР°РµРј РїСЂРµР¶РЅРёРµ СЃСЃС‹Р»РєРё, С‡С‚РѕР±С‹ РЅРµ РєРѕРїРёР»РёСЃСЊ РґСѓР±Р»Рё
        keep = [ln for ln in current.splitlines()
                if "http://" not in ln and "https://" not in ln]
        merged = "\n".join(keep + [line]).strip()
        return merged[:150]

    # ---------- РїРµСЂРµРІРѕРґ РІ РїСЂРѕС„РµСЃСЃРёРѕРЅР°Р»СЊРЅС‹Р№ Р°РєРєР°СѓРЅС‚ ----------

    def switch_professional(self, kind: str = "creator",
                            category: str = "Digital Creator") -> bool:
        """РџРµСЂРµРІРѕРґ РІ Creator/Business вЂ” РўРћР›Р¬РљРћ РїСЂРё СЏРІРЅРѕРј С‚СѓРјР±Р»РµСЂРµ.

        Instagram РїСЂРёРЅРёРјР°РµС‚ СЌС‚Рѕ РѕС‚РґРµР»СЊРЅС‹Рј Р·Р°РїСЂРѕСЃРѕРј; Р±РёР±Р»РёРѕС‚РµРєР°
        РїСЂРѕР±СЂР°СЃС‹РІР°РµС‚ РµРіРѕ С‡РµСЂРµР· native request. РћС€РёР±РєСѓ РЅРµ СЂРѕРЅСЏРµРј вЂ”
        РІРѕР·РІСЂР°С‰Р°РµРј False, С‡С‚РѕР±С‹ Р·Р°Р»РёРІ РїСЂРѕРґРѕР»Р¶РёР»СЃСЏ.
        """
        if not self._logged_in:
            self.login()
        try:
            self._unsupported_native("account_edit", professional_account=True,
                                 account_type=kind, category=category)
            return True
        except Exception as exc:  # noqa: BLE001
            log.warning("[%s] РїРµСЂРµРІРѕРґ РІ %s РЅРµ СѓРґР°Р»СЃСЏ: %s", self.account_name,
                        kind, exc)
            return False

    # ---------- РЎРЅР°Р№РїРµСЂ ----------

    def target_medias(self, username: str, amount: int = 1) -> list[dict]:
        """РџРѕСЃР»РµРґРЅРёРµ РїРѕСЃС‚С‹ С†РµР»Рё: [{'pk','code'}]."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", username)
            medias = self._unsupported_native("user_medias", uid, amount=max(1, amount))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] РїРѕСЃС‚С‹ @%s: %s", self.account_name, username, exc)
            return []
        return [{"pk": str(m.pk), "code": m.code} for m in medias]

    def media_pk_from_code(self, code: str) -> str:
        if not self._logged_in:
            self.login()
        return str(self._unsupported_native("media_pk_from_code", code))

    def current_username(self) -> str:
        """Р›РѕРіРёРЅ, РїРѕРґ РєРѕС‚РѕСЂС‹Рј СЂРµР°Р»СЊРЅРѕ РІРѕС€Р»Рё."""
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

    # ---------- Р¤Р°СЂРј ----------

    def farm_medias(self, feed: bool = True, reels: bool = True,
                    tags: list[str] | None = None, amount: int = 30) -> list:
        """РЎРѕР±СЂР°С‚СЊ РїРѕСЃС‚С‹ РґР»СЏ РїСЂРѕСЃРјРѕС‚СЂР° РёР· РІС‹Р±СЂР°РЅРЅС‹С… РёСЃС‚РѕС‡РЅРёРєРѕРІ."""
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

    # ---------- РњР°СЃСЃС„РѕР»Р»РѕРІРёРЅРі ----------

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
        """РџРѕРґРїРёСЃС‡РёРєРё РґРѕРЅРѕСЂР°: [{'pk','username'}]."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", donor)
            users = self._unsupported_native("user_followers", uid, amount=amount)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] РїРѕРґРїРёСЃС‡РёРєРё @%s: %s", self.account_name, donor, exc)
            return []
        out = []
        if isinstance(users, dict):
            for pk, u in users.items():
                out.append({"pk": str(getattr(u, "pk", pk)),
                            "username": getattr(u, "username", "")})
        return out

    def donor_likers(self, donor: str, amount: int = 50) -> list[dict]:
        """РљС‚Рѕ Р»Р°Р№РєРЅСѓР» РїРѕСЃР»РµРґРЅРёР№ РїРѕСЃС‚ РґРѕРЅРѕСЂР°."""
        if not self._logged_in:
            self.login()
        try:
            uid = self._unsupported_native("user_id_from_username", donor)
            medias = self._unsupported_native("user_medias", uid, amount=1)
            if not medias:
                return []
            likers = self._unsupported_native("media_likers", medias[-1].pk)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] Р»Р°Р№РєРЅСѓРІС€РёРµ @%s: %s", self.account_name, donor, exc)
            return []
        return [{"pk": str(u.pk), "username": u.username} for u in likers][:amount]

    def my_following(self, amount: int = 200) -> list[dict]:
        """РќР° РєРѕРіРѕ РїРѕРґРїРёСЃР°РЅ СЃР°Рј Р°РєРєР°СѓРЅС‚: [{'pk','username'}]."""
        if not self._logged_in:
            self.login()
        try:
            users = self._unsupported_native("user_following", self.cl.user_id, amount=amount)
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] РїРѕРґРїРёСЃРєРё: %s", self.account_name, exc)
            return []
        out = []
        if isinstance(users, dict):
            for pk, u in users.items():
                out.append({"pk": str(getattr(u, "pk", pk)),
                            "username": getattr(u, "username", "")})
        return out

    def is_mutual(self, user_id: str) -> bool:
        """Р’Р·Р°РёРјРЅР°СЏ Р»Рё РїРѕРґРїРёСЃРєР°: РїРѕРґРїРёСЃР°РЅ Р»Рё РѕРЅ РЅР° РјРµРЅСЏ.

        user_info() СЌС‚РѕРіРѕ РЅРµ Р·РЅР°РµС‚ вЂ” С‚Р°Рј С‚РѕР»СЊРєРѕ СЃС‡С‘С‚С‡РёРєРё. РќСѓР¶РµРЅ РѕС‚РґРµР»СЊРЅС‹Р№
        Р·Р°РїСЂРѕСЃ РѕС‚РЅРѕС€РµРЅРёР№ friendships/show, РѕРЅ РѕС‚РґР°С‘С‚ followed_by/following.
        """
        if not self._logged_in:
            self.login()
        try:
            rel = self._unsupported_native("user_friendship_v1", user_id)
            return bool(getattr(rel, "followed_by", False))
        except Exception as exc:  # noqa: BLE001
            log.debug("[%s] РІР·Р°РёРјРЅРѕСЃС‚СЊ %s: %s", self.account_name, user_id, exc)
            return False


