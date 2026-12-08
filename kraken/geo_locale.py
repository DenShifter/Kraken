"""
Локаль и часовой пояс KRAKEN — по ГЕО прокси, а не по зашитой константе.

Зачем это нужно
---------------
Instagram сверяет страну выхода (IP прокси) с тем, что приходит в
заголовках и в User-Agent:

  * ``Accept-Language``            — язык ответов и интерфейса;
  * ``X-IG-App-Locale``            — локаль приложения;
  * ``X-IG-Device-Locale``         — локаль устройства;
  * ``X-IG-Mapped-Locale``         — локаль, которую Instagram выбрал сам;
  * ``X-IG-Timezone-Offset``       — смещение зоны в СЕКУНДАХ;
  * локаль внутри ``User-Agent``   — ``Instagram 457.0.0.34.70 (iPhone11,8;
    iOS 16.4.1; en_US; en; …)``.

Раньше здесь стоял жёсткий ``id-ID, en-US`` (и ``en_US`` в остальных
полях). На американском прокси это давало ровно то, что видно в логе:
Instagram отвечал по-индонезийски («Anda Sudah Logout») и отверг POST как
чужую сессию. Поэтому локаль вычисляется от страны прокси, а не берётся
из константы.

Источник страны
---------------
1. ``country`` прокси (``proxies.country`` — её проставляет провайдер,
   например proxy9, или человек руками);
2. явная локаль в дампе сессии (``ua_profile.locale``), если страна
   прокси неизвестна;
3. нейтральный ``en_US`` — если не известно ничего.

Приоритет именно такой, а не «дамп главнее прокси». В покупных дампах
локаль зашита страной РЕГИСТРАЦИИ аккаунта (``pt_BR`` / ``America/Sao_Paulo``),
а залив идёт через прокси другой страны. Расхождение «бразильская локаль в
заголовках, немецкий IP» — тот самый видимый антифроду рассинхрон, из-за
которого Instagram отвечает ``login_required``. Поэтому страна выхода
главнее дампа, а дамп — только когда прокси нет или его ГЕО не определилось.

Функции модуля ничего не отправляют в сеть и не читают файлы: они чистые,
поэтому их можно звать из тестов и из горячих путей заливки.
"""
from __future__ import annotations

import logging
from datetime import datetime

log = logging.getLogger("kraken.geo_locale")

# Нейтральный fallback: если страну прокси узнать не удалось, пусть клиент
# остаётся «американским English» — это заводской дефолт iPhone.
DEFAULT_LOCALE = "en_US"
DEFAULT_ACCEPT_LANGUAGE = "en-US,en;q=0.9"

# ── Страна → локаль ────────────────────────────────────────────────────
# Таблица основных стран. Ключ — ISO 3166-1 alpha-2 в верхнем регистре.
# Значения совпадают с тем, что iPhone ставит сам (uk_UA, а не uk_UA→uk-UA;
# Instagram принимает оба разделителя, мы нормируем на "_").
COUNTRY_LOCALES: dict[str, str] = {
    "US": "en_US",
    "GB": "en_GB",
    "IE": "en_IE",
    "CA": "en_CA",
    "AU": "en_AU",
    "NZ": "en_NZ",
    "ZA": "en_ZA",
    "NG": "en_NG",
    "KE": "en_KE",
    "IN": "en_IN",
    "SG": "en_SG",
    "PH": "en_PH",
    "HK": "zh_HK",
    "TW": "zh_TW",
    "CN": "zh_CN",
    "DE": "de_DE",
    "AT": "de_AT",
    "CH": "de_CH",
    "LI": "de_CH",
    "LU": "de_LU",
    "FR": "fr_FR",
    "BE": "fr_BE",
    "MC": "fr_MC",
    "PL": "pl_PL",
    "UA": "uk_UA",
    "BY": "be_BY",
    "RU": "ru_RU",
    "KZ": "kk_KZ",
    "TR": "tr_TR",
    "ES": "es_ES",
    "MX": "es_MX",
    "AR": "es_AR",
    "CL": "es_CL",
    "CO": "es_CO",
    "PE": "es_PE",
    "VE": "es_VE",
    "BO": "es_BO",
    "UY": "es_UY",
    "PY": "es_PY",
    "CR": "es_CR",
    "DO": "es_DO",
    "GT": "es_GT",
    "HN": "es_HN",
    "NI": "es_NI",
    "PA": "es_PA",
    "SV": "es_SV",
    "EC": "es_EC",
    "IT": "it_IT",
    "SM": "it_IT",
    "VA": "it_IT",
    "PT": "pt_PT",
    "BR": "pt_BR",
    "NL": "nl_NL",
    "SE": "sv_SE",
    "NO": "nb_NO",
    "DK": "da_DK",
    "FI": "fi_FI",
    "IS": "is_IS",
    "CZ": "cs_CZ",
    "SK": "sk_SK",
    "HU": "hu_HU",
    "RO": "ro_RO",
    "BG": "bg_BG",
    "GR": "el_GR",
    "EE": "et_EE",
    "LV": "lv_LV",
    "LT": "lt_LT",
    "HR": "hr_HR",
    "RS": "sr_RS",
    "BA": "bs_BA",
    "ME": "sr_ME",
    "MK": "mk_MK",
    "SI": "sl_SI",
    "AL": "sq_AL",
    "MD": "ro_MD",
    "GE": "ka_GE",
    "AM": "hy_AM",
    "AZ": "az_AZ",
    "IL": "he_IL",
    "SA": "ar_SA",
    "AE": "ar_AE",
    "EG": "ar_EG",
    "MA": "ar_MA",
    "DZ": "ar_DZ",
    "TN": "ar_TN",
    "JO": "ar_JO",
    "LB": "ar_LB",
    "IQ": "ar_IQ",
    "KW": "ar_KW",
    "QA": "ar_QA",
    "BH": "ar_BH",
    "OM": "ar_OM",
    "YE": "ar_YE",
    "SY": "ar_SY",
    "PK": "ur_PK",
    "BD": "bn_BD",
    "LK": "si_LK",
    "NP": "ne_NP",
    "MM": "my_MM",
    "TH": "th_TH",
    "VN": "vi_VN",
    "ID": "id_ID",
    "MY": "ms_MY",
    "KH": "km_KH",
    "LA": "lo_LA",
    "MN": "mn_MN",
    "KR": "ko_KR",
    "JP": "ja_JP",
}

# ── Страна → зона IANA ─────────────────────────────────────────────────
# Нужна для X-IG-Timezone-Offset (секунды). Смещение считается на текущий
# момент, поэтому летнее время подхватывается само.
COUNTRY_TIMEZONES: dict[str, str] = {
    "US": "America/New_York",
    "GB": "Europe/London",
    "IE": "Europe/Dublin",
    "CA": "America/Toronto",
    "AU": "Australia/Sydney",
    "NZ": "Pacific/Auckland",
    "ZA": "Africa/Johannesburg",
    "NG": "Africa/Lagos",
    "KE": "Africa/Nairobi",
    "IN": "Asia/Kolkata",
    "SG": "Asia/Singapore",
    "PH": "Asia/Manila",
    "HK": "Asia/Hong_Kong",
    "TW": "Asia/Taipei",
    "CN": "Asia/Shanghai",
    "DE": "Europe/Berlin",
    "AT": "Europe/Vienna",
    "CH": "Europe/Zurich",
    "LI": "Europe/Zurich",
    "LU": "Europe/Luxembourg",
    "FR": "Europe/Paris",
    "BE": "Europe/Brussels",
    "MC": "Europe/Monaco",
    "PL": "Europe/Warsaw",
    "UA": "Europe/Kyiv",
    "BY": "Europe/Minsk",
    "RU": "Europe/Moscow",
    "KZ": "Asia/Almaty",
    "TR": "Europe/Istanbul",
    "ES": "Europe/Madrid",
    "MX": "America/Mexico_City",
    "AR": "America/Argentina/Buenos_Aires",
    "CL": "America/Santiago",
    "CO": "America/Bogota",
    "PE": "America/Lima",
    "VE": "America/Caracas",
    "BO": "America/La_Paz",
    "UY": "America/Montevideo",
    "PY": "America/Asuncion",
    "CR": "America/Costa_Rica",
    "DO": "America/Santo_Domingo",
    "GT": "America/Guatemala",
    "HN": "America/Tegucigalpa",
    "NI": "America/Managua",
    "PA": "America/Panama",
    "SV": "America/El_Salvador",
    "EC": "America/Guayaquil",
    "IT": "Europe/Rome",
    "SM": "Europe/Rome",
    "VA": "Europe/Rome",
    "PT": "Europe/Lisbon",
    "BR": "America/Sao_Paulo",
    "NL": "Europe/Amsterdam",
    "SE": "Europe/Stockholm",
    "NO": "Europe/Oslo",
    "DK": "Europe/Copenhagen",
    "FI": "Europe/Helsinki",
    "IS": "Atlantic/Reykjavik",
    "CZ": "Europe/Prague",
    "SK": "Europe/Bratislava",
    "HU": "Europe/Budapest",
    "RO": "Europe/Bucharest",
    "BG": "Europe/Sofia",
    "GR": "Europe/Athens",
    "EE": "Europe/Tallinn",
    "LV": "Europe/Riga",
    "LT": "Europe/Vilnius",
    "HR": "Europe/Zagreb",
    "RS": "Europe/Belgrade",
    "BA": "Europe/Sarajevo",
    "ME": "Europe/Podgorica",
    "MK": "Europe/Skopje",
    "SI": "Europe/Ljubljana",
    "AL": "Europe/Tirane",
    "MD": "Europe/Chisinau",
    "GE": "Asia/Tbilisi",
    "AM": "Asia/Yerevan",
    "AZ": "Asia/Baku",
    "IL": "Asia/Jerusalem",
    "SA": "Asia/Riyadh",
    "AE": "Asia/Dubai",
    "EG": "Africa/Cairo",
    "MA": "Africa/Casablanca",
    "DZ": "Africa/Algiers",
    "TN": "Africa/Tunis",
    "JO": "Asia/Amman",
    "LB": "Asia/Beirut",
    "IQ": "Asia/Baghdad",
    "KW": "Asia/Kuwait",
    "QA": "Asia/Qatar",
    "BH": "Asia/Bahrain",
    "OM": "Asia/Muscat",
    "YE": "Asia/Aden",
    "SY": "Asia/Damascus",
    "PK": "Asia/Karachi",
    "BD": "Asia/Dhaka",
    "LK": "Asia/Colombo",
    "NP": "Asia/Kathmandu",
    "MM": "Asia/Yangon",
    "TH": "Asia/Bangkok",
    "VN": "Asia/Ho_Chi_Minh",
    "ID": "Asia/Jakarta",
    "MY": "Asia/Kuala_Lumpur",
    "KH": "Asia/Phnom_Penh",
    "LA": "Asia/Vientiane",
    "MN": "Asia/Ulaanbaatar",
    "KR": "Asia/Seoul",
    "JP": "Asia/Tokyo",
}

_LOCALE_RE = None


def norm_country(code) -> str:
    """«us», « US », «USA» → «US». Ничего не похожего — пустая строка."""
    text = str(code or "").strip().upper()
    if not text:
        return ""
    # Допускаем трёхбуквенный код (USA) — приводим к двухбуквенному,
    # если он есть в таблице.
    if len(text) == 3:
        three = {
            "USA": "US", "GBR": "GB", "DEU": "DE", "FRA": "FR", "POL": "PL",
            "UKR": "UA", "RUS": "RU", "TUR": "TR", "ESP": "ES", "ITA": "IT",
            "NLD": "NL", "SWE": "SE", "NOR": "NO", "DNK": "DK", "FIN": "FI",
            "CZE": "CZ", "HUN": "HU", "ROU": "RO", "BGR": "BG", "GRC": "GR",
            "PRT": "PT", "BRA": "BR", "MEX": "MX", "ARG": "AR", "CHL": "CL",
            "COL": "CO", "PER": "PE", "CAN": "CA", "AUS": "AU", "NZL": "NZ",
            "ZAF": "ZA", "IND": "IN", "IDN": "ID", "MYS": "MY", "THA": "TH",
            "VNM": "VN", "PHL": "PH", "SGP": "SG", "HKG": "HK", "TWN": "TW",
            "CHN": "CN", "JPN": "JP", "KOR": "KR", "SAU": "SA", "ARE": "AE",
            "EGY": "EG", "ISR": "IL", "KAZ": "KZ", "BLR": "BY", "SRB": "RS",
            "HRV": "HR", "SVN": "SI", "SVK": "SK", "EST": "EE", "LVA": "LV",
            "LTU": "LT", "AUT": "CH", "BEL": "BE", "CHE": "CH",
        }
        text = three.get(text, "")
    if len(text) != 2 or not text.isalpha():
        return ""
    return text


def norm_locale(value) -> str:
    """
    Локаль к виду ``ll_CC``: ``en-US``, ``en_US.UTF-8``, ``en_US@euro``.

    Регистр языка — нижний, страны — верхний: именно так это выглядит в
    заголовках и в User-Agent.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    text = text.split(".")[0].split("@")[0].replace("-", "_").replace(" ", "_")
    parts = [p for p in text.split("_") if p]
    if not parts:
        return ""
    lang = parts[0].lower()
    if len(parts) > 1 and parts[1].isalpha():
        return f"{lang}_{parts[1].upper()}"
    # только язык («en») — страну не додумываем
    return lang


def locale_for_country(code) -> str:
    """
    Локаль по коду страны.

    Сначала таблица основных стран, потом автоматический формат
    ``<lang>_<COUNTRY>`` (язык совпадает с кодом страны — для неизвестных
    стран это лучше, чем молча подставить чужую локаль).
    """
    country = norm_country(code)
    if not country:
        return ""
    if country in COUNTRY_LOCALES:
        return COUNTRY_LOCALES[country]
    return f"{country.lower()}_{country}"


def accept_language_for(locale: str) -> str:
    """
    ``en_US`` → ``en-US,en;q=0.9``; ``de_DE`` → ``de-DE,de;q=0.9,en;q=0.8``.

    Для английского не дублируем ``en`` как отдельный пункт с другим q —
    это выглядит как неаккуратный заголовок.
    """
    loc = norm_locale(locale) or DEFAULT_LOCALE
    parts = loc.split("_")
    lang = parts[0].lower()
    country = parts[1].upper() if len(parts) > 1 else ""
    if not country:
        return f"{lang},{lang};q=0.9" if lang != "en" else DEFAULT_ACCEPT_LANGUAGE
    full = f"{lang}-{country}"
    if lang == "en":
        return f"{full},{lang};q=0.9"
    return f"{full},{lang};q=0.9,en;q=0.8"


def timezone_offset_for(locale: str = "", country: str = "") -> int:
    """
    Смещение часового пояса в СЕКУНДАХ (как в ``X-IG-Timezone-Offset``).

    Зона берётся по стране прокси, затем по стране из локали. Если зону
    определить нельзя — 0 (нейтральный UTC): лучше явный ноль, чем чужой
    часовой пояс, из-за которого Instagram видит «переезд» аккаунта.
    """
    code = norm_country(country)
    if not code:
        loc = norm_locale(locale)
        if "_" in loc:
            code = norm_country(loc.split("_")[1])
    tz_name = COUNTRY_TIMEZONES.get(code) if code else ""
    if not tz_name:
        return 0
    try:
        from zoneinfo import ZoneInfo
        now = datetime.now(ZoneInfo(tz_name))
        offset = now.utcoffset()
        return int(offset.total_seconds()) if offset is not None else 0
    except Exception as exc:  # noqa: BLE001
        log.debug("locale: зона %s не применилась: %s", tz_name, exc)
        return 0


def locale_from_dump(dump) -> str:
    """
    Явная локаль из дампа сессии — только если она там реально записана.

    Ищем в ``ua_profile.locale`` (так её кладёт KODA), затем в блоках
    ``session`` и ``app``. Пустое значение — это «не знаем», а не id_ID:
    именно зашитый id_ID и давал индонезийские ответы на американских
    прокси.
    """
    data = dump if isinstance(dump, dict) else {}
    ua = data.get("ua_profile") if isinstance(data.get("ua_profile"), dict) else {}
    for holder in (ua, data.get("session") or {}, data.get("app") or {}):
        node = holder if isinstance(holder, dict) else {}
        for key in ("locale", "language", "device_locale", "app_locale"):
            value = norm_locale(node.get(key) or "")
            if value:
                return value
    return ""


def resolve_locale(*, country: str = "", dump=None,
                   explicit: str = "") -> tuple[str, str]:
    """
    Итоговая локаль и источник, от которого она получена.

    Приоритет:
      1. страна прокси (ГЕО выхода) — она главнее всего: залив идёт через
         этот IP, и локаль обязана ей соответствовать;
      2. явная локаль в дампе сессии (``explicit``/``ua_profile.locale``) —
         только если прокси нет или его страну узнать не удалось;
      3. ``en_US``.

    Возвращает ``(locale, source)``, где source — ``proxy`` | ``dump`` |
    ``default``. Источник идёт в лог задания: без него «почему уехал
    язык» не разобрать.
    """
    from_proxy = locale_for_country(country)
    if from_proxy:
        return from_proxy, "proxy"
    from_dump = locale_from_dump(dump) if dump else ""
    if explicit:
        from_dump = norm_locale(explicit) or from_dump
    if from_dump:
        return from_dump, "dump"
    return DEFAULT_LOCALE, "default"


def apply_to_user_agent(ua: str, locale: str) -> str:
    """
    Привести локаль внутри User-Agent к той, что ушла в заголовках.

    Строка iPhone выглядит так::

        Instagram 457.0.0.34.70 (iPhone11,8; iOS 16.4.1; en_US; en; scale=...)

    Меняем ТОЛЬКО сегмент локали между «; iOS …;» и «; en;». Если формат
    не распознан (строка не наша), возвращаем UA как есть: лучше не
    трогать чужую строку, чем получить двойной пробел и checkpoint.
    """
    text = str(ua or "")
    loc = norm_locale(locale) or DEFAULT_LOCALE
    if not text or not loc:
        return text
    marker = "; en; "
    idx = text.find(marker)
    if idx == -1:
        return text
    head = text[:idx]
    tail = text[idx + len(marker):]
    # в head последний «; <локаль>» — это то, что меняем
    pos = head.rfind("; ")
    if pos == -1:
        return text
    candidate = head[pos + 2:]
    # локаль выглядит как ll_CC / ll-CC / ll — не трогаем версию iOS
    if not candidate or " " in candidate:
        return text
    if candidate.lower() == loc.lower():
        return text
    return f"{head[:pos]}; {loc}{marker}{tail}"


def locale_headers(locale: str, country: str = "") -> dict:
    """
    Набор заголовков локали — единная функция для GET и POST.

    Все четыре поля обязаны совпадать между собой и с локалью в
    User-Agent: расхождение «en_US в UA, id_ID в заголовке» — это и есть
    причина индонезийских ответов Instagram.
    """
    loc = norm_locale(locale) or DEFAULT_LOCALE
    return {
        "Accept-Language": accept_language_for(loc),
        "X-IG-App-Locale": loc,
        "X-IG-Device-Locale": loc,
        "X-IG-Mapped-Locale": loc,
        "X-IG-Timezone-Offset": str(timezone_offset_for(loc, country)),
    }
