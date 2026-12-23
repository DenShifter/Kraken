"""Resolve a native client locale/timezone from the live proxy egress.

The GeoIP probe itself is supplied by ``proxy_precheck.check_proxy``. This
module is deliberately network-free: it normalizes/caches that response,
selects explicit overrides, then a valid proxy GeoIP IANA timezone, then
imported iOS metadata and the existing explicit fallback. It can seed the
account profile before client hydration or apply it to the constructed client
before its first Instagram request.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .geo_locale import (
    COUNTRY_TIMEZONES,
    DEFAULT_LOCALE,
    accept_language_for,
    apply_to_user_agent,
    locale_for_country,
    norm_country,
    norm_locale,
)

# Match the existing neutral en_US fallback used by locale_headers(), which
# resolves to the project's US default zone. Never consult the host's local TZ.
_DEFAULT_TIMEZONE = COUNTRY_TIMEZONES.get("US", "UTC")


def _valid_ip(value) -> str:
    try:
        return ipaddress.ip_address(str(value or "").strip()).compressed
    except ValueError:
        return ""


def normalize_iana_timezone(value) -> str:
    """Return a valid ZoneInfo key, or an empty string for invalid input."""
    name = str(value or "").strip()
    if not name:
        return ""
    try:
        return ZoneInfo(name).key
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return ""


_OFFSET_SECONDS_RE = re.compile(r"[+-]?\d+")


def validate_timezone_offset_seconds(value) -> int | None:
    """Accept only integer-second offsets in the Instagram-supported range."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text or not _OFFSET_SECONDS_RE.fullmatch(text):
            return None
        try:
            parsed = int(text, 10)
        except (TypeError, ValueError, OverflowError):
            return None
    else:
        return None
    return parsed if -43200 <= parsed <= 50400 else None


def timezone_offset_for_iana(name: str, at: datetime | None = None) -> int | None:
    """Return the current/DST-aware UTC offset for an IANA zone in seconds."""
    zone_name = normalize_iana_timezone(name)
    if not zone_name:
        return None
    try:
        zone = ZoneInfo(zone_name)
        instant = at or datetime.now(timezone.utc)
        if instant.tzinfo is None:
            # Treat an injected naive test/current time as UTC, never host-local.
            instant = instant.replace(tzinfo=timezone.utc)
        offset = instant.astimezone(zone).utcoffset()
        if offset is None:
            return None
        seconds = offset.total_seconds()
        if not seconds.is_integer():
            return None
        return validate_timezone_offset_seconds(int(seconds))
    except (OverflowError, TypeError, ValueError, OSError):
        return None


def _manual_locale(value) -> str:
    """Normalize a profile locale while rejecting free-form log/header text."""
    locale = norm_locale(value)
    return (locale if re.fullmatch(
        r"[a-z]{2,3}(?:_(?:[A-Z]{2}|[0-9]{3}))?", locale) else "")


def _fixed_timezone_offset(value) -> int | None:
    """Parse an explicit fixed-offset override, otherwise require integer seconds."""
    seconds = validate_timezone_offset_seconds(value)
    if seconds is not None:
        return seconds
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"(?:UTC)?([+-])(\d{1,2})(?::?(\d{2}))?",
        value.strip(), re.IGNORECASE)
    if not match:
        return None
    hours = int(match.group(2))
    minutes = int(match.group(3) or 0)
    if hours > 14 or minutes > 59 or (hours == 14 and minutes):
        return None
    seconds = hours * 3600 + minutes * 60
    seconds = seconds if match.group(1) == "+" else -seconds
    return validate_timezone_offset_seconds(seconds)


def _profile_blocks(mapping) -> list[dict]:
    if not isinstance(mapping, dict):
        return []
    return [mapping[key] for key in (
        "network_profile", "device_profile", "ios_profile", "profile_config",
        "profile") if isinstance(mapping.get(key), dict)]


def _has_timezone_value(value) -> bool:
    return (value is not None
            and (not isinstance(value, str) or bool(value.strip())))


def _ios_meta_timezone(account: dict) -> dict[str, object]:
    """Read only explicit timezone fields from ios_meta_json, without mutation."""
    raw_meta = account.get("ios_meta_json")
    if raw_meta is None or raw_meta == "":
        return {"timezone": "", "timezone_offset": None,
                "timezone_offset_raw": None}
    if isinstance(raw_meta, dict):
        meta_node = dict(raw_meta)
    elif isinstance(raw_meta, str):
        try:
            parsed = json.loads(raw_meta)
        except (TypeError, ValueError):
            return {"timezone": "", "timezone_offset": None,
                    "timezone_offset_raw": None}
        if not isinstance(parsed, dict):
            return {"timezone": "", "timezone_offset": None,
                    "timezone_offset_raw": None}
        meta_node = parsed
    else:
        return {"timezone": "", "timezone_offset": None,
                "timezone_offset_raw": None}

    try:
        from . import ios_session
        # Reassemble the metadata's known nested blocks. Extract the raw
        # fields rather than state_headers_from_dump(), which may synthesize
        # an offset from a locale/country and obscure its actual provenance.
        meta_dump = ios_session.dump_from_account(
            {"ios_meta_json": meta_node})
        blocks = ios_session._dump_blocks(meta_dump, (
            "session", "ua_profile", "ua", "profile", "device",
            "ios_device", "device_settings", "_root", "misc", "extra"))
        timezone_raw = ios_session._first_field(
            blocks, ("tz_name", "timezone_name", "time_zone", "timezone"))
        offset_raw = ios_session._first_field(
            blocks, ("timezone_offset", "x-ig-timezone-offset"))
    except Exception:  # noqa: BLE001
        timezone_raw = ""
        offset_raw = ""

    return {
        "timezone": str(timezone_raw or "").strip(),
        "timezone_offset": validate_timezone_offset_seconds(offset_raw),
        "timezone_offset_raw": offset_raw if offset_raw != "" else None,
    }


def manual_overrides(settings=None, account=None) -> dict:
    """Read explicit overrides separately from an imported session timezone.

    Top-level ``settings.locale`` is safe (there is no global locale setting).
    The top-level ``settings.timezone`` is intentionally excluded because it
    controls scheduler/calendar time; an account can instead set
    ``timezone_override``/``profile_timezone`` or put ``timezone`` inside an
    explicit device/network profile block.
    """
    settings = settings if isinstance(settings, dict) else {}
    account = account if isinstance(account, dict) else {}
    blocks = _profile_blocks(settings) + _profile_blocks(account)

    def has_value(value) -> bool:
        return value is not None and bool(str(value).strip())

    def first(sources, names):
        for source in sources:
            if not isinstance(source, dict):
                continue
            for name in names:
                value = source.get(name)
                if has_value(value):
                    return value
        return ""

    locale = first([settings, *_profile_blocks(settings)], (
        "locale_override", "profile_locale", "device_locale",
        "device_locale_override", "ios_locale", "locale", "manual_locale"))
    if not has_value(locale):
        locale = first([*_profile_blocks(account), account], (
            "locale_override", "profile_locale", "device_locale",
            "device_locale_override", "ios_locale", "manual_locale"))
    # Generic `timezone` is accepted only inside nested profile blocks.
    timezone_value = first([settings, account], (
        "timezone_override", "profile_timezone", "device_timezone",
        "ios_timezone", "iana_timezone", "timezone_name", "tz_name",
        "manual_timezone"))
    if not has_value(timezone_value):
        timezone_value = first(blocks, (
            "timezone_override", "timezone", "iana_timezone", "timezone_name",
            "tz_name", "manual_timezone"))
    offset = first([settings, account], (
        "timezone_offset_override", "profile_timezone_offset",
        "tz_offset_sec", "manual_timezone_offset"))
    if not has_value(offset):
        offset = first(blocks, ("timezone_offset", "offset_sec"))
    imported = _ios_meta_timezone(account)
    return {"locale": locale, "timezone": timezone_value,
            "timezone_offset": offset,
            "session_timezone": imported["timezone"],
            "session_timezone_offset": imported["timezone_offset"],
            "session_timezone_offset_raw": imported["timezone_offset_raw"]}


class EgressLocaleResolver:
    """Per-session GeoIP cache keyed by validated egress IP."""

    def __init__(self) -> None:
        self._geo_by_ip: dict[str, dict[str, str]] = {}
        self.current_exit_ip = ""

    @property
    def cache_size(self) -> int:
        return len(self._geo_by_ip)

    def resolve(self, geo_result=None, *, manual_locale="",
                manual_timezone="", manual_timezone_offset=None,
                session_timezone="", session_timezone_offset=None,
                session_timezone_offset_raw=None,
                at: datetime | None = None) -> dict:
        """Resolve an account profile using manual, imported, GeoIP, fallback."""
        result = geo_result if isinstance(geo_result, dict) else {}
        exit_ip = _valid_ip(result.get("exit_ip"))
        status = str(result.get("status") or "").strip().lower()
        lookup_ok = status in {"online", "ok", "success"} and bool(exit_ip)
        self.current_exit_ip = exit_ip if lookup_ok else ""
        country_code = ""
        raw_geo_timezone = ""
        geo_timezone = ""

        if lookup_ok:
            cached = dict(self._geo_by_ip.get(exit_ip) or {})
            current_country = (norm_country(result.get("country_code"))
                               or norm_country(result.get("country")))
            raw_geo_timezone = str(
                result.get("iana_tz") or result.get("timezone")
                or result.get("tz_name") or "").strip()
            current_timezone = normalize_iana_timezone(raw_geo_timezone)
            # Reuse only the location identity for a stable IP. The offset is
            # deliberately recalculated on every resolve, so seasonal DST and
            # changed runtime tzdata never reuse a stale numeric offset.
            if current_country and not cached.get("country"):
                cached["country"] = current_country
            if current_timezone and not cached.get("iana_tz"):
                cached["iana_tz"] = current_timezone
            self._geo_by_ip[exit_ip] = cached
            country_code = cached.get("country", "")
            geo_timezone = cached.get("iana_tz", "")
            if not raw_geo_timezone:
                raw_geo_timezone = geo_timezone
        geo_offset = (timezone_offset_for_iana(geo_timezone, at)
                      if geo_timezone else None)
        geo_timezone_usable = bool(geo_timezone and geo_offset is not None)

        manual_locale_raw = str(manual_locale or "").strip()
        manual_locale_value = _manual_locale(manual_locale_raw)
        manual_timezone_raw = str(
            manual_timezone if manual_timezone is not None else "").strip()
        manual_timezone_value = normalize_iana_timezone(manual_timezone_raw)
        manual_offset_raw = manual_timezone_offset
        manual_offset_value = validate_timezone_offset_seconds(
            manual_offset_raw)
        manual_fixed_offset = None
        if manual_timezone_raw and not manual_timezone_value:
            manual_fixed_offset = _fixed_timezone_offset(manual_timezone_raw)
        if manual_offset_value is None and manual_fixed_offset is not None:
            manual_offset_value = manual_fixed_offset
        manual_zone_offset = (timezone_offset_for_iana(
            manual_timezone_value, at) if manual_timezone_value else None)

        session_timezone_raw = str(
            session_timezone if session_timezone is not None else "").strip()
        session_timezone_value = normalize_iana_timezone(session_timezone_raw)
        session_offset_raw = (session_timezone_offset_raw
                              if session_timezone_offset_raw is not None
                              else session_timezone_offset)
        session_offset_value = validate_timezone_offset_seconds(
            session_timezone_offset)
        session_fixed_offset = None
        if session_timezone_raw and not session_timezone_value:
            session_fixed_offset = _fixed_timezone_offset(session_timezone_raw)
        if session_offset_value is None and session_fixed_offset is not None:
            session_offset_value = session_fixed_offset
        session_zone_offset = (timezone_offset_for_iana(
            session_timezone_value, at) if session_timezone_value else None)

        manual_zone_usable = bool(
            manual_timezone_value and manual_zone_offset is not None)
        manual_override_used = bool(
            manual_offset_value is not None or manual_zone_usable)
        session_zone_usable = bool(
            session_timezone_value and session_zone_offset is not None)
        session_timezone_usable = bool(
            session_offset_value is not None or session_zone_usable)
        if manual_override_used:
            geo_fallback_target = "explicit manual timezone override retained"
        elif session_timezone_usable:
            geo_fallback_target = "falling back to ios_meta_json timezone"
        else:
            geo_fallback_target = "using documented timezone fallback"

        if manual_locale_value:
            locale = manual_locale_value
            locale_source = "manual"
        else:
            geo_locale = locale_for_country(country_code) if lookup_ok else ""
            if geo_locale:
                locale = geo_locale
                locale_source = "geo"
            else:
                locale = DEFAULT_LOCALE
                locale_source = "fallback"

        warning_parts = []
        timezone_fallback_reason = ""
        if not lookup_ok:
            timezone_fallback_reason = (
                "proxy_geo timezone unavailable because GeoIP lookup failed; "
                f"{geo_fallback_target}")
        elif raw_geo_timezone and not geo_timezone:
            timezone_fallback_reason = (
                "proxy_geo IANA timezone is invalid or tzdata is unavailable; "
                f"{geo_fallback_target}")
        elif geo_timezone and geo_offset is None:
            timezone_fallback_reason = (
                "proxy_geo timezone offset is unavailable; "
                f"{geo_fallback_target}")
        elif not geo_timezone:
            timezone_fallback_reason = (
                f"proxy_geo timezone missing; {geo_fallback_target}")
        if timezone_fallback_reason:
            warning_parts.append(timezone_fallback_reason)

        if manual_locale_raw and not manual_locale_value:
            warning_parts.append("invalid manual locale override ignored")
        if manual_timezone_raw and not manual_timezone_value \
                and manual_fixed_offset is None:
            warning_parts.append("invalid manual timezone override ignored")
        if _has_timezone_value(manual_offset_raw) \
                and validate_timezone_offset_seconds(manual_offset_raw) is None \
                and manual_fixed_offset is None:
            warning_parts.append("invalid manual timezone offset ignored")
        if manual_timezone_value and manual_zone_offset is None \
                and manual_offset_value is None:
            warning_parts.append(
                "manual timezone data unavailable (unknown zone or tzdata missing); skipped")

        if session_timezone_raw and not session_timezone_value \
                and session_fixed_offset is None:
            warning_parts.append("invalid ios_meta_json timezone ignored")
        if session_offset_raw is not None \
                and validate_timezone_offset_seconds(session_offset_raw) is None \
                and session_fixed_offset is None:
            warning_parts.append("invalid ios_meta_json timezone offset ignored")
        if session_timezone_value and session_zone_offset is None \
                and session_offset_value is None:
            warning_parts.append(
                "ios_meta_json timezone data unavailable (unknown zone or tzdata missing); skipped")

        fallback_timezone = (normalize_iana_timezone(_DEFAULT_TIMEZONE)
                             or _DEFAULT_TIMEZONE or "UTC")
        fallback_offset = timezone_offset_for_iana(fallback_timezone, at)

        # An explicit manual override remains authoritative. Otherwise a
        # validated proxy IANA zone beats imported session metadata; calculate
        # its current offset from zoneinfo on every resolve (including DST).
        if manual_override_used:
            timezone_source = "manual"
            if manual_offset_value is not None:
                offset = manual_offset_value
                resolved_timezone = (manual_timezone_value or geo_timezone
                                     or fallback_timezone)
            else:
                offset = manual_zone_offset
                resolved_timezone = manual_timezone_value
        elif geo_timezone_usable:
            timezone_source = "proxy_geo"
            offset = geo_offset
            resolved_timezone = geo_timezone
        elif session_timezone_usable:
            timezone_source = "ios_meta_json"
            if session_offset_value is not None:
                offset = session_offset_value
            else:
                offset = session_zone_offset
            # If imported metadata contains only a fixed offset, keep a
            # neutral IANA label for diagnostics; never derive or replace its
            # explicit numeric offset from that label.
            resolved_timezone = (session_timezone_value or fallback_timezone)
        else:
            timezone_source = "fallback"
            resolved_timezone = fallback_timezone
            offset = fallback_offset
            if offset is None:
                # No system tzdata: a stable neutral UTC offset is the final,
                # documented fallback and never depends on the host local TZ.
                offset = 0
                warning_parts.append(
                    "IANA tzdata unavailable; documented UTC offset fallback used")

        offset = validate_timezone_offset_seconds(offset)
        if offset is None:
            # Defensive last line: every selected source is validated before
            # it reaches client state or an HTTP/body field.
            timezone_source = "fallback"
            resolved_timezone = fallback_timezone
            offset = fallback_offset
            if offset is None:
                offset = 0
                warning_parts.append(
                    "timezone offset invalid; documented UTC fallback used")
            else:
                warning_parts.append(
                    "timezone offset invalid; documented IANA fallback used")

        imported_timezone_usable = bool(
            session_timezone_usable)
        timezone_mismatch = False
        if (timezone_source != "proxy_geo" and not manual_override_used
                and imported_timezone_usable and geo_timezone_usable):
            timezone_mismatch = bool(
                (session_timezone_value and geo_timezone
                 and session_timezone_value != geo_timezone)
                or (session_offset_value is not None
                    and session_offset_value != geo_offset)
                or (session_zone_offset is not None
                    and session_zone_offset != geo_offset))
            if timezone_mismatch:
                warning_parts.append(
                    "ios_meta_json timezone conflicts with proxy GeoIP timezone")

        if timezone_source == "fallback":
            warning_parts.append(
                "documented timezone fallback applied")

        warning = "; ".join(dict.fromkeys(warning_parts))
        if manual_locale_value or manual_override_used:
            profile_source = "manual"
        elif locale_source == "geo" or timezone_source == "proxy_geo":
            profile_source = "geo"
        elif timezone_source == "ios_meta_json":
            profile_source = "ios_meta_json"
        else:
            profile_source = "fallback"

        display_country = country_code
        if not display_country and lookup_ok:
            display_country = str(result.get("country") or "").strip()
        return {
            "exit_ip": exit_ip if lookup_ok else "",
            "country": display_country,
            "country_code": country_code,
            "iana_tz": resolved_timezone,
            "resolved_timezone": resolved_timezone,
            "tz_offset_sec": offset,
            "resolved_timezone_offset": offset,
            "proxy_geo_timezone": geo_timezone,
            "timezone_mismatch": timezone_mismatch,
            "locale": locale,
            "locale_source": locale_source,
            "timezone_source": timezone_source,
            "source": profile_source,
            "tz_offset_source": timezone_source,
            "timezone_fallback_reason": timezone_fallback_reason,
            "warning": warning,
        }


def _read_json_dict(value) -> tuple[dict, bool]:
    if isinstance(value, dict):
        return dict(value), False
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return (dict(parsed), True) if isinstance(parsed, dict) else ({}, True)
        except (TypeError, ValueError):
            return {}, True
    return {}, False


def _write_profile_json(account: dict, key: str, node: dict) -> None:
    # iOS JSON columns are serialized strings, including when newly added to
    # an in-memory client copy. This account copy is never written to SQLite.
    account[key] = json.dumps(node, ensure_ascii=False, separators=(",", ":"))


def _overlay_profile_node(node: dict, locale: str, timezone_name: str,
                          offset: int) -> dict:
    updated = dict(node or {})
    updated.update({"locale": locale, "tz_name": timezone_name,
                    "timezone_offset": str(offset)})
    return updated


def apply_profile_to_account(account: dict, profile: dict) -> None:
    """Seed a client account copy before NativeIosClient builds its profile."""
    if not isinstance(account, dict) or not isinstance(profile, dict):
        return
    locale = norm_locale(profile.get("locale")) or DEFAULT_LOCALE
    timezone_name = (normalize_iana_timezone(
        profile.get("resolved_timezone") or profile.get("iana_tz"))
        or _DEFAULT_TIMEZONE)
    offset = validate_timezone_offset_seconds(
        profile.get("resolved_timezone_offset"))
    if offset is None:
        offset = validate_timezone_offset_seconds(profile.get("tz_offset_sec"))
    if offset is None:
        offset = timezone_offset_for_iana(timezone_name) or 0

    account["proxy_country"] = str(profile.get("country_code") or "").strip()
    for key in ("ios_device_json", "ios_ua_json"):
        node, _was_text = _read_json_dict(account.get(key))
        _write_profile_json(
            account, key,
            _overlay_profile_node(node, locale, timezone_name, offset))

    # This is an ephemeral in-memory account copy consumed by NativeIosClient
    # before hydration. Keep the source ios_meta_json column byte-for-byte
    # unchanged: it is imported session evidence, not a cache to rewrite.
    account["_kraken_egress_locale_profile"] = {
        key: profile.get(key) for key in (
            "iana_tz", "resolved_timezone", "tz_offset_sec",
            "resolved_timezone_offset", "timezone_source",
            "tz_offset_source", "timezone_mismatch",
            "proxy_geo_timezone", "locale", "locale_source", "source",
            "exit_ip", "country", "country_code", "timezone_fallback_reason",
            "warning")
    }


def apply_profile_to_client(client, profile: dict) -> None:
    """Apply resolved locale/timezone before the first native API request."""
    if client is None or not isinstance(profile, dict):
        return
    locale = norm_locale(profile.get("locale")) or DEFAULT_LOCALE
    timezone_name = (normalize_iana_timezone(
        profile.get("resolved_timezone") or profile.get("iana_tz"))
        or _DEFAULT_TIMEZONE)
    offset = validate_timezone_offset_seconds(
        profile.get("resolved_timezone_offset"))
    if offset is None:
        offset = validate_timezone_offset_seconds(profile.get("tz_offset_sec"))
    if offset is None:
        offset = timezone_offset_for_iana(timezone_name) or 0
    headers = {
        "Accept-Language": accept_language_for(locale),
        "X-IG-App-Locale": locale,
        "X-IG-Device-Locale": locale,
        "X-IG-Mapped-Locale": locale,
        "X-IG-Timezone-Offset": str(offset),
    }
    own_headers = getattr(client, "headers", None)
    if own_headers is None:
        own_headers = {}
        try:
            client.headers = own_headers
        except Exception:  # noqa: BLE001
            pass

    current_ua = str((own_headers or {}).get("User-Agent")
                     or getattr(client, "user_agent", "") or "")
    ua = apply_to_user_agent(current_ua, locale)
    if ua:
        try:
            setter = getattr(client, "set_user_agent", None)
            if callable(setter):
                setter(ua)
            else:
                client.user_agent = ua
        except Exception:  # noqa: BLE001
            pass
        headers["User-Agent"] = ua

    for owner in (client, getattr(client, "private", None),
                  getattr(client, "public", None),
                  getattr(client, "graphql", None)):
        target = getattr(owner, "headers", None) if owner is not None else None
        if target is None and owner is client:
            target = own_headers
        if target is not None:
            try:
                target.update(headers)
            except Exception:  # noqa: BLE001
                pass

    state = getattr(client, "state", None)
    if isinstance(state, dict):
        state.update({
            "locale": locale,
            "locale_source": profile.get("locale_source") or "fallback",
            "timezone_source": profile.get("timezone_source") or "fallback",
            "tz_offset_source": profile.get("tz_offset_source") or "fallback",
            "profile_source": profile.get("source") or "fallback",
            "tz_name": timezone_name,
            "timezone_offset": str(offset),
            "resolved_timezone": str(
                profile.get("resolved_timezone") or timezone_name),
            "resolved_timezone_offset": offset,
            "timezone_mismatch": bool(profile.get("timezone_mismatch")),
            "proxy_geo_timezone": str(profile.get("proxy_geo_timezone") or ""),
            "egress_ip": str(profile.get("exit_ip") or ""),
            "egress_country": str(profile.get("country") or ""),
            "egress_iana_tz": timezone_name,
        })
        device_state = state.get("device_settings")
        if not isinstance(device_state, dict):
            device_state = {}
            state["device_settings"] = device_state
        device_state.update({"locale": locale, "tz_name": timezone_name,
                             "timezone_offset": str(offset)})

    account = getattr(client, "account", None)
    apply_profile_to_account(account, profile)
    if isinstance(account, dict):
        account.pop("_kraken_egress_locale_profile", None)

    try:
        client._kraken_egress_locale_profile = dict(profile)
    except Exception:  # noqa: BLE001
        pass
