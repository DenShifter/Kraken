"""Resolve a native client locale/timezone from the live proxy egress.

The GeoIP probe itself is supplied by ``proxy_precheck.check_proxy``. This
module is deliberately network-free: it normalizes/caches that response,
selects explicit overrides, then an imported iOS timezone, then GeoIP and
the existing explicit fallback. It can seed the account profile before
client hydration or apply it to the constructed client before its first
Instagram request.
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
        return int(offset.total_seconds()) if offset is not None else None
    except (OverflowError, TypeError, ValueError, OSError):
        return None


def _manual_locale(value) -> str:
    """Normalize a profile locale while rejecting free-form log/header text."""
    locale = norm_locale(value)
    return (locale if re.fullmatch(
        r"[a-z]{2,3}(?:_(?:[A-Z]{2}|[0-9]{3}))?", locale) else "")


def _manual_offset(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = float(str(value).strip())
        if parsed.is_integer() and abs(parsed) <= 24 * 60 * 60:
            return int(parsed)
    except (TypeError, ValueError, OverflowError):
        pass
    match = re.fullmatch(
        r"(?:UTC)?([+-])(\d{1,2})(?::?(\d{2}))?",
        str(value or "").strip(), re.IGNORECASE)
    if not match:
        return None
    hours = int(match.group(2))
    minutes = int(match.group(3) or 0)
    if hours > 14 or minutes > 59 or (hours == 14 and minutes):
        return None
    seconds = hours * 3600 + minutes * 60
    return seconds if match.group(1) == "+" else -seconds


def _profile_blocks(mapping) -> list[dict]:
    if not isinstance(mapping, dict):
        return []
    return [mapping[key] for key in (
        "network_profile", "device_profile", "ios_profile", "profile_config",
        "profile") if isinstance(mapping.get(key), dict)]


def _ios_meta_timezone_offset(account: dict) -> str:
    """Read an imported offset from ios_meta_json without using other fields."""
    raw_meta = account.get("ios_meta_json")
    if raw_meta is None or raw_meta == "":
        return ""
    try:
        from . import ios_session
        state = ios_session.state_headers_from_dump(
            {"ios_meta_json": raw_meta})
        return str(state.get("timezone_offset") or "").strip()
    except Exception:  # noqa: BLE001
        return ""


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
    return {"locale": locale, "timezone": timezone_value,
            "timezone_offset": offset,
            "session_timezone_offset": _ios_meta_timezone_offset(account)}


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
                session_timezone_offset=None,
                at: datetime | None = None) -> dict:
        """Resolve one profile; offset precedence is manual, session, GeoIP."""
        result = geo_result if isinstance(geo_result, dict) else {}
        exit_ip = _valid_ip(result.get("exit_ip"))
        status = str(result.get("status") or "").strip().lower()
        lookup_ok = status in {"online", "ok", "success"} and bool(exit_ip)
        self.current_exit_ip = exit_ip if lookup_ok else ""
        country_code = ""
        geo_timezone = ""

        if lookup_ok:
            cached = dict(self._geo_by_ip.get(exit_ip) or {})
            current_country = (norm_country(result.get("country_code"))
                               or norm_country(result.get("country")))
            current_timezone = normalize_iana_timezone(
                result.get("iana_tz") or result.get("timezone")
                or result.get("tz_name"))
            # Reuse a known location for a stable IP; only fill fields that
            # were absent on the first response. A new egress IP gets a fresh
            # cache entry and therefore a fresh locale/zone.
            if current_country and not cached.get("country"):
                cached["country"] = current_country
            if current_timezone and not cached.get("iana_tz"):
                cached["iana_tz"] = current_timezone
            self._geo_by_ip[exit_ip] = cached
            country_code = cached.get("country", "")
            geo_timezone = cached.get("iana_tz", "")

        manual_locale_raw = str(manual_locale or "").strip()
        manual_locale_value = _manual_locale(manual_locale_raw)
        manual_timezone_raw = str(
            manual_timezone if manual_timezone is not None else "").strip()
        manual_timezone_value = normalize_iana_timezone(manual_timezone_raw)
        manual_offset_value = _manual_offset(manual_timezone_offset)
        session_offset_value = _manual_offset(session_timezone_offset)
        # A fixed offset may be supplied through the timezone field itself.
        if manual_timezone_raw and not manual_timezone_value:
            parsed_fixed = _manual_offset(manual_timezone_raw)
            if parsed_fixed is not None:
                manual_offset_value = parsed_fixed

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

        if manual_timezone_value:
            iana_timezone = manual_timezone_value
            timezone_source = "manual"
            offset = timezone_offset_for_iana(iana_timezone, at)
            offset_source = "manual"
        else:
            iana_timezone = geo_timezone
            timezone_source = "geo" if iana_timezone else "fallback"
            offset = (timezone_offset_for_iana(iana_timezone, at)
                      if iana_timezone else None)
            offset_source = timezone_source
            if manual_offset_value is not None:
                offset = manual_offset_value
                offset_source = "manual"
            elif session_offset_value is not None:
                # The imported iOS metadata is more authoritative than the
                # current proxy geolocation. Manual overrides still win above.
                offset = session_offset_value
                offset_source = "ios_meta_json"
        if not iana_timezone:
            # This is the same explicit en_US default zone used by the existing
            # locale helpers, not the machine's local timezone.
            iana_timezone = _DEFAULT_TIMEZONE
            timezone_source = "fallback"
            if (offset is None and manual_offset_value is None
                    and session_offset_value is None):
                offset = timezone_offset_for_iana(iana_timezone, at)
            if offset_source not in ("manual", "ios_meta_json"):
                offset_source = "fallback"

        if offset is None:
            # A valid IANA zone normally always yields an offset. If the
            # runtime lacks its tzdata, keep the fixed neutral offset rather
            # than consulting the host OS timezone.
            iana_timezone = _DEFAULT_TIMEZONE
            timezone_source = "fallback"
            offset = 0 if manual_offset_value is None else manual_offset_value
            offset_source = "fallback" if manual_offset_value is None else "manual"

        warning_parts = []
        if not lookup_ok:
            warning_parts.append("GeoIP lookup failed; explicit fallback used where needed")
            lookup_error = str(result.get("error") or "").strip()
            if lookup_error:
                warning_parts.append(lookup_error[:180])
        elif locale_source == "fallback" or timezone_source == "fallback":
            warning_parts.append("GeoIP result was incomplete; explicit fallback used")
        if manual_locale_raw and not manual_locale_value:
            warning_parts.append("invalid manual locale override ignored")
        if (manual_timezone_raw and not manual_timezone_value
                and _manual_offset(manual_timezone_raw) is None):
            warning_parts.append("invalid manual timezone override ignored")
        warning = "; ".join(warning_parts)
        if (manual_locale_value or manual_timezone_value
                or manual_offset_value is not None):
            profile_source = "manual"
        elif locale_source == "geo" or timezone_source == "geo":
            profile_source = "geo"
        else:
            profile_source = "fallback"

        display_country = country_code
        if not display_country and lookup_ok:
            display_country = str(result.get("country") or "").strip()
        return {
            "exit_ip": exit_ip if lookup_ok else "",
            "country": display_country,
            "country_code": country_code,
            "iana_tz": iana_timezone,
            "tz_offset_sec": int(offset),
            "locale": locale,
            "locale_source": locale_source,
            "timezone_source": timezone_source,
            "source": profile_source,
            "tz_offset_source": offset_source,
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
    timezone_name = (normalize_iana_timezone(profile.get("iana_tz"))
                     or _DEFAULT_TIMEZONE)
    try:
        offset = int(profile.get("tz_offset_sec"))
    except (TypeError, ValueError, OverflowError):
        offset = 0

    account["proxy_country"] = str(profile.get("country_code") or "").strip()
    for key in ("ios_device_json", "ios_ua_json"):
        node, _was_text = _read_json_dict(account.get(key))
        _write_profile_json(
            account, key,
            _overlay_profile_node(node, locale, timezone_name, offset))
    meta, _was_text = _read_json_dict(account.get("ios_meta_json"))
    meta.update({"locale": locale, "tz_name": timezone_name,
                 "timezone_offset": str(offset)})
    session = meta.get("session")
    if isinstance(session, dict):
        meta["session"] = _overlay_profile_node(
            session, locale, timezone_name, offset)
    elif session is None:
        meta["session"] = _overlay_profile_node(
            {}, locale, timezone_name, offset)
    meta["device"] = _overlay_profile_node(
        meta.get("device") if isinstance(meta.get("device"), dict) else {},
        locale, timezone_name, offset)
    meta["ua_profile"] = _overlay_profile_node(
        meta.get("ua_profile") if isinstance(meta.get("ua_profile"), dict) else {},
        locale, timezone_name, offset)
    _write_profile_json(account, "ios_meta_json", meta)


def apply_profile_to_client(client, profile: dict) -> None:
    """Apply resolved locale/timezone before the first native API request."""
    if client is None or not isinstance(profile, dict):
        return
    locale = norm_locale(profile.get("locale")) or DEFAULT_LOCALE
    timezone_name = (normalize_iana_timezone(profile.get("iana_tz"))
                     or _DEFAULT_TIMEZONE)
    try:
        offset = int(profile.get("tz_offset_sec"))
    except (TypeError, ValueError, OverflowError):
        offset = 0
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

    try:
        client._kraken_egress_locale_profile = dict(profile)
    except Exception:  # noqa: BLE001
        pass
