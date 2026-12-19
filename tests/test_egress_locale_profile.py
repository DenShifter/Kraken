"""Offline tests for egress-IP-derived locale and timezone selection."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken.egress_locale import (  # noqa: E402
    EgressLocaleResolver,
    apply_profile_to_client,
    manual_overrides,
    timezone_offset_for_iana,
)
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken import http_log, tls  # noqa: E402


def geo_result(ip="172.112.22.17", country="US",
               iana_tz="America/Los_Angeles"):
    return {
        "status": "online",
        "exit_ip": ip,
        "country": "United States" if country == "US" else country,
        "country_code": country,
        "city": "Palmdale" if country == "US" else "Kyiv",
        "iana_tz": iana_tz,
        "timezone": iana_tz,
        "error": "",
    }


class FakeClient:
    def __init__(self, *, locale="uk_UA", offset="7200",
                 timezone_name="Europe/Kyiv"):
        ua = ("Instagram 456.0.0.1.1 (iPhone; iOS 18_0; "
              f"{locale}; {locale.split('_')[0]}; 3.00; 1170x2532; 123456) "
              "AppleWebKit/420+")
        headers = tls.CaseInsensitiveDict({
            "User-Agent": ua,
            "Accept-Language": "uk-UA,uk;q=0.9",
            "X-IG-App-Locale": locale,
            "X-IG-Device-Locale": locale,
            "X-IG-Mapped-Locale": locale,
            "X-IG-Timezone-Offset": offset,
        })
        self.headers = tls.CaseInsensitiveDict(headers)
        self.private = SimpleNamespace(
            headers=tls.CaseInsensitiveDict(headers), last_ip="")
        self.public = SimpleNamespace(headers=tls.CaseInsensitiveDict(headers))
        self.state = {
            "locale": locale,
            "locale_source": "dump",
            "timezone_offset": offset,
            "tz_name": timezone_name,
            "user_agent": ua,
            "device_settings": {"locale": locale,
                                "tz_name": timezone_name,
                                "timezone_offset": offset},
        }
        self.account = {
            "ios_device_json": json.dumps({
                "locale": locale, "tz_name": timezone_name,
                "timezone_offset": offset, "model": "iPhone15,2"}),
            "ios_ua_json": json.dumps({"locale": locale}),
            "ios_meta_json": json.dumps({"timezone_offset": offset}),
        }

    @property
    def user_agent(self):
        return self.headers.get("User-Agent", "")

    def set_user_agent(self, value):
        self.headers["User-Agent"] = value
        self.private.headers["User-Agent"] = value


class EgressLocaleResolverTests(unittest.TestCase):
    def test_manual_precedes_geo_and_fallback_is_explicit(self):
        resolver = EgressLocaleResolver()
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)

        manual = resolver.resolve(
            geo_result(), manual_locale="uk_UA",
            manual_timezone="Europe/Kyiv", at=winter)
        self.assertEqual(manual["locale"], "uk_UA")
        self.assertEqual(manual["locale_source"], "manual")
        self.assertEqual(manual["iana_tz"], "Europe/Kyiv")
        self.assertEqual(manual["tz_offset_sec"], 7200)
        self.assertEqual(manual["timezone_source"], "manual")

        automatic = resolver.resolve(geo_result(), at=winter)
        self.assertEqual(automatic["locale"], "en_US")
        self.assertEqual(automatic["locale_source"], "geo")
        self.assertEqual(automatic["iana_tz"], "America/Los_Angeles")
        self.assertEqual(automatic["tz_offset_sec"], -28800)
        self.assertEqual(automatic["timezone_source"], "geo")

        fallback = resolver.resolve({
            "status": "error", "exit_ip": "", "error": "GeoIP unavailable"},
            at=winter)
        self.assertEqual(fallback["locale"], "en_US")
        self.assertEqual(fallback["locale_source"], "fallback")
        self.assertEqual(fallback["iana_tz"], "America/New_York")
        self.assertEqual(fallback["tz_offset_sec"], -18000)
        self.assertEqual(fallback["tz_offset_source"], "fallback")
        self.assertEqual(fallback["source"], "fallback")
        self.assertIn("GeoIP lookup failed", fallback["warning"])

    def test_imported_ios_meta_timezone_precedes_geo_but_manual_override_wins(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        account = {"ios_meta_json": json.dumps({
            "timezone_offset": "-21600"})}
        overrides = manual_overrides({}, account)
        self.assertEqual(overrides["session_timezone_offset"], "-21600")

        resolver = EgressLocaleResolver()
        imported = resolver.resolve(
            geo_result("198.51.100.29", "UA", "Europe/Kyiv"),
            session_timezone_offset=overrides["session_timezone_offset"],
            at=winter)
        self.assertEqual(imported["iana_tz"], "Europe/Kyiv")
        self.assertEqual(imported["tz_offset_sec"], -21600)
        self.assertEqual(imported["tz_offset_source"], "ios_meta_json")

        manual = resolver.resolve(
            geo_result("198.51.100.29", "UA", "Europe/Kyiv"),
            manual_timezone_offset=3600,
            session_timezone_offset=overrides["session_timezone_offset"],
            at=winter)
        self.assertEqual(manual["tz_offset_sec"], 3600)
        self.assertEqual(manual["tz_offset_source"], "manual")

        zero_override = manual_overrides(
            {"timezone_offset_override": 0}, account)
        self.assertEqual(zero_override["timezone_offset"], 0)
        zero = resolver.resolve(
            geo_result("198.51.100.29", "UA", "Europe/Kyiv"),
            manual_timezone_offset=zero_override["timezone_offset"],
            session_timezone_offset=overrides["session_timezone_offset"],
            at=winter)
        self.assertEqual(zero["tz_offset_sec"], 0)
        self.assertEqual(zero["tz_offset_source"], "manual")

    def test_zoneinfo_offsets_follow_winter_and_summer_dst(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        summer = datetime(2026, 7, 5, 12, tzinfo=timezone.utc)

        self.assertEqual(timezone_offset_for_iana(
            "America/Los_Angeles", winter), -28800)
        self.assertEqual(timezone_offset_for_iana(
            "America/Los_Angeles", summer), -25200)
        self.assertEqual(timezone_offset_for_iana("Europe/Kyiv", winter), 7200)
        self.assertEqual(timezone_offset_for_iana("Europe/Kyiv", summer), 10800)
        self.assertIsNone(timezone_offset_for_iana("Not/A_Timezone", winter))

    def test_geo_cache_is_keyed_by_egress_ip_and_refreshes_on_ip_change(self):
        resolver = EgressLocaleResolver()
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)

        first = resolver.resolve(geo_result(), at=winter)
        same_ip = resolver.resolve(geo_result(iana_tz="America/New_York"),
                                   at=winter)
        self.assertEqual(first["iana_tz"], "America/Los_Angeles")
        self.assertEqual(same_ip["iana_tz"], "America/Los_Angeles")
        self.assertEqual(resolver.cache_size, 1)

        changed_ip = resolver.resolve(
            geo_result("198.51.100.27", "UA", "Europe/Kyiv"), at=winter)
        self.assertEqual(changed_ip["exit_ip"], "198.51.100.27")
        self.assertEqual(changed_ip["country"], "UA")
        self.assertEqual(changed_ip["locale"], "uk_UA")
        self.assertEqual(changed_ip["iana_tz"], "Europe/Kyiv")
        self.assertEqual(changed_ip["tz_offset_sec"], 7200)
        self.assertEqual(resolver.current_exit_ip, "198.51.100.27")
        self.assertEqual(resolver.cache_size, 2)

    def test_startup_reuses_one_geo_probe_and_applies_profile_before_login(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-locale-") as td:
            account = {"id": 17, "name": "geo-test", "proxy_ip": "198.51.100.2"}
            engine = ApiEngine(account, td,
                               "http://user:secret@proxy.example:8080", {})
            events = []
            engine.on_step = lambda *args: events.append(args)
            client = FakeClient()
            result = geo_result()

            with (patch.object(http_log, "is_enabled", return_value=False),
                  patch("kraken.egress_locale.timezone_offset_for_iana",
                        return_value=-28800),
                  patch("kraken.proxy_precheck.check_proxy",
                        return_value=result) as check):
                profile = engine._log_startup_network_profile(client)

            check.assert_called_once_with(
                engine.proxy_dsn, timeout_seconds=5)
            self.assertEqual(client.private.last_ip, "172.112.22.17")
            self.assertEqual(client.headers["X-IG-Device-Locale"], "en_US")
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "-28800")
            self.assertIn("; en_US; en;", client.user_agent)
            self.assertEqual(client.state["tz_name"], "America/Los_Angeles")
            self.assertEqual(profile["locale_source"], "geo")
            self.assertEqual(profile["timezone_source"], "geo")
            device = json.loads(client.account["ios_device_json"])
            meta = json.loads(client.account["ios_meta_json"])
            self.assertEqual(device["locale"], "en_US")
            self.assertEqual(device["timezone_offset"], "-28800")
            self.assertEqual(meta["timezone_offset"], "-28800")
            self.assertEqual(len(events), 1)
            message, stage, level = events[0]
            self.assertEqual(stage, "network")
            self.assertEqual(level, "info")
            self.assertIn("egress_ip=172.112.22.17", message)
            self.assertIn("country=US", message)
            self.assertIn("iana_tz=America/Los_Angeles (geo)", message)
            self.assertIn("tz_offset_sec=-28800 (geo)", message)
            self.assertIn("locale=en_US (geo)", message)
            self.assertIn("source=geo", message)
            self.assertNotIn("secret", message)

    def test_native_rupload_boundary_keeps_the_resolved_geo_profile(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-rupload-") as td:
            old_account = {
                "id": 21,
                "ios_device_json": json.dumps({
                    "model": "iPhone15,2", "locale": "uk_UA",
                    "tz_name": "Europe/Kyiv", "timezone_offset": "7200"}),
                "ios_ua_json": json.dumps({"locale": "uk_UA"}),
                "ios_meta_json": json.dumps({
                    "locale": "uk_UA", "tz_name": "Europe/Kyiv",
                    "timezone_offset": "7200"}),
                "proxy_country": "UA",
            }
            client = tls.NativeIosClient(
                Path(td) / "session.json", old_account,
                proxy="http://user:secret@proxy.example:8080")
            winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
            profile = EgressLocaleResolver().resolve(
                geo_result(), at=winter)
            apply_profile_to_client(client, profile)
            headers = {}

            client._apply_rupload_locale_context(headers)

            self.assertEqual(client._account_device_locale(), "en_US")
            self.assertEqual(headers["X-IG-App-Locale"], "en_US")
            self.assertEqual(headers["X-IG-Device-Locale"], "en_US")
            self.assertEqual(headers["X-IG-Timezone-Offset"], "-28800")
            self.assertEqual(headers["Accept-Language"], "en-US,en;q=0.9")

    def test_geo_profile_is_seeded_before_native_client_construction(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-build-") as td:
            engine = ApiEngine(
                {"id": 20, "name": "build-test"}, td,
                "http://user:secret@proxy.example:8080", {})
            captured = {}

            class InspectingClient(FakeClient):
                def __init__(self, session_file, account, *, proxy="",
                             strict_fingerprint=False):
                    captured["device"] = json.loads(
                        account["ios_device_json"])
                    captured["meta"] = json.loads(
                        account["ios_meta_json"])
                    super().__init__()
                    self.account = dict(account)
                    self.session_file = session_file
                    self.proxy = proxy
                    self.strict_fingerprint = strict_fingerprint

            with (patch("kraken.egress_locale.timezone_offset_for_iana",
                        return_value=-28800),
                  patch("kraken.proxy_precheck.check_proxy",
                        return_value=geo_result()) as check,
                  patch("kraken.tls.NativeIosClient", InspectingClient),
                  patch("kraken.engines.api_engine.tls.ensure_transport",
                        return_value=True)):
                client = engine._build()
                profile = engine._log_startup_network_profile(client)

            check.assert_called_once_with(
                engine.proxy_dsn, timeout_seconds=5)
            self.assertEqual(captured["device"]["locale"], "en_US")
            self.assertEqual(captured["device"]["tz_name"],
                             "America/Los_Angeles")
            self.assertEqual(captured["device"]["timezone_offset"], "-28800")
            self.assertEqual(captured["meta"]["locale"], "en_US")
            self.assertEqual(captured["meta"]["tz_name"],
                             "America/Los_Angeles")
            self.assertEqual(profile["source"], "geo")
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "-28800")

    def test_profile_config_manual_overrides_are_applied_and_reported(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-manual-") as td:
            engine = ApiEngine(
                {"id": 18, "name": "manual-test"}, td,
                "http://user:secret@proxy.example:8080",
                {"network_profile": {
                    "locale": "uk_UA", "timezone": "Europe/Kyiv"}})
            events = []
            engine.on_step = lambda *args: events.append(args)
            client = FakeClient()
            with (patch("kraken.egress_locale.timezone_offset_for_iana",
                        return_value=7200),
                  patch("kraken.proxy_precheck.check_proxy",
                        return_value=geo_result())):
                profile = engine._log_startup_network_profile(client)

            self.assertEqual(profile["locale"], "uk_UA")
            self.assertEqual(profile["locale_source"], "manual")
            self.assertEqual(profile["iana_tz"], "Europe/Kyiv")
            self.assertEqual(profile["timezone_source"], "manual")
            self.assertEqual(client.headers["X-IG-Device-Locale"], "uk_UA")
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "7200")
            self.assertIn("locale=uk_UA (manual)", events[0][0])
            self.assertIn("iana_tz=Europe/Kyiv (manual)", events[0][0])
            self.assertIn("source=manual", events[0][0])

    def test_geo_lookup_failure_applies_existing_fallback_and_warns(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-fallback-") as td:
            engine = ApiEngine(
                {"id": 19, "name": "fallback-test"}, td,
                "http://user:secret@proxy.example:8080", {})
            events = []
            engine.on_step = lambda *args: events.append(args)
            client = FakeClient()

            with (patch("kraken.egress_locale.timezone_offset_for_iana",
                        return_value=-18000),
                  patch("kraken.proxy_precheck.check_proxy", return_value={
                    "status": "error", "exit_ip": "", "country": "",
                    "country_code": "", "timezone": "",
                    "error": "GeoIP provider unavailable"})):
                profile = engine._log_startup_network_profile(client)

            self.assertEqual(profile["locale"], "en_US")
            self.assertEqual(profile["locale_source"], "fallback")
            self.assertEqual(profile["iana_tz"], "America/New_York")
            self.assertEqual(profile["tz_offset_sec"], -18000)
            self.assertEqual(client.headers["X-IG-Device-Locale"], "en_US")
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "-18000")
            self.assertEqual(events[0][2], "warn")
            self.assertIn("fallback", events[0][0])
            self.assertIn("source=fallback", events[0][0])
            self.assertIn("предупреждение", events[0][0])
            self.assertNotIn("uk_UA", client.user_agent)


if __name__ == "__main__":
    unittest.main()
