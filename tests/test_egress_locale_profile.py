"""Offline tests for egress-IP-derived locale and timezone selection."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from urllib.parse import parse_qs
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken.egress_locale import (  # noqa: E402
    EgressLocaleResolver,
    apply_profile_to_account,
    apply_profile_to_client,
    manual_overrides,
    timezone_offset_for_iana,
    validate_timezone_offset_seconds,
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
        self.assertEqual(automatic["resolved_timezone"], "America/Los_Angeles")
        self.assertEqual(automatic["proxy_geo_timezone"], "America/Los_Angeles")
        self.assertEqual(automatic["tz_offset_sec"], -28800)
        self.assertEqual(automatic["resolved_timezone_offset"], -28800)
        self.assertEqual(automatic["timezone_source"], "proxy_geo")
        self.assertFalse(automatic["timezone_mismatch"])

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

    def test_proxy_geo_timezone_precedes_imported_meta_but_manual_override_wins(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        account = {"ios_meta_json": json.dumps({
            "timezone_offset": "-21600"})}
        overrides = manual_overrides({}, account)
        self.assertEqual(overrides["session_timezone_offset"], -21600)
        self.assertEqual(overrides["session_timezone"], "")

        resolver = EgressLocaleResolver()
        imported = resolver.resolve(
            geo_result("198.51.100.29", "UA", "Europe/Kyiv"),
            session_timezone_offset=overrides["session_timezone_offset"],
            at=winter)
        self.assertEqual(imported["iana_tz"], "Europe/Kyiv")
        self.assertEqual(imported["tz_offset_sec"], 7200)
        self.assertEqual(imported["tz_offset_source"], "proxy_geo")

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

    def test_proxy_geo_timezone_wins_over_conflicting_ios_meta(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        original_meta = json.dumps({
            "timezone_offset": "-21600",
            "tz_name": "America/Chicago",
            "session": {"marker": "preserve-me"},
        })
        account = {"ios_meta_json": original_meta}
        imported = manual_overrides({}, account)
        profile = EgressLocaleResolver().resolve(
            geo_result(iana_tz="America/Los_Angeles"),
            session_timezone=imported["session_timezone"],
            session_timezone_offset=imported["session_timezone_offset"],
            session_timezone_offset_raw=imported[
                "session_timezone_offset_raw"],
            at=winter)

        self.assertEqual(profile["timezone_source"], "proxy_geo")
        self.assertEqual(profile["resolved_timezone"], "America/Los_Angeles")
        self.assertEqual(profile["resolved_timezone_offset"], -28800)
        self.assertEqual(profile["proxy_geo_timezone"], "America/Los_Angeles")
        self.assertFalse(profile["timezone_mismatch"])
        self.assertNotIn("timezone conflicts", profile["warning"])

        manual = EgressLocaleResolver().resolve(
            geo_result(iana_tz="America/Los_Angeles"),
            manual_timezone_offset=3600,
            session_timezone=imported["session_timezone"],
            session_timezone_offset=imported["session_timezone_offset"],
            session_timezone_offset_raw=imported[
                "session_timezone_offset_raw"],
            at=winter)
        self.assertEqual(manual["timezone_source"], "manual")
        self.assertFalse(manual["timezone_mismatch"])
        self.assertNotIn("timezone conflicts", manual["warning"])

        apply_profile_to_account(account, profile)
        self.assertEqual(account["ios_meta_json"], original_meta)

    def test_missing_or_invalid_proxy_timezone_falls_back_to_ios_meta(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        account = {"ios_meta_json": json.dumps({
            "timezone_offset": "-21600",
            "tz_name": "America/Chicago",
        })}
        imported = manual_overrides({}, account)
        resolver = EgressLocaleResolver()

        for raw_timezone, reason in (("", "missing"),
                                     ("Mars/Not_A_Zone", "invalid")):
            with self.subTest(proxy_timezone=raw_timezone or "missing"):
                profile = resolver.resolve(
                    geo_result(iana_tz=raw_timezone),
                    session_timezone=imported["session_timezone"],
                    session_timezone_offset=imported[
                        "session_timezone_offset"],
                    session_timezone_offset_raw=imported[
                        "session_timezone_offset_raw"],
                    at=winter)
                self.assertEqual(profile["timezone_source"], "ios_meta_json")
                self.assertEqual(profile["resolved_timezone"], "America/Chicago")
                self.assertEqual(profile["resolved_timezone_offset"], -21600)
                self.assertFalse(profile["timezone_mismatch"])
                self.assertIn(reason, profile["timezone_fallback_reason"])
                self.assertIn("ios_meta_json timezone", profile["warning"])

    def test_invalid_offsets_are_rejected_and_resolver_uses_next_source(self):
        invalid = (None, True, False, 3600.0, "3600.0", "nope",
                   -43201, 50401, "-43201", "50401")
        for value in invalid:
            with self.subTest(value=value):
                self.assertIsNone(validate_timezone_offset_seconds(value))
        self.assertEqual(validate_timezone_offset_seconds(-43200), -43200)
        self.assertEqual(validate_timezone_offset_seconds("+50400"), 50400)
        self.assertEqual(validate_timezone_offset_seconds("0"), 0)

        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        for value in (True, 3600.0, "3600.0", "not-an-offset", -43201, 50401):
            with self.subTest(manual=value):
                profile = EgressLocaleResolver().resolve(
                    geo_result(iana_tz="America/Los_Angeles"),
                    manual_timezone_offset=value,
                    session_timezone_offset=value, at=winter)
                self.assertEqual(profile["resolved_timezone_offset"], -28800)
                self.assertEqual(profile["timezone_source"], "proxy_geo")
                self.assertIn("invalid manual timezone offset", profile["warning"])
                self.assertIn("invalid ios_meta_json timezone offset",
                              profile["warning"])

    def test_unknown_iana_or_missing_tzdata_falls_through_with_warning(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        unknown_geo = EgressLocaleResolver().resolve(
            geo_result(iana_tz="Not/A_Timezone"), at=winter)
        self.assertEqual(unknown_geo["timezone_source"], "fallback")
        self.assertEqual(unknown_geo["resolved_timezone_offset"], -18000)
        self.assertIn("proxy_geo IANA timezone is invalid",
                      unknown_geo["warning"])

        resolver = EgressLocaleResolver()
        with patch("kraken.egress_locale.timezone_offset_for_iana",
                   side_effect=lambda name, _at=None:
                   None if name == "America/New_York" else -28800):
            meta_unavailable = resolver.resolve(
                geo_result(iana_tz="America/Los_Angeles"),
                session_timezone="America/New_York", at=winter)
        self.assertEqual(meta_unavailable["timezone_source"], "proxy_geo")
        self.assertEqual(meta_unavailable["resolved_timezone_offset"], -28800)
        self.assertIn("ios_meta_json timezone data unavailable",
                      meta_unavailable["warning"])

        with patch("kraken.egress_locale.timezone_offset_for_iana",
                   return_value=None):
            no_tzdata = EgressLocaleResolver().resolve(
                geo_result(iana_tz="America/Los_Angeles"), at=winter)
        self.assertEqual(no_tzdata["timezone_source"], "fallback")
        self.assertEqual(no_tzdata["resolved_timezone_offset"], 0)
        self.assertIn("tzdata unavailable", no_tzdata["warning"])

    def test_zoneinfo_offsets_follow_winter_and_summer_dst(self):
        winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        summer = datetime(2026, 7, 5, 12, tzinfo=timezone.utc)

        self.assertEqual(timezone_offset_for_iana(
            "America/Los_Angeles", winter), -28800)
        self.assertEqual(timezone_offset_for_iana(
            "America/Los_Angeles", summer), -25200)
        self.assertEqual(timezone_offset_for_iana("Europe/Kyiv", winter), 7200)
        self.assertEqual(timezone_offset_for_iana("Europe/Kyiv", summer), 10800)
        self.assertEqual(timezone_offset_for_iana("America/New_York", winter), -18000)
        self.assertEqual(timezone_offset_for_iana("America/New_York", summer), -14400)
        self.assertIsNone(timezone_offset_for_iana("Not/A_Timezone", winter))

    def test_startup_proxy_timezone_wins_over_stale_meta_and_is_traced(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-proxy-tz-") as td:
            account = {
                "id": 31,
                "name": "timezone-proxy-wins",
                "ios_meta_json": json.dumps({
                    "timezone_offset": "-21600",
                    "tz_name": "America/Chicago"}),
            }
            engine = ApiEngine(account, td, "http://proxy.example:8080", {})
            events = []
            traces = []
            engine.on_step = lambda *args: events.append(args)
            old_enabled = http_log.is_trace_enabled()
            old_sink = http_log._trace_sink
            http_log.set_trace_sink(
                lambda level, line, task_id=None:
                traces.append((level, json.loads(line))))
            http_log.set_trace_enabled(True)
            offsets = {"America/Chicago": -21600,
                       "America/Los_Angeles": -28800,
                       "America/New_York": -18000}
            try:
                with (patch("kraken.egress_locale.timezone_offset_for_iana",
                            side_effect=lambda name, _at=None:
                            offsets.get(name)),
                      patch("kraken.proxy_precheck.check_proxy",
                            return_value=geo_result())):
                    profile = engine._log_startup_network_profile(FakeClient())
            finally:
                http_log.set_trace_enabled(old_enabled)
                http_log.set_trace_sink(old_sink)

            self.assertEqual(profile["timezone_source"], "proxy_geo")
            self.assertEqual(profile["resolved_timezone"],
                             "America/Los_Angeles")
            self.assertEqual(profile["resolved_timezone_offset"], -28800)
            self.assertFalse(profile["timezone_mismatch"])
            self.assertEqual(events[0][2], "info")
            self.assertIn("timezone_mismatch=no", events[0][0])
            self.assertNotIn("timezone conflicts", events[0][0])
            level, trace = traces[-1]
            self.assertEqual(level, "info")
            self.assertEqual(trace["resolved_timezone"],
                             "America/Los_Angeles")
            self.assertEqual(trace["resolved_timezone_offset"], -28800)
            self.assertEqual(trace["timezone_source"], "proxy_geo")
            self.assertEqual(trace["proxy_geo_timezone"],
                             "America/Los_Angeles")
            self.assertIs(trace["timezone_mismatch"], False)
            self.assertEqual(trace["timezone_fallback_reason"], "")

    def test_session_locale_source_matches_worker_step_source(self):
        with tempfile.TemporaryDirectory(prefix="kr-egress-locale-source-") as td:
            account = {"id": 32, "name": "locale-source"}
            profile = EgressLocaleResolver().resolve(
                geo_result(), at=datetime(2026, 12, 5, 12,
                                          tzinfo=timezone.utc))
            apply_profile_to_account(account, profile)
            traces = []
            steps = []
            old_enabled = http_log.is_trace_enabled()
            old_sink = http_log._trace_sink
            http_log.set_trace_sink(
                lambda level, line, task_id=None:
                traces.append((level, json.loads(line))))
            http_log.set_trace_enabled(True)
            try:
                client = tls.NativeIosClient(
                    Path(td) / "session.json", account=account,
                    proxy="http://proxy.example:8080")
                engine = ApiEngine(
                    account, td, "http://proxy.example:8080", {})
                engine._egress_locale_profile = dict(profile)
                engine._egress_locale_ready = True
                engine._egress_locale_logged = False
                engine.on_step = lambda *args: steps.append(args)
                engine._log_startup_network_profile(client)
            finally:
                http_log.set_trace_enabled(old_enabled)
                http_log.set_trace_sink(old_sink)

            locale_trace = next(
                row for _level, row in traces
                if row.get("event") == "session.locale_timezone")
            worker_step = next(row for row in steps if row[1] == "network")
            self.assertEqual(locale_trace["locale_source"],
                             profile["locale_source"])
            self.assertEqual(locale_trace["locale_source_detail"],
                             "proxy_geo.country")
            self.assertIn(
                f"locale={profile['locale']} ({locale_trace['locale_source']})",
                worker_step[0])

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
            self.assertEqual(profile["timezone_source"], "proxy_geo")
            device = json.loads(client.account["ios_device_json"])
            meta = json.loads(client.account["ios_meta_json"])
            self.assertEqual(device["locale"], "en_US")
            self.assertEqual(device["timezone_offset"], "-28800")
            self.assertEqual(meta["timezone_offset"], "7200")
            self.assertEqual(len(events), 1)
            message, stage, level = events[0]
            self.assertEqual(stage, "network")
            self.assertEqual(level, "info")
            self.assertIn("egress_ip=172.112.22.17", message)
            self.assertIn("country=US", message)
            self.assertIn("iana_tz=America/Los_Angeles (proxy_geo)", message)
            self.assertIn("tz_offset_sec=-28800 (proxy_geo)", message)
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
                    captured["meta"] = account.get("ios_meta_json")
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
            self.assertIsNone(captured["meta"])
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
            traces = []
            engine.on_step = lambda *args: events.append(args)
            client = FakeClient()
            old_enabled = http_log.is_trace_enabled()
            old_sink = http_log._trace_sink
            http_log.set_trace_sink(
                lambda level, line, task_id=None:
                traces.append((level, json.loads(line))))
            http_log.set_trace_enabled(True)
            try:
                with (patch("kraken.egress_locale.timezone_offset_for_iana",
                            return_value=-18000),
                      patch("kraken.proxy_precheck.check_proxy", return_value={
                        "status": "error", "exit_ip": "", "country": "",
                        "country_code": "", "timezone": "",
                        "error": "GeoIP provider unavailable"})):
                    profile = engine._log_startup_network_profile(client)
            finally:
                http_log.set_trace_enabled(old_enabled)
                http_log.set_trace_sink(old_sink)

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
            trace = next(row for _level, row in traces
                         if row.get("event") == "timezone.resolved")
            self.assertIn("GeoIP lookup failed",
                          trace["timezone_fallback_reason"])

    def test_resolved_timezone_is_pinned_across_api_media_and_upload_routes(self):
        from kraken import ios_avatar, ios_upload

        class Cookies:
            def __init__(self):
                self.values = {}

            def get_dict(self):
                return dict(self.values)

            def set(self, name, value, **_kwargs):
                self.values[name] = value

            def delete(self, name, **_kwargs):
                self.values.pop(name, None)

            def clear(self, *_args, **_kwargs):
                self.values.clear()

            def update(self, values):
                self.values.update(values)

            def pop(self, name, default=None):
                return self.values.pop(name, default)

            def __iter__(self):
                return iter(())

        class Response:
            def __init__(self, payload=None):
                self.status_code = 200
                self.reason = "OK"
                self._payload = payload or {"status": "ok"}
                self.text = json.dumps(self._payload)
                self.headers = {}
                self.http_version = 2
                self.url = ""

            def json(self):
                return self._payload

        class CaptureSession:
            def __init__(self):
                self.headers = tls.CaseInsensitiveDict()
                self.cookies = Cookies()
                self.calls = []
                self.last_ip = ""
                self.proxy = ""

            def request(self, method, url, **kwargs):
                call = {"method": str(method).upper(), "url": url,
                        "kwargs": dict(kwargs)}
                self.calls.append(call)
                if "/accounts/current_user/" in url:
                    response = Response({
                        "status": "ok",
                        "user": {"pk": "123456", "username": "tz-test"}})
                else:
                    response = Response({"status": "ok"})
                response.url = url
                return response

            def get(self, url, **kwargs):
                return self.request("GET", url, **kwargs)

            def post(self, url, **kwargs):
                return self.request("POST", url, **kwargs)

            def _remember(self, *_args, **_kwargs):
                pass

            def close(self):
                pass

        account = {
            "id": 41,
            "name": "timezone-route-test",
            "username": "tz-test",
            "platform": "ios",
            "ig_user_id": "123456",
            "ios_token": "Bearer IGT:2:timezone-route-test-token",
            "ios_meta_json": json.dumps({
                "session": {"ds_user_id": "123456",
                            "timezone_offset": "7200"},
                "device": {"model": "iPhone15,2", "ios_version": "18.0",
                           "locale": "en_US", "tz_name": "Europe/Kyiv"},
                "app": {"app_version": "456.0.0.1.1",
                        "build_number": "123456789"},
            }),
        }
        with tempfile.TemporaryDirectory(prefix="kr-tz-routes-") as td:
            session_file = Path(td) / "session.json"
            session_file.write_text(json.dumps({
                "authorization": account["ios_token"],
                "user_id": "123456", "ds_user_id": "123456",
                "timezone_offset": "7200",
            }), encoding="utf-8")
            transport = CaptureSession()
            with patch.object(tls, "IosSession", return_value=transport):
                client = tls.NativeIosClient(
                    session_file, account=account, proxy="", strict_fingerprint=False)

            winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
            profile = EgressLocaleResolver().resolve(
                geo_result(iana_tz="America/Los_Angeles"),
                manual_timezone_offset=-12345, at=winter)
            apply_profile_to_client(client, profile)
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "-12345")

            # prepare_ios_client must preserve the already-resolved task value,
            # rather than rehydrating the stale +7200 from ios_meta_json.
            ios_upload.prepare_ios_client(
                client, account["ios_token"], account=client.account)
            self.assertEqual(client.headers["X-IG-Timezone-Offset"], "-12345")
            client.get_current_user()
            client.request("GET", "/api/v1/clips/discover/")
            client.request("POST", "/api/v1/clips/write_seen_state/",
                           data="signed_body=test",
                           _kraken_auth_mode="igt2")
            client.configure_clips(
                "TZ-CLIPS", "caption",
                {"duration_ms": 1000, "duration_sec": 1,
                 "width": 640, "height": 480}, force_igt2=True)
            client.configure_photo(
                "TZ-PHOTO", "caption", {"tz_name": "Europe/Kyiv"})
            client.configure_sidecar(
                [{"upload_id": "TZ-SIDECAR", "tz_name": "Europe/Kyiv"}],
                "caption")
            client.configure_story(
                "TZ-STORY", True, {"tz_name": "Europe/Kyiv"})
            ios_upload.upload_video_native(
                client, "TZ-VIDEO", b"video-bytes",
                {"duration_ms": 1000, "width": 640, "height": 480},
                waterfall_id="TZ-WATERFALL")
            ios_upload.upload_cover(
                client, "TZ-COVER", b"cover-bytes",
                {"width": 640, "height": 480})
            avatar_path = Path(td) / "avatar.jpg"
            from PIL import Image
            Image.new("RGB", (2, 2), color=(20, 40, 60)).save(
                avatar_path, format="JPEG")
            ios_avatar.upload_photo(
                client.private, avatar_path, token=account["ios_token"],
                account=client.account, dump=False)
            client.request(
                "POST", "/api/v1/accounts/change_profile_picture/",
                data="signed_body=test", _kraken_auth_mode="igt2")
            client.request(
                "POST", "/api/v1/accounts/edit_profile/",
                data="signed_body=test", _kraken_auth_mode="igt2")

            calls = transport.calls
            self.assertGreaterEqual(len(calls), 12)
            for call in calls:
                headers = call["kwargs"].get("headers") or {}
                sent = next((str(value) for name, value in headers.items()
                             if str(name).lower() ==
                             "x-ig-timezone-offset"), "")
                self.assertEqual(sent, "-12345", call["url"])

            paths = [call["url"] for call in calls]
            for marker in ("/accounts/current_user/", "/clips/",
                           "/media/configure_to_clips/", "/media/configure/",
                           "/media/configure_sidecar/", "/media/configure_to_story/",
                           "/rupload_igvideo/", "/rupload_igphoto/",
                           "/accounts/change_profile_picture/",
                           "/accounts/edit_profile/"):
                self.assertTrue(any(marker in url for url in paths), marker)

            def signed_payload(marker):
                call = next(call for call in calls if marker in call["url"])
                encoded = parse_qs(str(call["kwargs"].get("data") or ""))
                signed = encoded.get("signed_body", [""])[0]
                return json.loads(signed.split(".", 1)[1])

            self.assertEqual(signed_payload("/media/configure_to_clips/")[
                "timezone_offset"], "-12345")
            self.assertEqual(signed_payload("/media/configure/?photo=1")[
                "timezone_offset"], "-12345")
            self.assertEqual(signed_payload("/media/configure_sidecar/")[
                "children_metadata"][0]["timezone_offset"], "-12345")
            self.assertEqual(signed_payload("/media/configure_to_story/")[
                "timezone_offset"], "-12345")
            self.assertEqual(
                json.loads(client.account["ios_meta_json"])["session"][
                    "timezone_offset"], "7200")

            winter = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
            summer = datetime(2026, 7, 5, 12, tzinfo=timezone.utc)
            zones = (
                ("America/New_York", -18000, -14400),
                ("America/Los_Angeles", -28800, -25200),
            )
            for zone, winter_offset, summer_offset in zones:
                for season, instant, expected_offset in (
                        ("winter", winter, winter_offset),
                        ("summer", summer, summer_offset)):
                    with self.subTest(zone=zone, season=season):
                        profile = EgressLocaleResolver().resolve(
                            geo_result(iana_tz=zone),
                            session_timezone="Europe/Kyiv",
                            session_timezone_offset=7200,
                            session_timezone_offset_raw="7200",
                            at=instant)
                        self.assertEqual(profile["resolved_timezone"], zone)
                        self.assertEqual(
                            profile["resolved_timezone_offset"],
                            expected_offset)
                        self.assertEqual(profile["timezone_source"], "proxy_geo")
                        self.assertFalse(profile["timezone_mismatch"])

                        apply_profile_to_client(client, profile)
                        # Upload preparation and retries can rebuild native
                        # headers. The task's resolved offset must stay pinned.
                        client._build_headers()
                        self.assertEqual(
                            client.headers["X-IG-Timezone-Offset"],
                            str(expected_offset))
                        upload_id = f"TZ-{zone.rsplit('/', 1)[-1]}-{season}"
                        client.configure_clips(
                            upload_id, "caption", {
                                "duration_ms": 1000, "duration_sec": 1,
                                "width": 720, "height": 1280,
                            }, force_igt2=True)
                        call = next(row for row in reversed(transport.calls)
                                    if "/media/configure_to_clips/" in row["url"]
                                    and json.loads(parse_qs(
                                        str(row["kwargs"].get("data") or "")
                                    ).get("signed_body", [""])[0].split(
                                        ".", 1)[1]).get("upload_id") == upload_id)
                        signed = parse_qs(
                            str(call["kwargs"].get("data") or "")
                        ).get("signed_body", [""])[0]
                        body_offset = json.loads(
                            signed.split(".", 1)[1])["timezone_offset"]
                        header_offset = next(
                            str(value) for name, value in
                            (call["kwargs"].get("headers") or {}).items()
                            if str(name).lower() == "x-ig-timezone-offset")
                        self.assertEqual(body_offset, str(expected_offset))
                        self.assertEqual(header_offset, str(expected_offset))
                        self.assertEqual(body_offset, header_offset)


if __name__ == "__main__":
    unittest.main()
