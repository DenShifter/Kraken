"""Account-isolation regressions for session files, responses, and startup logs."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from kraken import http_log, session_files, tls
from kraken.engines.api_engine import ApiEngine
from kraken.store import Store
from kraken.worker import _should_persist_worker_step


class FakeCookies:
    def __init__(self):
        self.values: dict[str, str] = {}

    def get_dict(self):
        return dict(self.values)

    def set(self, name, value, **_kwargs):
        self.values[name] = value

    def delete(self, name, **_kwargs):
        self.values.pop(name, None)

    def __iter__(self):
        return iter(())


class FakeResponse:
    status_code = 200
    http_version = 2
    text = "{}"

    def __init__(self, payload=None, headers=None):
        self._payload = payload or {"status": "ok"}
        self.headers = dict(headers or {})
        self.url = ""
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


class FakePrivate:
    def __init__(self, responder):
        self.headers = tls.CaseInsensitiveDict()
        self.cookies = FakeCookies()
        self.calls = []
        self.responder = responder
        self.last_ip = ""

    def request(self, method, url, **kwargs):
        row = {"method": str(method).upper(), "url": url, "kwargs": kwargs}
        self.calls.append(row)
        response = self.responder(row["method"], url, kwargs)
        response.url = url
        return response

    def _remember(self, *_args, **_kwargs):
        pass

    def close(self):
        pass


def make_native_client(responder):
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    token = "Bearer IGT:2:offline-account-token"
    client.account = {"id": 11, "ios_token": token}
    client.state = {"authorization": token, "cookies": {},
                    "ds_user_id": "123456"}
    client.uuids = {"ds_user_id": "123456", "device_id": "device-11",
                    "phone_id": "phone-11", "uuid": "uuid-11",
                    "family_device_id": "family-11"}
    client.user_id = "123456"
    client.headers = tls.CaseInsensitiveDict({
        "Authorization": token,
        "X-IG-App-ID": tls.NativeIosClient.APP_ID,
        "Accept-Language": "en-US,en;q=0.9",
        "User-Agent": "Instagram 456.0.0.1.1 (iPhone; iOS 18_0; en_US)",
    })
    client.private = FakePrivate(responder)
    client.private.headers.update(client.headers)
    client._on_state_update = Mock()
    client._save_state = Mock()
    client._kraken_current_user_live = False
    client._kraken_current_user_id = ""
    client._kraken_current_user_checked_at = 0.0
    return client


class AccountSessionIsolationTests(unittest.TestCase):
    def test_same_name_accounts_get_independent_session_directories_and_purge(self):
        with tempfile.TemporaryDirectory(prefix="kr-session-isolation-") as tmp:
            root = Path(tmp) / "sessions"
            proxy = "socks5://same-user:pw@relay.example:1080"
            first_account = {"id": 41, "list_id": 1, "name": "shared",
                             "username": "same-login"}
            second_account = {"id": 42, "list_id": 2, "name": "shared",
                              "username": "same-login"}
            first = ApiEngine(first_account, root, proxy, {})
            second = ApiEngine(second_account, root, proxy, {})

            self.assertNotEqual(first.dir, second.dir)
            self.assertEqual(first.dir, session_files.account_session_dir(
                root, first_account))
            self.assertEqual(second.dir, session_files.account_session_dir(
                root, second_account))
            self.assertIn("_accounts_by_id", first.dir.parts)

            for engine in (first, second):
                (engine.dir / "session.json").write_text(
                    json.dumps({"user_id": engine.account.get("id")}),
                    encoding="utf-8")

            removed = session_files.purge_sessions(
                first_account, roots=[root], remove_root=True)
            self.assertTrue(removed)
            self.assertFalse(first.dir.exists())
            self.assertTrue((second.dir / "session.json").exists())
            first.close()
            second.close()

    def test_private_transport_is_closed_after_saving(self):
        with tempfile.TemporaryDirectory(prefix="kr-engine-close-") as tmp:
            engine = ApiEngine({"id": 51, "name": "close-test"}, tmp,
                               "http://user:pw@relay.example:8080", {})
            events = []
            private = SimpleNamespace(close=lambda: events.append("close"))
            client = SimpleNamespace(
                private=private,
                _save_state=lambda: events.append("save"),
            )
            engine.cl = client
            engine._logged_in = True

            engine.close()

            self.assertEqual(events, ["save", "close"])
            self.assertIsNone(engine.cl)
            self.assertFalse(engine._logged_in)

    def test_startup_network_log_uses_live_account_proxy_egress(self):
        with tempfile.TemporaryDirectory(prefix="kr-network-log-") as tmp:
            dsn = "socks5://session-77:secret@relay.example:1080"
            account = {"id": 77, "name": "profile", "proxy_ip": "198.51.100.8"}
            engine = ApiEngine(account, tmp, dsn, {})
            events = []
            engine.on_step = lambda message, stage, level: events.append(
                (message, stage, level))
            client = SimpleNamespace(
                headers={"Accept-Language": "en-GB,en;q=0.9"},
                account={}, private=SimpleNamespace(last_ip=""))
            check_result = {
                "status": "online", "exit_ip": "203.0.113.77",
                "country": "United States", "country_code": "US",
                "city": "Palmdale", "iana_tz": "America/Los_Angeles",
                "timezone": "America/Los_Angeles",
                "error": "",
            }

            with (patch.object(http_log, "is_enabled", return_value=True),
                  patch("kraken.egress_locale.timezone_offset_for_iana",
                        return_value=-28800),
                  patch("kraken.proxy_precheck.check_proxy",
                        return_value=check_result) as check):
                engine._log_startup_network_profile(client)

            check.assert_called_once_with(dsn, timeout_seconds=5)
            self.assertEqual(client.private.last_ip, "203.0.113.77")
            self.assertEqual(account["proxy_ip"], "203.0.113.77")
            message, stage, level = events[0]
            self.assertEqual(stage, "network")
            self.assertEqual(level, "info")
            self.assertIn("Exit IP через прокси 203.0.113.77", message)
            self.assertIn("egress_ip=203.0.113.77", message)
            self.assertIn("country=US", message)
            self.assertIn("iana_tz=America/Los_Angeles (geo)", message)
            self.assertIn("tz_offset_sec=-28800 (geo)", message)
            self.assertIn("locale=en_US (geo)", message)
            self.assertIn("source=geo", message)
            self.assertIn("Accept-Language=en-US,en;q=0.9", message)
            self.assertNotIn("secret", message)

    def test_startup_network_log_does_not_relabel_stale_ip_as_live(self):
        with tempfile.TemporaryDirectory(prefix="kr-network-stale-") as tmp:
            engine = ApiEngine({"id": 78, "name": "stale",
                                "proxy_ip": "198.51.100.99"}, tmp,
                               "http://u:p@relay.example:8080", {})
            events = []
            engine.on_step = lambda *args: events.append(args)
            client = SimpleNamespace(
                headers={"Accept-Language": "en-US,en;q=0.9"},
                account={}, private=SimpleNamespace(last_ip=""))
            with (patch.object(http_log, "is_enabled", return_value=True),
                  patch("kraken.proxy_precheck.check_proxy",
                        return_value={"status": "error", "exit_ip": "",
                                      "error": "Прокси недоступен"})):
                engine._log_startup_network_profile(client)

            message, stage, level = events[0]
            self.assertEqual((stage, level), ("network", "warn"))
            self.assertIn("Exit IP через прокси не определён", message)
            self.assertNotIn("198.51.100.99", message)

    def test_init_get_runs_before_first_native_post_and_refreshes_routing_headers(self):
        def responder(method, url, _kwargs):
            if method == "GET":
                return FakeResponse(
                    {"user": {"pk": "123456", "username": "account"}},
                    {"ig-set-www-claim": "claim-from-init",
                     "ig-set-u-rur": "RVA,init",
                     "ig-set-x-mid": "mid-from-init"})
            return FakeResponse({"status": "ok"})

        client = make_native_client(responder)
        client.request("POST", "/api/v1/accounts/edit_profile/",
                       data="signed_body=test")

        self.assertEqual([row["method"] for row in client.private.calls],
                         ["GET", "POST"])
        self.assertIn("/api/v1/accounts/current_user/?edit=true",
                      client.private.calls[0]["url"])
        post_headers = client.private.calls[1]["kwargs"]["headers"]
        self.assertEqual(post_headers.get("X-IG-WWW-Claim"), "claim-from-init")
        self.assertEqual(post_headers.get("ig-u-rur"), "RVA,init")
        self.assertEqual(post_headers.get("X-MID"), "mid-from-init")

    def test_failed_init_get_blocks_first_post(self):
        client = make_native_client(
            lambda _method, _url, _kwargs: FakeResponse({"status": "ok"}))
        with self.assertRaisesRegex(RuntimeError, "preflight did not confirm"):
            client.request("POST", "/api/v1/accounts/edit_profile/",
                           data="signed_body=test")
        self.assertEqual([row["method"] for row in client.private.calls], ["GET"])

    def test_account_response_callbacks_merge_concurrently_without_cross_account_state(self):
        old_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-state-callback-") as tmp:
            store = Store(Path(tmp) / "state.db")
            Store._ACTIVE = store
            try:
                list_one = store.add_account_list("one")
                list_two = store.add_account_list("two")
                first_id = store.add_account(
                    name="shared", username="same", list_id=list_one,
                    platform="ios")
                second_id = store.add_account(
                    name="shared", username="same", list_id=list_two,
                    platform="ios")

                def client_for(account_id, device_marker):
                    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
                    client.account = store.account(account_id)
                    client.uuids = {
                        "device_id": f"device-{device_marker}",
                        "uuid": f"uuid-{device_marker}",
                        "phone_id": f"phone-{device_marker}",
                        "family_device_id": f"family-{device_marker}",
                    }
                    return client

                first = client_for(first_id, "first")
                second = client_for(second_id, "second")
                first._on_state_update({"X-IG-WWW-Claim": "claim-first",
                                        "ig-u-rur": "RUR-FIRST"})
                second._on_state_update({"X-IG-WWW-Claim": "claim-second",
                                         "X-MID": "MID-SECOND"})

                one = store.account(first_id)
                two = store.account(second_id)
                one_meta = json.loads(one["ios_meta_json"] or "{}")
                two_meta = json.loads(two["ios_meta_json"] or "{}")
                one_uuids = json.loads(one["uuids"] or "{}")
                two_uuids = json.loads(two["uuids"] or "{}")
                self.assertEqual(one_meta["www_claim"], "claim-first")
                self.assertEqual(one_meta["rur"], "RUR-FIRST")
                self.assertNotIn("mid", one_meta)
                self.assertEqual(two_meta["www_claim"], "claim-second")
                self.assertEqual(two_meta["mid"], "MID-SECOND")
                self.assertNotIn("rur", two_meta)
                self.assertEqual(one_uuids["phone_id"], "phone-first")
                self.assertEqual(two_uuids["phone_id"], "phone-second")

                # Two stale client snapshots update different headers for one
                # account concurrently; the Store-locked merge must preserve both.
                left = client_for(first_id, "first")
                right = client_for(first_id, "first")
                barrier = threading.Barrier(2)

                def update(client, patch):
                    barrier.wait()
                    client._on_state_update(patch)

                threads = [
                    threading.Thread(target=update, args=(
                        left, {"X-IG-WWW-Claim": "claim-concurrent"})),
                    threading.Thread(target=update, args=(
                        right, {"X-MID": "MID-CONCURRENT"})),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=5)
                    self.assertFalse(thread.is_alive())
                merged = json.loads(store.account(first_id)["ios_meta_json"])
                self.assertEqual(merged["www_claim"], "claim-concurrent")
                self.assertEqual(merged["mid"], "MID-CONCURRENT")
            finally:
                store.close()
                Store._ACTIVE = old_active

    def test_worker_keeps_network_steps_when_verbose_steps_are_off(self):
        self.assertTrue(_should_persist_worker_step(False, "network"))
        self.assertTrue(_should_persist_worker_step(False, "warmup"))
        self.assertFalse(_should_persist_worker_step(False, "upload"))
        self.assertTrue(_should_persist_worker_step(True, "upload"))


if __name__ == "__main__":
    unittest.main()
