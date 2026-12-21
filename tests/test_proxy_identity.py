"""Regression coverage for credential-scoped proxy identity and sessions."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from kraken import proxies, tls
from kraken.store import Store


class ProxyIdentityTests(unittest.TestCase):
    def setUp(self):
        self.proxy_a = "socks5://session_a:pw-A@relay.example:1080"
        self.proxy_b = "socks5://session_b:pw-B@relay.example:1080"
        self.pool = [
            {"id": 11, "dsn": self.proxy_a, "enabled": 1, "name": "A"},
            {"id": 12, "dsn": self.proxy_b, "enabled": 1, "name": "B"},
        ]

    def test_identity_includes_scheme_and_all_credentials(self):
        key_a = proxies.proxy_identity_key(self.proxy_a)
        key_b = proxies.proxy_identity_key(self.proxy_b)
        self.assertNotEqual(key_a, key_b)
        self.assertNotEqual(
            proxies.proxy_identity_key("http://session_a:pw-A@relay.example:1080"),
            key_a)

        # Legacy host:port:user:pass and canonical URL forms identify the
        # same full proxy, while case-insensitive host/scheme do not split it.
        self.assertEqual(
            proxies.proxy_identity_key("relay.example:1080:session_a:pw-A"),
            proxies.proxy_identity_key(
                "HTTP://session_a:pw-A@RELAY.EXAMPLE:01080"))

    def test_exclusion_is_scoped_to_the_full_proxy_identity(self):
        leases = proxies.ProxyLeaseRegistry()
        leases.exclude_temporarily(self.proxy_a, seconds=30)
        self.assertTrue(leases.is_temporarily_excluded(self.proxy_a))
        self.assertFalse(leases.is_temporarily_excluded(self.proxy_b))

        http_same_credentials = (
            "http://session_a:pw-A@relay.example:1080")
        self.assertNotEqual(
            proxies.proxy_identity_key(self.proxy_a),
            proxies.proxy_identity_key(http_same_credentials))
        self.assertFalse(
            leases.is_temporarily_excluded(http_same_credentials))
        selected = leases.claim(
            20,
            [self.pool[0], {"id": 13, "dsn": http_same_credentials,
                            "enabled": 1}],
            per_proxy=1)
        self.assertIsNotNone(selected)
        self.assertEqual(selected["dsn"], http_same_credentials)

        selected = leases.claim(21, self.pool, per_proxy=1, prefer=12)
        self.assertIsNotNone(selected)
        self.assertEqual(selected["dsn"], self.proxy_b)

    def test_lease_identity_is_global_across_proxy_rows(self):
        same_endpoint_other_row = {
            "id": 99, "dsn": self.proxy_a, "enabled": 1,
            "list_id": 2,
        }
        leases = proxies.ProxyLeaseRegistry()
        self.assertIsNotNone(leases.claim(1, [self.pool[0]], per_proxy=1))
        self.assertIsNone(
            leases.claim(2, [same_endpoint_other_row], per_proxy=1))
        self.assertEqual(leases.busy_proxy_ids(), {11})
        leases.release(1)
        self.assertEqual(
            leases.claim(2, [same_endpoint_other_row], per_proxy=1)["id"], 99)

    def test_pool_distribution_keeps_same_host_different_credentials(self):
        unique = proxies.unique_proxy_pool(self.pool)
        self.assertEqual([row["id"] for row in unique], [11, 12])

        assignment = proxies.assign(
            [{"id": 1}, {"id": 2}], self.pool, mode="pool")
        self.assertEqual(assignment, {1: 11, 2: 12})

        leases = proxies.ProxyLeaseRegistry()
        first = leases.claim(1, self.pool, per_proxy=1, prefer=11)
        second = leases.claim(2, self.pool, per_proxy=1, prefer=12)
        self.assertEqual(first["id"], 11)
        self.assertEqual(second["id"], 12)

    def test_duplicate_rows_for_same_full_dsn_do_not_create_capacity(self):
        duplicate_pool = [
            {"id": 21, "dsn": "http://user:pass@relay.example:8080",
             "enabled": 1},
            {"id": 22, "dsn": "relay.example:8080:user:pass",
             "enabled": 1},
        ]
        self.assertEqual(len(proxies.unique_proxy_pool(duplicate_pool)), 1)
        leases = proxies.ProxyLeaseRegistry()
        self.assertIsNotNone(leases.claim(1, duplicate_pool, per_proxy=1))
        self.assertIsNone(leases.claim(2, duplicate_pool, per_proxy=1))

    def test_switch_proxy_rejects_same_identity_held_under_another_row_id(self):
        from kraken.worker import Runner

        current = {"id": 31, "dsn": "http://dead:pw@relay.example:8000",
                   "name": "dead"}
        candidate = {"id": 32,
                    "dsn": "http://session_a:pw-A@relay.example:1080",
                    "name": "candidate"}
        leased_duplicate = {"id": 33, "dsn": candidate["dsn"],
                            "enabled": 1}

        class FakeStore:
            def __init__(self):
                self.logs = []
                self.steps = []
                self.updates = []

            def sbool(self, *_args, **_kwargs):
                return False

            def log(self, *args):
                self.logs.append(args)

            def step(self, *args, **kwargs):
                self.steps.append((args, kwargs))

            def update_account(self, *args, **kwargs):
                self.updates.append((args, kwargs))

        class FakeWorker:
            _switch_proxy = Runner._switch_proxy

            def __init__(self, pool, store):
                self.pool = pool
                self.store = store

            def _lease_pool(self, *_args, **_kwargs):
                return self.pool

        leases = proxies.LEASES
        leases.clear()
        try:
            self.assertIsNotNone(leases.claim(900, [leased_duplicate]))
            store = FakeStore()
            account = {"id": 901, "name": "switch-test", "proxy_id": 31,
                       "proxy_dsn": current["dsn"]}
            result = FakeWorker([current, candidate], store)._switch_proxy(
                account, "HTTP 407")
            self.assertIsNone(result)
            self.assertEqual(account["proxy_id"], 31)
            self.assertEqual(store.updates, [])
        finally:
            leases.clear()

    def test_socks5_credentials_are_preserved_and_dns_is_remote(self):
        mapped = proxies.to_requests_proxy(self.proxy_a)
        self.assertEqual(mapped["http"],
                         "socks5h://session_a:pw-A@relay.example:1080")
        self.assertEqual(mapped["https"], mapped["http"])
        self.assertEqual(
            proxies.to_requests_proxy(
                "SOCKS5://session_a:pw-A@relay.example:1080")["https"],
            "socks5h://session_a:pw-A@relay.example:1080")
        self.assertEqual(
            proxies.to_requests_proxy(
                "socks5h://session_a:pw-A@relay.example:1080")["https"],
            "socks5h://session_a:pw-A@relay.example:1080")
        self.assertEqual(tls.to_curl_proxy(self.proxy_b),
                         "socks5h://session_b:pw-B@relay.example:1080")

    @unittest.skipUnless(tls.curl_cffi_available(), "curl_cffi is unavailable")
    def test_each_proxy_account_gets_its_own_http_connection_pool(self):
        first = tls.IosSession(proxy=self.proxy_a)
        second = tls.IosSession(proxy=self.proxy_b)
        try:
            self.assertIsNot(first, second)
            self.assertIsNot(first._session, second._session)
            self.assertIs(first._session._use_thread_local_curl, True)
            self.assertIs(second._session._use_thread_local_curl, True)
            self.assertIsNone(first._session._share)
            self.assertIsNone(second._session._share)
            self.assertEqual(
                first.proxy, "socks5h://session_a:pw-A@relay.example:1080")
            self.assertEqual(
                second.proxy, "socks5h://session_b:pw-B@relay.example:1080")
            self.assertEqual(first.proxies["https"], first.proxy)
            self.assertEqual(second.proxies["https"], second.proxy)
        finally:
            first.close()
            second.close()

    def test_ip_cache_is_invalidated_when_full_dsn_identity_changes(self):
        old_active = Store._ACTIVE
        with tempfile.TemporaryDirectory(prefix="kr-proxy-ip-cache-") as tmp:
            store = Store(Path(tmp) / "state.db")
            try:
                a_id = store.add_proxy("A", self.proxy_a)
                b_id = store.add_proxy("B", self.proxy_b)
                for proxy_id in (a_id, b_id):
                    store.update_proxy(proxy_id, last_ip="203.0.113.17",
                                       last_check=123.0, status="ok",
                                       latency_ms=25)

                store.update_proxy(a_id,
                                   dsn="socks5://session_a:rotated@relay.example:1080")
                changed = store.proxy(a_id)
                untouched = store.proxy(b_id)
                self.assertEqual(changed["last_ip"], "")
                self.assertIsNone(changed["last_check"])
                self.assertEqual(changed["status"], "unknown")
                self.assertIsNone(changed["latency_ms"])
                self.assertEqual(untouched["last_ip"], "203.0.113.17")
            finally:
                store.close()
                Store._ACTIVE = old_active


if __name__ == "__main__":
    unittest.main()
