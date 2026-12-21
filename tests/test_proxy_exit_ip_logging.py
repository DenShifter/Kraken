"""Exit-IP logging must not mislabel a proxy gateway's DNS address."""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from kraken import http_log, tls


GATEWAY = "http://user:pass@global.rotip.trustsource.live:20000"
GATEWAY_DNS_IP = "150.107.38.96"
EXIT_IP = "97.234.8.76"


class FakeCookies:
    def get_dict(self):
        return {}


class FakeResponse:
    status_code = 403
    headers = {"Content-Type": "application/json"}
    text = '{"message":"login_required","status":"fail"}'


def make_diag_client(*, session_ip="", account_ip=EXIT_IP):
    client = tls.NativeIosClient.__new__(tls.NativeIosClient)
    client.account = {"proxy_ip": account_ip}
    client.state = {}
    client.headers = tls.CaseInsensitiveDict({
        "Authorization": "Bearer IGT:2:masked-test-token",
        "X-IG-WWW-Claim": "hmac.test-claim",
        "ig-u-rur": "RVA,1",
    })
    client.private = SimpleNamespace(
        proxy=GATEWAY,
        last_ip=session_ip,
        cookies=FakeCookies(),
    )
    return client


class ProxyExitIpLoggingTests(unittest.TestCase):
    def test_http_log_uses_exit_ip_and_never_resolves_gateway_as_egress(self):
        with (patch.object(http_log, "_resolve_ip",
                           return_value=GATEWAY_DNS_IP) as resolve,
              patch.object(http_log, "_sink", None)):
            request_line = http_log.request_line(
                "POST", "https://i.instagram.com/rupload_igphoto/avatar",
                headers={"Authorization": "Bearer IGT:2:test"},
                proxy=GATEWAY, status=403, exit_ip=EXIT_IP)
            record_line = http_log.record(
                "POST", "https://i.instagram.com/rupload_igphoto/avatar",
                proxy=GATEWAY, status=403,
                headers={"Authorization": "Bearer IGT:2:test"},
                force=True, exit_ip=EXIT_IP)

        for line in (request_line, record_line):
            self.assertIn("global.rotip.trustsource.live:20000", line)
            self.assertIn(f"Exit IP {EXIT_IP}", line)
            self.assertNotIn(GATEWAY_DNS_IP, line)
        resolve.assert_not_called()

    def test_native_diag_prefers_session_ip_then_checker_cache(self):
        with (patch.object(http_log, "_resolve_ip",
                           return_value=GATEWAY_DNS_IP) as resolve,
              patch.object(http_log, "_sink", None)):
            live_client = make_diag_client(session_ip="203.0.113.10")
            live_line = live_client._diag_line(
                "POST", "/rupload_igphoto/avatar", live_client.headers,
                FakeResponse())

            cached_client = make_diag_client(session_ip="")
            cached_line = cached_client._diag_line(
                "POST", "/rupload_igphoto/avatar", cached_client.headers,
                FakeResponse())

            explicit_client = make_diag_client(session_ip="", account_ip="")
            explicit_client.account = {"exit_ip": EXIT_IP}
            explicit_line = explicit_client._diag_line(
                "POST", "/rupload_igphoto/avatar", explicit_client.headers,
                FakeResponse())

        self.assertIn("IP прокси=203.0.113.10", live_line)
        self.assertIn("IP прокси=97.234.8.76", cached_line)
        self.assertIn(f"IP прокси={EXIT_IP}", explicit_line)
        for line in (live_line, cached_line, explicit_line):
            self.assertIn("шлюз прокси=global.rotip.trustsource.live:20000",
                          line)
            self.assertNotIn(GATEWAY_DNS_IP, line)
            self.assertIn("ig-u-rur=present", line)
            self.assertNotIn("RVA,1", line)
        resolve.assert_not_called()

    def test_unknown_exit_ip_does_not_claim_the_gateway_dns_as_exit(self):
        with (patch.object(http_log, "_resolve_ip",
                           return_value=GATEWAY_DNS_IP) as resolve,
              patch.object(http_log, "_sink", None)):
            line = http_log.record(
                "GET", "https://i.instagram.com/api/v1/accounts/current_user/",
                proxy=GATEWAY, force=True)

        self.assertIn("прокси global.rotip.trustsource.live:20000", line)
        self.assertNotIn("Exit IP", line)
        self.assertNotIn(GATEWAY_DNS_IP, line)
        resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
