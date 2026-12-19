"""Offline tests for the independent proxy connectivity checker."""
from __future__ import annotations

import time
import unittest
from unittest.mock import patch

import requests

from kraken import proxy_precheck


class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            response = requests.Response()
            response.status_code = self.status_code
            raise requests.HTTPError(response=response)

    def json(self):
        return self._payload


class ProxyPrecheckTests(unittest.TestCase):
    def test_normalizes_supported_proxy_line_formats(self):
        self.assertEqual(
            proxy_precheck.normalize_proxy("gateway.example:8000:login:secret"),
            "http://login:secret@gateway.example:8000",
        )
        self.assertEqual(
            proxy_precheck.normalize_proxy("http://login:secret@gateway.example:8000"),
            "http://login:secret@gateway.example:8000",
        )
        self.assertEqual(
            proxy_precheck.normalize_proxy("socks5://login:secret@127.0.0.1:1080"),
            "socks5://login:secret@127.0.0.1:1080",
        )
        self.assertEqual(
            proxy_precheck.normalize_proxy("[::1]:1080:login:pass:with:colon"),
            "http://login:pass%3Awith%3Acolon@[::1]:1080",
        )
        self.assertEqual(
            proxy_precheck.normalize_proxy("http://user:pass@[2001:db8::1]:8080"),
            "http://user:pass@[2001:db8::1]:8080",
        )
        self.assertEqual(
            proxy_precheck._requests_proxy_map("socks5://user:pass@proxy.test:1080")["https"],
            "socks5h://user:pass@proxy.test:1080",
        )
        self.assertEqual(
            proxy_precheck._requests_proxy_map("socks5h://user:pass@proxy.test:1080")["https"],
            "socks5h://user:pass@proxy.test:1080",
        )

    def test_rejects_unsupported_or_invalid_proxy_urls(self):
        for value in ("", "not-a-proxy", "ftp://proxy.example:21",
                      "http://proxy.example:70000", "http://proxy.example/path"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                proxy_precheck.normalize_proxy(value)

    def test_parses_utf8_bom_before_the_first_proxy_line(self):
        rows = proxy_precheck.parse_proxy_lines(
            "\ufeffproxy.example:8080:user:pass")

        self.assertEqual(rows[0]["status"], "pending")
        self.assertEqual(rows[0]["_proxy_url"],
                         "http://user:pass@proxy.example:8080")

    @patch("kraken.proxy_precheck.requests.get")
    def test_reports_exit_ip_geo_provider_asn_and_latency(self, get):
        get.return_value = FakeResponse({
            "status": "success", "query": "97.234.8.76", "country": "Serbia",
            "countryCode": "rs", "city": "Belgrade",
            "timezone": "Europe/Belgrade", "isp": "Example ISP",
            "org": "Example Org", "as": "AS64500 Example Network",
        })

        result = proxy_precheck.check_proxy("gateway.example:8080:user:pass", 10)

        self.assertEqual(result["status"], "online")
        self.assertEqual(result["exit_ip"], "97.234.8.76")
        self.assertEqual(result["country"], "Serbia")
        self.assertEqual(result["country_code"], "RS")
        self.assertEqual(result["city"], "Belgrade")
        self.assertEqual(result["iana_tz"], "Europe/Belgrade")
        self.assertEqual(result["timezone"], "Europe/Belgrade")
        self.assertEqual(result["isp"], "Example ISP")
        self.assertEqual(result["org"], "Example Org")
        self.assertEqual(result["asn"], "AS64500")
        self.assertGreaterEqual(result["latency_ms"], 0)
        self.assertEqual(
            get.call_args.kwargs["proxies"],
            {"http": "http://user:pass@gateway.example:8080",
             "https": "http://user:pass@gateway.example:8080"},
        )
        self.assertEqual(get.call_args.args[0], proxy_precheck.IP_API_URL)

    @patch("kraken.proxy_precheck.requests.get")
    def test_falls_back_to_ipinfo_and_normalizes_country_and_asn(self, get):
        get.side_effect = [requests.Timeout(), FakeResponse({
            "ip": "2001:4860:4860::8888", "country": "RS", "city": "Belgrade",
            "org": "AS15169 Google LLC",
        })]

        result = proxy_precheck.check_proxy("http://user:pass@proxy.example:8080", 10)

        self.assertEqual(result["status"], "online")
        self.assertEqual(result["exit_ip"], "2001:4860:4860::8888")
        self.assertEqual(result["country_code"], "RS")
        self.assertEqual(result["country"], "RS")
        self.assertEqual(result["isp"], "")
        self.assertEqual(result["org"], "Google LLC")
        self.assertEqual(result["asn"], "AS15169")
        self.assertEqual(get.call_count, 2)
        self.assertEqual(get.call_args_list[1].args[0], proxy_precheck.IPINFO_URL)

    def test_ipinfo_organization_without_asn_is_not_mislabeled_as_as(self):
        result = proxy_precheck._geo_fields({
            "ip": "203.0.113.9", "org": "Example Hosting"
        })

        self.assertEqual(result["isp"], "")
        self.assertEqual(result["org"], "Example Hosting")
        self.assertEqual(result["asn"], "")

    @patch("kraken.proxy_precheck.requests.get")
    def test_errors_do_not_echo_proxy_credentials(self, get):
        get.side_effect = requests.exceptions.ProxyError(
            "could not connect to http://user:top-secret@proxy.example:8080")

        result = proxy_precheck.check_proxy("http://user:top-secret@proxy.example:8080", 1)

        self.assertEqual(result["status"], "error")
        self.assertNotIn("top-secret", result["error"])
        self.assertNotIn("proxy.example", result["error"])
        self.assertFalse(result["exit_ip"])

    def test_job_progress_includes_invalid_rows_without_persisting_normalized_dsn(self):
        def fake_probe(proxy_url: str, timeout: int) -> dict:
            return {
                "status": "online", "error": "", "latency_ms": 25,
                "exit_ip": "203.0.113.10", "country": "Testland",
                "country_code": "TT", "city": "Example City",
                "isp": "Example ISP", "org": "Example Org", "asn": "AS64496",
            }

        manager = proxy_precheck.ProxyCheckManager(probe=fake_probe)
        job = manager.start(
            "gateway.example:8000:user:pass\nnot-a-valid-proxy\nsocks5://u:p@proxy.example:1080",
            timeout_seconds=3, concurrency=2)
        deadline = time.monotonic() + 3
        while job["state"] == "running" and time.monotonic() < deadline:
            time.sleep(0.01)
            job = manager.get(job["job_id"])

        self.assertEqual(job["state"], "complete")
        self.assertEqual(job["total"], 3)
        self.assertEqual(job["completed"], 3)
        self.assertEqual(job["progress"], 100)
        self.assertEqual([row["status"] for row in job["results"]],
                         ["online", "error", "online"])
        self.assertEqual(job["results"][0]["proxy"],
                         "gateway.example:8000:user:pass")
        self.assertNotIn("_proxy_url", job["results"][0])
        self.assertEqual(job["results"][0]["exit_ip"], "203.0.113.10")

    def test_completed_jobs_expire_after_the_memory_retention_period(self):
        manager = proxy_precheck.ProxyCheckManager(probe=lambda *_: {})
        job = manager.start("not-a-valid-proxy")
        manager._jobs[job["job_id"]]["updated_at"] -= proxy_precheck.JOB_TTL_SECONDS + 1

        self.assertIsNone(manager.get(job["job_id"]))

    def test_limits_rows_timeout_and_thread_count(self):
        manager = proxy_precheck.ProxyCheckManager(probe=lambda *_: {})
        with self.assertRaises(ValueError):
            manager.start("proxy.example:8080", timeout_seconds=0)
        with self.assertRaises(ValueError):
            manager.start("proxy.example:8080", concurrency=proxy_precheck.MAX_WORKERS + 1)
        with self.assertRaises(ValueError):
            manager.start("\n".join(f"proxy{i}.example:8080" for i in range(501)))


if __name__ == "__main__":
    unittest.main()
