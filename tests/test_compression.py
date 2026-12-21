"""Offline regression tests for the iOS response compression adapter."""
from __future__ import annotations

import builtins
import gzip
import json
import sys
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import tls  # noqa: E402
from kraken.engines.base import ErrorKind, classify_exception  # noqa: E402


PAYLOAD = {
    "status": "ok",
    "num_results": 3,
    "text_unicode": "проверка кириллицы и юникода ✓",
    "feed_items": [
        {"pk": "1", "caption": "первый"},
        {"pk": "2", "caption": "второй"},
    ],
}


class _RawResponse:
    def __init__(self, body: bytes, encoding: str = ""):
        self.status_code = 200
        self.url = "https://example.test/compressed"
        self.reason = "OK"
        self.http_version = 3
        self.encoding = "utf-8"
        self.content = body
        self.headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body)),
        }
        if encoding:
            self.headers["Content-Encoding"] = encoding


class CompressionRegressionTests(unittest.TestCase):
    @staticmethod
    def _compress(body: bytes, encoding: str) -> bytes:
        if encoding == "gzip":
            return gzip.compress(body)
        if encoding == "deflate":
            return zlib.compress(body)
        if encoding == "br":
            import brotli
            return brotli.compress(body)
        if encoding == "zstd":
            import zstandard
            return zstandard.ZstdCompressor().compress(body)
        if encoding == "none":
            return body
        raise AssertionError(f"unsupported test encoding: {encoding}")

    def test_ios_response_decodes_supported_encodings_and_repairs_headers(self):
        body = json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-8")
        for encoding in ("gzip", "deflate", "br", "zstd", "none"):
            with self.subTest(encoding=encoding):
                raw = _RawResponse(self._compress(body, encoding),
                                   "" if encoding == "none" else encoding)
                response = tls.IosResponse(
                    raw, "GET", "https://example.test/compressed")

                self.assertEqual(response.json(), PAYLOAD)
                self.assertEqual(response.content, body)
                self.assertNotIn("Content-Encoding", response.headers)
                self.assertEqual(response.headers["Content-Length"], str(len(body)))

    def test_ios_session_forces_only_supported_accept_encoding(self):
        session = tls.IosSession(proxy="http://user:pass@127.0.0.1:1")
        body = json.dumps(PAYLOAD, ensure_ascii=False).encode("utf-8")
        raw = _RawResponse(body)
        calls = []

        def respond(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return raw

        session._session.request = respond
        try:
            response = session.get(
                "https://example.test/echo",
                headers={"Accept-Encoding": "zstd, deflate, gzip, br"},
                timeout=1)
            self.assertEqual(response.json(), PAYLOAD)
        finally:
            session.close()

        self.assertEqual(len(calls), 1)
        sent = calls[0][2]["headers"].get("Accept-Encoding")
        self.assertEqual(sent, "gzip, deflate, br")

    def test_missing_zstandard_package_has_actionable_error(self):
        real_import = builtins.__import__

        def without_zstandard(name, *args, **kwargs):
            if name == "zstandard":
                raise ImportError("simulated missing package")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=without_zstandard):
            with self.assertRaisesRegex(RuntimeError, "pip install zstandard"):
                tls.decode_body(b"\x28\xb5\x2f\xfd\x00\x00\x28", "zstd")

    def test_status_200_json_decode_errors_classify_as_parse_not_auth(self):
        class ClientJSONDecodeError(Exception):
            pass

        exc = ClientJSONDecodeError(
            "Status 200: JSONDecodeError in private_request >>> "
            "'@2)lZ…' [total 51682]")
        classified = classify_exception(exc)

        self.assertEqual(classified.kind, ErrorKind.PARSE)
        self.assertIn("Ошибка разбора ответа", str(classified))
        self.assertIn("Status 200", str(classified))


if __name__ == "__main__":
    unittest.main()
