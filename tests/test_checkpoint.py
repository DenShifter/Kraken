#!/usr/bin/env python3
"""Regression coverage for checkpoint handling and iOS session identity."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import ios_session as ios  # noqa: E402
from kraken.engines.api_engine import (  # noqa: E402
    ErrorKind, _is_checkpoint, classify_exception, is_valid_ios_ua,
)
from kraken.engines.base import EngineError  # noqa: E402


class CheckpointRegressionTests(unittest.TestCase):
    def test_ios_app_ids_and_dump_validation(self):
        self.assertEqual(ios.APP_ID_IOS, "124024574287414")
        self.assertEqual(ios.APP_ID_ANDROID, "567067343352427")
        self.assertEqual(
            ios.app_id_from_dump({"app": {"app_id": "124024574287414"}}),
            "124024574287414")
        self.assertEqual(
            ios.app_id_from_dump({"app": {"app_id": "567067343352427"}}),
            "124024574287414")
        self.assertEqual(ios.app_id_from_dump({}), "124024574287414")

    def test_ios_user_agent_requires_a_numeric_app_version(self):
        good = (
            "Instagram 456.0.0.36.62 (iPhone10,6; iOS 16.4.1; en_US; en; "
            "scale=3.00; 1125x2436; 1114925422) AppleWebKit/420+")
        self.assertEqual(is_valid_ios_ua(good), (True, ""))
        empty_version = (
            "Instagram  (iPhone10,6; iOS 16.4.1; en_US; en; scale=3.00; "
            "1125x2436; 1114925422) AppleWebKit/420+")
        self.assertFalse(is_valid_ios_ua(empty_version)[0])
        self.assertFalse(is_valid_ios_ua(
            good.replace("456.0.0.36.62", "x"))[0])

    def test_checkpoint_is_distinct_from_an_expired_session(self):
        for text in (
                "checkpoint_required",
                "ChallengeRequired: checkpoint_required",
                "checkpoint_required: we need to verify your identity"):
            with self.subTest(text=text):
                self.assertEqual(
                    classify_exception(Exception(text)).kind,
                    ErrorKind.CHALLENGE)
        self.assertEqual(
            classify_exception(Exception("login_required")).kind,
            ErrorKind.SESSION)
        self.assertTrue(_is_checkpoint("checkpoint_required"))
        self.assertFalse(_is_checkpoint("login_required"))
        self.assertFalse(_is_checkpoint("proxy timeout"))

    def test_checkpoint_engine_error_has_operator_facing_status(self):
        error = EngineError(
            "Чекпоинт (checkpoint_required): подтверди вход",
            ErrorKind.CHALLENGE, False,
            short="Чекпоинт (checkpoint_required)")
        self.assertEqual(error.short, "Чекпоинт (checkpoint_required)")
        self.assertEqual(error.kind, ErrorKind.CHALLENGE)
        self.assertFalse(error.retryable)
        self.assertNotIn("истекла", str(error).lower())

    def test_ui_distinguishes_checkpoint_from_login_required(self):
        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        compact = html.replace(" ", "")
        self.assertIn("checkpoint:'Чекпоинт'", compact)
        self.assertIn("login_required:'Требуется перевход'",
                      html.replace("\n", " "))
        self.assertNotIn("challenge:'Нуженвход'", compact)

    def test_worker_and_api_keep_checkpoint_accounts_enabled(self):
        worker = (ROOT / "kraken" / "worker.py").read_text(encoding="utf-8")
        api = (ROOT / "kraken" / "api.py").read_text(encoding="utf-8")
        self.assertIn('"checkpoint"', worker)
        self.assertIn("ekind == ErrorKind.CHALLENGE:", worker)
        self.assertIn('store.set_status(acc["id"], "checkpoint"', api)
        self.assertIn('acc["id"], "checkpoint",', api)
        self.assertIn('kind.value == "auth":', api)


if __name__ == "__main__":
    unittest.main()
