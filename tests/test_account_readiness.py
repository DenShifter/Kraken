"""Shared account readiness and recovery regressions (offline only)."""
from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from kraken.account_readiness import (
    evaluate_account_readiness,
    partition_runnable_accounts,
    record_successful_account_check,
)
from kraken.engines.base import EngineError, ErrorKind
from kraken.store import Store
from kraken.worker import Runner


def _token(payload: dict) -> str:
    encoded = base64.b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return "Bearer IGT:2:" + encoded


def _valid_token(user_id: str = "123456") -> str:
    return _token({"ds_user_id": user_id,
                   "sessionid": f"{user_id}%3Aoffline-session"})


class AccountReadinessTests(unittest.TestCase):
    def setUp(self):
        self.previous_active = Store._ACTIVE
        self.temp = tempfile.TemporaryDirectory(prefix="kraken-readiness-")
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.db")
        self.runner = Runner(self.store, self.root / "runner")

    def tearDown(self):
        self.store.close()
        Store._ACTIVE = self.previous_active
        self.temp.cleanup()

    def add_ios_account(self, *, username="readiness-user", status="ok",
                        ios_token=None, enabled=1, list_id=0, **fields):
        return self.store.add_account(
            name=username, username=username,
            platform="ios", ios_token=(
                _valid_token() if ios_token is None else ios_token),
            status=status, enabled=enabled, list_id=list_id, **fields)

    def test_incomplete_igt2_is_not_green_or_runnable(self):
        list_id = self.store.add_account_list("ready list")
        account_id = self.add_ios_account(
            list_id=list_id, ios_token=_token({"unrelated": "value"}),
            status="ok", status_detail="предыдущая проверка пройдена")
        account = self.store.account(account_id)

        result = evaluate_account_readiness(account)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "login_required")
        self.assertEqual(result["label"], "Требуется перевход")
        self.assertIn("Нужна iOS-сессия", result["reason"])
        self.assertNotIn("предыдущая проверка пройдена", result["reason"])
        self.assertFalse(self.runner.can_post(account)[0])

        ready, blocked = partition_runnable_accounts([account])
        self.assertEqual(ready, [])
        self.assertEqual(blocked[0]["status"], "login_required")
        self.assertIn("Нужна iOS-сессия", blocked[0]["reason"])
        self.assertEqual(self.store.account_lists()[0]["live"], 0)

    def test_active_cooldown_has_exact_time_and_is_shared_by_worker_preflight(self):
        account_id = self.add_ios_account()
        self.store.set_status(account_id, "error", "сеть timeout")
        self.store.cooldown(account_id, 2)
        account = self.store.account(account_id)
        deadline = float(account["cooldown_until"])

        result = evaluate_account_readiness(account)
        expected_time = datetime.fromtimestamp(deadline).strftime("%H:%M")
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "cooldown")
        self.assertEqual(result["label"], f"Пауза до {expected_time}")
        self.assertIn("сеть timeout", result["reason"])
        self.assertFalse(self.runner.can_post(account)[0])
        from kraken import api
        public = api._public_account(account)
        self.assertEqual(public["launch_status"], "cooldown")
        self.assertEqual(public["launch_label"], result["label"])

        ready, blocked = partition_runnable_accounts([account])
        self.assertEqual(ready, [])
        self.assertEqual(blocked[0]["label"], result["label"])

        # The existing explicit force-now path may pass a known network pause;
        # an Instagram/unknown pause remains blocked by the same evaluator.
        forced_ready, forced_blocked = partition_runnable_accounts(
            [account], allow_network_cooldown=True, store=self.store)
        self.assertEqual(forced_ready, [account])
        self.assertEqual(forced_blocked, [])

        # Terminal network retries retain status=error plus a protective
        # deadline. That exact recognized network pause is also releasable by
        # force-now, and scheduling must not discard it before reset.
        network_error_id = self.add_ios_account(username="network-error")
        self.store.update_account(
            network_error_id, status="error",
            status_detail="повторы сети исчерпаны: timeout",
            cooldown_until=time.time() + 120)
        network_error = self.store.account(network_error_id)
        bypassed, bypass_issues = partition_runnable_accounts(
            [network_error], allow_network_cooldown=True, store=self.store)
        self.assertEqual(bypassed, [network_error])
        self.assertEqual(bypass_issues, [])

        creative_id = self.store.add_creative(
            "readiness.mp4", str(self.root / "readiness.mp4"), "readiness-hash")
        queued = self.runner.schedule_batch(
            account_ids=[network_error_id], creative_ids=[creative_id],
            size=1, force_now=True)
        self.assertEqual(queued["created"], 1, queued)
        recovered = self.store.account(network_error_id)
        self.assertEqual(recovered["status"], "ok")
        self.assertEqual(recovered["cooldown_until"], 0)
        job = self.store._one(
            "SELECT * FROM jobs WHERE account_id=? ORDER BY id DESC LIMIT 1",
            (network_error_id,))
        self.assertIsNotNone(job)
        self.assertEqual(job["force_now"], 1)

        unknown_ids = [
            self.add_ios_account(username="unknown-pause"),
            self.add_ios_account(username="unknown-pause-ru"),
            self.add_ios_account(username="ambiguous-429"),
        ]
        unknown_accounts = []
        for unknown_id, detail in zip(
                unknown_ids, ("unknown", "неизвестная причина", "HTTP 429")):
            self.store.set_status(unknown_id, "error", detail)
            self.store.cooldown(unknown_id, 2)
            unknown_accounts.append(self.store.account(unknown_id))
        held_unknown, unknown_reasons = partition_runnable_accounts(
            unknown_accounts, allow_network_cooldown=True, store=self.store)
        self.assertEqual(held_unknown, [])
        self.assertEqual(len(unknown_reasons), 3)
        self.assertTrue(all(item["status"] == "cooldown"
                            for item in unknown_reasons))

        incomplete_network_id = self.add_ios_account(
            username="incomplete-network",
            ios_token=_token({"unrelated": "value"}))
        self.store.update_account(
            incomplete_network_id, status="error",
            status_detail="network timeout",
            cooldown_until=time.time() + 120)
        incomplete_network = self.store.account(incomplete_network_id)
        held_session, session_reasons = partition_runnable_accounts(
            [incomplete_network], allow_network_cooldown=True,
            store=self.store)
        self.assertEqual(held_session, [])
        self.assertEqual(session_reasons[0]["status"], "login_required")

        disabled_network_id = self.add_ios_account(
            username="disabled-network", enabled=0)
        self.store.update_account(
            disabled_network_id, status="error",
            status_detail="network timeout",
            cooldown_until=time.time() + 120)
        held_disabled, disabled_reasons = partition_runnable_accounts(
            [self.store.account(disabled_network_id)],
            allow_network_cooldown=True, store=self.store)
        self.assertEqual(held_disabled, [])
        self.assertEqual(disabled_reasons[0]["status"], "disabled")

        exhausted_network_id = self.add_ios_account(username="exhausted-network")
        self.store.update_account(
            exhausted_network_id, exhausted=1, status="error",
            status_detail="network timeout",
            cooldown_until=time.time() + 120)
        held_exhausted, exhausted_reasons = partition_runnable_accounts(
            [self.store.account(exhausted_network_id)],
            allow_network_cooldown=True, store=self.store)
        self.assertEqual(held_exhausted, [])
        self.assertEqual(exhausted_reasons[0]["status"], "exhausted")

        throttled_id = self.add_ios_account(username="throttled")
        self.store.set_status(throttled_id, "error", "Instagram throttle 429")
        self.store.cooldown(throttled_id, 2)
        throttled = self.store.account(throttled_id)
        held, held_reasons = partition_runnable_accounts(
            [throttled], allow_network_cooldown=True, store=self.store)
        self.assertEqual(held, [])
        self.assertEqual(held_reasons[0]["status"], "cooldown")

        stale_network_id = self.add_ios_account(username="stale-network-detail")
        self.store.update_account(
            stale_network_id, status_detail="сеть timeout",
            cooldown_until=time.time() - 1)
        self.store.cooldown(
            stale_network_id, 2, reason="Instagram throttle: HTTP 429")
        stale_network = self.store.account(stale_network_id)
        self.assertEqual(self.store.cooldown_nature(stale_network), "instagram")
        held_stale, stale_reasons = partition_runnable_accounts(
            [stale_network], allow_network_cooldown=True, store=self.store)
        self.assertEqual(held_stale, [])
        self.assertEqual(stale_reasons[0]["status"], "cooldown")

    def test_worker_throttle_replaces_stale_network_cause(self):
        account_id = self.add_ios_account()
        self.store.set_setting("running", "1")
        self.store.update_account(
            account_id, status_detail="сеть timeout",
            cooldown_until=time.time() - 1)
        creative_id = self.store.add_creative(
            "throttle.mp4", str(self.root / "throttle.mp4"), "throttle-hash")
        job_id = self.store.add_job(account_id, creative_id)
        self.assertTrue(self.store.claim_job(job_id))
        job = self.store.job(job_id)

        self.runner._handle_error(
            job, self.store.account(account_id),
            EngineError("HTTP 429", ErrorKind.THROTTLE, True), "api")

        saved = self.store.account(account_id)
        self.assertEqual(self.store.cooldown_nature(saved), "instagram")
        ready, blocked = partition_runnable_accounts(
            [saved], allow_network_cooldown=True, store=self.store)
        self.assertEqual(ready, [])
        self.assertEqual(blocked[0]["status"], "cooldown")

    def test_exhausted_account_is_blocked_everywhere(self):
        list_id = self.store.add_account_list("exhausted list")
        account_id = self.add_ios_account(list_id=list_id)
        self.store.update_account(account_id, exhausted=1)
        account = self.store.account(account_id)

        result = evaluate_account_readiness(account)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "exhausted")
        self.assertFalse(self.runner.can_post(account)[0])
        ready, blocked = partition_runnable_accounts([account])
        self.assertEqual(ready, [])
        self.assertEqual(blocked[0]["status"], "exhausted")
        self.assertEqual(self.store.account_lists()[0]["live"], 0)
        self.assertEqual(self.store.account_lists()[0]["bad"], 1)

    def test_successful_check_clears_cooldown_and_recovers_login_required(self):
        account_id = self.add_ios_account(
            status="login_required", enabled=0,
            status_detail="Сессия истекла (login_required): устаревшая ошибка")
        self.store.update_account(
            account_id, cooldown_until=time.time() + 600, errors_today=3,
            errors_date=datetime.now().strftime("%Y-%m-%d"))
        original = self.store.account(account_id)
        now = time.time()

        saved = record_successful_account_check(
            self.store, original,
            detail="проверка пройдена · Native iOS",
            extra={"followers": 42, "ig_user_id": "123456"}, now=now)

        self.assertEqual(saved["status"], "ok")
        self.assertEqual(saved["status_detail"], "проверка пройдена · Native iOS")
        self.assertEqual(saved["cooldown_until"], 0)
        self.assertEqual(saved["enabled"], 1)
        self.assertEqual(saved["errors_today"], 0)
        self.assertEqual(saved["last_login"], now)
        self.assertEqual(saved["followers"], 42)
        self.assertEqual(saved["ig_user_id"], "123456")
        self.assertTrue(evaluate_account_readiness(saved)["ok"])
        self.assertEqual(self.runner.can_post(saved), (True, "готов"))

    def test_successful_check_does_not_enable_an_unrelated_disabled_account(self):
        account_id = self.add_ios_account(
            status="ok", enabled=0, status_detail="выключен оператором")
        saved = record_successful_account_check(
            self.store, self.store.account(account_id), detail="проверка пройдена")

        self.assertEqual(saved["status"], "ok")
        self.assertEqual(saved["enabled"], 0)
        readiness = evaluate_account_readiness(saved)
        self.assertFalse(readiness["ok"])
        self.assertEqual(readiness["status"], "disabled")

    def test_expired_cooldown_is_not_reported_as_an_active_pause(self):
        list_id = self.store.add_account_list("expired cooldown list")
        account_id = self.add_ios_account(
            list_id=list_id, status="cooldown", status_detail="пауза 30 мин")
        self.store.update_account(account_id, cooldown_until=time.time() - 1)

        readiness = evaluate_account_readiness(self.store.account(account_id))

        self.assertTrue(readiness["ok"])
        self.assertEqual(readiness["status"], "new")
        self.assertEqual(readiness["label"], "Не проверен")
        listing = self.store.account_lists()[0]
        self.assertEqual(listing["live"], 1)
        self.assertEqual(listing["unchecked"], 1)

    def test_api_preflight_preview_and_manual_recovery_share_readiness(self):
        from kraken import api

        previous_api_store = api.store
        previous_make_engine = api.make_engine
        previous_active = Store._ACTIVE
        api.store = self.store
        Store._ACTIVE = self.store
        try:
            account_list_id = self.store.add_account_list("readiness API")
            proxy_list_id = self.store.add_proxy_list("readiness proxy")
            self.store.add_proxy(
                "readiness proxy", "http://127.0.0.1:18081",
                list_id=proxy_list_id)
            preset_id = self.store.add_preset(
                "readiness preset", posts_per_acc=1)
            account_id = self.add_ios_account(list_id=account_list_id)
            config_id = self.store.add_config(
                "readiness config", preset_id=preset_id,
                account_list_id=account_list_id, proxy_list_id=proxy_list_id,
                proxy_source="list")

            ready = api._config_readiness(self.store.config(config_id))
            self.assertTrue(ready["ok"], ready)
            self.assertEqual(ready["accounts_live"], 1)
            public = api._public_account(self.store.account(account_id))
            self.assertTrue(public["launch_ready"], public)
            self.assertTrue(public["has_ios_session"], public)

            incomplete_id = self.add_ios_account(
                username="incomplete-user", list_id=account_list_id,
                ios_token=_token({"unrelated": "value"}))
            incomplete = api._public_account(self.store.account(incomplete_id))
            self.assertFalse(incomplete["launch_ready"], incomplete)
            self.assertEqual(incomplete["launch_status"], "login_required")
            preview = api.batch_preview(api.BatchIn(
                size=1, account_ids=[account_id, incomplete_id]))
            self.assertEqual(preview["accounts_ready"], 1, preview)
            self.assertEqual(preview["account_issues"][0]["status"],
                             "login_required", preview)

            self.store.update_account(
                account_id, status="error",
                status_detail="повторы сети исчерпаны: timeout",
                cooldown_until=time.time() + 300)
            blocked = api._config_readiness(self.store.config(config_id))
            self.assertFalse(blocked["ok"], blocked)
            self.assertEqual(blocked["accounts_live"], 0)
            forced = api._config_readiness(
                self.store.config(config_id), allow_network_cooldown=True)
            self.assertTrue(forced["ok"], forced)
            self.assertEqual(forced["accounts_live"], 1)

            self.store.update_account(
                account_id, status="cooldown", status_detail="Instagram throttle",
                cooldown_until=time.time() + 300)
            throttled = api._config_readiness(
                self.store.config(config_id), allow_network_cooldown=True)
            self.assertFalse(throttled["ok"], throttled)
            self.assertEqual(throttled["accounts_live"], 0)
            self.assertEqual(throttled["account_issues"][0]["status"],
                             "cooldown")

            self.store.update_account(
                account_id, status="login_required", enabled=0,
                status_detail="Сессия истекла: устаревшая ошибка",
                cooldown_until=time.time() + 300, errors_today=3,
                errors_date=datetime.now().strftime("%Y-%m-%d"))

            class FakeEngine:
                device_label = "iPhone 13"
                tls_applied = "ios"
                on_step = None

                def login(self):
                    return True

                def account_info(self):
                    return SimpleNamespace(username="readiness-user",
                                           followers=27, user_id="123456")

                def close(self):
                    pass

            api.make_engine = lambda *args, **kwargs: FakeEngine()
            checked = api._sync_check_one(
                self.store.account(account_id), "http://127.0.0.1:18081")
            saved = self.store.account(account_id)
            self.assertTrue(checked["ok"], checked)
            self.assertTrue(checked["readiness"]["ok"], checked)
            self.assertEqual(saved["status"], "ok")
            self.assertEqual(saved["enabled"], 1)
            self.assertEqual(saved["cooldown_until"], 0)
            self.assertEqual(saved["errors_today"], 0)
            self.assertTrue(saved["status_detail"].startswith("проверка пройдена"))
            self.assertEqual(
                api._config_readiness(self.store.config(config_id))["accounts_live"],
                1)
        finally:
            api.make_engine = previous_make_engine
            api.store = previous_api_store
            Store._ACTIVE = previous_active


if __name__ == "__main__":
    unittest.main()
