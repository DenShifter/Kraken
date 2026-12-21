"""Regression tests for suspended challenge responses vs. recoverable checkpoints."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import ios_upload, tls  # noqa: E402
from kraken.engines.api_engine import ApiEngine, _is_checkpoint  # noqa: E402
from kraken.engines.base import (  # noqa: E402
    EngineError, ErrorKind, _password_login_closed, classify_exception,
)
from kraken.store import Store  # noqa: E402
from kraken.worker import Runner  # noqa: E402


SUSPENDED_MESSAGE = "[banned] Аккаунт забанен Instagram (suspended)"


def challenge_payload(url: str) -> dict:
    return {
        "message": "challenge_required",
        "challenge": {"url": url},
        "status": "fail",
    }


class SuspendedChallengeTests(unittest.TestCase):
    def test_suspended_native_http_response_is_banned_with_canonical_text(self):
        payload = challenge_payload(
            "https://www.instagram.com/ACCOUNTS/SUSPENDED/?entry_point=challenge")
        response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            text=json.dumps(payload, ensure_ascii=False),
            url="https://i.instagram.com/api/v1/accounts/current_user/",
        )

        classified = classify_exception(tls.NativeHttpError(response))

        self.assertEqual(classified.kind, ErrorKind.BANNED)
        self.assertFalse(classified.retryable)
        self.assertEqual(str(classified), SUSPENDED_MESSAGE)
        self.assertFalse(_is_checkpoint(json.dumps(payload)))

    def test_api_engine_current_user_classifies_complete_challenge_payload(self):
        engine = ApiEngine.__new__(ApiEngine)
        cases = (
            (challenge_payload(
                "https://www.instagram.com/accounts/suspended/"),
             ErrorKind.BANNED, SUSPENDED_MESSAGE),
            (challenge_payload(
                "https://www.instagram.com/challenge/?context=abc"),
             ErrorKind.CHALLENGE, "Чекпоинт"),
        )
        for payload, expected_kind, expected_text in cases:
            with self.subTest(expected_kind=expected_kind):
                client = SimpleNamespace(
                    get_current_user=Mock(return_value=payload))
                with self.assertRaises(EngineError) as raised:
                    engine._validated_current_user(client)
                self.assertEqual(raised.exception.kind, expected_kind)
                self.assertIn(expected_text, str(raised.exception))

    def test_ordinary_challenge_remains_recoverable_checkpoint(self):
        payload = challenge_payload(
            "https://www.instagram.com/challenge/?challenge_context=abc")

        classified = classify_exception(
            RuntimeError(json.dumps(payload, ensure_ascii=False)))

        self.assertEqual(classified.kind, ErrorKind.CHALLENGE)
        self.assertFalse(classified.retryable)
        self.assertIn("Чекпоинт", str(classified))
        self.assertNotIn("[banned]", str(classified))
        self.assertTrue(_is_checkpoint(json.dumps(payload)))

    def test_needs_upgrade_suspended_payload_does_not_become_auth(self):
        error = _password_login_closed(challenge_payload(
            "https://www.instagram.com/accounts/suspended/"))

        self.assertEqual(error.kind, ErrorKind.BANNED)
        self.assertEqual(str(error), SUSPENDED_MESSAGE)

    def test_challenge_message_without_url_is_a_recoverable_checkpoint(self):
        classified = classify_exception(RuntimeError(json.dumps({
            "message": "challenge_required", "status": "fail",
        })))

        self.assertEqual(classified.kind, ErrorKind.CHALLENGE)
        self.assertIn("Чекпоинт", str(classified))
        self.assertNotIn("[banned]", str(classified))

    def test_challenge_block_without_message_still_distinguishes_suspension(self):
        payload = {"challenge": {"url":
                   "https://www.instagram.com/ACCOUNTS/SUSPENDED/"}}

        classified = classify_exception(RuntimeError(json.dumps(payload)))

        self.assertEqual(classified.kind, ErrorKind.BANNED)
        self.assertEqual(str(classified), SUSPENDED_MESSAGE)

    def test_suspended_rupload_payload_survives_native_error_wrapper(self):
        payload = challenge_payload(
            "https://www.instagram.com/accounts/SUSPENDED/?source=api")
        response = SimpleNamespace(
            status_code=403,
            text=json.dumps(payload, ensure_ascii=False),
            json=Mock(return_value=payload),
        )
        client = SimpleNamespace(
            build_url=lambda endpoint: f"https://i.instagram.com/{endpoint}")

        with self.assertRaises(tls.NativeHttpError) as raised:
            tls.NativeIosClient._rupload_response_json(
                client, response, "rupload_igvideo/entity")

        self.assertEqual(raised.exception._kraken_last_json, payload)
        classified = classify_exception(raised.exception)
        self.assertEqual(classified.kind, ErrorKind.BANNED)
        self.assertEqual(str(classified), SUSPENDED_MESSAGE)

    def test_rupload_challenge_block_without_status_is_preserved(self):
        payload = {"challenge": {"url":
                   "https://www.instagram.com/accounts/suspended/"}}
        response = SimpleNamespace(
            status_code=200, text="", json=Mock(return_value=payload))
        client = SimpleNamespace(
            build_url=lambda endpoint: f"https://i.instagram.com/{endpoint}")

        with self.assertRaises(tls.NativeHttpError) as raised:
            tls.NativeIosClient._rupload_response_json(
                client, response, "rupload_igvideo/entity")

        self.assertEqual(raised.exception._kraken_last_json, payload)
        classified = classify_exception(raised.exception)
        self.assertEqual(classified.kind, ErrorKind.BANNED)
        self.assertEqual(str(classified), SUSPENDED_MESSAGE)

    def test_ios_upload_configure_failure_is_classified_not_media_error(self):
        payload = challenge_payload(
            "https://www.instagram.com/accounts/suspended/?source=configure")
        client = SimpleNamespace(
            uuids={},
            upload_video=Mock(return_value={"status": "ok"}),
            configure_clips=Mock(return_value=payload),
        )

        with self.assertRaises(EngineError) as raised:
            ios_upload.publish_reels(
                client, video_bytes=b"mp4", caption="", video_meta={},
                cover_enabled=False, transcode_wait=(0, 0),
                configure_attempts=1,
            )

        self.assertEqual(raised.exception.kind, ErrorKind.BANNED)
        self.assertEqual(str(raised.exception), SUSPENDED_MESSAGE)

    def test_banned_status_is_persisted_and_never_requeued(self):
        with tempfile.TemporaryDirectory(prefix="kraken-suspended-") as tmp:
            root = Path(tmp)
            store = Store(root / "state.db")
            try:
                runner = Runner(store, root / "runner")
                account_id = store.add_account(
                    name="suspended-user", username="suspended-user",
                    platform="android", enabled=1, status="ok")
                creative_id = store.add_creative(
                    filename="clip.mp4", path=str(root / "clip.mp4"),
                    file_hash="suspended-test-hash", duration=10)
                self.assertIsNotNone(creative_id)
                job_id = store.add_job(account_id, creative_id,
                                       scheduled_at=0, force_now=True)
                self.assertTrue(store.claim_job(job_id))
                later_id = store.add_job(account_id, creative_id,
                                         scheduled_at=0, force_now=True)
                job = store.job(job_id)
                runner._batch_jobs = [job]
                runner._batch_aborted = False

                suspended = classify_exception(RuntimeError(json.dumps(
                    challenge_payload(
                        "https://www.instagram.com/accounts/suspended/"))))
                runner._handle_error(
                    job, store.account(account_id), suspended, "api")

                saved = store.account(account_id)
                self.assertEqual(saved["status"], "banned")
                self.assertEqual(saved["status_detail"], SUSPENDED_MESSAGE)
                self.assertEqual(store.job(job_id)["status"], "failed")
                self.assertTrue(runner._batch_aborted)
                # A previously queued retry stays unclaimed for this terminal
                # account state, including force-now jobs.
                self.assertEqual(store.job(later_id)["status"], "pending")
                self.assertIsNone(store.next_job())
                self.assertFalse(runner.can_post(saved)[0])
                self.assertEqual(runner.schedule_batch(size=1)["created"], 0)
                self.assertEqual(runner.schedule_all()["created"], 0)
            finally:
                store.close()

    def test_suspended_batch_writes_exact_cycle_interruption_log(self):
        with tempfile.TemporaryDirectory(prefix="kraken-suspended-batch-") as tmp:
            root = Path(tmp)
            store = Store(root / "state.db")
            try:
                account_id = store.add_account(
                    name="suspended-batch", username="suspended-batch",
                    platform="android", enabled=1, status="ok")
                creative_ids = [
                    store.add_creative(
                        filename=f"clip-{idx}.mp4",
                        path=str(root / f"clip-{idx}.mp4"),
                        file_hash=f"suspended-batch-hash-{idx}", duration=10)
                    for idx in (1, 2)
                ]
                self.assertTrue(all(creative_ids))
                job_id = store.add_job(
                    account_id, creative_ids[0], scheduled_at=0, force_now=True,
                    creative_ids=creative_ids, total_count=2)
                self.assertIsNotNone(job_id)
                store.set_setting("running", "1")

                runner = Runner(store, root / "runner")
                runner._warmup_settings = Mock(return_value={
                    "verbose_steps": "0",
                    "_warmup": {"enabled": False, "skip_reason": "test"},
                })
                runner._persist_session = Mock()
                runner.caption_diagnostics = Mock(return_value="test caption")
                runner._post_one = Mock(side_effect=classify_exception(
                    RuntimeError(json.dumps(challenge_payload(
                        "https://www.instagram.com/accounts/suspended/")))))

                class FakeEngine:
                    platform = "android"
                    on_step = None
                    should_stop = None

                    def login(self):
                        return True

                    def soft_check(self):
                        return {"ok": True}

                    def close(self):
                        pass

                with patch("kraken.worker.make_engine", return_value=FakeEngine()), \
                        patch("kraken.worker.interruptible_wait", return_value=True):
                    runner._run_session(
                        store.account(account_id), [store.job(job_id)])

                expected = (
                    "⛔ цикл прерван на 1/2: Аккаунт забанен (suspended) — "
                    "остальные ролики не заливаются")
                messages = [step["message"]
                            for step in store.steps(50, account_id)]
                self.assertIn(expected, messages)
                self.assertEqual(store.account(account_id)["status"], "banned")
                self.assertEqual(store.job(job_id)["status"], "failed")
            finally:
                store.close()

    def test_banned_account_badge_is_rendered_red_in_accounts_table(self):
        source = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        compact = "".join(source.split())

        self.assertIn("banned:'Забанен'", compact)
        self.assertIn("suspended:'Забанен'", compact)
        self.assertIn("banned:'b-err'", compact)
        self.assertIn("suspended:'b-err'", compact)

    def test_suspended_redirect_is_banned(self):
        redirect = tls.NativeRedirectError(
            "suspended", "https://www.instagram.com/accounts/suspended/")
        classified = classify_exception(redirect)
        self.assertEqual(classified.kind, ErrorKind.BANNED)
        self.assertEqual(str(classified), SUSPENDED_MESSAGE)


if __name__ == "__main__":
    unittest.main()
