from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kraken.store import Store
from kraken.worker import Runner


class IntroQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kraken-intro-")
        self.root = Path(self.temp.name)
        self.old_active_store = Store._ACTIVE
        self.store = Store(self.root / "state.db")
        self.store.set_setting("warmup_enabled", "0")
        self.store.set_setting("skip_duplicate_creative", "0")
        self.store.set_setting("batch_creative_mode", "unique")
        self.store.set_setting("creative_pick", "unique")
        self.store.set_setting("concurrency", "1")
        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            self.runner = Runner(self.store, self.root / "runner")

        self.account_id = self.store.add_account(
            "intro-account", "intro-account", platform="android")
        self.preset_id = self.store.add_preset(
            "intro-preset", posts_per_acc=2, warmup_on=0,
            intro_on=1, intro_folder=str(self.root / "intro"))
        self.main_ids = [
            self.store.add_creative(
                f"main-{i}.mp4", str(self.root / f"main-{i}.mp4"),
                f"main-hash-{i}")
            for i in range(2)
        ]
        intro_folder = self.root / "intro"
        intro_folder.mkdir()
        intro_path = intro_folder / "intro.mp4"
        intro_path.write_bytes(b"test-video")
        self.intro_id = self.store.add_creative(
            intro_path.name, str(intro_path), "intro-hash",
            enabled=0, source_kind="intro")
        self.intro_key = "source-folder-key"

    def tearDown(self):
        self.store.conn.close()
        Store._ACTIVE = self.old_active_store
        self.temp.cleanup()

    def _schedule(self, *, with_intro=True):
        return self.runner.schedule_batch(
            account_ids=[self.account_id], creative_ids=self.main_ids,
            size=2, preset_id=self.preset_id,
            intro_creative_ids=[self.intro_id] if with_intro else [],
            intro_key=self.intro_key if with_intro else "")

    def test_intro_is_first_extra_post_and_is_remembered_only_after_success(self):
        result = self._schedule()
        self.assertEqual(result["created"], 1)
        job = self.store._one(
            "SELECT * FROM jobs WHERE account_id=? ORDER BY id DESC LIMIT 1",
            (self.account_id,))
        self.assertIsNotNone(job)
        creative_ids = self.store.job_creative_ids(job)
        self.assertEqual(len(creative_ids), 3)
        self.assertEqual(creative_ids[0], self.intro_id)
        self.assertEqual(set(creative_ids[1:]), set(self.main_ids))
        self.assertEqual(job["intro_creative_id"], self.intro_id)
        self.assertEqual(job["intro_key"], self.intro_key)
        self.assertFalse(self.store.preset_intro_published(
            self.account_id, self.preset_id, self.intro_key),
            "enqueueing must not mark an intro as published")

        self.assertTrue(self.store.claim_job(job["id"]))
        self.assertEqual(self.store.record_job_post(
            job["id"], creative_id=self.intro_id, media_code="intro-post"), 1)
        self.assertTrue(self.store.preset_intro_published(
            self.account_id, self.preset_id, self.intro_key))
        self.store.finish_job(job["id"], "published")

        # Ignore today's already-used quota to isolate the profile marker.
        # The next launch keeps the normal main queue and does not prepend
        # another intro for this profile/source.
        with patch.object(self.store, "published_since", return_value=0):
            second = self._schedule()
        self.assertEqual(second["created"], 1)
        repeated = self.store._one(
            "SELECT * FROM jobs WHERE account_id=? ORDER BY id DESC LIMIT 1",
            (self.account_id,))
        self.assertCountEqual(self.store.job_creative_ids(repeated), self.main_ids)
        self.assertEqual(repeated["intro_creative_id"], 0)
        self.assertEqual(repeated["intro_key"], "")

    def test_no_registered_intro_keeps_the_standard_queue(self):
        result = self._schedule(with_intro=False)
        self.assertEqual(result["created"], 1)
        job = self.store._one(
            "SELECT * FROM jobs WHERE account_id=? ORDER BY id DESC LIMIT 1",
            (self.account_id,))
        self.assertCountEqual(self.store.job_creative_ids(job), self.main_ids)
        self.assertEqual(job["intro_creative_id"], 0)
        self.assertEqual(job["intro_key"], "")

    def test_intro_marker_is_not_written_for_a_different_first_post(self):
        result = self._schedule()
        self.assertEqual(result["created"], 1)
        job = self.store._one(
            "SELECT * FROM jobs WHERE account_id=? ORDER BY id DESC LIMIT 1",
            (self.account_id,))
        self.assertTrue(self.store.claim_job(job["id"]))
        self.store.record_job_post(job["id"], creative_id=self.main_ids[0])
        self.assertFalse(self.store.preset_intro_published(
            self.account_id, self.preset_id, self.intro_key))


if __name__ == "__main__":
    unittest.main()
