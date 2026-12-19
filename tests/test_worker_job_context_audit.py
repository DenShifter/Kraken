from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from kraken.store import Store
from kraken.worker import Runner


class WorkerJobContextAuditTests(unittest.TestCase):
    def test_parallel_tasks_keep_job_ids_and_worker_context_isolated(self):
        with tempfile.TemporaryDirectory(prefix="kraken-job-context-") as td:
            root = Path(td)
            store = Store(root / "state.db")
            try:
                with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
                    runner = Runner(store, root / "runner")

                store.set_setting("warmup_enabled", "0")
                store.set_setting("batch_creative_mode", "unique")
                store.set_setting("creative_pick", "unique")
                store.set_setting("skip_duplicate_creative", "0")
                store.set_setting("concurrency", "2")

                # This test isolates batch context, not native IGT:2
                # readiness. Use the engine-owned legacy auth path.
                account_ids = [
                    store.add_account("acct-one", "acct_one", platform="android"),
                    store.add_account("acct-two", "acct_two", platform="android"),
                ]
                preset_ids = [
                    store.add_preset("preset-one", posts_per_acc=2,
                                     pause_min=0, pause_max=0, warmup_on=0),
                    store.add_preset("preset-two", posts_per_acc=2,
                                     pause_min=0, pause_max=0, warmup_on=0),
                ]
                config_ids = [
                    store.add_config(
                        "config-one", preset_id=preset_ids[0],
                        proxy_source="9proxy", ios_version="16.0",
                        ig_version="300.0"),
                    store.add_config(
                        "config-two", preset_id=preset_ids[1],
                        proxy_source="9proxy", ios_version="17.0",
                        ig_version="400.0"),
                ]
                task_ids = [
                    store.create_task(config_ids[0], "config-one"),
                    store.create_task(config_ids[1], "config-two"),
                ]
                creative_ids = [
                    [store.add_creative("one-a.mp4", "/tmp/one-a.mp4", "one-a"),
                     store.add_creative("one-b.mp4", "/tmp/one-b.mp4", "one-b")],
                    [store.add_creative("two-a.mp4", "/tmp/two-a.mp4", "two-a"),
                     store.add_creative("two-b.mp4", "/tmp/two-b.mp4", "two-b")],
                ]
                self.assertTrue(all(preset_ids + config_ids + task_ids))
                self.assertTrue(all(cid for pair in creative_ids for cid in pair))

                # Stale instance attributes used to leak one launch's state to
                # every worker. They are deliberately wrong; jobs must ignore them.
                runner.current_task_id = task_ids[0]
                runner.active_config = {"name": "stale-config"}
                runner.active_preset = {"name": "stale-preset"}

                plan_barrier = threading.Barrier(2)
                results: list[dict | None] = [None, None]
                errors: list[BaseException] = []

                def plan(index: int) -> None:
                    try:
                        plan_barrier.wait(timeout=5)
                        results[index] = runner.schedule_batch(
                            account_ids=[account_ids[index]],
                            creative_ids=creative_ids[index], size=2,
                            task_id=task_ids[index],
                            config_id=config_ids[index],
                            preset_id=preset_ids[index])
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)

                planners = [threading.Thread(target=plan, args=(i,))
                            for i in range(2)]
                for thread in planners:
                    thread.start()
                for thread in planners:
                    thread.join(timeout=10)
                    self.assertFalse(thread.is_alive(), "planning thread hung")
                self.assertEqual(errors, [])
                self.assertEqual([result["created"] for result in results], [1, 1])

                jobs = store._all("SELECT * FROM jobs ORDER BY id")
                self.assertEqual(len(jobs), 2)
                by_account = {int(job["account_id"]): job for job in jobs}
                for index, account_id in enumerate(account_ids):
                    job = by_account[account_id]
                    self.assertEqual(job["task_id"], task_ids[index])
                    self.assertEqual(job["config_id"], config_ids[index])
                    self.assertEqual(job["preset_id"], preset_ids[index])
                    self.assertEqual(job["total_count"], 2)
                    self.assertEqual(len(store.job_creative_ids(job)), 2)
                    self.assertEqual(sum(row["account_id"] == account_id
                                         for row in jobs), 1,
                                     "each account must have one account-level job")

                worker_barrier = threading.Barrier(2)
                loaded: dict[int, tuple[str, str, int]] = {}

                def capture_loaded_job(job: dict) -> None:
                    worker_barrier.wait(timeout=5)
                    config = runner._config_for(job)
                    preset = runner._preset_for(job)
                    loaded[int(job["id"])] = (
                        config["name"], preset["name"],
                        int(runner._ctx_get("_job_task_id") or 0))
                    store.step(job["account_id"],
                               f"worker-job-{job['id']}-task-{job['task_id']}",
                               job_id=job["id"])

                with patch.object(runner, "_process_job_locked_account",
                                  side_effect=capture_loaded_job):
                    workers = [threading.Thread(target=runner._process_job,
                                                args=(job,))
                               for job in jobs]
                    for thread in workers:
                        thread.start()
                    for thread in workers:
                        thread.join(timeout=10)
                        self.assertFalse(thread.is_alive(), "worker thread hung")

                for index, account_id in enumerate(account_ids):
                    job = by_account[account_id]
                    self.assertEqual(
                        loaded[job["id"]],
                        (f"config-{['one', 'two'][index]}",
                         f"preset-{['one', 'two'][index]}", task_ids[index]))
                    task_logs = store.task_logs(task_ids[index])
                    self.assertEqual(
                        [row["message"] for row in task_logs],
                        [f"worker-job-{job['id']}-task-{task_ids[index]}"])
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
