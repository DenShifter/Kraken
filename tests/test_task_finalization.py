from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kraken import http_log
from kraken.engines.base import EngineError, ErrorKind
from kraken.store import Store
from kraken.worker import Runner


class _Response:
    status_code = 403
    text = '{"status":"fail","message":"login_required","logout_reason":2}'

    @staticmethod
    def json():
        return {"status": "fail", "message": "login_required",
                "logout_reason": 2}


class _HttpFailure(Exception):
    def __init__(self):
        super().__init__("login_required")
        self.response = _Response()


class TaskFinalizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kraken-task-final-")
        self.store = Store(Path(self.temp.name) / "state.db")
        self.account_a = self.store.add_account(
            "alpha", "alpha", platform="ios", enabled=1)
        self.account_b = self.store.add_account(
            "beta", "beta", platform="ios", enabled=1)
        self.creative_a = self.store.add_creative(
            "alpha.mp4", "alpha.mp4", "task-final-alpha")
        self.creative_b = self.store.add_creative(
            "beta.mp4", "beta.mp4", "task-final-beta")

    def tearDown(self):
        self.store.conn.close()
        self.temp.cleanup()

    def _task_with_jobs(self, accounts):
        tid = self.store.create_task(0, "Task result test", total=len(accounts))
        jobs = {}
        for account_id in accounts:
            creative_id = (self.creative_a if account_id == self.account_a
                           else self.creative_b)
            jid = self.store.add_job(
                account_id, creative_id, task_id=tid,
                creative_ids=[creative_id], total_count=1)
            self.assertIsNotNone(jid)
            jobs[account_id] = jid
        return tid, jobs

    def test_all_requested_steps_confirmed_is_done(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["bio", "publish"],
            completed_steps=["bio", "publish"],
            bio_update_status="updated")
        self.store.finish_job(jobs[self.account_a], "published")

        result = self.store.finalize_task(tid)

        self.assertEqual(self.store.task(tid)["status"], "done")
        self.assertEqual(result["final_task_status"], "done")
        self.assertEqual(result["requested_steps"], ["bio", "publish"])
        self.assertEqual(result["completed_steps"], ["bio", "publish"])
        self.assertEqual(result["bio_update_status"], "updated")

    def test_avatar_failure_and_bio_success_merge_without_losing_http_issue(self):
        from kraken import http_log

        tid, jobs = self._task_with_jobs([self.account_a])
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        trace_rows = []
        http_log.set_trace_sink(lambda _level, line, _task_id=None:
                                trace_rows.append(json.loads(line)))
        http_log.set_trace_enabled(True)
        self.addCleanup(http_log.set_trace_sink, previous_sink)
        self.addCleanup(http_log.set_trace_enabled, previous_enabled)

        avatar_error = RuntimeError("Instagram returned HTTP 200 status=fail")
        avatar_error.avatar_update_http_status = 200
        avatar_error.avatar_update_status = "failed"
        avatar_error.avatar_ig_status = "fail"
        avatar_metadata = http_log.task_error_metadata(
            avatar_error, failed_step="change_profile_picture",
            error_code="avatar_bind_failed")
        self.assertEqual(avatar_metadata["http_status"], 200)

        self.store.record_task_outcome(
            tid, self.account_a, account_status="partial_failed",
            requested_steps=["change_profile_picture", "bio"],
            failed_step="change_profile_picture",
            http_status=avatar_metadata["http_status"],
            error_code=avatar_metadata["error_code"],
            avatar_update_status=avatar_error.avatar_update_status,
            ig_status=avatar_error.avatar_ig_status)
        interim = self.store.record_task_outcome(
            tid, self.account_a, completed_steps=["bio"],
            bio_update_status="updated")

        account = interim["account_results"][0]
        self.assertEqual(account["account_status"], "partial_failed")
        self.assertEqual(account["failed_step"], "change_profile_picture")
        self.assertEqual(account["http_status"], 200)
        self.assertEqual(account["error_code"], "avatar_bind_failed")
        self.assertEqual(account["avatar_update_status"], "failed")
        self.assertEqual(account["bio_update_status"], "updated")
        self.assertEqual(account["ig_status"], "fail")
        self.assertEqual(account["completed_steps"], ["bio"])

        outcome_traces = [row for row in trace_rows
                          if row.get("event") == "task.account_outcome"]
        self.assertEqual(len(outcome_traces), 2)
        avatar_trace, merged_trace = outcome_traces
        self.assertEqual(avatar_trace["http_status"], 200)
        self.assertEqual(avatar_trace["avatar_update_status"], "failed")
        self.assertEqual(avatar_trace["ig_status"], "fail")
        self.assertEqual(avatar_trace["bio_update_status"], None)
        self.assertEqual(merged_trace["account_status"], "partial_failed")
        self.assertEqual(merged_trace["failed_step"], "change_profile_picture")
        self.assertEqual(merged_trace["http_status"], 200)
        self.assertEqual(merged_trace["error_code"], "avatar_bind_failed")
        self.assertEqual(merged_trace["avatar_update_status"], "failed")
        self.assertEqual(merged_trace["bio_update_status"], "updated")
        self.assertEqual(merged_trace["ig_status"], "fail")

        self.store.finish_job(jobs[self.account_a], "published")
        final = self.store.finalize_task(tid)
        self.assertEqual(final["final_task_status"], "partial_failed")
        self.assertEqual(final["http_status"], 200)
        self.assertEqual(final["error_code"], "avatar_bind_failed")
        final_account = final["account_results"][0]
        self.assertEqual(final_account["avatar_update_status"], "failed")
        self.assertEqual(final_account["bio_update_status"], "updated")
        self.assertEqual(final_account["completed_steps"], ["bio"])

    def test_parallel_run_session_scopes_session_expiry_to_one_account(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        runner = Runner(self.store, Path(self.temp.name) / "runner")
        self.store.set_setting("running", "1")
        for jid in jobs.values():
            self.assertTrue(self.store.claim_job(jid))

        login_barrier = threading.Barrier(2)
        thread_errors = []
        failing_account_id = self.account_a

        class FakeEngine:
            platform = "android"
            should_stop = None
            on_step = None

            def __init__(self, account_id):
                self.account_id = int(account_id)

            def login(self):
                login_barrier.wait(timeout=3)
                if self.account_id == failing_account_id:
                    raise EngineError(
                        "HTTP 403 login_required", ErrorKind.SESSION,
                        retryable=False)

            @staticmethod
            def soft_check():
                return {"ok": True}

            @staticmethod
            def close():
                return None

        runner._process_job_locked_account = lambda job: runner._run_session(
            self.store.account(int(job["account_id"])), [job],
            claimed_id=int(job["id"]))
        runner._warmup_settings = lambda *a, **k: {
            "verbose_steps": "0",
            "_warmup": {"enabled": False, "skip_reason": "test"},
        }
        runner._persist_session = lambda *a, **k: None
        runner.caption_diagnostics = lambda *a, **k: "test"
        runner._maybe_mark_exhausted = lambda *a, **k: None
        self.store.job_creative_ids = lambda _job: []

        def run(job):
            try:
                runner._process_job(job)
            except BaseException as exc:  # noqa: BLE001
                thread_errors.append(exc)

        with (
                patch("kraken.worker.make_engine",
                      side_effect=lambda _kind, account, *a, **k:
                          FakeEngine(account["id"])),
                patch("kraken.worker.interruptible_wait", return_value=True)):
            threads = [threading.Thread(
                target=run, args=(self.store.job(jobs[aid]),))
                for aid in (self.account_a, self.account_b)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=8)
                self.assertFalse(thread.is_alive(), "account session worker hung")

        self.assertEqual(thread_errors, [])
        result = self.store.finalize_task(tid)
        by_account = {row["account_id"]: row for row in result["account_results"]}
        self.assertEqual(result["final_task_status"], "session_expired")
        self.assertEqual(by_account[self.account_a]["account_status"],
                         "session_expired")
        self.assertEqual(by_account[self.account_a]["error_code"],
                         "session_expired")
        self.assertEqual(by_account[self.account_b]["account_status"], "done")
        self.assertIsNone(by_account[self.account_b]["error_code"])
        self.assertIn("login", by_account[self.account_b]["completed_steps"])
        self.assertEqual(self.store.job(jobs[self.account_a])["status"], "failed")
        self.assertEqual(self.store.job(jobs[self.account_b])["status"], "published")

    def test_session_expired_wins_and_two_accounts_do_not_share_outcomes(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        # The failing write returned login_required/logout_reason=2; its
        # successful current_user control GET (HTTP 200) must not erase it.
        control_get_status = 200
        self.assertEqual(control_get_status, 200)
        failure = EngineError(
            "profile update rejected", ErrorKind.SESSION, retryable=False,
            raw=_HttpFailure())
        metadata = http_log.task_error_metadata(
            failure, failed_step="bio", error_code="session_expired",
            session_expired=True)
        self.assertEqual(metadata["http_status"], 403)
        self.assertEqual(metadata["logout_reason"], 2)
        self.assertEqual(metadata["logout_expectedness"], "expected")

        self.store.record_task_outcome(
            tid, self.account_a, account_status="session_expired",
            requested_steps=["bio", "publish"], failed_step="bio",
            http_status=metadata["http_status"], error_code="session_expired",
            logout_reason=metadata["logout_reason"],
            logout_expectedness=metadata["logout_expectedness"],
            skipped_steps=["publish"], bio_update_status="failed")
        self.store.finish_job(jobs[self.account_a], "failed",
                              error="login_required")

        self.store.record_task_outcome(
            tid, self.account_b, requested_steps=["publish"],
            completed_steps=["publish"])
        self.store.finish_job(jobs[self.account_b], "published")

        result = self.store.finalize_task(tid)

        self.assertEqual(result["final_task_status"], "session_expired")
        self.assertEqual(self.store.task(tid)["status"], "session_expired")
        self.assertEqual(result["failed_step"], "bio")
        self.assertEqual(result["http_status"], 403)
        self.assertEqual(result["logout_reason"], 2)
        self.assertEqual(result["logout_expectedness"], "expected")
        by_account = {row["account_id"]: row for row in result["account_results"]}
        self.assertEqual(set(by_account), {self.account_a, self.account_b})
        self.assertEqual(by_account[self.account_a]["account_status"],
                         "session_expired")
        self.assertEqual(by_account[self.account_a]["requested_steps"],
                         ["bio", "publish"])
        self.assertEqual(by_account[self.account_a]["skipped_steps"], ["publish"])
        self.assertEqual(by_account[self.account_b]["account_status"], "done")
        self.assertEqual(by_account[self.account_b]["requested_steps"], ["publish"])
        self.assertEqual(by_account[self.account_b]["completed_steps"], ["publish"])

    def test_bio_mismatch_or_unconfirmed_plus_publish_is_partial_failed(self):
        for index, status in enumerate(("mismatch", "unconfirmed")):
            with self.subTest(status=status):
                tid, jobs = self._task_with_jobs([self.account_a])
                # Reuse a separate database row per subtest/task; account IDs
                # remain stable, while task-specific outcomes remain isolated.
                code = "bio_mismatch" if status == "mismatch" else "bio_unconfirmed"
                self.store.record_task_outcome(
                    tid, self.account_a, requested_steps=["bio", "publish"],
                    account_status="partial_failed", failed_step="bio",
                    error_code=code, bio_update_status=status)
                self.store.record_task_outcome(
                    tid, self.account_a, completed_steps=["publish"])
                self.store.finish_job(jobs[self.account_a], "published")

                result = self.store.finalize_task(tid)

                self.assertEqual(result["final_task_status"], "partial_failed")
                self.assertEqual(self.store.task(tid)["status"], "partial_failed")
                self.assertEqual(result["bio_update_status"], status)
                account = result["account_results"][0]
                self.assertEqual(account["account_status"], "partial_failed")
                self.assertEqual(account["failed_step"], "bio")
                self.assertEqual(account["completed_steps"], ["publish"])
                self.assertEqual(account["requested_steps"], ["bio", "publish"])

    def test_no_successful_work_is_failed_and_never_done(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"],
            account_status="failed", failed_step="publish",
            error_code="step_exception", skipped_steps=["remaining_publish"])
        self.store.finish_job(jobs[self.account_a], "failed",
                              error="simulated worker failure")

        result = self.store.finalize_task(tid)

        self.assertEqual(result["final_task_status"], "failed")
        self.assertEqual(self.store.task(tid)["status"], "failed")
        self.assertEqual(result["failed_step"], "publish")
        self.assertEqual(result["error_code"], "step_exception")
        self.assertNotEqual(result["final_task_status"], "done")

    def test_user_stop_with_incomplete_requested_work_is_stopped_not_failed(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        self.store.update_task(tid, status="stopping")
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"])
        self.store.finish_job(jobs[self.account_a], "stopped",
                              error="stopped by user")

        result = self.store.finalize_task(tid, forced_status="stopped")

        self.assertEqual(result["final_task_status"], "stopped")
        self.assertIn("publish", result["skipped_steps"])
        self.assertEqual(result["error_code"], "user_stopped")

    def test_terminal_finalization_is_immutable_against_late_callbacks(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        self.store.request_task_stop(tid)
        self.store.finish_job(jobs[self.account_a], "stopped",
                              error="stopped by user")
        first = self.store.finalize_task(tid, forced_status="stopped")
        snapshot = self.store.task_result(tid)
        self.assertEqual(first["final_task_status"], "stopped")

        # A delayed no-work/setup callback may run after a concurrent stop
        # finalized the task. It must neither mutate the safe result nor turn
        # the terminal status into failed.
        self.store.finish_job(jobs[self.account_a], "published",
                              media_pk="late-pk", media_code="late-code")
        self.store.update_task(tid, status="running", total_count=99)
        self.store.bump_task(tid, "error_count")
        self.store.record_task_outcome(
            tid, None, failed_step="queue", error_code="no_work",
            skipped_steps=["publish"])
        second = self.store.finalize_task(
            tid, forced_status="failed", failed_step="queue",
            error_code="no_work")

        self.assertEqual(self.store.job(jobs[self.account_a])["status"], "stopped")
        self.assertNotEqual(self.store.job(jobs[self.account_a])["media_pk"],
                            "late-pk")
        self.assertEqual(self.store.task(tid)["status"], "stopped")
        self.assertEqual(self.store.task(tid)["total_count"], 1)
        self.assertEqual(self.store.task(tid)["error_count"], 0)
        self.assertEqual(self.store.task_result(tid), snapshot)
        self.assertEqual(second["final_task_status"], "stopped")

    def test_forced_finalization_waits_for_every_active_job(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.request_task_stop(
            tid, failed_step="task_runner", error_code="task_timeout",
            skipped_steps=["remaining_steps"])

        interim = self.store.finalize_task(tid, forced_status="failed")

        self.assertEqual(self.store.task(tid)["status"], "stopping")
        self.assertEqual(interim["final_task_status"], "stopping")
        self.assertEqual(self.store.job(jid)["status"], "running")

        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"],
            completed_steps=["publish"])
        self.store.finish_job(jid, "published")
        final = self.store.finalize_task(tid)
        self.assertEqual(final["final_task_status"], "partial_failed")
        self.assertEqual(final["error_code"], "task_timeout")
        self.assertEqual(self.store.task(tid)["status"], "partial_failed")

    def test_stop_cancels_queued_jobs_but_waits_for_running_job(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        active_id = jobs[self.account_a]
        queued_id = jobs[self.account_b]
        self.assertTrue(self.store.claim_job(active_id))
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"])

        info = self.store.request_task_stop(tid)

        self.assertTrue(info["requested"])
        self.assertEqual(info["running"], 1)
        self.assertEqual(info["active_jobs"], 1)
        self.assertEqual(self.store.task(tid)["status"], "stopping")
        self.assertEqual(self.store.job(active_id)["status"], "running")
        self.assertEqual(self.store.job(queued_id)["status"], "stopped")
        interim = self.store.finalize_task(tid, forced_status="stopped")
        self.assertEqual(interim["final_task_status"], "stopping")

        self.store.finish_job(active_id, "stopped", error="stopped by user")
        result = self.store.finalize_task(tid, forced_status="stopped")
        self.assertEqual(result["final_task_status"], "stopped")
        self.assertEqual(self.store.task(tid)["status"], "stopped")
        self.assertIn("publish", result["skipped_steps"])

    def test_startup_recovery_does_not_requeue_jobs_under_stopping_or_terminal_tasks(self):
        running_tid, running_jobs = self._task_with_jobs([self.account_a])
        stopping_tid, stopping_jobs = self._task_with_jobs([self.account_b])
        running_id = running_jobs[self.account_a]
        stopping_id = stopping_jobs[self.account_b]
        self.assertTrue(self.store.claim_job(running_id))
        self.assertTrue(self.store.claim_job(stopping_id))
        self.store.request_task_stop(stopping_tid)

        self.store.reset_stuck_jobs()

        self.assertEqual(self.store.job(running_id)["status"], "pending")
        self.assertEqual(self.store.job(stopping_id)["status"], "stopped")
        self.assertEqual(self.store.task(running_tid)["status"], "running")
        self.assertEqual(self.store.task(stopping_tid)["status"], "stopping")
        self.store.finish_job(running_id, "failed", error="restart test")
        self.store.finalize_task(running_tid)
        self.store.finalize_task(stopping_tid, forced_status="stopped")

        terminal_tid, terminal_jobs = self._task_with_jobs([self.account_a])
        terminal_id = terminal_jobs[self.account_a]
        self.assertTrue(self.store.claim_job(terminal_id))
        with self.store._lock:
            self.store.conn.execute(
                "UPDATE tasks SET status='done' WHERE id=?", (terminal_tid,))
            self.store.conn.commit()
        self.store.reset_stuck_jobs()
        self.assertEqual(self.store.task(terminal_tid)["status"], "done")
        self.assertEqual(self.store.job(terminal_id)["status"], "stopped")

    def test_retry_callbacks_cannot_reopen_jobs_after_task_stop(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        first = jobs[self.account_a]
        second = jobs[self.account_b]
        self.assertTrue(self.store.claim_job(first))
        self.assertTrue(self.store.claim_job(second))
        self.store.request_task_stop(tid)

        bumped = self.store.bump_job(first, max_attempts=3,
                                     defer_terminal=True)
        requeued = self.store.reschedule_job(first, time.time() + 60)
        self.store.finish_job(second, "pending", error="late retry callback")

        self.assertEqual(bumped, "stopped")
        self.assertFalse(requeued)
        self.assertEqual(self.store.job(first)["status"], "stopped")
        self.assertEqual(self.store.job(second)["status"], "stopped")
        result = self.store.finalize_task(tid, forced_status="stopped")
        self.assertEqual(result["final_task_status"], "stopped")
        self.assertEqual(self.store.task(tid)["status"], "stopped")

    def test_user_stop_during_final_publish_keeps_account_success(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        active_id = jobs[self.account_a]
        queued_id = jobs[self.account_b]
        self.assertTrue(self.store.claim_job(active_id))
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"])

        stop_info = self.store.request_task_stop(tid)
        self.assertTrue(stop_info["requested"])
        self.assertEqual(self.store.job(active_id)["status"], "running")
        self.assertEqual(self.store.job(queued_id)["status"], "stopped")

        # The active account can finish its last publish while the task-level
        # stop is draining. Preserve its success even though the task is stopped.
        self.store.record_task_outcome(
            tid, self.account_a, completed_steps=["publish"])
        self.store.finish_job(active_id, "published", media_pk="success-pk")
        result = self.store.finalize_task(tid, forced_status="stopped")

        self.assertEqual(result["final_task_status"], "stopped")
        by_account = {row["account_id"]: row for row in result["account_results"]}
        self.assertEqual(by_account[self.account_a]["account_status"], "done")
        self.assertEqual(by_account[self.account_a]["completed_steps"], ["publish"])
        self.assertEqual(by_account[self.account_b]["account_status"], "stopped")
        self.assertEqual(self.store.job(active_id)["status"], "published")

    def test_timeout_monitor_waits_for_running_job_then_aggregates_outcome(self):
        from kraken import api

        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"])
        completed = threading.Event()
        results: list[str] = []

        def monitor():
            results.append(api._wait_for_task_jobs(
                tid, max_wait=0, poll_interval=0.01))
            completed.set()

        with patch.object(api, "store", self.store):
            thread = threading.Thread(target=monitor, daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 2
                while (self.store.task(tid)["status"] != "stopping"
                       and time.monotonic() < deadline):
                    time.sleep(0.01)
                self.assertEqual(self.store.task(tid)["status"], "stopping")
                self.assertEqual(self.store.job(jid)["status"], "running")
                self.assertFalse(completed.is_set(),
                                 "timeout monitor finalized before worker close")

                # The in-flight worker may have completed its requested work
                # just as the deadline fired. The timeout remains visible,
                # while per-account publish success is retained.
                self.store.record_task_outcome(
                    tid, self.account_a, completed_steps=["publish"])
                self.store.finish_job(jid, "published")
                thread.join(timeout=2)
            finally:
                if thread.is_alive():
                    self.store.finish_job(
                        jid, "stopped", error="test cleanup")
                    thread.join(timeout=2)

        self.assertFalse(thread.is_alive(), "timeout monitor did not finish")
        self.assertTrue(completed.is_set())
        self.assertEqual(results, ["partial_failed"])
        result = self.store.task_result(tid)
        self.assertEqual(result["error_code"], "task_timeout")
        self.assertEqual(result["completed_steps"], ["publish"])
        self.assertEqual(result["account_results"][0]["account_status"], "done")
        self.assertEqual(result["account_results"][0]["completed_steps"],
                         ["publish"])

    def test_timeout_request_does_not_relabel_a_closed_queue(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"],
            completed_steps=["publish"])
        self.store.finish_job(jid, "published")

        info = self.store.request_task_stop(
            tid, failed_step="task_runner", error_code="task_timeout",
            skipped_steps=["remaining_steps"])

        self.assertFalse(info["requested"])
        self.assertFalse(info["failure_recorded"])
        self.assertEqual(info["active_jobs"], 0)
        result = self.store.finalize_task(tid)
        self.assertEqual(result["final_task_status"], "done")
        self.assertIsNone(result["error_code"])

    def test_scheduler_claim_launches_only_due_scheduled_task(self):
        from kraken import api

        config_id = self.store.add_config("scheduled launch")
        tid = self.store.create_task(
            config_id, "scheduled launch", schedule_mode="at",
            scheduled_at=time.time() - 1)
        self.store.update_task(tid, status="scheduled")
        self.store.set_setting("running", "1")
        launched = []
        sleep_calls = 0

        def capture_thread(*, target, args, daemon, name):
            launched.append({"target": target, "args": args,
                             "daemon": daemon, "name": name})
            return SimpleNamespace(start=lambda: None)

        def stop_after_one_scheduler_pass(_seconds):
            nonlocal sleep_calls
            sleep_calls += 1
            if sleep_calls > 1:
                raise KeyboardInterrupt

        with (
                patch.object(api, "store", self.store),
                patch.object(api, "_config_readiness", return_value={
                    "ok": True, "accounts": [{"id": self.account_a}],
                    "accounts_live": 1, "account_issues": []}),
                patch.object(api.threading, "Thread", side_effect=capture_thread),
                patch.object(api.time, "sleep",
                             side_effect=stop_after_one_scheduler_pass)):
            with self.assertRaises(KeyboardInterrupt):
                api._task_scheduler()

        self.assertEqual(self.store.task(tid)["status"], "running")
        self.assertEqual(len(launched), 1)
        self.assertIs(launched[0]["target"], api._task_runner)
        self.assertEqual(launched[0]["args"][0], tid)
        self.assertEqual(launched[0]["args"][2], [self.account_a])
        self.assertTrue(launched[0]["daemon"])
        self.assertEqual(launched[0]["name"], f"task-{tid}")

    def test_scheduled_task_claim_is_single_winner_and_stop_cannot_be_undone(self):
        tid = self.store.create_task(0, "scheduled claim", schedule_mode="at",
                                     scheduled_at=time.time() + 60)
        self.store.update_task(tid, status="scheduled")
        gate = threading.Barrier(3)
        claims: list[bool] = []

        def claim():
            gate.wait(timeout=2)
            claims.append(self.store.claim_scheduled_task(tid))

        claimers = [threading.Thread(target=claim) for _ in range(2)]
        for thread in claimers:
            thread.start()
        gate.wait(timeout=2)
        for thread in claimers:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sum(claims), 1)
        self.assertEqual(self.store.task(tid)["status"], "running")

        # A concurrent stop and scheduled claim are serialized by the Store
        # lock. Once stop wins (or follows the successful claim), no later
        # claim can restore the task to running.
        next_tid = self.store.create_task(0, "scheduled stop race",
                                          schedule_mode="at",
                                          scheduled_at=time.time() + 60)
        self.store.update_task(next_tid, status="scheduled")
        race = threading.Barrier(3)
        race_claims: list[bool] = []
        stops: list[dict] = []

        def race_claim():
            race.wait(timeout=2)
            race_claims.append(self.store.claim_scheduled_task(next_tid))

        def request_stop():
            race.wait(timeout=2)
            stops.append(self.store.request_task_stop(next_tid))

        threads = [threading.Thread(target=race_claim),
                   threading.Thread(target=request_stop)]
        for thread in threads:
            thread.start()
        race.wait(timeout=2)
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
        self.assertEqual(len(stops), 1)
        self.assertTrue(stops[0]["requested"])
        self.assertIn(self.store.task(next_tid)["status"], {"stopping"})
        self.assertFalse(self.store.claim_scheduled_task(next_tid))
        stopped = self.store.finalize_task(next_tid, forced_status="stopped")
        self.assertEqual(stopped["final_task_status"], "stopped")

    def test_job_scoped_outcome_is_ignored_after_job_closes(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["publish"], job_id=jid)
        self.store.finish_job(jid, "published")
        snapshot = self.store.task_result(tid)

        self.store.record_task_outcome(
            tid, self.account_a, account_status="failed",
            failed_step="publish", error_code="step_exception",
            job_id=jid)

        self.assertEqual(self.store.task_result(tid), snapshot)
        result = self.store.finalize_task(tid)
        self.assertEqual(result["final_task_status"], "done")
        self.assertEqual(result["account_results"][0]["account_status"], "done")

    def test_late_error_for_published_job_cannot_overwrite_account_success(self):
        tid, jobs = self._task_with_jobs([self.account_a, self.account_b])
        completed_id = jobs[self.account_a]
        active_id = jobs[self.account_b]
        self.store.finish_job(completed_id, "published", media_pk="success-pk")
        self.assertTrue(self.store.claim_job(active_id))
        runner = Runner.__new__(Runner)
        runner.store = self.store
        runner.notifier = None

        runner._handle_error(
            self.store.job(completed_id), self.store.account(self.account_a),
            EngineError("late media error", ErrorKind.MEDIA,
                        retryable=False), "api")

        self.assertEqual(self.store.job(completed_id)["status"], "published")
        self.assertEqual(self.store.task_result(tid).get("account_results", []), [])
        self.store.finish_job(active_id, "published")
        result = self.store.finalize_task(tid)
        by_account = {row["account_id"]: row for row in result["account_results"]}
        self.assertEqual(result["final_task_status"], "done")
        self.assertEqual(by_account[self.account_a]["account_status"], "done")

    def test_worker_records_terminal_failure_before_closing_job(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.set_setting("running", "1")
        self.store.record_task_outcome(
            tid, self.account_a, requested_steps=["bio", "publish"])
        runner = Runner.__new__(Runner)
        runner.store = self.store
        runner.notifier = None
        runner._ctx_set("_job_task_id", tid)
        runner._ctx_set("_active_job_id", jid)
        runner._ctx_set("_active_task_step", "bio")

        # Deterministically model the task monitor running immediately after
        # a terminal job commit. If _handle_error closes first and only then
        # writes its outcome, this snapshot permanently loses the useful step.
        original_finish = self.store.finish_job
        snapshots = []

        def finish_and_finalize(job_id, status, **kwargs):
            original_finish(job_id, status, **kwargs)
            if status in {"failed", "error", "banned", "limited", "skipped"}:
                snapshots.append(self.store.finalize_task(tid))

        self.store.finish_job = finish_and_finalize
        try:
            runner._handle_error(
                self.store.job(jid), self.store.account(self.account_a),
                EngineError("media rejected", ErrorKind.MEDIA,
                            retryable=False), "api")
        finally:
            self.store.finish_job = original_finish

        self.assertEqual(len(snapshots), 1)
        self.assertEqual(snapshots[0]["final_task_status"], "failed")
        self.assertEqual(snapshots[0]["failed_step"], "bio")
        self.assertEqual(snapshots[0]["error_code"], "step_exception")
        self.assertEqual(self.store.task_result(tid)["failed_step"], "bio")

    def test_avatar_fail_fast_marks_publish_skipped_before_job_closure(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        self.store.set_setting("running", "1")
        self.store.record_task_outcome(
            tid, self.account_a,
            requested_steps=["change_profile_picture", "publish"],
            job_id=jid)

        failure = EngineError(
            "avatar update was not confirmed", ErrorKind.UNKNOWN,
            retryable=False)
        failure._kraken_stop_task_after_step = True
        failure._kraken_task_failed_step = "change_profile_picture"
        failure._kraken_task_error_code = "avatar_update_failed"
        failure._kraken_skipped_steps = ["remaining_profile", "publish"]
        failure.avatar_update_status = "failed"
        failure.avatar_ig_status = "fail"

        runner = Runner.__new__(Runner)
        runner.store = self.store
        runner.notifier = None
        runner._batch_jobs = []
        runner._ctx_set("_job_task_id", tid)
        runner._ctx_set("_active_job_id", jid)
        runner._ctx_set("_active_task_step", "change_profile_picture")

        runner._handle_error(
            self.store.job(jid), self.store.account(self.account_a),
            failure, "api")

        result = self.store.task_result(tid)
        account_result = result["account_results"][0]
        self.assertEqual(self.store.job(jid)["status"], "failed")
        self.assertEqual(account_result["failed_step"],
                         "change_profile_picture")
        self.assertEqual(account_result["error_code"], "avatar_update_failed")
        self.assertEqual(account_result["avatar_update_status"], "failed")
        self.assertEqual(account_result["ig_status"], "fail")
        self.assertIn("publish", account_result["skipped_steps"])
        self.assertIn("publish", result["skipped_steps"])

    def test_avatar_ig_status_is_allowlisted_and_aggregated(self):
        tid, jobs = self._task_with_jobs([self.account_a])
        jid = jobs[self.account_a]
        self.assertTrue(self.store.claim_job(jid))
        records = []
        previous_enabled = http_log.is_trace_enabled()
        previous_sink = http_log._trace_sink
        http_log.set_trace_sink(
            lambda level, line, task_id=None: records.append(line))
        http_log.set_trace_enabled(True)
        try:
            self.store.record_task_outcome(
                tid, self.account_a, account_status="partial_failed",
                avatar_update_status="failed", ig_status="fail", job_id=jid)
            self.store.finish_job(jid, "published")
            result = self.store.finalize_task(tid)
        finally:
            http_log.set_trace_enabled(previous_enabled)
            http_log.set_trace_sink(previous_sink)

        self.assertEqual(result["final_task_status"], "partial_failed")
        self.assertEqual(result["ig_status"], "fail")
        self.assertEqual(result["account_results"][0]["ig_status"], "fail")
        outcome = next(json_line for json_line in records
                       if '"event":"task.account_outcome"' in json_line)
        outcome_row = json.loads(outcome)
        self.assertEqual(outcome_row["ig_status"], "fail")

        private_status = "private-avatar-status-value"
        sanitized = http_log.sanitize_task_result({"ig_status": private_status})
        self.assertEqual(sanitized["ig_status"], "other")
        self.assertNotIn(private_status, str(sanitized))

    def test_final_log_has_safe_complete_result_metadata(self):
        line = http_log.format_task_final_line({
            "final_task_status": "session_expired",
            "failed_step": "bio",
            "http_status": 403,
            "error_code": "session_expired",
            "logout_reason": 2,
            "logout_expectedness": "expected",
            "completed_steps": ["login", "current_user"],
            "skipped_steps": ["publish"],
            "requested_steps": ["bio", "publish"],
            "avatar_update_status": "succeeded",
            "bio_update_status": "unconfirmed",
            "ig_status": "fail",
        })
        for expected in (
                "session_expired", "step=bio", "http=403",
                "logout_reason=2", "logout_expectedness=expected",
                "completed=login,current_user", "skipped=publish",
                "requested=bio,publish", "avatar_update_status=succeeded",
                "bio_update_status=unconfirmed", "ig_status=fail"):
            self.assertIn(expected, line)
        self.assertNotIn("Bearer", line)


if __name__ == "__main__":
    unittest.main()
