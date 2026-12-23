from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

# Importing the API initializes its Store and data paths. Isolate that bootstrap
# from the checkout and any pre-existing KRAKEN_DATA directory.
_API_BOOTSTRAP = tempfile.TemporaryDirectory(prefix="kraken-step5-api-")
_PATHS_WAS_LOADED = "kraken.paths" in sys.modules
_OLD_DATA = os.environ.get("KRAKEN_DATA")
os.environ["KRAKEN_DATA"] = _API_BOOTSTRAP.name
from kraken import paths as _paths  # noqa: E402

_OLD_PATH_DATA = _paths.DATA_DIR if _PATHS_WAS_LOADED else None
_OLD_PATH_TMP = _paths.TMP_DIR if _PATHS_WAS_LOADED else None
_OLD_MIGRATE = _paths.migrate_legacy_data
_paths.DATA_DIR = Path(_API_BOOTSTRAP.name).resolve()
_paths.TMP_DIR = _paths.DATA_DIR / "tmp"
_paths.migrate_legacy_data = lambda: []  # noqa: E731
from kraken import api, presets  # noqa: E402
from kraken.engines.api_engine import ApiEngine  # noqa: E402
from kraken.engines.base import (  # noqa: E402
    EngineError, ErrorKind, classify_exception,
)
from kraken.store import Store  # noqa: E402
from kraken.tls import NativeHttpError  # noqa: E402
from kraken.worker import Runner  # noqa: E402

_paths.migrate_legacy_data = _OLD_MIGRATE
if _OLD_DATA is None:
    os.environ.pop("KRAKEN_DATA", None)
else:
    os.environ["KRAKEN_DATA"] = _OLD_DATA
if _PATHS_WAS_LOADED:
    _paths.DATA_DIR = _OLD_PATH_DATA
    _paths.TMP_DIR = _OLD_PATH_TMP
else:
    _paths.DATA_DIR = _paths._data_dir()
    _paths.TMP_DIR = _paths.DATA_DIR / "tmp"


class _JsonRequest:
    def __init__(self, payload: dict):
        self.payload = payload

    async def json(self):
        return self.payload


class Step5BioSessionAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kraken-step5-")
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "state.db")
        self._store_patch = patch.object(api, "store", self.store)
        self._store_patch.start()
        self._preset_root_patch = patch.object(
            api, "PRESET_ROOT", self.root / "presets")
        self._preset_root_patch.start()
        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            self.runner = Runner(self.store, self.root / "runner")

    def tearDown(self):
        self._preset_root_patch.stop()
        self._store_patch.stop()
        self.store.close()
        self.tmp.cleanup()

    def _account(self, username: str = "bio-user", **fields) -> dict:
        account_id = self.store.add_account(
            name=username, username=username, platform="ios", **fields)
        return self.store.account(account_id)

    def test_bio_toggle_roundtrips_through_api_schema_and_ui(self):
        cols = {row["name"]: row for row in self.store.conn.execute(
            "PRAGMA table_info(presets)")}
        self.assertIn("bio_on", cols)
        self.assertEqual(str(cols["bio_on"]["dflt_value"]), "0")

        created = api.preset_create(api.PresetIn(
            name="bio-toggle", bio_on=1, bio_mode="template",
            bio_template="hello {username}"))
        preset_id = created["id"]
        self.assertEqual(self.store.preset(preset_id)["bio_on"], 1)

        updated = asyncio.run(api.preset_update(
            preset_id, _JsonRequest({"bio_on": "0"})))
        saved = updated["preset"]
        self.assertEqual(saved["bio_on"], 0)
        # A one-field toggle update must not wipe the configured bio template.
        self.assertEqual(saved["bio_template"], "hello {username}")

        flags = asyncio.run(api.preset_update(preset_id, _JsonRequest({
            "stories_on": "0", "story_link_on": "0", "bio_link_on": "0",
            "cover_enabled": "0",
        })))['preset']
        self.assertEqual(flags["stories_on"], 0)
        self.assertEqual(flags["story_link_on"], 0)
        self.assertEqual(flags["bio_link_on"], 0)
        self.assertEqual(flags["cover_enabled"], 0)

        html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(
            encoding="utf-8")
        self.assertIn("'bio_on',this.checked?1:0", html)
        self.assertIn("bio_on: p.bio_on || 0", html)

    def test_bio_toggle_gates_template_changes_and_csv_row_consumption(self):
        acc = self._account()

        off_id = self.store.add_preset(
            "bio-off-template", bio_on=0, bio_mode="template",
            bio_template="must not be applied")
        off_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            off_engine, acc, self.store.preset(off_id), jid=0)
        off_engine.change_bio.assert_not_called()

        csv_id = self.store.add_preset(
            "bio-off-csv", bio_on=0, bio_mode="csv", bio_template="")
        self.assertEqual(self.store.add_profile_rows(csv_id, [
            {"bio": "CSV bio must remain unused", "story_link": ""},
        ]), 1)
        self.assertFalse(self.runner._profile_csv_needed(
            self.store.preset(csv_id)))
        csv_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            csv_engine, acc, self.store.preset(csv_id), jid=0)
        csv_engine.change_bio.assert_not_called()
        self.assertEqual(self.store.profile_stats(csv_id)["used"], 0)

        # Story-link CSV remains independent of the bio toggle: its row is
        # claimed for the enabled story sticker, but the bio is still untouched.
        story_id = self.store.add_preset(
            "bio-off-story-link", bio_on=0, bio_mode="csv",
            stories_on=1, story_link_on=1)
        self.store.add_profile_rows(story_id, [{
            "bio": "must not be applied", "story_link": "https://example.test",
        }])
        story_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            story_engine, acc, self.store.preset(story_id), jid=0)
        story_engine.change_bio.assert_not_called()
        self.assertEqual(self.store.profile_stats(story_id)["used"], 1)
        self.assertEqual(self.store.account(acc["id"])["story_link"],
                         "https://example.test")

        header_id = self.store.add_preset(
            "bio-off-profile-link", bio_on=0, bio_mode="template",
            bio_link_on=1, bio_link_source="csv")
        self.store.add_profile_rows(header_id, [{
            "bio": "must not be applied", "story_link": "https://header.example",
        }])
        header_engine = SimpleNamespace(
            change_bio=Mock(), set_bio_link=Mock(return_value=True))
        self.runner._profile_prepare(
            header_engine, acc, self.store.preset(header_id), jid=0)
        header_engine.change_bio.assert_not_called()
        header_engine.set_bio_link.assert_called_once_with(
            "https://header.example", "")

        on_id = self.store.add_preset(
            "bio-on-template", bio_on=1, bio_mode="template",
            bio_template="apply to {username}")
        on_engine = SimpleNamespace(change_bio=Mock(return_value=True))
        self.runner._profile_prepare(
            on_engine, acc, self.store.preset(on_id), jid=0)
        on_engine.change_bio.assert_called_once()
        self.assertIn("bio-user", on_engine.change_bio.call_args.args[0])

    def test_preset_grid_toggle_defaults_persists_and_overrides_global_setting(self):
        defaults = api.PresetIn(name="grid-default")
        self.assertEqual(defaults.show_in_grid, 1)
        created = api.preset_create(defaults)
        preset_id = created["id"]
        self.assertEqual(self.store.preset(preset_id)["show_in_grid"], 1)

        updated = asyncio.run(api.preset_update(
            preset_id, _JsonRequest({"show_in_grid": "0"})))
        self.assertEqual(updated["preset"]["show_in_grid"], 0)
        self.assertEqual(self.store.preset(preset_id)["show_in_grid"], 0)

        # A selected preset overrides the old global setting at the engine
        # boundary; a job without that field retains the global fallback.
        self.store.set_setting("share_to_feed", "1")
        feed_off_id = self.store.add_preset(
            "feed-off", show_in_grid=0, warmup_on=0)
        feed_off = self.runner._warmup_settings(
            feed_off_id, self.store.settings(),
            preset=self.store.preset(feed_off_id))
        self.assertEqual(feed_off["share_to_feed"], "0")
        engine = ApiEngine.__new__(ApiEngine)
        engine.settings = feed_off
        self.assertFalse(engine._share_to_feed())

        feed_on_id = self.store.add_preset(
            "feed-on", show_in_grid=1, warmup_on=0)
        feed_on = self.runner._warmup_settings(
            feed_on_id, self.store.settings(), preset=self.store.preset(feed_on_id))
        self.assertEqual(feed_on["share_to_feed"], "1")
        engine.settings = feed_on
        self.assertTrue(engine._share_to_feed())

        fallback = self.runner._warmup_settings(
            None, {"share_to_feed": "0"}, preset=None)
        self.assertEqual(fallback["share_to_feed"], "0")

        html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(
            encoding="utf-8")
        self.assertIn("show_in_grid: 1", html)
        self.assertIn("Показывать в общей сетке профиля", html)
        self.assertIn(
            "Вкл — ролик появляется и в общей сетке профиля, и во вкладке Reels; "
            "Выкл — только во вкладке Reels", html)
        self.assertIn("show_in_grid: p.show_in_grid", html)

    def test_content_preset_runs_avatar_and_bio_profile_actions(self):
        acc = self._account("content-profile")
        avatar_dir = self.root / "avatar-library"
        avatar_dir.mkdir()
        avatar = avatar_dir / "avatar.jpg"
        avatar.write_bytes(b"fake image file; selection is by image extension")
        preset_id = self.store.add_preset(
            "content-profile", preset_type="content", avatar_on=1,
            avatar_folder=str(avatar_dir), bio_on=1, bio_mode="template",
            bio_template="bio for {username}")
        preset = self.store.preset(preset_id)

        self.assertTrue(self.runner._profile_prepare_requested(preset))
        self.assertTrue(self.runner._profile_prepare_requested({
            "preset_type": "content", "avatar_on": "1"}))
        self.assertTrue(self.runner._profile_prepare_requested({
            "preset_type": "content", "bio_on": 1}))
        self.assertFalse(self.runner._profile_prepare_requested({
            "preset_type": "content", "avatar_on": 0, "bio_on": 0}))

        engine = SimpleNamespace(
            change_avatar=Mock(return_value=True),
            change_bio=Mock(return_value=True))
        self.runner._profile_prepare(engine, acc, preset, jid=0)
        engine.change_avatar.assert_called_once_with(avatar)
        engine.change_bio.assert_called_once_with(
            "bio for @content-profile", requested_fields=("biography",))
        messages = [row["message"] for row in self.store.steps(
            account_id=acc["id"], limit=100)]
        self.assertTrue(any("аватарка обновлена" in msg for msg in messages),
                        messages)
        self.assertEqual(sum("био обновлено" in msg for msg in messages), 1,
                         messages)

    def test_profile_worker_does_not_duplicate_engine_bio_step_and_keeps_job_id(self):
        account = self._account("bio-step-once")
        preset_id = self.store.add_preset(
            "bio-step-once", bio_on=1, bio_mode="template",
            bio_template="bio for {username}")
        job_id = 77
        engine = SimpleNamespace(
            _kraken_bio_update_step_emitted=False,
            _kraken_bio_update_changed=True,
            _kraken_bio_update_status="updated")
        engine.on_step = lambda message, stage="", level="info": \
            self.store.step(account["id"], message, stage=stage,
                            job_id=job_id, level=level)

        def change_bio(text, requested_fields=None):
            self.assertEqual(requested_fields, ("biography",))
            engine._kraken_bio_update_step_emitted = True
            engine.on_step(f"био обновлено · {len(text)} симв.", "profile")
            return True

        engine.change_bio = Mock(side_effect=change_bio)
        with patch.object(self.runner, "_record_task_outcome") as record_outcome:
            self.runner._profile_prepare(
                engine, account, self.store.preset(preset_id), jid=job_id)

        engine.change_bio.assert_called_once()
        record_outcome.assert_called_once_with(
            account["id"], completed_steps=["bio"],
            bio_update_status="updated")
        rows = self.store.steps(account_id=account["id"], limit=100)
        messages = [row["message"] for row in rows]
        bio_rows = [row for row in rows if "био обновлено" in row["message"]]
        self.assertEqual(len(bio_rows), 1, messages)
        self.assertEqual(bio_rows[0]["job_id"], job_id)

    def test_unconfirmed_engine_bio_step_is_not_repeated_by_worker(self):
        account = self._account("bio-unconfirmed-step-once")
        preset_id = self.store.add_preset(
            "bio-unconfirmed-step-once", bio_on=1, bio_mode="template",
            bio_template="requested {username}")
        client = SimpleNamespace(
            account_edit=Mock(return_value={
                "status": "ok", "user": {"biography": "different bio"}}),
            _invalidate_current_edit_fields_cache=Mock(),
            _kraken_last_edit_profile_metadata={})
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine._logged_in = True
        engine.account_name = account["username"]
        engine.on_step = lambda message, stage="", level="info": \
            self.store.step(account["id"], message, stage=stage, level=level)
        engine.save = Mock()

        self.runner._profile_prepare(
            engine, account, self.store.preset(preset_id), jid=0)

        client.account_edit.assert_called_once()
        self.assertTrue(engine._kraken_bio_update_step_emitted)
        messages = [row["message"] for row in self.store.steps(
            account_id=account["id"], limit=100)]
        bio_messages = [message for message in messages
                        if "био" in message.lower()]
        self.assertEqual(len(bio_messages), 1, messages)
        self.assertIn("bio_update_status=mismatch", bio_messages[0])

    def test_soft_check_retains_structured_current_user_failure(self):
        from kraken import http_log

        response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            text='{"status":"fail","message":"login_required"}',
            url="https://i.instagram.com/api/v1/accounts/current_user/",
            headers={})
        client = SimpleNamespace(
            get_current_user=Mock(side_effect=NativeHttpError(response)))
        engine = ApiEngine.__new__(ApiEngine)

        result = engine.soft_check(client)

        self.assertFalse(result["ok"])
        self.assertIn("login_required", result["error"])
        structured_error = engine._kraken_soft_check_error
        self.assertIsInstance(structured_error, EngineError)
        self.assertEqual(structured_error.kind, ErrorKind.SESSION)
        metadata = http_log.task_error_metadata(
            structured_error, failed_step="current_user")
        self.assertEqual(metadata["http_status"], 403)

    def test_http_200_avatar_application_failure_keeps_task_diagnostics(self):
        from kraken import tls

        account = self._account("avatar-http-200-fail")
        avatar_dir = self.root / "avatar-http-200-fail"
        avatar_dir.mkdir()
        avatar = avatar_dir / "avatar.jpg"
        avatar.write_bytes(b"fake image")
        task_id = self.store.create_task(0, "avatar HTTP-200 failure", total=1)
        self.runner._ctx_set("_job_task_id", task_id)

        bind_error = RuntimeError(
            "Instagram rejected avatar change: request was rejected")
        bind_error.avatar_update_status = "failed"
        bind_error.avatar_update_http_status = 200
        bind_error.avatar_update_reason = "request was rejected"
        bind_error.avatar_ig_status = "fail"
        bind_error._kraken_endpoint = (
            "/api/v1/accounts/change_profile_picture/")
        client = object.__new__(tls.NativeIosClient)
        client.private = SimpleNamespace(post=Mock())
        client.app_id = "test-app"
        client._kraken_avatar_ig_status = "fail"
        client.change_profile_picture = Mock(side_effect=bind_error)

        engine = ApiEngine.__new__(ApiEngine)
        engine._logged_in = True
        engine.cl = client
        engine.account_name = account["username"]
        engine.save = Mock()
        engine.step = Mock()
        preset = {
            "id": 0, "avatar_on": 1, "avatar_folder": str(avatar_dir),
            "profile_name_on": 0, "bio_on": 0,
        }
        with patch("kraken.ios_avatar._image_bytes",
                   return_value=(b"binary-avatar", "image/jpeg")):
            with self.assertRaises(EngineError) as raised:
                self.runner._profile_prepare(engine, account, preset, jid=0)

        self.assertEqual(raised.exception._kraken_task_failed_step,
                         "change_profile_picture")
        self.assertEqual(raised.exception._kraken_task_error_code,
                         "avatar_update_failed")
        self.assertIn("publish", raised.exception._kraken_skipped_steps)
        result = self.store.task_result(task_id)
        account_result = result["account_results"][0]
        self.assertEqual(account_result["http_status"], 200)
        self.assertEqual(account_result["error_code"], "avatar_update_failed")
        self.assertEqual(account_result["avatar_update_status"], "failed")
        self.assertEqual(account_result["ig_status"], "fail")
        self.assertEqual(account_result["failed_step"], "change_profile_picture")
        self.assertIn("publish", account_result["skipped_steps"])
        client.change_profile_picture.assert_called_once()

    def test_avatar_http_400_fail_fast_records_skipped_publish(self):
        acc = self._account("avatar-400-profile")
        avatar_dir = self.root / "avatar-400"
        avatar_dir.mkdir()
        (avatar_dir / "avatar.jpg").write_bytes(b"fake image")
        response = SimpleNamespace(
            status_code=400, reason="Bad Request",
            url="https://i.instagram.com/api/v1/accounts/"
                "change_profile_picture/",
            text='{"status":"fail","message":"invalid upload"}')
        rejected = NativeHttpError(response)
        preset = {
            "id": 0, "avatar_on": 1, "avatar_folder": str(avatar_dir),
            "profile_name_on": 1, "profile_name_template": "New Name",
            "bio_on": 1, "bio_mode": "template", "bio_template": "new bio",
        }
        events = []

        def reject_avatar(_path):
            events.append("avatar")
            raise rejected

        engine = SimpleNamespace(
            change_avatar=Mock(side_effect=reject_avatar),
            change_name=Mock(side_effect=lambda _name: events.append("name") or True),
            change_bio=Mock(side_effect=lambda _bio: events.append("bio") or True),
        )

        with self.assertRaises(EngineError) as raised:
            self.runner._profile_prepare(engine, acc, preset, jid=0)

        engine.change_avatar.assert_called_once()
        engine.change_name.assert_not_called()
        engine.change_bio.assert_not_called()
        self.assertEqual(events, ["avatar"])
        self.assertEqual(raised.exception._kraken_task_failed_step,
                         "change_profile_picture")
        self.assertEqual(raised.exception._kraken_task_error_code,
                         "avatar_update_failed")
        self.assertIn("publish", raised.exception._kraken_skipped_steps)
        messages = [row["message"] for row in self.store.steps(
            account_id=acc["id"], limit=100)]
        self.assertTrue(any(
            "avatar_update_status=failed" in message
            and "подготовка публикации аккаунта остановлена" in message
            for message in messages), messages)

    def test_avatar_http_401_403_429_stop_remaining_profile_edits(self):
        avatar_dir = self.root / "avatar-auth-status"
        avatar_dir.mkdir()
        (avatar_dir / "avatar.jpg").write_bytes(b"fake image")
        preset = {
            "id": 0, "avatar_on": 1, "avatar_folder": str(avatar_dir),
            "profile_name_on": 1, "profile_name_template": "New Name",
            "bio_on": 1, "bio_mode": "template", "bio_template": "new bio",
        }

        for status in (401, 403, 429):
            with self.subTest(status=status):
                acc = self._account(f"avatar-{status}-profile")
                response = SimpleNamespace(
                    status_code=status, reason="Rejected",
                    url="https://i.instagram.com/api/v1/accounts/"
                        "change_profile_picture/",
                    text='{"status":"fail","message":"request rejected"}')
                engine = SimpleNamespace(
                    change_avatar=Mock(side_effect=NativeHttpError(response)),
                    change_name=Mock(return_value=True),
                    change_bio=Mock(return_value=True),
                )

                with self.assertRaises(EngineError) as raised:
                    self.runner._profile_prepare(engine, acc, preset, jid=0)

                self.assertIn(f"HTTP {status}", str(raised.exception))
                engine.change_avatar.assert_called_once()
                engine.change_name.assert_not_called()
                engine.change_bio.assert_not_called()
                if status == 429:
                    self.assertEqual(raised.exception.kind, ErrorKind.THROTTLE)

    def test_session_auth_and_challenge_avatar_errors_stop_profile_edits(self):
        avatar_dir = self.root / "avatar-fatal"
        avatar_dir.mkdir()
        (avatar_dir / "avatar.jpg").write_bytes(b"fake image")
        preset = {
            "id": 0, "avatar_on": 1, "avatar_folder": str(avatar_dir),
            "profile_name_on": 1, "profile_name_template": "New Name",
            "bio_on": 1, "bio_mode": "template", "bio_template": "new bio",
        }

        for kind in (ErrorKind.SESSION, ErrorKind.AUTH,
                     ErrorKind.CHALLENGE, ErrorKind.BANNED):
            with self.subTest(kind=kind):
                acc = self._account(f"avatar-{kind.value}-profile")
                rejected = EngineError(
                    f"profile action rejected: {kind.value}", kind,
                    retryable=False)
                engine = SimpleNamespace(
                    change_avatar=Mock(side_effect=rejected),
                    change_name=Mock(return_value=True),
                    change_bio=Mock(return_value=True),
                )

                with self.assertRaises(EngineError) as raised:
                    self.runner._profile_prepare(engine, acc, preset, jid=0)

                self.assertIs(raised.exception, rejected)
                engine.change_avatar.assert_called_once()
                engine.change_name.assert_not_called()
                engine.change_bio.assert_not_called()

    def test_http_429_from_profile_name_stops_later_bio_edit(self):
        acc = self._account("name-429-profile")
        response = SimpleNamespace(
            status_code=429, reason="Too Many Requests",
            url="https://i.instagram.com/api/v1/accounts/edit_profile/",
            text='{"status":"fail","message":"rate limit"}')
        engine = SimpleNamespace(
            change_name=Mock(side_effect=NativeHttpError(response)),
            change_bio=Mock(return_value=True),
        )
        preset = {
            "id": 0, "profile_name_on": 1,
            "profile_name_template": "New Name",
            "bio_on": 1, "bio_mode": "template", "bio_template": "new bio",
        }

        with self.assertRaises(EngineError) as raised:
            self.runner._profile_prepare(engine, acc, preset, jid=0)

        self.assertEqual(raised.exception.kind, ErrorKind.THROTTLE)
        self.assertIn("HTTP 429", str(raised.exception))
        engine.change_name.assert_called_once_with(
            "New Name", requested_fields=("first_name",))
        engine.change_bio.assert_not_called()

    def test_avatar_to_edit_profile_has_random_five_to_fifteen_second_pause(self):
        acc = self._account("avatar-profile-pause")
        avatar_dir = self.root / "avatar-pause"
        avatar_dir.mkdir()
        (avatar_dir / "avatar.jpg").write_bytes(b"fake image")
        events = []
        engine = SimpleNamespace(
            change_avatar=lambda _path: events.append("avatar") or True,
            change_bio=lambda _bio: events.append("edit_profile") or True,
        )
        preset = {
            "id": 0, "avatar_on": 1, "avatar_folder": str(avatar_dir),
            "bio_on": 1, "bio_mode": "template", "bio_template": "new bio",
        }

        def interruptible_pause(delay, _should_stop):
            events.append(("pause", delay))
            return True

        with patch("kraken.worker.random.uniform", return_value=9.5) as choose, \
                patch("kraken.worker.interruptible_wait",
                      side_effect=interruptible_pause):
            self.runner._profile_prepare(engine, acc, preset, jid=0)

        choose.assert_called_once_with(5.0, 15.0)
        self.assertEqual(events, ["avatar", ("pause", 9.5), "edit_profile"])

    def test_missing_avatar_source_fails_fast_before_remaining_profile_actions(self):
        acc = self._account("empty-profile")
        preset_id = self.store.add_preset(
            "empty-profile", preset_type="content", avatar_on=1,
            avatar_folder="", bio_on=1, bio_mode="template", bio_template="")
        engine = SimpleNamespace(
            change_avatar=Mock(), change_bio=Mock())
        with self.assertRaises(EngineError) as raised:
            self.runner._profile_prepare(
                engine, acc, self.store.preset(preset_id), jid=0)
        engine.change_avatar.assert_not_called()
        engine.change_bio.assert_not_called()
        self.assertEqual(raised.exception._kraken_task_failed_step,
                         "change_profile_picture")
        self.assertIn("publish", raised.exception._kraken_skipped_steps)
        messages = [row["message"] for row in self.store.steps(
            account_id=acc["id"], limit=100)]
        self.assertTrue(any("avatar_update_status=failed" in msg
                            for msg in messages), messages)
        self.assertTrue(any("папка с аватарками не задана" in msg
                            for msg in messages), messages)
        self.assertFalse(any("био не обновлено" in msg for msg in messages),
                         messages)

    def test_zero_string_flags_stay_disabled_across_profile_helpers(self):
        self.assertFalse(presets.flag_is_on("0"))
        self.assertEqual(presets.publication_format({
            "stories_on": "0", "story_order": "only",
        }), "reels")
        self.assertEqual(presets.publication_format({
            "stories_on": "1", "story_order": "only",
        }), "stories")
        self.assertFalse(self.runner._profile_csv_needed({
            "id": 1, "bio_on": "0", "bio_mode": "csv",
            "stories_on": "0", "story_link_on": "0",
            "bio_link_on": "0", "bio_link_source": "csv",
        }))
        bio_engine = SimpleNamespace(change_bio=Mock())
        self.runner._profile_prepare(
            bio_engine, self._account("string-zero"),
            {"id": 0, "bio_on": "0", "bio_mode": "template",
             "bio_template": "must stay disabled"}, jid=0)
        bio_engine.change_bio.assert_not_called()
        self.assertIsNone(presets.pick_cover(
            None, {"cover_enabled": "0", "cover_on": "0"},
            covers=[{"path": "unused.jpg"}],
        ))

    def test_edit_profile_403_runs_control_get_and_keeps_live_session(self):
        edit_url = "https://i.instagram.com/api/v1/accounts/edit_profile/"
        edit_payload = {
            "status": "fail", "message": "login_required",
            "error_title": "Profile edit rejected",
            "error_body": "The requested edit was rejected.",
            "logout_reason": 9, "logout_expectedness": "unexpected",
        }
        edit_response = SimpleNamespace(
            status_code=403, reason="Forbidden", url=edit_url,
            text='{"status":"fail","message":"login_required"}',
            json=lambda: edit_payload)
        rejected = NativeHttpError(edit_response)
        control_payload = {
            "status": "ok", "user": {"pk": "123456", "username": "live_user"},
        }
        control_response = SimpleNamespace(
            status_code=200,
            text='{"status":"ok","user":{"pk":"123456"}}',
            headers={}, json=lambda: control_payload)
        client = SimpleNamespace(
            account_edit=Mock(side_effect=rejected),
            request=Mock(return_value=control_response),
            _invalidate_current_edit_fields_cache=Mock(),
            state={}, headers={}, private=SimpleNamespace(headers={}),
            _save_state=Mock(), user_id="")
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine._logged_in = True
        engine.account_name = "profile-control"
        engine.step = Mock()
        engine.save = Mock()

        with self.assertRaises(EngineError) as raised:
            engine.change_bio("updated biography")

        self.assertEqual(raised.exception.kind, ErrorKind.PROXY)
        self.assertTrue(raised.exception.retryable)
        client.account_edit.assert_called_once_with(
            requested_fields=("biography",),
            biography="updated biography")
        client.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")
        client._invalidate_current_edit_fields_cache.assert_called_once_with()
        self.assertTrue(client._kraken_current_user_live)
        self.assertEqual(client._kraken_current_user_id, "123456")
        self.assertTrue(any("post-edit_profile control GET current_user HTTP 200"
                            in str(call.args[0])
                            for call in engine.step.call_args_list))
        self.assertIn("does not confirm an expired session", str(raised.exception))
        engine.save.assert_not_called()

    def test_edit_profile_403_control_get_rejection_classifies_session(self):
        edit_response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            url="https://i.instagram.com/api/v1/accounts/edit_profile/",
            text='{"status":"fail","message":"login_required"}',
            json=lambda: {"status": "fail", "message": "login_required"})
        control_response = SimpleNamespace(
            status_code=403, text='{"status":"fail","message":"login_required"}',
            headers={}, json=lambda: {"status": "fail",
                           "message": "login_required"})
        client = SimpleNamespace(
            account_edit=Mock(side_effect=NativeHttpError(edit_response)),
            request=Mock(return_value=control_response), state={}, headers={},
            private=SimpleNamespace(headers={}), _save_state=Mock(), user_id="")
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine._logged_in = True
        engine.account_name = "profile-control-rejected"
        engine.step = Mock()
        engine.save = Mock()

        with self.assertRaises(EngineError) as raised:
            engine.change_bio("updated biography")

        self.assertEqual(raised.exception.kind, ErrorKind.SESSION)
        self.assertFalse(raised.exception.retryable)
        client.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")
        engine.save.assert_not_called()

    def test_edit_profile_403_inconclusive_control_get_preserves_account(self):
        edit_response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            url="https://i.instagram.com/api/v1/accounts/edit_profile/",
            text='{"status":"fail","message":"login_required"}',
            json=lambda: {"status": "fail", "message": "login_required"})
        control_response = SimpleNamespace(
            status_code=200, text='{"status":"ok","user":{}}',
            headers={}, json=lambda: {"status": "ok", "user": {}})
        client = SimpleNamespace(
            account_edit=Mock(side_effect=NativeHttpError(edit_response)),
            request=Mock(return_value=control_response), state={}, headers={},
            private=SimpleNamespace(headers={}), _save_state=Mock(), user_id="")
        engine = ApiEngine.__new__(ApiEngine)
        engine.cl = client
        engine._logged_in = True
        engine.account_name = "profile-control-inconclusive"
        engine.step = Mock()
        engine.save = Mock()

        with self.assertRaises(EngineError) as raised:
            engine.change_bio("updated biography")

        self.assertEqual(raised.exception.kind, ErrorKind.UNKNOWN)
        self.assertTrue(raised.exception.retryable)
        self.assertFalse(client._kraken_current_user_live)
        client.request.assert_called_once_with(
            "GET", "/api/v1/accounts/current_user/")
        engine.save.assert_not_called()

    def test_edit_profile_control_get_429_and_5xx_are_not_proxy_failures(self):
        edit_response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            url="https://i.instagram.com/api/v1/accounts/edit_profile/",
            text='{"status":"fail","message":"login_required"}',
            json=lambda: {"status": "fail", "message": "login_required"})

        for status, expected_kind in (
                (400, ErrorKind.UNKNOWN),
                (407, ErrorKind.PROXY),
                (429, ErrorKind.THROTTLE),
                (500, ErrorKind.UNKNOWN),
                (503, ErrorKind.UNKNOWN)):
            with self.subTest(status=status):
                control_payload = {
                    "status": "fail", "message": "server_error",
                }
                control_response = SimpleNamespace(
                    status_code=status, text=json.dumps(control_payload),
                    headers={}, json=lambda: control_payload)
                client = SimpleNamespace(
                    account_edit=Mock(side_effect=NativeHttpError(edit_response)),
                    request=Mock(side_effect=NativeHttpError(control_response)),
                    state={}, headers={}, private=SimpleNamespace(headers={}),
                    _save_state=Mock(), user_id="")
                engine = ApiEngine.__new__(ApiEngine)
                engine.cl = client
                engine._logged_in = True
                engine.account_name = f"profile-control-{status}"
                engine.step = Mock()
                engine.save = Mock()

                with self.assertRaises(EngineError) as raised:
                    engine.change_bio("updated biography")

                self.assertEqual(raised.exception.kind, expected_kind)
                if status != 407:
                    self.assertNotEqual(raised.exception.kind, ErrorKind.PROXY)
                self.assertTrue(raised.exception.retryable)
                self.assertIn(f"HTTP {status}", str(raised.exception))
                client.request.assert_called_once_with(
                    "GET", "/api/v1/accounts/current_user/")
                engine.save.assert_not_called()

    def test_logout_reason_two_is_session_and_token_only_account_stops(self):
        for raw in (
                RuntimeError("logout_reason: 2"),
                RuntimeError('{"message":"logout_reason: 2","status":"fail"}')):
            error = classify_exception(raw)
            self.assertEqual(error.kind, ErrorKind.SESSION)
            self.assertFalse(error.retryable)
            self.assertIn("logout_reason: 2", str(error))
            self.assertIs(classify_exception(error), error)

        response = SimpleNamespace(
            status_code=403, reason="Forbidden",
            text='{"message":"logout_reason: 2","status":"fail"}')
        native_error = classify_exception(NativeHttpError(response))
        self.assertEqual(native_error.kind, ErrorKind.SESSION)

        acc = self._account(
            "token-only", password="", ios_token="Bearer IGT:2:opaque",
            auth_mode="cookies", enabled=1)
        engine = ApiEngine(
            acc, self.root / "sessions", proxy_dsn="http://127.0.0.1:9999",
            settings={"api_warmup_session": "0"})
        client = SimpleNamespace(
            get_current_user=Mock(return_value={
                "logout_reason": 2, "message": "session rejected",
            }),
            _save_state=Mock(), login=Mock())
        with patch.object(engine, "_build", return_value=client) as build:
            with self.assertRaises(EngineError) as raised:
                engine.login()
        build.assert_called_once_with(for_login=True)
        client.get_current_user.assert_called_once_with()
        client.login.assert_not_called()  # iOS token auth has no password fallback.
        self.assertEqual(raised.exception.kind, ErrorKind.SESSION)
        self.assertFalse(engine._logged_in)

        task_id = self.store.create_task(0, "token-only-session")
        with self.store.task_context(task_id):
            self.runner._report_login_failure(
                acc, raised.exception, "api", job={"id": 0})
        saved = self.store.account(acc["id"])
        self.assertEqual(saved["enabled"], 0)
        self.assertEqual(saved["status"], "login_required")
        task_messages = [row["message"] for row in self.store.task_logs(task_id)]
        self.assertTrue(any("logout_reason: 2" in message
                            and "session rejected" in message
                            for message in task_messages), task_messages)
        self.assertTrue(any("только iOS-токен, пароля нет" in message
                            for message in task_messages), task_messages)


if __name__ == "__main__":
    unittest.main()
