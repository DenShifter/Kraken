from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from kraken import dbaudit
from kraken.store import Store


JOBS_TYPES = {
    "id": "INTEGER",
    "task_id": "INTEGER",
    "config_id": "INTEGER",
    "preset_id": "INTEGER",
    "account_id": "INTEGER",
    "creative_id": "INTEGER",
    "status": "TEXT",
    "scheduled_at": "REAL",
    "force_now": "INTEGER",
    "intro_creative_id": "INTEGER",
    "intro_key": "TEXT",
    "engine": "TEXT",
    "verified": "INTEGER",
    "upload_sec": "REAL",
    "published_at": "REAL",
    "media_code": "TEXT",
    "error": "TEXT",
}

ACCOUNT_TYPES = {
    "platform": "TEXT",
    "ios_token": "TEXT",
    "ios_model": "TEXT",
    "ios_version": "TEXT",
    "ios_device_json": "TEXT",
    "ios_ua_json": "TEXT",
    "ios_app_json": "TEXT",
    "ios_meta_json": "TEXT",
    "profile_fields_json": "TEXT",
    "uuids": "TEXT",
    "status": "TEXT",
    "status_detail": "TEXT",
    "cooldown_until": "REAL",
    "errors_today": "INTEGER",
}

PRESET_INTEGER_FIELDS = {
    "id", "posts_per_acc", "files_per_acc", "pause_min", "pause_max",
    "caption_on", "delete_used", "cover_on", "covers_per_acc", "intro_on",
    "delete_covers", "uniq_on", "slides_count", "deep_uniq", "bg_on",
    "bg_scale", "bg_blur", "bg_dark", "overlay_on", "delete_render_assets",
    "delete_bg_used", "delete_overlay_used",
    "overlay_opacity", "overlay_scale", "overlay_x", "overlay_y",
    "uniq_rotate", "uniq_speed", "uniq_audio", "uniq_rgbshift", "cover_enabled",
    "shuffle_files", "show_in_grid", "warmup_on", "warmup_posts",
    "warmup_like", "warmup_pause_min", "warmup_pause_max", "tags_on",
    "tags_phrase", "tags_norepeat", "uniq_meta", "uniq_noise", "uniq_color",
    "warmup_stories", "warmup_inter_post", "warmup_posts_min",
    "warmup_posts_max", "warmup_view_min", "warmup_view_max", "post_save",
    "post_share", "stories_on", "stories_count", "story_delete_used",
    "story_uniq", "story_link_on", "story_link_count", "story_highlight_on",
    "clean_on", "clean_posts", "clean_posts_limit", "clean_stories",
    "avatar_on", "avatar_delete_used", "profile_name_on", "bio_on", "cta_on",
    "bio_link_on", "pro_on", "carousel_min", "carousel_max", "photo_uniq",
    "photo_delete_used", "geo_on", "sn_posts_per_target", "sn_count_min",
    "sn_count_max", "sn_pause_min", "sn_pause_max", "sn_like_on",
    "sn_like_chance", "sn_nodup_farm", "farm_feed", "farm_reels",
    "farm_tags_on", "farm_posts_min", "farm_posts_max", "farm_view_min",
    "farm_view_max", "farm_like", "farm_save", "farm_comment",
    "farm_pause_min", "farm_pause_max", "fl_prewarm_on", "fl_prewarm_chance",
    "fl_count_min", "fl_count_max", "fl_daily_limit", "fl_pause_min",
    "fl_pause_max",
}

PRESET_FOLDERS = {
    "video_folder", "intro_folder", "cover_folder", "story_folder", "photo_folder",
    "bg_folder", "overlay_folder", "story_cover_folder", "avatar_folder",
}


class StoreSchemaAuditTests(unittest.TestCase):
    def _columns(self, store: Store, table: str) -> dict[str, str]:
        return {row["name"]: row["type"]
                for row in store.conn.execute(f'PRAGMA table_info("{table}")')}

    def _assert_consistent(self, store: Store):
        report = dbaudit.audit(store.conn, repair=True)
        self.assertTrue(report["ok"], report)
        self.assertEqual(list(store.conn.execute("PRAGMA foreign_key_check")), [])
        self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0],
                         "ok")
        self.assertEqual(
            list(store.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name LIKE '%_old'")), [],
            "orphan legacy tables remain")

    def test_audit_empty_database(self):
        with tempfile.TemporaryDirectory(prefix="kraken-schema-empty-") as td:
            conn = sqlite3.connect(Path(td) / "empty.db")
            try:
                report = dbaudit.audit(conn, repair=True)
                self.assertTrue(report["ok"], report)
                self.assertEqual(report["tables"], 0)
                self.assertEqual(report["fk"], [])
                self.assertEqual(report["integrity"], "ok")
                self.assertEqual(list(conn.execute("PRAGMA foreign_key_check")), [])
            finally:
                conn.close()

    def test_fresh_schema_types_audit_and_crud(self):
        with tempfile.TemporaryDirectory(prefix="kraken-schema-fresh-") as td:
            store = Store(Path(td) / "state.db")
            try:
                self.assertTrue(store.db_report["ok"], store.db_report)
                self._assert_consistent(store)
                table_names = {row[0] for row in store.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                required_tables = {
                    "accounts", "account_lists", "proxies", "proxy_lists",
                    "creatives", "presets", "configs", "tasks", "task_logs",
                    "jobs", "published_history", "preset_intro_history",
                    "tagsets", "preset_profiles", "settings", "events", "steps",
                }
                self.assertTrue(required_tables.issubset(table_names),
                                sorted(required_tables - table_names))
                # CSV profile rows are stored in this codebase's preset_profiles.
                index_names = {row[0] for row in store.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'")}
                self.assertTrue({
                    "idx_jobs_status", "idx_steps_time", "idx_tagsets_grp",
                    "idx_preset_files", "idx_task_logs", "idx_pub_login",
                    "idx_sniper_media", "idx_sniper_acc", "idx_follow_acc",
                    "idx_follow_target", "idx_profiles_free",
                    "idx_intro_history_preset",
                }.issubset(index_names))

                jobs = self._columns(store, "jobs")
                accounts = self._columns(store, "accounts")
                presets = self._columns(store, "presets")
                for field, declared_type in JOBS_TYPES.items():
                    self.assertEqual(jobs.get(field), declared_type, field)
                for field, declared_type in ACCOUNT_TYPES.items():
                    self.assertEqual(accounts.get(field), declared_type, field)
                preset_integer_fields = {name for name, kind in presets.items()
                                         if kind.upper() == "INTEGER"}
                self.assertEqual(preset_integer_fields, PRESET_INTEGER_FIELDS)
                for field in PRESET_INTEGER_FIELDS:
                    self.assertEqual(presets.get(field), "INTEGER", field)
                preset_folder_fields = {name for name in presets
                                        if name.endswith("_folder")}
                self.assertEqual(preset_folder_fields, PRESET_FOLDERS)
                for field in PRESET_FOLDERS:
                    self.assertEqual(presets.get(field), "TEXT", field)

                # Exercise inserts and reads through every requested domain table.
                account_list_id = store._exec(
                    "INSERT INTO account_lists(name) VALUES (?)",
                    ("audit accounts",)).lastrowid
                proxy_list_id = store._exec(
                    "INSERT INTO proxy_lists(name) VALUES (?)",
                    ("audit proxies",)).lastrowid
                proxy_id = store._exec(
                    "INSERT INTO proxies(name, dsn, list_id) VALUES (?, ?, ?)",
                    ("proxy", "http://127.0.0.1:8080", proxy_list_id)).lastrowid
                account_id = store._exec(
                    "INSERT INTO accounts(name, username, password, proxy_id,"
                    " list_id, platform, ios_token, ios_model, ios_version,"
                    " ios_device_json, ios_ua_json, ios_app_json, ios_meta_json,"
                    " uuids, status, status_detail, cooldown_until, errors_today)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    ("account", "audit_user", "", proxy_id, account_list_id,
                     "ios", "IGT:2:test", "iPhone11,6", "16.4.1", "{}", "{}",
                     "{}", "{}", "{}", "new", "", 0.0, 0)).lastrowid
                creative_id = store._exec(
                    "INSERT INTO creatives(filename, path, file_hash)"
                    " VALUES (?, ?, ?)",
                    ("clip.mp4", "/tmp/clip.mp4", "audit-hash")).lastrowid
                preset_id = store.add_preset("audit preset", video_folder="/tmp")
                self.assertIsNotNone(preset_id)
                preset_defaults = store.preset(preset_id)
                for field in ("uniq_on", "uniq_meta", "uniq_noise",
                              "uniq_color", "uniq_rgbshift", "uniq_rotate",
                              "uniq_speed", "uniq_audio", "overlay_on"):
                    with self.subTest(default=field):
                        self.assertEqual(preset_defaults[field], 1)
                self.assertEqual(preset_defaults["bg_on"], 0)
                self.assertEqual(preset_defaults["overlay_opacity"], 25)
                self.assertEqual(preset_defaults["overlay_scale"], 100)
                self.assertEqual(preset_defaults["overlay_pos"], "center")
                self.assertEqual(preset_defaults["delete_bg_used"], 0)
                self.assertEqual(preset_defaults["delete_overlay_used"], 0)
                config_id = store.add_config("audit config", preset_id=preset_id)
                with self.assertRaisesRegex(ValueError, "unknown presets columns"):
                    store.add_preset(
                        "invalid", **{"caption) VALUES ('x'); --": "bad"})
                with self.assertRaisesRegex(ValueError, "unknown configs columns"):
                    store.add_config(
                        "invalid", **{"name) VALUES ('x'); --": "bad"})
                task_id = store.create_task(config_id, "audit config", total=1)
                store.task_log(task_id, "info", "audit task log", "audit_user")
                job_id = store._exec(
                    "INSERT INTO jobs(account_id, creative_id, task_id, config_id,"
                    " preset_id, status, scheduled_at, force_now, engine, verified,"
                    " upload_sec, published_at, media_code, error)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (account_id, creative_id, task_id, config_id, preset_id,
                     "published", 123.0, 1, "api", 1, 2.5, 124.0, "code", "")).lastrowid
                store._exec(
                    "INSERT INTO published_history(account_login, media_code, preset_id)"
                    " VALUES (?, ?, ?)", ("audit_user", "code", preset_id))
                store._exec(
                    "INSERT INTO tagsets(preset_id, tags) VALUES (?, ?)",
                    (preset_id, "#audit"))
                self.assertEqual(store.add_profile_rows(
                    preset_id, [{"bio": "audit bio"}]), 1)
                store.set_setting("audit_key", "audit_value")
                store.log(None, "info", "audit event")
                store.step(account_id, "audit step", stage="audit",
                           job_id=job_id, task_id=task_id)

                expected = {
                    "account_lists": account_list_id,
                    "proxy_lists": proxy_list_id,
                    "proxies": proxy_id,
                    "accounts": account_id,
                    "creatives": creative_id,
                    "presets": preset_id,
                    "configs": config_id,
                    "tasks": task_id,
                    "task_logs": task_id,
                    "jobs": job_id,
                    "published_history": "code",
                    "tagsets": "#audit",
                    "preset_profiles": "audit bio",
                    "settings": "audit_value",
                    "events": "audit event",
                    "steps": "audit step",
                }
                selectors = {
                    "account_lists": ("SELECT id FROM account_lists WHERE id=?", account_list_id),
                    "proxy_lists": ("SELECT id FROM proxy_lists WHERE id=?", proxy_list_id),
                    "proxies": ("SELECT id FROM proxies WHERE id=?", proxy_id),
                    "accounts": ("SELECT id FROM accounts WHERE id=?", account_id),
                    "creatives": ("SELECT id FROM creatives WHERE id=?", creative_id),
                    "presets": ("SELECT id FROM presets WHERE id=?", preset_id),
                    "configs": ("SELECT id FROM configs WHERE id=?", config_id),
                    "tasks": ("SELECT id FROM tasks WHERE id=?", task_id),
                    "task_logs": ("SELECT task_id FROM task_logs WHERE task_id=?", task_id),
                    "jobs": ("SELECT id FROM jobs WHERE id=?", job_id),
                    "published_history": ("SELECT media_code FROM published_history WHERE media_code='code'", None),
                    "tagsets": ("SELECT tags FROM tagsets WHERE tags='#audit'", None),
                    "preset_profiles": ("SELECT bio FROM preset_profiles WHERE bio='audit bio'", None),
                    "settings": ("SELECT value FROM settings WHERE key='audit_key'", None),
                    "events": ("SELECT message FROM events WHERE message='audit event'", None),
                    "steps": ("SELECT message FROM steps WHERE message='audit step'", None),
                }
                for table, (sql, param) in selectors.items():
                    with self.subTest(table=table):
                        row = store.conn.execute(sql, (param,) if param is not None else ()).fetchone()
                        self.assertIsNotNone(row, table)
                        self.assertEqual(row[0], expected[table], table)
                self.assertEqual(store.conn.execute(
                    "SELECT config_id FROM jobs WHERE id=?", (job_id,)).fetchone()[0],
                    config_id)

                # UPDATE every requested domain table, then verify the new values.
                task_log_id = store.conn.execute(
                    "SELECT id FROM task_logs WHERE task_id=?", (task_id,)).fetchone()[0]
                history_id = store.conn.execute(
                    "SELECT id FROM published_history WHERE media_code='code'").fetchone()[0]
                tagset_id = store.conn.execute(
                    "SELECT id FROM tagsets WHERE tags='#audit'").fetchone()[0]
                profile_id = store.conn.execute(
                    "SELECT id FROM preset_profiles WHERE bio='audit bio'").fetchone()[0]
                event_id = store.conn.execute(
                    "SELECT id FROM events WHERE message='audit event'").fetchone()[0]
                step_id = store.conn.execute(
                    "SELECT id FROM steps WHERE message='audit step'").fetchone()[0]
                # Exercise the Store's generated UPDATE statements too.
                store.update_proxy(proxy_id, status="ok")
                store.update_account(account_id, status="ok")
                store.update_creative(creative_id, caption="updated")
                store.update_preset(preset_id, caption="updated")
                store.update_config(config_id, concurrency=3)
                store.finalize_task(task_id)
                store.update_tagset(tagset_id, phrase="updated")
                with self.assertRaisesRegex(ValueError, "unknown presets columns"):
                    store.update_preset(
                        preset_id, **{"caption = ? --": "must not run"})
                with self.assertRaisesRegex(ValueError, "unknown configs columns"):
                    store.update_config(
                        config_id, **{"name = ? --": "must not run"})

                updates = [
                    ("UPDATE account_lists SET note=? WHERE id=?", ("updated", account_list_id)),
                    ("UPDATE proxy_lists SET note=? WHERE id=?", ("updated", proxy_list_id)),
                    ("UPDATE task_logs SET level=? WHERE id=?", ("success", task_log_id)),
                    ("UPDATE jobs SET error=? WHERE id=?", ("updated", job_id)),
                    ("UPDATE published_history SET ready_sha256=? WHERE id=?", ("hash", history_id)),
                    ("UPDATE preset_profiles SET bio=? WHERE id=?", ("updated bio", profile_id)),
                    ("UPDATE settings SET value=? WHERE key=?", ("updated", "audit_key")),
                    ("UPDATE events SET level=? WHERE id=?", ("warn", event_id)),
                    ("UPDATE steps SET stage=? WHERE id=?", ("updated", step_id)),
                ]
                for sql, params in updates:
                    store.conn.execute(sql, params)
                store.conn.commit()
                checks = [
                    ("SELECT note FROM account_lists WHERE id=?", (account_list_id,), "updated"),
                    ("SELECT note FROM proxy_lists WHERE id=?", (proxy_list_id,), "updated"),
                    ("SELECT status FROM proxies WHERE id=?", (proxy_id,), "ok"),
                    ("SELECT status FROM accounts WHERE id=?", (account_id,), "ok"),
                    ("SELECT caption FROM creatives WHERE id=?", (creative_id,), "updated"),
                    ("SELECT caption FROM presets WHERE id=?", (preset_id,), "updated"),
                    ("SELECT concurrency FROM configs WHERE id=?", (config_id,), 3),
                    ("SELECT status FROM tasks WHERE id=?", (task_id,), "done"),
                    ("SELECT level FROM task_logs WHERE id=?", (task_log_id,), "success"),
                    ("SELECT error FROM jobs WHERE id=?", (job_id,), "updated"),
                    ("SELECT ready_sha256 FROM published_history WHERE id=?", (history_id,), "hash"),
                    ("SELECT phrase FROM tagsets WHERE id=?", (tagset_id,), "updated"),
                    ("SELECT bio FROM preset_profiles WHERE id=?", (profile_id,), "updated bio"),
                    ("SELECT value FROM settings WHERE key=?", ("audit_key",), "updated"),
                    ("SELECT level FROM events WHERE id=?", (event_id,), "warn"),
                    ("SELECT stage FROM steps WHERE id=?", (step_id,), "updated"),
                ]
                for sql, params, expected_value in checks:
                    with self.subTest(update=sql.split()[1]):
                        self.assertEqual(store.conn.execute(sql, params).fetchone()[0],
                                         expected_value)

                # DELETE the rows in FK-safe order and verify each removal.
                deletes = [
                    ("DELETE FROM jobs WHERE id=?", (job_id,)),
                    ("DELETE FROM task_logs WHERE id=?", (task_log_id,)),
                    ("DELETE FROM tasks WHERE id=?", (task_id,)),
                    ("DELETE FROM published_history WHERE id=?", (history_id,)),
                    ("DELETE FROM tagsets WHERE id=?", (tagset_id,)),
                    ("DELETE FROM preset_profiles WHERE id=?", (profile_id,)),
                    ("DELETE FROM configs WHERE id=?", (config_id,)),
                    ("DELETE FROM presets WHERE id=?", (preset_id,)),
                    ("DELETE FROM creatives WHERE id=?", (creative_id,)),
                    ("DELETE FROM events WHERE id=?", (event_id,)),
                    ("DELETE FROM steps WHERE id=?", (step_id,)),
                    ("DELETE FROM settings WHERE key=?", ("audit_key",)),
                    ("DELETE FROM accounts WHERE id=?", (account_id,)),
                    ("DELETE FROM proxies WHERE id=?", (proxy_id,)),
                    ("DELETE FROM account_lists WHERE id=?", (account_list_id,)),
                    ("DELETE FROM proxy_lists WHERE id=?", (proxy_list_id,)),
                ]
                for sql, params in deletes:
                    with self.subTest(delete=sql.split()[2]):
                        self.assertEqual(store.conn.execute(sql, params).rowcount, 1)
                store.conn.commit()
                self._assert_consistent(store)
            finally:
                store.close()

    def test_jobs_rebuild_keeps_history_and_repairs_delete_behavior(self):
        with tempfile.TemporaryDirectory(prefix="kraken-jobs-rebuild-") as td:
            db_path = Path(td) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.executescript("""
                CREATE TABLE accounts (
                    id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                    username TEXT NOT NULL, password TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO accounts VALUES (1, 'legacy', 'legacy_user', '');
                CREATE TABLE creatives (
                    id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
                    path TEXT NOT NULL, file_hash TEXT NOT NULL
                );
                INSERT INTO creatives VALUES
                    (1, 'legacy.mp4', '/tmp/legacy.mp4', 'legacy-hash');
                CREATE TABLE jobs (
                    id INTEGER PRIMARY KEY,
                    account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                    creative_id INTEGER REFERENCES creatives(id) ON DELETE CASCADE,
                    status TEXT DEFAULT 'pending'
                );
                INSERT INTO jobs(id, account_id, creative_id, status)
                    VALUES (1, 1, 1, 'published');
            """)
            conn.commit()
            conn.close()

            store = Store(db_path)
            try:
                self.assertTrue(store.db_report["ok"], store.db_report)
                job = store.conn.execute(
                    "SELECT id, account_id, creative_id, status, config_id,"
                    " completed_count FROM jobs WHERE id=1").fetchone()
                self.assertEqual(tuple(job), (1, 1, 1, "published", 0, 1))
                for field, declared_type in JOBS_TYPES.items():
                    self.assertEqual(self._columns(store, "jobs").get(field),
                                     declared_type, field)
                fk_by_column = {
                    row["from"]: row for row in
                    store.conn.execute("PRAGMA foreign_key_list(jobs)")
                }
                self.assertEqual(fk_by_column["creative_id"]["on_delete"],
                                 "SET NULL")
                self.assertEqual(list(store.conn.execute(
                    "PRAGMA foreign_key_check")), [])
                self.assertEqual(store.conn.execute(
                    "PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                store.close()

    def test_legacy_old_tables_restore_repair_and_migrate(self):
        with tempfile.TemporaryDirectory(prefix="kraken-schema-legacy-") as td:
            reference = Store(Path(td) / "reference.db")
            try:
                reference_columns = {
                    table: self._columns(reference, table)
                    for table in ("accounts", "jobs", "presets")
                }
            finally:
                reference.close()

            db_path = Path(td) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.executescript("""
                CREATE TABLE accounts_old (
                    id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                    username TEXT NOT NULL, password TEXT NOT NULL DEFAULT ''
                );
                INSERT INTO accounts_old(id,name,username,password)
                    VALUES (1,'legacy','legacy_user','');
                CREATE TABLE creatives_old (
                    id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
                    path TEXT NOT NULL, file_hash TEXT NOT NULL
                );
                INSERT INTO creatives_old(id,filename,path,file_hash)
                    VALUES (1,'legacy.mp4','/tmp/legacy.mp4','legacy-hash');
                CREATE TABLE presets (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
                CREATE TABLE jobs_old (
                    id INTEGER PRIMARY KEY,
                    account_id INTEGER NOT NULL REFERENCES accounts_old(id) ON DELETE CASCADE,
                    creative_id INTEGER REFERENCES creatives_old(id) ON DELETE SET NULL,
                    status TEXT DEFAULT 'pending'
                );
                INSERT INTO jobs_old(id,account_id,creative_id,status)
                    VALUES (1,1,1,'published');
            """)
            conn.commit()
            conn.close()

            raw = sqlite3.connect(db_path)
            raw.execute("PRAGMA foreign_keys=ON")
            try:
                raw_report = dbaudit.audit(raw, repair=True)
                self.assertTrue(raw_report["ok"], raw_report)
                self.assertEqual(list(raw.execute("PRAGMA foreign_key_check")), [])
                self.assertEqual(raw.execute("PRAGMA integrity_check").fetchone()[0],
                                 "ok")
            finally:
                raw.close()

            store = Store(db_path)
            try:
                self.assertTrue(store.db_report["ok"], store.db_report)
                report = dbaudit.audit(store.conn, repair=True)
                self.assertTrue(report["ok"], report)
                self._assert_consistent(store)
                account = store.conn.execute(
                    "SELECT id, username FROM accounts WHERE id=1").fetchone()
                legacy_account_columns = self._columns(store, "accounts")
                self.assertEqual(legacy_account_columns,
                                 reference_columns["accounts"])
                for field, declared_type in ACCOUNT_TYPES.items():
                    self.assertEqual(legacy_account_columns.get(field),
                                     declared_type, field)
                legacy_preset_columns = self._columns(store, "presets")
                self.assertEqual(legacy_preset_columns,
                                 reference_columns["presets"])
                for field in PRESET_INTEGER_FIELDS:
                    self.assertEqual(legacy_preset_columns.get(field),
                                     "INTEGER", field)
                for field in PRESET_FOLDERS:
                    self.assertEqual(legacy_preset_columns.get(field),
                                     "TEXT", field)
                job = store.conn.execute(
                    "SELECT id, account_id, creative_id, status, config_id,"
                    " scheduled_at, completed_count FROM jobs WHERE id=1").fetchone()
                self.assertEqual(tuple(account), (1, "legacy_user"))
                self.assertIsNotNone(job)
                self.assertEqual(tuple(job[:4]), (1, 1, 1, "published"))
                self.assertEqual(job["config_id"], 0)
                self.assertEqual(job["completed_count"], 1)
                legacy_job_columns = self._columns(store, "jobs")
                self.assertEqual(legacy_job_columns, reference_columns["jobs"])
                for field, declared_type in JOBS_TYPES.items():
                    self.assertEqual(legacy_job_columns.get(field), declared_type,
                                     field)
                index_names = {row[0] for row in store.conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'")}
                self.assertIn("idx_jobs_status", index_names)
            finally:
                store.close()

    def test_legacy_render_asset_delete_flag_migrates_once(self):
        with tempfile.TemporaryDirectory(prefix="kraken-preset-cleanup-") as td:
            db_path = Path(td) / "state.db"
            store = Store(db_path)
            try:
                preset_id = store.add_preset(
                    "legacy cleanup", delete_render_assets=1)
            finally:
                store.close()

            migrated = Store(db_path)
            try:
                row = migrated.preset(preset_id)
                self.assertEqual(row["delete_bg_used"], 1)
                self.assertEqual(row["delete_overlay_used"], 1)
                self.assertEqual(row["delete_render_assets"], 0)
                migrated.update_preset(preset_id, delete_bg_used=0,
                                       delete_overlay_used=0)
            finally:
                migrated.close()
            reopened = Store(db_path)
            try:
                row = reopened.preset(preset_id)
                # The consumed legacy value cannot re-enable them later.
                self.assertEqual(row["delete_bg_used"], 0)
                self.assertEqual(row["delete_overlay_used"], 0)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
