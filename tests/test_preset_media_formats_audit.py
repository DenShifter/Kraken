from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

# Importing the API creates its Store and log directory. Keep that bootstrap
# isolated from the checkout and suppress migration from any local data folder.
_API_BOOTSTRAP = tempfile.TemporaryDirectory(prefix="kraken-media-api-")
_PATHS_WAS_LOADED = "kraken.paths" in sys.modules
_OLD_DATA = os.environ.get("KRAKEN_DATA")
os.environ["KRAKEN_DATA"] = _API_BOOTSTRAP.name
from kraken import paths as _paths  # noqa: E402

_OLD_PATH_DATA = _paths.DATA_DIR if _PATHS_WAS_LOADED else None
_OLD_PATH_TMP = _paths.TMP_DIR if _PATHS_WAS_LOADED else None
# Some audit suites import an engine (and therefore kraken.paths) before this
# module is collected. Retarget cached constants as well as the environment so
# importing api never creates state.db/logs in the repository checkout.
_paths.DATA_DIR = Path(_API_BOOTSTRAP.name).resolve()
_paths.TMP_DIR = _paths.DATA_DIR / "tmp"
_OLD_MIGRATE = _paths.migrate_legacy_data
_paths.migrate_legacy_data = lambda: []  # noqa: E731
from kraken import api, media, presets  # noqa: E402
from kraken.store import Store  # noqa: E402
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


class PresetMediaFormatsAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kraken-media-format-")
        self.root = Path(self.tmp.name)
        self.store = Store(self.root / "state.db")
        self._store_patch = patch.object(api, "store", self.store)
        self._store_patch.start()
        self.probe_result = media.Probe(
            width=1080, height=1920, duration=12.5, vcodec="h264",
            acodec="aac", fps=30.0, size_mb=0.0)

    def tearDown(self):
        self._store_patch.stop()
        self.store.close()
        self.tmp.cleanup()

    def _file(self, folder: Path, name: str, data: bytes = b"test-media") -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / name
        path.write_bytes(data)
        return path

    def _preset(self, name: str, **fields) -> tuple[int, int]:
        preset_id = self.store.add_preset(name, **fields)
        self.assertIsNotNone(preset_id)
        task_id = self.store.create_task(0, name)
        return int(preset_id), task_id

    def _register_with_mock_probe(self, preset_id: int, task_id: int):
        with patch.object(api.media, "probe",
                          return_value=self.probe_result) as probe:
            ids = api._register_preset_creatives(preset_id, task_id=task_id)
        return ids, probe

    def test_reels_registers_only_videos_from_video_folder(self):
        folder = self.root / "reels"
        video = self._file(folder, "01.mp4", b"reel" * 500)
        self._file(folder, "cover.jpg")
        preset_id, task_id = self._preset(
            "reels", post_format="reels", video_folder=str(folder))

        ids, probe = self._register_with_mock_probe(preset_id, task_id)

        self.assertEqual(len(ids), 1)
        self.assertEqual(probe.call_args_list,
                         [unittest.mock.call(video.resolve())])
        creative = self.store.creative(ids[0])
        self.assertEqual(creative["filename"], "01.mp4")
        self.assertEqual(creative["duration"], 12.5)
        self.assertEqual(creative["width"], 1080)
        self.assertEqual(creative["height"], 1920)
        self.assertGreater(creative["size_mb"], 0)

    def test_reels_falls_back_to_uploaded_media_category(self):
        upload = self.root / "uploaded"
        video = self._file(upload, "uploaded.mov", b"video" * 100)
        image = self._file(upload, "not-a-reel.png")
        preset_id, task_id = self._preset(
            "reels-upload-fallback", post_format="reels", video_folder="")
        self.store.add_preset_file(preset_id, "media", video.name,
                                   str(video), 0.01)
        self.store.add_preset_file(preset_id, "media", image.name,
                                   str(image), 0.01)

        ids, probe = self._register_with_mock_probe(preset_id, task_id)

        self.assertEqual(len(ids), 1)
        self.assertEqual(probe.call_args_list,
                         [unittest.mock.call(video.resolve())])
        self.assertEqual(self.store.creative(ids[0])["filename"], video.name)
        logs = self.store.task_logs(task_id)
        self.assertTrue(any("формат reels" in row["message"]
                            and "media" in row["message"] for row in logs))

    def test_photo_registers_images_only_and_uses_actual_file_size(self):
        folder = self.root / "photos"
        image = self._file(folder, "portrait.jpeg", b"jpeg" * 1200)
        self._file(folder, "ignore.mp4")
        preset_id, task_id = self._preset(
            "photo", post_format="photo", photo_folder=str(folder))

        ids, probe = self._register_with_mock_probe(preset_id, task_id)

        self.assertEqual(len(ids), 1)
        probe.assert_called_once_with(image.resolve())
        creative = self.store.creative(ids[0])
        self.assertEqual(creative["filename"], image.name)
        self.assertEqual(creative["width"], 1080)
        self.assertAlmostEqual(creative["size_mb"],
                               image.stat().st_size / (1024 * 1024), places=8)
        self.assertGreater(creative["size_mb"], 0)

    def test_carousel_range_order_and_worker_upload_selection(self):
        folder = self.root / "carousel"
        image_paths = [self._file(folder, f"{n:02}.jpg", bytes([n]) * 100)
                       for n in range(1, 5)]
        self._file(folder, "ignore.mov")
        preset_id, task_id = self._preset(
            "carousel", post_format="carousel", photo_folder=str(folder),
            carousel_min=2, carousel_max=4, slides_count=3,
            carousel_order="sequential", photo_uniq=0,
            photo_delete_used=0)

        ids, probe = self._register_with_mock_probe(preset_id, task_id)

        self.assertEqual(len(ids), 4)
        self.assertEqual(len(probe.call_args_list), 4)
        self.assertEqual(presets.carousel_slide_range(self.store.preset(preset_id)),
                         (2, 4))
        registered = presets.preset_media(
            self.store, self.store.preset(preset_id), "carousel")
        picked = presets.pick_media_files(
            registered, 3, order="sequential")
        self.assertEqual([item["path"] for item in picked],
                         [str(path) for path in image_paths[:3]])

        # Exercise the worker path too: the configured range controls how many
        # slides are sent and sequential order is preserved from photo_folder.
        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            runner = Runner(self.store, self.root / "runner")
        engine = SimpleNamespace(album_upload=Mock(return_value="album-pk"))
        with patch("kraken.worker.random.randint", return_value=3):
            result = runner._upload_photo_post(
                engine, self.store.preset(preset_id), "", None, 0, 7, 1, 1)
        self.assertEqual(result.media_pk, "album-pk")
        uploaded = engine.album_upload.call_args.args[0]
        self.assertEqual([Path(path) for path in uploaded], image_paths[:3])

    def test_legacy_slideshow_honors_slides_count_and_video_folder_images(self):
        folder = self.root / "legacy-slideshow"
        for n in range(1, 5):
            self._file(folder, f"{n}.png", b"image" * 10)
        preset_id, _ = self._preset(
            "legacy-slideshow", media_type="slideshow", post_format="reels",
            video_folder=str(folder), slides_count=4)
        preset = self.store.preset(preset_id)

        self.assertEqual(presets.publication_format(preset), "carousel")
        self.assertEqual(presets.carousel_slide_range(preset), (4, 4))
        selected = presets.preset_media_selection(self.store, preset)
        self.assertEqual(selected["folder_field"], "video_folder")
        self.assertEqual(len(selected["files"]), 4)
        self.assertTrue(all(Path(item["path"]).suffix == ".png"
                            for item in selected["files"]))

    def test_stories_select_images_and_supported_videos_from_story_folder(self):
        folder = self.root / "stories"
        image = self._file(folder, "story.jpg", b"image" * 100)
        video = self._file(folder, "story.mp4", b"video" * 100)
        self._file(folder, "unsupported.mkv")
        preset_id, task_id = self._preset(
            "stories", post_format="reels", stories_on=1, story_order="only",
            story_folder=str(folder), stories_count=2, story_uniq=0,
            story_delete_used=0)

        ids, probe = self._register_with_mock_probe(preset_id, task_id)

        self.assertEqual(presets.publication_format(self.store.preset(preset_id)),
                         "stories")
        self.assertEqual(len(ids), 2)
        self.assertEqual({Path(self.store.creative(cid)["path"]).name
                          for cid in ids}, {image.name, video.name})
        self.assertEqual(len(probe.call_args_list), 2)

        with patch.object(Runner, "_sweep_legacy_temp", return_value=0):
            runner = Runner(self.store, self.root / "runner-stories")
        engine = SimpleNamespace(story_upload=Mock(side_effect=lambda path, *_args:
                                                    Path(path).name))
        with patch.object(runner, "_story_links_for", return_value=[]):
            uploaded = runner._publish_stories(
                engine, {"id": 1, "username": "tester"},
                self.store.preset(preset_id), 0, 0, 2)
        self.assertEqual(len(uploaded), 2)
        self.assertEqual({call.args[0].name
                          for call in engine.story_upload.call_args_list},
                         {image.name, video.name})

    def test_probe_fallback_preserves_image_dimensions_and_video_size(self):
        photo_folder = self.root / "fallback-photo"
        photo_folder.mkdir()
        image = photo_folder / "actual.png"
        image.write_bytes(b"png-content" * 20)
        image_obj = SimpleNamespace(size=(640, 480), format="PNG")
        image_ctx = MagicMock()
        image_ctx.__enter__.return_value = image_obj
        image_ctx.__exit__.return_value = False
        fake_pil = types.ModuleType("PIL")
        fake_pil.Image = SimpleNamespace(open=Mock(return_value=image_ctx))
        photo_id, photo_task = self._preset(
            "fallback-photo", post_format="photo",
            photo_folder=str(photo_folder))
        with patch.dict(sys.modules, {"PIL": fake_pil}), \
                patch.object(api.media, "probe",
                             side_effect=media.MediaError("ffmpeg unavailable")) as probe:
            photo_creatives = api._register_preset_creatives(
                photo_id, task_id=photo_task)
        probe.assert_called_once_with(image.resolve())
        photo = self.store.creative(photo_creatives[0])
        self.assertEqual((photo["width"], photo["height"]), (640, 480))
        self.assertGreater(photo["size_mb"], 0)

        video_folder = self.root / "fallback-video"
        video = self._file(video_folder, "clip.mp4", b"video-bytes" * 500)
        video_id, video_task = self._preset(
            "fallback-video", post_format="reels",
            video_folder=str(video_folder))
        with patch.object(api.media, "probe",
                          side_effect=media.MediaError("ffmpeg unavailable")) as probe, \
                patch.object(api.media, "_ffprobe_path", return_value=""):
            video_creatives = api._register_preset_creatives(
                video_id, task_id=video_task)
        probe.assert_called_once_with(video.resolve())
        video_row = self.store.creative(video_creatives[0])
        self.assertGreater(video_row["size_mb"], 0)
        self.assertTrue(any("fallback" in row["message"]
                            for row in self.store.task_logs(video_task)))

        ffprobe_folder = self.root / "ffprobe-fallback"
        ffprobe_video = self._file(
            ffprobe_folder, "metadata.mp4", b"video-metadata" * 400)
        ffprobe_id, ffprobe_task = self._preset(
            "ffprobe-fallback", post_format="reels",
            video_folder=str(ffprobe_folder))
        ffprobe_payload = {
            "streams": [
                {"codec_type": "video", "codec_name": "h264",
                 "width": 720, "height": 1280,
                 "avg_frame_rate": "30/1", "duration": "8.25"},
                {"codec_type": "audio", "codec_name": "aac"},
            ],
            "format": {"duration": "8.25"},
        }
        process_result = SimpleNamespace(
            returncode=0, stdout=json.dumps(ffprobe_payload), stderr="")
        with patch.object(api.media, "probe",
                          side_effect=media.MediaError("ffmpeg unavailable")) as probe, \
                patch.object(api.media, "_ffprobe_path", return_value="ffprobe"), \
                patch("kraken.media.subprocess.run", return_value=process_result):
            ffprobe_creatives = api._register_preset_creatives(
                ffprobe_id, task_id=ffprobe_task)
        probe.assert_called_once_with(ffprobe_video.resolve())
        probed_video = self.store.creative(ffprobe_creatives[0])
        self.assertEqual((probed_video["width"], probed_video["height"]),
                         (720, 1280))
        self.assertEqual(probed_video["duration"], 8.25)
        self.assertGreater(probed_video["size_mb"], 0)

    def test_intro_folder_registers_only_videos_and_keeps_them_out_of_global_queue(self):
        folder = self.root / "intro"
        video = self._file(folder, "intro.mp4", b"intro-video" * 100)
        self._file(folder, "not-a-video.jpg", b"cover")
        preset_id, task_id = self._preset(
            "intro-source", post_format="reels", intro_on=1,
            intro_folder=str(folder))

        with patch.object(api.media, "probe", return_value=self.probe_result):
            ids, source_key = api._register_preset_intro(preset_id, task_id)

        self.assertEqual(len(ids), 1)
        self.assertTrue(source_key)
        creative = self.store.creative(ids[0])
        self.assertEqual(creative["filename"], video.name)
        self.assertEqual(creative["source_kind"], "intro")
        self.assertEqual(creative["enabled"], 0)

    def test_intro_folder_counter_counts_video_files_only(self):
        folder = self.root / "intro-counter"
        self._file(folder, "intro.mp4", b"video")
        self._file(folder, "cover.jpg", b"photo")

        result = api.folders_check(
            api.FolderCheckIn(folder=str(folder), field="intro_folder"))

        self.assertTrue(result["ok"])
        self.assertEqual(result["videos"], 1)
        self.assertEqual(result["photos"], 1)
        self.assertEqual(result["total"], 1)

    def test_empty_intro_folder_returns_no_intro_and_no_marker_key(self):
        folder = self.root / "empty-intro"
        folder.mkdir()
        self._file(folder, "notes.txt", b"not a video")
        preset_id, task_id = self._preset(
            "empty-intro", post_format="reels", intro_on=1,
            intro_folder=str(folder))

        ids, source_key = api._register_preset_intro(preset_id, task_id)

        self.assertEqual(ids, [])
        self.assertEqual(source_key, "")

    def test_missing_and_empty_folders_write_task_log_diagnostics(self):
        missing = self.root / "not-created"
        preset_id = self.store.add_preset(
            "missing-photo", post_format="photo", photo_folder=str(missing))
        # Exercise the route as well: it must create the task before preset
        # registration so the warning is not silently dropped by task_log().
        result = asyncio.run(api.batch_run(api.BatchRunIn(preset_id=preset_id)))
        self.assertEqual(result["created"], 0)
        task_id = result["task_id"]
        self.assertIsNotNone(task_id)
        self.assertEqual(self.store.task(task_id)["status"], "failed")
        missing_logs = self.store.task_logs(task_id)
        self.assertTrue(any(row["level"] == "error"
                            and "формат photo" in row["message"]
                            and "photo_folder" in row["message"]
                            and str(missing) in row["message"]
                            for row in missing_logs))

        empty = self.root / "empty-carousel"
        empty.mkdir()
        self._file(empty, "readme.txt")
        preset_id, task_id = self._preset(
            "empty-carousel", post_format="carousel",
            photo_folder=str(empty), carousel_min=3, carousel_max=5)
        self.assertEqual(api._register_preset_creatives(preset_id, task_id), [])
        empty_logs = self.store.task_logs(task_id)
        self.assertTrue(any(row["level"] == "error"
                            and "формат carousel" in row["message"]
                            and "подходящего формата" in row["message"]
                            and str(empty) in row["message"]
                            for row in empty_logs))


if __name__ == "__main__":
    unittest.main()
