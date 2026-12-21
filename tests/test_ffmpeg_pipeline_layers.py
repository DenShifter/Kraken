from __future__ import annotations

import json
import math
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image, ImageDraw

from kraken import deep_unique as dq, uniqueizer
from kraken.api import PresetIn, _preset_fields
from kraken.process import no_console_kwargs
from kraken.worker import (
    Runner, _cleanup_used_render_assets, _reserve_shared_asset,
    _release_shared_asset,
)


class FFmpegPipelineLayerTests(unittest.TestCase):
    def test_deep_unique_cancel_terminates_and_reaps_long_child(self):
        spawned = []
        real_popen = subprocess.Popen
        started_at = time.monotonic()

        def record_child(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            spawned.append(child)
            return child

        def should_stop():
            return time.monotonic() - started_at >= 0.2

        command = [sys.executable, "-c",
                   "import time; print('ready', flush=True); time.sleep(30)"]
        with patch.object(dq.subprocess, "Popen", side_effect=record_child):
            with self.assertRaises(dq.DeepUniqCancelled):
                dq._run(command, timeout=60, should_stop=should_stop)

        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].returncode)
        self.assertLess(time.monotonic() - started_at, 4.0)

    @unittest.skipUnless(os.name == "posix", "SIGTERM escalation is POSIX-only")
    def test_deep_unique_escalates_to_kill_when_child_ignores_terminate(self):
        with tempfile.TemporaryDirectory(prefix="kraken-ffmpeg-stop-") as tmp:
            marker = Path(tmp) / "signal-handler-ready"
            script = (
                "import signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"open({str(marker)!r}, 'w').close(); time.sleep(30)")
            spawned = []
            real_popen = subprocess.Popen

            def record_child(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                spawned.append(child)
                return child

            started_at = time.monotonic()
            with patch.object(dq.subprocess, "Popen", side_effect=record_child), \
                    patch.object(dq, "_PROCESS_TERMINATE_GRACE_SECONDS", 0.1):
                with self.assertRaises(dq.DeepUniqCancelled):
                    dq._run(
                        [sys.executable, "-c", script], timeout=60,
                        should_stop=marker.exists)

            self.assertEqual(len(spawned), 1)
            self.assertEqual(spawned[0].returncode, -signal.SIGKILL)
            self.assertLess(time.monotonic() - started_at, 4.0)

    def test_preset_defaults_are_consistent_and_independent(self):
        fields = _preset_fields(PresetIn())
        for name in (
                "uniq_on", "uniq_meta", "uniq_noise", "uniq_color",
                "uniq_rgbshift", "uniq_rotate", "uniq_speed", "uniq_audio"):
            with self.subTest(field=name):
                self.assertEqual(fields[name], 1)
        self.assertEqual(fields["bg_on"], 0)
        self.assertEqual(fields["overlay_on"], 1)
        self.assertEqual(fields["overlay_opacity"], 25)
        self.assertEqual(fields["overlay_scale"], 100)
        self.assertEqual(fields["overlay_pos"], "center")
        self.assertEqual(fields["delete_bg_used"], 0)
        self.assertEqual(fields["delete_overlay_used"], 0)
        self.assertNotIn("deep_uniq", fields)
        self.assertNotIn("delete_render_assets", fields)

    def test_asset_deletion_is_independent_and_success_only(self):
        with tempfile.TemporaryDirectory(prefix="kraken-assets-") as tmp:
            root = Path(tmp)
            bg_used, bg_other = root / "bg-used.png", root / "bg-other.png"
            ov_used, ov_other = root / "ov-used.png", root / "ov-other.png"
            for path in (bg_used, bg_other, ov_used, ov_other):
                path.write_bytes(b"asset")
            result = {"ok": True, "used_bg": True, "used_overlay": True}

            removed, failed = _cleanup_used_render_assets(
                {"delete_bg_used": 1, "delete_overlay_used": 0},
                result, bg_used, ov_used)
            self.assertEqual(removed, [("фон", bg_used.name)])
            self.assertEqual(failed, [])
            self.assertFalse(bg_used.exists())
            self.assertTrue(bg_other.exists())
            self.assertTrue(ov_used.exists())
            self.assertTrue(ov_other.exists())

            removed, failed = _cleanup_used_render_assets(
                {"delete_bg_used": 0, "delete_overlay_used": 1},
                result, bg_other, ov_used)
            self.assertEqual(removed, [("оверлей", ov_used.name)])
            self.assertEqual(failed, [])
            self.assertTrue(bg_other.exists())
            self.assertFalse(ov_used.exists())
            self.assertTrue(ov_other.exists())

            failed_run = root / "failed-run.png"
            failed_run.write_bytes(b"asset")
            removed, errors = _cleanup_used_render_assets(
                {"delete_bg_used": 1, "delete_overlay_used": 1},
                {"ok": False, "used_bg": True, "used_overlay": True},
                bg_other, failed_run)
            self.assertEqual((removed, errors), ([], []))
            self.assertTrue(bg_other.exists())
            self.assertTrue(failed_run.exists())

    def test_publication_asset_deletion_waits_for_valid_ack_and_final_reservation(self):
        with tempfile.TemporaryDirectory(prefix="kraken-publish-assets-") as tmp:
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            bg = root / "background.png"
            cover = root / "cover.jpg"
            bg.write_bytes(b"background")
            cover.write_bytes(b"cover")

            runner = Runner.__new__(Runner)
            runner._tls = threading.local()
            runner.work_dir = work
            runner.store = type("StoreStub", (), {
                "step": lambda *_args, **_kwargs: None})()
            preset = {"delete_bg_used": 1, "delete_covers": 1}
            runner._begin_publication_asset_scope(preset)
            self.assertTrue(runner._reserve_publication_asset(bg, "фон"))
            self.assertTrue(runner._reserve_publication_asset(cover, "обложка"))
            context = runner._ctx_get("_render_asset_context")
            context.update({"render_result": {"ok": True, "used_bg": True},
                            "bg_path": bg, "cover_source": cover})

            # Missing/malformed configure acknowledgements are not commits.
            # Exercise the raw payload contract independently of media IDs.
            invalid_results = (
                type("Result", (), {
                    "ok": True, "media_pk": "123", "media_code": "SHORTCODE",
                    "raw": None})(),
                type("Result", (), {
                    "ok": True, "media_pk": "123", "media_code": "SHORTCODE",
                    "raw": {"message": "accepted"}})(),
                type("Result", (), {
                    "ok": True, "media_pk": "123", "media_code": "SHORTCODE",
                    "raw": {"status": "pending"}})(),
                type("Result", (), {
                    "ok": True, "media_pk": "123", "media_code": "",
                    "raw": {"status": "ok"}})(),
            )
            for invalid in invalid_results:
                self.assertFalse(runner._publish_result_confirmed(invalid))
            runner._release_publication_assets(1, 2)
            self.assertTrue(bg.exists())
            self.assertTrue(cover.exists())

            runner._begin_publication_asset_scope(preset)
            self.assertTrue(runner._reserve_publication_asset(bg, "фон"))
            self.assertTrue(runner._reserve_publication_asset(cover, "обложка"))
            context = runner._ctx_get("_render_asset_context")
            context.update({"render_result": {"ok": True, "used_bg": True},
                            "bg_path": bg, "cover_source": cover})
            confirmed = type("Result", (), {
                "ok": True, "media_pk": "123", "media_code": "SHORTCODE",
                "raw": {"status": "ok"}})()
            self.assertTrue(runner._publish_result_confirmed(confirmed))
            runner._commit_render_asset_deletions(preset)
            self.assertTrue(bg.exists())
            self.assertTrue(cover.exists())
            runner._release_publication_assets(1, 3)
            self.assertFalse(bg.exists())
            self.assertFalse(cover.exists())

    def test_uniqueizer_removes_partial_output_on_failure(self):
        with tempfile.TemporaryDirectory(prefix="kraken-partial-uniq-") as tmp:
            root = Path(tmp)
            source = root / "source.mp4"
            work = root / "work"
            source.write_bytes(b"source video")
            work.mkdir()

            for error_type in (uniqueizer.UniqError, RuntimeError):
                with self.subTest(error_type=error_type.__name__):
                    def fail_after_partial(_src, dst, **_kwargs):
                        Path(dst).write_bytes(b"partial render")
                        raise error_type("render failed")

                    with patch.object(uniqueizer, "run_builtin",
                                      side_effect=fail_after_partial):
                        if error_type is uniqueizer.UniqError:
                            output, status = uniqueizer.process(
                                source, work, enabled=True, mode="builtin",
                                platform="android", ios_name=False,
                                stamp="partial_")
                            self.assertEqual(output, source)
                            self.assertTrue(status.startswith("error:"))
                        else:
                            with self.assertRaises(RuntimeError):
                                uniqueizer.process(
                                    source, work, enabled=True, mode="builtin",
                                    platform="android", ios_name=False,
                                    stamp="partial_")
                    self.assertEqual(list(work.iterdir()), [])

    def test_post_one_error_releases_reservation_and_removes_temp_render(self):
        with tempfile.TemporaryDirectory(prefix="kraken-post-finally-") as tmp:
            root = Path(tmp)
            work = root / "work"
            work.mkdir()
            source = root / "source.mp4"
            source.write_bytes(b"source")
            asset = root / "background.png"
            asset.write_bytes(b"background")
            partial = work / "partial.mp4"

            runner = Runner.__new__(Runner)
            runner._tls = threading.local()
            runner.work_dir = work
            runner.store = type("StoreStub", (), {
                "step": lambda *_args, **_kwargs: None})()
            preset = {"post_format": "reels", "delete_bg_used": 1}
            runner._preset_for = lambda _job: preset

            def fail_during_prepare(*_args, **_kwargs):
                partial.write_bytes(b"partial render")
                runner._track_temp_copy(partial)
                self.assertTrue(runner._reserve_publication_asset(
                    asset, "фон"))
                raise RuntimeError("simulated stop during render")

            runner._prepare = fail_during_prepare
            with self.assertRaisesRegex(RuntimeError, "simulated stop"):
                runner._post_one(
                    object(), {"id": 1, "username": "offline"},
                    {"id": 2, "filename": "source.mp4", "path": str(source)},
                    jid=3, idx=1, total=1, kind="api", job={"id": 3})

            self.assertFalse(partial.exists())
            self.assertTrue(asset.exists())
            self.assertFalse(runner._ctx_get("_asset_scope_active"))
            self.assertIsNone(runner._ctx_get("_render_asset_context"))
            released = _reserve_shared_asset(asset)
            self.assertTrue(released)
            self.assertEqual(_release_shared_asset(asset), (False, ""))
            self.assertTrue(asset.exists())

    def test_reserved_assets_are_not_deleted_until_the_last_user_releases(self):
        with tempfile.TemporaryDirectory(prefix="kraken-asset-reservation-") as tmp:
            asset = Path(tmp) / "shared.png"
            asset.write_bytes(b"shared")
            first = _reserve_shared_asset(asset)
            second = _reserve_shared_asset(asset)
            self.assertTrue(first)
            self.assertEqual(first, second)

            deleted, error = _release_shared_asset(asset, delete=True)
            self.assertFalse(deleted)
            self.assertEqual(error, "")
            self.assertTrue(asset.exists())
            # Once a successful publisher queues deletion, no new publication
            # may acquire a reference to the one-shot source.
            self.assertEqual(_reserve_shared_asset(asset), "")

            deleted, error = _release_shared_asset(asset)
            self.assertTrue(deleted)
            self.assertEqual(error, "")
            self.assertFalse(asset.exists())

    def test_visual_audio_and_container_graphs(self):
        graph, mode, inputs = dq.build_visual_filter(
            random.Random(17), w=320, h=568,
            bg_image="background.png", overlay_file="overlay.png",
            opts={"bg_on": 1, "overlay_on": 1, "overlay_opacity": 25,
                  "overlay_scale": 100, "overlay_pos": "center",
                  "rotate": 1, "speed": 1, "color": 1, "noise": 1,
                  "rgbshift": 1})

        match = re.search(r"rotate=([0-9.]+):fillcolor=black", graph)
        self.assertIsNotNone(match, graph)
        angle_deg = math.degrees(float(match.group(1)))
        self.assertGreaterEqual(angle_deg, 0.35)
        self.assertLessEqual(angle_deg, 0.75)
        self.assertIn("scale=iw*1.04:ih*1.04,crop=320:568:x=", graph)
        self.assertIn("y='(ih-568)/2", graph)
        self.assertRegex(graph, r"noise=alls=[234]:allf=t\+u")
        self.assertRegex(graph, r"rgbashift=rh=-?[12]:bh=-?[12]")
        self.assertIn("eq=brightness=", graph)
        self.assertIn("colorchannelmixer=aa=0.250", graph)
        self.assertIn("overlay=", graph)
        self.assertIn("shortest=1", graph)
        speed_match = re.search(r"setpts=PTS\*([0-9.]+)", graph)
        self.assertIsNotNone(speed_match, graph)
        pts_factor = float(speed_match.group(1))
        actual_speed = 1.0 / pts_factor
        self.assertGreaterEqual(actual_speed, 0.98)
        self.assertLessEqual(actual_speed, 1.02)
        self.assertAlmostEqual(inputs["speed"], actual_speed, places=5)
        self.assertEqual(inputs["bg"], 1)
        self.assertEqual(inputs["overlay"], 2)
        self.assertTrue(mode.endswith("x"))

        audio = dq.build_audio_filter(random.Random(23), 1.02,
                                      sample_rate=48000)
        self.assertRegex(audio, r"\[0:a\]asetrate=4[7-8][0-9]{3},aresample=48000")
        self.assertIn("atempo=1.020000", audio)
        self.assertIn("anoisesrc=c=pink:r=48000:a=0.001", audio)
        audio_resampled = dq.build_audio_filter(
            random.Random(23), 0.98, sample_rate=48000,
            output_sample_rate=44100)
        self.assertRegex(audio_resampled,
                         r"asetrate=4[7-8][0-9]{3},aresample=44100")
        self.assertIn("atempo=0.980000", audio_resampled)
        self.assertIn("amix=inputs=2:duration=first", audio)
        self.assertIn("normalize=0", audio)
        self.assertEqual(audio.count("atempo="), 2)

        container = dq.build_container_args(
            random.Random(4), with_audio=True, date="2026-01-01T00:00:00Z",
            opts={"meta": 1}, audio_sample_rate=48000,
            audio_bitrate_kbps=160)
        self.assertIn("-map_metadata", container)
        self.assertEqual(container[container.index("-map_metadata") + 1], "-1")
        self.assertIn("-map_chapters", container)
        self.assertEqual(container[container.index("-map_chapters") + 1], "-1")
        self.assertIn("+faststart+use_metadata_tags", container)
        self.assertIn("-c:a", container)
        self.assertEqual(container[container.index("-c:a") + 1], "aac")
        self.assertEqual(container[container.index("-ar") + 1], "48000")

        no_metadata = dq.build_container_args(
            random.Random(4), with_audio=False, opts={"meta": 0})
        self.assertNotIn("-map_metadata", no_metadata)
        self.assertNotIn("-map_chapters", no_metadata)
        self.assertIn("+faststart", no_metadata)

    def _probe(self, media_path: Path) -> dict | str:
        ffprobe = shutil.which("ffprobe")
        if not ffprobe:
            candidate = Path(dq.ffmpeg_path()).with_name("ffprobe")
            if candidate.is_file():
                ffprobe = str(candidate)
        if ffprobe:
            result = subprocess.run(
                [ffprobe, "-v", "error", "-show_entries",
                 "format=duration:format_tags:stream=codec_type,codec_name,width,height,sample_rate,duration:stream_tags",
                 "-of", "json", str(media_path)],
                **no_console_kwargs(capture_output=True, text=True, check=True))
            return json.loads(result.stdout)
        # This sandbox's FFmpeg build has no ffprobe companion. `ffmpeg -i`
        # prints the input format/stream metadata (and exits 1 without output).
        result = subprocess.run(
            [dq.ffmpeg_path(), "-hide_banner", "-i", str(media_path)],
            **no_console_kwargs(capture_output=True, text=True, check=False))
        return result.stderr

    def _assert_probe(self, info: dict | str, *, width: int, height: int,
                      duration_min: float, duration_max: float,
                      audio: bool) -> None:
        if isinstance(info, dict):
            encoded = json.dumps(info, ensure_ascii=False)
            streams = info.get("streams", [])
            video = next(s for s in streams if s.get("codec_type") == "video")
            self.assertEqual((video["width"], video["height"]),
                             (width, height))
            duration = float(info.get("format", {}).get("duration") or 0)
            self.assertGreaterEqual(duration, duration_min)
            self.assertLessEqual(duration, duration_max)
            if audio:
                astream = next(s for s in streams
                               if s.get("codec_type") == "audio")
                self.assertEqual(astream.get("codec_name"), "aac")
                self.assertIn(str(astream.get("sample_rate")),
                              ("44100", "48000"))
        else:
            encoded = info
            self.assertRegex(info, rf"{width}x{height}")
            match = re.search(r"Duration: (\d+):(\d+):(\d+(?:\.\d+)?)", info)
            self.assertIsNotNone(match, info)
            duration = int(match.group(1)) * 3600 + int(match.group(2)) * 60 \
                + float(match.group(3))
            self.assertGreaterEqual(duration, duration_min)
            self.assertLessEqual(duration, duration_max)
            if audio:
                self.assertRegex(info.lower(), r"audio: aac")
        self.assertNotIn("LEGACY_TITLE", encoded)
        self.assertNotIn("legacy-source-tag", encoded)
        self.assertNotIn("Lavf", encoded)

    def _stream_duration(self, media_path: Path, selector: str) -> float:
        result = subprocess.run(
            [dq.ffmpeg_path(), "-hide_banner", "-i", str(media_path),
             "-map", selector, "-c", "copy", "-f", "null", "-",
             "-progress", "pipe:1", "-nostats"],
            **no_console_kwargs(capture_output=True, text=True, check=True))
        times = re.findall(r"^out_time=(\d+):(\d+):(\d+(?:\.\d+)?)$",
                           result.stdout, re.MULTILINE)
        self.assertTrue(times, result.stdout)
        hours, minutes, seconds = times[-1]
        return int(hours) * 3600 + int(minutes) * 60 + float(seconds)

    def test_real_ffmpeg_render_metadata_audio_and_looped_video_overlay(self):
        ffmpeg = dq.ffmpeg_path()
        if not ffmpeg:
            self.skipTest("FFmpeg is not installed")
        with tempfile.TemporaryDirectory(prefix="kraken-pipeline-layers-") as tmp:
            root = Path(tmp)
            src, bg, overlay = root / "source.mp4", root / "background.png", root / "overlay.png"
            rendered = root / "rendered.mp4"
            made = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc2=s=320x568:r=24:d=2",
                 "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=2",
                 "-map", "0:v:0", "-map", "1:a:0", "-c:v", "libx264",
                 "-pix_fmt", "yuv420p", "-c:a", "aac",
                 "-metadata", "title=LEGACY_TITLE",
                 "-metadata", "comment=legacy-source-tag", "-shortest", str(src)],
                **no_console_kwargs(capture_output=True, text=True))
            if made.returncode:
                self.skipTest(f"FFmpeg test inputs could not be generated: {made.stderr[-400:]}")
            self.assertEqual(dq.probe_streams(src)["audio_sample_rate"], 48000)
            Image.new("RGB", (320, 568), (24, 32, 48)).save(bg)
            badge = Image.new("RGBA", (120, 120), (0, 0, 0, 0))
            ImageDraw.Draw(badge).ellipse((8, 8, 112, 112),
                                          fill=(255, 20, 20, 230))
            badge.save(overlay)

            result = dq.process(
                src, rendered, bg_image=bg, overlay_file=overlay,
                opts={"meta": 1, "noise": 1, "color": 1,
                      "rgbshift": 1, "rotate": 1, "speed": 1,
                      "audio_on": 1, "bg_on": 1, "bg_scale": 90,
                      "overlay_on": 1, "overlay_opacity": 25,
                      "overlay_scale": 35, "overlay_pos": "center"},
                seed=7)
            self.assertTrue(result["ok"])
            self.assertTrue(result["used_bg"])
            self.assertTrue(result["used_overlay"])
            self.assertIn("RGB-сдвиг", result["layers"])
            self.assertGreaterEqual(result["speed"], 0.98)
            self.assertLessEqual(result["speed"], 1.02)
            self._assert_probe(self._probe(rendered), width=320, height=568,
                               duration_min=1.8, duration_max=2.1,
                               audio=True)
            video_duration = self._stream_duration(rendered, "0:v:0")
            audio_duration = self._stream_duration(rendered, "0:a:0")
            self.assertLessEqual(abs(video_duration - audio_duration), 0.1)

            # A 0.25 s video overlay must loop and not truncate the 2 s base.
            short_overlay, looped = root / "short-overlay.mp4", root / "looped.mp4"
            made_overlay = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "color=c=red:s=80x80:r=12:d=0.25",
                 "-c:v", "libx264", "-pix_fmt", "yuv420p", str(short_overlay)],
                **no_console_kwargs(capture_output=True, text=True))
            if made_overlay.returncode:
                self.skipTest("FFmpeg could not generate the short overlay video")
            loop_result = dq.process(
                src, looped, overlay_file=short_overlay,
                opts={"meta": 1, "noise": 0, "color": 0,
                      "rgbshift": 0, "rotate": 0, "speed": 0,
                      "audio_on": 0, "bg_on": 0, "overlay_on": 1,
                      "overlay_opacity": 25, "overlay_scale": 25,
                      "overlay_pos": "center"},
                seed=8)
            self.assertTrue(loop_result["used_overlay"])
            self._assert_probe(self._probe(looped), width=320, height=568,
                               duration_min=1.9, duration_max=2.1,
                               audio=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
