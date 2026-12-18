from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

from kraken import api, media
from kraken.process import no_console_kwargs


class PreviewFormSourceTests(unittest.TestCase):
    def test_video_preview_payload_comes_from_live_form_controls(self):
        html_path = Path(__file__).resolve().parents[1] / "web" / "index.html"
        html = html_path.read_text(encoding="utf-8")
        start = html.index("async function prTestSample(id){")
        end = html.index("\nasync function prPickFolder", start)
        function = html[start:end]
        control_fields = (
            "video_folder", "uniq_on", "uniq_meta", "uniq_noise", "uniq_color",
            "uniq_rgbshift", "uniq_rotate", "uniq_speed", "uniq_audio",
            "bg_folder", "bg_on", "bg_scale", "bg_blur", "bg_dark",
            "overlay_on", "overlay_folder", "overlay_scale", "overlay_opacity",
            "overlay_pos", "overlay_x", "overlay_y",
        )
        for field in control_fields:
            with self.subTest(field=field):
                self.assertIn(f'data-pr-preview-field="{field}"', html)
        body = function.split("const body = {", 1)[1].split("};", 1)[0]
        for field in (
                "source", "uniq_on", "uniq_mode", "uniq_meta", "uniq_noise",
                "uniq_color", "uniq_rgbshift", "uniq_rotate", "uniq_speed",
                "uniq_audio", "bg_folder", "bg_on", "bg_scale", "bg_blur",
                "bg_dark", "overlay_on", "overlay_folder", "overlay_scale",
                "overlay_opacity", "overlay_pos", "overlay_x", "overlay_y"):
            with self.subTest(payload_field=field):
                self.assertIn(f"{field}: current.{field}", body)
        self.assertLess(function.index("const current ="),
                        function.index("await prClosePreview(true)"))
        self.assertNotIn("source: p.video_folder", function)


class FFprobeReportTests(unittest.TestCase):
    def test_report_parses_exact_stream_fields_and_container_tags(self):
        payload = {
            "format": {
                "format_name": "mov,mp4,m4a,3gp,3g2,mj2",
                "duration": "2.000041", "size": "123456",
                "bit_rate": "493800", "tags": {"comment": "source note"},
            },
            "streams": [
                {"index": 0, "codec_type": "video", "codec_name": "h264",
                 "profile": "High", "width": 320, "height": 568,
                 "pix_fmt": "yuv420p", "avg_frame_rate": "24000/1001",
                 "r_frame_rate": "24/1", "duration": "2.000000",
                 "bit_rate": "390000", "nb_frames": "48"},
                {"index": 1, "codec_type": "audio", "codec_name": "aac",
                 "profile": "LC", "sample_rate": "48000", "channels": 2,
                 "channel_layout": "stereo", "duration": "2.000041",
                 "bit_rate": "96000"},
            ],
        }
        result = SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clip.mp4"
            path.write_bytes(b"placeholder")
            with patch.object(media, "_ffprobe_path", return_value="ffprobe"), \
                    patch.object(media.subprocess, "run", return_value=result) as run:
                report = media.ffprobe_report(path)

        self.assertEqual(report["container_duration_exact"], "2.000041")
        self.assertEqual(report["video"]["fps_ratio"], "24000/1001")
        self.assertAlmostEqual(report["video"]["fps"], 24000 / 1001)
        self.assertEqual(report["video"]["bitrate_bps"], 390000)
        self.assertEqual(report["audio"]["sample_rate_hz"], 48000)
        self.assertEqual(report["audio"]["bitrate_bps"], 96000)
        self.assertEqual(report["format_tags"], {"comment": "source note"})
        self.assertEqual(len(report["streams"]), 2)
        self.assertIn("-show_streams", run.call_args.args[0])

    def test_missing_ffprobe_is_reported_instead_of_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clip.mp4"
            path.write_bytes(b"placeholder")
            with patch.object(media, "_ffprobe_path", return_value=""):
                with self.assertRaisesRegex(media.MediaError, "ffprobe не найден"):
                    media.ffprobe_report(path)

    def test_tag_comparison_distinguishes_removed_rewritten_and_retained(self):
        before = {"format_tags": {
            "title": "old title", "make": "Apple", "major_brand": "isom",
            "custom": "must be removed",
        }}
        after = {"format_tags": {
            "make": "Apple", "major_brand": "isom", "encoder": "Lavf",
        }}
        report = api._preview_metadata_report(
            before, after, metadata_rewrite=True)
        self.assertTrue(report["clean"])
        self.assertEqual({row["key"] for row in report["removed"]},
                         {"title", "custom"})
        self.assertEqual({row["key"] for row in report["regenerated"]},
                         {"make", "major_brand"})

        unchanged = api._preview_metadata_report(
            before, after, metadata_rewrite=False)
        self.assertFalse(unchanged["clean"])
        self.assertEqual({row["key"] for row in unchanged["retained"]}, {"make"})

    def test_av_sync_and_black_border_report_use_measured_data(self):
        before = {"file": "source.mp4", "format_tags": {},
                  "video": {"duration_seconds": 2.0}}
        after = {"file": "result.mp4", "format_tags": {},
                 "container_duration_seconds": 2.0,
                 "video": {"duration_seconds": 2.0, "width": 320, "height": 568},
                 "audio": {"duration_seconds": 1.96}}
        with patch.object(media, "ffprobe_report", side_effect=[before, after]), \
                patch.object(media, "detect_black_borders", return_value={
                    "status": "not_detected", "method": "cropdetect", "samples": [{}, {}, {}]
                }) as detect:
            report = api._preview_technical_report(
                Path("source.mp4"), Path("result.mp4"), metadata_rewrite=True)
        self.assertTrue(report["available"])
        self.assertAlmostEqual(report["av_sync"]["delta_seconds"], 0.04)
        self.assertTrue(report["av_sync"]["ok"])
        self.assertEqual(report["black_borders"]["status"], "not_detected")
        detect.assert_called_once_with(Path("result.mp4"), duration=2.0,
                                       width=320, height=568, samples=3)


@unittest.skipUnless(media.ffmpeg_path(), "FFmpeg is not installed")
class FFmpegPreviewIntegrationTests(unittest.TestCase):
    def test_synthetic_capability_check_executes_filters_and_encoder(self):
        ffprobe = media._ffprobe_path()
        result = api._ffmpeg_self_test(media.ffmpeg_path(), ffprobe)
        self.assertEqual(result["filters"]["status"], "ok",
                         result["filters"].get("detail"))
        expected = (
            "testsrc2", "sine", "noise", "eq", "rotate", "scale/crop",
            "rgbashift", "unsharp", "gblur", "overlay", "atempo",
            "anoisesrc", "libx264",
        )
        for token in expected:
            with self.subTest(token=token):
                self.assertIn(token, result["filters"]["detail"])
        if ffprobe:
            self.assertEqual(result["metadata"]["status"], "ok",
                             result["metadata"].get("detail"))
        else:
            self.assertEqual(result["metadata"]["status"], "skipped")

    def test_preview_uses_random_video_and_closes_sample_file(self):
        ffmpeg = media.ffmpeg_path()
        with tempfile.TemporaryDirectory(prefix="kraken-preview-test-") as raw:
            root = Path(raw)
            source_dir = root / "sources"
            source_dir.mkdir()
            source_a, source_b = source_dir / "a.mp4", source_dir / "b.mov"
            generated = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc2=s=320x568:r=24:d=2",
                 "-c:v", "libx264", "-preset", "ultrafast",
                 "-pix_fmt", "yuv420p", "-an", str(source_a)],
                **no_console_kwargs(capture_output=True, text=True))
            if generated.returncode:
                self.skipTest(generated.stderr[-300:])
            shutil.copy2(source_a, source_b)
            temp_dir = root / "preview-temp"
            preset = {
                "id": 987, "show_in_grid": 1, "uniq_on": 1,
                "uniq_mode": "builtin", "uniq_meta": 0, "uniq_noise": 0,
                "uniq_color": 0, "uniq_rgbshift": 0, "uniq_rotate": 0,
                "uniq_speed": 0, "uniq_audio": 0, "bg_folder": "",
                "bg_on": 0, "overlay_folder": "", "overlay_on": 0,
                "video_folder": str(source_dir),
            }
            body = api.PreviewIn(
                preset_id=987, kind="video", source=f'"{source_dir}"',
                uniq_on=1, uniq_meta=0,
                uniq_noise=0, uniq_color=0, uniq_rgbshift=0, uniq_rotate=0,
                uniq_speed=0, uniq_audio=0, bg_on=0, overlay_on=0)
            with patch.object(api, "TMP_DIR", temp_dir), \
                    patch.object(api.store, "preset", return_value=preset), \
                    patch.object(api.store, "log"), \
                    patch.object(api.random, "choice", return_value=source_b) as choose:
                response = asyncio.run(api.preset_preview(body))
                choose.assert_called_once()
                self.assertEqual(response["source"], source_b.name)
                if media._ffprobe_path():
                    self.assertTrue(response["technical_report"]["available"],
                                    response["technical_report"])
                    self.assertEqual(response["technical_report"]["after"]["file"],
                                     response["output"])
                else:
                    self.assertFalse(response["technical_report"]["available"])
                    self.assertIn("ffprobe", response["technical_report"]["error"])
                self.assertEqual(response["bg"], "")
                self.assertEqual(response["overlay"], "")
                self.assertIn("ffmpeg", response["detail"]["command_display"].lower())
                sample_path = Path(response["path"])
                self.assertTrue(sample_path.is_file())
                file_response = api.preset_preview_video(response["preview_id"])
                self.assertEqual(Path(file_response.path), sample_path)
                self.assertEqual(file_response.media_type, "video/mp4")
                range_response = TestClient(api.app).get(
                    response["video_url"], headers={"Range": "bytes=0-10"})
                self.assertEqual(range_response.status_code, 206)
                self.assertEqual(len(range_response.content), 11)
                self.assertEqual(range_response.headers["content-type"], "video/mp4")
                self.assertEqual(range_response.headers.get("accept-ranges"), "bytes")
                self.assertNotIn("content-disposition", range_response.headers)
                closed = api.preset_preview_close(response["preview_id"])
                self.assertTrue(closed["deleted"])
                self.assertFalse(sample_path.exists())

    def test_empty_form_source_overrides_saved_preset_folder(self):
        with tempfile.TemporaryDirectory(prefix="kraken-empty-preview-path-") as raw:
            root = Path(raw)
            source_dir = root / "saved-videos"
            source_dir.mkdir()
            (source_dir / "saved.mp4").write_bytes(b"a saved video")
            preset = {"id": 987, "show_in_grid": 1,
                      "video_folder": str(source_dir), "uniq_on": 0}
            body = api.PreviewIn(preset_id=987, kind="video", source="",
                                 uniq_on=0)
            with patch.object(api, "TMP_DIR", root / "tmp"), \
                    patch.object(api.store, "preset", return_value=preset), \
                    patch.object(api.store, "log"):
                with self.assertRaises(HTTPException) as raised:
                    asyncio.run(api.preset_preview(body))
            self.assertEqual(raised.exception.status_code, 400)
            self.assertIn("в папке с видео нет", raised.exception.detail)

    def test_capability_check_reports_missing_ffprobe_independently(self):
        with patch.object(media, "ffmpeg_path", return_value="/usr/bin/ffmpeg"), \
                patch.object(media, "_ffprobe_path", return_value=""), \
                patch.object(api, "_ffmpeg_self_test", return_value={
                    "filters": {"status": "ok", "detail": "filters pass"},
                    "metadata": {"status": "skipped", "detail": "ffprobe missing"},
                }), \
                patch.object(api.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout="ffmpeg version test\n", stderr="")):
            result = api.uniq_check()
        statuses = {check["id"]: check["status"] for check in result["checks"]}
        self.assertEqual(statuses["ffmpeg"], "ok")
        self.assertEqual(statuses["ffprobe"], "failed")
        self.assertEqual(statuses["filters"], "ok")
        self.assertEqual(statuses["metadata"], "skipped")
        self.assertFalse(result["ok"])

    def test_cropdetect_distinguishes_full_frame_from_letterbox(self):
        ffmpeg = media.ffmpeg_path()
        with tempfile.TemporaryDirectory(prefix="kraken-border-test-") as raw:
            root = Path(raw)
            full, letterbox = root / "full.mp4", root / "letterbox.mp4"
            full_result = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc2=s=320x568:r=24:d=1",
                 "-c:v", "libx264", "-preset", "ultrafast",
                 "-pix_fmt", "yuv420p", str(full)],
                **no_console_kwargs(capture_output=True, text=True))
            bars_result = subprocess.run(
                [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
                 "-f", "lavfi", "-i", "testsrc2=s=320x180:r=24:d=1",
                 "-vf", "pad=320:568:0:194:black", "-c:v", "libx264",
                 "-preset", "ultrafast", "-pix_fmt", "yuv420p", str(letterbox)],
                **no_console_kwargs(capture_output=True, text=True))
            if full_result.returncode or bars_result.returncode:
                self.skipTest((full_result.stderr or bars_result.stderr)[-300:])
            for path, expected in ((full, "not_detected"),
                                   (letterbox, "detected")):
                probed = media.probe(path)
                result = media.detect_black_borders(
                    path, duration=probed.duration,
                    width=probed.width, height=probed.height, samples=3)
                with self.subTest(file=path.name):
                    self.assertEqual(result["status"], expected, result)


if __name__ == "__main__":
    unittest.main()
