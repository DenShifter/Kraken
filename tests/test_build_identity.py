"""Tests for source/build identity stamps included in job start logs."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import build_identity  # noqa: E402
from kraken.version import __version__  # noqa: E402

_BUILD_SPEC = importlib.util.spec_from_file_location(
    "kraken_build_windows", ROOT / "build" / "build_windows.py")
build_windows = importlib.util.module_from_spec(_BUILD_SPEC)
assert _BUILD_SPEC and _BUILD_SPEC.loader
_BUILD_SPEC.loader.exec_module(build_windows)


class BuildIdentityTests(unittest.TestCase):
    def test_copy_identity_includes_revision_tree_and_utc_job_timestamp(self):
        started = datetime(2026, 12, 5, 14, 15, 50, tzinfo=timezone.utc)
        with patch.object(build_identity, "_git_info",
                          return_value=("abc123def456", "dirty")), \
                patch.object(build_identity, "_embedded_info", return_value={
                    "git_hash": "embedded-old",
                    "tree_state": "clean",
                    "built_at": "2026-12-01T09:00:00Z",
                    "version": "9.9.9",
                }):
            line = build_identity.copy_identity_line(
                started_at=started, repo_root=Path("/not-a-git-checkout"))

        self.assertIn("git=abc123def456", line)
        self.assertIn("tree=dirty", line)
        self.assertIn("built_at=2026-12-01T09:00:00Z", line)
        self.assertIn("job_started_at=2026-12-05T14:15:50Z", line)
        self.assertIn("KRAKEN 9.9.9", line)

    def test_windows_build_writes_embeddable_git_identity_stamp(self):
        with tempfile.TemporaryDirectory(prefix="kraken-build-info-") as td:
            with patch.object(build_windows, "DIST", Path(td)), \
                    patch.object(build_windows, "_now_iso",
                                 return_value="2026-12-05T14:15:50Z"), \
                    patch.object(build_windows.subprocess, "run", side_effect=[
                        SimpleNamespace(returncode=0, stdout="abc123def456789\n"),
                        SimpleNamespace(returncode=0, stdout=" M kraken/tls.py\n"),
                    ]):
                output = build_windows.write_build_info("2.1.30")

            metadata = json.loads(output.read_text(encoding="utf-8"))

        self.assertEqual(metadata, {
            "git_hash": "abc123def456",
            "tree_state": "dirty",
            "built_at": "2026-12-05T14:15:50Z",
            "version": "2.1.30",
        })

    def test_main_pyinstaller_spec_bundles_build_identity_metadata(self):
        spec = (ROOT / "build" / "pyinstaller" / "kraken.spec").read_text(
            encoding="utf-8")
        self.assertIn("kraken_build_info.json", spec)
        self.assertIn("datas.append((BUILD_INFO, \".\"))", spec)

    def test_frozen_runtime_reads_metadata_from_pyinstaller_internal_dir(self):
        metadata = {
            "git_hash": "frozen123456",
            "tree_state": "clean",
            "built_at": "2026-12-05T14:15:50Z",
            "version": "2.1.30",
        }
        with tempfile.TemporaryDirectory(prefix="kraken-frozen-info-") as td:
            Path(td, "kraken_build_info.json").write_text(
                json.dumps(metadata), encoding="utf-8")
            with patch.object(build_identity.sys, "_MEIPASS", td,
                              create=True), \
                    patch.object(build_identity, "_git_info",
                                 return_value=("", "")):
                line = build_identity.copy_identity_line(
                    started_at=datetime(2026, 12, 5, tzinfo=timezone.utc),
                    repo_root=Path(td) / "source-without-git")

        self.assertIn("git=frozen123456", line)
        self.assertIn("tree=clean", line)
        self.assertIn("built_at=2026-12-05T14:15:50Z", line)
        self.assertIn("KRAKEN 2.1.30", line)

    def test_source_runtime_has_a_safe_fallback_when_build_metadata_is_missing(self):
        with patch.object(build_identity, "_git_info",
                          return_value=("123456789abc", "clean")), \
                patch.object(build_identity, "_embedded_info", return_value={}):
            line = build_identity.copy_identity_line(
                started_at=datetime(2026, 12, 5, tzinfo=timezone.utc),
                repo_root=Path("/not-a-git-checkout"))

        self.assertIn(f"KRAKEN {__version__}", line)
        self.assertIn("git=123456789abc", line)
        self.assertIn("tree=clean", line)
        self.assertIn("built_at=source/runtime", line)


if __name__ == "__main__":
    unittest.main()
