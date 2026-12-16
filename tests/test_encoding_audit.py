from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from kraken.engines.api_engine import CHECKPOINT_MARKERS, _is_checkpoint
from kraken.store import Store

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SUFFIXES = {".py", ".html", ".htm", ".js", ".css"}
MOJIBAKE_PAIR = re.compile(r"[РС][\u0400-\u04ff]")


def _is_likely_cp1251_mojibake(line: str) -> bool:
    before = len(MOJIBAKE_PAIR.findall(line))
    if before < 4:
        return False
    try:
        repaired = line.encode("cp1251").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return False
    return len(MOJIBAKE_PAIR.findall(repaired)) < before


class EncodingAuditTests(unittest.TestCase):
    def test_source_tree_is_utf8_without_bom_or_cp1251_mojibake(self):
        skipped_dirs = {".git", ".venv", "venv", "node_modules", "__pycache__",
                        ".pytest_cache", "dist", "target"}
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(part in skipped_dirs for part in path.parts):
                continue
            data = path.read_bytes()
            if b"\x00" in data:
                continue  # binary asset, not a text file
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                self.assertNotIn(path.suffix.lower(), SOURCE_SUFFIXES,
                                 f"source file is not UTF-8: {path.relative_to(ROOT)}")
                continue
            self.assertNotIn(b"\xef\xbb\xbf", data,
                             f"UTF-8 BOM found in {path.relative_to(ROOT)}")
            if path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            for line_number, line in enumerate(text.splitlines(), 1):
                self.assertFalse(
                    _is_likely_cp1251_mojibake(line),
                    f"likely UTF-8/CP1251 mojibake at "
                    f"{path.relative_to(ROOT)}:{line_number}: {line!r}")

    def test_legacy_log_decoding_happens_only_when_reading(self):
        with tempfile.TemporaryDirectory(prefix="kraken-encoding-") as temp_dir:
            db_path = Path(temp_dir) / "legacy.db"
            store = Store(db_path)
            expected = "Устройство"
            legacy = expected.encode("utf-8").decode("cp1251")
            try:
                store.log(None, "info", legacy)
                stored = store.conn.execute(
                    "SELECT message FROM events ORDER BY id DESC LIMIT 1").fetchone()[0]
                self.assertEqual(stored, legacy)
                self.assertEqual(store.events(limit=1)[0]["message"], expected)

                ordinary = "РСФСР — обычный текст"
                store.log(None, "info", ordinary)
                self.assertEqual(store.events(limit=1)[0]["message"], ordinary)
            finally:
                store.close()

    def test_checkpoint_marker_is_clean_and_detected(self):
        self.assertIn("подтвердить вход", CHECKPOINT_MARKERS)
        self.assertTrue(_is_checkpoint("Instagram просит подтвердить вход"))
        api_source = (ROOT / "kraken" / "api.py").read_text(encoding="utf-8")
        self.assertNotIn("_repair_mojibake", api_source)


if __name__ == "__main__":
    unittest.main()
