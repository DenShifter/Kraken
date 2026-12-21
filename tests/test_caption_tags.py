"""Regression tests for caption/tag macro composition.

Checks text plus ``{tags}``, tags-only captions, automatic tag appending, and
removal of empty/disabled macros. Run directly with
``python tests/test_caption_tags.py`` or through ``pytest``.
"""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import captions  # noqa: E402
from kraken.store import Store  # noqa: E402
from kraken.worker import Runner  # noqa: E402


class CaptionTagsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="kraken-caption-tags-")
        self.store = Store(Path(self.tmp.name) / "state.db")
        self.runner = Runner.__new__(Runner)
        self.runner.store = self.store
        self.runner._tls = threading.local()
        self.account = {"id": 1, "username": "acc", "hashtags": ""}
        self.settings = dict(self.store.settings())

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _build(self, preset: dict, idx: int = 1) -> str:
        preset = dict(preset)
        preset["id"] = 0
        text = (preset.get("caption") or "") if preset.get("caption_on") else ""
        body = captions.render(text, account="acc", index=idx, filename="f",
                               use_spintax=False)
        return self.runner._apply_tags(
            body, self.account, self.settings, preset=preset)

    def test_caption_and_tag_macro_combinations_do_not_leave_raw_macros(self):
        cases = (
            ("текст + {tags}, пул из файла", {
                "caption_on": 1, "caption": "Смотри {tags}", "tags_on": 1,
                "tags_text": "#кот #пёс #дом #лес #сад #море",
            }),
            ("ТОЛЬКО теги (нет текста)", {
                "caption_on": 1, "caption": "", "tags_on": 1,
                "tags_text": "#кот #пёс #дом #лес #сад #море",
            }),
            ("текст без {tags}, теги дописываются", {
                "caption_on": 1, "caption": "Привет мир", "tags_on": 1,
                "tags_text": "#кот #пёс #дом",
            }),
            ("теги выключены, но {tags} в шаблоне", {
                "caption_on": 1, "caption": "Текст {tags} конец", "tags_on": 0,
            }),
            ("пул пуст, но {tags} в шаблоне", {
                "caption_on": 1, "caption": "Текст {tags} конец", "tags_on": 1,
            }),
        )
        for name, preset in cases:
            with self.subTest(case=name):
                output = self._build(preset)
                self.assertNotIn("{tags}", output)
                self.assertNotIn("{tagset}", output)
                self.assertTrue(output.strip())


if __name__ == "__main__":
    unittest.main()
