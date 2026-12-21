"""Regression tests for sequential native Reels warmup pagination and pacing."""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken.warmup import IosWarmupEngine  # noqa: E402


def media_page(media_ids, *, next_max_id=None, nested_cursor=False,
               duration=None):
    items = []
    for media_id in media_ids:
        media = {"pk": f"{media_id}_code", "media_type": 2}
        if duration is not None:
            media["video_duration"] = duration
        items.append({"media": media})
    page = {"status": "ok", "items": items}
    if next_max_id is not None:
        if nested_cursor:
            page["paging_info"] = {"max_id": next_max_id}
        else:
            page["next_max_id"] = next_max_id
    return page


class FakeClock:
    def __init__(self, now=100.0):
        self.now = float(now)

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += float(seconds)


class FakeNativeClient:
    BASE_URL = "https://i.instagram.com"

    def __init__(self, pages, *, seen_statuses=None, clock=None,
                 request_seconds=0.0):
        self.user_id = "123456"
        self.uuid = "test-device"
        self._kraken_ios_uuids = {
            "ds_user_id": self.user_id,
            "uuid": self.uuid,
            "device_id": "test-device",
            "phone_id": "test-phone",
        }
        self.pages = dict(pages)
        self.seen_statuses = list(seen_statuses or [])
        self.clock = clock
        self.request_seconds = float(request_seconds)
        self.discover_requests = []
        self.seen_ids = []
        self.likes = []
        self.events = []
        self.seen_starts = []
        self.seen_completions = []

    def _form(self, endpoint, payload):
        endpoint = str(endpoint).strip("/")
        if endpoint == "clips/discover":
            request = dict(payload)
            self.discover_requests.append(request)
            cursor = str(request.get("max_id") or "")
            return self.pages.get(cursor, {"status": "ok", "items": []})
        if endpoint == "clips/write_seen_state":
            self.seen_ids.extend(json.loads(payload.get("impressions") or "[]"))
            media_id = str(json.loads(payload.get("impressions") or "[]")[0])
            self.events.append(("seen", media_id))
            if self.clock is not None:
                self.seen_starts.append(self.clock.now)
                self.clock.now += self.request_seconds
                self.seen_completions.append(self.clock.now)
            status = self.seen_statuses.pop(0) if self.seen_statuses else "ok"
            return {"status": status}
        if endpoint.startswith("media/") and endpoint.endswith("/like"):
            media_id = endpoint.split("/")[1]
            self.likes.append(media_id)
            self.events.append(("like", media_id))
            return {"status": "ok"}
        raise AssertionError(f"unexpected endpoint: {endpoint}")


def make_engine(client, *, posts_min=1, posts_max=1,
                view_min=1, view_max=1, logs=None):
    logs = logs if logs is not None else []
    engine = IosWarmupEngine(
        client,
        {"warmup_posts_min": posts_min,
         "warmup_posts_max": posts_max,
         "warmup_view_min": view_min,
         "warmup_view_max": view_max,
         "warmup_like": 0},
        lambda message, _stage, _level: logs.append(message),
    )
    return engine


class IosWarmupRegressionTests(unittest.TestCase):
    def test_media_items_filters_explicit_ads_without_dropping_organic_wrappers(self):
        payload = {"items": [
            {"media_or_ad": {"pk": "901_ad", "media_type": 2,
                              "is_ad": True}},
            {"media_with_ads": {
                "pk": "902_ad", "media_type": 2,
                "ad_metadata": {"ad_id": "ad-902"}}},
            {"is_sponsored": "true",
             "media": {"pk": "903_ad", "media_type": 2}},
            {"media": {"pk": "904_organic", "media_type": 2}},
            {"media_or_ad": {"pk": "905_organic", "media_type": 2,
                              "is_ad": "false"}},
            {"media_with_ads": {
                "media": {"pk": "906_organic", "media_type": 2},
                "ads": [{"media": {"pk": "907_ad", "media_type": 2}}]}},
        ]}

        media = IosWarmupEngine._media_items(payload)

        self.assertEqual([IosWarmupEngine._media_pk(item) for item in media],
                         ["904", "905", "906"])

    def test_discovery_counts_and_warms_only_non_ad_reels(self):
        payload = {"status": "ok", "items": [
            {"media_or_ad": {"pk": "911_ad", "media_type": 2,
                              "is_ad": True}},
            {"media": {"pk": "912_organic", "media_type": 2}},
            {"media_with_ads": {
                "pk": "913_ad", "media_type": 2,
                "ad_metadata": {"ad_id": "ad-913"}}},
            {"media": {"pk": "914_organic", "media_type": 2}},
        ]}
        client = FakeNativeClient({"": payload})
        engine = make_engine(client, posts_min=2, posts_max=2,
                             view_min=1, view_max=1)
        engine.settings["warmup_like"] = 100
        engine._pause = lambda _lo, _hi: None
        engine._pause_until = lambda _deadline: None

        with patch("kraken.warmup.random.randint", return_value=2), \
                patch("kraken.warmup.random.random", return_value=0.0):
            result = engine.run()

        self.assertEqual(result["feed"], 2)
        self.assertEqual(result["reels"], 2)
        self.assertEqual(result["seen"], 2)
        self.assertEqual(result["likes"], 2)
        self.assertEqual(client.seen_ids, ["912", "914"])
        self.assertEqual(client.likes, ["912", "914"])

    def test_discovery_paginates_by_max_id_to_the_random_unique_target(self):
        pages = {
            "": media_page([1, 2, 3, 4, 5, 6, 6], next_max_id="cursor-1"),
            "cursor-1": media_page([5, 6, 7, 8, 9, 10],
                                   next_max_id="cursor-2",
                                   nested_cursor=True),
            "cursor-2": media_page([11, 12, 13, 14, 15, 16],
                                   next_max_id="cursor-3"),
            "cursor-3": media_page([17, 18, 19, 20]),
        }
        client = FakeNativeClient(pages)
        logs = []
        engine = make_engine(client, posts_min=14, posts_max=18,
                             view_min=1, view_max=1, logs=logs)
        # Pin the random target to the lower bound of the requested range.
        engine._pause = lambda _lo, _hi: None
        engine._pause_until = lambda _deadline: None

        with patch("kraken.warmup.random.randint", return_value=14):
            result = engine.run()

        self.assertEqual([request.get("max_id", "")
                          for request in client.discover_requests],
                         ["", "cursor-1", "cursor-2"])
        self.assertEqual(result["reels"], 14)
        self.assertEqual(result["seen"], 14)
        self.assertEqual(result["feed"], 16)  # unique IDs across all pages
        self.assertEqual(client.seen_ids, [str(value) for value in range(1, 15)])
        self.assertTrue(any("clips/discover уникальных media_id=16" in line
                            for line in logs), logs)

    def test_logs_parsed_discovery_ids_and_only_confirmed_seen_ids(self):
        client = FakeNativeClient(
            {"": media_page([201, 201, 202])}, seen_statuses=["ok", "fail"])
        logs = []
        engine = make_engine(client, posts_min=2, posts_max=2,
                             view_min=1, view_max=1, logs=logs)
        engine._pause = lambda _lo, _hi: None
        engine._pause_until = lambda _deadline: None

        result = engine.run()

        self.assertEqual(result["feed"], 2)
        self.assertEqual(result["reels"], 2)
        self.assertEqual(result["seen"], 1)
        self.assertIn("warmup: POST clips/discover/ -> ok; items=2", logs)
        seen_logs = [line for line in logs
                     if "POST clips/write_seen_state/" in line]
        self.assertEqual(len(seen_logs), 2, logs)
        self.assertEqual([int(re.search(r"items=(\d+)", line).group(1))
                          for line in seen_logs], [1, 0])

    def test_seen_requests_enforce_15_second_minimum_even_for_short_reels(self):
        clock = FakeClock()
        client = FakeNativeClient(
            {"": media_page([301, 302], duration=0.05)},
            clock=clock, request_seconds=3.0)
        # The saved preset may ask for less than 15 seconds; pacing between
        # write_seen_state responses must still retain the hard minimum.
        engine = make_engine(client, posts_min=2, posts_max=2,
                             view_min=1, view_max=1)

        with patch("kraken.warmup.time.monotonic", side_effect=clock.monotonic), \
                patch("kraken.warmup.time.sleep", side_effect=clock.sleep):
            result = engine.run()

        self.assertEqual(result["seen"], 2)
        self.assertEqual(len(client.seen_starts), 2)
        completion_to_next_start = (
            client.seen_starts[1] - client.seen_completions[0])
        self.assertGreaterEqual(completion_to_next_start, 15.0 - 1e-6)
        self.assertAlmostEqual(completion_to_next_start, 15.0, delta=1e-6)

    def test_like_waits_two_to_five_seconds_only_after_successful_seen(self):
        for seen_status, expect_like_pause in (("ok", True), ("fail", False)):
            with self.subTest(seen_status=seen_status):
                client = FakeNativeClient(
                    {"": media_page([501])}, seen_statuses=[seen_status])
                engine = make_engine(
                    client, posts_min=1, posts_max=1,
                    view_min=1, view_max=1)
                engine.settings["warmup_like"] = 100
                engine._pause = lambda lo, hi: client.events.append(
                    ("pause", lo, hi))
                engine._pause_until = lambda _deadline: None

                with patch("kraken.warmup.random.randint", return_value=1), \
                        patch("kraken.warmup.random.random", return_value=0.0):
                    result = engine.run()

                self.assertEqual(result["likes"], 1)
                self.assertEqual(client.likes, ["501"])
                self.assertEqual(client.events[1], ("seen", "501"))
                if expect_like_pause:
                    self.assertEqual(client.events[2], ("pause", 2.0, 5.0))
                    self.assertEqual(client.events[3], ("like", "501"))
                else:
                    self.assertEqual(client.events[2], ("like", "501"))
                    self.assertEqual(len(client.events), 3)

    def test_discovery_stops_on_missing_repeated_empty_and_capped_pages(self):
        cases = [
            ("missing cursor", {"": media_page([401])}, 1, None),
            ("repeated cursor", {
                "": media_page([411], next_max_id="same"),
                "same": media_page([412], next_max_id="same"),
            }, 2, None),
            ("empty page", {
                "": media_page([421], next_max_id="next"),
                "next": media_page([], next_max_id="later"),
            }, 2, None),
            ("request cap", {
                "": media_page([431], next_max_id="page-2"),
                "page-2": media_page([432], next_max_id="page-3"),
                "page-3": media_page([433], next_max_id="page-4"),
            }, 2, 2),
        ]
        for label, pages, expected_requests, page_cap in cases:
            with self.subTest(label=label):
                client = FakeNativeClient(pages)
                engine = make_engine(client, posts_min=3, posts_max=3)
                engine._pause = lambda _lo, _hi: None
                engine._pause_until = lambda _deadline: None
                cap_patch = (patch.object(IosWarmupEngine, "DISCOVER_MAX_PAGES",
                                          page_cap)
                             if page_cap is not None else patch(
                                 "kraken.warmup.random.uniform",
                                 side_effect=lambda lo, _hi: lo))
                with patch("kraken.warmup.random.randint", return_value=3), cap_patch:
                    result = engine.run()
                self.assertEqual(len(client.discover_requests), expected_requests)
                self.assertGreater(result["reels"], 0)


if __name__ == "__main__":
    unittest.main()
