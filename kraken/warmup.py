"""Нативный iOS warmup поверх уже настроенного cl.private."""
from __future__ import annotations

import json
import logging
import random
import time
from typing import Any

from . import tls
from .engines.base import EngineError, ErrorKind, classify_exception

log = logging.getLogger("kraken.warmup")


class IosWarmupEngine:
    # Keep pagination bounded even when the endpoint repeats or malforms cursors.
    # The preset currently caps the requested Reel count at 50.
    DISCOVER_MAX_PAGES = 50
    MIN_SEEN_INTERVAL_SECONDS = 15.0
    _AD_FLAG_FIELDS = (
        "is_ad", "is_advertisement", "is_promoted", "is_sponsored",
        "promoted", "sponsored", "ad",
    )
    _AD_VALUE_FIELDS = (
        "ad_id", "ad_metadata", "ad_action", "ad_context",
        "ad_tracking_token", "sponsored_label",
    )
    _AD_BRANCH_FIELDS = frozenset({
        "ad", "ads", "advertisement", "advertisements",
        "promoted_content", "sponsored_content",
    })

    def __init__(self, client, settings: dict | None = None, on_step=None):
        self.cl = client
        self.settings = settings or {}
        self.on_step = on_step
        self.stats = {"feed": 0, "stories": 0, "reels": 0,
                      "seen": 0, "likes": 0, "comments": 0}
        self.next_max_id = ""
        self._last_seen_completed_at: float | None = None
        self.successful_requests = 0
        self.failures = []

    def _say(self, text: str, level: str = "info") -> None:
        if self.on_step:
            self.on_step(text, "warmup", level)
        else:
            log.log(logging.ERROR if level == "error" else
                    logging.WARNING if level == "warn" else logging.INFO, text)

    def _url(self, endpoint: str, version: str = "v1") -> str:
        base = getattr(self.cl, "BASE_URL", "https://i.instagram.com")
        return tls.build_native_api_url(base, endpoint, api_version=version)

    def _response_json(self, response) -> dict:
        tls.sync_session_headers(self.cl, response)
        try:
            value = response.json()
            return value if isinstance(value, dict) else {}
        except Exception:
            return {}

    def _log_response(self, method: str, endpoint: str, response, data: dict,
                      *, item_count: int | None = None) -> None:
        status = int(getattr(response, "status_code", 0) or 0)
        count = (self._count_items(data) if item_count is None
                 else max(0, int(item_count)))
        if response is None:
            # Ответа как объекта нет, но запрос прошёл через `_form`.
            self._say(f"warmup: {method} {endpoint} -> ok; items={count}")
            return
        if status >= 400 or not data:
            body = str(getattr(response, "text", "") or "")[:300]
            self._say(f"warmup: {method} {endpoint} -> {status or 'empty'}; "
                      f"items={count}; body={body}", "warn")
        else:
            self._say(f"warmup: {method} {endpoint} -> {status}; items={count}")

    def _response_item_count(self, endpoint: str, data: dict) -> int | None:
        """Use parsed/confirmed media counts for the two Reels endpoints."""
        normalized = str(endpoint or "").strip("/")
        if normalized == "clips/discover":
            return len(self._media_items(data))
        if normalized == "clips/write_seen_state":
            if not isinstance(data, dict):
                return 0
            return int(str(data.get("status") or "").lower() == "ok")
        return None

    def _mark_seen_request_complete(self, endpoint: str) -> None:
        if str(endpoint or "").strip("/") == "clips/write_seen_state":
            # Capture the response boundary, not the request start, using a
            # monotonic clock so wall-clock adjustments cannot shorten pacing.
            self._last_seen_completed_at = time.monotonic()

    @staticmethod
    def _count_items(value) -> int:
        if isinstance(value, list):
            return len(value)
        if not isinstance(value, dict):
            return 0
        total = 0
        for key in ("items", "feed_items", "sections", "sectional_items", "tray", "reels"):
            node = value.get(key)
            if isinstance(node, list):
                total += len(node)
        return total

    def _get(self, endpoint: str, params: dict | None = None) -> dict:
        request = getattr(self.cl, "request", None)
        if not callable(request):
            raise RuntimeError(
                "Native iOS warmup requires a client request() transport")
        try:
            response = request("GET", self._url(endpoint),
                               params=params or {})
        except Exception as exc:
            raise classify_exception(exc) from exc
        self.successful_requests += 1 if response.status_code < 400 else 0
        data = self._response_json(response)
        self._log_response("GET", endpoint, response, data)
        if response.status_code >= 400 or not data:
            self._soft_error("GET", endpoint, response.status_code)
        return data

    def _post_form(self, endpoint: str, data: dict | None = None,
                   *, version: str = "v1", json_body: bool = False) -> dict:
        """
        POST в нативный iOS Mobile API.

        Приоритет — исправленный iOS POST: `NativeIosClient._form()` ставит
        `Authorization: Bearer IGT:2:`, строгий
        `Content-Type: application/x-www-form-urlencoded; charset=UTF-8` и тело
        `signed_body=SIGNATURE.<json>`. Раньше здесь был прямой
        `private.post(data=dict)`: тело уходило обычной формой, без
        signed_body. NativeIosClient owns both form encoding and auth/cookie
        routing, so warmup mutations use its public `_form()` boundary.
        """
        payload = dict(data or {})
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
        except Exception:  # noqa: BLE001
            pass
        uuids = getattr(self.cl, "_kraken_ios_uuids", {}) or {}
        uid = str(getattr(self.cl, "user_id", "")
                  or uuids.get("ds_user_id", "")).strip()
        if uid:
            payload.setdefault("_uid", uid)
        payload.setdefault("_uuid", uuids.get("uuid", getattr(self.cl, "uuid", "")))
        payload.setdefault("device_id", uuids.get("device_id", ""))
        payload.setdefault("phone_id", uuids.get("phone_id", ""))
        if not json_body and hasattr(self.cl, "_form"):
            try:
                result = self.cl._form(endpoint, payload)
                self.successful_requests += 1
            except Exception as exc:
                raise classify_exception(exc) from exc
            finally:
                self._mark_seen_request_complete(endpoint)
            self._log_response(
                "POST", endpoint, None, result,
                item_count=self._response_item_count(endpoint, result))
            return result
        headers = {"Content-Type": "application/json" if json_body else
                   tls.FORM_CONTENT_TYPE}
        body = json.dumps(payload) if json_body else tls.encode_signed_form(payload)
        request = getattr(self.cl, "request", None)
        if not callable(request):
            raise RuntimeError(
                "Native iOS warmup requires a client request() transport")
        try:
            response = request("POST", self._url(endpoint, version),
                               data=body, headers=headers)
        except Exception as exc:
            raise classify_exception(exc) from exc
        finally:
            self._mark_seen_request_complete(endpoint)
        self.successful_requests += 1 if response.status_code < 400 else 0
        result = self._response_json(response)
        self._log_response(
            "POST", endpoint, response, result,
            item_count=self._response_item_count(endpoint, result))
        if response.status_code >= 400 or not result:
            self._soft_error("POST", endpoint, response.status_code)
        return result

    def _soft_error(self, method, endpoint, status):
        text = f"warmup: {method} {endpoint} → HTTP {status or 'empty'}"
        # Причину видно в логе задания ВСЕГДА, а не только при 401/403:
        # иначе «прогрев включён, а в логе ни строки» — ровно та жалоба,
        # из-за которой этот шаг и переделывается.
        self._say(text, "warn")
        if int(status or 0) in (401, 403):
            raise EngineError(text, ErrorKind.SESSION, retryable=True,
                              short="iOS-сессия отклонена")

    def _pause_until(self, deadline: float):
        while True:
            remaining = float(deadline) - time.monotonic()
            if remaining <= 0:
                return
            should_stop = getattr(self, "should_stop", None)
            if callable(should_stop) and should_stop():
                raise EngineError("прогрев остановлен пользователем",
                                  ErrorKind.UNKNOWN, retryable=False,
                                  short="прогрев остановлен")
            time.sleep(min(0.5, remaining))

    def _pause(self, lo: float, hi: float):
        duration = random.uniform(float(lo), float(hi))
        self._pause_until(time.monotonic() + duration)

    def _wait_for_next_seen(self, min_delay: float, max_delay: float):
        """Enforce at least 15 seconds between completed seen requests."""
        completed_at = self._last_seen_completed_at
        if completed_at is None:
            return
        lower = max(self.MIN_SEEN_INTERVAL_SECONDS, float(min_delay))
        upper = max(lower, float(max_delay))
        delay = random.uniform(lower, upper)
        self._pause_until(completed_at + delay)

    @staticmethod
    def _media_pk(media) -> str:
        if not isinstance(media, dict):
            return ""
        value = media.get("pk") or media.get("id") or media.get("media_id")
        return str(value or "").split("_")[0]

    @staticmethod
    def _ad_marker_is_set(value) -> bool:
        if isinstance(value, str):
            return value.strip().lower() not in {
                "", "0", "false", "no", "off", "none", "null"}
        return bool(value)

    @classmethod
    def _is_ad_media(cls, node) -> bool:
        """Recognize explicit ad/sponsored flags on a media or wrapper object."""
        if not isinstance(node, dict):
            return False
        if any(cls._ad_marker_is_set(node.get(key))
               for key in cls._AD_FLAG_FIELDS):
            return True
        return any(cls._ad_marker_is_set(node.get(key))
                   for key in cls._AD_VALUE_FIELDS)

    @classmethod
    def _media_items(cls, payload: dict) -> list[dict]:
        """Extract unique organic Reel media, excluding explicit ad subtrees."""
        out, seen = [], set()

        def add(media):
            pk = cls._media_pk(media)
            if pk and pk not in seen:
                seen.add(pk)
                out.append(media)

        def walk(node, depth=0):
            if depth > 10:
                return
            if isinstance(node, list):
                for value in node:
                    walk(value, depth + 1)
                return
            if not isinstance(node, dict) or cls._is_ad_media(node):
                return
            # `media_or_ad` and `media_with_ads` are response-shape names, not
            # proof that the enclosed media is an ad; inspect explicit markers.
            for key in ("media", "media_or_ad", "media_with_ads", "clip", "node"):
                child = node.get(key)
                if isinstance(child, dict) and not cls._is_ad_media(child):
                    add(child)
            pk = cls._media_pk(node)
            is_media = ("media_type" in node or "video_versions" in node
                        or "image_versions2" in node or "code" in node)
            if pk and is_media:
                add(node)
            for key, value in node.items():
                if str(key).strip().lower() in cls._AD_BRANCH_FIELDS:
                    continue
                if isinstance(value, (dict, list)):
                    walk(value, depth + 1)

        walk(payload)
        return out

    @staticmethod
    def _next_page_cursor(payload: dict) -> str:
        """Read the clips-discover cursor from its supported response shapes."""
        if not isinstance(payload, dict):
            return ""
        candidates = [payload.get("next_max_id"),
                      payload.get("next_page_cursor")]
        for key in ("paging_info", "pagination_info", "pagination", "paging"):
            page_info = payload.get(key)
            if isinstance(page_info, dict):
                candidates.extend((page_info.get("next_max_id"),
                                   page_info.get("max_id"),
                                   page_info.get("next_page_cursor")))
        candidates.append(payload.get("max_id"))
        for value in candidates:
            if value is None or isinstance(value, bool):
                continue
            cursor = str(value).strip()
            if cursor:
                return cursor
        return ""

    def _discover_media(self, base_payload: dict, target: int) -> list[dict]:
        """Fetch bounded clips-discover pages until enough unique IDs exist."""
        items: list[dict] = []
        seen_ids: set[str] = set()
        requested_cursors: set[str] = set()
        request_payload = dict(base_payload)
        self.next_max_id = ""
        max_pages = max(1, int(self.DISCOVER_MAX_PAGES))

        for page_number in range(1, max_pages + 1):
            page = self._post_form("clips/discover/", request_payload)
            page_items = self._media_items(page)
            if not page_items:
                self._say("warmup: clips/discover получил пустую страницу "
                          f"#{page_number}; пагинация остановлена", "warn")
                break

            for media in page_items:
                # Keep a second guard at the collection boundary so an ad can
                # never satisfy the organic target or reach seen/like actions.
                if self._is_ad_media(media):
                    continue
                media_id = self._media_pk(media)
                if media_id and media_id not in seen_ids:
                    seen_ids.add(media_id)
                    items.append(media)

            if len(items) >= target:
                break

            cursor = self._next_page_cursor(page)
            if not cursor:
                self.next_max_id = ""
                self._say("warmup: clips/discover не вернул next_max_id; "
                          "пагинация остановлена")
                break
            if cursor in requested_cursors:
                self._say("warmup: clips/discover повторил next_max_id="
                          f"{cursor}; пагинация остановлена", "warn")
                break

            self.next_max_id = cursor
            if page_number >= max_pages:
                self._say("warmup: clips/discover достиг лимита запросов "
                          f"({max_pages}); собрано уникальных медиа {len(items)}",
                          "warn")
                break

            requested_cursors.add(cursor)
            request_payload = dict(base_payload)
            # The endpoint returns next_max_id and accepts it as max_id.
            request_payload["max_id"] = cursor

        return items

    def _write_seen_state(self, media_id: str, position_ms: int) -> bool:
        now_ms = int(time.time() * 1000)
        progress = [{"media_id": str(media_id),
                     "position_ms": max(0, min(int(position_ms), 2**31 - 1)),
                     "updated_at_ms": now_ms}]
        result = self._post_form("clips/write_seen_state/", {
            "impressions": json.dumps([str(media_id)], separators=(",", ":")),
            "blend_impressions": "[]",
            "progress_impressions": json.dumps(progress, separators=(",", ":")),
        })
        ok = str(result.get("status") or "").lower() == "ok"
        if ok:
            self.stats["seen"] += 1
            self._say(f"warmup: write_seen_state подтверждён · media_id={media_id}")
        else:
            self._say("warmup: ошибка write_seen_state · "
                      f"media_id={media_id} · status={result.get('status') or 'empty'} "
                      f"· message={str(result.get('message') or '')[:120]}", "warn")
        return ok

    def run(self, mode: str = "startup") -> dict:
        mode = mode or "startup"
        if mode == "inter_post":
            raise EngineError("межроликовый прогрев отключён: сессия уже подготовлена",
                              ErrorKind.UNKNOWN, retryable=False,
                              short="межроликовый прогрев отключён")
        pmin = max(1, int(self.settings.get("warmup_posts_min", 3) or 1))
        pmax = max(pmin, int(self.settings.get("warmup_posts_max", 7) or pmin))
        vmin = max(1, int(self.settings.get("warmup_view_min", 4) or 1))
        vmax = max(vmin, int(self.settings.get("warmup_view_max", 10) or vmin))
        like_pct = max(0.0, min(100.0,
            float(self.settings.get("warmup_like", 50) or 0)))
        want = random.randint(pmin, pmax)
        self._say("warmup: старт · нативные Reels · POST "
                  "/api/v1/clips/discover/ · "
                  f"просмотры {pmin}..{pmax}, длительность {vmin}..{vmax}с, "
                  f"интервал seen не меньше "
                  f"{self.MIN_SEEN_INTERVAL_SECONDS:g}с, лайк {like_pct:g}%", "info")
        payload = {"container_module": "clips_viewer_clips_tab",
                   "seen_reels": "[]"}
        try:
            from .ios_upload import scrub_payload
            payload = scrub_payload(payload)
            items = self._discover_media(payload, want)
        except Exception as exc:  # noqa: BLE001
            self._say(f"warmup: ошибка POST clips/discover/: "
                      f"{type(exc).__name__}: {str(exc)[:180]}", "error")
            raise

        self.stats["feed"] = len(items)
        self._say(f"warmup: clips/discover уникальных media_id={len(items)} "
                  f"· items={len(items)}")
        if not items:
            self._say("warmup: clips/discover вернул 0 медиа — "
                      "ни один Reels не просмотрен", "error")
            raise EngineError(
                "нативный iOS-прогрев не выполнен: clips/discover вернул 0 медиа",
                ErrorKind.UNKNOWN, retryable=True,
                short="Reels прогрев не получил медиа")

        for media in items[:want]:
            if callable(getattr(self, "should_stop", None)) and self.should_stop():
                raise EngineError("прогрев остановлен пользователем",
                                  ErrorKind.UNKNOWN, retryable=False,
                                  short="прогрев остановлен")
            pk = self._media_pk(media)
            if not pk:
                continue
            seen_succeeded = False
            try:
                view_seconds = random.uniform(vmin, vmax)
                duration = float(media.get("video_duration") or
                                 media.get("duration") or 0)
                if duration > 0:
                    view_seconds = min(view_seconds, duration)
                self._pause(view_seconds, view_seconds)
                # Viewing time may be shortened for a short clip, but it must
                # never shorten the independently enforced response-to-request
                # interval for sequential write_seen_state calls.
                self._wait_for_next_seen(vmin, vmax)
                self.stats["reels"] += 1
                seen_succeeded = self._write_seen_state(
                    pk, int(view_seconds * 1000))
            except EngineError:
                raise
            except Exception as exc:  # noqa: BLE001
                self._say(f"warmup: ошибка просмотра/seen для {pk}: "
                          f"{type(exc).__name__}: {str(exc)[:140]}", "warn")

            if like_pct and random.random() * 100 < like_pct:
                try:
                    if seen_succeeded:
                        self._pause(2.0, 5.0)
                    result = self._post_form(f"media/{pk}/like/",
                                             {"media_id": pk})
                    if str(result.get("status") or "").lower() == "ok":
                        self.stats["likes"] += 1
                        self._say(f"warmup: лайк Reels подтверждён · {pk}")
                    else:
                        self._say(f"warmup: ошибка лайка Reels {pk} · "
                                  f"status={result.get('status') or 'empty'} "
                                  f"· message={str(result.get('message') or '')[:120]}",
                                  "warn")
                except Exception as exc:  # noqa: BLE001
                    self._say(f"warmup: ошибка лайка Reels {pk}: "
                              f"{type(exc).__name__}: {str(exc)[:140]}", "warn")

        if self.stats["reels"] <= 0:
            self._say("warmup: 0 пригодных Reels для просмотра", "error")
            raise EngineError("нативный iOS-прогрев: 0 пригодных Reels",
                              ErrorKind.UNKNOWN, retryable=True,
                              short="нет Reels для просмотра")
        self._say(f"warmup: готово · получено Reels {self.stats['feed']}, "
                  f"просмотрено {self.stats['reels']}, "
                  f"write_seen_state {self.stats['seen']}, "
                  f"лайков {self.stats['likes']}", "info")
        result = dict(self.stats)
        result["ok"] = True
        return result
