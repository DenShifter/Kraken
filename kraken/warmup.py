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
    def __init__(self, client, settings: dict | None = None, on_step=None):
        self.cl = client
        self.settings = settings or {}
        self.on_step = on_step
        self.stats = {"feed": 0, "stories": 0, "reels": 0,
                      "likes": 0, "comments": 0}
        self.next_max_id = ""
        self.successful_requests = 0
        self.failures = []

    def _say(self, text: str, level: str = "info") -> None:
        if self.on_step:
            self.on_step(text, "warmup", level)
        else:
            log.log(logging.WARNING if level == "warn" else logging.INFO, text)

    def _url(self, endpoint: str, version: str = "v1") -> str:
        return f"https://i.instagram.com/api/{version}/{endpoint.lstrip('/')}"

    def _response_json(self, response) -> dict:
        tls.sync_session_headers(self.cl, response)
        try:
            value = response.json()
            return value if isinstance(value, dict) else {}
        except Exception:
            return {}

    def _log_response(self, method: str, endpoint: str, response, data: dict) -> None:
        status = int(getattr(response, "status_code", 0) or 0)
        count = self._count_items(data)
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
        try:
            response = self.cl.private.get(self._url(endpoint), params=params or {})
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
        `cl.private.post(data=dict)`: тело уходило обычной формой, без
        signed_body, и Instagram отвечал 403 login_required — исключение
        глоталось, и в логе задания не оставалось ни строки.
        """
        payload = dict(data or {})
        uuids = getattr(self.cl, "_kraken_ios_uuids", {}) or {}
        payload.setdefault("_uuid", uuids.get("uuid", getattr(self.cl, "uuid", "")))
        payload.setdefault("device_id", uuids.get("device_id", ""))
        payload.setdefault("phone_id", uuids.get("phone_id", ""))
        if not json_body and hasattr(self.cl, "_form"):
            try:
                result = self.cl._form(endpoint, payload)
                self.successful_requests += 1
                self._log_response("POST", endpoint, None, result)
                return result
            except Exception as exc:
                raise classify_exception(exc) from exc
        headers = {"Content-Type": "application/json" if json_body else
                   "application/x-www-form-urlencoded; charset=UTF-8"}
        try:
            response = self.cl.private.post(
                self._url(endpoint, version),
                data=(json.dumps(payload) if json_body else payload),
                headers=headers)
        except Exception as exc:
            raise classify_exception(exc) from exc
        self.successful_requests += 1 if response.status_code < 400 else 0
        result = self._response_json(response)
        self._log_response("POST", endpoint, response, result)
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

    def _pause(self, lo: float, hi: float):
        end = time.time() + random.uniform(float(lo), float(hi))
        while time.time() < end:
            should_stop = getattr(self, "should_stop", None)
            if callable(should_stop) and should_stop():
                raise EngineError("прогрев остановлен пользователем",
                                  ErrorKind.UNKNOWN, retryable=False,
                                  short="прогрев остановлен")
            time.sleep(min(0.5, max(0.05, end - time.time())))

    def run(self, mode: str = "startup") -> dict:
        mode = mode or "startup"
        if mode == "inter_post":
            raise EngineError("межроликовый прогрев отключён: сессия уже подготовлена",
                              ErrorKind.UNKNOWN, retryable=False,
                              short="межроликовый прогрев отключён")
        want = int(self.settings.get("warmup_posts_max", 4) or 4)
        # Лента Reels — ТОЛЬКО нативный POST /api/v1/clips/discover/.
        # Раньше сюда добавлялись GET feed/reels_tray/ и
        # discover/topical_explore/: это веб-маршруты, в нативной схеме они
        # отвечают ClientNotFoundError, и «прогрев» проходил в основном на
        # отказных запросах. Теперь остался ровно тот маршрут, который
        # работает у приложения.
        # Старт прогрева — в лог задания всегда: без этой строки тумблер
        # «прогрев» выглядел включённым, но в логе не было ни одного шага.
        self._say(f"warmup: старт · лента Reels (clips/discover) · "
                  f"лимит {want}", "info")
        clips = self._post_form("clips/discover/", {"seen_reels": json.dumps([]),
            "container_module": "clips_viewer_clips_tab"})
        self.stats["feed"] += self._count_items(clips)
        if mode != "feed":
            items = clips.get("items") or clips.get("sections") or []
            for item in items[:want]:
                media = item.get("media") or item.get("media_or_ad") or item
                pk = media.get("pk") or media.get("id")
                if not pk:
                    continue
                self._pause(1.2, 2.4) if random.random() < .2 else self._pause(
                    self.settings.get("warmup_view_min", 5), self.settings.get("warmup_view_max", 14))
                if random.random() < .3:
                    self._get(f"media/{pk}/comments/", {"can_support_threading": "true", "permalink_enabled": "false"})
                    self.stats["comments"] += 1
                like_media_id = str(self.settings.get("media_id") or pk)
                if (self.settings.get("warmup_like_enabled", False)
                        and self.settings.get("media_id")
                        and random.random() < float(self.settings.get("warmup_like", 50)) / 100):
                    self._post_form(f"media/{like_media_id}/like/",
                                    {"media_id": like_media_id})
                    self.stats["likes"] += 1
                self.stats["reels"] += 1
        actions = self.stats["feed"] + self.stats["stories"] + self.stats["reels"]
        if actions <= 0:
            self._say("warmup: прогрев не выполнен — Instagram не вернул ни "
                      "одного рилса (ни одного действия)", "warn")
            raise EngineError(
                "нативный iOS-прогрев не выполнен: Instagram не вернул ни одного действия",
                ErrorKind.UNKNOWN, retryable=True,
                short="прогрев не пройден")
        # Итог — числом: сколько рилсов получено и сколько просмотрено.
        self._say(f"warmup: готово · получено рилсов {self.stats['feed']}, "
                  f"просмотрено {self.stats['reels']}, "
                  f"лайков {self.stats['likes']}", "info")
        result = dict(self.stats)
        result["ok"] = True
        return result
