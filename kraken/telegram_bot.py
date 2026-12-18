"""Telegram: уведомления + команды для статистики и управления."""
from __future__ import annotations

import logging
import threading
import time

import requests

log = logging.getLogger("igauto.telegram")


def _trace_http_call(method, url, request_callable, *, headers=None,
                     params=None, data=None, json_body=None, redact_values=()):
    """Record task-context HTTP exchange without serializing request values."""
    try:
        from . import http_log
    except ImportError:  # pragma: no cover - normal package always has it
        return request_callable()
    return http_log.trace_requests_call(
        method, url, request_callable, headers=headers, params=params,
        data=data, json_body=json_body, redact_values=redact_values)


HELP = """🤖 *Управление заливом*

/stats — полный отчёт
/short — короткая сводка
/accounts — состояние аккаунтов
/top — топ креативов
/errors — последние ошибки
/collect — собрать статистику сейчас
/pause — остановить залив
/resume — запустить залив
/help — эта справка"""


class TelegramNotifier:
    def __init__(self, token: str, chat_id: str, enabled: bool = True):
        self.token = token.strip()
        self.chat_id = str(chat_id).strip()
        self.enabled = bool(enabled and self.token and self.chat_id)
        self.api = f"https://api.telegram.org/bot{self.token}" if self.token else ""

    def send(self, text: str, markdown: bool = True) -> bool:
        if not self.enabled:
            return False
        payload = {"chat_id": self.chat_id, "text": text[:4000],
                   "disable_web_page_preview": True}
        if markdown:
            payload["parse_mode"] = "Markdown"
        url = f"{self.api}/sendMessage"
        redactions = (self.token, self.chat_id, text)
        try:
            r = _trace_http_call(
                "POST", url,
                lambda: requests.post(url, json=payload, timeout=20),
                json_body=payload, redact_values=redactions)
            if r.status_code != 200 and markdown:
                payload.pop("parse_mode", None)
                r = _trace_http_call(
                    "POST", url,
                    lambda: requests.post(url, json=payload, timeout=20),
                    json_body=payload, redact_values=redactions)
            return r.status_code == 200
        except Exception as exc:  # noqa: BLE001
            log.warning("telegram send: %s", exc)
            return False

    def test(self) -> dict:
        if not self.token:
            return {"ok": False, "error": "токен не задан"}
        try:
            r = requests.get(f"{self.api}/getMe", timeout=15)
            data = r.json()
            if not data.get("ok"):
                return {"ok": False, "error": str(data)}
            bot = data["result"]
            sent = self.send("✅ Бот подключён к автозаливу", markdown=False)
            return {"ok": sent, "bot": bot.get("username"),
                    "error": "" if sent else "не удалось отправить в chat_id"}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)[:200]}


# Сколько ждём завершения long-poll при остановке опросчика.
STOP_JOIN_TIMEOUT = 8.0


class TelegramPoller:
    """Long-polling команд. Работает в отдельном потоке."""

    def __init__(self, notifier: TelegramNotifier, store, collector, runner):
        self.n = notifier
        self.store = store
        self.collector = collector
        self.runner = runner
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._offset = 0
        # сериализует start()/stop(): два одновременных перезапуска
        # не должны поднять два опросчика
        self._lock = threading.Lock()

    def start(self) -> None:
        """
        Запускает опрос Telegram.

        Защита от второго потока: при быстром stop() → start() прежний
        поток ещё жив (он сидит в long-poll getUpdates до 25 секунд), а
        `self._thread` уже обнулён. Без ожидания получалось ДВА
        одновременных опросчика на одном offset — они отбирали друг у
        друга обновления, и команды в боте «пропадали».

        Если старый поток ещё жив, сначала дожидаемся его.
        """
        if not self.n.enabled:
            return
        old = self._thread
        if old is not None and old.is_alive():
            if not self._stop.is_set():
                # опрос уже идёт и его НЕ просили останавливать —
                # просто ничего не делаем (иначе висели бы 8 секунд
                # на каждом лишнем вызове start())
                return
            # поток останавливают прямо сейчас — даём ему доиграть,
            # иначе получим два опросчика на одном offset
            old.join(timeout=STOP_JOIN_TIMEOUT)
            if old.is_alive():
                log.warning("telegram poller: прежний поток ещё жив — "
                            "второй не запускаю")
                return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, daemon=True,
                name="telegram-poller")
            self._thread.start()
        log.info("telegram poller запущен")

    def stop(self) -> None:
        """
        Останавливает опрос и ДОЖИДАЕТСЯ завершения потока.

        `_stop.set()` только просит цикл выйти: поток сидит в
        requests.get(..., timeout=35) и увидит флаг лишь после таймаута.
        Раньше здесь стояло `self._thread = None`, то есть ссылка на живой
        поток просто терялась — при следующем start() поднимался второй,
        и оба писали в getUpdates с одним offset.
        """
        self._stop.set()
        t = self._thread
        self._thread = None
        if t is not None and t.is_alive():
            t.join(timeout=STOP_JOIN_TIMEOUT)
            if t.is_alive():
                log.warning("telegram poller: поток не завершился за %.0f с "
                            "(long-poll), оставлен умирать сам",
                            STOP_JOIN_TIMEOUT)
            else:
                log.info("telegram poller остановлен")

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                r = requests.get(
                    f"{self.n.api}/getUpdates",
                    params={"offset": self._offset + 1, "timeout": 25},
                    timeout=35,
                )
                for upd in r.json().get("result", []):
                    self._offset = upd["update_id"]
                    msg = upd.get("message") or {}
                    if str(msg.get("chat", {}).get("id")) != self.n.chat_id:
                        continue
                    self._handle(msg.get("text", "").strip())
            except Exception as exc:  # noqa: BLE001
                log.debug("poller: %s", exc)
                time.sleep(5)

    def _handle(self, text: str) -> None:
        cmd = text.split()[0].lower() if text else ""
        if cmd in ("/start", "/help"):
            self.n.send(HELP)
        elif cmd == "/stats":
            self.n.send(self.collector.text_report())
        elif cmd == "/short":
            self.n.send(self.collector.short_report(), markdown=False)
        elif cmd == "/accounts":
            lines = ["*Аккаунты:*"]
            for a in self.store.accounts():
                icon = {"ok": "🟢", "cooldown": "🟡", "error": "🔴",
                        "ban": "🔴", "banned": "🔴", "suspended": "🔴",
                        "challenge": "🟠", "checkpoint": "🟠",
                        "new": "⚪"}.get(a["status"], "⚪")
                lines.append(
                    f"{icon} `{a['username']}` — {a['status']}\n"
                    f"   прокси: {a.get('proxy_ip') or '—'} | "
                    f"подписчиков: {a['followers']}"
                )
            self.n.send("\n".join(lines))
        elif cmd == "/top":
            top = self.store.top_media(5)
            if not top:
                self.n.send("Пока нет данных", markdown=False)
                return
            lines = ["🔥 *Топ:*"]
            for i, m in enumerate(top, 1):
                lines.append(f"{i}. {m['account_name']} — 👁 {m['views']} "
                             f"❤️ {m['likes']} /reel/{m['media_code']}")
            self.n.send("\n".join(lines))
        elif cmd == "/errors":
            evs = [e for e in self.store.events(50)
                   if e["level"] in ("error", "warning")][:10]
            if not evs:
                self.n.send("Ошибок нет", markdown=False)
                return
            self.n.send("\n".join(
                f"⚠️ {e['account_name'] or 'система'}: {e['message'][:150]}"
                for e in evs), markdown=False)
        elif cmd == "/collect":
            self.n.send("Собираю статистику...", markdown=False)
            threading.Thread(target=self._collect, daemon=True).start()
        elif cmd == "/pause":
            self.store.set_setting("running", "0")
            self.n.send("⏸ Залив остановлен", markdown=False)
        elif cmd == "/resume":
            self.store.set_setting("running", "1")
            self.n.send("▶️ Залив запущен", markdown=False)

    def _collect(self) -> None:
        try:
            self.collector.collect_all()
            self.n.send(self.collector.text_report())
        except Exception as exc:  # noqa: BLE001
            self.n.send(f"Ошибка сбора: {exc}", markdown=False)
