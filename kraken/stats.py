"""Сбор статистики по аккаунтам и постам."""
from __future__ import annotations

import logging
import time
from datetime import datetime
from pathlib import Path

from .engines import make_engine
from .store import Store

log = logging.getLogger("kraken.stats")


class StatsCollector:
    def __init__(self, store: Store, sessions_dir: Path):
        self.store = store
        self.sessions_dir = sessions_dir

    def _engine_for(self, account: dict):
        """Статистику тянем API-движком: он быстрее и не поднимает браузер."""
        settings = self.store.settings()
        return make_engine("api", account, self.sessions_dir,
                           account.get("proxy_dsn"), settings)

    def collect_account(self, account: dict, media_amount: int = 20,
                        reporter=None) -> dict:
        engine = self._engine_for(account)

        def step(msg, stage="stats", level="info"):
            if reporter:
                reporter(msg, stage, level)
        summary = {"followers": 0, "following": 0, "media_count": 0,
                   "total_likes": 0, "total_views": 0, "total_comments": 0,
                   "posts_24h": 0}
        try:
            step(f"статистика: вход в @{account['username']}", "stats")
            engine.login()
            step("статистика: читаю профиль", "stats")
            info = engine.account_info()
            summary.update({"followers": info.followers,
                            "following": info.following,
                            "media_count": info.media_count})
            self.store.update_account(account["id"], ig_user_id=info.user_id,
                                      followers=info.followers)

            # каким движком залит каждый пост
            engine_by_code = {
                j["media_code"]: (j.get("engine") or account.get("engine", ""))
                for j in self.store.jobs(limit=1000)
                if j.get("media_code") and j["account_id"] == account["id"]
            }

            step(f"статистика: тяну последние {media_amount} постов", "stats")
            medias = engine.user_medias(amount=media_amount)
            step(f"статистика: постов получено {len(medias)}", "stats")
            day_ago = time.time() - 86400
            for m in medias:
                m["engine"] = engine_by_code.get(m["code"], "")
                self.store.save_media_stats(account["id"], m["pk"], m)
                summary["total_likes"] += m["likes"]
                summary["total_comments"] += m["comments"]
                summary["total_views"] += m["views"] or m["plays"]
                if m["taken_at"] >= day_ago:
                    summary["posts_24h"] += 1

            self.store.save_account_stats(account["id"], summary)
            self.store.log(account["id"], "info",
                           f"статистика: {summary['followers']} подписчиков, "
                           f"{summary['total_views']} просмотров")
            step(f"статистика: {summary['followers']} подписчиков · "
                 f"{summary['total_views']} просмотров · "
                 f"{summary['posts_24h']} постов за 24ч", "stats")
            return summary
        except Exception as exc:  # noqa: BLE001
            self.store.log(account["id"], "error", f"статистика: {exc}")
            step(f"статистика не собрана: {str(exc)[:160]}", "stats", "error")
            raise
        finally:
            engine.close()

    def collect_all(self, media_amount: int = 20, reporter=None) -> dict:
        results = {}
        for acc in self.store.accounts(only_enabled=True):
            if reporter:
                reporter(f"статистика: {acc['username']}", "stats")
            try:
                results[acc["name"]] = self.collect_account(
                    acc, media_amount, reporter=reporter)
            except Exception as exc:  # noqa: BLE001
                results[acc["name"]] = {"error": str(exc)[:200]}
            time.sleep(2)
        if reporter:
            reporter("статистика собрана", "stats", "info")
        return results

    # ---------- A/B: какой движок даёт больше охвата ----------

    def engine_comparison(self) -> dict:
        """Сравнение охватов постов, залитых разными движками."""
        try:
            rows = self.store.engine_breakdown()
        except Exception as exc:  # noqa: BLE001
            log.warning("engine_breakdown: %s", exc)
            rows = []
        out = []
        for r in rows:
            posts = int(r["posts"] or 0)
            out.append({
                "engine": r["engine"], "posts": posts,
                "views": int(r["views"] or 0), "likes": int(r["likes"] or 0),
                "comments": int(r["comments"] or 0),
                "avg_views": round(float(r["avg_views"] or 0), 1),
                "avg_likes": round(float(r["avg_likes"] or 0), 1),
                "er": round((int(r["likes"] or 0) + int(r["comments"] or 0))
                            / max(1, int(r["views"] or 0)) * 100, 2),
            })
        try:
            timing = self.store.engine_speeds()
        except Exception as exc:  # noqa: BLE001
            log.warning("engine_speeds: %s", exc)
            timing = []
        speeds = {t["engine"]: round(float(t["avg_sec"] or 0), 1) for t in timing}
        for row in out:
            row["avg_upload_sec"] = speeds.get(row["engine"], 0)
        return {"by_engine": out, "speeds": speeds}

    # ---------- отчёты ----------

    def text_report(self) -> str:
        totals = self.store.stats_totals()
        rows = self.store.latest_account_stats()
        counts = self.store.counts()
        f = lambda n: f"{n:,}".replace(",", " ")

        lines = ["🐙 *KRAKEN · ОТЧЁТ*",
                 f"_{datetime.now().strftime('%d.%m.%Y %H:%M')}_", "",
                 f"👥 Подписчиков: *{f(totals['followers'])}*",
                 f"👁 Просмотров: *{f(totals['views'])}*",
                 f"❤️ Лайков: *{f(totals['likes'])}*",
                 f"💬 Комментов: *{f(totals['comments'])}*", "",
                 f"📤 Залито: *{counts['published']}* | "
                 f"очередь: {counts['pending']} | ошибок: {counts['failed']}",
                 "", "*По аккаунтам:*"]
        for r in rows:
            lines.append(f"\n▪️ `{r['username']}`\n"
                         f"   👥 {r['followers']} | 👁 {r['total_views']} | "
                         f"❤️ {r['total_likes']}\n"
                         f"   за сутки: {r['posts_24h']}")

        comp = self.engine_comparison()["by_engine"]
        if len(comp) > 1:
            lines.append("\n⚔️ *Движки:*\n")
            for c in comp:
                lines.append(f"`{c['engine']}` — {c['posts']} постов\n"
                             f"   ср. просмотры: {c['avg_views']} | "
                             f"ER: {c['er']}%\n"
                             f"   залив: {c['avg_upload_sec']}s")

        top = self.store.top_media(limit=3)
        if top:
            lines.append("\n🔥 *Топ:*")
            for i, m in enumerate(top, 1):
                lines.append(f"{i}. {m['account_name']} — 👁 {m['views']} "
                             f"❤️ {m['likes']} /reel/{m['media_code']}")
        return "\n".join(lines)

    def short_report(self) -> str:
        t = self.store.stats_totals()
        c = self.store.counts()
        return (f"🐙 👥 {t['followers']} | 👁 {t['views']} | ❤️ {t['likes']}\n"
                f"📤 {c['published']} | ⏳ {c['pending']} | ❌ {c['failed']}")
