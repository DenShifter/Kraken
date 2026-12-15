"""
Автотест пункта 4: прогрев feed на iOS-клиенте реально считает
просмотры и лайки, а причины пустого ответа попадают в лог.

Запуск: python3 tests/test_ios_warmup.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken.engines.api_engine import ApiEngine   # noqa: E402
from kraken.engines.base import EngineError, ErrorKind  # noqa: E402

RESULT = []


def say(text: str) -> None:
    print(text)
    RESULT.append(text)


# --- ответы, как их отдаёт нативный iOS Mobile API ---
FEED_ITEMS = {
    "status": "ok",
    "num_results": 4,
    "feed_items": [
        {"media_or_ad": {"pk": "1001", "media_type": 1, "code": "Caaa"}},
        {"media_or_ad": {"pk": "1002", "media_type": 2, "code": "Cbbb"}},
        {"media_or_ad": {"pk": "1003", "media_type": 1, "code": "Cccc"}},
        {"media_or_ad": {"pk": "1004", "media_type": 1, "code": "Cddd"}},
    ],
}
ITEMS = {
    "status": "ok",
    "items": [{"media": {"pk": "2001", "media_type": 1, "code": "Ceee"}},
              {"media": {"pk": "2002", "media_type": 2, "code": "Cfff"}}],
}
EXPLORE = {
    "status": "ok",
    "sectional_items": [
        {"layout_content": {"medias": [
            {"media": {"pk": "3001", "media_type": 1, "code": "Cggg"}},
            {"media": {"pk": "3002", "media_type": 1, "code": "Chhh"}},
        ]}},
    ],
}
EMPTY = {"status": "ok", "num_results": 0, "feed_items": []}
DENIED = {"status": "fail", "message": "checkpoint_required"}


class FakeEngine(ApiEngine):
    """Движок без сети: GET отдаёт заранее заданный ответ."""

    def __init__(self, responses, likes_ok=True):  # noqa: D107
        self._responses = list(responses)
        self._likes_ok = likes_ok
        self._steps = []
        self._liked = []
        self.account_name = "ios_test"
        # platform — property поверх self.account["platform"], не присваиваем
        self.settings = {}
        self.warmup = True
        self._warmed = False
        self.cl = _FakeClient(self._liked, likes_ok)
        self.account = {"platform": "ios"}

    def step(self, text, stage="", level="info"):
        self._steps.append((level, text))

    def _ios_native_get(self, endpoint, params=None, *, label=""):
        if not self._responses:
            return {}
        return self._responses.pop(0)

    def _ios_native_post(self, endpoint, payload, *, label=""):
        # Лента Reels (clips/discover/) — POST; тест отдаёт те же заранее
        # заданные ответы, что и для GET.
        if not self._responses:
            return {}
        return self._responses.pop(0)


class _FakeClient:
    def __init__(self, liked, ok=True):
        self._liked = liked
        self._ok = ok

    def media_like(self, pk):
        if not self._ok:
            raise RuntimeError("like blocked")
        self._liked.append(str(pk))


def main() -> int:
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        mark = "OK  " if cond else "ПРОВАЛ"
        say(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""))

    say("=" * 74)
    say("ПУНКТ 4: прогрев feed на iOS")
    say("=" * 74)

    # ---------- 1. рекурсивное извлечение media из всех форматов ----------
    formats = {
        "feed_items[].media_or_ad": (FEED_ITEMS, 4),
        "items[].media": (ITEMS, 2),
        "sectional_items[].mentions": (EXPLORE, 2),
        "пустой ответ": (EMPTY, 0),
    }
    for name, (payload, want) in formats.items():
        out = []
        ApiEngine._extract_media(payload, out)
        check(f"извлечение media: {name}", len(out) == want,
              f"{len(out)} из {want}")

    # медиа вложены глубже, чем на один уровень
    deep = {"sectional_items": [{"layout_content": {"medias": [
        {"media": {"pk": "4001", "media_type": 1}}]}}]}
    out = []
    ApiEngine._extract_media(deep, out)
    check("вложенность >1 уровня разбирается", len(out) == 1,
          ApiEngine._media_pk(out[0]) if out else "пусто")

    # ---------- 2. прогрев реально считает просмотры и лайки ----------
    eng = FakeEngine([FEED_ITEMS], likes_ok=True)
    cfg = {"warmup_source": "feed", "warmup_posts_min": 4,
           "warmup_posts_max": 4, "warmup_view_min": 0.001,
           "warmup_view_max": 0.002, "warmup_like": 100}
    eng._warm_session(cfg)

    summary = [t for lvl, t in eng._steps if "просмотрено" in t]
    check("прогрев посчитал просмотры", bool(summary), summary[-1] if summary else "нет строки")
    if summary:
        m = re.search(r"просмотрено (\d+), лайков (\d+)", summary[-1])
        watched = int(m.group(1)) if m else 0
        liked = int(m.group(2)) if m else 0
        check("просмотрено > 0 (было 0)", watched > 0, f"просмотрено {watched}")
        check("лайков > 0 при шансе 100%", liked > 0, f"лайков {liked}")
        check("просмотрено = числу постов в ленте", watched == 4, str(watched))
    check("лайки ушли в клиент", len(eng._liked) > 0, str(eng._liked))

    # ---------- 3. пустой ответ — причина в логе, а не «0» ----------
    eng2 = FakeEngine([EMPTY, EMPTY, EMPTY, EMPTY], likes_ok=True)
    eng2._warm_session(cfg)
    warns = [t for lvl, t in eng2._steps if lvl == "warn"]
    check("пустой ответ → warn с причиной", len(warns) > 0,
          warns[0][:70] if warns else "нет warn")
    check("пустой ответ → итог с пометкой, что не получено",
          any("не получено" in t or "ни один эндпоинт" in t
              for _, t in eng2._steps),
          next((t for _, t in eng2._steps if "не получено" in t
                or "ни один" in t), "нет"))

    # ---------- 4. checkpoint не глотается и не уходит в fallback ----------
    eng3 = FakeEngine([DENIED, DENIED, DENIED, DENIED])
    try:
        eng3._warm_session(cfg)
    except EngineError as exc:
        check("checkpoint_required → CHALLENGE и прогрев остановлен",
              exc.kind == ErrorKind.CHALLENGE, str(exc))
    else:
        check("checkpoint_required → CHALLENGE и прогрев остановлен", False,
              "исключение challenge не проброшено")
    check("после checkpoint нет fallback-запросов",
          len(eng3._responses) == 3,
          f"осталось ответов: {len(eng3._responses)}")

    # ---------- 5. ошибка лайка не глотается ----------
    eng4 = FakeEngine([FEED_ITEMS], likes_ok=False)
    eng4._warm_session(cfg)
    check("ошибка лайка → warn",
          any("лайк" in t and "не прошёл" in t for lvl, t in eng4._steps),
          next((t for lvl, t in eng4._steps if "не прошёл" in t), "нет"))

    # ---------- 6. нет Android-подписи в нативном запросе ----------
    src = (ROOT / "kraken" / "engines" / "api_engine.py").read_text(encoding="utf-8")
    m = re.search(r"def _ios_native_get.*?(?=\n    def )", src, re.S)
    body = m.group(0) if m else ""
    check("нативный запрос идёт через GET (with_signature=False)",
          "with_signature=False" in body)
    # Проверяем ИМЕННО КОД, без комментариев: слова phone_id и
    # bloks_versioning_id упомянуты в пояснении, зачем мы отказываемся от
    # instagrapi-подписи, но в самом запросе их нет.
    # отрезаем докстроку функции (между первой и второй тройной кавычкой)
    code_body = body
    q = chr(34) * 3
    if q in code_body:
        first = code_body.index(q)
        second = code_body.index(q, first + 3)
        code_body = code_body[:first] + code_body[second + 3:]
    code_lines = []
    for line in code_body.split("\n"):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "#" in line:                      # хвостовой комментарий
            line = line.split("#", 1)[0]
        code_lines.append(line)
    code_text = "\n".join(code_lines)
    check("в коде запроса нет android-полей",
          all(k not in code_text for k in ("phone_id", "bloks_versioning_id",
                                           "_csrftoken")),
          "phone_id / _csrftoken не отправляются")

    check("прогрев зовёт iOS-ветку для ios-аккаунта",
          "_warm_medias_ios" in src)

    total = len(checks)
    passed = sum(1 for _, ok, _ in checks if ok)
    say("")
    say("-" * 74)
    say(f"ИТОГ: {passed}/{total} проверок пройдено")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
