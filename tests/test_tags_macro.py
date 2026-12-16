"""
Автотест пункта 3: {tags} заполняется из загруженного файла тегов —
и в предпросмотре, и в реальной подписи залива.

Запуск: python3 tests/test_tags_macro.py
"""
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken import captions, tagbank          # noqa: E402
from kraken.store import Store                # noqa: E402
from kraken.worker import Runner              # noqa: E402

RESULT = []


def say(text: str) -> None:
    print(text)
    RESULT.append(text)


TAGS_TEXT = """#путешествия #россия #москва #город #жизнь #отдых
#море #пляж #солнце #лето #отпуск #travel
#фотография #красота #стиль #мода #тренд
"""


def main() -> int:
    checks = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond), detail))
        mark = "OK  " if cond else "ПРОВАЛ"
        say(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""))

    say("=" * 74)
    say("ПУНКТ 3: макрос {tags} из загруженных хэштегов")
    say("=" * 74)

    # ---------- 1. макрос не стирается раньше времени ----------
    rendered = captions.render("Привет {username}! {tags}", account="acc",
                               use_spintax=False)
    check("{tags} доживает до tagbank (не стирается в macros)",
          "{tags}" in rendered, rendered)
    check("{phrase} тоже сохраняется",
          "{phrase}" in captions.render("x {phrase} y", use_spintax=False))

    # ---------- 2. разбор файла ----------
    with tempfile.TemporaryDirectory() as td:
        tagfile = Path(td) / "hashtags.txt"
        tagfile.write_text(TAGS_TEXT, encoding="utf-8")

        parsed = tagbank.read_tags_file(tagfile)
        check("файл тегов читается", len(parsed) == 17, f"{len(parsed)} тегов")
        check("у каждого тега есть #",
              all(t.startswith("#") for t in parsed), parsed[0] if parsed else "")

        # файл без решёток: «москва, город»
        plain = Path(td) / "plain.txt"
        plain.write_text("москва, город\nжизнь\n", encoding="utf-8")
        got = tagbank.read_tags_file(plain)
        check("файл без '#' тоже даёт теги",
              got == ["#москва", "#город", "#жизнь"], str(got))

        # ---------- 3. база: пресет + банк тегов ----------
        db = Path(td) / "t.db"
        st = Store(str(db))
        pid = st.add_preset("тест тегов",
                            caption="Смотри что нашёл {username}!\n\n{tags}")
        st.add_tagsets(tagbank.parse(TAGS_TEXT, group="tags"),
                       replace=False, group="tags", preset_id=pid)
        pr = st.preset(pid)

        pool, src = tagbank.preset_tag_pool(st, pr)
        check("пул собирается из банка пресета", len(pool) == 17,
              f"{len(pool)} тегов · {src or 'источник не указан'}")
        check("источник подписан (не молчит)", bool(src), src)

        # ---------- 4. количество тегов 4–6 ----------
        counts = []
        for _ in range(40):
            line = tagbank.caption_tags(pr["caption"], pool)
            counts.append(len(line.split()))
        check("тегов на подпись: 4–6",
              min(counts) >= 4 and max(counts) <= 6,
              f"min={min(counts)} max={max(counts)}")
        check("все теги с префиксом #",
              all(t.startswith("#")
                  for _ in range(10)
                  for t in tagbank.caption_tags(pr["caption"], pool).split()))

        # ---------- 5. реальная подпись залива ----------
        r = Runner.__new__(Runner)
        r.store = st
        acc = {"id": 1, "username": "acc", "name": "acc", "hashtags": ""}
        caption = captions.render(pr["caption"], account="acc",
                                  use_spintax=False)
        out = r._apply_tags(caption, acc, st.settings(), pr)
        tags_in = re.findall(r"#[\w\u0400-\u04FF]+", out)
        check("залив: {tags} заменён тегами", "{tags}" not in out, out[:70])
        check("залив: тегов 4–6", 4 <= len(tags_in) <= 6,
              f"{len(tags_in)}: {' '.join(tags_in)}")
        check("залив: подпись не пустая и не обрезана",
              len(out) > 20 and "@acc" in out, out[:70])

        # ---------- 6. пустой пул — честное предупреждение ----------
        pid2 = st.add_preset("без тегов", caption="текст {tags}")
        pr2 = st.preset(pid2)
        logs = []
        st.log = lambda aid, lvl, text: logs.append((lvl, text))
        out2 = r._apply_tags(captions.render(pr2["caption"], use_spintax=False),
                             acc, st.settings(), pr2)
        warned = any(lvl == "warn" and "пул пуст" in text for lvl, text in logs)
        check("пустой пул → warn в лог, а не тишина", warned,
              logs[0][1][:60] if logs else "лог пуст")

    total = len(checks)
    passed = sum(1 for _, ok, _ in checks if ok)
    say("")
    say("-" * 74)
    say(f"ИТОГ: {passed}/{total} проверок пройдено")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
