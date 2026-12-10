"""
«3 исходника → 20 постов»: раскладка пачки на реальной логике воркера.

Проверяет:
  1. на аккаунт создаётся ровно 20 заданий из 3 роликов;
  2. нет двух одинаковых исходников ПОДРЯД;
  3. все три исходника реально участвуют;
  4. задания разнесены по времени паузой пресета, а не залпом;
  5. дневной лимит режет пачку (20 при лимите 25 — не режет).

Запуск: python3 tests/test_batch_3to20.py
"""
import os
import sys

sys.path.insert(0, "/home/user/kraken")
import logging
logging.basicConfig(level=logging.CRITICAL)

from kraken.store import Store
from kraken.worker import Runner


def fresh_db(name: str) -> Store:
    db = f"/tmp/kraken_batch_{name}.db"
    for suffix in ("", "-wal", "-shm"):
        try:
            os.unlink(db + suffix)
        except OSError:
            pass
    return Store(db)


def build(name: str, n_accounts: int = 1, n_creatives: int = 3):
    st = fresh_db(name)
    st.set_setting("concurrency", "1")
    st.set_setting("min_gap_minutes", "90")
    st.set_setting("creative_pick", "unique")
    st.set_setting("batch_size", "20")
    st.set_setting("batch_gap_seconds", "45")
    st.set_setting("batch_gap_jitter", "20")
    st.set_setting("timezone", "Europe/Kyiv")

    # ВАЖНО: дневной лимит берётся из ПРЕСЕТА (posts_per_acc), а не из
    # поля аккаунта — так устроено в KRAKEN, чтобы не было двух
    # источников правды. Без пресета лимит падает на дефолт 3, и
    # «20 постов» превращаются в 3 — именно это и проверяем ниже.
    preset_id = st.add_preset("batch_test", posts_per_acc=20,
                              pause_min=45, pause_max=61)

    accs = []
    for i in range(n_accounts):
        aid = st.add_account(f"acc{i + 1}", f"acc{i + 1}", password="x")
        st.update_account(aid, posts_per_day=25, enabled=1)
        accs.append(aid)
    creds = []
    for i in range(n_creatives):
        cid = st.add_creative(f"clip{i + 1}.mp4",
                              f"/tmp/pt/media/clip{i + 1}.mp4",
                              file_hash=f"hash{i + 1}")
        if hasattr(st, "update_creative"):
            st.update_creative(cid, enabled=1)
        creds.append(cid)
    return st, accs, creds, preset_id


def jobs_of(st: Store, aid: int):
    return st._all("SELECT id, creative_id, scheduled_at, status FROM jobs"
                   " WHERE account_id = ? ORDER BY scheduled_at", (aid,))


def main():
    print("=" * 74)
    print("3 ИСХОДНИКА → 20 ПОСТОВ")
    print("=" * 74)

    st, accs, creds, pid = build("one", n_accounts=1, n_creatives=3)
    w = Runner(st, __import__("pathlib").Path("/tmp/kr_batch_root"))
    w.active_preset = st.preset(pid)
    # пресет не нужен: пачка идёт глобальными настройками
    res = w.schedule_batch(account_ids=accs, size=20)
    created = res.get("created", 0)
    rows = jobs_of(st, accs[0])
    ids = [r["creative_id"] for r in rows]
    times = [r["scheduled_at"] for r in rows]

    print(f"аккаунтов: 1 · роликов в библиотеке: 3")
    print(f"создано заданий: {created} (ожидали 20)")
    print(f"в базе заданий у аккаунта: {len(rows)}")

    # 1 — количество
    ok_count = len(rows) == 20

    # 2 — нет повторов подряд
    repeats = [(i, ids[i]) for i in range(1, len(ids)) if ids[i] == ids[i - 1]]
    ok_norepeat = not repeats

    # 3 — все три участвуют
    used = sorted(set(ids))
    ok_all_used = len(used) == 3

    # 4 — разнесены по времени
    gaps = [round(times[i] - times[i - 1]) for i in range(1, len(times))]
    ok_gaps = bool(gaps) and min(gaps) >= 40
    span_min = round((max(times) - min(times)) / 60, 1) if times else 0

    print()
    print("последовательность исходников (какой ролик идёт в каком посте):")
    line = "  "
    for i, cid in enumerate(ids, 1):
        line += f"{creds.index(cid) + 1:>2} "
        if i % 10 == 0:
            line += "\n  "
    print(line.rstrip())
    print()
    print(f"повторов подряд: {len(repeats)}")
    print(f"задействовано исходников: {len(used)} из 3")
    print(f"интервалы между постами, сек: min={min(gaps) if gaps else 0} "
          f"max={max(gaps) if gaps else 0}")
    print(f"пачка растянута на {span_min} мин (не залп)")

    # 5 — дневной лимит
    # лимит для второй проверки задаём ПРЕСЕТОМ: 5 постов в сутки
    st2, accs2, _, pid2 = build("limit", n_accounts=1, n_creatives=3)
    st2.update_preset(pid2, posts_per_acc=5)
    w2 = Runner(st2, __import__("pathlib").Path("/tmp/kr_batch_root"))
    w2.active_preset = st2.preset(pid2)
    res2 = w2.schedule_batch(account_ids=accs2, size=20)
    rows2 = jobs_of(st2, accs2[0])
    ok_limit = len(rows2) == 5
    print()
    print(f"лимит 5 в сутки, просили 20 → создано {len(rows2)} "
          f"{'(лимит соблюдён)' if ok_limit else '(ЛИМИТ НЕ СРАБОТАЛ)'}")
    if res2.get("warnings"):
        for wn in res2["warnings"][:2]:
            print(f"  предупреждение: {wn[:90]}")

    print()
    print("=" * 74)
    checks = {
        "20 заданий из 3 роликов": ok_count,
        "нет одинаковых подряд": ok_norepeat,
        "участвуют все 3 ролика": ok_all_used,
        "разнесены паузой (>=40 с)": ok_gaps,
        "дневной лимит соблюдается": ok_limit,
    }
    for k, v in checks.items():
        print(f"[{'OK  ' if v else 'ПРОВАЛ'}] {k}")
    ok = all(checks.values())
    print()
    print("ИТОГ:", "ПРОШЛО" if ok else "ЕСТЬ ПРОБЛЕМЫ")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
