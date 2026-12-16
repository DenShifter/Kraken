"""
Автотест пункта 6: равномерная ротация исходников и нативные iOS-имена.

Запуск: python3 tests/test_rotation_names.py
"""
import itertools
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken.uniqueizer import native_ios_name, trim_uuid_name  # noqa: E402
from kraken.worker import _shuffle_cycle, _retry_name          # noqa: E402

RESULT = []


def say(text: str) -> None:
    print(text)
    RESULT.append(text)


def main() -> int:
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))
        mark = "OK  " if cond else "ПРОВАЛ"
        say(f"[{mark}] {name}" + (f"   ({detail})" if detail else ""))

    say("=" * 74)
    say("ПУНКТ 6: ротация исходников и уникальные iOS-имена файлов")
    say("=" * 74)

    # ---------- 1. ротация: все файлы по одному разу ----------
    pool = [{"id": i, "path": f"/media/1127({i}).mp4"} for i in range(1, 4)]
    picks = _shuffle_cycle(pool, 20)
    ids = [p["id"] for p in picks]
    check("на 20 постов выбрано 20 файлов", len(picks) == 20, str(len(picks)))

    # каждый блок из 3 подряд — это полный проход по всем трём
    blocks_ok = all(sorted(ids[i:i + 3]) == [1, 2, 3] for i in range(0, 18, 3))
    check("каждые 3 подряд покрывают все 3 ролика", blocks_ok, str(ids[:9]))

    max_run = max(len(list(g)) for _, g in itertools.groupby(ids))
    check("нет двух одинаковых подряд", max_run == 1, f"макс серия {max_run}")

    # частоты ровные: 20 на 3 = 6-7 каждому
    cnt = Counter(ids)
    check("частоты различаются не более чем на 1",
          max(cnt.values()) - min(cnt.values()) <= 1,
          f"{dict(sorted(cnt.items()))}")

    # стабильность на длинной серии
    tot = Counter()
    worst = 0
    for _ in range(200):
        cur = [p["id"] for p in _shuffle_cycle(pool, 30)]
        tot.update(cur)
        worst = max(worst, max(len(list(g)) for _, g in itertools.groupby(cur)))
    check("200 прогонов по 30: подряд повторов нет", worst == 1,
          f"макс серия {worst}")
    spread = max(tot.values()) - min(tot.values())
    check("распределение ровное на 6000 выборах", spread < 60,
          f"{dict(sorted(tot.items()))} разброс {spread}")

    # один файл в пуле — не падаем
    one = _shuffle_cycle([{"id": 9}], 5)
    check("пул из одного файла работает", [p["id"] for p in one] == [9] * 5,
          str([p["id"] for p in one]))

    # ---------- 2. iOS-имена ----------
    names = [native_ios_name() for _ in range(300)]
    pattern = re.compile(r"^IMG_\d{4}\.mp4$")
    check("формат IMG_NNNN.mp4", all(pattern.match(n) for n in names),
          names[0])
    check("имена не повторяются (300 шт)", len(set(names)) > 280,
          f"уникальных {len(set(names))}")
    check("нет слов uniq/kraken",
          all(x not in n.lower() for n in names for x in ("uniq", "kraken")))
    source_names = {"clip.mp4", "clipA.mp4", "clipB.mp4",
                    *(f"1127({i}).mp4" for i in range(1, 4))}
    check("нет имени исходного файла", all(n not in source_names for n in names))

    trim = [trim_uuid_name() for _ in range(50)]
    check("формат trim.UUID.MOV",
          all(re.match(r"^trim\.[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-"
                       r"[0-9A-F]{4}-[0-9A-F]{12}\.MOV$", t) for t in trim),
          trim[0])
    check("trim-имена уникальны", len(set(trim)) == 50)

    # ---------- 3. воркер: имя зависит от платформы ----------
    import inspect
    from kraken import worker as W

    src = inspect.getsource(W.Runner._prepare)
    check("_prepare генерирует имя для iOS",
          "native_ios_name" in src, "вызов найден")
    check("_prepare передаёт платформу в уникализатор",
          "platform=" in src and "ios_name=" in src)
    check("deep-конвейер тоже берёт новое имя",
          '{stamp}{out_name}' in src)
    check("повторная попытка меняет имя",
          "_retry_name" in src)

    # переименование при повторе
    r1 = _retry_name("IMG_1234.mp4")
    check("повтор даёт другое IMG-имя",
          r1 != "IMG_1234.mp4" and r1.startswith("IMG_"), r1)

    # ---------- 4. имя не связано с хешем исходника ----------
    a = native_ios_name()
    b = native_ios_name()
    check("два вызова подряд дают разные имена", a != b, f"{a} / {b}")

    total = len(checks)
    passed = sum(1 for _, ok, _ in checks if ok)
    say("")
    say("-" * 74)
    say(f"ИТОГ: {passed}/{total} проверок пройдено")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
