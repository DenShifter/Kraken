"""
Калибровка детектора дублей на РЕАЛЬНЫХ роликах creatives/clip1-3.mp4.

Задача: убедиться, что порог pHash отделяет «та же копия» от
«честно другая уникализация того же исходника».

Замеры, которые печатает тест:
  • копия vs исходник (должен ловиться как дубль, если файл тот же);
  • две копии одного ролика с разными seed (НЕ дубль);
  • копия против чужого исходника (НЕ дубль);
  • реальный повтор того же файла (дубль).

Запуск: python3 tests/test_phash_calib.py
"""
import hashlib
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import logging
logging.basicConfig(level=logging.CRITICAL)

from kraken.process import no_console_kwargs

import subprocess

from kraken import deep_unique as dq
from kraken.worker import _phash_file, PHASH_MAX_DISTANCE

SRC_DIR = Path("/home/user/kraken/creatives")
WORK = Path("/tmp/phash_calib")


def ham(a: str, b: str) -> int:
    d = 0
    for i in range(0, min(len(a), len(b)), 2):
        d += bin(int(a[i:i + 2], 16) ^ int(b[i:i + 2], 16)).count("1")
    return d


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)

    srcs = sorted(SRC_DIR.glob("*.mp4"))
    if not srcs:
        # Реальные ролики в репозиторий не кладут (бинари), поэтому на чистой
        # машине калибровать нечего. Это не провал кода: порог проверяется
        # набором test_e2e_full/test_unique_e2e на синтетических сюжетах.
        print("нет исходников в creatives/ — калибровка пропущена")
        print("положи creatives/clip1-3.mp4, чтобы замерить порог на реальных")
        return 0
    print("=" * 74)
    print("КАЛИБРОВКА pHash НА РЕАЛЬНЫХ РОЛИКАХ")
    print("=" * 74)
    print(f"исходники: {[p.name for p in srcs]}")
    print(f"бит в хеше: {len(_phash_file(srcs[0])) * 4}  "
          f"| порог дубля: {PHASH_MAX_DISTANCE} бит")
    print()

    S = {p.name: _phash_file(p) for p in srcs}

    # две честные копии каждого исходника (разный seed)
    C = {}
    for p in srcs:
        for k, seed in enumerate((777, 31415)):
            d = WORK / f"{p.stem}_k{k}.mp4"
            dq.process(p, d, bg_image=None, seed=seed)
            C[(p.name, k)] = d

    # ВАЖНО: creatives/clip1-3.mp4 — визуально ОДНА И ТА ЖЕ картинка
    # (mean 127.6, std 65.4, 241 уровень яркости у всех трёх: разные
    # файлы одного сюжета). Поэтому их pHash обязан почти совпадать —
    # это не баг детектора, а проверка того, что он видит сюжет, а не
    # байты. Для «другого сюжета» генерируем отдельный ролик.
    print("-" * 74)
    print("1. ТОТ ЖЕ СЮЖЕТ В РАЗНЫХ ФАЙЛАХ — pHash должен совпасть")
    print("-" * 74)
    diff_src = []
    for i, a in enumerate(srcs):
        for b in srcs[i + 1:]:
            d = ham(S[a.name], S[b.name])
            diff_src.append(d)
            print(f"   {a.name} ↔ {b.name}: {d:>4} бит (один сюжет, разные файлы)")
    same_plot = max(diff_src)
    print(f"   максимум: {same_plot} бит — детектор видит сюжет, а не байты")

    other = WORK / "other_plot.mp4"
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
         "smptebars=size=1080x1920:rate=30:duration=6", "-vf",
         "drawbox=x=0:y=0:w=200:h=200:color=white@1:t=fill", "-c:v",
         "libx264", "-crf", "23", "-pix_fmt", "yuv420p", str(other)],
        **no_console_kwargs(check=True, capture_output=True))
    d_other = min(ham(_phash_file(other), S[p.name]) for p in srcs)
    print(f"   качественно ДРУГОЙ сюжет ↔ clip1: {d_other} бит")

    print()
    print("-" * 74)
    print("2. ДВЕ УНИКАЛИЗАЦИИ ОДНОГО РОЛИКА — НЕ должны считаться дублем")
    print("-" * 74)
    same_src = []
    for p in srcs:
        d = ham(_phash_file(C[(p.name, 0)]), _phash_file(C[(p.name, 1)]))
        same_src.append(d)
        verdict = "ОК (не дубль)" if d > PHASH_MAX_DISTANCE else "ПРОБЛЕМА: сочтёт дублем"
        print(f"   {p.name}: {d:>4} бит  → {verdict}")
    print(f"   минимум: {min(same_src)} бит (порог {PHASH_MAX_DISTANCE})")

    print()
    print("-" * 74)
    print("3. КОПИЯ vs ЕЁ ИСХОДНИК (разные файлы, один сюжет)")
    print("-" * 74)
    vs_own = []
    for p in srcs:
        d = ham(_phash_file(C[(p.name, 0)]), S[p.name])
        vs_own.append(d)
        print(f"   {p.name}: {d:>4} бит")

    print()
    print("-" * 74)
    print("4. КОПИЯ vs ЧУЖОЙ ИСХОДНИК — точно не дубль")
    print("-" * 74)
    cross = []
    for p in srcs:
        for q in srcs:
            if p.name == q.name:
                continue
            cross.append(ham(_phash_file(C[(p.name, 0)]), S[q.name]))
    print(f"   значения: {sorted(cross)}")

    print()
    print("-" * 74)
    print("5. ОДИН И ТОТ ЖЕ ФАЙЛ (настоящий дубль) — должен ловиться")
    print("-" * 74)
    p0 = srcs[0]
    copy = WORK / "exact_copy.mp4"
    shutil.copy2(p0, copy)
    d_exact = ham(_phash_file(copy), S[p0.name])
    print(f"   {p0.name} vs его побайтовая копия: {d_exact} бит, "
          f"SHA {'совпал' if sha(copy) == sha(p0) else 'разный'}")
    print(f"   → {'ловится' if d_exact <= PHASH_MAX_DISTANCE else 'НЕ ловится'}")

    # повторный прогон того же файла (перекодирован, картинка та же)
    rec = WORK / "reencoded.mp4"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(p0),
                    "-c:v", "libx264", "-crf", "23", "-an", str(rec)],
                   **no_console_kwargs(check=True, capture_output=True))
    d_rec = ham(_phash_file(rec), S[p0.name])
    print(f"   {p0.name} vs перекодированная копия (тот же кадр): "
          f"{d_rec} бит, SHA разный")

    print()
    print("=" * 74)
    checks = {
        "один сюжет узнаётся в разных файлах": same_plot <= PHASH_MAX_DISTANCE,
        "другой сюжет отделяется": d_other > PHASH_MAX_DISTANCE * 3,
        "копии одного ролика НЕ дубли": min(same_src) > PHASH_MAX_DISTANCE,
        "точный дубль ловится": d_exact <= PHASH_MAX_DISTANCE,
        "перекодированный тот же ролик ловится": d_rec <= PHASH_MAX_DISTANCE,
    }
    for k, v in checks.items():
        print(f"[{'OK  ' if v else 'ПРОВАЛ'}] {k}")
    ok = all(checks.values())
    print()
    print("ИТОГ:", "ПОРОГ КОРРЕКТЕН" if ok else "ПОРОГ НУЖНО ПРАВИТЬ")
    print(f"Данные для отчёта: копии одного ролика {min(same_src)}–"
          f"{max(same_src)} бит, другой сюжет {d_other} бит, "
          f"тот же сюжет в другом файле {min(diff_src)}–{max(diff_src)} бит, "
          f"точный дубль {d_exact} бит, перекодия {d_rec} бит.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
