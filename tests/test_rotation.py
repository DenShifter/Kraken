"""Round-robin исходников и обложек (регресс п.6: один файл 5 раз подряд).

Запуск: python3 tests/test_rotation.py
"""
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from kraken import presets  # noqa: E402


# Keep this standalone audit safe to import during pytest collection.
def main():
    print("═" * 62)
    print("ИСХОДНИКИ: 20 постов, 3 файла")
    files=[{"filename":f"1127({i}).mp4"} for i in (1,2,3)]
    names=[f["filename"] for f in presets.spread(files,20)]
    print("  ", " ".join(n[5] for n in names))
    adj=sum(1 for a,b in zip(names,names[1:]) if a==b)
    print(f"   подряд одинаковых: {adj}")

    print()
    print("ПРОВЕРКА СТЫКОВ ЦИКЛОВ (1500 прогонов)")
    bad=0; checked=0
    for seed in range(300):
        for cnt,n in ((2,20),(3,20),(4,17),(5,5),(3,3)):
            fs=[{"filename":f"f{i}"} for i in range(cnt)]
            r=[x["filename"] for x in presets.spread(fs,n,rng=random.Random(seed))]
            checked += 1
            if any(a==b for a,b in zip(r,r[1:])):
                bad += 1
    print(f"   прогонов: {checked}, с повтором подряд: {bad}")

    print()
    print("ОБЛОЖКИ: 20 постов, covers_per_acc=0")
    fake=[{"id":i,"filename":f"pinterest_{c}_htqepr.jpg","used_count":0}
          for i,c in enumerate("abcdef",1)]
    import types
    presets.preset_media = lambda store, preset, kind: fake
    preset={"id":9,"cover_enabled":1,"covers_per_acc":0}
    # covers передаём готовым списком: список фиктивный, папка не читается.
    # Раньше тест подменял preset_media — этим пользовались до того, как
    # pick_cover начал читать папку обложек напрямую.
    got=[presets.pick_cover(None,preset,i,covers=fake)["filename"] for i in range(20)]
    print("  ", " ".join(g[10] for g in got))
    adj=sum(1 for a,b in zip(got,got[1:]) if a==b)
    from collections import Counter
    print(f"   подряд одинаковых: {adj}")
    print(f"   разных обложек задействовано: {len(Counter(got))} из 6")
    print()
    ok = adj==0 and bad==0 and len(Counter(got))==6
    print("ИТОГ:", "OK" if ok else "ПРОВАЛ")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
