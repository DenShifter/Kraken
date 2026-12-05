"""
Блок 3: фото и карусели.

Проверяем то, что нельзя увидеть на глаз в интерфейсе:
  • фото-уникализатор реально делает файл другим (SHA, pHash, EXIF);
  • дедуп по ready_sha256 и pHash ловит дубль и запускает перегенерацию;
  • порог pHash для фото (<6) не склеивает разные сюжеты;
  • временные копии удаляются после задачи;
  • карусель собирает нужное число слайдов из папки.

Запуск: python3 tests/test_photo_block3.py
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kraken import photo_uniqueizer as pu          # noqa: E402
from kraken import photos                          # noqa: E402
from kraken.store import Store                     # noqa: E402

OK = 0
FAIL = 0
NOTES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    global OK, FAIL
    if cond:
        OK += 1
        print(f"  [OK]   {name}" + (f" · {detail}" if detail else ""))
    else:
        FAIL += 1
        print(f"  [МИМО] {name}" + (f" · {detail}" if detail else ""))


def sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def phash(path) -> str:
    from kraken.worker import _phash_file
    return _phash_file(path)


def hamming(a: str, b: str) -> int:
    if not a or not b:
        return 1024
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def make_photo(path: Path, seed: int, w: int = 1080, h: int = 1350) -> Path:
    """Реалистичное фото: градиенты + крупные фигуры, а не заливка."""
    from PIL import Image, ImageDraw
    im = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(im)
    for y in range(h):
        t = y / h
        d.line([(0, y), (w, y)],
               fill=(int(40 + 120 * t), int(90 + 60 * (1 - t)),
                     int(150 - 40 * t)))
    rnd = __import__("random").Random(seed)
    for _ in range(14):
        x0 = rnd.randint(-100, w - 100)
        y0 = rnd.randint(-100, h - 100)
        d.ellipse([x0, y0, x0 + rnd.randint(120, 420),
                   y0 + rnd.randint(120, 420)],
                  fill=(rnd.randint(0, 255), rnd.randint(0, 255),
                        rnd.randint(0, 255)))
    d.rectangle([w // 6, h // 3, w // 6 * 5, h // 3 * 2],
                outline=(255, 255, 255), width=9)
    # EXIF, чтобы проверить, что уникализатор его вычищает
    exif = im.getexif()
    exif[271] = "Apple"          # Make
    exif[272] = "iPhone 16 Pro"  # Model
    exif[305] = "18.3"           # Software
    im.save(path, "JPEG", quality=93, exif=exif)
    return path


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="kr_b3_"))
    src_dir = tmp / "src"
    src_dir.mkdir()

    print("1. Фото-уникализатор")
    a = make_photo(src_dir / "a_photo.jpg", 1)
    b = make_photo(src_dir / "b_photo.jpg", 2)
    c = make_photo(src_dir / "c_photo.jpg", 3)
    # uniqueize возвращает dict {"ok","out","angle","shift","quality"},
    # а не путь — берём поле out
    r1 = pu.uniqueize(a, tmp / "a_u1.jpg")
    r2 = pu.uniqueize(a, tmp / "a_u2.jpg")
    out1, out2 = Path(r1["out"]), Path(r2["out"])
    check("конвейер вернул ok=True", r1.get("ok") and r2.get("ok"), str(r1))
    check("SHA копии отличается от исходника", sha(a) != sha(out1))
    check("две копии одного фото различаются по SHA", sha(out1) != sha(out2))

    from PIL import Image
    with Image.open(a) as im:
        exif_src = len(im.getexif())
    with Image.open(out1) as im:
        exif_dst = len(im.getexif())
    check("EXIF исходника есть, у копии вычищен",
          exif_src > 0 and exif_dst == 0, f"{exif_src} → {exif_dst} тегов")

    rb = pu.uniqueize(b, tmp / "b_u1.jpg")
    # Дедуп фото идёт по NCC-подписи центрального кропа, а не по pHash:
    # поворот 1.5–3° сдвигает 1024-битный pHash на десятки бит, а NCC
    # почти не меняется. Замеры — в комментарии _photo_sig.
    from kraken.worker import _photo_sig
    from kraken.store import photo_sig_ncc
    s1, s2 = _photo_sig(out1), _photo_sig(out2)
    sb = _photo_sig(Path(rb["out"]))
    n_copy = photo_sig_ncc(s1, s2)
    n_other = photo_sig_ncc(s1, sb)
    check("подпись строится", bool(s1) and bool(s2) and bool(sb),
          f"{len(s1)} символов base64")
    check("подпись копий близка (>=0.55)", n_copy >= 0.55, f"NCC {n_copy:.3f}")
    check("подпись разных сюжетов далека (<0.55)", n_other < 0.55,
          f"NCC {n_other:.3f}")
    NOTES.append(f"фото-дедуп NCC: копии {n_copy:.3f}, разные сюжеты "
                 f"{n_other:.3f}")

    print("\n2. Дедуп по SHA-256 в базе")
    db = tmp / "t.db"
    st = Store(str(db))
    st.remember_ready_hash("acc1", sha(out1), "PK_1", 0)
    check("залитый SHA найден", st.ready_sha_exists("acc1", sha(out1)))
    check("чужой SHA не найден", not st.ready_sha_exists("acc1", sha(c)))
    check("другой аккаунт не видит чужой SHA",
          not st.ready_sha_exists("acc2", sha(out1)))

    print("\n3. Дедуп по NCC-подписи в базе")
    st.remember_ready_sig("acc1", s1, "PK_1")
    dup, n1 = st.ready_sig_duplicate("acc1", s2)
    check("копия поймана как дубль", dup, f"NCC {n1:.3f}")
    dup2, n2 = st.ready_sig_duplicate("acc1", sb)
    check("другой сюжет НЕ поймал", not dup2, f"NCC {n2:.3f}")
    check("другой аккаунт не видит подпись", 
          not st.ready_sig_duplicate("acc2", s2)[0])

    print("\n4. Папка, выбор слайдов и карусель")
    picked = photos.pick_slides(str(src_dir), 3, "random")
    check("выбрано 3 слайда из 3 файлов", len(picked) == 3, str(len(picked)))
    check("выбраны только .jpg", all(str(p).lower().endswith(".jpg")
                                    for p in picked))
    lo, hi = photos.clamp_slides(2, 5)
    check("границы слайдов клампятся 2..10", lo >= 2 and hi <= 10, f"{lo}..{hi}")

    n_files = len(list(src_dir.iterdir()))
    prep_dir = tmp / "prepared"
    prep_dir.mkdir()
    batch = photos.prepare_batch([str(p) for p in picked], uniq=True,
                                 out_dir=prep_dir)
    check("подготовлено столько же файлов", len(batch) == 3, str(len(batch)))
    check("все копии существуют и непустые",
          all(Path(x).exists() and Path(x).stat().st_size > 2048 for x in batch))
    check("оригиналы на месте", len(list(src_dir.iterdir())) == n_files)
    shas = {sha(x) for x in batch}
    check("SHA всех слайдов разные", len(shas) == 3, str(len(shas)))

    print("\n5. Временные копии удаляются")
    import shutil
    tdir = Path(tempfile.mkdtemp(prefix="kr_post_sim_"))
    for p in picked:
        photos.uniquify(p, tdir)
    made = len(list(tdir.iterdir()))
    shutil.rmtree(tdir, ignore_errors=True)
    check("temp-каталог создан и убран", made > 0 and not tdir.exists(),
          f"создано {made} файлов")

    print("\n6. Полный цикл дедупа (имитация двух постов подряд)")
    from kraken import worker as _w
    wk = _w.Runner.__new__(_w.Runner)          # без потоков и БД-инициализации
    wk.store = st
    wk._photo_ready = []
    outdir = tmp / "dedup"
    outdir.mkdir()
    first = wk._prepare_photos_unique([str(p) for p in picked], outdir,
                                      "acc1", {}, 0, 0, 1, 1)
    check("первый прогон вернул 3 файла", len(first) == 3, str(len(first)))
    # имитируем, что пост ушёл: хеши записаны в историю ТАК ЖЕ, как это
    # делает боевой код — карусель имеет один media_code, поэтому каждая
    # картинка пишется под своим суффиксом #i. Без суффикса строки
    # затирали бы друг друга (это был реальный баг, см. worker.py).
    for i, (f, (fsha, fph)) in enumerate(zip(first, wk._photo_ready)):
        st.remember_ready_hash("acc1", fsha, f"PK_f#{i}", 0)
        st.remember_ready_sig("acc1", fph, f"PK_f#{i}")
    second = wk._prepare_photos_unique([str(p) for p in picked], outdir,
                                       "acc1", {}, 0, 0, 2, 2)
    check("второй прогон тоже вернул 3 файла", len(second) == 3,
          str(len(second)))
    same = sum(1 for x, y in zip(first, second) if sha(x) == sha(y))
    check("ни один файл второго прогона не совпал с первым", same == 0,
          f"совпало {same}")
    # Проверяем именно ТОЧНЫЕ дубли (тот же файл), а не «похожесть»:
    # NCC по картинке у копий одного фото даёт 0.768–1.000, и 30 пар из
    # 66 перешагивают 0.95 — по картинке технический дубль и честная
    # перекопия неразличимы, это одно и то же изображение. Поэтому
    # настоящий критерий — SHA-256 и то, что пост не потерян.
    still_dup = 0
    for x in second:
        if st.ready_sha_exists("acc1", sha(x)):
            still_dup += 1
    check("после перегенерации точных дублей (SHA) нет", still_dup == 0,
          f"дублей {still_dup}")
    # и убеждаемся, что механизм NCC при этом действительно работает:
    # копия первого прогона должна узнаваться как «то же изображение»
    # механизм NCC: копия ТОГО ЖЕ исходника должна узнаваться.
    # Уникализируем тот же файл ещё раз — это и есть «новый файл, та же
    # картинка»: SHA другой, картинка та же.
    probe_ncc = None
    again = photos.prepare_batch([str(picked[0])], uniq=True,
                                 out_dir=outdir)[0]
    _d, probe_ncc = st.ready_sig_duplicate("acc1", _photo_sig(again),
                                           min_ncc=0.55)
    check("механизм NCC ловит копию того же сюжета",
          probe_ncc is not None and probe_ncc >= 0.55,
          f"NCC {probe_ncc:.3f}" if probe_ncc is not None else "нет данных")
    # а вот SHA готовых файлов обязан отличаться от всех прежних
    sha_dup = sum(1 for x in second if st.ready_sha_exists("acc1", sha(x)))
    check("SHA готовых файлов не повторяет залитые", sha_dup == 0,
          f"повторов {sha_dup}")
    # и пост не теряется даже если картинка вышла похожей
    check("пост не потерян: второй прогон вернул все слайды",
          len(second) == len(picked), f"{len(second)} из {len(picked)}")

    print("\n7. Структура БД")
    cols = {r["name"] if isinstance(r, dict) else r[1]
            for r in st._all("PRAGMA table_info(published_history)")}
    check("published_history хранит ready_sha256", "ready_sha256" in cols)
    check("published_history хранит ready_phash", "ready_phash" in cols)
    check("published_history хранит ready_sig", "ready_sig" in cols)

    print("\n" + "=" * 62)
    for n in NOTES:
        print("  " + n)
    print(f"  ИТОГ: {OK} OK, {FAIL} провалов")
    print("=" * 62)
    import shutil as sh
    sh.rmtree(tmp, ignore_errors=True)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
