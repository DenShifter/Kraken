"""
KRAKEN · уникализация фото (посты, карусели, сторис, обложки Reels).

Что делается с каждым изображением
----------------------------------
1. Полная очистка метаданных: EXIF, XMP, ICC-профиль, миниатюры.
   Плюс удаление тегов Apple/Android — по ним видно, с какого телефона
   и в каком приложении файл сделан.
2. Микро-поворот 1.5°–3° с компенсирующим кропом: кадр остаётся ровно
   того же размера, но каждый пиксель сдвинут.
3. Сдвиг размера на ±2–6 px — сбивает хеш «по длине стороны».
4. Микро-цветокор: яркость/контраст/насыщенность в пределах ±2–3%.
5. Лёгкое зерно: разные пиксели у каждого файла.
6. Пересохранение JPEG качеством 89–95% — меняет и байты, и энтропию.

Чего НЕ делается
----------------
Не режется содержимое и не растягивается картинка: поворот
компенсируется кропом по центру, поэтому лицо/текст остаются в кадре.
Все изменения ниже порога заметности для глаза, но выше порога
совпадения перцептивного хеша.
"""
from __future__ import annotations

import logging
import random
from pathlib import Path

log = logging.getLogger("kraken.photouniq")


class PhotoUniqError(Exception):
    pass


# Теги, которые выдают технику и приложение. Удаляем целиком.
DROP_EXIF = (
    271, 272,          # Make, Model
    305, 306,          # Software, DateTime
    274,               # Orientation (после поворота уже неверна)
    37510,             # UserComment
    34665, 34853,      # EXIF IFD, GPS IFD
    700,               # XMP
    34675,             # ICC profile
)

APPLE_MARKERS = ("apple", "iphone", "ipad", "ios")


def have_pillow() -> bool:
    try:
        import PIL  # noqa: F401
        return True
    except ImportError:
        return False


def apply_orientation(img):
    """
    Разворачивает картинку по EXIF-тегу Orientation ДО удаления метаданных.

    Зачем это отдельным шагом. У вертикальных снимков с iPhone пиксели
    лежат «боком», а правильный поворот задан тегом Orientation (274).
    strip_metadata() стирает тег — и если не применить поворот заранее,
    фото уезжает в ленту боком. Ошибка была незаметной: в превью (там
    EXIF ещё цел) всё выглядело правильно.
    """
    try:
        from PIL import ImageOps
        return ImageOps.exif_transpose(img)
    except Exception:  # noqa: BLE001
        # нет Pillow/битый EXIF — отдаём как есть, уникализация важнее
        return img


def strip_metadata(img):
    """
    Убирает все метаданные и ICC-профиль.

    Работает через пересборку объекта: Pillow хранит теги в img.info —
    удаление словаря надёжнее, чем выборочное удаление тегов (часть
    тегов лежит во вложенных IFD и через del не убирается).
    """
    clean = img.copy()
    clean.info = {}
    # EXIF-объект тоже нужно обнулить, иначе save() вернёт его обратно
    try:
        clean.getexif().clear()
    except Exception:  # noqa: BLE001
        pass
    return clean


def uniqueize(src: Path, dst: Path, *, seed: int | None = None,
              quality: tuple[int, int] = (89, 95)) -> dict:
    """
    Прогоняет одно изображение через конвейер.

    Возвращает {"ok", "out", "angle", "shift", "quality"} — для лога
    задачи и отчёта.
    """
    if not have_pillow():
        raise PhotoUniqError("Pillow не установлен — уникализация фото "
                             "недоступна (pip install Pillow)")
    from PIL import Image, ImageEnhance, ImageFilter

    src, dst = Path(src), Path(dst)
    if not src.exists():
        raise PhotoUniqError(f"нет исходника: {src}")

    seed = seed if seed is not None else random.randint(1, 10 ** 9)
    rng = random.Random(seed)

    try:
        img = Image.open(src)
        img.load()
    except Exception as exc:  # noqa: BLE001
        raise PhotoUniqError(f"не открылся {src.name}: {exc}") from exc

    # ---- 1. метаданные ----
    # ПОРЯДОК ВАЖЕН: сначала поворот по EXIF, потом стирание тегов.
    # Наоборот — и вертикальный снимок iPhone станет горизонтальным.
    img = apply_orientation(img)
    img = strip_metadata(img)

    # RGBA/P с прозрачностью в JPEG нельзя — кладём на белое
    if img.mode in ("RGBA", "LA", "P"):
        img = img.convert("RGBA")
        bg = Image.new("RGB", img.size, (255, 255, 255))
        bg.paste(img, mask=img.split()[-1])
        img = bg
    elif img.mode != "RGB":
        img = img.convert("RGB")

    w, h = img.size

    # ---- 2. микро-поворот + компенсирующий кроп ----
    angle = rng.uniform(1.5, 3.0) * rng.choice((-1, 1))
    rotated = img.rotate(angle, resample=Image.BICUBIC, expand=False,
                         fillcolor=(0, 0, 0))
    # после поворота углы пустые: вырезаем центральную часть без них
    import math
    theta = math.radians(abs(angle))
    # доля безопасного кропа: без чёрных треугольников по углам
    inset = 0.5 * (1 - 1 / (math.cos(theta) + math.sin(theta) * w / max(h, 1)))
    inset = min(max(inset, 0.004), 0.03)
    cx, cy = int(w * inset), int(h * inset)
    box = (cx, cy, w - cx, h - cy)
    cropped = rotated.crop(box).resize((w, h), Image.LANCZOS)

    # ---- 3. сдвиг размера ±2–6 px ----
    dw = rng.choice((-1, 1)) * rng.randint(2, 6)
    dh = rng.choice((-1, 1)) * rng.randint(2, 6)
    new_size = (max(16, w + dw), max(16, h + dh))
    out_img = cropped.resize(new_size, Image.LANCZOS)

    # ---- 4. микро-цветокор ----
    out_img = ImageEnhance.Brightness(out_img).enhance(
        rng.uniform(0.98, 1.02))
    out_img = ImageEnhance.Contrast(out_img).enhance(
        rng.uniform(0.98, 1.02))
    out_img = ImageEnhance.Color(out_img).enhance(
        rng.uniform(0.98, 1.02))

    # ---- 5. зерно ----
    noise = Image.effect_noise(out_img.size, rng.uniform(4, 9)).convert("L")
    out_img = Image.blend(out_img, Image.merge("RGB", (noise,) * 3), 0.012)
    # чуть возвращаем резкость после ресайзов
    out_img = out_img.filter(ImageFilter.UnsharpMask(
        radius=1.1, percent=rng.randint(35, 60), threshold=3))

    # ---- 6. сохранение без метаданных ----
    dst.parent.mkdir(parents=True, exist_ok=True)
    q = rng.randint(quality[0], quality[1])
    out_img.save(dst, "JPEG", quality=q, optimize=True,
                 progressive=rng.random() < 0.5,
                 subsampling=rng.choice((0, 1, 2)))
    # на всякий случай: если во входе был ICC, у сохранённого его нет
    return {"ok": True, "out": str(dst), "angle": round(angle, 2),
            "shift": (dw, dh), "quality": q,
            "size": out_img.size}


def uniqueize_many(paths: list[Path], out_dir: Path, **kw) -> list[Path]:
    """Пакетная обработка (слайды карусели, сторис)."""
    out_dir = Path(out_dir)
    made: list[Path] = []
    for i, p in enumerate(paths, 1):
        dst = out_dir / f"{Path(p).stem}_u{i}.jpg"
        uniqueize(Path(p), dst, **kw)
        made.append(dst)
    return made


def ensure_jpeg(src: Path, dst: Path) -> Path:
    """
    Приводит любое изображение к JPEG без метаданных.

    Нужно для обложек Reels и сторис: Instagram принимает JPEG, а на
    входе может быть PNG/WebP с альфой.
    """
    from PIL import Image

    if not have_pillow():
        raise PhotoUniqError("Pillow не установлен")
    img = Image.open(src)
    img.load()
    img = apply_orientation(img)
    img = strip_metadata(img)
    if img.mode in ("RGBA", "LA", "P"):
        img = img.convert("RGBA")
        bg = Image.new("RGB", img.size, (255, 255, 255))
        bg.paste(img, mask=img.split()[-1])
        img = bg
    elif img.mode != "RGB":
        img = img.convert("RGB")
    dst.parent.mkdir(parents=True, exist_ok=True)
    img.save(dst, "JPEG", quality=93, optimize=True)
    return dst


def describe() -> dict:
    """Что доступно в окружении — для настроек и отчёта."""
    return {"pillow": have_pillow()}
