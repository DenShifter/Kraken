"""Фото-посты и карусели: отбор, уникализация, геометки.

Уникализация фото сделана на Pillow, а не на ffmpeg: для картинки это
точнее (можно чуть сдвинуть кадр и подправить цвет, не теряя качество),
быстрее и не требует внешнего бинарника. Метаданные EXIF вычищаются
полностью — в них сидят модель камеры, дата и иногда GPS.
"""
from __future__ import annotations

import logging
import random
import shutil
import tempfile
import time
from pathlib import Path

log = logging.getLogger("kraken.photos")

PHOTO_EXT = {".jpg", ".jpeg", ".png", ".webp"}
# Instagram не примет карусель больше 10 слайдов
MIN_SLIDES = 2
MAX_SLIDES = 10


def scan_photos(folder: str | Path) -> list[str]:
    """Найти изображения в папке (без рекурсии)."""
    p = Path(folder or "")
    if not folder or not p.is_dir():
        return []
    try:
        return [str(f) for f in sorted(p.iterdir())
                if f.is_file() and f.suffix.lower() in PHOTO_EXT]
    except OSError as exc:
        log.warning("скан фото: %s", exc)
        return []


def scan_count(folder: str | Path) -> dict:
    files = scan_photos(folder)
    total_mb = 0.0
    for f in files:
        try:
            total_mb += Path(f).stat().st_size / (1024 * 1024)
        except OSError:
            pass
    return {"total": len(files), "mb": round(total_mb, 1)}


def clamp_slides(lo: int, hi: int) -> tuple[int, int]:
    """Привести диапазон слайдов к 2–10 и lo <= hi."""
    lo = max(MIN_SLIDES, min(int(lo or MIN_SLIDES), MAX_SLIDES))
    hi = max(MIN_SLIDES, min(int(hi or lo), MAX_SLIDES))
    if hi < lo:
        hi = lo
    return lo, hi


def pick_slides(folder: str | Path, count: int,
                order: str = "random",
                avoid: set[str] | None = None) -> list[str]:
    """Выбрать фото для одного поста.

    order='sequential' — берём по порядку, начиная с первого неиспользованного;
    order='random'     — случайная выборка без повторов внутри поста.
    """
    files = scan_photos(folder)
    if not files:
        return []
    count = max(1, min(int(count or 1), MAX_SLIDES, len(files)))
    avoid = avoid or set()
    fresh = [f for f in files if f not in avoid] or files

    if order == "sequential":
        return fresh[:count]
    if count >= len(fresh):
        picked = fresh[:]
        random.shuffle(picked)
        return picked
    return random.sample(fresh, count)


def uniquify(src: str | Path, out_dir: str | Path | None = None) -> Path:
    """Уникализировать фото: EXIF, микро-шум, сдвиг цвета и кадрирования.

    Что делает:
      • полностью убирает EXIF (модель камеры, дата, GPS);
      • добавляет едва заметное зерно (±2–5 из 255);
      • сдвигает насыщенность/яркость на доли процента;
      • срезает 0–1% по краям (микро-кадрирование) — хеши не совпадают.

    При любой ошибке возвращает исходник: публикация важнее уникальности.

    Реализация вынесена в kraken/photo_uniqueizer.py: там поворот 1.5–3°
    с компенсирующим кропом, сдвиг размера ±2–6 px, гарантированная
    очистка EXIF/XMP/ICC (включая теги Apple) и пересохранение JPEG
    89–95%. Старый путь оставлен откатом на случай проблем с Pillow.
    """
    src = Path(src)
    if not src.exists():
        return src

    # --- основной путь: photo_uniqueizer ---
    try:
        from . import photo_uniqueizer as pu
        out_dir, _tmp_owner = _out_dir(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        dst = out_dir / (f"photo_{int(time.time() * 1000)}_"
                         f"{random.randint(100, 999)}.jpg")
        pu.uniqueize(src, dst)
        if dst.exists() and dst.stat().st_size > 1024:
            return dst
        log.warning("фото-уникализатор не создал файл — старый путь")
    except Exception as exc:  # noqa: BLE001
        # публикация важнее уникальности: пробуем старый способ
        log.warning("фото-уникализатор: %s — откат", exc)
    try:
        from PIL import Image, ImageEnhance
    except ImportError:
        log.warning("Pillow нет — фото уйдёт как есть")
        return src

    out_dir, _tmp_owner = _out_dir(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    dst = out_dir / f"photo_{int(time.time() * 1000)}_{random.randint(100,999)}.jpg"

    try:
        with Image.open(src) as im:
            im = im.convert("RGB")

            # микро-кадрирование: 0–1% с каждой стороны
            crop = random.uniform(0.0, 0.01)
            if crop > 0.001:
                w, h = im.size
                dx, dy = int(w * crop), int(h * crop)
                im = im.crop((dx, dy, w - dx, h - dy))

            # цвет: доли процента, глазом не видно, гистограмма другая
            im = ImageEnhance.Color(im).enhance(
                round(random.uniform(0.985, 1.015), 4))
            im = ImageEnhance.Brightness(im).enhance(
                round(random.uniform(0.99, 1.01), 4))

            # зерно: точечный шум по всей картинке
            grain = random.randint(2, 5)
            noise = Image.effect_noise(im.size, grain)
            im = Image.blend(im, Image.merge("RGB", (noise, noise, noise)), 0.012)

            # сохраняем БЕЗ exif — Image.save без параметра exif его не пишет
            im.save(dst, "JPEG", quality=random.randint(90, 95),
                    optimize=True, subsampling=random.choice([1, 2]))
        return dst
    except Exception as exc:  # noqa: BLE001
        log.warning("уникализация фото не удалась: %s", exc)
        return src


def _out_dir(out_dir):
    """
    Каталог для уникализированного фото. Возвращает (Path, создан_нами).

    tempfile.mkdtemp() создаёт каталог kr_photo_XXXX и НИКОГДА его не
    удаляет — за сотни публикаций в /tmp (а на Windows в %TEMP%) копились
    гигабайты, и в конце концов переставала создаваться обложка.
    Второй элемент кортежа — флаг «каталог создали мы»; по нему
    вызывающий код знает, что за собой надо прибрать.
    """
    if out_dir:
        return Path(out_dir), False
    return Path(tempfile.mkdtemp(prefix="kr_photo_")), True


def cleanup_out_dir(path, owns: bool) -> None:
    """Удаляет каталог, созданный нами в _out_dir(). Ошибки — тихо."""
    if not owns or not path:
        return
    try:
        shutil.rmtree(path, ignore_errors=True)
    except Exception:  # noqa: BLE001
        pass


def prepare_batch(paths: list[str], uniq: bool = True,
                  out_dir: str | Path | None = None) -> list[Path]:
    """Подготовить пачку фото к отправке (с уникализацией или без)."""
    out = []
    for p in paths:
        out.append(uniquify(p, out_dir) if uniq else Path(p))
    return out


def parse_locations(text: str) -> list[str]:
    """Список локаций построчно."""
    return [ln.strip() for ln in (text or "").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def pick_location(locations: list[str]) -> str:
    return random.choice(locations) if locations else ""
