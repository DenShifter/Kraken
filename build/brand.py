#!/usr/bin/env python3
"""
KRAKEN — фирменная графика: иконка, favicon, логотип шапки, BMP для Inno.

Все картинки генерируются из двух исходников, которые лежат в репозитории:
    build/icon.png                     — квадратная эмблема 2048x2048
    build/installer/wizard_sidebar.png — боковая картинка установщика

Что получается:
    build/icon.ico                 — 16/32/48/64/128/256 для exe и ярлыков
    web/favicon.ico                — 16/32/48 для вкладки
    web/assets/logo.png            — 256x256 RGBA с вырезанным фоном (шапка GUI)
    build/installer/wizard_sidebar.bmp — 164x314 для Inno (большая картинка)
    build/installer/wizard_small.bmp   — 55x58 для Inno (маленькая)

Запуск: python build/brand.py
Вызывается автоматически из build/build_windows.py, поэтому вручную обычно
делать ничего не нужно.

Почему фон вырезается, а не оставляется квадратом: эмблема нарисована на
тёмно-сером фоне #20232A. В шапке GUI и на вкладке браузера этот квадрат
выглядел бы заплатой. Вырезаем по яркости: фон почти чёрный, сама эмблема
яркая, поэтому плавный порог отделяет её без лесенки на краях.
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build"

ICON_SRC = BUILD / "icon.png"
SIDEBAR_SRC = BUILD / "installer" / "wizard_sidebar.png"

ICON_OUT = BUILD / "icon.ico"
FAVICON_OUT = ROOT / "web" / "favicon.ico"
LOGO_OUT = ROOT / "web" / "assets" / "logo.png"
SIDEBAR_BMP = BUILD / "installer" / "wizard_sidebar.bmp"
SIDEBAR_SMALL = BUILD / "installer" / "wizard_small.bmp"

# Фон исходной эмблемы. Всё, что к нему близко, становится прозрачным.
BG_COLOR = (32, 35, 42)
# Плавный порог: до T0 — точно фон, после T1 — точно эмблема.
T0, T1 = 16, 52

ICO_SIZES = (16, 32, 48, 64, 128, 256)
FAVICON_SIZES = (16, 32, 48)
LOGO_SIZE = 256
SIDEBAR_SIZE = (164, 314)
SIDEBAR_SMALL_SIZE = (55, 58)


def _load_rgba(path: Path) -> Image.Image:
    if not path.exists():
        raise SystemExit(f"нет исходника: {path}")
    with Image.open(path) as im:
        return im.convert("RGBA")


def cut_background(im: Image.Image, trim: bool = False) -> Image.Image:
    """
    Убирает фон #20232A, оставляя эмблему с плавным краем.

    trim=True дополнительно обрезает пустые поля: в исходнике эмблема
    занимает только ~16% кадра, и без обрезки в шапке она превратилась бы
    в точку. Небольшой отступ оставляем, чтобы не прижимать её к краю.
    """
    arr = np.asarray(im.convert("RGB"), dtype=np.int16)
    dist = np.abs(arr - np.array(BG_COLOR, dtype=np.int16)).max(axis=2)
    alpha = np.clip((dist.astype(np.float32) - T0) / (T1 - T0), 0.0, 1.0)
    out = np.asarray(im.convert("RGBA")).copy()
    out[:, :, 3] = (alpha * 255).astype(np.uint8)
    cut = Image.fromarray(out, "RGBA")
    if trim:
        box = cut.getbbox()
        if box:
            pad = 8
            box = (max(0, box[0] - pad), max(0, box[1] - pad),
                   min(cut.width, box[2] + pad),
                   min(cut.height, box[3] + pad))
            cut = cut.crop(box)
    return cut


def save_ico(im: Image.Image, path: Path, sizes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    im.save(path, format="ICO", sizes=[(s, s) for s in sizes])


def save_bmp(im: Image.Image, path: Path, size) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    im.convert("RGB").resize(size, Image.LANCZOS).save(path, format="BMP")


def main() -> int:
    icon = _load_rgba(ICON_SRC)
    icon = icon.resize((1024, 1024), Image.LANCZOS)

    save_ico(icon, ICON_OUT, ICO_SIZES)
    save_ico(icon, FAVICON_OUT, FAVICON_SIZES)

    logo = cut_background(icon, trim=True)
    # квадратное поле: эмблема может быть не по центру кадра
    side = max(logo.size)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(logo, ((side - logo.width) // 2,
                         (side - logo.height) // 2))
    logo = square.resize((LOGO_SIZE, LOGO_SIZE), Image.LANCZOS)
    LOGO_OUT.parent.mkdir(parents=True, exist_ok=True)
    logo.save(LOGO_OUT, format="PNG")

    if SIDEBAR_SRC.exists():
        with Image.open(SIDEBAR_SRC) as side:
            side = side.convert("RGB")
        save_bmp(side, SIDEBAR_BMP, SIDEBAR_SIZE)
        save_bmp(side, SIDEBAR_SMALL, SIDEBAR_SMALL_SIZE)
    else:
        print(f"  нет {SIDEBAR_SRC.name} — BMP установщика пропущены",
              file=sys.stderr)

    for path in (ICON_OUT, FAVICON_OUT, LOGO_OUT, SIDEBAR_BMP,
                 SIDEBAR_SMALL):
        if path.exists():
            print(f"  {path.relative_to(ROOT)} ({path.stat().st_size} б)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
