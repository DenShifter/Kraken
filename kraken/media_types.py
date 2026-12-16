"""
Расширения медиафайлов — один на весь проект.

Зачем отдельный модуль
----------------------
До этого в разных местах лежали свои списки: в ``api.py`` было шесть
видео-расширений, в ``presets.py`` — пять (без ``.avi``), в ``stories.py`` —
три. Расхождение означало, что один и тот же файл в одной части программы
«видео», а в другой — нет.

Главное правило проверки: смотреть ТОЛЬКО на конечное расширение
(``Path(name).suffix.lower()``). Файл ``clip.mp4.jpg`` — это картинка, а не
ролик: если сравнивать по подстроке в имени, он попадёт в очередь на залив
и Instagram получит вместо видео JPEG.
"""
from __future__ import annotations

from pathlib import Path

# Видео, которое Instagram принимает в Reels/сторис.
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm"}

# Изображения — обложки, аватарки, кадры.
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp"}

# Сторис принимает более узкий набор видео, чем общий видеоконвейер Reels.
# Держим его рядом с общими наборами, чтобы сканер, пресеты и worker не
# расходились по поддерживаемым расширениям.
STORY_VIDEO_EXT = {".mp4", ".mov", ".m4v"}
STORY_MEDIA_EXT = IMAGE_EXT | STORY_VIDEO_EXT

# Совместимость со старыми именами в коде и тестах.
MEDIA_EXT = VIDEO_EXT


def is_video(path) -> bool:
    """Это видео? Строго по конечному расширению."""
    try:
        return Path(path).suffix.lower() in VIDEO_EXT
    except (TypeError, ValueError):
        return False


def is_image(path) -> bool:
    """Это изображение? Строго по конечному расширению."""
    try:
        return Path(path).suffix.lower() in IMAGE_EXT
    except (TypeError, ValueError):
        return False


def has_video_tail(name) -> bool:
    """
    Содержит ли имя видео-расширение где-то В СЕРЕДИНЕ.

    Нужно только для диагностики: ``clip.mp4.jpg`` — подозрительный файл
    (обычно это скриншот/обложка, случайно названная как ролик). Такие
    файлы не должны попадать в очередь видео, и об этом стоит сказать в
    лог, а не молча отбросить.
    """
    text = Path(str(name or "")).name.lower()
    parts = [p for p in text.split(".") if p]
    if len(parts) < 3:
        return False
    return any(f".{p}" in VIDEO_EXT for p in parts[:-1])
