"""Сторис со стикером ссылки и закрепление в «Актуальное».

Здесь всё, что не является сетевым вызовом Instagram:
  • поиск файлов сторис в папке пресета;
  • уникализация через ffmpeg (метаданные, шум, микро-цветокоррекция);
  • расчёт рандомизированных координат стикера ссылки;
  • выбор ссылки и текста по спинтаксу.

Сетевые вызовы делает движок (engines/api_engine.py), здесь — подготовка.
"""
from __future__ import annotations

import logging
import random
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .media_types import IMAGE_EXT, STORY_VIDEO_EXT
from .process import no_console_kwargs

log = logging.getLogger("kraken.stories")

# Расширения, которые Instagram принимает в сторис. Берём из общего
# модуля, но для сторис список у́же: там не принимают .avi/.mkv/.webm.
PHOTO_EXT = IMAGE_EXT
VIDEO_EXT = STORY_VIDEO_EXT

# Безопасная зона для стикера ссылки. Instagram считает координаты
# относительно центра экрана: 0.0 — центр, диапазон примерно -0.5…0.5.
# Держимся нижней/центральной части, подальше от верхних кнопок и
# нижнего поля ввода — там стикер перекрывается интерфейсом.
SAFE_X = (-0.16, 0.16)     # по горизонтали — почти по центру
SAFE_Y = (0.10, 0.30)      # ниже центра, но не у самого низа
WIDTH_RANGE = (0.40, 0.52)  # масштаб: ширина стикера в долях экрана


def scan_folder(folder: str | Path) -> dict:
    """Найти фото и видео в папке сторис.

    Возвращает {'photos': [...], 'videos': [...], 'total': n}.
    Смотрим без рекурсии: сторис обычно лежат одной кучей, а вложенные
    папки намеренно не трогаем, чтобы не зацепить аватарки и обложки.
    """
    out = {"photos": [], "videos": [], "total": 0}
    p = Path(folder or "")
    if not folder or not p.is_dir():
        return out
    try:
        for f in sorted(p.iterdir()):
            if not f.is_file():
                continue
            ext = f.suffix.lower()
            if ext in PHOTO_EXT:
                out["photos"].append(str(f))
            elif ext in VIDEO_EXT:
                out["videos"].append(str(f))
    except OSError as exc:
        log.warning("скан папки сторис: %s", exc)
    out["total"] = len(out["photos"]) + len(out["videos"])
    return out


def pick_media(folder: str | Path, avoid: set[str] | None = None) -> str | None:
    """Выбрать случайный файл сторис, которого ещё не было в этой сессии."""
    found = scan_folder(folder)
    files = found["photos"] + found["videos"]
    if not files:
        return None
    avoid = avoid or set()
    fresh = [f for f in files if f not in avoid]
    if not fresh:
        fresh = files          # всё перебрали — начинаем круг заново
    return random.choice(fresh)


def is_video(path: str | Path) -> bool:
    return Path(path).suffix.lower() in VIDEO_EXT


def _out_dir(out_dir):
    """
    Каталог для уникализированной сторис. Возвращает (Path, создан_нами).

    Флаг нужен, чтобы удалять ТОЛЬКО свои временные каталоги: если
    out_dir передал вызывающий, это чужая папка и трогать её нельзя.
    """
    if out_dir:
        return Path(out_dir), False
    return Path(tempfile.mkdtemp(prefix="kr_story_")), True


def cleanup_out_dir(path, owns: bool) -> None:
    """Удаляет каталог, созданный нами в _out_dir(). Ошибки — тихо."""
    if not owns or not path:
        return
    try:
        shutil.rmtree(path, ignore_errors=True)
    except Exception:  # noqa: BLE001
        pass


def uniquify(src: str | Path, out_dir: str | Path | None = None) -> Path:
    """Уникализировать сторис через ffmpeg.

    Что делаем:
      • фото — убираем метаданные, накладываем едва заметное зерно и
        сдвигаем цвет на доли процента (hue ±1, saturation ±2%);
      • видео — то же плюс перекодирование с другим bitrate.

    Возвращает путь к новому файлу. Если ffmpeg нет или он упал —
    возвращает исходник: сторис важнее уникальности, публикация не
    должна срываться из-за отсутствия ffmpeg.
    """
    src = Path(src)
    if not src.exists():
        return src
    # tempfile.mkdtemp() создаёт каталог kr_story_XXXX и не удаляет его
    # никогда: за поток сторис это десятки каталогов в сутки, диск
    # забивался молча. Теперь каталог помечается как «наш», и
    # вызывающий код убирает его через cleanup_out_dir().
    out_dir, _tmp_owner = _out_dir(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = ".mp4" if is_video(src) else ".jpg"
    dst = out_dir / f"story_{int(time.time() * 1000)}{suffix}"

    # Лёгкий разброс, чтобы две копии одного файла не совпали побайтно
    grain = random.randint(4, 9)
    hue = round(random.uniform(-1.2, 1.2), 2)
    sat = round(random.uniform(0.98, 1.04), 3)
    brightness = round(random.uniform(-0.01, 0.012), 3)

    vf_photo = (
        f"hue=h={hue}:s={sat},eq=brightness={brightness}:contrast=1.01,"
        f"noise=alls={grain}:allf=t+u"
    )
    vf_video = (
        f"hue=h={hue}:s={sat},eq=brightness={brightness}:contrast=1.01,"
        f"noise=alls={max(2, grain // 2)}:allf=t+u"
    )

    if is_video(src):
        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-i", str(src),
               "-vf", vf_video,
               "-c:v", "libx264", "-preset", "veryfast",
               "-crf", str(random.randint(23, 27)),
               "-pix_fmt", "yuv420p",
               "-c:a", "aac", "-b:a", "128k",
               "-map_metadata", "-1", "-fflags", "+bitexact",
               "-flags:v", "+bitexact", "-flags:a", "+bitexact",
               str(dst)]
    else:
        cmd = ["ffmpeg", "-y", "-loglevel", "error", "-i", str(src),
               "-vf", vf_photo, "-q:v", str(random.randint(3, 6)),
               "-map_metadata", "-1", str(dst)]

    try:
        res = subprocess.run(
            cmd, **no_console_kwargs(capture_output=True, timeout=180))
        if res.returncode != 0 or not dst.exists():
            log.warning("уникализация сторис не удалась: %s",
                        res.stderr.decode("utf-8", "ignore")[:200])
            return src
        return dst
    except FileNotFoundError:
        log.info("ffmpeg не найден — сторис уйдёт как есть")
        return src
    except subprocess.TimeoutExpired:
        log.warning("ffmpeg завис на сторис — беру исходник")
        return src


def link_sticker(url: str, seed_factory=None) -> dict:
    """Координаты и размер стикера ссылки со случайным разбросом.

    Зачем: если у сотни аккаунтов стикер стоит пиксель-в-пиксель, это
    выглядит как шаблон. Небольшой разброс по центру-низу делает каждый
    сторис уникальным по разметке, при этом стикер всегда в безопасной
    зоне, где Instagram его не обрезает и не перекрывает интерфейсом.
    """
    rnd = seed_factory or random
    x = round(rnd.uniform(*SAFE_X), 4)
    y = round(rnd.uniform(*SAFE_Y), 4)
    width = round(rnd.uniform(*WIDTH_RANGE), 4)
    # высота стикера ссылки пропорциональна ширине (у Instagram ~0.34)
    height = round(width * rnd.uniform(0.30, 0.36), 4)
    # Очень лёгкий наклон: у настоящих пользователей почти всегда ровно,
    # поэтому диапазон крошечный, но нулевым бывает не всегда.
    rotation = round(rnd.uniform(-0.02, 0.02), 4)
    return {"webUri": url, "x": x, "y": y, "z": 0, "width": width,
            "height": height, "rotation": rotation}


def pick_link(links_text: str, account_link: str = "",
              index: int = 0) -> str:
    """Выбрать ссылку для стикера.

    Приоритет: ссылка из CSV аккаунта → несколько ссылок в пресете
    (по кругу, чтобы не долбить один домен) → пусто.
    """
    if account_link and account_link.strip():
        return account_link.strip()
    lines = [ln.strip() for ln in (links_text or "").splitlines()
             if ln.strip()]
    if not lines:
        return ""
    return lines[index % len(lines)]


def normalize_url(url: str) -> str:
    """Instagram требует http(s). Голый домен превращаем в https-ссылку."""
    url = (url or "").strip()
    if not url:
        return ""
    if url.startswith(("http://", "https://")):
        return url
    return "https://" + url.lstrip("/")


def parse_profile_csv(text: str) -> list[dict]:
    """Разобрать CSV профилей построчно в устойчивом виде.

    Поддерживаемые форматы (разделитель ; или , или табуляция):
      bio;story_link
      avatar_filename;bio;story_link

    Строки с «avatar_filename» определяем по расширению файла в первом
    поле — тогда это трёхколоночный формат. Так один и тот же файл
    можно загружать в обоих вариантах без указания схемы.
    """
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # выбираем разделитель: тот, что реально встречается
        sep = ";" if ";" in line else ("\t" if "\t" in line else ",")
        parts = [p.strip().strip('"') for p in line.split(sep)]
        if not any(parts):
            continue

        def looks_like_file(s: str) -> bool:
            return "." in s and Path(s).suffix.lower() in (
                PHOTO_EXT | VIDEO_EXT | {".gif", ".bmp"})

        if len(parts) >= 3 and looks_like_file(parts[0]):
            rows.append({"avatar_name": parts[0], "bio": parts[1],
                         "story_link": parts[2]})
        elif len(parts) >= 2 and not looks_like_file(parts[0]):
            rows.append({"avatar_name": "", "bio": parts[0],
                         "story_link": parts[1]})
        elif len(parts) == 1:
            rows.append({"avatar_name": "", "bio": parts[0],
                         "story_link": ""})
        elif looks_like_file(parts[0]):
            rows.append({"avatar_name": parts[0],
                         "bio": parts[1] if len(parts) > 1 else "",
                         "story_link": ""})
    return rows
