"""
KRAKEN · Пресеты.

Пресет — это «сценарий» залива: своя папка с креативами и обложками,
свои настройки публикации, свой текст. Аккаунты и прокси к нему не
привязаны — это делает конфигурация запуска.

    storage/presets/<имя>/
        media/     — видео (или фото для слайдшоу)
        covers/    — обложки
        avatars/   — аватары (волна 4)
        stories/   — сторис (волна 3)
"""
from __future__ import annotations

import logging
import os
import random
import re
import shutil
from pathlib import Path

# Расширения — из общего модуля: раньше здесь был свой список без .avi,
# и .avi-ролик в одних местах считался видео, а в других нет.
from .media_types import (IMAGE_EXT, MEDIA_EXT, STORY_MEDIA_EXT, VIDEO_EXT)  # noqa: E401

log = logging.getLogger("kraken.presets")

KINDS = ("media", "covers", "avatars", "stories")


def flag_is_on(value) -> bool:
    """Interpret SQLite/API 0/1 flags without treating the string "0" as on."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def safe_name(name: str) -> str:
    """Имя папки без того, что ломает Windows: \\ / : * ? " < > |"""
    cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    return cleaned[:60] or "preset"


def preset_dir(root: Path, name: str) -> Path:
    """Папка пресета с подпапками. Создаётся, если нет."""
    base = Path(root) / safe_name(name)
    for kind in KINDS:
        (base / kind).mkdir(parents=True, exist_ok=True)
    return base


def kind_dir(root: Path, name: str, kind: str) -> Path:
    d = preset_dir(root, name) / kind
    d.mkdir(parents=True, exist_ok=True)
    return d


def guess_kind(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in MEDIA_EXT or ext in IMAGE_EXT:
        return "media"
    return "media"


def publication_format(preset: dict | None) -> str:
    """Return the canonical media format for both current and legacy presets.

    ``post_format`` is authoritative for current presets. Older presets only
    have ``media_type`` (``reels``/``slideshow``); preserve those values even
    though a migrated row may have the default ``post_format='reels'``.
    Story-only presets are also treated as a first-class format.
    """
    preset = preset or {}
    post_format = str(preset.get("post_format") or "").strip().lower()
    media_type = str(preset.get("media_type") or "").strip().lower()

    if (post_format == "stories" or media_type in ("story", "stories")
            or (flag_is_on(preset.get("stories_on"))
                and (preset.get("story_order") or "after") == "only")):
        return "stories"
    if post_format in ("photo", "carousel"):
        return post_format

    # ``slideshow`` was the old name for a photo publication. Honour its
    # legacy slide count when post_format is still the migrated default.
    if post_format in ("", "reels"):
        if media_type in ("photo", "carousel"):
            return media_type
        if media_type == "slideshow":
            try:
                return "carousel" if int(preset.get("slides_count") or 1) > 1 else "photo"
            except (TypeError, ValueError):
                return "photo"
    return "reels"


def _allowed_extensions(kind: str) -> set[str]:
    kind = (kind or "media").strip().lower()
    if kind in ("reels", "video", "videos"):
        return VIDEO_EXT
    if kind in ("photo", "photos", "carousel", "image", "images",
                "covers", "avatars", "story_covers"):
        return IMAGE_EXT
    if kind in ("story", "stories"):
        return STORY_MEDIA_EXT
    return VIDEO_EXT | IMAGE_EXT


def _expanded_folder(folder: str | Path) -> Path:
    raw = os.path.expandvars(os.path.expanduser(str(folder)))
    return Path(raw)


def _filter_files(files: list[dict], kind: str) -> list[dict]:
    allowed = _allowed_extensions(kind)
    out = []
    for item in files:
        path = item.get("path") or item.get("filename") or ""
        if Path(path).suffix.lower() in allowed:
            out.append(item)
    return out


def scan(folder: Path, kind: str = "media") -> list[dict]:
    """Что лежит в папке: имя, путь, размер."""
    folder = Path(folder)
    if not folder.is_dir():
        return []
    allowed = _allowed_extensions(kind)
    out = []
    try:
        for f in sorted(folder.iterdir()):
            if not f.is_file() or f.suffix.lower() not in allowed:
                continue
            out.append({"filename": f.name, "path": str(f),
                        "size_mb": round(f.stat().st_size / 1048576, 2)})
    except OSError as exc:
        log.warning("не удалось просканировать папку пресета %s: %s", folder, exc)
    return out


def import_files(store, preset: dict, root: Path, kind: str,
                 files: list[tuple[str, bytes]]) -> dict:
    """
    Кладёт загруженные файлы в папку пресета.

    files — список (имя, содержимое). Имя очищается от путей, чтобы
    загрузка не могла записать файл вне папки пресета.
    """
    d = kind_dir(root, preset["name"], kind)
    added, skipped = 0, []
    for name, data in files:
        clean = Path(name).name
        if not clean:
            skipped.append("файл без имени")
            continue
        ext = Path(clean).suffix.lower()
        allowed = _allowed_extensions(kind)
        if ext not in allowed:
            skipped.append(f"{clean}: формат {ext or '?'} не подходит")
            continue
        dst = d / clean
        # не перезаписываем чужой файл молча
        if dst.exists():
            stem, i = dst.stem, 1
            while dst.exists():
                dst = d / f"{stem}_{i}{ext}"
                i += 1
        dst.write_bytes(data)
        size_mb = round(len(data) / 1048576, 2)
        store.add_preset_file(preset["id"], kind, dst.name, str(dst), size_mb)
        added += 1
    return {"added": added, "skipped": skipped, "folder": str(d)}


def import_folder(store, preset: dict, root: Path, kind: str,
                  src: Path, move: bool = False) -> dict:
    """Копирует (или переносит) файлы из локальной папки в папку пресета."""
    src = Path(src)
    d = kind_dir(root, preset["name"], kind)
    added, skipped = 0, []
    for item in scan(src, kind):
        dst = d / item["filename"]
        if dst.exists():
            skipped.append(f"{item['filename']}: уже есть")
            continue
        try:
            if move:
                shutil.move(item["path"], dst)
            else:
                shutil.copy2(item["path"], dst)
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{item['filename']}: {exc}")
            continue
        store.add_preset_file(preset["id"], kind, dst.name, str(dst),
                              item["size_mb"])
        added += 1
    return {"added": added, "skipped": skipped, "folder": str(d)}


def folder_files(folder: str, kind: str = "media") -> list[dict]:
    """
    Файлы прямо из папки на ПК, которую выбрал пользователь.

    Это главный способ работы в новом интерфейсе: пресет указывает на
    папку, а список читается живым — файлы можно докидывать/удалять
    руками, пересобирать «библиотеку» не нужно.
    """
    if not folder:
        return []
    return scan(_expanded_folder(folder), kind)


def count_media(folder: str) -> dict:
    """Счётчик для интерфейса: «Найдено: X видео»."""
    files = folder_files(folder, "media")
    videos = [f for f in files if Path(f["filename"]).suffix.lower() in MEDIA_EXT]
    images = [f for f in files if Path(f["filename"]).suffix.lower() in IMAGE_EXT]
    total_mb = round(sum(f["size_mb"] for f in files), 1)
    return {"videos": len(videos), "images": len(images),
            "total": len(files), "mb": total_mb}


def preset_media_selection(store, preset: dict,
                           kind: str | None = "media") -> dict:
    """Resolve the files for one publication format from one shared rule set.

    ``kind='media'`` follows the preset's post_format/media_type. Explicit
    ``photo``, ``carousel`` and ``stories`` are used by the worker for their
    secondary publication paths. Reels may fall back to uploaded ``media``
    files; stories may fall back to uploaded ``stories`` files. Legacy
    ``media_type='slideshow'`` presets also retain their uploaded image files.
    """
    preset = preset or {}
    requested = (kind or "media").strip().lower()
    if requested in ("media", ""):
        fmt = publication_format(preset)
    elif requested in ("story", "stories"):
        fmt = "stories"
    elif requested in ("photo", "photos"):
        fmt = "photo"
    elif requested in ("carousel",):
        fmt = "carousel"
    elif requested in ("video", "videos", "reels"):
        fmt = "reels"
    elif requested in ("covers", "avatars", "story_covers"):
        fmt = requested
    else:
        fmt = publication_format(preset)

    spec = {
        "reels": ("video_folder", "media", "reels"),
        "photo": ("photo_folder", "", "photo"),
        "carousel": ("photo_folder", "", "carousel"),
        "stories": ("story_folder", "stories", "stories"),
        "covers": ("cover_folder", "covers", "covers"),
        "avatars": ("avatar_folder", "avatars", "avatars"),
        "story_covers": ("story_cover_folder", "story_covers", "covers"),
    }
    field, fallback_kind, scan_kind = spec.get(
        fmt, ("video_folder", "media", "reels"))

    # Old ``slideshow`` presets stored their local source in video_folder and
    # uploaded assets under the generic ``media`` category. Prefer the newer
    # photo_folder when it exists, but keep the old field as a filtered
    # image-only fallback for those migrated rows.
    legacy_slideshow = (
        str(preset.get("media_type") or "").strip().lower() == "slideshow"
        and str(preset.get("post_format") or "").strip().lower()
        in ("", "reels"))
    if fmt in ("photo", "carousel") and legacy_slideshow:
        fallback_kind = "media"
        if not str(preset.get("photo_folder") or "").strip():
            field = "video_folder"

    raw_folder = str(preset.get(field) or "").strip()
    folder_path = _expanded_folder(raw_folder) if raw_folder else None
    folder_issue = ""
    files: list[dict] = []
    if not raw_folder:
        folder_issue = "не задана"
    elif folder_path is None or not folder_path.exists():
        folder_issue = "не существует"
    elif not folder_path.is_dir():
        folder_issue = "не является папкой"
    else:
        files = folder_files(str(folder_path), scan_kind)
        if not files:
            folder_issue = "не содержит файлов подходящего формата"

    fallback_used = False
    if not files and fallback_kind and preset.get("id"):
        uploaded = store.preset_files(int(preset["id"]), fallback_kind)
        files = _filter_files(uploaded, scan_kind)
        fallback_used = bool(files)

    return {
        "format": fmt,
        "folder_field": field,
        "folder": str(folder_path) if folder_path is not None else "",
        "folder_issue": folder_issue,
        "allowed_extensions": sorted(_allowed_extensions(scan_kind)),
        "fallback_kind": fallback_kind,
        "fallback_used": fallback_used,
        "files": files,
    }


def media_selection_warning(selection: dict) -> str:
    """Describe an unset/broken source path without hiding a valid fallback."""
    issue = str(selection.get("folder_issue") or "")
    if not issue:
        return ""
    fmt = str(selection.get("format") or "media")
    field = str(selection.get("folder_field") or "папка")
    path = str(selection.get("folder") or "—")
    allowed = "/".join(selection.get("allowed_extensions") or [])
    message = (f"формат {fmt}: папка {field} {issue} (путь: {path}; "
               f"подходящие расширения: {allowed or 'не заданы'})")
    if selection.get("fallback_used"):
        message += (f"; используется загруженная категория "
                    f"{selection.get('fallback_kind')} "
                    f"({len(selection.get('files') or [])} файлов)")
    elif not selection.get("files"):
        message += "; подходящие файлы не найдены"
    return message


def preset_media(store, preset: dict,
                 kind: str | None = "media") -> list[dict]:
    """Return filtered media from the configured folder or preset uploads."""
    return preset_media_selection(store, preset, kind)["files"]


def carousel_slide_range(preset: dict) -> tuple[int, int]:
    """Validated slide-count range for carousel and legacy slideshow presets."""
    preset = preset or {}
    fmt = publication_format(preset)
    if fmt != "carousel":
        return 1, 1

    media_type = str(preset.get("media_type") or "").strip().lower()
    post_format = str(preset.get("post_format") or "").strip().lower()
    legacy_slideshow = media_type == "slideshow" and post_format in ("", "reels")
    if legacy_slideshow:
        try:
            count = int(preset.get("slides_count") or 2)
        except (TypeError, ValueError):
            count = 2
        count = max(2, min(10, count))
        return count, count

    try:
        low = int(preset.get("carousel_min") or 2)
    except (TypeError, ValueError):
        low = 2
    try:
        high = int(preset.get("carousel_max") or preset.get("slides_count") or low)
    except (TypeError, ValueError):
        high = low
    low = max(2, min(10, low))
    high = max(low, min(10, high))
    return low, high


def pick_media_files(files: list[dict], count: int,
                     order: str = "random", *,
                     avoid: set[str] | None = None,
                     rng: random.Random | None = None) -> list[dict]:
    """Select ordered slides or story media from resolved file rows."""
    if not files or count <= 0:
        return []
    available = list(files)
    avoid_paths = {str(Path(path)) for path in (avoid or set())}
    fresh = [item for item in available
             if str(Path(item.get("path") or "")) not in avoid_paths]
    if not fresh:
        fresh = available
    count = max(1, min(int(count), len(fresh)))
    if order == "sequential":
        return fresh[:count]
    chooser = rng or random
    return chooser.sample(fresh, count) if count < len(fresh) else chooser.sample(fresh, len(fresh))


def spread(files: list[dict], total: int, *,
           rng: random.Random | None = None) -> list[dict]:
    """
    Раскладка файлов по публикациям — ROUND-ROBIN, а не кластерами.

    Что было не так (живой прогон): 20 постов и 3 исходника дали
    «1.mp4 ×7, 2.mp4 ×7, 3.mp4 ×6» — пять публикаций ПОДРЯД с одним и
    тем же роликом (и та же история с обложкой). Причина — деление
    total // len(files) и заливка одинаковых подряд.

    Как теперь:
      1. порядок файлов перемешивается (если не передан свой rng —
         системным random);
      2. выдаём по кругу: 1 → 2 → 3 → 1 → 2 → 3 …
      3. на стыке циклов повтор невозможен: если последний элемент
         прошлого круга совпал бы с первым следующего, порядок
         следующего круга сдвигается (ротация), а при двух файлах —
         просто чередование.

    Возвращает список длиной total (по элементу на публикацию).
    """
    if not files or total <= 0:
        return []
    r = rng or random
    order = list(files)
    r.shuffle(order)

    if len(order) == 1:
        return [order[0]] * total
    if len(order) >= total:
        # файлов хватает — берём разные, без повторов вообще
        return list(order[:total])

    out: list[dict] = []
    while len(out) < total:
        cycle = list(order)
        # стык циклов: первый файл нового круга не должен совпасть
        # с последним выданным
        if out and cycle[0] is out[-1]:
            cycle = cycle[1:] + cycle[:1]
        # круг перемешиваем заново, чтобы не было периода 1,2,3,1,2,3
        r.shuffle(cycle)
        if out:
            # после перемешивания проверяем стык ещё раз
            while cycle[0] is out[-1] and len(cycle) > 1:
                cycle.append(cycle.pop(0))
        out.extend(cycle)
    return out[:total]


def plan_files(store, preset: dict, total: int,
               unique: bool = True) -> list[dict]:
    """
    Какие файлы пойдут в публикации.

    unique=True  — берём разные файлы (по кругу после исчерпания),
    unique=False — один и тот же файл на все публикации (тестовый режим).
    shuffle=True у пресета — перемешать порядок файлов.
    """
    files = preset_media(store, preset, "media")
    if not files:
        return []
    if total <= 0:
        return []
    # files_per_acc — «сколько разных файлов на аккаунт».
    # 0 или 1 (значение по умолчанию у старых пресетов) означало бы
    # «один файл на всю пачку» — но в новой схеме с папкой это не так:
    # берём столько разных файлов, сколько есть, и раскладываем по кругу.
    # Явно заданное число >1 уважаем.
    want = int(preset.get("files_per_acc") or 0)
    if want <= 1:
        want = total
    if not unique:
        return [files[0]] * total
    if preset.get("shuffle_files"):
        files = list(files)
        random.shuffle(files)
    picked = files[:min(want, len(files))]
    if not picked:
        picked = [files[0]]
    return spread(picked, total)


def pick_cover(store, preset: dict, index: int = 0,
               covers: list[dict] | None = None) -> dict | None:
    """
    Обложка для публикации.

    Откуда берём: ТОЛЬКО папка обложек пресета (``cover_folder``). Файл из
    папки видео — это не обложка: туда кладут исходники, и случайный
    ``clip.mp4.jpg`` уехал бы на сервер как «обложка ролика».

    ``covers`` можно передать готовым списком — тогда папка не читается
    (используется тестами и вызывающим кодом, который уже отсканировал
    папку).

    ПРАВИЛО (новое): значение 0 в «Обложек на аккаунт» больше НЕ
    отключает обложки. Раньше `per <= 0` уходило в random.choice, а
    движок при 0 вообще не звал эту функцию — в лог писалось «обложка
    из ролика», и выбранная папка игнорировалась. Теперь:

      * тумблер `cover_on` выключен — обложек нет вообще (кадр из ролика);
      * тумблер включён, `covers_per_acc = 0` — ВСЕ обложки папки идут
        по кругу (перемешанный порядок, без повтора на стыке циклов);
      * тумблер включён, `covers_per_acc = N > 0` — берём N самых редко
        использованных и чередуем их по кругу.

    Раньше при covers_per_acc = 0 на все посты уходила одна и та же
    первая обложка — это и был баг «pinterest_..._htqepr.jpg на все
    ролики».

    Возвращает {"path", "id", "filename"} или None.
    """
    if not (flag_is_on(preset.get("cover_enabled"))
            or flag_is_on(preset.get("cover_on"))):
        return None
    # Обложка берётся ТОЛЬКО из папки обложек пресета (cover_folder). Раньше
    # откат шёл на загруженные вручную файлы, а при пустом cover_folder —
    # движок брал кадр из папки видео; в логе при этом писалось
    # «обложка из папки», и понять, откуда взялась картинка, было нельзя.
    folder = (preset.get("cover_folder") or "").strip()
    if covers is None:
        if not folder:
            return None
        covers = folder_files(folder, "covers")
    if not covers:
        return None

    # ─────────── ОБЛОЖКИ: ROUND-ROBIN, А НЕ «ВСЕГДА ПЕРВАЯ» ───────────
    #
    # Живой прогон: на все 20 роликов ушла ОДНА обложка
    # pinterest_..._htqepr.jpg. Так работала ветка per <= 0: она честно
    # возвращала covers[0] (первую по алфавиту) на каждый пост. При
    # covers_per_acc = 0 (значение по умолчанию) это и давало одну и ту
    # же картинку на всю пачку.
    #
    # Теперь поведение единое: обложки идут по кругу перемешанным
    # списком, без повтора на стыке циклов — ровно как исходные ролики.
    # covers_per_acc > 0 по-прежнему ограничивает НАБОР (берём N самых
    # редко использованных), но внутри набора тоже чередуем.
    per = int(preset.get("covers_per_acc") or 0)

    def _used(c: dict) -> int:
        # used_count в базе может быть NULL (колонка не заполнялась) —
        # int(None) дал бы сравнение None с int и падение
        return int(c.get("used_count") or 0)

    order = list(covers)
    if per > 0:
        order.sort(key=lambda c: (_used(c),
                                  str(c.get("filename") or "").lower()))
        order = order[:max(1, per)]
    else:
        order.sort(key=lambda c: str(c.get("filename") or "").lower())

    if len(order) == 1:
        log.info("обложка: %s (единственный файл %s)",
                 order[0].get("filename"), folder)
        return order[0]
    # Ротация с перемешиванием: index-й пост получает элемент из
    # круговой последовательности. Соседние индексы никогда не
    # совпадают, стык кругов тоже чистый (len(order) > 1).
    r = random.Random(f"cover:{preset.get('id')}:{len(order)}")
    r.shuffle(order)
    chosen = order[index % len(order)]
    # Имя выбранного файла — в лог задания: иначе «почему на этот ролик
    # ушла эта картинка» не разобрать (дефект с одной обложкой на всю пачку
    # так и выглядит извне).
    log.info("обложка: %s (индекс %s из %s, папка %s)",
             chosen.get("filename"), index, len(order), folder)
    return chosen


def pause_between(preset: dict) -> float:
    """
    Пауза между постами одного аккаунта — случайно в диапазоне пресета.

    Безопасные дефолты: 240–420 секунд (4–7 минут). Прежние 50–280 с
    держали один и тот же аккаунт в сети слишком часто: серия публикаций
    с интервалом меньше четырёх минут — типичный признак фермы.
    Пресет может переопределить, но «пусто в базе» больше не значит
    «лить как можно быстрее».
    """
    lo = max(60, int(preset.get("pause_min") or 240))
    hi = max(lo, int(preset.get("pause_max") or 420))
    return random.uniform(lo, hi)


def caption_for(preset: dict, account: str, index: int,
                filename: str = "", use_spintax: bool = True) -> str:
    """Текст публикации пресета со спинтаксом и макросами."""
    from . import captions
    if not preset.get("caption_on"):
        return ""
    return captions.render(preset.get("caption") or "", account=account,
                           index=index, filename=filename,
                           use_spintax=use_spintax)
