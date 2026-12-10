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
import random
import re
import shutil
from pathlib import Path

# Расширения — из общего модуля: раньше здесь был свой список без .avi,
# и .avi-ролик в одних местах считался видео, а в других нет.
from .media_types import IMAGE_EXT, MEDIA_EXT  # noqa: E401

log = logging.getLogger("kraken.presets")

KINDS = ("media", "covers", "avatars", "stories")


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


def scan(folder: Path, kind: str = "media") -> list[dict]:
    """Что лежит в папке: имя, путь, размер."""
    folder = Path(folder)
    if not folder.exists():
        return []
    allowed = IMAGE_EXT if kind == "covers" else MEDIA_EXT | IMAGE_EXT
    out = []
    for f in sorted(folder.iterdir()):
        if not f.is_file() or f.suffix.lower() not in allowed:
            continue
        out.append({"filename": f.name, "path": str(f),
                    "size_mb": round(f.stat().st_size / 1048576, 2)})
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
        allowed = IMAGE_EXT if kind == "covers" else (MEDIA_EXT | IMAGE_EXT)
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
    return scan(Path(folder).expanduser(), kind)


def count_media(folder: str) -> dict:
    """Счётчик для интерфейса: «Найдено: X видео»."""
    files = folder_files(folder, "media")
    videos = [f for f in files if Path(f["filename"]).suffix.lower() in MEDIA_EXT]
    images = [f for f in files if Path(f["filename"]).suffix.lower() in IMAGE_EXT]
    total_mb = round(sum(f["size_mb"] for f in files), 1)
    return {"videos": len(videos), "images": len(images),
            "total": len(files), "mb": total_mb}


def preset_media(store, preset: dict, kind: str = "media") -> list[dict]:
    """
    Откуда брать файлы пресета: сначала папка на диске, потом — то,
    что загружено внутрь папки пресета (старый способ).
    """
    field = {"media": "video_folder", "covers": "cover_folder",
             "stories": "story_folder"}.get(kind, "video_folder")
    folder = (preset.get(field) or "").strip()
    if folder:
        files = folder_files(folder, kind)
        if files:
            return files
    return store.preset_files(preset["id"], kind)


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
    # Выключатель обложек. В базе есть два поля: новое cover_enabled
    # («Ставить свою обложку») и старое cover_on. Читаем оба: у пресетов,
    # созданных до доработки, заполнено только cover_on, а у новых —
    # только cover_enabled. Проверка одного лишь cover_on молча
    # отключала обложки там, где тумблер включён.
    if not (preset.get("cover_enabled") or preset.get("cover_on")):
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
