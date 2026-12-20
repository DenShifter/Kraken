"""
Мост к твоему уникализатору креативов.

Контракт максимально простой — любой скрипт/exe, который принимает входной
файл и отдаёт обработанный:

    python my_uniq.py --in "{input}" --out "{output}" --seed {seed}

Плейсхолдеры:
    {input}   — путь к исходнику
    {output}  — куда положить результат (папка уже создана)
    {seed}    — случайное число, чтобы каждый прогон был разным
    {stem}    — имя файла без расширения
    {account} — имя аккаунта, под который готовится креатив

Если твой уникализатор — Python-модуль, можно не звать процесс, а положить
файл plugins/my_uniq.py с функцией:

    def uniquify(src: Path, dst: Path, seed: int, account: str) -> Path

и указать в настройках режим "python".
"""
from __future__ import annotations

import importlib.util
import logging
import random
import shlex
import subprocess
import time
from pathlib import Path

from .process import no_console_kwargs

log = logging.getLogger("igauto.uniqueizer")


class UniqError(Exception):
    pass


def have_ffmpeg() -> bool:
    """
    Есть ли ffmpeg — от этого зависит встроенная уникализация.

    Раньше требовался ещё и ffprobe, хотя модуль его НЕ вызывает ни
    разу. В сборках, где ffprobe подменён копией ffmpeg, проверка
    `shutil.which` проходила, но любой вызов падал — и уникализация
    тихо отключалась. Достаточно ffmpeg; путь ищем и рядом с
    программой, а не только в PATH.
    """
    from .deep_unique import ffmpeg_path
    return bool(ffmpeg_path())


def build_filters(meta: bool, noise: bool, color: bool,
                  seed: int) -> tuple[str, list[str]]:
    """
    Собирает фильтр-цепочку ffmpeg для уникализации.

      • Метаданные  — перезапись контейнера: сдвиг даты, чистка тегов,
                      другой энкодер-тег. Меняет «отпечаток» файла, не картинку.
      • Шум/зерно   — noise=alls=N:allf=t+u с силой 2..5. Глазом незаметно,
                      но у каждого кадра свои пиксели → нет совпадения по хешу.
      • Цвет        — лёгкие eq (яркость/контраст/насыщенность) в пределах
                      ±0.02..0.04, чтобы не «портить» ролик, но сбить
                      перцептивный хеш.

    Все параметры берутся из seed: каждый ролик уникализируется по-своему,
    два прогона одного файла дают разные результаты.
    """
    rng = random.Random(seed)
    vf: list[str] = []

    if noise:
        strength = rng.randint(2, 5)
        vf.append(f"noise=alls={strength}:allf=t+u")

    if color:
        bright = round(rng.uniform(-0.03, 0.03), 3)
        contrast = round(rng.uniform(0.97, 1.03), 3)
        sat = round(rng.uniform(0.97, 1.05), 3)
        vf.append(f"eq=brightness={bright}:contrast={contrast}:saturation={sat}")

    # метаданные — это не видеоряд, а параметры запуска
    out_args: list[str] = []
    if meta:
        out_args += [
            "-map_metadata", "-1",          # выкинуть все теги исходника
            "-fflags", "+bitexact",         # без служебных флагов
            "-flags:v", "+bitexact",
            "-flags:a", "+bitexact",
        ]
    return ",".join(vf), out_args


def run_builtin(src: Path, dst: Path, *, meta: bool = True, noise: bool = True,
                color: bool = True, timeout: int = 900,
                documentary: bool = True, binary: bool = True,
                model: str = "", software: str = "") -> Path:
    """
    Встроенная уникализация через ffmpeg — работает из коробки.

    Оригинал НЕ трогаем: читаем src, пишем новый файл dst во временной папке.

    Три уровня (п.2 ТЗ):
      • документальный (documentary=True) — контейнер как с iPhone:
        все метаданные исходника вырезаются (-map_metadata -1,
        -fflags +bitexact), пишутся com.apple.quicktime.make/model/
        software и creation_time в пределах 1–48 часов назад;
      • бинарный (binary=True) — микро-сдвиги, которые меняют MD5/SHA/
        pHash, но не видны глазом: случайный CRF ±2, случайный GOP,
        кроп/масштаб 1–2 %, яркость/контраст/насыщенность 1–2 %,
        аудио AAC с переменным битрейтом и сдвигом темпа ±0.3–0.6 %;
      • атом free со случайными 16–64 байтами — гарантия нового хеша
        даже если фильтры отработали вхолостую.
    """
    if not have_ffmpeg():
        raise UniqError("ffmpeg не найден. Поставь его (start.bat подскажет) "
                        "или включи внешний уникализатор в настройках.")

    from . import media as _media
    from .deep_unique import ffmpeg_path as _ffmpeg_path

    dst.parent.mkdir(parents=True, exist_ok=True)
    seed = random.randint(100000, 9999999)
    vf, _extra_old = build_filters(meta, noise, color, seed)

    # ── бинарный уровень: сдвиги, не меняющие картинку ──
    vf_parts = [v for v in [vf] if v]
    if binary:
        # кроп/масштаб 1–2 % → сдвиг сетки пикселей, новый pHash
        vf_parts.append(_media.scale_filter(1080, 1920))
    vf = ",".join(vf_parts)

    if not vf and not (meta or documentary):
        # все тумблеры выключены — нечего делать
        raise UniqError("все тумблеры уникализации выключены")

    crf = 20
    if binary:
        # CRF плавает ±2: битрейт у каждой копии свой
        crf = random.randint(18, 22)

    # Путь к ffmpeg берём из media.ffmpeg_path(): на Windows и в
    # портативной сборке бинарника нет в PATH, и хардкод "ffmpeg"
    # ронял уникализацию с FileNotFoundError.
    cmd = [_ffmpeg_path() or "ffmpeg", "-y", "-i", str(src)]
    if vf:
        cmd += ["-vf", vf]
    cmd += [
        "-c:v", "libx264", "-preset", "veryfast",
        *(_media.binary_jitter_args(crf=crf) if binary
          else ["-crf", "20", "-pix_fmt", "yuv420p"]),
    ]

    # ── аудио: переменный битрейт + сдвиг темпа ──
    if binary:
        cmd += _media.audio_jitter_args()
    else:
        cmd += ["-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "2"]

    # ── документальный уровень: iPhone-метаданные ──
    if documentary:
        cmd += _media.documentary_meta_args(model=model, software=software,
                                            salt=seed)
    elif meta:
        cmd += ["-map_metadata", "-1", "-fflags", "+bitexact",
                "-flags:v", "+bitexact", "-flags:a", "+bitexact"]

    cmd += [str(dst)]

    log.info("встроенная уникализация: %s", " ".join(cmd))
    started = time.time()
    try:
        res = subprocess.run(
            cmd, **no_console_kwargs(capture_output=True, text=True,
                                     timeout=timeout))
    except subprocess.TimeoutExpired as exc:
        raise UniqError(f"ffmpeg висел дольше {timeout}s") from exc

    if res.returncode != 0:
        raise UniqError(f"ffmpeg код {res.returncode}: "
                        f"{(res.stderr or '')[-400:]}")

    if not dst.exists() or dst.stat().st_size < 1024:
        raise UniqError("ffmpeg не создал выходной файл")

    # ── free-атом: гарантия другого MD5/SHA даже при пустых фильтрах ──
    if binary:
        atom = _media.push_free_atom(dst, _media.random_atom_bytes())
        log.debug("free-атом %s: %s", dst.name, "записан" if atom else "не вышел")

    # ── самопроверка и затирка следов пересборки ──
    # -map_metadata -1 чистит контейнер, но libx264 пишет свою подпись
    # в первый SEI-блок битстрима («x264 - core 165 ...»), и оттуда её
    # не убирает ни один ключ ffmpeg. Поэтому после сборки ищем метки
    # в байтах файла и заменяем их равнодлинно (структура не ломается).
    if documentary:
        scrubbed = _media.scrub_generator_traces(dst)
        if scrubbed:
            log.info("уникализация: затерты метки кодера: %s",
                     ", ".join(scrubbed))
        traces = _media.has_generator_traces(dst)
        if traces:
            log.warning("уникализация: в контейнере остались метки %s",
                        ", ".join(traces))

    log.info("уникализация готова за %.1fs (seed %s, фильтры: %s)",
             time.time() - started, seed, vf or "метаданные")
    return dst


def run_command(template: str, src: Path, dst: Path, account: str = "",
                timeout: int = 900) -> Path:
    if not template.strip():
        raise UniqError("Команда уникализатора не задана")

    dst.parent.mkdir(parents=True, exist_ok=True)
    seed = random.randint(100000, 9999999)

    cmd = template.format(
        input=shlex.quote(str(src)),
        output=shlex.quote(str(dst)),
        seed=seed,
        stem=shlex.quote(src.stem),
        account=shlex.quote(account or "default"),
    )

    log.info("уникализатор: %s", cmd)
    started = time.time()
    try:
        res = subprocess.run(
            cmd, shell=True,
            **no_console_kwargs(capture_output=True, text=True,
                                timeout=timeout))
    except subprocess.TimeoutExpired as exc:
        raise UniqError(f"уникализатор висел дольше {timeout}s") from exc

    if res.returncode != 0:
        raise UniqError(
            f"код {res.returncode}: {(res.stderr or res.stdout)[-400:]}")

    if not dst.exists() or dst.stat().st_size < 1024:
        raise UniqError("уникализатор не создал выходной файл")

    log.info("уникализация готова за %.1fs", time.time() - started)
    return dst


def run_python(plugin_path: str, src: Path, dst: Path, account: str = "",
               timeout: int = 900) -> Path:
    """Загружает plugins/xxx.py и вызывает uniquify(src, dst, seed, account)."""
    path = Path(plugin_path)
    if not path.exists():
        raise UniqError(f"Плагин не найден: {path}")

    spec = importlib.util.spec_from_file_location("uniq_plugin", path)
    if spec is None or spec.loader is None:
        raise UniqError(f"Не удалось загрузить плагин {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    fn = getattr(module, "uniquify", None)
    if not callable(fn):
        raise UniqError("В плагине нет функции uniquify(src, dst, seed, account)")

    dst.parent.mkdir(parents=True, exist_ok=True)
    seed = random.randint(100000, 9999999)
    result = fn(src, dst, seed, account)
    out = Path(result) if result else dst
    if not out.exists():
        raise UniqError("Плагин не вернул существующий файл")
    return out


def native_ios_name(platform: str = "ios", ext: str = ".mp4") -> str:
    """
    Нативное имя файла для iPhone-аккаунта.

    Формат камеры/галереи iOS: IMG_1234.mp4. Ни «uniq», ни «kraken»,
    ни имени исходника — раньше все копии одного ролика получали
    одинаковый хвост `<stem>_uniq_<timestamp>`, и по имени файла было
    видно, что это пересборка.
    """
    import random as _r
    # Ровно формат камеры: IMG_ + 4 цифры. Никаких хвостовых букв —
    # в галерее iOS они не встречаются и выдают генератор.
    return f"IMG_{_r.randint(1000, 9999)}{ext}"


def trim_uuid_name(ext: str = ".MOV") -> str:
    """Второй нативный вариант: trim.<UUID>.MOV (как делает «Обрезка» iOS)."""
    import uuid as _uuid
    return f"trim.{str(_uuid.uuid4()).upper()}{ext}"


def process(src: Path, work_dir: Path, *, enabled: bool, mode: str = "builtin",
            command: str = "", plugin: str = "", account: str = "",
            timeout: int = 900, stamp: str = "",
            meta: bool = True, noise: bool = True, color: bool = True,
            platform: str = "ios", ext: str = ".mp4",
            ios_name: bool = True) -> tuple[Path, str]:
    """
    Главная точка входа. Возвращает (путь_к_файлу, статус).

    Режимы:
      builtin — встроенный ffmpeg (по умолчанию): ничего ставить не нужно,
                кроме самого ffmpeg. Оригинал не трогается.
      command — внешний скрипт/exe через шаблон команды (опция);
      python  — плагин plugins/xxx.py (опция).

    Имя результата:
      ios_name=True  — нативное для iPhone: IMG_1234.mp4 (по умолчанию
                       для platform=ios), новое на КАЖДУЮ публикацию;
      иначе          — прежняя схема со stamp.

    Если уникализатор выключен или упал — отдаёт исходник, чтобы залив не встал.
    """
    if not enabled:
        return src, "skipped"

    is_ios = (platform or "ios").strip().lower() == "ios"
    if is_ios and ios_name:
        # имя не зависит ни от исходника, ни от хэша: каждый пост — новый файл
        name = trim_uuid_name(".MOV") if random.random() < 0.15 \
            else native_ios_name("ios", ext)
        dst = work_dir / f"{stamp}{name}"
        # IMG_XXXX — конечное пространство в 9000 имён. Проверяем
        # существующие файлы и перевыбираем имя, чтобы публикации не
        # перезаписывали друг друга при пакетной загрузке.
        for _ in range(32):
            if not dst.exists():
                break
            name = native_ios_name("ios", ext)
            dst = work_dir / f"{stamp}{name}"
        if dst.exists():
            # Практически недостижимо, но collision-safe fallback
            # остаётся нативным вариантом iOS.
            dst = work_dir / f"{stamp}{trim_uuid_name('.MOV')}"
    else:
        dst = work_dir / f"{stamp}{src.stem}_uniq_{int(time.time())}{ext}"
    def remove_partial_output() -> None:
        try:
            if dst.is_symlink():
                dst.unlink()
                return
            if dst.exists() and dst.resolve() != src.resolve():
                dst.unlink()
        except (OSError, RuntimeError, ValueError) as cleanup_exc:
            log.debug("не удалось убрать частичный рендер %s: %s",
                      dst.name, type(cleanup_exc).__name__)

    try:
        if mode == "builtin":
            out = run_builtin(src, dst, meta=meta, noise=noise, color=color,
                              timeout=timeout)
        elif mode == "python":
            out = run_python(plugin, src, dst, account, timeout)
        else:
            out = run_command(command, src, dst, account, timeout)
        return out, "done"
    except UniqError as exc:
        remove_partial_output()
        log.warning("уникализатор упал (%s), льём исходник", exc)
        return src, f"error: {exc}"
    except Exception:
        remove_partial_output()
        raise
