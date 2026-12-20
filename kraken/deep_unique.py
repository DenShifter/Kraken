"""
KRAKEN · глубокая уникализация видео (4 слоя, уровень KODA).

Чем отличается от `uniqueizer.run_builtin`
------------------------------------------
Старый режим трогал три вещи: шум, eq и метаданные. Он сбивает SHA-256,
но перцептивный хеш и покадровая структура остаются прежними — по ним
платформы и склеивают «это тот же ролик».

Здесь четыре независимых слоя, каждый меняет свой уровень восприятия:

  1. ВИЗУАЛЬНЫЙ
     • микро-поворот 0.35°–0.75° с компенсирующим авто-зумом
       и crop до исходного размера (подложка 9:16 — отдельный слой);
     • сдвиг скорости 0.98x–1.02x — меняет тайминги кадров;
     • деликатная цветокоррекция eq + colorbalance;
     • невидимый шум + лёгкий unsharp, чтобы ролик НЕ мылился.

  2. АУДИО
     • синхронный сдвиг питча и темпа ±0.8%–1.5% (rubberband/asetrate);
     • лёгкая эквализация;
     • подмешивание шума −60 dB;
     • рандомизация AAC-битрейта.

  3. КОНТЕЙНЕР
     • libx264 CRF 18–20, профиль high, yuv420p;
     • `-map_metadata -1` — ни следа Lavf;
     • метаданные экспорта Apple iPhone QuickTime.

  4. АНТИДУБЛЬ
     • каждый файл получает свой seed: два прогона одного исходника
       дают разные SHA-256 и разный pHash.

Почему не «портит качество»
---------------------------
Поворот компенсируется зумом (z = 1/cos θ + запас), поэтому чёрных углов
не появляется и кадр не обрезается по краям. Unsharp идёт ПОСЛЕ зума и
шума и возвращает резкость, которую обычно съедает перекодирование.
CRF 18–20 при исходном битрейте даёт визуально неотличимый результат.
"""
from __future__ import annotations

import logging
import math
import random
import os
import shlex
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .process import no_console_kwargs

log = logging.getLogger("kraken.deepuniq")


class DeepUniqError(Exception):
    pass


class DeepUniqCancelled(DeepUniqError):
    """The active FFmpeg child was stopped by the owning job."""


# ------------------------------------------------------------------ утилиты

def have_ffmpeg() -> bool:
    """
    Достаточно одного ffmpeg.

    ffprobe больше не нужен: размеры и аудиодорожку читаем из вывода
    `ffmpeg -i`. Это и надёжнее — в некоторых сборках ffprobe подменён
    копией ffmpeg и молча не отвечает.
    """
    return bool(ffmpeg_path())


def ffmpeg_path() -> str:
    """
    Полный путь к ffmpeg: PATH, затем папка рядом с программой.

    Одного shutil.which мало. На Windows пользователь кладёт ffmpeg.exe
    в папку KRAKEN или в bin рядом — в PATH его при этом нет, и сервер,
    запущенный двойным щелчком по start.bat, отвечал «ffmpeg не найден»,
    хотя файл лежит рядом. Ищем по порядку:
      1) PATH;
      2) папка с run.py (корень KRAKEN);
      3) её подпапки bin/ и ffmpeg/;
      4) /home/user/bin — сборка внутри контейнера.
    Возвращает путь или "" — тогда уникализация уходит в откат.
    """
    found = shutil.which("ffmpeg")
    if found:
        return found
    names = ("ffmpeg.exe", "ffmpeg") if os.name == "nt" else ("ffmpeg",)
    here = Path(__file__).resolve().parent
    from .paths import PROG_DIR
    roots = [here, here.parent, PROG_DIR, here / "bin", here.parent / "bin",
             PROG_DIR / "bin", here / "ffmpeg", here.parent / "ffmpeg",
             PROG_DIR / "ffmpeg", Path("/home/user/bin")]
    for root in roots:
        for name in names:
            cand = root / name
            try:
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue
    return ""


_PROCESS_POLL_INTERVAL = 0.2
_PROCESS_TERMINATE_GRACE_SECONDS = 2.0


def _terminate_and_reap(process) -> None:
    """Stop a child and always drain/reap it, escalating terminate to kill."""
    if process.poll() is None:
        try:
            process.terminate()
        except OSError:
            # It may have exited between poll() and terminate().
            pass
    try:
        process.communicate(timeout=_PROCESS_TERMINATE_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            # It may have exited between the grace timeout and kill().
            pass
        try:
            process.communicate()
        except BaseException:
            # communicate() normally waits and reaps. Keep an explicit final
            # wait as a fallback if a platform's pipe handling itself failed.
            try:
                process.wait()
            except Exception:  # noqa: BLE001
                pass
            raise


def _communicate(cmd: list[str], timeout: int, *, should_stop=None
                 ) -> subprocess.CompletedProcess:
    """Run one child with captured output and responsive cooperative stop."""
    log.debug("ffmpeg: %s", " ".join(cmd))
    process = subprocess.Popen(
        cmd, **no_console_kwargs(stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True))
    deadline = time.monotonic() + max(0.0, float(timeout))
    try:
        while True:
            if callable(should_stop) and should_stop():
                raise DeepUniqCancelled("FFmpeg остановлен пользователем")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DeepUniqError(f"ffmpeg висел дольше {timeout}s")
            try:
                stdout, stderr = process.communicate(
                    timeout=min(_PROCESS_POLL_INTERVAL, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
    except BaseException:
        try:
            _terminate_and_reap(process)
        except Exception as cleanup_exc:  # noqa: BLE001
            log.warning("ffmpeg child cleanup failed: %s", cleanup_exc)
        raise
    return subprocess.CompletedProcess(
        cmd, process.returncode, stdout=stdout, stderr=stderr)


def _run(cmd: list[str], timeout: int, *, should_stop=None,
         check: bool = True) -> subprocess.CompletedProcess:
    res = _communicate(cmd, timeout, should_stop=should_stop)
    if check and res.returncode != 0:
        raise DeepUniqError(
            f"ffmpeg код {res.returncode}: {(res.stderr or '')[-500:]}")
    return res


_RE_STREAM = __import__("re").compile(
    r"Stream #\d+:\d+.*?: (Video|Audio): .*?(?:(\d{2,5})x(\d{2,5}))?")
_RE_DUR = __import__("re").compile(r"Duration: (\d+):(\d+):(\d+\.?\d*)")


def probe_streams(path: Path, *, should_stop=None) -> dict:
    """
    Разбирает вывод `ffmpeg -i` — без ffprobe.

    ПОЧЕМУ НЕ ffprobe. В сборках, где ffprobe подменён копией ffmpeg
    (одинаковый размер файла — типичный признак), любой вызов с
    -show_entries/-select_streams падает с «Unrecognized option», а
    мы получаем тихий False и думаем, что аудио в ролике нет. Отсюда
    молча пропадал весь аудио-слой уникализации.

    `ffmpeg -i` печатает ту же информацию в stderr и есть всегда.
    """
    info = {"has_audio": False, "has_video": False,
            "width": 1080, "height": 1920, "duration": 0.0,
            "audio_sample_rate": 44100}
    try:
        res = _run(
            [ffmpeg_path() or "ffmpeg", "-hide_banner", "-i", str(path)],
            timeout=60, should_stop=should_stop, check=False)
    except DeepUniqCancelled:
        raise
    except Exception:  # noqa: BLE001
        return info
    text = (res.stderr or "") + (res.stdout or "")

    for line in text.splitlines():
        low = line.lower()
        if "stream #" not in low:
            continue
        if "audio:" in low:
            info["has_audio"] = True
            rate = __import__("re").search(r"\b(\d{4,6})\s*Hz\b", line)
            if rate:
                info["audio_sample_rate"] = int(rate.group(1))
        if "video:" in low:
            info["has_video"] = True
            m = __import__("re").search(r"(\d{2,5})x(\d{2,5})", line)
            if m:
                info["width"], info["height"] = int(m.group(1)), int(m.group(2))

    m = _RE_DUR.search(text)
    if m:
        hh, mm, ss = int(m.group(1)), int(m.group(2)), float(m.group(3))
        info["duration"] = hh * 3600 + mm * 60 + ss
    return info


def probe_audio(path: Path) -> bool:
    """Есть ли в файле аудиодорожка."""
    return bool(probe_streams(path)["has_audio"])


def probe_size(path: Path) -> tuple[int, int, float]:
    """(ширина, высота, длительность) — для подложки и таймингов."""
    info = probe_streams(path)
    return info["width"], info["height"], info["duration"]


# ------------------------------------------------------- слой 1: визуальный

def _overlay_static_args(opts: dict, w: int, h: int) -> tuple[str, str]:
    """
    Геометрия статического оверлея — БЕЗ рандома.

    Требование: размер, позиция и прозрачность, заданные в пресете, не
    должны «плавать» от ролика к ролику. Иначе оверлей то больше, то
    меньше, то съезжает — это видно в ленте и выглядит как брак, а не
    как уникализация. Рандомно выбирается только САМ ФАЙЛ из папки.

    Возвращает (фильтр-для-подготовки-оверлея, x:y для overlay).
    """
    opacity = max(0.0, min(1.0, float(opts.get("overlay_opacity", 25)) / 100))
    scale = max(0.05, min(2.0, float(opts.get("overlay_scale", 100)) / 100))
    pos = (opts.get("overlay_pos") or "center").lower()
    ox = int(opts.get("overlay_x", 0) or 0)
    oy = int(opts.get("overlay_y", 0) or 0)

    # размер оверлея — от КАДРА, а не от исходного разрешения картинки:
    # один и тот же PNG на 1080×1920 и на 720×1280 должен занимать
    # одинаковую долю экрана
    ow, oh = int(w * scale), int(h * scale)
    # ВАЖНО: format=rgba идёт ПЕРВЫМ. Если PNG действительно с альфой,
    # colorchannelmixer=aa сам по себе прозрачности не создаёт — она уже
    # в пикселях. Но у видео-оверлеев (.mp4/.mov) альфа-канала нет вовсе:
    # без явного format=rgba overlay съедал кадр целиком, заливая видео
    # чёрным прямоугольником.
    prep = (f"format=rgba,scale={ow}:{oh}:force_original_aspect_ratio=decrease,"
            f"colorchannelmixer=aa={opacity:.3f}")

    # ── ПОЗИЦИЯ ──
    # Раньше поддерживались только center и full, а top/bottom/*-left/
    # *-right молча падали в «0:0» — оверлей всегда липнул к верхнему
    # левому углу, и выбор позиции в интерфейсе ни на что не влиял.
    if pos in ("full", "stretch"):
        return prep, "0:0"
    if pos == "center":
        return prep, "(W-w)/2:(H-h)/2"
    if pos in ("top", "top-center"):
        return prep, "(W-w)/2:0"
    if pos in ("bottom", "bottom-center"):
        return prep, "(W-w)/2:H-h"
    if pos == "left":
        return prep, "0:(H-h)/2"
    if pos == "right":
        return prep, "W-w:(H-h)/2"
    if pos == "top-left":
        return prep, "0:0"
    if pos == "top-right":
        return prep, "W-w:0"
    if pos == "bottom-left":
        return prep, "0:H-h"
    if pos == "bottom-right":
        return prep, "W-w:H-h"
    if pos in ("custom", "manual"):
        # проценты от кадра: overlay_x/overlay_y = 0..100
        px = max(0, min(100, ox)) / 100
        py = max(0, min(100, oy)) / 100
        return prep, f"(W-w)*{px:.4f}:(H-h)*{py:.4f}"
    # неизвестное значение — центр, а не левый верхний угол
    log_msg = f"overlay_pos={pos!r} не распознан — ставлю по центру"
    print(f"[deep_unique] {log_msg}")
    return prep, "(W-w)/2:(H-h)/2"


def build_visual_filter(rng: random.Random, *, w: int, h: int,
                        bg_image: str = "", use_rotate: bool = True,
                        overlay_file: str = "",
                        opts: dict | None = None
                        ) -> tuple[str, str, dict]:
    """Собрать видео-граф; каждый слой управляется своим флагом opts."""
    o = dict(opts or {})
    on = lambda k, d=1: bool(int(o.get(k, d) or 0))  # noqa: E731

    angle = rng.uniform(0.35, 0.75)
    theta = math.radians(angle)
    rotate_on = bool(use_rotate) and on("rotate", 1)
    # speed — реальная скорость воспроизведения; PTS видео и atempo аудио
    # используют взаимно обратные коэффициенты, чтобы сохранить A/V sync.
    speed = rng.uniform(0.98, 1.02) if on("speed", 1) else 1.0
    pts_factor = 1.0 / speed

    parts: list[str] = []
    inputs: dict = {"bg": None, "overlay": None}
    next_idx = 1
    foreground = "[0:v]"
    if rotate_on:
        # Малый случайный сдвиг crop (до 0.5% кадра) сохраняет целевой
        # размер, но не фиксирует все копии на одном и том же пиксельном
        # окне. Ограничиваем его чётными числами для yuv420p.
        max_dx = (int(w * 0.005) // 2) * 2
        max_dy = (int(h * 0.005) // 2) * 2
        if w >= 256 and max_dx == 0:
            max_dx = 2
        if h >= 256 and max_dy == 0:
            max_dy = 2
        dx = rng.choice(tuple(range(-max_dx, max_dx + 1, 2))) if max_dx else 0
        dy = rng.choice(tuple(range(-max_dy, max_dy + 1, 2))) if max_dy else 0
        crop = (f"crop={w}:{h}:x='(iw-{w})/2+{dx}':"
                f"y='(ih-{h})/2+{dy}'")
        parts.append(
            f"[0:v]rotate={theta:.5f}:fillcolor=black,"
            f"scale=iw*1.04:ih*1.04,{crop}[rotated]")
        foreground = "[rotated]"

    use_bg = bool(bg_image) and on("bg_on", 1 if bg_image else 0)
    if use_bg:
        bscale = max(0.85, min(0.95,
                               float(o.get("bg_scale", 90) or 90) / 100))
        blur = max(0.1, min(50.0,
                            float(o.get("bg_blur", 26)
                                  if o.get("bg_blur") is not None else 26)))
        dark = max(0.0, min(50.0,
                            float(o.get("bg_dark", 10)
                                  if o.get("bg_dark") is not None else 10))) / 100
        parts += [
            f"[{next_idx}:v]scale={w}:{h}:force_original_aspect_ratio=increase,"
            f"crop={w}:{h},gblur=sigma={blur:.1f},"
            f"eq=brightness=-{dark:.2f}:saturation=0.92[bg]",
            f"{foreground}scale={int(w * bscale)}:{int(h * bscale)}:"
            f"force_original_aspect_ratio=decrease[fg]",
        ]
        inputs["bg"] = next_idx
        next_idx += 1
        dx = int(rng.uniform(-0.02, 0.02) * w)
        dy = int(rng.uniform(-0.03, 0.03) * h)
        parts.append(f"[bg][fg]overlay=(W-w)/2+({dx}):(H-h)/2+({dy})[comp]")
        src = "[comp]"
        mode = f"подложка {bscale * 100:.0f}%"
        if rotate_on:
            mode += f", поворот {angle:.2f}°"
    elif rotate_on:
        src = foreground
        mode = f"поворот {angle:.2f}°"
    else:
        parts.append("[0:v]null[comp]")
        src = "[comp]"
        mode = "без геометрии"

    chain: list[str] = []
    if on("color", 1):
        brightness = round(rng.uniform(-0.018, 0.018), 4)
        contrast = round(rng.uniform(0.985, 1.015), 4)
        saturation = round(rng.uniform(0.985, 1.02), 4)
        gamma = round(rng.uniform(0.99, 1.01), 4)
        rs = round(rng.uniform(-0.012, 0.012), 4)
        gs = round(rng.uniform(-0.012, 0.012), 4)
        bs = round(rng.uniform(-0.012, 0.012), 4)
        chain += [
            f"eq=brightness={brightness}:contrast={contrast}:"
            f"saturation={saturation}:gamma={gamma}",
            f"colorbalance=rs={rs}:gs={gs}:bs={bs}",
        ]
    if on("noise", 1):
        chain.append(f"noise=alls={rng.randint(2, 4)}:allf=t+u")
    if on("rgbshift", 1):
        red_shift = rng.choice((-2, -1, 1, 2))
        chain.append(f"rgbashift=rh={red_shift}:bh={-red_shift}")
    # Резкость после цветовых сдвигов помогает сохранить мелкий текст.
    chain.append(f"unsharp=5:5:{rng.uniform(0.25, 0.45):.2f}:5:5:0.0")
    if on("speed", 1):
        chain.append(f"setpts=PTS*{pts_factor:.6f}")

    if overlay_file and on("overlay_on", 1):
        prep, xy = _overlay_static_args(o, w, h)
        parts.append(f"[{next_idx}:v]{prep}[ovl]")
        inputs["overlay"] = next_idx
        if chain:
            parts.append(f"{src}{','.join(chain)}[base]")
        else:
            parts.append(f"{src}null[base]")
        parts.append(f"[base][ovl]overlay={xy}:format=auto:shortest=1[ovl_out]")
        parts.append("[ovl_out]format=yuv420p[vout]")
        mode += ", оверлей"
    elif chain:
        parts.append(f"{src}{','.join(chain)},format=yuv420p[vout]")
    else:
        parts.append(f"{src}format=yuv420p[vout]")

    inputs["speed"] = speed
    return ";".join(parts), f"{mode}, {speed:.3f}x", inputs


def build_audio_filter(rng: random.Random, speed: float,
                       sample_rate: int = 44100,
                       output_sample_rate: int | None = None) -> str:
    """Сдвиг питча, синхронный темп и тихий шум без сдвига тайминга."""
    try:
        input_rate = int(sample_rate)
    except (TypeError, ValueError):
        input_rate = 44100
    if input_rate < 8000 or input_rate > 192000:
        input_rate = 44100
    try:
        output_rate = int(output_sample_rate or input_rate)
    except (TypeError, ValueError):
        output_rate = input_rate
    if output_rate not in (44100, 48000):
        output_rate = 44100
    shift = rng.uniform(0.008, 0.015) * rng.choice((-1, 1))
    shifted_rate = int(input_rate * (1 + shift))
    pitch_tempo = 1.0 / (1 + shift)
    speed = max(0.98, min(1.02, float(speed or 1.0)))
    eq = (f"equalizer=f=85:t=q:w=1:g={rng.uniform(-1.6, -0.8):.2f},"
          f"equalizer=f=7200:t=q:w=1.2:g={rng.uniform(0.3, 0.9):.2f}")
    # asetrate использует фактическую частоту ИСХОДНИКА. После этого
    # ресемплируем к выбранной выходной частоте, компенсируем pitch-tempo,
    # затем применяем ту же скорость, что и к video setpts.
    return (f"[0:a]asetrate={shifted_rate},aresample={output_rate},"
            f"atempo={pitch_tempo:.6f},{eq},"
            f"volume={rng.uniform(0.97, 1.0):.3f},"
            f"atempo={speed:.6f}[amain];"
            f"anoisesrc=c=pink:r={output_rate}:a=0.001[n];"
            f"[amain][n]amix=inputs=2:duration=first:dropout_transition=0:"
            f"normalize=0,asetpts=PTS-STARTPTS")


# ------------------------------------------------ слой 3: контейнер и теги

APPLE_META = [
    # Экспорт Apple iPhone QuickTime.
    #
    # ПОЧЕМУ ПРОСТО `make=Apple`, а не `com.apple.quicktime.make`:
    # ffmpeg НЕ ЗНАЕТ ключей с точками в начале и молча их выбрасывает —
    # проверено прогоном, в файле не оставалось ни одного тега. Чтобы
    # записать произвольный ключ в атомы MP4, нужен
    # `-movflags +use_metadata_tags` (см. build_container_args), а ключ
    # пишется коротким именем. Instagram читает как раз эти атомы.
    "-metadata", "make=Apple",
    "-metadata", "model=iPhone 16 Pro",
    "-metadata", "software=18.3",
    "-metadata", "creation_time={date}",
    "-metadata", "com.apple.quicktime.creationdate={date}",
    # обработчики дорожек — как у настоящего iPhone-экспорта
    "-metadata:s:v", "handler_name=Core Media Video",
    "-metadata:s:a", "handler_name=Core Media Audio",
]


def build_container_args(rng: random.Random, *, with_audio: bool,
                         date: str = "", opts: dict | None = None,
                         audio_sample_rate: int | None = None,
                         audio_bitrate_kbps: int | None = None) -> list[str]:
    """Параметры кодека, контейнера и опциональной очистки метаданных."""
    o = dict(opts or {})
    meta_on = bool(int(o.get("meta", o.get("uniq_meta", 1)) or 0))
    lo = max(18, min(20, int(o.get("crf_min", 18) or 18)))
    hi = max(lo, min(20, int(o.get("crf_max", 20) or 20)))
    crf = rng.randint(lo, hi)
    args = [
        "-c:v", "libx264", "-preset", "medium", "-crf", str(crf),
        "-profile:v", "high", "-level", "4.1",
        "-pix_fmt", "yuv420p",
        "-color_range", "tv", "-colorspace", "bt709",
        "-color_primaries", "bt709", "-color_trc", "bt709",
        "-x264-params", "aq-mode=3:psy-rd=1.0,0.15:deblock=-1,-1",
    ]
    if meta_on:
        # Удаляем глобальные, потоковые и chapter-теги до того, как
        # записывать новый набор метаданных. -map_metadata без :s не
        # гарантирует очистку тегов каждого аудио-/видеопотока.
        args += ["-map_metadata", "-1", "-map_metadata:s", "-1",
                 "-map_chapters", "-1",
                 "-movflags", "+faststart+use_metadata_tags",
                 "-fflags", "+bitexact"]
    else:
        args += ["-movflags", "+faststart"]

    if with_audio:
        sample_rate = (int(audio_sample_rate) if audio_sample_rate
                       else rng.choice((44100, 48000)))
        bitrate = (int(audio_bitrate_kbps) if audio_bitrate_kbps
                   else rng.choice((128, 160, 192)))
        if sample_rate not in (44100, 48000):
            sample_rate = 44100
        if bitrate not in (128, 160, 192):
            bitrate = 160
        args += ["-c:a", "aac", "-b:a", f"{bitrate}k",
                 "-ar", str(sample_rate), "-ac", "2"]

    args += ["-f", "mp4"]
    if meta_on and date:
        for item in APPLE_META:
            args.append(item.format(date=date))
    return args


# ------------------------------------------------------------- главный вход

def process(src: Path, dst: Path, *, bg_image: Path | None = None,
            overlay_file: Path | None = None, opts: dict | None = None,
            timeout: int = 1800, seed: int | None = None,
            should_stop=None) -> dict:
    """
    Прогоняет ролик через многослойный конвейер уникализации.

    opts — настройки пресета (все необязательные, см. build_visual_filter):
      rotate/speed/color/noise/audio_on  — тумблеры слоёв
      bg_on/bg_scale/bg_blur/bg_dark     — подложка
      overlay_on/overlay_opacity/overlay_scale/overlay_pos/overlay_x/overlay_y
      crf_min/crf_max                    — качество (по умолчанию 18–20)

    Возвращает {"ok", "out", "mode", "crf", "speed", "seconds",
    "audio", "layers"} — эти данные уходят в лог задачи и в отчёт.
    """
    o = dict(opts or {})
    on = lambda k, d=1: bool(int(o.get(k, d) or 0))  # noqa: E731

    if callable(should_stop) and should_stop():
        raise DeepUniqCancelled("FFmpeg остановлен пользователем")
    if not have_ffmpeg():
        raise DeepUniqError("ffmpeg не найден — глубокая уникализация "
                            "недоступна")
    src, dst = Path(src), Path(dst)
    if not src.exists():
        raise DeepUniqError(f"нет исходника: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)

    seed = seed if seed is not None else random.randint(1, 10 ** 9)
    rng = random.Random(seed)
    source_info = probe_streams(src, should_stop=should_stop)
    w = int(source_info.get("width") or 1080)
    h = int(source_info.get("height") or 1920)
    with_audio = bool(source_info.get("has_audio"))
    audio_input_sample_rate = int(source_info.get("audio_sample_rate") or 44100)

    # Фильтры сами определяют, какие дополнительные входы действительно
    # используются; выключенный слой не должен добавляться в команду.
    bg = str(bg_image) if bg_image and Path(bg_image).exists() else ""
    ov = str(overlay_file) if overlay_file and Path(overlay_file).exists() else ""
    if not on("bg_on", 1 if bg else 0):
        bg = ""
    if not on("overlay_on", 1):
        ov = ""

    vf, mode, inputs = build_visual_filter(
        rng, w=w, h=h, bg_image=bg, use_rotate=True,
        overlay_file=ov, opts=o)
    inputs = inputs if isinstance(inputs, dict) else {}
    speed = float(inputs.get("speed") or
                  mode.rsplit(" ", 1)[-1].rstrip("x") or 1.0)
    bg_used = inputs.get("bg") is not None
    overlay_used = inputs.get("overlay") is not None
    if not bg_used:
        bg = ""
    if not overlay_used:
        ov = ""

    crf_date = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(
        time.time() - rng.randint(3600, 86400 * 30)))
    audio_sample_rate = rng.choice((44100, 48000)) if with_audio else None
    audio_bitrate_kbps = rng.choice((128, 160, 192)) if with_audio else None

    cmd = [ffmpeg_path() or "ffmpeg", "-y", "-i", str(src)]
    # Порядок входов соответствует меткам, которые вернул визуальный граф.
    if bg_used:
        cmd += ["-i", bg]
    if overlay_used:
        if Path(ov).suffix.lower() in (".png", ".jpg", ".jpeg", ".webp"):
            cmd += ["-loop", "1", "-i", ov]
        else:
            # Видеофайл зацикливается; overlay=shortest и -shortest
            # заканчивают рендер по длительности основного ролика.
            cmd += ["-stream_loop", "-1", "-i", ov]
    cmd += ["-filter_complex", vf]

    if with_audio:
        if on("audio_on", 1):
            audio_f = build_audio_filter(
                rng, speed, sample_rate=audio_input_sample_rate,
                output_sample_rate=audio_sample_rate or 44100)
        elif abs(speed - 1.0) > 1e-9:
            # Выключенный аудио-слой не должен нарушать синхронизацию,
            # если пользователь оставил включённым сдвиг скорости видео.
            audio_f = (f"[0:a]atempo={speed:.6f},"
                       "asetpts=PTS-STARTPTS")
        else:
            audio_f = "[0:a]anull"
        cmd = _attach_audio(cmd, audio_f)
    else:
        cmd += ["-map", "[vout]", "-an"]

    cmd += build_container_args(
        rng, with_audio=with_audio, date=crf_date, opts=o,
        audio_sample_rate=audio_sample_rate,
        audio_bitrate_kbps=audio_bitrate_kbps)
    if overlay_used:
        cmd += ["-shortest"]
    cmd.append(str(dst))

    started = time.time()
    try:
        _run(cmd, timeout, should_stop=should_stop)
    except DeepUniqError:
        # недописанный файл (0 байт / без moov atom) не должен оставаться
        # на диске: иначе он уходит в залив как «готовый ролик»
        try:
            if dst.exists():
                dst.unlink()
        except OSError:
            pass
        raise
    if not dst.exists() or dst.stat().st_size < 2048:
        raise DeepUniqError(
            f"ffmpeg не создал выходной файл (размер "
            f"{dst.stat().st_size if dst.exists() else 0} байт)")

    layers = []
    if bg:
        layers.append("подложка")
    if "поворот" in mode:
        layers.append("поворот")
    if on("speed", 1):
        layers.append("скорость")
    if on("color", 1):
        layers.append("цвет")
    if on("noise", 1):
        layers.append("шум")
    if on("rgbshift", 1):
        layers.append("RGB-сдвиг")
    if ov:
        layers.append("оверлей")
    if with_audio and on("audio_on", 1):
        layers.append("аудио")

    crf_val = next((int(a) for a in cmd
                    if a.isdigit() and 1 <= int(a) <= 51
                    and 18 <= int(a) <= 20), 0)
    command_display = (subprocess.list2cmdline(cmd) if os.name == "nt"
                       else shlex.join(cmd))
    return {"ok": True, "out": str(dst), "mode": mode, "crf": crf_val,
            "speed": round(speed, 4),
            "seconds": round(time.time() - started, 1),
            "audio": with_audio, "layers": layers,
            "used_bg": bg_used, "used_overlay": overlay_used,
            "seed": seed, "command": cmd,
            "command_display": command_display}


def measure_ssim(src: Path, out: Path, at: float = 0.5,
                 mode: str = "auto") -> dict:
    """
    Насколько копия похожа на исходник — по СОДЕРЖИМОМУ, не по кадру.

    Наивный SSIM по всему кадру здесь бесполезен: в режиме подложки
    вокруг ролика по замыслу появляется фоновая рамка (86–94%), и
    метрика честно падает до 0.65 — хотя ролик не испорчен ни на
    пиксель. Замерено на реальном прогоне: центр совпадал с r=0.89,
    края — r=0.47, потому что там уже подложка, а не видео.

    Поэтому:
      • находим положение ролика в копии (по контрасту: подложка
        ровная, картинка — нет);
      • вырезаем эту область;
      • сравниваем с исходником, приведённым к тому же размеру.

    Возвращает {"ssim", "scale", "region"}: scale — доля кадра,
    которую занял ролик (0.86–0.94 в режиме подложки, ~1.0 при
    повороте).
    """
    try:
        import numpy as np
        from PIL import Image
        from skimage.metrics import structural_similarity as ssim_fn
    except ImportError:
        return {"ssim": 0.0, "scale": 0.0, "region": None}

    import subprocess
    # tempfile уже импортирован на уровне модуля (строка 49);
    # повторный import внутри функции pyflakes помечает как redefinition.

    def frame(pth: Path) -> "Image.Image":
        dur = float(probe_streams(pth).get("duration") or 0)
        at_s = max(0.0, dur * at)
        with tempfile.TemporaryDirectory(prefix="kr_ssim_") as td:
            f = Path(td) / "f.png"
            subprocess.run(
                [ffmpeg_path() or "ffmpeg", "-v", "error",
                 "-ss", f"{at_s:.2f}", "-i", str(pth),
                 "-frames:v", "1", "-y", str(f)],
                **no_console_kwargs(capture_output=True, timeout=120))
            return Image.open(f).convert("RGB").copy()

    try:
        a_img, b_img = frame(Path(src)), frame(Path(out))
    except Exception:  # noqa: BLE001
        return {"ssim": 0.0, "scale": 0.0, "region": None}

    a = np.array(a_img.convert("L")).astype(float)
    b = np.array(b_img.convert("L")).astype(float)

    # --- рамка подложки: ищем строки/столбцы, где копия «плоская» ---
    def flat_edges(img: np.ndarray, thresh: float = 1.2) -> tuple:
        row_std = img.std(axis=1)
        col_std = img.std(axis=0)
        top = 0
        while top < img.shape[0] // 3 and row_std[top] < thresh:
            top += 1
        bottom = 0
        while (bottom < img.shape[0] // 3
               and row_std[-1 - bottom] < thresh):
            bottom += 1
        left = 0
        while left < img.shape[1] // 3 and col_std[left] < thresh:
            left += 1
        right = 0
        while (right < img.shape[1] // 3
               and col_std[-1 - right] < thresh):
            right += 1
        return top, bottom, left, right

    top, bottom, left, right = flat_edges(b)
    h, w = b.shape
    inner = b[top:h - bottom or None, left:w - right or None]
    if inner.size < 100:
        top = bottom = left = right = 0
        inner = b
    scale = (inner.shape[0] * inner.shape[1]) / float(h * w) if h * w else 0

    a_small = np.array(Image.fromarray(a.astype("uint8")).resize(
        (inner.shape[1], inner.shape[0]), Image.LANCZOS)).astype(float)

    val = float(ssim_fn(a_small, inner, data_range=255))
    return {"ssim": round(val, 4), "scale": round(scale, 3),
            "region": [left, top, w - right, h - bottom]}


def _attach_audio(cmd: list[str], audio_filter: str) -> list[str]:
    """
    Приклеивает аудио-ветку к общему filter_complex.

    Видео-граф заканчивается меткой [comp], но НЕ выводит её наружу:
    в `-filter_complex` поток становится доступен для -map, только если
    его пометить. Первая версия дописывала аудио через ';' и теряла
    [comp] — ffmpeg отвечал «Output with label 'comp' does not exist
    in any defined filter graph».

    Здесь видео-ветка явно выводится меткой [vout], аудио — [aout],
    и обе мапятся в контейнер.
    """
    idx = cmd.index("-filter_complex")
    video_graph = cmd[idx + 1]

    # Видео-граф УЖЕ выводится меткой [vout] (build_visual_filter всегда
    # закрывает его явной меткой). Раньше здесь безусловно дописывался
    # ещё один [vout] — и ffmpeg падал с «More output link labels
    # specified for filter 'format' than it has outputs: 2 > 1».
    if not video_graph.rstrip().endswith("[vout]"):
        if video_graph.rstrip().endswith("[comp]"):
            video_graph = video_graph.rstrip()[:-len("[comp]")] + "[vout]"
        else:
            video_graph = video_graph + "[vout]"

    # аудио-ветка: вход берём с нулевой дорожки исходника
    audio_graph = audio_filter.replace("[n0]", "[0:a]")
    # финальная метка аудио должна быть [aout] — приводим
    audio_graph = _retag_audio_output(audio_graph)

    out = list(cmd)
    out[idx + 1] = video_graph + ";" + audio_graph
    out += ["-map", "[vout]", "-map", "[aout]"]
    return out


def _retag_audio_output(graph: str) -> str:
    """
    Переименовывает последнюю метку аудио-графа в [aout].

    build_audio_filter заканчивается на ...,asetpts=PTS-STARTPTS без
    метки. Добавляем [aout], а если метка уже стоит — приводим её.
    """
    graph = graph.rstrip()
    last = graph.rsplit(",", 1)[-1]
    if last.endswith("]") and "[" in last:
        # уже есть метка — меняем её
        head, _, _ = graph.rpartition("[")
        return head + "[aout]"
    return graph + "[aout]"


def preview(src: Path, dst: Path, **kw) -> dict:
    """Один тестовый образец — для кнопки «Сделать 1 тестовый образец»."""
    return process(src, dst, **kw)


def generate_backgrounds(folder: Path, count: int = 100,
                         size: tuple[int, int] = (1080, 1920)) -> list[Path]:
    """
    Локальная генерация вертикальных подложек через Pillow (без интернета).

    Рисуем мягкие градиенты со случайными поворотами: они должны быть
    нейтральными, чтобы не спорить с роликом поверх них.
    """
    from PIL import Image, ImageDraw, ImageFilter

    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    w, h = size
    made: list[Path] = []
    rng = random.Random(20261103)

    palettes = [
        ((18, 22, 34), (58, 70, 96)), ((32, 20, 28), (86, 54, 72)),
        ((14, 28, 26), (44, 82, 74)), ((34, 28, 16), (92, 78, 44)),
        ((22, 18, 34), (70, 56, 104)), ((30, 16, 18), (96, 48, 46)),
    ]

    for i in range(1, count + 1):
        top, bottom = rng.choice(palettes)
        img = Image.new("RGB", (w, h), top)
        draw = ImageDraw.Draw(img)
        # вертикальный градиент
        for y in range(h):
            k = y / max(1, h - 1)
            color = tuple(int(top[c] + (bottom[c] - top[c]) * k)
                          for c in range(3))
            draw.line([(0, y), (w, y)], fill=color)
        # пара размытых пятен для «фотографичности»
        for _ in range(rng.randint(2, 4)):
            cx, cy = rng.randint(0, w), rng.randint(0, h)
            r = rng.randint(int(w * 0.25), int(w * 0.75))
            tint = tuple(min(255, c + rng.randint(8, 34)) for c in bottom)
            draw.ellipse([cx - r, cy - r, cx + r, cy + r], fill=tint)
        img = img.filter(ImageFilter.GaussianBlur(radius=rng.uniform(28, 54)))
        # лёгкое зерно, чтобы JPEG был «живым»
        noise = Image.effect_noise((w, h), rng.uniform(6, 12)).convert("L")
        img = Image.blend(img, Image.merge("RGB", (noise, noise, noise)), 0.06)

        path = folder / f"bg_{i:03d}.jpg"
        img.save(path, "JPEG", quality=rng.randint(88, 94))
        made.append(path)

    log.info("подложки: создано %s шт в %s", len(made), folder)
    return made
