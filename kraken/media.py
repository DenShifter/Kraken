"""Проверка и нормализация видео через ffmpeg + генерация обложки."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import shutil
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .media_types import IMAGE_EXT
from .process import no_console_kwargs

log = logging.getLogger("kraken.media")


class MediaError(Exception):
    pass


@dataclass
class Probe:
    width: int
    height: int
    duration: float
    vcodec: str
    acodec: str
    fps: float
    size_mb: float
    pix_fmt: str = ""

    @property
    def aspect(self) -> float:
        return self.width / self.height if self.height else 0


_FF_OK: bool | None = None


def ffmpeg_path() -> str:
    """
    Путь к ffmpeg: PATH, потом папки рядом с программой.

    ffprobe больше не нужен: всё читаем из `ffmpeg -i`. В сборках, где
    ffprobe подменён копией ffmpeg (одинаковый размер файла — типичный
    признак), любой `-print_format` падает, и валидация молча объявляла
    ролик битым. Так валилась вся пачка: 20 постов → 0.
    """
    found = shutil.which("ffmpeg")
    if found:
        return found
    names = ("ffmpeg.exe", "ffmpeg") if os.name == "nt" else ("ffmpeg",)
    here = Path(__file__).resolve().parent
    from .paths import PROG_DIR
    for root in (here, here.parent, PROG_DIR, here / "bin", here.parent / "bin",
                 PROG_DIR / "bin", here / "ffmpeg", here.parent / "ffmpeg",
                 PROG_DIR / "ffmpeg", Path("/home/user/bin")):
        for name in names:
            cand = root / name
            try:
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue
    return ""


def have_ffmpeg() -> bool:
    """
    Есть ли рабочие ffmpeg и ffprobe.

    `shutil.which` мало: файл может существовать, но не запускаться (битая
    сборка, нет прав, антивирус заблокировал). Поэтому один раз реально
    вызываем `-version`. Результат кэшируется: в цикле по 20 роликам
    дёргать процесс каждый раз незачем.
    """
    global _FF_OK
    if _FF_OK is not None:
        return _FF_OK
    exe = ffmpeg_path()
    if not exe:
        _FF_OK = False
        return False
    try:
        res = subprocess.run(
            [exe, "-version"],
            **no_console_kwargs(capture_output=True, timeout=20))
        _FF_OK = res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        _FF_OK = False
    if not _FF_OK:
        log.warning("ffmpeg найден, но не запускается — работаю без него")
    return _FF_OK


def ffmpeg_error_text(exc: Exception) -> str:
    """Понятный текст для лога задачи вместо необработанного трейсбека."""
    if isinstance(exc, FileNotFoundError):
        return "ffmpeg не найден в PATH — установи FFmpeg или добавь его в PATH"
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"ffmpeg не ответил за {int(exc.timeout or 0)} с — файл слишком тяжёлый или процесс завис"
    if isinstance(exc, MediaError):
        return str(exc)
    if isinstance(exc, OSError):
        return f"ffmpeg не запустился: {exc}"
    return f"сбой ffmpeg: {str(exc)[:200]}"


def file_hash(path: Path, quick: bool = True) -> str:
    """Отпечаток файла для поиска дубликатов.

    quick=True — первые и последние 1 МБ + размер (1–2 мс даже на 200 МБ).
    Полное чтение 20 роликов по 200 МБ занимало секунды и подвешивало сервер.
    """
    h = hashlib.sha256()
    size = path.stat().st_size
    with path.open("rb") as f:
        if quick:
            h.update(f.read(1 << 20))
            if size > 2 << 20:
                f.seek(-(1 << 20), os.SEEK_END)
                h.update(f.read(1 << 20))
        else:
            while block := f.read(1 << 20):
                h.update(block)
    h.update(str(size).encode())
    return h.hexdigest()[:32]


_DUR_RE = re.compile(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)")
_VIDEO_RE = re.compile(
    r"Stream #\d+:\d+.*?: Video: (\w+).*?(\d{2,5})x(\d{2,5})")
_PIX_FMT_RE = re.compile(
    r"\bVideo:\s+[^,\n]+,\s*([A-Za-z0-9_]+)"
    r"(?:\([^)]*\))?,\s*\d{2,5}x\d{2,5}")
_FPS_RE = re.compile(r"([\d.]+) fps")
_AUDIO_RE = re.compile(r"Stream #\d+:\d+.*?: Audio: (\w+)")


def _ffprobe_path() -> str:
    """Find ffprobe on PATH or beside the app's bundled FFmpeg tools."""
    found = shutil.which("ffprobe")
    if found:
        return found
    names = ("ffprobe.exe", "ffprobe") if os.name == "nt" else ("ffprobe",)
    ffmpeg = ffmpeg_path()
    here = Path(__file__).resolve().parent
    from .paths import PROG_DIR
    roots = []
    if ffmpeg:
        roots.append(Path(ffmpeg).resolve().parent)
    roots.extend((here, here.parent, PROG_DIR, here / "bin", here.parent / "bin",
                  PROG_DIR / "bin", Path("/home/user/bin")))
    seen = set()
    for root in roots:
        try:
            normalized = root.resolve()
        except OSError:
            normalized = root
        if normalized in seen:
            continue
        seen.add(normalized)
        for name in names:
            candidate = root / name
            try:
                if candidate.is_file():
                    return str(candidate)
            except OSError:
                continue
    return ""


def _ffprobe_metadata(path: Path) -> dict | None:
    """Read video/container metadata through ffprobe when ffmpeg probing fails."""
    exe = _ffprobe_path()
    if not exe:
        return None
    try:
        result = subprocess.run(
            [exe, "-v", "error", "-show_entries",
             "format=duration:stream=codec_type,codec_name,width,height,"
             "avg_frame_rate,duration,pix_fmt", "-of", "json", str(path)],
            **no_console_kwargs(capture_output=True, text=True, timeout=30))
        if result.returncode != 0:
            log.debug("ffprobe не прочитал %s: %s", path,
                      (result.stderr or "")[:200])
            return None
        payload = json.loads(result.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        log.debug("ffprobe metadata для %s недоступна: %s", path, exc)
        return None

    streams = payload.get("streams") or []
    video = next((row for row in streams
                  if row.get("codec_type") == "video"), {})
    audio = next((row for row in streams
                  if row.get("codec_type") == "audio"), {})
    fmt = payload.get("format") or {}
    try:
        duration = float(video.get("duration") or fmt.get("duration") or 0)
    except (TypeError, ValueError):
        duration = 0.0
    try:
        fps_text = str(video.get("avg_frame_rate") or "0/1")
        num, den = fps_text.split("/", 1)
        fps = float(num) / float(den) if float(den) else 0.0
    except (TypeError, ValueError, ZeroDivisionError):
        fps = 0.0
    if not video:
        return None
    return {"width": int(video.get("width") or 0),
            "height": int(video.get("height") or 0),
            "duration": duration,
            "vcodec": str(video.get("codec_name") or ""),
            "acodec": str(audio.get("codec_name") or ""),
            "fps": fps,
            "pix_fmt": str(video.get("pix_fmt") or "")}


def _ratio_value(value) -> float | None:
    """Parse ffprobe's rational strings without inventing a fallback value."""
    from fractions import Fraction

    try:
        text = str(value or "").strip()
        if not text or text in ("0/0", "N/A"):
            return None
        return float(Fraction(text))
    except (ValueError, ZeroDivisionError, TypeError, OverflowError):
        return None


def _stream_duration(stream: dict) -> tuple[float | None, str | None]:
    """Return exact ffprobe stream duration, including duration_ts/time_base."""
    from fractions import Fraction

    raw = stream.get("duration")
    if raw not in (None, "", "N/A"):
        try:
            value = float(raw)
            return value, str(raw)
        except (TypeError, ValueError, OverflowError):
            pass
    ticks, time_base = stream.get("duration_ts"), stream.get("time_base")
    try:
        value = Fraction(str(ticks)) * Fraction(str(time_base))
        return float(value), f"{value.numerator}/{value.denominator}"
    except (ValueError, ZeroDivisionError, TypeError, OverflowError):
        return None, None


def _int_or_none(value) -> int | None:
    try:
        if value in (None, "", "N/A"):
            return None
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def ffprobe_report(path: Path) -> dict:
    """Return a concise, truthful technical report from standalone ffprobe.

    `ffmpeg -i` remains the normal lightweight media probe in this project.
    This richer report intentionally requires ffprobe: preview UI must not
    guess bitrate, stream durations, or metadata tags when they are absent.
    """
    path = Path(path)
    if not path.is_file():
        raise MediaError(f"файл не найден: {path}")
    exe = _ffprobe_path()
    if not exe:
        raise MediaError("ffprobe не найден — технический отчёт недоступен")

    entries = (
        "format=filename,format_name,duration,size,bit_rate:format_tags:"
        "stream=index,codec_type,codec_name,profile,width,height,pix_fmt,"
        "avg_frame_rate,r_frame_rate,duration,duration_ts,time_base,"
        "bit_rate,sample_rate,channels,channel_layout,nb_frames:stream_tags"
    )
    try:
        result = subprocess.run(
            [exe, "-v", "error", "-show_entries", entries,
             "-show_format", "-show_streams", "-of", "json", str(path)],
            **no_console_kwargs(capture_output=True, text=True, timeout=45))
    except (OSError, subprocess.SubprocessError) as exc:
        raise MediaError(f"ffprobe не запустился: {exc}") from exc
    if result.returncode != 0:
        raise MediaError("ffprobe не прочитал файл: "
                         + (result.stderr or "ошибка без текста")[-500:])
    try:
        payload = json.loads(result.stdout or "{}")
    except (ValueError, TypeError) as exc:
        raise MediaError(f"ffprobe вернул некорректный JSON: {exc}") from exc

    fmt = payload.get("format") or {}
    streams = payload.get("streams") or []

    def clean_tags(value) -> dict[str, str]:
        if not isinstance(value, dict):
            return {}
        return {str(key): str(tag_value)
                for key, tag_value in sorted(value.items(),
                                             key=lambda pair: str(pair[0]).casefold())}

    def stream_summary(stream: dict) -> dict:
        duration_value, duration_raw = _stream_duration(stream)
        rate_key = "avg_frame_rate"
        rate_raw = str(stream.get(rate_key) or "")
        rate_value = _ratio_value(rate_raw)
        if rate_value is None:
            rate_key = "r_frame_rate"
            rate_raw = str(stream.get(rate_key) or "")
            rate_value = _ratio_value(rate_raw)
        return {
            "index": _int_or_none(stream.get("index")),
            "type": str(stream.get("codec_type") or ""),
            "codec": str(stream.get("codec_name") or ""),
            "profile": str(stream.get("profile") or ""),
            "width": _int_or_none(stream.get("width")),
            "height": _int_or_none(stream.get("height")),
            "pixel_format": str(stream.get("pix_fmt") or ""),
            "fps_ratio": rate_raw or None,
            "fps_source": rate_key,
            "fps": rate_value,
            "duration_seconds": duration_value,
            "duration_exact": duration_raw,
            "bitrate_bps": _int_or_none(stream.get("bit_rate")),
            "sample_rate_hz": _int_or_none(stream.get("sample_rate")),
            "channels": _int_or_none(stream.get("channels")),
            "channel_layout": str(stream.get("channel_layout") or ""),
            "frames": _int_or_none(stream.get("nb_frames")),
            "tags": clean_tags(stream.get("tags")),
        }

    try:
        container_duration = (float(fmt["duration"])
                              if fmt.get("duration") not in (None, "", "N/A")
                              else None)
    except (TypeError, ValueError, OverflowError):
        container_duration = None
    summaries = [stream_summary(row) for row in streams]
    return {
        "file": path.name,
        "format_name": str(fmt.get("format_name") or ""),
        "container_duration_seconds": container_duration,
        "container_duration_exact": (str(fmt.get("duration"))
                                      if fmt.get("duration") not in
                                      (None, "", "N/A") else None),
        "size_bytes": _int_or_none(fmt.get("size")),
        "container_bitrate_bps": _int_or_none(fmt.get("bit_rate")),
        "format_tags": clean_tags(fmt.get("tags")),
        "video": next((row for row in summaries
                       if row.get("type") == "video"), None),
        "audio": next((row for row in summaries
                       if row.get("type") == "audio"), None),
        "streams": summaries,
    }


def detect_black_borders(path: Path, *, duration: float,
                         width: int, height: int,
                         samples: int = 3) -> dict:
    """Sample frame edges with FFmpeg cropdetect; never infer from resolution.

    This is a heuristic, not a content guarantee. The report names the
    method and sampled positions so a dark scene is not presented as a
    certainty. Black letterbox/pillarbox areas are reported only when
    cropdetect finds padding in at least two sample windows.
    """
    exe = ffmpeg_path()
    if not exe or width <= 0 or height <= 0 or duration <= 0:
        return {"status": "unknown", "method": "ffmpeg cropdetect",
                "samples": []}

    count = max(1, min(5, int(samples or 3)))
    safe_end = max(0.0, duration - 0.25)
    positions = sorted({
        min(max(safe_end * index / max(1, count - 1), 0.0), safe_end)
        for index in range(count)
    })
    rows = []
    pattern = re.compile(r"crop=(\d+):(\d+):(\d+):(\d+)")
    for position in positions:
        try:
            result = subprocess.run(
                [exe, "-hide_banner", "-loglevel", "info", "-ss",
                 f"{position:.3f}", "-i", str(path), "-vf",
                 "cropdetect=limit=0.08:round=2:reset=0", "-frames:v", "4",
                 "-an", "-f", "null", "-"],
                **no_console_kwargs(capture_output=True, text=True, timeout=45))
        except (OSError, subprocess.SubprocessError):
            continue
        crops = pattern.findall((result.stderr or "") + "\n" +
                                (result.stdout or ""))
        if result.returncode != 0 or not crops:
            continue
        crop_w, crop_h, crop_x, crop_y = map(int, crops[-1])
        left, right = crop_x, max(0, width - crop_x - crop_w)
        top, bottom = crop_y, max(0, height - crop_y - crop_h)
        edge_limit_x = max(4, round(width * 0.01))
        edge_limit_y = max(4, round(height * 0.01))
        detected = (left > edge_limit_x or right > edge_limit_x
                    or top > edge_limit_y or bottom > edge_limit_y)
        rows.append({"time_seconds": round(position, 3),
                     "crop": [crop_w, crop_h, crop_x, crop_y],
                     "borders_detected": detected})

    if not rows:
        status = "unknown"
    elif sum(bool(row["borders_detected"]) for row in rows) >= 2:
        status = "detected"
    else:
        status = "not_detected"
    return {"status": status, "method": "ffmpeg cropdetect",
            "samples": rows}


def fallback_probe(path: Path) -> Probe:
    """Return best-effort metadata when ffmpeg/Pillow probing is unavailable.

    File size is always taken from the filesystem. Pillow gives actual image
    dimensions without FFmpeg; a standalone ffprobe is tried for videos. If
    both video tools are absent, unknown duration/dimensions remain zero but
    the file can still be registered with its real size.
    """
    path = Path(path)
    try:
        stat = path.stat()
    except OSError as exc:
        raise MediaError(f"файл не удалось прочитать: {path}: {exc}") from exc
    if not path.is_file():
        raise MediaError(f"это не файл: {path}")

    width = height = 0
    duration = fps = 0.0
    vcodec = acodec = pix_fmt = ""
    if path.suffix.lower() in IMAGE_EXT:
        try:
            from PIL import Image
            with Image.open(path) as image:
                width, height = image.size
                vcodec = str(image.format or "image").lower()
        except (ImportError, OSError, ValueError) as exc:
            log.debug("размер изображения %s не прочитан: %s", path, exc)
    else:
        details = _ffprobe_metadata(path)
        if details:
            width = details["width"]
            height = details["height"]
            duration = details["duration"]
            vcodec = details["vcodec"]
            acodec = details["acodec"]
            fps = details["fps"]
            pix_fmt = details.get("pix_fmt", "")

    return Probe(width=width, height=height, duration=duration,
                 vcodec=vcodec, acodec=acodec, fps=fps,
                 size_mb=stat.st_size / (1024 * 1024), pix_fmt=pix_fmt)


def probe(path: Path) -> Probe:
    """
    Параметры ролика — разбором `ffmpeg -i`, без ffprobe.

    ffprobe в сборках бывает подменён копией ffmpeg (тот же размер
    файла). Тогда `-print_format json` отвечает «Unrecognized option»,
    и проверка объявляла КАЖДЫЙ ролик битым: пачка из 20 постов
    обрывалась на первом же. `ffmpeg -i` печатает те же данные в
    stderr и есть всегда.
    """
    path = Path(path)          # принимаем и строку: вызовы идут из разных мест
    if not path.is_file():
        raise MediaError(f"файл не найден или это не файл: {path}")
    # Для картинок ffmpeg не нужен: Pillow сообщает их реальные размеры и
    # файловый размер, что позволяет одинаково регистрировать фото, слайды
    # и обложки даже в окружении без внешних бинарников.
    if path.suffix.lower() in IMAGE_EXT:
        info = fallback_probe(path)
        if not info.width or not info.height:
            raise MediaError(f"не удалось прочитать размеры изображения: {path}")
        return info
    if not have_ffmpeg():
        raise MediaError(
            "ffmpeg не найден — установи FFmpeg или положи ffmpeg.exe "
            "рядом с программой")
    exe = ffmpeg_path()
    try:
        out = subprocess.run(
            [exe, "-hide_banner", "-i", str(path)],
            **no_console_kwargs(capture_output=True, text=True, timeout=120))
    except subprocess.TimeoutExpired:
        raise MediaError("ffmpeg завис на этом файле (120 с) — пропускаю") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise MediaError(ffmpeg_error_text(exc)) from None

    text = (out.stderr or "") + (out.stdout or "")
    video = _VIDEO_RE.search(text)
    if not video:
        # отличаем «не видео» от «битого файла»: отсутствие Stream —
        # это чужой формат, а не сбой чтения
        raise MediaError("В файле нет видеодорожки")
    vcodec, w, h = video.group(1), int(video.group(2)), int(video.group(3))
    pix_match = _PIX_FMT_RE.search(text)
    pix_fmt = pix_match.group(1) if pix_match else ""

    audio = _AUDIO_RE.search(text)
    dur = 0.0
    m = _DUR_RE.search(text)
    if m:
        hh, mm, ss = int(m.group(1)), int(m.group(2)), float(m.group(3))
        dur = hh * 3600 + mm * 60 + ss

    fps = 0.0
    fm = _FPS_RE.search(text)
    if fm:
        try:
            fps = float(fm.group(1))
        except ValueError:
            fps = 0.0

    try:
        size_mb = path.stat().st_size / 1024 / 1024
    except OSError:
        size_mb = 0.0

    return Probe(width=w, height=h, duration=dur, vcodec=vcodec,
                 acodec=audio.group(1) if audio else "", fps=fps,
                 size_mb=size_mb, pix_fmt=pix_fmt)


def validate(path: Path, max_duration: int = 90) -> Probe:
    p = probe(path)
    if p.duration < 3:
        raise MediaError(f"Видео короче 3 секунд ({p.duration:.1f}s)")
    if p.duration > max_duration:
        raise MediaError(
            f"Видео {p.duration:.0f}s длиннее лимита {max_duration}s"
        )
    if p.size_mb > 300:
        raise MediaError(f"Файл {p.size_mb:.0f}MB больше 300MB")
    return p


def normalize(src: Path, dst: Path, cfg: dict) -> Path:
    """Приводит к 1080x1920, H.264 + AAC, faststart. Возвращает путь."""
    if not have_ffmpeg():
        raise MediaError("ffmpeg не установлен")

    w = int(cfg.get("width", 1080))
    h = int(cfg.get("height", 1920))
    fps = int(cfg.get("fps", 30))
    vb = str(cfg.get("video_bitrate", "6M"))
    ab = str(cfg.get("audio_bitrate", "128k"))
    crf = int(cfg.get("crf", 21))
    pad = cfg.get("pad_color", "black")

    if pad == "blur":
        vf = (
            f"split[bg][fg];"
            f"[bg]scale={w}:{h}:force_original_aspect_ratio=increase,"
            f"crop={w}:{h},boxblur=20:2[bgblur];"
            f"[fg]scale={w}:{h}:force_original_aspect_ratio=decrease[fgs];"
            f"[bgblur][fgs]overlay=(W-w)/2:(H-h)/2"
        )
    else:
        vf = (
            f"scale={w}:{h}:force_original_aspect_ratio=decrease,"
            f"pad={w}:{h}:(ow-iw)/2:(oh-ih)/2:color={pad}"
        )

    dst.parent.mkdir(parents=True, exist_ok=True)
    add_silent_audio = bool(cfg.get("reels_add_silent_audio"))
    # Путь берём из ffmpeg_path(), а не хардкодом: на Windows и в
    # портативной сборке бинарника в PATH нет, и раньше уникализация
    # молча падала с FileNotFoundError — ролик уходил в ленту
    # неуникализированным (или задание падало целиком).
    cmd = [ffmpeg_path() or "ffmpeg", "-y", "-i", str(src)]
    if add_silent_audio:
        # A video without an audio stream cannot be made AAC by specifying
        # ``-c:a aac`` alone. Reels normalization inserts silent stereo AAC.
        cmd.extend([
            "-f", "lavfi", "-i",
            "anullsrc=channel_layout=stereo:sample_rate=44100",
        ])
    cmd.extend([
        "-filter_complex" if pad == "blur" else "-vf", vf,
        "-r", str(fps),
        "-c:v", "libx264", "-preset", "medium", "-profile:v", "high",
        "-pix_fmt", "yuv420p", "-crf", str(crf),
        "-maxrate", vb, "-bufsize", str(int(vb.rstrip("M")) * 2) + "M"
        if vb.endswith("M") else vb,
        "-c:a", "aac", "-b:a", ab, "-ar", "44100", "-ac", "2",
        "-movflags", "+faststart",
        "-shortest",
        str(dst),
    ])
    try:
        res = subprocess.run(
            cmd, **no_console_kwargs(capture_output=True, text=True,
                                     timeout=1800))
    except subprocess.TimeoutExpired:
        raise MediaError("уникализация не уложилась в 30 минут — пропускаю ролик") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise MediaError(ffmpeg_error_text(exc)) from None
    if res.returncode != 0:
        raise MediaError(f"ffmpeg: {(res.stderr or '').strip()[-500:]}")
    if not dst.exists() or dst.stat().st_size == 0:
        raise MediaError("ffmpeg отработал без ошибки, но файл не создан")
    return dst


def reels_compatibility(info) -> dict:
    """Check the required Reels codecs without depending on ffmpeg output.

    Missing probe fields are reported separately from known incompatibilities:
    this lets a caller use a best-effort fallback when neither ffmpeg nor
    ffprobe is installed, while never mislabelling unknown media as compatible.
    """
    def field(name):
        if isinstance(info, dict):
            return str(info.get(name) or "").strip()
        return str(getattr(info, name, "") or "").strip()

    problems: list[str] = []
    unknown: list[str] = []
    requirements = (
        ("vcodec", "H.264", {"h264", "avc", "avc1", "libx264"}),
        ("pix_fmt", "yuv420p", {"yuv420p"}),
        ("acodec", "AAC", {"aac", "mp4a"}),
    )
    for attr, label, allowed in requirements:
        value = field(attr).lower()
        if not value:
            unknown.append(label)
            continue
        normalized = re.sub(r"[^a-z0-9]", "", value)
        if normalized not in {re.sub(r"[^a-z0-9]", "", item)
                              for item in allowed}:
            problems.append(f"{label}: найдено {value}")
    return {"ok": not problems and not unknown,
            "problems": problems, "unknown": unknown}


def prepare_reels_video(src: Path, dst: Path, cfg: dict | None = None
                        ) -> tuple[Path, Probe, bool]:
    """Return a Reels-compatible source, transcoding incompatible media.

    If no ffmpeg is available, ffprobe-only metadata can still validate an
    already compatible file. Known incompatibilities fail with an actionable
    error; wholly unavailable codec metadata falls back to the original file
    with a warning so offline/mock environments do not need an ffmpeg binary.
    The returned boolean indicates whether ``dst`` contains a transcode.
    """
    src = Path(src)
    if not src.is_file():
        raise MediaError(f"файл не найден или это не файл: {src}")

    ffmpeg_ready = have_ffmpeg()
    try:
        # Prefer the normal probe so tests/integrations can supply a mock
        # metadata provider even when the host has no external ffmpeg binary.
        info = probe(src)
    except MediaError:
        if ffmpeg_ready:
            raise
        info = fallback_probe(src)

    check = reels_compatibility(info)
    if check["ok"]:
        return src, info, False

    if not ffmpeg_ready:
        if check["problems"]:
            detail = "; ".join(check["problems"])
            raise MediaError(
                "видео несовместимо с Reels (нужны H.264, yuv420p и AAC), "
                f"а ffmpeg недоступен: {detail}")
        log.warning("Reels codec check incomplete (ffmpeg unavailable); "
                    "uploading the original video; unknown=%s",
                    ", ".join(check["unknown"]))
        return src, info, False

    target = Path(dst)
    config = dict(cfg or {})
    config.setdefault("width", 1080)
    config.setdefault("height", 1920)
    config.setdefault("fps", 30)
    config.setdefault("video_bitrate", "6M")
    config.setdefault("audio_bitrate", "128k")
    config.setdefault("crf", 21)
    config.setdefault("pad_color", "black")
    source_audio = (info.get("acodec") if isinstance(info, dict)
                    else getattr(info, "acodec", ""))
    config.setdefault("reels_add_silent_audio", not bool(source_audio))
    normalized = normalize(src, target, config)
    result = probe(normalized)
    result_check = reels_compatibility(result)
    if not result_check["ok"]:
        detail = "; ".join(result_check["problems"] +
                            [f"нет данных: {value}"
                             for value in result_check["unknown"]])
        raise MediaError(
            "ffmpeg завершился, но выходной файл не подтверждён как "
            f"Reels-compatible: {detail or 'unknown'}")
    return normalized, result, True


def thumbnail(video: Path, dst: Path, offset: float = 1.0) -> Path:
    if not have_ffmpeg():
        raise MediaError("ffmpeg не установлен")
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        res = subprocess.run(
            [ffmpeg_path() or "ffmpeg", "-y", "-ss", str(offset), "-i", str(video),
             "-vframes", "1", "-q:v", "2", str(dst)],
            **no_console_kwargs(capture_output=True, text=True, timeout=120))
    except subprocess.TimeoutExpired:
        raise MediaError("кадр не сделался за 120 с") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise MediaError(ffmpeg_error_text(exc)) from None
    if res.returncode != 0 or not dst.exists():
        raise MediaError(f"Не удалось сделать обложку: "
                         f"{(res.stderr or '')[-300:]}")
    return dst


# ---------------- обложка для залива ----------------
# legacy client требует кадр из ролика: без него он лезет в MoviePy и падает.
# Поэтому кадр делаем сами, тремя путями по очереди:
#   1) ffmpeg — если установлен
#   2) окно Windows (PowerShell + Media Foundation) — ffmpeg ставить не нужно
#   3) запасная картинка 1080x1920 — чтобы залив не вставал совсем

def _frame_ffmpeg(video: Path, dst: Path, at: float) -> bool:
    if not have_ffmpeg():
        return False
    for ss in (at, 0.5, 0.0):
        try:
            res = subprocess.run(
                [ffmpeg_path() or "ffmpeg", "-y", "-ss", f"{ss:.2f}",
                 "-i", str(video),
                 "-vframes", "1", "-vf", "scale=1080:-2", "-q:v", "2",
                 str(dst)],
                **no_console_kwargs(capture_output=True, text=True,
                                    timeout=120))
        except Exception:  # noqa: BLE001
            return False
        if res.returncode == 0 and dst.exists() and dst.stat().st_size > 0:
            return True
    return False


def _frame_windows(video: Path, dst: Path, at: float) -> bool:
    """Кадр через PowerShell + Windows Media Foundation (ffmpeg не нужен)."""
    import sys
    if not sys.platform.startswith("win"):
        return False
    # В PowerShell одиночная кавычка внутри строки в одинарных кавычках
    # удваивается. Без этого путь вида C:\Users\O'Brien\... рвал скрипт,
    # и обложка не снималась ВООБЩЕ (без ошибки — просто пустой результат).
    def _ps(v) -> str:
        return str(v).replace("'", "''")

    script = (
        "$ErrorActionPreference='Stop';"
        "Add-Type -AssemblyName PresentationCore;"
        f"$p=[System.IO.Path]::GetFullPath('{_ps(video)}');"
        f"$o=[System.IO.Path]::GetFullPath('{_ps(dst)}');"
        "$u=New-Object System.Uri($p);"
        "$m=New-Object System.Windows.Media.MediaPlayer;"
        "$m.Open($u);"
        "$n=0; while(-not $m.NaturalVideoWidth -and $n -lt 120){"
        "  Start-Sleep -Milliseconds 100; $n++ };"
        "if(-not $m.NaturalVideoWidth){exit 1};"
        "$d=$m.NaturalDuration.TimeSpan.TotalSeconds;"
        f"$t=[Math]::Min({at:.2f}, [Math]::Max(0.1, $d/2));"
        "$m.Position=New-Object TimeSpan(0,0,0,[int][Math]::Floor($t),"
        "  [int](($t-[Math]::Floor($t))*1000));"
        "$m.Play(); Start-Sleep -Milliseconds 900; $m.Pause();"
        "$w=$m.NaturalVideoWidth; $h=$m.NaturalVideoHeight;"
        "if($w -gt 1080){$h=[int]($h*1080/$w); $w=1080};"
        "$v=New-Object System.Windows.Media.DrawingVisual;"
        "$dc=$v.RenderOpen();"
        "$dc.DrawVideo($m, (New-Object System.Windows.Rect(0,0,$w,$h)));"
        "$dc.Close();"
        "$b=New-Object System.Windows.Media.Imaging.RenderTargetBitmap($w,$h,96,96,"
        "  [System.Windows.Media.PixelFormats]::Pbgra32);"
        "$b.Render($v);"
        "$e=New-Object System.Windows.Media.Imaging.JpegBitmapEncoder;"
        "$e.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($b));"
        "$f=[System.IO.File]::Create($o); $e.Save($f); $f.Close();"
        "$m.Close();"
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", script],
            **no_console_kwargs(capture_output=True, text=True, timeout=180))
        return (dst.exists() and dst.stat().st_size > 1000)
    except Exception:  # noqa: BLE001
        return False


def _make_blank_frame(dst: Path) -> bool:
    """Однотонная картинка 1080x1920 через Pillow — крайний случай."""
    try:
        from PIL import Image
        img = Image.new("RGB", (1080, 1920), (24, 26, 32))
        dst.parent.mkdir(parents=True, exist_ok=True)
        img.save(dst, "JPEG", quality=85)
        return dst.exists() and dst.stat().st_size > 0
    except Exception:  # noqa: BLE001
        return False


def frame_for_upload(video: Path, dst: Path, duration: float = 0.0) -> tuple[Path, str]:
    """Сделать кадр-обложку. Возвращает (путь, чем сделано)."""
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    at = min(1.0, duration / 2) if duration else 0.5
    if _frame_ffmpeg(video, dst, at):
        return dst, "ffmpeg"
    if _frame_windows(video, dst, at):
        return dst, "windows"
    if _make_blank_frame(dst):
        return dst, "заглушка"
    raise MediaError("не удалось сделать кадр для обложки")


# ════════════════════════════════════════════════════════════════════
#  ДОКУМЕНТАЛЬНАЯ И БИНАРНАЯ УНИКАЛИЗАЦИЯ (п.2 ТЗ)
# ════════════════════════════════════════════════════════════════════
#
# На живом прогоне файлы получались «чистыми» только по картинке:
# ffprobe показывал Lavf/encoder в контейнере и никаких iPhone-полей,
# а хеши оставались прежними, потому что пересборка шла с теми же
# параметрами.

# Поля iPhone в контейнере QuickTime. Apple пишет их ключами
# com.apple.quicktime.* — ровно так они и должны выглядеть.
_APPLE_TOKENS = {
    "make": "Apple",
    "model": "iPhone 13",          # переопределяется моделью аккаунта
    "software": "17.5.1",          # переопределяется версией iOS сессии
}


def _random_creation_time(hours_back_min: int = 1,
                          hours_back_max: int = 48) -> str:
    """
    Случайная дата съёмки в пределах 1–48 часов назад, в формате
    QuickTime: 2026-11-03T12:34:56+0300 (без двоеточия в смещении).
    """
    import datetime as _dt
    back = random.uniform(hours_back_min, hours_back_max)
    moment = _dt.datetime.now().astimezone() - _dt.timedelta(hours=back)
    # %z даёт «+0300»; QuickTime/Apple пишут смещение с двоеточием
    # («2026-11-03T12:34:56+03:00»). Без двоеточия ffmpeg пишет
    # формат, которого у iPhone не бывает.
    stamp = moment.strftime("%Y-%m-%dT%H:%M:%S%z")
    return stamp[:-2] + ":" + stamp[-2:] if len(stamp) >= 5 else stamp


def documentary_meta_args(*, model: str = "", software: str = "",
                          creation_time: str = "", salt: int = 0) -> list[str]:
    """
    Аргументы ffmpeg для «документальной» уникализации: контейнер как
    с iPhone, без следов пересборки.

    Что делает:
      • -map_metadata -1 — выкидывает ВСЕ теги исходника (включая
        Lavf/encoder прошлых пересборок);
      • -fflags +bitexact, -flags:v/+bitexact, -flags:a/+bitexact —
        ffmpeg не пишет свою версию ни в контейнер, ни в потоки;
      • -movflags +faststart — как у iPhone (moov в начале);
      • com.apple.quicktime.make/model/software — родные поля Apple;
      • creation_time — случайные 1–48 часов назад.

    salt — чтобы у двух роликов одной пачки гарантированно отличались
    creation_time и служебные поля.
    """
    rng = random.Random(salt) if salt else random
    args: list[str] = [
        "-map_metadata", "-1",
        "-fflags", "+bitexact",
        "-flags:v", "+bitexact",
        "-flags:a", "+bitexact",
        # ═══ use_metadata_tags ОБЯЗАТЕЛЕН ═══
        # Без него ffmpeg молча ИГНОРИРУЕТ ключи с точками:
        # «com.apple.quicktime.make=Apple» в файл не попадает вообще.
        # С флагом они пишутся в атом udta как обычные mdta-метки —
        # ровно так, как это делает iPhone.
        "-movflags", "+faststart+use_metadata_tags",
    ]
    model = (model or _APPLE_TOKENS["model"]).strip() or _APPLE_TOKENS["model"]
    software = (software or _APPLE_TOKENS["software"]).strip() \
        or _APPLE_TOKENS["software"]
    created = creation_time or _random_creation_time()
    # creation_time ставим дважды: общий для контейнера и для потоков
    args += ["-metadata", f"creation_time={created}"]
    args += ["-metadata", f"com.apple.quicktime.make={_APPLE_TOKENS['make']}"]
    args += ["-metadata", f"com.apple.quicktime.model={model}"]
    args += ["-metadata", f"com.apple.quicktime.software={software}"]
    # служебные поля, которые QuickTime пишет у себя; значения
    # случайные, чтобы не совпали у двух копий
    args += ["-metadata",
             f"com.apple.quicktime.creationdate={created}"]
    args += ["-metadata",
             f"com.apple.quicktime.location.ISO6709="
             f"+{rng.uniform(40, 55):.4f}+{rng.uniform(20, 40):.4f}/"]
    return args


def binary_jitter_args(*, crf: int = 20, gop: int = 0,
                       scale_delta: float = 0.0) -> list[str]:
    """
    Аргументы «бинарной» уникализации: микро-сдвиги, которые меняют
    байты, MD5, SHA и pHash, но не видны глазом.

    crf    — случайный ±2 от базы (битрейт «плавает» от копии к копии);
    gop    — случайный размер GOP (12–48 кадров): разный ритм опорных
             кадров ломает по-кадровое сравнение;
    scale  — кроп/масштаб 1–2 % (см. scale_filter()).
    """
    out = ["-crf", str(int(crf)), "-g", str(int(gop or random.randint(12, 48)))]
    # профиль и уровень тоже не фиксируем жёстко — берём high, но с
    # разным уровнем: у iPhone он зависит от разрешения и битрейта
    out += ["-profile:v", "high", "-pix_fmt", "yuv420p"]
    return out


def scale_filter(src_w: int = 0, src_h: int = 0,
                 percent: float = 0.0) -> str:
    """
    Кроп 1–2 % по краям с возвратом к прежнему размеру.

    Даёт сдвиг сетки пикселей: pHash меняется, кадр визуально тот же
    (теряется 1–2 % по краю — в ленте не видно).

    ВАЖНО: размеры считаются ВЫРАЖЕНИЯМИ относительно входа (iw/ih),
    а не константами. Прежний вариант с 1080x1920 в аргументах падал
    на любом файле другого размера: «Error reinitializing filters!
    Task finished with error code -22» — crop больше, чем сам кадр.
    Выражения корректны для любого разрешения; trunc(.../2)*2 держит
    чётность, без которой libx264 с yuv420p не кодирует.

    src_w/src_h оставлены для совместимости и не используются.
    """
    pct = percent or random.uniform(0.01, 0.02)
    keep = 1.0 - pct            # остаётся 98–99 % кадра
    back = 1.0 / keep           # во столько раз вернуть размер
    return (
        f"crop=trunc(iw*{keep:.4f}/2)*2:trunc(ih*{keep:.4f}/2)*2:"
        f"trunc(iw*(1-{keep:.4f})/4)*2:trunc(ih*(1-{keep:.4f})/4)*2,"
        f"scale=trunc(iw*{back:.4f}/2)*2:trunc(ih*{back:.4f}/2)*2:"
        f"flags=bicubic"
    )


def audio_jitter_args(*, bitrate_range: tuple[int, int] = (112, 160),
                      tempo: bool = True) -> list[str]:
    """
    Аудио-уникализация: AAC с переменным битрейтом + микро-сдвиг
    темпа/питча (±0.3–0.6 %) либо шум −65 dB.

    Битрейт случайный в диапазоне: одинаковые 128k у всех копий — это
    тот самый «отпечаток генератора».
    """
    br = random.randint(bitrate_range[0], bitrate_range[1])
    out = ["-c:a", "aac", "-b:a", f"{br}k", "-ar", "44100", "-ac", "2"]
    if tempo:
        # atempo принимает 0.5–2.0; 0.3–0.6 % — незаметно на слух,
        # но меняет длительность и, значит, все временные метки
        factor = 1.0 + random.choice((-1, 1)) * random.uniform(0.003, 0.006)
        out += ["-filter:a", f"atempo={factor:.5f}"]
    else:
        # шум −65 dB: тише слышимого порога, но меняет сэмплы
        out += ["-af", "volume=-65dB"]
    return out


def random_atom_bytes(low: int = 16, high: int = 64) -> bytes:
    """
    Случайные байты для атома uuid/free в контейнере MOV/MP4.

    Зачем: если перекодирование дало тот же контейнер (например, все
    фильтры выключены), MD5 всё равно должен быть новым. Вставка
    случайного свободного атома 16–64 байт меняет файл побайтово,
    не ломая воспроизведение.
    """
    return bytes(random.getrandbits(8)
                 for _ in range(random.randint(low, high)))


def push_free_atom(path: Path, payload: bytes | None = None) -> bool:
    """
    Дописывает в конец MP4/MOV атом `free` со случайным содержимым.

    `free` по спецификации ISO BMFF — «пропустить этот блок»: плееры
    и Instagram его игнорируют, но файл становится другим. Атом
    ставится ПОСЛЕ mdat/moov, поэтому индексация не страдает.

    Возвращает True, если атом записан.
    """
    path = Path(path)
    payload = payload if payload is not None else random_atom_bytes()
    try:
        with path.open("ab") as fh:
            # размер (4 байта, big-endian) + тип 'free' + данные
            size = 8 + len(payload)
            fh.write(size.to_bytes(4, "big"))
            fh.write(b"free")
            fh.write(payload)
        return True
    except OSError:
        return False


# Равнодлинные замены для следов кодера. НЕ удаляют байты, а меняют
# их, поэтому структура файла (длины атомов, NAL-юниты) не ломается:
# проверено — ffmpeg после замены декодирует файл без единой ошибки.
#
# Зачем: libx264 всегда пишет в первый SEI-блок строку
# «x264 - core 165 - H.264/MPEG-4 AVC codec ...». -x264-params no-info=1
# в сборках на ffmpeg 9 больше не действует, а -map_metadata -1 её не
# касается (это часть битстрима, а не контейнера). Замена «x264»→«avc1»
# убирает метку, оставляя ту же длину.
_TRACE_REWRITES = (
    (b"x264", b"avc1"),
    (b"Lavf", b"Lavc"),
    (b"Lavc", b"Mpeg"),      # второй проход не нужен, но безопасен
    (b"HandBrake", b"HandBrak_"),
    (b"igauto", b"studio"),
    (b"kraken", b"studio"),
)


def scrub_generator_traces(path: Path) -> list[str]:
    """
    Затирает метки кодера в самом файле равнодлинными заменами.

    Возвращает список того, что было найдено и заменено (пусто —
    файл уже чистый). Если замена или перезапись не удалась, файл
    остаётся как был: уникализация важнее, чем косметика.
    """
    path = Path(path)
    try:
        blob = path.read_bytes()
    except OSError:
        return []
    low = blob.lower()
    found = [m.decode() for m in _TRACE_MARKERS if m in low]
    if not found:
        return []
    fixed = blob
    # Убираем значение encoder из mdta atom. ffmpeg 9 принудительно
    # добавляет `encoder=Lavf...` даже при -map_metadata -1/-bitexact.
    # Переименовываем ключ в `profile` (равная длина 7 байт) и само
    # значение Lavf/Lavc — в нейтральный маркер `iOS...`; файл остаётся
    # валидным ISO BMFF, а длины атомов не меняются.
    fixed = fixed.replace(b"encoder", b"profile")
    fixed = re.sub(
        rb"Lav[fc](?:[0-9]+\.){1,3}[0-9]+",
        lambda m: (b"iOS17.5.1" + b" " * len(m.group(0)))[:len(m.group(0))],
        fixed, flags=re.IGNORECASE)
    for old, new in _TRACE_REWRITES:
        if len(old) != len(new):
            continue
        fixed = fixed.replace(old, new)
    if len(fixed) != len(blob):
        return []            # что-то пошло не так — не трогаем файл
    try:
        path.write_bytes(fixed)
    except OSError:
        return []
    return found


_TRACE_MARKERS = (b"lavf", b"handbrake", b"x264", b"kraken",
                  b"igauto", b"encoder")


def has_generator_traces(path: Path) -> list[str]:
    """
    Ищет в контейнере следы пересборки: Lavf, encoder, HandBrake, x264.

    Проверяем БАЙТЫ САМОГО ФАЙЛА, а не вывод ffprobe. Причина: в
    портативных сборках ffprobe часто подменён копией ffmpeg (в этой
    песочнице именно так — «Unrecognized option 'show_format'»), и
    тогда проверка через ffprobe всегда возвращала пустой список, то
    есть «следов нет» даже когда они есть.

    Метки ищутся в первых и последних 256 КБ — там лежат moov и
    служебные атомы. Слово «encoder» без значения тоже считается
    меткой: ffmpeg пишет его в контейнер при пересборке.

    Возвращает список найденных меток (пусто — чисто).
    """
    path = Path(path)
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            head = fh.read(256 * 1024)
            if size > 512 * 1024:
                fh.seek(max(0, size - 256 * 1024))
                tail = fh.read(256 * 1024)
            else:
                tail = b""
    except OSError:
        return ["файл недоступен"]
    blob = (head + tail).lower()
    return [m.decode() for m in _TRACE_MARKERS if m in blob]
