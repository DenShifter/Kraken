"""
KRAKEN · банк наборов тегов.

Хранит наборы «фраза + хэштеги» и выдаёт по одному на ролик.

Поддерживаемые форматы входа:

  1) Пары (основной, как в файле пользователя):
         что скажешь?
         #россия #путешествия #отдых

  2) Только теги, набор на строку:
         #россия #путешествия #отдых
         #москва #жизнь #город

  3) Фраза и теги в одной строке:
         что скажешь? #россия #путешествия

  4) Через разделитель:
         что скажешь? | #россия #путешествия

  5) Блоки через --- или пустые строки.

Переменные в подписи:
  {tagset} — фраза + теги целиком
  {tags}   — только теги
  {phrase} — только фраза
"""
from __future__ import annotations

import logging
import random
import re

TAG_RE = re.compile(r"#[\w\u0400-\u04FF]+", re.UNICODE)
SEP_RE = re.compile(r"^\s*(?:-{3,}|={3,}|\*{3,})\s*$")

log = logging.getLogger("kraken.tagbank")


def normalize_tags(text: str) -> str:
    """Вытаскивает хэштеги, чистит дубли, сохраняет порядок."""
    tags = TAG_RE.findall(text or "")
    seen, out = set(), []
    for t in tags:
        key = t.lower()
        if key not in seen:
            seen.add(key)
            out.append(t)
    return " ".join(out)


def parse(text: str, group: str = "") -> list[dict]:
    """Разбирает текст в список наборов {phrase, tags, group}."""
    raw = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    sets: list[dict] = []
    phrase = ""

    def emit(ph: str, tg: str) -> None:
        tags = normalize_tags(tg)
        if not tags:
            return
        sets.append({"phrase": (ph or "").strip(),
                     "tags": tags,
                     "group": group})

    for line in raw.split("\n"):
        line = line.strip()
        if not line or line.startswith("//") or SEP_RE.match(line):
            continue

        found = TAG_RE.findall(line)
        if not found:
            # строка без тегов — это фраза к следующему набору
            phrase = line.lstrip("#").strip()
            continue

        # отделяем текстовую часть от тегов
        text_part = TAG_RE.sub(" ", line)
        text_part = text_part.replace("|", " ").strip(" \t·—-")
        text_part = re.sub(r"\s{2,}", " ", text_part).strip()
        inline_phrase = text_part if text_part else ""

        emit(inline_phrase or phrase, line)
        phrase = ""

    # дедупликация по тегам внутри одного разбора
    seen, unique = set(), []
    for s in sets:
        key = s["tags"].lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)
    return unique


def pick(sets: list[dict], *, mode: str = "random",
         used_ids: set[int] | None = None,
         rng: random.Random | None = None) -> dict | None:
    """
    Выбирает один набор.

    mode: random   — чистый случайный
          even     — реже всех использованные (равномерный охват)
          fresh    — давно не использованные
    used_ids       — наборы, уже применённые к этому аккаунту (не повторять)
    """
    r = rng or random
    pool = [s for s in sets if s.get("enabled", 1)]
    if not pool:
        return None

    if used_ids:
        unused = [s for s in pool if s.get("id") not in used_ids]
        # если все наборы кончились — начинаем круг заново
        if unused:
            pool = unused

    if mode == "even":
        least = min(int(s.get("used") or 0) for s in pool)
        pool = [s for s in pool if int(s.get("used") or 0) == least]
    elif mode == "fresh":
        never = [s for s in pool if not s.get("last_used")]
        if never:
            pool = never
        else:
            oldest = min(float(s.get("last_used") or 0) for s in pool)
            pool = [s for s in pool
                    if float(s.get("last_used") or 0) <= oldest + 1]

    return r.choice(pool)


def format_set(item: dict | None, *, include_phrase: bool = True) -> str:
    """Собирает блок для вставки в подпись."""
    if not item:
        return ""
    phrase = (item.get("phrase") or "").strip()
    tags = (item.get("tags") or "").strip()
    if include_phrase and phrase and tags:
        return f"{phrase}\n{tags}"
    if include_phrase and phrase:
        return phrase
    return tags


def apply(caption: str, item: dict | None, *,
          include_phrase: bool = True,
          position: str = "append") -> str:
    """
    Вставляет набор в подпись.

    position: append      — в конец (по умолчанию)
              prepend     — в начало
              placeholder — только вместо {tagset}/{tags}/{phrase};
                            если плейсхолдера нет, ведёт себя как append
    """
    caption = (caption or "").strip()
    if not item:
        return caption

    block = format_set(item, include_phrase=include_phrase)
    tags = (item.get("tags") or "").strip()
    phrase = (item.get("phrase") or "").strip()
    if not include_phrase:
        phrase = ""

    has_ph = any(p in caption for p in ("{tagset}", "{tags}", "{phrase}"))
    if has_ph:
        out = caption.replace("{tagset}", block)
        out = out.replace("{tags}", tags)
        out = out.replace("{phrase}", phrase)
        return out.strip()

    if position == "placeholder":
        position = "append"

    if not block:
        return caption
    if position == "prepend":
        return f"{block}\n\n{caption}".strip() if caption else block
    return f"{caption}\n\n{block}".strip() if caption else block


def stats(sets: list[dict]) -> dict:
    """Сводка по банку для GUI."""
    enabled = [s for s in sets if s.get("enabled", 1)]
    all_tags: list[str] = []
    for s in sets:
        all_tags.extend(TAG_RE.findall(s.get("tags") or ""))
    counts = [len(TAG_RE.findall(s.get("tags") or "")) for s in sets] or [0]
    groups = sorted({(s.get("grp") or s.get("group") or "") for s in sets} - {""})
    return {
        "total": len(sets),
        "enabled": len(enabled),
        "with_phrase": sum(1 for s in sets if (s.get("phrase") or "").strip()),
        "unique_tags": len({t.lower() for t in all_tags}),
        "total_tags": len(all_tags),
        "min_tags": min(counts),
        "max_tags": max(counts),
        "used_total": sum(int(s.get("used") or 0) for s in sets),
        "never_used": sum(1 for s in sets if not int(s.get("used") or 0)),
        "groups": groups,
        "over_limit": sum(1 for c in counts if c > 30),
    }


# ---------------------------------------------------------------------------
#  ЕДИНАЯ ЛОГИКА ПОДСТАНОВКИ {tags}
# ---------------------------------------------------------------------------
# Раньше путей было два и оба неполные:
#   • залив (worker._apply_tags) брал НАБОР ЦЕЛИКОМ из банка tagsets и
#     приклеивал его к подписи, игнорируя настройку «сколько тегов»;
#     {tags} при этом подставлялся пустой строкой ещё в captions.macros() —
#     до того, как tagbank вообще успевал вмешаться;
#   • предпросмотр (api.captions_preview) про банк не знал совсем: в
#     CaptionPreview не было preset_id, а prPreview() его не передавал.
# В итоге в обоих местах на месте {tags} оказывалась пустота.
#
# Теперь оба пути зовут caption_tags() — один код, один результат.

DEFAULT_TAGS_MIN = 4
DEFAULT_TAGS_MAX = 6


def split_tags(text: str) -> list[str]:
    """Хэштеги из строки, каждый с одним '#', без дублей (регистр не важен)."""
    out, seen = [], set()
    for t in TAG_RE.findall(text or ""):
        body = t.lstrip("#").strip()
        if not body:
            continue
        key = body.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append("#" + body)
    return out


def read_tags_file(path) -> list[str]:
    """
    Читает файл с хэштегами: по одному в строке, через запятую,
    через пробел или вперемешку с фразами — берём всё, что похоже
    на хэштег. Строки без '#' тоже считаем тегами, если это одно слово.
    """
    from pathlib import Path
    p = Path(str(path)).expanduser()
    if not p.exists() or not p.is_file():
        return []
    for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
        try:
            text = p.read_text(encoding=enc)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    else:
        return []

    tags = split_tags(text)
    if tags:
        return tags

    # файл без '#': «москва, город\nжизнь» — одно слово = один тег
    out, seen = [], set()
    for line in (text or "").replace(";", ",").replace("\t", ",").split("\n"):
        for part in line.split(","):
            word = part.strip().lstrip("#").strip()
            if not word or len(word) > 60 or " " in word:
                continue
            key = word.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append("#" + word)
    return out


def pool_from_sources(*sources) -> list[str]:
    """Объединяет несколько источников тегов в один пул без дублей."""
    out, seen = [], set()
    for src in sources:
        if src is None:
            continue
        items = src if isinstance(src, (list, tuple, set)) else split_tags(str(src))
        for t in items:
            tag = str(t).strip()
            if not tag:
                continue
            if not tag.startswith("#"):
                tag = "#" + tag
            key = tag.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(tag)
    return out


def pick_random(pool: list[str], count_min: int = DEFAULT_TAGS_MIN,
                count_max: int = DEFAULT_TAGS_MAX,
                rng: random.Random | None = None) -> list[str]:
    """
    Берёт случайные N тегов из пула (N в диапазоне min..max).

    Если в пуле меньше тегов, чем просили, — отдаём столько, сколько есть:
    лучше меньше, чем пустая строка вместо {tags}.
    """
    if not pool:
        return []
    r = rng or random
    lo = max(1, int(count_min or DEFAULT_TAGS_MIN))
    hi = max(lo, int(count_max or DEFAULT_TAGS_MAX))
    want = r.randint(lo, hi)
    want = min(want, len(pool))
    return r.sample(list(pool), want)


def caption_tags(raw: str, pool: list[str], rng: random.Random | None = None,
                 count_min: int = DEFAULT_TAGS_MIN,
                 count_max: int = DEFAULT_TAGS_MAX) -> str:
    """
    Готовая строка тегов для вставки вместо {tags} (через пробел).

    Отдаёт '' только если пул реально пуст — и это уже не «тихий сбой»,
    а честное «тегов нет» (вызывающий код пишет причину в лог).
    """
    picked = pick_random(pool, count_min, count_max, rng)
    return " ".join(picked)


def fill_tags_macro(caption: str, tag_line: str) -> str:
    """Подставляет строку тегов вместо {tags}/{tagset} в подписи."""
    out = caption or ""
    if "{tags}" in out or "{tagset}" in out:
        out = out.replace("{tags}", tag_line or "")
        out = out.replace("{tagset}", tag_line or "")
    return out


def has_macro(caption: str) -> bool:
    """Есть ли в подписи место под теги."""
    c = caption or ""
    return "{tags}" in c or "{tagset}" in c or "{phrase}" in c


def preset_tag_pool(store, preset: dict | None) -> tuple[list[str], str]:
    """
    Собирает пул тегов пресета из ВСЕХ источников и говорит, откуда он.

    Порядок (первый непустой источник задаёт пул, остальные дополняют):
      1. загруженный в пресет файл тегов (preset_files.kind='tags');
      2. файл, путь к которому лежит в самом пресете (tags_text — путь);
      3. поле хэштегов аккаунта/пресета (tags_text как текст);
      4. банк наборов tagsets этого пресета.

    Раньше залив смотрел ТОЛЬКО в банк tagsets: если пользователь загрузил
    .txt с хэштегами, но не нажал «Добавить в банк», тегов не было вообще,
    а {tags} подставлялся пустым.

    Возвращает (пул, подпись_источника) — подпись нужна для лога, чтобы
    «пусто» никогда не выглядело как молчаливый сбой.
    """
    import re as _re
    from pathlib import Path as _Path

    preset = preset or {}
    pid = int(preset.get("id") or 0)
    parts: list[list[str]] = []
    sources: list[str] = []

    # 1) файлы, приложенные к пресету
    if pid:
        try:
            for f in store.preset_files(pid, "tags") or []:
                path = str(f.get("path") or "").strip()
                if not path:
                    continue
                got = read_tags_file(path)
                if got:
                    parts.append(got)
                    sources.append(f"файл {_Path(path).name}")
                else:
                    # файл приложен, но тегов в нём не нашлось — это не
                    # норма: раньше такой файл молча выпадал из пула,
                    # и макрос {tags} подставлял пустоту
                    log.warning("теги: файл %s приложен к пресету %s, "
                                "но тегов в нём не найдено",
                                _Path(path).name, pid)
        except Exception as exc:  # noqa: BLE001
            log.warning("теги: не удалось прочитать файлы пресета %s: %s", pid, exc)

    # 2-3) поле пресета: либо путь к файлу, либо сами хэштеги
    raw = str(preset.get("tags_text") or preset.get("farm_tags") or "").strip()
    if raw:
        looks_like_path = bool(_re.match(r"^([A-Za-z]:[\\/]|/|~)", raw)) or (
            "/" in raw and " " not in raw and not raw.startswith("#"))
        got: list[str] = []
        if looks_like_path:
            got = read_tags_file(raw)
            if got:
                sources.append(f"файл {_Path(raw).name}")
        if not got:
            got = split_tags(raw)
            if got:
                sources.append("поле хэштегов")
        if got:
            parts.append(got)

    # 4) банк наборов пресета (и старый общий, если у пресета пусто)
    if pid:
        try:
            bank: list[str] = []
            for it in store.tagsets(enabled_only=True, preset_id=pid) or []:
                got = split_tags(it.get("tags") or "")
                if got:
                    bank.extend(got)
            if bank:
                parts.append(bank)
                sources.append(f"банк пресета ({len(bank)} тегов)")
            if not any(parts):
                for it in store.tagsets(enabled_only=True, preset_id=0) or []:
                    got = split_tags(it.get("tags") or "")
                    if got:
                        parts.append(got)
                        if "старый банк" not in sources:
                            sources.append("старый банк")
        except Exception as exc:  # noqa: BLE001
            log.warning("теги: банк тегов недоступен (%s) — пул может "
                        "оказаться пустым", exc)

    pool: list[str] = []
    seen: set[str] = set()
    for part in parts:
        for t in part:
            key = t.lower()
            if key not in seen:
                seen.add(key)
                pool.append(t)

    return pool, ", ".join(sources) if sources else ""
