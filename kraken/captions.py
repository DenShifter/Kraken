"""
KRAKEN · подписи: спинтакс и переменные.

Спинтакс:  {Привет|Здарова|Хай} мир{!|.}
Вложенный: {Смотри|{Глянь|Чекни}} этот {ролик|видос}

Переменные:
  {account}  — username аккаунта
  {n}        — номер поста в пачке
  {date}     — 06.11.2026
  {time}     — 14:30
  {filename} — имя креатива без расширения
  {rand}     — случайное число 1000-9999
"""
from __future__ import annotations

import random
import re
from datetime import datetime

MAX_LEN = 2200
MAX_TAGS = 30
MAX_MENTIONS = 20


def spin(text: str, rng: random.Random | None = None) -> str:
    """Раскрывает спинтакс изнутри наружу."""
    r = rng or random
    pattern = re.compile(r"\{([^{}]*)\}")
    for _ in range(20):  # защита от бесконечной вложенности
        new = pattern.sub(
            lambda m: r.choice(m.group(1).split("|")) if "|" in m.group(1)
            else m.group(0),
            text)
        if new == text:
            break
        text = new
    return text


# --- эмодзи по категориям (ТЗ: {emoji}, {emoji_face} и т.д.) ---
EMOJI = {
    "face": "😀 😃 😄 😁 😊 😉 😍 🥰 😎 🤩 🥳 😇 🙂 😌 🤗 😏 😴 🤔 🙃".split(),
    "people": "👋 👍 👏 🙌 🤝 💪 🙏 ✌️ 🤙 👌 🫶 👊 ✊ 🖐️ 🤞 👐".split(),
    "animal": "🐶 🐱 🐭 🐹 🐰 🦊 🐻 🐼 🐨 🐯 🦁 🐮 🐷 🐸 🐵 🐔 🐧 🦄 🐝 🦋".split(),
    "food": "🍎 🍕 🍔 🍟 🌮 🍣 🍩 🍪 🎂 🍰 🍫 🍿 🥑 🍇 🍓 🥑 🍋 🍯 ☕ 🍵".split(),
    "activities": "⚽ 🏀 🎾 🏐 🎸 🎹 🎧 🎨 🎬 📸 🎮 🎯 🏆 🥇 🎳 🎲 🎪 🎤".split(),
    "car": "🚗 🚕 🚙 🚌 🏎️ 🚓 🚑 🚒 🛻 🚐 🚚 🏍️ 🛵 🚲 ✈️ 🚀 🛸 🚁".split(),
    "objects": "📱 💻 ⌚ 🎁 💡 🔥 ⭐ ✨ 💎 💰 🔑 📚 ✏️ 📌 🎈 🎉 🕯️ 🧲".split(),
    "symbols": "❤️ 🧡 💛 💚 💙 💜 🖤 🤍 💯 ✅ ⚡ ♻️ 🔆 🔅 ➡️ ⬆️ 🔝 💤".split(),
    "flags": "🇺🇸 🇬🇧 🇩🇪 🇫🇷 🇮🇹 🇪🇸 🇵🇱 🇺🇦 🇨🇦 🇧🇷 🇯🇵 🇰🇷 🇹🇷 🇦🇪 🇮🇳 🇲🇽".split(),
}
EMOJI_ALL = [e for group in EMOJI.values() for e in group]
WEEKDAYS = ("понедельник", "вторник", "среда", "четверг",
            "пятница", "суббота", "воскресенье")

# {5-20} — случайное число из диапазона, {20} — от 0 до 20
RANGE_RE = re.compile(r"\{(\d{1,4})-(\d{1,4})\}")
MAXNUM_RE = re.compile(r"\{(\d{1,4})\}")


# Маркер «оставить макрос как есть»: значение, при котором подстановка
# пропускается. Нужен для {tags}/{phrase} — их заполняет tagbank.
SKIP = "\x00SKIP\x00"


def macros(text: str, rng: random.Random | None = None,
           account: str = "", index: int = 1, filename: str = "",
           now: datetime | None = None) -> str:
    """
    Подставляет макросы ТЗ:
      {username} {account} — логин с @
      {5-20} — случайное число из диапазона, {20} — от 0 до 20
      {emoji} {emoji_face} ... — случайный эмодзи
      {dd} {mm} {yyyy} {yy} {hour} {min} {sec} {today}
      {n} {filename} {date} {time} {rand}
    """
    r = rng or random
    n = now or datetime.now()
    out = text or ""

    # диапазоны и числа — до одиночных скобок со словами
    out = RANGE_RE.sub(
        lambda m: str(r.randint(int(m.group(1)), int(m.group(2)))), out)
    out = MAXNUM_RE.sub(lambda m: str(r.randint(0, int(m.group(1)))), out)

    simple = {
        "username": "@" + account if account else "",
        # ВАЖНО: {tags} и {phrase} НЕ подставляются здесь.
        #
        # Раньше они заменялись пустой строкой прямо в macros(), и к
        # моменту, когда tagbank пытался вставить набор, макроса в тексте
        # уже не было — в подпись уходило «подпись · 130 симв.» без единого
        # тега, и в предпросмотре, и на заливе.
        # Теперь макрос живёт до tagbank.fill_tags_macro()/apply().
        # skip: True — не трогаем, оставляем как есть.
        "tags": SKIP,
        "phrase": SKIP,
        "account": account,
        "n": str(index),
        "filename": filename,
        "dd": n.strftime("%d"),
        "mm": n.strftime("%m"),
        "yyyy": n.strftime("%Y"),
        "yy": n.strftime("%y"),
        "hour": n.strftime("%H"),
        "min": n.strftime("%M"),
        "sec": n.strftime("%S"),
        "today": WEEKDAYS[n.weekday()],
        "date": n.strftime("%d.%m.%Y"),
        "time": n.strftime("%H:%M"),
        "rand": str(r.randint(1000, 9999)),
    }
    for key, val in simple.items():
        if val is SKIP:
            continue          # макрос заполнит tagbank на заливе
        out = out.replace("{" + key + "}", val)

    # эмодзи
    for group, items in EMOJI.items():
        token = "{emoji_" + group + "}"
        while token in out:
            out = out.replace(token, r.choice(items), 1)
    while "{emoji}" in out:
        out = out.replace("{emoji}", r.choice(EMOJI_ALL), 1)

    return out


def render(text: str, *, account: str = "", index: int = 1,
           filename: str = "", use_spintax: bool = True,
           rng: random.Random | None = None) -> str:
    r = rng or random
    out = text or ""
    if use_spintax:
        out = spin(out, r)
    out = macros(out, rng=r, account=account, index=index,
                 filename=filename, now=datetime.now())
    return clean(out)


def clean(text: str) -> str:
    """
    Лимиты Instagram: 2200 символов, 30 хэштегов, 20 упоминаний.
    Переносы строк сохраняются — подпись остаётся читаемой.
    """
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    tags, mentions = 0, 0
    lines = []
    for line in text.split("\n"):
        kept = []
        for w in line.split():
            if w.startswith("#"):
                tags += 1
                if tags > MAX_TAGS:
                    continue
            if w.startswith("@"):
                mentions += 1
                if mentions > MAX_MENTIONS:
                    continue
            kept.append(w)
        lines.append(" ".join(kept))
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    if len(text) > MAX_LEN:
        text = text[:MAX_LEN - 3].rstrip() + "..."
    return text


def variants(text: str, count: int = 5, **kw) -> list[str]:
    """Для превью в GUI: показать несколько вариантов."""
    out, seen = [], set()
    for i in range(count * 4):
        v = render(text, index=len(out) + 1, **kw)
        if v not in seen:
            seen.add(v)
            out.append(v)
        if len(out) >= count:
            break
    return out


def combine(caption: str, hashtags: str) -> str:
    caption = (caption or "").strip()
    hashtags = (hashtags or "").strip()
    if hashtags:
        caption = f"{caption}\n\n{hashtags}" if caption else hashtags
    return clean(caption)
