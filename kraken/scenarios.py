"""Действия не-контентных сценариев: Снайпер, Фарм, Массфолловинг.

Здесь только логика действий и защит. Сеть — через движок, который
пробрасывает вызовы в legacy client, а ошибки антиспама приводит к
ActionBlocked, чтобы воркер мягко завершил аккаунт.

Все предохранители живут тут, а не во фронте: интерфейс может соврать,
бэкенд — нет.
"""
from __future__ import annotations

import logging
import random
import re

log = logging.getLogger("kraken.scenarios")

# Сколько максимум действий за один запуск, чтобы конфигурация не могла
# заказать «10 000 подписок» и убить аккаунт.
HARD_MAX_ACTIONS = 200
# Жёсткий дневной потолок подписок/отписок на аккаунт (требование задачи).
HARD_DAILY_FOLLOWS = 25


def parse_usernames(text: str) -> list[str]:
    """Вытащить логины из многострочного поля.

    Принимает @user, user, ссылки вида instagram.com/user и
    https://www.instagram.com/user/ — всё приводит к чистому логину.
    Дубликаты убираются, порядок сохраняется.
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # ссылка на профиль
        m = re.search(r"instagram\.com/([A-Za-z0-9._]+)", line)
        if m:
            name = m.group(1)
        else:
            name = line.split()[0]
        name = name.lstrip("@").strip("/")
        # отбрасываем служебные пути instagram.com/p/... и /reel/...
        if name.lower() in ("p", "reel", "reels", "explore", "tv"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9._]{1,40}", name or ""):
            continue
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(name)
    return out


def parse_post_links(text: str) -> list[str]:
    """Вытащить коды постов из ссылок на /p/ и /reel/.

    Возвращает коды (короткие идентификаторы), по ним движок получает
    media_pk. Строки без кода пропускаем — комментировать нечего.
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.search(r"/(?:p|reel|reels|tv)/([A-Za-z0-9_-]{5,})", line)
        code = m.group(1) if m else ""
        if not code:
            # возможно, вставили просто код
            if re.fullmatch(r"[A-Za-z0-9_-]{8,15}", line):
                code = line
            else:
                continue
        if code in seen:
            continue
        seen.add(code)
        out.append(code)
    return out


def parse_lines(text: str) -> list[str]:
    """Непустые строки без комментариев — для текстов и хэштегов."""
    return [ln.strip() for ln in (text or "").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def clamp_range(lo: int, hi: int, hard_max: int = HARD_MAX_ACTIONS,
                minimum: int = 0) -> tuple[int, int]:
    """Привести диапазон в безопасные рамки: lo <= hi <= потолок."""
    lo = max(minimum, min(int(lo or minimum), hard_max))
    hi = max(minimum, min(int(hi or lo), hard_max))
    if hi < lo:
        hi = lo
    return lo, hi


def plan_counts(lo: int, hi: int) -> int:
    """Сколько действий сделать в этот запуск."""
    lo, hi = clamp_range(lo, hi)
    return random.randint(lo, hi)


def in_daily_quota(done_today: int, want: int,
                   daily_limit: int = HARD_DAILY_FOLLOWS) -> int:
    """Сколько ещё можно сделать с учётом дневного потолка.

    Никогда не превышаем ни пользовательский лимит, ни жёсткий HARD_DAILY.
    """
    cap = min(int(daily_limit or HARD_DAILY_FOLLOWS), HARD_DAILY_FOLLOWS)
    left = max(0, cap - int(done_today or 0))
    return min(int(want or 0), left)


def needs_prewarm(chance: int) -> bool:
    """Лайкать ли посты цели перед подпиской (0–100%)."""
    return random.uniform(0, 100) <= max(0, min(100, int(chance or 0)))


def roll(chance: int) -> bool:
    """Универсальный бросок на вероятность 0–100%."""
    return random.uniform(0, 100) <= max(0, min(100, int(chance or 0)))


def pick_text(texts: list[str], **macros) -> str:
    """Выбрать строку и подставить макросы.

    Спинтакс разворачивается штатным модулем подписей — тот же код, что у
    залива, поэтому поведение одинаковое во всех сценариях.
    """
    if not texts:
        return ""
    from . import captions
    line = random.choice(texts)
    out = captions.render(line, account=macros.get("account", ""),
                          index=macros.get("index", 0),
                          filename="", use_spintax=True)
    for key, value in macros.items():
        out = out.replace("{" + key + "}", str(value))
    return out


# Категорию Creator/Business передаём как есть, но только из белого списка:
# Instagram молча игнорирует неизвестные, а нам нужна предсказуемость.
PRO_CATEGORIES = {
    "creator": ("Digital Creator", "Personal Blog", "Video Creator",
                "Entrepreneur"),
    "business": ("Digital Creator", "Personal Blog", "Video Creator",
                 "Entrepreneur"),
}


def pro_category(kind: str, category: str) -> str:
    kind = kind if kind in PRO_CATEGORIES else "creator"
    return category if category in PRO_CATEGORIES[kind] \
        else PRO_CATEGORIES[kind][0]
