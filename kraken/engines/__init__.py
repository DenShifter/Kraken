"""Фабрика движков KRAKEN."""
from __future__ import annotations

from pathlib import Path

from .base import (
    AccountInfo, BaseEngine, EngineError, ErrorKind, HealthStatus, UploadResult,
    classify_exception,
)

# Один движок: быстрый приватный API (legacy client).
# Браузерный AdsPower убран из проекта — см. pick_engine в worker.py.
ENGINES = {
    "api": "API (legacy client)",
}


def make_engine(kind: str, account: dict, sessions_dir: Path,
                proxy_dsn: str | None = None,
                settings: dict | None = None) -> BaseEngine:
    """
    Создаёт движок. Любое значение kind приводится к API:
    старые аккаунты в базе могут помнить engine='adspower' —
    они просто продолжат работать через API.
    """
    from .api_engine import ApiEngine
    return ApiEngine(account, sessions_dir, proxy_dsn, settings)


__all__ = [
    "BaseEngine", "EngineError", "ErrorKind", "UploadResult", "AccountInfo",
    "HealthStatus", "classify_exception", "make_engine", "ENGINES",
]
