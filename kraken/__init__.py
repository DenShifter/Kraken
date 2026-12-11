"""KRAKEN — автозалив Reels через приватный API."""
from .store import Store
from .version import __codename__, __version__

__all__ = ["Store", "__version__", "__codename__"]
