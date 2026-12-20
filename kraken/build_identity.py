"""Identify the exact source/build copy that started a worker job."""
from __future__ import annotations

import json
import logging
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from .process import no_console_kwargs
from .version import __version__

log = logging.getLogger("kraken.build_identity")
_INFO_NAME = "kraken_build_info.json"


def _embedded_info() -> dict:
    """Read build metadata bundled by PyInstaller, if this is a release build."""
    roots = []
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        roots.append(Path(frozen_root))
    try:
        roots.append(Path(sys.executable).resolve().parent)
    except Exception:  # noqa: BLE001
        pass
    for root in roots:
        try:
            value = json.loads((root / _INFO_NAME).read_text(encoding="utf-8"))
            if isinstance(value, dict):
                return value
        except (OSError, ValueError, TypeError):
            continue
    return {}


def _git_info(root: Path) -> tuple[str, str]:
    """Return a short HEAD and working-tree state without using the network."""
    if not (root / ".git").exists():
        return "", ""
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"], cwd=str(root),
            **no_console_kwargs(
                capture_output=True, text=True, timeout=2, check=False))
        if head.returncode:
            return "", ""
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=str(root), **no_console_kwargs(
                capture_output=True, text=True, timeout=3, check=False))
        if status.returncode:
            return head.stdout.strip()[:12], "unknown"
        return head.stdout.strip()[:12], "dirty" if status.stdout.strip() else "clean"
    except (OSError, subprocess.SubprocessError) as exc:
        log.debug("git copy identity unavailable: %s", type(exc).__name__)
        return "", ""


def copy_identity_line(*, started_at: datetime | None = None,
                       repo_root: Path | None = None) -> str:
    """Return a safe, compact copy identity for the beginning of a job."""
    now = started_at or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    started = now.astimezone(timezone.utc).isoformat(timespec="seconds")
    if started.endswith("+00:00"):
        started = started[:-6] + "Z"

    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]
    git_hash, tree_state = _git_info(root)
    embedded = _embedded_info()
    if not git_hash:
        git_hash = str(embedded.get("git_hash") or "unknown")[:12]
        tree_state = str(embedded.get("tree_state") or "unknown")
    built_at = str(embedded.get("built_at") or "source/runtime")
    version = str(embedded.get("version") or __version__)
    return (f"Запущенная копия: KRAKEN {version} · git={git_hash} · "
            f"tree={tree_state} · built_at={built_at} · job_started_at={started}")
