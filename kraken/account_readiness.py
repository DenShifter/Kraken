"""Canonical, offline account/session readiness shared by API, UI and worker."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Any

from . import ios_session


_STATUS_LABELS = {
    "ok": "Живой",
    "working": "В работе",
    "new": "Не проверен",
    "unchecked": "Не проверен",
    "error": "Ошибка",
    "challenge": "Чекпоинт",
    "checkpoint": "Чекпоинт",
    "ban": "Бан",
    "banned": "Забанен",
    "suspended": "Забанен",
    "login_required": "Требуется перевход",
    "pause": "Пауза",
    "cooldown": "Пауза",
    "disabled": "Выключен",
    "exhausted": "Отработан",
}


def _text(value: Any) -> str:
    return str(value or "").strip()


def account_session_fields(account: dict) -> tuple[bool, str]:
    """Check the local mandatory session fields without making a request.

    Native iOS accounts must have an IGT:2 token which contains enough
    identity/session data for the client. Generic web cookies and passwords
    are deliberately not accepted as substitutes for ``ios_token``.
    """
    row = dict(account or {})
    platform = _text(row.get("platform") or "ios").lower()
    if platform != "ios":
        # Android/legacy accounts have their own auth paths; keep their
        # credential validation in the engine instead of applying IGT:2 rules.
        return True, ""
    return ios_session.status_for_ios(_text(row.get("ios_token")))


def evaluate_account_readiness(account: dict, *, now: float | None = None,
                               ignore_cooldown: bool = False) -> dict:
    """Return the canonical persisted/session readiness for one account.

    The result is intentionally offline and side-effect free so the account
    table, configuration preflight and worker can use the exact same rules.
    Job-specific limits (active hours, daily publication quota and spacing)
    remain the worker's responsibility.
    """
    row = dict(account or {})
    current = time.time() if now is None else float(now)
    status = _text(row.get("status")).lower()
    detail = _text(row.get("status_detail"))

    def blocked(code: str, label: str, reason: str) -> dict:
        return {
            "ok": False,
            "ready": False,
            "status": code,
            "label": label,
            "reason": _text(reason),
        }

    # Terminal Instagram/account states take precedence over a cooldown so
    # the operator sees the required recovery action, not only a timer.
    if status == "login_required":
        return blocked(
            "login_required", "Требуется перевход",
            detail or "Сессия истекла — импортируй новую iOS-сессию.")
    if status in ("challenge", "checkpoint"):
        return blocked(
            "checkpoint", "Чекпоинт",
            detail or "Подтверди вход с телефона, затем проверь снова.")
    if status in ("ban", "banned", "suspended"):
        return blocked("banned", "Забанен",
                       detail or "Аккаунт заблокирован Instagram.")

    # A malformed/incomplete IGT:2 token is not a live session even if an
    # old database row still says status=ok.
    session_ok, session_reason = account_session_fields(row)
    if not session_ok:
        return blocked("login_required", "Требуется перевход",
                       session_reason or detail
                       or "Нужна полная iOS-сессия (Base64 / Bearer IGT:2).")

    try:
        cooldown_until = float(row.get("cooldown_until") or 0)
    except (TypeError, ValueError):
        cooldown_until = 0.0
    if cooldown_until > current and not ignore_cooldown:
        until = datetime.fromtimestamp(cooldown_until).strftime("%H:%M")
        label = f"Пауза до {until}"
        # ``status_detail`` often records the kind of pause. Keep it as the
        # hint, but don't repeat the generic "пауза N мин" next to the time.
        hint = detail
        if hint.lower().startswith("пауза "):
            hint = hint.partition(" · ")[2].strip()
        reason = f"{label}: {hint}" if hint else label
        return blocked("cooldown", label, reason)

    if status == "error":
        return blocked("error", "Ошибка",
                       detail or "Последняя проверка завершилась ошибкой.")

    try:
        enabled = bool(int(row.get("enabled", 1) or 0))
    except (TypeError, ValueError):
        enabled = bool(row.get("enabled"))
    if not enabled:
        return blocked("disabled", "Выключен",
                       "Аккаунт выключен — включи его перед запуском.")

    try:
        exhausted = bool(int(row.get("exhausted") or 0))
    except (TypeError, ValueError):
        exhausted = bool(row.get("exhausted"))
    if exhausted:
        return blocked("exhausted", "Отработан",
                       "Аккаунт выполнил план публикаций по пресету.")

    # A pause/cooldown label may remain in old rows after its deadline. Once
    # expired, it no longer blocks launch, but it is not proof of a successful
    # check; show it as unchecked rather than claiming the session is live.
    effective_status = status or "new"
    if effective_status in ("pause", "cooldown"):
        effective_status = "new"
    return {
        "ok": True,
        "ready": True,
        "status": effective_status,
        "label": _STATUS_LABELS.get(effective_status, effective_status),
        "reason": "",
    }


def partition_runnable_accounts(accounts: list[dict], *, now: float | None = None,
                                allow_network_cooldown: bool = False,
                                store=None) -> tuple[list[dict], list[dict]]:
    """Split accounts for config preflight using the canonical evaluator.

    ``force_now`` may explicitly clear a network/proxy pause in the worker;
    in that one case only, a network cooldown may pass preflight. Instagram or
    unknown cooldowns remain blocked. ``store`` is used solely to classify
    the cooldown using the same conservative markers as Store.reset_cooldowns.
    """
    ready: list[dict] = []
    blocked_rows: list[dict] = []
    for account in accounts:
        result = evaluate_account_readiness(account, now=now)
        if (not result["ok"] and allow_network_cooldown
                and result["status"] == "cooldown" and store is not None):
            try:
                nature = store.cooldown_nature(account)
            except Exception:  # noqa: BLE001
                nature = "unknown"
            if nature == "network":
                candidate = dict(account)
                # A terminal network retry writes status=error while keeping
                # the protective deadline. force_now may release that exact
                # recognized network pause; it must not release an unrelated
                # error with no active, classified network cooldown.
                if _text(candidate.get("status")).lower() == "error":
                    candidate["status"] = "ok"
                result = evaluate_account_readiness(
                    candidate, now=now, ignore_cooldown=True)
        if result["ok"]:
            ready.append(account)
        else:
            blocked_rows.append({
                "id": account.get("id"),
                "username": (account.get("username") or account.get("name")
                             or f"#{account.get('id', '?')}"),
                "status": result["status"],
                "label": result["label"],
                "reason": result["reason"],
            })
    return ready, blocked_rows


def record_successful_account_check(store, account: dict, *, detail: str,
                                    extra: dict | None = None,
                                    now: float | None = None) -> dict:
    """Persist a successful manual check and release stale protective state.

    A worker disables an account when its session is rejected. A later
    successful manual check is an explicit recovery action, so it restores
    that login-required account. Active cooldowns and accumulated errors from
    that protected failure are also cleared; a successful check replaces the
    visible status detail (there is no separate account ``last_error`` column).
    A deliberately disabled, otherwise healthy account stays disabled.
    """
    current_time = time.time() if now is None else float(now)
    account_id = int((account or {}).get("id") or 0)
    saved = store.account(account_id) if account_id else None
    previous = dict(saved or account or {})
    previous_status = _text(previous.get("status")).lower()
    try:
        had_active_cooldown = float(previous.get("cooldown_until") or 0) > current_time
    except (TypeError, ValueError):
        had_active_cooldown = False

    fields = {
        "status": "ok",
        "status_detail": _text(detail)[:500],
        "last_login": current_time,
        "cooldown_until": 0,
    }
    recovering = previous_status in {
        "login_required", "error", "cooldown", "pause",
    } or had_active_cooldown
    if previous_status == "login_required":
        # login_required is the state for which the worker automatically turns
        # enabled off. A verified manual recovery restores that auto-disabled
        # account, while ordinary user-disabled accounts remain untouched.
        fields["enabled"] = 1
    if recovering:
        fields["errors_today"] = 0
        fields["errors_date"] = datetime.fromtimestamp(current_time).strftime(
            "%Y-%m-%d")

    allowed_extra = {"followers", "ig_user_id"}
    fields.update({key: value for key, value in (extra or {}).items()
                   if key in allowed_extra})
    store.update_account(account_id, **fields)
    return store.account(account_id) or {**previous, **fields}
