#!/usr/bin/env python3
"""Opt-in A–E diagnostics for native and web-style avatar requests.

No request is made unless ``--confirm-live`` is supplied. The user must
supply a separate copy of ``state.db`` (the configured app database is rejected)
and select an image explicitly (or opt into the generated test image); any
successful bind changes the selected account's profile photo. The ordered
variants stop on challenge/checkpoint, feedback/spam, rate limits, or the first
confirmed bind. One explicit exception lets an IGT:2 ``403 login_required``
in A/B be recorded before continuing with the selected cookie variants. A web
CSRF bootstrap and variant E use an isolated ``requests.Session`` and keep
fresh cookies in memory for this run only.

Output is JSON Lines with an allowlist of fields. Response bodies, account and
upload IDs, cookie/CSRF values, and authorization tokens are never printed.
"""
from __future__ import annotations

import argparse
import contextlib
import hmac
import io
import json
import logging
import os
import random
import re
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import quote, unquote, urlencode, urlsplit, urlunsplit


_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

_RESULT_KEYS = (
    "variant", "http_status", "body_bytes", "ig_status", "error_type",
    "message", "has_x_fb_debug", "auth_mode", "has_sessionid", "used_csrf",
)
_VARIANTS = ("A", "B", "C", "D", "E")
_SAFE_IG_STATUSES = frozenset({
    "ok", "fail", "error", "success", "not_sent", "missing", "other",
})
_SAFE_AUTH_MODES = frozenset({"igt2", "cookie", "bearer", "none"})
_SAFE_ERROR_TYPES = frozenset({
    "challenge_required", "checkpoint_required", "login_required",
    "feedback_required", "rate_limit", "rate_limit_error", "please_wait",
    "two_factor_required", "suspended", "invalid_request",
    "not_authorized", "oauth_access_token_exception", "ig_api_exception",
    "server_error", "internal_server_error", "other", "missing",
    "not_sent",
})
_MESSAGE_LIMIT = 160
_AVATAR_BIND_PATH = "/api/v1/accounts/change_profile_picture/"
_WEB_ORIGIN = "https://www.instagram.com"
_WEB_EDIT_URL = _WEB_ORIGIN + "/accounts/edit/"
_WEB_AVATAR_URL = _WEB_ORIGIN + _AVATAR_BIND_PATH
_WEB_AJAX_FALLBACK = "1"
_PROXY_SCHEMES = frozenset({
    "http", "https", "socks4", "socks4a", "socks5", "socks5h",
})


def _normalize_proxy(value: str | None) -> str:
    """Validate and normalize proxy URLs without echoing credential values."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        if "://" in raw:
            parsed = urlsplit(raw)
            scheme = parsed.scheme.lower()
            if (scheme not in _PROXY_SCHEMES or not parsed.hostname
                    or parsed.path not in ("", "/")
                    or parsed.query or parsed.fragment):
                raise ValueError
            host = parsed.hostname
            port = parsed.port
            username = unquote(parsed.username or "")
            password = unquote(parsed.password or "")
        else:
            parts = raw.split(":", 3)
            if len(parts) == 2:
                host, raw_port = parts
                username = password = ""
            elif len(parts) == 4:
                host, raw_port, username, password = parts
            else:
                raise ValueError
            scheme = "http"
            port = int(raw_port)
            if not host or any(ch.isspace() for ch in host):
                raise ValueError
        if (not host or port is None or not 1 <= int(port) <= 65535
                or any(ch in host for ch in "/\\@?#")):
            raise ValueError
        if any(ch.isspace() for ch in username + password):
            raise ValueError
        authority_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        auth = ""
        if username or password:
            auth = quote(username, safe="")
            if password or username:
                auth += ":" + quote(password, safe="")
            auth += "@"
        return urlunsplit((scheme, f"{auth}{authority_host}:{int(port)}", "", "", ""))
    except (TypeError, ValueError, UnicodeError):
        raise ValueError(
            "proxy must be host:port:user:pass, http(s)://..., or socks5h://...") from None


def _parse_proxy(value: str) -> str:
    try:
        return _normalize_proxy(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _proxy_sensitive_values(proxy: str | None) -> tuple[str, ...]:
    """Return exact proxy credential strings for exception-message redaction."""
    raw = str(proxy or "").strip()
    if not raw:
        return ()
    values = [raw]
    try:
        if "://" not in raw:
            parts = raw.split(":", 3)
            if len(parts) == 4:
                username, password = parts[2], parts[3]
                values.extend((username, password, f"{username}:{password}"))
        else:
            parsed = urlsplit(raw)
            username = unquote(parsed.username or "")
            password = unquote(parsed.password or "")
            values.extend((username, password))
            if username or password:
                values.append(f"{username}:{password}")
    except (TypeError, ValueError):
        pass
    return tuple(dict.fromkeys(item for item in values if item))


@contextlib.contextmanager
def _quiet_library_output():
    """Keep third-party diagnostics out of the JSONL output stream."""
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        yield


def _header_value(headers, wanted: str) -> str:
    wanted = str(wanted or "").strip().lower()
    getter = getattr(headers, "items", None)
    if not callable(getter):
        return ""
    try:
        for key, value in getter():
            if str(key or "").strip().lower() == wanted:
                return str(value or "").strip()
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _response_status(response) -> int:
    try:
        value = int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError, OverflowError):
        return 0
    return value if 0 <= value <= 599 else 0


def _response_body_bytes(response) -> int:
    if response is None:
        return 0
    try:
        body = getattr(response, "content", None)
        if isinstance(body, (bytes, bytearray, memoryview)):
            return len(body)
        text = getattr(response, "text", "")
        if isinstance(text, bytes):
            return len(text)
        return len(str(text or "").encode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return 0


def _response_payload(response, returned=None, exception=None) -> dict:
    if response is not None:
        try:
            parser = getattr(response, "json", None)
            value = parser() if callable(parser) else None
            if isinstance(value, dict):
                return value
        except Exception:  # noqa: BLE001
            pass
        try:
            text = getattr(response, "text", "")
            if isinstance(text, bytes):
                text = text.decode("utf-8", "replace")
            value = json.loads(str(text or ""))
            if isinstance(value, dict):
                return value
        except Exception:  # noqa: BLE001
            pass
    if isinstance(returned, dict):
        return returned
    candidate = (getattr(exception, "_kraken_last_json", None)
                 if exception is not None else None)
    return candidate if isinstance(candidate, dict) else {}


def _safe_ig_status(payload: dict) -> str:
    value = str((payload or {}).get("status") or "").strip().lower()
    if value in _SAFE_IG_STATUSES:
        return value
    return "other" if value else "missing"


def _normalize_error_code(value) -> str:
    """Normalize a categorical server value without retaining arbitrary text."""
    text = str(value or "").strip()
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    return re.sub(r"[^a-zA-Z0-9]+", "_", text).strip("_").lower()


def _safe_error_type(payload: dict) -> str:
    """Expose only known categorical error names, never arbitrary server data."""
    payload = payload if isinstance(payload, dict) else {}
    raw = payload.get("error_type")
    if not isinstance(raw, str) or not raw.strip():
        return "missing"
    value = _normalize_error_code(raw)
    if value in _SAFE_ERROR_TYPES:
        return value
    aliases = {
        "challenge": "challenge_required",
        "checkpoint": "checkpoint_required",
        "login": "login_required",
        "feedback": "feedback_required",
        "ratelimit": "rate_limit",
        "too_many_requests": "rate_limit",
        "oauth_access_token_exception": "oauth_access_token_exception",
        "ig_api_error": "ig_api_exception",
    }
    return aliases.get(value, "other")


def _payload_items(payload: dict):
    """Walk JSON-like response objects while tolerating repeated containers."""
    stack = [payload]
    seen = set()
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, dict):
            for key, value in node.items():
                yield str(key), value
                if isinstance(value, (dict, list, tuple)):
                    stack.append(value)
        elif isinstance(node, (list, tuple)):
            stack.extend(value for value in node
                         if isinstance(value, (dict, list, tuple)))


def _payload_text_values(payload: dict) -> tuple[str, ...]:
    """Return message-like strings from nested response data for classification."""
    fields = {
        "message", "error_type", "error", "error_title", "feedback_title",
        "checkpoint_url", "challenge", "feedback_action", "reason",
    }
    values = []
    for key, value in _payload_items(payload):
        if (_normalize_error_code(key) in fields
                and isinstance(value, str) and value.strip()):
            values.append(_normalize_error_code(value))
    return tuple(values)


def _payload_has_marker(payload: dict, markers) -> bool:
    normalized_markers = tuple(_normalize_error_code(item) for item in markers)
    values = _payload_text_values(payload)
    keys = tuple(_normalize_error_code(key) for key, _value in _payload_items(payload))
    return any(marker in value for marker in normalized_markers
               for value in (*values, *keys))


def _payload_has_spam_signal(payload: dict) -> bool:
    for key, value in _payload_items(payload):
        if _normalize_error_code(key) not in {"spam", "is_spam", "spam_block"}:
            continue
        if value is True or (isinstance(value, str)
                             and value.strip().lower() == "true"):
            return True
    return False


def _sanitize_message(raw: str) -> str:
    """Redact credential-like values, identifiers, URLs, and long opaque text."""
    text = " ".join(str(raw or "").split())
    if not text or len(text) > 4096 or text.startswith(("{", "[")):
        return "message_omitted"
    try:
        parsed = json.loads(text)
        if isinstance(parsed, (dict, list)):
            return "message_omitted"
    except (TypeError, ValueError):
        pass

    text = re.sub(r"(?i)\bBearer\s+[^\s,;]+", "Bearer [redacted]", text)
    text = re.sub(r"(?i)\bIGT:2(?::|\s+)[^\s,;]+", "[redacted]", text)
    text = re.sub(
        r"(?i)\b(?:authorization|set[-_ ]?cookie|cookie|csrftoken|"
        r"csrf_token|csrf|sessionid|access_token|refresh_token|token|password|"
        r"secret|user_id|ds_user_id|ig_user_id|account_id|upload_id|"
        r"username|user|id|\bpk)\b"
        r"\s*(?:[:=]\s*|\s+)\S+",
        "[redacted]", text)
    text = re.sub(r"(?i)https?://[^\s]+", "[url]", text)
    text = re.sub(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", "[redacted]", text)
    text = re.sub(r"@[A-Za-z0-9_.-]+", "@[redacted]", text)
    text = re.sub(
        r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-"
        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", "[id]", text)
    # A bare numeric value can be a user/account ID; diagnostics do not need
    # numbers embedded in server prose, so redact every digit sequence.
    text = re.sub(r"\d+", "[id]", text)
    # Long no-space values are normally opaque tokens or identifiers; ordinary
    # human-readable messages stay intact.
    text = re.sub(r"(?<![A-Za-z])([A-Za-z0-9_./+=-]{20,})(?![A-Za-z])",
                  "[redacted]", text)
    text = " ".join(text.split()).strip()
    if not text:
        return "message_omitted"
    if len(text) > _MESSAGE_LIMIT:
        text = text[:_MESSAGE_LIMIT - 1].rstrip() + "…"
    return text


def _client_proxy(client) -> str:
    account = getattr(client, "account", {})
    account = account if isinstance(account, dict) else {}
    return str(getattr(client, "_diag_proxy_dsn", "")
               or account.get("proxy_dsn") or "").strip()


def _client_sensitive_values(client, proxy: str = "") -> tuple[str, ...]:
    values = list(_proxy_sensitive_values(proxy or _client_proxy(client)))
    account = getattr(client, "account", {})
    if isinstance(account, dict):
        for key in ("username", "ios_token", "authorization"):
            value = str(account.get(key) or "").strip()
            if len(value) >= 3:
                values.append(value)
    csrf = str(getattr(client, "_diag_csrf_token", "") or "").strip()
    if len(csrf) >= 3:
        values.append(csrf)
    web_cookies = getattr(client, "_diag_web_cookie_values", {})
    if isinstance(web_cookies, dict):
        values.extend(str(value).strip() for value in web_cookies.values()
                      if len(str(value or "").strip()) >= 3)
    for source in (
            getattr(getattr(client, "private", None), "cookies", None),
            getattr(client, "headers", None),
            getattr(getattr(client, "private", None), "headers", None)):
        try:
            getter = getattr(source, "get_dict", None)
            mapping = getter() if callable(getter) else source
            if isinstance(mapping, dict):
                values.extend(str(value).strip() for value in mapping.values()
                              if len(str(value or "").strip()) >= 3)
        except Exception:  # noqa: BLE001
            pass
    getter = getattr(client, "_route_cookie_values", None)
    if callable(getter):
        try:
            mapping = getter()
            if isinstance(mapping, dict):
                values.extend(str(value).strip() for value in mapping.values()
                              if len(str(value or "").strip()) >= 3)
        except Exception:  # noqa: BLE001
            pass
    # Exceptions may include just the token after the Bearer/IGT prefix. Mask
    # those components as well as the complete header value.
    for value in tuple(values):
        text = str(value or "").strip()
        if text.lower().startswith("bearer "):
            text = text.split(None, 1)[1].strip()
            values.append(text)
        if text.upper().startswith("IGT:2:"):
            token_body = text.split(":", 2)[2].strip()
            if len(token_body) >= 3:
                values.append(token_body)
    return tuple(dict.fromkeys(value for value in values if value))


def _safe_exception_message(exception, client=None, *, proxy="") -> str:
    """Expose a short exception class/detail after masking proxy/auth secrets."""
    proxy = str(proxy or getattr(exception, "_diag_proxy_dsn", "") or "")
    try:
        name = type(exception).__name__
    except Exception:  # noqa: BLE001
        name = "Exception"
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name):
        name = "Exception"
    try:
        raw = str(exception)
    except Exception:  # noqa: BLE001
        raw = ""
    secrets = _client_sensitive_values(client, proxy) if client is not None else (
        _proxy_sensitive_values(proxy))
    for secret in sorted(secrets, key=len, reverse=True):
        raw = raw.replace(secret, "[redacted]")
    raw = re.sub(
        r"(?i)(?:https?|socks5h?)://[^\s/@:]+:[^\s/@]+@",
        "[proxy-auth]@", raw)
    raw = re.sub(r"(?i)\b(?:proxy_?password|proxy_?username)\b"
                 r"\s*[:=]\s*\S+", "[redacted]", raw)
    detail = _sanitize_message(raw[:2048])
    if detail == "message_omitted":
        detail = "error detail redacted or unavailable"
    result = f"{name}: {detail}"
    return result if len(result) <= _MESSAGE_LIMIT else result[:_MESSAGE_LIMIT - 1] + "…"


def _safe_message(payload: dict) -> str:
    """Return a short, redacted message suitable for JSONL output."""
    payload = payload if isinstance(payload, dict) else {}
    raw = payload.get("message")
    if not isinstance(raw, str) or not raw.strip():
        raw = payload.get("error_type")
    if not isinstance(raw, str) or not raw.strip():
        return ("ok" if _safe_ig_status(payload) in {"ok", "success"}
                else "message_omitted")

    normalized = _normalize_error_code(raw)
    if normalized in {
            "we_re_sorry_but_something_went_wrong_please_try_again",
            "we_re_sorry_but_something_went_wrong_please_try_again_"}:
        return "We're sorry, but something went wrong. Please try again."
    for marker, spellings in (
            ("challenge_required", ("challenge_required", "challenge")),
            ("checkpoint_required", ("checkpoint_required", "checkpoint")),
            ("login_required", ("login_required", "login_required")),
            ("feedback_required", ("feedback_required",)),
            ("suspended", ("suspended",)),
            ("please_wait", ("please_wait", "please wait")),
            ("rate_limit", ("rate_limit", "rate limit", "too_many_requests")),
            ("two_factor_required", ("two_factor_required",)),
    ):
        if any(_normalize_error_code(spelling) in normalized
               for spelling in spellings):
            return marker
    if normalized in {"ok", "success"}:
        return "ok"
    if normalized in {"invalid_request", "bad_request"}:
        return "invalid_request"
    if normalized in {"not_authorized", "unauthorized"}:
        return "not_authorized"
    return _sanitize_message(raw)


def _request_auth_facts(client, response, fallback_mode: str) -> tuple[str, bool]:
    mode = str(getattr(response, "_kraken_request_auth_mode", "") or "")
    has_sessionid = getattr(response, "_kraken_request_has_sessionid", None)
    metadata = getattr(client, "_kraken_last_request_auth_metadata", {})
    if isinstance(metadata, dict):
        if not mode:
            mode = str(metadata.get("auth_mode") or "")
        if has_sessionid is None:
            has_sessionid = metadata.get("has_sessionid")
    mode = mode.strip().lower()
    if mode not in _SAFE_AUTH_MODES:
        mode = str(fallback_mode or "none").strip().lower()
    if mode not in _SAFE_AUTH_MODES:
        mode = "none"
    return mode, bool(has_sessionid)


def _result_row(client, variant: str, response, returned=None, exception=None,
                *, auth_mode="none", used_csrf=False, note="") -> dict:
    payload = _response_payload(response, returned, exception)
    safe_message = _safe_message(payload)
    if exception is not None and safe_message == "message_omitted":
        safe_message = _safe_exception_message(exception, client)
    elif safe_message == "message_omitted":
        reason = str(getattr(response, "reason", "") or "").strip()
        if reason:
            safe_message = _sanitize_message(reason)
        elif _response_status(response):
            safe_message = f"HTTP response status {_response_status(response)}"
        else:
            safe_message = "response detail unavailable"
    if note:
        # All callers pass fixed labels and yes/no/skip values only.
        safe_message = _sanitize_message(f"{note}; {safe_message}")
    actual_mode, has_sessionid = _request_auth_facts(
        client, response, auth_mode)
    row = {
        "variant": str(variant),
        "http_status": _response_status(response),
        "body_bytes": _response_body_bytes(response),
        "ig_status": _safe_ig_status(payload),
        "error_type": _safe_error_type(payload),
        "message": safe_message,
        "has_x_fb_debug": bool(_header_value(
            getattr(response, "headers", None), "x-fb-debug")),
        "auth_mode": actual_mode,
        "has_sessionid": has_sessionid,
        "used_csrf": bool(used_csrf),
    }
    return {key: row[key] for key in _RESULT_KEYS}


def _not_sent_row(variant: str, auth_mode: str, reason: str,
                  *, used_csrf=False) -> dict:
    return {
        "variant": str(variant),
        "http_status": 0,
        "body_bytes": 0,
        "ig_status": "not_sent",
        "error_type": "not_sent",
        "message": _sanitize_message(str(reason))[:_MESSAGE_LIMIT],
        "has_x_fb_debug": False,
        "auth_mode": (auth_mode if auth_mode in _SAFE_AUTH_MODES else "none"),
        "has_sessionid": False,
        "used_csrf": bool(used_csrf),
    }


def _emit(emit, row: dict) -> None:
    safe = {key: row[key] for key in _RESULT_KEYS}
    if emit is None:
        print(json.dumps(safe, ensure_ascii=False, separators=(",", ":")),
              flush=True)
    else:
        emit(safe)


def _capture_call(client, operation):
    """Capture the transport response beneath _form/native helper methods."""
    captured = {}
    original_request = getattr(client, "request", None)
    if not callable(original_request):
        try:
            return None, operation(), None
        except Exception as exc:  # noqa: BLE001
            return getattr(exc, "response", None), None, exc

    sentinel = object()
    instance_dict = getattr(client, "__dict__", {})
    previous = instance_dict.get("request", sentinel)

    def capture_request(*args, **kwargs):
        try:
            response = original_request(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            response = getattr(exc, "response", None)
            if response is not None:
                captured["response"] = response
            raise
        captured["response"] = response
        return response

    patched = False
    try:
        setattr(client, "request", capture_request)
        patched = True
        returned = operation()
        response = captured.get("response")
        if response is None and hasattr(returned, "status_code"):
            response = returned
        return response, returned, None
    except Exception as exc:  # noqa: BLE001
        response = captured.get("response") or getattr(exc, "response", None)
        return response, None, exc
    finally:
        if patched:
            try:
                if previous is sentinel:
                    delattr(client, "request")
                else:
                    setattr(client, "request", previous)
            except Exception:  # noqa: BLE001
                pass


def _valid_auth_token(value, ios_session) -> str:
    if isinstance(value, dict):
        value = value.get("authorization") or value.get("Authorization") or ""
    raw = str(value or "").strip()
    try:
        if not ios_session.is_valid_ig_authorization(raw):
            return ""
        token = str(ios_session.extract_token(raw) or "").strip()
        if token.lower().startswith("bearer "):
            token = token.split(None, 1)[1].strip()
        return (token if token and ios_session.is_valid_ig_authorization(
            "Bearer " + token) else "")
    except Exception:  # noqa: BLE001
        return ""


def _issued_authorization(response, ios_session) -> str:
    headers = getattr(response, "headers", None)
    value = (_header_value(headers, "ig-set-authorization")
             or _header_value(headers, "x-ig-set-authorization"))
    token = _valid_auth_token(value, ios_session)
    return ("Bearer " + token) if token else ""


def _same_account(client, user: dict, cookie_values=None) -> bool:
    """Require current_user identity to agree with the selected account."""
    user = user if isinstance(user, dict) else {}
    account = getattr(client, "account", {})
    account = account if isinstance(account, dict) else {}
    uuids = getattr(client, "uuids", {})
    uuids = uuids if isinstance(uuids, dict) else {}
    user_id = str(user.get("pk") or user.get("id") or "").strip()
    known_ids = set()
    for value in (
            getattr(client, "user_id", ""), uuids.get("ds_user_id"),
            account.get("ig_user_id"), account.get("ds_user_id"),
            account.get("user_id"), (cookie_values or {}).get("ds_user_id")):
        text = str(value or "").strip()
        if text:
            known_ids.add(text)
    if user_id and known_ids:
        return user_id in known_ids
    username = str(user.get("username") or "").strip().casefold()
    expected = str(account.get("username") or "").strip().casefold()
    return bool(username and expected and username == expected)


def _has_igt2(client, ios_session) -> bool:
    checker = getattr(client, "_has_active_igt2_authorization", None)
    if callable(checker):
        try:
            return bool(checker())
        except Exception:  # noqa: BLE001
            return False
    candidates = (
        (getattr(client, "headers", {}) or {}).get("Authorization"),
        (getattr(client, "state", {}) or {}).get("authorization"),
        (getattr(client, "account", {}) or {}).get("ios_token"),
    )
    for value in candidates:
        token = _valid_auth_token(value, ios_session)
        if token.upper().startswith("IGT:2:") and len(token) > len("IGT:2:"):
            return True
    return False


def _avatar_identity_fields(client) -> dict | None:
    uuids = getattr(client, "uuids", {})
    uuids = uuids if isinstance(uuids, dict) else {}
    user_id = str(getattr(client, "user_id", "")
                  or uuids.get("ds_user_id") or "").strip()
    # Keep avatar identity consistent across native, legacy, and diagnostic
    # payloads: _uuid uses guid/uuid, while device_id stays device_id.
    device_uuid = str(uuids.get("guid") or uuids.get("uuid") or "").strip()
    device_id = str(uuids.get("device_id") or "").strip()
    if not all((user_id, device_uuid, device_id)):
        return None
    return {"_uid": user_id, "_uuid": device_uuid,
            "device_id": device_id}


def _remember_csrf(client, csrf: str) -> bool:
    """Keep a web-derived CSRF value on this client only, never in session files."""
    csrf = str(csrf or "").strip()
    if not csrf:
        return False
    try:
        setattr(client, "_diag_csrf_token", csrf)
        return str(getattr(client, "_diag_csrf_token", "") or "") == csrf
    except Exception:  # noqa: BLE001
        return False


def _cookie_context(client):
    try:
        values = client._route_cookie_values()
    except Exception:  # noqa: BLE001
        values = {}
    values = dict(values) if isinstance(values, dict) else {}
    csrf = str(getattr(client, "_diag_csrf_token", "")
               or values.get("csrftoken") or "").strip()
    if not csrf:
        getter = getattr(client, "_current_csrf_token", None)
        if callable(getter):
            try:
                csrf = str(getter(values) or "").strip()
            except TypeError:
                # Lightweight test doubles and older clients may expose a
                # zero-argument helper. Do not patch its signature at runtime.
                try:
                    csrf = str(getter() or "").strip()
                except Exception:  # noqa: BLE001
                    csrf = ""
            except Exception:  # noqa: BLE001
                csrf = ""
    if csrf:
        values["csrftoken"] = csrf
    sessionid = str(values.get("sessionid") or "").strip()
    identity_ok = False
    if sessionid:
        checker = getattr(client, "_cookie_auth_matches_live_user", None)
        if callable(checker):
            try:
                identity_ok = bool(checker(values))
            except Exception:  # noqa: BLE001
                identity_ok = False
    return values, csrf, bool(sessionid and identity_ok)


def _jar_csrf_token(jar) -> str:
    try:
        getter = getattr(jar, "get_dict", None)
        source = getter() if callable(getter) else jar
        if isinstance(source, dict):
            for key, value in source.items():
                if str(key).strip().lower() == "csrftoken":
                    return str(value or "").strip()
    except Exception:  # noqa: BLE001
        pass
    try:
        getter = getattr(jar, "get", None)
        return str(getter("csrftoken") or "").strip() if callable(getter) else ""
    except Exception:  # noqa: BLE001
        return ""


def _remember_web_cookie_values(client, session) -> None:
    """Retain only in-memory cookie values so later errors can redact them."""
    jar = getattr(session, "cookies", None)
    values = {}
    try:
        getter = getattr(jar, "get_dict", None)
        source = getter() if callable(getter) else jar
        if isinstance(source, dict):
            values = {str(name): str(value)
                      for name, value in source.items() if value}
        elif source is not None:
            for cookie in source:
                name = str(getattr(cookie, "name", "") or "").strip()
                value = str(getattr(cookie, "value", "") or "").strip()
                if name and value:
                    values[name] = value
    except Exception:  # noqa: BLE001
        pass
    if values:
        try:
            setattr(client, "_diag_web_cookie_values", values)
        except Exception:  # noqa: BLE001
            pass


def _persisted_auth_state(store, account_id: int, client,
                          fresh_authorization: str, ios_session) -> tuple[str, str, str]:
    fresh_token = _valid_auth_token(fresh_authorization, ios_session)
    if not fresh_token:
        return "not_checked", "not_checked", "not_checked"

    def matches(value) -> bool:
        token = _valid_auth_token(value, ios_session)
        return bool(token and hmac.compare_digest(token, fresh_token))

    try:
        record = store.account(int(account_id)) or {}
    except Exception:  # noqa: BLE001
        record = {}
    db_saved = matches(record.get("ios_token"))
    meta_saved = False
    try:
        meta = record.get("ios_meta_json") or {}
        if isinstance(meta, str):
            meta = json.loads(meta) if meta else {}
        if isinstance(meta, dict):
            meta_saved = matches(meta.get("authorization"))
    except Exception:  # noqa: BLE001
        meta_saved = False

    file_saved = False
    try:
        session_file = getattr(client, "session_file", None)
        if session_file and Path(session_file).is_file():
            state = json.loads(Path(session_file).read_text(encoding="utf-8"))
            if isinstance(state, dict):
                file_saved = matches(state.get("authorization")
                                     or state.get("authorization_data"))
    except Exception:  # noqa: BLE001
        file_saved = False
    return ("yes" if db_saved else "no",
            "yes" if meta_saved else "no",
            "yes" if file_saved else "no")


def _make_multipart(fields, image_bytes: bytes) -> tuple[str, bytes]:
    boundary = "----KrakenDiagAvatar" + uuid.uuid4().hex
    boundary_bytes = boundary.encode("ascii")
    chunks = []
    for name, value in fields:
        name = str(name)
        text = str(value)
        if (not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
                or any(char in text for char in "\r\n")):
            raise ValueError("invalid multipart field")
        chunks.extend((
            b"--" + boundary_bytes + b"\r\n",
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
            .encode("ascii"),
            text.encode("utf-8"), b"\r\n"))
    chunks.extend((
        b"--" + boundary_bytes + b"\r\n",
        b'Content-Disposition: form-data; name="profile_pic"; '
        b'filename="profile_pic.jpg"\r\n',
        b"Content-Type: image/jpeg\r\n\r\n",
        bytes(image_bytes), b"\r\n",
        b"--" + boundary_bytes + b"--\r\n"))
    return boundary, b"".join(chunks)


def _send_rupload(client, image_bytes: bytes, image_size: tuple[int, int], *,
                  auth_mode: str, cookie_values=None, csrf=""):
    """Send one binary profile-photo rupload without a resume retry."""
    upload_id = str(int(time.time() * 1000))
    entity_name = f"{upload_id}_0_{uuid.uuid4().hex[:12]}"
    width, height = image_size
    params = {
        "media_type": "1",
        "upload_id": upload_id,
        "upload_media_height": str(int(height)),
        "upload_media_width": str(int(width)),
        "image_compression": client._image_compression_params(),
        "retry_context": client._retry_context_params(),
        "xsharing_user_ids": "[]",
    }
    extra_headers = {
        "Offset": "0",
        "X-Entity-Type": "image/jpeg",
        "X-Entity-Length": str(len(image_bytes)),
        "X-Entity-Name": entity_name,
        "X_FB_PHOTO_WATERFALL_ID": str(uuid.uuid4()),
        "X-Instagram-Rupload-Params": json.dumps(
            params, separators=(",", ":")),
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(image_bytes)),
    }
    options = {"_kraken_auth_mode": auth_mode}
    if auth_mode == "cookie":
        if csrf:
            extra_headers["X-CSRFToken"] = csrf
        options["_kraken_cookie_values"] = dict(cookie_values or {})
    elif auth_mode == "igt2":
        options["_kraken_no_cookie"] = True
    else:
        raise ValueError("unsupported rupload auth mode")

    def operation():
        headers = client._rupload_headers(extra_headers, account_locale=True)
        return client.request(
            "POST", f"/rupload_igphoto/{entity_name}", data=image_bytes,
            headers=headers, **options)

    response, returned, exception = _capture_call(client, operation)
    payload = _response_payload(response, returned, exception)
    echoed_id = payload.get("upload_id") if isinstance(payload, dict) else None
    acknowledged = (
        _response_status(response) == 200
        and _safe_ig_status(payload) in {"ok", "success"}
        and (echoed_id in (None, "") or str(echoed_id) == upload_id))
    return response, returned, exception, upload_id, acknowledged


def _send_signed_bind(client, payload: dict, *, auth_mode: str,
                      cookie_values=None, no_cookie=False):
    options = {"_kraken_auth_mode": auth_mode}
    headers = {}
    if auth_mode == "cookie":
        options["_kraken_cookie_values"] = dict(cookie_values or {})
        csrf = str((cookie_values or {}).get("csrftoken") or "").strip()
        if csrf:
            headers["X-CSRFToken"] = csrf
    if no_cookie:
        options["_kraken_no_cookie"] = True
    return _capture_call(client, lambda: client._form(
        _AVATAR_BIND_PATH, payload, headers=headers, request_options=options))


def _form_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def _send_plain_cookie_bind(client, payload: dict, cookie_values: dict,
                            csrf: str):
    """Send a plain form-urlencoded bind, deliberately without signed_body."""
    body = urlencode({key: _form_value(value) for key, value in payload.items()})
    headers = {
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "X-CSRFToken": csrf,
    }
    return _capture_call(client, lambda: client.request(
        "POST", _AVATAR_BIND_PATH, data=body, headers=headers,
        _kraken_auth_mode="cookie",
        _kraken_cookie_values=dict(cookie_values)))


def _send_cookie_multipart(client, path: str, fields, image_bytes: bytes, *,
                           cookie_values: dict, csrf: str):
    boundary, body = _make_multipart(fields, image_bytes)
    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "X-CSRFToken": csrf,
    }
    return _capture_call(client, lambda: client.request(
        "POST", path, data=body, headers=headers,
        _kraken_auth_mode="cookie",
        _kraken_cookie_values=dict(cookie_values)))


def _set_requests_cookies(session, cookie_values: dict) -> None:
    jar = getattr(session, "cookies", None)
    if jar is None:
        return
    for name, value in (cookie_values or {}).items():
        name, value = str(name).strip(), str(value or "").strip()
        if not name or not value or any(ch in name + value for ch in "\r\n;"):
            continue
        setter = getattr(jar, "set", None)
        if callable(setter):
            setter(name, value, domain=".instagram.com", path="/")
        else:
            updater = getattr(jar, "update", None)
            if callable(updater):
                updater({name: value})


def _new_requests_session(proxy: str, cookie_values=None):
    """Create a requests-only web session, isolated from NativeIosClient."""
    import requests

    session = requests.Session()
    # Use only the selected proxy; do not silently inherit unrelated system
    # proxies from environment variables.
    session.trust_env = False
    session.proxies.clear()
    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})
    _set_requests_cookies(session, cookie_values or {})
    return session


def _jar_cookie_value(jar, name: str) -> str:
    wanted = str(name or "").strip().lower()
    try:
        for cookie in jar:
            if str(getattr(cookie, "name", "")).strip().lower() == wanted:
                value = str(getattr(cookie, "value", "") or "").strip()
                if value:
                    return value
    except (TypeError, AttributeError):
        pass
    try:
        getter = getattr(jar, "get", None)
        value = getter(name) if callable(getter) else None
        if value:
            return str(value).strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


def _web_ajax_value(response) -> str:
    try:
        text = str(getattr(response, "text", "") or "")[:2_000_000]
    except Exception:  # noqa: BLE001
        text = ""
    for key in ("rollout_hash", "client_revision"):
        match = re.search(
            rf"""["']{key}["']\s*:\s*["']?([A-Za-z0-9_-]+)""",
            text)
        if match:
            return match.group(1)
    try:
        payload = response.json()
        stack = [payload]
        seen = set()
        while stack:
            node = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, dict):
                for key in ("rollout_hash", "client_revision"):
                    value = node.get(key)
                    if isinstance(value, (str, int)) and str(value).strip():
                        return str(value).strip()
                stack.extend(value for value in node.values()
                             if isinstance(value, (dict, list, tuple)))
            elif isinstance(node, (list, tuple)):
                stack.extend(value for value in node
                             if isinstance(value, (dict, list, tuple)))
    except Exception:  # noqa: BLE001
        pass
    return _WEB_AJAX_FALLBACK


def _fetch_web_context(session):
    """Read Instagram's web edit page for in-memory CSRF/AJAX context."""
    try:
        response = session.get(
            _WEB_EDIT_URL,
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "same-origin",
                "Upgrade-Insecure-Requests": "1",
            },
            timeout=(10, 25), allow_redirects=True)
    except Exception as exc:  # noqa: BLE001
        return getattr(exc, "response", None), "", _WEB_AJAX_FALLBACK, exc
    csrf = ""
    if 200 <= _response_status(response) < 300:
        csrf = _jar_cookie_value(getattr(session, "cookies", None), "csrftoken")
        if not csrf:
            csrf = _jar_cookie_value(getattr(response, "cookies", None), "csrftoken")
    return response, csrf, _web_ajax_value(response), None


def _send_requests_web_multipart(session, image_bytes: bytes, *, csrf: str,
                                 web_ajax: str, cookie_values: dict):
    """Send E using a standalone requests.Session and only web-host headers."""
    try:
        from kraken.ios_session import APP_ID_WEB

        _set_requests_cookies(session, cookie_values)
        headers = {
            "Accept": "*/*",
            "X-CSRFToken": csrf,
            "X-IG-App-ID": APP_ID_WEB,
            "X-Instagram-AJAX": str(web_ajax or _WEB_AJAX_FALLBACK),
            "X-Requested-With": "XMLHttpRequest",
            "Origin": _WEB_ORIGIN,
            "Referer": _WEB_EDIT_URL,
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
        }
        response = session.post(
            _WEB_AVATAR_URL,
            data={"_csrftoken": csrf},
            files={"profile_pic": ("profile_pic.jpg", bytes(image_bytes), "image/jpeg")},
            headers=headers, timeout=(10, 35), allow_redirects=True)
        try:
            response._kraken_request_auth_mode = "cookie"
            response._kraken_request_has_sessionid = bool(
                (cookie_values or {}).get("sessionid"))
        except Exception:  # noqa: BLE001
            pass
        return response, response, None
    except Exception as exc:  # noqa: BLE001
        return getattr(exc, "response", None), None, exc


def _bind_succeeded(response, returned=None, exception=None) -> bool:
    status = _response_status(response)
    payload = _response_payload(response, returned, exception)
    return (200 <= status < 300
            and _safe_ig_status(payload) in {"ok", "success"})


def _hard_stop_response(response, returned=None, exception=None) -> bool:
    """Challenge/checkpoint and rate/feedback responses always end probing."""
    payload = _response_payload(response, returned, exception)
    return (
        _response_status(response) == 429
        or _payload_has_spam_signal(payload)
        or _payload_has_marker(payload, (
            "challenge", "checkpoint", "checkpoint_url", "feedback_required",
            "feedback", "rate_limit", "rate_limit_error", "too_many_requests",
            "please_wait",
        ))
    )


def _emit_response_result(emit, client, variant, response, returned=None,
                          exception=None, *, auth_mode="none", used_csrf=False,
                          note="") -> bool:
    """Emit one redacted result and warn as soon as a safety stop is seen."""
    _emit(emit, _result_row(
        client, variant, response, returned, exception,
        auth_mode=auth_mode, used_csrf=used_csrf, note=note))
    stopped = _hard_stop_response(response, returned, exception)
    if stopped:
        print(
            "WARNING: Instagram returned a feedback/spam, challenge/checkpoint, "
            "or rate-limit signal. Stopping immediately; no further avatar "
            "requests will be sent.",
            file=sys.stderr, flush=True)
    return stopped


def _is_403_login_required(response, returned=None, exception=None) -> bool:
    """Recognize the narrow IGT:2 fallback case without weakening hard stops."""
    if (_response_status(response) != 403
            or _hard_stop_response(response, returned, exception)):
        return False
    payload = _response_payload(response, returned, exception)
    return _payload_has_marker(payload, ("login_required",))


def _safe_to_try_next_variant(response, returned=None, exception=None) -> bool:
    """Continue only after an HTTP-200 generic application-level failure."""
    if (exception is not None or _response_status(response) != 200
            or _hard_stop_response(response, returned, exception)):
        return False
    payload = _response_payload(response, returned, exception)
    if (_safe_ig_status(payload) in {"ok", "success"}
            or _payload_has_marker(payload, ("login_required",))):
        return False
    return (
        _safe_ig_status(payload) == "fail"
        and _safe_message(payload) in {
            "message_omitted",
            "We're sorry, but something went wrong. Please try again.",
        }
    )


def _emit_not_sent(emit, variant, mode, reason, *, used_csrf=False):
    _emit(emit, _not_sent_row(
        variant, mode, reason, used_csrf=used_csrf))


class _PillowRequired(RuntimeError):
    """Raised when the selected image needs conversion but Pillow is absent."""


def _jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    """Read dimensions from a JPEG SOF marker using only the standard library."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    sof_markers = {
        0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
        0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
    }
    pos = 2
    while pos < len(data):
        while pos < len(data) and data[pos] != 0xFF:
            pos += 1
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(data):
            break
        segment_length = int.from_bytes(data[pos:pos + 2], "big")
        if segment_length < 2 or pos + segment_length > len(data):
            break
        if marker in sof_markers:
            if segment_length < 7:
                return None
            height = int.from_bytes(data[pos + 3:pos + 5], "big")
            width = int.from_bytes(data[pos + 5:pos + 7], "big")
            return (width, height) if width > 0 and height > 0 else None
        pos += segment_length
    return None


def _load_square_jpeg(image_path: str | None) -> tuple[bytes, tuple[int, int]]:
    try:
        from PIL import Image, ImageDraw, ImageOps
    except ImportError as exc:
        if image_path:
            try:
                raw = Path(image_path).read_bytes()
            except OSError as read_error:
                raise ValueError("image_unavailable") from read_error
            dimensions = _jpeg_dimensions(raw)
            if (dimensions is not None
                    and dimensions[0] <= 1080 and dimensions[1] <= 1080):
                # A pre-sized JPEG needs no Pillow conversion. Preserve its
                # bytes and real dimensions rather than blocking diagnostics.
                return raw, dimensions
        raise _PillowRequired(
            "Pillow is required to crop/resize this image. Install it with "
            "'py -m pip install Pillow', or supply a JPEG no larger than "
            "1080x1080.") from exc

    if image_path:
        with Image.open(Path(image_path)) as source:
            source.load()
            image = ImageOps.exif_transpose(source).copy()
    else:
        # Generated only by explicit --use-generated-test-image.
        image = Image.new("RGB", (512, 512), (28, 42, 64))
        draw = ImageDraw.Draw(image)
        draw.rectangle((0, 0, 255, 511), fill=(44, 103, 142))
        draw.polygon(((255, 0), (511, 0), (255, 511)), fill=(86, 62, 118))
        draw.ellipse((156, 156, 356, 356), fill=(226, 185, 116))
        draw.ellipse((205, 205, 307, 307), fill=(28, 42, 64))

    width, height = image.size
    if width <= 0 or height <= 0:
        image.close()
        raise ValueError("invalid image dimensions")
    if width != height:
        side = min(width, height)
        left, top = (width - side) // 2, (height - side) // 2
        cropped = image.crop((left, top, left + side, top + side))
        image.close()
        image = cropped
    if max(image.size) > 1080:
        resized = image.resize((1080, 1080), Image.Resampling.LANCZOS)
        image.close()
        image = resized
    if image.mode in ("RGBA", "LA") or "transparency" in image.info:
        rgba = image.convert("RGBA")
        rgb = Image.new("RGB", rgba.size, "white")
        rgb.paste(rgba, mask=rgba.getchannel("A"))
        image.close()
        image = rgb
    else:
        converted = image.convert("RGB")
        image.close()
        image = converted
    output = io.BytesIO()
    image.save(output, format="JPEG", quality=92, optimize=True)
    size = (int(image.size[0]), int(image.size[1]))
    image.close()
    return output.getvalue(), size


def _run_bio_noop_refresh(client, store, account_id: int, user: dict,
                          ios_session, *, emit) -> bool:
    """Optionally resend the exact live biography to inspect auth persistence."""
    cookies, csrf, cookie_ok = _cookie_context(client)
    if not cookie_ok or not csrf:
        _emit_not_sent(emit, "preflight.bio_noop", "cookie",
                       "cookie_identity_or_csrf_unavailable")
        return False
    if "biography" not in user or not isinstance(user.get("biography"), str):
        _emit_not_sent(emit, "preflight.bio_noop", "cookie",
                       "live_biography_unavailable", used_csrf=True)
        return False
    identity = _avatar_identity_fields(client)
    if not identity:
        _emit_not_sent(emit, "preflight.bio_noop", "cookie",
                       "device_identity_unavailable", used_csrf=True)
        return False

    payload = dict(identity)
    payload["raw_text"] = user["biography"]
    payload["_csrftoken"] = csrf
    with _quiet_library_output():
        response, returned, exception = _capture_call(
            client, lambda: client._form(
                "/api/v1/accounts/set_biography/", payload,
                request_options={
                    "_kraken_auth_mode": "cookie",
                    "_kraken_cookie_values": dict(cookies),
                }))
    fresh_authorization = _issued_authorization(response, ios_session)
    if fresh_authorization:
        db_saved, meta_saved, file_saved = _persisted_auth_state(
            store, account_id, client, fresh_authorization, ios_session)
        auth_note = (f"fresh_auth_header=present; auth_db={db_saved}; "
                     f"auth_meta={meta_saved}; auth_file={file_saved}")
    else:
        auth_note = ("fresh_auth_header=absent; auth_db=not_checked; "
                     "auth_meta=not_checked; auth_file=not_checked")
    payload_result = _response_payload(response, returned, exception)
    bio_ok = (_response_status(response) in range(200, 300)
              and _safe_ig_status(payload_result) in {"ok", "success"})
    note = f"bio_noop_{'ok' if bio_ok else 'failed'}; {auth_note}"
    return _emit_response_result(
        emit, client, "preflight.bio_noop", response, returned, exception,
        auth_mode="cookie", used_csrf=True, note=note)


def _prepare_avatar_context(client, *, emit) -> bool:
    """Run the production's pre-upload claim/current-user preparation once."""
    prepare = getattr(client, "_prepare_avatar_upload", None)
    if not callable(prepare):
        return True
    with _quiet_library_output():
        response, returned, exception = _capture_call(client, prepare)
    if exception is None and not _hard_stop_response(response, returned, exception):
        return True
    _emit_response_result(
        emit, client, "preflight.avatar_context", response, returned, exception,
        auth_mode="igt2", note="avatar_context_preparation_failed")
    return False


def _run_variant_a(client, image_bytes, image_size, identity, ios_session, *, emit):
    """Run IGT:2 rupload + signed bind; allow only login_required to fall to C."""
    if not _has_igt2(client, ios_session):
        _emit_not_sent(emit, "A1.igt2_rupload", "igt2", "igt2_unavailable")
        _emit_not_sent(emit, "A2.igt2_signed_body", "igt2", "igt2_unavailable")
        return False, True, False
    if not identity:
        _emit_not_sent(emit, "A1.igt2_rupload", "igt2",
                       "device_identity_unavailable")
        _emit_not_sent(emit, "A2.igt2_signed_body", "igt2",
                       "device_identity_unavailable")
        return False, True, False

    with _quiet_library_output():
        (upload_response, upload_returned, upload_exception,
         upload_id, acknowledged) = _send_rupload(
            client, image_bytes, image_size, auth_mode="igt2")
    has_sid = _request_auth_facts(client, upload_response, "igt2")[1]
    acknowledged = bool(acknowledged and not has_sid)
    safety_stop = _emit_response_result(
        emit, client, "A1.igt2_rupload", upload_response, upload_returned,
        upload_exception, auth_mode="igt2",
        note="unexpected_sessionid" if has_sid else "")
    if safety_stop:
        return False, False, False

    if _is_403_login_required(upload_response, upload_returned,
                             upload_exception):
        _emit_not_sent(emit, "A2.igt2_signed_body", "igt2",
                       "skipped_after_igt2_login_required")
        return False, True, True
    if not acknowledged or not upload_id:
        _emit_not_sent(emit, "A2.igt2_signed_body", "igt2",
                       "rupload_not_acknowledged")
        return False, _safe_to_try_next_variant(
            upload_response, upload_returned, upload_exception), False

    time.sleep(random.uniform(1.0, 3.0))
    payload = dict(identity)
    payload.update({"upload_id": upload_id, "use_fbuploader": True})
    try:
        csrf = _cookie_context(client)[1]
    except Exception:  # noqa: BLE001
        csrf = ""
    with _quiet_library_output():
        response, returned, exception = _send_signed_bind(
            client, payload, auth_mode="igt2", no_cookie=True)
    has_sid = _request_auth_facts(client, response, "igt2")[1]
    success = _bind_succeeded(response, returned, exception) and not has_sid
    safety_stop = _emit_response_result(
        emit, client, "A2.igt2_signed_body", response, returned, exception,
        auth_mode="igt2", used_csrf=bool(csrf),
        note="unexpected_sessionid" if has_sid else "")
    if safety_stop:
        return False, False, False
    if success:
        return True, False, False
    if _is_403_login_required(response, returned, exception):
        return False, True, True
    return False, _safe_to_try_next_variant(response, returned, exception), False


def _run_variant_b(client, image_bytes, identity, ios_session, *, emit):
    """Run production native direct multipart with IGT:2."""
    if not _has_igt2(client, ios_session):
        _emit_not_sent(emit, "B.igt2_native_multipart", "igt2",
                       "fresh_igt2_unavailable")
        return False, True, False
    if not identity:
        _emit_not_sent(emit, "B.igt2_native_multipart", "igt2",
                       "device_identity_unavailable")
        return False, True, False

    _cookies, _csrf, _cookie_ok = _cookie_context(client)
    jar_csrf = _jar_csrf_token(
        getattr(getattr(client, "private", None), "cookies", None))
    with _quiet_library_output():
        response, returned, exception = _capture_call(
            client, lambda: client._send_native_avatar_multipart(
                image_bytes, auth_mode="igt2"))
    safety_stop = _emit_response_result(
        emit, client, "B.igt2_native_multipart", response, returned, exception,
        auth_mode="igt2", used_csrf=bool(jar_csrf),
        note="fresh_igt2_selected")
    if safety_stop:
        return False, False, False
    if _bind_succeeded(response, returned, exception):
        return True, False, False
    if _is_403_login_required(response, returned, exception):
        return False, True, True
    return False, _safe_to_try_next_variant(response, returned, exception), False


def _run_variant_c(client, image_bytes, image_size, identity, *, emit):
    """Run cookie rupload, signed form, then plain form control."""
    cookies, csrf, cookie_ok = _cookie_context(client)
    cookie_ready = bool(cookie_ok and csrf)
    upload_id = ""
    acknowledged = False
    if not cookie_ready:
        _emit_not_sent(emit, "C1.cookie_rupload", "cookie",
                       "cookie_identity_or_csrf_unavailable")
    elif not identity:
        _emit_not_sent(emit, "C1.cookie_rupload", "cookie",
                       "device_identity_unavailable", used_csrf=True)
    else:
        with _quiet_library_output():
            (response, returned, exception, candidate_id,
             acknowledged) = _send_rupload(
                client, image_bytes, image_size, auth_mode="cookie",
                cookie_values=cookies, csrf=csrf)
        if acknowledged:
            upload_id = candidate_id
        safety_stop = _emit_response_result(
            emit, client, "C1.cookie_rupload", response, returned, exception,
            auth_mode="cookie", used_csrf=True)
        if safety_stop:
            return False, False
        if (not acknowledged
                and not _safe_to_try_next_variant(response, returned, exception)):
            return False, False

    if not cookie_ready:
        _emit_not_sent(emit, "C2.cookie_signed_body", "cookie",
                       "cookie_identity_or_csrf_unavailable")
        _emit_not_sent(emit, "C3.cookie_plain_form", "cookie",
                       "cookie_identity_or_csrf_unavailable")
        return False, True
    if not acknowledged or not upload_id or not identity:
        reason = ("cookie_rupload_not_acknowledged" if identity
                  else "device_identity_unavailable")
        _emit_not_sent(emit, "C2.cookie_signed_body", "cookie", reason,
                       used_csrf=True)
        _emit_not_sent(emit, "C3.cookie_plain_form", "cookie", reason,
                       used_csrf=True)
        return False, True

    time.sleep(random.uniform(1.0, 3.0))
    bind_payload = dict(identity)
    bind_payload.update({
        "upload_id": upload_id,
        "use_fbuploader": True,
        "_csrftoken": csrf,
    })
    with _quiet_library_output():
        response, returned, exception = _send_signed_bind(
            client, bind_payload, auth_mode="cookie", cookie_values=cookies)
    safety_stop = _emit_response_result(
        emit, client, "C2.cookie_signed_body", response, returned, exception,
        auth_mode="cookie", used_csrf=True)
    if safety_stop:
        return False, False
    if _bind_succeeded(response, returned, exception):
        return True, False
    if not _safe_to_try_next_variant(response, returned, exception):
        return False, False

    with _quiet_library_output():
        response, returned, exception = _send_plain_cookie_bind(
            client, bind_payload, cookies, csrf)
    safety_stop = _emit_response_result(
        emit, client, "C3.cookie_plain_form", response, returned, exception,
        auth_mode="cookie", used_csrf=True)
    if safety_stop:
        return False, False
    if _bind_succeeded(response, returned, exception):
        return True, False
    return False, _safe_to_try_next_variant(response, returned, exception)


def _run_variant_d(client, image_bytes, identity, *, emit):
    """Run native-endpoint direct multipart with verified Cookie/CSRF."""
    cookies, csrf, cookie_ok = _cookie_context(client)
    if not cookie_ok or not csrf:
        _emit_not_sent(emit, "D.cookie_native_multipart", "cookie",
                       "cookie_identity_or_csrf_unavailable")
        return False, True
    if not identity:
        _emit_not_sent(emit, "D.cookie_native_multipart", "cookie",
                       "device_identity_unavailable", used_csrf=True)
        return False, True
    fields = [(name, value) for name, value in identity.items()]
    fields.append(("_csrftoken", csrf))
    with _quiet_library_output():
        response, returned, exception = _send_cookie_multipart(
            client, _AVATAR_BIND_PATH, fields, image_bytes,
            cookie_values=cookies, csrf=csrf)
    safety_stop = _emit_response_result(
        emit, client, "D.cookie_native_multipart", response, returned, exception,
        auth_mode="cookie", used_csrf=True)
    if safety_stop:
        return False, False
    if _bind_succeeded(response, returned, exception):
        return True, False
    return False, _safe_to_try_next_variant(response, returned, exception)


def _run_variant_e(client, image_bytes, *, emit, web_session=None,
                   web_ajax=_WEB_AJAX_FALLBACK):
    """Run E through requests.Session with independent Instagram web headers."""
    cookies, csrf, cookie_ok = _cookie_context(client)
    if not cookie_ok or not csrf:
        _emit_not_sent(emit, "E.web_multipart", "cookie",
                       "cookie_identity_or_csrf_unavailable")
        return False
    cookies["csrftoken"] = csrf
    created_session = web_session is None
    if created_session:
        try:
            web_session = _new_requests_session(_client_proxy(client), cookies)
        except Exception as exc:  # noqa: BLE001
            row = _not_sent_row(
                "E.web_multipart", "cookie",
                _safe_exception_message(exc, client))
            _emit(emit, row)
            return False
    _set_requests_cookies(web_session, cookies)
    _remember_web_cookie_values(client, web_session)
    with _quiet_library_output():
        response, returned, exception = _send_requests_web_multipart(
            web_session, image_bytes, csrf=csrf, web_ajax=web_ajax,
            cookie_values=cookies)
    _remember_web_cookie_values(client, web_session)
    safety_stop = _emit_response_result(
        emit, client, "E.web_multipart", response, returned, exception,
        auth_mode="cookie", used_csrf=True)
    if created_session:
        try:
            web_session.close()
        except Exception:  # noqa: BLE001
            pass
    return False if safety_stop else _bind_succeeded(response, returned, exception)


def _normalize_variants(variants) -> tuple[str, ...]:
    if variants is None:
        return _VARIANTS
    if isinstance(variants, str):
        raw = [part.strip().upper() for part in variants.split(",")]
    else:
        raw = [str(part).strip().upper() for part in variants]
    if not raw or any(not item for item in raw):
        raise ValueError("variants must be a non-empty comma-separated list")
    invalid = sorted(set(raw) - set(_VARIANTS))
    if invalid:
        raise ValueError("unsupported variant")
    chosen = set(raw)
    return tuple(item for item in _VARIANTS if item in chosen)


def _parse_variants(value: str) -> tuple[str, ...]:
    try:
        return _normalize_variants(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "choose one or more comma-separated variants from A,B,C,D,E") from exc


def run_diagnostics(client, store, account_id: int, image_bytes: bytes,
                    image_size: tuple[int, int], *, emit=None,
                    refresh_bio_auth: bool = False,
                    variants=_VARIANTS, proxy: str = "") -> bool:
    """Run selected A–E variants; return True only for a confirmed bind."""
    from kraken import ios_session

    selected = _normalize_variants(variants)
    web_session = None
    web_ajax = _WEB_AJAX_FALLBACK
    web_proxy = str(proxy or _client_proxy(client) or "").strip()
    try:
        with _quiet_library_output():
            current_response, current_payload, current_exception = _capture_call(
                client, client.get_current_user)
        current_payload = _response_payload(
            current_response, current_payload, current_exception)
        user = current_payload.get("user")
        current_ok = (
            200 <= _response_status(current_response) < 300
            and isinstance(user, dict)
            and bool(user.get("pk") or user.get("id") or user.get("username")))
        current_stopped = _emit_response_result(
            emit, client, "preflight.current_user", current_response,
            current_payload, current_exception, auth_mode="igt2",
            note=("current_user_confirmed" if current_ok
                  else "current_user_preflight_failed"))
        if current_stopped or not current_ok:
            return False

        cookies, csrf, cookie_ok = _cookie_context(client)
        if not _same_account(client, user, cookies):
            _emit_not_sent(emit, "preflight.account_identity", "none",
                           "account_identity_unverified")
            return False

        cookie_variants = set(selected).intersection({"B", "C", "D", "E"})
        need_web_context = bool("E" in selected or (cookie_variants and not csrf))
        if need_web_context and cookie_ok:
            try:
                web_session = _new_requests_session(web_proxy, cookies)
            except Exception as exc:  # noqa: BLE001
                _emit(emit, _not_sent_row(
                    "preflight.web_context", "cookie",
                    _safe_exception_message(exc, client, proxy=web_proxy)))
                return False
            _remember_web_cookie_values(client, web_session)
            with _quiet_library_output():
                web_response, fetched_csrf, web_ajax, web_exception = (
                    _fetch_web_context(web_session))
            _remember_web_cookie_values(client, web_session)
            if fetched_csrf:
                csrf = fetched_csrf
                cookies["csrftoken"] = csrf
                _remember_csrf(client, csrf)
            web_note = ("web_context_loaded" if
                        200 <= _response_status(web_response) < 300
                        else "web_context_fetch_failed")
            if fetched_csrf:
                web_note += "; csrf=present"
            elif not csrf:
                web_note += "; csrf=missing"
            web_stopped = _emit_response_result(
                emit, client, "preflight.web_context", web_response,
                None, web_exception, auth_mode="cookie",
                used_csrf=bool(csrf), note=web_note)
            if web_stopped:
                return False

        if refresh_bio_auth and _run_bio_noop_refresh(
                client, store, int(account_id), user, ios_session, emit=emit):
            return False
        if not _prepare_avatar_context(client, emit=emit):
            return False

        identity = _avatar_identity_fields(client)
        skip_remaining_igt2 = False
        if "A" in selected:
            success, may_continue, rejected_igt2 = _run_variant_a(
                client, image_bytes, image_size, identity, ios_session,
                emit=emit)
            if success:
                return True
            if not may_continue:
                return False
            skip_remaining_igt2 = rejected_igt2

        if "B" in selected and not skip_remaining_igt2:
            success, may_continue, rejected_igt2 = _run_variant_b(
                client, image_bytes, identity, ios_session, emit=emit)
            if success:
                return True
            if not may_continue:
                return False
            skip_remaining_igt2 = rejected_igt2

        if "C" in selected:
            success, may_continue = _run_variant_c(
                client, image_bytes, image_size, identity, emit=emit)
            if success:
                return True
            if not may_continue:
                return False

        if "D" in selected:
            success, may_continue = _run_variant_d(
                client, image_bytes, identity, emit=emit)
            if success:
                return True
            if not may_continue:
                return False

        if "E" in selected and _run_variant_e(
                client, image_bytes, emit=emit, web_session=web_session,
                web_ajax=web_ajax):
            return True
        return False
    finally:
        if web_session is not None:
            try:
                web_session.close()
            except Exception:  # noqa: BLE001
                pass


def _live_database_paths() -> tuple[Path, ...]:
    """Return configured app databases that must never be used for diagnostics."""
    from kraken.paths import DATA_DIR, PROG_DIR

    return tuple(Path(root) / "state.db" for root in (DATA_DIR, PROG_DIR))


def _ensure_separate_database_copy(selected_db: Path) -> None:
    """Refuse the configured live database, including symlink/hardlink aliases."""
    selected_db = Path(selected_db).expanduser().resolve()
    for live_db in _live_database_paths():
        live_db = Path(live_db).expanduser()
        try:
            if selected_db == live_db.resolve():
                raise ValueError(
                    "diagnostics require a separate copy of state.db; "
                    "the configured live database cannot be used")
            if live_db.is_file() and os.path.samefile(selected_db, live_db):
                raise ValueError(
                    "diagnostics require a separate copy of state.db; "
                    "the configured live database cannot be used")
        except OSError:
            # Path resolution can fail for an absent/moved candidate; continue
            # checking the other configured live location.
            continue


def _load_store_and_client(account_id: int, db_path=None, proxy_override=""):
    from kraken.store import Store
    from kraken import tls
    from kraken.session_files import account_session_dir

    if not db_path:
        raise ValueError("a copy of state.db must be supplied with --db")
    selected_db = Path(db_path).expanduser()
    if not selected_db.is_file():
        raise FileNotFoundError("the --db copy does not exist")
    selected_db = selected_db.resolve()
    _ensure_separate_database_copy(selected_db)
    selected_data_dir = selected_db.parent
    store = Store(selected_db)
    client = None
    proxy = str(proxy_override or "").strip()
    try:
        stored_account = store.account(int(account_id))
        if not stored_account:
            raise LookupError("account_not_found")
        # Use a local copy so proxy override never changes the Store row or DB.
        account = dict(stored_account)
        proxy_candidate = str(proxy or account.get("proxy_dsn") or "").strip()
        if not proxy_candidate:
            raise RuntimeError(
                "account has no proxy; pass --proxy or set KRAKEN_TEST_PROXY")
        proxy = proxy_candidate
        proxy = _normalize_proxy(proxy)
        account["proxy_dsn"] = proxy
        settings = store.settings()
        strict = (
            str(account.get("platform") or "ios").strip().lower() == "ios"
            and any(str(settings.get(key) or "").strip().lower() == "session"
                    for key in ("ios_version", "ig_version")))
        session_file = (account_session_dir(selected_data_dir / "sessions", account)
                        / "session.json")
        client = tls.NativeIosClient(
            session_file, account, proxy=proxy, strict_fingerprint=strict)
        try:
            client._diag_proxy_dsn = proxy
        except Exception:  # noqa: BLE001
            pass
        if not tls.ensure_transport(client, proxy=proxy):
            raise RuntimeError("native transport unavailable")
        return store, client
    except Exception as exc:
        try:
            exc._diag_proxy_dsn = proxy
        except Exception:  # noqa: BLE001
            pass
        if client is not None:
            try:
                client.private.close()
            except Exception:  # noqa: BLE001
                pass
        store.close()
        raise


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Opt-in A–E avatar request diagnostics. A successful variant "
            "replaces the selected account photo; use an image you intend to "
            "upload, or explicitly choose the generated test image."))
    parser.add_argument("--account-id", type=int, required=True,
                        help="numeric account row ID from the selected state.db")
    parser.add_argument(
        "--db", type=Path, required=True,
        help="path to a separate existing COPY of state.db; configured live DB is rejected")
    parser.add_argument(
        "--proxy", type=_parse_proxy, default=os.environ.get("KRAKEN_TEST_PROXY", ""),
        metavar="PROXY",
        help="in-memory proxy override (or KRAKEN_TEST_PROXY); credentials are never logged")
    parser.add_argument(
        "--variants", type=_parse_variants, default=_VARIANTS,
        metavar="A,B,C,D,E",
        help="comma-separated subset in A-to-E order (default: A,B,C,D,E)")
    image = parser.add_mutually_exclusive_group(required=True)
    image.add_argument(
        "--image",
        help=("source image; Pillow converts/crops it to square JPEG; a ready "
              "JPEG up to 1080x1080 can be used without Pillow"))
    image.add_argument("--use-generated-test-image", action="store_true",
                       help="explicitly upload the generated test artwork")
    parser.add_argument(
        "--refresh-bio-auth", action="store_true",
        help=("before selected variants, send a no-op set_biography with the "
              "exact live bio; this is an additional authenticated POST"))
    parser.add_argument(
        "--confirm-live", action="store_true",
        help="required: allow live Instagram requests and possible avatar change")
    return parser


def main(argv=None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        args.proxy = _normalize_proxy(args.proxy)
    except ValueError as exc:
        parser.error(str(exc))
    if args.account_id <= 0:
        parser.error("--account-id must be a positive integer")
    if not args.confirm_live:
        parser.error(
            "this script sends live requests and may replace the avatar; "
            "pass --confirm-live to continue")

    logging.disable(logging.CRITICAL)
    try:
        with _quiet_library_output():
            image_bytes, image_size = _load_square_jpeg(
                args.image if args.image else None)
    except _PillowRequired:
        _emit(None, _not_sent_row(
            "setup.image", "none", "pillow_missing_install_or_supply_small_jpeg"))
        print(
            "Pillow is required to crop/resize this image. Install with "
            "'py -m pip install Pillow', or supply a JPEG no larger than "
            "1080x1080.", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        _emit(None, _not_sent_row(
            "setup.image", "none", _safe_exception_message(exc, proxy=args.proxy)))
        return 2

    try:
        with _quiet_library_output():
            store, client = _load_store_and_client(
                args.account_id, args.db, proxy_override=args.proxy)
    except LookupError:
        _emit(None, _not_sent_row("setup.account", "none", "account_not_found"))
        return 2
    except Exception as exc:  # noqa: BLE001
        _emit(None, _not_sent_row(
            "setup.client", "none",
            _safe_exception_message(exc, proxy=args.proxy)))
        return 2

    def emit_json(row):
        line = json.dumps(
            {key: row[key] for key in _RESULT_KEYS},
            ensure_ascii=False, separators=(",", ":"))
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    try:
        try:
            succeeded = run_diagnostics(
                client, store, args.account_id, image_bytes, image_size,
                emit=emit_json, refresh_bio_auth=args.refresh_bio_auth,
                variants=args.variants, proxy=args.proxy)
            return 0 if succeeded else 1
        except Exception as exc:  # noqa: BLE001
            _emit(None, _not_sent_row(
                "diagnostic.aborted", "none",
                _safe_exception_message(exc, client, proxy=args.proxy)))
            return 2
    finally:
        with _quiet_library_output():
            try:
                client.private.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                store.close()
            except Exception:  # noqa: BLE001
                pass


if __name__ == "__main__":
    raise SystemExit(main())
