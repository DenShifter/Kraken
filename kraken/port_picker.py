"""Reserve a listening socket for KRAKEN's local HTTP server.

Binding the socket here (and handing that same socket to Uvicorn) removes the
check-then-bind race, while binding port zero lets Windows choose an available
port outside a small, possibly excluded range such as 8000-8029.
"""
from __future__ import annotations

import os
import socket


def reserve_listener_socket(host: str, port: int) -> socket.socket | None:
    """Bind and listen on ``host:port``; return the live socket on success.

    ``port=0`` asks the OS to atomically allocate an available ephemeral port.
    The caller owns the returned socket and should pass it to the HTTP server,
    then close it when the server stops.
    """
    try:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    try:
        if os.name == "nt":
            # Prevent another Windows process from sharing a port after this
            # socket has reserved it. If unavailable, retain the legacy reuse
            # behavior for older Python/Windows combinations.
            exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            option = exclusive if exclusive is not None else socket.SO_REUSEADDR
            listener.setsockopt(socket.SOL_SOCKET, option, 1)
        else:
            # Allow quick restarts after the previous listener has closed.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, int(port)))
        listener.listen(socket.SOMAXCONN)
        listener.setblocking(False)
        return listener
    except OSError:
        try:
            listener.close()
        except OSError:
            pass
        return None


def reserve_fallback_listener(
    host: str,
    first_port: int,
    *,
    preferred_count: int = 29,
    max_port: int = 65535,
) -> tuple[socket.socket | None, int]:
    """Find and reserve a fallback port, returning ``(socket, port)``.

    Keep the nearby ports (normally 8001-8029) as the first choice. If that
    block is unavailable, ask the OS for an ephemeral port. Only if the OS
    cannot allocate one do we scan the remaining unprivileged port range.
    Every successful result is already bound and listening, so Uvicorn can
    inherit this exact socket rather than racing another process to bind it.
    """
    first_port = int(first_port)
    preferred_count = max(0, int(preferred_count))
    max_port = min(65535, max(0, int(max_port)))
    preferred_end = min(max_port, first_port + preferred_count - 1)

    for port in range(first_port, preferred_end + 1):
        listener = reserve_listener_socket(host, port)
        if listener is not None:
            return listener, port

    listener = reserve_listener_socket(host, 0)
    if listener is not None:
        try:
            return listener, int(listener.getsockname()[1])
        except (OSError, TypeError, ValueError, IndexError):
            listener.close()

    # A customized or exhausted Windows ephemeral range can make bind(0)
    # fail. Fall back to a single-pass scan, skipping the ports already tried.
    scan_ranges = (
        (preferred_end + 1, max_port),
        (1024, min(first_port - 1, max_port)),
    )
    for start, end in scan_ranges:
        for port in range(max(1024, start), end + 1):
            listener = reserve_listener_socket(host, port)
            if listener is not None:
                return listener, port
    return None, 0
