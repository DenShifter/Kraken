"""Regression tests for KRAKEN's Windows-friendly dynamic local port picker."""
from __future__ import annotations

import ast
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from kraken import port_picker


ROOT = Path(__file__).resolve().parent.parent


class PortPickerTests(unittest.TestCase):
    def test_ephemeral_listener_is_bound_and_listening(self):
        listener = port_picker.reserve_listener_socket("127.0.0.1", 0)
        self.assertIsNotNone(listener)
        try:
            port = listener.getsockname()[1]
            self.assertGreater(port, 0)
            self.assertLessEqual(port, 65535)
            if hasattr(socket, "SO_ACCEPTCONN"):
                self.assertEqual(
                    listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN),
                    1,
                )
        finally:
            if listener is not None:
                listener.close()

    def test_busy_preferred_port_falls_back_to_os_ephemeral_port(self):
        occupied = port_picker.reserve_listener_socket("127.0.0.1", 0)
        self.assertIsNotNone(occupied)
        fallback = None
        try:
            occupied_port = occupied.getsockname()[1]
            fallback, selected_port = port_picker.reserve_fallback_listener(
                "127.0.0.1", occupied_port, preferred_count=1,
                max_port=occupied_port,
            )
            self.assertIsNotNone(fallback)
            self.assertGreater(selected_port, 0)
            self.assertNotEqual(selected_port, occupied_port)
            self.assertEqual(fallback.getsockname()[1], selected_port)
        finally:
            if fallback is not None:
                fallback.close()
            if occupied is not None:
                occupied.close()

    def test_scans_past_old_8029_limit_if_ephemeral_allocation_fails(self):
        marker = object()
        attempts = []

        def reserve(_host, port):
            attempts.append(port)
            return marker if port == 8030 else None

        with patch.object(port_picker, "reserve_listener_socket", side_effect=reserve):
            listener, selected_port = port_picker.reserve_fallback_listener(
                "0.0.0.0", 8001, preferred_count=29, max_port=8031,
            )

        self.assertIs(listener, marker)
        self.assertEqual(selected_port, 8030)
        self.assertEqual(attempts, [*range(8001, 8030), 0, 8030])

    def test_prefers_os_assigned_port_after_nearby_ports_are_blocked(self):
        class FakeListener:
            def getsockname(self):
                return ("0.0.0.0", 54321)

        marker = FakeListener()
        attempts = []

        def reserve(_host, port):
            attempts.append(port)
            return marker if port == 0 else None

        with patch.object(port_picker, "reserve_listener_socket", side_effect=reserve):
            listener, selected_port = port_picker.reserve_fallback_listener(
                "0.0.0.0", 8001, preferred_count=29,
            )

        self.assertIs(listener, marker)
        self.assertEqual(selected_port, 54321)
        self.assertEqual(attempts, [*range(8001, 8030), 0])

    def test_uvicorn_receives_the_reserved_listener_socket(self):
        tree = ast.parse((ROOT / "run.py").read_text(encoding="utf-8"))
        thread_calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "Thread"
            and any(keyword.arg == "target"
                    and isinstance(keyword.value, ast.Attribute)
                    and isinstance(keyword.value.value, ast.Name)
                    and keyword.value.value.id == "server"
                    and keyword.value.attr == "run"
                    for keyword in node.keywords)
        ]
        self.assertTrue(thread_calls, "run.py must start the Uvicorn server thread")
        kwargs = next(k.value for k in thread_calls[0].keywords if k.arg == "kwargs")
        self.assertIsInstance(kwargs, ast.Dict)
        sockets_value = next(
            value for key, value in zip(kwargs.keys, kwargs.values)
            if isinstance(key, ast.Constant) and key.value == "sockets"
        )
        self.assertIsInstance(sockets_value, ast.List)
        self.assertEqual(len(sockets_value.elts), 1)
        self.assertIsInstance(sockets_value.elts[0], ast.Name)
        self.assertEqual(sockets_value.elts[0].id, "listener")


if __name__ == "__main__":
    unittest.main(verbosity=2)
