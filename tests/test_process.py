"""Regression tests for hidden Windows child processes."""
from __future__ import annotations

import ast
import sys
import tempfile
import unittest
import warnings
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from kraken import process, uniqueizer  # noqa: E402


CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0


class ProcessWindowTests(unittest.TestCase):
    def test_non_windows_kwargs_are_unchanged(self):
        with patch.object(process.sys, "platform", "linux"):
            kwargs = process.no_console_kwargs(capture_output=True, timeout=3)
        self.assertEqual(kwargs, {"capture_output": True, "timeout": 3})

    def test_windows_options_hide_window_and_preserve_existing_flags(self):
        startupinfo = SimpleNamespace(dwFlags=0x20, wShowWindow=1)
        with ExitStack() as stack:
            stack.enter_context(patch.object(process.sys, "platform", "win32"))
            stack.enter_context(patch.object(
                process.subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW,
                create=True))
            stack.enter_context(patch.object(
                process.subprocess, "STARTF_USESHOWWINDOW",
                STARTF_USESHOWWINDOW, create=True))
            stack.enter_context(patch.object(
                process.subprocess, "SW_HIDE", SW_HIDE, create=True))
            kwargs = process.no_console_kwargs(
                creationflags=0x00000008, startupinfo=startupinfo)

        self.assertEqual(kwargs["creationflags"], 0x00000008 | CREATE_NO_WINDOW)
        self.assertIs(kwargs["startupinfo"], startupinfo)
        self.assertEqual(startupinfo.dwFlags, 0x20 | STARTF_USESHOWWINDOW)
        self.assertEqual(startupinfo.wShowWindow, SW_HIDE)

    def test_gui_children_remain_visible_without_a_console(self):
        startupinfo = SimpleNamespace(dwFlags=0, wShowWindow=None)
        with ExitStack() as stack:
            stack.enter_context(patch.object(process.sys, "platform", "win32"))
            stack.enter_context(patch.object(
                process.subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW,
                create=True))
            stack.enter_context(patch.object(
                process.subprocess, "STARTF_USESHOWWINDOW",
                STARTF_USESHOWWINDOW, create=True))
            stack.enter_context(patch.object(
                process.subprocess, "SW_HIDE", SW_HIDE, create=True))
            stack.enter_context(patch.object(
                process.subprocess, "STARTUPINFO",
                return_value=startupinfo, create=True))
            kwargs = process.no_console_kwargs(show_gui=True)

        self.assertEqual(kwargs["creationflags"], CREATE_NO_WINDOW)
        self.assertTrue(startupinfo.dwFlags & STARTF_USESHOWWINDOW)
        self.assertEqual(startupinfo.wShowWindow, 1)  # SW_SHOWNORMAL

    def test_packaged_entrypoint_is_windowed_by_default(self):
        spec = (ROOT / "build" / "pyinstaller" / "kraken.spec").read_text(
            encoding="utf-8")
        self.assertIn('CONSOLE = os.environ.get("KRAKEN_CONSOLE") == "1"', spec)
        self.assertIn("console=CONSOLE", spec)
        launcher = (ROOT / "run.py").read_text(encoding="utf-8")
        self.assertLess(launcher.index("\nredirect_console()\n"),
                        launcher.index("import uvicorn"))

    def test_builtin_ffmpeg_uniqueizer_receives_hidden_windows_options(self):
        startupinfo = SimpleNamespace(dwFlags=0, wShowWindow=None)
        calls = []

        def fake_run(command, **kwargs):
            calls.append((command, kwargs))
            Path(command[-1]).write_bytes(b"x" * 2048)
            return SimpleNamespace(returncode=0, stderr="")

        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "source.mp4"
            target = Path(temp_dir) / "unique.mp4"
            source.write_bytes(b"source")
            with ExitStack() as stack:
                stack.enter_context(patch.object(
                    process.sys, "platform", "win32"))
                stack.enter_context(patch.object(
                    process.subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW,
                    create=True))
                stack.enter_context(patch.object(
                    process.subprocess, "STARTF_USESHOWWINDOW",
                    STARTF_USESHOWWINDOW, create=True))
                stack.enter_context(patch.object(
                    process.subprocess, "SW_HIDE", SW_HIDE, create=True))
                stack.enter_context(patch.object(
                    process.subprocess, "STARTUPINFO",
                    return_value=startupinfo, create=True))
                stack.enter_context(patch.object(
                    uniqueizer, "have_ffmpeg", return_value=True))
                stack.enter_context(patch(
                    "kraken.deep_unique.ffmpeg_path", return_value="ffmpeg.exe"))
                stack.enter_context(patch.object(
                    uniqueizer.subprocess, "run", side_effect=fake_run))

                result = uniqueizer.run_builtin(
                    source, target, meta=True, noise=False, color=False,
                    documentary=False, binary=False, timeout=5)

        self.assertEqual(result, target)
        self.assertEqual(len(calls), 1)
        command, kwargs = calls[0]
        self.assertEqual(command[0], "ffmpeg.exe")
        self.assertEqual(kwargs["creationflags"], CREATE_NO_WINDOW)
        self.assertTrue(kwargs["startupinfo"].dwFlags & STARTF_USESHOWWINDOW)
        self.assertEqual(kwargs["startupinfo"].wShowWindow, SW_HIDE)

    def test_all_python_process_creation_calls_use_the_helper(self):
        process_methods = {
            "run", "Popen", "call", "check_call", "check_output",
            "getoutput", "getstatusoutput",
        }
        async_methods = {"create_subprocess_exec", "create_subprocess_shell"}
        roots = (ROOT / "kraken", ROOT / "tests", ROOT / "build")
        paths = [ROOT / "run.py"]
        paths.extend(path for base in roots for path in base.rglob("*.py"))
        offenders = []

        for path in sorted(set(paths)):
            if any(part in {".venv", "__pycache__", "node_modules"}
                   for part in path.parts):
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    tree = ast.parse(path.read_text(encoding="utf-8"))
            except (OSError, SyntaxError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                is_process_call = (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and ((func.value.id == "subprocess"
                          and func.attr in process_methods)
                         or (func.value.id == "asyncio"
                             and func.attr in async_methods)))
                if not is_process_call:
                    continue
                uses_helper = any(
                    kw.arg is None
                    and isinstance(kw.value, ast.Call)
                    and isinstance(kw.value.func, ast.Name)
                    and kw.value.func.id == "no_console_kwargs"
                    for kw in node.keywords)
                if not uses_helper:
                    offenders.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}")

        self.assertEqual(offenders, [], "unwrapped process calls:\n" +
                         "\n".join(offenders))


if __name__ == "__main__":
    unittest.main()
