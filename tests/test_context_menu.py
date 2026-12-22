"""Behavior tests for the text-field editing helpers embedded in web/index.html.

Run with: python3 tests/test_context_menu.py
"""
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / "web" / "index.html"
NODE = shutil.which("node")
sys.path.insert(0, str(ROOT))
from kraken.process import no_console_kwargs  # noqa: E402

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const html = fs.readFileSync(process.argv[1], 'utf8');
const begin = '/* KRAKEN_CONTEXT_MENU_TESTABLE_HELPERS_BEGIN */';
const end = '/* KRAKEN_CONTEXT_MENU_TESTABLE_HELPERS_END */';
const from = html.indexOf(begin), to = html.indexOf(end, from + begin.length);
if (from < 0 || to < 0) throw new Error('testable context-menu helper markers missing');

class TestEvent {
  constructor(type, options = {}) { this.type = type; Object.assign(this, options); }
}
class TestInputEvent extends TestEvent {}
class MockTextField {
  constructor(value, start, end) {
    this.value = value;
    this.selectionStart = start;
    this.selectionEnd = end;
    this.selectionDirection = 'forward';
    this.disabled = false;
    this.readOnly = false;
    this.events = [];
    this.listeners = new Map();
  }
  focus() { this.focused = true; }
  addEventListener(type, callback) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(callback);
  }
  removeEventListener(type, callback) { this.listeners.get(type)?.delete(callback); }
  dispatchEvent(event) {
    this.events.push(event);
    for (const callback of this.listeners.get(event.type) || []) callback(event);
    return true;
  }
  setRangeText(text, start, end, mode) {
    this.value = this.value.slice(0, start) + text + this.value.slice(end);
    if (mode === 'end') this.selectionStart = this.selectionEnd = start + text.length;
  }
  setSelectionRange(start, end, direction) {
    this.selectionStart = start;
    this.selectionEnd = end;
    this.selectionDirection = direction;
  }
}
const sandbox = {
  Event: TestEvent,
  InputEvent: TestInputEvent,
  document: { execCommand() { return false; } },
};
vm.createContext(sandbox);
vm.runInContext(html.slice(from + begin.length, to), sandbox, { filename: 'context-menu-helpers.js' });

function runCase(name, original, start, end, replacement, expected, caret, inputType) {
  const field = new MockTextField(original, start, end);
  sandbox.snapshot = {
    editor: field, isTextControl: true, isContentEditable: false, editable: true,
    selectionStart: start, selectionEnd: end, selectionDirection: 'forward',
  };
  sandbox.replacement = replacement;
  sandbox.inputType = inputType;
  const applied = vm.runInContext(
    'krakenContextApplyText(snapshot, replacement, inputType)', sandbox);
  if (!applied) throw new Error(`${name}: helper returned false`);
  if (field.value !== expected) throw new Error(`${name}: value ${JSON.stringify(field.value)} != ${JSON.stringify(expected)}`);
  if (field.selectionStart !== caret || field.selectionEnd !== caret)
    throw new Error(`${name}: caret ${field.selectionStart}:${field.selectionEnd} != ${caret}`);
  const eventTypes = field.events.map(event => event.type);
  if (eventTypes.join(',') !== 'input,change')
    throw new Error(`${name}: events were ${eventTypes.join(',')}`);
  const input = field.events[0];
  if (input.inputType !== inputType || input.data !== replacement || !input.bubbles)
    throw new Error(`${name}: input event metadata/bubbling incorrect`);
  console.log(`[OK] ${name}: selection replaced, caret retained, input/change emitted`);
}

runCase('paste', 'hello old world', 6, 9, 'new', 'hello new world', 9, 'insertFromPaste');
runCase('cut', 'red green blue', 4, 9, '', 'red  blue', 4, 'deleteByCut');
runCase('multiline paste', 'first\nlast', 6, 6, 'middle\n', 'first\nmiddle\nlast', 13, 'insertFromPaste');
"""


def main() -> int:
    if not NODE:
        print("FAIL: node недоступен")
        return 1
    proc = subprocess.run(
        [NODE, "-e", HARNESS, str(HTML)],
        **no_console_kwargs(capture_output=True, text=True, timeout=120))
    if proc.stdout:
        print(proc.stdout, end="")
    if proc.returncode:
        if proc.stderr:
            print(proc.stderr, file=sys.stderr, end="")
        return proc.returncode
    print("ИТОГ: 3/3 сценария контекстного редактирования прошли")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
