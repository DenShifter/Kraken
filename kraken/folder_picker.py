"""
Системное окно выбора папки.

Зачем отдельный модуль: раньше эндпоинт звал несуществующую функцию и отдавал
голый «Internal Server Error». Здесь всё собрано в одном месте с двумя путями:

  1. Windows — современный проводник (`IFileOpenDialog` + `FOS_PICKFOLDERS`)
     через отдельный процесс `powershell -STA`. Именно отдельный процесс, а не
     поток Uvicorn: COM-диалог требует STA-квартиры (`COINIT_APARTMENTTHREADED`),
     а MTA-поток веб-сервера роняет его с HRESULT 0x80010106 (RPC_E_CHANGED_MODE).
     `-STA` даёт PowerShell собственную STA-квартиру, и `CoInitializeEx` там
     вызывается сам — вручную его дёргать не нужно и опасно.
  2. Fallback — `tkinter.filedialog.askdirectory()` в ОТДЕЛЬНОМ subprocess.
     Tk нельзя поднимать в потоке веб-сервера: он привязан к главному потоку
     и роняет процесс. Отдельный процесс это обходит.

Любая проблема возвращается как (путь, причина) — вызывающий код обязан
показать причину человеку, а не 500.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path

log = logging.getLogger(__name__)

IS_WIN = sys.platform.startswith("win")

# сколько ждём, пока человек выберет папку (окно может висеть долго)
PICK_TIMEOUT = 900


# ---------------------------------------------------------------- helpers ---

def _tmp(name: str) -> Path:
    return Path(tempfile.gettempdir()) / f"kraken_{name}_{os.getpid()}.txt"


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except Exception:  # noqa: BLE001
        return ""


def _cleanup(*paths: Path) -> None:
    for p in paths:
        try:
            p.unlink(missing_ok=True)
        except Exception:  # noqa: BLE001
            pass


def _no_window() -> int:
    """Флаг «не показывать консольное окно» (только Windows)."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ------------------------------------------------------- 1. Windows COM ---

_PS_COM = r"""
$ErrorActionPreference = 'Stop'
# кириллица в путях: консоль и файлы — строго UTF-8, иначе «кракозябры»
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$code = @'
using System;
using System.Runtime.InteropServices;

namespace KrakenPicker
{
    [ComImport, Guid("42f85136-db7e-439c-85f1-e4075d135fc8"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr parent);
        void SetFileTypes(uint c, IntPtr rg);
        void SetFileTypeIndex(uint i);
        void GetFileTypeIndex(out uint i);
        void Advise(IntPtr e, out uint c);
        void Unadvise(uint c);
        void SetOptions(uint fos);
        void GetOptions(out uint fos);
        void SetDefaultFolder(IShellItem psi);
        void SetFolder(IShellItem psi);
        void GetFolder(out IShellItem ppsi);
        void GetCurrentSelection(out IShellItem ppsi);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetFileName([MarshalAs(UnmanagedType.LPWStr)] out string name);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string text);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void GetResult(out IShellItem ppsi);
        void AddPlace(IShellItem psi, int fdap);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string ext);
        void Close(int hr);
        void SetClientGuid(ref Guid guid);
        void ClearClientData();
        void SetFilter(IntPtr pf);
    }

    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItem
    {
        void BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        void GetParent(out IShellItem ppsi);
        void GetDisplayName(uint sigdnName,
            [MarshalAs(UnmanagedType.LPWStr)] out string ppszName);
        void GetAttributes(uint sfgaoMask, out uint psfgaoAttribs);
        void Compare(IShellItem psi, uint hint, out int piOrder);
    }

    [ComImport, Guid("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")]
    class FileOpenDialogRCW { }

    public static class Picker
    {
        const uint FOS_PICKFOLDERS     = 0x00000020;
        const uint FOS_FORCEFILESYSTEM = 0x00000040;
        const uint SIGDN_FILESYSPATH   = 0x80058000;

        // -1 / 0 — человек закрыл окно, это не ошибка
        public static int LastHr = 0;

        public static string Pick(string initial, string title)
        {
            var dlg = (IFileDialog)new FileOpenDialogRCW();
            uint opts;
            dlg.GetOptions(out opts);
            dlg.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
            if (!string.IsNullOrEmpty(title)) dlg.SetTitle(title);
            dlg.SetOkButtonLabel("Выбрать папку");

            if (!string.IsNullOrEmpty(initial) && System.IO.Directory.Exists(initial))
            {
                try
                {
                    IShellItem folder;
                    SHCreateItemFromParsingName(initial, IntPtr.Zero,
                        typeof(IShellItem).GUID, out folder);
                    dlg.SetFolder(folder);
                }
                catch { }
            }

            try
            {
                int hr = dlg.Show(IntPtr.Zero);
                LastHr = hr;
                if (hr != 0) return "";      // отмена или ошибка

                IShellItem result;
                dlg.GetResult(out result);
                string path;
                result.GetDisplayName(SIGDN_FILESYSPATH, out path);
                return path ?? "";
            }
            finally
            {
                Marshal.ReleaseComObject(dlg);
            }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHCreateItemFromParsingName(
            [MarshalAs(UnmanagedType.LPWStr)] string path, IntPtr pbc,
            [MarshalAs(UnmanagedType.LPStruct)] Guid riid, out IShellItem item);
    }
}
'@

try {
  Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop

  $initPath = '__INIT_FILE__'
  $initial = ''
  if (Test-Path -LiteralPath $initPath) {
    $initial = (Get-Content -LiteralPath $initPath -Raw -Encoding UTF8)
    if ($initial) { $initial = $initial.Trim() }
  }

  $picked = [KrakenPicker.Picker]::Pick($initial, '__TITLE__')
  if ($picked -and $picked.Length -gt 0) {
    [System.IO.File]::WriteAllText('__OUT_FILE__', $picked,
      (New-Object System.Text.UTF8Encoding($false)))
  } else {
    # hr != 0 и это не отмена — сообщаем код, чтобы причина не потерялась
    $hr = [KrakenPicker.Picker]::LastHr
    if ($hr -ne 0 -and $hr -ne 1) {
      [System.IO.File]::WriteAllText('__ERR_FILE__',
        ('окно проводника вернуло код 0x{0:X8}' -f $hr),
        (New-Object System.Text.UTF8Encoding($false)))
    }
  }
} catch {
  $msg = $_.Exception.Message
  if (-not $msg) { $msg = $_.Exception.GetType().FullName }
  [System.IO.File]::WriteAllText('__ERR_FILE__', $msg,
    (New-Object System.Text.UTF8Encoding($false)))
}
"""


def _powershell_exe() -> str | None:
    """powershell.exe есть почти всегда; pwsh — если стоит PowerShell 7."""
    for exe in ("powershell", "pwsh"):
        try:
            subprocess.run([exe, "-NoProfile", "-Command", "exit 0"],
                           capture_output=True, timeout=25,
                           creationflags=_no_window())
            return exe
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue
    return None


def _pick_com(initial: str, title: str) -> tuple[str, str]:
    """
    Современный проводник Windows в отдельном STA-процессе.

    `-STA` — ключевой флаг: PowerShell поднимает собственную
    single-threaded apartment, и IFileOpenDialog работает. В MTA-потоке
    Uvicorn тот же вызов падает с 0x80010106.
    """
    exe = _powershell_exe()
    if not exe:
        return "", "PowerShell не найден в системе"

    out_file = _tmp("pick_out")
    err_file = _tmp("pick_err")
    init_file = _tmp("pick_init")
    ps1 = _tmp("pick").with_suffix(".ps1")
    _cleanup(out_file, err_file, init_file, ps1)

    _write(init_file, initial or "")

    # В PowerShell внутри ОДИНАРНЫХ кавычек обратный слэш не экранируется —
    # только одинарная кавычка (удвоением). Удваивать слэши нельзя:
    # C:\\Users превратился бы в несуществующий путь с двумя слэшами.
    def q(text: str) -> str:
        return str(text).replace("'", "''")

    script = (_PS_COM
              .replace("__INIT_FILE__", q(init_file))
              .replace("__OUT_FILE__", q(out_file))
              .replace("__ERR_FILE__", q(err_file))
              .replace("__TITLE__", q(title or "")))
    # UTF-8 с BOM: без BOM PowerShell 5.1 читает файл как cp1251
    ps1.write_text(script, encoding="utf-8-sig")

    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
            capture_output=True, timeout=PICK_TIMEOUT,
            creationflags=_no_window())
        stderr = (proc.stderr or b"").decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired:
        _cleanup(ps1, init_file)
        return "", f"окно висело {PICK_TIMEOUT // 60} минут — закрыл. Попробуй ещё раз"
    except Exception as exc:  # noqa: BLE001
        _cleanup(ps1, init_file)
        return "", f"не смог открыть окно проводника: {str(exc)[:160]}"
    finally:
        _cleanup(init_file, ps1)

    chosen = _read(out_file)
    err = _read(err_file)
    _cleanup(out_file, err_file)

    if chosen:
        return chosen, ""
    if err:
        log.warning("окно выбора папки (COM): %s", err[:300])
        return "", _short(err)
    if stderr:
        log.warning("powershell stderr: %s", stderr[:300])
    return "", ""



def _human_tail(tail: str) -> str:
    """Из трейсбека достаём суть: последняя строка, а не 10 кадров стека."""
    lines = [ln.strip() for ln in (tail or "").splitlines() if ln.strip()]
    for ln in reversed(lines):
        if not ln.startswith(("File ", "Traceback", "During handling",
                              "The above exception")):
            # «ModuleNotFoundError: No module named 'X'» → оставляем как есть
            return _short(ln, 160)
    return _short(lines[-1] if lines else "неизвестная ошибка", 160)

def _short(text: str, limit: int = 180) -> str:
    one = " ".join((text or "").split())
    return one[:limit] + ("…" if len(one) > limit else "")


# --------------------------------------------------------- 2. tkinter fallback ---

_TK_SCRIPT = r'''
import sys, json
from pathlib import Path

init, out, title = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    import tkinter as tk
    from tkinter import filedialog
except Exception as exc:
    Path(out + ".err").write_text("tkinter недоступен: %s" % exc, encoding="utf-8")
    sys.exit(0)

root = None
try:
    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass
    start = init if init and Path(init).is_dir() else None
    picked = filedialog.askdirectory(
        parent=root, title=title or "Выбери папку",
        initialdir=start, mustexist=True)
    if picked:
        Path(out).write_text(str(Path(picked)), encoding="utf-8")
finally:
    try:
        if root is not None:
            root.destroy()
    except Exception:
        pass
'''


def _pick_tk(initial: str, title: str) -> tuple[str, str]:
    """Запасной путь: диалог Tk в отдельном процессе (Tk не любит чужие потоки)."""
    out_file = _tmp("tk_out")
    script = _tmp("tk").with_suffix(".py")
    _cleanup(out_file, script, Path(str(out_file) + ".err"))
    script.write_text(_TK_SCRIPT, encoding="utf-8")

    try:
        proc = subprocess.run(
            [sys.executable, str(script), initial or "", str(out_file), title or ""],
            capture_output=True, timeout=PICK_TIMEOUT, creationflags=_no_window())
    except subprocess.TimeoutExpired:
        _cleanup(out_file, script)
        return "", "окно закрыто по таймауту"
    except Exception as exc:  # noqa: BLE001
        _cleanup(out_file, script)
        return "", f"запасное окно не запустилось: {str(exc)[:160]}"

    chosen = _read(out_file)
    err = ""
    err_path = Path(str(out_file) + ".err")
    if err_path.exists():
        err = _read(err_path)
    _cleanup(out_file, script, err_path)

    if chosen:
        return chosen, ""
    if err:
        log.warning("окно выбора папки (tk): %s", err[:300])
        return "", _short(err)
    tail = (proc.stderr or b"").decode("utf-8", "replace").strip()
    if tail:
        log.warning("tk fallback stderr: %s", tail[:400])
        low = tail.lower()
        if ("no display" in low or "couldn't connect to display" in low
                or "display name" in low or "$display" in low
                or "tclerror" in low):
            return "", ("на этом компьютере нет графического экрана "
                        "(сервер без рабочего стола)")
        if "no module named 'tkinter'" in low or "tkinter недоступен" in low:
            return "", "в этой сборке Python нет tkinter"
        return "", _human_tail(tail)
    return "", ""


# ------------------------------------------------------------- 3. публично ---

def pick_folder(initial: str = "", title: str = "Выбери папку") -> tuple[str, str]:
    """
    Открыть окно выбора папки. Возвращает (путь, причина_ошибки).

    Порядок: проводник Windows → Tk → понятный текст ошибки.
    Пустая строка без причины = человек нажал «Отмена».
    """
    initial = (initial or "").strip()
    errors: list[str] = []

    if IS_WIN:
        chosen, why = _pick_com(initial, title)
        if chosen:
            return chosen, ""
        if why:
            errors.append(f"проводник: {why}")

    chosen, why = _pick_tk(initial, title)
    if chosen:
        return chosen, ""
    if why:
        errors.append(f"запасное окно: {why}")

    if errors:
        return "", " · ".join(errors)
    return "", ""


def normalize(path: str) -> str:
    """Приводит путь из буфера обмена к виду, который понимает Windows."""
    if not path:
        return ""
    text = str(path).strip()
    # кавычки, которые часто прилипают при копировании из проводника
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    # «E:/Работа» → «E:\Работа» на Windows
    if IS_WIN:
        text = text.replace("/", "\\")
    text = os.path.expandvars(os.path.expanduser(text))
    return text
