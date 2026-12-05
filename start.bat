@echo off
rem ---- UTF-8 for Russian Windows ----
rem Without these two lines any Russian path, caption or log line
rem can crash Python with UnicodeEncodeError / UnicodeDecodeError.
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
setlocal EnableExtensions
title KRAKEN - Reels Auto Uploader
cd /d "%~dp0"

if not exist "logs" mkdir "logs" >nul 2>nul
set "LOG=%CD%\logs\startup-bat.log"
echo ============================================================ > "%LOG%"
echo  KRAKEN startup log >> "%LOG%"
echo  date: %DATE% %TIME% >> "%LOG%"
echo  folder: %CD% >> "%LOG%"
echo ============================================================ >> "%LOG%"

echo.
echo  ========================================
echo    KRAKEN - Reels Auto Uploader
echo  ========================================
echo.
echo  Folder: %CD%
echo  Log:    logs\startup-bat.log
echo.

rem ---- 1. Python ----
where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python not found in PATH.
  echo.
  echo   Install Python 3.10+ from https://www.python.org/downloads/
  echo   IMPORTANT: tick "Add Python to PATH" during setup.
  echo   Then close this window and run start.bat again.
  echo [ERROR] python not in PATH >> "%LOG%"
  goto :fail
)

rem Microsoft Store stub: "python" exists but only opens the Store
python -c "import sys" >nul 2>nul
if errorlevel 1 (
  echo [ERROR] "python" in PATH is not a real interpreter.
  echo         Usually it is the Microsoft Store shortcut.
  echo         Install Python from https://www.python.org/downloads/
  echo         and tick "Add Python to PATH".
  echo [ERROR] python stub / broken >> "%LOG%"
  goto :fail
)

for /f "tokens=2" %%v in ('python --version 2^>^&1') do set "PYVER=%%v"
echo [OK] Python %PYVER%
echo [OK] Python %PYVER% >> "%LOG%"

python -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python is too old: %PYVER% - KRAKEN needs 3.10 or newer.
  echo [ERROR] python too old: %PYVER% >> "%LOG%"
  goto :fail
)

rem ---- 2. ffmpeg (optional) ----
where ffmpeg >nul 2>nul
if errorlevel 1 (
  echo [WARN] ffmpeg not found - built-in video uniquization is off.
  echo        Install it with one command:  winget install Gyan.FFmpeg
  echo        KRAKEN starts anyway; everything else works.
  echo [WARN] ffmpeg missing >> "%LOG%"
  echo.
) else (
  echo [OK] ffmpeg found
  echo [OK] ffmpeg found >> "%LOG%"
)

rem ---- 3. virtual environment ----
if not exist ".venv\Scripts\python.exe" (
  echo [1/4] Creating virtual environment...
  echo [1/4] creating venv >> "%LOG%"
  python -m venv .venv
  if errorlevel 1 (
    echo [ERROR] Could not create .venv
    echo         Most common cause: antivirus blocked it, or the path
    echo         contains characters Python cannot handle.
    echo         Try moving the KRAKEN folder to C:\KRAKEN and run again.
    echo [ERROR] venv creation failed >> "%LOG%"
    goto :fail
  )
)

set "PY=%CD%\.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo [ERROR] Python inside .venv not found:
  echo         %PY%
  echo [ERROR] venv python missing >> "%LOG%"
  goto :fail
)

rem ---- 4. dependencies ----
echo [2/4] Checking dependencies...
echo [2/4] checking dependencies >> "%LOG%"

rem IMPORTANT: errorlevel must be checked RIGHT AFTER its own command.
rem Previously a tzdata install block sat between the check and pip, so
rem the second "if" saw pip exit code (often 1 even on success). The
rem result: requirements.txt was skipped but KRAKEN started anyway -
rem that is where "curl_cffi missing" in the log came from.
"%PY%" -c "import fastapi, uvicorn, instagrapi" >nul 2>nul
if not errorlevel 1 goto :deps_ok

echo       Installing packages, this takes a couple of minutes...
echo       installing requirements >> "%LOG%"
"%PY%" -m pip install --upgrade pip --quiet >> "%LOG%" 2>&1
"%PY%" -m pip install -r requirements.txt >> "%LOG%" 2>&1
if errorlevel 1 (
  echo.
  echo [ERROR] Installation failed. Most common reasons:
  echo   - no internet access from this network;
  echo   - corporate proxy or antivirus blocking pip;
  echo   - old pip: run  .venv\Scripts\python.exe -m pip install --upgrade pip
  echo.
  echo   Full pip output is in logs\startup-bat.log
  echo [ERROR] pip install failed >> "%LOG%"
  goto :fail
)

:deps_ok
echo [OK] dependencies
echo [OK] dependencies >> "%LOG%"

rem ---- 4b. tzdata: Windows has no system tz database ----
"%PY%" -c "from zoneinfo import ZoneInfo; ZoneInfo('Europe/Kyiv')" >nul 2>nul
if not errorlevel 1 goto :tz_ok
echo       Installing time zone data - tzdata...
echo [2/4] installing tzdata >> "%LOG%"
"%PY%" -m pip install "tzdata>=2024.1" >> "%LOG%" 2>&1
"%PY%" -c "from zoneinfo import ZoneInfo; ZoneInfo('Europe/Kyiv')" >nul 2>nul
if errorlevel 1 (
  echo [WARN] tzdata still missing - KRAKEN will use the local system time.
  echo [WARN] tzdata unavailable, local time fallback >> "%LOG%"
) else (
  echo [OK] tzdata installed
  echo [OK] tzdata >> "%LOG%"
)
goto :tz_done

:tz_ok
echo [OK] tzdata - time zones ready
echo [OK] tzdata >> "%LOG%"

:tz_done

rem ---- 5. curl_cffi: TLS fingerprint, REQUIRED for iOS/Android ----
rem This is not cosmetic: without curl_cffi the client falls back to the
rem standard Python TLS stack, which looks nothing like a phone. All API
rem requests then go out with a wrong fingerprint. So we install it and
rem VERIFY that the Safari/Chrome profiles actually load, not just import.
"%PY%" -c "import curl_cffi" >nul 2>nul
if errorlevel 1 (
  echo       Installing curl_cffi - TLS fingerprint...
  echo [2/4] installing curl_cffi >> "%LOG%"
  "%PY%" -m pip install "curl_cffi>=0.15.0" >> "%LOG%" 2>&1
)
"%PY%" -c "import re,sys;from curl_cffi import requests;requests.Session(impersonate='safari18_0_ios').close()" >nul 2>nul
if errorlevel 1 (
  echo [WARN] curl_cffi is installed but Safari profile does not load.
  echo        Probably an old version. Fixing:
  echo        .venv\Scripts\python.exe -m pip install -U "curl_cffi>=0.15.0"
  echo [WARN] curl_cffi profile check failed >> "%LOG%"
  "%PY%" -m pip install -U "curl_cffi>=0.15.0" >> "%LOG%" 2>&1
  "%PY%" -c "from curl_cffi import requests;requests.Session(impersonate='safari18_0_ios').close()" >nul 2>nul
  if errorlevel 1 (
    echo [WARN] TLS fingerprint is OFF - requests use the standard TLS stack.
    echo        KRAKEN works, but accounts are easier to detect.
    echo [WARN] curl_cffi unusable >> "%LOG%"
  ) else (
    echo [OK] curl_cffi - iOS TLS fingerprint ready
    echo [OK] curl_cffi >> "%LOG%"
  )
) else (
  echo [OK] curl_cffi - iOS TLS fingerprint ready
  echo [OK] curl_cffi >> "%LOG%"
)

rem ---- 6. integrity check ----
echo [3/4] Checking files...
echo [3/4] file check >> "%LOG%"
"%PY%" check_files.py >> "%LOG%" 2>&1
if errorlevel 1 (
  echo.
  echo  ========================================
  echo   FILES ARE MIXED OR MISSING
  echo  ========================================
  echo   This usually means the archive was unpacked
  echo   over an old copy without replacing files.
  echo.
  echo   Fix: unpack KRAKEN.zip into an EMPTY folder,
  echo   then copy state.db and the sessions folder there.
  echo.
  echo   Details: python check_files.py
  echo [ERROR] integrity check failed >> "%LOG%"
  goto :fail
)
echo [OK] files OK >> "%LOG%"

rem ---- 7. run ----
echo [4/4] Starting server...
echo [4/4] starting server >> "%LOG%"
echo.
echo  The browser opens automatically.
echo  If port 8000 is busy, KRAKEN picks a free one and prints it.
echo  Press Ctrl+C to stop this window.
echo.
"%PY%" run.py
set "RC=%ERRORLEVEL%"
echo [exit] run.py returned %RC% >> "%LOG%"

echo.
echo  ========================================
if not "%RC%"=="0" (
  echo   KRAKEN stopped with error code %RC%
  echo   Reason is printed above and saved to:
  echo     logs\startup-bat.log
  echo     logs\startup-error.txt
) else (
  echo   KRAKEN stopped normally.
)
echo  ========================================
echo.
echo  This window stays open so you can read the messages.
echo.
pause
endlocal
exit /b %RC%

:fail
echo.
echo  ----------------------------------------
echo   Startup stopped. Fix the problem above
echo   and run start.bat again.
echo   Details: logs\startup-bat.log
echo  ----------------------------------------
echo.
echo  This window stays open so you can read the messages.
echo.
pause
endlocal
exit /b 1
