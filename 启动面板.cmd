@echo off
rem proxy panel launcher.
rem 1) If not elevated, re-launch this same script with UAC (RunAs) and exit.
rem    TUN needs an administrator token; a non-elevated panel cannot create the TUN adapter.
rem 2) If already elevated, run the panel in the foreground.
rem    Closing this window (or Ctrl+C) stops the panel: system proxy is restored, TUN is stopped.
rem No Chinese text in this file on purpose: .cmd files are read in the console codepage,
rem and this file must stay readable whether the codepage is GBK or UTF-8.
setlocal
cd /d "%~dp0"

rem fltmc requires an elevated token; it is the cheapest reliable admin probe.
fltmc >nul 2>&1
if not errorlevel 1 goto run

echo [browser-go] requesting administrator rights (one UAC prompt)...
set "SELF=%~f0"
rem Pass the path through an environment variable: env vars cross process boundaries as
rem Unicode, so a Chinese folder name cannot be mangled by the console codepage.
powershell -NoProfile -NonInteractive -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
if errorlevel 1 (
  echo [browser-go] elevation was cancelled or failed. The panel was NOT started.
  echo [browser-go] Nothing was changed: system proxy / PAC are exactly as before.
  echo.
  pause
  exit /b 1
)
exit /b 0

:run
title browser-go panel [administrator]
echo [browser-go] running elevated - TUN preflight can pass if wintun.dll is in place.
if not exist "kernels\singbox\wintun.dll" (
  echo [browser-go] note: kernels\singbox\wintun.dll not found - TUN will refuse to start
  echo [browser-go]       ^(get the 386 build from wintun.net; sing-box.exe here is 386^).
)
echo.
where python >nul 2>nul
if errorlevel 1 (
  echo [browser-go] python.exe not found in PATH, trying the py launcher...
  py -3 server.py
) else (
  python server.py
)
echo.
echo [browser-go] panel exited (code %errorlevel%).
echo [browser-go] system proxy restored, TUN stopped (if it was running).
pause
