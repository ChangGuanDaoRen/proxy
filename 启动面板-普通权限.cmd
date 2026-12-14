@echo off
rem proxy panel launcher WITHOUT elevation.
rem System proxy / browser objects work fine as a standard user.
rem TUN (global takeover) will refuse to start and say why: it needs an admin token
rem to create the virtual adapter. Use 启动面板.cmd when you actually want TUN.
rem No Chinese text in this file on purpose: .cmd files are read in the console codepage.
setlocal
cd /d "%~dp0"
title proxy panel [standard user]
echo [proxy] starting without elevation.
echo [proxy] system proxy / browser objects are available;
echo [proxy] TUN will report "not elevated" instead of failing silently.
echo.
where python >nul 2>nul
if errorlevel 1 (
  echo [proxy] python.exe not found in PATH, trying the py launcher...
  py -3 server.py
) else (
  python server.py
)
echo.
echo [proxy] panel exited (code %errorlevel%).
pause
