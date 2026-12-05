@echo off
rem ---------------------------------------------------------------
rem start_akd.cmd - start akd with the privileges it actually needs
rem
rem Why elevation is mandatory: the Windows data plane is a wintun
rem virtual adapter. Creating the adapter and rewriting the default
rem route both require an elevated token. Started unelevated, akd
rem still logs in and builds the tunnel, but divert silently
rem degrades to forward_mode="planned" -- the browser keeps using
rem the physical NIC and nothing is accelerated. This is the single
rem most confusing failure mode, so fail loudly instead.
rem
rem Double-click this file. If Windows shows a UAC prompt, click Yes.
rem Close this window to stop the service.
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"
title akd - port 8080

net session >nul 2>&1
if errorlevel 1 (
  echo [akd] Administrator rights are required for the wintun adapter.
  echo [akd] Requesting elevation, please click "Yes" on the UAC prompt...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b 0
)

if not exist "akd.exe" (
  echo [ERROR] akd.exe not found in %CD%
  pause
  exit /b 1
)

echo Log file: %~dp0data\akd.log
echo Console output also appended to: %~dp0data\run.log
echo Close this window to stop the service.
echo.

rem Clear routes left behind by a previous instance that was killed rather
rem than stopped (closing this window kills akd before it can undo its
rem routes). Without this, those prefixes stay pointed at a dead TUN and
rem every foreign site black-holes until the next clean start.
akd.exe -clean

:loop
echo [%date% %time%] starting akd ... >> "%~dp0data\run.log"
akd.exe -port 8080 -data "%~dp0data" -log "%~dp0data\akd.log" >> "%~dp0data\run.log" 2>&1
set RC=%ERRORLEVEL%
echo [%date% %time%] akd exited rc=%RC%, restart in 3s >> "%~dp0data\run.log"
timeout /t 3 /nobreak >nul
goto loop
