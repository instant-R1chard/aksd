@echo off
rem ---------------------------------------------------------------
rem restart-akd.cmd - clean stale TUN state and restart akd
rem
rem Why: the old build could hang inside wintun stop (stack.Wait),
rem which left the "akd0" adapter up together with its default route
rem (0.0.0.0/0 via 198.18.0.1, effective metric 6 < 25 of Ethernet).
rem Result: every IPv4 packet was sent into a dead adapter.
rem This script kills akd, deletes the adapter and the stale route,
rem then starts the new akd.exe.
rem
rem MUST be run as administrator (right click -> Run as administrator).
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Administrator rights required.
  echo Right click this file and choose "Run as administrator".
  pause
  exit /b 1
)

echo [1/5] stop akd ...
taskkill /F /IM akd.exe >nul 2>&1
timeout /t 2 /nobreak >nul

echo [2/5] remove stale wintun adapter ...
powershell -NoProfile -Command "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'akd0*' } | Remove-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"

echo [3/5] remove stale default route via 198.18.0.1 ...
powershell -NoProfile -Command "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq '198.18.0.1' } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue"

echo [4/5] current default routes:
powershell -NoProfile -Command "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object NextHop,ifIndex,RouteMetric,InterfaceAlias | Format-Table -AutoSize"

echo [5/5] start akd ...
start "" "%~dp0akd.exe" -port 8080 -data "%~dp0data" -log "%~dp0data\akd.log"

echo.
echo Done. Log: %~dp0data\akd.log
timeout /t 3 >nul
