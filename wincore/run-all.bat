@echo off
chcp 65001 >nul
rem run-all.bat - start frontend (3000) + backend (akd.exe as admin) + open browser.
rem wincore/akd.exe is backend-only ("no static file service"), so the UI must be served separately.
setlocal
set "DIR=%~dp0"
if "%DIR:~-1%"=="\" set "DIR=%DIR:~0,-1%"
set "FW=%DIR%\.."
set "PIDFILE=%TEMP%\akd_front.pid"

rem ---------- 1) frontend: reuse an already-listening 3000, otherwise start one ----------
netstat -ano | findstr /r /c:":3000 .*LISTENING" >nul 2>&1
if errorlevel 1 (
  echo [1/3] starting frontend on http://127.0.0.1:3000 ...
  pushd "%FW%\debug"
  start "akd-front" /min cmd /c "node serve_www.mjs"
  popd
) else (
  echo [1/3] frontend already listening on 3000, reused.
)

rem ---------- 2) backend: wintun needs administrator ----------
if not exist "%DIR%\wintun.dll" (
  if exist "C:\Program Files (x86)\AKPlatform\core\wintun.dll" (
    copy /y "C:\Program Files (x86)\AKPlatform\core\wintun.dll" "%DIR%\wintun.dll" >nul
  )
)
echo [2/3] launching backend akd.exe (please accept the UAC prompt) ...
powershell -NoProfile -Command "Start-Process -FilePath '%DIR%\akd.exe' -ArgumentList '--log','%DIR%\data\akd.log' -WorkingDirectory '%DIR%' -Verb RunAs"

rem ---------- 3) wait for the API, then open the UI ----------
echo [3/3] waiting for backend ...
set /a TRY=0
:waitloop
set /a TRY+=1
powershell -NoProfile -Command "try { (New-Object Net.WebClient).Proxy=$null; $null=(New-Object Net.WebClient).DownloadString('http://127.0.0.1:8080/api/status'); exit 0 } catch { exit 1 }" >nul 2>&1
if errorlevel 1 (
  if %TRY% GEQ 20 (
    echo   backend not responding after 20s - check %DIR%\data\akd.log
    goto openui
  )
  timeout /t 1 >nul
  goto waitloop
)
echo   backend is up.
:openui
start "" http://127.0.0.1:3000
endlocal
