@echo off
chcp 65001 >nul
rem Launch akd with administrator rights (wintun adapter + route changes need it).
set "DIR=%~dp0"
if "%DIR:~-1%"=="\" set "DIR=%DIR:~0,-1%"
if not exist "%DIR%\wintun.dll" (
  if exist "C:\Program Files (x86)\AKPlatform\core\wintun.dll" (
    copy /y "C:\Program Files (x86)\AKPlatform\core\wintun.dll" "%DIR%\wintun.dll" >nul
  )
)
powershell -NoProfile -Command "Start-Process -FilePath '%DIR%\akd.exe' -ArgumentList '--log','%DIR%\data\akd.log' -WorkingDirectory '%DIR%' -Verb RunAs"
echo akd launched (UAC prompt should have appeared). Log: %DIR%\data\akd.log
timeout /t 3 >nul
