@echo off
rem 纯 ASCII 包装：中文全部交给 check-steam.ps1（它有 BOM，PowerShell 5.1 读得对）。
rem 以前这个 cmd 里写了 UTF-8 中文，控制台按 936 解析就变成乱码，
rem 还会把 echo 行拆断成 "'al' 不是内部或外部命令" 这种假错误。
setlocal
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0check-steam.ps1"
echo.
pause
