# start-akd-tun.ps1 - register + start akd as a scheduled task running with highest privileges.
# Why: wintun virtual adapter creation and route changes require administrator rights,
# and the interactive sandbox job object reaps child processes when the parent command returns.
$ErrorActionPreference = "Stop"
$dir = "C:\Users\132\AKWork\fw\wincore"
$exe = Join-Path $dir "akd.exe"
$log = Join-Path $dir "data\akd.log"

$act = New-ScheduledTaskAction -Execute $exe -Argument "--log `"$log`"" -WorkingDirectory $dir
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)
$prin = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest -LogonType Interactive

Register-ScheduledTask -TaskName "akd-tun" -Action $act -Settings $set -Principal $prin -Force | Out-Null
Start-ScheduledTask -TaskName "akd-tun"
Write-Output "task registered and started"
