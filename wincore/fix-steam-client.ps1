# fix-steam-client.ps1 - 让 Steam 桌面端跟着加速线路走
#
# 只做两件事，都会先备份：
#   1. 删掉 config.vdf 里的 CellIDServerOverride（"下载区域"的手动强制覆盖）。
#      有这个键在，Steam 永远用 204 = 上海，出口 IP 换了它也不看。
#      删掉之后 Steam 回到"由 Steam 自动选择"，按出口 IP 判区。
#   2. 把 htmlcache 改名。里面有上一次的 steamCountry cookie 和商店页面缓存，
#      网络改对了它也不会立刻改口，这就是"加速了但还显示国区"的直接原因。
#
# 回滚：把 *.bak-<时间戳> 改回原名即可。脚本会打印具体路径。

$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$steamProcs = @(Get-Process -Name steam, steamwebhelper -ErrorAction SilentlyContinue)
if ($steamProcs.Count -gt 0) {
    Write-Host ""
    Write-Host "  Steam 还在运行（$($steamProcs.Count) 个进程）。" -ForegroundColor Yellow
    Write-Host "  请先完全退出：托盘图标右键 -> 退出，或用任务管理器结束所有 steam* 进程。" -ForegroundColor Yellow
    Write-Host "  改配置必须在 Steam 关闭时做，否则它退出时会覆盖回去。" -ForegroundColor Yellow
    Write-Host ""
    exit 1
}

Write-Host ""
Write-Host "=== 1. 下载区域（config.vdf） ===" -ForegroundColor Cyan
$cfg = $null
# 注意：${env:ProgramFiles(x86)} 的花括号不能省 —— 不带的话 PowerShell 把
# "(x86)" 当成调用语法，变量名只截到 ProgramFiles，路径直接失效（静默跳过）。
$pf86 = [Environment]::GetFolderPath('ProgramFilesX86')
$pf   = [Environment]::GetFolderPath('ProgramFiles')
foreach ($p in @("$pf86\Steam\config\config.vdf", "$pf\Steam\config\config.vdf")) {
    if (Test-Path $p) { $cfg = $p; break }
}
if (-not $cfg) {
    Write-Host "  找不到 config.vdf，跳过（Steam 没装在这两个位置？）" -ForegroundColor Yellow
} else {
    $bak = "$cfg.bak-$stamp"
    Copy-Item -LiteralPath $cfg -Destination $bak -Force
    Write-Host "  备份 -> $bak"
    $txt = [IO.File]::ReadAllText($cfg, [Text.Encoding]::UTF8)
    $before = ([regex]::Matches($txt, '"CellIDServerOverride"')).Count
    # 连同下一行的值一起删，保留缩进结构
    $new = [regex]::Replace($txt, '(?m)^[ \t]*"CellIDServerOverride"[ \t]+"[^"]*"[ \t]*\r?\n', '')
    if ($new -eq $txt) {
        Write-Host "  没有 CellIDServerOverride 键（已经是自动选择）" -ForegroundColor Green
    } else {
        [IO.File]::WriteAllText($cfg, $new, (New-Object Text.UTF8Encoding($false)))
        Write-Host "  已删除 CellIDServerOverride（原值 $before 处），Steam 将按出口 IP 自动选下载区域" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host "=== 2. 判区缓存（htmlcache） ===" -ForegroundColor Cyan
$hc = Join-Path $env:LOCALAPPDATA 'Steam\htmlcache'
if (Test-Path $hc) {
    $dst = "$hc.bak-$stamp"
    try {
        Rename-Item -LiteralPath $hc -NewName (Split-Path $dst -Leaf) -Force
        Write-Host "  已改名 -> $dst" -ForegroundColor Green
        Write-Host "  （旧 cookie 不再生效；确认没问题后可以自行删除这个目录）"
    } catch {
        Write-Host "  改名失败：$($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  手动处理：把 $hc 改名或删掉再开 Steam" -ForegroundColor Yellow
    }
} else {
    Write-Host "  不存在，无需处理" -ForegroundColor Green
}

Write-Host ""
Write-Host "=== 完成 =========================================" -ForegroundColor Cyan
Write-Host "  现在重新打开 Steam。第一次启动会稍慢（重建缓存），商店应按当前出口判区。"
Write-Host ""
Write-Host "  注意：货币单位由**账号钱包地区**决定，不是网络。国区账号永远是 CNY，"
Write-Host "  这一条任何加速器都改不了。能看出来的变化是：下载区域、商店里能搜到"
Write-Host "  国区下架的游戏、部分游戏的价格显示币种。"
Write-Host ""
