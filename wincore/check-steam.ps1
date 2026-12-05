# check-steam.ps1 - 一次性回答「加速到底有没有生效」
#
# 只做只读检查：不改路由、不删缓存、不动 Steam。看三件事：
#   1. 隧道在不在、目标集覆盖到没有（路由层）
#   2. 出口被 Valve 判成哪个区（steamCountry，这是判区的唯一真相）
#   3. 桌面端缓存是什么时候的（旧 cookie 会让它继续显示国区）

$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'
$ok = 0; $bad = 0

function Say($t, $v, $good) {
    if ($good -eq $null) { Write-Host ("  {0,-22} {1}" -f $t, $v); return }
    if ($good) { $script:ok++; Write-Host ("  {0,-22} {1}  [OK]" -f $t, $v) -ForegroundColor Green }
    else { $script:bad++; Write-Host ("  {0,-22} {1}  [!!]" -f $t, $v) -ForegroundColor Yellow }
}

Write-Host "`n=== 1. akd 状态 =================================" -ForegroundColor Cyan
try {
    $st = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/status' -TimeoutSec 5
} catch {
    Write-Host "  akd 没在跑（8080 无应答）：$($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
$a = $st.data.accel
Say '加速中' $a.running ($a.running -eq $true)
Say '隧道' "plane=$($a.forward_plane) mode=$($a.forward_mode) tun=$($a.tun_running)" ($a.forward_mode -eq 'active')
Say '游戏' "$($a.game_name) (#$($a.game_id))" $true
Say '路由来源' "source=$($a.route.source) prefixes=$($a.route.prefixes)" ($a.route.source -eq 'game')
Say '平台伴随' "$($a.platform.name) active=$($a.platform.active) domains=$($a.platform.domains)" ($a.platform.active -eq $true)
Say 'DNS 层' "q=$($a.dns.queries) a=$($a.dns.answered) fail=$($a.dns.failed) added=$($a.dns.learn.added)" ($a.dns.failed -eq 0 -and $a.dns.redirect -eq $true)
$rec = @($a.dns.recent) | Where-Object { $_.host } | Select-Object -First 4
foreach ($r in $rec) {
    $mark = if ($r.routed) { '隧道' } else { '直连' }
    Say "  $($r.host)" "$mark  $([string]::Join(',', @($r.ips)))" $r.routed
}
$u = $a.udp_relay
# @($null) 会得到一个长度为 1 的数组，导致"目的地=1"这种假数字；先过滤空值
$udpDests = @($u.dests | Where-Object { $_ -and $_.dest })
Say 'UDP 进隧道' "dials=$($u.dials) 目的地=$($udpDests.Count)（游戏流 $(@($udpDests | Where-Object { $_.game }).Count)） mode=$($u.mode)" $null
# 判据：节点回了帧才算真转；一帧都没试过（relay_tx=0）不算失败。
# relay_tx>0 而 acks=0 只作提示（下面前因后果都打出来），因为它常常只是别的
# 程序（Xbox Game Bar / Steam 语音）的 TURN/SDR 流量，节点按白名单本就不转。
$udpGood = if ($u.acks -gt 0) { $true } else { $null }
Say 'UDP 中继' "relay_tx=$($u.relay_tx) relayed=$($u.relayed) acks=$($u.acks) direct=$($u.direct)" $udpGood
$gameDests = @($udpDests | Where-Object { $_.game })
$otherDests = @($udpDests | Where-Object { -not $_.game })
foreach ($d in ($udpDests | Select-Object -First 5)) {
    $tag = switch ($d.state) { 'relay' { '隧道' } 'direct' { '直连' } 'probe' { '直连/探活' } default { '待定' } }
    $who = if ($d.proc) { $d.proc } else { '?' }
    # 只有游戏本体的流没进隧道才算问题；别人的 TURN/SDR 本来就不该进
    $mark = if ($d.state -eq 'relay') { $true } elseif ($d.game) { $false } else { $null }
    Say "  $($d.dest)" "$tag  $($d.pkts) 包  首帧 $($d.ack_ms)ms  [$who]" $mark
}
if ($u.dials -eq 0) {
    Write-Host "     这一轮还没有任何 UDP 进隧道：游戏不在对局中，或对局服务器不在目标集里" -ForegroundColor Yellow
    Write-Host "     （TCP/商店/判区不受影响；只有联机延迟需要看这一项）" -ForegroundColor Yellow
} elseif ($u.relay_tx -gt 0 -and $u.acks -eq 0) {
    if ($null -eq $u.dests_game) {
        Write-Host "     这是旧版 akd：状态里还没有流量归属，按 [] 里的进程名人工判断。" -ForegroundColor DarkGray
    } elseif ($gameDests.Count -eq 0) {
        Write-Host "     $($otherDests.Count) 条流全部来自非游戏进程（见 [] 里的 exe），已直接走直连，不用管。" -ForegroundColor DarkGray
    } else {
        Write-Host "     节点对这些流一帧都没回。节点只转它白名单里的游戏 UDP：" -ForegroundColor Yellow
        Write-Host "     Steam SDR（27015-27050）、Xbox TURN（3478/5349）、QUIC 都不在内。" -ForegroundColor Yellow
        Write-Host "     现在这些流的首包已直接走直连（不再等 600ms），探活每流只丢一帧。" -ForegroundColor Yellow
    }
}
$gp = @($a.game_procs | Where-Object { $_ })
if ($gp.Count -gt 0) {
    $show = ($gp | Select-Object -First 8) -join ', '
    Say '进程白名单' "$($gp.Count) 项：$show" $null
}
# 按进程锚定（peerwatch.go）：从系统连接表读白名单进程真实在连谁，补进目标集。
# 这是"服务端那张表压根没包含游戏服务器"时唯一的自救路径（猛兽派对 62 条全是
# Steam 平台段，游戏自己的 AWS 后端一条都没有）。
$pw = $a.peer_watch
if ($pw) {
    $pwPfx = @($pw.prefixes | Where-Object { $_ })
    $pwTot = if ($pw.total) { $pw.total } else { $pwPfx.Count }
    $pwNote = "扫描 $($pw.scans) 次  补 $($pw.added) 段  已见 $pwTot 段"
    if ($pw.procs) { $pwNote += "  来自：$(@($pw.procs) -join ',')" }
    Say '按进程补目标' $pwNote ($pw.added -gt 0)
    if ($pwPfx.Count -gt 0) {
        $head = ($pwPfx | Select-Object -First 6) -join '  '
        Write-Host "     $head" -ForegroundColor DarkGray
    }
    if ($pw.added -eq 0 -and $a.running -eq $true) {
        Write-Host "     还没补到段：游戏可能没连服务器（在菜单/未进对局），或白名单进程名对不上" -ForegroundColor Yellow
    }
}
Say '已转发字节' "up=$($a.bytes_up) down=$($a.bytes_down)" ($a.bytes_down -gt 0)
$mtu = $null
try { $mtu = (Get-NetIPInterface -InterfaceAlias 'akd0' -AddressFamily IPv4 -ErrorAction Stop).NlMtu } catch {}
if ($mtu) { Say 'akd0 MTU' $mtu ($mtu -le 1500) }
elseif ($a.forward_mode -eq 'active') { Say 'akd0 MTU' '取不到（网卡名变了？）' $false }

Write-Host "`n=== 2. 商店走哪条路 ===============================" -ForegroundColor Cyan
$ips = @()
try {
    $ips = @(Resolve-DnsName -Name 'store.steampowered.com' -Server 127.0.0.1 -Type A -ErrorAction Stop |
             Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
} catch {
    Write-Host "  解析失败（本地 DNS 代理没应答）：$($_.Exception.Message)" -ForegroundColor Red
}
if ($ips.Count -eq 0) {
    Say 'DNS 解析' '无结果（这一条不通，后面全部无意义）' $false
} else {
    foreach ($ip in $ips) {
        $r = @(Find-NetRoute -RemoteIPAddress $ip -ErrorAction SilentlyContinue |
               Where-Object { $_.DestinationPrefix } | Select-Object -First 1)
        $alias = if ($r.Count -gt 0) { $r[0].InterfaceAlias } else { '?' }
        Say "→ $ip" "via $alias" ($alias -eq 'akd0')
    }
}

Write-Host "`n=== 3. Valve 判成哪个区 ===========================" -ForegroundColor Cyan
$cookie = $null
try {
    $hdr = & curl.exe -s -D - -o NUL --max-time 25 --noproxy '*' 'https://store.steampowered.com/' 2>&1
    $line = @($hdr | Select-String -Pattern 'Set-Cookie: steamCountry=([A-Z]{2})%7C')
    if ($line.Count -gt 0) { $cookie = $line[0].Matches[0].Groups[1].Value }
} catch {}
if ($cookie) {
    Say 'steamCountry' $cookie ($cookie -ne 'CN')
    if ($cookie -eq 'CN') {
        Write-Host "     出口仍是国内：检查路由是否被别的软件抢走，或节点本身有问题" -ForegroundColor Yellow
    }
} else {
    Say 'steamCountry' '没取到（请求失败或超时）' $false
}

Write-Host "`n=== 4. 桌面端缓存 =================================" -ForegroundColor Cyan
$hc = Join-Path $env:LOCALAPPDATA 'Steam\htmlcache'
$steamProcs = @(Get-Process -Name steam, steamwebhelper -ErrorAction SilentlyContinue)
Say 'Steam 进程' $(if ($steamProcs.Count -gt 0) { "在运行（$($steamProcs.Count) 个）" } else { '未运行' }) $null
if (Test-Path $hc) {
    $t = (Get-Item $hc).LastWriteTime
    $age = [int]((Get-Date) - $t).TotalMinutes
    Say 'htmlcache' "$t（$age 分钟前）"
    if ($age -lt 30) {
        Write-Host "     这份缓存比本次加速新，里面存着上一次的判区 cookie" -ForegroundColor Yellow
        Write-Host "     处理：退出 Steam（含托盘）→ 把 htmlcache 改名 → 重开" -ForegroundColor Yellow
    }
} else {
    Say 'htmlcache' '不存在（没有旧 cookie，重启 Steam 就会重新判区）' $true
}

Write-Host "`n=== 结论 =========================================" -ForegroundColor Cyan
if ($ok -ge 6 -and $bad -le 1 -and $cookie -and $cookie -ne 'CN') {
    Write-Host "  网络层已经通了：出口判到 $cookie 区。如果桌面端还显示国区，那是缓存问题，不是加速问题。" -ForegroundColor Green
} else {
    Write-Host "  还有 $bad 项没通过（见上面 [!!]），先把这些解决再看桌面端。" -ForegroundColor Yellow
}
Write-Host ""
