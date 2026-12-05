@echo off
rem ---------------------------------------------------------------
rem apply-update.cmd - swap in a freshly built akd.exe and restart
rem
rem Why: akd.exe is locked while running, so a rebuild has to land
rem on a side name (akd_new.exe) and be moved into place after the
rem process is gone. This script does the whole dance:
rem   elevate -> kill akd (3 tries, to also defeat the restart loop
rem   in start_akd.cmd) -> move akd_new.exe over akd.exe -> clear
rem   stale wintun adapter/route -> hand over to start_akd.cmd.
rem
rem BEFORE running: close the akd console window if you still have
rem one open (the one titled "akd - port 8080"), otherwise its
rem restart loop will race with this script.
rem ---------------------------------------------------------------
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
  echo [akd] Administrator rights required, requesting elevation...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b 0
)

if not exist "akd_new.exe" (
  echo [ERROR] akd_new.exe not found in %CD%
  echo Build it first: go build -trimpath -ldflags "-s -w" -o akd_new.exe .
  pause
  exit /b 1
)

echo [1/4] stopping akd ...
for /l %%i in (1,1,3) do (
  taskkill /F /IM akd.exe >nul 2>&1
  taskkill /F /IM akd_new.exe >nul 2>&1
  timeout /t 1 /nobreak >nul
)

echo [2/4] replacing akd.exe ...
move /Y "akd_new.exe" "akd.exe" >nul
if errorlevel 1 (
  echo [ERROR] cannot replace akd.exe - is another akd still running?
  echo Close its console window and run this script again.
  pause
  exit /b 1
)

echo [3/4] clearing stale wintun state ...
rem Use akd's own cleaner: PowerShell's Remove-NetAdapter lives in the
rem NetAdapter module, which can be missing in an elevated session
rem (observed 2026-11-04 03:50: CommandNotFoundException, cleanup then
rem silently did nothing). iphlpapi is always there.
"%~dp0akd.exe" -clean
if errorlevel 1 (
  echo [WARN] akd -clean failed, falling back to route.exe ...
  for /f "tokens=1" %%r in ('route print -4 ^| findstr /c:"198.18.0.1"') do route delete %%r >nul 2>&1
)

echo [4/4] starting updated akd ...
echo.
echo Done. This build adds:
echo   1. DNS layer: system DNS points at 127.0.0.1 while accelerating,
echo      A records are matched against the game's target set, matching
echo      /24s are pushed to the tunnel BEFORE the app connects.
echo   2. Platform companion: accelerating a steam:// game also pulls in
echo      Steam's own domains (store/community/download).
echo   3. Throughput: gVisor congestion control reno -^> cubic, receive
echo      buffer auto-tuning on, and akd0 MTU pinned to 1400 (was 65535).
echo   4. status.tun_running now reports the real value on Windows.
echo   5. UDP data plane: inner payload is the game's raw datagram (ak7/ak8
echo      pcaps: 0 GTP frames out of 34788 uplink frames, 0x41 on the first
echo      frame only). The old code prefixed every first packet with 01 01
echo      and wrapped the rest in GTP, so every byte we sent was 2..12 bytes
echo      off and the peer dropped it.
echo   6. UDP routing verdict no longer costs packets. "dead" now means the
echo      node does not relay these flows: the packet goes direct at once,
echo      and each destination drops exactly one probe frame to the relay
echo      in the background (any downlink frame clears dead immediately).
echo      The old code sent the packet to the relay first and waited 600ms
echo      before falling back - a 600ms black hole for every new flow, with
echo      the game's first packet landing in it. Flows owned by a process
echo      outside the verify whitelist now skip the relay entirely.
echo   7. status.accel.udp_relay.dests[] now carries "proc": the exe that owns
echo      the flow (GetExtendedUdpTable on the original source port), plus
echo      status.accel.game_procs = the process_name whitelist from verify.
echo      check-steam prints it as [XboxApp.exe] etc, so you can tell game
echo      traffic from other apps' voice/TURN traffic at a glance.
echo   8. NEW: process-anchored target discovery (peerwatch.go). Some games
echo      ship a route table that does not contain the game's own servers.
echo      Party Animals (#305) has 62 prefixes, all Valve/Steam platform
echo      ranges, while the game itself was connecting to AWS Tokyo/Singapore
echo      (52.192.126.159, 18.138.38.140) - and Find-NetRoute showed both on
echo      Ethernet0, i.e. not in the tunnel at all. That is why dials stayed 0
echo      and the ping never moved. Every 3s we now read the system TCP table,
echo      keep remote peers owned by a process in the verify whitelist, and
echo      add their /24 to the target set (skipping the node itself, private,
echo      TUN and mainland IPs). Watch status.accel.peer_watch: added, procs,
echo      prefixes. Verified against a live process: the TCP table parse
echo      resolves exe names and peers correctly.
echo   9. Diagnostics for the last open question (does the node want a
echo      different credential for the UDP data plane?). akd.log now records
echo      the verify response's field NAMES only, and every UDP session logs
echo      its first frame header plus the first 16 payload bytes, so it can
echo      be diffed byte-for-byte against the ak7 golden frame in the tests.
echo. Nothing in this build changes TCP routing or the DNS layer.
echo. Watch status.accel.udp_relay: mode (idle/racing/tunnel/direct),
echo. dials, acks, and status.accel.peer_watch.added.
echo.
echo After this starts: run check-steam.cmd for a read-only report
echo (routes / steamCountry / client cache), then open Steam.
echo.
echo If DNS ever looks broken: run "akd.exe -clean", then set your
echo adapter's DNS back to "Obtain automatically" (or re-run this).
echo This window stays open and keeps akd running; close it to stop.
echo.
timeout /t 3 /nobreak >nul
call "%~dp0start_akd.cmd"
