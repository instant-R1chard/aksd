@echo off
chcp 65001 >nul
cd /d C:\Users\132\AKWork\fw\tools

echo [1/4] 启动 tun2socks（创建 akd0 虚拟网卡）...
start "tun2socks" tun2socks.exe -device akd0 -proxy socks5://127.0.0.1:1080 -loglevel info
timeout /t 3 /nobreak >nul

echo [2/4] 给 akd0 配 IP 198.18.0.1/16 ...
netsh interface ip set address name="akd0" static 198.18.0.1 255.255.0.0
if errorlevel 1 (
  echo    [失败] 网卡 akd0 未就绪，请确认 tun2socks 窗口没有报错
  pause
  exit /b 1
)

echo [3/4] 添加三角洲行动国服的官方路由（262 条，来自游戏元数据 route_table_new）...
set /a n=0
for /f %%r in (routes_4599.txt) do (
  route add %%r 198.18.0.1 >nul 2>&1
  set /a n+=1
)
echo    已尝试添加 %n% 条路由

echo [4/4] 完成。现在打开三角洲行动国服进入对局。
echo    验证完成后运行 cleanup_tun.bat 清理。
pause
