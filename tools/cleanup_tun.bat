@echo off
chcp 65001 >nul
cd /d C:\Users\132\AKWork\fw\tools

echo [1/3] 删除三角洲行动国服路由...
for /f %%r in (routes_4599.txt) do (
  route delete %%r 198.18.0.1 >nul 2>&1
)

echo [2/3] 关闭 tun2socks...
taskkill /IM tun2socks.exe /F >nul 2>&1

echo [3/3] 清理完成（akd0 网卡会在 tun2socks 退出后消失）。
pause
