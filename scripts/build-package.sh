#!/usr/bin/env bash
# build-package.sh — 装配 SDK 并编译 akd + luci-app-akd。
# 用法: build-package.sh <sdk_dir> <workspace>
# 依赖 dl/ 缓存与 ccache 已由 workflow 恢复到对应路径。
set -euo pipefail

SDK="$1"
WS="$2"

mkdir -p "$SDK/package/akd" "$SDK/package/luci-app-akd"

# 核心包：C 源码 + www + init.d / uci-defaults
cp    "$WS/openwrt/akd/Makefile"          "$SDK/package/akd/Makefile"
cp -R "$WS/openwrt/akd/files"             "$SDK/package/akd/files"
cp -R "$WS/src/akd"                       "$SDK/package/akd/src"
# LuCI 包：菜单 / ACL / 视图，二进制由 akd 包提供
cp    "$WS/openwrt/luci-app-akd/Makefile" "$SDK/package/luci-app-akd/Makefile"
cp -R "$WS/luci/root"                     "$SDK/package/luci-app-akd/luci-root"
chmod +x "$SDK/package/akd/files/etc/init.d/akd" \
         "$SDK/package/akd/files/etc/uci-defaults/akd"

cd "$SDK"

# 最小化 feeds：只更新 packages feed、只装 akd 的构建依赖
if [ -x scripts/feeds ]; then
    ./scripts/feeds update packages
    ./scripts/feeds install libcurl libjson-c ca-bundle
fi

# SDK prereq 在 ubuntu-latest 上误报 GNU install 缺失：
# 直接标记 prereq 目标完成（宿主已装 build-essential/coreutils）。
mkdir -p "$SDK/staging_dir/host"
touch "$SDK/staging_dir/host/.prereq-build"

# ccache 配置：打开 CONFIG_CCACHE，容量交给 workflow 的环境变量 CCACHE_MAXSIZE
export CCACHE_DIR="${CCACHE_DIR:-$HOME/.cache/ccache}"
mkdir -p "$CCACHE_DIR"
make FORCE=1 defconfig
printf 'CONFIG_CCACHE=y\n' >> "$SDK/.config"

make FORCE=1 package/akd/compile package/luci-app-akd/compile V=s -j"$(nproc)"
