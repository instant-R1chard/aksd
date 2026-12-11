#!/usr/bin/env bash
# build-package.sh — 装配 SDK 并编译 akd + luci-app-akspeedy。
# 用法: build-package.sh <sdk_dir> <workspace>
# 依赖 dl/ 缓存与 ccache 已由 workflow 恢复到对应路径。
set -euo pipefail

SDK="$1"
WS="$2"
# tun2socks 二进制由 scripts/build-tun2socks.sh 按 target 交叉编译后传入。
# 默认路径兼容本地调试；CI 会显式传第三个参数。
TUN2SOCKS_BIN="${3:-$WS/tun2socks/tun2socks}"

if [ ! -s "$TUN2SOCKS_BIN" ]; then
    echo "error: tun2socks binary not found or empty: $TUN2SOCKS_BIN" >&2
    echo "run: bash scripts/build-tun2socks.sh <slug> <output>" >&2
    exit 1
fi

mkdir -p "$SDK/package/akd" "$SDK/package/luci-app-akspeedy"

# 核心包：C 源码 + www + init.d / uci-defaults
cp    "$WS/openwrt/akd/Makefile"          "$SDK/package/akd/Makefile"
cp -R "$WS/openwrt/akd/files"             "$SDK/package/akd/files"
cp -R "$WS/src/akd"                       "$SDK/package/akd/src"
# 随 akd 包安装到 /usr/libexec/akd-tun2socks；不依赖用户软件源。
cp    "$TUN2SOCKS_BIN"                    "$SDK/package/akd/tun2socks"
# LuCI 包：菜单 / ACL / 视图，二进制由 akd 包提供
cp    "$WS/openwrt/luci-app-akspeedy/Makefile" "$SDK/package/luci-app-akspeedy/Makefile"
cp -R "$WS/luci/root"                     "$SDK/package/luci-app-akspeedy/luci-root"
chmod +x "$SDK/package/akd/files/etc/init.d/akd" \
         "$SDK/package/akd/files/etc/uci-defaults/akd" \
         "$SDK/package/luci-app-akspeedy/luci-root/etc/uci-defaults/99-luci-app-akspeedy"

cd "$SDK"

# feeds：必须同时更新 base + packages。
#   - libmbedtls / libjson-c / ca-bundle 在 base feed；
#   - curl 默认 TLS 后端是 mbedtls，base 索引缺失会导致 "No feed for package
#     'libmbedtls' found"，进而 curl configure "TLS not detected" 编译失败。
if [ -x scripts/feeds ]; then
    ./scripts/feeds update base packages
    ./scripts/feeds install libcurl libmbedtls libjson-c ca-bundle
fi

# SDK prereq 在 ubuntu-latest 上误报 GNU install 缺失：
# 直接标记 prereq 目标完成（宿主已装 build-essential/coreutils）。
mkdir -p "$SDK/staging_dir/host"
touch "$SDK/staging_dir/host/.prereq-build"

# ccache 配置：打开 CONFIG_CCACHE，容量交给 workflow 的环境变量 CCACHE_MAXSIZE
export CCACHE_DIR="${CCACHE_DIR:-$HOME/.cache/ccache}"
mkdir -p "$CCACHE_DIR"
make FORCE=1 defconfig
printf 'CONFIG_CCACHE=y\nCONFIG_PACKAGE_libmbedtls=y\n' >> "$SDK/.config"

make FORCE=1 package/akd/compile package/luci-app-akspeedy/compile V=s -j"$(nproc)"
