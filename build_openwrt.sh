#!/usr/bin/env bash
# 在 Ubuntu 上用官方 OpenWrt SDK 构建 akd 核心包与 luci-app-akspeedy，并按架构/版本产出 ipk 或 apk。
#
# 用法：
#   ./build_openwrt.sh --release 23.05.5 --targets ramips/mt7621,x86/64
#   ./build_openwrt.sh --release 24.10 --targets mediatek/filogic,x86/64   # 自动落到 24.10.1
#   ./build_openwrt.sh --release SNAPSHOT --targets x86/64
#
# 说明：
#   - 23.05.x 及更早：SDK 产出 .ipk（opkg）
#   - 24.10.x / SNAPSHOT：SDK 产出 .apk（apk-tools 3）
#   - 官方镜像只存在完整 patch 号（24.10 / 24.10.0 → 400），脚本会自动兜底到 24.10.1
#   - 24.10.5 部分 target 只有 openwrt-toolchain-*（缺 musl 运行库），完整 SDK 请用 24.10.1
#   - SDK 缓存在 ./sdk/，产物汇总到 ./dist/<release>/<target>/
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="$ROOT/sdk"
DIST_ROOT="$ROOT/dist"
TARGETS="x86/64,ramips/mt7621"
RELEASE="23.05.5"
JOBS="$(nproc 2>/dev/null || echo 4)"

green() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
yellow() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
red() { printf '\033[0;31m[ERR ]\033[0m %s\n' "$*" >&2; }
die() { red "$*"; exit 1; }

usage() {
    cat <<'EOF'
用法：
  ./build_openwrt.sh --release 23.05.5 --targets ramips/mt7621,x86/64
  ./build_openwrt.sh --release 24.10.1 --targets mediatek/filogic,x86/64
  ./build_openwrt.sh --release SNAPSHOT --targets x86/64

选项：
  --release <版本>   23.05.5 / 24.10.1 / SNAPSHOT，默认 23.05.5
                     （官方镜像按完整 patch 号建目录：24.10、24.10.0 不存在；
                      24.10.5 部分 target 只有 toolchain 包，请用 24.10.1）
  --targets <列表>   逗号分隔的 target 路径，默认 x86/64,ramips/mt7621
  --jobs <n>         并行数，默认 nproc

23.05.x 及更早产出 .ipk（opkg）；24.10.x / SNAPSHOT 产出 .apk。
SDK 缓存在 ./sdk/，产物汇总到 ./dist/<release>/<target>/。
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --release) RELEASE="$2"; shift 2 ;;
        --targets) TARGETS="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数：$1（--help 查看用法）" ;;
    esac
done

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "缺少命令 $1，请先安装：$2"
}

need_cmd curl "sudo apt install -y curl"
need_cmd tar "sudo apt install -y tar"
need_cmd make "sudo apt install -y build-essential"
need_cmd gcc "sudo apt install -y build-essential"

base_url() {
    local url
    if [ "$RELEASE" = "SNAPSHOT" ]; then
        echo "https://downloads.openwrt.org/snapshots/targets"
        return 0
    fi
    # OpenWrt 官方镜像按「完整 patch 版本」建目录：`24.10` / `24.10.0` 不存在（→ 400），
    # 只有 `24.10.1` / `24.10.2` / `24.10.5` ...。
    # 这里做一次镜像探测：用户写 `24.10` 或 `24.10.0` 时自动落到 `.1`（完整 SDK 可用）；
    # 写 `24.10.2` / `24.10.5` 等真实存在的版本则原样使用。
    local release_probe="${RELEASE}"
    case "$RELEASE" in
        SNAPSHOT) : ;;
        *.*)
            if ! curl -fsI "https://downloads.openwrt.org/releases/${RELEASE}/targets" >/dev/null 2>&1; then
                # 仅对「缺 patch 号」的情况兜底，避免把 24.10.5 误改 24.10.5.1
                case "$RELEASE" in
                    [0-9].[0-9])
                        release_probe="${RELEASE}.1"
                        yellow "官方镜像无 ${RELEASE} 目录，自动改用 ${release_probe}"
                        ;;
                    [0-9].[0-9].0)
                        release_probe="${RELEASE%.0}.1"
                        yellow "官方镜像无 ${RELEASE} 目录（24.10.0 不存在），自动改用 ${release_probe}"
                        ;;
                esac
            fi
            ;;
    esac
    url="https://downloads.openwrt.org/releases/${release_probe}/targets"
    echo "$url"
}

# 官方 SDK 的 gcc 版本随 release/target 变化，因此从目录列表里挑文件名
find_sdk_file() {
    local target="$1" url html sdkfile
    url="$(base_url)/${target}/"
    html="$(curl -fsSL "$url")" || die "无法访问 $url"
    sdkfile="$(printf '%s\n' "$html" \
        | grep -oE 'openwrt-sdk-[^"<>[:space:]]+Linux-x86_64\.tar\.(xz|zst|gz)' \
        | sort -u | head -n 1)"
    # 个别 target 只有 openwrt-toolchain-*（24.10+ 常见）：缺 musl/gcc 头文件与 sysroot，
    # 无法完整编译应用包，必须找带 SDK 的 release
    if [ -z "$sdkfile" ]; then
        yellow "该 target 目录无 SDK，仅有 openwrt-toolchain-*；toolchain 缺 musl 运行库，"
        yellow "无法编译完整包。请换用支持完整 SDK 的 release（如 23.05.5 / 24.10.1）。"
    fi
    printf '%s' "$sdkfile"
}

SDK_DIR=""

fetch_sdk() {
    local target="$1" slug file url dest archive
    slug="${target//\//-}"
    dest="$SDK_ROOT/${RELEASE}-${slug}"

    if [ -d "$dest" ] && [ -f "$dest/.ok" ]; then
        green "复用已解压 SDK：$dest"
        SDK_DIR="$dest"
        return 0
    fi

    file="$(find_sdk_file "$target")"
    [ -n "$file" ] || die "未能在 $target 找到 Linux-x86_64 SDK（release=$RELEASE）"
    url="$(base_url)/${target}/${file}"
    archive="$SDK_ROOT/${RELEASE}-${slug}-${file##*/}"

    mkdir -p "$SDK_ROOT"
    if [ ! -f "$archive" ]; then
        green "下载 $url"
        curl -fL --retry 3 -o "$archive.part" "$url"
        mv "$archive.part" "$archive"
    else
        green "复用已下载 SDK 包：$archive"
    fi

    green "解压到 $dest"
    rm -rf "$dest"
    mkdir -p "$dest"
    case "$archive" in
        *.tar.zst)
            command -v zstd >/dev/null 2>&1 || die "缺少 zstd：sudo apt install -y zstd"
            tar --zstd -xf "$archive" -C "$dest" --strip-components=1 ;;
        *) tar -xf "$archive" -C "$dest" --strip-components=1 ;;
    esac
    touch "$dest/.ok"
    SDK_DIR="$dest"
}

stage_package() {
    local sdk="$1" core="$sdk/package/akd" luci="$sdk/package/luci-app-akspeedy"
    rm -rf "$core" "$luci"

    # 核心包：C 源码 + www + init.d / uci-defaults（不含任何 LuCI 文件）
    mkdir -p "$core"
    cp "$ROOT/openwrt/akd/Makefile" "$core/Makefile"
    cp -R "$ROOT/openwrt/akd/files" "$core/files"
    cp -R "$ROOT/src/akd" "$core/src"

    # LuCI 包：只装菜单 / ACL / 视图
    mkdir -p "$luci"
    cp "$ROOT/openwrt/luci-app-akspeedy/Makefile" "$luci/Makefile"
    cp -R "$ROOT/luci/root" "$luci/luci-root"

    # 保证脚本在 SDK 里带执行位（Windows 解压/打包可能丢失）
    chmod +x "$core/files/etc/init.d/akd" "$core/files/etc/uci-defaults/akd"
}

# 链接需要 libcurl / json-c 的头文件与库，SDK 的 staging 里未必预置；
# 缺失时在 SDK 源码树里找到对应包先编译一次（安装到 staging）。
ensure_deps() {
    local sdk="$1" inc pkg hdr spec mf rel feed alt
    inc="$(ls -d "$sdk"/staging_dir/target-*/usr/include 2>/dev/null | head -n 1 || true)"

    for spec in "curl:curl/curl.h" "json-c:json-c/json.h"; do
        pkg="${spec%%:*}"
        hdr="${spec#*:}"
        if [ -n "$inc" ] && [ -e "$inc/$hdr" ]; then
            green "依赖 $pkg 头文件已就绪"
            continue
        fi

        # package/feeds 下是符号链接，grep -r 不会跟随，所以两处都搜
        mf="$(cd "$sdk" && grep -rl --include=Makefile \
            -E "^PKG_NAME:=[[:space:]]*${pkg}[[:space:]]*$" package feeds 2>/dev/null \
            | head -n 1 || true)"
        if [ -z "$mf" ]; then
            yellow "SDK 中未找到 $pkg 源码包，请按 docs/openwrt-build-guide.md 手动预编译该依赖"
            continue
        fi
        rel="${mf%/Makefile}"
        green "预编译依赖 $pkg：$rel"
        if ( cd "$sdk" && make "$rel/compile" V=s -j"$JOBS" ); then
            continue
        fi

        # feeds/<feed>/<sub>/<pkg> 失败时，再试 package/feeds/<feed>/<pkg> 镜像路径
        feed="$(printf '%s' "$rel" | cut -d/ -f2)"
        alt="package/feeds/$feed/$(basename "$rel")"
        if [ "$rel" != "$alt" ] && [ -d "$sdk/$alt" ]; then
            yellow "改试镜像路径 $alt"
            if ( cd "$sdk" && make "$alt/compile" V=s -j"$JOBS" ); then
                continue
            fi
        fi
        yellow "依赖 $pkg 预编译失败：请手动执行 make $alt/compile 后重试"
    done
}

build_target() {
    local target="$1" slug sdk out arch
    slug="${target//\//-}"
    fetch_sdk "$target"
    sdk="$SDK_DIR"
    out="$DIST_ROOT/${RELEASE}/${slug}"
    mkdir -p "$out"

    stage_package "$sdk"

    green "编译 $target（SDK: $sdk）"
    if ! ( cd "$sdk" && make defconfig >/dev/null ); then
        red "$target：make defconfig 失败"
        return 1
    fi
    ensure_deps "$sdk"

    # 清掉上一次的构建目录/产物，避免改代码后命中旧 stamp 直接复用旧包
    ( cd "$sdk" && make package/akd/clean package/luci-app-akspeedy/clean >/dev/null 2>&1 ) || true
    find "$sdk/bin/packages" -type f \
        \( -name 'akd_*.ipk' -o -name 'akd-*.apk' \
           -o -name 'luci-app-akspeedy*.ipk' -o -name 'luci-app-akspeedy*.apk' \) -delete 2>/dev/null || true

    if ! ( cd "$sdk" && make package/akd/compile package/luci-app-akspeedy/compile V=s -j"$JOBS" ); then
        red "$target 编译失败，详见上方 SDK 日志"
        return 1
    fi

    local artifacts
    artifacts="$(find "$sdk/bin/packages" -type f \
        \( -name 'akd_*.ipk' -o -name 'akd-*.apk' \
           -o -name 'luci-app-akspeedy*.ipk' -o -name 'luci-app-akspeedy*.apk' \) 2>/dev/null || true)"
    [ -n "$artifacts" ] || { red "$target 编译结束但未找到 .ipk/.apk，检查上方日志"; return 1; }

    while IFS= read -r a; do
        [ -n "$a" ] || continue
        cp -f "$a" "$out/"
        arch="$(basename "$a")"
        green "产物：$out/$arch"
    done <<< "$artifacts"

    {
        echo "release=$RELEASE"
        echo "target=$target"
        echo "sdk=$(basename "$sdk")"
        echo "built_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "files:"
        ls -1 "$out"
    } > "$out/MANIFEST.txt"
}

mkdir -p "$DIST_ROOT"
IFS=',' read -r -a target_list <<< "$TARGETS"
for t in "${target_list[@]}"; do
    t="$(echo "$t" | tr -d '[:space:]')"
    [ -n "$t" ] || continue
    build_target "$t" || yellow "目标 $t 构建失败，继续下一个"
done

green "全部完成，产物目录：$DIST_ROOT"
find "$DIST_ROOT" -maxdepth 3 -type f \( -name '*.ipk' -o -name '*.apk' \) -print
