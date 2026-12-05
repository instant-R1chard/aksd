#!/usr/bin/env bash
# download-sdk.sh — 统一 SDK 定位 / 下载 / SHA256 校验 / 缓存命中。
# 用法: download-sdk.sh <version> <target> <out_tar> <cache_dir>
#   version   : 已固定的实际版本
#   target    : 如 x86/64、ramips/mt7621
#   out_tar   : 输出的 SDK 压缩包路径
#   cache_dir : SDK 压缩包缓存目录（actions/cache 恢复点）
# 源顺序：官方 -> RWTH Aachen -> 阿里云；对每个源先取 sha256sums，下载后校验。
set -euo pipefail

VERSION="$1"
TARGET="$2"
OUT_TAR="$3"
CACHE_DIR="$4"

mkdir -p "$CACHE_DIR" "$(dirname "$OUT_TAR")"

# 缓存命中：目录里已有该版本+target 的 SDK 压缩包
CACHED=$(find "$CACHE_DIR" -maxdepth 1 -type f \
    -name "openwrt-sdk-${VERSION}-*.tar.*" 2>/dev/null | head -n1 || true)
if [ -n "$CACHED" ]; then
    echo "SDK cache hit: $CACHED" >&2
    cp "$CACHED" "$OUT_TAR"
    echo "$(basename "$CACHED")"   # 供 workflow 识别压缩包扩展名
    exit 0
fi

BASES=(
    "https://downloads.openwrt.org/releases/${VERSION}/targets/${TARGET}"
    "https://ftp.halifax.rwth-aachen.de/openwrt/releases/${VERSION}/targets/${TARGET}"
    "https://mirrors.aliyun.com/openwrt/releases/${VERSION}/targets/${TARGET}"
)

resolve_file() {
    local page="$1"
    # grep 无匹配时返回 1，配合 || true 避免 set -e 提前退出（继续尝试下一个源）
    printf '%s\n' "$page" \
        | grep -oE 'openwrt-sdk-[^"<>[:space:]]+Linux-x86_64\.tar\.(xz|zst|gz)' \
        | sort -u | head -n1 || true
}

for BASE in "${BASES[@]}"; do
    echo "::group::探测 SDK 源 $BASE" >&2
    PAGE=$(curl -fsSL --connect-timeout 15 --max-time 30 "$BASE/" 2>/dev/null || echo "")
    echo "::endgroup::" >&2
    [ -z "$PAGE" ] && { echo "::warning::SDK 源不可达: $BASE" >&2; continue; }

    FILE=$(resolve_file "$PAGE")
    if [ -z "$FILE" ]; then
        echo "::warning::SDK 源无 Linux-x86_64 压缩包: $BASE" >&2
        continue
    fi

    SUMS=$(curl -fsSL --connect-timeout 15 --max-time 30 "$BASE/sha256sums" 2>/dev/null || echo "")
    EXPECTED=""
    if [ -n "$SUMS" ]; then
        EXPECTED=$(printf '%s\n' "$SUMS" | awk -v f="$FILE" '$2==f {print $1; exit}')
    fi

    TMP="$CACHE_DIR/${FILE}.part"
    if curl -fL --retry 2 --retry-all-errors --retry-delay 2 \
         --connect-timeout 20 --max-time 900 \
         -o "$TMP" "$BASE/$FILE"; then
        if [ -n "$EXPECTED" ]; then
            ACTUAL=$(sha256sum "$TMP" | awk '{print $1}')
            if [ "$ACTUAL" != "$EXPECTED" ]; then
                echo "::error::SHA256 校验失败 $FILE: 期望 $EXPECTED, 实际 $ACTUAL" >&2
                rm -f "$TMP"
                continue
            fi
            echo "SHA256 校验通过: $ACTUAL" >&2
        else
            echo "::warning::$BASE 无 sha256sums，跳过校验" >&2
        fi
        mv "$TMP" "$CACHE_DIR/$FILE"
        cp "$CACHE_DIR/$FILE" "$OUT_TAR"
        echo "$FILE"   # 供 workflow 识别压缩包扩展名
        exit 0
    fi
    rm -f "$TMP"
done

echo "::error::所有源均无法提供 SDK: $VERSION / $TARGET" >&2
exit 1
