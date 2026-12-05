#!/usr/bin/env bash
# resolve-version.sh — 把配置里的 version 解析为本次 workflow 固定的实际版本。
# 用法: resolve-version.sh <series> <version> <target-csv>
#   version != latest : 原样输出（固定版本，保证可复现）
#   version == latest : 在官方 releases 中取该 series 的最高补丁版本，
#                       并要求该版本下所有 target 都有 Linux-x86_64 SDK。
set -euo pipefail

SERIES="${1:?series required}"
VERSION="${2:?version required}"
TARGETS_CSV="${3:?targets csv required}"

if [ "$VERSION" != "latest" ]; then
    echo "$VERSION"
    exit 0
fi

BASE="https://downloads.openwrt.org/releases"
INDEX=$(curl -fsSL --connect-timeout 15 --max-time 30 "$BASE/" 2>/dev/null) || {
    echo "resolve-version: 官方 releases 列表不可达" >&2
    exit 1
}

# 取同 series 的版本，按版本号倒序
CANDIDATES=$(printf '%s\n' "$INDEX" \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+/' \
    | tr -d '/' \
    | grep -E "^${SERIES//./\\.}\." \
    | sort -Vr)

if [ -z "$CANDIDATES" ]; then
    echo "resolve-version: series=$SERIES 无候选版本" >&2
    exit 1
fi

IFS=',' read -ra TARGET_ARR <<< "$TARGETS_CSV"

for V in $CANDIDATES; do
    COMPLETE=1
    for T in "${TARGET_ARR[@]}"; do
        PAGE=$(curl -fsSL --connect-timeout 10 --max-time 20 \
            "$BASE/$V/targets/$T/" 2>/dev/null || echo "")
        if ! printf '%s' "$PAGE" | grep -qE 'openwrt-sdk-[^"<>[:space:]]+Linux-x86_64\.tar\.(xz|zst|gz)'; then
            COMPLETE=0
            break
        fi
    done
    if [ "$COMPLETE" -eq 1 ]; then
        echo "$V"
        exit 0
    fi
done

echo "resolve-version: series=$SERIES 没有覆盖全部 target 的完整版本" >&2
exit 1
