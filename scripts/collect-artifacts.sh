#!/usr/bin/env bash
# collect-artifacts.sh — 汇总各 target 的构建产物，按 包管理器/版本/target 归档并生成总校验和。
# 用法: collect-artifacts.sh <artifacts_root> <release_root>
#   artifacts_root : actions/download-artifact 的落地目录（每个子目录是一个 artifact name）
#   release_root   : 汇总输出目录，交给 Release 步骤上传
# artifact 命名约定：akd-<manager>-<version>-<slug>
set -euo pipefail

ART="${1:?artifacts root required}"
REL="${2:?release root required}"

mkdir -p "$REL"
FOUND=0

while IFS= read -r -d '' f; do
    base=$(basename "$f")
    case "$base" in
        *.ipk|*.apk) ;;
        *) continue ;;
    esac

    # 产物目录名: akd-<manager>-<version>-<slug>
    dname=$(basename "$(dirname "$f")")
    if [[ "$dname" =~ ^akd-(ipk|apk)-([0-9]+\.[0-9]+\.[0-9]+)-(.+)$ ]]; then
        mgr="${BASH_REMATCH[1]}"
        ver="${BASH_REMATCH[2]}"
        slug="${BASH_REMATCH[3]}"
    else
        echo "::warning::无法识别 artifact 目录名 $dname，归入 unknown" >&2
        mgr="unknown"; ver="unknown"; slug="$dname"
    fi

    # 各 target 的产物 basename 完全相同（akd_3.0.0-r1.apk 等），直接平铺会
    # 在 Release 上传时因同名 asset 命中 422。这里扁平化为带 mgr/ver/slug 的
    # 唯一文件名，SHA256SUMS 也用同一名字，用户下载后可直接 sha256sum -c。
    dest="$REL/$mgr-$ver-$slug-$base"
    mkdir -p "$REL"
    cp -v "$f" "$dest"
    FOUND=$((FOUND + 1))
done < <(find "$ART" -type f \( -name '*.ipk' -o -name '*.apk' \) -print0)

if [ "$FOUND" -eq 0 ]; then
    echo "::error::未找到任何 ipk/apk 产物，检查 upload-artifact / download-artifact" >&2
    exit 1
fi

# 总校验和：路径相对 release 根，方便用户 sha256sum -c 校验
# 用 while 逐文件累加，避免 xargs 在超大环境下 exec 失败
(
    cd "$REL"
    : > SHA256SUMS
    while IFS= read -r -d '' f; do
        sha256sum "$f" >> SHA256SUMS
    done < <(find . -type f \( -name '*.ipk' -o -name '*.apk' \) -print0 | sort -z)
)

echo "collected $FOUND packages into $REL" >&2
