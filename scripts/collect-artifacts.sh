#!/usr/bin/env bash
# collect-artifacts.sh — 汇总各 target 的构建产物，按「架构+版本+包管理器」打成压缩包。
# 用法: collect-artifacts.sh <artifacts_root> <release_root>
#   artifacts_root : actions/download-artifact 的落地目录（每个子目录是一个 artifact name）
#   release_root   : 汇总输出目录，交给 Release 步骤上传
# artifact 命名约定：akd-<manager>-<version>-<slug>
# 输出：每个 target 一个 tar.gz，内含该架构的 akd + luci-app-akspeedy 两个包；
#       另附顶层 SHA256SUMS（覆盖所有 tar.gz）。
set -euo pipefail

ART="${1:?artifacts root required}"
REL="${2:?release root required}"

mkdir -p "$REL"
FOUND=0

# 按 target 聚合：artifact 目录名 akd-<mgr>-<ver>-<slug> → 一组文件
declare -A GROUP_FILES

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

    key="$mgr|$ver|$slug"
    GROUP_FILES["$key"]+="$f"$'\n'
    FOUND=$((FOUND + 1))
done < <(find "$ART" -type f \( -name '*.ipk' -o -name '*.apk' \) -print0)

if [ "$FOUND" -eq 0 ]; then
    echo "::error::未找到任何 ipk/apk 产物，检查 upload-artifact / download-artifact" >&2
    exit 1
fi

# 每个 target 打一个压缩包：akd-<mgr>-<ver>-<slug>.tar.gz
# 包内直接放两个 ipk/apk（扁平），用户下载解压后 apk add / opkg install 即可。
for key in "${!GROUP_FILES[@]}"; do
    IFS='|' read -r mgr ver slug <<< "$key"
    tarball="$REL/akd-$mgr-$ver-$slug.tar.gz"
    # staging 放在 REL 内：避免依赖 mktemp 的临时目录位置，CI/本地行为一致。
    staging="$REL/.staging-$mgr-$ver-$slug"
    mkdir -p "$staging"
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        cp -v "$f" "$staging/" >&2
    done <<< "${GROUP_FILES[$key]}"
    tar -czf "$tarball" -C "$staging" .
    rm -rf "$staging"
    echo "packed $tarball" >&2
done

# 顶层校验和：覆盖所有 tar.gz，路径相对 release 根
(
    cd "$REL"
    : > SHA256SUMS
    while IFS= read -r -d '' f; do
        sha256sum "$f" >> SHA256SUMS
    done < <(find . -maxdepth 1 -type f -name '*.tar.gz' -print0 | sort -z)
)

echo "collected $FOUND packages into $(find "$REL" -name '*.tar.gz' | wc -l) tarballs" >&2
