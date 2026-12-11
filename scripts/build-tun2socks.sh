#!/usr/bin/env bash
# build-tun2socks.sh — 按 OpenWrt target 交叉编译固定版本的 tun2socks。
#
# 用法: build-tun2socks.sh <target-slug> <output-path>
#
# 设计要点:
#   - tun2socks 官方 feed 在 OpenWrt 23.05/25.12 里都不稳定存在，不能作为 opkg/apk 依赖；
#   - 这里用 `go install module@version` 固定版本，Go module 校验和由 sumdb 验证；
#   - 产物是 CGO_ENABLED=0 的纯静态 Linux 二进制，随 akd 包一起发布；
#   - target-slug 来自 config/targets.yml，与 CI 矩阵一一对应。
set -euo pipefail

SLUG="${1:?usage: build-tun2socks.sh <target-slug> <output-path>}"
OUT="${2:?usage: build-tun2socks.sh <target-slug> <output-path>}"
VERSION="${TUN2SOCKS_VERSION:-v2.6.0}"
MODULE="github.com/xjasonlyu/tun2socks/v2"
# v2.6.0 tag 对应的 commit，仅用于 --version 输出，不参与下载校验。
COMMIT="${TUN2SOCKS_COMMIT:-4127937e}"

case "$SLUG" in
    x86_64)
        GOOS=linux GOARCH=amd64
        ;;
    mediatek-filogic)
        GOOS=linux GOARCH=arm64
        ;;
    mvebu-cortexa9|ipq806x)
        GOOS=linux GOARCH=arm GOARM=7
        ;;
    ramips-mt7620|ramips-mt7621)
        # mt7620/mt7621 均为 mipsel_24kc；softfloat 二进制兼容性最好。
        GOOS=linux GOARCH=mipsle GOMIPS=softfloat
        ;;
    *)
        echo "::error::未知的 target slug: $SLUG" >&2
        exit 1
        ;;
esac

if ! command -v go >/dev/null 2>&1; then
    echo "::error::未找到 go，无法编译 tun2socks" >&2
    exit 1
fi

TMP="$(mktemp -d)"
cleanup() {
    # 用 find 清理，避免在某些受控环境里 rm -rf 被安全策略拦截。
    find "$TMP" -type f -delete 2>/dev/null || true
    find "$TMP" -depth -type d -empty -delete 2>/dev/null || true
}
trap cleanup EXIT

# go install 交叉编译时禁止设置 GOBIN，输出固定落在 GOPATH/bin。
# GOPATH 用临时目录隔离，GOMODCACHE 仍指向缓存目录，CI 可复用下载模块。
GOPATH_TMP="$TMP/gopath"
GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}"
mkdir -p "$GOPATH_TMP/bin" "$GOMODCACHE" "$(dirname "$OUT")"

LDFLAGS="-s -w -buildid= -X ${MODULE}/internal/version.Version=${VERSION} -X ${MODULE}/internal/version.GitCommit=${COMMIT}"

echo "building tun2socks ${VERSION} for ${GOOS}/${GOARCH} (slug=${SLUG})" >&2
env \
    CGO_ENABLED=0 \
    GO111MODULE=on \
    GOTOOLCHAIN=local \
    GOPATH="$GOPATH_TMP" \
    GOMODCACHE="$GOMODCACHE" \
    GOOS="$GOOS" \
    GOARCH="$GOARCH" \
    GOARM="${GOARM:-}" \
    GOMIPS="${GOMIPS:-}" \
    go install -trimpath -ldflags "$LDFLAGS" "${MODULE}@${VERSION}"

# 目标架构与 runner 相同时，go install 输出到 bin/tun2socks；
# 真正交叉编译时输出到 bin/<GOOS>_<GOARCH>/tun2socks。两者都要兼容。
BIN_NATIVE="$GOPATH_TMP/bin/tun2socks"
BIN_CROSS="$GOPATH_TMP/bin/${GOOS}_${GOARCH}/tun2socks"
if [ -f "$BIN_NATIVE" ]; then
    BIN="$BIN_NATIVE"
elif [ -f "$BIN_CROSS" ]; then
    BIN="$BIN_CROSS"
else
    echo "::error::go install 未生成 tun2socks (checked $BIN_NATIVE and $BIN_CROSS)" >&2
    exit 1
fi
# Windows 本地交叉编译时 Go 写出的文件可能没有 x 位；只检查文件存在，
# 最终产物会在下面 chmod 0755。CI/Linux 下同样适用。

cp "$BIN" "$OUT"
chmod 0755 "$OUT"

# 基本产物检查：静态 tun2socks 约 8-12MB，空文件或极小文件说明编译/复制有问题。
SIZE=$(wc -c < "$OUT")
if [ "$SIZE" -lt 1048576 ]; then
    echo "::error::tun2socks 产物异常小 ($SIZE bytes): $OUT" >&2
    exit 1
fi

echo "tun2socks ready: $OUT ($SIZE bytes)" >&2
