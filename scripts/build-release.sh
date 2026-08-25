#!/usr/bin/env bash
# =============================================================================
#  FWX 全架构二进制构建脚本（交叉编译）
#  用法: ./scripts/build-release.sh [输出目录]
#  默认输出到 ./dist，同时生成 SHA256SUMS
#
#  架构映射（Go 的 GOARCH=arm 配合 GOARM 区分 armv6/armv7）：
#    amd64 / arm64 / armv7(GOARM=7) / armv6(GOARM=6) / 386 / riscv64 / s390x
# =============================================================================
set -Eeuo pipefail

OUT="${1:-dist}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

rm -rf "$OUT"; mkdir -p "$OUT"

build_one() { # build_one <产物名> <GOARCH> [GOARM]
  local name="$1" goarch="$2" goarm="${3:-}"
  echo "构建 fwx-linux-$name ..."
  if [[ -n "$goarm" ]]; then
    env GOOS=linux GOARCH="$goarch" GOARM="$goarm" CGO_ENABLED=0 \
      go build -trimpath -ldflags "-s -w" -o "$OUT/fwx-linux-$name" ./cmd/fwx
  else
    env GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 \
      go build -trimpath -ldflags "-s -w" -o "$OUT/fwx-linux-$name" ./cmd/fwx
  fi
}

build_one amd64 amd64
build_one arm64 arm64
build_one armv7 arm 7
build_one armv6 arm 6
build_one 386 386
build_one s390x s390x
build_one riscv64 riscv64

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum fwx-linux-* > SHA256SUMS
else
  : > SHA256SUMS
  for f in fwx-linux-*; do
    printf '%s  %s\n' "$(openssl dgst -sha256 "$f" | awk '{print $2}')" "$f" >> SHA256SUMS
  done
fi

echo ""
echo "构建完成，产物："
ls -la
echo ""
echo "SHA256SUMS："
cat SHA256SUMS
