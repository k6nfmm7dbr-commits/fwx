#!/usr/bin/env bash
# =============================================================================
#  FWX 全架构二进制构建脚本
#  用法: ./scripts/build-release.sh [输出目录]
#  默认输出到 ./dist，同时生成 SHA256SUMS
# =============================================================================
set -Eeuo pipefail

OUT="${1:-dist}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

declare -a ARCHS=("amd64" "arm64" "armv7" "armv6" "386" "riscv64" "s390x")

mkdir -p "$OUT"

cd "$ROOT"

for arch in "${ARCHS[@]}"; do
  echo "构建 fwx-linux-$arch ..."
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOMAXPROCS=1 go build -trimpath \
    -ldflags "-s -w" -o "$OUT/fwx-linux-$arch" ./cmd/fwx
done

# 生成 SHA256SUMS
cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum fwx-linux-* > SHA256SUMS
else
  for f in fwx-linux-*; do
    printf '%s  %s\n' "$(openssl dgst -sha256 "$f" | awk '{print $2}')" "$f" >> SHA256SUMS
  done
fi

echo ""
echo "构建完成，产物："
ls -la "$OUT"
echo ""
echo "SHA256SUMS："
cat SHA256SUMS
