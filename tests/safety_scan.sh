#!/usr/bin/env bash
# =============================================================================
#  FWX 危险操作静态扫描
#  验证代码库中不存在可能影响服务器原有防火墙的危险逻辑。
#  业务代码禁止出现: flush ruleset / delete 非 fwx table / iptables / eval 等。
# =============================================================================
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FAIL=0

# 需要扫描的文件：Go 源码 + 安装脚本（排除扫描脚本自身和测试）
FILES=$(find "$ROOT" -type f \( -name '*.go' -o -name '*.sh' \) \
  | grep -v '/testdata/' | grep -vE '_test\.go$' \
  | grep -v 'tests/safety_scan.sh')

# 只匹配「代码行」，跳过注释（// 行、# 行、* 行）。
# 危险词出现在注释里说明"禁止"，属合法；出现在代码里才是问题。
code_grep() {
  # 对每个文件，去掉注释行后再匹配；输出「文件名:行号:内容」
  local pattern="$1"
  local file line
  for file in $FILES; do
    while IFS= read -r line; do
      # 跳过纯注释/空行（保留可能同一行含代码的情况，但那不属于注释说明）
      case "$line" in
        *"$pattern"*)
          # 去掉行首空白后判断是否注释
          local t="${line#"${line%%[![:space:]]*}"}"
          case "$t" in
            "//"*|"#"*|"*"*|"/*"*) ;;  # 注释，跳过
            *) printf '%s:%s\n' "$file" "$line" ;;
          esac
          ;;
      esac
    done < "$file"
  done
}

# 1) flush ruleset —— 绝对禁止
if grep -l "flush ruleset" $FILES 2>/dev/null | grep -q .; then
  echo "::error::发现 'flush ruleset'（绝对禁止）"
  FAIL=1
fi

# 2) flush table —— 禁止（业务代码不得 flush 任意 table）
if grep -l "flush table" $FILES 2>/dev/null | grep -q .; then
  echo "::error::发现 'flush table'（禁止 flush 任意 table）"
  FAIL=1
fi

# 3) iptables / ip6tables 作为命令被调用 —— 禁止回退。
#    注意：注释里的 "iptables-nft" 是识别 xt 目标（iptables-nft 工具生成的规则）
#    时的说明文字，属合法；这里只抓「作为命令字符串调用」的 iptables。
if grep -nE '"(iptables|ip6tables)"' $FILES 2>/dev/null | grep -q .; then
  echo "::error::发现 iptables/ip6tables 命令调用（FWX 禁止 iptables 后端）"
  FAIL=1
fi
if grep -nE "'(iptables|ip6tables)'" $FILES 2>/dev/null | grep -q .; then
  echo "::error::发现 iptables/ip6tables 命令调用（FWX 禁止 iptables 后端）"
  FAIL=1
fi

# 4) ufw / firewalld —— 禁止（代码中调用，注释说明除外）
if code_grep -E '\bufw\b|firewalld' | grep -q .; then
  echo "::error::发现 ufw/firewalld 引用"
  FAIL=1
fi

# 5) eval —— 禁止（处理用户输入）
if code_grep -E '\beval\b' | grep -q .; then
  echo "::error::发现 eval 调用（禁止，避免 shell 注入）"
  FAIL=1
fi

# 6) systemctl stop/restart/disable nftables —— 禁止接管 nftables 服务
if grep -lE 'systemctl (stop|restart|disable)[^|]*nftables' $FILES 2>/dev/null | grep -q .; then
  echo "::error::发现 systemctl stop/restart/disable nftables（禁止接管 nftables 服务）"
  FAIL=1
fi

# 7) nft -f baseline —— 禁止用 baseline 覆盖系统 ruleset
if grep -l 'baseline' $FILES 2>/dev/null >/dev/null; then
  if grep -lE 'nft[^;]*baseline\.nft' $FILES 2>/dev/null | grep -q .; then
    echo "::error::发现 nft -f baseline.nft（禁止用 baseline 覆盖系统 ruleset）"
    FAIL=1
  fi
fi

if [[ "$FAIL" == "1" ]]; then
  echo "::error::危险操作静态扫描未通过"
  exit 1
fi

echo "[OK] 危险操作静态扫描通过：未发现 flush ruleset / iptables / eval 等危险逻辑"
