#!/usr/bin/env bash
# =============================================================================
#  FWX 危险操作静态扫描
#  验证代码库中不存在可能影响服务器原有防火墙的危险逻辑。
#  业务代码禁止出现: flush ruleset / delete 非 fwx table / iptables / eval 等。
#
#  判定原则：
#    - 危险词出现在「注释行」里说明「禁止/不做」，属合法说明，跳过；
#    - 危险词出现在「代码行」里才是问题。
#  注释行定义：行首空白后以 // 或 # 或 * 或 /* 开头的行。
# =============================================================================
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FAIL=0

# 需要扫描的文件：Go 源码 + 安装脚本（排除扫描脚本自身和测试）
FILES=$(find "$ROOT" -type f \( -name '*.go' -o -name '*.sh' \) \
  | grep -v '/testdata/' | grep -vE '_test\.go$' \
  | grep -v 'tests/safety_scan.sh')

# 输出去掉注释行后的「代码行」，供危险词匹配。
# 只保留行首非注释的行（Go: // 或 /*；shell: #）。
code_lines() {
  local file line t
  for file in $FILES; do
    while IFS= read -r line || [[ -n "$line" ]]; do
      t="${line#"${line%%[![:space:]]*}"}"   # 去掉行首空白
      case "$t" in
        ""|"//"*|"#"*|"*"*|"/*"*) ;;        # 空行/注释行 → 跳过
        *) printf '%s:%s\n' "$file" "$line" ;;
      esac
    done < "$file"
  done
}

# 扫描：在代码行中查找给定固定字符串（用 grep -F 固定匹配，避免正则转义问题）
scan_fixed() {
  local pattern="$1" desc="$2"
  if code_lines | grep -F -- "$pattern" | grep -q .; then
    echo "::error::$desc"
    FAIL=1
  fi
}

# 1) flush ruleset —— 绝对禁止
scan_fixed "flush ruleset" "发现 'flush ruleset'（绝对禁止）"

# 2) flush table —— 禁止 flush 任意 table
scan_fixed "flush table" "发现 'flush table'（禁止 flush 任意 table）"

# 3) iptables / ip6tables 作为命令 —— 禁止回退。
#    只抓「作为可执行命令」的引用（带引号），注释里的 "iptables-nft" 说明文字不算。
#    注意：代码里解释 xt 目标时会写 "iptables-nft"，那是合法说明。
scan_fixed '"iptables"' "发现 iptables 命令调用（FWX 禁止 iptables 后端）"
scan_fixed '"ip6tables"' "发现 ip6tables 命令调用（FWX 禁止 iptables 后端）"

# 4) ufw / firewalld —— 禁止
scan_fixed "ufw" "发现 ufw 引用（FWX 只支持 nftables）"
scan_fixed "firewalld" "发现 firewalld 引用（FWX 只支持 nftables）"

# 5) eval —— 禁止（处理用户输入）
scan_fixed "eval " "发现 eval 调用（禁止，避免 shell 注入）"

# 6) systemctl 接管 nftables —— 禁止
scan_fixed "systemctl stop nftables" "发现 systemctl stop nftables（禁止接管 nftables 服务）"
scan_fixed "systemctl restart nftables" "发现 systemctl restart nftables（禁止接管 nftables 服务）"
scan_fixed "systemctl disable nftables" "发现 systemctl disable nftables（禁止接管 nftables 服务）"

# 7) nft -f baseline —— 禁止用 baseline 覆盖系统 ruleset
scan_fixed "nft -f baseline" "发现 nft -f baseline（禁止用 baseline 覆盖系统 ruleset）"

if [[ "$FAIL" == "1" ]]; then
  echo "::error::危险操作静态扫描未通过"
  exit 1
fi

echo "[OK] 危险操作静态扫描通过：未发现 flush ruleset / iptables / eval 等危险逻辑"
