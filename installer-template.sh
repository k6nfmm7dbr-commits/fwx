#!/usr/bin/env bash
# =============================================================================
#  FWX — 基于 nftables 的防火墙端口放行 / 封禁管理工具
#  一键安装:  bash <(curl -fsSL <RAW_URL>)
#  管理菜单:  fwx
#
#  FWX 只管理自己创建的 nftables 规则（table inet fwx），
#  不会清空、覆盖或重建服务器已有防火墙规则。
# =============================================================================
set -Eeuo pipefail

APP_NAME="FWX"
APP_VERSION="1.0.0"
RAW_URL="${FWX_RAW_URL:-https://raw.githubusercontent.com/k6nfmm7dbr-commits/fwx/main/fwx.sh}"

# FWX_ROOT 仅用于测试/沙箱安装，正常安装留空
ROOT="${FWX_ROOT:-}"
APP_DIR="$ROOT/etc/fwx"
BIN_DIR="$ROOT/usr/local/bin"
FWX_BIN="$BIN_DIR/fwx"
SELF_PATH="$APP_DIR/fwx.sh"
CMD_PATH="$BIN_DIR/fwx"

RAW_BASE="${FWX_RAW_BASE:-https://raw.githubusercontent.com/k6nfmm7dbr-commits/fwx/dist}"

OS_FAMILY="unknown"
INIT_SYS="unknown"
PKG=""

# ---------------------------------------------------------------- 输出样式
init_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
    C_RESET=$'\033[0m'; C_B=$'\033[1m'
    C_CYAN=$'\033[38;5;44m'; C_BLUE=$'\033[38;5;39m'; C_GREEN=$'\033[38;5;42m'
    C_YEL=$'\033[38;5;214m'; C_RED=$'\033[38;5;196m'; C_DIM=$'\033[38;5;245m'
  else
    C_RESET="" C_B="" C_CYAN="" C_BLUE="" C_GREEN="" C_YEL="" C_RED="" C_DIM=""
  fi
}
info() { printf '%s[*]%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YEL" "$C_RESET" "$*" >&2; }
err()  { printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }
hr()   { printf '%s%s%s\n' "$C_DIM" "────────────────────────────────────────────────" "$C_RESET"; }

banner() {
  [[ -t 1 ]] && clear 2>/dev/null || true
  printf '%s%s' "$C_CYAN" "$C_B"
  cat <<'EOF'
  ______      ______  __
 /_  __/ | /|/_  __/ |/ /
  / /  | |/ | / /  |   /    防火墙端口管理
 /_/   |__/|_/_/   /_/|_/    (nftables)
EOF
  printf '%s  v%s%s\n\n' "$C_DIM" "$APP_VERSION" "$C_RESET"
}

# ---------------------------------------------------------------- 环境探测
require_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || die "需要 root 权限，请用 sudo 运行"; }

detect_platform() {
  if [[ -f /etc/alpine-release ]]; then
    OS_FAMILY="alpine"; PKG="apk"
  elif command -v apt-get >/dev/null 2>&1; then
    OS_FAMILY="debian"; PKG="apt"
  elif command -v dnf >/dev/null 2>&1; then
    OS_FAMILY="rhel"; PKG="dnf"
  elif command -v yum >/dev/null 2>&1; then
    OS_FAMILY="rhel"; PKG="yum"
  else
    die "不支持的系统（需要 Debian/Ubuntu、RHEL 系或 Alpine）"
  fi

  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    INIT_SYS="systemd"
  elif command -v rc-update >/dev/null 2>&1; then
    INIT_SYS="openrc"
  elif [[ -n "${FWX_NO_SERVICE:-}" ]]; then
    INIT_SYS="none"
  else
    die "未找到 systemd 或 OpenRC，无法安装服务"
  fi
}

pkg_install() {
  case "$PKG" in
    apk) apk add --no-cache "$@" >/dev/null 2>&1 || apk add --no-cache "$@" ;;
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >/dev/null 2>&1 \
         || DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) dnf install -y "$@" >/dev/null 2>&1 || dnf install -y "$@" ;;
    yum) yum install -y "$@" >/dev/null 2>&1 || yum install -y "$@" ;;
  esac
}

# 安装 nftables —— FWX 唯一后端。缺失则按发行版安装；安装后验证 nft --version。
install_nft() {
  info "检查 nftables..."
  if ! command -v nft >/dev/null 2>&1; then
    info "当前系统未安装 nftables，正在按发行版自动安装..."
    pkg_install nftables || die "无法安装 nftables，安装失败"
  fi
  if ! nft --version >/dev/null 2>&1; then
    err "nft --version 执行失败"
    die "nftables 无法使用，安装失败（FWX 不支持 iptables 回退）"
  fi
  ok "nftables 可用：$(nft --version 2>/dev/null | head -1)"
}

install_deps() {
  info "检查依赖..."
  [[ "$PKG" == "apt" ]] && { apt-get update -qq >/dev/null 2>&1 || true; }
  local need=()
  command -v curl >/dev/null 2>&1 || need+=(curl)
  ((${#need[@]})) && { info "安装: ${need[*]}"; pkg_install "${need[@]}"; }
  install_nft
}

# ---------------------------------------------------------------- 架构与下载
fwx_arch() {
  local arch
  arch=$(uname -m)
  case "$arch" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    armv7l)        echo "armv7" ;;
    armv6l)        echo "armv6" ;;
    i386|i686)     echo "386" ;;
    riscv64)       echo "riscv64" ;;
    s390x)         echo "s390x" ;;
    *) die "不支持的架构: $arch" ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else openssl dgst -sha256 -r "$1" | awk '{print $1}'; fi
}

# 下载核心二进制（Go 单二进制）+ SHA256 校验 + 原子替换
install_core() {
  local arch="$1" tmp sums name expect got
  name="fwx-linux-$arch"
  tmp="$(mktemp)"
  sums="$(mktemp)"

  info "下载核心二进制（$arch）..."
  curl -fsSL -m 120 "$RAW_BASE/$name" -o "$tmp" || { rm -f "$tmp" "$sums"; die "下载 $name 失败"; }
  curl -fsSL -m 60 "$RAW_BASE/SHA256SUMS" -o "$sums" || { rm -f "$tmp" "$sums"; die "下载 SHA256SUMS 失败"; }

  expect=$(awk -v x="$name" '$2==x{print $1}' "$sums")
  got=$(sha256_of "$tmp")
  [[ -n "$expect" && "$expect" == "$got" ]] || {
    rm -f "$tmp" "$sums"
    die "校验和不匹配（期望 ${expect:-空} 实得 $got），拒绝安装"
  }

  install -m 0755 "$tmp" "$FWX_BIN" || { rm -f "$tmp" "$sums"; die "安装 $FWX_BIN 失败"; }
  rm -f "$tmp" "$sums"

  # 版本自检
  local ver
  ver=$("$FWX_BIN" version 2>/dev/null | head -1) || { rm -f "$FWX_BIN"; die "安装后 fwx 不可用"; }
  ok "核心二进制就绪：$ver"
}

prepare_dirs() {
  install -d -m 0700 "$APP_DIR"
}

# ---------------------------------------------------------------- systemd
write_service() {
  local svc=""
  case "$INIT_SYS" in
    systemd) svc="/etc/systemd/system/fwx.service" ;;
    openrc) svc="/etc/init.d/fwx" ;;
    *) return 0 ;;
  esac

  if [[ "$INIT_SYS" == "systemd" ]]; then
    cat > "$svc" <<EOF
[Unit]
Description=FWX firewall port manager (nftables)
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$FWX_BIN enable
ExecStop=$FWX_BIN disable

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if [[ -n "${FWX_ENABLE_SERVICE:-}" || "${FWX_AUTO_ENABLE:-1}" == "1" ]]; then
      systemctl enable fwx.service >/dev/null 2>&1 || true
    fi
  else
    # OpenRC script: enable → fwx enable, stop → fwx disable
    cat > "$svc" <<EOF
#!/sbin/openrc-run
description="FWX firewall port manager (nftables)"

depend() {
  need net
}

start() {
  ebegin "Starting FWX"
  $FWX_BIN enable
  eend \$?
}

stop() {
  ebegin "Stopping FWX"
  $FWX_BIN disable
  eend \$?
}
EOF
    chmod +x "$svc"
    if [[ "${FWX_AUTO_ENABLE:-1}" == "1" ]]; then
      rc-update add fwx default >/dev/null 2>&1 || true
    fi
  fi
}

install_self() {
  # 封装命令：复制自身到 /etc/fwx/fwx.sh，生成 /usr/local/bin/fwx（若核心二进制已直接是 fwx 则跳过）
  if [[ -f "$SELF_PATH" ]]; then
    cp -f "$SELF_PATH" "$SELF_PATH.old" 2>/dev/null || true
  fi
  # 复制当前脚本本体
  cp -f "$0" "$SELF_PATH" 2>/dev/null || true
  chmod +x "$SELF_PATH" 2>/dev/null || true
}

# ---------------------------------------------------------------- 卸载
uninstall_all() {
  require_root
  detect_platform

  info "卸载 FWX..."
  # 先卸载 FWX 自己的 nftables 规则（核心逻辑，只删 inet fwx）
  if [[ -x "$FWX_BIN" ]]; then
    "$FWX_BIN" uninstall || warn "FWX uninstall 返回错误（规则可能未完全移除，但不影响系统规则）"
  fi

  # 停止并移除服务
  case "$INIT_SYS" in
    systemd)
      systemctl disable fwx.service >/dev/null 2>&1 || true
      systemctl stop fwx.service >/dev/null 2>&1 || true
      rm -f /etc/systemd/system/fwx.service
      systemctl daemon-reload 2>/dev/null || true
      ;;
    openrc)
      rc-update del fwx default >/dev/null 2>&1 || true
      rm -f /etc/init.d/fwx
      ;;
  esac

  # 移除二进制与配置
  rm -f "$FWX_BIN" "$CMD_PATH"
  rm -rf "$APP_DIR"

  ok "FWX 已卸载"
  info "服务器原有 nftables 规则未受影响（FWX 只删除自己的 table inet fwx）"
}

# ---------------------------------------------------------------- 安装主流程
do_install() {
  banner
  require_root
  detect_platform
  local arch
  arch=$(fwx_arch)
  info "系统: $OS_FAMILY / 初始化: $INIT_SYS / 架构: $arch"

  install_deps
  prepare_dirs
  install_core "$arch"
  install_self
  write_service

  # 初始化：建立 baseline 快照 + 创建 FWX 规则空间（幂等，不破坏现有规则）
  info "初始化 FWX（保存安装前规则快照，创建独立规则空间）..."
  "$FWX_BIN" init || die "FWX 初始化失败"

  banner
  ok "安装完成"
  hr
  printf '%sFWX 已就绪%s\n' "$C_B" "$C_RESET"
  printf '  · 运行 %sfwx%s 打开管理菜单\n' "$C_CYAN" "$C_RESET"
  printf '  · 命令行：fwx allow 443 / fwx deny 3306 / fwx list\n'
  printf '  · FWX 只管理自己的 nftables 规则，不改变服务器原有防火墙状态\n'
  echo

  if [[ ! -t 0 ]]; then
    printf '%s管道运行模式下不进入交互菜单，安装已完成。运行 fwx 打开菜单。%s\n' "$C_DIM" "$C_RESET"
    return 0
  fi
  pause
  menu
}

pause() { read -r -p "按回车返回菜单..."; }

menu() {
  while true; do
    [[ -t 1 ]] && clear 2>/dev/null || true
    hr
    echo " FWX 防火墙管理"
    hr
    echo " 1. 放行端口"
    echo " 2. 封禁端口"
    echo " 3. 查看放行、封禁端口"
    echo " 5. 批量放行"
    echo " 6. 批量封禁"
    echo " 7. 防火墙设置"
    echo " 0. 退出"
    hr
    read -r -p "请选择: " choice
    case "$choice" in
      0) break ;;
      *) "$FWX_BIN" menu-entry "$choice" 2>/dev/null || "$FWX_BIN" ;;
    esac
  done
}

# ---------------------------------------------------------------- 入口
main() {
  init_colors
  case "${1:-}" in
    --uninstall|uninstall) uninstall_all; exit $? ;;
    --version|-V) echo "$APP_NAME v$APP_VERSION"; exit 0 ;;
    -h|--help)
      cat <<EOF
$APP_NAME v$APP_VERSION — 防火墙端口放行/封禁管理（仅 nftables）

安装:   bash <(curl -fsSL $RAW_URL)
菜单:   fwx
卸载:   fwx --uninstall 或 bash $RAW_URL --uninstall

安全: FWX 只管理自己创建的 nftables 规则（table inet fwx），
      不会清空、覆盖或重建服务器已有防火墙规则。
EOF
      exit 0 ;;
  esac

  require_root
  detect_platform
  if [[ -x "$FWX_BIN" && -d "$APP_DIR" ]]; then
    menu
  else
    do_install
  fi
}

main "$@"
