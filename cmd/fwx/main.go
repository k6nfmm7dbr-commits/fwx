// Command fwx is the FWX firewall port manager. It is a single Go binary that
// provides both an interactive menu and non-interactive CLI, backed strictly
// by nftables (no iptables fallback).
package main

import (
	"fmt"
	"os"

	"github.com/k6nfmm7dbr-commits/fwx/internal/firewall"
	"github.com/k6nfmm7dbr-commits/fwx/internal/nft"
	"github.com/k6nfmm7dbr-commits/fwx/internal/safety"
	"github.com/k6nfmm7dbr-commits/fwx/internal/ui"
	"github.com/k6nfmm7dbr-commits/fwx/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	client := nft.New()

	// Startup self-check: nft must be present.
	if !client.Available() {
		fmt.Fprintln(os.Stderr, "✗ 当前系统未安装 nftables。")
		fmt.Fprintln(os.Stderr, "  FWX 仅支持 nftables，不提供 iptables 后端。")
		return 1
	}

	svc := firewall.New(client)

	if len(args) == 0 {
		// interactive menu
		menu := ui.NewMenu(svc)
		if !svc.EnsureInitialized() {
			fmt.Fprintln(os.Stderr, "✗ FWX 初始化失败，无法继续。")
			return 1
		}
		menu.MainMenu()
		return 0
	}

	return runCLI(svc, client, args)
}

func runCLI(svc *firewall.Service, client *nft.Client, args []string) int {
	switch args[0] {
	case "allow":
		return doAllowDeny(svc, args[1:], "allow")
	case "deny":
		return doAllowDeny(svc, args[1:], "deny")
	case "list", "status":
		return doList(svc)
	case "enable":
		if err := svc.Enable(); err != nil {
			fmt.Fprintln(os.Stderr, "✗ "+err.Error())
			return 1
		}
		fmt.Println("✓ FWX 防火墙已启用")
		return 0
	case "disable":
		if err := svc.Disable(); err != nil {
			fmt.Fprintln(os.Stderr, "✗ "+err.Error())
			return 1
		}
		fmt.Println("✓ FWX 防火墙已停用")
		fmt.Println("服务器原有 nftables 规则未受影响。")
		return 0
	case "init":
		return doInit(svc)
	case "uninstall":
		return doUninstall(svc)
	case "version", "--version", "-V":
		fmt.Println("fwx core v" + version.Version)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", args[0])
		printUsage()
		return 1
	}
}

func doAllowDeny(svc *firewall.Service, args []string, action string) int {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "用法: fwx %s <端口> [tcp|udp|both]\n", action)
		return 1
	}
	ports, err := safety.ParsePortList(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		return 1
	}
	proto := "both" // 默认 TCP + UDP
	if len(args) >= 2 {
		proto = args[1]
	}
	if !firewall.ValidProto(proto) {
		fmt.Fprintln(os.Stderr, "✗ 协议无效，应为 tcp / udp / both")
		return 1
	}

	// SSH anti-lockout for deny (with explicit YES, but CLI is non-interactive:
	// require an explicit --force flag after YES confirmation is unavailable).
	if action == "deny" && (proto == "tcp" || proto == "both" || proto == "udp") {
		for _, p := range ports {
			if proto == "tcp" || proto == "both" {
				if safety.IsSSHPort(p) && !hasForce(args) {
					fmt.Fprintln(os.Stderr, safety.SSHWarningMessage(p))
					fmt.Fprintln(os.Stderr, "")
					fmt.Fprintln(os.Stderr, "非交互模式下如需强制继续，请追加 --force（请务必确认这不是你的登录端口）。")
					return 1
				}
			}
		}
	}

	var res firewall.ApplyResult
	if action == "allow" {
		res, err = svc.Allow(proto, ports)
	} else {
		res, err = svc.Deny(proto, ports)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		return 1
	}
	if len(res.Added) == 0 && len(res.Reversed) == 0 {
		fmt.Println("该端口已存在" + zhAction(action) + "规则，无需重复添加。")
		return 0
	}
	if len(ports) > 1 {
		// batch: show count instead of a single misleading port
		fmt.Printf("✓ 已%s %d 个端口（%s）\n", zhAction(action), len(ports), protoLabel(proto))
	} else {
		fmt.Println("✓ " + res.String())
	}
	if len(res.Already) > 0 {
		fmt.Println("（部分端口已存在，跳过）")
	}
	if len(res.Reversed) > 0 {
		fmt.Println("（已覆盖原有相反规则）")
	}
	if res.SystemWarn {
		fmt.Fprintln(os.Stderr, "⚠️ 检测到服务器原有 nftables 规则可能与本次操作存在冲突。")
		fmt.Fprintln(os.Stderr, "   FWX 不会自动修改服务器原有规则。")
	}
	return 0
}

func hasForce(args []string) bool {
	for _, a := range args {
		if a == "--force" || a == "-f" {
			return true
		}
	}
	return false
}

func zhAction(a string) string {
	if a == "allow" {
		return "放行"
	}
	return "封禁"
}

func doList(svc *firewall.Service) int {
	view, err := svc.View()
	if err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		return 1
	}
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println(" 放行端口")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	if len(view.Allows) == 0 {
		fmt.Println("（无）")
	} else {
		fmt.Println("协议         端口          来源")
		for _, e := range view.Allows {
			fmt.Printf("%-14s%-15s%s\n", protoLabel(e.Proto), e.Port, firewall.SourceLabel(e.Source))
		}
	}
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	fmt.Println(" 封禁端口")
	fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	if len(view.Denies) == 0 {
		fmt.Println("（无）")
	} else {
		fmt.Println("协议         端口          来源")
		for _, e := range view.Denies {
			fmt.Printf("%-14s%-15s%s\n", protoLabel(e.Proto), e.Port, firewall.SourceLabel(e.Source))
		}
	}
	if len(view.Complex) > 0 {
		fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
		fmt.Println(" 复杂规则 / 无法简化")
		fmt.Println("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
		for _, e := range view.Complex {
			fmt.Printf("[%s] %s\n", firewall.SourceLabel(e.Source), e.Raw)
		}
	}
	return 0
}

func protoLabel(p string) string {
	switch p {
	case "tcp":
		return "TCP"
	case "udp":
		return "UDP"
	case "both":
		return "TCP + UDP"
	}
	return p
}

func doInit(svc *firewall.Service) int {
	if err := svc.Initialize(); err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		return 1
	}
	fmt.Println("✓ FWX 初始化完成。")
	return 0
}

func doUninstall(svc *firewall.Service) int {
	if err := svc.Uninstall(); err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		return 1
	}
	fmt.Println("✓ FWX 已卸载。")
	fmt.Println("服务器原有 nftables 规则未受影响。")
	return 0
}

func printUsage() {
	fmt.Println(`fwx — 防火墙端口管理（仅 nftables）

用法:
  fwx                        打开交互菜单
  fwx allow <端口> [tcp|udp|both]   放行端口（默认 TCP + UDP）
  fwx deny  <端口> [tcp|udp|both]   封禁端口（默认 TCP + UDP）
  fwx allow 80,443,10000-10100 tcp  批量放行
  fwx deny  3306 both               批量封禁
  fwx list                       查看放行、封禁端口
  fwx status                     查看放行、封禁端口（同 list）
  fwx enable                     启用 FWX 规则
  fwx disable                    停用 FWX 规则（不影响服务器原有规则）
  fwx init                       初始化（建立基线快照 + FWX 规则空间）
  fwx uninstall                  卸载（只删除 FWX 自己的规则与配置）
  fwx version                    版本

安全: FWX 只管理自己创建的 nftables 规则（table inet fwx），
      不会清空、覆盖或重建服务器已有防火墙规则。`)
}
