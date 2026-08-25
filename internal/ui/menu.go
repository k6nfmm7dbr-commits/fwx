// Package ui renders FWX's menus and terminal output. Kept separate from
// business logic so tests can drive the service directly without a terminal.
package ui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/k6nfmm7dbr-commits/fwx/internal/firewall"
)

const hr = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

// Reader abstracts stdin for testability.
type Reader interface {
	ReadString(byte) (string, error)
}

// Menu runs the interactive menu until the user quits.
type Menu struct {
	In  Reader
	Out *os.File
	Svc *firewall.Service
}

// NewMenu builds a Menu on stdin/stdout.
func NewMenu(svc *firewall.Service) *Menu {
	return &Menu{In: bufio.NewReader(os.Stdin), Out: os.Stdout, Svc: svc}
}

func (m *Menu) prompt(label string) string {
	fmt.Fprintf(m.Out, "%s", label)
	s, err := m.In.ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func (m *Menu) print(s string) { fmt.Fprintln(m.Out, s) }

// MainMenu prints and drives the top-level menu. Returns when user quits.
func (m *Menu) MainMenu() {
	for {
		m.print(hr)
		m.print(" FWX 防火墙管理")
		m.print(hr)
		m.print(" 1. 放行端口")
		m.print(" 2. 封禁端口")
		m.print(" 3. 查看放行、封禁端口")
		m.print(" 5. 批量放行")
		m.print(" 6. 批量封禁")
		m.print(" 7. 防火墙设置")
		m.print(" 0. 退出")
		m.print(hr)
		switch m.prompt("请选择: ") {
		case "1":
			m.singlePort("allow")
		case "2":
			m.singlePort("deny")
		case "3":
			m.view()
		case "5":
			m.batch("allow")
		case "6":
			m.batch("deny")
		case "7":
			m.settings()
		case "0":
			return
		}
	}
}

// protoMenu shows the TCP/UDP/TCP+UDP chooser. Returns "tcp","udp","both", or osErr.
func (m *Menu) protoMenu() string {
	m.print("请选择协议：")
	m.print("1. TCP")
	m.print("2. UDP")
	m.print("3. TCP + UDP")
	m.print("0. 返回")
	switch m.prompt("> ") {
	case "1":
		return "tcp"
	case "2":
		return "udp"
	case "3":
		return "both"
	default:
		return ""
	}
}

func (m *Menu) singlePort(action string) {
	verb := "放行"
	if action == "deny" {
		verb = "封禁"
	}
	in := m.prompt("请输入需要" + verb + "的端口：\n> ")
	port, err := strconv.Atoi(in)
	if err != nil || port < 1 || port > 65535 {
		m.print("✗ 端口无效，请输入 1-65535 之间的数字。")
		return
	}
	proto := m.protoMenu()
	if proto == "" {
		return
	}
	m.doAllowDeny(action, proto, []int{port})
}

func (m *Menu) batch(action string) {
	verb := "放行"
	if action == "deny" {
		verb = "封禁"
	}
	in := m.prompt("请输入需要" + verb + "的端口（如 80,443,10000-10100）：\n> ")
	ports, err := parseBatch(in)
	if err != nil {
		m.print("✗ " + err.Error())
		return
	}
	proto := m.protoMenu()
	if proto == "" {
		return
	}
	// show preview
	m.print("即将" + verb + "：")
	m.print(protoLabel(proto))
	for _, p := range ports {
		m.print(strconv.Itoa(p))
	}
	if !confirm(m, "确认执行？[Y/n] ") {
		m.print("已取消。")
		return
	}
	m.doAllowDeny(action, proto, ports)
}

func parseBatch(s string) ([]int, error) {
	parts := strings.Split(s, ",")
	seen := map[int]bool{}
	var out []int
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			var a, b int
			if _, err := fmt.Sscanf(p, "%d-%d", &a, &b); err != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("端口范围无效: %s", p)
			}
			for x := a; x <= b; x++ {
				seen[x] = true
			}
		} else {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("端口无效: %s", p)
			}
			seen[n] = true
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("未输入有效端口")
	}
	for k := range seen {
		out = append(out, k)
	}
	sortInts(out)
	return out, nil
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

func confirm(m *Menu, label string) bool {
	r := m.prompt(label)
	return r == "" || strings.EqualFold(r, "y") || strings.EqualFold(r, "yes")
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

// doAllowDeny calls the service and prints a human result. It also handles the
// SSH anti-lockout guard for deny operations.
func (m *Menu) doAllowDeny(action, proto string, ports []int) {
	if action == "deny" {
		if !m.sshGuard(proto, ports) {
			return
		}
	}
	var res firewall.ApplyResult
	var err error
	if action == "allow" {
		res, err = m.Svc.Allow(proto, ports)
	} else {
		res, err = m.Svc.Deny(proto, ports)
	}
	if err != nil {
		m.print("✗ " + err.Error())
		return
	}
	if len(res.Added) == 0 && len(res.Reversed) == 0 {
		m.print(protoLabel(proto) + " 端口已存在，无需重复添加。")
		return
	}
	m.print("✓ " + res.String())
	if len(res.Already) > 0 {
		m.print("（" + strings.Join(res.Already, "、") + " 已存在，跳过）")
	}
	if len(res.Reversed) > 0 {
		m.print("（已覆盖原有相反规则：" + strings.Join(res.Reversed, "、") + "）")
	}
	if res.SystemWarn {
		m.print("⚠️ 检测到服务器原有 nftables 规则可能与本次操作存在冲突。")
		m.print("   FWX 不会自动修改服务器原有规则。")
	}
}

func (m *Menu) view() {
	view, err := m.Svc.View()
	if err != nil {
		m.print("✗ " + err.Error())
		return
	}
	m.print(hr)
	m.print(" 放行端口")
	m.print(hr)
	if len(view.Allows) == 0 {
		m.print("（无）")
	} else {
		m.print("协议         端口          来源")
		for _, e := range view.Allows {
			m.print(pad(protoLabel(e.Proto), 14) + pad(e.Port, 15) + firewall.SourceLabel(e.Source))
		}
	}
	m.print(hr)
	m.print(" 封禁端口")
	m.print(hr)
	if len(view.Denies) == 0 {
		m.print("（无）")
	} else {
		m.print("协议         端口          来源")
		for _, e := range view.Denies {
			m.print(pad(protoLabel(e.Proto), 14) + pad(e.Port, 15) + firewall.SourceLabel(e.Source))
		}
	}
	if len(view.Complex) > 0 {
		m.print(hr)
		m.print(" 复杂规则 / 无法简化")
		m.print(hr)
		for _, e := range view.Complex {
			m.print("[" + firewall.SourceLabel(e.Source) + "] " + e.Raw)
		}
	}
}

func pad(s string, w int) string {
	// width by rune count (CJK-aware display is app-level; here align by bytes
	// is fine for ASCII proto/port columns)
	if len(s) >= w {
		return s
	}
	return s + strings.Repeat(" ", w-len(s))
}

func (m *Menu) settings() {
	for {
		m.print(hr)
		m.print(" 防火墙设置")
		m.print(hr)
		status := "已启用"
		if !m.Svc.IsEnabled() {
			status = "已停用"
		}
		m.print(" 1. 防火墙状态          " + status)
		m.print(" 0. 返回")
		m.print(hr)
		switch m.prompt("请选择: ") {
		case "1":
			m.toggleStatus()
		case "0":
			return
		}
	}
}

func (m *Menu) toggleStatus() {
	if m.Svc.IsEnabled() {
		m.print("停用 FWX 只会让其自身规则停止生效，不影响服务器原有 nftables 规则。")
		if !confirm(m, "确认停用？[Y/n] ") {
			return
		}
		if err := m.Svc.Disable(); err != nil {
			m.print("✗ " + err.Error())
			return
		}
		m.print("✓ FWX 防火墙已停用")
		m.print("服务器原有 nftables 规则未受影响。")
	} else {
		if err := m.Svc.Enable(); err != nil {
			m.print("✗ " + err.Error())
			return
		}
		m.print("✓ FWX 防火墙已启用")
	}
}

// sshGuard asks for a full "YES" confirmation before denying an SSH port.
func (m *Menu) sshGuard(proto string, ports []int) bool {
	if proto != "tcp" && proto != "both" {
		return true
	}
	for _, p := range ports {
		if isSSHPort(p) {
			m.print(sshWarning(p))
			r := m.prompt("> ")
			if r != "YES" {
				m.print("已取消操作。")
				return false
			}
		}
	}
	return true
}
