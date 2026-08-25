package safety

import (
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// SSHPorts detects the ports the SSH server actually listens on, using
// `sshd -T` (authoritative configured Port values) plus `ss -lntp` as a
// secondary check. Never hardcodes 22.

// SSHDCommand returns the sshd binary path, default "sshd".
var SSHDCommand = "sshd"

var sshPortRe = regexp.MustCompile(`(?m)^port\s+(\d+)\s*$`)

// DetectSSHPorts returns a de-duplicated set of TCP ports the SSH daemon
// listens on. Returns an empty slice (and no error) when sshd/ss is absent —
// detection failure must not block legitimate operations; the caller decides
// whether to warn.
func DetectSSHPorts() []int {
	ports := map[int]bool{}

	// Primary: `sshd -T` lists the effective config (handles `Port 22` and
	// `Port 21083` multiple directives).
	if out, err := exec.Command(SSHDCommand, "-T").Output(); err == nil {
		for _, m := range sshPortRe.FindAllStringSubmatch(string(out), -1) {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= 1 && n <= 65535 {
				ports[n] = true
			}
		}
	}

	// Secondary: `ss -lntp` — find sshd listening TCP sockets.
	if out, err := exec.Command("ss", "-lntp").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.Contains(line, "sshd") && !strings.Contains(line, "ssh") {
				continue
			}
			// lines look like: LISTEN 0 128 0.0.0.0:21083 0.0.0.0:* users:(("sshd",...))
			// extract the local :port
			if n := extractListenPort(line); n > 0 {
				ports[n] = true
			}
		}
	}

	var out []int
	for p := range ports {
		out = append(out, p)
	}
	sortInts(out)
	return out
}

// extractListenPort finds the local listening port in an `ss -lntp` line.
func extractListenPort(line string) int {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return 0
	}
	// local address is fields[3], e.g. "0.0.0.0:21083", "[::]:22", "*:22"
	addr := fields[3]
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return 0
	}
	portStr := addr[idx+1:]
	n, err := strconv.Atoi(portStr)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

// ExtractListenPort is a package-level function variable so tests can stub
// SSH detection without touching the real system.
var sshPortsFunc = DetectSSHPorts

// IsSSHPort reports whether the given TCP port appears to be an SSH service
// port (used by the deny anti-lockout guard).
func IsSSHPort(port int) bool {
	for _, p := range sshPortsFunc() {
		if p == port {
			return true
		}
	}
	return false
}

// SetSSHPortDetector overrides the SSH port detector (for tests). Pass a func
// returning the simulated SSH listen ports.
func SetSSHPortDetector(f func() []int) {
	sshPortsFunc = f
}

// SSHWarningMessage returns the strong warning shown before denying an SSH port.
func SSHWarningMessage(port int) string {
	return "⚠️ 检测到 TCP " + strconv.Itoa(port) + " 当前可能为 SSH 服务端口。\n" +
		"封禁该端口可能导致当前 SSH 会话断开，\n" +
		"并可能导致服务器无法再次登录。\n" +
		"是否强制继续？\n" +
		"输入 YES 继续："
}
