// Package safety holds input validation and SSH anti-lockout logic — the
// safety rails that make FWX refuse dangerous operations.
package safety

import (
	"fmt"
	"strconv"
	"strings"
)

// Port parse/validation helpers. All user input (menu or CLI) flows through
// these — nothing is ever concatenated into a shell command or eval'd.

// ParsePort validates a single port string, 1..65535. Rejects "0", "65536",
// "abc", "22abc", negative numbers, etc.
func ParsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("端口不能为空")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("端口必须是数字: %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("端口无效: %q", s)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("端口超出范围 1-65535: %d", n)
	}
	return n, nil
}

// ParseRange validates a "start-end" string where 1 <= start <= end <= 65535.
func ParseRange(s string) (start, end int, err error) {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, "-", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("端口范围格式应为 start-end: %q", s)
	}
	start, err = ParsePort(parts[0])
	if err != nil {
		return 0, 0, err
	}
	end, err = ParsePort(parts[1])
	if err != nil {
		return 0, 0, err
	}
	if start > end {
		return 0, 0, fmt.Errorf("起始端口不得大于结束端口: %d > %d", start, end)
	}
	return start, end, nil
}

// ParsePortList parses a comma-separated list that may mix single ports and
// ranges, e.g. "80,443,8080,10000-10100". Returns de-duplicated, sorted ports.
func ParsePortList(s string) ([]int, error) {
	raw := strings.Split(s, ",")
	seen := map[int]bool{}
	var ports []int
	add := func(p int) {
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "-") {
			start, end, err := ParseRange(item)
			if err != nil {
				return nil, err
			}
			for p := start; p <= end; p++ {
				add(p)
			}
		} else {
			p, err := ParsePort(item)
			if err != nil {
				return nil, err
			}
			add(p)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("未输入有效端口")
	}
	sortInts(ports)
	return ports, nil
}

func sortInts(a []int) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// FormatPorts renders a port list back to display form, collapsing consecutive
// runs into ranges like "10000-10100".
func FormatPorts(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	var parts []string
	i := 0
	for i < len(ports) {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, strconv.Itoa(ports[i])+"-"+strconv.Itoa(ports[j]))
		} else {
			parts = append(parts, strconv.Itoa(ports[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ", ")
}
