package nft

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// FakeRunner is an in-memory `nft` for tests. It simulates a ruleset with
// arbitrary pre-existing (system) tables and rules, plus FWX's table, and
// records any commands that would mutate the firewall so tests can assert FWX
// never touches non-FWX objects.
//
// It implements Runner. It is NOT feature-complete for real nft semantics;
// it exists to test FWX's behavior on top of a plausible ruleset.
type FakeRunner struct {
	mu sync.Mutex
	// ruleset holds the JSON document (nft -j list ruleset shape).
	ruleset []json.RawMessage
	// fwxRules holds FWX's own rules as JSON rule objects (from applied payload).
	fwxRules []json.RawMessage
	// commands logs every argv FWX ran, for safety assertions.
	commands [][]string
	// fwxPayload is the last applied FWX `nft -f -` stdin.
	fwxPayload string
	// fwxTableExists tracks whether `table inet fwx` is currently present.
	fwxTableExists bool
}

// NewFakeRunner builds a FakeRunner seeded with the given JSON ruleset objects
// (table/chain/rule blobs) that represent pre-existing system rules.
func NewFakeRunner(systemObjects ...json.RawMessage) *FakeRunner {
	f := &FakeRunner{}
	for _, o := range systemObjects {
		f.ruleset = append(f.ruleset, o)
	}
	return f
}

// AddSystemRule appends a raw JSON object (typically a rule blob) to the
// system ruleset.
func (f *FakeRunner) AddSystemRule(obj json.RawMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ruleset = append(f.ruleset, obj)
}

// Commands returns a copy of all recorded argv invocations.
func (f *FakeRunner) Commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.commands))
	copy(out, f.commands)
	return out
}

// AppliedFwxPayload returns the last FWX table payload applied.
func (f *FakeRunner) AppliedFwxPayload() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fwxPayload
}

// HasFwxTable reports whether FWX's table is present.
func (f *FakeRunner) HasFwxTable() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fwxTableExists
}

// Run implements Runner.
func (f *FakeRunner) Run(argv []string, stdin string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, append([]string{}, argv...))

	if len(argv) == 0 {
		return "", "", fmt.Errorf("empty argv")
	}
	switch argv[0] {
	case "nft":
		return f.runNft(argv[1:], stdin)
	}
	return "", "", fmt.Errorf("unexpected command %q", argv[0])
}

func (f *FakeRunner) runNft(argv []string, stdin string) (string, string, error) {
	if len(argv) == 0 {
		return "", "", nil
	}
	switch argv[0] {
	case "--version":
		return "nftables v1.0.9 (Old Doc Yak #3)", "", nil
	case "-j":
		if len(argv) >= 3 && argv[1] == "list" && argv[2] == "ruleset" {
			return f.listRulesetJSON(), "", nil
		}
		return "", "", fmt.Errorf("unsupported -j invocation: %v", argv)
	case "-a":
		if len(argv) >= 3 && argv[1] == "list" && argv[2] == "ruleset" {
			return f.listRulesetLine(), "", nil
		}
		return "", "", fmt.Errorf("unsupported -a invocation: %v", argv)
	case "-c":
		// check: validate payload as JSON-null; always accept in fake
		_ = stdin
		return "", "", nil
	case "-f":
		// apply FWX payload from stdin
		if stdin == "" {
			f.fwxTableExists = false
			f.fwxRules = nil
		} else {
			f.fwxTableExists = true
			f.fwxPayload = stdin
			f.fwxRules = f.parseFwxPayload(stdin)
		}
		return "", "", nil
	case "delete":
		if len(argv) >= 4 && argv[1] == "table" && argv[2] == "inet" {
			if argv[3] == "fwx" {
				f.fwxTableExists = false
				f.fwxRules = nil
				return "", "", nil
			}
			// deleting a non-FWX table is forbidden — simulate nft refusing
			return "", "", fmt.Errorf("Error: cannot delete table inet %s", argv[3])
		}
		return "", "", fmt.Errorf("unsupported delete: %v", argv)
	case "list":
		if len(argv) >= 3 && argv[1] == "table" {
			if argv[2] == "inet" && argv[3] == "fwx" && f.fwxTableExists {
				return f.fwxTableJSON(), "", nil
			}
			return "", "", fmt.Errorf("Error: No such file or directory; table does not exist")
		}
		return "", "", fmt.Errorf("unsupported list: %v", argv)
	}
	return "", "", fmt.Errorf("unsupported nft arg: %v", argv)
}

// listRulesetJSON returns the full ruleset JSON, including FWX table if present.
func (f *FakeRunner) listRulesetJSON() string {
	objs := make([]json.RawMessage, 0, len(f.ruleset)+len(f.fwxRules)+1)
	objs = append(objs, json.RawMessage(`{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak","json_schema_version":1}}`))
	objs = append(objs, f.ruleset...)
	if f.fwxTableExists {
		objs = append(objs, f.fwxRules...)
	}
	doc := map[string]interface{}{"nftables": objs}
	b, _ := json.Marshal(doc)
	return string(b)
}

func (f *FakeRunner) listRulesetLine() string {
	return "table inet fwx {\n\tchain fwx-input {\n\t}\n}\n"
}

func (f *FakeRunner) fwxTableJSON() string {
	if f.fwxTableExists {
		return f.decodeFwxTable()
	}
	return `{"table":{"family":"inet","name":"fwx","handle":1}}`
}

func (f *FakeRunner) decodeFwxTable() string {
	return f.fwxPayload
}

// parseFwxPayload parses the text `nft -f -` payload FWX generates, extracting
// each `PROTO dport N VERDICT comment "fwx:..."` line into a JSON rule object so
// the fake's `-j list ruleset` output reflects FWX's materialized rules.
func (f *FakeRunner) parseFwxPayload(payload string) []json.RawMessage {
	var out []json.RawMessage
	handle := 1000
	for _, line := range strings.Split(payload, "\n") {
		line = strings.TrimSpace(line)
		// lines look like: tcp dport 443 accept comment "fwx:allow:tcp:443"
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "tcp" && fields[0] != "udp" {
			continue
		}
		proto := fields[0]
		if len(fields) < 4 || fields[1] != "dport" {
			continue
		}
		port := atoiSafe(fields[2])
		if port == 0 {
			continue
		}
		verdict := fields[3]
		comment := ""
		// find comment in the rest of line
		if idx := strings.Index(line, `"fwx:`); idx >= 0 {
			rest := line[idx+1:]
			if end := strings.Index(rest, `"`); end >= 0 {
				comment = rest[:end]
			}
		}
		handle++
		var expr []json.RawMessage
		if proto == "tcp" {
			expr = []json.RawMessage{TcpDportMatch(port)}
		} else {
			expr = []json.RawMessage{UdpDportMatch(port)}
		}
		if verdict == "accept" {
			expr = append(expr, AcceptVerdict())
		} else {
			expr = append(expr, DropVerdict())
		}
		out = append(out, RuleObj("inet", "fwx", "fwx-input", handle, expr, comment))
	}
	return out
}

func atoiSafe(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func mustMarshal(v interface{}) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// --- helpers to build system rules in tests ---

// TableObj builds a table JSON object.
func TableObj(family, name string) json.RawMessage {
	return mustMarshal(map[string]interface{}{
		"table": map[string]interface{}{"family": family, "name": name, "handle": 1},
	})
}

// RuleObj builds a rule JSON object with the given expression list.
func RuleObj(family, table, chain string, handle int, expr []json.RawMessage, comment string) json.RawMessage {
	rule := map[string]interface{}{
		"family": family,
		"table":  table,
		"chain":  chain,
		"handle": handle,
	}
	if len(expr) > 0 {
		rule["expr"] = expr
	}
	if comment != "" {
		rule["comment"] = comment
	}
	return mustMarshal(map[string]interface{}{"rule": rule})
}

// Expr builds a single expression object (match/payload/etc).
func Expr(inner map[string]interface{}) json.RawMessage {
	return mustMarshal(inner)
}

// TcpDportMatch builds `tcp dport N` match expression.
func TcpDportMatch(port int) json.RawMessage {
	return Expr(map[string]interface{}{
		"match": map[string]interface{}{
			"op": "==",
			"left": map[string]interface{}{
				"payload": map[string]interface{}{"protocol": "tcp", "field": "dport"},
			},
			"right": map[string]interface{}{"set": []int{port}},
		},
	})
}

// UdpDportMatch builds `udp dport N` match expression.
func UdpDportMatch(port int) json.RawMessage {
	return Expr(map[string]interface{}{
		"match": map[string]interface{}{
			"op": "==",
			"left": map[string]interface{}{
				"payload": map[string]interface{}{"protocol": "udp", "field": "dport"},
			},
			"right": map[string]interface{}{"set": []int{port}},
		},
	})
}

// AcceptVerdict builds an accept verdict expression.
func AcceptVerdict() json.RawMessage {
	return Expr(map[string]interface{}{"accept": nil})
}

// DropVerdict builds a drop verdict expression.
func DropVerdict() json.RawMessage {
	return Expr(map[string]interface{}{"drop": nil})
}

// IifMatch builds an `iifname "lo"` meta condition (complex rule trigger).
func IifMatch(ifname string) json.RawMessage {
	return Expr(map[string]interface{}{
		"match": map[string]interface{}{
			"op": "==",
			"left": map[string]interface{}{
				"meta": map[string]interface{}{"key": "iifname"},
			},
			"right": ifname,
		},
	})
}

var _ = strings.Join
