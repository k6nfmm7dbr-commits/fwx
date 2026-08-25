// Package firewall implements FWX's core business logic: materializing FWX's
// own rules into the `table inet fwx` space, with allow/deny, dedup, and
// allow/deny conflict resolution — all strictly confined to FWX-owned rules.
package firewall

import (
	"fmt"
	"sort"
	"strings"

	"github.com/k6nfmm7dbr-commits/fwx/internal/config"
)

// Proto identifiers normalized here.
const (
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoBoth = "both"
)

// ValidProto reports whether p is a recognized protocol selector.
func ValidProto(p string) bool {
	switch p {
	case ProtoTCP, ProtoUDP, ProtoBoth:
		return true
	}
	return false
}

// BuildPayload renders the complete `table inet fwx` nftables payload for the
// given enabled rules. Every rule carries an fwx: comment. Order is
// deterministic (allow first, then deny, sorted by proto then port).
//
// Returns "" (no table) when there are no rules — an empty FWX is a clean
// absence, not an empty-but-present table.
func BuildPayload(rules []config.Rule) string {
	expanded := ExpandAll(rules)
	if len(expanded) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", config.FwxTable)
	fmt.Fprintf(&b, "  chain %s {\n", ChainName())
	fmt.Fprintf(&b, "    type filter hook input priority 0; policy accept;\n")
	for _, r := range expanded {
		verdict := "accept"
		actionName := "allow"
		if r.Action == "deny" {
			verdict = "drop"
			actionName = "deny"
		}
		comment := fmt.Sprintf("fwx:%s:%s:%d", actionName, r.Proto, r.Port)
		fmt.Fprintf(&b, "    %s dport %d %s comment \"%s\"\n",
			r.Proto, r.Port, verdict, comment)
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// ChainName returns the single chain name FWX uses inside its table.
func ChainName() string { return "fwx-input" }

// ExpandAll expands "both" rules into tcp+udp and de-duplicates, returning a
// stable sorted slice.
func ExpandAll(rules []config.Rule) []config.Rule {
	seen := map[string]bool{}
	var out []config.Rule
	for _, r := range rules {
		for _, e := range r.Expand() {
			key := fmt.Sprintf("%s/%d/%s", e.Proto, e.Port, e.Action)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Action != out[j].Action {
			return out[i].Action == "allow"
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// Lookup finds the existing FWX rule (allow or deny) for a proto+port.
// Returns (rule, found).
func Lookup(rules []config.Rule, proto string, port int) (config.Rule, bool) {
	for _, r := range rules {
		for _, e := range r.Expand() {
			if e.Proto == proto && e.Port == port {
				return r, true
			}
		}
	}
	return config.Rule{}, false
}

// RemoveRule drops every FWX rule matching proto+port (regardless of action).
func RemoveRule(rules []config.Rule, proto string, port int) []config.Rule {
	var out []config.Rule
	for _, r := range rules {
		for _, e := range r.Expand() {
			if e.Proto == proto && e.Port == port {
				goto skip
			}
		}
		out = append(out, r)
	skip:
	}
	return out
}

// Upsert sets a rule (allow/deny) for proto+port, replacing any same-key rule.
// "both" is decomposed by the caller into tcp+udp calls.
func Upsert(rules []config.Rule, proto, action string, port int) []config.Rule {
	rules = RemoveRule(rules, proto, port)
	return append(rules, config.Rule{Proto: proto, Port: port, Action: action})
}
