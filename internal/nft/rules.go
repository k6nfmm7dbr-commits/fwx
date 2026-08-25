package nft

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// PortRule is a reliably-simplified port allow/deny extracted from a rule.
type PortRule struct {
	Proto  string // "tcp" or "udp"
	Port   int    // single port; -1 means a port range (see PortRange)
	PortHi int    // if > 0, Port..PortHi is a range
	Action string // "accept", "drop", "reject", ...
	Source string // "system" or "fwx" (derived from comment marker)
	Raw    string // human-readable original expression (for complex rules)
}

// Verdict types nftables uses.
var acceptVerdicts = map[string]bool{"accept": true}
var denyVerdicts = map[string]bool{"drop": true, "reject": true, "deny": true}

// FwxCommentPrefix marks rules created by FWX. Every FWX rule carries a
// comment beginning with this prefix, e.g. "fwx:allow:tcp:443".
const FwxCommentPrefix = "fwx:"

// IsFwxComment reports whether a rule comment is FWX-owned.
func IsFwxComment(comment string) bool {
	return strings.HasPrefix(comment, FwxCommentPrefix)
}

// ParseRule simplifies one rule expression list into at most a PortRule, or
// nil if it cannot be reliably classified as a simple port allow/deny.
//
// Rules that are simple `tcp dport N accept` / `udp dport N drop` are parsed.
// Anything with additional conditions (sets, maps, verdict maps, jump/goto,
// interface, ip, ct, fib, meter, range beyond a single dport match, multiple
// chains semantics, custom policy) is NOT guessed — it is returned as a
// "complex" rule carrying the raw text so the caller can display it under a
// "complex / cannot simplify" section rather than misreport a port.
func ParseRule(ruleExpr []json.RawMessage, comment string) *PortRule {
	// Walk the expression list with a very small state machine.
	var (
		proto    string
		action   string
		port     int
		portHi   int
		sawDport bool
		complex  bool
	)

	for _, raw := range ruleExpr {
		var e map[string]json.RawMessage
		if err := json.Unmarshal(raw, &e); err != nil {
			return complexRule(raw, comment, "无法解析表达式")
		}

		// Distinguish by the presence of known keys (nft JSON uses one object
		// per expression, keyed by its "type"-like field).
		switch {
		case hasKey(e, "match"):
			// match: {"left": {...}, "op": "==", "right": <scalar|object>}
			m := struct {
				Left  map[string]json.RawMessage `json:"left"`
				Op    string                     `json:"op"`
				Right json.RawMessage            `json:"right"`
			}{}
			if err := json.Unmarshal(e["match"], &m); err != nil {
				return complexRule(raw, comment, "无法解析 match")
			}
			// left must be a plain payload like tcp dport / udp dport
			lk, lv := firstKey(m.Left)
			if lk != "payload" {
				// A match on something other than a payload field (e.g. ct, meta)
				return complexRule(raw, comment, "非 payload 匹配")
			}
			payload := struct {
				Protocol string `json:"protocol"`
				Field    string `json:"field"`
			}{}
			if err := json.Unmarshal(lv, &payload); err != nil {
				return complexRule(raw, comment, "无法解析 payload")
			}
			proto = payload.Protocol // "tcp" / "udp"
			if payload.Field == "dport" {
				sawDport = true
				p, hi, ok := parsePortValue(m.Right)
				if !ok {
					return complexRule(raw, comment, "dport 取值复杂")
				}
				port, portHi = p, hi
			} else if payload.Field == "sport" {
				// source-port filter is not a "this port is open" signal — a
				// rule matching sport is about outgoing/responded traffic.
				// Treated as complex to avoid misreporting.
				return complexRule(raw, comment, "sport 条件")
			} else {
				// other payload fields (tcp flags, etc.) → complex
				return complexRule(raw, comment, "payload field "+payload.Field)
			}

		case hasKey(e, "payload"):
			// bare payload expression without a match (rare) → complex
			return complexRule(raw, comment, "裸 payload")

		case hasKey(e, "tcp"):
			// tcp protocol expr
			return complexRule(raw, comment, "tcp 表达式")

		case hasKey(e, "udp"):
			return complexRule(raw, comment, "udp 表达式")

		case hasKey(e, "immediate"):
			// verdict is usually expressed as an immediate of the data
			return complexRule(raw, comment, "immediate")

		case hasKey(e, "counter"):
			// harmless — skip
			continue

		case hasKey(e, "comment"):
			// harmless — skip (comment also comes via rule.comment)
			continue

		case hasKey(e, "accept"):
			action = "accept"
		case hasKey(e, "drop"):
			action = "drop"
		case hasKey(e, "reject"):
			action = "reject"
		case hasKey(e, "deny"):
			action = "deny"
		case hasKey(e, "jump"):
			return complexRule(raw, comment, "jump")
		case hasKey(e, "goto"):
			return complexRule(raw, comment, "goto")
		case hasKey(e, "set"):
			return complexRule(raw, comment, "set")
		case hasKey(e, "map"):
			return complexRule(raw, comment, "map")
		case hasKey(e, "meter"):
			return complexRule(raw, comment, "meter")
		case hasKey(e, "fib"):
			return complexRule(raw, comment, "fib")
		case hasKey(e, "ct"):
			return complexRule(raw, comment, "ct 状态匹配")
		case hasKey(e, "limit"):
			return complexRule(raw, comment, "limit")
		case hasKey(e, "meta"):
			// meta could be iifname/iif/oif/mark/... — interface/mark conditions
			return complexRule(raw, comment, "meta 条件")
		case hasKey(e, "lookup"):
			return complexRule(raw, comment, "lookup(set)")
		case hasKey(e, "range"):
			return complexRule(raw, comment, "range")
		case hasKey(e, "xt"):
			// iptables-nft compatibility target (DNAT/SNAT/mark etc.) — not a
			// plain port allow/deny, treat as complex. Give a short friendly
			// label instead of dumping raw JSON.
			return complexRule(raw, comment, "iptables-nft 目标(xt): "+xtTargetName(e["xt"]))
		case hasKey(e, "log"):
			// log expression — harmless side effect, skip
			continue
		case hasKey(e, "notrack"):
			return complexRule(raw, comment, "notrack")
		default:
			// Unknown expression type → cannot trust it
			return complexRule(raw, comment, "未知表达式 "+firstKeyName(e))
		}
	}

	if complex {
		// already returned inside; this is unreachable
	}

	// Require: a dport match, a known verdict, and a recognizable protocol.
	if !sawDport {
		return complexRule(json.RawMessage(joinRaw(ruleExpr)), comment, "无 dport 匹配")
	}
	if action == "" {
		return complexRule(json.RawMessage(joinRaw(ruleExpr)), comment, "无判定(verdict)")
	}
	if proto == "" {
		return complexRule(json.RawMessage(joinRaw(ruleExpr)), comment, "无传输层协议")
	}
	if proto != "tcp" && proto != "udp" {
		return complexRule(json.RawMessage(joinRaw(ruleExpr)), comment, "协议 "+proto+" 不支持")
	}

	src := "system"
	if IsFwxComment(comment) {
		src = "fwx"
	}

	return &PortRule{
		Proto:  proto,
		Port:   port,
		PortHi: portHi,
		Action: action,
		Source: src,
		Raw:    joinRaw(ruleExpr),
	}
}

// complexRule builds a PortRule that is flagged as not-simplifiable. It carries
// the raw expression text and a reason so the UI can present it under a
// "复杂规则 / 无法简化" section.
func complexRule(raw json.RawMessage, comment string, reason string) *PortRule {
	return &PortRule{
		Action: "complex",
		Source: sourceOf(comment),
		Raw:    fmt.Sprintf("%s (%s)", compactJSON(raw), reason),
	}
}

func sourceOf(comment string) string {
	if IsFwxComment(comment) {
		return "fwx"
	}
	return "system"
}

// xtTargetName extracts the iptables target name from an xt expression, e.g.
// {"type":"target","name":"DNAT"} → "DNAT".
func xtTargetName(raw json.RawMessage) string {
	var t struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return t.Type
	}
	if t.Name != "" {
		return t.Name
	}
	return t.Type
}

func hasKey(e map[string]json.RawMessage, k string) bool {
	_, ok := e[k]
	return ok
}

func firstKey(e map[string]json.RawMessage) (string, json.RawMessage) {
	// JSON map iteration order is random; but each expression object has
	// exactly one meaningful key in nft output. We need the one key.
	for k, v := range e {
		return k, v
	}
	return "", nil
}

func firstKeyName(e map[string]json.RawMessage) string {
	k, _ := firstKey(e)
	return k
}

// parsePortValue extracts a single port or a port range start/end from a match
// right-hand side. The right-hand side may be:
//   - a bare integer:                "right": 23252
//   - an object wrapping a set:      "right": {"set":[80]}
//   - an object wrapping a range:    "right": {"range":[10000,10100]}
//   - an object with a named set ref:"right": {"set":"@allowed"} → not parseable
func parsePortValue(right json.RawMessage) (port, hi int, ok bool) {
	right = trimSpace(right)
	if len(right) == 0 {
		return 0, 0, false
	}
	// Case 1: bare number
	if right[0] >= '0' && right[0] <= '9' {
		var n int
		if json.Unmarshal(right, &n) != nil {
			return 0, 0, false
		}
		return n, 0, true
	}
	// Case 2: object
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(right, &obj); err != nil {
		return 0, 0, false
	}
	if s, has := obj["set"]; has {
		// could be an array [80] or a string "@name" or a number
		var arr []int
		if json.Unmarshal(s, &arr) == nil && len(arr) == 1 {
			return arr[0], 0, true
		}
		var single int
		if json.Unmarshal(s, &single) == nil {
			return single, 0, true
		}
		return 0, 0, false // named set reference "@..." etc.
	}
	if r, has := obj["range"]; has {
		var arr []int
		if json.Unmarshal(r, &arr) != nil || len(arr) != 2 {
			return 0, 0, false
		}
		return arr[0], arr[1], true
	}
	return 0, 0, false
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

func joinRaw(raws []json.RawMessage) string {
	parts := make([]string, 0, len(raws))
	for _, r := range raws {
		parts = append(parts, compactJSON(r))
	}
	return strings.Join(parts, " ")
}

func compactJSON(raw json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return string(raw)
	}
	return buf.String()
}

// PortString renders the port or range for display.
func (p *PortRule) PortString() string {
	if p.PortHi > 0 && p.PortHi != p.Port {
		return strconv.Itoa(p.Port) + "-" + strconv.Itoa(p.PortHi)
	}
	return strconv.Itoa(p.Port)
}

// IsAccept / IsDeny convenience.
func (p *PortRule) IsAccept() bool { return acceptVerdicts[p.Action] }
func (p *PortRule) IsDeny() bool   { return denyVerdicts[p.Action] }
