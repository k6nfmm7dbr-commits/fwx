package nft

import (
	"encoding/json"
	"testing"
)

func TestParseRuleSimpleAccept(t *testing.T) {
	expr := []json.RawMessage{TcpDportMatch(443), AcceptVerdict()}
	pr := ParseRule(expr, "")
	if pr == nil {
		t.Fatal("ParseRule returned nil for simple accept")
	}
	if pr.Proto != "tcp" || pr.Port != 443 || !pr.IsAccept() {
		t.Errorf("got %+v", pr)
	}
	if pr.Source != "system" {
		t.Errorf("source should be system, got %s", pr.Source)
	}
}

func TestParseRuleSimpleDrop(t *testing.T) {
	expr := []json.RawMessage{TcpDportMatch(3306), DropVerdict()}
	pr := ParseRule(expr, "")
	if pr == nil || !pr.IsDeny() || pr.Port != 3306 {
		t.Fatalf("got %+v", pr)
	}
}

func TestParseRuleFwxComment(t *testing.T) {
	expr := []json.RawMessage{TcpDportMatch(443), AcceptVerdict()}
	pr := ParseRule(expr, "fwx:allow:tcp:443")
	if pr == nil || pr.Source != "fwx" {
		t.Fatalf("expected fwx source, got %+v", pr)
	}
}

func TestParseRuleComplexConditions(t *testing.T) {
	// interface condition (iifname "lo") → must NOT be simplified to a port open
	expr := []json.RawMessage{IifMatch("lo"), TcpDportMatch(8080), AcceptVerdict()}
	pr := ParseRule(expr, "")
	if pr == nil {
		t.Fatal("nil")
	}
	if pr.Action != "complex" {
		t.Errorf("interface condition should be complex, got %+v", pr)
	}

	// source IP condition
	expr2 := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "ip", "field": "saddr"},
				},
				"right": "1.2.3.4",
			},
		}),
		TcpDportMatch(443), AcceptVerdict(),
	}
	pr2 := ParseRule(expr2, "")
	if pr2 == nil || pr2.Action != "complex" {
		t.Errorf("source IP condition should be complex, got %+v", pr2)
	}
}

func TestParseRuleCtState(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"ct": map[string]interface{}{"key": "state"},
		}),
		TcpDportMatch(443), AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("ct state should be complex, got %+v", pr)
	}
}

func TestParseRuleJump(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"jump": map[string]interface{}{"target": "other-chain"},
		}),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("jump should be complex, got %+v", pr)
	}
}

func TestParseRuleRange(t *testing.T) {
	// a dport range should be parsed as a range (still reliably shown)
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "tcp", "field": "dport"},
				},
				"right": map[string]interface{}{"range": []int{10000, 10100}},
			},
		}),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil {
		t.Fatal("nil")
	}
	if pr.Port != 10000 || pr.PortHi != 10100 {
		t.Errorf("range not parsed: %+v", pr)
	}
	if pr.PortString() != "10000-10100" {
		t.Errorf("PortString = %q", pr.PortString())
	}
}

// TestParseRuleBareIntRight verifies the REAL nftables JSON format where the
// match right-hand side is a bare integer (e.g. "right": 23252), NOT wrapped in
// {"set":[...]}. This was a real bug found during on-device testing.
func TestParseRuleBareIntRight(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "tcp", "field": "dport"},
				},
				"right": 23252,
			},
		}),
		Expr(map[string]interface{}{"counter": map[string]interface{}{"packets": 100, "bytes": 9837553}}),
		Expr(map[string]interface{}{"xt": map[string]interface{}{"type": "target", "name": "DNAT"}}),
	}
	pr := ParseRule(expr, "")
	if pr == nil {
		t.Fatal("nil")
	}
	// the dport match is a bare int = 23252; the xt target makes the whole
	// thing a NAT rule, not a plain allow — ParseRule should treat it as
	// complex (because of the xt target), NOT misreport a port open.
	if pr.Action != "complex" {
		t.Errorf("xt/DNAT rule must be complex, got %+v", pr)
	}
}

// TestParseRuleBareIntRightSimple verifies a bare-int right dport with an
// accept verdict parses as a simple allow (no xt target).
func TestParseRuleBareIntRightSimple(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "tcp", "field": "dport"},
				},
				"right": 22,
			},
		}),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil {
		t.Fatal("nil")
	}
	if pr.Port != 22 || !pr.IsAccept() || pr.Proto != "tcp" {
		t.Errorf("bare-int dport 22 accept should parse simple, got %+v", pr)
	}
}

func TestIsFwxComment(t *testing.T) {
	if !IsFwxComment("fwx:allow:tcp:443") {
		t.Error("should be fwx")
	}
	if IsFwxComment("some other comment") {
		t.Error("should not be fwx")
	}
	if IsFwxComment("") {
		t.Error("empty should not be fwx")
	}
}

func TestParseRuleSetLookup(t *testing.T) {
	// a lookup into a named set must be complex (not "port open")
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"lookup": map[string]interface{}{"set": "allowed-ports", "family": "inet"},
		}),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("set lookup should be complex, got %+v", pr)
	}
}

func TestParseRuleVerdictMap(t *testing.T) {
	// a verdict map / map expression is complex
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"map": map[string]interface{}{"key": "tcp dport", "data": "verdict"},
		}),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("verdict map should be complex, got %+v", pr)
	}
}

func TestParseRuleMeter(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"meter": map[string]interface{}{"name": "ratelimit"},
		}),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("meter should be complex, got %+v", pr)
	}
}

func TestParseRuleSaddr(t *testing.T) {
	// source IP condition must be complex
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "ip", "field": "saddr"},
				},
				"right": "10.0.0.0/8",
			},
		}),
		TcpDportMatch(443),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("saddr condition should be complex, got %+v", pr)
	}
}

func TestParseRuleSctpUnsupported(t *testing.T) {
	expr := []json.RawMessage{
		Expr(map[string]interface{}{
			"match": map[string]interface{}{
				"op": "==",
				"left": map[string]interface{}{
					"payload": map[string]interface{}{"protocol": "sctp", "field": "dport"},
				},
				"right": map[string]interface{}{"set": []int{99}},
			},
		}),
		AcceptVerdict(),
	}
	pr := ParseRule(expr, "")
	if pr == nil || pr.Action != "complex" {
		t.Errorf("sctp should be treated as unsupported/complex, got %+v", pr)
	}
}
