package firewall

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/k6nfmm7dbr-commits/fwx/internal/config"
	"github.com/k6nfmm7dbr-commits/fwx/internal/nft"
)

func testService(t *testing.T, runner *nft.FakeRunner) *Service {
	t.Helper()
	dir := t.TempDir()
	p := config.Paths{
		ConfigPath:   filepath.Join(dir, "config.json"),
		RulesPath:    filepath.Join(dir, "rules.json"),
		BaselineNFT:  filepath.Join(dir, "baseline.nft"),
		BaselineJSON: filepath.Join(dir, "baseline.json"),
	}
	// write default enabled config
	_ = config.SaveConfig(p.ConfigPath, config.NewConfig("test"))
	client := &nft.Client{Runner: runner, Bin: "nft"}
	return NewWithPaths(client, p)
}

func TestBuildPayload(t *testing.T) {
	rules := []config.Rule{
		{Proto: "both", Port: 443, Action: "allow"},
		{Proto: "tcp", Port: 3306, Action: "deny"},
	}
	payload := BuildPayload(rules)
	if payload == "" {
		t.Fatal("empty payload")
	}
	// must contain the table and comments
	for _, want := range []string{"table inet fwx", "fwx:allow:tcp:443", "fwx:allow:udp:443", "fwx:deny:tcp:3306"} {
		if !contains(payload, want) {
			t.Errorf("payload missing %q:\n%s", want, payload)
		}
	}
}

func TestBuildPayloadEmpty(t *testing.T) {
	if BuildPayload(nil) != "" {
		t.Error("empty rules should yield empty payload")
	}
}

func TestAllowAddAndDedup(t *testing.T) {
	runner := nft.NewFakeRunner(nft.TableObj("inet", "filter"))
	svc := testService(t, runner)

	res, err := svc.Allow("both", []int{443})
	if err != nil {
		t.Fatalf("allow err: %v", err)
	}
	if len(res.Added) != 2 { // tcp + udp
		t.Errorf("expected 2 added, got %v", res.Added)
	}

	// second allow must not duplicate
	res2, err := svc.Allow("both", []int{443})
	if err != nil {
		t.Fatalf("allow err: %v", err)
	}
	if len(res2.Added) != 0 || len(res2.Already) != 2 {
		t.Errorf("dedup failed: added=%v already=%v", res2.Added, res2.Already)
	}

	// rules.json should have tcp+udp expanded (2 concrete rules)
	rules, _ := config.LoadRules(svc.Path.RulesPath)
	if len(rules.Rules) != 2 {
		t.Errorf("rules.json should have 2 rules (tcp+udp), got %d", len(rules.Rules))
	}
	// both should be allow 443
	for _, r := range rules.Rules {
		if r.Port != 443 || r.Action != "allow" {
			t.Errorf("unexpected rule: %+v", r)
		}
	}
}

func TestAllowDenyConflict(t *testing.T) {
	runner := nft.NewFakeRunner(nft.TableObj("inet", "filter"))
	svc := testService(t, runner)

	// deny tcp 3306
	_, err := svc.Deny("tcp", []int{3306})
	if err != nil {
		t.Fatal(err)
	}
	// now allow tcp 3306 — must reverse the deny (not keep both)
	res, err := svc.Allow("tcp", []int{3306})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reversed) != 1 {
		t.Errorf("expected 1 reversed, got %v", res.Reversed)
	}
	// final rules.json must contain only the allow
	rules, _ := config.LoadRules(svc.Path.RulesPath)
	if len(rules.Rules) != 1 || rules.Rules[0].Action != "allow" {
		t.Errorf("final state wrong: %+v", rules.Rules)
	}
}

func TestDenyAllowConflict(t *testing.T) {
	runner := nft.NewFakeRunner(nft.TableObj("inet", "filter"))
	svc := testService(t, runner)
	_, _ = svc.Allow("udp", []int{53})
	res, err := svc.Deny("udp", []int{53})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reversed) != 1 {
		t.Errorf("expected reversed, got %v", res.Reversed)
	}
	rules, _ := config.LoadRules(svc.Path.RulesPath)
	if len(rules.Rules) != 1 || rules.Rules[0].Action != "deny" {
		t.Errorf("final state wrong: %+v", rules.Rules)
	}
}

func TestExpandAllStable(t *testing.T) {
	rules := []config.Rule{
		{Proto: "both", Port: 443, Action: "allow"},
		{Proto: "tcp", Port: 443, Action: "allow"}, // dup of first's tcp
	}
	out := ExpandAll(rules)
	// should dedup: tcp 443, udp 443
	if len(out) != 2 {
		t.Errorf("expected 2, got %d: %+v", len(out), out)
	}
}

func TestViewSystemAndFwxRules(t *testing.T) {
	// system rules pre-exist (tcp 22 allow, tcp 80 allow, tcp 3306 drop)
	sysRule22 := nft.RuleObj("inet", "filter", "input", 1,
		[]json.RawMessage{nft.TcpDportMatch(22), nft.AcceptVerdict()}, "")
	sysRule80 := nft.RuleObj("inet", "filter", "input", 2,
		[]json.RawMessage{nft.TcpDportMatch(80), nft.AcceptVerdict()}, "")
	sysRule3306 := nft.RuleObj("inet", "filter", "input", 3,
		[]json.RawMessage{nft.TcpDportMatch(3306), nft.DropVerdict()}, "")

	runner := nft.NewFakeRunner(nft.TableObj("inet", "filter"), sysRule22, sysRule80, sysRule3306)
	svc := testService(t, runner)

	// add a FWX rule tcp 8443 allow
	_, err := svc.Allow("tcp", []int{8443})
	if err != nil {
		t.Fatal(err)
	}

	view, err := svc.View()
	if err != nil {
		t.Fatal(err)
	}

	// system allows: 22, 80
	if len(view.Allows) < 2 {
		t.Errorf("expected system allows, got %+v", view.Allows)
	}
	found := map[string]string{}
	for _, e := range view.Allows {
		found[e.Port+"/"+e.Proto] = e.Source
	}
	if found["22/tcp"] != "system" {
		t.Errorf("22 should be system, got %q", found["22/tcp"])
	}
	if found["8443/tcp"] != "fwx" {
		t.Errorf("8443 should be fwx, got %q", found["8443/tcp"])
	}
	if len(view.Denies) < 1 {
		t.Errorf("expected 3306 deny, got %+v", view.Denies)
	}
}

func TestLifecyclePreservesSystemRules(t *testing.T) {
	// This is the most important test: install/enable/disable/uninstall must
	// never remove non-FWX tables.
	sysTable := nft.TableObj("inet", "filter")
	runner := nft.NewFakeRunner(sysTable)
	svc := testService(t, runner)

	// install (initialize)
	if err := svc.Initialize(); err != nil {
		t.Fatalf("init err: %v", err)
	}
	// enable
	if err := svc.Enable(); err != nil {
		t.Fatal(err)
	}
	// add a rule
	if _, err := svc.Allow("tcp", []int{443}); err != nil {
		t.Fatal(err)
	}
	// disable
	if err := svc.Disable(); err != nil {
		t.Fatal(err)
	}

	// verify system table still present in live ruleset
	live, err := svc.Nft.ListRulesetJSON()
	if err != nil {
		t.Fatal(err)
	}
	_, headers, err := nft.ParseRuleset(live)
	if err != nil {
		t.Fatal(err)
	}
	foundFilter := false
	for _, h := range headers {
		if h.Table != nil && h.Table.Name == "filter" {
			foundFilter = true
		}
	}
	if !foundFilter {
		t.Error("system 'inet filter' table was removed — CRITICAL BUG")
	}

	// the fake runner must never have been asked to delete a non-FWX table
	for _, cmd := range runner.Commands() {
		if len(cmd) >= 4 && cmd[0] == "nft" && cmd[1] == "delete" && cmd[2] == "table" {
			if cmd[4] != "fwx" {
				t.Errorf("FWX attempted to delete non-FWX table: %v", cmd)
			}
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestSystemConflictWarns verifies that allowing a port that a system-original
// rule already denies sets SystemWarn (FWX warns but never modifies the
// system rule).
func TestSystemConflictWarns(t *testing.T) {
	// system rule: tcp 3306 drop (system original)
	sysDrop := nft.RuleObj("inet", "filter", "input", 1,
		[]json.RawMessage{nft.TcpDportMatch(3306), nft.DropVerdict()}, "")
	runner := nft.NewFakeRunner(nft.TableObj("inet", "filter"), sysDrop)
	svc := testService(t, runner)

	res, err := svc.Allow("tcp", []int{3306})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SystemWarn {
		t.Error("expected SystemWarn when allowing a system-denied port")
	}
	// the system drop must still be present (FWX didn't remove it)
	found := false
	for _, cmd := range runner.Commands() {
		if len(cmd) >= 4 && cmd[0] == "nft" && cmd[1] == "delete" && cmd[2] == "table" && cmd[4] == "filter" {
			found = true
		}
	}
	if found {
		t.Error("FWX attempted to delete the system 'filter' table")
	}
}
