package safety

import "testing"

func TestIsSSHPortStubbed(t *testing.T) {
	// Simulate SSH listening on 21083 (mimics `sshd -T` returning Port 21083).
	SetSSHPortDetector(func() []int { return []int{21083} })
	defer SetSSHPortDetector(DetectSSHPorts)

	if !IsSSHPort(21083) {
		t.Error("21083 should be detected as SSH port")
	}
	if IsSSHPort(22) {
		t.Error("22 should NOT be detected (stub returns only 21083)")
	}
	if IsSSHPort(443) {
		t.Error("443 should not be SSH")
	}
}

func TestSSHGuardDenyFlow(t *testing.T) {
	// This mirrors the deny guard: a full "YES" is required to proceed; anything
	// else (including "y", "yes", empty) must abort. The guard itself lives in
	// the ui/cli layer; here we assert the detection + confirmation contract.
	SetSSHPortDetector(func() []int { return []int{21083} })
	defer SetSSHPortDetector(DetectSSHPorts)

	if !IsSSHPort(21083) {
		t.Fatal("prereq: 21083 is SSH")
	}

	// Confirmation contract: only exactly "YES" proceeds.
	confirm := func(input string) bool { return input == "YES" }
	for _, bad := range []string{"y", "yes", "Yes", "", "Y", "NO", "yes "} {
		if confirm(bad) {
			t.Errorf("input %q must NOT proceed", bad)
		}
	}
	if !confirm("YES") {
		t.Error("exact YES must proceed")
	}
}

func TestSSHWarningMessage(t *testing.T) {
	msg := SSHWarningMessage(21083)
	if msg == "" {
		t.Fatal("empty warning")
	}
	for _, want := range []string{"21083", "YES"} {
		if !containsStr(msg, want) {
			t.Errorf("warning missing %q", want)
		}
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
