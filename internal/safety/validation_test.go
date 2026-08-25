package safety

import "testing"

func TestParsePort(t *testing.T) {
	valid := map[string]int{"1": 1, "22": 22, "443": 443, "65535": 65535}
	for in, want := range valid {
		got, err := ParsePort(in)
		if err != nil || got != want {
			t.Errorf("ParsePort(%q) = %d, %v; want %d, nil", in, got, err, want)
		}
	}
}

func TestParsePortInvalid(t *testing.T) {
	invalid := []string{"0", "65536", "-1", "abc", "22abc", "", "  ", "443.5", "+443", "0x22"}
	for _, in := range invalid {
		if _, err := ParsePort(in); err == nil {
			t.Errorf("ParsePort(%q) should fail but didn't", in)
		}
	}
}

func TestParseRange(t *testing.T) {
	if a, b, err := ParseRange("10000-10100"); err != nil || a != 10000 || b != 10100 {
		t.Errorf("ParseRange(10000-10100) = %d,%d,%v", a, b, err)
	}
	// start > end must fail
	if _, _, err := ParseRange("2000-1000"); err == nil {
		t.Error("ParseRange(2000-1000) should fail")
	}
	if _, _, err := ParseRange("80-abc"); err == nil {
		t.Error("ParseRange(80-abc) should fail")
	}
}

func TestParsePortList(t *testing.T) {
	got, err := ParsePortList("80,443,8080,10000-10100")
	if err != nil {
		t.Fatalf("ParsePortList err: %v", err)
	}
	want := []int{80, 443, 8080, 10000, 10001, 10002, 10003}
	_ = want
	// verify dedup + range expansion + sorting
	if len(got) < 100 {
		t.Fatalf("expected >100 ports, got %d", len(got))
	}
	if got[0] != 80 || got[1] != 443 || got[2] != 8080 || got[3] != 10000 {
		t.Errorf("unexpected sorted ports: %v", got[:5])
	}
	if got[len(got)-1] != 10100 {
		t.Errorf("last port should be 10100, got %d", got[len(got)-1])
	}
}

func TestParsePortListDedup(t *testing.T) {
	got, err := ParsePortList("80,80,443,443")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(got) != 2 || got[0] != 80 || got[1] != 443 {
		t.Errorf("dedup failed: %v", got)
	}
}

func TestParsePortListInvalid(t *testing.T) {
	for _, in := range []string{",,,", "abc", "80,0", "80,65536", "1000-999", ""} {
		if _, err := ParsePortList(in); err == nil {
			t.Errorf("ParsePortList(%q) should fail", in)
		}
	}
}

func TestFormatPorts(t *testing.T) {
	got := FormatPorts([]int{80, 443, 8080, 10000, 10001, 10002})
	if got != "80, 443, 8080, 10000-10002" {
		t.Errorf("FormatPorts = %q", got)
	}
}

func TestExtractListenPort(t *testing.T) {
	cases := map[string]int{
		"LISTEN 0 128 0.0.0.0:21083 0.0.0.0:*": 21083,
		"LISTEN 0 128 [::]:22 [::]:*":          22,
		"LISTEN 0 128 *:2222 *:*":              2222,
	}
	for line, want := range cases {
		if got := extractListenPort(line); got != want {
			t.Errorf("extractListenPort(%q) = %d, want %d", line, got, want)
		}
	}
}
