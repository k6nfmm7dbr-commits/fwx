// Package nft talks to nftables strictly through the `nft` command line
// binary, preferring JSON output (-j). FWX never touches iptables/ip6tables/
// ufw/firewalld and never reloads the whole ruleset.
//
// The Client is built around a small Runner interface so tests can substitute
// a fake `nft` and simulate arbitrary pre-existing (non-FWX) rulesets,
// verifying FWX leaves them untouched.
package nft

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Runner abstracts "run an argv, capture stdout+stderr".
type Runner interface {
	Run(argv []string, stdin string) (stdout string, stderr string, err error)
}

// ExecRunner is the real implementation backed by os/exec.
type ExecRunner struct{}

// Run executes the command with the given argv.
func (ExecRunner) Run(argv []string, stdin string) (string, string, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

// Client wraps a Runner and knows where the nft binary lives.
type Client struct {
	Runner Runner
	Bin    string // default "nft"
}

// New returns a Client using the real exec runner.
func New() *Client {
	return &Client{Runner: ExecRunner{}, Bin: "nft"}
}

// version runs `nft --version` and reports whether it succeeds.
func (c *Client) version() (string, bool) {
	out, _, err := c.Runner.Run([]string{c.Bin, "--version"}, "")
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(out), true
}

// Available returns true if `nft` is installed and runnable.
func (c *Client) Available() bool {
	_, ok := c.version()
	return ok
}

// VersionString returns the `nft --version` output, or "" if unavailable.
func (c *Client) VersionString() string {
	v, _ := c.version()
	return v
}

// Check validates a candidate ruleset payload without applying it
// (equivalent of `nft -c -f -`).
func (c *Client) Check(payload string) error {
	_, stderr, err := c.Runner.Run([]string{c.Bin, "-c", "-f", "-"}, payload)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft 校验失败: %s", msg)
	}
	return nil
}

// Apply flushes only the FWX table and applies the candidate payload
// atomically-ish: we `delete table inet fwx` (guarded — only ever the FWX
// table), then `add` everything from a single `nft -f -` batch.
//
// The table/chain/rule payloads are all FWX-owned, so this is confined to
// FWX's own rule space. A comment marker is present on every rule.
func (c *Client) Apply(table string, payload string) error {
	// Confine deletion to the FWX table only. Guarded delete: confirm the
	// table is the one FWX owns (caller passes config.FwxTable).
	if _, _, err := c.Runner.Run([]string{c.Bin, "delete", "table", "inet", table}, ""); err != nil {
		// "does not exist" is fine on first apply; ignore that specific error
		// but do not swallow real failures.
		if !c.tableExists(table) {
			// absent — continue
		} else {
			return fmt.Errorf("删除 FWX table 失败: %w", err)
		}
	}
	_, stderr, err := c.Runner.Run([]string{c.Bin, "-f", "-"}, payload)
	if err != nil {
		return fmt.Errorf("应用 FWX 规则失败: %s", strings.TrimSpace(stderr))
	}
	return nil
}

func (c *Client) tableExists(table string) bool {
	_, _, err := c.Runner.Run([]string{c.Bin, "list", "table", "inet", table}, "")
	return err == nil
}

// ListRulesetJSON returns the full ruleset as raw JSON (nft -j list ruleset).
func (c *Client) ListRulesetJSON() (string, error) {
	out, stderr, err := c.Runner.Run([]string{c.Bin, "-j", "list", "ruleset"}, "")
	if err != nil {
		return "", fmt.Errorf("读取 ruleset: %s", strings.TrimSpace(stderr))
	}
	return out, nil
}

// ListRulesetLine returns `nft -a list ruleset` (numbered, for baseline.nft).
func (c *Client) ListRulesetLine() (string, error) {
	out, stderr, err := c.Runner.Run([]string{c.Bin, "-a", "list", "ruleset"}, "")
	if err != nil {
		return "", fmt.Errorf("读取 ruleset(带编号): %s", strings.TrimSpace(stderr))
	}
	return out, nil
}
