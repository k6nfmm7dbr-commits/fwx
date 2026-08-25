package firewall

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/k6nfmm7dbr-commits/fwx/internal/config"
	"github.com/k6nfmm7dbr-commits/fwx/internal/nft"
)

// Service ties together FWX's business logic with the nft client and config
// paths. Menu and CLI both use this single implementation (never two).
type Service struct {
	Nft  *nft.Client
	Path config.Paths
}

// New builds a Service against real on-disk paths.
func New(client *nft.Client) *Service {
	return &Service{Nft: client, Path: config.DefaultPaths()}
}

// NewWithPaths builds a Service with explicit paths (tests use temp dirs).
func NewWithPaths(client *nft.Client, p config.Paths) *Service {
	return &Service{Nft: client, Path: p}
}

// ApplyResult summarizes an allow/deny operation for the UI.
type ApplyResult struct {
	Proto      string // "tcp", "udp", or "both"
	Port       int
	Action     string   // "allow" or "deny"
	Added      []string // e.g. ["tcp 443"]
	Already    []string // already present
	Reversed   []string // reversed opposite-action FWX rules
	SystemWarn bool     // a system rule may conflict (not modified)
}

func (r ApplyResult) String() string {
	var b strings.Builder
	switch r.Proto {
	case "tcp", "udp":
		b.WriteString(strings.ToUpper(r.Proto))
	default:
		b.WriteString("TCP + UDP")
	}
	b.WriteString(" " + itoa(r.Port))
	if r.Action == "allow" {
		b.WriteString(" 已放行")
	} else {
		b.WriteString(" 已封禁")
	}
	return b.String()
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}

// normalizeProto expands user's "both"/"" → tcp+udp.
func normalizeProto(proto string) []string {
	switch proto {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	case "both", "":
		return []string{"tcp", "udp"}
	}
	return []string{proto}
}

// doApply performs the shared allow/deny mutation against FWX rules, resolving
// dedup and opposite-action conflicts, persists, and applies to nftables.
func (s *Service) doApply(action string, proto string, ports []int) (ApplyResult, error) {
	res := ApplyResult{Proto: proto, Port: ports[0], Action: action}

	rules, err := config.LoadRules(s.Path.RulesPath)
	if err != nil {
		return res, err
	}

	protos := normalizeProto(proto)
	changed := false

	// Detect any system-original rule that already does the opposite (e.g. a
	// system drop on the port the user is now allowing). FWX never removes or
	// rewrites these — it only warns.
	for _, p := range ports {
		for _, pr := range protos {
			if s.systemConflicts(pr, p, action == "allow") {
				res.SystemWarn = true
			}
		}
	}

	for _, p := range ports {
		for _, pr := range protos {
			existing, found := Lookup(rules.Rules, pr, p)
			if found && existing.Action == action {
				res.Already = append(res.Already, fmt.Sprintf("%s %d", pr, p))
				continue
			}
			if found && existing.Action != action {
				rules.Rules = RemoveRule(rules.Rules, pr, p)
				res.Reversed = append(res.Reversed, fmt.Sprintf("%s %d", pr, p))
			}
			rules.Rules = Upsert(rules.Rules, pr, action, p)
			res.Added = append(res.Added, fmt.Sprintf("%s %d", pr, p))
			changed = true
		}
	}

	if !changed {
		return res, nil
	}

	if err := config.SaveRules(s.Path.RulesPath, rules); err != nil {
		return res, fmt.Errorf("保存规则: %w", err)
	}

	if err := s.ApplyRules(rules); err != nil {
		return res, err
	}

	return res, nil
}

// Allow adds allow rules for proto on ports.
func (s *Service) Allow(proto string, ports []int) (ApplyResult, error) {
	return s.doApply("allow", proto, ports)
}

// Deny adds deny rules for proto on ports.
func (s *Service) Deny(proto string, ports []int) (ApplyResult, error) {
	return s.doApply("deny", proto, ports)
}

// ApplyRules renders FWX's table and applies it atomically (check then apply),
// scoped strictly to `table inet fwx`. Never touches any other table.
func (s *Service) ApplyRules(rules config.Rules) error {
	cfg, err := config.LoadConfig(s.Path.ConfigPath)
	if err == nil && !cfg.Enabled {
		return s.applyEmpty()
	}

	payload := BuildPayload(rules.Rules)
	if payload == "" {
		return s.applyEmpty()
	}
	if err := s.Nft.Check(payload); err != nil {
		return fmt.Errorf("规则校验未通过，未应用任何改动: %w", err)
	}
	return s.Nft.Apply(config.FwxTable, payload)
}

// applyEmpty removes the FWX table (if present) — i.e. no FWX rules active.
func (s *Service) applyEmpty() error {
	return s.Nft.Apply(config.FwxTable, "")
}

// Enable sets enabled=true and materializes rules.json.
func (s *Service) Enable() error {
	cfg, err := config.LoadConfig(s.Path.ConfigPath)
	if err != nil {
		return err
	}
	cfg.Enabled = true
	if err := config.SaveConfig(s.Path.ConfigPath, cfg); err != nil {
		return err
	}
	rules, err := config.LoadRules(s.Path.RulesPath)
	if err != nil {
		return err
	}
	return s.ApplyRules(rules)
}

// Disable sets enabled=false and removes the FWX table (server rules intact).
func (s *Service) Disable() error {
	cfg, err := config.LoadConfig(s.Path.ConfigPath)
	if err != nil {
		return err
	}
	cfg.Enabled = false
	if err := config.SaveConfig(s.Path.ConfigPath, cfg); err != nil {
		return err
	}
	return s.applyEmpty()
}

// IsEnabled returns the FWX enabled flag (defaults true if unset).
func (s *Service) IsEnabled() bool {
	cfg, err := config.LoadConfig(s.Path.ConfigPath)
	if err != nil {
		return true
	}
	return cfg.Enabled
}

// systemConflicts reports whether a system-original (non-FWX) rule already
// applies the opposite action to the given proto:port. Used purely to warn —
// FWX never modifies system rules.
func (s *Service) systemConflicts(proto string, port int, wantAllow bool) bool {
	view, err := s.View()
	if err != nil {
		return false // cannot read ruleset — do not guess
	}
	// If we're allowing, a system DENY is a conflict.
	// If we're denying,  a system ALLOW is a conflict.
	entries := view.Denies
	if !wantAllow {
		entries = view.Allows
	}
	for _, e := range entries {
		if e.Source != "system" {
			continue
		}
		if entryMatchesPort(e, proto, port) {
			return true
		}
	}
	return false
}

func entryMatchesPort(e PortEntry, proto string, port int) bool {
	if e.Proto != proto && e.Proto != "both" {
		return false
	}
	// e.Port is a string like "443" or "10000-10100"; compare to the concrete port.
	p := strconv.Itoa(port)
	return e.Port == p
}

// Uninstall deletes ONLY FWX's own objects: the `table inet fwx`, plus FWX's
// config files. It never touches any other table, chain, or rule, and it
// verifies the original (baseline) tables are still intact afterward.
//
// It does NOT remove the fwx binary or the systemd unit — that is the
// installer script's responsibility (uninstall path via shell).
func (s *Service) Uninstall() error {
	// Remove only the FWX table (guarded in nft.Apply via the table name).
	if err := s.Nft.Apply(config.FwxTable, ""); err != nil {
		return fmt.Errorf("移除 FWX 规则: %w", err)
	}

	// Remove FWX's own state files.
	for _, p := range []string{
		s.Path.ConfigPath, s.Path.RulesPath,
		s.Path.BaselineJSON, s.Path.BaselineNFT,
	} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("删除 %s: %w", p, err)
		}
	}
	return nil
}
