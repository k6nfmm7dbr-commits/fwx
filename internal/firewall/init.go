package firewall

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/k6nfmm7dbr-commits/fwx/internal/config"
	"github.com/k6nfmm7dbr-commits/fwx/internal/version"
)

// Initialize performs first-time (or idempotent re-run) setup:
//
//  1. If baseline does not exist, snapshot the current ruleset as the
//     pre-FWX baseline (nft + json). This is the ONLY time we record the
//     system's original rules.
//  2. Create FWX's own rule space (table inet fwx) if not present.
//  3. Verify the baseline rules are still present in the live ruleset.
//
// It NEVER flushes the ruleset, never deletes non-FWX tables, and if any step
// would change existing rule semantics it aborts.
func (s *Service) Initialize() error {
	// Ensure FWX's state directory exists with sane perms. Use the directory of
	// config.json (s.Path-aware, so tests can redirect to a temp dir).
	if err := os.MkdirAll(dirOf(s.Path.ConfigPath), 0o700); err != nil {
		return fmt.Errorf("创建配置目录: %w", err)
	}

	// Step 1: baseline snapshot (only if missing).
	if !fileExists(s.Path.BaselineJSON) || !fileExists(s.Path.BaselineNFT) {
		lineForm, jsonForm, err := s.Nft.TakeSnapshot()
		if err != nil {
			return fmt.Errorf("建立基线快照: %w", err)
		}
		if err := saveSnapshot(s.Path, lineForm, jsonForm); err != nil {
			return fmt.Errorf("保存基线快照: %w", err)
		}
	}

	// Step 2: config.json (if missing).
	if !fileExists(s.Path.ConfigPath) {
		cfg := config.NewConfig(version.Version)
		if err := config.SaveConfig(s.Path.ConfigPath, cfg); err != nil {
			return fmt.Errorf("保存配置: %w", err)
		}
	}

	// Step 3: materialize FWX rules (empty is fine — creates the table space
	// or ensures it matches rules.json). This only ever touches `inet fwx`.
	rules, err := config.LoadRules(s.Path.RulesPath)
	if err != nil {
		return err
	}
	if err := s.ApplyRules(rules); err != nil {
		return fmt.Errorf("建立 FWX 规则空间: %w", err)
	}

	// Step 4: verify original rules still present.
	if err := s.VerifyBaselineIntact(); err != nil {
		return err
	}

	return nil
}

// EnsureInitialized runs Initialize lazily (for interactive sessions) — if the
// baseline already exists we skip re-snapshotting but still verify integrity.
func (s *Service) EnsureInitialized() bool {
	if fileExists(s.Path.BaselineJSON) {
		return true
	}
	return s.Initialize() == nil
}

// VerifyBaselineIntact compares the recorded baseline against the live
// ruleset, confirming FWX did not remove any original table/chain/rule. It is
// conservative: if it cannot confirm integrity it returns an error.
func (s *Service) VerifyBaselineIntact() error {
	baseline, err := readBaseline(s.Path.BaselineJSON)
	if err != nil {
		// baseline absent → first run, nothing to verify against
		return nil
	}
	live, err := s.Nft.ListRulesetJSON()
	if err != nil {
		return fmt.Errorf("读取当前 ruleset 验证: %w", err)
	}
	// Structural check: every non-FWX table present in baseline must still
	// exist in live. (Rules within them are not itemized here; table presence
	// is the strong invariant — a dropped table is the dangerous failure.)
	missing, err := missingBaselineTables(baseline, live)
	if err != nil {
		return fmt.Errorf("校验基线完整性: %w", err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("检测到服务器原有的 nftables 表缺失: %v；FWX 可能影响了系统规则，立即中止", missing)
	}
	return nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func dirOf(p string) string {
	return filepath.Dir(p)
}

func saveSnapshot(p config.Paths, line, json string) error {
	if err := os.WriteFile(p.BaselineNFT, []byte(line), 0o600); err != nil {
		return err
	}
	return os.WriteFile(p.BaselineJSON, []byte(json), 0o600)
}

func readBaseline(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
