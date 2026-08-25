// Package config manages FWX's own persistent state under /etc/fwx.
//
// Three distinct concepts live here and must never be conflated:
//
//   - baseline.{nft,json}: the nftables ruleset snapshot taken before FWX was
//     first installed. Read-only reference used to tell "system original"
//     rules apart from "FWX" rules. Never applied back to the system.
//   - rules.json: the authoritative record of rules created by FWX itself
//     (allow/deny). Used to persist and restore FWX's own rules.
//   - config.json: FWX status (enabled/disabled), version, init time.
//
// FWX only ever manages the rules in rules.json — never the baseline, and
// never any rule the server had before FWX existed.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// Dir is FWX's state directory.
	Dir = "/etc/fwx"
	// FwxTable is the single nftables table FWX owns: `table inet fwx`.
	FwxTable = "fwx"
)

// Paths holds the on-disk locations FWX uses. Kept as a struct so tests can
// point every file at a temp directory.
type Paths struct {
	ConfigPath   string
	RulesPath    string
	BaselineNFT  string
	BaselineJSON string
}

// DefaultPaths returns the production paths under /etc/fwx.
func DefaultPaths() Paths {
	return Paths{
		ConfigPath:   filepath.Join(Dir, "config.json"),
		RulesPath:    filepath.Join(Dir, "rules.json"),
		BaselineNFT:  filepath.Join(Dir, "baseline.nft"),
		BaselineJSON: filepath.Join(Dir, "baseline.json"),
	}
}

// Rule is a single allow/deny decision made by FWX.
type Rule struct {
	Proto  string `json:"proto"`  // "tcp", "udp", or "both"
	Port   int    `json:"port"`   // 1..65535
	Action string `json:"action"` // "allow" or "deny"
}

// Rules is the on-disk record of FWX-managed rules.
type Rules struct {
	Rules []Rule `json:"rules"`
}

// Config is FWX status metadata.
type Config struct {
	Enabled  bool   `json:"enabled"`
	Version  string `json:"version"`
	InitTime string `json:"init_time"`
}

// Expand returns the concrete (proto,port) pairs for a rule. "both" expands
// into "tcp"+"udp"; order is stable (tcp before udp).
func (r Rule) Expand() []Rule {
	if r.Proto == "both" {
		return []Rule{{Proto: "tcp", Port: r.Port, Action: r.Action},
			{Proto: "udp", Port: r.Port, Action: r.Action}}
	}
	return []Rule{r}
}

// LoadRules reads rules.json. A missing file yields an empty, valid Rules.
func LoadRules(path string) (Rules, error) {
	var r Rules
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return r, nil
		}
		return r, fmt.Errorf("读取规则文件: %w", err)
	}
	if len(data) == 0 {
		return r, nil
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("解析 %s: %w", path, err)
	}
	return r, nil
}

// SaveRules atomically writes rules.json (0600).
func SaveRules(path string, r Rules) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化规则: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

// LoadConfig reads config.json; missing file returns default (enabled).
func LoadConfig(path string) (Config, error) {
	c := Config{Enabled: true}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, fmt.Errorf("读取配置: %w", err)
	}
	if len(data) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("解析 %s: %w", path, err)
	}
	return c, nil
}

// SaveConfig atomically writes config.json (0600).
func SaveConfig(path string, c Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置: %w", err)
	}
	return writeFileAtomic(path, data, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("创建目录 %s: %w", dir, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("写入临时文件: %w", err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("设置权限: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("原子替换 %s: %w", path, err)
	}
	return nil
}

// NewConfig builds a fresh Config stamped now.
func NewConfig(version string) Config {
	return Config{Enabled: true, Version: version, InitTime: time.Now().Format(time.RFC3339)}
}
