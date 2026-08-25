package nft

import (
	"encoding/json"
	"fmt"
	"os"
)

// Snapshot captures the pre-install nftables ruleset. Used ONLY for reading,
// comparison, and display — never re-applied (never `nft -f baseline.nft`).

// TakeSnapshot reads the current ruleset in two forms (numbered line form for
// baseline.nft, JSON for baseline.json) and returns both.
func (c *Client) TakeSnapshot() (lineForm string, jsonForm string, err error) {
	lineForm, err = c.ListRulesetLine()
	if err != nil {
		return "", "", fmt.Errorf("保存基线(行式): %w", err)
	}
	jsonForm, err = c.ListRulesetJSON()
	if err != nil {
		return "", "", fmt.Errorf("保存基线(JSON): %w", err)
	}
	return lineForm, jsonForm, nil
}

// SaveSnapshot writes baseline.nft and baseline.json (0600).
func SaveSnapshot(nftPath, jsonPath, lineForm, jsonForm string) error {
	if err := write0600(nftPath, []byte(lineForm)); err != nil {
		return err
	}
	return write0600(jsonPath, []byte(jsonForm))
}

func write0600(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// SnapshotJSON is the decoded baseline.json (just the raw document preserved).
// We keep the raw JSON bytes for fidelity; comparison is done by hash.
type SnapshotJSON struct {
	Raw json.RawMessage
}
