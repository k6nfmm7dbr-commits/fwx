package firewall

import (
	"encoding/json"
	"strings"

	"github.com/k6nfmm7dbr-commits/fwx/internal/nft"
)

// missingBaselineTables returns the names of non-FWX tables present in the
// baseline but missing from the live ruleset. This is the integrity check that
// guarantees FWX never removed a server's original table.
func missingBaselineTables(baselineJSON, liveJSON string) ([]string, error) {
	baseTables, err := tableNames(baselineJSON)
	if err != nil {
		return nil, err
	}
	liveTables, err := tableNames(liveJSON)
	if err != nil {
		return nil, err
	}
	liveSet := map[string]bool{}
	for _, t := range liveTables {
		liveSet[t] = true
	}
	var missing []string
	for _, t := range baseTables {
		if t == "fwx" {
			continue // FWX's own table is allowed to come and go
		}
		if !liveSet[t] {
			missing = append(missing, t)
		}
	}
	return missing, nil
}

func tableNames(jsonDoc string) ([]string, error) {
	_, headers, err := nft.ParseRuleset(jsonDoc)
	if err != nil {
		return nil, err
	}
	var names []string
	seen := map[string]bool{}
	for _, h := range headers {
		if h.Table == nil {
			continue
		}
		key := h.Table.Family + " " + h.Table.Name
		if !seen[key] {
			seen[key] = true
			names = append(names, key)
		}
	}
	return names, nil
}

// BaselineContainsSystemRules is a helper used by tests/uninstall to confirm
// the baseline holds non-FWX tables (i.e. the server had pre-existing rules).
func HasSystemTables(baselineJSON string) (bool, error) {
	names, err := tableNames(baselineJSON)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if !strings.HasPrefix(n, "fwx") && n != "inet fwx" {
			return true, nil
		}
	}
	return false, nil
}

var _ = json.Marshal
