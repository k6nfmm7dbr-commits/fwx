package nft

import "encoding/json"

// These types mirror the `nft -j list ruleset` JSON output schema (nftables
// libnftnl JSON). We only decode the subset FWX needs: metainfo, table, chain,
// rule, with feature-rich expression rendering delegated to the parser.

// Ruleset is the top-level `{"nftables": [...]}` document.
type Ruleset struct {
	Objects []json.RawMessage `json:"nftables"`
}

// ObjectHeader identifies the object type of a JSON blob.
type ObjectHeader struct {
	Metainfo *struct {
		Version     string `json:"version"`
		ReleaseName string `json:"release_name"`
		JSONSchema  int    `json:"json_schema_version"`
	} `json:"metainfo"`
	Table *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
		Handle int    `json:"handle"`
	} `json:"table"`
	Chain *struct {
		Family string `json:"family"`
		Table  string `json:"table"`
		Name   string `json:"name"`
		Type   string `json:"type"`
		Hook   string `json:"hook"`
		Prio   int    `json:"prio"`
		Policy string `json:"policy"`
	} `json:"chain"`
	Rule *struct {
		Family  string            `json:"family"`
		Table   string            `json:"table"`
		Chain   string            `json:"chain"`
		Handle  int               `json:"handle"`
		Expr    []json.RawMessage `json:"expr"`
		Comment string            `json:"comment"`
	} `json:"rule"`
	Set *struct {
		Family string `json:"family"`
		Table  string `json:"table"`
		Name   string `json:"name"`
		Type   string `json:"type"`
	} `json:"set"`
}

// ParseRuleset decodes the full `nft -j list ruleset` JSON.
func ParseRuleset(data string) (*Ruleset, []ObjectHeader, error) {
	var rs Ruleset
	if err := json.Unmarshal([]byte(data), &rs); err != nil {
		return nil, nil, err
	}
	headers := make([]ObjectHeader, 0, len(rs.Objects))
	for _, raw := range rs.Objects {
		var h ObjectHeader
		if err := json.Unmarshal(raw, &h); err != nil {
			continue // skip undecodable objects
		}
		headers = append(headers, h)
	}
	return &rs, headers, nil
}
