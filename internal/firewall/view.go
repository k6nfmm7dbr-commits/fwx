package firewall

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/k6nfmm7dbr-commits/fwx/internal/nft"
)

// PortView is the assembled "view ports" result: allows and denies (both
// system-original and FWX), plus rules that could not be simplified.
type PortView struct {
	Allows  []PortEntry
	Denies  []PortEntry
	Complex []PortEntry
}

// PortEntry is one displayed row.
type PortEntry struct {
	Proto  string // "tcp", "udp", "both" (merged), or "" for complex
	Port   string // "443" or "10000-10100"
	Source string // "系统原有" or "FWX"
	Raw    string // original text (complex only)
}

// View reads the live ruleset and classifies port rules. It merges adjacent
// tcp+udp entries into "TCP + UDP" rows for display.
func (s *Service) View() (PortView, error) {
	raw, err := s.Nft.ListRulesetJSON()
	if err != nil {
		return PortView{}, err
	}
	return s.viewFromJSON(raw)
}

// viewFromJSON parses JSON ruleset into a PortView.
func (s *Service) viewFromJSON(raw string) (PortView, error) {
	_, headers, err := nft.ParseRuleset(raw)
	if err != nil {
		return PortView{}, fmt.Errorf("解析 ruleset JSON: %w", err)
	}

	var view PortView
	for _, h := range headers {
		if h.Rule == nil {
			continue
		}
		rule := h.Rule
		pr := nft.ParseRule(rule.Expr, rule.Comment)
		if pr == nil {
			continue
		}
		if pr.Action == "complex" {
			view.Complex = append(view.Complex, PortEntry{
				Source: pr.Source,
				Raw:    pr.Raw,
			})
			continue
		}
		entry := PortEntry{
			Proto:  pr.Proto,
			Port:   pr.PortString(),
			Source: pr.Source,
		}
		if pr.IsAccept() {
			view.Allows = append(view.Allows, entry)
		} else if pr.IsDeny() {
			view.Denies = append(view.Denies, entry)
		} else {
			view.Complex = append(view.Complex, PortEntry{Source: pr.Source, Raw: pr.Raw})
		}
	}

	mergeBoth(&view.Allows)
	mergeBoth(&view.Denies)
	dedupEntries(&view.Allows)
	dedupEntries(&view.Denies)
	dedupComplex(&view.Complex)
	return view, nil
}

// dedupComplex collapses identical complex-rule descriptions.
func dedupComplex(entries *[]PortEntry) {
	seen := map[string]bool{}
	var out []PortEntry
	for _, e := range *entries {
		key := e.Source + "|" + e.Raw
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	*entries = out
}

// dedupEntries collapses identical (proto+port+source) rows — the same port may
// be opened by rules in several tables/chains; the user only needs one row.
func dedupEntries(entries *[]PortEntry) {
	seen := map[string]bool{}
	var out []PortEntry
	for _, e := range *entries {
		key := e.Proto + "|" + e.Port + "|" + e.Source
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	*entries = out
}

// mergeBoth collapses identical tcp & udp entries on the same port+source into
// a single "both" row. Only merges fully-identical pairs (same source).
func mergeBoth(entries *[]PortEntry) {
	byKey := map[string]int{} // "port|source" -> index with proto both
	var out []PortEntry
	used := make([]bool, len(*entries))

	for i := range *entries {
		if used[i] {
			continue
		}
		a := (*entries)[i]
		if a.Proto != "tcp" && a.Proto != "udp" {
			out = append(out, a)
			used[i] = true
			continue
		}
		other := "udp"
		if a.Proto == "udp" {
			other = "tcp"
		}
		// find matching counterpart
		found := -1
		for j := i + 1; j < len(*entries); j++ {
			if used[j] {
				continue
			}
			b := (*entries)[j]
			if b.Proto == other && b.Port == a.Port && b.Source == a.Source {
				found = j
				break
			}
		}
		if found >= 0 {
			out = append(out, PortEntry{Proto: "both", Port: a.Port, Source: a.Source})
			used[i] = true
			used[found] = true
		} else {
			out = append(out, a)
			used[i] = true
		}
		_ = byKey
	}
	*entries = out
	// stable sort: source system first, then proto, then port
	sort.SliceStable(*entries, func(i, j int) bool {
		return portLess((*entries)[i], (*entries)[j])
	})
}

func portLess(a, b PortEntry) bool {
	if a.Source != b.Source {
		return a.Source == "系统原有"
	}
	if a.Proto != b.Proto {
		return protoRank(a.Proto) < protoRank(b.Proto)
	}
	return a.Port < b.Port
}

func protoRank(p string) int {
	switch p {
	case "tcp":
		return 0
	case "udp":
		return 1
	case "both":
		return 2
	}
	return 3
}

// SourceLabel maps "system"/"fwx" to display strings.
func SourceLabel(src string) string {
	if src == "fwx" || src == "FWX" {
		return "FWX"
	}
	return "系统原有"
}

// UnmarshalJSON unused helper kept minimal.
var _ = json.Unmarshal
