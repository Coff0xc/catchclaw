package delegation

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// Comparison preserves the current assessment alongside the earlier decision
// for changed calls. The effective instant is fixed. Only availability moves.
type Comparison struct {
	Report
	Changes []Change `json:"changes"`
}

type Change struct {
	ID            string   `json:"id"`
	PriorDecision string   `json:"prior_decision"`
	PriorEffect   string   `json:"prior_effect"`
	PriorTransfer string   `json:"prior_transfer"`
	PriorReasons  []string `json:"prior_reasons"`
}

// Compare evaluates the same source document at the operation cutoff and at
// the supplied knowledge horizon. Neither pass can see evidence from the future.
func Compare(raw []byte) (Comparison, error) {
	var doc Document
	if err := ingest.DecodeDocument(raw, &doc); err != nil {
		return Comparison{}, err
	}
	current, err := evaluateDocument(doc)
	if err != nil {
		return Comparison{}, err
	}
	out := Comparison{Report: current, Changes: []Change{}}
	if doc.At.Equal(doc.KnownAt) {
		return out, nil
	}
	doc.KnownAt = doc.At
	first, err := evaluateDocument(doc)
	if err != nil {
		return Comparison{}, err
	}
	previous := make(map[string]Finding, len(first.Findings))
	for _, f := range first.Findings {
		previous[f.ID] = f
	}
	for _, f := range current.Findings {
		p, exists := previous[f.ID]
		if exists && p.Decision == f.Decision && p.Effect == f.Effect && p.Transfer == f.Transfer && slices.Equal(p.ReasonCodes, f.ReasonCodes) {
			continue
		}
		out.Changes = append(out.Changes, Change{ID: f.ID, PriorDecision: p.Decision, PriorEffect: p.Effect, PriorTransfer: p.Transfer, PriorReasons: p.ReasonCodes})
	}
	return out, nil
}
