package toolchange

import (
	"slices"
	"strings"
)

// These are observations of past calls, never receipts for a proposed
// evidence request. Do not infer a business result from receiver evidence.
func (c Call) valid(d Deployment, v Input) bool {
	if c.Binding != d.Binding || !ids(c.ID, c.TaskID, c.EvidenceRef) || !stamps(c.At, c.KnownAt) ||
		c.At.After(v.At) || c.KnownAt.Before(c.At) || c.KnownAt.After(v.KnownAt) ||
		!d.Read.Covers(c.At, v.KnownAt) {
		return false
	}
	return c.DefinitionRef == d.Baseline.EvidenceRef && c.ToolRevision == d.Baseline.ToolRevision && !c.At.Before(d.Baseline.At) ||
		c.DefinitionRef == d.Candidate.EvidenceRef && c.ToolRevision == d.Candidate.ToolRevision && !c.At.Before(d.Candidate.At)
}

func (h CallSet) valid(d Deployment, v Input, seen seenIDs) bool {
	grant := d.Read
	if h.Binding != d.Binding || h.EvidenceRef != grant.CallSetRef || !add(seen.evidence, h.EvidenceRef) ||
		!ids(grant.CallerRef, grant.ReceiverRef) || grant.CallerRef == grant.ReceiverRef ||
		grant.CallerRef == grant.AuthorityRef || grant.ReceiverRef == grant.AuthorityRef ||
		h.Calls == nil || h.Receipts == nil || len(h.Calls) > MaxCalls || len(h.Receipts) > len(h.Calls) {
		return false
	}
	tasks := set{}
	for _, t := range d.Graph.Tasks {
		tasks[t.ID] = true
	}
	calls := map[string]Call{}
	for _, c := range h.Calls {
		if _, dup := calls[c.ID]; dup || !c.valid(d, v) || !tasks[c.TaskID] || c.SourceRef != grant.CallerRef || !add(seen.evidence, c.EvidenceRef) {
			return false
		}
		calls[c.ID] = c
	}
	receipts := set{}
	for _, r := range h.Receipts {
		c, ok := calls[r.ID]
		if !ok || !r.valid(d, v) || r.TaskID != c.TaskID || r.DefinitionRef != c.DefinitionRef || r.ToolRevision != c.ToolRevision ||
			r.SourceRef != grant.ReceiverRef || r.At.Before(c.At) || !add(receipts, r.ID) || !add(seen.evidence, r.EvidenceRef) {
			return false
		}
	}
	return true
}

func (h CallSet) observations(id string) []Observation {
	found := []Observation{}
	for _, c := range h.Calls {
		if c.TaskID != id {
			continue
		}
		entry := Observation{ID: c.ID, DefinitionRef: c.DefinitionRef, ToolRevision: c.ToolRevision, At: c.At, KnownAt: c.KnownAt, CallRef: c.EvidenceRef}
		for _, r := range h.Receipts {
			if r.ID == c.ID {
				entry.ReceiptRef = r.EvidenceRef
				entry.ReceiptAt = r.At
				entry.ReceiptKnownAt = r.KnownAt
			}
		}
		found = append(found, entry)
	}
	slices.SortFunc(found, func(a, b Observation) int { return strings.Compare(a.ID, b.ID) })
	return found
}
