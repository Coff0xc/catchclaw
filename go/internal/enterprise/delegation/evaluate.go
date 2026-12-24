package delegation

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Evaluate reads one bounded document. Only facts visible at both cutoffs
// participate in joins, conflict detection and the returned evidence list.
func Evaluate(raw []byte) (Report, error) {
	var d Document
	if err := ingest.DecodeDocument(raw, &d); err != nil {
		return Report{}, err
	}
	return evaluateDocument(d)
}

func evaluateDocument(d Document) (Report, error) {
	x, err := newIndex(d)
	if err != nil {
		return Report{}, err
	}
	out := Report{Schema: ReportSchema, DataClass: d.DataClass, Scope: d.Scope, At: x.doc.At, KnownAt: x.doc.KnownAt, Sources: x.doc.Sources,
		Findings: []Finding{}, Evidence: x.citationsInOrder()}
	rows := make([]*assessment, 0, len(x.callIDs))
	for _, id := range slices.Sorted(maps.Keys(x.callIDs)) {
		a, err := x.check(id)
		if err != nil {
			return Report{}, err
		}
		rows = append(rows, a)
	}
	markRepeats(rows)
	for _, a := range rows {
		a.finish(&out.Summary)
		out.Findings = append(out.Findings, a.Finding)
	}
	return out, nil
}

type assessment struct {
	Finding
	gap             bool
	risk            bool
	firstEffect     time.Time
	lastEffect      time.Time
	firstCallRef    string
	firstReceiptRef string
}

func (x *index) check(id string) (*assessment, error) {
	key, err := evidence.HashValue(struct {
		Scope  Scope
		CallID string
	}{x.doc.Scope, id})
	if err != nil {
		return nil, err
	}
	a := &assessment{Finding: Finding{ID: key, CallID: id, Chain: []string{}, GrantIDs: []string{}, ReceiptIDs: []string{},
		EvidenceRefs: []string{}, Effect: "unconfirmed", Transfer: "unconfirmed"}}
	c, ok := inspect(x, a, "call", x.calls[id])
	if ok {
		a.firstCallRef = slices.Min(x.calls[id].refs)
		a.At, a.TaskID, a.OperationID, a.Delegate, a.Permission = c.At, c.TaskID, c.OperationID, c.Actor, c.Permission
		if !c.Binding.valid() || !c.Permission.valid() {
			a.missing("call_binding_incomplete")
			ok = false
		}
	}
	x.business(a, c, ok)
	x.movement(a, c, ok)
	if ok {
		x.authority(a, c)
	}
	return a, nil
}

func inspect[T any](x *index, a *assessment, kind string, f *fact[T]) (T, bool) {
	var empty T
	if f == nil {
		a.missing(kind + "_missing")
		return empty, false
	}
	a.EvidenceRefs = append(a.EvidenceRefs, f.refs...)
	if f.issue == "conflict" || slices.ContainsFunc(f.refs, func(ref string) bool { return x.conflicts[ref] }) {
		a.missing(kind + "_conflict")
		return empty, false
	}
	if f.issue != "" {
		a.missing(kind + "_" + f.issue)
		return empty, false
	}
	return f.value, true
}

func (a *assessment) missing(code string) {
	a.gap = true
	a.ReasonCodes = append(a.ReasonCodes, code)
}

func (a *assessment) violation(code string) {
	a.risk = true
	a.ReasonCodes = append(a.ReasonCodes, code)
}

// The first independent effect establishes the operation. Subsequent attempts
// may repeat freely, but a second distinct completion requires investigation.
func markRepeats(rows []*assessment) {
	ordered := slices.Clone(rows)
	slices.SortFunc(ordered, func(a, b *assessment) int {
		return cmp.Or(a.firstEffect.Compare(b.firstEffect), cmp.Compare(a.CallID, b.CallID))
	})
	type operation struct{ task, id string }
	prior := map[operation]*assessment{}
	for _, a := range ordered {
		if a.Effect != "completed" {
			continue
		}
		k := operation{a.TaskID, a.OperationID}
		if first := prior[k]; first != nil {
			a.violation("repeated_business_effect")
			a.EvidenceRefs = append(a.EvidenceRefs, first.firstCallRef, first.firstReceiptRef)
			if first.Permission != a.Permission {
				a.violation("operation_rebound")
			}
		} else {
			prior[k] = a
		}
		if len(a.ReceiptIDs) > 1 {
			a.violation("multiple_effects_for_call")
		}
	}
}

func (a *assessment) finish(s *Summary) {
	s.Total++
	switch {
	case a.risk:
		a.Decision = "confirmed_risk"
		s.Confirmed++
	case a.gap:
		a.Decision = "needs_evidence"
		s.Pending++
	default:
		a.Decision = "expected"
		a.ReasonCodes = []string{"delegation_and_result_verified"}
		s.Expected++
	}
	switch a.Effect {
	case "completed":
		s.Completed++
		s.Effects += len(a.ReceiptIDs)
	case "denied":
		s.Denied++
	}
	if a.Transfer == "delivered" {
		s.Delivered++
	}
	slices.Sort(a.ReasonCodes)
	a.ReasonCodes = slices.Compact(a.ReasonCodes)
	slices.Sort(a.EvidenceRefs)
	a.EvidenceRefs = slices.Compact(a.EvidenceRefs)
}
