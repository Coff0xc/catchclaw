package crossplatform_test

import (
	"maps"
	"slices"
	"testing"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
)

func TestPendingReceiptEvidenceUsesScopedHistory(t *testing.T) {
	f := testFixture()
	for _, id := range []string{"a-outcomes", "b-outcomes"} {
		f.records[id][0]["status"] = "pending"
	}
	f.load(t)
	initial := f.evaluate(t)
	pending(t, initial, "outcome_pending")
	if len(initial.PendingOutcomes) != 2 || len(initial.Outcomes) != 0 || initial.Counts.Outcomes != 0 || initial.Counts.BusinessEffects != 0 || initial.Counts.Unresolved != 2 {
		t.Fatalf("pending evidence altered terminal or effect counts: %+v", initial)
	}
	for i, outcome := range initial.PendingOutcomes {
		source := f.set.Required[i].OutcomeSourceID
		if outcome.Scope != f.set.Required[i].Scope || outcome.TransactionID != "tx-1" || outcome.AttemptID != "call-1" ||
			outcome.TaskID != "worker-17" || outcome.Status != "pending" || !outcome.At.Equal(when(3)) || !outcome.KnownAt.Equal(when(6)) ||
			len(outcome.EvidenceRefs) != 1 || !slices.ContainsFunc(initial.Citations, func(c cp.Citation) bool {
			return c.SourceID == source && c.ObservationRef == outcome.EvidenceRefs[0] && c.Sequence == 1 && c.Scope == outcome.Scope
		}) {
			t.Fatalf("unbound or wrong-clock pending receipt: %+v", outcome)
		}
	}
	final := maps.Clone(f.records["b-outcomes"][0])
	final["event_id"], final["observed_at"], final["status"] = "final", when(4), "settled"
	f.receive(t, "b-outcomes", when(12), "v2", []row{final})
	prior := f.evaluate(t)
	if len(prior.PendingOutcomes) != 2 || prior.PendingOutcomes[1].EvidenceRefs[0] != initial.PendingOutcomes[1].EvidenceRefs[0] {
		t.Fatal("late terminal changed historical pending evidence")
	}
	f.query.KnownAt = when(12)
	current := f.evaluate(t)
	if len(current.PendingOutcomes) != 1 || current.PendingOutcomes[0].Scope.Connector != "agent-a" ||
		len(current.Outcomes) != 1 || current.Outcomes[0].Scope.Connector != "agent-b" || current.Counts.BusinessEffects != 1 || current.Counts.Unresolved != 1 ||
		slices.ContainsFunc(current.Citations, func(c cp.Citation) bool { return c.ObservationRef == initial.PendingOutcomes[1].EvidenceRefs[0] }) {
		t.Fatal("terminal failed to supersede the correct scoped pending entry")
	}
	f.snapshot.Sources[2].Active = false
	withdrawn := f.evaluate(t)
	if len(withdrawn.PendingOutcomes) != 0 || slices.ContainsFunc(withdrawn.Citations, func(c cp.Citation) bool { return c.SourceID == "a-outcomes" }) {
		t.Fatal("inactive source exposed pending evidence")
	}
}

func TestPendingReceiptEvidenceWithholdsAmbiguity(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*fixture)
	}{
		{"mismatched target", func(f *fixture) { f.records["b-outcomes"][0]["object_ref"] = "different" }},
		{"contradictory same-time receipts", func(f *fixture) {
			other := maps.Clone(f.records["b-outcomes"][0])
			other["event_id"], other["amount_minor"] = "different-pending", 6000
			f.records["b-outcomes"] = append(f.records["b-outcomes"], other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testFixture()
			f.records["b-outcomes"][0]["status"] = "pending"
			tc.edit(f)
			f.load(t)
			report := f.evaluate(t)
			if report.Decision != "pending" || len(report.PendingOutcomes) != 0 || report.Counts.Outcomes != 1 || report.Counts.Unresolved != 1 ||
				slices.ContainsFunc(report.Citations, func(c cp.Citation) bool { return c.SourceID == "b-outcomes" }) {
				t.Fatal("ambiguous or unbound pending record contributed evidence")
			}
		})
	}
}
