package crossplatform_test

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"testing"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func linked(t *testing.T, r cp.Report) {
	t.Helper()
	if !r.Complete || r.Decision != "linked" || len(r.Reasons) != 0 || len(r.Missing) != 0 {
		t.Fatalf("unexpected pending result: %v (%+v)", r.Reasons, r.Counts)
	}
}

func pending(t *testing.T, r cp.Report, reason string) {
	t.Helper()
	if r.Complete || r.Decision != "pending" || !slices.Contains(r.Reasons, reason) {
		t.Fatalf("expected %q, got %s %v", reason, r.Decision, r.Reasons)
	}
}

func TestTwoIndependentPlatforms(t *testing.T) {
	f := testFixture()
	f.load(t)
	if err := cp.ValidateMappings(f.policy, f.set); err != nil {
		t.Fatal(err)
	}
	original := f.evaluate(t)
	linked(t, original)
	want := cp.Counts{Platforms: 2, Tasks: 4, Delegations: 2, Calls: 2, SuccessfulCalls: 2, Outcomes: 2, BusinessEffects: 2}
	if original.Counts != want || len(original.Coverage) != 6 || len(original.Mappings) != 2 || len(original.Citations) != 8 {
		t.Fatalf("unexpected coverage or counts: %+v, refs=%d", original.Counts, len(original.Citations))
	}
	for i, endpoint := range f.set.Required {
		a, b := original.Attempts[i], original.Outcomes[i]
		if a.Scope != endpoint.Scope || b.Scope != a.Scope || a.AttemptID != b.AttemptID || b.TransactionID != "tx-1" ||
			a.TaskID != "worker-17" || original.Delegations[i].ParentTaskID != "native-17" {
			t.Fatal("crossed a namespace or lost a delegation")
		}
		for _, v := range []cp.Evidence{a.Evidence, b.Evidence, original.Delegations[i].Evidence} {
			if len(v.EvidenceRefs) != 1 || !slices.ContainsFunc(original.Citations, func(c cp.Citation) bool {
				return c.Scope == endpoint.Scope && c.ObservationRef == v.EvidenceRefs[0] && c.Sequence == 1 && c.KnownAt.Equal(when(6)) && c.At.Equal(v.At)
			}) {
				t.Fatal("untraceable evidence")
			}
		}
	}
	slices.Reverse(f.set.Required)
	slices.Reverse(f.set.Mappings)
	slices.Reverse(f.policy.Sources)
	slices.Reverse(f.snapshot.Sources)
	slices.Reverse(f.snapshot.Batches)
	for _, b := range f.snapshot.Batches {
		slices.Reverse(b.Batch.Observations)
	}
	before, _ := json.Marshal(f.snapshot)
	if again := f.evaluate(t); !reflect.DeepEqual(original, again) {
		t.Fatal("input order changed the report")
	}
	after, _ := json.Marshal(f.snapshot)
	if !slices.Equal(before, after) {
		t.Fatal("evaluation mutated receiver evidence")
	}
}

func TestNoBorrowingEvidence(t *testing.T) {
	f := testFixture()
	f.records["b-outcomes"] = []row{}
	f.load(t)
	r := f.evaluate(t)
	pending(t, r, "outcome_missing")
	if r.Counts.Calls != 2 || r.Counts.SuccessfulCalls != 2 || r.Counts.BusinessEffects != 1 || r.Counts.Unresolved != 1 ||
		r.Outcomes[0].Scope.Connector != "agent-a" {
		t.Fatalf("borrowed other connector's receipt: %+v", r.Counts)
	}
	// The export ended before both queries, but was first received at 10:12.
	f.receive(t, "b-outcomes", when(12), "v2", f.records["a-outcomes"])
	before := f.evaluate(t)
	pending(t, before, "outcome_missing")
	if !reflect.DeepEqual(before.Citations, r.Citations) || before.Counts != r.Counts || !reflect.DeepEqual(before.Coverage, r.Coverage) {
		t.Fatal("receipt from the future influenced the previous cut")
	}
	f.query.KnownAt = when(12)
	after := f.evaluate(t)
	linked(t, after)
	if !after.Outcomes[1].KnownAt.Equal(when(12)) || !after.Outcomes[1].At.Equal(when(3)) {
		t.Fatal("lost one of the clocks")
	}
	f.query.At = when(2)
	early := f.evaluate(t)
	pending(t, early, "outcome_missing")
	if early.Counts.Unresolved != 2 || len(early.Outcomes) != 0 {
		t.Fatal("business time ignored")
	}
}

func TestMappingCorrectionsAndWithdrawal(t *testing.T) {
	f := testFixture()
	f.load(t)
	rev := f.set.Mappings[1]
	f.set.Mappings = f.set.Mappings[:1:1]
	if err := cp.ValidateMappings(f.policy, f.set); err != nil {
		t.Fatal(err)
	}
	one := f.evaluate(t)
	pending(t, one, "mapping_missing")
	if len(one.Mappings) != 2 || len(one.Missing) != 1 || one.Counts.Platforms != 1 || one.Counts.Outcomes != 1 {
		t.Fatal("lost the required denominator")
	}
	rev.NativeTaskID = "wrong-native"
	f.set.Mappings = append(f.set.Mappings, rev)
	pending(t, f.evaluate(t), "mapped_task_missing")
	rev.NativeTaskID = "native-17"
	rev.Revision, rev.ProofRef, rev.KnownAt = 2, "corrected", when(12)
	f.set.Mappings = append(f.set.Mappings, rev, rev)
	pending(t, f.evaluate(t), "mapped_task_missing")
	f.query.KnownAt = when(12)
	current := f.evaluate(t)
	linked(t, current)
	if current.Mappings[1].Current.ProofRef != "corrected" {
		t.Fatal("correction not attributable")
	}
	rev.Revision, rev.ProofRef, rev.KnownAt, rev.Revoked = 3, "withdrawn", when(14), true
	f.set.Mappings = append(f.set.Mappings, rev)
	if err := cp.ValidateMappings(f.policy, f.set); err != nil {
		t.Fatal(err)
	}
	linked(t, f.evaluate(t))
	f.query.KnownAt = when(14)
	withdrawn := f.evaluate(t)
	pending(t, withdrawn, "mapping_revoked")
	if withdrawn.Counts.Platforms != 1 || withdrawn.Mappings[1].Current.Revision != 3 ||
		slices.ContainsFunc(withdrawn.Citations, func(c cp.Citation) bool { return c.Scope == rev.Endpoint.Scope }) {
		t.Fatal("withdrawn evidence was still used")
	}
}

func TestReplayRetainsIndependentFacts(t *testing.T) {
	f := testFixture()
	f.load(t)
	original := f.evaluate(t)
	f.receive(t, "b-outcomes", when(7), "v1", f.records["b-outcomes"])
	again := f.evaluate(t)
	linked(t, again)
	if !reflect.DeepEqual(original.Citations, again.Citations) || original.Counts != again.Counts {
		t.Fatal("redelivery changed counts")
	}
	newProof := maps.Clone(f.records["b-outcomes"][0])
	newProof["event_id"] = "independent-evidence"
	newTransaction := maps.Clone(newProof)
	newTransaction["event_id"], newTransaction["transaction_id"] = "another-event", "tx-2"
	f.receive(t, "b-outcomes", when(8), "v2", []row{newProof, newTransaction})
	r := f.evaluate(t)
	linked(t, r)
	if r.Counts.BusinessEffects != 3 || r.Counts.Calls != 2 || len(r.Outcomes[1].EvidenceRefs) != 2 ||
		len(r.Outcomes[2].EvidenceRefs) != 1 || len(r.Citations) != len(original.Citations)+2 {
		t.Fatal("fact/proof deduplication conflated independent evidence")
	}
	slices.Reverse(f.snapshot.Batches)
	if !reflect.DeepEqual(r, f.evaluate(t)) {
		t.Fatal("redelivery order changed earliest evidence")
	}
}

func TestToolCallWithIndependentBusinessOutcome(t *testing.T) {
	f := testFixture()
	f.policy.Sources[4].Schema = ingest.ToolCallsSchema
	f.policy.Sources[5].Schema = ingest.BusinessSchema
	f.records["b-calls"] = []row{{
		"task_id": "worker-17", "actor_ref": "worker", "deployment_id": "dep-worker", "resource": "order", "operation": "refund", "object_ref": "obj-1",
		"correlation_id": "join-1", "trace_id": "0123456789abcdef0123456789abcdef", "span_id": "0123456789abcdef",
		"gen_ai.operation.name": "execute_tool", "observed_at": when(2),
	}}
	f.records["b-outcomes"] = []row{{
		"event_id": "crm", "task_id": "worker-17", "actor_ref": "worker", "deployment_id": "dep-worker",
		"resource": "order", "operation": "refund", "object_ref": "obj-1", "correlation_id": "join-1", "observed_at": when(3), "outcome": "committed",
	}}
	f.load(t)
	r := f.evaluate(t)
	linked(t, r)
	if r.Counts.Calls != 2 || r.Counts.SuccessfulCalls != 1 || r.Counts.BusinessEffects != 2 ||
		r.Attempts[1].Status != "unknown" || r.Outcomes[1].Status != "committed" {
		t.Fatalf("assumed a successful tool response: %+v", r.Counts)
	}
	another := maps.Clone(f.records["b-calls"][0])
	another["span_id"] = "123456789abcdef0"
	f.receive(t, "b-calls", when(9), "v2", []row{another})
	ambiguous := f.evaluate(t)
	pending(t, ambiguous, "outcome_identity_missing")
	if ambiguous.Counts.Calls != 3 || ambiguous.Counts.BusinessEffects != 1 || ambiguous.Counts.Unresolved != 2 {
		t.Fatal("guessed a span")
	}
}
