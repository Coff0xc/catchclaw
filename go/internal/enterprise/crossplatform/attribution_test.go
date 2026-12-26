package crossplatform_test

import (
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
)

func threePlatforms() *fixture {
	f := testFixture()
	m := f.set.Mappings[0]
	m.Endpoint.Scope.Connector = "agent-c"
	m.Endpoint.TaskSourceID, m.Endpoint.InvocationSourceID, m.Endpoint.OutcomeSourceID = "c-tasks", "c-calls", "c-outcomes"
	m.NativeTaskID, m.ProofRef = "客服-第17单", "work-order-c"
	f.set.Required = append(f.set.Required, m.Endpoint)
	f.set.Mappings = append(f.set.Mappings, m)
	for i, source := range f.policy.Sources[:3] {
		from := source.ID
		source.Scope = m.Endpoint.Scope
		source.ID = "c" + from[1:]
		f.policy.Sources = append(f.policy.Sources, source)
		state := f.snapshot.Sources[i]
		state.Scope, state.SourceID = source.Scope, source.ID
		f.snapshot.Sources = append(f.snapshot.Sources, state)
		for _, v := range f.records[from] {
			f.records[source.ID] = append(f.records[source.ID], maps.Clone(v))
		}
	}
	f.records["c-tasks"][0]["task_id"] = m.NativeTaskID
	f.records["c-tasks"][1]["parent_task_id"] = m.NativeTaskID
	return f
}

func TestExplicitRootsAndMoreThanTwoPlatforms(t *testing.T) {
	f := threePlatforms()
	f.load(t)
	r := f.evaluate(t)
	linked(t, r)
	if r.Counts.Platforms != 3 || r.Counts.Outcomes != 3 || len(r.Coverage) != 9 {
		t.Fatal("dropped the third platform")
	}
	f.set.Mappings[2].NativeTaskID = "客服-第１7单"
	r = f.evaluate(t)
	pending(t, r, "mapped_task_missing")
	if r.Counts.Platforms != 2 {
		t.Fatal("similar native names were merged")
	}
}

func TestReceiptBindingAndIndependentTerminalEvidence(t *testing.T) {
	f := testFixture()
	tx := f.records["b-outcomes"][0]
	delete(tx, "attempt_id")
	earlier := maps.Clone(tx)
	earlier["event_id"], earlier["observed_at"], earlier["status"] = "prior", when(2), "pending"
	f.records["b-outcomes"] = append(f.records["b-outcomes"], earlier)
	f.load(t)
	linked(t, f.evaluate(t))
	// An independent task uses the same operation, object and business time.
	// The earlier operation-only receipt is no longer attributable.
	unrelated := maps.Clone(f.records["b-calls"][1])
	unrelated["event_id"], unrelated["task_id"], unrelated["attempt_id"] = "other-call", "unrelated", "other"
	f.receive(t, "b-calls", when(7), "v2", []row{unrelated})
	r := f.evaluate(t)
	pending(t, r, "outcome_binding_conflict")
	if r.Counts.Calls != 2 || r.Counts.Outcomes != 1 || r.Counts.Unresolved != 1 {
		t.Fatal("borrowed the unrelated call")
	}
}

func TestPendingAndReversedReceipts(t *testing.T) {
	f := testFixture()
	f.load(t)
	correction := maps.Clone(f.records["b-outcomes"][0])
	correction["event_id"], correction["observed_at"] = "reversal", when(4)
	correction["transaction_id"], correction["status"], correction["reversal_of"] = "tx-2", "reversed", "tx-1"
	f.receive(t, "b-outcomes", when(8), "v2", []row{correction})
	r := f.evaluate(t)
	linked(t, r)
	if r.Counts.Outcomes != 3 || r.Counts.BusinessEffects != 2 || r.Outcomes[2].ReversalOf != "tx-1" {
		t.Fatal("lost the independent reversal")
	}
	later := maps.Clone(f.records["b-outcomes"][0])
	later["event_id"], later["observed_at"], later["status"] = "pending-after-final", when(5), "pending"
	f.receive(t, "b-outcomes", when(9), "v3", []row{later})
	r = f.evaluate(t)
	pending(t, r, "outcome_binding_conflict")
	pending(t, r, "reversal_unproven")
	if r.Counts.Outcomes != 1 {
		t.Fatal("accepted a reversal on a disputed transaction")
	}
}

func TestObservationProofCannotResolveToTwoSources(t *testing.T) {
	f := threePlatforms()
	f.load(t)
	f.snapshot.Batches[5].Batch.Observations[0].ID = f.snapshot.Batches[2].Batch.Observations[0].ID
	r := f.evaluate(t)
	pending(t, r, "event_conflict")
	if r.Counts.Outcomes != 1 || r.Outcomes[0].Scope.Connector != "agent-c" || r.Counts.Unresolved != 2 ||
		r.Coverage[2].Complete || r.Coverage[5].Complete || !r.Coverage[8].Complete {
		t.Fatal("a conflicting source won by sort order, or suppressed an independent connector")
	}
	for _, c := range r.Citations {
		if c.SourceID == "a-outcomes" || c.SourceID == "b-outcomes" {
			t.Fatal("ambiguous observation survived as a citation")
		}
	}
	slices.Reverse(f.snapshot.Batches)
	if !reflect.DeepEqual(r, f.evaluate(t)) {
		t.Fatal("receipt order resolved conflicting ownership")
	}
	f.snapshot.Sources[2].Active = false
	r = f.evaluate(t)
	pending(t, r, "source_inactive")
	if r.Counts.Outcomes != 2 || slices.Contains(r.Reasons, "event_conflict") {
		t.Fatal("inactive source influenced the active pair")
	}
	f.snapshot.Sources[2].Active = true
	f.set.Mappings[0].KnownAt = when(15)
	r = f.evaluate(t)
	pending(t, r, "mapping_missing")
	if r.Counts.Outcomes != 2 || slices.Contains(r.Reasons, "event_conflict") {
		t.Fatal("future mapping influenced the current pair")
	}
}

func TestParallelReadOnlyReplays(t *testing.T) {
	f := testFixture()
	f.load(t)
	before := f.evaluate(t)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			r, err := cp.Evaluate(f.snapshot, f.policy, f.set, f.query)
			if err != nil || !reflect.DeepEqual(before, r) {
				t.Error("concurrent read produced a different result")
			}
		})
	}
	wg.Wait()
}
