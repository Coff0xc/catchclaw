package crossplatform_test

import (
	"maps"
	"slices"
	"testing"
	"time"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestRegistrationBoundaries(t *testing.T) {
	for name, edit := range map[string]func(*fixture){
		"wrong schema":         func(f *fixture) { f.set.Schema = "untrusted/v1" },
		"other tenant":         func(f *fixture) { f.set.TenantID = "tenant-x" },
		"other region":         func(f *fixture) { f.set.Region = "elsewhere" },
		"wrong purpose":        func(f *fixture) { f.policy.Purpose = "risk_assessment" },
		"single platform":      func(f *fixture) { f.set.Required = f.set.Required[:1] },
		"duplicate connector":  func(f *fixture) { f.set.Required[1] = f.set.Required[0] },
		"scope mismatch":       func(f *fixture) { f.set.Required[1].Scope.Environment = "other" },
		"reused source ID":     func(f *fixture) { f.policy.Sources[5].ID = f.policy.Sources[4].ID },
		"unknown source":       func(f *fixture) { f.set.Required[1].TaskSourceID = "absent" },
		"missing authority":    func(f *fixture) { f.policy.Sources[5].AuthorityRef = "" },
		"same authority":       func(f *fixture) { f.policy.Sources[5].AuthorityRef = f.policy.Sources[1].AuthorityRef },
		"wrong format":         func(f *fixture) { f.policy.Sources[5].Schema = ingest.ToolCallsSchema },
		"unregistered mapping": func(f *fixture) { f.set.Mappings[1].Endpoint.OutcomeSourceID = "a-outcomes" },
		"wildcard task":        func(f *fixture) { f.set.Mappings[1].NativeTaskID = "*" },
		"version missing":      func(f *fixture) { f.set.Mappings[1].Revision = 0 },
		"missing proof":        func(f *fixture) { f.set.Mappings[1].ProofRef = "" },
		"invalid proof":        func(f *fixture) { f.set.Mappings[1].ProofRef = "notes/private" },
		"missing clock":        func(f *fixture) { f.set.Mappings[1].KnownAt = time.Time{} },
		"inverted clock":       func(f *fixture) { f.set.Mappings[1].ValidUntil = when(-2) },
		"conflict": func(f *fixture) {
			alt := f.set.Mappings[1]
			alt.NativeTaskID = "other"
			f.set.Mappings = append(f.set.Mappings, alt)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := testFixture()
			f.load(t)
			edit(f)
			if cp.ValidateMappings(f.policy, f.set) == nil {
				t.Fatal("invalid local registration accepted")
			}
			r := f.evaluate(t)
			if r.Complete || r.Decision != "pending" || len(r.Reasons) == 0 || r.Counts.Platforms > 1 {
				t.Fatalf("linked without support: %+v", r.Counts)
			}
			if name == "conflict" {
				pending(t, r, "mapping_conflict")
				if r.Mappings[1].Current != nil || r.Counts.Calls != 1 {
					t.Fatal("picked a winner for a disputed revision")
				}
			}
		})
	}
}

func TestMappingTimeBounds(t *testing.T) {
	f := testFixture()
	f.load(t)
	v := f.set.Mappings[1]
	v.Revision = 2
	v.ValidUntil = when(5)
	v.KnownAt = when(10)
	f.set.Mappings = append(f.set.Mappings, v)
	f.query.KnownAt = when(10).Add(-time.Nanosecond)
	linked(t, f.evaluate(t))
	f.query.KnownAt = when(10)
	pending(t, f.evaluate(t), "mapping_expired")
	f.query.At = when(5).Add(-time.Nanosecond)
	linked(t, f.evaluate(t))
	f.set.Mappings = f.set.Mappings[:2]
	f.set.Mappings[1].ValidFrom = when(5)
	pending(t, f.evaluate(t), "mapping_not_effective")
	f.query.At = when(5)
	// Registration is now effective, but cannot collect earlier events.
	pending(t, f.evaluate(t), "mapped_task_missing")
	f.set.Mappings[1].ValidFrom = when(0)
	linked(t, f.evaluate(t))
	f.query.KnownAt = when(31)
	pending(t, f.evaluate(t), "knowledge_after_capture")
	f.query.KnownAt = when(4)
	if _, err := cp.Evaluate(f.snapshot, f.policy, f.set, f.query); err == nil {
		t.Fatal("accepted inverted cutoffs")
	}
}

func TestScopeLossAndInterruptedSource(t *testing.T) {
	f := testFixture()
	f.load(t)
	other := f.query
	other.TenantID = "wrong"
	r, err := cp.Evaluate(f.snapshot, f.policy, f.set, other)
	if err != nil {
		t.Fatal(err)
	}
	pending(t, r, "scope_mismatch")
	if len(r.Coverage)+len(r.Mappings)+len(r.Citations)+len(r.Tasks) > 0 {
		t.Fatal("scope mismatch exposed details")
	}
	f.snapshot.Sources[5].Gap = true
	r = f.evaluate(t)
	pending(t, r, "source_gap")
	if r.Counts.Outcomes != 2 || !r.Coverage[5].Gap || r.Coverage[5].Complete {
		t.Fatal("gap changed facts or became complete")
	}
	f.snapshot.Sources[5].Gap = false
	linked(t, f.evaluate(t))
	f.snapshot.Sources[5].Active = false
	r = f.evaluate(t)
	pending(t, r, "source_inactive")
	if r.Counts.Calls != 2 || r.Counts.Outcomes != 1 || r.Coverage[5].VisibleBatches != 0 || !r.Coverage[5].LastReceivedAt.IsZero() ||
		slices.ContainsFunc(r.Citations, func(c cp.Citation) bool { return c.SourceID == "b-outcomes" }) {
		t.Fatal("inactive source disclosed receipt information")
	}
	f.snapshot.Sources[5].Active = true
	f.snapshot.Batches = f.snapshot.Batches[:5]
	pending(t, f.evaluate(t), "snapshot_invalid")
	f.snapshot.Complete = false
	r = f.evaluate(t)
	pending(t, r, "snapshot_incomplete")
	if len(r.Citations)+len(r.Tasks)+len(r.Outcomes) != 0 {
		t.Fatal("attributed an incomplete extraction")
	}
}

func TestSnapshotConflicts(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		edit   func(*fixture)
	}{
		"other tenant":              {"snapshot_invalid", func(f *fixture) { f.snapshot.Batches[2].Batch.Run.TenantID = "different" }},
		"wrong connector":           {"snapshot_invalid", func(f *fixture) { f.snapshot.Batches[5].Batch.Run.Scope.Connector = "agent-a" }},
		"clock changed":             {"snapshot_invalid", func(f *fixture) { f.snapshot.Batches[0].Batch.Observations[0].IngestedAt = when(12) }},
		"duplicate sequence":        {"snapshot_invalid", func(f *fixture) { f.snapshot.Batches = append(f.snapshot.Batches, f.snapshot.Batches[0]) }},
		"missing registered source": {"snapshot_invalid", func(f *fixture) { f.snapshot.Sources = f.snapshot.Sources[:5] }},
		"partial page":              {"source_incomplete", func(f *fixture) { f.snapshot.Batches[4].Batch.Run.Page.Total = 2 }},
		"missing effect time":       {"observation_invalid", func(f *fixture) { f.snapshot.Batches[5].Batch.Observations[0].ObservedAt = nil }},
		"sampled calls":             {"source_sampled", func(f *fixture) { f.snapshot.Batches[4].Batch.Run.Sampling = "sampled" }},
		"unexpected fact":           {"outcome_invalid", func(f *fixture) { f.snapshot.Batches[5].Batch.Observations[0].Kind = "task_instance" }},
	} {
		t.Run(name, func(t *testing.T) { f := testFixture(); f.load(t); tc.edit(f); pending(t, f.evaluate(t), tc.reason) })
	}
}

func TestAmbiguousFactsStayLocal(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		edit   func(*fixture)
	}{
		"cycle":                  {"delegation_cycle", func(f *fixture) { f.records["b-tasks"][0]["parent_task_id"] = "worker-17" }},
		"parent is outside root": {"mapped_task_not_root", func(f *fixture) { f.records["b-tasks"][0]["parent_task_id"] = "other-root" }},
		"impersonated delegator": {"delegation_unproven", func(f *fixture) { f.records["b-tasks"][1]["delegator_ref"] = "other" }},
		"detached branch":        {"attempt_missing", func(f *fixture) { f.records["b-tasks"][1]["parent_task_id"] = "unmapped" }},
		"different task actor": {"task_conflict", func(f *fixture) {
			child := maps.Clone(f.records["b-tasks"][1])
			child["actor_ref"], child["event_id"] = "other", "reused"
			f.records["b-tasks"] = append(f.records["b-tasks"], child)
		}},
		"actor mismatch":      {"attempt_binding_conflict", func(f *fixture) { f.records["b-calls"][1]["actor_ref"] = "planner" }},
		"early call":          {"attempt_binding_conflict", func(f *fixture) { f.records["b-calls"][1]["observed_at"] = when(0) }},
		"unidentified call":   {"attempt_identity_missing", func(f *fixture) { delete(f.records["b-calls"][1], "attempt_id") }},
		"operation mismatch":  {"operation_binding_conflict", func(f *fixture) { f.records["b-calls"][0]["object_ref"] = "unrelated" }},
		"wrong target":        {"outcome_binding_conflict", func(f *fixture) { f.records["b-outcomes"][0]["object_ref"] = "other" }},
		"wrong task":          {"outcome_binding_conflict", func(f *fixture) { f.records["b-outcomes"][0]["task_id"] = "native-17" }},
		"early receipt":       {"outcome_binding_conflict", func(f *fixture) { f.records["b-outcomes"][0]["observed_at"] = when(1) }},
		"missing transaction": {"outcome_identity_missing", func(f *fixture) { delete(f.records["b-outcomes"][0], "transaction_id") }},
		"unproven reversal": {"reversal_unproven", func(f *fixture) {
			v := f.records["b-outcomes"][0]
			v["status"], v["reversal_of"] = "reversed", "missing"
		}},
		"open transaction": {"outcome_pending", func(f *fixture) { f.records["b-outcomes"][0]["status"] = "pending" }},
		"contradictory status": {"outcome_binding_conflict", func(f *fixture) {
			v := maps.Clone(f.records["b-outcomes"][0])
			v["status"], v["event_id"] = "failed", "contradiction"
			f.records["b-outcomes"] = append(f.records["b-outcomes"], v)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := testFixture()
			tc.edit(f)
			f.load(t)
			r := f.evaluate(t)
			pending(t, r, tc.reason)
			if len(r.Outcomes) != 1 || r.Outcomes[0].Scope.Connector != "agent-a" {
				t.Fatal("misattributed the disputed outcome")
			}
		})
	}
}

func TestNoResultInferredFromSuccess(t *testing.T) {
	f := testFixture()
	f.records["b-outcomes"][0]["status"] = "failed"
	f.load(t)
	r := f.evaluate(t)
	linked(t, r)
	if r.Counts.Calls != 2 || r.Counts.SuccessfulCalls != 2 || r.Counts.Outcomes != 2 || r.Counts.BusinessEffects != 1 {
		t.Fatal("success implied an effect")
	}
	bad := maps.Clone(f.records["b-outcomes"][0])
	bad["status"] = "settled"
	f.receive(t, "b-outcomes", when(8), "v2", []row{bad})
	r = f.evaluate(t)
	pending(t, r, "event_conflict")
	if len(r.Outcomes) != 1 || r.Counts.Unresolved != 1 {
		t.Fatal("chose an external event by arrival order")
	}
}
