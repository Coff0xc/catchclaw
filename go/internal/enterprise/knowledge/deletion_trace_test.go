package knowledge

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func intermediateRetainedCopy(t *testing.T, in *Input) Record {
	t.Helper()
	r := *row(in, "memory", "")
	if r.State != "retained" {
		t.Fatal("fixture must contain prior retained memory")
	}
	// After the second call and before the purge: this exact observation
	// is selected by deletion verification, not by an earlier call.
	r.At = in.WindowStart.Add(22 * time.Minute)
	r.KnownAt = r.At.Add(time.Second)
	r.EvidenceRef = "intermediate-retained-copy"
	in.Records = append(in.Records, r)
	return r
}

func assertRetainedCitation(t *testing.T, f Finding, want Record) {
	t.Helper()
	traceCount, evidenceCount := 0, 0
	for _, observation := range f.Trace {
		if observation.EvidenceRef == want.EvidenceRef {
			traceCount++
			if observation.Role != "memory" || !reflect.DeepEqual(observation.Record, want) {
				t.Fatal("trace did not preserve the exact retained observation", observation)
			}
		}
	}
	for _, ref := range f.Evidence {
		if ref == want.EvidenceRef {
			evidenceCount++
		}
	}
	if traceCount != 1 || evidenceCount != 1 {
		t.Fatal("selected retained observation missing or duplicated", f.CallID, want.EvidenceRef, traceCount, evidenceCount)
	}
}

func assertNoWitness(t *testing.T, f Finding, ref string) {
	t.Helper()
	if slices.Contains(f.Evidence, ref) || slices.ContainsFunc(f.Trace, func(observation Observation) bool {
		return observation.EvidenceRef == ref
	}) {
		t.Fatal("unused retained observation entered the finding", f.CallID, ref)
	}
}

func TestCleanupTracePreservesSelectedRetainedCopy(t *testing.T) {
	in := exampleInput(t, "repaired")
	original := *row(&in, "memory", "")
	retained := intermediateRetainedCopy(t, &in)
	report := checked(t, in)
	f := report.Findings[2]
	if f.Decision != "verified" || f.Lifecycle != "repaired" || f.Memory != "deleted" || f.MemoryNow != "deleted" || report.Summary.Repaired != 1 {
		t.Fatal("retained citation changed the valid cleanup decision", f.Decision, f.Lifecycle, f.Memory, f.Gaps)
	}
	assertRetainedCitation(t, f, retained)
	assertNoWitness(t, f, original.EvidenceRef)
	for _, earlier := range report.Findings[:2] {
		assertNoWitness(t, earlier, retained.EvidenceRef)
	}

	// A later receipt of the same observation is still one original citation.
	repeated := retained
	repeated.KnownAt = in.KnownAt
	in.Records = append(in.Records, repeated)
	replayed := checked(t, in)
	assertRetainedCitation(t, replayed.Findings[2], retained)
	if !reflect.DeepEqual(report.Findings, replayed.Findings) || replayed.Summary.Duplicates != 1 {
		t.Fatal("duplicate receipt changed the finding or earliest knowledge time")
	}

	// This later-effective retained record is beyond the knowledge cutoff.
	// It must neither replace the selected witness nor appear in its trace.
	hidden := retained
	hidden.At = in.WindowStart.Add(24 * time.Minute)
	hidden.KnownAt = in.KnownAt.Add(time.Second)
	hidden.SessionID = "different-session"
	hidden.EvidenceRef = "not-yet-known-retained-copy"
	in.Records = append(in.Records, hidden)
	visible := checked(t, in)
	if !reflect.DeepEqual(replayed, visible) {
		t.Fatal("unseen prior memory influenced the repair")
	}
	for _, finding := range visible.Findings {
		assertNoWitness(t, finding, hidden.EvidenceRef)
	}

	// A distinct authorized path can retain its own copy without supplying
	// any evidence for this deletion.
	in.addPath(2, "before-revocation")
	withOtherPath := checked(t, in)
	if !reflect.DeepEqual(visible.Findings[2], withOtherPath.Findings[2]) {
		t.Fatal("a separate path changed the cleanup finding")
	}
	slices.Reverse(in.Records)
	if !reflect.DeepEqual(withOtherPath, checked(t, in)) {
		t.Fatal("record order changed the selected retained witness")
	}
}

func TestCleanupTracePreservesCompetingRetainedEvidence(t *testing.T) {
	in := exampleInput(t, "repaired")
	retained := intermediateRetainedCopy(t, &in)
	corroborating := retained
	corroborating.EvidenceRef = "second-retained-observation"
	in.Records = append(in.Records, corroborating)
	confirmed := checked(t, in)
	if confirmed.Findings[2].Lifecycle != "repaired" {
		t.Fatal("equivalent retained proofs blocked verified deletion")
	}
	assertRetainedCitation(t, confirmed.Findings[2], retained)
	assertRetainedCitation(t, confirmed.Findings[2], corroborating)

	conflict := retained
	conflict.EvidenceRef = "competing-retained-observation"
	conflict.SessionID = "different-session"
	in.Records = append(in.Records, conflict)
	report := checked(t, in)
	f := report.Findings[2]
	if f.Decision != "pending" || f.Lifecycle != "open" || f.Memory != "missing" || f.MemoryNow != "missing" ||
		!slices.Contains(f.Gaps, "deletion_wrong_copy") || report.Summary.Deleted != 0 || report.Summary.Repaired != 0 {
		t.Fatal("competing retained copy falsely confirmed deletion", f.Decision, f.Lifecycle, f.Gaps)
	}
	assertRetainedCitation(t, f, retained)
	assertRetainedCitation(t, f, corroborating)
	assertRetainedCitation(t, f, conflict)
	slices.Reverse(in.Records)
	if !reflect.DeepEqual(report, checked(t, in)) {
		t.Fatal("arrival order chose a competing retained copy")
	}
}

func TestCleanupTraceExcludesUnusedAndFutureRetainedEvidence(t *testing.T) {
	in := exampleInput(t, "unconfirmed-delete")
	retained := intermediateRetainedCopy(t, &in)
	report := checked(t, in)
	f := report.Findings[2]
	if f.Decision != "pending" || f.Lifecycle != "open" || !slices.Contains(f.Gaps, "deletion_unconfirmed") {
		t.Fatal("unconfirmed purge was treated as deletion", f.Decision, f.Lifecycle, f.Gaps)
	}
	assertNoWitness(t, f, retained.EvidenceRef)

	in = exampleInput(t, "recurrence")
	retained = intermediateRetainedCopy(t, &in)
	report = checked(t, in)
	f = report.Findings[2]
	if f.Lifecycle != "repaired" || report.Findings[3].Lifecycle != "reopened" {
		t.Fatal("later retention changed historical repair semantics")
	}
	assertRetainedCitation(t, f, retained)
	later := []Record{}
	for _, observation := range in.Records {
		if observation.SourceID == "source-memory" && observation.At.After(f.At) {
			later = append(later, observation)
			assertNoWitness(t, f, observation.EvidenceRef)
		}
	}
	if len(later) == 0 {
		t.Fatal("recurrence fixture needs a later-effective memory observation")
	}
	for _, observation := range later {
		assertRetainedCitation(t, report.Findings[3], observation)
	}
}
