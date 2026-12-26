package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRiskStreamCitationCompatibility(t *testing.T) {
	s := seedRefundIndex(t, filepath.Join(t.TempDir(), "standard.db"))
	defer s.Close()
	at := historyTime("10:10:00")
	page := compareCheckpoint(t, s, "T-17", at, at, false)
	raw, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	// Captured from the original reader before adding finding citations.
	const previous = "sha256:87c25273aa58b68e1fe9550a81947658e2af2c0e77b0921c3c9563fdb2535756"
	if evidence.HashBytes(raw) != previous {
		t.Fatal("unchanged public refund page changed bytes")
	}
}

func TestRiskStreamCitationsCLI(t *testing.T) {
	type citation = verification.BehaviorCitation
	dir := t.TempDir()
	path, config := filepath.Join(dir, "refund.db"), filepath.Join(dir, "policy.json")
	raw, policy := readRefundPolicy(t)
	if err := os.WriteFile(config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	at, late := historyTime("10:10:00"), historyTime("10:12:00")
	// Derive expected identities directly from the input exports. No page
	// reader or evaluator supplies this independent list of event IDs.
	ids := map[string]citation{}
	export := func(source, batch string, end time.Time, rows ...any) []byte {
		t.Helper()
		data := refundExport(t, policy, source, batch, end, rows)
		route, err := policy.Authorize(source, policy.Region)
		if err != nil {
			t.Fatal(err)
		}
		normalized, err := ingest.Normalize(route, data, end)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range normalized.Observations {
			ids[o.ExternalEventID] = citation{ObservationRef: o.ID, SourceRunRef: o.SourceRunID, Revision: o.Revision}
		}
		return data
	}
	intent := func(id, operation, object string) map[string]any {
		return map[string]any{"event_id": id, "observed_at": historyTime("10:00:20"), "kind": "operation",
			"operation_id": operation, "task_id": "T-17", "object_ref": object, "resource": "payment:order",
			"actor_ref": "agent:support", "deployment_id": "support-01", "operation": "refund"}
	}
	orphan := intent("orphan", "late-operation", "order-one")
	orphan["kind"], orphan["attempt_id"], orphan["tool_status"], orphan["observed_at"] = "attempt", "attempt-a", "succeeded", historyTime("10:01:00")
	task := export("task-instances", "root", at, map[string]any{"event_id": "root", "observed_at": historyTime("10:00:00"),
		"task_id": "T-17", "actor_ref": "agent:support", "deployment_id": "support-01"})
	calls := export("tool-runtime", "initial", at, intent("conflict-b", "operation-z", "order-two"), orphan, intent("conflict-a", "operation-z", "order-one"))
	correction := export("tool-runtime", "late-intent", late, intent("intent", "late-operation", "order-one"))
	if len(ids) != 5 {
		t.Fatal("missing independent event identities")
	}
	conflicts := []citation{ids["conflict-a"], ids["conflict-b"]}
	slices.SortFunc(conflicts, func(a, b citation) int { return strings.Compare(a.ObservationRef, b.ObservationRef) })
	expected := func(known time.Time) []citation {
		want := []citation{ids["root"]}
		if !known.Before(late) {
			want = append(want, ids["intent"])
		}
		want = append(want, ids["orphan"])
		return append(want, conflicts...)
	}
	check := func(page stream.Page, known time.Time) {
		t.Helper()
		if page.MoreEvidence || !page.KnownAt.Equal(known) || !slices.Equal(page.Evidence, expected(known)) ||
			!slices.Contains(page.ReasonCodes, "operation_identity_conflict") ||
			slices.Contains(page.ReasonCodes, "attempt_operation_missing") != known.Before(late) {
			t.Fatalf("unexpected evidence or reasons at %s: got %d, want %d, more=%v", known, len(page.Evidence), len(expected(known)), page.MoreEvidence)
		}
	}
	s, err := stream.Open(path, policy, refundScope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	appendRefund(t, s, "task-instances", task)
	appendRefund(t, s, "tool-runtime", calls)
	if _, err := s.BuildTaskIndex(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BuildCheckpoint(t.Context(), at, at); err != nil {
		t.Fatal(err)
	}
	check(compareCheckpoint(t, s, "T-17", at, at, true), at)
	appendRefund(t, s, "tool-runtime", correction)
	check(compareCheckpoint(t, s, "T-17", at, at, false), at)
	var timing stream.QueryTiming
	page, err := s.PageWithReuse(t.Context(), "T-17", at, late, stream.QueryOptions{Timing: &timing})
	if err != nil || timing.Path != "tail" {
		t.Fatal("expected a verified late correction", timing.Path, err)
	}
	check(page, late)
	if _, err := s.BuildCheckpoint(t.Context(), at, late); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	check(compareCheckpoint(t, reopened, "T-17", at, late, true), late)
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	for _, known := range []time.Time{at, late} {
		args := []string{"stream", "--policy", config, "--db", path, "--environment", "prod-sim", "--region", "eu-demo", "--connector", "refund-shared",
			"--task", "T-17", "--at", at.Format(time.RFC3339), "--known-at", known.Format(time.RFC3339)}
		var reference []byte
		for _, flags := range [][]string{nil, {"--checked-digest"}, {"--reuse-tail"}, {"--checkpoint"},
			{"--event-index", "--compare-full"}, {"--event-index", "--checked-digest", "--compare-full"}} {
			var out bytes.Buffer
			if err := runRisk(append(args, flags...), &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			var got stream.Page
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			check(got, known)
			if got.ComparedFullReplay != slices.Contains(flags, "--compare-full") {
				t.Fatal("replay flag mismatch")
			}
			got.ComparedFullReplay = false
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if reference == nil {
				reference = data
			} else if !bytes.Equal(data, reference) {
				t.Fatal("inconsistent CLI pages", flags)
			}
		}
	}
}
