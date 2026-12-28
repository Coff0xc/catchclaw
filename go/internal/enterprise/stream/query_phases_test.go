package stream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	bolt "go.etcd.io/bbolt"
)

func TestRefundPhaseEvidenceAndDigestFallback(t *testing.T) {
	var refs []verification.BehaviorCitation
	for i := range 51 {
		refs = append(refs, verification.BehaviorCitation{ObservationRef: fmt.Sprintf("e-%02d", i), SourceRunRef: "r", Revision: "1"})
	}
	for _, tc := range []struct {
		id, path string
	}{
		{"refund-正常", "checked"},
		{"refund-\u2028", "fallback"},
		{"refund-\\ufffd", "fallback"},
	} {
		s := Snapshot{Report: verification.BehaviorReport{
			Schema: verification.BehaviorReportSchema, RootTaskID: tc.id,
			Timeline: []verification.BehaviorTimelineItem{{Citations: refs[:49]}},
			Findings: []verification.BehaviorFinding{{Citations: []verification.BehaviorCitation{refs[0], refs[49], refs[50]}}},
		}}
		first, err := s.FirstPage()
		if err != nil || !first.MoreEvidence || len(first.Evidence) != 50 || first.Evidence[49] != refs[49] {
			t.Fatal("lost the finding-only citation")
		}
		expected, err := json.Marshal(first)
		if err != nil {
			t.Fatal(err)
		}
		for _, checked := range []bool{true, false} {
			q := QueryTiming{Path: "block", DigestPath: "old", JSON: time.Hour}
			page, err := s.FirstPageWithTiming(&q, checked)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(page)
			want := "reference"
			if checked {
				want = tc.path
			}
			if err != nil || !bytes.Equal(expected, got) || q.DigestPath != want || q.Path != "block" || q.JSON != 0 ||
				q.ReportDigest < 0 || q.FirstPage < q.ReportDigest {
				t.Fatalf("incorrect digest path or page for %q: %+v %v", tc.id, q, err)
			}
		}
		before := first.FullReportDigest
		s.Report.Findings[0].Citations[2].Revision = "2"
		later, err := s.FirstPageWithTiming(nil, true)
		if err != nil || later.FullReportDigest == before || later.Evidence[49] != first.Evidence[49] {
			t.Fatal("unlisted evidence escaped the full report digest")
		}
	}
}

func TestRefundPhaseEventFallbackAndReplay(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := time.Unix(190, 0).UTC(), time.Unix(240, 0).UTC()
	expected, err := referenceVisibility(ctx, s, at, known)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := expected.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	key := relation('t', "refund")
	var q QueryTiming
	for _, path := range []string{"tail", "event"} {
		if path == "event" {
			if err := s.db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(taskDirectory).Put(key[:], []byte("damaged"))
			}); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{Timing: &q, CompareFull: true})
		if err != nil || !snap.ComparedFullReplay || q.Path != path || q.TailState != "" || q.DigestPath != "" ||
			q.SourceWait+q.SourceRead+q.Coverage+q.Configuration > q.Sources ||
			q.TaskDirectory+q.TaskPayload+q.Selection > q.Relationships || q.ReplayObservations != 134 ||
			q.TaskDelta < 0 || q.TaskLookup < 0 || q.TaskDelta+q.TaskLookup != q.TaskDirectory ||
			q.TaskInflate < 0 || q.TaskRows < 0 || q.TaskExtend < 0 ||
			q.TaskInflate+q.TaskRows+q.TaskExtend > q.Selection {
			t.Fatalf("unexpected %s phases: %+v %v", path, q, err)
		}
		if path == "event" && (q.TaskInflate != 0 || q.TaskRows != 0 || q.TaskExtend != 0) {
			t.Fatalf("event fallback retained earlier block timings: %+v", q)
		}
		page, err := snap.FirstPageWithTiming(&q, true)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(page)
		if err != nil || !bytes.Equal(raw, want) || q.DigestPath != "checked" {
			t.Fatalf("%s differs from the chronological replay: %v", path, err)
		}
	}
}
