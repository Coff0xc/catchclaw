package stream

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func checkAppendTiming(t *testing.T, timing AppendTiming, outcome string, elapsed time.Duration) {
	t.Helper()
	phases := []time.Duration{timing.Normalize, timing.Enter, timing.Metadata, timing.Persist, timing.Publish, timing.Carry, timing.Finalize}
	var measured time.Duration
	for _, phase := range phases {
		if phase < 0 {
			t.Fatal("negative append interval", timing)
		}
		measured += phase
	}
	if timing.Outcome != outcome || measured > elapsed {
		t.Fatal("append intervals exceed the operation or report the wrong outcome", outcome, elapsed, timing)
	}
	if outcome == "committed" {
		stats := timing.CommitStats
		if stats == nil || stats.Rebalance < 0 || stats.Spill < 0 || stats.Write < 0 ||
			stats.Rebalance+stats.Spill+stats.Write > timing.Finalize || stats.Writes < 2 ||
			stats.AllocatedPages <= 0 || stats.AllocatedBytes <= 0 {
			t.Fatal("successful append lacks per-transaction commit statistics", timing)
		}
	} else if timing.CommitStats != nil {
		t.Fatal("noncommitted operation reported durable commit statistics", timing)
	}
	if outcome == "rejected" && timing.Enter != 0 ||
		(outcome == "rejected" || outcome == "begin_failed") &&
			(timing.Metadata != 0 || timing.Persist != 0 || timing.Publish != 0 || timing.Carry != 0 || timing.Finalize != 0) ||
		(outcome == "replayed" || outcome == "rolled_back") && (timing.Publish != 0 || timing.Carry != 0) {
		t.Fatal("append recorded a phase that the operation did not reach", timing)
	}
	raw, err := json.Marshal(timing)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s elapsed=%s timing=%s", outcome, elapsed, raw)
}

func TestAppendTimingPreservesDurableDelivery(t *testing.T) {
	s := visibilityRefund(t)
	prepareSourceLayoutPacks(t, s)
	old, fresh, _ := deliveryInputs(t, s)
	known, received := redeliveryAt(235), redeliveryAt(360)
	before, want := captureDelivery(t, s), deliveryPage(t, s, known, false, false)
	// Reuse a caller-owned object containing obsolete values. No prior
	// phase or successful commit counter may survive a new timed call.
	timing := AppendTiming{Outcome: "old", Publish: time.Hour, CommitStats: &AppendCommitStats{Writes: 99}}
	start := time.Now()
	replayed, err := s.AppendWithTiming(old.Source, old.Data, received, &timing)
	elapsed := time.Since(start)
	if err != nil || !replayed.Replayed || replayed.Generation != before.generation || captureDelivery(t, s) != before {
		t.Fatal("timed replay changed a committed transaction", replayed, err)
	}
	checkAppendTiming(t, timing, "replayed", elapsed)
	start = time.Now()
	empty, err := s.AppendBatchWithTiming(nil, received, &timing)
	elapsed = time.Since(start)
	if err != nil || len(empty) != 0 || captureDelivery(t, s) != before {
		t.Fatal("timed empty batch changed the store", empty, err)
	}
	checkAppendTiming(t, timing, "replayed", elapsed)
	start = time.Now()
	_, err = s.AppendBatchWithTiming([]Export{fresh, {Source: "unknown", Data: old.Data}}, received, &timing)
	elapsed = time.Since(start)
	if err == nil || captureDelivery(t, s) != before {
		t.Fatal("timed unauthorized delivery changed the store", err)
	}
	checkAppendTiming(t, timing, "rejected", elapsed)
	conflict := Export{Source: old.Source, Data: bytes.Replace(old.Data, []byte(`"authorization_id":"grant"`), []byte(`"authorization_id":"other"`), 1)}
	start = time.Now()
	results, err := s.AppendBatchWithTiming([]Export{fresh, conflict}, received, &timing)
	elapsed = time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "different evidence") || results != nil || captureDelivery(t, s) != before {
		t.Fatal("timed conflict did not roll back the new prior evidence", results, err)
	}
	checkAppendTiming(t, timing, "rolled_back", elapsed)
	if got := deliveryPage(t, s, known, false, false); !bytes.Equal(got, want) {
		t.Fatal("timed failures changed the historical page")
	}
	start = time.Now()
	results, err = s.AppendBatchWithTiming([]Export{old, fresh, fresh}, received, &timing)
	elapsed = time.Since(start)
	if err != nil || len(results) != 3 || results[0] != replayed || results[1].Replayed || !results[2].Replayed ||
		results[1].Observations != 1 || results[1].Generation != before.generation+1 ||
		results[1].SourceRunRef != results[2].SourceRunRef || results[2].Generation != results[1].Generation {
		t.Fatal("timed mixed batch changed delivery contract", results, err)
	}
	checkAppendTiming(t, timing, "committed", elapsed)
	after := captureDelivery(t, s)
	if after.transaction != before.transaction+1 || after.generation != before.generation+1 {
		t.Fatal("timed mixed batch committed more or fewer times than expected")
	}
	want = deliveryPage(t, s, known, true, false)
	legacy, err := s.Append(fresh.Source, fresh.Data, received)
	if err != nil || legacy != results[2] {
		t.Fatal("legacy append changed on a timed store", legacy, err)
	}
	withoutTiming, err := s.AppendWithTiming(fresh.Source, fresh.Data, received, nil)
	if err != nil || withoutTiming != legacy || captureDelivery(t, s) != after {
		t.Fatal("nil timing changed the old replay path", withoutTiming, err)
	}
	path, policy, scope := s.db.Path(), s.policy, s.scope
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(path, policy, scope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if got := deliveryPage(t, reader, known, true, false); !bytes.Equal(got, want) || captureDelivery(t, reader) != after {
		t.Fatal("timed commit did not survive independent read-only reopening")
	}
	start = time.Now()
	_, err = reader.AppendWithTiming(old.Source, old.Data, received, &timing)
	elapsed = time.Since(start)
	if err == nil || captureDelivery(t, reader) != after {
		t.Fatal("timed read-only writer changed the store", err)
	}
	checkAppendTiming(t, timing, "begin_failed", elapsed)
}
