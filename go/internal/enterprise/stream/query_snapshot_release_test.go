package stream

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The old view may finish evaluating after a writer changes the generation,
// replaces the cached source window, releases old pages, or closes the mmap.
// Both selected and full replay facts must belong to the old snapshot.
func TestRefundReadInputsSurviveCommitAndClose(t *testing.T) {
	s := visibilityRefund(t)
	prepareSourceLayoutPacks(t, s)
	ctx := t.Context()
	at, known := redeliveryAt(190), redeliveryAt(235)
	want, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{EventOnly: true, CompareFull: true})
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(want.Report.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("old generation unexpectedly contains the later withdrawal")
	}
	original, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	type reading struct {
		input   queryInputs
		options QueryOptions
	}
	var readings []reading
	for _, method := range []struct {
		name    string
		options QueryOptions
		reuse   bool
	}{
		{"event", QueryOptions{EventOnly: true, CompareFull: true}, false},
		{"ordinary", QueryOptions{CompareFull: true}, false},
		{"segments", QueryOptions{ReadSegments: true, CompareFull: true}, false},
		{"reuse", QueryOptions{CompareFull: true}, true},
	} {
		err := s.db.View(func(tx *bolt.Tx) error {
			input, err := s.readQueryInputs(ctx, tx, "refund", at, known, method.options, method.reuse)
			if err == nil {
				readings = append(readings, reading{input, method.options})
			}
			return err
		})
		if err != nil || s.db.Stats().OpenTxN != 0 {
			t.Fatal("read snapshot remains open after selection", method.name, err)
		}
	}
	_, fresh, _ := deliveryInputs(t, s)
	var timing AppendTiming
	commit, err := s.AppendWithTiming(fresh.Source, fresh.Data, redeliveryAt(360), &timing)
	if err != nil || commit.Generation != want.Generation+1 || commit.Replayed {
		t.Fatal("expected one durable newer generation", commit, err)
	}
	if timing.CommitStats == nil || timing.Outcome != "committed" {
		t.Fatal("newer generation lacked durable commit", timing)
	}
	newer, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{CompareFull: true})
	if err != nil || !slices.Contains(newer.Report.ReasonCodes, "authorization_revoked_at_attempt") || newer.Generation != commit.Generation {
		t.Fatal("newer generation did not witness revocation", newer.Generation, err)
	}
	path := s.db.Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, reading := range readings {
		old, err := s.evaluateQueryInputs(ctx, "refund", at, known, reading.input, reading.options)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(old)
		if err != nil || !bytes.Equal(raw, original) {
			t.Fatal("closed original view differs from the old independent full replay", old.Generation, err)
		}
	}
	reopened, err := Open(path, s.policy, s.scope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	actual, err := reopened.QueryWithOptions(ctx, "refund", at, known, QueryOptions{EventOnly: true, CompareFull: true})
	if err != nil || actual.Generation != commit.Generation || !slices.Contains(actual.Report.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal("newer committed evidence missing on reopen", actual.Generation, err)
	}
	t.Logf("old_generation=%d new_generation=%d old_views=%d reopened_generation=%d durable_write=%+v", want.Generation, commit.Generation, len(readings), actual.Generation, *timing.CommitStats)
}

// Compare the former in-View evaluation to the new production read boundary
// over the same local warm fixture, options and checked witnesses. The logged
// wall timings are descriptive, not host-specific pass/fail thresholds.
func TestRefundReadTransactionHoldComparison(t *testing.T) {
	s := visibilityRefund(t)
	ctx := t.Context()
	at, known := redeliveryAt(190), redeliveryAt(235)
	base, err := s.QueryWithOptions(ctx, "refund", at, known, QueryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	const perArm = 12
	var heldControl, heldCandidate, evaluatedOutside time.Duration
	for i := range 24 {
		var control, candidate, evaluation time.Duration
		for _, outside := range []bool{i%2 == 0, i%2 != 0} {
			for range perArm {
				var timing QueryTiming
				options := QueryOptions{Timing: &timing}
				start := time.Now()
				var got Snapshot
				if outside {
					got, err = s.QueryWithOptions(ctx, "refund", at, known, options)
					candidate += timing.ReadTransaction
					evaluation += timing.Evaluation
					if timing.ReadTransaction < timing.Sources+timing.Relationships || timing.ReadTransaction+timing.Evaluation > time.Since(start) {
						t.Fatal("read transaction and evaluation timings overlap", timing)
					}
				} else {
					err = s.db.View(func(tx *bolt.Tx) error {
						input, err := s.readQueryInputs(ctx, tx, "refund", at, known, options, false)
						if err == nil {
							got, err = s.evaluateQueryInputs(ctx, "refund", at, known, input, options)
						}
						return err
					})
					control += time.Since(start)
				}
				if err != nil || s.db.Stats().OpenTxN != 0 {
					t.Fatal("timed query left an open transaction", err)
				}
				raw, err := json.Marshal(got)
				if err != nil || !bytes.Equal(raw, want) {
					t.Fatal("same-generation query differs from control", err)
				}
			}
		}
		heldControl += control
		heldCandidate += candidate
		evaluatedOutside += evaluation
		t.Logf("pair=%02d queries_per_arm=%d old_views_ns=%d new_views_ns=%d evaluation_after_view_ns=%d", i+1, perArm, control, candidate, evaluation)
	}
	t.Logf("pairs=24 queries_per_arm=%d old_view_sum_ns=%d new_view_sum_ns=%d evaluation_after_view_sum_ns=%d", 24*perArm, heldControl, heldCandidate, evaluatedOutside)
}
