package livefeed

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
)

func TestBackgroundCorrelationResumesWithoutEvaluatingReport(t *testing.T) {
	f, set, q := correlationFixture(t)
	f.appendN(t, "calls", 280, nil)
	check := func(through, pending uint64, blocked int) {
		t.Helper()
		p, err := f.s.CorrelationProgress(t.Context(), set)
		if err != nil || p.AppliedBatches != 0 || p.CheckpointedBatches != through || p.PendingBatches != pending ||
			p.IndexReady != (pending == 0) || p.RequiredSources != 6 || p.BlockedSources != blocked ||
			!p.CapturedAt.Equal(f.now) || p.QueryBudgetExceeded {
			t.Fatalf("unexpected metadata progress %+v %v", p, err)
		}
	}
	advance := func(applied, through, pending uint64) {
		t.Helper()
		p, err := f.s.AdvanceCorrelation(t.Context(), set)
		if err != nil || p.AppliedBatches != applied || p.CheckpointedBatches != through || p.PendingBatches != pending ||
			p.QueryBudgetExceeded || !p.CapturedAt.Equal(f.now) {
			t.Fatalf("background segment %+v %v", p, err)
		}
	}
	check(0, 286, 0)
	check(0, 286, 0)
	advance(128, 128, 158)
	f.restart(t)
	check(128, 158, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.s.AdvanceCorrelation(ctx, set); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled background segment %v", err)
	}
	check(128, 158, 0)
	advance(128, 256, 30)
	advance(30, 286, 0)
	advance(0, 286, 0)
	check(286, 0, 0)
	// The first actual association query is already warm.
	report, _, p, err := f.s.EvaluateCorrelation(t.Context(), set, q, f.consumer)
	if err != nil || p.AppliedBatches != 0 || report.Decision != "linked" || !reflect.DeepEqual(report, fullCorrelationReplay(t, f, set, q)) {
		t.Fatalf("background checkpoint not usable for first query %+v %+v %v", report, p, err)
	}
	// The same registered sources can serve another independently mapped
	// root without repeating receiver ingestion or materializing a report.
	other := set
	other.RootTaskID = "other-enterprise"
	if p, err := f.s.AdvanceCorrelation(t.Context(), other); err != nil || p.AppliedBatches != 0 || p.CheckpointedBatches != 286 {
		t.Fatalf("mapping could not share source positions %+v %v", p, err)
	}
	i := slices.IndexFunc(f.cfg.Grants, func(g Grant) bool { return g.SourceID == "calls" })
	f.cfg.Grants[i].Generation++
	f.cfg.Grants[i].Revoked = true
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	check(5, 0, 1)
	advance(0, 5, 0)
}
