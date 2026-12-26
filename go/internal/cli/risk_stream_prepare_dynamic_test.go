package cli

import (
	"fmt"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
)

func TestRefundTaskDynamicReadiness(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "fixture.db")
	ctx, at := t.Context(), historyTime("10:10:00")
	store := seedRefundDelta(t, path)
	defer store.Close()
	p, err := store.PrepareDynamic(ctx, at, at)
	if err != nil || !p.Ready || p.TailState != "empty" || p.ConfigurationFacts < 1 {
		t.Fatal(p, err)
	}
	start := p.Generation
	var wg sync.WaitGroup
	gate := make(chan struct{})
	failures := make(chan error, 20)
	for worker := range 20 {
		wg.Go(func() {
			<-gate
			for i := range 3 {
				prep, err := store.PrepareDynamic(ctx, at, at)
				if err != nil || !prep.Ready || (prep.ActiveGaps > 0) != (prep.Generation == start+2) {
					failures <- fmt.Errorf("unexpected preparation %+v %v", prep, err)
					return
				}
				id := (worker + i) % 2
				page, err := store.PageWithReuse(ctx, scaleTask(id), at, at, stream.QueryOptions{CompareFull: true})
				if err != nil || !page.ComparedFullReplay || page.Generation < prep.Generation ||
					(len(page.CoverageGaps) > 0) != (page.Generation == start+2) ||
					slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") != (id == 0 && page.Generation > start) {
					failures <- fmt.Errorf("inconsistent prepared generation %d, task %d: %v", page.Generation, id, err)
					return
				}
			}
		})
	}
	raw := mixedExports(t, policy)[0]
	close(gate)
	if _, err := store.Append("business-approvals", raw, historyTime("10:20:00")); err != nil {
		t.Error(err)
	}
	for i, state := range []string{"gap", "reconciled"} {
		when := historyTime([]string{"10:04:00", "10:06:00"}[i])
		if _, err := store.Mark(stream.SourceSignal{SourceID: "business-ledger", State: state, At: when, KnownAt: when, EvidenceRef: state}); err != nil {
			t.Error(err)
		}
		p, err := store.PrepareDynamic(ctx, at, at)
		if err != nil || !p.Ready || p.ActiveGaps != 1-i {
			t.Error(p, err)
		}
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	p, err = reader.PrepareDynamic(ctx, at, at)
	if err != nil || !p.Ready || p.TailState != "load" || p.TailRows < 1 || p.Generation != start+3 {
		t.Fatal(p, err)
	}
	var timing stream.QueryTiming
	page, err := reader.PageWithReuse(ctx, scaleTask(0), at, at, stream.QueryOptions{CompareFull: true, Timing: &timing})
	if err != nil || timing.TailState != "reuse" || timing.SourceRead != 0 || !slices.Contains(page.ReasonCodes, "authorization_revoked_at_attempt") {
		t.Fatal(timing, err)
	}
	witness, err := reader.QueryWithOptions(ctx, scaleTask(0), at, at, stream.QueryOptions{CompareFull: true, EventOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	expected, err := witness.FirstPage()
	if err != nil || !reflect.DeepEqual(expected, page) {
		t.Fatal("prepared page mismatch", err)
	}
}
