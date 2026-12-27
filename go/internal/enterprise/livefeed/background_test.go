package livefeed

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/preflight"
)

func TestBackgroundPreflightCheckpointRecovery(t *testing.T) {
	f := billing(t)
	f.appendN(t, "ledger", 263, nil)
	scopes := []ingest.Scope{f.req.Scope}
	check := func(covered, pending uint64, blocked int) {
		t.Helper()
		progress, err := f.s.PreflightProgress(t.Context(), scopes)
		if err != nil || len(progress) != 1 {
			t.Fatalf("progress unavailable: %v", err)
		}
		p := progress[0]
		if p.Scope != f.req.Scope || p.PendingBatches != pending ||
			p.CheckpointedBatches != covered || p.BlockedSources != blocked || p.RelevantSources != 7 {
			t.Fatalf("unexpected progress %+v", p)
		}
	}
	advance := func(limit int, want uint64) {
		t.Helper()
		applied, err := f.s.AdvancePreflight(t.Context(), f.req.Scope, limit)
		if err != nil || applied != want {
			t.Fatalf("advance applied %d, wanted %d: %v", applied, want, err)
		}
	}
	check(0, 270, 0)
	advance(3, 3)
	f.restart(t)
	check(3, 267, 0)
	advance(127, 127)
	advance(MaxPreflightSegmentBatches, 128)
	advance(MaxPreflightSegmentBatches, 12)
	advance(1, 0)
	check(270, 0, 0)
	d, work := f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 0 || work.Reused != 270 {
		t.Fatalf("review repeated checkpoint work %+v", work)
	}
	compareReplay(t, d, f.replay(t))
	// A gap must prevent a valid tail from being applied on the same scope.
	f.send(t, "grants", 3, 409, "sequence_gap")
	f.send(t, "ledger", 265, 201, "accepted")
	advance(3, 0)
	check(270, 1, 1)
	f.send(t, "grants", 2, 201, "accepted")
	advance(3, 0)
	f.send(t, "grants", 3, 201, "accepted")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.s.AdvancePreflight(ctx, f.req.Scope, 3); err == nil {
		t.Fatal("canceled background advance succeeded")
	}
	check(270, 3, 0)
	advance(3, 3)
	check(273, 0, 0)
	f.restart(t)
	advance(3, 0)
	d, work = f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 0 || work.Reused != 273 {
		t.Fatalf("recovered review repeated checkpoint work %+v", work)
	}
	compareReplay(t, d, f.replay(t))
}

// Expiry hides public operational counts without changing historical work
// accounting or committing a new checkpoint through an inactive source.
func TestPreflightProgressSourceExpiry(t *testing.T) {
	f := billing(t)
	if applied, err := f.s.AdvancePreflight(t.Context(), f.req.Scope, MaxPreflightSegmentBatches); err != nil || applied != 7 {
		t.Fatalf("advance failed: %d %v", applied, err)
	}
	f.send(t, "ledger", 2, 201, "accepted")
	index := slices.IndexFunc(f.cfg.Grants, func(grant Grant) bool { return grant.SourceID == "ledger" })
	if index < 0 {
		t.Fatal("missing ledger grant")
	}
	grant := &f.cfg.Grants[index]
	grant.Generation++
	grant.TokenSHA256 = digest(token("expiring-ledger"))
	grant.ExpiresAt = f.now.Add(time.Second)
	if err := f.s.Reload(f.cfg); err != nil {
		t.Fatal(err)
	}
	check := func(wantCovered, wantPending uint64, wantBlocked int) {
		t.Helper()
		progress, err := f.s.PreflightProgress(t.Context(), []ingest.Scope{f.req.Scope})
		if err != nil || len(progress) != 1 {
			t.Fatalf("progress unavailable: %v", err)
		}
		report := progress[0]
		if report.CheckpointedBatches != wantCovered || report.PendingBatches != wantPending ||
			report.BlockedSources != wantBlocked || report.RelevantSources != 7 {
			t.Fatalf("unexpected progress: %+v", report)
		}
	}
	check(7, 1, 0)
	f.now = grant.ExpiresAt
	check(6, 0, 1)
	if applied, err := f.s.AdvancePreflight(t.Context(), f.req.Scope, MaxPreflightSegmentBatches); err != nil || applied != 0 {
		t.Fatalf("inactive source advanced checkpoint: %d %v", applied, err)
	}
	held, stats := f.check(t, preflight.Hold, "source_inactive")
	if len(held.Evidence) != 0 || stats.ReadBatches != 0 || stats.Reused != 7 || stats.Pending != 1 {
		t.Fatalf("inactive review leaked evidence or lost historical checkpoint accounting: %+v", stats)
	}
	f.restart(t)
	check(6, 0, 1)
}

func TestBackgroundAndRequestShareCheckpoint(t *testing.T) {
	f := billing(t)
	f.appendN(t, "ledger", 300, nil)
	type result struct {
		applied  uint64
		err      error
		decision *preflight.Decision
	}
	results := make(chan result, 3)
	for range 2 {
		go func() {
			applied, err := f.s.AdvancePreflight(t.Context(), f.req.Scope, MaxPreflightSegmentBatches)
			results <- result{applied: applied, err: err}
		}()
	}
	go func() {
		d, _, stats, err := f.s.EvaluatePreflight(t.Context(), f.req, time.Minute, f.consumer)
		results <- result{applied: stats.Applied, err: err, decision: &d}
	}()
	var applied uint64
	for range 3 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		applied += r.applied
		if r.decision != nil {
			compareReplay(t, *r.decision, f.replay(t))
		}
	}
	if applied != 307 {
		t.Fatalf("concurrent checkpoint work applied %d of 307 batches", applied)
	}
	d, work := f.check(t, preflight.Allow, "authorization_verified")
	if work.Applied != 0 || work.Reused != applied {
		t.Fatalf("completed checkpoint repeated work %+v", work)
	}
	compareReplay(t, d, f.replay(t))
}
