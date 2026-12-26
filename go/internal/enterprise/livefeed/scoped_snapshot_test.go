package livefeed

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func TestScopedSnapshotBudgetsAndMetadata(t *testing.T) {
	cfg := fixture(fixed)
	alpha, beta := cfg.Policy.Sources[0].Scope, cfg.Policy.Sources[1].Scope
	path := filepath.Join(t.TempDir(), "scopes.db")
	clock := func() time.Time { return fixed }
	s := openTest(t, path, cfg, clock)
	invoke(t, s, request("alpha", 1, body("alpha", 1)), 201, "accepted")
	first, err := s.SourceStates(t.Context(), []ingest.Scope{alpha})
	if err != nil || first.Complete || len(first.Batches) != 0 || len(first.Sources) != 1 || first.Sources[0].LastSequence != 1 {
		t.Fatalf("metadata after first commit: %+v %v", first, err)
	}
	// Place more than a full snapshot of the other connector after alpha.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		m, err := load(tx, s.reg, fixed)
		if err != nil {
			return err
		}
		for i := 1; i <= MaxSnapshotBatches+1; i++ {
			b, err := ingest.NormalizeRuntime(s.reg.producers["beta"].route, []byte(body("beta", i)), fixed)
			if err != nil {
				return err
			}
			if err := commitBatch(t.Context(), tx, m, m.Sources["beta"], b, fixed); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, path, cfg, clock)
	global := view(t, s, 0)
	if global.Complete || len(global.Batches) != MaxSnapshotBatches || len(global.Sources) != 2 || global.Batches[0].Sequence != 2 {
		t.Fatal("global cap or registration changed")
	}
	small, err := s.SnapshotScoped(t.Context(), 1, []ingest.Scope{alpha})
	if err != nil || !small.Complete || len(small.Batches) != 1 || small.Batches[0].Batch.Run.SourceID != "alpha" ||
		!slices.Equal(small.Sources, first.Sources) || small.Generation != global.Generation {
		t.Fatalf("unrelated traffic displaced selected evidence: %v", err)
	}
	state, err := s.SourceStates(t.Context(), []ingest.Scope{alpha})
	if err != nil || state.Complete || state.Batches == nil || len(state.Batches) != 0 || state.Generation == first.Generation ||
		state.Generation != global.Generation || !slices.Equal(first.Sources, state.Sources) {
		t.Fatal("unrelated commit changed selected metadata or leaked evidence")
	}
	for _, scopes := range [][]ingest.Scope{{beta}, {beta, alpha}} {
		suffix, err := s.SnapshotScoped(t.Context(), 2, scopes)
		if err != nil || suffix.Complete || len(suffix.Sources) != len(scopes) || len(suffix.Batches) != 2 ||
			suffix.Batches[0].Sequence != MaxSnapshotBatches || suffix.Batches[1].Sequence != MaxSnapshotBatches+1 {
			t.Fatalf("budget expansion or incorrect suffix order: %v", err)
		}
	}
	// Remove a receipt from this disposable fixture. Only readers requesting
	// beta evidence should have to follow it, never a metadata-only reader.
	if err := s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(receipts).Delete(receiptKey("beta", MaxSnapshotBatches+1))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Snapshot(t.Context(), 1); err != errCorrupt {
		t.Fatalf("global snapshot skipped missing receipt: %v", err)
	}
	if _, err := s.SnapshotScoped(t.Context(), 1, []ingest.Scope{beta}); err != errCorrupt {
		t.Fatalf("lost receipt served: %v", err)
	}
	if got, err := s.SnapshotScoped(t.Context(), 1, []ingest.Scope{alpha}); err != nil || !got.Complete || len(got.Batches) != 1 {
		t.Fatal("scope read touched another connector's receipt")
	}
	if got, err := s.SourceStates(t.Context(), []ingest.Scope{beta}); err != nil || got.Complete || len(got.Batches) != 0 ||
		len(got.Sources) != 1 || got.Sources[0].LastSequence != MaxSnapshotBatches+1 {
		t.Fatalf("metadata read followed receipt history: %v", err)
	}
	t.Logf("global=%d truncated, selected=%d complete, state=%d batches, generation=%d",
		len(global.Batches), len(small.Batches), len(state.Batches), state.Generation)
}

func TestScopedSnapshotSelectionAndRevocation(t *testing.T) {
	cfg := fixture(fixed)
	// Same connector name in two environments. Scope equality needs both.
	cfg.Policy.Sources[1].Scope.Connector = "alpha"
	cfg.Policy.Sources[1].Scope.Environment = "second"
	a, b := cfg.Policy.Sources[0].Scope, cfg.Policy.Sources[1].Scope
	s := openTest(t, filepath.Join(t.TempDir(), "scopes.db"), cfg, func() time.Time { return fixed })
	invoke(t, s, request("alpha", 1, body("alpha", 1)), 201, "accepted")
	change := strings.NewReplacer(`"connector":"beta"`, `"connector":"alpha"`, "prod-sim", "second")
	invoke(t, s, request("beta", 1, change.Replace(body("beta", 1))), 201, "accepted")
	invoke(t, s, request("beta", 3, change.Replace(body("beta", 3))), 409, "sequence_gap")
	both, err := s.SnapshotScoped(t.Context(), 0, []ingest.Scope{b, a})
	if err != nil || !both.Complete || len(both.Batches) != 2 || len(both.Sources) != 2 ||
		both.Sources[0].Scope != a || both.Sources[0].Gap || !both.Sources[1].Gap {
		t.Fatalf("selection mix-up: %v", err)
	}
	cfg.Grants[1].Generation++
	cfg.Grants[1].Revoked = true
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	active, err := s.SnapshotScoped(t.Context(), 0, []ingest.Scope{a})
	if err != nil || len(active.Batches) != 1 || len(active.Sources) != 1 || active.Sources[0] != both.Sources[0] ||
		active.Generation == both.Generation || !active.Complete {
		t.Fatal("other grant changed selected evidence")
	}
	inactive, err := s.SnapshotScoped(t.Context(), 0, []ingest.Scope{b})
	if err != nil || len(inactive.Batches) != 0 || len(inactive.Sources) != 1 || inactive.Sources[0].Active ||
		!inactive.Sources[0].Gap || inactive.Sources[0].LastSequence != 1 {
		t.Fatal("revoked scope exposed evidence or concealed gap")
	}
	if after, err := s.SourceStates(t.Context(), []ingest.Scope{b}); err != nil || after.Complete || len(after.Batches) != 0 ||
		!slices.Equal(after.Sources, inactive.Sources) {
		t.Fatal("authority recheck lost the revoked source")
	}
	unknown := ingest.Scope{Connector: "other", Environment: a.Environment}
	for _, scopes := range [][]ingest.Scope{nil, {}, {{}}, {a, a}, {a, unknown}, {unknown}, {{Connector: "alpha"}}, {{Environment: "prod-sim"}}} {
		if got, err := s.SnapshotScoped(t.Context(), 1, scopes); err != errScope || got.Generation != 0 || len(got.Sources)+len(got.Batches) != 0 {
			t.Fatalf("invalid selection widened: %+v %v", scopes, err)
		}
		if got, err := s.SourceStates(t.Context(), scopes); err != errScope || got.Generation != 0 || len(got.Sources)+len(got.Batches) != 0 {
			t.Fatalf("invalid state request widened: %+v %v", scopes, err)
		}
	}
	if _, err := s.SnapshotScoped(t.Context(), -1, []ingest.Scope{a}); err != errLimit {
		t.Fatalf("negative limit: %v", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SourceStates(canceled, []ingest.Scope{a}); err != context.Canceled {
		t.Fatalf("cancellation ignored: %v", err)
	}
	if got := view(t, s, 0); len(got.Sources) != 2 || len(got.Batches) != 1 || got.Generation != active.Generation {
		t.Fatal("scoped access mutated global state")
	}
}

func TestScopedSnapshotAuthorityEdges(t *testing.T) {
	cfg := fixture(fixed)
	cfg.Grants[1].ExpiresAt = fixed.Add(time.Minute)
	a, b := cfg.Policy.Sources[0].Scope, cfg.Policy.Sources[1].Scope
	for _, selected := range []ingest.Scope{a, b} {
		calls := 0
		clock := func() time.Time {
			calls++
			if calls <= 2 {
				return fixed
			}
			return cfg.Grants[1].ExpiresAt
		}
		s := openTest(t, filepath.Join(t.TempDir(), "edge.db"), cfg, clock)
		got, err := s.SnapshotScoped(t.Context(), 0, []ingest.Scope{selected})
		if selected == b {
			if err != reason("snapshot_changed") || got.Generation != 0 {
				t.Fatalf("selected expiry missed: %v", err)
			}
		} else if err != nil || got.Generation != 1 || len(got.Sources) != 1 || !got.Sources[0].Active {
			t.Fatalf("unrelated grant interrupted selected evidence: %v", err)
		}
		states, err := s.SourceStates(t.Context(), []ingest.Scope{selected})
		if err != nil || states.Generation != 2 || states.Sources[0].Active != (selected == a) {
			t.Fatal("global generation or selected activity not current")
		}
	}

	cfg = fixture(fixed)
	cfg.Policy.Sources[1].Scope = a
	s := openTest(t, filepath.Join(t.TempDir(), "shared.db"), cfg, func() time.Time { return fixed })
	got, err := s.SourceStates(t.Context(), []ingest.Scope{a})
	if err != nil || len(got.Sources) != 2 || got.Complete {
		t.Fatalf("dropped a producer in the selected scope: %v", err)
	}
}
