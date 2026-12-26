package refundreview

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestReplayTimeline(t *testing.T) {
	result, err := ReplayTimeline(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile("../workbench/sample/refund-behavior.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, native := range [][]byte{original, jsonOf(t, example(t, "default"))} {
		digest, err := evidence.HashJSON(native)
		if err != nil || digest != result.OriginalDigest {
			t.Fatalf("original report did not match %q: %v", result.OriginalDigest, err)
		}
	}
	if len(result.Original) != 4 || len(result.Control) != 4 {
		t.Fatalf("incomplete or mixed ledgers: %s", jsonOf(t, result))
	}
	want := []struct {
		stage                     string
		minute, knownSeconds      int
		generation                uint64
		decision, reason, missing string
		transactions, citations   int
		gross, excess             string
	}{
		{"attempted", 1, 0, 7, "unknown", "business_effect_missing", "", 0, 8, "null", "null"},
		{"first_settlement", 2, 0, 7, "unknown", "business_effect_missing", "", 1, 9, "null", "null"},
		{"second_settlement", 3, 0, 7, "violated", "amount_limit_exceeded", "", 2, 10, "12000", "2000"},
		{"original", 10, 0, 7, "violated", "amount_limit_exceeded", "", 2, 10, "12000", "2000"},
		{"balanced", 10, 0, 7, "satisfied", "", "", 2, 10, "10000", "0"},
		{"interrupted", 10, 15, 8, "unknown", "", "business-ledger", 2, 10, "10000", "0"},
		{"reconciled", 10, 45, 9, "satisfied", "", "", 2, 10, "10000", "0"},
		{"revoked", 10, 60, 10, "violated", "authorization_revoked_at_attempt", "", 2, 11, "10000", "0"},
	}
	for i, w := range slices.Concat(result.Original, result.Control) {
		tc := want[i]
		at := time.Date(2026, 12, 20, 10, tc.minute, 0, 0, time.UTC)
		known := time.Date(2026, 12, 20, 10, 10, tc.knownSeconds, 0, time.UTC)
		reasons, gaps := []string{}, []string{}
		if tc.reason != "" {
			reasons = append(reasons, tc.reason)
		}
		if tc.missing != "" {
			gaps = append(gaps, tc.missing)
		}
		if w.Stage != tc.stage || !w.At.Equal(at) || !w.KnownAt.Equal(known) ||
			w.Generation != tc.generation || !w.FullReplay || w.Decision != tc.decision ||
			!reflect.DeepEqual(w.Reasons, reasons) || !reflect.DeepEqual(w.Gaps, gaps) ||
			w.Calls != 2 || w.Transactions != tc.transactions || w.Unresolved != 0 || w.Citations != tc.citations ||
			w.Currency != "CNY" || string(jsonOf(t, w.GrossMinor)) != tc.gross ||
			string(jsonOf(t, w.NetMinor)) != tc.gross || string(jsonOf(t, w.ExcessMinor)) != tc.excess {
			t.Errorf("unexpected %s: %s", tc.stage, jsonOf(t, w))
		}
		t.Logf("%s · %s / %s · generation=%d decision=%s transactions=%d net_minor=%s citations=%d",
			w.Stage, w.At.Format(time.TimeOnly), w.KnownAt.Format(time.TimeOnly), w.Generation, w.Decision, w.Transactions, jsonOf(t, w.NetMinor), w.Citations)
	}
}

// Reopen after receiving every packet and both control signals. Query older
// cutoffs in reverse order and compare complete native reports, not just totals.
func TestTimelineReopenAndRedelivery(t *testing.T) {
	for _, name := range []string{"default", "late-revocation"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "timeline.db")
			windows, _, err := replayTrack(t.Context(), path, name)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := Scenario(name)
			if err != nil {
				t.Fatal(err)
			}
			in, err := decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			s, err := stream.Open(path, in.Policy, in.Scope, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			}()
			if len(windows) != 4 {
				t.Fatalf("incomplete %s replay", name)
			}
			generation := windows[len(windows)-1].Generation
			// A retry may arrive out of order. It cannot republish evidence.
			initial, late, err := timelineExports(in)
			if err != nil {
				t.Fatal(err)
			}
			packets := slices.Concat(initial, late)
			slices.Reverse(packets)
			commits, err := s.AppendBatch(packets, in.KnownAt)
			if err != nil || len(commits) != len(in.Exports) {
				t.Fatalf("retry packet count %d: %v", len(commits), err)
			}
			for _, c := range commits {
				if !c.Replayed || c.Generation != generation || c.Observations != 0 {
					t.Fatalf("non-idempotent redelivery: %+v", c)
				}
			}
			if name == "late-revocation" {
				for _, step := range slices.Backward(timelineSteps(in, true)) {
					if step.marker == nil {
						continue
					}
					c, err := s.Mark(*step.marker)
					if err != nil || !c.Replayed || c.Generation != generation {
						t.Fatalf("repeated source marker %+v: %v", c, err)
					}
				}
			}
			for _, w := range slices.Backward(windows) {
				snap, err := s.Query(t.Context(), in.RootTaskID, w.At, w.KnownAt, true)
				if err != nil {
					t.Fatal(err)
				}
				ref := in
				ref.At, ref.KnownAt = w.At, w.KnownAt
				full := replay(t, jsonOf(t, ref))
				if !bytes.Equal(jsonOf(t, snap.Report), jsonOf(t, full)) {
					t.Fatalf("full snapshot differs from native review at %s", w.Stage)
				}
				if w.Stage == "interrupted" && (full.Decision != "satisfied" || len(snap.Gaps) != 1 ||
					snap.Gaps[0].EvidenceRef != "synthetic-ledger-interruption") {
					t.Fatal("the coverage hold must leave the independent settlement report intact")
				}
				// Generation identifies the current store, not the cutoff.
				w.Generation = generation
				if !reflect.DeepEqual(projectWindow(w.Stage, snap), w) {
					t.Fatalf("recovered %s did not reproduce the earlier window", w.Stage)
				}
			}
			if name == "default" {
				m := stream.SourceSignal{SourceID: "business-ledger", State: "gap", At: in.At, KnownAt: in.KnownAt, EvidenceRef: "synthetic-disruption"}
				if _, err := s.Mark(m); err != nil {
					t.Fatal(err)
				}
				snap, err := s.Query(t.Context(), in.RootTaskID, in.At, in.KnownAt, true)
				if err != nil || len(snap.Gaps) != 1 || snap.Decision != "violated" {
					t.Fatalf("gap hid a known violation: %v", err)
				}
			}
		})
	}
}

// Cancel at a deterministic boundary while the second database is open.
// No timing assumptions or races with a polling goroutine are necessary.
type cancelControl struct {
	context.Context
	cancel context.CancelFunc
	root   string
}

func (c cancelControl) Err() error {
	dirs, _ := os.ReadDir(c.root)
	for _, dir := range dirs {
		if _, err := os.Stat(filepath.Join(c.root, dir.Name(), "control.db")); err == nil {
			c.cancel()
		}
	}
	return c.Context.Err()
}

func TestTimelineCancellationAndCleanup(t *testing.T) {
	root := t.TempDir()
	setTemp := func(path string) {
		for _, v := range []string{"TMPDIR", "TEMP", "TMP"} {
			t.Setenv(v, path)
		}
	}
	setTemp(root)
	checkEmpty := func() {
		t.Helper()
		files, err := os.ReadDir(root)
		if err != nil || len(files) != 0 {
			t.Fatalf("temporary workspace not empty: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if got, err := ReplayTimeline(cancelControl{ctx, cancel, root}); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, Timeline{}) {
		t.Fatalf("partial or successful result on cancellation: %v", err)
	}
	checkEmpty()
	if _, err := ReplayTimeline(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("already canceled")
	}
	checkEmpty()
	if _, err := ReplayTimeline(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkEmpty()
	setTemp(filepath.Join(root, "absent"))
	if got, err := ReplayTimeline(t.Context()); err != errTimeline || !reflect.DeepEqual(got, Timeline{}) {
		t.Fatal("a failed temporary directory returned a result or filesystem detail")
	}
	checkEmpty()
}

func TestTimelineConcurrentReaders(t *testing.T) {
	// Separate stores and slices prevent a reader from changing another's
	// results or making a late source visible in another replay.
	type run struct {
		result Timeline
		err    error
	}
	finished := make(chan run, 2)
	for range cap(finished) {
		go func() {
			got, err := ReplayTimeline(t.Context())
			finished <- run{got, err}
		}()
	}
	a, b := <-finished, <-finished
	if a.err != nil || b.err != nil || !reflect.DeepEqual(a.result, b.result) {
		t.Fatalf("independent replays differed: %v, %v", a.err, b.err)
	}
	a.result.Control[1].Gaps[0] = "changed"
	*a.result.Original[3].GrossMinor = 1
	if b.result.Control[1].Gaps[0] != "business-ledger" || *b.result.Original[3].GrossMinor != 12000 {
		t.Fatal("concurrent replays shared mutable results")
	}
}
