package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

func refundPhaseSettings(mode, digest, visibility string, reuse, prepare bool) error {
	if digest == "" && mode != "phase-replay" {
		return nil
	}
	if reuse || prepare || digest != "" && digest != "reference" && digest != "checked" {
		return fmt.Errorf("digest comparison requires reference or checked without reuse or preparation")
	}
	if mode == "phase-replay" && visibility == "" {
		return nil
	}
	if mode != "phase-replay" && mode != "block-reference" || visibility != "moving" && visibility != "fixed" {
		return fmt.Errorf("digest comparison requires the ordinary block reader with fixed or moving cutoffs")
	}
	return nil
}

// Durations are nested within the request. Timer resolution can produce zero
// for a completed phase. Confirm the actual digest implementation separately.
func validRefundPhases(q stream.QueryTiming, total time.Duration, digest string) bool {
	return (digest == "reference" || digest == "checked") && q.DigestPath == digest &&
		(q.Path == "block" || q.Path == "tail") && q.TailState == "" && q.ReplayObservations == 0 &&
		q.TailWait == 0 && q.TailRead == 0 && q.TailCheck == 0 && q.SegmentDirectory == 0 && q.SegmentPayload == 0 &&
		q.JSON >= 0 && q.Coverage >= 0 && q.Configuration >= 0 && q.TaskDirectory >= 0 && q.TaskPayload >= 0 && q.Selection >= 0 &&
		q.SourceWait+q.SourceRead+q.Coverage+q.Configuration <= q.Sources &&
		q.TaskDirectory+q.TaskPayload+q.Selection <= q.Relationships &&
		q.TaskDelta >= 0 && q.TaskLookup >= 0 && q.TaskDelta+q.TaskLookup <= q.TaskDirectory &&
		q.TaskInflate >= 0 && q.TaskRows >= 0 && q.TaskExtend >= 0 &&
		q.TaskInflate+q.TaskRows+q.TaskExtend <= q.Selection &&
		(q.TailPackState == "" || q.TailPackState == "read" && q.Path == "tail") &&
		q.TailScan >= 0 && q.TailBoundary >= 0 && q.TailScan+q.TailBoundary <= q.TaskExtend &&
		validQueryTiming(q, total-q.JSON)
}

// This explicit correctness witness is outside both timing runs. It uses no
// stored page, preload or tail reuse, including when the old checkpoint is stale.
func checkRefundPhaseReplay(t *testing.T, store *stream.Store, id int, generation uint64, observations int) {
	t.Helper()
	task, at := scaleTask(id), historyTime("10:10:00")
	wantPath, wantCount := "block", 100
	if id%mixedStride == 0 {
		wantPath, wantCount = "tail", 101
	}
	type result struct {
		snapshot stream.Snapshot
		page     stream.Page
		timing   stream.QueryTiming
		raw      []byte
		elapsed  time.Duration
	}
	read := func(replay, checked bool) result {
		t.Helper()
		var out result
		options := stream.QueryOptions{Timing: &out.timing, CompareFull: replay, EventOnly: replay}
		start := time.Now()
		snapshot, err := store.QueryWithOptions(t.Context(), task, at, at, options)
		if err != nil {
			t.Fatal(err)
		}
		out.snapshot = snapshot
		if checked {
			out.page, err = snapshot.FirstPageWithTiming(&out.timing, true)
		} else {
			out.page, err = snapshot.FirstPage()
		}
		if err != nil {
			t.Fatal(err)
		}
		out.raw, err = json.Marshal(out.page)
		out.elapsed = time.Since(start)
		if err != nil || snapshot.ComparedFullReplay != replay || out.page.ComparedFullReplay != replay ||
			snapshot.Generation != generation || snapshot.SelectedFacts != wantCount || out.page.RootTaskID != task ||
			out.page.Decision != "violated" || out.page.TransactionCount != 32 || out.page.GrossMinor == nil ||
			*out.page.GrossMinor != 3200 || !out.page.MoreEvidence || len(out.page.Evidence) != 50 ||
			slices.Contains(out.page.ReasonCodes, "authorization_revoked_at_attempt") != (id%mixedStride == 0) {
			t.Fatalf("unexpected refund witness for %s via %s: %v", task, out.timing.Path, err)
		}
		return out
	}
	a, b, full := read(false, false), read(false, true), read(true, false)
	if a.timing.Path != wantPath || b.timing.Path != wantPath || a.timing.TailState != "" || b.timing.TailState != "" ||
		full.timing.Path != "event" || full.timing.ReplayObservations != observations || b.timing.DigestPath != "checked" {
		t.Fatalf("unexpected paths or replay count: %+v %+v %+v", a.timing, b.timing, full.timing)
	}
	full.page.ComparedFullReplay = false
	normalized, err := json.Marshal(full.page)
	if err != nil || !bytes.Equal(a.raw, b.raw) || !bytes.Equal(a.raw, normalized) {
		t.Fatalf("first page mismatch for %s: %v", task, err)
	}
	canonical, err := json.Marshal(full.snapshot.Report)
	if err != nil {
		t.Fatal(err)
	}
	for _, snap := range []stream.Snapshot{a.snapshot, b.snapshot} {
		raw, err := json.Marshal(snap.Report)
		if err != nil || !bytes.Equal(raw, canonical) {
			t.Fatalf("full report mismatch for %s: %v", task, err)
		}
	}
	t.Logf("task=%s generation=%d path=%s selected=%d replayed=%d reference_ms=%.4f checked_ms=%.4f event_and_full_replay_ms=%.4f",
		task, generation, wantPath, a.snapshot.SelectedFacts, full.timing.ReplayObservations, ms(a.elapsed), ms(b.elapsed), ms(full.elapsed))
	t.Logf("reference_sha256=%x checked_sha256=%x event_sha256=%x normalized_event_sha256=%x report_digest=%s",
		sha256.Sum256(a.raw), sha256.Sum256(b.raw), sha256.Sum256(full.raw), sha256.Sum256(normalized), a.page.FullReportDigest)
}

func TestRefundPhaseReplaySmall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.db")
	buildTailFixture(t, path, 1)
	_, policy := readRefundPolicy(t)
	store, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, id := range []int{1, 0} {
		checkRefundPhaseReplay(t, store, id, 32, tailReaders*100+100+9)
	}
}

func TestRefundPhaseSelection(t *testing.T) {
	for seed, first := range map[uint64]int{1582236524: 513, 857089304: 6273, 1064129939: 2983} {
		ids := refundPhaseTasks(seed)
		if ids[0] != first {
			t.Errorf("seed %d first task %d", seed, ids[0])
		}
	}
	for _, digest := range []string{"reference", "checked"} {
		for _, visibility := range []string{"fixed", "moving"} {
			if err := refundPhaseSettings("block-reference", digest, visibility, false, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if refundPhaseSettings("phase-replay", "", "", false, false) != nil ||
		refundPhaseSettings("loaded-reference", "", "", true, true) != nil ||
		refundPhaseSettings("block-reference", "other", "fixed", false, false) == nil ||
		refundPhaseSettings("block-reference", "checked", "", false, false) == nil ||
		refundPhaseSettings("reference", "checked", "moving", false, false) == nil ||
		refundPhaseSettings("block-reference", "reference", "fixed", true, false) == nil ||
		refundPhaseSettings("phase-replay", "", "", false, true) == nil {
		t.Fatal("accepted an ambiguous phase or rejected a compatible prior mode")
	}
}
