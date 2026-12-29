package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// Full replay is deliberately outside the timed mixed workload. The two
// current-time witnesses include an affected task and an unaffected task.
func verifyMixedNextFinal(t *testing.T, store *stream.Store, generation uint64, observations int) {
	t.Helper()
	cases := mixedNextCases()
	for _, slot := range []int{0, 3} {
		c := cases[slot]
		got, err := readMixedNext(t.Context(), store, c, false, false)
		wantCount, wantPath := 100, "block"
		if slot == 0 {
			wantCount += int(generation - mixedNextBase)
			wantPath = "tail"
			if generation-mixedNextBase > 64 {
				wantPath = "delta"
			}
		}
		if err != nil || got.Generation != generation || got.Selected != wantCount ||
			got.Revoked != (slot == 0) || got.Timing.Path != wantPath || got.Timing.TaskCompactState == "" {
			t.Fatalf("ordinary checked witness for task %d: generation=%d selected=%d path=%s: %v",
				c.Task, got.Generation, got.Selected, got.Timing.Path, err)
		}
		// An event-only selection must independently match the complete
		// authoritative replay in the same read transaction. Its reference
		// encoder then supplies the exact ordinary page and full digest.
		want, err := readMixedNext(t.Context(), store, c, true, true)
		if err != nil || want.Timing.Path != "event" || want.Timing.ReplayObservations != observations {
			t.Fatalf("event and complete replay witness for task %d: observations=%d expected=%d: %v",
				c.Task, want.Timing.ReplayObservations, observations, err)
		}
		checkMixedNext(t, got, want)
		t.Logf("task=%s generation=%d ordinary_path=%s event_path=%s full_replay_observations=%d selected=%d revoked=%t checked_page_sha256=%s full_report_digest=%s ordinary_ms=%.4f event_and_full_replay_ms=%.4f",
			scaleTask(c.Task), got.Generation, got.Timing.Path, want.Timing.Path, want.Timing.ReplayObservations,
			got.Selected, got.Revoked, got.PageSHA256, got.ReportDigest, ms(got.Total), ms(want.Total))
	}
}

func TestRefundMixedNextFinalWitness(t *testing.T) {
	_, policy := readRefundPolicy(t)
	path := filepath.Join(t.TempDir(), "local.db")
	store := refundPhaseFixture(t, path, mixedNextBase)
	if _, err := store.RepackTaskDirectory(t.Context()); err != nil {
		t.Fatal(err)
	}
	const writes = 4
	for i := range writes {
		appendRefund(t, store, "business-approvals", mixedNextExport(t, policy, i))
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	verifyMixedNextFinal(t, reader, mixedNextBase+writes, 2430+writes*4)
}

// Verify the separately produced, closed, disposable mixed scale copy.
// Open read-only and never accept the frozen source as a test destination.
func TestVerifyRefundMixedNextScale(t *testing.T) {
	path := os.Getenv("CATCHCLAW_REFUND_MIXED_NEXT_VERIFY_COPY")
	if path == "" {
		t.Skip("select the closed mixed scale copy after the chosen experiment")
	}
	if name := filepath.Base(path); name != "mixed-next-428.db" && name != "mixed-continuous-428.db" {
		t.Fatal("verification requires the separate mixed-next-428.db or mixed-continuous-428.db copy")
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Fatal("verification requires an existing regular file", err)
	}
	_, policy := readRefundPolicy(t)
	reader, err := stream.Open(path, policy, refundScope, true)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	_, rounds, err := mixedMeasurementProfile(os.Getenv("CATCHCLAW_REFUND_MIXED_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	verifyMixedNextFinal(t, reader, mixedNextBase+uint64(rounds), 1_000_109+rounds*4)
}
