package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// These are measurements of the dynamic reader on a read-only copy. The
// old checkpoint fixture pins task order, not an assumed checkpoint hit.
func readRefundPhaseSample(t *testing.T, name string) checkpointSamples {
	t.Helper()
	path := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var sample checkpointSamples
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Open *time.Duration `json:"open_ns"`
	}
	if err := json.Unmarshal(raw, &recorded); err != nil || recorded.Open == nil || *recorded.Open != sample.Open {
		t.Fatalf("missing open interval in %s", name)
	}
	return sample
}

func verifyRefundPhaseDetails(t *testing.T, s checkpointSamples, digest string) int {
	t.Helper()
	checkLayoutTimings(t, s)
	loads, slow := 0, 0
	for slot, q := range s.Details {
		if !validRefundPhases(q, s.Total[slot], digest) || q.Path != s.Path[slot] ||
			q.Sources != s.Proof[slot] || q.Relationships != s.Lookup[slot] ||
			q.JSON != s.Encoding[slot] || q.Evaluation != s.Evaluation[slot] ||
			q.ReportDigest < 0 || q.FirstPage < q.ReportDigest {
			t.Fatalf("inconsistent measurement at slot %d", slot)
		}
		if q.SourceRead > 0 {
			loads++
		}
		if s.Total[slot] > 100*time.Millisecond {
			slow++
		}
	}
	if loads != 1 {
		t.Fatalf("unexpected recorded source directory reads %d", loads)
	}
	return slow
}

func TestRefundPhaseEvidence(t *testing.T) {
	for n := 1; n <= 3; n++ {
		taskSet := readRefundPhaseSample(t, fmt.Sprintf("checkpoint-run%d", n))
		for _, phase := range []string{"fresh", "moving", "repeat"} {
			cutoff := "fixed"
			if phase == "moving" {
				cutoff = "moving"
			}
			witness := readRefundPhaseSample(t, fmt.Sprintf("visibility-candidate%d-%s", n, phase))
			modes := []string{"reference", "checked"}
			if n == 1 && phase == "fresh" {
				modes = append(modes, "interrupted")
			}
			for _, mode := range modes {
				name := fmt.Sprintf("phases-%s%d-%s", mode, n, phase)
				digest := mode
				if mode == "interrupted" {
					// The external post-run check incorrectly required every
					// duration to be positive. Preserve this complete process.
					name, digest = "phases-interrupted-fresh", "checked"
				}
				t.Run(name, func(t *testing.T) {
					s := readRefundPhaseSample(t, name)
					// Reopening a cached copy can be quicker than a single
					// clock tick. The fresh opens all have nonzero intervals.
					if s.Mode != "block-reference" || s.Visibility != cutoff || s.DigestMode != digest ||
						s.Seed != taskSet.Seed || s.Workers != 20 || s.Procs != 16 || s.Go != "go1.27.5" ||
						s.Size != 3221225472 || s.Preloaded != 0 || s.Ready != 0 || s.PrepareDynamic != 0 ||
						s.Preparation != nil || s.BytesPerQuery == 0 || s.Open < 0 || (phase == "fresh" && s.Open == 0) || s.Wall <= 0 ||
						len(s.Tasks) != 500 || len(s.Details) != 500 || len(s.Path) != 500 || len(s.Evaluation) != 500 ||
						!slices.Equal(s.Tasks, taskSet.Tasks) || s.ResponseDigest != witness.ResponseDigest {
						t.Fatal("unexpected workload, preparation or ordered page digest")
					}
					slow := verifyRefundPhaseDetails(t, s, digest)
					first, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total)
					slices.Sort(first)
					slices.Sort(all)
					t.Logf("first_p95_ms=%.4f p95_ms=%.4f p99_ms=%.4f over_100=%d wall_ms=%.4f mean_alloc=%d",
						ms(first[18]), ms(all[474]), ms(all[494]), slow, ms(s.Wall), s.BytesPerQuery)
				})
			}
		}
	}
}

// Revalidate the six actual new-file samples without opening the million-event
// store. The historical witness independently pins each task order and page
// digest. Latency remains measured evidence, including failed target samples.
func checkCanonicalScaleSample(t *testing.T, s, witness checkpointSamples, procs int) {
	t.Helper()
	if s.Mode != "block-reference" || s.Visibility != "fixed" || s.DigestMode != "checked" ||
		s.Seed != witness.Seed || s.Workers != 20 || s.Procs != procs || s.Go != "go1.27.3" ||
		s.Size != 3221225472 || s.Preloaded != 0 || s.Ready != 0 || s.PrepareDynamic != 0 ||
		s.Preparation != nil || s.BytesPerQuery == 0 || s.Open <= 0 || s.Wall <= 0 ||
		len(s.Tasks) != 500 || len(s.Details) != 500 || len(s.Path) != 500 || len(s.Evaluation) != 500 ||
		!slices.Equal(s.Tasks, witness.Tasks) || s.ResponseDigest != witness.ResponseDigest {
		t.Fatal("unexpected workload, preparation or ordered page digest")
	}
}

func TestRefundCanonicalScaleEvidence(t *testing.T) {
	for n := 1; n <= 3; n++ {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", n))
		for _, arm := range []string{"before", "after"} {
			name := fmt.Sprintf("canonical-scale-%s%d-fresh", arm, n)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				first, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total)
				slices.Sort(first)
				slices.Sort(all)
				t.Logf("first_p95_ms=%.4f p50_ms=%.4f p95_ms=%.4f p99_ms=%.4f over_100=%d wall_ms=%.4f mean_alloc=%d",
					ms(first[18]), ms(all[249]), ms(all[474]), ms(all[494]), slow, ms(s.Wall), s.BytesPerQuery)
			})
		}
	}
	t.Run("post-upgrade-reference-compatibility", func(t *testing.T) {
		// This read used the retained reference directly with the updated
		// database dependency and two local processors, outside the fresh pairs.
		s := readRefundPhaseSample(t, "canonical-scale-final-compat")
		witness := readRefundPhaseSample(t, "phases-checked1-fresh")
		checkCanonicalScaleSample(t, s, witness, 2)
		verifyRefundPhaseDetails(t, s, "checked")
	})
}

// Both arms use the same instrumented reader and the historical ordered
// witnesses. The sort arm changes only the density threshold in a separate
// experiment build; its unsuccessful timing is preserved as measured.
func TestRefundAP80PhaseBreakdownEvidence(t *testing.T) {
	type expectedRun struct {
		p95  time.Duration
		slow int
	}
	expected := map[string][]expectedRun{
		"base": {{787375000, 261}, {576367800, 330}, {341875000, 180}},
		"sort": {{398732300, 106}, {83121200, 5}, {2030653600, 436}},
	}
	for n := 1; n <= 3; n++ {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", n))
		for _, arm := range []string{"base", "sort"} {
			name := fmt.Sprintf("ap80-phase-%s%d-fresh", arm, n)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				var delta, lookup, inflate, rows, extend time.Duration
				for slot, q := range s.Details {
					if q.TaskDelta+q.TaskLookup != q.TaskDirectory {
						t.Fatalf("incomplete task-directory breakdown at slot %d", slot)
					}
					delta += q.TaskDelta
					lookup += q.TaskLookup
					inflate += q.TaskInflate
					rows += q.TaskRows
					extend += q.TaskExtend
				}
				if delta <= 0 || lookup <= 0 || inflate <= 0 || rows <= 0 || extend <= 0 {
					t.Fatal("recorded task phases are absent")
				}
				all := slices.Clone(s.Total)
				slices.Sort(all)
				want := expected[arm][n-1]
				if all[474] != want.p95 || slow != want.slow {
					t.Fatalf("timing record differs from report: p95=%s slow=%d", all[474], slow)
				}
				t.Logf("p95_ms=%.4f over_100=%d", ms(all[474]), slow)
			})
		}
	}
}
