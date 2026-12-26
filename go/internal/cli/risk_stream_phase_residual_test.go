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

// Recalculate #258 from the three original checked fresh runs only. This
// verifies published observations, without opening a store or timing new work.
func TestRefundPhaseResidualEvidence(t *testing.T) {
	runs := []struct {
		seed                 uint64
		over, worstSlot      int
		allP95, p95, lastP95 time.Duration
	}{
		{1582236524, 335, 30, 696_715_600, 526_252_300, 269_971_700},
		{857089304, 287, 146, 446_469_600, 343_558_300, 195_592_500},
		{1064129939, 190, 157, 486_520_200, 337_466_100, 128_272_100},
	}
	var elapsed, directory, payload, selection time.Duration
	var phases [6]time.Duration
	var largest [6]int
	var slow, tails, slowTails int
	for i, want := range runs {
		name := fmt.Sprintf("refund-phases-checked%d-fresh.json", i+1)
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", name))
		if err != nil {
			t.Fatal(err)
		}
		var s checkpointSamples
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		if s.Mode != "block-reference" || s.DigestMode != "checked" || s.Visibility != "fixed" ||
			s.Go != "go1.27.5" || s.Size != 3_221_225_472 || s.Open <= 0 || s.Ready != 0 || s.Preloaded != 0 ||
			s.Workers != 20 || s.Procs != 16 || s.Seed != want.seed || len(s.Details) != 500 ||
			!slices.Equal(s.Tasks, refundPhaseTasks(s.Seed)[:500]) || s.PrepareDynamic != 0 || s.Preparation != nil {
			t.Fatalf("%s: unexpected workload, task order or preparation", name)
		}
		checkLayoutTimings(t, s)
		firstSlow, waits, over := 0, 0, 0
		var firstTotal, firstSources time.Duration
		for slot, q := range s.Details {
			total := s.Total[slot]
			if !validRefundPhases(q, total, s.DigestMode) || q.Path != s.Path[slot] ||
				q.Sources != s.Proof[slot] || q.Relationships != s.Lookup[slot] ||
				q.JSON != s.Encoding[slot] || q.Evaluation != s.Evaluation[slot] {
				t.Fatalf("%s: inconsistent details at slot %d", name, slot)
			}
			// Slot w + 20*i belongs to worker w. Its first call can overlap
			// another worker's second call. There is no barrier between calls.
			if slot < s.Workers {
				firstTotal += total
				firstSources += q.Sources
				if q.SourceWait > 0 {
					waits++
				}
				if total > 100*time.Millisecond {
					firstSlow++
				}
				continue
			}
			elapsed += total
			directory += q.TaskDirectory
			payload += q.TaskPayload
			selection += q.Selection
			other := s.Remaining[slot] - q.Evaluation - q.FirstPage
			parts := [...]time.Duration{q.Sources, q.Relationships, q.Evaluation, q.FirstPage, q.JSON, other}
			for j, d := range parts {
				phases[j] += d
			}
			if q.Path == "tail" {
				tails++
			}
			if total > 100*time.Millisecond {
				over++
				largest[slices.Index(parts[:], slices.Max(parts[:]))]++
				if q.Path == "tail" {
					slowTails++
				}
			}
		}
		all, rest, last := slices.Clone(s.Total), slices.Clone(s.Total[s.Workers:]), slices.Clone(s.Total[400:])
		slices.Sort(all)
		slices.Sort(rest)
		slices.Sort(last)
		slow += over
		if firstSlow != 20 || waits != 19 || over != want.over || rest[455] != want.p95 || last[94] != want.lastP95 {
			t.Fatalf("%s: first slow=%d waits=%d later slow=%d p95=%v last100 p95=%v", name, firstSlow, waits, over, rest[455], last[94])
		}
		worst := slices.Index(s.Total, all[499])
		if all[474] != want.allP95 || worst != want.worstSlot || s.Path[worst] != "tail" {
			t.Fatalf("%s: full p95=%v max_slot=%d path=%s", name, all[474], worst, s.Path[worst])
		}
		t.Logf("%s all_p95_ms=%.4f first_sources=%.1f%% later_over_100=%d/480 p50_ms=%.4f p95_ms=%.4f p99_ms=%.4f last100_p95_ms=%.4f",
			name, ms(all[474]), 100*float64(firstSources)/float64(firstTotal), over, ms(rest[239]), ms(rest[455]), ms(rest[475]), ms(last[94]))
		t.Logf("max_slot=%d max_ms=%.4f selection_ms=%.4f", worst, ms(all[499]), ms(s.Details[worst].Selection))
	}
	if slow != 812 || tails != 14 || slowTails != 13 || largest != [6]int{10, 402, 302, 84, 3, 11} {
		t.Fatalf("later slow=%d tail slow=%d/%d largest phases=%v", slow, slowTails, tails, largest)
	}
	pct := func(d time.Duration) float64 { return 100 * float64(d) / float64(elapsed) }
	t.Logf("later over_100=%d/1440 tail=%d/%d largest=%v sources=%.1f%% relationships=%.1f%% evaluation=%.1f%% first_page=%.1f%% json=%.1f%% other=%.1f%%",
		slow, slowTails, tails, largest, pct(phases[0]), pct(phases[1]), pct(phases[2]), pct(phases[3]), pct(phases[4]), pct(phases[5]))
	t.Logf("within relationships, same denominator: directory=%.1f%% payload=%.1f%% selection=%.1f%%", pct(directory), pct(payload), pct(selection))
}
