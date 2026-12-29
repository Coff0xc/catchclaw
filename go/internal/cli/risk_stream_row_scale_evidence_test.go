package cli

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80RowScaleEvidence(t *testing.T) {
	type expectedRun struct {
		p95, first, later time.Duration
		slow              int
		allocated         uint64
	}
	expected := map[string][]expectedRun{
		"base": {
			{103709600, 1456758300, 74817700, 27, 1990853},
			{34158300, 1127917800, 25002400, 20, 2001468},
			{22364900, 417665600, 18303500, 20, 1983805},
		},
		"candidate": {
			{38135100, 736751100, 28472800, 20, 1950625},
			{41117600, 48370000, 33283100, 0, 1925024},
			{25288800, 26454000, 19706700, 20, 1919508},
		},
	}
	for round, tailCount := range []int{6, 4, 4} {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", round+1))
		for _, arm := range []string{"base", "candidate"} {
			name := fmt.Sprintf("ap80-row-scale-%s%d-fresh", arm, round+1)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				loads, reuses, tails := 0, 0, 0
				for slot, q := range s.Details {
					if q.TaskBasePackState != "read" || q.TailState != "" || q.TaskDelta+q.TaskLookup != q.TaskDirectory {
						t.Fatalf("unexpected prepared-base state at slot %d", slot)
					}
					switch q.TaskCompactState {
					case "load":
						loads++
					case "reuse":
						reuses++
					default:
						t.Fatalf("missing compact state at slot %d", slot)
					}
					if q.Path == "tail" {
						tails++
						if q.TailPackState != "read" {
							t.Fatalf("missing packed tail at slot %d", slot)
						}
					} else if q.TailPackState == "read" {
						t.Fatalf("packed tail outside tail path at slot %d", slot)
					}
				}
				if loads != 1 || reuses != 499 || tails != tailCount {
					t.Fatalf("unexpected layout selections: %d/%d/%d", loads, reuses, tails)
				}
				all, first, later := slices.Clone(s.Total), slices.Clone(s.Total[:20]), slices.Clone(s.Total[20:])
				slices.Sort(all)
				slices.Sort(first)
				slices.Sort(later)
				want := expected[arm][round]
				if all[474] != want.p95 || first[18] != want.first || later[455] != want.later || slow != want.slow || s.BytesPerQuery != want.allocated {
					t.Fatalf("archived measurement differs: %v/%v/%v/%d/%d", all[474], first[18], later[455], slow, s.BytesPerQuery)
				}
				if arm == "candidate" && all[474] > 100*time.Millisecond {
					t.Fatal("archived candidate exceeded the measured threshold")
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f later_p95_ms=%.4f over100=%d mean_alloc=%d", ms(want.p95), ms(want.first), ms(want.later), slow, s.BytesPerQuery)
			})
		}
	}
}
