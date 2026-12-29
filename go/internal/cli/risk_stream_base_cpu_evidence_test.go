package cli

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80BaseCPUEvidence(t *testing.T) {
	type expectedRun struct {
		p95, first, later time.Duration
		slow              int
		allocated         uint64
	}
	expected := map[string][]expectedRun{
		"base": {
			{38168300, 716292700, 27249300, 20, 2136101},
			{97447100, 166130400, 80964200, 23, 2145580},
			{330811900, 300881000, 330811900, 240, 2110853},
		},
		"candidate": {
			{888717600, 893148600, 348263200, 59, 2004489},
			{34900000, 37432300, 30542300, 0, 2010573},
			{59165100, 51373100, 59759500, 14, 1986328},
		},
	}
	for round, tailCount := range []int{6, 4, 4} {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", round+1))
		for _, arm := range []string{"base", "candidate"} {
			name := fmt.Sprintf("ap80-base-cpu-%s%d-fresh", arm, round+1)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				loads, reuses, baseReads, tails, tailReads := 0, 0, 0, 0, 0
				for slot, q := range s.Details {
					if q.TailState != "" || q.TaskDelta+q.TaskLookup != q.TaskDirectory {
						t.Fatalf("unexpected ordinary query state at slot %d", slot)
					}
					switch q.TaskCompactState {
					case "load":
						loads++
					case "reuse":
						reuses++
					default:
						t.Fatalf("missing compact state at slot %d", slot)
					}
					if q.TaskBasePackState == "read" {
						baseReads++
					}
					if q.Path == "tail" {
						tails++
					}
					if q.TailPackState == "read" {
						if q.Path != "tail" {
							t.Fatalf("packed tail outside tail path at slot %d", slot)
						}
						tailReads++
					}
				}
				wantBaseReads := 0
				if arm == "candidate" {
					wantBaseReads = 500
				}
				if loads != 1 || reuses != 499 || baseReads != wantBaseReads || tails != tailCount || tailReads != tails {
					t.Fatalf("unexpected layout selections: %d/%d/%d/%d/%d", loads, reuses, baseReads, tails, tailReads)
				}
				all, first, later := slices.Clone(s.Total), slices.Clone(s.Total[:20]), slices.Clone(s.Total[20:])
				slices.Sort(all)
				slices.Sort(first)
				slices.Sort(later)
				want := expected[arm][round]
				if all[474] != want.p95 || first[18] != want.first || later[455] != want.later || slow != want.slow || s.BytesPerQuery != want.allocated {
					t.Fatalf("archived measurement differs: p95=%v first=%v later=%v over100=%d bytes=%d", all[474], first[18], later[455], slow, s.BytesPerQuery)
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f later_p95_ms=%.4f over100=%d mean_alloc=%d", ms(want.p95), ms(want.first), ms(want.later), slow, s.BytesPerQuery)
			})
		}
	}
}
