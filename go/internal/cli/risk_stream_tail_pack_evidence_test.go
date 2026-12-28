package cli

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80TailPackEvidence(t *testing.T) {
	type expectedRun struct {
		p95, firstP95, laterP95, scan, boundary time.Duration
		slow                                    int
	}
	expected := map[string][]expectedRun{
		"base": {
			{1103216900, 6809385800, 704226500, 12421485700, 763564600, 183},
			{786083700, 260772100, 786083700, 7806284900, 147936800, 140},
			{1703295900, 3845732100, 1087676400, 18746205600, 2926602200, 336},
		},
		"packed": {
			{229558300, 6765890500, 185528500, 28327000, 236160400, 64},
			{109554900, 58432800, 109913000, 18664400, 267789100, 36},
			{349436900, 608635300, 251142600, 353538400, 427686400, 196},
		},
	}
	counts := []int{6, 4, 4}
	for n := 1; n <= 3; n++ {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", n))
		for _, arm := range []string{"base", "packed"} {
			name := fmt.Sprintf("ap80-tail-pack-%s%d-fresh", arm, n)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				loads, reuses, tails, packed := 0, 0, 0, 0
				var scan, boundary time.Duration
				for slot, q := range s.Details {
					if q.TaskDelta+q.TaskLookup != q.TaskDirectory || q.TailScan+q.TailBoundary > q.TaskExtend || q.TailState != "" {
						t.Fatalf("unexpected ordinary reader phases at slot %d", slot)
					}
					switch q.TaskCompactState {
					case "load":
						loads++
						if slot >= 20 || q.TaskLookup <= 0 {
							t.Fatalf("unexpected compact load at slot %d", slot)
						}
					case "reuse":
						reuses++
					default:
						t.Fatalf("lost the already prepared compact directory at slot %d", slot)
					}
					if q.Path == "tail" {
						tails++
						if arm == "packed" && q.TailPackState != "read" {
							t.Fatalf("tail slot %d failed to use the independent pack", slot)
						}
					} else if q.TailScan != 0 || q.TailBoundary != 0 {
						t.Fatalf("non-tail frozen slot %d has tail work", slot)
					}
					if q.TailPackState == "read" {
						packed++
						if arm != "packed" || q.Path != "tail" {
							t.Fatalf("unexpected packed selection at slot %d", slot)
						}
					}
					scan += q.TailScan
					boundary += q.TailBoundary
				}
				if loads != 1 || reuses != 499 || tails != counts[n-1] || arm == "packed" && packed != tails || arm == "base" && packed != 0 {
					t.Fatalf("unexpected layout selection counts: %d/%d/%d/%d", loads, reuses, tails, packed)
				}
				first, later, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total[20:]), slices.Clone(s.Total)
				slices.Sort(first)
				slices.Sort(later)
				slices.Sort(all)
				want := expected[arm][n-1]
				if all[474] != want.p95 || first[18] != want.firstP95 || later[455] != want.laterP95 || scan != want.scan || boundary != want.boundary || slow != want.slow {
					t.Fatalf("packed tail trial differs from report: p95=%v first=%v later=%v scan=%v boundary=%v slow=%d", all[474], first[18], later[455], scan, boundary, slow)
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f later_p95_ms=%.4f scan_ms=%.4f boundary_ms=%.4f over_100=%d", ms(all[474]), ms(first[18]), ms(later[455]), ms(scan), ms(boundary), slow)
			})
		}
	}
}
