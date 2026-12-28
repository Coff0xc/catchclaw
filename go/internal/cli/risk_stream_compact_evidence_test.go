package cli

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80CompactEvidence(t *testing.T) {
	type expectedRun struct {
		p95, firstP95, laterP95, load time.Duration
		slow                          int
	}
	expected := map[string][]expectedRun{
		"base": {
			{131454700, 876220300, 82969700, 0, 36},
			{171745900, 76787300, 172306600, 0, 111},
			{703465600, 861103400, 638032400, 0, 225},
		},
		"compact": {
			{132369100, 617332300, 85150900, 2098500, 34},
			{52125200, 65960300, 40337000, 3991900, 0},
			{455343900, 25054100, 490147300, 2004000, 155},
		},
	}
	for n := 1; n <= 3; n++ {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", n))
		for _, arm := range []string{"base", "compact"} {
			name := fmt.Sprintf("ap80-compact-%s%d-fresh", arm, n)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				loads, reuses := 0, 0
				var load time.Duration
				for slot, q := range s.Details {
					if q.TaskDelta+q.TaskLookup != q.TaskDirectory || q.TailState != "" {
						t.Fatalf("unexpected directory breakdown or tail reuse at slot %d", slot)
					}
					if arm == "base" {
						if q.TaskCompactState != "" {
							t.Fatalf("legacy reference selected compact layout at slot %d", slot)
						}
						continue
					}
					switch q.TaskCompactState {
					case "load":
						loads++
						load = q.TaskLookup
						if slot >= 20 || load <= 0 {
							t.Fatalf("invalid compact layout load at slot %d", slot)
						}
					case "reuse":
						reuses++
					default:
						t.Fatalf("unexpected compact state at slot %d: %q", slot, q.TaskCompactState)
					}
				}
				if arm == "compact" && (loads != 1 || reuses != 499) {
					t.Fatalf("unexpected load and reuse counts: %d/%d", loads, reuses)
				}
				first, later, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total[20:]), slices.Clone(s.Total)
				slices.Sort(first)
				slices.Sort(later)
				slices.Sort(all)
				want := expected[arm][n-1]
				if all[474] != want.p95 || first[18] != want.firstP95 || later[455] != want.laterP95 || load != want.load || slow != want.slow {
					t.Fatalf("compact trial differs from report: p95=%v first=%v later=%v load=%v slow=%d", all[474], first[18], later[455], load, slow)
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f later_p95_ms=%.4f compact_load_ms=%.4f over_100=%d", ms(all[474]), ms(first[18]), ms(later[455]), ms(load), slow)
			})
		}
	}
	t.Run("validated-maintenance-direct-readback", func(t *testing.T) {
		// The final maintenance entrance validates every original target and
		// reproduced the exact previously migrated whole-file hash. This is
		// a direct read of that closed reference, outside the timed pairs.
		s := readRefundPhaseSample(t, "ap80-compact-validated-compat")
		witness := readRefundPhaseSample(t, "phases-checked1-fresh")
		checkCanonicalScaleSample(t, s, witness, 16)
		slow := verifyRefundPhaseDetails(t, s, "checked")
		loads, reuses := 0, 0
		for slot, q := range s.Details {
			if q.TaskDelta+q.TaskLookup != q.TaskDirectory || q.TailState != "" {
				t.Fatalf("invalid readback phase at slot %d", slot)
			}
			switch q.TaskCompactState {
			case "load":
				loads++
				if slot >= 20 || q.TaskLookup != 2081800 {
					t.Fatal("unexpected validated layout load")
				}
			case "reuse":
				reuses++
			default:
				t.Fatal("readback missed the compact layout", slot)
			}
		}
		all := slices.Clone(s.Total)
		slices.Sort(all)
		if loads != 1 || reuses != 499 || all[474] != 107009400 || slow != 26 {
			t.Fatal("validated direct readback differs from the retained record")
		}
	})
}
