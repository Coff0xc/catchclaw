package cli

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80SourceColdEvidence(t *testing.T) {
	type trial struct {
		p95, first, later, source time.Duration
		slow                      int
	}
	trials := map[string][]trial{
		"base": {
			{17794700, 1205455700, 14944100, 1102076500, 20},
			{33857300, 2700629000, 29377200, 2051196200, 20},
			{16627900, 1203570600, 14153600, 1180543200, 20},
		},
		"candidate": {
			{75015700, 1128155300, 57067200, 815979500, 20},
			{48870900, 581229200, 42644400, 561149200, 20},
			{92559600, 125423100, 73186500, 107347900, 22},
		},
	}
	for round, tailsWant := range []int{6, 4, 4} {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", round+1))
		for _, arm := range []string{"base", "candidate"} {
			name := fmt.Sprintf("ap80-source-cold-%s%d-fresh", arm, round+1)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				size, order, seeks, next := int64(3221225472), "targeted", 428, 0
				if arm == "candidate" {
					size, order, seeks, next = 4294967296, "prepared_dense", 1, 427
				}
				if s.Mode != "block-reference" || s.Visibility != "fixed" || s.DigestMode != "checked" ||
					s.Seed != witness.Seed || s.Workers != 20 || s.Procs != 16 || s.Go != "go1.27.3" ||
					s.Size != size || s.Preloaded != 0 || s.Ready != 0 || s.PrepareDynamic != 0 ||
					s.Preparation != nil || s.BytesPerQuery == 0 || s.Open <= 0 || s.Wall <= 0 ||
					len(s.Tasks) != 500 || len(s.Details) != 500 || len(s.Path) != 500 || len(s.Evaluation) != 500 ||
					!slices.Equal(s.Tasks, witness.Tasks) || s.ResponseDigest != witness.ResponseDigest {
					t.Fatal("unexpected frozen workload, physical size, or ordered page witness")
				}
				slow := verifyRefundPhaseDetails(t, s, "checked")
				loads, reuses, sourceLoads, tails := 0, 0, 0, 0
				var sourceRead time.Duration
				for slot, q := range s.Details {
					if q.TaskBasePackState != "read" || q.TailState != "" || q.TaskDelta+q.TaskLookup != q.TaskDirectory {
						t.Fatalf("unexpected existing layout at slot %d", slot)
					}
					switch q.TaskCompactState {
					case "load":
						loads++
					case "reuse":
						reuses++
					default:
						t.Fatalf("missing compact state at slot %d", slot)
					}
					if q.SourceRead > 0 {
						sourceLoads++
						sourceRead = q.SourceRead
						if slot >= 20 || q.SourceHeaderOrder != order || q.SourceHeaderSeeks != seeks || q.SourceHeaderNext != next {
							t.Fatalf("source-header traversal differs at slot %d", slot)
						}
					} else if q.SourceHeaderOrder != "" || q.SourceHeaderSeeks != 0 || q.SourceHeaderNext != 0 {
						t.Fatalf("cached reader reports source traversal at slot %d", slot)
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
				if loads != 1 || reuses != 499 || sourceLoads != 1 || tails != tailsWant {
					t.Fatalf("unexpected selections: %d/%d/%d/%d", loads, reuses, sourceLoads, tails)
				}
				all, first, later := slices.Clone(s.Total), slices.Clone(s.Total[:20]), slices.Clone(s.Total[20:])
				slices.Sort(all)
				slices.Sort(first)
				slices.Sort(later)
				want := trials[arm][round]
				if all[474] != want.p95 || first[18] != want.first || later[455] != want.later || sourceRead != want.source || slow != want.slow {
					t.Fatalf("recorded measurement differs: %v/%v/%v/%v/%d", all[474], first[18], later[455], sourceRead, slow)
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f later_p95_ms=%.4f source_read_ms=%.4f over100=%d", ms(want.p95), ms(want.first), ms(want.later), ms(want.source), slow)
			})
		}
	}
	t.Run("independent-master-diagnostic", func(t *testing.T) {
		s := readRefundPhaseSample(t, "ap80-source-cold-diagnostic-baseline")
		witness := readRefundPhaseSample(t, "phases-checked1-fresh")
		checkCanonicalScaleSample(t, s, witness, 16)
		verifyRefundPhaseDetails(t, s, "checked")
		first, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total)
		slices.Sort(first)
		slices.Sort(all)
		var source time.Duration
		for _, q := range s.Details {
			source += q.SourceRead
		}
		if first[18] != 622905400 || all[474] != 24567100 || source != 532362400 {
			t.Fatal("diagnostic baseline timing differs")
		}
	})
}
