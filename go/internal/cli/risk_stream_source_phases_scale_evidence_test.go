package cli

import (
	"slices"
	"testing"
	"time"
)

func TestRefundAP80SourcePhasesScaleEvidence(t *testing.T) {
	type measurement struct {
		size                            int64
		order                           string
		seeks, next                     int
		first, p95, read, clock, lookup time.Duration
		decode                          time.Duration
	}
	want := map[string]measurement{
		"base":      {3221225472, "targeted", 428, 0, 83841600, 15870700, 3678800, 520100, 0, 3158700},
		"candidate": {4294967296, "prepared_dense", 1, 427, 79123000, 15186100, 59233200, 0, 57241600, 1991600},
	}
	witness := readRefundPhaseSample(t, "phases-checked1-fresh")
	for _, arm := range []string{"base", "candidate"} {
		t.Run(arm, func(t *testing.T) {
			s := readRefundPhaseSample(t, "ap80-source-phases-"+arm)
			w := want[arm]
			if s.Mode != "block-reference" || s.Visibility != "fixed" || s.DigestMode != "checked" || s.Size != w.size ||
				s.Seed != witness.Seed || s.Workers != 20 || s.Procs != 16 || s.Go != "go1.27.3" || s.Ready != 0 ||
				s.Preloaded != 0 || s.PrepareDynamic != 0 || s.Preparation != nil || s.Open <= 0 || s.Wall <= 0 ||
				len(s.Details) != 500 || len(s.Tasks) != 500 || len(s.Path) != 500 || !slices.Equal(s.Tasks, witness.Tasks) || s.ResponseDigest != witness.ResponseDigest {
				t.Fatal("diagnostic differs from frozen checked workload")
			}
			if verifyRefundPhaseDetails(t, s, "checked") != 0 {
				t.Fatal("unexpected slow diagnostic slots")
			}
			loads, compactLoads, compactReuses, tails := 0, 0, 0, 0
			for slot, q := range s.Details {
				if q.TaskBasePackState != "read" || q.TailState != "" {
					t.Fatalf("unexpected base or shared tail state at %d", slot)
				}
				switch q.TaskCompactState {
				case "load":
					compactLoads++
				case "reuse":
					compactReuses++
				default:
					t.Fatalf("missing compact state at %d", slot)
				}
				if q.Path == "tail" {
					tails++
					if q.TailPackState != "read" {
						t.Fatalf("unexpected tail state at %d", slot)
					}
				}
				if q.SourceRead == 0 {
					if q.SourceClockPrefix != 0 || q.SourceHeaderLookup != 0 || q.SourceHeaderDecode != 0 || q.SourceHeaderOrder != "" {
						t.Fatalf("phase reported for cached slot %d", slot)
					}
					continue
				}
				loads++
				if q.SourceRead != w.read || q.SourceClockPrefix != w.clock || q.SourceHeaderLookup != w.lookup || q.SourceHeaderDecode != w.decode ||
					q.SourceHeaderOrder != w.order || q.SourceHeaderSeeks != w.seeks || q.SourceHeaderNext != w.next {
					t.Fatalf("diagnostic source timing differs at %d", slot)
				}
			}
			if loads != 1 || compactLoads != 1 || compactReuses != 499 || tails != 6 {
				t.Fatal("diagnostic layout selections differ")
			}
			all, first := slices.Clone(s.Total), slices.Clone(s.Total[:20])
			slices.Sort(all)
			slices.Sort(first)
			if all[474] != w.p95 || first[18] != w.first {
				t.Fatal("diagnostic percentile differs")
			}
			t.Logf("first_p95_ms=%.4f p95_ms=%.4f source_read_ms=%.4f clock_ms=%.4f lookup_ms=%.4f decode_ms=%.4f", ms(w.first), ms(w.p95), ms(w.read), ms(w.clock), ms(w.lookup), ms(w.decode))
		})
	}
}
