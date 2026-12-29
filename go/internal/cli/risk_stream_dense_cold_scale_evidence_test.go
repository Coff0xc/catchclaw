package cli

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80DenseColdScaleEvidence(t *testing.T) {
	trials := []struct {
		name, sha                 string
		round, tails, slow        int
		dense                     bool
		p95, first, later, source time.Duration
	}{
		{"base1", "6e5055304d60331e7fcdd93b92d07a2cb57f037e3b5c315056638233bf33cdc2", 1, 6, 20, false, 21651800, 592376000, 18016800, 550904000},
		{"candidate1", "8e3dc7a96c57502c402abb92d15896f0b8689c1cdd60a640682281354db8e691", 1, 6, 0, true, 18279800, 20312200, 16820500, 2630000},
		{"base2", "edb227ed9dce120599acb47ae63959757c3eeecfb0983212d1caa1575f8a216d", 2, 4, 0, false, 39687800, 47038500, 34539300, 3702000},
		{"candidate2", "a38ea880f56047ae0fcd75ac380df45e989c4eb639b6eb5a835ee33ea98a4fc3", 2, 4, 0, true, 25318700, 25769600, 24887900, 2867400},
		{"base3", "32cb571bf26fff6f31a33baacdd4d12e1402764154c50f64581b9d13b8a7fe80", 3, 4, 0, false, 35224200, 39981300, 34737600, 3844800},
		{"candidate3", "90cf25726d85a7303be18ef7f26aea191cdb0dd4a21d174c5b75adf1b9c3f028", 3, 4, 0, true, 31120800, 36166000, 30474600, 2670600},
		{"integrated-base", "3c7ca408779163cfffb8339bc05473ea1de823e03461c1d13404ca9808449bab", 1, 6, 20, false, 19021000, 695777200, 15984400, 642004500},
		{"integrated-candidate", "12ed83453d9ed5e1c08cca9755e7dbf01a279aa80e1cff5c60c3d37af27222eb", 1, 6, 0, true, 16811200, 18609700, 14996700, 2710200},
	}
	for _, trial := range trials {
		t.Run(trial.name, func(t *testing.T) {
			name := "ap80-dense-cold-" + trial.name
			path := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json")
			raw, err := os.ReadFile(path)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != trial.sha {
				t.Fatal("raw sample differs from measurement", err)
			}
			sample := readRefundPhaseSample(t, name)
			witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", trial.round))
			checkCanonicalScaleSample(t, sample, witness, 16)
			if sample.DenseSources != trial.dense || verifyRefundPhaseDetails(t, sample, "checked") != trial.slow {
				t.Fatal("dense option or measured slow count differs")
			}
			order, seeks, next := "targeted", 428, 0
			if trial.dense {
				order, seeks, next = "requested_dense", 1, 427
			}
			loads, reuses, tails, headers := 0, 0, 0, 0
			for slot, detail := range sample.Details {
				if detail.TaskBasePackState != "read" || detail.TailState != "" {
					t.Fatalf("unexpected layout at slot %d", slot)
				}
				switch detail.TaskCompactState {
				case "load":
					loads++
				case "reuse":
					reuses++
				default:
					t.Fatalf("unexpected compact state at slot %d", slot)
				}
				if detail.SourceHeaderOrder != "" {
					headers++
					if slot >= 20 || detail.SourceHeaderOrder != order || detail.SourceHeaderSeeks != seeks || detail.SourceHeaderNext != next || detail.SourceRead != trial.source {
						t.Fatalf("unexpected source traversal at slot %d", slot)
					}
				} else if detail.SourceHeaderSeeks != 0 || detail.SourceHeaderNext != 0 || detail.SourceRead != 0 {
					t.Fatalf("cached source emitted traversal at slot %d", slot)
				}
				if detail.Path == "tail" {
					tails++
					if detail.TailPackState != "read" {
						t.Fatalf("missing packed tail at slot %d", slot)
					}
				} else if detail.TailPackState == "read" {
					t.Fatalf("packed tail outside tail path at slot %d", slot)
				}
			}
			all, first, later := slices.Clone(sample.Total), slices.Clone(sample.Total[:20]), slices.Clone(sample.Total[20:])
			slices.Sort(all)
			slices.Sort(first)
			slices.Sort(later)
			if loads != 1 || reuses != 499 || tails != trial.tails || headers != 1 || all[474] != trial.p95 || first[18] != trial.first || later[455] != trial.later {
				t.Fatal("independently recomputed measurements differ")
			}
			t.Logf("first_p95_ms=%.4f overall_p95_ms=%.4f source_read_ms=%.4f slow=%d", ms(trial.first), ms(trial.p95), ms(trial.source), trial.slow)
		})
	}
}
