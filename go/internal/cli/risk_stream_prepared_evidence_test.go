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

// Recheck only the archived counters and response fingerprints. No store
// or customer input is accepted by this test.
func TestRefundTaskPreparedEvidence(t *testing.T) {
	read := func(name string) checkpointSamples {
		t.Helper()
		file := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json")
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var data checkpointSamples
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	for round := 1; round <= 3; round++ {
		ref := read(fmt.Sprintf("checkpoint-run%d", round))
		for _, variant := range []string{"control", "candidate"} {
			for _, restart := range []string{"", "-repeat"} {
				name := fmt.Sprintf("prepared-%s-loaded-reference%d%s", variant, round, restart)
				data := read(name)
				t.Run(name, func(t *testing.T) {
					if data.Size != 3221225472 || data.Go != "go1.27.5" || data.Procs != 16 || data.Workers != 20 ||
						data.Mode != "loaded-reference" || data.Preloaded != 71513865 || data.Seed != ref.Seed ||
						!slices.Equal(data.Tasks, ref.Tasks) || data.ResponseDigest != ref.ResponseDigest ||
						len(data.Tasks) != 500 || len(data.Details) != 500 {
						t.Fatal("workload, preload or ordered response fingerprint changed")
					}
					checkLayoutTimings(t, data)
					prepared := variant == "candidate"
					verifyPreparedInputs(t, data, prepared)
					loads := 0
					for i, q := range data.Details {
						if !validQueryTiming(q, data.Total[i]-data.Encoding[i]) || q.Path != data.Path[i] ||
							q.Sources != data.Proof[i] || q.Relationships != data.Lookup[i] || q.Evaluation != data.Evaluation[i] {
							t.Fatalf("invalid query times at slot %d", i)
						}
						if q.Path == "tail" {
							if q.TailState == "load" {
								loads++
							} else if q.TailState != "reuse" {
								t.Fatalf("missing tail state at slot %d", i)
							}
						} else if q.TailState != "" {
							t.Fatalf("unexpected tail at slot %d", i)
						}
						if prepared && (q.SourceWait != 0 || q.SourceRead != 0 || q.TailRead != 0) {
							t.Fatalf("inputs unexpectedly reloaded at slot %d", i)
						}
					}
					if prepared && loads != 0 || !prepared && loads != 1 {
						t.Fatalf("unexpected tail scans: %d", loads)
					}
					t.Logf("open_ms=%.4f preload_ms=%.4f preparation_ms=%.4f query_window_ms=%.4f combined_ms=%.4f",
						ms(data.Open), ms(data.Ready), ms(data.PrepareDynamic), ms(data.Wall), ms(data.Open+data.Ready+data.PrepareDynamic+data.Wall))
				})
			}
		}
	}
}

func verifyPreparedInputs(t *testing.T, data checkpointSamples, prepared bool) {
	t.Helper()
	p := data.Preparation
	if !prepared {
		if p != nil || data.PrepareDynamic != 0 {
			t.Fatal("unexpected control-arm preparation")
		}
		return
	}
	if p == nil || !p.Ready || p.Generation != 428 || p.Runs != 428 || p.ConfigurationFacts != 9 || p.ActiveGaps != 0 ||
		p.TailRows != 100 || p.TailState != "load" || data.PrepareDynamic <= 0 ||
		slices.Min([]time.Duration{p.Directory, p.Coverage, p.Configuration, p.Tail}) < 0 ||
		p.Directory+p.Coverage+p.Configuration+p.Tail > data.PrepareDynamic {
		t.Fatal("missing or inconsistent explicit preparation")
	}
}
