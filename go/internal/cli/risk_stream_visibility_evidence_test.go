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

// Recheck the archived workload and ordered page fingerprints, never a DB.
// The moving references were produced independently by the pre-change reader.
func TestRefundTaskVisibilityEvidence(t *testing.T) {
	moving := [...]string{
		"a4ecb70ea0ca04c6426d220ec435c33835adb30a1d18de2e26a9e9b792cee43f",
		"0084b8e199161fa4a57134340e8708854d666bf0fc8a4d9fdc518d9456e4c266",
		"10c849a8952b26c9e3df3a95faad32031860c33ae2955c701bdb7298d04f9a3e",
	}
	read := func(name string) checkpointSamples {
		t.Helper()
		file := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json")
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var sample checkpointSamples
		if err := json.Unmarshal(raw, &sample); err != nil {
			t.Fatal(err)
		}
		return sample
	}
	for i, digest := range moving {
		ref := read(fmt.Sprintf("checkpoint-run%d", i+1))
		for _, arm := range []string{"control", "candidate"} {
			for _, phase := range []string{"fresh", "moving", "repeat"} {
				name := fmt.Sprintf("visibility-%s%d-%s", arm, i+1, phase)
				t.Run(name, func(t *testing.T) {
					sample := read(name)
					want, cutoff := ref.ResponseDigest, "fixed"
					if phase == "moving" {
						want, cutoff = digest, "moving"
					}
					if sample.Mode != "block-reference" || sample.Visibility != cutoff ||
						sample.Seed != ref.Seed || !slices.Equal(sample.Tasks, ref.Tasks) || sample.ResponseDigest != want ||
						sample.Workers != 20 || sample.Go != "go1.27.5" || sample.Procs != 16 || sample.Size != 3221225472 ||
						len(sample.Tasks) != 500 || len(sample.Details) != 500 || sample.BytesPerQuery == 0 ||
						sample.Preloaded != 0 || sample.Ready != 0 || sample.Preparation != nil || sample.PrepareDynamic != 0 {
						t.Fatal("inconsistent workload, timing conditions or response digest")
					}
					checkLayoutTimings(t, sample)
					loads, slow := 0, 0
					for slot, q := range sample.Details {
						if !validQueryTiming(q, sample.Total[slot]-sample.Encoding[slot]) || q.Path != sample.Path[slot] ||
							q.Sources != sample.Proof[slot] || q.Relationships != sample.Lookup[slot] || q.Evaluation != sample.Evaluation[slot] ||
							q.FirstPage != 0 || q.ReportDigest != 0 || q.TailState != "" {
							t.Fatalf("not the ordinary dynamic path at slot %d", slot)
						}
						if q.SourceRead > 0 {
							loads++
						}
						if sample.Total[slot] > 100*time.Millisecond {
							slow++
						}
					}
					if (arm == "candidate" || phase != "moving") && loads != 1 || arm == "control" && phase == "moving" && loads != 500 {
						t.Fatalf("unexpected archived directory read count %d", loads)
					}
					ordered := slices.Clone(sample.Total)
					slices.Sort(ordered)
					t.Logf("directory_reads=%d open_ms=%.4f wall_ms=%.4f p50_ms=%.4f p95_ms=%.4f p99_ms=%.4f over_100=%d mean_alloc=%d",
						loads, ms(sample.Open), ms(sample.Wall), ms(ordered[249]), ms(ordered[474]), ms(ordered[494]), slow, sample.BytesPerQuery)
				})
			}
		}
	}
}
