package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Verify the archived measurements without opening, copying or rebuilding the
// scale database. The threshold is a reported result, not a test assertion.
func TestRefundCheckpointLayoutEvidence(t *testing.T) {
	read := func(name string) checkpointSamples {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var data checkpointSamples
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	original := []checkpointSamples{
		read("checkpoint-standalone"), read("checkpoint-run1"), read("checkpoint-run2"), read("checkpoint-run3"),
	}
	seeds := []uint64{1025274445, 1582236524, 857089304, 1064129939}
	check := func(round int, mode string, names ...string) {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				data, ref := read("layout-"+name), original[round]
				if data.Mode != mode || data.Seed != seeds[round] || data.Seed != ref.Seed ||
					!slices.Equal(data.Tasks, ref.Tasks) || data.ResponseDigest != ref.ResponseDigest || len(data.ResponseDigest) != 64 {
					t.Fatal("mode, task sequence or ordered response digest differs from the reference")
				}
				workers, count := 20, 500
				if round == 0 {
					workers, count = 1, 1
				}
				if data.Workers != workers || len(data.Tasks) != count || data.Go != "go1.27.3" || data.Procs != 16 || data.Size != 3221225472 {
					t.Fatal("inconsistent reader, machine or database metadata")
				}
				checkLayoutTimings(t, data)
			})
		}
	}
	check(0, "first", "origin-first", "first", "single-layout64", "single-layout8192", "single-ordered64", "single-ordered8192")
	check(0, "ready-first", "ready-first")
	check(1, "burst", "burst-layout64", "burst-layout8192", "burst-ordered8192")
	check(1, "repeat", "burst-layout64-repeat", "burst-layout8192-repeat", "burst-ordered8192-repeat")
	check(1, "ready-burst", "ready-burst1")
	for _, mode := range []string{"block-reference", "reference", "loaded-reference"} {
		check(1, mode, mode+"1", mode+"1-repeat")
	}
	for i, n := range []string{"1", "2", "3"} {
		check(i+1, "burst", "baseline"+n, "run"+n, "legacy"+n)
		check(i+1, "repeat", "baseline"+n+"-repeat", "run"+n+"-repeat")
	}
}

func checkLayoutTimings(t *testing.T, data checkpointSamples) {
	t.Helper()
	want := map[string]string{"block-reference": "block", "reference": "segment", "loaded-reference": "preloaded"}[data.Mode]
	ready := data.Mode == "ready-first" || data.Mode == "ready-burst" || want == "preloaded"
	if data.Open < 0 || data.Wall <= 0 || data.Ready < 0 || (data.Ready > 0) != ready ||
		(data.Preloaded > 0) != (want == "preloaded") {
		t.Fatal("missing or unexpected reader preparation")
	}
	n := len(data.Tasks)
	for _, series := range [][]time.Duration{data.Total, data.Proof, data.Lookup, data.Encoding, data.Remaining} {
		if len(series) != n || slices.Min(series) < 0 {
			t.Fatal("incomplete or negative timing series")
		}
	}
	if want != "" && (len(data.Path) != n || len(data.Evaluation) != n) {
		t.Fatal("incomplete dynamic query details")
	}
	if want == "segment" && (len(data.Directory) != n || len(data.Payload) != n) {
		t.Fatal("incomplete segment details")
	}
	slow := 0
	for i, id := range data.Tasks {
		total := data.Total[i]
		if data.Proof[i]+data.Lookup[i]+data.Encoding[i]+data.Remaining[i] != total || total > data.Wall {
			t.Fatalf("inconsistent durations at slot %d", i)
		}
		if total > 100*time.Millisecond {
			slow++
		}
		if want == "" {
			continue
		}
		path := want
		if id%mixedStride == 0 {
			path = "tail"
		}
		if data.Path[i] != path || data.Evaluation[i] < 0 || data.Evaluation[i] > data.Remaining[i] {
			t.Fatalf("invalid path or rule duration at slot %d", i)
		}
		if want == "segment" && (data.Directory[i] < 0 || data.Payload[i] < 0 || data.Directory[i]+data.Payload[i] > data.Lookup[i]) {
			t.Fatalf("invalid segment duration at slot %d", i)
		}
	}
	p95 := func(values []time.Duration) time.Duration {
		sorted := slices.Clone(values)
		slices.Sort(sorted)
		return sorted[(95*len(sorted)+99)/100-1]
	}
	t.Logf("requests=%d first_group_p95_ms=%.3f p95_ms=%.3f max_ms=%.3f above_100ms=%d",
		n, ms(p95(data.Total[:data.Workers])), ms(p95(data.Total)), ms(slices.Max(data.Total)), slow)
}
