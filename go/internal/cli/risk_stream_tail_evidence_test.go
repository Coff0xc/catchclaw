package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

// Recompute timing summaries from the committed small fixtures. Agreement of
// the recorded responses is a separate check from any latency objective.
func TestRefundTaskTailEvidence(t *testing.T) {
	for _, run := range []string{"control1", "control2", "control3", "candidate1", "candidate2", "candidate3", "opt-in"} {
		name := "refund-tail-sample-" + run
		t.Run(name, func(t *testing.T) {
			file := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", name+".json")
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var samples []tailSample
			if err := json.Unmarshal(raw, &samples); err != nil || len(samples) != 4 {
				t.Fatalf("expected four fresh reader processes: %v", err)
			}
			for i, sample := range samples {
				if sample.Affected != []int{4, 4, 20, 20}[i] || sample.Reopen != (i%2 == 1) {
					t.Fatal("unexpected affected task count or process order")
				}
				checkTailSample(t, sample, !strings.HasPrefix(run, "control"))
			}
		})
	}
}

func checkTailSample(t *testing.T, sample tailSample, candidate bool) {
	t.Helper()
	want := "97c472af91527b2f3eac1607bd211f168cecf96c3411a9861b0bb8a99db44461"
	if sample.Affected == tailReaders {
		want = "9964c653250d7bf6fcbbbb0675a38b9c69446f1caf5c484cc646c4e3a3cd2700"
	}
	if sample.Go != "go1.27.5" || sample.Procs != 4 || sample.Workers != tailReaders || sample.Size != 8<<20 ||
		sample.Digest != want || len(sample.Total) != tailRequests || len(sample.Timing) != tailRequests ||
		sample.Open < 0 || sample.Wall <= 0 || sample.Open+sample.Wall > sample.EndToEnd {
		t.Fatal("fixture, response digest or reader window differs from archived measurements")
	}
	loads, slow := 0, 0
	for i, q := range sample.Timing {
		changed := tailTask(i) < sample.Affected
		if (changed && q.Path != "tail") || (!changed && q.Path != "block") {
			t.Fatalf("unexpected query path at slot %d", i)
		}
		if candidate && changed {
			switch q.TailState {
			case "load":
				loads++
			case "reuse":
			default:
				t.Fatalf("missing tail verification at slot %d", i)
			}
		} else if q.TailState != "" {
			t.Fatalf("unexpected tail verification at slot %d", i)
		}
		if !validQueryTiming(q, sample.Total[i]) || sample.Total[i] > sample.Wall {
			t.Fatalf("duration outside its enclosing operation at slot %d", i)
		}
		if sample.Total[i] > 100*time.Millisecond {
			slow++
		}
	}
	if candidate && loads != 1 {
		t.Fatalf("expected one tail verification, got %d", loads)
	}
	first, total := slices.Clone(sample.Total[:tailReaders]), slices.Clone(sample.Total)
	slices.Sort(first)
	slices.Sort(total)
	t.Logf("affected=%d reopened=%t first_group_p95_ms=%.3f p95_ms=%.3f p99_ms=%.3f above_100ms=%d",
		sample.Affected, sample.Reopen, ms(first[18]), ms(total[94]), ms(total[98]), slow)
}

func validQueryTiming(q stream.QueryTiming, total time.Duration) bool {
	stages := []time.Duration{q.SourceRead, q.SourceWait, q.TailRead, q.TailWait, q.TailCheck,
		q.Sources, q.Relationships, q.Evaluation, q.FirstPage, q.ReportDigest, q.SegmentDirectory, q.SegmentPayload,
		q.SourceClockPrefix, q.SourceHeaderLookup, q.SourceHeaderDecode}
	sourcePhases := q.SourceClockPrefix + q.SourceHeaderLookup + q.SourceHeaderDecode
	return slices.Min(stages) >= 0 && q.SourceRead+q.SourceWait <= q.Sources &&
		sourcePhases <= q.SourceRead && (q.SourceHeaderOrder != "" || sourcePhases == 0) &&
		q.TailRead+q.TailWait+q.TailCheck+q.SegmentDirectory+q.SegmentPayload <= q.Relationships &&
		q.ReportDigest <= q.FirstPage && q.Sources+q.Relationships+q.Evaluation+q.FirstPage <= total
}

// Validate only archived JSON. No benchmark database is opened by this test.
func TestRefundTaskDynamicEvidence(t *testing.T) {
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
	for _, n := range []string{"1", "2", "3"} {
		ref := read("checkpoint-run" + n)
		for _, mode := range []string{"block-reference", "reference", "loaded-reference"} {
			if n != "1" && mode != "loaded-reference" {
				continue
			}
			for _, arm := range []string{"control", "candidate"} {
				for _, suffix := range []string{"", "-repeat"} {
					name := "dynamic-" + arm + "-" + mode + n + suffix
					sample := read(name)
					t.Run(name, func(t *testing.T) {
						if sample.Go != "go1.27.5" || sample.Procs != 16 || sample.Workers != 20 || sample.Seed != ref.Seed ||
							sample.Mode != mode || sample.Size != 3221225472 || len(sample.Tasks) != 500 ||
							!slices.Equal(sample.Tasks, ref.Tasks) || sample.ResponseDigest != ref.ResponseDigest {
							t.Fatal("archived response or task ordering differs from its reference")
						}
						checkLayoutTimings(t, sample)
						if arm == "control" {
							return
						}
						if len(sample.Details) != len(sample.Tasks) {
							t.Fatal("missing dynamic query details")
						}
						loads := 0
						for i, q := range sample.Details {
							if !validQueryTiming(q, sample.Total[i]-sample.Encoding[i]) || q.Path != sample.Path[i] ||
								q.Sources != sample.Proof[i] || q.Relationships != sample.Lookup[i] || q.Evaluation != sample.Evaluation[i] {
								t.Fatalf("invalid detailed timing at slot %d", i)
							}
							if q.Path == "tail" {
								if q.TailState == "load" {
									loads++
								} else if q.TailState != "reuse" {
									t.Fatalf("invalid tail state at slot %d", i)
								}
							} else if q.TailState != "" {
								t.Fatalf("unexpected tail state at slot %d", i)
							}
						}
						if loads != 1 {
							t.Fatalf("expected one verified tail, got %d", loads)
						}
					})
				}
			}
		}
	}
}
