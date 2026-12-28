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

// These fields belong to the isolated catalog experiment. Decode them in
// the evidence test rather than adding experiment-only production telemetry.
type refundDirectoryCatalogTiming struct {
	Wait  time.Duration `json:"task_catalog_wait_ns,omitempty"`
	Build time.Duration `json:"task_catalog_build_ns,omitempty"`
	State string        `json:"task_catalog_state,omitempty"`
}

func TestRefundAP80DirectoryEvidence(t *testing.T) {
	type expectedRun struct {
		p95, firstP95, build time.Duration
		slow                 int
	}
	expected := map[string][]expectedRun{
		"base": {
			{257273900, 866229100, 0, 174},
			{188192600, 85090800, 0, 158},
			{86706800, 99431700, 0, 4},
		},
		"catalog": {
			{333187600, 6712944200, 5438241200, 178},
			{82548000, 56474600, 12673300, 5},
			{55056100, 48469000, 6967800, 0},
		},
	}
	for n := 1; n <= 3; n++ {
		witness := readRefundPhaseSample(t, fmt.Sprintf("phases-checked%d-fresh", n))
		for _, arm := range []string{"base", "catalog"} {
			name := fmt.Sprintf("ap80-directory-%s%d-fresh", arm, n)
			t.Run(name, func(t *testing.T) {
				s := readRefundPhaseSample(t, name)
				checkCanonicalScaleSample(t, s, witness, 16)
				slow := verifyRefundPhaseDetails(t, s, "checked")
				path := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", "refund-"+name+".json")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var experimental struct {
					Details []refundDirectoryCatalogTiming `json:"query_details"`
				}
				if err := json.Unmarshal(raw, &experimental); err != nil || len(experimental.Details) != 500 {
					t.Fatalf("unexpected experimental detail count: %v", err)
				}
				loads, reuses := 0, 0
				var build time.Duration
				for slot, d := range experimental.Details {
					q := s.Details[slot]
					if q.TaskDelta+q.TaskLookup != q.TaskDirectory || d.Wait < 0 || d.Build < 0 ||
						d.Wait+d.Build > q.TaskLookup {
						t.Fatalf("invalid directory subphase at slot %d", slot)
					}
					build += d.Build
					if arm == "base" {
						if d.State != "" || d.Wait != 0 || d.Build != 0 {
							t.Fatalf("base arm used catalog at slot %d", slot)
						}
						continue
					}
					switch d.State {
					case "load":
						loads++
						if slot >= 20 || d.Build <= 0 {
							t.Fatalf("catalog built outside first group at slot %d", slot)
						}
					case "reuse":
						reuses++
						if d.Build != 0 {
							t.Fatalf("catalog built again at slot %d", slot)
						}
					default:
						t.Fatalf("unexpected catalog state %q at slot %d", d.State, slot)
					}
				}
				if arm == "catalog" && (loads != 1 || reuses != 499) {
					t.Fatalf("unexpected catalog states: %d/%d", loads, reuses)
				}
				first, all := slices.Clone(s.Total[:20]), slices.Clone(s.Total)
				slices.Sort(first)
				slices.Sort(all)
				want := expected[arm][n-1]
				if all[474] != want.p95 || first[18] != want.firstP95 || build != want.build || slow != want.slow {
					t.Fatalf("experiment differs from report: p95=%v first=%v build=%v slow=%d",
						all[474], first[18], build, slow)
				}
				t.Logf("p95_ms=%.4f first_p95_ms=%.4f catalog_build_ms=%.4f over_100=%d",
					ms(all[474]), ms(first[18]), ms(build), slow)
			})
		}
	}
}
