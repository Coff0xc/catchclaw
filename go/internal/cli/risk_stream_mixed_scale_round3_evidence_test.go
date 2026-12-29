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

func TestRefundAP80MixedScaleRound3Evidence(t *testing.T) {
	type expectedRun struct {
		readP95, readP99, writeP95, writeP99, wall time.Duration
		alloc, heap                                uint64
		gc                                         uint32
		writesSlow                                 int
	}
	wants := map[string]expectedRun{
		"base":      {29049600, 34225600, 188776800, 2389922200, 9782181200, 7053966072, 96236616, 275, 24},
		"candidate": {29121700, 33374400, 205577600, 2240995700, 10444504600, 7040329256, 105220920, 265, 29},
	}
	const referenceHash = "8e6146c67b43fd17d7a44cecad0ea0e9e2c2dba634c99cf841f346aa23961af0"
	const exportHash = "4ad382d55602b48c1a24b340386e8ef7a801e35b64eb150cac521339640c0b02"
	const pageHash = "aa8d314f32a247132d67acff4644b0f0f0a76b2e66a7d879fd4fbe7d70d393b2"
	var frozen [][]mixedNextWitness
	for _, arm := range []string{"base", "candidate"} {
		t.Run(arm, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks", fmt.Sprintf("refund-ap80-mixed-scale-round3-%s.json", arm))
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var data mixedNextResult
			if err := json.Unmarshal(raw, &data); err != nil {
				t.Fatal(err)
			}
			if data.Mode != "scale-copy-event-index" || data.OS != "windows" || data.Arch != "amd64" || data.Go != "go1.27.3" ||
				data.Procs != 16 || data.Workers != 20 || len(data.Waves) != 72 || len(data.Reference) != 73 ||
				data.BeforeBytes != 3221225472 || data.AfterBytes != data.BeforeBytes || data.ReferenceSHA256 != referenceHash ||
				data.ExportsSHA256 != exportHash || data.PagesSHA256 != pageHash || len(data.Baseline) != 4 || len(data.Final) != 4 {
				t.Fatal("unexpected measured workload, reference identity, or physical size")
			}
			cases := mixedNextCases()
			if len(data.Cases) != len(cases) {
				t.Fatal("unexpected historical case count")
			}
			for i, c := range data.Cases {
				if c.Task != cases[i].Task || !c.At.Equal(cases[i].At) || !c.KnownAt.Equal(cases[i].KnownAt) {
					t.Fatalf("incorrect frozen case %d", i)
				}
			}
			for i, row := range data.Reference {
				if len(row) != 4 {
					t.Fatal("incomplete generation reference")
				}
				for slot, witness := range row {
					if witness.Generation != uint64(428+i) || witness.PageSHA256 == "" || witness.ReportDigest == "" ||
						witness.Revoked != (slot == 0 && i > 0) {
						t.Fatalf("generation/case reference mismatch %d/%d", i, slot)
					}
				}
				if frozen != nil && !slices.Equal(row, frozen[i]) {
					t.Fatalf("independent arm reference differs at generation %d", i+428)
				}
			}
			if frozen == nil {
				frozen = data.Reference
			}
			for i := range 4 {
				if data.Baseline[i].mixedNextWitness != data.Reference[0][i] || data.Final[i].mixedNextWitness != data.Reference[72][i] {
					t.Fatalf("baseline or reopened result differs at case %d", i)
				}
			}
			var reads, writes []time.Duration
			var measured time.Duration
			writesSlow := 0
			for i, wave := range data.Waves {
				if wave.Commit.Generation != uint64(429+i) || wave.Commit.Replayed || wave.Commit.Observations != 4 || len(wave.Reads) != 20 || wave.Wall <= 0 || wave.Write < 0 {
					t.Fatalf("invalid wave %d", i)
				}
				for slot, read := range wave.Reads {
					// Both actual arms observed the prior transaction in every timed slot.
					if read.Generation != uint64(428+i) || read.mixedNextWitness != data.Reference[i][slot%4] ||
						read.Timing.DigestPath != "checked" || read.Total < 0 || read.Total > 100*time.Millisecond {
						t.Fatalf("wave %d slot %d diverges from its exact reference", i, slot)
					}
					reads = append(reads, read.Total)
				}
				if wave.Write > 100*time.Millisecond {
					writesSlow++
				}
				writes = append(writes, wave.Write)
				measured += wave.Wall
			}
			slices.Sort(reads)
			slices.Sort(writes)
			want := wants[arm]
			if reads[1367] != want.readP95 || reads[1425] != want.readP99 || writes[68] != want.writeP95 || writes[71] != want.writeP99 ||
				data.P95Read != want.readP95 || data.P95Write != want.writeP95 || measured != want.wall || data.Wall != want.wall ||
				data.Allocated != want.alloc || data.GCs != want.gc || data.MaxSampledHeap != want.heap || writesSlow != want.writesSlow {
				t.Fatal("archived timing or process resource measurement differs")
			}
			t.Logf("reads=1440 prior_generation_reads=1440 writes=72 read_p95_ms=%.4f write_p95_ms=%.4f writes_over_100=%d", ms(want.readP95), ms(want.writeP95), writesSlow)
		})
	}
}
