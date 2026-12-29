package cli

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func readContinuousScaleArchive(t *testing.T, path, digest string) continuousMixedResult {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	hash := sha256.New()
	decoder := json.NewDecoder(io.TeeReader(reader, hash))
	var data continuousMixedResult
	if err := decoder.Decode(&data); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF || hex.EncodeToString(hash.Sum(nil)) != digest {
		t.Fatal("continuous raw archive is not byte-identical to the measured sample")
	}
	return data
}

func TestRefundAP80ContinuousScaleEvidence(t *testing.T) {
	benchmarks := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks")
	waveRaw, err := os.ReadFile(filepath.Join(benchmarks, "refund-ap80-mixed-scale-round3-candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wave mixedNextResult
	if err := json.Unmarshal(waveRaw, &wave); err != nil || len(wave.Reference) != 73 {
		t.Fatal("missing independent wave reference")
	}
	type recorded struct {
		rawSHA                                     string
		wall, readP95, readP99, writeP95, writeP99 time.Duration
		reads, cap, oldPairs, newPairs, overlap    int
		failed                                     bool
	}
	wants := map[string]recorded{
		"cap-failure": {"c721218d1e5a5ea6556123e4529bb0af1985b35865351ca8136217d2b75f6719", 42672949200, 27803300, 33840400, 238028800, 2221786200, 40960, 20, 13405, 2133, 15442, true},
		"base":        {"dd6e79e8988d433e552d9766114a28f5dcf9da3f36ccc84a558d66de64353ada", 45028774100, 29243200, 40456700, 223082500, 2926263600, 62159, 0, 17698, 2246, 19818, false},
		"candidate":   {"ca0451cb2bea0f25ee4b931f8e7de6ff584d81fa50c5d8430ad07c6f2c63b92f", 45021731300, 30602100, 42709000, 220641700, 2248822500, 59370, 0, 15234, 2072, 17214, false},
	}
	for _, name := range []string{"cap-failure", "base", "candidate"} {
		t.Run(name, func(t *testing.T) {
			want := wants[name]
			path := filepath.Join(benchmarks, fmt.Sprintf("refund-ap80-continuous-scale-%s.json.gz", name))
			data := readContinuousScaleArchive(t, path, want.rawSHA)
			cap := 4096
			if want.failed {
				cap = 2048
			}
			if data.Mode != "scale-frozen-wave-oracle" || data.Procs != 16 || data.Config.Readers != 20 || data.Config.Window != 45*time.Second ||
				data.Config.Interval != 500*time.Millisecond || data.Config.HardLimit != time.Minute || data.Config.MaxReaderOps != cap ||
				data.OracleInputSHA != "6b0beefe48cfd595856dcb9ad23dd5e3929426ce4ebc1f2bc68923f686ea7dba" ||
				data.ExportsSHA != wave.ExportsSHA256 || data.ReferenceSHA != wave.ReferenceSHA256 || len(data.Reference) != 73 ||
				len(data.Reads) != 20 || len(data.Writes) != 72 || len(data.Baseline) != 4 || len(data.Final) != 4 || len(data.Resources) < 2 || data.Wall != want.wall {
				t.Fatal("continuous measured configuration or frozen oracle differs")
			}
			for i, current := range data.Reference {
				if len(current) != 4 || !slices.Equal(current, wave.Reference[i]) {
					t.Fatalf("frozen wave generation %d differs", 428+i)
				}
			}
			for i := range 4 {
				if data.Baseline[i].mixedNextWitness != data.Reference[0][i] || data.Final[i].mixedNextWitness != data.Reference[72][i] {
					t.Fatalf("baseline or reopened witness differs at case %d", i)
				}
			}
			for worker, rows := range data.Reads {
				for index, row := range rows {
					if row.Error != "" || row.Generation < 428 || row.Generation > 500 || row.mixedNextWitness != data.Reference[row.Generation-428][worker%4] || row.Timing.DigestPath != "checked" {
						t.Fatalf("worker %d read %d differs from its frozen checked result", worker, index)
					}
				}
			}
			for i, write := range data.Writes {
				if write.Error != "" || write.Commit.Generation != uint64(429+i) || write.Commit.Replayed || write.Commit.Observations != 4 {
					t.Fatalf("unexpected durable commit at index %d", i)
				}
			}
			actual := data.Stats
			data.Stats = continuousMixedStats{}
			summaryErr := summarizeContinuous(&data, 72)
			if !reflect.DeepEqual(data.Stats, actual) || actual.Reads != want.reads || actual.CappedReaders != want.cap || actual.Writes != 72 ||
				actual.OverlappingWrites != 72 || actual.OverlappingReads != want.overlap || actual.OldOverlapPairs != want.oldPairs || actual.NewOverlapPairs != want.newPairs ||
				actual.P95Read != want.readP95 || actual.P99Read != want.readP99 || actual.P95Write != want.writeP95 || actual.P99Write != want.writeP99 {
				t.Fatal("recomputed continuous measurements differ from raw statistics")
			}
			for gen, reads := range actual.ReadsPerGeneration {
				if reads == 0 {
					t.Fatalf("generation %d was not sampled", gen+428)
				}
			}
			if want.failed {
				if summaryErr == nil || data.Failure != "continuous workload incomplete within its declared limits" || summaryErr.Error() != data.Failure {
					t.Fatal("original request-cap failure is not retained")
				}
			} else if summaryErr != nil || data.Failure != "" || actual.P95Read > 100*time.Millisecond {
				t.Fatal("completed 45-second read subcondition differs")
			}
			t.Logf("reads=%d writes=%d overlaps=%d read_p95_ms=%.4f write_p95_ms=%.4f capped=%d", actual.Reads, actual.Writes, actual.OverlappingWrites, ms(actual.P95Read), ms(actual.P95Write), actual.CappedReaders)
		})
	}
}
