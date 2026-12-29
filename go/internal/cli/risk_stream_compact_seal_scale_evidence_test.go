package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestRefundAP80CompactSealScaleEvidence(t *testing.T) {
	benchmarks := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks")
	raw, err := os.ReadFile(filepath.Join(benchmarks, "refund-ap80-mixed-scale-round3-candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wave mixedNextResult
	if err := json.Unmarshal(raw, &wave); err != nil || len(wave.Reference) != 73 {
		t.Fatal("independent wave oracle differs")
	}
	for _, arm := range []struct {
		name, sha                                 string
		wall, readP95, writeP95, writeP99         time.Duration
		finalizeP95, commitWriteP95, writeElapsed time.Duration
		reads, pages, bytes, calls                int64
	}{
		{"base", "6732866b2f10d9e21584fff7ebc93b37f3f72838959bf87f3681be0654623c3a", 45022750600, 30815600, 217472700, 1914408400, 216958500, 214160900, 10279254100, 58523, 38521, 157782016, 4214},
		{"candidate", "14e0a27d62ed4ff29492462fe370c6e2c4fb7812349c13c87ad7c66e69fe688f", 45017743600, 30121000, 173223000, 1906054000, 154236900, 153230900, 8925264800, 59340, 12388, 50741248, 4142},
	} {
		t.Run(arm.name, func(t *testing.T) {
			data := readContinuousScaleArchive(t, filepath.Join(benchmarks, "refund-ap80-compact-seal-scale-"+arm.name+".json.gz"), arm.sha)
			if data.Failure != "" || data.Mode != "scale-frozen-wave-oracle" || data.Procs != 16 || !data.Config.WritePhases || data.Config.Readers != 20 ||
				data.Config.MaxReaderOps != 4096 || data.Config.Window != 45*time.Second || data.Config.Interval != 500*time.Millisecond || data.Config.HardLimit != time.Minute ||
				data.Wall != arm.wall || len(data.Reads) != 20 || len(data.Writes) != 72 || len(data.Reference) != 73 || len(data.Final) != 4 ||
				data.OracleInputSHA != "6b0beefe48cfd595856dcb9ad23dd5e3929426ce4ebc1f2bc68923f686ea7dba" || data.ReferenceSHA != wave.ReferenceSHA256 || data.ExportsSHA != wave.ExportsSHA256 {
				t.Fatal("actual paired workload or shared independent oracle differs")
			}
			for gen, witnesses := range data.Reference {
				if len(witnesses) != 4 || !slices.Equal(witnesses, wave.Reference[gen]) {
					t.Fatalf("reference generation %d differs", gen+428)
				}
			}
			for worker, rows := range data.Reads {
				for slot, read := range rows {
					if read.Error != "" || read.Generation < 428 || read.Generation > 500 || read.mixedNextWitness != data.Reference[read.Generation-428][worker%4] || read.Timing.DigestPath != "checked" {
						t.Fatalf("checked read %d/%d differs", worker, slot)
					}
				}
			}
			for i := range 4 {
				if data.Final[i].mixedNextWitness != data.Reference[72][i] {
					t.Fatal("reopened final witness differs")
				}
			}
			var finalize, commitWrite []time.Duration
			var writeElapsed time.Duration
			var pages, bytes, calls int64
			for i, write := range data.Writes {
				if write.Error != "" || write.Commit.Generation != uint64(429+i) || write.Commit.Replayed || write.Commit.Observations != 4 || !validContinuousWritePhases(write) {
					t.Fatalf("invalid actual durable timing at transaction %d", i)
				}
				p := write.Timing
				finalize = append(finalize, p.Finalize)
				commitWrite = append(commitWrite, p.CommitStats.Write)
				pages += p.CommitStats.AllocatedPages
				bytes += p.CommitStats.AllocatedBytes
				calls += p.CommitStats.Writes
				writeElapsed += write.End - write.Start
			}
			if pages != arm.pages || bytes != arm.bytes || calls != arm.calls || writeElapsed != arm.writeElapsed ||
				continuousPercentile(finalize, 95) != arm.finalizeP95 || continuousPercentile(commitWrite, 95) != arm.commitWriteP95 {
				t.Fatal("physical transaction statistics or timing percentiles differ")
			}
			stats := data.Stats
			data.Stats = continuousMixedStats{}
			if err := summarizeContinuous(&data, 72); err != nil || !reflect.DeepEqual(data.Stats, stats) || int64(stats.Reads) != arm.reads || stats.Writes != 72 || stats.OverlappingWrites != 72 ||
				stats.P95Read != arm.readP95 || stats.P95Write != arm.writeP95 || stats.P99Write != arm.writeP99 {
				t.Fatal("recorded continuous timing statistics differ")
			}
			t.Logf("reads=%d writes=%d read_p95_ms=%.4f write_p95_ms=%.4f allocated_pages=%d allocated_bytes=%d write_calls=%d", stats.Reads, stats.Writes, ms(stats.P95Read), ms(stats.P95Write), pages, bytes, calls)
		})
	}
}
