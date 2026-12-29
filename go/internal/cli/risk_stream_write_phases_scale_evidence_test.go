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

func TestRefundAP80WritePhasesScaleEvidence(t *testing.T) {
	benchmarks := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks")
	data := readContinuousScaleArchive(t, filepath.Join(benchmarks, "refund-ap80-write-phases-scale.json.gz"), "d525831c95633ac375e94dc1ee94b9fac749aadbe5a223897d0927c4b43684b3")
	if data.Failure != "" || data.Mode != "scale-frozen-wave-oracle" || data.Procs != 16 || !data.Config.WritePhases || data.Config.Readers != 20 ||
		data.Config.MaxReaderOps != 4096 || data.Config.Window != 45*time.Second || data.Config.Interval != 500*time.Millisecond || data.Config.HardLimit != time.Minute ||
		data.Wall != 45026559300 || len(data.Reads) != 20 || len(data.Writes) != 72 || len(data.Reference) != 73 || len(data.Final) != 4 ||
		data.OracleInputSHA != "6b0beefe48cfd595856dcb9ad23dd5e3929426ce4ebc1f2bc68923f686ea7dba" {
		t.Fatal("actual instrumented durable workload differs")
	}
	raw, err := os.ReadFile(filepath.Join(benchmarks, "refund-ap80-mixed-scale-round3-candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var wave mixedNextResult
	if err := json.Unmarshal(raw, &wave); err != nil || len(wave.Reference) != 73 || data.ReferenceSHA != wave.ReferenceSHA256 || data.ExportsSHA != wave.ExportsSHA256 {
		t.Fatal("independent wave oracle differs")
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
	var phases [9][]time.Duration
	var allWrites time.Duration
	var allocatedPages, allocatedBytes, writeCalls int64
	for i, write := range data.Writes {
		if write.Error != "" || write.Commit.Generation != uint64(429+i) || write.Commit.Replayed || write.Commit.Observations != 4 || !validContinuousWritePhases(write) {
			t.Fatalf("invalid actual durable timing at transaction %d", i)
		}
		p := write.Timing
		values := []time.Duration{p.Normalize, p.Enter, p.Metadata, p.Persist, p.Publish, p.Carry, p.Finalize, p.CommitStats.Spill, p.CommitStats.Write}
		for i, elapsed := range values {
			phases[i] = append(phases[i], elapsed)
		}
		allocatedPages += p.CommitStats.AllocatedPages
		allocatedBytes += p.CommitStats.AllocatedBytes
		writeCalls += p.CommitStats.Writes
		allWrites += write.End - write.Start
	}
	wantP95 := []time.Duration{1115300, 577100, 505500, 1982900, 595100, 522200, 239658300, 3000200, 236711100}
	for i, values := range phases {
		if continuousPercentile(values, 95) != wantP95[i] {
			t.Fatalf("phase %d percentile differs", i)
		}
	}
	if allocatedPages != 38579 || allocatedBytes != 158019584 || writeCalls != 4214 || allWrites != 12489361600 ||
		data.Writes[0].End-data.Writes[0].Start != 3090632900 || data.Writes[0].Timing.Finalize != 3085479400 || data.Writes[0].Timing.CommitStats.Write != 3079584400 {
		t.Fatal("physical transaction statistics or first append differs")
	}
	stats := data.Stats
	data.Stats = continuousMixedStats{}
	if err := summarizeContinuous(&data, 72); err != nil || !reflect.DeepEqual(data.Stats, stats) || stats.Reads != 62227 || stats.Writes != 72 || stats.OverlappingWrites != 72 ||
		stats.P95Read != 29525400 || stats.P95Write != 240921100 || stats.P99Write != 3090632900 {
		t.Fatal("recorded continuous timing statistics differ")
	}
	t.Logf("reads=%d writes=%d read_p95_ms=%.4f write_p95_ms=%.4f allocated_pages=%d allocated_bytes=%d write_calls=%d", stats.Reads, stats.Writes, ms(stats.P95Read), ms(stats.P95Write), allocatedPages, allocatedBytes, writeCalls)
}
