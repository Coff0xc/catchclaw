package cli

import (
	"compress/gzip"
	"crypto/sha256"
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

func TestRefundAP80ExtendedScaleEvidence(t *testing.T) {
	const oracleSHA = "5ae940aad54e091c5709dbbc36ca0e2a509487e6fd9ea4894129381884904d42"
	benchmarks := filepath.Join("..", "..", "..", "docs", "enterprise", "benchmarks")
	file, err := os.Open(filepath.Join(benchmarks, "refund-ap80-extended-oracle.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(reader, (16<<20)+1))
	if err != nil || len(raw) > 16<<20 || fmt.Sprintf("%x", sha256.Sum256(raw)) != oracleSHA {
		t.Fatal("extended oracle raw hash differs", err)
	}
	var wave mixedNextResult
	if err := json.Unmarshal(raw, &wave); err != nil {
		t.Fatal(err)
	}
	config, rounds, err := mixedMeasurementProfile("extended")
	if err != nil || rounds != 216 {
		t.Fatal("extended profile differs", err)
	}
	config.WritePhases = true
	_, policy := readRefundPolicy(t)
	_, exportsSHA := continuousExports(t, policy, rounds)
	if err := validateContinuousOracle(wave, exportsSHA, rounds, "scale-copy-event-index"); err != nil {
		t.Fatal(err)
	}
	oldRaw, err := os.ReadFile(filepath.Join(benchmarks, "refund-ap80-mixed-scale-round3-candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var old mixedNextResult
	if err := json.Unmarshal(oldRaw, &old); err != nil || len(old.Reference) != 73 || !reflect.DeepEqual(old.Reference, wave.Reference[:73]) {
		t.Fatal("previous frozen 73-generation oracle differs", err)
	}
	type segment struct {
		reads, writes     int
		readP95, writeP95 time.Duration
	}
	for _, arm := range []struct {
		name, sha                                  string
		wall, readP95, readP99, writeP95, writeP99 time.Duration
		firstWrite, maxWrite, finalizeP95, syncP95 time.Duration
		reads, slowReads, slowWrites, overlapReads int
		candidate                                  bool
		segments                                   [3]segment
	}{
		{"baseline1", "9595acdd947b6668718c400f9ee17524c016bd6c5acd1ae6c646618c44532816", 120078299800, 84872000, 171124900, 619198300, 892704000, 1057371200, 1348880500, 513642400, 509834600, 81590, 3120, 187, 29347, false, [3]segment{{34772, 79, 54134400, 252752300}, {23210, 80, 100315100, 727631100}, {23608, 57, 122586900, 383812500}}},
		{"candidate1", "9701a5c89336b7217c7beac534265c4453c7fcf821327ffbd6f8800938ea1737", 120078169100, 68938700, 122302400, 268240300, 364351800, 2878059700, 2878059700, 224644500, 223132400, 96425, 2308, 156, 27546, true, [3]segment{{33481, 79, 49926900, 298049400}, {28158, 80, 82827300, 272064500}, {34786, 57, 84390400, 224665200}}},
		{"candidate2", "80203530ea7b5eb4c5f479df08d737ac4d733ee5b1622cdc09ab3be4ef362baf", 120062051900, 37662800, 90222000, 203620100, 248404800, 2661209200, 2661209200, 186760300, 186239700, 136050, 793, 80, 34614, true, [3]segment{{53907, 79, 30015400, 226971800}, {41674, 80, 53303800, 186584100}, {40469, 57, 70111300, 203091800}}},
		{"baseline2", "b353f379b5b6a408ce548c942f81c9b5127724b98827ad16129d9b857f7e138b", 120105242700, 73837900, 151500000, 271231100, 342877500, 1566705900, 1566705900, 192136400, 186108700, 84909, 2491, 196, 27318, false, [3]segment{{34093, 79, 52258400, 306016800}, {26942, 80, 81811200, 234011900}, {23874, 57, 121778000, 295119000}}},
	} {
		t.Run(arm.name, func(t *testing.T) {
			data := readContinuousScaleArchive(t, filepath.Join(benchmarks, "refund-ap80-extended-"+arm.name+".json.gz"), arm.sha)
			if data.Failure != "" || data.Mode != "scale-frozen-wave-oracle" || data.Procs != 16 || data.Config != config ||
				data.Wall != arm.wall || len(data.Reads) != 20 || len(data.Writes) != rounds || len(data.Baseline) != 4 || len(data.Final) != 4 ||
				len(data.Resources) < 2 || data.OracleInputSHA != oracleSHA || data.ReferenceSHA != wave.ReferenceSHA256 || data.ExportsSHA != wave.ExportsSHA256 ||
				!reflect.DeepEqual(data.Reference, wave.Reference) {
				t.Fatal("recorded extended profile or original witnesses differ")
			}
			for slot := range 4 {
				if data.Baseline[slot].mixedNextWitness != wave.Reference[0][slot] || data.Final[slot].mixedNextWitness != wave.Reference[rounds][slot] {
					t.Fatal("baseline or reopened witness differs")
				}
			}
			var reads, writes [3][]time.Duration
			slowReads, slowWrites, transactionTimings := 0, 0, 0
			for worker, rows := range data.Reads {
				for slot, row := range rows {
					if row.Error != "" || row.Generation < mixedNextBase || row.Generation > mixedNextBase+uint64(rounds) ||
						row.mixedNextWitness != wave.Reference[row.Generation-mixedNextBase][worker%4] || row.Timing.DigestPath != "checked" || row.Start < 0 || row.Start >= config.Window {
						t.Fatalf("checked read %d/%d differs", worker, slot)
					}
					if row.Timing.ReadTransaction < 0 || row.Timing.ReadTransaction > row.Total {
						t.Fatal("read transaction timing outside actual query interval")
					}
					if row.Timing.ReadTransaction > 0 {
						transactionTimings++
					}
					if row.Total > 100*time.Millisecond {
						slowReads++
					}
					index := row.Start / (40 * time.Second)
					reads[index] = append(reads[index], row.Total)
				}
			}
			if (transactionTimings > 0) != arm.candidate {
				t.Fatal("actual read transaction diagnostic differs from measured source")
			}
			var finalize, syncWrite, elapsed []time.Duration
			var pages, allocated, calls int64
			for i, row := range data.Writes {
				if row.Error != "" || row.Commit.Generation != mixedNextBase+uint64(i)+1 || row.Commit.Replayed || row.Commit.Observations != 4 ||
					row.Planned != time.Duration(i+1)*config.Interval || row.Start < 0 || row.Start >= config.Window || !validContinuousWritePhases(row) {
					t.Fatalf("durable commit %d differs", i)
				}
				length := row.End - row.Start
				elapsed = append(elapsed, length)
				writes[row.Start/(40*time.Second)] = append(writes[row.Start/(40*time.Second)], length)
				if length > 100*time.Millisecond {
					slowWrites++
				}
				finalize = append(finalize, row.Timing.Finalize)
				syncWrite = append(syncWrite, row.Timing.CommitStats.Write)
				pages += row.Timing.CommitStats.AllocatedPages
				allocated += row.Timing.CommitStats.AllocatedBytes
				calls += row.Timing.CommitStats.Writes
			}
			if pages != 37437 || allocated != 153341952 || calls != 12389 || elapsed[0] != arm.firstWrite || slices.Max(elapsed) != arm.maxWrite ||
				continuousPercentile(finalize, 95) != arm.finalizeP95 || continuousPercentile(syncWrite, 95) != arm.syncP95 || slowReads != arm.slowReads || slowWrites != arm.slowWrites {
				t.Fatal("durable physical statistics or tail durations differ")
			}
			for i, expected := range arm.segments {
				if len(reads[i]) != expected.reads || len(writes[i]) != expected.writes || continuousPercentile(reads[i], 95) != expected.readP95 || continuousPercentile(writes[i], 95) != expected.writeP95 {
					t.Fatalf("measured 40-second segment %d differs", i)
				}
			}
			stats := data.Stats
			data.Stats = continuousMixedStats{}
			if err := summarizeContinuous(&data, rounds); err != nil || !reflect.DeepEqual(data.Stats, stats) || stats.Reads != arm.reads || stats.Writes != rounds ||
				stats.OverlappingWrites != rounds || stats.OverlappingReads != arm.overlapReads || stats.CappedReaders != 0 || stats.P95Read != arm.readP95 || stats.P99Read != arm.readP99 ||
				stats.P95Write != arm.writeP95 || stats.P99Write != arm.writeP99 {
				t.Fatal("recomputed interval and measured statistics differ", err)
			}
			for gen, count := range stats.ReadsPerGeneration {
				if count == 0 {
					t.Fatalf("generation %d was not sampled", mixedNextBase+gen)
				}
			}
			t.Logf("reads=%d writes=%d read_p95_ms=%.4f write_p95_ms=%.4f allocated_pages=%d", stats.Reads, stats.Writes, ms(stats.P95Read), ms(stats.P95Write), pages)
		})
	}
}
