package livefeed

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// This opt-in measurement uses the same accepted receipts, cutoffs, ordering,
// and first-page result for indexed lookup and the independent replay oracle.
// Intake and index construction are timed separately from the paired reads.
func TestAssetIndexQueryMeasurement(t *testing.T) {
	if os.Getenv("CATCHCLAW_ASSET_BENCH") != "1" {
		t.Skip("set CATCHCLAW_ASSET_BENCH=1 for the same-store measurement")
	}
	const batches, pageLimit, trials, readsPerTrial = 1000, 50, 5, 50
	now := fixed
	config := fixture(now)
	scope := config.Policy.Sources[0].Scope
	for i := range config.Policy.Sources {
		config.Policy.Sources[i].Schema = ingest.AssetInventorySchema
		config.Policy.Sources[i].Scope = scope
		config.Policy.Sources[i].AuthorityRef = "measurement-" + config.Policy.Sources[i].ID
	}
	path := filepath.Join(t.TempDir(), "measurement.db")
	store := openTest(t, path, config, func() time.Time { return now })
	start := time.Now()
	for seq := 1; seq <= batches/2; seq++ {
		for _, source := range config.Policy.Sources {
			id := fmt.Sprintf("%s-%d", source.ID, seq)
			wire := inventoryWire(t, config, source.ID, seq, "rev-1", now, assetItem(id, id, "release", now.Add(-time.Minute)))
			invoke(t, store, request(source.ID, seq, wire), 201, "accepted")
		}
	}
	intake := time.Since(start)
	start = time.Now()
	var segments int
	for {
		progress, err := store.AdvanceAssetIndex(t.Context(), scope)
		if err != nil || segments > batches || !progress.IndexReady && progress.AppliedBatches == 0 {
			t.Fatalf("index could not catch up: %v, %+v", err, progress)
		}
		segments++
		if progress.IndexReady {
			if progress.ThroughBatches != batches {
				t.Fatalf("expected %d batches, got %d", batches, progress.ThroughBatches)
			}
			break
		}
	}
	catchup := time.Since(start)
	query := AssetQuery{Limit: pageLimit, At: now, KnownAt: now}
	want := replayAssets(t, store, scope, now, now)
	if len(want) != batches {
		t.Fatalf("independent replay returned %d assets", len(want))
	}
	indexed := func() {
		page, err := store.AssetPage(t.Context(), scope, query)
		if err != nil || !page.Complete || !page.IndexReady || !reflect.DeepEqual(page.Assets, want[:pageLimit]) {
			t.Fatalf("indexed first page disagreed with replay: %v", err)
		}
	}
	replay := func() {
		all := replayAssets(t, store, scope, now, now)
		if len(all) != batches || !reflect.DeepEqual(all[:pageLimit], want[:pageLimit]) {
			t.Fatal("replay changed the first page")
		}
	}
	measure := func(query func()) time.Duration {
		start := time.Now()
		for range readsPerTrial {
			query()
		}
		return time.Since(start) / readsPerTrial
	}
	indexed()
	var indexedSamples, replaySamples []time.Duration
	for trial := range trials {
		var fast, full time.Duration
		if trial%2 == 0 {
			full, fast = measure(replay), measure(indexed)
		} else {
			fast, full = measure(indexed), measure(replay)
		}
		indexedSamples, replaySamples = append(indexedSamples, fast), append(replaySamples, full)
		t.Logf("trial %d indexed=%s replay=%s", trial+1, fast, full)
	}
	slices.Sort(indexedSamples)
	slices.Sort(replaySamples)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store = openTest(t, path, config, func() time.Time { return now })
	start = time.Now()
	indexed()
	firstAfterRestart := time.Since(start)
	t.Logf("batches=%d assets=%d page=%d reads_per_trial=%d intake=%s index_catchup=%s segments=%d indexed_median=%s replay_median=%s post_restart_first_page=%s", batches, len(want), pageLimit, readsPerTrial, intake, catchup, segments, indexedSamples[trials/2], replaySamples[trials/2], firstAfterRestart)
}
