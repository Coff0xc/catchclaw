package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// TestPrepareHistoricalQueryCorpus materializes the fixed benchmark corpus
// only when an operator supplies a new directory for fresh-process tests.
func TestPrepareHistoricalQueryCorpus(t *testing.T) {
	path := os.Getenv("CATCHCLAW_W26_CORPUS_DIR")
	if path == "" {
		t.Skip("set CATCHCLAW_W26_CORPUS_DIR to a new directory to keep the fixture")
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("create new fixture directory: %v", err)
	}
	f := newHistoryFixtureIn(t, path)
	f.add(t, 0, 1, "initial", historyTime("10:12:00"), false)
	f.add(t, 1, 1000, "second", historyTime("10:16:00"), false)
	f.add(t, 1000, 10000, "third", historyTime("10:19:00"), false)
	corpus, err := measureHistoryCorpus(f.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(corpus)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "corpus.json"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("W26_CORPUS %s", data)
}

type historyCorpus struct {
	Digest          string  `json:"packet_set_digest"`
	Packets         int     `json:"packets"`
	PacketBytes     int64   `json:"packet_bytes"`
	IndexBytes      int64   `json:"index_bytes"`
	Observations    int     `json:"observations"`
	MeanObservation float64 `json:"mean_compact_observation_bytes"`
	MaxObservation  int     `json:"max_compact_observation_bytes"`
}

func measureHistoryCorpus(out string) (historyCorpus, error) {
	var stats historyCorpus
	files, err := os.ReadDir(out)
	if err != nil {
		return stats, err
	}
	var total int64
	refs := []string{}
	for _, entry := range files {
		name := entry.Name()
		if !strings.HasPrefix(name, "run-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			return stats, err
		}
		var batch ingest.Batch
		if err := json.Unmarshal(raw, &batch); err != nil {
			return stats, err
		}
		refs = append(refs, name+"/"+evidence.HashBytes(raw))
		stats.Packets++
		stats.PacketBytes += int64(len(raw))
		for _, item := range batch.Observations {
			normalized, err := json.Marshal(item)
			if err != nil {
				return stats, err
			}
			stats.Observations++
			total += int64(len(normalized))
			stats.MaxObservation = max(stats.MaxObservation, len(normalized))
		}
	}
	stats.Digest, err = evidence.HashValue(refs)
	if err != nil {
		return stats, err
	}
	if stats.Observations > 0 {
		stats.MeanObservation = float64(total) / float64(stats.Observations)
	}
	files, err = os.ReadDir(filepath.Join(out, ".packet-index-v1"))
	if err != nil {
		return stats, err
	}
	for _, entry := range files {
		info, err := entry.Info()
		if err != nil {
			return stats, err
		}
		stats.IndexBytes += info.Size()
	}
	return stats, nil
}
