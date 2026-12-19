package artifacts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

func sampleResults() []*core.ScanResult {
	result := core.NewScanResult(core.Target{Host: "127.0.0.1", Port: 8080, Token: "must-not-be-persisted"})
	result.Findings = append(result.Findings,
		core.NewFinding("127.0.0.1:8080", "demo", "Confirmed issue", core.High, "desc").WithConfirmed(),
		core.NewFinding("127.0.0.1:8080", "other", "Signal issue", core.Medium, "desc"),
	)
	result.Done()
	return []*core.ScanResult{result}
}

func TestStoreSaveListLoadRoundTrip(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	record, path, err := store.Save(sampleResults())
	if err != nil {
		t.Fatal(err)
	}
	if record.Summary.Targets != 1 || record.Summary.Findings != 2 || record.Summary.Confirmed != 1 || record.Summary.Signals != 1 {
		t.Fatalf("summary = %#v", record.Summary)
	}
	if record.Summary.HighestSeverity != "high" || record.Summary.RiskScore <= 0 {
		t.Fatalf("summary = %#v", record.Summary)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "must-not-be-persisted") {
		t.Fatal("target token was persisted in run record")
	}

	loaded, err := store.Load(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != record.ID || len(loaded.Results) != 1 || len(loaded.Results[0].Findings) != 2 {
		t.Fatalf("loaded = %#v", loaded)
	}
	entries, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != record.ID || entries[0].RiskScore != record.Summary.RiskScore {
		t.Fatalf("entries = %#v", entries)
	}
}

func TestStoreRejectsTraversalAndCorruptRecords(t *testing.T) {
	root := t.TempDir()
	store, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("../outside"); err == nil {
		t.Fatal("path traversal run ID accepted")
	}
	validID := "20261219T010203Z-0123456789ab"
	if err := os.WriteFile(filepath.Join(root, validID+".json"), []byte(`{"version":1,"id":"different"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.List(); err == nil {
		t.Fatal("mismatched run record accepted")
	}
}

func TestStoreConcurrentSavesUseUniqueIDs(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const workers = 12
	errors := make(chan error, workers)
	ids := make(chan string, workers)
	for index := 0; index < workers; index++ {
		go func() {
			record, _, err := store.Save(sampleResults())
			if err != nil {
				errors <- err
				return
			}
			ids <- record.ID
		}()
	}
	seen := make(map[string]bool)
	for index := 0; index < workers; index++ {
		select {
		case err := <-errors:
			t.Fatal(err)
		case id := <-ids:
			if seen[id] {
				t.Fatalf("duplicate run ID %s", id)
			}
			seen[id] = true
		}
	}
	entries, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != workers {
		t.Fatalf("entry count = %d", len(entries))
	}
}
