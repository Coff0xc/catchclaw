package ingest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var indexScope = Scope{Environment: "prod-sim", Connector: "crm-shared"}

func TestHistoricalIndexAuthorizesEvenExcludedPackets(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	policy := importPolicy(t)
	at := time.Date(2026, 12, 20, 10, 10, 0, 0, time.UTC)
	publishIndexFixture(t, root, "directory", fixture(t, "directory.json"))
	publishIndexFixture(t, root, "tool-calls", fixture(t, "tool-calls.json"))
	unknownTime := changeExport(t, fixture(t, "approvals.json"), func(record map[string]any) {
		delete(record, "started_at")
		delete(record, "ended_at")
	})
	publishIndexFixture(t, root, "approvals", unknownTime)

	batches, stats, err := LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || stats.Mode != "indexed" || stats.Packets != 3 || stats.Candidates != 2 || len(batches) != 2 {
		t.Fatalf("indexed early selection must keep untimed evidence: %+v, %v", stats, err)
	}
	for _, batch := range batches {
		if batch.Run.SourceID == "tool-calls" {
			t.Fatal("future tool batch was decoded")
		}
	}

	var kept []Source
	for _, source := range policy.Sources {
		if source.ID != "tool-calls" {
			kept = append(kept, source)
		}
	}
	policy.Sources = kept
	_, _, err = LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	requireFailure(t, err, "source_denied")
}

func TestHistoricalIndexRecoversInterruptedAndDamagedWrites(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	policy := importPolicy(t)
	at := time.Date(2026, 12, 20, 10, 10, 0, 0, time.UTC)
	publishIndexFixture(t, root, "directory", fixture(t, "directory.json"))
	future, err := Normalize(routeFor(t, "tool-calls"), fixture(t, "tool-calls.json"), importTime)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := marshalPacket(future)
	if err != nil {
		t.Fatal(err)
	}
	name := "run-" + future.Run.RunID[len("sha256:"):] + ".json"
	if err := os.WriteFile(filepath.Join(root.Name(), name), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	batches, stats, err := LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || stats.Mode != "full" || stats.Reason != "packet_set_changed" || len(batches) != 2 {
		t.Fatalf("source published before the index must survive: %+v, %v", stats, err)
	}
	if count, err := RebuildPacketIndex(root, policy, policy.Region); err != nil || count != 2 {
		t.Fatalf("rebuild: count=%d, err=%v", count, err)
	}
	batches, stats, err = LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || stats.Mode != "indexed" || len(batches) != 1 {
		t.Fatalf("rebuilt index did not discard only the future packet: %+v, %v", stats, err)
	}

	if err := os.WriteFile(filepath.Join(root.Name(), indexFilename(name)), []byte(`{"damaged":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stats, err = LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || stats.Mode != "full" || stats.Reason != "index_incomplete" {
		t.Fatalf("damaged derived entry did not fall back: %+v, %v", stats, err)
	}
	if _, replayed, err := Publish(root, future); err != nil || !replayed {
		t.Fatalf("replay must repair index without changing source: replay=%v, err=%v", replayed, err)
	}
	_, stats, err = LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || stats.Mode != "indexed" {
		t.Fatalf("retry did not repair index sidecar: %+v, %v", stats, err)
	}

	path := filepath.Join(root.Name(), name)
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Replace(payload, []byte("account:valid"), []byte("account:wrong"), 1)
	if bytes.Equal(damaged, payload) {
		t.Fatal("fixture does not contain the expected mutable bytes")
	}
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, at, original.ModTime().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, _, err = LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	requireFailure(t, err, "invalid_packet")
	if err := os.Chtimes(path, at, original.ModTime()); err != nil {
		t.Fatal(err)
	}
	_, err = LoadPacketsAudited(root, policy, policy.Region, indexScope)
	requireFailure(t, err, "invalid_packet")
	_, err = RebuildPacketIndex(root, policy, policy.Region)
	requireFailure(t, err, "invalid_packet")
}

func publishIndexFixture(t *testing.T, root *os.Root, source string, raw []byte) {
	t.Helper()
	batch, err := Normalize(routeFor(t, source), raw, importTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, replayed, err := Publish(root, batch); replayed || err != nil {
		t.Fatalf("publish %s: replay=%v, err=%v", source, replayed, err)
	}
}
