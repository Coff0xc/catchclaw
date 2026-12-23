package ingest

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPacketIndexQuarantinePersistsAndRebuildRetainsComparison(t *testing.T) {
	path := t.TempDir()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	policy := importPolicy(t)
	at := time.Date(2026, 12, 20, 10, 10, 0, 0, time.UTC)
	publishIndexFixture(t, root, "directory", fixture(t, "directory.json"))

	second := Scope{Environment: "prod-sim", Connector: "crm-other"}
	policy.Sources = append(policy.Sources, Source{ID: "directory-other", Schema: DirectorySchema, Scope: second})
	raw := changeExport(t, fixture(t, "directory.json"), func(fields map[string]any) {
		fields["source_id"] = "directory-other"
		fields["scope"] = second
	})
	route, err := policy.Authorize("directory-other", policy.Region)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Normalize(route, raw, importTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, replayed, err := Publish(root, other); err != nil || replayed {
		t.Fatalf("publish other scope: replay=%v, err=%v", replayed, err)
	}

	batches, selection, err := LoadPacketsAt(root, policy, policy.Region, indexScope, at, true)
	if err != nil || selection.Mode != "indexed" {
		t.Fatalf("expected indexed reader: %+v, %v", selection, err)
	}
	if err := QuarantinePacketIndex(root, policy, indexScope, at, "coverage", selection, batches); err != nil {
		t.Fatal(err)
	}

	reopened, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	_, selected, err := LoadPacketsAt(reopened, policy, policy.Region, indexScope, at, true)
	if err != nil || selected.Mode != "full" || selected.Reason != "index_quarantined" {
		t.Fatalf("quarantine must persist across readers: %+v, %v", selected, err)
	}
	_, independent, err := LoadPacketsAt(reopened, policy, policy.Region, second, at, true)
	if err != nil || independent.Mode != "indexed" {
		t.Fatalf("other authorized scope was quarantined: %+v, %v", independent, err)
	}
	if _, err := RebuildPacketIndex(reopened, policy, policy.Region); err != nil {
		t.Fatal(err)
	}
	_, rebuilt, err := LoadPacketsAt(reopened, policy, policy.Region, indexScope, at, true)
	if err != nil || rebuilt.Mode != "indexed" {
		t.Fatalf("rebuild did not restore scoped index: %+v, %v", rebuilt, err)
	}
	active, err := indexQuarantinePath(policy, indexScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Lstat(active); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rebuild left the active marker: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(path, packetIndexDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range entries {
		if !strings.HasPrefix(file.Name(), ".comparison-") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(path, packetIndexDir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var saved struct {
			At         time.Time       `json:"at"`
			Field      string          `json:"first_differing_field"`
			Selection  PacketSelection `json:"selection"`
			References []string        `json:"full_replay_source_refs"`
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		if !saved.At.Equal(at) || saved.Field != "coverage" || saved.Selection.Generation != selection.Generation ||
			len(saved.References) != 1 || !strings.HasPrefix(saved.References[0], batches[0].Run.RunID+"/") {
			t.Fatalf("archive does not identify the replay disagreement: %+v", saved)
		}
		return
	}
	t.Fatal("rebuilding removed comparison evidence")
}
