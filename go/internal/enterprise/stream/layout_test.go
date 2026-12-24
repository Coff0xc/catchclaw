package stream

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// TestCompareRefundTaskLayouts is an opt-in, read-only cross-check of every
// task name and compressed candidate block, including unsampled child tasks.
func TestCompareRefundTaskLayouts(t *testing.T) {
	left, right := os.Getenv("CATCHCLAW_REFUND_LAYOUT_LEFT"), os.Getenv("CATCHCLAW_REFUND_LAYOUT_RIGHT")
	if left == "" && right == "" {
		t.Skip("set both CATCHCLAW_REFUND_LAYOUT_LEFT and CATCHCLAW_REFUND_LAYOUT_RIGHT to prepared copies")
	}
	policyPath := filepath.Join("..", "..", "..", "..", "examples", "enterprise", "behavior", "demo", "import-policy.json")
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := ingest.ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) *taskCache {
		t.Helper()
		store, err := Open(path, policy, ingest.Scope{Environment: "prod-sim", Connector: "refund-shared"}, true)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if _, err := store.PreloadTaskIndex(t.Context(), 256<<20); err != nil {
			t.Fatal(err)
		}
		return store.preloaded.Load()
	}
	a, b := read(left), read(right)
	if a.generation != b.generation || len(a.byTask) == 0 || len(a.byTask) != len(b.byTask) {
		t.Fatal("task layout generation or cardinality changed")
	}
	keys := make([]relationKey, 0, len(a.byTask))
	for key, raw := range a.byTask {
		if !bytes.Equal(raw, b.byTask[key]) {
			t.Fatalf("different compressed candidates for task %x", key)
		}
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(x, y relationKey) int { return bytes.Compare(x[:], y[:]) })
	hash := sha256.New()
	for _, key := range keys {
		digest := sha256.Sum256(a.byTask[key])
		_, _ = hash.Write(key[:])
		_, _ = hash.Write(digest[:])
	}
	t.Logf("generation=%d matched_task_names=%d tasks_sha256=%x", a.generation, len(keys), hash.Sum(nil))
}
