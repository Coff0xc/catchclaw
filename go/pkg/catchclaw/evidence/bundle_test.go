package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func sampleItem(kind, component, outcome, observation string) Item {
	item := NewItem(kind, "collector:test", outcome, observation)
	item.Component = component
	item.Controls = []string{"CTL-1"}
	item.Lineage.Trust = TrustLocal
	item.Payload = &Payload{Inline: json.RawMessage(`{"observation":"` + observation + `"}`)}
	return item
}

func TestBundleAddSealsAndDeduplicates(t *testing.T) {
	bundle := NewBundle("demo-agent")
	// Capture time participates in the identity. Recreate the same recorded
	// observation even if sealing or importing crosses a wall-clock second.
	replay := func() Item {
		item := sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "auth required")
		item.CapturedAt = "2026-12-20T12:00:59Z"
		return item
	}
	added, err := bundle.Add(replay())
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	if bundle.Items[0].ID == "" {
		t.Fatal("item was not sealed")
	}
	again, err := bundle.Add(replay())
	if err != nil {
		t.Fatalf("Add duplicate: %v", err)
	}
	if again != 0 || len(bundle.Items) != 1 {
		t.Fatalf("duplicate add changed the bundle: added=%d len=%d", again, len(bundle.Items))
	}
}

func TestBundleRetainsSeparateCaptureTimes(t *testing.T) {
	bundle := NewBundle("demo-agent")
	before := sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "auth required")
	before.CapturedAt = "2026-12-20T12:00:59Z"
	after := before
	after.CapturedAt = "2026-12-20T12:01:00Z"
	added, err := bundle.Add(before, after)
	if err != nil || added != 2 || len(bundle.Items) != 2 || bundle.Items[0].ID == bundle.Items[1].ID {
		t.Fatalf("separate captures must have distinct identities: added=%d err=%v", added, err)
	}
	if err := bundle.Seal(); err != nil {
		t.Fatal(err)
	}
	if again, err := bundle.Add(after, before); err != nil || again != 0 || len(bundle.Items) != 2 {
		t.Fatalf("replaying both captures changed the bundle: added=%d err=%v", again, err)
	}
}

func TestBundleMergeReportsDuplicates(t *testing.T) {
	left := NewBundle("demo-agent")
	right := NewBundle("demo-agent")
	shared := sampleItem(KindScanFinding, "component:web", OutcomeViolation, "unauthenticated write")
	if _, err := left.Add(shared); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Add(shared); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Add(sampleItem(KindCallback, "component:web", OutcomeViolation, "callback received")); err != nil {
		t.Fatal(err)
	}
	report, err := left.Merge(right)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if report.Added != 1 || report.Duplicate != 1 {
		t.Fatalf("merge report = %+v", report)
	}
	if len(left.Items) != 2 {
		t.Fatalf("bundle length = %d, want 2", len(left.Items))
	}
}

func TestBundleSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	bundle := NewBundle("demo-agent")
	bundle.Notes = "synthetic fixture"
	if _, err := bundle.Add(
		sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "auth required"),
		sampleItem(KindSchemaCapture, "component:mcp", OutcomeInconclusive, "two tools"),
	); err != nil {
		t.Fatal(err)
	}
	first, err := bundle.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := LoadBundle(path)
	if err != nil {
		t.Fatalf("LoadBundle: %v", err)
	}
	second, err := loaded.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("digest changed across round trip: %s -> %s", first, second)
	}
	if loaded.BaseDir() != filepath.Dir(path) {
		t.Fatalf("base dir = %q", loaded.BaseDir())
	}
	if len(loaded.Select(KindSchemaCapture, "component:mcp", "")) != 1 {
		t.Fatalf("selection failed: %+v", loaded.Items)
	}
}

func TestSaveMaterializesPayloadReferencesForPortableBundle(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "source")
	if err := os.MkdirAll(sourceDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "response.txt"), []byte("status=200"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := NewBundle("demo")
	bundle.SetBaseDir(sourceDir)
	item := NewItem(KindHTTPExchange, "collector:test", OutcomeNoViolation, "response captured")
	item.Payload = &Payload{Ref: "response.txt"}
	item.WithTrust(TrustLocal, "collector")
	if _, err := bundle.Add(item); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(root, "moved", "bundle.json")
	if err := bundle.Save(outPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBundle(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Items[0].Payload.Ref != "" || !loaded.Items[0].Integrity(loaded.BaseDir()).Verified() {
		t.Fatalf("saved bundle did not materialize its reference: %+v", loaded.Items[0].Payload)
	}
}

func TestBundleRejectsUnknownSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(path, []byte(`{"schema":"other/v9","items":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(path); err == nil {
		t.Fatal("unknown schema accepted")
	}
}

func TestBundleRejectsDuplicateKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dup.json")
	body := `{"schema":"catchclaw.evidence-bundle/v1","items":[{"id":"ev_a","id":"ev_b","kind":"text"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(path); err == nil {
		t.Fatal("duplicate JSON keys accepted")
	}
}

func TestLoadBundleRejectsOversizedSparseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(MaxBundleBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(path); err == nil {
		t.Fatal("oversized bundle was accepted")
	}
}

func TestBundleSummaryCountsIntegrity(t *testing.T) {
	bundle := NewBundle("demo-agent")
	verified := sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "ok")
	broken := sampleItem(KindHTTPExchange, "component:web", OutcomeViolation, "bad")
	if _, err := bundle.Add(verified); err != nil {
		t.Fatal(err)
	}
	broken.Payload = &Payload{Inline: json.RawMessage(`{"x":1}`), Hash: HashBytes([]byte("other"))}
	if err := broken.Seal(""); err != nil {
		t.Fatal(err)
	}
	bundle.Items = append(bundle.Items, broken)
	summary := bundle.Summarize()
	if summary.Items != 2 || summary.IntegrityOK != 1 || summary.IntegrityBad != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.Local != 2 {
		t.Fatalf("local count = %d", summary.Local)
	}
}
