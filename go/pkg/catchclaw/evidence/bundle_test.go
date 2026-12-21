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
	added, err := bundle.Add(sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "auth required"))
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	if bundle.Items[0].ID == "" {
		t.Fatal("item was not sealed")
	}
	again, err := bundle.Add(sampleItem(KindHTTPExchange, "component:web", OutcomeNoViolation, "auth required"))
	if err != nil {
		t.Fatalf("Add duplicate: %v", err)
	}
	if again != 0 || len(bundle.Items) != 1 {
		t.Fatalf("duplicate add changed the bundle: added=%d len=%d", again, len(bundle.Items))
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
