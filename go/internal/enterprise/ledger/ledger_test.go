package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var cutoff = time.Date(2026, 12, 20, 10, 3, 0, 0, time.UTC)

func testBook(t *testing.T) (*Ledger, risk.Case) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	scope := risk.Scope{TenantID: "tenant", Region: "eu", Environment: "demo", Connector: "crm"}
	book, err := Open(root, scope)
	if err != nil {
		t.Fatal(err)
	}
	hash := func(s string) string { return evidence.HashBytes([]byte(s)) }
	item := risk.Item{DeploymentKey: hash("deployment"), DeploymentID: "demo-01", State: "confirmed", EvidenceGrade: "reported",
		Impact: "configured_permission_excess", FindingRef: hash("finding")}
	c := risk.Case{Schema: risk.CaseSchema, Scope: scope, ID: hash("case"), ControlID: "agent.approved_task_scope", CauseRef: hash("cause"),
		Cause: "outside_approved_tasks", ActionRef: hash("action"), OwnerRef: "team:crm", State: "open", Priority: "p2", ReviewPriority: "standard",
		Affected: []risk.Item{item}, Protected: []risk.Item{}, OpenedAt: cutoff}
	return book, c
}

func TestLedgerIdempotenceAndRecoveryFromInterruptedPublication(t *testing.T) {
	book, c := testBook(t)
	initial, err := book.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := book.root.WriteFile(book.prefix+"pending-simulated-interruption", []byte("{incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := book.Commit(initial, cutoff, []risk.Case{c})
	if err != nil {
		t.Fatal(err)
	}
	if first.Generation != 1 || len(first.Cases) != 1 || first.Cases[0].Revision != 1 {
		t.Fatalf("invalid first generation: %+v", first)
	}
	recovered, err := book.Load()
	if err != nil || !reflect.DeepEqual(first, recovered) {
		t.Fatalf("replay without a snapshot: %+v / %v", recovered, err)
	}
	if err := book.SaveSnapshot(recovered); err != nil {
		t.Fatal(err)
	}
	retry, err := book.Commit(recovered, cutoff, recovered.Cases)
	if err != nil || retry.Generation != 1 {
		t.Fatalf("duplicate input produced %+v (%v)", retry, err)
	}
	if _, err := book.Commit(recovered, cutoff.Add(-time.Minute), recovered.Cases); err == nil {
		t.Fatal("historical assessment overwrote current state")
	}
	if _, err := book.Commit(recovered, cutoff.Add(time.Minute), nil); err == nil {
		t.Fatal("open case was dropped")
	}
}

func TestConcurrentCommitsFailStaleWriter(t *testing.T) {
	book, c := testBook(t)
	start, err := book.Load()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	completed := make(chan error, 2)
	for _, owner := range []string{"team:crm", "team:alternate"} {
		attempt := c
		attempt.OwnerRef = owner
		wg.Go(func() { _, err := book.Commit(start, cutoff, []risk.Case{attempt}); completed <- err })
	}
	wg.Wait()
	close(completed)
	pass, stale := 0, 0
	for err := range completed {
		switch {
		case err == nil:
			pass++
		case errors.Is(err, ErrStale):
			stale++
		default:
			t.Fatal(err)
		}
	}
	if pass != 1 || stale != 1 {
		t.Fatalf("commit CAS results: success=%d stale=%d", pass, stale)
	}
	state, err := book.Load()
	if err != nil || len(state.Cases) != 1 || state.Generation != 1 {
		t.Fatalf("race damaged the ledger: %+v, %v", state, err)
	}
}

func TestCorruptFinalSegmentFailsClosed(t *testing.T) {
	book, c := testBook(t)
	state, err := book.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := book.Commit(state, cutoff, []risk.Case{c}); err != nil {
		t.Fatal(err)
	}
	if err := book.root.WriteFile(book.segmentName(1), []byte("{invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := book.Load(); err == nil {
		t.Fatal("corrupt finalized event silently disappeared")
	}
}

type localSchemas struct{}

func (localSchemas) Load(uri string) (any, error) {
	return nil, fmt.Errorf("schema %q was not registered", uri)
}

func TestPublishedLedgerContracts(t *testing.T) {
	book, c := testBook(t)
	start, err := book.Load()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := book.Commit(start, cutoff, []risk.Case{c})
	if err != nil {
		t.Fatal(err)
	}
	var record segment
	if err := book.read(book.segmentName(1), &record); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(localSchemas{})
	compiler.AssertFormat()
	const base = "https://catchclaw.dev/schemas/"
	documents := []struct {
		file, missing string
		value         any
	}{
		{"risk-case-v1.schema.json", "affected", snapshot.Cases[0]},
		{"case-event-v1.schema.json", "expected_revision", record.Events[0]},
		{"case-ledger-v1.schema.json", "generation", snapshot},
	}
	files := []string{"verification-record-v1.schema.json"}
	for _, item := range documents {
		files = append(files, item.file)
	}
	for _, file := range files {
		schema, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", file))
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource(base+file, parsed); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range documents {
		compiled, err := compiler.Compile(base + item.file)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(item.value)
		if err != nil {
			t.Fatal(err)
		}
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiled.Validate(value); err != nil {
			t.Fatal(err)
		}
		fields, ok := value.(map[string]any)
		if !ok {
			t.Fatal("expected JSON object")
		}
		delete(fields, item.missing)
		if err := compiled.Validate(fields); err == nil {
			t.Fatalf("%s accepted missing %s", item.file, item.missing)
		}
	}
}
