package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

var importTime = time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)

func TestObservationContentDigestPreservesStoredEncoding(t *testing.T) {
	at := importTime
	obs := Observation{Kind: AssetInventoryKind, ObservedAt: &at, IngestedAt: at, Facts: json.RawMessage(`{"native_id":"a"}`)}
	// This is the exact existing livefeed receipt fingerprint encoding.
	want := evidence.HashBytes([]byte(`{"Kind":"asset_inventory","At":"2026-12-20T11:00:00Z","Facts":{"native_id":"a"}}`))
	for _, run := range []string{"first-run", "later-run"} {
		obs.SourceRunID, obs.IngestedAt = run, obs.IngestedAt.Add(time.Minute)
		got, err := ObservationContentDigest(obs)
		if err != nil || got != want {
			t.Fatal("existing persisted observation fingerprint changed", err)
		}
	}
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "examples", "enterprise", "crm", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func importPolicy(t testing.TB) Policy {
	t.Helper()
	p, err := ParsePolicy(fixture(t, "import-policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func routeFor(t testing.TB, source string) Route {
	t.Helper()
	route, err := importPolicy(t).Authorize(source, "eu-demo")
	if err != nil {
		t.Fatal(err)
	}
	return route
}

func requireFailure(t testing.TB, err error, code string) {
	t.Helper()
	var stopped *Failure
	if !errors.As(err, &stopped) || stopped.Code != code {
		t.Fatalf("want failure %q, got %v", code, err)
	}
}

func changeExport(t testing.TB, original []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var data map[string]any
	if err := json.Unmarshal(original, &data); err != nil {
		t.Fatal(err)
	}
	edit(data)
	out, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLocalExportAdapters(t *testing.T) {
	for _, tc := range []struct {
		source, file, kind string
		count              int
	}{
		{"directory", "directory.json", "deployment", 3},
		{"approved-tasks", "tasks.json", "task_authorization", 4},
		{"effective-permissions", "permissions.json", "effective_permission", 6},
		{"acceptance", "acceptance.json", "acceptance_evidence", 1},
	} {
		t.Run(tc.source, func(t *testing.T) {
			batch, err := Normalize(routeFor(t, tc.source), fixture(t, tc.file), importTime)
			if err != nil {
				t.Fatal(err)
			}
			if batch.Run.Completeness != "complete" || batch.Run.Cursor != "r17" || batch.Run.TenantID != "demo-eu" ||
				len(batch.Observations) != tc.count {
				t.Fatalf("unexpected import: %+v", batch)
			}
			for _, o := range batch.Observations {
				if o.Kind != tc.kind || o.SourceRunID != batch.Run.RunID || o.Lineage.Trust != "reported" || o.ObservedAt == nil {
					t.Fatalf("unexpected observation: %+v", o)
				}
				if tc.kind == "acceptance_evidence" && (len(o.EvidenceRefs) != 1 || bytes.Contains(o.Facts, []byte("payload"))) {
					t.Fatalf("evidence reference was not separated from payload: %+v", o)
				}
			}
			validateSchemas(t, batch)
		})
	}
}

func TestImportBoundaryAndIncompletePages(t *testing.T) {
	p := importPolicy(t)
	_, err := p.Authorize("directory", "outside")
	requireFailure(t, err, "region_denied")
	_, err = p.Authorize("not-registered", "eu-demo")
	requireFailure(t, err, "source_denied")
	p.DataClass = "customer"
	_, err = p.Authorize("directory", "eu-demo")
	requireFailure(t, err, "use_denied")
	route := routeFor(t, "directory")
	input := fixture(t, "directory.json")
	for _, tc := range []struct{ key, value, code string }{
		{"tenant_id", "other-tenant", "tenant_mismatch"},
		{"region", "outside", "region_denied"},
		{"data_class", "customer", "use_denied"},
		{"schema", "catchclaw.agent-directory-export/v9", "unsupported_format"},
		{"schema", TasksSchema, "format_denied"},
		{"source_id", "other-source", "source_mismatch"},
	} {
		t.Run(tc.key+" "+tc.code, func(t *testing.T) {
			changed := changeExport(t, input, func(m map[string]any) { m[tc.key] = tc.value })
			_, err := Normalize(route, changed, importTime)
			requireFailure(t, err, tc.code)
		})
	}
	for _, unknown := range []bool{false, true} {
		changed := changeExport(t, input, func(m map[string]any) {
			if unknown {
				delete(m, "page")
			} else {
				m["page"] = Page{1, 2}
			}
			m["mode"] = "delta"
		})
		batch, err := Normalize(route, changed, importTime)
		if err != nil {
			t.Fatal(err)
		}
		want := "partial"
		if unknown {
			want = "unknown"
		}
		if batch.Run.Completeness != want || batch.Run.Cursor != "" || len(batch.Run.Errors) != 1 || batch.Run.Mode != "delta" {
			t.Fatalf("unexpected pagination state: %+v", batch.Run)
		}
	}
	_, err = findAdapter(DirectorySchema, []adapter{localAdapters[0], localAdapters[0]})
	requireFailure(t, err, "ambiguous_format")
}

func TestImportDeduplicatesUnknownTimeAndRejectsChangedEvent(t *testing.T) {
	route := routeFor(t, "directory")
	input := fixture(t, "directory.json")
	duplicate := changeExport(t, input, func(m map[string]any) {
		first := m["records"].([]any)[0].(map[string]any)
		delete(first, "observed_at")
		delete(first, "event_id")
		m["records"] = []any{first, first}
	})
	one, err := Normalize(route, duplicate, importTime)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Normalize(route, duplicate, importTime.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Observations) != 1 || one.Observations[0].ObservedAt != nil ||
		one.Observations[0].Lineage.Identity != "content" || one.Observations[0].ID != two.Observations[0].ID ||
		one.Run.RunID != two.Run.RunID {
		t.Fatalf("unexpected identity: %+v", one)
	}
	conflict := changeExport(t, input, func(m map[string]any) {
		rows := m["records"].([]any)
		rows[1].(map[string]any)["event_id"] = rows[0].(map[string]any)["event_id"]
	})
	_, err = Normalize(route, conflict, importTime)
	requireFailure(t, err, "observation_conflict")
	bad := changeExport(t, input, func(m map[string]any) {
		m["records"].([]any)[0].(map[string]any)["extra_customer_field"] = "synthetic example"
	})
	_, err = Normalize(route, bad, importTime)
	requireFailure(t, err, "invalid_record")
}

func TestPublishConcurrentReplaysAndConflict(t *testing.T) {
	route := routeFor(t, "directory")
	input := fixture(t, "directory.json")
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var wg sync.WaitGroup
	type result struct {
		name     string
		replayed bool
		err      error
	}
	results := make(chan result, 8)
	for i := range 8 {
		batch, err := Normalize(route, input, importTime.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() { path, replay, err := Publish(root, batch); results <- result{path, replay, err} })
	}
	wg.Wait()
	close(results)
	first := ""
	created := 0
	for x := range results {
		if x.err != nil {
			t.Fatal(x.err)
		}
		if first == "" {
			first = x.name
		}
		if first != x.name {
			t.Fatalf("two different packet names %s and %s", first, x.name)
		}
		if !x.replayed {
			created++
		}
	}
	files, err := packetEntries(root)
	if err != nil || len(files) != 1 || created != 1 {
		t.Fatalf("created %d, files %v, err %v", created, files, err)
	}
	policy := importPolicy(t)
	batches, selection, err := LoadPacketsAt(root, policy, policy.Region, route.source.Scope, importTime, true)
	if err != nil || selection.Mode != "indexed" || len(batches) != 1 {
		t.Fatalf("parallel import lost index coverage: %+v, %v", selection, err)
	}
	changed := changeExport(t, input, func(m map[string]any) { m["cursor"] = "r18" })
	batch, err := Normalize(route, changed, importTime)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Publish(root, batch)
	requireFailure(t, err, "batch_conflict")
}

type offlineLoader struct{}

func (offlineLoader) Load(uri string) (any, error) {
	return nil, fmt.Errorf("schema %q is unavailable offline", uri)
}

func validateSchemas(t *testing.T, b Batch) {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.UseLoader(offlineLoader{})
	c.AssertFormat()
	for _, entry := range []struct {
		name, mandatory string
		obj             any
	}{
		{"source-run", "tenant_id", b.Run},
		{"observation", "source_revision", b.Observations[0]},
	} {
		name := entry.name + "-v1.schema.json"
		buf, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", name))
		if err != nil {
			t.Fatal(err)
		}
		schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf))
		if err != nil {
			t.Fatal(err)
		}
		uri := "https://catchclaw.dev/schemas/" + name
		if err := c.AddResource(uri, schema); err != nil {
			t.Fatal(err)
		}
		compiled, err := c.Compile(uri)
		if err != nil {
			t.Fatal(err)
		}
		generated, err := json.Marshal(entry.obj)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jsonschema.UnmarshalJSON(bytes.NewReader(generated))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiled.Validate(raw); err != nil {
			t.Fatal(err)
		}
		object, ok := raw.(map[string]any)
		if !ok {
			t.Fatal("expected a schema object")
		}
		delete(object, entry.mandatory)
		if err := compiled.Validate(object); err == nil {
			t.Fatalf("%s accepted missing %s", name, entry.mandatory)
		}
	}
}
