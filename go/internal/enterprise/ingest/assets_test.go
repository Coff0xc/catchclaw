package ingest

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func typedAssetPolicy() Policy {
	return Policy{Schema: PolicySchema, TenantID: "demo", Region: "eu", Purpose: RuntimePurpose, DataClass: "synthetic", OutputDir: ".",
		Sources: []Source{{ID: "directory", Schema: AssetInventorySchema, Scope: Scope{Environment: "test", Connector: "owned-directory"}, AuthorityRef: "operator-reference"}}}
}

func typedAssetDoc() (map[string]any, map[string]any) {
	record := map[string]any{"event_id": "event-1", "observed_at": runtimeReceipt.Add(-time.Hour), "native_id": "asset-01", "kind": "agent",
		"classification": "ai", "lifecycle": "active", "owner_ref": "owner-1", "version": "v1"}
	return map[string]any{"schema": AssetInventorySchema, "tenant_id": "demo", "region": "eu", "source_id": "directory",
		"scope": Scope{Environment: "test", Connector: "owned-directory"}, "data_class": "synthetic", "batch_id": "batch-1", "source_revision": "revision-1",
		"mode": "delta", "page": Page{Number: 1, Total: 1}, "started_at": runtimeReceipt.Add(-time.Minute), "ended_at": runtimeReceipt.Add(-time.Second),
		"records": []any{record}}, record
}

func assetJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAssetInventoryAuthorization(t *testing.T) {
	p := typedAssetPolicy()
	route, err := p.AuthorizeRuntime("directory", "eu")
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := typedAssetDoc()
	data := assetJSON(t, doc)
	batch, err := NormalizeRuntime(route, data, runtimeReceipt)
	if err != nil || len(batch.Observations) != 1 || batch.Observations[0].Kind != AssetInventoryKind ||
		!batch.Observations[0].ObservedAt.Equal(runtimeReceipt.Add(-time.Hour)) {
		t.Fatal("registered inventory or late observation rejected")
	}
	if _, err := Normalize(route, data, runtimeReceipt); err == nil {
		t.Fatal("bypassed runtime limits using offline normalization")
	}
	p.DataClass = "field"
	if route, err := p.AuthorizeRuntime("directory", "eu"); err != nil {
		t.Fatal(err)
	} else {
		doc["data_class"] = "field"
		if b, err := NormalizeRuntime(route, assetJSON(t, doc), runtimeReceipt); err != nil || b.Run.DataClass != "field" {
			t.Fatal("authorized field classification rejected")
		}
	}
	for _, authority := range []string{"", "https://example.invalid", "bad authority"} {
		p.Sources[0].AuthorityRef = authority
		if _, err := p.AuthorizeRuntime("directory", "eu"); err == nil {
			t.Fatal("inventory source lacked explicit opaque authority")
		}
	}
	p = typedAssetPolicy()
	p.Purpose = "risk_assessment"
	if route, err = p.Authorize("directory", "eu"); err != nil {
		t.Fatal(err)
	}
	if _, err := Normalize(route, data, runtimeReceipt); err == nil {
		t.Fatal("offline route granted runtime inventory")
	}
	p.Purpose = ReadOnlyPilotPurpose
	if _, err := NormalizePilotExport(p, "directory", data, runtimeReceipt); err == nil {
		t.Fatal("pilot route granted inventory")
	}
}

func TestAssetInventoryStrictEnvelope(t *testing.T) {
	p := typedAssetPolicy()
	route, err := p.AuthorizeRuntime("directory", "eu")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, code string
		change     func(doc, row map[string]any)
	}{
		{"tenant", "tenant_mismatch", func(d, _ map[string]any) { d["tenant_id"] = "other" }},
		{"region", "region_denied", func(d, _ map[string]any) { d["region"] = "other" }},
		{"source", "source_mismatch", func(d, _ map[string]any) { d["source_id"] = "other" }},
		{"scope", "source_mismatch", func(d, _ map[string]any) { d["scope"] = Scope{Environment: "other", Connector: "owned-directory"} }},
		{"data class", "use_denied", func(d, _ map[string]any) { d["data_class"] = "field" }},
		{"format", "format_denied", func(d, _ map[string]any) { d["schema"] = DirectorySchema }},
		{"batch reference", "invalid_export", func(d, _ map[string]any) { d["batch_id"] = "x/y" }},
		{"revision reference", "invalid_export", func(d, _ map[string]any) { d["source_revision"] = strings.Repeat("x", 129) }},
		{"cursor reference", "invalid_export", func(d, _ map[string]any) { d["cursor"] = "https://example.invalid" }},
		{"null cursor", "invalid_export", func(d, _ map[string]any) { d["cursor"] = nil }},
		{"sampling", "invalid_export", func(d, _ map[string]any) { d["sampling"] = "" }},
		{"arbitrary extra", "invalid_export", func(d, _ map[string]any) { d["authority_ref"] = "PRIVATE-FIXTURE" }},
		{"partial page", "incomplete_export", func(d, _ map[string]any) { d["page"] = Page{Number: 1, Total: 2} }},
		{"missing page", "incomplete_export", func(d, _ map[string]any) { delete(d, "page") }},
		{"missing collection start", "invalid_export", func(d, _ map[string]any) { delete(d, "started_at") }},
		{"future collection", "invalid_time", func(d, _ map[string]any) { d["ended_at"] = runtimeReceipt.Add(time.Second) }},
		{"late cutoff", "invalid_record", func(_, r map[string]any) { r["observed_at"] = runtimeReceipt }},
		{"missing time", "invalid_record", func(_, r map[string]any) { delete(r, "observed_at") }},
		{"identity missing", "invalid_record", func(_, r map[string]any) { delete(r, "event_id") }},
		{"identity unbounded", "invalid_record", func(_, r map[string]any) { r["event_id"] = strings.Repeat("x", 129) }},
		{"native URL", "invalid_record", func(_, r map[string]any) { r["native_id"] = "https://example.invalid" }},
		{"native blank", "invalid_record", func(_, r map[string]any) { r["native_id"] = "" }},
		{"unknown type", "invalid_record", func(_, r map[string]any) { r["kind"] = "UNREGISTERED" }},
		{"declared conflict", "invalid_record", func(_, r map[string]any) { r["classification"] = "conflicting" }},
		{"lifecycle", "invalid_record", func(_, r map[string]any) { r["lifecycle"] = "deleted" }},
		{"version", "invalid_record", func(_, r map[string]any) { r["version"] = "1.0/private" }},
		{"blank owner with whitespace", "invalid_record", func(_, r map[string]any) { r["owner_ref"] = "PRIVATE-FIXTURE owner" }},
		{"null owner", "invalid_record", func(_, r map[string]any) { r["owner_ref"] = nil }},
		{"record secret", "invalid_record", func(_, r map[string]any) { r["credential"] = "PRIVATE-FIXTURE" }},
		{"record aliases", "invalid_record", func(_, r map[string]any) { r["trusted_aliases"] = []string{"PRIVATE-FIXTURE"} }},
		{"record case alias", "invalid_export", func(_, r map[string]any) { r["Native_ID"] = "PRIVATE-FIXTURE" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc, row := typedAssetDoc()
			c.change(doc, row)
			batch, err := NormalizeRuntime(route, assetJSON(t, doc), runtimeReceipt)
			var failed *Failure
			if !errors.As(err, &failed) || failed.Code != c.code || batch.Run.RunID != "" || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatalf("expected fixed rejection %s, got %v", c.code, err)
			}
		})
	}
	doc, row := typedAssetDoc()
	data := string(assetJSON(t, doc))
	data = strings.Replace(data, `"kind":"agent"`, `"kind":"agent","kind":"unknown"`, 1)
	if _, err := NormalizeRuntime(route, []byte(data), runtimeReceipt); err == nil {
		t.Fatal("duplicate key accepted")
	}
	records := make([]any, MaxRuntimeRecords+1)
	for i := range records {
		records[i] = row
	}
	doc["records"] = records
	var failed *Failure
	if _, err := NormalizeRuntime(route, assetJSON(t, doc), runtimeReceipt); !errors.As(err, &failed) || failed.Code != "too_many_records" {
		t.Fatal("record count limit not applied")
	}
}
