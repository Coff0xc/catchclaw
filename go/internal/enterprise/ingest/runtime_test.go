package ingest

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var runtimeReceipt = time.Date(2026, 12, 20, 10, 20, 0, 0, time.UTC)

func runtimeFile(t *testing.T, group, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "examples", "enterprise", group, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func runtimePolicy(t *testing.T, group string) Policy {
	t.Helper()
	p, err := ParsePolicy(runtimeFile(t, group, "import-policy"))
	if err != nil {
		t.Fatal(err)
	}
	p.Purpose = RuntimePurpose
	return p
}

func TestRuntimeRegisteredFormats(t *testing.T) {
	fixtures := map[string]map[string]string{
		"behavior/demo": {"directory": "directory", "effective-permissions": "effective-permissions", "approved-tasks": "approved-tasks",
			"task-instances": "task-instances", "business-approvals": "business-approvals", "tool-runtime": "tool-runtime", "business-ledger": "business-ledger"},
		"crm": {"directory": "directory", "effective-permissions": "permissions", "approved-tasks": "tasks",
			"tool-calls": "tool-calls", "approvals": "approvals", "business-outcomes": "business-outcomes"},
	}
	formats := map[string]bool{}
	for group, files := range fixtures {
		p := runtimePolicy(t, group)
		for id, name := range files {
			route, err := p.AuthorizeRuntime(id, p.Region)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := NormalizeRuntime(route, runtimeFile(t, group, name), runtimeReceipt)
			if err != nil {
				t.Fatalf("%s/%s: %v", group, name, err)
			}
			if batch.Run.Purpose != RuntimePurpose || batch.Run.SourceID != id || len(batch.Observations) == 0 || batch.Run.Completeness != "complete" {
				t.Fatal("registered source lost its runtime identity")
			}
			formats[batch.Run.Format] = true
			for _, o := range batch.Observations {
				if !o.IngestedAt.Equal(runtimeReceipt) || !o.ObservedAt.Before(runtimeReceipt) || o.ExternalEventID == "" {
					t.Fatal("observation time or producer identity lost")
				}
			}
		}
	}
	if len(formats) != 10 {
		t.Fatalf("got %d runtime schemas", len(formats))
	}
}

func TestRuntimeIndependentAuthority(t *testing.T) {
	p := runtimePolicy(t, "behavior/demo")
	raw := runtimeFile(t, "behavior/demo", "directory")
	for _, class := range []string{"field", "synthetic"} {
		p.DataClass = class
		if _, err := p.Authorize("directory", p.Region); err == nil {
			t.Fatal("ordinary import accepted runtime policy")
		}
		r, err := p.AuthorizeRuntime("directory", p.Region)
		if err != nil {
			t.Fatal(err)
		}
		// Only the class label changes on this synthetic fixture.
		body := bytes.Replace(raw, []byte(`"synthetic"`), []byte(`"`+class+`"`), 1)
		b, err := NormalizeRuntime(r, body, runtimeReceipt)
		if err != nil || b.Run.DataClass != class {
			t.Fatalf("class %s: %v", class, err)
		}
		if _, err := NormalizePilotExport(p, "directory", body, runtimeReceipt); err == nil {
			t.Fatal("granted pilot use")
		}
	}
	p.Purpose = "risk_assessment"
	route, err := p.Authorize("directory", p.Region)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeRuntime(route, raw, runtimeReceipt); err == nil {
		t.Fatal("offline route accepted")
	}
	if _, err := p.AuthorizeRuntime("directory", p.Region); err == nil {
		t.Fatal("offline purpose accepted")
	}
	p.Purpose = RuntimePurpose
	if _, err := p.AuthorizeRuntime("directory", "elsewhere"); err == nil {
		t.Fatal("wrong region accepted")
	}
	if _, err := p.AuthorizeRuntime("unknown", p.Region); err == nil {
		t.Fatal("unregistered source accepted")
	}
	for _, s := range []string{ReportSchema, IngressAssetsSchema, SupplyInventorySchema, "unknown"} {
		p.Sources[0].Schema = s
		if _, err := p.AuthorizeRuntime("directory", p.Region); err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

func TestRuntimeExportBoundaries(t *testing.T) {
	p := runtimePolicy(t, "behavior/demo")
	route, err := p.AuthorizeRuntime("directory", p.Region)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(runtimeFile(t, "behavior/demo", "directory"))
	edit := func(a, b string) string {
		t.Helper()
		if !strings.Contains(raw, a) {
			t.Fatalf("fixture lacks %q", a)
		}
		return strings.Replace(raw, a, b, 1)
	}
	cases := []struct{ body, code string }{
		{raw + "{}", "invalid_export"},
		{edit(`"source_id"`, `"SOURCE_ID"`), "invalid_export"},
		{edit(`"scope"`, `"ſcope"`), "invalid_export"},
		{edit(`"fixture-1"`, `"`+strings.Repeat("x", 257)+`"`), "invalid_export"},
		{edit(`"source_id"`, `"source_id":"other","source_id"`), "invalid_export"},
		{edit(`"event_id"`, `"sender_token":"discard","event_id"`), "invalid_record"},
		{edit(`"event_id": "dir-support-01",`, ""), "invalid_record"},
		{edit(`"total": 1`, `"total": 2`), "incomplete_export"},
		{edit(`"ended_at": "2026-12-20T10:00:00Z",`, ""), "invalid_time"},
		{edit(`"ended_at": "2026-12-20T10:00:00Z"`, `"ended_at": "2026-12-20T10:21:00Z"`), "invalid_time"},
		{edit(`"observed_at": "2026-12-20T10:00:00Z"`, `"observed_at": "2026-12-20T10:00:01Z"`), "invalid_time"},
		{edit(`"observed_at": "2026-12-20T10:00:00Z",`, ""), "invalid_time"},
		{edit(`"demo-eu"`, `"other"`), "tenant_mismatch"},
		{edit(`"eu-demo"`, `"elsewhere"`), "region_denied"},
		{edit(`"refund-shared"`, `"other"`), "source_mismatch"},
		{edit(`"synthetic"`, `"field"`), "use_denied"},
		{edit(`"catchclaw.agent-directory-export/v1"`, `"catchclaw.effective-permissions-export/v1"`), "format_denied"},
		{strings.Repeat(" ", MaxRuntimeBytes+1), "input_too_large"},
		{`{"records":[` + strings.Repeat("{},", MaxRuntimeRecords) + "{}]}", "too_many_records"},
	}
	for i, c := range cases {
		b, err := NormalizeRuntime(route, []byte(c.body), runtimeReceipt)
		var issue *Failure
		if !errors.As(err, &issue) || issue.Code != c.code || b.Run.RunID != "" {
			t.Errorf("case %d: got %v, want %s and no batch", i, err, c.code)
		}
	}
}
