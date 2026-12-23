package workbench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func saveJSON(t *testing.T, dir, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadKeepsScopesSeparateAndExposesConflicts(t *testing.T) {
	dir := t.TempDir()
	when := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	r := verification.BehaviorReport{Schema: verification.BehaviorReportSchema, Mode: "synthetic_reported", TenantID: "a", Region: "eu",
		Scope: ingest.Scope{Environment: "sim", Connector: "refund"}, RootTaskID: "T-17", At: when, KnownAt: when,
		Decision: "violated", ReasonCodes: []string{"historical_limit_exceeded"}}
	saveJSON(t, dir, "latest-a.json", r)
	r.Decision = "unknown"
	saveJSON(t, dir, "conflict-a.json", r)
	r.KnownAt = when.Add(time.Minute)
	r.At = when.Add(-time.Minute)
	saveJSON(t, dir, "older-a.json", r)
	r.TenantID = "b"
	saveJSON(t, dir, "other-tenant.json", r)
	saveJSON(t, dir, "workspace.json", manifest{Schema: schema, Mode: "synthetic", Reports: []string{"older-a.json", "other-tenant.json", "conflict-a.json", "latest-a.json"}})

	w, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Cases) != 2 || w.Cases[0].ID == w.Cases[1].ID || w.Cases[0].Scope.TenantID != "a" ||
		w.Cases[0].Decision != "conflicting_reports" || len(w.Cases[0].Events) != 3 || w.Cases[1].Decision != "unknown" {
		t.Fatalf("unexpected workspace cases: %+v", w.Cases)
	}
	if !w.Cases[0].Events[0].At.Equal(when) || w.Cases[0].Events[2].Filename != "older-a.json" {
		t.Fatal("late availability replaced a later effective event")
	}
}

func TestLoadRejectsUnlistedPathsAndWrongMode(t *testing.T) {
	for _, m := range []manifest{
		{Schema: schema, Mode: "field", Reports: []string{"r.json"}},
		{Schema: schema, Mode: "synthetic", Reports: []string{"../r.json"}},
		{Schema: schema, Mode: "synthetic", Reports: []string{"workspace.json"}},
	} {
		dir := t.TempDir()
		saveJSON(t, dir, "workspace.json", m)
		if _, err := Load(dir); err == nil {
			t.Fatalf("accepted invalid workspace %+v", m)
		}
	}
}
