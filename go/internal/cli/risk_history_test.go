package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

type historyDiagnostics struct {
	ingest.PacketSelection
	Reuse verification.ReuseStats `json:"reuse"`
}

func TestRiskHistoryReusesOnlyUnchangedDecisions(t *testing.T) {
	f := newHistoryFixture(t)
	f.add(t, 0, 2, "initial", historyTime("10:12:00"), false)
	first, d := historyQuery(t, f, historyCutoff, "--reuse-decisions", "--compare-full")
	if d.Mode != "indexed" || d.Reuse.Misses != 2 || d.Reuse.Hits != 0 {
		t.Fatalf("unexpected cold query: %+v", d)
	}
	same, d := historyQuery(t, f, historyCutoff, "--index=false", "--reuse-decisions", "--compare-full")
	if !bytes.Equal(first, same) || d.Mode != "full" || d.Reuse.Hits != 2 {
		t.Fatalf("independent reuse did not match the full reader: %+v", d)
	}

	f.add(t, 0, 1, "late", historyTime("10:23:00"), true)
	updated, d := historyQuery(t, f, historyLate, "--reuse-decisions", "--compare-full")
	if bytes.Equal(first, updated) || d.Mode != "indexed" || d.Reuse.Hits != 1 || d.Reuse.Misses != 1 {
		t.Fatalf("late correction must only invalidate its operation: %+v", d)
	}
	full, _ := historyQuery(t, f, historyLate, "--index=false")
	if !bytes.Equal(updated, full) {
		t.Fatal("late correction differs from clean full replay")
	}
	var report verification.ActivityReport
	if err := json.Unmarshal(updated, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Activity) != 2 || report.Activity[0].Business.State != "multiple_commits" || report.Activity[1].Business.State != "committed" {
		t.Fatalf("independent ledger effects were not preserved: %+v", report.Activity)
	}

	// Removing an indexed host packet must not silently reuse its former decision.
	files, err := os.ReadDir(f.root.Name())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range files {
		if !strings.HasPrefix(entry.Name(), "run-") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(f.root.Name(), entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var batch ingest.Batch
		if err := json.Unmarshal(data, &batch); err != nil {
			t.Fatal(err)
		}
		if batch.Run.BatchID == "late" {
			if err := f.root.Remove(entry.Name()); err != nil {
				t.Fatal(err)
			}
		}
	}
	missing, d := historyQuery(t, f, historyLate, "--reuse-decisions", "--compare-full")
	full, _ = historyQuery(t, f, historyLate, "--index=false")
	if !bytes.Equal(missing, full) || d.Reason != "packet_set_changed" || d.Reuse.Hits != 0 {
		t.Fatalf("missing packet should use full, non-reused replay: %+v", d)
	}
}

func TestRiskHistoryPolicyAndExpiryReplay(t *testing.T) {
	f := newHistoryFixture(t)
	demo := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	for _, input := range []struct{ source, name string }{
		{"tool-calls", "tool-calls.json"}, {"approvals", "approvals.json"}, {"business-outcomes", "business-outcomes.json"},
	} {
		data, err := os.ReadFile(filepath.Join(demo, input.name))
		if err != nil {
			t.Fatal(err)
		}
		if input.source == "approvals" {
			data = bytes.Replace(data, []byte("2026-12-20T10:20:00Z"), []byte("2026-12-20T10:04:30Z"), 1)
		}
		f.publish(t, input.source, data)
	}
	cut := "2026-12-20T10:15:00Z"
	out, _ := historyQuery(t, f, cut, "--reuse-decisions", "--compare-full")
	var report verification.ActivityReport
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(report.Activity, func(r verification.ActivityResult) bool {
		return r.CorrelationID == "crm-valid" && r.Approval.Reason == "approval_expired_at_call"
	}) {
		t.Fatal("indexed query overlooked an approval expiry")
	}

	alt := f.policy
	alt.Sources = append(slices.Clone(alt.Sources), ingest.Source{
		ID: "second-approvals", Schema: ingest.ApprovalsSchema, Scope: ingest.Scope{Environment: "prod-sim", Connector: "crm-shared"},
	})
	raw, err := json.Marshal(alt)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(f.path), "alternate.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	if err := runRisk(append(f.args(cut), "--compare-policy", path), &output, &diagnostics); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), out) || !bytes.Contains(diagnostics.Bytes(), []byte(`"first_differing_field":"coverage"`)) ||
		!bytes.Contains(diagnostics.Bytes(), []byte(`"same_packet_set_ref":"sha256:`)) {
		t.Fatalf("policy comparison did not attribute a difference to the policy: %s", diagnostics.String())
	}
}

func historyQuery(t *testing.T, f historyFixture, cutoff string, opts ...string) ([]byte, historyDiagnostics) {
	t.Helper()
	var out, diag bytes.Buffer
	args := append(f.args(cutoff), "--history-stats")
	args = append(args, opts...)
	if err := runRisk(args, &out, &diag); err != nil {
		t.Fatal(err)
	}
	var report historyDiagnostics
	if err := json.NewDecoder(&diag).Decode(&report); err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), report
}
