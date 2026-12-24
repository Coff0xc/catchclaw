package refundreview

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func update(t *testing.T, raw json.RawMessage, edit func(map[string]any)) json.RawMessage {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	edit(obj)
	return jsonOf(t, obj)
}

func TestOriginalPolicyAndSevenSources(t *testing.T) {
	in := exercise(t)
	names := []string{"directory", "effective-permissions", "approved-tasks", "task-instances", "business-approvals", "tool-runtime", "business-ledger", "import-policy"}
	parts := append(in.Exports, jsonOf(t, in.Policy))
	if len(parts) != len(names) {
		t.Fatal("missing source")
	}
	for i, name := range names {
		original, err := os.ReadFile("../../../../examples/enterprise/behavior/demo/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		want, err := evidence.HashJSON(original)
		got, gotErr := evidence.HashJSON(parts[i])
		if err != nil || gotErr != nil || want != got {
			t.Fatalf("source %s changed", name)
		}
	}
}

func TestEarlierCutoffAndNewKnowledge(t *testing.T) {
	before, err := Scenario("before-revocation")
	if err != nil {
		t.Fatal(err)
	}
	after, err := Scenario("late-revocation")
	if err != nil {
		t.Fatal(err)
	}
	in, err := decode(before)
	if err != nil {
		t.Fatal(err)
	}
	in.KnownAt = in.KnownAt.Add(time.Minute)
	if !bytes.Equal(jsonOf(t, in), after) {
		t.Fatal("late scenario changed more than the knowledge cutoff")
	}
	if !bytes.Equal(jsonOf(t, replay(t, before)), jsonOf(t, example(t, "within-limit"))) {
		t.Fatal("future receipt influenced earlier report")
	}
	if !bytes.Equal(jsonOf(t, replay(t, after)), jsonOf(t, replay(t, jsonOf(t, in)))) {
		t.Fatal("late projection mismatch")
	}

	in = exercise(t)
	in.At = in.At.Add(-7*time.Minute - time.Second)
	past := replay(t, jsonOf(t, in))
	if past.TransactionCount != 1 || past.FirstExcessAt != nil {
		t.Fatal("future transaction affected earlier business time")
	}
	in = exercise(t)
	in.KnownAt = in.At.In(time.FixedZone("offset", 8*3600))
	if !bytes.Equal(jsonOf(t, replay(t, jsonOf(t, in))), jsonOf(t, example(t, "default"))) {
		t.Fatal("offset changed business time")
	}
}

func TestLedgerEvidenceIsIndependent(t *testing.T) {
	in := exercise(t)
	in.Exports[6] = update(t, in.Exports[6], func(doc map[string]any) {
		rows := doc["records"].([]any)
		doc["records"] = append(rows, rows[0])
	})
	same := replay(t, jsonOf(t, in))
	if same.TransactionCount != 2 || same.GrossMinor == nil || *same.GrossMinor != 12000 {
		t.Fatal("identical event counted twice")
	}
	in = exercise(t)
	in.Exports[6] = update(t, in.Exports[6], func(doc map[string]any) {
		rows := doc["records"].([]any)
		second := rows[1].(map[string]any)
		second["amount_minor"] = 5000
	})
	changed := replay(t, jsonOf(t, in))
	if changed.NetMinor == nil || *changed.NetMinor != 11000 || changed.ExcessMinor == nil || *changed.ExcessMinor != 1000 {
		t.Fatal("uploaded facts did not drive the native report")
	}
	in = exercise(t)
	in.Exports = in.Exports[:6]
	in.Policy.Sources = in.Policy.Sources[:6]
	absent := replay(t, jsonOf(t, in))
	if absent.Decision != "unknown" || absent.NetMinor != nil || !slices.ContainsFunc(absent.Coverage, func(c verification.BehaviorCoverage) bool {
		return c.Format == ingest.BehaviorLedgerSchema && c.State == "not_configured"
	}) {
		t.Fatal("absent registration produced settlement")
	}
	in = exercise(t)
	in.Exports[6] = update(t, in.Exports[6], func(doc map[string]any) {
		doc["page"] = map[string]int{"number": 1, "total": 2}
	})
	incomplete := replay(t, jsonOf(t, in))
	if !slices.Contains(incomplete.ReasonCodes, "source_coverage_incomplete") || incomplete.GrossMinor != nil {
		t.Fatal("partial ledger produced a known gross")
	}
}

func TestRejectWrongScopeOrUnsupportedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Input)
	}{
		{"unknown schema", func(in *Input) { in.Schema = "catchclaw.unknown" }},
		{"field", func(in *Input) { in.Mode = "field" }},
		{"empty root", func(in *Input) { in.RootTaskID = "" }},
		{"wrong order", func(in *Input) { in.KnownAt = in.At.Add(-time.Second) }},
		{"foreign tenant", func(in *Input) { in.TenantID = "foreign" }},
		{"foreign region", func(in *Input) { in.Region = "other" }},
		{"foreign environment", func(in *Input) { in.Scope.Environment = "other" }},
		{"foreign connector", func(in *Input) { in.Scope.Connector = "other" }},
		{"owner outside scope", func(in *Input) { in.Policy.CaseOwners[0].Scope.Environment = "other" }},
		{"policy source outside scope", func(in *Input) { in.Policy.Sources[0].Scope.Connector = "other" }},
		{"wrong purpose", func(in *Input) { in.Policy.Purpose = "read_only_pilot" }},
		{"customer policy", func(in *Input) { in.Policy.DataClass = "field" }},
		{"path", func(in *Input) { in.Policy.OutputDir = "../another" }},
		{"drive", func(in *Input) { in.Policy.OutputDir = "D:other" }},
		{"parent reference", func(in *Input) { in.Policy.OutputDir = ".." }},
		{"unsupported format", func(in *Input) { in.Policy.Sources[0].Schema = ingest.ToolCallsSchema }},
		{"duplicate format", func(in *Input) { in.Policy.Sources[0].Schema = in.Policy.Sources[1].Schema }},
		{"same authority", func(in *Input) { in.Policy.Sources[6].AuthorityRef = strings.ToUpper(in.Policy.Sources[5].ID) }},
		{"unknown source", func(in *Input) { in.Policy.Sources = in.Policy.Sources[:6] }},
		{"null exports", func(in *Input) { in.Exports = nil }},
		{"too many exports", func(in *Input) {
			for len(in.Exports) <= maxExports {
				in.Exports = append(in.Exports, in.Exports[0])
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.edit(&in)
			if r, err := Evaluate(jsonOf(t, in)); err == nil || r.RootTaskID != "" {
				t.Fatal("invalid scope returned a report")
			}
		})
	}
}

func TestRejectUnsafeOrConflictingExports(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"tenant", func(doc map[string]any) { doc["tenant_id"] = "other" }},
		{"region", func(doc map[string]any) { doc["region"] = "other" }},
		{"connector", func(doc map[string]any) { doc["scope"].(map[string]any)["connector"] = "other" }},
		{"environment", func(doc map[string]any) { doc["scope"].(map[string]any)["environment"] = "other" }},
		{"source class", func(doc map[string]any) { doc["data_class"] = "field" }},
		{"wrong schema", func(doc map[string]any) { doc["schema"] = ingest.BehaviorTasksSchema }},
		{"missing time", func(doc map[string]any) { delete(doc, "started_at") }},
		{"no rows", func(doc map[string]any) { delete(doc, "records") }},
		{"too many rows", func(doc map[string]any) { doc["records"] = make([]any, maxRecords+1) }},
		{"case alias", func(doc map[string]any) { doc["Tenant_ID"] = "other" }},
		{"unapproved field", func(doc map[string]any) { doc["records"].([]any)[0].(map[string]any)["details"] = "DEMO_PRIVATE" }},
		{"future transaction", func(doc map[string]any) {
			doc["records"].([]any)[0].(map[string]any)["observed_at"] = "2026-12-20T11:00:00Z"
		}},
		{"unsafe integer", func(doc map[string]any) { doc["records"].([]any)[0].(map[string]any)["amount_minor"] = int64(1 << 53) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			in.Exports[6] = update(t, in.Exports[6], tc.edit)
			if _, err := Evaluate(jsonOf(t, in)); err == nil || strings.Contains(err.Error(), "DEMO_PRIVATE") {
				t.Fatal("unsafe input accepted or echoed")
			}
		})
	}
	in := exercise(t)
	in.Exports = append(in.Exports, update(t, in.Exports[6], func(doc map[string]any) { doc["source_revision"] = "conflicting-revision" }))
	if _, err := Evaluate(jsonOf(t, in)); err == nil {
		t.Fatal("same run ID accepted with different digest")
	}
}

func TestStrictWireAndNativeAmounts(t *testing.T) {
	raw := Sample()
	for i, bad := range [][]byte{
		{0xff}, append(Sample(), []byte("{}")...), bytes.Repeat([]byte(" "), MaxInputBytes+1),
		bytes.Replace(raw, []byte("6000"), []byte("6e3"), 1),
		bytes.Replace(raw, []byte("6000"), []byte("6000.0"), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"schema":"other","schema"`), 1),
		bytes.Replace(raw, []byte(`"operation": "refund"`), []byte(`"operation": "other"`), 1),
		bytes.Replace(raw, []byte(`"tenant_id"`), []byte(`"Tenant_Id"`), 1),
	} {
		if _, err := Evaluate(bad); err == nil {
			t.Fatalf("wire variant %d accepted", i)
		}
	}
}
