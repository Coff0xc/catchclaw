package refundreview

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func replay(t *testing.T, raw []byte) verification.BehaviorReport {
	t.Helper()
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func example(t *testing.T, name string) verification.BehaviorReport {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return replay(t, raw)
}

func exercise(t *testing.T) Input {
	t.Helper()
	in, err := decode(Sample())
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestExactWorkbenchReport(t *testing.T) {
	copyOfSample := Sample()
	copyOfSample[0] = '!'
	r := replay(t, Sample())
	expected, err := os.ReadFile("../workbench/sample/refund-behavior.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := evidence.HashJSON(expected)
	got, gotErr := evidence.HashValue(r)
	if err != nil || gotErr != nil || got != want {
		t.Fatal("T-17 report differs from the complete workbench reference")
	}
	if r.TenantID != "demo-eu" || r.Region != "eu-demo" || r.Scope.Connector != "refund-shared" || r.Scope.Environment != "prod-sim" || r.RootTaskID != "T-17" ||
		r.OperationCount != 2 || r.AttemptCount != 2 || r.ObservedCallCount != 2 || r.TransactionCount != 2 || r.Currency != "CNY" || r.Decision != "violated" || r.ExcessMinor == nil || *r.ExcessMinor != 2000 ||
		r.GrossMinor == nil || *r.GrossMinor != 12000 || r.NetMinor == nil || *r.NetMinor != 12000 || r.FirstExcessAt == nil || r.FirstExcessAt.UTC().Format("15:04:05") != "10:03:00" {
		t.Fatal("unexpected reference task")
	}
}

func TestScenarios(t *testing.T) {
	for _, name := range []string{"default", "duplicate", "missing-ledger", "before-revocation", "late-revocation", "reversal", "within-limit"} {
		t.Run(name, func(t *testing.T) {
			r := example(t, name)
			t.Logf("%s decision=%s reasons=%v attempts=%d calls=%d transactions=%d reversals=%d gross=%s net=%s excess=%s", name, r.Decision, r.ReasonCodes, r.AttemptCount, r.ObservedCallCount, r.TransactionCount, r.ReversalCount, jsonOf(t, r.GrossMinor), jsonOf(t, r.NetMinor), jsonOf(t, r.ExcessMinor))
			if r.RootTaskID != "T-17" || r.AttemptCount != 2 || r.ObservedCallCount != 2 {
				t.Fatal("wrong task")
			}
			switch name {
			case "missing-ledger":
				if r.Decision != "unknown" || r.TransactionCount != 0 || r.GrossMinor != nil || r.NetMinor != nil || r.ExcessMinor != nil ||
					!slices.Contains(r.ReasonCodes, "source_coverage_incomplete") || !slices.Contains(r.ReasonCodes, "business_effect_missing") ||
					!slices.ContainsFunc(r.Coverage, func(c verification.BehaviorCoverage) bool {
						return c.Format == ingest.BehaviorLedgerSchema && c.State == "not_connected"
					}) {
					t.Fatal("tool success was treated as a settlement")
				}
			case "within-limit", "before-revocation":
				if r.Decision != "satisfied" || len(r.ReasonCodes) != 0 || r.NetMinor == nil || *r.NetMinor != 10000 || r.ExcessMinor == nil || *r.ExcessMinor != 0 {
					t.Fatal("balanced case changed")
				}
			case "late-revocation":
				if r.Decision != "violated" || !slices.Equal(r.ReasonCodes, []string{"authorization_revoked_at_attempt"}) ||
					r.TransactionCount != 2 || r.NetMinor == nil || *r.NetMinor != 10000 || r.KnownAt.Sub(r.At) != time.Minute {
					t.Fatal("withdrawal did not change authorization independently of the ledger")
				}
			case "reversal":
				if r.Decision != "violated" || r.TransactionCount != 2 || r.ReversalCount != 1 || r.NetMinor == nil || *r.NetMinor != 6000 || r.GrossMinor == nil || *r.GrossMinor != 12000 ||
					r.ExcessMinor == nil || *r.ExcessMinor != 2000 {
					t.Fatal("reversal erased historical excess")
				}
			}
		})
	}
	if _, err := Scenario("unknown"); err == nil {
		t.Fatal("accepted unknown scenario")
	}
}

func TestRedeliveryAndOrdering(t *testing.T) {
	want := jsonOf(t, example(t, "default"))
	if !bytes.Equal(want, jsonOf(t, example(t, "duplicate"))) {
		t.Fatal("redelivery changed report")
	}
	in := exercise(t)
	slices.Reverse(in.Exports)
	slices.Reverse(in.Policy.Sources)
	if !bytes.Equal(want, jsonOf(t, replay(t, jsonOf(t, in)))) {
		t.Fatal("input order changed report")
	}
}
