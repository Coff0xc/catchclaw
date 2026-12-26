package remediation_test

import (
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func crmDraftSource(name string) ([]byte, remediation.Plan, risk.Case, error) {
	raw, err := crmreview.Scenario(name)
	if err != nil {
		return nil, remediation.Plan{}, risk.Case{}, err
	}
	report, err := crmreview.Evaluate(raw)
	return raw, report.Plan, report.Baseline, err
}

func TestDraftNativeCheckpoints(t *testing.T) {
	report, err := remediation.EvaluateDrafts(t.Context(), crmDraftSource)
	if err != nil {
		t.Fatal(err)
	}
	if report.Score != (remediation.DraftScore{Total: 13, Paired: 12, BaselineCorrect: 13, BaselinePairedCorrect: 12, SuggestionCorrect: 2, Fallback: 11}) {
		t.Fatalf("unexpected full and paired scores %+v", report.Score)
	}
	t.Logf("report=%s key=%s score=%+v", report.ID, report.ExpectationsRef, report.Score)
	for _, scenario := range []string{"partial_fix", "recovery", "version_mismatch", "missing_readback"} {
		name := scenario
		if scenario == "missing_readback" {
			name = "partial_fix"
		}
		raw, plan, _, err := crmDraftSource(name)
		if err != nil {
			t.Fatal(err)
		}
		source, err := evidence.HashJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		x := example(t, name)
		if scenario == "partial_fix" {
			x.snapshot.Bindings[1].Binding = "crm:shared-update"
		}
		if scenario == "missing_readback" {
			x.snapshot.Bindings = append(x.snapshot.Bindings[:1], x.snapshot.Bindings[2:]...)
		}
		check := x.check(t)
		n := 0
		for _, row := range report.Rows {
			if row.Scenario != name || (scenario == "missing_readback") != (row.ID == "missing_readback") {
				continue
			}
			n++
			if row.SourceDigest != source || row.PlanRef != plan.ID || row.CheckRef != check.ID ||
				row.EffectiveRevision != check.BindingRevision || row.ExpectedRevision != check.ExpectedRevision {
				t.Fatalf("row %s lost the actual CRM evidence", row.ID)
			}
		}
		if n == 0 {
			t.Fatal("missing scenario", scenario)
		}
		t.Logf("%s %d rows native check=%s state=%s", scenario, n, check.ID, check.State)
	}
}
