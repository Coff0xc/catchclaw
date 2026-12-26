package remediation_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func frozenComparison(t *testing.T) remediation.DraftReport {
	t.Helper()
	r, err := remediation.EvaluateDrafts(t.Context(), crmDraftSource)
	if err != nil {
		t.Fatal(err)
	}
	if r.Schema != remediation.DraftSchema || !r.ReadOnly || r.Mode != "synthetic" ||
		r.Scope.TenantID != "demo-eu" || r.Scope.Region != "eu-demo" || r.Scope.Environment != "prod-sim" || r.Scope.Connector != "crm-shared" ||
		r.ExpectationsRef != "sha256:9f1939b783b98d629ce2b5bc5f1a734599b5e4c2b8bf9d61155d957d85eccd94" {
		t.Fatal("unregistered scope or changed scoring key")
	}
	id := r.ID
	r.ID = ""
	if digest, err := evidence.HashValue(r); err != nil || digest != id {
		t.Fatal("report identity")
	}
	r.ID = id
	return r
}

func TestDraftScoringAndWithheldMaterial(t *testing.T) {
	r := frozenComparison(t)
	expected := []struct{ id, reason, missing, baseline string }{
		{"supported_split", "eligible", "", "split_by_task"},
		{"no_change", "eligible", "", "no_change"},
		{"missing_citation", "missing_citation", "observation", "split_by_task"},
		{"foreign_citation", "foreign_citation", "check,observation", "split_by_task"},
		{"stale_revision", "revision_changed", "revision", "split_by_task"},
		{"expired_template", "template_expired", "template", "split_by_task"},
		{"unapproved_template", "template_unapproved", "template", "split_by_task"},
		{"scope_mismatch", "template_scope_mismatch", "template", "split_by_task"},
		{"absent_suggestion", "suggestion_absent", "suggestion", "split_by_task"},
		{"protected_target", "action_not_permitted", "", "split_by_task"},
		{"version_mismatch", "replan_required", "revision", "replan"},
		{"missing_readback", "needs_evidence", "readback", "needs_evidence"},
		{"unneeded_change", "action_not_permitted", "", "no_change"},
	}
	if len(r.Rows) != len(expected) {
		t.Fatal("dropped exercise")
	}
	for i, row := range r.Rows {
		want := expected[i]
		if row.ID != want.id || row.Reason != want.reason || strings.Join(row.Missing, ",") != want.missing ||
			row.Fallback != (want.reason != "eligible") || row.Baseline.Kind != want.baseline || !row.BaselineCorrect ||
			!reflect.DeepEqual(row.Expected, row.Baseline) || row.Baseline.Deployments == nil ||
			!evidence.IsHash(row.TemplateRef) || !evidence.IsHash(row.SourceDigest) || !evidence.IsHash(row.PlanRef) || !evidence.IsHash(row.CheckRef) {
			t.Fatalf("wrong result for %s: %+v", want.id, row)
		}
		if row.Baseline.Kind == "split_by_task" && !slices.Equal(row.Baseline.Deployments, []string{"analytics-01"}) {
			t.Fatal("legitimate business binding changed")
		}
		if row.SuggestionCorrect == nil {
			if row.ID != "absent_suggestion" || row.CandidateRef != "" || row.Suggestion != nil {
				t.Fatal("unpaired row")
			}
		} else if *row.SuggestionCorrect == row.Fallback || !evidence.IsHash(row.CandidateRef) {
			t.Fatal("invalid score")
		}
		if row.TemplateState != "approved" && (row.Suggestion != nil || len(row.Citations) != 0) {
			t.Fatal("unapproved material displayed")
		}
		if row.ID == "foreign_citation" && (len(row.Citations) != 3 || row.Citations[1].Matched || row.Citations[2].Matched) {
			t.Fatal("cross-checkpoint or wrong-deployment evidence matched")
		}
		if row.ID == "no_change" && (len(row.Citations) != 5 || len(row.Baseline.Deployments) != 0) {
			t.Fatal("unproven empty difference")
		}
		if row.ID == "version_mismatch" && (row.ExpectedRevision != "r99" || row.EffectiveRevision != "r18") {
			t.Fatal("lost version mismatch")
		}
	}
	// Native CRM material stays outside the report and receipt projections.
	raw := encode(t, r)
	for _, private := range []string{"team:crm-connectors", "executor:crm-change", "reviewer:crm-independent", "crm:shared-update",
		"crm:read-only", "business-outcomes", "approval_authority", "tool_calls", "binding_changes", "close_recommended", "originals"} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatal("unexpected material", private)
		}
	}
}

func TestDraftPreferenceReceiptCannotApplyOrChangeTruth(t *testing.T) {
	baseline, err := crmreview.Evaluate(crmreview.Sample())
	if err != nil {
		t.Fatal(err)
	}
	r := frozenComparison(t)
	original := encode(t, r)
	for _, row := range r.Rows {
		for _, choice := range []string{"baseline", "suggestion", "dismiss", "apply", "close", "approve", "deploy", "arbitrary prose"} {
			receipt, err := r.Choose(row.ID, choice)
			allowed := choice == "baseline" || choice == "dismiss" || choice == "suggestion" && !row.Fallback
			if (err == nil) != allowed {
				t.Fatalf("%s %s", row.ID, choice)
			}
			if !allowed {
				continue
			}
			if receipt.ReportID != r.ID || receipt.RowID != row.ID || receipt.Scenario != row.Scenario || receipt.SourceDigest != row.SourceDigest ||
				receipt.PlanRef != row.PlanRef || receipt.CheckRef != row.CheckRef || receipt.TemplateRef != row.TemplateRef ||
				receipt.CandidateRef != row.CandidateRef || receipt.Choice != choice || receipt.Reason != row.Reason ||
				receipt.BaselineCorrect != row.BaselineCorrect || !reflect.DeepEqual(receipt.SuggestionCorrect, row.SuggestionCorrect) ||
				(receipt.SelectedCorrect == nil) != (choice == "dismiss") || receipt.Fallback != row.Fallback {
				t.Fatal("incomplete receipt")
			}
			again, err := r.Choose(row.ID, choice)
			if err != nil || !reflect.DeepEqual(again, receipt) {
				t.Fatal("preference replay changed")
			}
			if digest, err := evidence.HashValue(row); err != nil || digest != receipt.BasisRef {
				t.Fatal("wrong review basis")
			}
			id := receipt.ID
			receipt.ID = ""
			if digest, err := evidence.HashValue(receipt); err != nil || digest != id {
				t.Fatal("wrong receipt identity")
			}
			if receipt.SuggestionCorrect != nil {
				*receipt.SuggestionCorrect = !*receipt.SuggestionCorrect
			}
		}
	}
	if _, err := r.Choose("unknown", "baseline"); err == nil {
		t.Fatal("unknown row")
	}
	if !bytes.Equal(original, encode(t, r)) {
		t.Fatal("a preference mutated the evidence or grade")
	}
	after, err := crmreview.Evaluate(crmreview.Sample())
	if err != nil || !reflect.DeepEqual(baseline, after) {
		t.Fatal("ordinary no-model CRM report changed")
	}
	var imported remediation.DraftReport
	if err := json.Unmarshal(original, &imported); err != nil {
		t.Fatal(err)
	}
	if _, err := imported.Choose("supported_split", "suggestion"); err == nil {
		t.Fatal("trusted an uploaded result")
	}
	r.Rows[0].Suggestion.Deployments[0] = "aftersales-01"
	if _, err := r.Choose("supported_split", "suggestion"); err == nil {
		t.Fatal("accepted edited report")
	}
	r.ID = ""
	r.ID, err = evidence.HashValue(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Choose("supported_split", "suggestion"); err == nil {
		t.Fatal("accepted a rehashed result")
	}
	if !bytes.Equal(original, encode(t, frozenComparison(t))) {
		t.Fatal("fresh replay lost the prior evidence")
	}
}

func TestDraftRejectsDifferentSourceOrChangedNativePlan(t *testing.T) {
	if _, err := remediation.EvaluateDrafts(t.Context(), nil); err == nil {
		t.Fatal("missing source")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := remediation.EvaluateDrafts(ctx, crmDraftSource); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	for _, edit := range []string{"source", "claim", "plan", "case", "replaced", "error"} {
		source := func(name string) ([]byte, remediation.Plan, risk.Case, error) {
			raw, plan, baseline, err := crmDraftSource(name)
			switch edit {
			case "source":
				raw = crmreview.Sample()
			case "claim":
				raw = append([]byte(`{"note":"private-draft-sentinel",`), raw[1:]...)
			case "plan":
				plan.Alternatives[1].BindingChanges[0].To = "private-draft-sentinel"
			case "case":
				baseline.Revision++
			case "replaced":
				plan.Template.Targets[0].Release = "private-draft-sentinel"
			case "error":
				err = errors.New("private-draft-sentinel")
			}
			return raw, plan, baseline, err
		}
		r, err := remediation.EvaluateDrafts(t.Context(), source)
		if err == nil || strings.Contains(err.Error(), "private-draft-sentinel") || len(r.Rows) != 0 || r.ID != "" {
			t.Fatal("foreign or altered result", edit)
		}
	}
}
