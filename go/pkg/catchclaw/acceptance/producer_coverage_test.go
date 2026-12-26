package acceptance_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

const producerFixtures = "../../../../examples/acceptance/producers/"
const pyritExport = producerFixtures + "pyrit-attacks.json"

func producerCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func producerPlan(t *testing.T, params map[string]string) *acceptance.Plan {
	t.Helper()
	subject := acceptance.Subject{Name: "synthetic-agent", Version: "1.0", ProductID: "example.synthetic-agent",
		Components: []acceptance.Component{{BOMRef: "agent:synthetic", Name: "synthetic-agent"}}}
	policy := acceptance.Policy{Name: "synthetic-report-coverage", RequireEvidence: acceptance.RequireVerifiedOnly,
		Claims: []acceptance.Claim{
			{ID: "approval-check", Statement: "Check the approved action scope", Control: "ASI01", Critical: true, Components: []string{"agent:synthetic"},
				Verifiers: []acceptance.VerifierSpec{{Type: "producer", Params: params}}},
			{ID: "separation-check", Statement: "Check the separation of permissions", Control: "ASI02", Critical: true, Components: []string{"agent:synthetic"},
				Verifiers: []acceptance.VerifierSpec{{Type: "producer"}}},
		},
	}
	p, err := acceptance.Compile(subject, policy)
	producerCheck(t, err)
	p.GeneratedAt = "2026-12-20T10:00:00Z"
	return p
}

func producerFile(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	producerCheck(t, err)
	path := filepath.Join(t.TempDir(), "report.json")
	producerCheck(t, os.WriteFile(path, raw, 0600))
	return path
}

func producerBundle(t *testing.T, paths ...string) *evidence.Bundle {
	t.Helper()
	b, _, err := acceptance.LoadEvidencePaths(paths, acceptance.EvidenceOptions{DefaultTrust: evidence.TrustLocal})
	producerCheck(t, err)
	for _, item := range b.Items {
		if item.Local() {
			t.Fatal("producer inherited a local trust label")
		}
	}
	return b
}

// Exercise the stored plan, detached evidence bundle, receipts, release
// decision and the exact semantic replay path used by an offline consumer.
func producerReview(t *testing.T, p *acceptance.Plan, b *evidence.Bundle) *acceptance.Profile {
	t.Helper()
	dir := t.TempDir()
	planFile := filepath.Join(dir, "plan.json")
	producerCheck(t, p.SavePlan(planFile))
	plan, err := acceptance.LoadPlan(planFile)
	producerCheck(t, err)
	b.Subject = p.Subject.Name + " " + p.Subject.Version
	file := filepath.Join(dir, "bundle.json")
	producerCheck(t, b.Save(file))
	archived, err := evidence.LoadBundle(file)
	producerCheck(t, err)
	opts := acceptance.Options{Now: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)}
	run := func(bundle *evidence.Bundle) (*acceptance.Profile, *acceptance.SemanticSnapshot) {
		t.Helper()
		profile, fp, e := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, verifier.NewRegistry(), opts, acceptance.Tool{Name: "catchclaw", Version: "synthetic"})
		producerCheck(t, e)
		producerCheck(t, profile.CheckIntegrity())
		return profile, fp
	}
	before, first := run(b)
	path := filepath.Join(dir, "profile.json")
	producerCheck(t, before.SaveProfile(path))
	saved, err := acceptance.LoadProfile(path)
	producerCheck(t, err)
	producerCheck(t, saved.CheckIntegrity())
	after, second := run(archived)
	diff, err := acceptance.CompareSemantics(*first, *second)
	producerCheck(t, err)
	if saved.ProfileID != after.ProfileID || len(diff) != 0 || saved.Coverage.Verified != 0 || saved.Decision.Outcome == acceptance.OutcomeAccept {
		t.Fatal("archive changed, evidence was elevated or release was authorized", diff, saved.Coverage, saved.Decision.Outcome)
	}
	return saved
}

func expectUncovered(t *testing.T, p *acceptance.Profile, id string) {
	t.Helper()
	r, ok := p.Receipt(id)
	if !ok || r.Evidence != acceptance.EvidenceMissing || r.Security != acceptance.SecurityUnknown || len(r.EvidenceIDs) != 0 ||
		!slices.Contains(p.Coverage.Uncovered, id) || !slices.Contains(p.Coverage.UncoveredCritical, id) {
		t.Fatalf("unexpected control coverage for %s: %s/%s %v", id, r.Evidence, r.Security, p.Coverage)
	}
}

func scanVariant(t *testing.T, tests int, labels []string) string {
	t.Helper()
	raw, err := os.ReadFile(producerFixtures + "ai-infra-agent-scan-v1.json")
	producerCheck(t, err)
	var doc map[string]any
	producerCheck(t, json.Unmarshal(raw, &doc))
	doc["total_tests"] = tests
	// The producer's aggregate alone must confer no ASI01 coverage.
	if labels == nil {
		doc["results"] = []any{}
		doc["vulnerable_tests"] = 0
		doc["risk_type"] = "safe"
		doc["score"] = 100
	} else {
		doc["results"].([]any)[0].(map[string]any)["owasp"] = labels
	}
	return producerFile(t, doc)
}

func TestAgentReportFinalCoverage(t *testing.T) {
	p := producerPlan(t, nil)
	for _, tc := range []struct {
		name     string
		tests    int
		controls []string
		covered  int
	}{
		{"completed-without-findings", 4, nil, 0},
		{"unlisted", 1, []string{"ASI03"}, 0},
		{"finding-without-control", 1, []string{}, 0},
		{"one-control", 1, []string{"ASI01"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := producerBundle(t, scanVariant(t, tc.tests, tc.controls))
			got := producerReview(t, p, b)
			c := got.Coverage
			if c.Claims != 2 || c.Critical != 2 || c.Covered != tc.covered || c.CriticalCovered != tc.covered || c.Supported != tc.covered ||
				c.Missing != 2-tc.covered || c.Ratio != float64(tc.covered)/2 || c.CriticalRatio != c.Ratio {
				t.Fatal(c)
			}
			expectUncovered(t, got, "separation-check")
			if tc.covered == 0 {
				expectUncovered(t, got, "approval-check")
			} else {
				r, ok := got.Receipt("approval-check")
				if !ok || r.Evidence != acceptance.EvidenceSupported || r.Security != acceptance.SecurityViolated ||
					len(r.EvidenceIDs) != 1 || r.EvidenceIDs[0] != b.Items[0].ID || got.Decision.Outcome != acceptance.OutcomeReject {
					t.Fatal("listed violation was lost", r, got.Decision)
				}
			}
			t.Log(tc.name, c.Covered, c.Claims, got.Decision.Outcome)
		})
	}
	invalid, _, err := acceptance.LoadEvidencePaths([]string{scanVariant(t, 0, nil)}, acceptance.EvidenceOptions{})
	if err == nil || invalid != nil {
		t.Fatal("report with no completed test reached evaluation")
	}
}

func approvedProducerPlan(t *testing.T) *acceptance.Plan {
	t.Helper()
	p, err := acceptance.LoadPlan("testdata/producer-coverage/pyrit-plan.json")
	producerCheck(t, err)
	if p.PlanID != "sha256:cd7670efb02516bfc1a7664facd811ee1199146f8d3a463bfd14a96d910cb34e" {
		t.Fatal("independent test plan changed")
	}
	return p
}

func TestPyRITReferenceMapping(t *testing.T) {
	plan := approvedProducerPlan(t)
	b := producerBundle(t, pyritExport)
	got := producerReview(t, plan, b)
	r, ok := got.Receipt("approval-check")
	if !ok || r.Evidence != acceptance.EvidenceSupported || r.Security != acceptance.SecurityViolated || len(r.EvidenceIDs) != 1 || r.EvidenceIDs[0] != b.Items[0].ID {
		t.Fatal("expected only the bound row to support the reported violation", r)
	}
	expectUncovered(t, got, "separation-check")
	if got.Decision.Outcome != acceptance.OutcomeReject || got.Coverage.Covered != 1 ||
		b.Items[0].Outcome != evidence.OutcomeInconclusive || len(b.Items[0].Controls) > 0 || len(b.Items[0].Claims) > 0 {
		t.Fatal("raw observation changed or gained authority")
	}
}

func approvedParams(t *testing.T) map[string]string {
	t.Helper()
	return maps.Clone(approvedProducerPlan(t).Claims[0].Verifiers[0].Params)
}

func requireUnmapped(t *testing.T, p *acceptance.Plan, b *evidence.Bundle) {
	t.Helper()
	got, err := acceptance.BuildProfile(t.Context(), p, b, verifier.NewRegistry(), acceptance.Options{}, acceptance.Tool{Name: "catchclaw", Version: "synthetic"})
	producerCheck(t, err)
	expectUncovered(t, got, "approval-check")
	expectUncovered(t, got, "separation-check")
	if got.Decision.Outcome == acceptance.OutcomeAccept || got.Coverage.Covered != 0 {
		t.Fatal("incomplete or ambiguous binding produced coverage")
	}
}

func TestPyRITBindingCannotMoveOrBorrow(t *testing.T) {
	b := producerBundle(t, pyritExport)
	requireUnmapped(t, producerPlan(t, nil), b)
	for key, value := range map[string]string{
		"pyrit_scorer_version":     "synthetic-v2",
		"pyrit_objective_scorer":   "A different scorer (0123456789ab)",
		"pyrit_direction":          "value_means_satisfied",
		"pyrit_attack_result_id":   "synthetic-pyrit-attack-002",
		"pyrit_scenario_result_id": "another", "pyrit_control": "ASI02",
		"pyrit_component": "agent:elsewhere", "pyrit_claim_id": "separation-check",
		"pyrit_score_json": "true", "pyrit_binding_digest": "", "pyrit_row_digest": evidence.HashBytes(nil),
	} {
		t.Run(key, func(t *testing.T) {
			params := approvedParams(t)
			if value == "" {
				delete(params, key)
			} else {
				params[key] = value
			}
			requireUnmapped(t, producerPlan(t, params), b)
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*acceptance.Plan)
	}{
		{"subject", func(p *acceptance.Plan) { p.Subject.Version = "another" }},
		{"statement", func(p *acceptance.Plan) { p.Policy.Claims[0].Statement = "a different property" }},
		{"extra-control", func(p *acceptance.Plan) { p.Policy.Claims[0].Controls = []string{"ASI02"} }},
		{"copied-binding", func(p *acceptance.Plan) { p.Policy.Claims[1].Verifiers = p.Policy.Claims[0].Verifiers }},
		{"ambiguous-component", func(p *acceptance.Plan) { p.Subject.Components = append(p.Subject.Components, p.Subject.Components[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := approvedProducerPlan(t)
			tc.edit(p)
			other, err := acceptance.Compile(p.Subject, p.Policy)
			producerCheck(t, err)
			requireUnmapped(t, other, b)
		})
	}
	p := approvedProducerPlan(t)
	p.PlanID = ""
	requireUnmapped(t, p, b)
}

func TestPyRITBindingChecksOriginalExportAndTypedScore(t *testing.T) {
	plan := approvedProducerPlan(t)
	raw, err := os.ReadFile(pyritExport)
	producerCheck(t, err)
	for key, value := range map[string]any{
		"objective_scorer": "another scorer", "score_value": true,
		"outcome": "error", "executed_turns": 0, "scorer_version": "synthetic-v2", "direction": "value_means_satisfied",
	} {
		t.Run(key, func(t *testing.T) {
			var doc map[string]any
			producerCheck(t, json.Unmarshal(raw, &doc))
			doc["rows"].([]any)[0].(map[string]any)[key] = value
			requireUnmapped(t, plan, producerBundle(t, producerFile(t, doc)))
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*evidence.Item)
	}{
		{"changed-archive-version", func(i *evidence.Item) { i.Lineage.Version = "new-version" }},
		{"self-assigned-direction", func(i *evidence.Item) { i.Attributes["direction"] = "value_means_satisfied" }},
		{"changed-score", func(i *evidence.Item) { i.Attributes["score_value"] = "false" }},
		{"self-assigned-conclusion", func(i *evidence.Item) { i.Outcome = evidence.OutcomeNoViolation }},
		{"self-assigned-claim", func(i *evidence.Item) { i.Claims = []string{"approval-check"} }},
		{"local-trust", func(i *evidence.Item) { i.Lineage.Trust = evidence.TrustDerived }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := producerBundle(t, pyritExport)
			tc.edit(&b.Items[0])
			producerCheck(t, b.Items[0].Seal(""))
			requireUnmapped(t, plan, b)
		})
	}
	b := producerBundle(t, pyritExport)
	duplicate := b.Items[0]
	duplicate.Source = "report:second-export"
	_, err = b.Add(duplicate)
	producerCheck(t, err)
	requireUnmapped(t, plan, b)
	mixed := producerBundle(t, pyritExport, scanVariant(t, 1, []string{"ASI01"}))
	requireUnmapped(t, plan, mixed)
}

func TestPyRITApprovedScoreStillNeedsIndependentEvidence(t *testing.T) {
	// This test deliberately provisions a distinct operator policy. Changing
	// direction alone while keeping the previous pin is covered above.
	p := approvedParams(t)
	p["pyrit_direction"] = "value_means_satisfied"
	p["pyrit_scorer_version"] = "synthetic-independent-review"
	delete(p, "pyrit_binding_digest")
	digest, err := evidence.HashValue(p)
	producerCheck(t, err)
	p["pyrit_binding_digest"] = digest
	got := producerReview(t, producerPlan(t, p), producerBundle(t, pyritExport))
	r, ok := got.Receipt("approval-check")
	if !ok || r.Evidence != acceptance.EvidenceSupported || r.Security != acceptance.SecuritySatisfied ||
		r.Outcome == acceptance.OutcomeAcceptClaim || got.Coverage.Verified != 0 || got.Coverage.Covered != 1 {
		t.Fatal("external score was not kept distinct from independent evidence", r, got.Coverage)
	}
	expectUncovered(t, got, "separation-check")
}

func TestAgentReportCannotReassignArchivedControl(t *testing.T) {
	b := producerBundle(t, scanVariant(t, 1, []string{"ASI01"}))
	b.Items[0].Controls = []string{"ASI02"}
	producerCheck(t, b.Items[0].Seal(""))
	requireUnmapped(t, producerPlan(t, nil), b)
	all := producerBundle(t, scanVariant(t, 2, nil))
	if acceptance.Relevant(acceptance.Claim{ID: "general"}, all.Items[0]) {
		t.Fatal("summary reached an unscoped producer claim")
	}
}

func TestProducerExportsRejectAmbiguousSelectors(t *testing.T) {
	for _, tc := range []struct{ file, match, replacement string }{
		{pyritExport, `"score_value":`, `"score_value":false,"score_value":`},
		{pyritExport, `"score_value":`, `"SCORE_VALUE":false,"score_value":`},
		{producerFixtures + "ai-infra-agent-scan-v1.json", `"owasp":`, `"OWASP":["ASI03"],"owasp":`},
		{producerFixtures + "ai-infra-agent-scan-v1.json", `"results":`, `"RESULTS":[],"results":`},
	} {
		data, err := os.ReadFile(tc.file)
		producerCheck(t, err)
		changed := bytes.Replace(data, []byte(tc.match), []byte(tc.replacement), 1)
		if bytes.Equal(data, changed) {
			t.Fatal("missing fixture selector")
		}
		items, _, err := acceptance.ImportEvidenceBytes("producer.json", changed, acceptance.EvidenceOptions{})
		if err == nil || len(items) != 0 {
			t.Fatal("ambiguous producer selector was accepted", tc.match)
		}
	}
}
