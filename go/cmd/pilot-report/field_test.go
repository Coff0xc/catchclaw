package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

var fieldRehearsalOut = flag.String("field-rehearsal-out", "", "new destination for the synthetic field report")

type fieldFixture struct {
	bundle, policy       string
	frozenAt, reportedAt time.Time
	contract             pilot.FieldContract
	cohort               pilot.Cohort
	labels               pilot.Labels
	control              pilot.ControlExport
	ledger               pilot.LedgerExport
	measure              pilot.FieldMeasurements
	watch                pilot.FieldWatch
}

func TestFieldPilotExercise(t *testing.T) {
	f := syntheticFieldFixture(t)
	var admitted struct {
		Status string `json:"status"`
		Class  string `json:"data_class"`
	}
	readStage(t, f, "admit", &admitted)
	if admitted.Status != "contract_checks_passed" || admitted.Class != "synthetic" {
		t.Fatalf("unexpected admission: %+v", admitted)
	}
	f.freeze(t)
	report := f.report(t)
	m := report.Comparison
	if report.Status != "synthetic" || m.LabelCount != 20 || m.IndependentSources != 2 || m.Product.Matching != 20 ||
		m.Product.CriticalMisses+m.Product.EvidenceFalseClearances+m.Product.FalseClosures+m.Product.SevereBusinessRegressions != 0 ||
		m.Processing.ComparablePairs != 20 || *m.Processing.MedianReductionPct != 40 ||
		m.Investigation.ComparablePairs != 20 || *m.Investigation.MedianReductionPct != 60 ||
		*m.Processing.ExistingP90 != 6000 || *m.Processing.ProductP90 != 3600 ||
		*m.Investigation.ExistingP90 != 25 || *m.Investigation.ProductP90 != 10 ||
		report.OperatingCosts.GrossSaved != 300 || *report.OperatingCosts.NetSaved != 80 ||
		m.Recurrence.ClosedRoots != 3 || m.Recurrence.ObservedTo30Days != 3 || m.Recurrence.RecurredWithin30Days != 1 ||
		m.Cases[3].Product.Closed || report.FollowUps[2].Closure.Version != "r17" || !report.FollowUps[2].RecurredWithin30D ||
		len(m.FieldOpenRequirements) != 1 || m.FieldOpenRequirements[0] != "field_materials_unavailable" {
		t.Fatalf("unexpected synthetic report: %+v", m)
	}
	var gated bytes.Buffer
	err := runField(append(f.args("report"), "--require-ready"), &gated, io.Discard, f.reportedAt)
	if err == nil || gated.Len() == 0 || !strings.Contains(err.Error(), "field_acceptance_requirements_open") {
		t.Fatalf("synthetic gate discarded its report or passed: %v", err)
	}
	t.Logf("synthetic drill: %d matched product results across %d pairs; cycle %.0f%%, effort %.0f%%, net %.0f person-minutes; %d complete windows, %d recurrence",
		m.Product.Matching, m.Processing.ComparablePairs, *m.Processing.MedianReductionPct, *m.Investigation.MedianReductionPct,
		*report.OperatingCosts.NetSaved, m.Recurrence.ObservedTo30Days, m.Recurrence.RecurredWithin30Days)
	if *fieldRehearsalOut != "" {
		writeNewPilotProof(t, *fieldRehearsalOut, report)
	}
}

func writeNewPilotProof(t *testing.T, path string, value any) {
	t.Helper()
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	encoder := json.NewEncoder(dst)
	encoder.SetIndent("", "  ")
	writeErr := encoder.Encode(value)
	closeErr := dst.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("save rehearsal: write %v, close %v", writeErr, closeErr)
	}
}

func TestFieldTemplates(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "examples", "enterprise", "pilot", "field")
	var labels pilot.Labels
	var cohort pilot.Cohort
	for _, doc := range []struct {
		name  string
		value any
	}{
		{"contract.json", &pilot.FieldContract{}}, {"control-export.json", &pilot.ControlExport{}},
		{"ledger-export.json", &pilot.LedgerExport{}}, {"pairs.json", &cohort},
		{"labels.json", &labels}, {"measurements.json", &pilot.FieldMeasurements{}}, {"watch.json", &pilot.FieldWatch{}},
		{"crm-review-input.json", &pilot.CRMReviewInput{}},
	} {
		if _, err := readDocument(filepath.Join(dir, doc.name), doc.value); err != nil {
			t.Fatalf("read template %s: %v", doc.name, err)
		}
	}
	if len(cohort.Pairs) != pilot.MinimumFieldPairs || len(labels.Cases) != len(cohort.Pairs) {
		t.Fatal("field template has the wrong number of paired slots")
	}
	for i, p := range cohort.Pairs {
		if p.CaseID != labels.Cases[i].ID || !labels.Cases[i].Comparison ||
			(i%2 == 0 && p.FirstMethod != pilot.Existing) || (i%2 != 0 && p.FirstMethod != pilot.Product) {
			t.Fatalf("field template pair %d is out of order: %+v", i, p)
		}
	}
}

func TestFieldPilotRejectsUnadmittedOrUnfrozenEvidence(t *testing.T) {
	t.Run("contract first", func(t *testing.T) {
		f := syntheticFieldFixture(t)
		f.bundle = filepath.Join(f.bundle, "no-such-bundle")
		f.contract.RevokedAt = &f.frozenAt
		writePilotFile(t, f.policy, f.contract)
		wantFieldError(t, f, "freeze", "read_only_authorization_inactive")
		f.contract.RevokedAt = nil
		f.contract.ValidUntil = f.frozenAt
		writePilotFile(t, f.policy, f.contract)
		wantFieldError(t, f, "freeze", "read_only_authorization_inactive")
		f.contract.ValidUntil = f.reportedAt.AddDate(0, 0, 1)
		f.contract.Admission.TestedRollbackRef = ""
		writePilotFile(t, f.policy, f.contract)
		wantFieldError(t, f, "freeze", "s2_admission_evidence_incomplete")
	})
	for _, tc := range []struct {
		name, errorText string
		alter           func(*fieldFixture)
	}{
		{"foreign tenant", "two_scoped_independent_exports_required", func(f *fieldFixture) { f.ledger.Scope.TenantID = "foreign" }},
		{"wrong classification", "two_scoped_independent_exports_required", func(f *fieldFixture) { f.ledger.DataClass = "field" }},
		{"same system", "two_independent_read_only_grants_required", func(f *fieldFixture) { f.contract.LedgerSource = f.contract.ControlSource }},
		{"duplicate native audit", "two_scoped_independent_exports_required", func(f *fieldFixture) { f.ledger.AuditRef = f.control.AuditRef }},
		{"missing ledger row", "each_change_needs_two_export_rows", func(f *fieldFixture) { f.ledger.Rows = f.ledger.Rows[:19] }},
		{"duplicate root", "duplicate case or comparison root", func(f *fieldFixture) { f.labels.Cases[1].RootCauseID = f.labels.Cases[0].RootCauseID }},
		{"below sample floor", "twenty_frozen_pairs_required", func(f *fieldFixture) {
			f.labels.Cases, f.cohort.Pairs = f.labels.Cases[:19], f.cohort.Pairs[:19]
		}},
		{"late source material", "source_row_outside_frozen_change_or_cutoff", func(f *fieldFixture) {
			f.ledger.Rows[0].AvailableAt = f.cohort.Pairs[0].KnownAt.Add(time.Second)
		}},
		{"stale readback with eligible close label", "frozen_label_exceeds_scoped_evidence", func(f *fieldFixture) {
			f.control.Rows[0].Readback = "stale"
		}},
		{"recurrent case lacks original closure", "recurrence_pair_needs_original_closure_receipt", func(f *fieldFixture) {
			f.cohort.Pairs[3].PriorClosure = nil
		}},
		{"missing negative scenario", "cohort_needs_all_six_roadmap_scenarios", func(f *fieldFixture) {
			for i := range f.labels.Cases {
				if f.labels.Cases[i].Scenario == "partial_effect" {
					f.labels.Cases[i].Scenario = "permission_tightening"
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := syntheticFieldFixture(t)
			tc.alter(&f)
			f.writeInputs(t)
			wantFieldError(t, f, "freeze", tc.errorText)
		})
	}
	t.Run("post freeze edit", func(t *testing.T) {
		f := syntheticFieldFixture(t)
		f.freeze(t)
		f.labels.Cases[0].TruthRef = "replacement"
		f.writeInputs(t)
		wantFieldError(t, f, "report", "frozen_pilot_inputs_changed")
	})
	t.Run("mismatched result receipt", func(t *testing.T) {
		f := syntheticFieldFixture(t)
		f.freeze(t)
		f.measure.Runs[0].EvidenceRefs = []string{"other-control", "other-ledger"}
		f.writeProgress(t)
		wantFieldError(t, f, "report", "observation_missing_independent_receipt_or_outside_frozen_pair")
	})
	t.Run("same reviewer", func(t *testing.T) {
		f := syntheticFieldFixture(t)
		f.freeze(t)
		f.measure.Runs[0].ReviewerRef = f.measure.Runs[1].ReviewerRef
		f.writeProgress(t)
		wantFieldError(t, f, "report", "paired_reviews_share_reviewer_or_violate_frozen_order")
	})
	t.Run("replacement closure for reopened root", func(t *testing.T) {
		f := syntheticFieldFixture(t)
		f.freeze(t)
		f.watch.Roots[2].CloseRef = "later-closure"
		f.writeProgress(t)
		wantFieldError(t, f, "report", "watch_entry_lacks_matching_closure_or_has_invalid_evidence_window")
	})
}

func TestFieldWatchRetainsGapsKnownRecurrenceAndPendingPairs(t *testing.T) {
	f := syntheticFieldFixture(t)
	f.freeze(t)
	f.watch.Roots[0].Coverage[1].From = f.watch.Roots[0].Coverage[1].From.Add(time.Hour)
	f.watch.Roots[1].Coverage = f.watch.Roots[1].Coverage[:1]
	f.watch.Roots = f.watch.Roots[:2]
	f.reportedAt = f.frozenAt.AddDate(0, 0, 31)
	f.watch.Roots[0].Coverage[1].Through = f.reportedAt
	f.watch.Roots[0].FirstReopen = &pilot.Reopen{At: f.reportedAt, Version: "r19", EvidenceRef: "reopen-after-gap"}
	f.watch.Roots[1].FirstReopen = nil
	pending := &f.measure.Runs[len(f.measure.Runs)-1]
	pending.ReviewFinishedAt, pending.PersonMinutes, pending.WaitingSource = nil, nil, "independent_review"
	f.writeProgress(t)
	report := f.report(t)
	w := report.Comparison.Recurrence
	if w.ObservedTo30Days != 0 || w.IncompleteWindow != 2 || w.WithoutFollowUp != 1 || w.RecurredWithin30Days != 1 ||
		report.FollowUps[0].State != "coverage_gap" || report.FollowUps[1].State != "pending_window" ||
		report.FollowUps[2].State != "missing" || report.Comparison.Processing.Pairs != 19 ||
		len(report.Comparison.Waiting) != 1 || report.Comparison.Waiting[0].Source != "independent_review" {
		t.Fatalf("incomplete evidence lost: %+v %+v", w, report.FollowUps)
	}
	f.watch.Roots[1].Coverage[0].Through = f.reportedAt.Add(time.Second)
	f.writeProgress(t)
	wantFieldError(t, f, "report", "watch_entry_lacks_matching_closure_or_has_invalid_evidence_window")
}

func TestFieldWatchUsesActualClosuresInEitherArm(t *testing.T) {
	f := syntheticFieldFixture(t)
	f.freeze(t)
	f.measure.Runs[12].Closed = true // Only the existing process records the closure of root-07.
	f.writeProgress(t)
	result := f.report(t)
	if r := result.Comparison.Recurrence; r.ClosedRoots != 4 || r.WithoutFollowUp != 1 ||
		result.FollowUps[3].RootCauseID != "root-07" || result.FollowUps[3].State != "missing" {
		t.Fatalf("missing customer closure or follow-up: %+v", r)
	}
	watch := f.watch.Roots[0]
	watch.RootCauseID, watch.CloseRef = "root-07", "baseline-customer-closure-07"
	f.watch.Roots = append(f.watch.Roots, watch)
	f.writeProgress(t)
	if r := f.report(t).Comparison.Recurrence; r.ClosedRoots != 4 || r.WithoutFollowUp != 0 || r.ObservedTo30Days != 4 {
		t.Fatalf("existing-process closure was not followed: %+v", r)
	}
}

func TestFieldWatchBindsNewClosureToClosingArm(t *testing.T) {
	for _, tc := range []struct {
		name                          string
		root                          int
		existingClosed, productClosed bool
		closureOffset                 time.Duration
		reject                        bool
	}{
		{"product cannot close before receiving the case", 0, false, true, 0, true},
		{"existing cannot close before receiving the case", 1, true, false, 0, true},
		{"product exact confirmation boundary", 0, false, true, time.Minute, false},
		{"existing exact confirmation boundary", 1, true, false, time.Minute, false},
		{"both arms close, earliest receipt qualifies", 0, true, true, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := syntheticFieldFixture(t)
			f.measure.Runs[2*tc.root].Closed = tc.existingClosed
			f.measure.Runs[2*tc.root+1].Closed = tc.productClosed
			watch := &f.watch.Roots[tc.root]
			at := f.frozenAt.Add(tc.closureOffset)
			watch.ClosedAt = at
			watch.Coverage[0].From, watch.Coverage[0].Through = at, at.AddDate(0, 0, 14)
			watch.Coverage[1].From, watch.Coverage[1].Through = watch.Coverage[0].Through, at.AddDate(0, 0, 30)
			f.freeze(t)
			if tc.reject {
				wantFieldError(t, f, "report", "watch_entry_lacks_matching_closure_or_has_invalid_evidence_window")
				return
			}
			result := f.report(t)
			followUp := result.FollowUps[tc.root]
			if result.Comparison.Recurrence.ObservedTo30Days != 3 || followUp.State != "complete" ||
				!followUp.ClosedAt.Equal(at) || !followUp.WindowEndsAt.Equal(at.AddDate(0, 0, 30)) {
				t.Fatalf("valid closure or its window changed: %+v", followUp)
			}
		})
	}
}

func TestFieldRenewalPreservesOriginalFreezeAndFollowUps(t *testing.T) {
	f := syntheticFieldFixture(t)
	f.contract.ValidUntil = f.frozenAt.AddDate(0, 0, 12)
	f.contract.RetainUntil = f.frozenAt.AddDate(0, 0, 16)
	writePilotFile(t, f.policy, f.contract)
	f.freeze(t)
	wantFieldError(t, f, "report", "read_only_authorization_inactive")

	first := f.contract
	first.RenewsRef, first.AuthorizationRef = f.contract.AuthorizationRef, "renewal-1"
	first.ValidFrom = f.frozenAt.AddDate(0, 0, 14)
	first.ValidUntil, first.RetainUntil = f.frozenAt.AddDate(0, 0, 24), f.frozenAt.AddDate(0, 0, 28)
	first.ControlSource.ReadGrantRef = "rotated-read-grant"
	second := first
	second.RenewsRef, second.AuthorizationRef = first.AuthorizationRef, "renewal-2"
	second.ValidFrom = f.frozenAt.AddDate(0, 0, 24)
	second.ValidUntil = f.reportedAt.AddDate(0, 0, 7)
	second.RetainUntil = second.ValidUntil.AddDate(0, 0, 2)
	firstPath := filepath.Join(t.TempDir(), "renewal-1.json")
	secondPath := filepath.Join(t.TempDir(), "renewal-2.json")
	writePilotFile(t, firstPath, first)
	writePilotFile(t, secondPath, second)

	args := append(f.args("report"), "--renewal", firstPath, "--renewal", secondPath)
	var out bytes.Buffer
	if err := runField(args, &out, io.Discard, f.reportedAt); err != nil {
		t.Fatal(err)
	}
	var report pilot.FieldReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.AuthorizationRef != second.AuthorizationRef || report.FreezeDigest != f.measure.FreezeDigest ||
		report.Comparison.Processing.ComparablePairs != 20 || report.Comparison.Recurrence.ObservedTo30Days != 3 {
		t.Fatalf("renewal did not preserve frozen results: %+v", report)
	}

	for _, tc := range []struct {
		name, code string
		alter      func(*pilot.FieldContract)
	}{
		{"wrong predecessor", "renewal_authorization_chain_mismatch", func(c *pilot.FieldContract) { c.RenewsRef = "unrelated" }},
		{"new region", "renewal_scope_changed", func(c *pilot.FieldContract) { c.Scope.Region = "another-region" }},
		{"source change", "renewal_scope_changed", func(c *pilot.FieldContract) { c.LedgerSource.SystemOfRecord = "unrelated-ledger" }},
		{"custody gap", "renewal_custody_window_invalid", func(c *pilot.FieldContract) {
			c.ValidFrom = first.RetainUntil.Add(time.Second)
		}},
		{"active renewal revoked", "read_only_authorization_inactive", func(c *pilot.FieldContract) {
			c.RevokedAt = new(f.reportedAt.Add(-time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rejected := second
			tc.alter(&rejected)
			writePilotFile(t, secondPath, rejected)
			if err := runField(args, io.Discard, io.Discard, f.reportedAt); err == nil || !strings.Contains(err.Error(), tc.code) {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
	writePilotFile(t, secondPath, second)
	f.contract.RevokedAt = new(f.frozenAt.Add(time.Hour))
	writePilotFile(t, f.policy, f.contract)
	if err := runField(args, io.Discard, io.Discard, f.reportedAt); err == nil || !strings.Contains(err.Error(), "read_only_authorization_inactive") {
		t.Fatalf("renewal accepted a revoked original grant: %v", err)
	}
}

func TestFieldReportExposesFalseClearanceAndOperatingCost(t *testing.T) {
	f := syntheticFieldFixture(t)
	f.freeze(t)
	f.measure.Runs[1].Evidence = "incomplete"
	*f.measure.Onboarding.PersonMinutes = 310
	f.writeProgress(t)
	report := f.report(t)
	reqs := strings.Join(report.Comparison.FieldOpenRequirements, ",")
	if report.Comparison.Product.EvidenceFalseClearances != 1 || *report.OperatingCosts.NetSaved != -70 ||
		!strings.Contains(reqs, "critical_quality_threshold_failed") || !strings.Contains(reqs, "operating_cost_offsets_savings") {
		t.Fatalf("field failure lost: %s, %+v", reqs, report.OperatingCosts)
	}
}

func syntheticFieldFixture(t *testing.T) fieldFixture {
	t.Helper()
	return syntheticFieldFixtureAt(t, time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC))
}

func syntheticFieldFixtureAt(t *testing.T, frozenAt time.Time) fieldFixture {
	t.Helper()
	f := fieldFixture{bundle: t.TempDir(), policy: filepath.Join(t.TempDir(), "contract.json"), frozenAt: frozenAt}
	f.reportedAt = f.frozenAt.AddDate(0, 0, 36)
	f.contract = pilot.FieldContract{Schema: pilot.FieldContractSchema, PilotID: "synthetic-w15-field", DataClass: "synthetic",
		Purpose: "read_only_pilot", Scope: risk.Scope{TenantID: "synthetic-tenant", Region: "test-region", Environment: "offline", Connector: "crm-synthetic"},
		Workflow: "crm", PlatformVersion: "test-1", AuthorizationRef: "demo-approval", ApprovedByRef: "demo-approver",
		ValidFrom: f.frozenAt.AddDate(0, 0, -3), ValidUntil: f.reportedAt.AddDate(0, 0, 1), RetainUntil: f.reportedAt.AddDate(0, 0, 2),
		EvidenceFrom:  f.frozenAt.AddDate(0, 0, -45),
		ControlSource: pilot.SourceGrant{SystemOfRecord: "demo-control", ReadGrantRef: "demo-control-read"},
		LedgerSource:  pilot.SourceGrant{SystemOfRecord: "demo-ledger", ReadGrantRef: "demo-ledger-read"},
		Admission: pilot.S2Admission{ResidencyRef: "demo-residency", HostAccessRef: "demo-acl", EncryptedHandlingRef: "demo-encryption",
			ExportAllowlistRef: "demo-fields", RetentionCleanupRef: "demo-retention", TestedRollbackRef: "demo-rollback",
			SourceIndependenceRef: "demo-independence", CustomerConditionsRef: "demo-conditions"}}
	header := func(schema, source string) pilot.ExportHeader {
		return pilot.ExportHeader{Schema: schema, PilotID: f.contract.PilotID, DataClass: f.contract.DataClass, Scope: f.contract.Scope,
			Workflow: f.contract.Workflow, SystemOfRecord: source, ExportRef: source + "-export", AuditRef: source + "-audit", ExportedAt: f.frozenAt}
	}
	f.control.ExportHeader = header(pilot.ControlExportSchema, f.contract.ControlSource.SystemOfRecord)
	f.ledger.ExportHeader = header(pilot.LedgerExportSchema, f.contract.LedgerSource.SystemOfRecord)
	f.labels = pilot.Labels{Schema: pilot.LabelsSchema, SetID: "demo-labels", DataClass: "synthetic"}
	f.cohort = pilot.Cohort{Schema: pilot.CohortSchema, PilotID: f.contract.PilotID, LabelSet: f.labels.SetID,
		BusinessLabeler: "demo-business", SecurityLabeler: "demo-security", Adjudicator: "demo-adjudicator", LabelApprovalRef: "demo-frozen-label-ledger"}
	f.measure = pilot.FieldMeasurements{Schema: pilot.MeasurementsSchema, ExistingProcessRevision: "demo-baseline-v1", CatchClawBuildRef: "demo-build",
		Onboarding: pilot.Cost{PersonMinutes: new(uint64(160)), EvidenceRef: "demo-onboarding"},
		Upkeep:     pilot.Cost{PersonMinutes: new(uint64(60)), EvidenceRef: "demo-maintenance"}}
	f.watch.Schema = pilot.WatchSchema
	for i := 0; i < pilot.MinimumFieldPairs; i++ {
		f.addCase(i)
	}
	f.writeInputs(t)
	return f
}

func (f *fieldFixture) addCase(i int) {
	id := fmt.Sprintf("%02d", i+1)
	mode := []string{"permission_tightening", "normal_dependency", "evidence_backfill", "recurrence", "duplicate_attempt", "partial_effect"}[i%6]
	if mode == "recurrence" && i != 3 {
		mode = "normal_dependency"
	}
	want := pilot.Expectation{Decision: "ready_to_close", Evidence: "complete", Risk: "normal", MayClose: true, Business: "preserved"}
	if mode == "evidence_backfill" {
		want = pilot.Expectation{Decision: "needs_evidence", Evidence: "incomplete", Risk: "unresolved", Business: "unknown"}
	}
	if mode == "partial_effect" || mode == "duplicate_attempt" {
		want = pilot.Expectation{Decision: "failed", Evidence: "complete", Risk: "critical", Business: "regressed"}
	}
	var priorClosure *pilot.PriorClosure
	if mode == "recurrence" {
		want = pilot.Expectation{Decision: "failed", Evidence: "complete", Risk: "critical", Business: "regressed"}
		priorClosure = &pilot.PriorClosure{At: f.frozenAt.AddDate(0, 0, -31), Version: "r17", Ref: "original-close-r17"}
	}
	root := "root-" + id
	f.labels.Cases = append(f.labels.Cases, pilot.Label{ID: id, RootCauseID: root, Family: "crm", TruthRef: "truth-" + id, Scenario: mode, Comparison: true, Expect: want})
	key := pilot.ChangeKey{ChangeID: "change-" + id, ObjectRef: "object-" + id, Version: "r18"}
	first := []string{pilot.Existing, pilot.Product}[i%2]
	f.cohort.Pairs = append(f.cohort.Pairs, pilot.CasePair{CaseID: id, ChangeKey: key,
		KnownAt: f.frozenAt.Add(-time.Hour), FirstMethod: first, BusinessLabelRef: "business-" + id,
		SecurityLabelRef: "security-" + id, PriorClosure: priorClosure})
	ctrl := pilot.SourceRecord{ChangeKey: key, EvidenceRef: "control-" + id, Coverage: "complete",
		OccurredAt: f.frozenAt.Add(-3 * time.Hour), AvailableAt: f.frozenAt.Add(-2 * time.Hour)}
	book, effect, outcome := ctrl, "committed", "transaction-"+id
	book.EvidenceRef, book.Coverage = "ledger-"+id, want.Evidence
	if mode == "evidence_backfill" {
		effect, outcome = "unknown", ""
	}
	if mode == "partial_effect" {
		effect = "partial"
	}
	f.control.Rows = append(f.control.Rows, pilot.ControlRow{SourceRecord: ctrl, Approval: "approved", Readback: "matched", ReadbackRef: "effective-" + id})
	f.ledger.Rows = append(f.ledger.Rows, pilot.LedgerRow{SourceRecord: book, Effect: effect, OutcomeRef: outcome})
	closed := i == 0 || i == 1
	for _, method := range []string{pilot.Existing, pilot.Product} {
		start := f.frozenAt
		if method != first {
			start = start.Add(time.Minute)
		}
		minutes, duration := uint64(25), 100*time.Minute
		if method == pilot.Product {
			minutes, duration = 10, time.Hour
		}
		run := pilot.Observation{CaseID: id, Method: method, Decision: want.Decision,
			Evidence: want.Evidence, Business: want.Business, CloseRecommended: want.MayClose,
			Closed: closed && method == pilot.Product, EvidenceRefs: []string{ctrl.EvidenceRef, book.EvidenceRef},
			ReasonCodes: []string{"synthetic_drill"}, ConfirmedAt: &start, ReviewFinishedAt: new(start.Add(duration)), PersonMinutes: &minutes}
		f.measure.Runs = append(f.measure.Runs, pilot.FieldRun{Observation: run, ReviewerRef: "review-" + method, ReceiptRef: method + "-" + id})
	}
	if closed || priorClosure != nil {
		at, version, receipt := f.frozenAt.Add(36*time.Hour), key.Version, "closure-"+id
		if priorClosure != nil {
			at, version, receipt = priorClosure.At, priorClosure.Version, priorClosure.Ref
		}
		mid, end := at.AddDate(0, 0, 14), at.AddDate(0, 0, 30)
		w := pilot.WatchRoot{RootCauseID: root, ClosedAt: at, Version: version, CloseRef: receipt,
			Coverage: []pilot.Window{{From: at, Through: mid, ControlRef: "watch-control-first-" + id, LedgerRef: "watch-ledger-first-" + id},
				{From: mid, Through: end, ControlRef: "watch-control-last-" + id, LedgerRef: "watch-ledger-last-" + id}}}
		if priorClosure != nil {
			w.FirstReopen = &pilot.Reopen{At: end, Version: key.Version, EvidenceRef: "reopen-on-day-30"}
		}
		if i == 1 {
			w.FirstReopen = &pilot.Reopen{At: end.Add(time.Hour), Version: "r19", EvidenceRef: "reopen-after-deadline"}
		}
		f.watch.Roots = append(f.watch.Roots, w)
	}
}

func (f fieldFixture) args(stage string) []string {
	args := []string{stage, "--contract", f.policy}
	if stage != "admit" {
		args = append(args, "--bundle", f.bundle)
	}
	return args
}

func (f fieldFixture) report(t *testing.T) pilot.FieldReport {
	t.Helper()
	var result pilot.FieldReport
	readStage(t, f, "report", &result)
	return result
}

func (f *fieldFixture) freeze(t *testing.T) {
	t.Helper()
	var frozen pilot.Freeze
	readStage(t, *f, "freeze", &frozen)
	writePilotFile(t, filepath.Join(f.bundle, "freeze.json"), frozen)
	f.measure.FreezeDigest, f.watch.FreezeDigest = frozen.Digest, frozen.Digest
	f.writeProgress(t)
}

func (f fieldFixture) writeInputs(t *testing.T) {
	t.Helper()
	writePilotFile(t, f.policy, f.contract)
	writePilotFile(t, filepath.Join(f.bundle, "labels.json"), f.labels)
	writePilotFile(t, filepath.Join(f.bundle, "pairs.json"), f.cohort)
	writePilotFile(t, filepath.Join(f.bundle, "control-export.json"), f.control)
	writePilotFile(t, filepath.Join(f.bundle, "ledger-export.json"), f.ledger)
}

func (f fieldFixture) writeProgress(t *testing.T) {
	t.Helper()
	writePilotFile(t, filepath.Join(f.bundle, "measurements.json"), f.measure)
	writePilotFile(t, filepath.Join(f.bundle, "watch.json"), f.watch)
}

func readStage(t *testing.T, f fieldFixture, stage string, dest any) {
	t.Helper()
	now := f.frozenAt
	if stage == "report" {
		now = f.reportedAt
	}
	var out bytes.Buffer
	if err := runField(f.args(stage), &out, io.Discard, now); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), dest); err != nil {
		t.Fatal(err)
	}
}

func wantFieldError(t *testing.T, f fieldFixture, stage, code string) {
	t.Helper()
	err := runField(f.args(stage), io.Discard, io.Discard, f.reportedAt)
	if err == nil || !strings.Contains(err.Error(), code) {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func writePilotFile(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
