package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var nativeReceiptOut = flag.String("field-native-receipt-out", "", "new destination for the portable synthetic native receipt")
var nativeComparisonOut = flag.String("field-native-comparison-out", "", "new destination for the synthetic native paired report")

func TestFieldNativeCRMReceipts(t *testing.T) {
	f := nativeFieldFixture(t, "synthetic")
	f.freeze(t)
	var first fieldReceiptArtifact
	for i, label := range f.labels.Cases {
		artifact := nativeReceipt(t, f, label.ID)
		o := artifact.Observation
		if o.Decision != label.Expect.Decision || o.Business != label.Expect.Business || o.Evidence != label.Expect.Evidence ||
			o.CloseRecommended != label.Expect.MayClose || !evidence.IsHash(o.ReceiptRef) {
			t.Fatalf("case %s (%s): got %+v, want %+v", label.ID, label.Scenario, o, label.Expect)
		}
		if i == 0 {
			first = artifact
			if first.Result == nil || len(first.Result.Readback) != 3 || len(first.Result.Probes) != 12 ||
				len(first.Sources) != 9 || !evidence.IsHash(first.Build.Executable) {
				t.Fatalf("incomplete native receipt: %+v", first)
			}
		}
		product := &f.measure.Runs[2*i+1]
		product.Decision, product.Evidence, product.Business = o.Decision, o.Evidence, o.Business
		product.CloseRecommended, product.ReceiptRef = o.CloseRecommended, o.ReceiptRef
		product.EvidenceRefs, product.ReasonCodes = o.EvidenceRefs, o.ReasonCodes
	}
	f.writeProgress(t)
	report := f.report(t)
	m := report.Comparison
	if report.Status != "synthetic" || m.Product.Matching != 20 || m.Processing.ComparablePairs != 20 ||
		m.Product.CriticalMisses != 0 || m.Product.EvidenceFalseClearances != 0 || m.Product.FalseClosures != 0 ||
		m.Product.SevereBusinessRegressions != 0 || m.Recurrence.ObservedTo30Days != 3 ||
		m.Recurrence.RecurredWithin30Days != 1 || len(m.FieldOpenRequirements) != 1 || m.FieldOpenRequirements[0] != "field_materials_unavailable" {
		t.Fatalf("native paired evidence diverged: %+v", m)
	}
	// The independently replayed synthetic receipt path satisfies its own
	// local checks. Even this completed rehearsal must fail the field exit gate
	// while retaining the comparison report and its actual external condition.
	var gated bytes.Buffer
	gateErr := runField(append(f.args("report"), "--require-ready"), &gated, io.Discard, f.reportedAt)
	var gateReport pilot.FieldReport
	if gateErr == nil || !strings.Contains(gateErr.Error(), "field_acceptance_requirements_open") ||
		json.Unmarshal(gated.Bytes(), &gateReport) != nil || gateReport.Status != "synthetic" ||
		!slices.Equal(gateReport.Comparison.FieldOpenRequirements, []string{"field_materials_unavailable"}) ||
		gateReport.Comparison.Product.Matching != 20 {
		t.Fatalf("native rehearsal crossed the field exit boundary: %v, %+v", gateErr, gateReport)
	}
	replayed := nativeReceipt(t, f, "01")
	a, err := evidence.CanonicalValue(first.FieldReceipt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := evidence.CanonicalValue(replayed.FieldReceipt)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("independent replay changed the portable receipt: %v", err)
	}
	if *nativeReceiptOut != "" {
		writeNewPilotProof(t, *nativeReceiptOut, first.FieldReceipt)
	}
	if *nativeComparisonOut != "" {
		writeNewPilotProof(t, *nativeComparisonOut, report)
	}
	t.Logf("20/20 paired native CRM receipts matched; case 01 has %d readbacks, %d probes, receipt %s",
		len(first.Result.Readback), len(first.Result.Probes), first.Observation.ReceiptRef)

	f.measure.Runs[1].Decision = "satisfied"
	f.writeProgress(t)
	wantFieldError(t, f, "report", "product_observation_does_not_match_independent_receipt")
	f.measure.Runs[1].Decision, f.measure.Runs[1].ReviewerRef = first.Observation.Decision, first.RecordedChange.ExecutorRef
	f.writeProgress(t)
	wantFieldError(t, f, "report", "product_observation_does_not_match_independent_receipt")
}

func TestFieldNativeReceiptUsesIndependentAuthorization(t *testing.T) {
	// Both classifications below use the same wholly synthetic CRM fixture.
	f := nativeFieldFixture(t, "field")
	f.freeze(t)
	receipt := nativeReceipt(t, f, "01")
	if receipt.DataClass != "field" || receipt.Observation.Decision != "ready_to_close" {
		t.Fatalf("the authorized pilot route did not preserve its class: %+v", receipt)
	}
	p := ingest.Policy{Schema: ingest.PolicySchema, TenantID: f.contract.Scope.TenantID, Region: f.contract.Scope.Region,
		DataClass: "field", Purpose: "risk_assessment"}
	if _, err := p.Authorize("directory", p.Region); err == nil || !strings.Contains(err.Error(), "use_denied") {
		t.Fatalf("legacy import accepted field material: %v", err)
	}
	// A hand-entered product result in the field comparison must use the generated native receipt.
	wantFieldError(t, f, "report", "product_observation_does_not_match_independent_receipt")
}

func TestFieldReplayUsesScopedRequirements(t *testing.T) {
	// Use the existing wholly synthetic native CRM fixture to exercise the
	// classified field route, with just one pair retained. This test cannot
	// assert field readiness or stand in for customer evidence.
	f := nativeFieldFixture(t, "field")
	f.freeze(t)
	receipt := nativeReceipt(t, f, f.labels.Cases[0].ID).Observation
	product := &f.measure.Runs[1]
	product.Decision, product.Evidence, product.Business = receipt.Decision, receipt.Evidence, receipt.Business
	product.CloseRecommended, product.ReceiptRef = receipt.CloseRecommended, receipt.ReceiptRef
	product.EvidenceRefs, product.ReasonCodes = receipt.EvidenceRefs, receipt.ReasonCodes
	f.measure.Runs = f.measure.Runs[:2]
	// The first pair's closure and the independently documented prior closure
	// remain in the partial cohort. The omitted second pair has no new closure.
	f.watch.Roots = []pilot.WatchRoot{f.watch.Roots[0], f.watch.Roots[2]}
	f.writeProgress(t)
	var out bytes.Buffer
	err := runField(append(f.args("report"), "--require-ready"), &out, io.Discard, f.reportedAt)
	var report pilot.FieldReport
	if err == nil || !strings.Contains(err.Error(), "field_acceptance_requirements_open") ||
		json.Unmarshal(out.Bytes(), &report) != nil || report.Status != "pending" ||
		report.Comparison.Product.Matching != 1 || report.Comparison.Processing.ComparablePairs != 1 {
		t.Fatalf("partial scoped replay did not retain its pending report: %v, status=%s", err, report.Status)
	}
	open := report.Comparison.FieldOpenRequirements
	if slices.Contains(open, "scoped_field_receipt_replay_required") ||
		!slices.Contains(open, "fewer_than_twenty_complete_root_cause_pairs") ||
		!slices.Contains(open, "product_observations_incomplete") {
		t.Fatalf("scoped replay lost its actual outstanding conditions: %v", open)
	}
}

func TestFieldNativeReceiptReplaysUnderSameScopeRenewal(t *testing.T) {
	f := nativeFieldFixture(t, "synthetic")
	f.contract.ValidUntil = f.frozenAt.AddDate(0, 0, 16)
	f.contract.RetainUntil = f.frozenAt.AddDate(0, 0, 20)
	f.writeInputs(t)
	f.freeze(t)
	beforeExpiry := f
	beforeExpiry.reportedAt = f.frozenAt.Add(time.Hour)
	original := nativeReceipt(t, beforeExpiry, "01")

	renewal := f.contract
	renewal.RenewsRef, renewal.AuthorizationRef = f.contract.AuthorizationRef, "demo-crm-renewal"
	renewal.ValidFrom = f.frozenAt.AddDate(0, 0, 17)
	renewal.ValidUntil = f.reportedAt.AddDate(0, 0, 1)
	renewal.RetainUntil = renewal.ValidUntil.AddDate(0, 0, 2)
	renewal.ControlSource.Feeds = slices.Clone(renewal.ControlSource.Feeds)
	slices.Reverse(renewal.ControlSource.Feeds)
	path := filepath.Join(t.TempDir(), "renewal.json")
	writePilotFile(t, path, renewal)
	args := append(f.args("receipt"), "--case", "01", "--renewal", path)
	var data bytes.Buffer
	if err := runField(args, &data, io.Discard, f.reportedAt); err != nil {
		t.Fatal(err)
	}
	var continued fieldReceiptArtifact
	if err := json.Unmarshal(data.Bytes(), &continued); err != nil {
		t.Fatal(err)
	}
	if continued.AuthorizationRef != renewal.AuthorizationRef ||
		continued.Observation.ReceiptRef != original.Observation.ReceiptRef {
		t.Fatalf("renewal lost the receipt or active approval: %+v", continued)
	}
	renewal.ControlSource.Feeds[0].SourceID = "different-control-feed"
	writePilotFile(t, path, renewal)
	if err := runField(args, io.Discard, io.Discard, f.reportedAt); err == nil || !strings.Contains(err.Error(), "renewal_scope_changed") {
		t.Fatalf("renewal accepted unauthorized replacement feed: %v", err)
	}
}

func TestFieldNativeReceiptRejectsForeignOrLateMaterial(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		alter        func(*fieldFixture)
	}{
		{"ledger routed as control", "crm_receipt_capture_outside_source_or_frozen_cutoff", func(f *fieldFixture) {
			f.control.Rows[0].Captures = append(f.control.Rows[0].Captures, f.ledger.Rows[0].Captures[0])
		}},
		{"late packet", "crm_receipt_capture_outside_source_or_frozen_cutoff", func(f *fieldFixture) {
			f.ledger.Rows[0].Captures[0].AvailableAt = f.cohort.Pairs[0].KnownAt.Add(time.Second)
		}},
		{"foreign export", "tenant_mismatch", func(f *fieldFixture) {
			packet := &f.ledger.Rows[0].Captures[0]
			packet.Export = bytes.ReplaceAll(packet.Export, []byte(`"demo-eu"`), []byte(`"foreign-tenant"`))
		}},
		{"wrong class", "use_denied", func(f *fieldFixture) {
			packet := &f.ledger.Rows[0].Captures[0]
			packet.Export = bytes.ReplaceAll(packet.Export, []byte(`"synthetic"`), []byte(`"field"`))
		}},
		{"unauthorized probe object", "crm_receipt_fact_outside_authorized_change_or_time", func(f *fieldFixture) {
			packet := &f.ledger.Rows[0].Captures[0]
			packet.Export = bytes.ReplaceAll(packet.Export, []byte(`"account:probe-01"`), []byte(`"account:foreign"`))
		}},
		{"fact after source coverage", "crm_receipt_fact_outside_authorized_change_or_time", func(f *fieldFixture) {
			packet := &f.ledger.Rows[0].Captures[0]
			packet.AvailableAt = crmTime(10)
			packet.Export = bytes.Replace(packet.Export, []byte("2026-12-20T10:06:31Z"), []byte("2026-12-20T10:09:01Z"), 1)
		}},
		{"no read grant for one feed", "crm_receipt_requires_authorized_control_and_ledger_feeds", func(f *fieldFixture) {
			f.contract.ControlSource.Feeds = f.contract.ControlSource.Feeds[:4]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := nativeFieldFixture(t, "synthetic")
			tc.alter(&f)
			f.writeInputs(t)
			f.freeze(t)
			requireNativeError(t, f, tc.reason)
		})
	}
	f := nativeFieldFixture(t, "synthetic")
	f.freeze(t)
	f.ledger.Rows[0].Captures[0].EvidenceRef = "changed-after-freeze"
	f.writeInputs(t)
	requireNativeError(t, f, "frozen_pilot_inputs_changed")
	f.contract.RevokedAt = &f.reportedAt
	writePilotFile(t, f.policy, f.contract)
	requireNativeError(t, f, "read_only_authorization_inactive")
}

func TestFieldNativeReceiptHoldsIncompleteOrSupersededReadback(t *testing.T) {
	for _, tc := range []struct {
		reason string
		alter  func(*fieldFixture)
	}{
		{"crm_capture_coverage_incomplete", func(f *fieldFixture) {
			packet := &f.ledger.Rows[0].Captures[0]
			packet.Export = bytes.Replace(packet.Export, []byte(`"total": 1`), []byte(`"total": 2`), 1)
		}},
		{"crm_newer_configuration_known", func(f *fieldFixture) {
			control := &f.control.Rows[0]
			newer := control.Captures[5]
			newer.Export = bytes.ReplaceAll(newer.Export, []byte("permissions-verify-r18"), []byte("permissions-later-r19"))
			newer.Export = bytes.ReplaceAll(newer.Export, []byte(`"source_revision": "r18"`), []byte(`"source_revision": "r19"`))
			newer.Export = bytes.ReplaceAll(newer.Export, []byte("2026-12-20T10:05:00Z"), []byte("2026-12-20T10:09:30Z"))
			newer.AvailableAt, newer.EvidenceRef = crmTime(10), "newer-readback-audit"
			control.Captures = append(control.Captures, newer)
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f := nativeFieldFixture(t, "synthetic")
			tc.alter(&f)
			f.writeInputs(t)
			f.freeze(t)
			receipt := nativeReceipt(t, f, "01")
			o := receipt.Observation
			if o.CloseRecommended || o.Decision != "needs_evidence" || !strings.Contains(strings.Join(o.ReasonCodes, ","), tc.reason) {
				t.Fatalf("unsupported closure was recommended: %+v", o)
			}
		})
	}
}

func nativeFieldFixture(t *testing.T, class string) fieldFixture {
	t.Helper()
	f := syntheticFieldFixtureAt(t, crmTime(25))
	dir := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	var policy ingest.Policy
	var template remediation.Template
	if _, err := readDocument(filepath.Join(dir, "import-policy.json"), &policy); err != nil {
		t.Fatal(err)
	}
	if _, err := readDocument(filepath.Join(dir, "binding-template.json"), &template); err != nil {
		t.Fatal(err)
	}
	f.contract.Scope, f.contract.Workflow = template.Scope, "crm-shared"
	f.contract.DataClass, f.labels.DataClass = class, class
	f.control.Scope, f.ledger.Scope = template.Scope, template.Scope
	f.control.Workflow, f.ledger.Workflow = f.contract.Workflow, f.contract.Workflow
	f.control.DataClass, f.ledger.DataClass = class, class
	for _, source := range policy.Sources {
		feed := pilot.Feed{SourceID: source.ID, Format: source.Schema}
		switch source.Schema {
		case ingest.DirectorySchema, ingest.PermissionsSchema, ingest.TasksSchema, ingest.ToolCallsSchema, ingest.ApprovalsSchema:
			f.contract.ControlSource.Feeds = append(f.contract.ControlSource.Feeds, feed)
		case ingest.BusinessSchema:
			f.contract.LedgerSource.Feeds = append(f.contract.LedgerSource.Feeds, feed)
		}
	}
	objects := []string{"account:another"}
	for _, id := range []string{"01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12"} {
		objects = append(objects, "account:probe-"+id)
	}
	for i, pair := range f.cohort.Pairs {
		key := pair.ChangeKey
		key.ObjectRef = template.Resource
		f.cohort.Pairs[i].ChangeKey, f.cohort.Pairs[i].KnownAt = key, crmTime(10)
		control, ledger := &f.control.Rows[i], &f.ledger.Rows[i]
		control.ChangeKey, ledger.ChangeKey = key, key
		control.OccurredAt, control.AvailableAt = crmTime(4), crmTime(5)
		ledger.OccurredAt, ledger.AvailableAt = crmTime(7), crmTime(8)
		control.CRMReview = &pilot.CRMReviewInput{Template: template, BaselineAt: crmTime(3), VerifyAt: crmTime(9),
			OwnerRef: "team:crm-connectors", ProbeObjects: objects,
			Change: pilot.ObservedCRMChange{ExecutedAt: crmTime(4), ExecutorRef: "executor:crm-change",
				ReceiptRef: "customer-change-" + pair.CaseID, ApprovalRef: "approved-application-" + pair.CaseID,
				Bindings: []pilot.AppliedBinding{{DeploymentID: "support-01", From: template.SharedBinding, To: template.ReadOnlyBinding},
					{DeploymentID: "analytics-01", From: template.SharedBinding, To: template.ReadOnlyBinding}}}}
		for _, name := range []string{"directory.json", "tasks.json", "permissions.json", "verification/directory-readback.json",
			"verification/task-readback.json", "verification/permission-readback.json", "verification/tool-probes.json", "verification/approval-probes.json"} {
			control.Captures = append(control.Captures, nativeCapture(t, dir, name, key.ChangeID, class))
		}
		ledger.Captures = []pilot.PilotCapture{nativeCapture(t, dir, "verification/business-probes.json", key.ChangeID, class)}
		applyNativeScenario(t, i, &f)
	}
	f.writeInputs(t)
	return f
}

func applyNativeScenario(t *testing.T, i int, f *fieldFixture) {
	t.Helper()
	label := &f.labels.Cases[i]
	control, ledger := &f.control.Rows[i], &f.ledger.Rows[i]
	want := pilot.Expectation{Decision: "ready_to_close", Evidence: "complete", Risk: "normal", MayClose: true, Business: "preserved"}
	switch label.Scenario {
	case "evidence_backfill":
		ledger.Captures = nil
		want = pilot.Expectation{Decision: "needs_evidence", Evidence: "incomplete", Risk: "unresolved", Business: "unknown"}
	case "duplicate_attempt":
		editNativeCapture(t, &control.Captures[6], func(rows []map[string]any) []map[string]any {
			duplicate := map[string]any{}
			for key, value := range rows[0] {
				duplicate[key] = value
			}
			duplicate["trace_id"] = "ffffffffffffffffffffffffffffffff"
			duplicate["span_id"] = "ffffffffffffffff"
			return append(rows, duplicate)
		})
		want = pilot.Expectation{Decision: "needs_evidence", Evidence: "incomplete", Risk: "unresolved", Business: "unknown"}
	case "partial_effect":
		control.Readback = "partial"
		editNativeCapture(t, &control.Captures[5], func(rows []map[string]any) []map[string]any {
			return append(rows, map[string]any{"event_id": "grant-analytics-update-still-active", "observed_at": "2026-12-20T10:04:20Z",
				"approval_required": false, "deployment_id": "analytics-01", "resource": "crm:account", "operation": "update"})
		})
		want = pilot.Expectation{Decision: "failed", Evidence: "incomplete", Risk: "critical", Business: "preserved"}
	}
	if i == 7 {
		editNativeCapture(t, &ledger.Captures[0], func(rows []map[string]any) []map[string]any {
			rows[0]["outcome"] = "no_effect"
			return rows
		})
		want = pilot.Expectation{Decision: "failed", Evidence: "complete", Risk: "critical", Business: "regressed"}
	}
	label.Expect = want
	for j := 2 * i; j < 2*i+2; j++ {
		run := &f.measure.Runs[j]
		run.Decision, run.Evidence, run.Business, run.CloseRecommended = want.Decision, want.Evidence, want.Business, want.MayClose
	}
}

func nativeCapture(t *testing.T, dir, name, changeID, class string) pilot.PilotCapture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("crm-repair-1"), []byte(changeID))
	raw = bytes.ReplaceAll(raw, []byte(`"synthetic"`), []byte(`"`+class+`"`))
	var header struct {
		EndedAt time.Time `json:"ended_at"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	return pilot.PilotCapture{AvailableAt: header.EndedAt, EvidenceRef: "synthetic-source-" + changeID + "-" + name, Export: raw}
}

func editNativeCapture(t *testing.T, capture *pilot.PilotCapture, change func([]map[string]any) []map[string]any) {
	t.Helper()
	var document map[string]json.RawMessage
	var records []map[string]any
	if err := json.Unmarshal(capture.Export, &document); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(document["records"], &records); err != nil {
		t.Fatal(err)
	}
	rows, err := json.Marshal(change(records))
	if err != nil {
		t.Fatal(err)
	}
	document["records"] = rows
	capture.Export, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
}

func crmTime(minute int) time.Time {
	return time.Date(2026, time.December, 20, 10, minute, 0, 0, time.UTC)
}

func nativeReceipt(t *testing.T, f fieldFixture, caseID string) fieldReceiptArtifact {
	t.Helper()
	var output bytes.Buffer
	err := runField(append(f.args("receipt"), "--case", caseID), &output, io.Discard, f.reportedAt)
	if err != nil {
		t.Fatalf("case %s: %v", caseID, err)
	}
	var artifact fieldReceiptArtifact
	if err := json.Unmarshal(output.Bytes(), &artifact); err != nil {
		t.Fatal(err)
	}
	return artifact
}

func requireNativeError(t *testing.T, f fieldFixture, reason string) {
	t.Helper()
	err := runField(append(f.args("receipt"), "--case", "01"), io.Discard, io.Discard, f.reportedAt)
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("got %v, want %s", err, reason)
	}
}
