package pilot

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestPairedPilotUsesFrozenLabelsAndReportsGaps(t *testing.T) {
	label := func(id, root, decision, coverage, risk, business string, mayClose bool) Label {
		return Label{ID: id, Family: "synthetic", RootCauseID: root, TruthRef: id, Scenario: id, Comparison: true,
			Expect: Expectation{decision, coverage, risk, mayClose, business}}
	}
	labels := Labels{LabelsSchema, "test-labels", "synthetic", []Label{
		label("case-a", "root-a", "satisfied", "complete", "normal", "preserved", true),
		label("case-b", "root-b", "failed", "complete", "critical", "regressed", false),
		label("case-c", "root-c", "unknown", "incomplete", "unresolved", "unknown", false),
	}}
	digest, err := evidence.HashValue(labels)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	obs := func(id, method, decision, coverage, business string, minutes uint64, duration time.Duration) Observation {
		finished := from.Add(duration)
		return Observation{CaseID: id, Method: method, Decision: decision, Evidence: coverage, Business: business,
			EvidenceRefs: []string{"test-evidence"}, ReasonCodes: []string{"test-result"},
			ConfirmedAt: &from, ReviewFinishedAt: &finished, PersonMinutes: &minutes}
	}
	a := obs("case-a", Product, "satisfied", "complete", "regressed", 3, 70*time.Second)
	a.Closed = true
	earlyEnd, recurrence := from.Add(10*24*time.Hour), from.Add(8*24*time.Hour)
	input := Observations{
		Schema: ObservationsSchema, LabelDigest: digest, DataClass: "synthetic", IndependentSourceRefs: []string{"approvals", "ledger"},
		Runs: []Observation{
			obs("case-a", Existing, "satisfied", "complete", "preserved", 6, 100*time.Second),
			a,
			obs("case-b", Existing, "failed", "complete", "regressed", 12, 200*time.Second),
			obs("case-b", Product, "unknown", "incomplete", "unknown", 4, 80*time.Second),
			{CaseID: "case-c", Method: Product, Decision: "ready_to_close", Evidence: "incomplete", Business: "unknown",
				CloseRecommended: true, EvidenceRefs: []string{"partial-result"}, ReasonCodes: []string{"missing-run"}, WaitingSource: "ledger"},
		},
		FollowUps: []FollowUp{{RootCauseID: "root-a", ClosedAt: from, ObservedThrough: earlyEnd, ReopenedAt: &recurrence, EvidenceRef: "reopen-event"}},
	}
	report, err := Compare(labels, digest, input)
	if err != nil {
		t.Fatal(err)
	}
	if report.Product.CriticalMisses != 1 || report.Product.EvidenceFalseClearances != 1 ||
		report.Product.FalseClosures != 1 || report.Product.SevereBusinessRegressions != 1 {
		t.Fatalf("quality failure lost: %+v", report.Product)
	}
	if report.Processing.Pairs != 2 || *report.Processing.MedianReductionPct != 45 || *report.Processing.ExistingP90 != 200 ||
		*report.Investigation.ProductMedian != 3.5 || len(report.Waiting) != 2 {
		t.Fatalf("invalid paired metrics or waiting records: %+v", report)
	}
	if report.Recurrence.IncompleteWindow != 1 || report.Recurrence.RecurredWithin30Days != 1 ||
		!slices.Contains(report.FieldOpenRequirements, "field_materials_unavailable") ||
		!slices.Contains(report.FieldOpenRequirements, "fewer_than_twenty_complete_root_cause_pairs") {
		t.Fatalf("incomplete observation lost: %+v", report)
	}
	validatePilotDocuments(t, labels, input, report)
	tampered := labels
	tampered.Cases = slices.Clone(labels.Cases)
	tampered.Cases[0].Expect.Decision = "altered"
	modifiedDigest, err := evidence.HashValue(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compare(tampered, modifiedDigest, input); err == nil {
		t.Fatal("changed labels accepted a previously frozen observation")
	}
	input.Runs = append(input.Runs, input.Runs[0])
	if _, err := Compare(labels, digest, input); err == nil {
		t.Fatal("duplicate paired results were silently accepted")
	}
}

func TestFrozenSyntheticManifestCoverage(t *testing.T) {
	f := filepath.Join("..", "..", "..", "..", "examples", "enterprise", "pilot", "labels-v1.json")
	raw, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	var labels Labels
	if err := ingest.DecodeDocument(raw, &labels); err != nil {
		t.Fatal(err)
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	observations := Observations{Schema: ObservationsSchema, LabelDigest: digest, DataClass: "synthetic", IndependentSourceRefs: []string{}, Runs: []Observation{}}
	report, err := Compare(labels, digest, observations)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, label := range labels.Cases {
		counts[label.Family]++
	}
	if counts["refund"] != 12 || counts["crm"] != 11 || report.Product.Observed != 0 ||
		report.Processing.MedianReductionPct != nil || report.Investigation.MedianReductionPct != nil ||
		!slices.Contains(report.FieldOpenRequirements, "recurrence_window_incomplete") {
		t.Fatalf("frozen labels lost required coverage or were treated as measurements: %+v", report)
	}
	validatePilotDocuments(t, labels, observations, report)
}

type offlineSchemas struct{}

func (offlineSchemas) Load(uri string) (any, error) {
	return nil, &os.PathError{Op: "load unregistered schema", Path: uri, Err: os.ErrNotExist}
}

func validatePilotDocuments(t *testing.T, labels Labels, obs Observations, report Report) {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(offlineSchemas{})
	compiler.AssertFormat()
	base := "https://catchclaw.dev/schemas/"
	for _, name := range []string{"pilot-labels-v1", "pilot-observations-v1", "pilot-comparison-v1"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "schemas", name+".schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource(base+name+".schema.json", schema); err != nil {
			t.Fatal(err)
		}
	}
	for _, doc := range []struct {
		name  string
		value any
	}{
		{"pilot-labels-v1", labels}, {"pilot-observations-v1", obs}, {"pilot-comparison-v1", report},
	} {
		schema, err := compiler.Compile(base + doc.name + ".schema.json")
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := evidence.MarshalCanonical(doc.value)
		if err != nil {
			t.Fatal(err)
		}
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(value); err != nil {
			t.Fatal(err)
		}
	}
}
