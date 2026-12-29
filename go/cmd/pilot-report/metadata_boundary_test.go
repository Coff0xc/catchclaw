package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestMetadataOnlyFieldComparisonRemainsOpen(t *testing.T) {
	// All input comes from the existing independent synthetic rehearsal. The
	// field class below is an untrusted metadata claim used only to exercise
	// the rejection boundary. There is no customer authorization or field run.
	f := syntheticFieldFixture(t)
	synthetic := metadataComparison(t, f, "synthetic")
	claimedField := metadataComparison(t, f, "field")
	if !slices.Equal(synthetic.FieldOpenRequirements, []string{"field_materials_unavailable"}) {
		t.Fatalf("legacy synthetic requirements changed: %v", synthetic.FieldOpenRequirements)
	}
	if !slices.Equal(claimedField.FieldOpenRequirements, []string{"scoped_field_receipt_replay_required"}) {
		t.Fatalf("unverified field metadata can clear the field requirements: %v", claimedField.FieldOpenRequirements)
	}
	// The same supplied observations must continue to produce the same metrics,
	// including complete pairs, quality, cost, and recurrence arithmetic.
	if claimedField.Processing.ComparablePairs != 20 || claimedField.Investigation.ComparablePairs != 20 ||
		claimedField.Product.Matching != 20 || claimedField.Recurrence.ObservedTo30Days != 2 {
		t.Fatalf("fixture did not satisfy the metadata-only metric thresholds: %+v", claimedField)
	}
	claimedField.DataClass, claimedField.LabelDigest = synthetic.DataClass, synthetic.LabelDigest
	claimedField.FieldOpenRequirements = synthetic.FieldOpenRequirements
	if !reflect.DeepEqual(claimedField, synthetic) {
		t.Fatal("the acceptance boundary changed legacy metric output")
	}
}

func metadataComparison(t *testing.T, f fieldFixture, dataClass string) pilot.Report {
	t.Helper()
	labels := f.labels
	labels.DataClass = dataClass
	digest, err := evidence.HashValue(labels)
	if err != nil {
		t.Fatal(err)
	}
	observations := pilot.Observations{
		Schema: pilot.ObservationsSchema, LabelDigest: digest, DataClass: dataClass,
		IndependentLabelRef: f.cohort.LabelApprovalRef, AuthorizationRef: f.contract.AuthorizationRef,
		IndependentSourceRefs:   []string{f.contract.ControlSource.SystemOfRecord, f.contract.LedgerSource.SystemOfRecord},
		OnboardingPersonMinutes: f.measure.Onboarding.PersonMinutes, UpkeepPersonMinutes: f.measure.Upkeep.PersonMinutes,
		Runs: []pilot.Observation{},
	}
	byCase := map[string]string{}
	for _, label := range labels.Cases {
		byCase[label.ID] = label.RootCauseID
	}
	closedRoots := map[string]bool{}
	for _, run := range f.measure.Runs {
		observations.Runs = append(observations.Runs, run.Observation)
		if run.Method == pilot.Product && run.Closed {
			closedRoots[byCase[run.CaseID]] = true
		}
	}
	for _, root := range f.watch.Roots {
		if !closedRoots[root.RootCauseID] {
			continue
		}
		latest := root.Coverage[len(root.Coverage)-1]
		follow := pilot.FollowUp{RootCauseID: root.RootCauseID, ClosedAt: root.ClosedAt,
			ObservedThrough: latest.Through, EvidenceRef: latest.ControlRef}
		if root.FirstReopen != nil && !root.FirstReopen.At.After(follow.ObservedThrough) {
			follow.ReopenedAt = &root.FirstReopen.At
		}
		observations.FollowUps = append(observations.FollowUps, follow)
	}
	// Exercise the real legacy CLI entry with only the two metadata files.
	dir := t.TempDir()
	labelPath := filepath.Join(dir, "labels.json")
	observationPath := filepath.Join(dir, "observations.json")
	writePilotFile(t, labelPath, labels)
	writePilotFile(t, observationPath, observations)
	var out bytes.Buffer
	if err := run([]string{"--labels", labelPath, "--observations", observationPath}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report pilot.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	return report
}
