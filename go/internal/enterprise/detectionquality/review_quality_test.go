package detectionquality

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func evaluateReview(t *testing.T, corpus, labels []byte, limits Thresholds) ReviewReport {
	t.Helper()
	report, err := EvaluateReview(corpus, labels, limits)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestReviewBenchmarkActualRulesAndRecurrence(t *testing.T) {
	corpus, labels := BuiltInReviewCorpus()
	r := evaluateReview(t, corpus, labels, DefaultThresholds())
	if !r.Passed || !evidence.IsHash(r.RuleDigest) || !evidence.IsHash(r.ClassificationRuleDigest) ||
		r.DataClass != "synthetic" || len(r.Assets) != 19 || len(r.Rules) != 5 || r.Total.TP != 28 || r.Total.TN != 67 ||
		r.Total.FP != 0 || r.Total.FN != 0 || r.Coverage.Registered != 3 || r.Coverage.Received != 2 ||
		r.Coverage.Missing != 1 || r.SupportClaim.SampleSizeMet || r.SupportClaim.PublicClaimEligible {
		t.Fatal("unexpected review benchmark evidence", r.Failures, r.Total)
	}
	for _, score := range r.Rules {
		if score.ExpectedPositives == 0 || score.ExpectedNegatives == 0 || score.FP != 0 || score.FN != 0 {
			t.Fatal("incomplete review rule contrast", score)
		}
	}
	if len(r.Transitions) != 1 || !r.Transitions[0].StableID || !r.Transitions[0].Repaired || !r.Transitions[0].NewEvidence {
		t.Fatal("repair/recurrence contract failed", r.Transitions)
	}
	assets := normalizedAssets(t, corpus)
	if len(assets) != len(r.Assets) {
		t.Fatal("report does not cite every normalized asset")
	}
	for _, a := range r.Assets {
		want, exists := assets[assetKey{a.SubmissionID, a.NativeID}]
		if !exists || a.AssetID != want.AssetID || a.SourceID != want.SourceID || a.Scope == nil || *a.Scope != want.Scope ||
			a.SourceRunID != want.SourceRunID || a.ObservationID != want.ObservationID ||
			!evidence.IsHash(a.SourceRunID) || !evidence.IsHash(a.ObservationID) ||
			!a.ObservedAt.Equal(want.ObservedAt) || !a.ObservedAt.Before(a.ReceivedAt) || !a.ReceivedAt.Equal(r.AsOf) {
			t.Fatal("report did not preserve observation evidence", a)
		}
	}
	first, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	next, err := json.Marshal(evaluateReview(t, corpus, labels, DefaultThresholds()))
	if err != nil || !bytes.Equal(first, next) {
		t.Fatal("report isn't reproducible")
	}
}

func TestReviewQualityDetectsChangedLabelsAndMissingEvidenceRule(t *testing.T) {
	corpus, labels := BuiltInReviewCorpus()
	var l reviewLabelDocument
	if err := json.Unmarshal(labels, &l); err != nil {
		t.Fatal(err)
	}
	// Remove only the expected owner item from an independently labeled row.
	// The actual product review must still emit it and count the difference.
	l.Assets[0].Expected = l.Assets[0].Expected[:1]
	badLabels, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	r := evaluateReview(t, corpus, badLabels, DefaultThresholds())
	if r.Passed || r.Total.FP != 1 || !slices.Contains(r.Failures, "precision_below_threshold:ownership_unresolved") {
		t.Fatal("changed labels affected actual review", r.Failures, r.Total)
	}
	// Replace the unqualified tool type with a definite AI agent. The source
	// labels still require classification_unresolved, so omission must fail
	// even with the numeric candidate thresholds relaxed.
	modified := bytes.Replace(corpus, []byte(`"kind": "tool"`), []byte(`"kind": "agent"`), 1)
	r = evaluateReview(t, modified, labels, Thresholds{MaxKnownAbstentions: 100})
	if r.Passed || r.Total.FN != 1 || r.UnsafeEvidenceOmissions != 1 ||
		!slices.Contains(r.Failures, "review_evidence_expectation") {
		t.Fatal("an unresolved evidence omission escaped the gate", r.Failures, r.Total)
	}
}

func TestReviewRepairAndCoverageCannotBeFabricated(t *testing.T) {
	corpus, labels := BuiltInReviewCorpus()
	modified := bytes.Replace(corpus, []byte(`"version": "1.5"`), []byte(`"version": ""`), 1)
	r := evaluateReview(t, modified, labels, Thresholds{MaxKnownAbstentions: 100})
	if r.Passed || len(r.Transitions) != 1 || r.Transitions[0].Repaired || !slices.Contains(r.Failures, "repair_recurrence_expectation") {
		t.Fatal("the repair sequence passed without repair evidence", r.Failures, r.Transitions)
	}
	limits := DefaultThresholds()
	limits.MinSourceCoverage = 0.67
	r = evaluateReview(t, corpus, labels, limits)
	if r.Passed || !slices.Contains(r.Failures, "source_coverage_below_threshold") {
		t.Fatal("coverage threshold was not enforced")
	}
}

func TestReviewLabelValidation(t *testing.T) {
	corpus, labels := BuiltInReviewCorpus()
	var l reviewLabelDocument
	if err := json.Unmarshal(labels, &l); err != nil {
		t.Fatal(err)
	}
	l.Assets[0].Expected = append(l.Assets[0].Expected, l.Assets[0].Expected[0])
	duplicate, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	_, classificationLabels := BuiltInCorpus()
	for _, malformed := range [][]byte{duplicate, classificationLabels, []byte("{}")} {
		if _, err := EvaluateReview(corpus, malformed, DefaultThresholds()); err == nil {
			t.Fatal("invalid review labels accepted")
		}
	}
}
