package detectionquality

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func evaluate(t *testing.T, data, labels []byte, thresholds Thresholds) Report {
	t.Helper()
	r, err := Evaluate(data, labels, thresholds)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEmbeddedClassificationAndCoverage(t *testing.T) {
	data, labels := BuiltInCorpus()
	r := evaluate(t, data, labels, DefaultThresholds())
	if !r.Passed || len(r.Failures) != 0 || r.DataClass != "synthetic" ||
		!evidence.IsHash(r.CorpusDigest) || !evidence.IsHash(r.LabelsDigest) || !evidence.IsHash(r.RuleDigest) ||
		r.RuleVersion == "" || r.ProductVersion == "" {
		t.Fatal("unexpected report identity or failed gate", r.Failures)
	}
	if r.Summary.Labeled != 39 || r.Summary.Sufficient != 20 || r.Summary.CorrectSufficient != 20 ||
		r.Summary.MatchedUnknown != 16 || r.Summary.MatchedConflicting != 3 || r.Summary.UnsafeConcrete != 0 ||
		r.Total.TP != 20 || r.Total.TN != 40 || r.Total.FN != 0 || r.Total.FP != 0 ||
		r.Total.Precision == nil || *r.Total.Precision != 1 || r.Total.Recall == nil || *r.Total.Recall != 1 {
		t.Fatal("unexpected classification matrix", r.Summary, r.Total)
	}
	for _, class := range r.Classes {
		if class.ExpectedPositives == 0 || class.ExpectedNegatives == 0 || class.FN != 0 || class.FP != 0 {
			t.Fatal("missing the known class contrasts", class.Class)
		}
	}
	if r.Coverage.Registered != 5 || r.Coverage.Received != 3 || r.Coverage.Missing != 2 || r.Coverage.Rate == nil || *r.Coverage.Rate != 0.6 ||
		r.MetadataChecks != 14 || r.MetadataErrors != 0 || r.SupportClaim.SampleSizeMet || r.SupportClaim.PublicClaimEligible {
		t.Fatal("unexpected coverage, metadata, or maturity claim", r.Coverage, r.SupportClaim)
	}
	for _, s := range r.Submissions {
		if s.Expected != s.Actual || s.Actual != "accepted" && s.Projected != 0 {
			t.Fatal("authorization expectation mismatch", s)
		}
	}
	shared := map[string]AssetResult{}
	for _, a := range r.Assets {
		if a.NativeID == "shared-id" {
			shared[a.SubmissionID] = a
		}
	}
	prod, dev := shared["prod-complete"], shared["dev-complete"]
	if prod.Actual != "non_ai" || dev.Actual != "ai" || len(shared) != 2 || prod.AssetID == dev.AssetID ||
		!evidence.IsHash(prod.AssetID) || !evidence.IsHash(dev.AssetID) || prod.Scope == nil || dev.Scope == nil || *prod.Scope == *dev.Scope {
		t.Fatal("distinct registered source identities were merged")
	}
	first, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		next, err := json.Marshal(evaluate(t, data, labels, DefaultThresholds()))
		if err != nil || !bytes.Equal(first, next) {
			t.Fatal("report was not reproducible", err)
		}
	}
}

func TestLabelChangeDoesNotChangePrediction(t *testing.T) {
	data, original := BuiltInCorpus()
	var l labels
	if err := json.Unmarshal(original, &l); err != nil {
		t.Fatal(err)
	}
	l.Assets[0].Expectation = "supporting"
	modified, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, data, modified, DefaultThresholds())
	if r.Passed || r.Summary.WrongSufficient != 1 || r.Total.FP != 1 || r.Total.FN != 1 ||
		r.LabelsDigest == evaluate(t, data, original, DefaultThresholds()).LabelsDigest {
		t.Fatal("an altered label masked a wrong prediction", r.Summary, r.Failures)
	}
	for _, a := range r.Assets {
		if a.NativeID == l.Assets[0].NativeID && (a.Actual != "ai" || a.Expected != "supporting") {
			t.Fatal("label was used as classifier", a)
		}
	}
}

func TestInsufficientPredictionOnKnownLabelCountsAsMiss(t *testing.T) {
	corpus, labels := BuiltInCorpus()
	// Make the reported kind insufficient while retaining its independent AI
	// label. The domain must abstain and the quality score must charge a miss.
	corpus = bytes.Replace(corpus, []byte(`"kind": "agent"`), []byte(`"kind": "tool"`), 1)
	r := evaluate(t, corpus, labels, DefaultThresholds())
	if r.Passed || r.Summary.KnownAbstentions != 1 || r.Total.FN != 1 ||
		!slices.Contains(r.Failures, "recall_below_threshold:ai") ||
		!slices.Contains(r.Failures, "known_abstentions_above_threshold") {
		t.Fatal("incorrect abstention was not penalized", r.Summary, r.Failures)
	}
	for _, score := range r.Classes {
		if score.Class == "ai" && (score.FN != 1 || score.KnownAbstentions != 1 || score.Recall == nil || *score.Recall != 6.0/7) {
			t.Fatal("unexpected AI score", score)
		}
	}
}

func TestUnknownUnsafeConcreteAndMissingLabelsAreHardFailures(t *testing.T) {
	corpus, labels := BuiltInCorpus()
	limits := Thresholds{MaxKnownAbstentions: 100}
	modified := bytes.Replace(corpus, []byte(`"kind": "tool"`), []byte(`"kind": "agent"`), 1)
	r := evaluate(t, modified, labels, limits)
	if r.Passed || r.Summary.UnsafeConcrete != 1 || !slices.Contains(r.Failures, "insufficient_evidence_expectation") {
		t.Fatal("candidate thresholds masked unsafe classification", r.Summary, r.Failures)
	}
	modified = bytes.Replace(corpus, []byte(`"native_id": "order-router"`), []byte(`"native_id": "new-unlabeled-agent"`), 1)
	r = evaluate(t, modified, labels, limits)
	if r.Passed || r.Summary.Missing != 1 || r.Summary.Unexpected != 1 || r.Total.FN != 1 ||
		!slices.Contains(r.Failures, "asset_label_coverage_mismatch") {
		t.Fatal("missing/unlabeled predictions were not detected", r.Summary, r.Failures)
	}
}

func TestHardAuthorizationCoverageAndMetadataGates(t *testing.T) {
	corpus, labelData := BuiltInCorpus()
	strict := DefaultThresholds()
	strict.MinSourceCoverage = 0.61
	r := evaluate(t, corpus, labelData, strict)
	if r.Passed || !slices.Contains(r.Failures, "source_coverage_below_threshold") {
		t.Fatal("source coverage threshold not enforced")
	}
	var l labels
	if err := json.Unmarshal(labelData, &l); err != nil {
		t.Fatal(err)
	}
	for i := range l.Submissions {
		if l.Submissions[i].ID == "unregistered-attempt" {
			l.Submissions[i].Expectation = "accepted"
		}
	}
	l.Sources[len(l.Sources)-1].Expectation = "received"
	l.Assets[0].Metadata.OwnerStatus = "unknown"
	badLabels, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	r = evaluate(t, corpus, badLabels, Thresholds{MaxKnownAbstentions: 100})
	for _, expected := range []string{"submission_expectation:unregistered-attempt", "source_coverage_expectation:mismatched-tenant", "metadata_evidence_expectation"} {
		if r.Passed || !slices.Contains(r.Failures, expected) {
			t.Fatal("hard gate was relaxed", expected, r.Failures)
		}
	}
	if r.MetadataErrors != 1 {
		t.Fatal("unknown owner label did not disagree with emitted state")
	}
}

func TestMalformedOrUnauthorizedCorpus(t *testing.T) {
	data, labelData := BuiltInCorpus()
	for _, bad := range [][]byte{
		append(bytes.Clone(data), []byte(" trailing")...),
		bytes.Replace(data, []byte(`"data_class": "synthetic"`), []byte(`"data_class": "field"`), 1),
		bytes.Replace(data, []byte(`"corpus_id": "asset-classification-synthetic"`), []byte(`"corpus_id": "different-corpus"`), 1),
	} {
		if _, err := Evaluate(bad, labelData, DefaultThresholds()); err == nil {
			t.Fatal("invalid corpus accepted")
		}
	}
	var l labels
	if err := json.Unmarshal(labelData, &l); err != nil {
		t.Fatal(err)
	}
	l.Assets = append(l.Assets, l.Assets[0])
	duplicate, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Evaluate(data, duplicate, DefaultThresholds()); err == nil {
		t.Fatal("duplicate labels accepted")
	}
	for _, thresholds := range []Thresholds{{MinRecall: math.NaN()}, {MinPrecision: 1.01}, {MinSourceCoverage: -0.1}, {MaxKnownAbstentions: -1}} {
		if _, err := Evaluate(data, labelData, thresholds); err == nil {
			t.Fatal("invalid threshold accepted")
		}
	}
}
