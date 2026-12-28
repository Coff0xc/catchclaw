package detectionquality

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func encodeQualityDocument(t *testing.T, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestClassificationSupportDoesNotCountCopiedSubmissions(t *testing.T) {
	data, labelData := BuiltInCorpus()
	baseline := evaluate(t, data, labelData, DefaultThresholds())
	var c corpus
	var l labels
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(labelData, &l); err != nil {
		t.Fatal(err)
	}
	submissions, assets := slices.Clone(c.Submissions), slices.Clone(l.Assets)
	for _, s := range submissions {
		if s.ID != "prod-complete" && s.ID != "dev-complete" {
			continue
		}
		for i := range 50 {
			copy := s
			copy.ID = fmt.Sprintf("%s-repeat-%d", s.ID, i)
			c.Submissions = append(c.Submissions, copy)
			l.Submissions = append(l.Submissions, submissionLabel{copy.ID, "accepted", "repeat of the original synthetic submission"})
			for _, a := range assets {
				if a.SubmissionID == s.ID {
					a.SubmissionID = copy.ID
					l.Assets = append(l.Assets, a)
				}
			}
		}
	}
	copy := evaluate(t, encodeQualityDocument(t, c), encodeQualityDocument(t, l), DefaultThresholds())
	if !copy.Passed || copy.SupportClaim.SampleSizeMet || copy.SupportClaim.PublicClaimEligible || copy.SupportClaim.IndependentHoldoutVerified ||
		!slices.Equal(copy.SupportClaim.Groups, baseline.SupportClaim.Groups) {
		t.Fatal("copied submissions changed grouped maturity or regression outcome", copy.SupportClaim, copy.Failures)
	}
	for _, score := range copy.Classes {
		if score.ExpectedPositives < 100 || score.ExpectedNegatives < 100 {
			t.Fatal("test did not cross the former row-based threshold", score)
		}
	}
	want := []GroupSupport{{"ai", 7, 13, 0, 19}, {"non_ai", 2, 18, 0, 19}, {"supporting", 11, 9, 0, 19}}
	if copy.SupportClaim.GroupBasis != "source_scoped_asset_id" || !slices.Equal(copy.SupportClaim.Groups, want) {
		t.Fatal("distinct scoped identities or unresolved labels were counted incorrectly", copy.SupportClaim)
	}
}

func TestReviewSupportDoesNotCountCopiedSubmissionsOrMixedRecurrence(t *testing.T) {
	data, labelData := BuiltInReviewCorpus()
	baseline := evaluateReview(t, data, labelData, DefaultThresholds())
	var c corpus
	var l reviewLabelDocument
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(labelData, &l); err != nil {
		t.Fatal(err)
	}
	submissions, assets := slices.Clone(c.Submissions), slices.Clone(l.Assets)
	for _, s := range submissions {
		if s.ID != "review-base" {
			continue
		}
		for i := range 100 {
			copy := s
			copy.ID = fmt.Sprintf("%s-repeat-%d", s.ID, i)
			c.Submissions = append(c.Submissions, copy)
			l.Submissions = append(l.Submissions, submissionLabel{copy.ID, "accepted", "repeat of the original synthetic submission"})
			for _, a := range assets {
				if a.SubmissionID == s.ID {
					a.SubmissionID = copy.ID
					l.Assets = append(l.Assets, a)
				}
			}
		}
	}
	copy := evaluateReview(t, encodeQualityDocument(t, c), encodeQualityDocument(t, l), DefaultThresholds())
	if !copy.Passed || copy.SupportClaim.SampleSizeMet || copy.SupportClaim.PublicClaimEligible || copy.SupportClaim.IndependentHoldoutVerified ||
		!slices.Equal(copy.SupportClaim.Groups, baseline.SupportClaim.Groups) {
		t.Fatal("copied review submissions changed grouped maturity or regression outcome", copy.SupportClaim, copy.Failures)
	}
	for _, score := range copy.Rules {
		if score.ExpectedPositives < 100 || score.ExpectedNegatives < 100 {
			t.Fatal("test did not cross the former row-based threshold", score)
		}
	}
	want := []GroupSupport{
		{"classification_unresolved", 1, 16, 0, 0}, {"classification_conflict", 1, 16, 0, 0},
		{"ownership_unresolved", 12, 5, 0, 0}, {"version_unknown", 3, 13, 1, 0}, {"lifecycle_unknown", 7, 10, 0, 0},
	}
	if copy.SupportClaim.GroupBasis != "source_scoped_asset_id" || !slices.Equal(copy.SupportClaim.Groups, want) {
		t.Fatal("repair and recurrence were counted as independent support", copy.SupportClaim)
	}
}

func TestGroupSupportRequiresDistinctConclusiveAssets(t *testing.T) {
	groups := newSupportGroups([]string{"classification"})
	for i := range 100 {
		positive := evidence.HashBytes([]byte(fmt.Sprintf("positive-%d", i)))
		negative := evidence.HashBytes([]byte(fmt.Sprintf("negative-%d", i)))
		positiveObservation := evidence.HashBytes([]byte(fmt.Sprintf("positive-observation-%d", i)))
		negativeObservation := evidence.HashBytes([]byte(fmt.Sprintf("negative-observation-%d", i)))
		later := evidence.HashBytes([]byte(fmt.Sprintf("later-%d", i)))
		groups.add(0, positive, positiveObservation, samplePositive)
		groups.add(0, negative, negativeObservation, sampleNegative)
		groups.add(0, positive, later, samplePositive)
	}
	claim := groups.claim()
	if !claim.SampleSizeMet || claim.PublicClaimEligible || claim.IndependentHoldoutVerified ||
		claim.Groups[0] != (GroupSupport{"classification", 100, 100, 0, 0}) {
		t.Fatal("distinct groups did not meet the numeric screen with field eligibility withheld", claim)
	}
	groups.add(0, evidence.HashBytes([]byte("positive-0")), evidence.HashBytes([]byte("contrary")), sampleNegative)
	groups.add(0, evidence.HashBytes([]byte("negative-0")), evidence.HashBytes([]byte("unknown")), sampleUnresolved)
	groups.add(0, "", "", samplePositive)
	claim = groups.claim()
	if claim.SampleSizeMet || claim.Groups[0] != (GroupSupport{"classification", 99, 99, 1, 1}) {
		t.Fatal("mixed, unresolved or missing identities inflated the numeric support screen", claim)
	}
}
