package detectionquality

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type ReviewAssetResult struct {
	SubmissionID  string              `json:"submission_id"`
	NativeID      string              `json:"native_id"`
	AssetID       string              `json:"asset_id,omitempty"`
	SourceID      string              `json:"source_id,omitempty"`
	Scope         *ingest.Scope       `json:"scope,omitempty"`
	SourceRunID   string              `json:"source_run_id,omitempty"`
	ObservationID string              `json:"observation_id,omitempty"`
	ObservedAt    time.Time           `json:"observed_at,omitzero"`
	ReceivedAt    time.Time           `json:"received_at,omitzero"`
	Expected      []ReviewExpectation `json:"expected_items"`
	Actual        []assetreview.Item  `json:"actual_items"`
	Missing       bool                `json:"missing"`
	Unlabeled     bool                `json:"unlabeled"`
}

type ReviewRuleScore struct {
	Code string `json:"code"`
	Score
}

type TransitionResult struct {
	Code        string     `json:"code"`
	Steps       []assetKey `json:"steps"`
	StableID    bool       `json:"stable_finding_id"`
	Repaired    bool       `json:"repaired_item_absent"`
	NewEvidence bool       `json:"distinct_observation_evidence"`
}

type ReviewReport struct {
	Schema                   string              `json:"schema"`
	CorpusID                 string              `json:"corpus_id"`
	CorpusVersion            string              `json:"corpus_version"`
	LabelsVersion            string              `json:"labels_version"`
	ProductVersion           string              `json:"product_version"`
	RuleVersion              string              `json:"rule_version"`
	RuleDigest               string              `json:"rule_digest"`
	ClassificationRuleDigest string              `json:"classification_rule_digest"`
	CorpusDigest             string              `json:"corpus_digest"`
	LabelsDigest             string              `json:"labels_digest"`
	DataClass                string              `json:"data_class"`
	Owner                    string              `json:"corpus_owner"`
	Reviewer                 string              `json:"labels_reviewer"`
	License                  string              `json:"license"`
	AsOf                     time.Time           `json:"as_of"`
	Thresholds               Thresholds          `json:"thresholds"`
	Rules                    []ReviewRuleScore   `json:"rules"`
	Total                    Score               `json:"micro_total"`
	Assets                   []ReviewAssetResult `json:"assets"`
	Submissions              []SubmissionResult  `json:"submissions"`
	Coverage                 Coverage            `json:"source_coverage"`
	Transitions              []TransitionResult  `json:"repair_recurrence"`
	MissingAssets            int                 `json:"missing_assets"`
	UnlabeledAssets          int                 `json:"unlabeled_assets"`
	StateMismatches          int                 `json:"state_mismatches"`
	UnsafeEvidenceOmissions  int                 `json:"unsafe_evidence_omissions"`
	SupportClaim             SupportClaim        `json:"support_claim"`
	Failures                 []string            `json:"failures"`
	Passed                   bool                `json:"passed"`
}

// EvaluateReview evaluates the independent evidence-gap labels using the same
// review engine as the runtime asset workspace. Labels never supply a review item.
func EvaluateReview(corpusData, labelsData []byte, thresholds Thresholds) (ReviewReport, error) {
	if err := thresholds.validate(); err != nil {
		return ReviewReport{}, err
	}
	c, policy, l, err := readReviewCorpus(corpusData, labelsData)
	if err != nil {
		return ReviewReport{}, err
	}
	corpusDigest, err := evidence.HashJSON(corpusData)
	if err != nil {
		return ReviewReport{}, err
	}
	labelsDigest, err := evidence.HashJSON(labelsData)
	if err != nil {
		return ReviewReport{}, err
	}
	r := ReviewReport{
		Schema: ReviewReportSchema, CorpusID: c.ID, CorpusVersion: c.Version, LabelsVersion: l.Version,
		ProductVersion: buildinfo.Version, RuleVersion: assetreview.RuleVersion, RuleDigest: assetreview.RuleDigest(),
		ClassificationRuleDigest: assetgraph.ClassificationRuleDigest(), CorpusDigest: corpusDigest, LabelsDigest: labelsDigest,
		DataClass: policy.DataClass, Owner: c.Owner, Reviewer: l.Reviewer, License: c.License,
		AsOf: c.AsOf.UTC(), Thresholds: thresholds, Failures: []string{},
	}
	if !evidence.IsHash(r.RuleDigest) || !evidence.IsHash(r.ClassificationRuleDigest) {
		return ReviewReport{}, fmt.Errorf("review rule identity unavailable")
	}
	expectedSubmissions := map[string]string{}
	for _, label := range l.Submissions {
		expectedSubmissions[label.ID] = label.Expectation
	}
	predicted := make(map[assetKey]ReviewAssetResult)
	received := make(map[string]bool)
	registered := make(map[string]ingest.Scope, len(policy.Sources))
	for _, source := range policy.Sources {
		registered[source.ID] = source.Scope
	}
	identityByFinding := map[string]string{}
	findingByIdentity := map[string]string{}
	observations := make(map[string]string)
	for _, s := range c.Submissions {
		projected, status := project(policy, s, c.AsOf, observations)
		r.Submissions = append(r.Submissions, SubmissionResult{s.ID, s.SourceID, expectedSubmissions[s.ID], status, len(projected)})
		if status != expectedSubmissions[s.ID] {
			r.Failures = append(r.Failures, "submission_expectation:"+s.ID)
		}
		if status != "accepted" {
			continue
		}
		received[s.SourceID] = true
		for _, asset := range projected {
			key := assetKey{s.ID, asset.NativeID}
			if _, exists := predicted[key]; exists {
				r.Failures = append(r.Failures, "duplicate_asset_prediction")
				continue
			}
			if asset.SourceID != s.SourceID || asset.Scope != registered[s.SourceID] ||
				asset.TenantID != policy.TenantID || asset.Region != policy.Region ||
				!evidence.IsHash(asset.AssetID) || !validAssetEvidence(asset, c.AsOf) {
				r.Failures = append(r.Failures, "invalid_asset_lineage")
			}
			items := assetreview.Evaluate([]assetgraph.Asset{asset})
			codes := map[string]bool{}
			for _, item := range items {
				identity := asset.AssetID + ":" + item.Code
				priorIdentity, seenID := identityByFinding[item.ID]
				priorFinding, seenIdentity := findingByIdentity[identity]
				if item.AssetID != asset.AssetID || item.ObservationID != asset.ObservationID || !evidence.IsHash(item.ID) ||
					codes[item.Code] || seenID && priorIdentity != identity || seenIdentity && priorFinding != item.ID {
					r.Failures = append(r.Failures, "invalid_review_lineage")
				}
				codes[item.Code] = true
				identityByFinding[item.ID], findingByIdentity[identity] = identity, item.ID
			}
			predicted[key] = ReviewAssetResult{SubmissionID: s.ID, NativeID: asset.NativeID, AssetID: asset.AssetID,
				SourceID: asset.SourceID, Scope: &asset.Scope, SourceRunID: asset.SourceRunID,
				ObservationID: asset.ObservationID, ObservedAt: asset.ObservedAt, ReceivedAt: asset.ReceivedAt, Actual: items}
		}
	}
	for _, label := range l.Assets {
		result, exists := predicted[label.assetKey]
		if !exists {
			result = ReviewAssetResult{SubmissionID: label.SubmissionID, NativeID: label.NativeID, Actual: []assetreview.Item{}, Missing: true}
			r.MissingAssets++
		}
		result.Expected = label.Expected
		r.Assets = append(r.Assets, result)
		delete(predicted, label.assetKey)
	}
	for _, asset := range predicted {
		asset.Unlabeled = true
		r.UnlabeledAssets++
		r.Assets = append(r.Assets, asset)
	}
	slices.SortFunc(r.Assets, func(a, b ReviewAssetResult) int {
		if value := cmp.Compare(a.SubmissionID, b.SubmissionID); value != 0 {
			return value
		}
		return cmp.Compare(a.NativeID, b.NativeID)
	})
	r.Coverage = sourceCoverage(policy, l.Sources, received)
	for _, source := range r.Coverage.Sources {
		if source.Expected != source.Actual {
			r.Failures = append(r.Failures, "source_coverage_expectation:"+source.SourceID)
		}
	}
	r.score()
	r.checkTransitions(l.Transitions)
	r.checkGate()
	return r, nil
}

func (r *ReviewReport) score() {
	indices := map[string]int{}
	labels := make([]string, 0, len(reviewContract))
	for _, rule := range reviewContract {
		indices[rule.Code] = len(r.Rules)
		r.Rules = append(r.Rules, ReviewRuleScore{Code: rule.Code})
		labels = append(labels, rule.Code)
	}
	groups := newSupportGroups(labels)
	for _, asset := range r.Assets {
		if asset.Unlabeled {
			continue
		}
		expected, actual := map[string]string{}, map[string]string{}
		for _, item := range asset.Expected {
			expected[item.Code] = item.State
		}
		for _, item := range asset.Actual {
			actual[item.Code] = item.State
			if _, found := indices[item.Code]; !found {
				r.Failures = append(r.Failures, "unrecognized_review_code")
			}
		}
		for i, rule := range reviewContract {
			s := &r.Rules[i].Score
			want, got := expected[rule.Code], actual[rule.Code]
			state := sampleNegative
			if want != "" {
				state = samplePositive
			}
			if !asset.Missing {
				groups.add(i, asset.AssetID, asset.ObservationID, state)
			}
			switch {
			case want != "" && got != "":
				s.TP++
				if want != got {
					r.StateMismatches++
				}
			case want != "":
				s.FN++
				if asset.Missing {
					s.KnownAbstentions++
				}
				if rule.Code == "classification_unresolved" || rule.Code == "classification_conflict" {
					r.UnsafeEvidenceOmissions++
				}
			case got != "":
				s.FP++
			default:
				s.TN++
			}
			if got != "" && got != rule.State && want != got {
				r.Failures = append(r.Failures, "invalid_review_state")
			}
		}
	}
	for i := range r.Rules {
		r.Rules[i].finalize()
		r.Total.sum(r.Rules[i].Score)
	}
	r.Total.finalize()
	r.SupportClaim = groups.claim()
}

func (r *ReviewReport) checkTransitions(labels []transitionLabel) {
	assets := make(map[assetKey]ReviewAssetResult, len(r.Assets))
	for _, asset := range r.Assets {
		assets[assetKey{asset.SubmissionID, asset.NativeID}] = asset
	}
	find := func(a ReviewAssetResult, code string) assetreview.Item {
		for _, item := range a.Actual {
			if item.Code == code {
				return item
			}
		}
		return assetreview.Item{}
	}
	for _, label := range labels {
		a, b, c := assets[label.Steps[0]], assets[label.Steps[1]], assets[label.Steps[2]]
		first, repaired, last := find(a, label.Code), find(b, label.Code), find(c, label.Code)
		result := TransitionResult{
			Code: label.Code, Steps: label.Steps,
			StableID: first.ID != "" && first.ID == last.ID && a.AssetID != "" && a.AssetID == b.AssetID && a.AssetID == c.AssetID,
			Repaired: b.AssetID != "" && repaired.ID == "" && !b.Missing,
			NewEvidence: a.ObservationID != "" && b.ObservationID != "" && c.ObservationID != "" &&
				a.ObservationID != b.ObservationID && a.ObservationID != c.ObservationID && b.ObservationID != c.ObservationID &&
				!a.ObservedAt.IsZero() && a.ObservedAt.Before(b.ObservedAt) && b.ObservedAt.Before(c.ObservedAt),
		}
		if !result.StableID || !result.Repaired || !result.NewEvidence {
			r.Failures = append(r.Failures, "repair_recurrence_expectation")
		}
		r.Transitions = append(r.Transitions, result)
	}
}

func (r *ReviewReport) checkGate() {
	for _, score := range r.Rules {
		if score.Precision == nil || *score.Precision < r.Thresholds.MinPrecision {
			r.Failures = append(r.Failures, "precision_below_threshold:"+score.Code)
		}
		if score.Recall == nil || *score.Recall < r.Thresholds.MinRecall {
			r.Failures = append(r.Failures, "recall_below_threshold:"+score.Code)
		}
	}
	if r.MissingAssets != 0 || r.UnlabeledAssets != 0 {
		r.Failures = append(r.Failures, "asset_label_coverage_mismatch")
	}
	if r.MissingAssets > r.Thresholds.MaxKnownAbstentions {
		r.Failures = append(r.Failures, "known_abstentions_above_threshold")
	}
	if r.StateMismatches != 0 || r.UnsafeEvidenceOmissions != 0 {
		r.Failures = append(r.Failures, "review_evidence_expectation")
	}
	if r.Coverage.Rate == nil || *r.Coverage.Rate < r.Thresholds.MinSourceCoverage {
		r.Failures = append(r.Failures, "source_coverage_below_threshold")
	}
	slices.Sort(r.Failures)
	r.Failures = slices.Compact(r.Failures)
	r.Passed = len(r.Failures) == 0
}
