package detectionquality

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type AssetResult struct {
	SubmissionID  string           `json:"submission_id"`
	NativeID      string           `json:"native_id"`
	AssetID       string           `json:"asset_id,omitempty"`
	SourceID      string           `json:"source_id,omitempty"`
	Scope         *ingest.Scope    `json:"scope,omitempty"`
	SourceRunID   string           `json:"source_run_id,omitempty"`
	ObservationID string           `json:"observation_id,omitempty"`
	ObservedAt    time.Time        `json:"observed_at,omitzero"`
	ReceivedAt    time.Time        `json:"received_at,omitzero"`
	Kind          string           `json:"kind,omitempty"`
	Expected      string           `json:"expected,omitempty"`
	Actual        string           `json:"actual"`
	Reason        string           `json:"reason,omitempty"`
	Metadata      []MetadataResult `json:"metadata_checks,omitempty"`
}

type MetadataResult struct {
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

type prediction struct {
	result   AssetResult
	metadata metadataLabel
}

type sourceAssetKey struct {
	SourceID string
	NativeID string
	Scope    ingest.Scope
}

type SubmissionResult struct {
	ID        string `json:"submission_id"`
	SourceID  string `json:"source_id"`
	Expected  string `json:"expected"`
	Actual    string `json:"actual"`
	Projected int    `json:"projected_assets"`
}

type SourceResult struct {
	SourceID string       `json:"source_id"`
	Scope    ingest.Scope `json:"scope"`
	Expected string       `json:"expected"`
	Actual   string       `json:"actual"`
}

type Coverage struct {
	Registered int            `json:"registered_authorized_sources"`
	Received   int            `json:"received_sources"`
	Missing    int            `json:"missing_sources"`
	Rate       *float64       `json:"rate"`
	Sources    []SourceResult `json:"sources"`
}

type Report struct {
	Schema         string             `json:"schema"`
	CorpusID       string             `json:"corpus_id"`
	CorpusVersion  string             `json:"corpus_version"`
	LabelsVersion  string             `json:"labels_version"`
	ProductVersion string             `json:"product_version"`
	RuleVersion    string             `json:"rule_version"`
	RuleDigest     string             `json:"rule_digest"`
	CorpusDigest   string             `json:"corpus_digest"`
	LabelsDigest   string             `json:"labels_digest"`
	DataClass      string             `json:"data_class"`
	Owner          string             `json:"corpus_owner"`
	Reviewer       string             `json:"labels_reviewer"`
	License        string             `json:"license"`
	AsOf           time.Time          `json:"as_of"`
	Thresholds     Thresholds         `json:"thresholds"`
	Classes        []ClassScore       `json:"classes"`
	Total          Score              `json:"micro_total"`
	Summary        AssetSummary       `json:"asset_summary"`
	Coverage       Coverage           `json:"source_coverage"`
	Assets         []AssetResult      `json:"assets"`
	Submissions    []SubmissionResult `json:"submissions"`
	MetadataChecks int                `json:"metadata_checks"`
	MetadataErrors int                `json:"metadata_mismatches"`
	SupportClaim   SupportClaim       `json:"support_claim"`
	Failures       []string           `json:"failures"`
	Passed         bool               `json:"passed"`
}

// Evaluate runs the real authorized runtime normalization and asset projection
// for every submission, retaining the accepted observation identities across
// the corpus. Labels are joined only after projection.
func Evaluate(corpusData, labelsData []byte, thresholds Thresholds) (Report, error) {
	if err := thresholds.validate(); err != nil {
		return Report{}, err
	}
	c, policy, l, err := readCorpus(corpusData, labelsData)
	if err != nil {
		return Report{}, err
	}
	corpusDigest, err := evidence.HashJSON(corpusData)
	if err != nil {
		return Report{}, err
	}
	labelsDigest, err := evidence.HashJSON(labelsData)
	if err != nil {
		return Report{}, err
	}
	r := Report{
		Schema: ReportSchema, CorpusID: c.ID, CorpusVersion: c.Version, LabelsVersion: l.Version,
		ProductVersion: buildinfo.Version, RuleVersion: assetgraph.ClassificationRuleVersion, RuleDigest: assetgraph.ClassificationRuleDigest(),
		CorpusDigest: corpusDigest, LabelsDigest: labelsDigest, DataClass: policy.DataClass,
		Owner: c.Owner, Reviewer: l.Reviewer, License: c.License, AsOf: c.AsOf.UTC(), Thresholds: thresholds,
		Failures: []string{},
	}
	if r.RuleVersion == "" || !evidence.IsHash(r.RuleDigest) {
		return Report{}, fmt.Errorf("asset classification rule identity unavailable")
	}
	predictions := make(map[assetKey]prediction)
	registered := make(map[string]ingest.Scope, len(policy.Sources))
	for _, source := range policy.Sources {
		registered[source.ID] = source.Scope
	}
	byID := make(map[string]sourceAssetKey)
	bySource := make(map[sourceAssetKey]string)
	observations := make(map[string]string)
	received := make(map[string]bool)
	expected := make(map[string]string, len(l.Submissions))
	for _, label := range l.Submissions {
		expected[label.ID] = label.Expectation
	}
	for _, s := range c.Submissions {
		projected, status := project(policy, s, c.AsOf, observations)
		r.Submissions = append(r.Submissions, SubmissionResult{s.ID, s.SourceID, expected[s.ID], status, len(projected)})
		if status != "accepted" {
			continue
		}
		received[s.SourceID] = true
		for _, asset := range projected {
			key := assetKey{s.ID, asset.NativeID}
			if existing, ok := predictions[key]; ok {
				existing.result.Actual = "invalid"
				existing.result.Reason = "duplicate_prediction"
				predictions[key] = existing
				r.Failures = append(r.Failures, "duplicate_asset_prediction")
				continue
			}
			if asset.SourceID != s.SourceID || asset.Scope != registered[s.SourceID] ||
				asset.TenantID != policy.TenantID || asset.Region != policy.Region {
				r.Failures = append(r.Failures, "prediction_source_mismatch")
			}
			if !validAssetEvidence(asset, c.AsOf) {
				r.Failures = append(r.Failures, "invalid_asset_lineage")
			}
			identity := sourceAssetKey{asset.SourceID, asset.NativeID, asset.Scope}
			seenIdentity, seenID := byID[asset.AssetID]
			seenAssetID, seenSource := bySource[identity]
			if !evidence.IsHash(asset.AssetID) || seenID && seenIdentity != identity || seenSource && seenAssetID != asset.AssetID {
				r.Failures = append(r.Failures, "asset_identity_mismatch")
			}
			byID[asset.AssetID], bySource[identity] = identity, asset.AssetID
			actual := asset.Classification
			if !isClass(actual) && actual != "unknown" && actual != "conflicting" {
				actual = "invalid"
				r.Failures = append(r.Failures, "invalid_asset_prediction")
			}
			version := "unknown"
			if asset.Version != "" {
				version = "known"
			}
			predictions[key] = prediction{
				result: AssetResult{SubmissionID: s.ID, NativeID: asset.NativeID, AssetID: asset.AssetID,
					SourceID: asset.SourceID, Scope: &asset.Scope, SourceRunID: asset.SourceRunID,
					ObservationID: asset.ObservationID, ObservedAt: asset.ObservedAt, ReceivedAt: asset.ReceivedAt,
					Kind: asset.Kind, Actual: actual, Reason: asset.Reason},
				metadata: metadataLabel{asset.OwnerStatus, version, asset.Lifecycle},
			}
		}
	}
	for _, label := range l.Assets {
		observed, exists := predictions[label.assetKey]
		if !exists {
			observed.result = AssetResult{SubmissionID: label.SubmissionID, NativeID: label.NativeID, Actual: "missing"}
			observed.metadata = metadataLabel{"missing", "missing", "missing"}
		}
		observed.result.Expected = label.Expectation
		observed.result.Metadata = metadataChecks(label.Metadata, observed.metadata)
		r.Assets = append(r.Assets, observed.result)
		delete(predictions, label.assetKey)
	}
	for _, asset := range predictions {
		r.Assets = append(r.Assets, asset.result)
	}
	slices.SortFunc(r.Assets, func(a, b AssetResult) int {
		if comparison := cmp.Compare(a.SubmissionID, b.SubmissionID); comparison != 0 {
			return comparison
		}
		return cmp.Compare(a.NativeID, b.NativeID)
	})
	r.Coverage = sourceCoverage(policy, l.Sources, received)
	r.Classes, r.Total, r.Summary = summarize(r.Assets)
	r.SupportClaim = classificationSupport(r.Assets)
	r.checkGate()
	return r, nil
}

// A quality result must cite the actual normalized observation and its run,
// preserving the source's observation clock and the evaluator's fixed receipt.
func validAssetEvidence(asset assetgraph.Asset, asOf time.Time) bool {
	return evidence.IsHash(asset.SourceRunID) && evidence.IsHash(asset.ObservationID) &&
		!asset.ObservedAt.IsZero() && asset.ReceivedAt.Equal(asOf) && !asset.ObservedAt.After(asset.ReceivedAt)
}

func metadataChecks(expected, actual metadataLabel) []MetadataResult {
	var results []MetadataResult
	for _, check := range []MetadataResult{
		{"owner_status", expected.OwnerStatus, actual.OwnerStatus},
		{"version_availability", expected.Version, actual.Version},
		{"lifecycle", expected.Lifecycle, actual.Lifecycle},
	} {
		if check.Expected != "" {
			results = append(results, check)
		}
	}
	return results
}

func project(policy ingest.Policy, s submission, asOf time.Time, observations map[string]string) ([]assetgraph.Asset, string) {
	route, err := policy.AuthorizeRuntime(s.SourceID, policy.Region)
	if err != nil {
		return nil, failureCode(err)
	}
	batch, err := ingest.NormalizeRuntime(route, s.Document, asOf)
	if err != nil {
		return nil, failureCode(err)
	}
	projected, err := assetgraph.ProjectBatch(batch)
	if err != nil {
		return nil, "projection_failed"
	}
	// Register only complete accepted batches. As in live intake, an existing
	// source/revision observation identity cannot acquire changed facts. A
	// rejected batch contributes neither projections nor new identities.
	fingerprints := make([]string, len(batch.Observations))
	for i, obs := range batch.Observations {
		fingerprints[i], err = ingest.ObservationContentDigest(obs)
		if err != nil {
			return nil, "projection_failed"
		}
		if prior, exists := observations[obs.ID]; exists && prior != fingerprints[i] {
			return nil, "observation_conflict"
		}
	}
	for i, obs := range batch.Observations {
		observations[obs.ID] = fingerprints[i]
	}
	return projected, "accepted"
}

func failureCode(err error) string {
	var failure *ingest.Failure
	if errors.As(err, &failure) {
		return failure.Code
	}
	return "normalization_failed"
}

func sourceCoverage(policy ingest.Policy, labels []sourceLabel, received map[string]bool) Coverage {
	expected := make(map[string]string, len(labels))
	for _, s := range labels {
		expected[s.SourceID] = s.Expectation
	}
	c := Coverage{Registered: len(policy.Sources)}
	for _, source := range policy.Sources {
		state := "missing"
		if received[source.ID] {
			state = "received"
			c.Received++
		} else {
			c.Missing++
		}
		c.Sources = append(c.Sources, SourceResult{source.ID, source.Scope, expected[source.ID], state})
	}
	c.Rate = rate(c.Received, c.Registered)
	return c
}

func (r *Report) checkGate() {
	for _, asset := range r.Assets {
		for _, check := range asset.Metadata {
			r.MetadataChecks++
			if check.Expected != check.Actual {
				r.MetadataErrors++
			}
		}
	}
	if r.MetadataErrors != 0 {
		r.Failures = append(r.Failures, "metadata_evidence_expectation")
	}
	for _, s := range r.Submissions {
		if s.Actual != s.Expected || s.Actual != "accepted" && s.Projected != 0 {
			r.Failures = append(r.Failures, "submission_expectation:"+s.ID)
		}
	}
	for _, s := range r.Coverage.Sources {
		if s.Actual != s.Expected {
			r.Failures = append(r.Failures, "source_coverage_expectation:"+s.SourceID)
		}
	}
	for _, score := range r.Classes {
		if score.Precision == nil || *score.Precision < r.Thresholds.MinPrecision {
			r.Failures = append(r.Failures, fmt.Sprintf("precision_below_threshold:%s", score.Class))
		}
		if score.Recall == nil || *score.Recall < r.Thresholds.MinRecall {
			r.Failures = append(r.Failures, fmt.Sprintf("recall_below_threshold:%s", score.Class))
		}
	}
	if r.Summary.KnownAbstentions > r.Thresholds.MaxKnownAbstentions {
		r.Failures = append(r.Failures, "known_abstentions_above_threshold")
	}
	if r.Summary.MatchedUnknown != r.Summary.ExpectedUnknown || r.Summary.MatchedConflicting != r.Summary.ExpectedConflicting ||
		r.Summary.UnsafeConcrete != 0 {
		r.Failures = append(r.Failures, "insufficient_evidence_expectation")
	}
	if r.Summary.Missing != 0 || r.Summary.Unexpected != 0 {
		r.Failures = append(r.Failures, "asset_label_coverage_mismatch")
	}
	if r.Coverage.Rate == nil || *r.Coverage.Rate < r.Thresholds.MinSourceCoverage {
		r.Failures = append(r.Failures, "source_coverage_below_threshold")
	}
	slices.Sort(r.Failures)
	r.Failures = slices.Compact(r.Failures)
	r.Passed = len(r.Failures) == 0
}
