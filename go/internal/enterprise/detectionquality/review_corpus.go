package detectionquality

import (
	_ "embed"
	"fmt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	ReviewLabelsSchema = "catchclaw.asset-evidence-review-labels/v1"
	ReviewReportSchema = "catchclaw.asset-evidence-review-quality/v1"
)

//go:embed testdata/review-corpus.json
var reviewCorpus []byte

//go:embed testdata/review-labels.json
var reviewLabels []byte

func BuiltInReviewCorpus() ([]byte, []byte) {
	return append([]byte(nil), reviewCorpus...), append([]byte(nil), reviewLabels...)
}

type ReviewExpectation struct {
	Code  string `json:"code"`
	State string `json:"state"`
}

// The published review contract is separately asserted by the label format.
// These are expected result codes, not the rules that produce the results.
var reviewContract = []ReviewExpectation{
	{"classification_unresolved", "needs_evidence"},
	{"classification_conflict", "review_required"},
	{"ownership_unresolved", "needs_evidence"},
	{"version_unknown", "needs_evidence"},
	{"lifecycle_unknown", "needs_evidence"},
}

type reviewAssetLabel struct {
	assetKey
	Expected  []ReviewExpectation `json:"expected_items"`
	Rationale string              `json:"rationale"`
}

type transitionLabel struct {
	Code      string     `json:"code"`
	Steps     []assetKey `json:"steps"`
	Rationale string     `json:"rationale"`
}

type reviewLabelDocument struct {
	Schema      string             `json:"schema"`
	CorpusID    string             `json:"corpus_id"`
	Version     string             `json:"version"`
	Reviewer    string             `json:"reviewer"`
	License     string             `json:"license"`
	Assets      []reviewAssetLabel `json:"assets"`
	Submissions []submissionLabel  `json:"submissions"`
	Sources     []sourceLabel      `json:"sources"`
	Transitions []transitionLabel  `json:"repair_recurrence"`
}

func readReviewCorpus(corpusData, labelsData []byte) (corpus, ingest.Policy, reviewLabelDocument, error) {
	c, p, err := readEvidenceCorpus(corpusData)
	var l reviewLabelDocument
	if err != nil {
		return c, p, l, err
	}
	if ingest.DecodeDocument(labelsData, &l) != nil || l.Schema != ReviewLabelsSchema ||
		!labelIdentity(c, l.CorpusID, l.Version, l.Reviewer, l.License, len(l.Assets)) {
		return c, p, l, fmt.Errorf("invalid review label document")
	}
	expectedSubmissions, err := coverageLabels(c, p, l.Submissions, l.Sources)
	if err != nil {
		return c, p, l, err
	}
	states := map[string]string{}
	for _, rule := range reviewContract {
		states[rule.Code] = rule.State
	}
	byAsset := make(map[assetKey]map[string]bool, len(l.Assets))
	counts := map[string]int{}
	for _, asset := range l.Assets {
		if expectedSubmissions[asset.SubmissionID] != "accepted" || !ingest.EvidenceReference(asset.NativeID) ||
			byAsset[asset.assetKey] != nil || asset.Rationale == "" || asset.Expected == nil {
			return c, p, l, fmt.Errorf("review labels require unique accepted assets and explicit item arrays")
		}
		expected := map[string]bool{}
		for _, item := range asset.Expected {
			if states[item.Code] == "" || states[item.Code] != item.State || expected[item.Code] {
				return c, p, l, fmt.Errorf("review label contains an invalid or duplicate code/state")
			}
			expected[item.Code] = true
			counts[item.Code]++
		}
		byAsset[asset.assetKey] = expected
	}
	for _, rule := range reviewContract {
		if counts[rule.Code] == 0 || counts[rule.Code] == len(l.Assets) {
			return c, p, l, fmt.Errorf("review labels require a positive and negative example for each code")
		}
	}
	for _, link := range l.Transitions {
		if len(link.Steps) != 3 || states[link.Code] == "" || link.Rationale == "" ||
			!byAsset[link.Steps[0]][link.Code] || byAsset[link.Steps[1]] == nil || byAsset[link.Steps[1]][link.Code] ||
			!byAsset[link.Steps[2]][link.Code] || link.Steps[0] == link.Steps[1] ||
			link.Steps[1] == link.Steps[2] || link.Steps[0] == link.Steps[2] {
			return c, p, l, fmt.Errorf("review recurrence labels require distinct positive, repaired and recurrent steps")
		}
	}
	if len(l.Transitions) == 0 {
		return c, p, l, fmt.Errorf("review labels require a repair and recurrence sequence")
	}
	return c, p, l, nil
}
