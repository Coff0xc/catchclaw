// Package detectionquality evaluates synthetic, independently labeled asset
// evidence through the same authorized classification path as the product.
package detectionquality

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

const (
	CorpusSchema = "catchclaw.asset-quality-corpus/v1"
	LabelsSchema = "catchclaw.asset-quality-labels/v1"
	ReportSchema = "catchclaw.asset-quality-report/v1"
)

//go:embed testdata/corpus.json
var embeddedCorpus []byte

//go:embed testdata/labels.json
var embeddedLabels []byte

// BuiltInCorpus returns detached copies of the openly licensed benchmark.
func BuiltInCorpus() ([]byte, []byte) {
	return append([]byte(nil), embeddedCorpus...), append([]byte(nil), embeddedLabels...)
}

type corpus struct {
	Schema      string          `json:"schema"`
	ID          string          `json:"corpus_id"`
	Version     string          `json:"version"`
	Owner       string          `json:"owner"`
	License     string          `json:"license"`
	AsOf        time.Time       `json:"as_of"`
	Policy      json.RawMessage `json:"policy"`
	Submissions []submission    `json:"submissions"`
}

type submission struct {
	ID       string          `json:"submission_id"`
	SourceID string          `json:"source_id"`
	Document json.RawMessage `json:"document"`
}

type labels struct {
	Schema      string            `json:"schema"`
	CorpusID    string            `json:"corpus_id"`
	Version     string            `json:"version"`
	Reviewer    string            `json:"reviewer"`
	License     string            `json:"license"`
	Assets      []assetLabel      `json:"assets"`
	Submissions []submissionLabel `json:"submissions"`
	Sources     []sourceLabel     `json:"sources"`
}

type assetKey struct {
	SubmissionID string `json:"submission_id"`
	NativeID     string `json:"native_id"`
}

type assetLabel struct {
	assetKey
	Expectation string        `json:"expected"`
	Rationale   string        `json:"rationale"`
	Metadata    metadataLabel `json:"metadata,omitempty"`
}

type metadataLabel struct {
	OwnerStatus string `json:"owner_status,omitempty"`
	Version     string `json:"version_availability,omitempty"`
	Lifecycle   string `json:"lifecycle,omitempty"`
}

type submissionLabel struct {
	ID          string `json:"submission_id"`
	Expectation string `json:"expected"`
	Rationale   string `json:"rationale"`
}

type sourceLabel struct {
	SourceID    string `json:"source_id"`
	Expectation string `json:"expected"`
	Rationale   string `json:"rationale"`
}

var classes = []string{"ai", "non_ai", "supporting"}

func isClass(value string) bool {
	for _, class := range classes {
		if value == class {
			return true
		}
	}
	return false
}

func (m metadataLabel) valid() bool {
	return (m.OwnerStatus == "" || m.OwnerStatus == "unknown" || m.OwnerStatus == "reported" ||
		m.OwnerStatus == "active" || m.OwnerStatus == "departed") &&
		(m.Version == "" || m.Version == "known" || m.Version == "unknown") &&
		(m.Lifecycle == "" || m.Lifecycle == "active" || m.Lifecycle == "retired" || m.Lifecycle == "unknown")
}

func readCorpus(corpusData, labelsData []byte) (corpus, ingest.Policy, labels, error) {
	c, p, err := readEvidenceCorpus(corpusData)
	var l labels
	if err != nil {
		return c, p, l, err
	}
	if ingest.DecodeDocument(labelsData, &l) != nil {
		return c, p, l, fmt.Errorf("invalid quality corpus or labels JSON")
	}
	if l.Schema != LabelsSchema || !labelIdentity(c, l.CorpusID, l.Version, l.Reviewer, l.License, len(l.Assets)) {
		return c, p, l, fmt.Errorf("quality documents require matching corpus ID, versions, owner, distinct label reviewer, MIT license and a fixed clock")
	}
	expectedSubmissions, err := coverageLabels(c, p, l.Submissions, l.Sources)
	if err != nil {
		return c, p, l, err
	}
	expectedAssets := map[assetKey]bool{}
	counts := map[string]int{}
	for _, a := range l.Assets {
		if expectedSubmissions[a.SubmissionID] != "accepted" || !ingest.EvidenceReference(a.NativeID) ||
			expectedAssets[a.assetKey] || a.Rationale == "" || !a.Metadata.valid() ||
			!isClass(a.Expectation) && a.Expectation != "unknown" && a.Expectation != "conflicting" {
			return c, p, l, fmt.Errorf("asset labels require a unique accepted submission and native identity with an independent classification")
		}
		expectedAssets[a.assetKey] = true
		counts[a.Expectation]++
	}
	for _, class := range classes {
		if counts[class] == 0 {
			return c, p, l, fmt.Errorf("quality labels need positive and negative classifications for each supported class")
		}
	}
	if counts["unknown"] == 0 || counts["conflicting"] == 0 {
		return c, p, l, fmt.Errorf("quality labels require explicit unknown and conflict cases")
	}
	return c, p, l, nil
}

func readEvidenceCorpus(data []byte) (corpus, ingest.Policy, error) {
	var c corpus
	var p ingest.Policy
	if ingest.DecodeDocument(data, &c) != nil {
		return c, p, fmt.Errorf("invalid quality corpus JSON")
	}
	if c.Schema != CorpusSchema || !ingest.EvidenceReference(c.ID) || !ingest.EvidenceReference(c.Version) ||
		!ingest.EvidenceReference(c.Owner) || c.License != "MIT" || c.AsOf.IsZero() {
		return c, p, fmt.Errorf("quality corpus requires opaque identity, version, owner, MIT license and fixed clock")
	}
	var err error
	p, err = ingest.ParsePolicy(c.Policy)
	if err != nil || p.Purpose != ingest.RuntimePurpose || p.DataClass != "synthetic" {
		return c, p, fmt.Errorf("quality evaluation requires a synthetic runtime import policy")
	}
	if len(p.Sources) == 0 || len(p.Sources) > 128 || len(c.Submissions) == 0 || len(c.Submissions) > 512 {
		return c, p, fmt.Errorf("quality corpus size is invalid")
	}
	for _, s := range p.Sources {
		if _, err := p.AuthorizeRuntime(s.ID, p.Region); err != nil {
			return c, p, fmt.Errorf("quality source registration is not authorized")
		}
		if s.Schema != ingest.AssetInventorySchema && s.Schema != ingest.DirectorySchema {
			return c, p, fmt.Errorf("quality source registration is outside the asset classification contract")
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Submissions {
		if !ingest.EvidenceReference(s.ID) || !ingest.EvidenceReference(s.SourceID) || seen[s.ID] {
			return c, p, fmt.Errorf("quality submissions require unique opaque IDs")
		}
		seen[s.ID] = true
	}
	return c, p, nil
}

func labelIdentity(c corpus, id, version, reviewer, license string, count int) bool {
	return id == c.ID && ingest.EvidenceReference(version) && ingest.EvidenceReference(reviewer) &&
		reviewer != c.Owner && license == "MIT" && count > 0 && count <= 8192
}

func coverageLabels(c corpus, p ingest.Policy, submissionLabels []submissionLabel, sourceLabels []sourceLabel) (map[string]string, error) {
	if len(submissionLabels) != len(c.Submissions) || len(sourceLabels) != len(p.Sources) {
		return nil, fmt.Errorf("quality label coverage is invalid")
	}
	submissions := map[string]bool{}
	for _, s := range c.Submissions {
		submissions[s.ID] = true
	}
	expectedSubmissions := map[string]string{}
	for _, s := range submissionLabels {
		if !submissions[s.ID] || expectedSubmissions[s.ID] != "" || !ingest.EvidenceReference(s.Expectation) || s.Rationale == "" {
			return nil, fmt.Errorf("submission labels require a unique known submission and rationale")
		}
		expectedSubmissions[s.ID] = s.Expectation
	}
	sources := map[string]bool{}
	for _, s := range p.Sources {
		sources[s.ID] = true
	}
	expectedSources := map[string]bool{}
	for _, s := range sourceLabels {
		if !sources[s.SourceID] || expectedSources[s.SourceID] || (s.Expectation != "received" && s.Expectation != "missing") || s.Rationale == "" {
			return nil, fmt.Errorf("source labels require a unique registered source and coverage expectation")
		}
		expectedSources[s.SourceID] = true
	}
	return expectedSubmissions, nil
}
