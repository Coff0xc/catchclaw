package report

import (
	"encoding/json"
	"os"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/baseline"
	"github.com/Coff0xc/catchclaw/go/internal/buildinfo"
	"github.com/Coff0xc/catchclaw/go/internal/core"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type SARIFReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name,omitempty"`
	ShortDescription SARIFMessage           `json:"shortDescription"`
	Properties       map[string]interface{} `json:"properties,omitempty"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID              string                 `json:"ruleId"`
	Level               string                 `json:"level"`
	Message             SARIFMessage           `json:"message"`
	Locations           []SARIFLocation        `json:"locations"`
	PartialFingerprints map[string]string      `json:"partialFingerprints,omitempty"`
	Properties          map[string]interface{} `json:"properties,omitempty"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// BuildSARIF converts scan results into a SARIF 2.1.0 document.
func BuildSARIF(results []*core.ScanResult) SARIFReport {
	type ruleAccumulator struct {
		rule     SARIFRule
		severity core.Severity
	}
	rules := make(map[string]*ruleAccumulator)
	sarifResults := make([]SARIFResult, 0)
	for _, result := range results {
		for _, finding := range result.Findings {
			ruleID := finding.Module
			if strings.TrimSpace(ruleID) == "" {
				ruleID = "catchclaw"
			}
			if existing, ok := rules[ruleID]; ok {
				if finding.Severity > existing.severity {
					existing.severity = finding.Severity
					existing.rule.Properties["security-severity"] = securityScore(finding.Severity)
				}
			} else {
				rules[ruleID] = &ruleAccumulator{
					severity: finding.Severity,
					rule: SARIFRule{
						ID:               ruleID,
						Name:             ruleID,
						ShortDescription: SARIFMessage{Text: finding.Title},
						Properties: map[string]interface{}{
							"tags":              []string{"security", "ai-infrastructure"},
							"security-severity": securityScore(finding.Severity),
						},
					},
				}
			}
			message := "[" + finding.Severity.String() + "][" + confidenceLabel(finding.Confidence) + "] " + finding.Title
			if finding.Description != "" {
				message += " — " + finding.Description
			}
			properties := map[string]interface{}{
				"target":     finding.Target,
				"module":     finding.Module,
				"severity":   strings.ToLower(finding.Severity.String()),
				"confidence": confidenceLabel(finding.Confidence),
			}
			if finding.Evidence != "" {
				properties["evidence"] = core.TruncateStr(finding.Evidence, 1000)
			}
			sarifResults = append(sarifResults, SARIFResult{
				RuleID:  ruleID,
				Level:   sarifLevel(finding.Severity),
				Message: SARIFMessage{Text: message},
				Locations: []SARIFLocation{{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: "catchclaw://" + finding.Target,
						},
					},
				}},
				PartialFingerprints: map[string]string{"catchclaw/v1": baseline.Fingerprint(finding)},
				Properties:          properties,
			})
		}
	}
	ruleList := make([]SARIFRule, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, rule.rule)
	}
	sort.Slice(ruleList, func(i, j int) bool { return ruleList[i].ID < ruleList[j].ID })
	sort.SliceStable(sarifResults, func(i, j int) bool {
		left := sarifResults[i].Properties["target"].(string)
		right := sarifResults[j].Properties["target"].(string)
		if left != right {
			return left < right
		}
		return sarifResults[i].RuleID < sarifResults[j].RuleID
	})
	return SARIFReport{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Tool: SARIFTool{Driver: SARIFDriver{
				Name:           "CatchClaw",
				Version:        buildinfo.Version,
				InformationURI: "https://github.com/Coff0xc/catchclaw",
				Rules:          ruleList,
			}},
			Results: sarifResults,
		}},
	}
}

func WriteSARIF(results []*core.ScanResult, path string) error {
	data, err := json.MarshalIndent(BuildSARIF(results), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func sarifLevel(severity core.Severity) string {
	switch severity {
	case core.Critical, core.High:
		return "error"
	case core.Medium:
		return "warning"
	default:
		return "note"
	}
}

func securityScore(severity core.Severity) string {
	switch severity {
	case core.Critical:
		return "9.5"
	case core.High:
		return "8.0"
	case core.Medium:
		return "5.5"
	case core.Low:
		return "3.0"
	default:
		return "1.0"
	}
}
