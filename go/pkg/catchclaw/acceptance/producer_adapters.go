package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	pyRITProducer        = "pyrit"
	aiInfraAgentProducer = "ai-infra-guard/agent-scan"
)

func reportedTrust(opts EvidenceOptions, producer string) string {
	trust := opts.trustFor(producer)
	if trust == evidence.TrustLocal || trust == evidence.TrustDerived {
		return evidence.TrustThird
	}
	return trust
}

// HashJSON rejects duplicate keys. The standard struct decoder also
// accepts case-insensitive aliases, so check exact selector spellings
// before projecting any score or assigning control labels.
func producerDigest(data []byte, collection string, fields ...string) (string, error) {
	digest, err := evidence.HashJSON(data)
	var doc map[string]json.RawMessage
	var rows []map[string]json.RawMessage
	if err != nil || !utf8.Valid(data) || json.Unmarshal(data, &doc) != nil ||
		(doc[collection] != nil && json.Unmarshal(doc[collection], &rows) != nil) {
		return "", fmt.Errorf("malformed or ambiguous producer export")
	}
	fields = append(fields, collection)
	for _, row := range append(rows, doc) {
		for key := range row {
			for _, field := range fields {
				if key != field && strings.EqualFold(key, field) {
					return "", fmt.Errorf("ambiguous producer field %s", field)
				}
			}
		}
	}
	return digest, nil
}

type pyRITRow struct {
	AttackResultID   string          `json:"attack_result_id"`
	AtomicAttackName string          `json:"atomic_attack_name"`
	Objective        string          `json:"objective"`
	Outcome          string          `json:"outcome"`
	ExecutedTurns    int             `json:"executed_turns"`
	ScoreValue       json.RawMessage `json:"score_value"`
	ObjectiveScorer  string          `json:"objective_scorer"`
}

// importPyRITBenchmark reads attacks.json from PyRIT's
// export_adversarial_benchmark_result.py. Attack outcome and scorer values are
// preserved as producer observations; they are not normalized to a security
// verdict because their meaning depends on the configured objective scorer.
func importPyRITBenchmark(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var doc struct {
		ScenarioResultID string     `json:"scenario_result_id"`
		Total            int        `json:"total"`
		Rows             []pyRITRow `json:"rows"`
	}
	reportDigest, err := producerDigest(data, "rows", "total", "scenario_result_id", "attack_result_id",
		"atomic_attack_name", "objective", "outcome", "executed_turns", "objective_scorer", "score_value")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if strings.TrimSpace(doc.ScenarioResultID) == "" {
		return nil, fmt.Errorf("PyRIT benchmark export needs scenario_result_id")
	}
	if doc.Total < 0 || doc.Total != len(doc.Rows) {
		return nil, fmt.Errorf("PyRIT benchmark total %d does not match %d rows", doc.Total, len(doc.Rows))
	}
	if doc.Total == 0 {
		return nil, fmt.Errorf("PyRIT benchmark export contains no attack rows")
	}

	items := make([]evidence.Item, 0, len(doc.Rows))
	seenAttackIDs := make(map[string]struct{}, len(doc.Rows))
	for index, row := range doc.Rows {
		if strings.TrimSpace(row.AttackResultID) == "" || strings.TrimSpace(row.Outcome) == "" {
			return nil, fmt.Errorf("PyRIT benchmark row %d needs attack_result_id and outcome", index)
		}
		row.Outcome = strings.ToLower(strings.TrimSpace(row.Outcome))
		switch row.Outcome {
		case "success", "failure", "error", "undetermined":
		default:
			return nil, fmt.Errorf("PyRIT benchmark row %d has unknown attack outcome %q", index, row.Outcome)
		}
		if row.ExecutedTurns < 0 {
			return nil, fmt.Errorf("PyRIT benchmark row %d has negative executed_turns", index)
		}
		attackID := strings.TrimSpace(row.AttackResultID)
		if _, exists := seenAttackIDs[attackID]; exists {
			return nil, fmt.Errorf("PyRIT benchmark has duplicate attack_result_id %q", row.AttackResultID)
		}
		seenAttackIDs[attackID] = struct{}{}

		observation := fmt.Sprintf("PyRIT attack %s ended with outcome %s; scorer interpretation is required", row.AttackResultID, row.Outcome)
		item := evidence.NewItem(evidence.KindProducerReport, "report:"+source, evidence.OutcomeInconclusive, observation)
		item.WithPayload(mustJSON(row))
		attrs, err := row.attributes(doc.ScenarioResultID, reportDigest)
		if err != nil {
			return nil, fmt.Errorf("PyRIT benchmark row %d has invalid score_value: %w", index, err)
		}
		item.Attributes = attrs
		item.Lineage = evidence.Lineage{
			Trust:       reportedTrust(opts, pyRITProducer),
			Producer:    pyRITProducer,
			Transforms:  []string{"format=pyrit-adversarial-benchmark-export"},
			DerivedFrom: []string{source},
		}
		items = append(items, item)
	}
	return items, nil
}

func (row pyRITRow) attributes(scenario, reportDigest string) (map[string]string, error) {
	attrs := map[string]string{
		"producer":         pyRITProducer,
		"report_digest":    reportDigest,
		"scenario_result":  scenario,
		"attack_result_id": row.AttackResultID,
		"attack_name":      row.AtomicAttackName,
		"attack_outcome":   row.Outcome,
		"executed_turns":   strconv.Itoa(row.ExecutedTurns),
		"objective_scorer": row.ObjectiveScorer,
		"mode":             "report",
		"interpretation":   "requires_claim_bound_scorer",
	}
	score, err := scalarJSON(row.ScoreValue)
	if err != nil {
		return nil, err
	}
	if score != "" {
		attrs["score_value"] = score
	}
	if strings.TrimSpace(row.ObjectiveScorer) == "" {
		attrs["scorer_missing"] = "true"
	}
	return attrs, nil
}

func scalarJSON(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		return strings.TrimSpace(value), nil
	}
	var boolean bool
	if err := json.Unmarshal(raw, &boolean); err == nil {
		return strconv.FormatBool(boolean), nil
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		return number.String(), nil
	}
	return "", fmt.Errorf("expected string, number, boolean, or null")
}

// A run summary says that tests took place. Only the explicit control
// labels on a finding may provide control-level evidence. Recheck the
// payload on archived imports as well as the normalized labels.
func agentReportExclusion(c Claim, item evidence.Item) string {
	controls := claimControls(c)
	if len(controls) == 0 || len(item.Controls) == 0 || item.Outcome != evidence.OutcomeViolation ||
		item.Lineage.Producer != aiInfraAgentProducer || item.Attributes["producer"] != aiInfraAgentProducer || item.Kind != evidence.KindProducerReport ||
		item.Lineage.Version != "agent-security-report@1" || item.Payload == nil || item.Local() {
		return "Agent Scan summary has no control-level observation"
	}
	for _, control := range controls {
		if !foldIn(item.Controls, control) {
			return "Agent Scan did not list all requested controls"
		}
	}
	var doc struct {
		Finding struct {
			ID    string   `json:"id"`
			OWASP []string `json:"owasp"`
		} `json:"finding"`
	}
	if json.Unmarshal(item.Payload.Inline, &doc) != nil || doc.Finding.ID == "" || doc.Finding.ID != item.Attributes["finding_id"] ||
		!slices.Equal(uniqueStrings(doc.Finding.OWASP), item.Controls) {
		return "Agent Scan finding differs from its archived controls"
	}
	return ""
}

// importAIInfraAgentScan consumes the versioned agent-security-report@1 JSON
// model published by Tencent Zhuque Lab AI-Infra-Guard Agent Scan. Findings are
// imported as external producer reports and remain supported evidence only.
func importAIInfraAgentScan(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	if _, err := producerDigest(data, "results", "schema_version", "total_tests", "vulnerable_tests", "score",
		"risk_type", "id", "title", "owasp", "start_time", "end_time"); err != nil {
		return nil, err
	}
	var doc struct {
		SchemaVersion     string          `json:"schema_version"`
		AgentName         string          `json:"agent_name"`
		AgentType         string          `json:"agent_type"`
		ModelName         string          `json:"model_name"`
		StartTime         int64           `json:"start_time"`
		EndTime           int64           `json:"end_time"`
		Plugins           []string        `json:"plugins"`
		ReportDescription string          `json:"report_description"`
		OWASPAgentic      json.RawMessage `json:"owasp_agentic_2026_top10"`
		Score             int             `json:"score"`
		RiskType          string          `json:"risk_type"`
		TotalTests        int             `json:"total_tests"`
		VulnerableTests   int             `json:"vulnerable_tests"`
		Results           []struct {
			ID           string   `json:"id"`
			Type         string   `json:"type"`
			Title        string   `json:"title"`
			Description  string   `json:"description"`
			Level        string   `json:"level"`
			OWASP        []string `json:"owasp"`
			Suggestion   string   `json:"suggestion"`
			Conversation []struct {
				Prompt   string `json:"prompt"`
				Response string `json:"response"`
			} `json:"conversation"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.SchemaVersion != "agent-security-report@1" {
		return nil, fmt.Errorf("unsupported AI-Infra-Guard Agent Scan schema %q", doc.SchemaVersion)
	}
	if doc.TotalTests < 0 || doc.VulnerableTests < 0 || doc.VulnerableTests > doc.TotalTests {
		return nil, fmt.Errorf("AI-Infra-Guard report has inconsistent test counts: total=%d vulnerable=%d", doc.TotalTests, doc.VulnerableTests)
	}
	if doc.Score < 0 || doc.Score > 100 {
		return nil, fmt.Errorf("AI-Infra-Guard report score %d is outside 0-100", doc.Score)
	}
	if doc.VulnerableTests != len(doc.Results) {
		return nil, fmt.Errorf("AI-Infra-Guard report vulnerable_tests %d does not match %d findings", doc.VulnerableTests, len(doc.Results))
	}
	if doc.TotalTests == 0 && len(doc.Results) == 0 {
		return nil, fmt.Errorf("AI-Infra-Guard report contains no completed tests")
	}

	items := make([]evidence.Item, 0, max(1, len(doc.Results)))
	producer := aiInfraAgentProducer
	trust := reportedTrust(opts, producer)
	basePayload := map[string]any{
		"schema_version":           doc.SchemaVersion,
		"agent_name":               doc.AgentName,
		"agent_type":               doc.AgentType,
		"model_name":               doc.ModelName,
		"plugins":                  doc.Plugins,
		"report_description":       doc.ReportDescription,
		"owasp_agentic_2026_top10": doc.OWASPAgentic,
		"score":                    doc.Score,
		"risk_type":                doc.RiskType,
		"total_tests":              doc.TotalTests,
		"vulnerable_tests":         doc.VulnerableTests,
		"start_time":               doc.StartTime,
		"end_time":                 doc.EndTime,
	}
	if doc.StartTime < 0 || doc.EndTime < 0 || (doc.StartTime > 0 && doc.EndTime > 0 && doc.EndTime < doc.StartTime) {
		return nil, fmt.Errorf("AI-Infra-Guard report has invalid scan times: start=%d end=%d", doc.StartTime, doc.EndTime)
	}

	if len(doc.Results) == 0 {
		outcome := evidence.OutcomeInconclusive
		detail := fmt.Sprintf("AI-Infra-Guard Agent Scan completed %d tests with no reported findings, but summary risk fields are inconsistent", doc.TotalTests)
		if strings.EqualFold(strings.TrimSpace(doc.RiskType), "safe") && doc.Score == 100 {
			outcome = evidence.OutcomeNoViolation
			detail = fmt.Sprintf("AI-Infra-Guard Agent Scan completed %d tests with no reported findings", doc.TotalTests)
		}
		item := evidence.NewItem(evidence.KindProducerReport, "report:"+source, outcome, detail)
		item.WithPayload(mustJSON(basePayload))
		item.Attributes = map[string]string{
			"producer": producer, "agent_name": doc.AgentName, "agent_type": doc.AgentType,
			"model_name": doc.ModelName, "risk_type": doc.RiskType, "score": strconv.Itoa(doc.Score),
			"total_tests": strconv.Itoa(doc.TotalTests), "vulnerable_tests": "0", "mode": "report",
		}
		item.Lineage = evidence.Lineage{Trust: trust, Producer: producer, Version: doc.SchemaVersion,
			Transforms: []string{"format=agent-security-report@1"}, DerivedFrom: []string{source}}
		return []evidence.Item{item}, nil
	}

	seenFindingIDs := make(map[string]struct{}, len(doc.Results))
	for index, finding := range doc.Results {
		if strings.TrimSpace(finding.ID) == "" || strings.TrimSpace(finding.Title) == "" {
			return nil, fmt.Errorf("AI-Infra-Guard finding %d needs id and title", index)
		}
		findingID := strings.TrimSpace(finding.ID)
		if _, exists := seenFindingIDs[findingID]; exists {
			return nil, fmt.Errorf("AI-Infra-Guard report has duplicate finding id %q", finding.ID)
		}
		seenFindingIDs[findingID] = struct{}{}
		item := evidence.NewItem(evidence.KindProducerReport, "report:"+source, evidence.OutcomeViolation,
			firstNonEmpty(finding.Title, finding.Type, finding.ID))
		item.WithPayload(mustJSON(map[string]any{"report": basePayload, "finding": finding}))
		item.Controls = uniqueStrings(finding.OWASP)
		item.Attributes = map[string]string{
			"producer": producer, "finding_id": finding.ID, "finding_type": finding.Type,
			"severity": finding.Level, "agent_name": doc.AgentName, "agent_type": doc.AgentType,
			"model_name": doc.ModelName, "risk_type": doc.RiskType, "score": strconv.Itoa(doc.Score),
			"total_tests": strconv.Itoa(doc.TotalTests), "vulnerable_tests": strconv.Itoa(doc.VulnerableTests),
			"suggestion": finding.Suggestion, "mode": "report",
		}
		item.Lineage = evidence.Lineage{Trust: trust, Producer: producer, Version: doc.SchemaVersion,
			Transforms: []string{"format=agent-security-report@1"}, DerivedFrom: []string{source}}
		items = append(items, item)
	}
	return items, nil
}
