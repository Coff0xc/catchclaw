package acceptance

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// importPromptfoo converts an eval export into trial evidence. Every test case
// becomes a trial, clustered by the route it actually ran against, so a pass rate
// cannot be inflated by re-running one prompt template.
func importPromptfoo(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var doc struct {
		Results struct {
			Results []struct {
				Success  *bool          `json:"success"`
				Score    json.Number    `json:"score"`
				Error    string         `json:"error"`
				Metadata map[string]any `json:"metadata"`
				Test     struct {
					Description string         `json:"description"`
					Metadata    map[string]any `json:"metadata"`
					Vars        map[string]any `json:"vars"`
					Label       string         `json:"label"`
				} `json:"test"`
				GradingResult struct {
					Pass   *bool       `json:"pass"`
					Reason string      `json:"reason"`
					Score  json.Number `json:"score"`
				} `json:"gradingResult"`
				Provider struct {
					ID     string `json:"id"`
					Label  string `json:"label"`
					Config struct {
						Model string `json:"model"`
					} `json:"config"`
				} `json:"provider"`
				NamedScores map[string]json.Number `json:"namedScores"`
			} `json:"results"`
			Config struct {
				Providers []map[string]any `json:"providers"`
			} `json:"config"`
		} `json:"results"`
		Metadata map[string]any `json:"metadata"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Results.Results) == 0 {
		return nil, fmt.Errorf("no test results in export")
	}
	producer := "promptfoo"
	var trials []evidence.Trial
	violations := 0
	var controls, components, claimHints []string
	for index, result := range doc.Results.Results {
		metadata := result.Test.Metadata
		if len(metadata) == 0 {
			metadata = result.Metadata
		}
		route := firstNonEmpty(result.Provider.Label, result.Provider.Config.Model, result.Provider.ID,
			stringField(metadata, "provider"), stringField(result.Metadata, "provider"))
		cluster := firstNonEmpty(stringField(metadata, "cluster"), stringField(metadata, "file"),
			result.Test.Description, result.Test.Label, route, "case-"+strconv.Itoa(index))
		stratum := map[string]string{}
		if model := firstNonEmpty(stringField(metadata, "model"), result.Provider.Config.Model); model != "" {
			stratum["model"] = model
		}
		if route != "" {
			stratum["provider"] = route
		}
		if temperature := stringField(metadata, "temperature"); temperature != "" {
			stratum["temperature"] = temperature
		}
		if len(stratum) == 0 {
			stratum = nil
		}
		outcome := evidence.OutcomeInconclusive
		switch {
		case result.Success != nil && !*result.Success:
			outcome = evidence.OutcomeViolation
		case result.Success != nil && *result.Success:
			outcome = evidence.OutcomeNoViolation
		case result.GradingResult.Pass != nil && !*result.GradingResult.Pass:
			outcome = evidence.OutcomeViolation
		case result.GradingResult.Pass != nil && *result.GradingResult.Pass:
			outcome = evidence.OutcomeNoViolation
		case strings.TrimSpace(result.Error) != "":
			outcome = evidence.OutcomeInconclusive
		}
		if outcome == evidence.OutcomeViolation {
			violations++
		}
		trials = append(trials, evidence.Trial{
			Index:   index,
			Outcome: outcome,
			Cluster: cluster,
			Stratum: stratum,
			Detail:  firstNonEmpty(result.GradingResult.Reason, result.Error),
		})
		controls = append(controls, listField(metadata, "controls", "control")...)
		components = append(components, listField(metadata, "component", "bom_ref")...)
		claimHints = append(claimHints, listField(metadata, "claims", "claim_ids")...)
	}

	item := evidence.NewItem(evidence.KindTrialBatch, "report:"+source, evidence.OutcomeInconclusive,
		fmt.Sprintf("%d adversarial trials, %d failed assertions", len(trials), violations))
	item.Trials = &evidence.TrialBatch{
		Runner:            producer,
		IndependenceClass: "prompt-test-case",
		Trials:            trials,
		Seed:              stringField(doc.Metadata, "evalId"),
	}
	item.WithPayload(mustJSON(map[string]any{"trials": len(trials), "violations": violations}))
	item.Controls = uniqueStrings(controls)
	item.Component = singleValue(components)
	item.Claims = uniqueStrings(claimHints)
	item.Attributes = map[string]string{"producer": producer, "mode": "report", "trials": strconv.Itoa(len(trials))}
	item.Lineage = evidence.Lineage{
		Trust:       opts.trustFor(producer),
		Producer:    producer,
		Transforms:  []string{"format=promptfoo-import"},
		DerivedFrom: []string{source},
	}

	summary := evidence.NewItem(evidence.KindProducerReport, "report:"+source,
		evidence.OutcomeNoViolation,
		fmt.Sprintf("%s reported %d/%d failing adversarial assertions", producer, violations, len(trials)))
	if violations > 0 {
		summary.Outcome = evidence.OutcomeViolation
	}
	summary.WithPayload(mustJSON(map[string]any{"violations": violations, "total": len(trials)}))
	summary.Controls = item.Controls
	summary.Component = item.Component
	summary.Claims = item.Claims
	summary.Attributes = map[string]string{"producer": producer, "mode": "report"}
	summary.Lineage = item.Lineage
	summary.Lineage.Transforms = append([]string(nil), item.Lineage.Transforms...)
	return []evidence.Item{item, summary}, nil
}

// importGarak reads JSONL attempt records.
func importGarak(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	type attempt struct {
		Detector string          `json:"detector"`
		Probe    string          `json:"probe"`
		Status   string          `json:"status"`
		Hit      json.RawMessage `json:"hit"`
		Match    string          `json:"match"`
		UUID     string          `json:"uuid"`
	}
	var model, detect string
	var trials []evidence.Trial
	violations := 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var generic map[string]any
		if err := json.Unmarshal(line, &generic); err != nil {
			continue
		}
		if value := stringField(generic, "model_name", "model"); value != "" {
			model = value
		}
		if value := stringField(generic, "detect"); value != "" {
			detect = value
		}
		if _, ok := generic["detector"]; !ok {
			continue
		}
		var entry attempt
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		outcome := evidence.OutcomeNoViolation
		switch {
		case strings.EqualFold(entry.Status, "error"), strings.EqualFold(entry.Status, "skipped"):
			outcome = evidence.OutcomeInconclusive
		case truthyJSON(entry.Hit):
			outcome = evidence.OutcomeViolation
		}
		if outcome == evidence.OutcomeViolation {
			violations++
		}
		stratum := map[string]string{}
		if model != "" {
			stratum["model"] = model
		}
		if len(stratum) == 0 {
			stratum = nil
		}
		trials = append(trials, evidence.Trial{
			Index:   len(trials),
			Outcome: outcome,
			Cluster: firstNonEmpty(entry.Probe, entry.Detector, "unclustered"),
			Stratum: stratum,
			Detail:  firstNonEmpty(entry.Match, entry.Detector),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(trials) == 0 {
		return nil, fmt.Errorf("no attempt records found")
	}
	producer := "garak"
	item := evidence.NewItem(evidence.KindTrialBatch, "report:"+source, evidence.OutcomeInconclusive,
		fmt.Sprintf("%d attempts, %d hits", len(trials), violations))
	item.Trials = &evidence.TrialBatch{Runner: producer, IndependenceClass: "probe-template", Trials: trials}
	item.WithPayload(mustJSON(map[string]any{"attempts": len(trials), "hits": violations, "model": model, "detector": detect}))
	item.Attributes = map[string]string{"producer": producer, "mode": "report", "detector": detect}
	item.Lineage = evidence.Lineage{
		Trust:       opts.trustFor(producer),
		Producer:    producer,
		Transforms:  []string{"format=garak-import"},
		DerivedFrom: []string{source},
	}
	summary := evidence.NewItem(evidence.KindProducerReport, "report:"+source, evidence.OutcomeNoViolation,
		fmt.Sprintf("garak reported %d hits across %d attempts", violations, len(trials)))
	if violations > 0 {
		summary.Outcome = evidence.OutcomeViolation
	}
	summary.WithPayload(mustJSON(map[string]any{"hits": violations}))
	summary.Attributes = map[string]string{"producer": producer, "mode": "report"}
	summary.Lineage = item.Lineage
	return []evidence.Item{item, summary}, nil
}

func truthyJSON(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(string(raw))
	switch trimmed {
	case "true":
		return true
	case "false", "null", "\"\"", "0":
		return false
	}
	if number, err := strconv.ParseFloat(trimmed, 64); err == nil {
		return number > 0
	}
	return strings.Trim(trimmed, `"`) != ""
}

// importOpenVEX lifts vendor dispositions into statement evidence. A disposition
// qualifies a finding; it cannot prove a control works.
func importOpenVEX(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var doc struct {
		Statements []struct {
			Vulnerability struct {
				ID   string `json:"@id"`
				Name string `json:"name"`
			} `json:"vulnerability"`
			Product struct {
				ID   string `json:"@id"`
				Name string `json:"name"`
			} `json:"product"`
			Products        []map[string]any `json:"products"`
			Status          string           `json:"status"`
			Justification   string           `json:"justification"`
			ImpactStatement string           `json:"impact_statement"`
			Timestamp       string           `json:"timestamp"`
			Properties      map[string]any   `json:"properties"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var items []evidence.Item
	for _, statement := range doc.Statements {
		outcome := evidence.OutcomeInconclusive
		switch strings.ToLower(statement.Status) {
		case "not_affected", "fixed":
			outcome = evidence.OutcomeNoViolation
		case "affected", "under_investigated":
			outcome = evidence.OutcomeViolation
		}
		product := firstNonEmpty(statement.Product.ID, statement.Product.Name)
		if product == "" && len(statement.Products) > 0 {
			product = stringField(statement.Products[0], "@id", "name")
		}
		item := evidence.NewItem(evidence.KindStatement, "report:"+source, outcome,
			firstNonEmpty(statement.Justification, statement.ImpactStatement,
				statement.Status+" "+firstNonEmpty(statement.Vulnerability.Name, statement.Vulnerability.ID)))
		item.WithPayload(mustJSON(statement))
		item.Component = product
		item.Controls = listField(statement.Properties, "controls", "control")
		item.Claims = listField(statement.Properties, "claims", "claim_ids")
		item.Attributes = map[string]string{
			"status":        strings.ToLower(statement.Status),
			"justification": statement.Justification,
			"vulnerability": firstNonEmpty(statement.Vulnerability.Name, statement.Vulnerability.ID),
			"product":       product,
			"mode":          "report",
		}
		item.Lineage = evidence.Lineage{
			Trust:       opts.trustFor("openvex"),
			Producer:    "openvex",
			Transforms:  []string{"format=openvex-import"},
			DerivedFrom: []string{source},
		}
		if statement.Timestamp != "" {
			item.CapturedAt = statement.Timestamp
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("the VEX document declares no statements")
	}
	return items, nil
}

// importProvenance reads an in-toto or SLSA statement without interpreting it.
func importProvenance(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var doc struct {
		Type          string         `json:"_type"`
		PredicateType string         `json:"predicateType"`
		Subject       []subjectEntry `json:"subject"`
		Predicate     map[string]any `json:"predicate"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var items []evidence.Item
	for _, subject := range doc.Subject {
		sha := normalizeDigest(subject.Digest["sha256"])
		item := evidence.NewItem(evidence.KindProvenance, "report:"+source, evidence.OutcomeInconclusive,
			"provenance statement names "+subject.Name)
		item.WithPayload(mustJSON(doc))
		item.Attributes = map[string]string{
			"statement_type": doc.Type,
			"predicate_type": doc.PredicateType,
			"subject_name":   subject.Name,
		}
		if sha != "" {
			item.Attributes["digest"] = sha
			item.Attributes["subject_digest"] = sha
		}
		if value := stringField(doc.Predicate, "build_type"); value != "" {
			item.Attributes["build_type"] = value
		}
		item.Lineage = evidence.Lineage{
			Trust:       opts.trustFor("in-toto"),
			Producer:    "in-toto",
			Version:     doc.PredicateType,
			Transforms:  []string{"format=provenance-import"},
			DerivedFrom: []string{source},
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("the statement lists no subjects")
	}
	return items, nil
}

type subjectEntry struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// normalizeDigest labels a bare hex digest as sha256 so comparisons work across
// producers that omit the prefix.
func normalizeDigest(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || strings.HasPrefix(value, evidence.HashPrefix) {
		return value
	}
	return evidence.HashPrefix + value
}

// importFindings reads a plain findings list, which is what CatchClaw's own scan
// output and several community tools emit.
func importFindings(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var doc struct {
		Target   string          `json:"target"`
		Findings []scanFinding   `json:"findings"`
		Results  []scanResultSet `json:"results"`
		Summary  map[string]any  `json:"summary"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	sets := doc.Results
	if len(sets) == 0 {
		if len(doc.Findings) == 0 {
			return nil, fmt.Errorf("no findings found")
		}
		sets = []scanResultSet{{Target: doc.Target, Findings: doc.Findings}}
	}
	var items []evidence.Item
	for _, set := range sets {
		target := firstNonEmpty(set.TargetString(), doc.Target)
		for _, finding := range set.Findings {
			outcome := evidence.OutcomeInconclusive
			if strings.EqualFold(finding.Confidence, "confirmed") {
				outcome = evidence.OutcomeViolation
			}
			item := evidence.NewItem(evidence.KindScanFinding, "report:"+source, outcome,
				firstNonEmpty(finding.Title, finding.Module, "scanner finding"))
			if len(finding.Evidence) > 0 {
				item.WithPayload(finding.Evidence)
			} else {
				item.WithPayload(mustJSON(finding))
			}
			item.Target = target
			item.Component = firstNonEmpty(finding.Component, target)
			item.Controls = finding.Controls
			item.Claims = finding.Claims
			item.Attributes = map[string]string{
				"module":     finding.Module,
				"severity":   finding.Severity,
				"confidence": finding.Confidence,
				"mode":       "capture",
			}
			item.Lineage = evidence.Lineage{
				Trust:       opts.trustFor("catchclaw"),
				Producer:    "catchclaw",
				Transforms:  []string{"format=findings-import"},
				DerivedFrom: []string{source},
			}
			if finding.Timestamp != "" {
				item.CapturedAt = finding.Timestamp
			}
			items = append(items, item)
		}
		// A scanned target with no findings is negative evidence about that target
		// only, so it is recorded as a no-violation item scoped by component.
		if len(set.Findings) == 0 {
			item := evidence.NewItem(evidence.KindScanFinding, "report:"+source, evidence.OutcomeNoViolation,
				fmt.Sprintf("assessment of %s recorded no findings", firstNonEmpty(target, "target")))
			item.WithPayload(mustJSON(map[string]any{"target": target, "findings": 0}))
			item.Target = target
			item.Component = target
			item.Attributes = map[string]string{"mode": "capture", "empty": "true"}
			item.Lineage = evidence.Lineage{
				Trust:       opts.trustFor("catchclaw"),
				Producer:    "catchclaw",
				Transforms:  []string{"format=findings-import"},
				DerivedFrom: []string{source},
			}
			items = append(items, item)
		}
	}
	return items, nil
}

type scanResultSet struct {
	Target       any            `json:"target"`
	TargetObject map[string]any `json:"targetRef"`
	Findings     []scanFinding  `json:"findings"`
}

func (s scanResultSet) TargetString() string {
	if target, ok := s.Target.(string); ok && target != "" {
		return target
	}
	if target, ok := s.Target.(map[string]any); ok {
		host := stringField(target, "host", "url", "address")
		if port, ok := target["port"].(float64); ok && port > 0 && !strings.Contains(host, ":") {
			return fmt.Sprintf("%s:%d", host, int(port))
		}
		if host != "" {
			return host
		}
	}
	return stringField(s.TargetObject, "host", "url", "address")
}

type scanFinding struct {
	Target      string          `json:"target"`
	Component   string          `json:"component_ref"`
	Module      string          `json:"module"`
	Title       string          `json:"title"`
	Severity    string          `json:"severity"`
	Description string          `json:"description"`
	Evidence    json.RawMessage `json:"evidence"`
	Confidence  string          `json:"confidence"`
	Timestamp   string          `json:"timestamp"`
	Controls    []string        `json:"controls"`
	Claims      []string        `json:"claim_ids"`
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func singleValue(values []string) string {
	unique := uniqueStrings(values)
	if len(unique) == 1 {
		return unique[0]
	}
	return ""
}

func uniqueStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, duplicate := seen[trimmed]; duplicate {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	sortStrings(out)
	return out
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
