package acceptance

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// EvidenceOptions controls how imported producer material is trusted.
type EvidenceOptions struct {
	// Promptfoo is a local, plan-bound assertion map. It must never come
	// from the producer report or a bundle being imported.
	Promptfoo *PromptfooMap
	// TrustFor maps a producer name onto a trust level. A nil map falls back to
	// DefaultTrust.
	TrustFor map[string]string
	// DefaultTrust is used for producers that are not declared in the overlay.
	DefaultTrust string
}

func (o EvidenceOptions) trustFor(producer string) string {
	if value, ok := o.TrustFor[strings.ToLower(strings.TrimSpace(producer))]; ok && value != "" {
		return value
	}
	if o.DefaultTrust != "" {
		return o.DefaultTrust
	}
	return evidence.DefaultTrust
}

// LoadEvidencePaths imports producer reports from files or directories.
func LoadEvidencePaths(paths []string, opts EvidenceOptions) (*evidence.Bundle, []string, error) {
	bundle := evidence.NewBundle("imported")
	var notes []string
	for _, path := range paths {
		expanded, err := expandEvidencePaths(path)
		if err != nil {
			return nil, nil, err
		}
		for _, file := range expanded {
			added, imported, err := ImportEvidenceFile(file, opts)
			if err != nil {
				return nil, nil, err
			}
			for index := range added {
				if err := added[index].MaterializePayload(filepath.Dir(file)); err != nil {
					return nil, nil, fmt.Errorf("%s: materialize evidence payload: %w", file, err)
				}
			}
			count, err := bundle.Add(added...)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			notes = append(notes, fmt.Sprintf("%s: %s, %d item(s)", filepath.Base(file), imported, count))
		}
	}
	if opts.Promptfoo != nil {
		if err := checkPromptfooArchive(bundle.Items, opts.Promptfoo, nil); err != nil {
			return nil, nil, err
		}
		// A validated map has one manifest and one item per binding, all
		// with the same capture time. Use it for a pure mapped run so the
		// bundle digest survives replay. Mixed imports retain import time.
		if len(bundle.Items) == len(opts.Promptfoo.spec.Bindings)+1 {
			bundle.CreatedAt = bundle.Items[0].CapturedAt
		}
	}
	return bundle, notes, nil
}

func expandEvidencePaths(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	var files []string
	err = filepath.WalkDir(path, func(entry string, detail os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if detail.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(entry)) {
		case ".json", ".jsonl", ".sarif", ".ndjson":
			files = append(files, entry)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

// ImportEvidenceFile detects the format of a producer report and converts it into
// evidence items.
func ImportEvidenceFile(path string, opts EvidenceOptions) ([]evidence.Item, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, evidence.MaxBundleBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(data) > evidence.MaxBundleBytes {
		return nil, "", fmt.Errorf("%s exceeds the %d-byte evidence import limit", path, evidence.MaxBundleBytes)
	}
	if detectEvidenceFormat(data) == "bundle" {
		// Parse once with the source directory pinned, then apply this importer's
		// trust policy instead of accepting trust labels from the bundle itself.
		bundle, bundleErr := evidence.ParseBundleAt(data, filepath.Dir(path))
		if bundleErr != nil {
			return nil, "bundle", fmt.Errorf("%s (bundle): %w", path, bundleErr)
		}
		if err := applyBundleTrust(bundle, opts); err != nil {
			return nil, "bundle", fmt.Errorf("%s (bundle): %w", path, err)
		}
		return bundle.Items, "bundle", nil
	}
	return ImportEvidenceBytes(filepath.Base(path), data, opts)
}

// ImportEvidenceBytes classifies producer material that is already in memory and
// converts it into evidence items. Loadable from a store, an HTTP body or a
// directory walk without inventing a temporary file.
func ImportEvidenceBytes(name string, data []byte, opts EvidenceOptions) ([]evidence.Item, string, error) {
	format := detectEvidenceFormat(data)
	base := name
	var items []evidence.Item
	var err error
	switch format {
	case "sarif":
		items, err = importSARIF(data, base, opts)
	case "promptfoo":
		items, err = importPromptfoo(data, base, opts)
	case "garak":
		items, err = importGarak(data, base, opts)
	case "openvex":
		items, err = importOpenVEX(data, base, opts)
	case "provenance":
		items, err = importProvenance(data, base, opts)
	case "pyrit-benchmark":
		items, err = importPyRITBenchmark(data, base, opts)
	case "ai-infra-agent-scan":
		items, err = importAIInfraAgentScan(data, base, opts)
	case "findings":
		items, err = importFindings(data, base, opts)
	case "bundle":
		var bundle *evidence.Bundle
		bundle, err = evidence.ParseBundle(data)
		if err == nil {
			err = applyBundleTrust(bundle, opts)
			items = bundle.Items
		}
	case "bom":
		return nil, format, fmt.Errorf("%w: BOM is inventory input; use accept init --bom", ErrUnsupported)
	default:
		return nil, "", fmt.Errorf("%w: cannot identify the format of %s", ErrUnsupported, name)
	}
	if err != nil {
		return nil, format, fmt.Errorf("%s (%s): %w", name, format, err)
	}
	return items, format, nil
}

func applyBundleTrust(bundle *evidence.Bundle, opts EvidenceOptions) error {
	if hasPromptfooArchive(bundle.Items) {
		if opts.Promptfoo == nil || opts.Promptfoo.spec.ObservationsDigest == "" {
			return fmt.Errorf("reimporting Promptfoo assertions requires the trusted local map with an observations_digest")
		}
		if err := checkPromptfooArchive(bundle.Items, opts.Promptfoo, nil); err != nil {
			return err
		}
	}
	for index := range bundle.Items {
		item := &bundle.Items[index]
		trust := opts.trustFor(item.Lineage.Producer)
		if trust == evidence.TrustLocal || trust == evidence.TrustDerived {
			// Bundle labels and item hashes are self-asserted. Without a verified
			// bundle signature, importing them cannot establish local capture.
			trust = evidence.TrustThird
		}
		item.Lineage.Trust = trust
		if err := item.Seal(bundle.BaseDir()); err != nil {
			return fmt.Errorf("re-seal item %s after applying import trust: %w", item.ID, err)
		}
	}
	return bundle.Validate()
}

func detectEvidenceFormat(data []byte) string {
	var probe map[string]any
	if err := json.Unmarshal(data, &probe); err != nil {
		if looksJSONL(data) {
			return "garak"
		}
		return ""
	}
	if _, ok := probe["bomFormat"]; ok {
		return "bom"
	}
	if _, ok := probe["schema"]; ok {
		if text, _ := probe["schema"].(string); strings.HasPrefix(text, "catchclaw.evidence-bundle") {
			return "bundle"
		}
	}
	if version, _ := probe["schema_version"].(string); strings.HasPrefix(version, "agent-security-report@") {
		return "ai-infra-agent-scan"
	}
	if _, hasScenario := probe["scenario_result_id"]; hasScenario {
		if _, hasRows := probe["rows"]; hasRows {
			if _, hasTotal := probe["total"]; hasTotal {
				return "pyrit-benchmark"
			}
		}
	}
	if _, ok := probe["runs"]; ok {
		if version, _ := probe["version"].(string); strings.HasPrefix(version, "2.1") {
			return "sarif"
		}
	}
	if _, ok := probe["results"]; ok {
		if nested, ok := probe["results"].(map[string]any); ok {
			if _, has := nested["results"]; has {
				return "promptfoo"
			}
		}
		if rows, ok := probe["results"].([]any); ok {
			for _, row := range rows {
				if record, ok := row.(map[string]any); ok {
					if _, has := record["findings"]; has {
						return "findings"
					}
				}
			}
		}
	}
	if context, _ := probe["@context"].(string); strings.Contains(context, "openvex") {
		return "openvex"
	}
	if kind, _ := probe["_type"].(string); strings.Contains(kind, "in-toto.io/Statement") {
		return "provenance"
	}
	if _, ok := probe["findings"]; ok {
		return "findings"
	}
	if _, ok := probe["items"]; ok {
		return "bundle"
	}
	return ""
}

func looksJSONL(data []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return false
	}
	decoded := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var probe map[string]any
		if err := json.Unmarshal([]byte(trimmed), &probe); err != nil {
			return false
		}
		decoded++
	}
	return decoded >= 2
}

func stringField(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			if text, isString := value.(string); isString && strings.TrimSpace(text) != "" {
				return strings.TrimSpace(text)
			}
		}
	}
	return ""
}

// listField returns the first key that carries a string or string-list value.
func listField(values map[string]any, keys ...string) []string {
	for _, key := range keys {
		raw, ok := values[key]
		if !ok {
			continue
		}
		switch typed := raw.(type) {
		case string:
			if out := splitList(typed); len(out) > 0 {
				return out
			}
		case []any:
			var out []string
			for _, element := range typed {
				if text, isString := element.(string); isString && strings.TrimSpace(text) != "" {
					out = append(out, text)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

func splitList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' '
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func importSARIF(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			AutomationDetails struct {
				ID string `json:"id"`
			} `json:"automationDetails"`
			Results []struct {
				RuleID              string                `json:"ruleId"`
				Level               string                `json:"level"`
				Message             struct{ Text string } `json:"message"`
				Locations           []sarifLocation       `json:"locations"`
				Properties          map[string]any        `json:"properties"`
				PartialFingerprints map[string]string     `json:"partialFingerprints"`
			} `json:"results"`
			ColumnKind string `json:"columnKind"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		return nil, err
	}
	var items []evidence.Item
	for _, run := range log.Runs {
		producer := firstNonEmpty(run.Tool.Driver.Name, "sarif-producer")
		ruleControls := map[string][]string{}
		for _, rule := range run.Tool.Driver.Rules {
			if controls := listField(rule.Properties, "controls", "control"); len(controls) > 0 {
				ruleControls[rule.ID] = controls
			}
		}
		for _, result := range run.Results {
			controls := listField(result.Properties, "controls", "control")
			if len(controls) == 0 {
				controls = ruleControls[result.RuleID]
			}
			item := evidence.NewItem(evidence.KindProducerReport, "report:"+source,
				evidence.OutcomeViolation, firstNonEmpty(result.Message.Text, result.RuleID, "producer finding"))
			item.WithPayload(mustJSON(map[string]any{
				"rule": result.RuleID, "level": result.Level, "message": result.Message.Text,
				"properties": result.Properties,
			}))
			item.Controls = controls
			item.Component = stringField(result.Properties, "component", "bom_ref")
			item.Claims = listField(result.Properties, "claims", "claim_ids")
			item.Attributes = map[string]string{
				"producer": producer,
				"rule":     result.RuleID,
				"level":    result.Level,
				"scope":    run.AutomationDetails.ID,
				"mode":     "report",
				"spec":     log.Version,
			}
			if uri := firstLocationURI(result.Locations); uri != "" {
				item.Target = uri
				item.Attributes["location"] = uri
			}
			if fingerprint := result.PartialFingerprints["catchclaw/primary"]; fingerprint != "" {
				item.Attributes["fingerprint"] = evidence.ShortHash(evidence.HashBytes([]byte(fingerprint)))
			}
			item.Lineage = evidence.Lineage{
				Trust:       opts.trustFor(producer),
				Producer:    producer,
				Version:     run.Tool.Driver.Version,
				Transforms:  []string{"format=sarif-import"},
				DerivedFrom: []string{source},
			}
			items = append(items, item)
		}
		if len(run.Results) == 0 {
			// A clean run is still information: it can support a claim, never verify
			// it, and it says nothing about controls the run did not cover.
			item := evidence.NewItem(evidence.KindProducerReport, "report:"+source,
				evidence.OutcomeNoViolation, producer+" completed with zero results")
			item.WithPayload(mustJSON(map[string]any{"results": 0, "scope": run.AutomationDetails.ID}))
			item.Component = stringField(map[string]any{"scope": run.AutomationDetails.ID}, "scope")
			item.Attributes = map[string]string{"producer": producer, "mode": "report", "empty": "true"}
			item.Lineage = evidence.Lineage{
				Trust:       opts.trustFor(producer),
				Producer:    producer,
				Version:     run.Tool.Driver.Version,
				Transforms:  []string{"format=sarif-import"},
				DerivedFrom: []string{source},
			}
			items = append(items, item)
		}
	}
	return items, nil
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

func firstLocationURI(locations []sarifLocation) string {
	for _, location := range locations {
		if uri := location.PhysicalLocation.ArtifactLocation.URI; uri != "" {
			return uri
		}
	}
	return ""
}

func mustJSON(value any) json.RawMessage {
	encoded, err := evidence.MarshalValue(value)
	if err != nil {
		return json.RawMessage(`{"error":"unencodable payload"}`)
	}
	return json.RawMessage(encoded)
}
