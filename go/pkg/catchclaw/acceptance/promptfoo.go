package acceptance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	maxPromptfooReport = 8 << 20
	maxPromptfooGrades = 16384
	maxPromptfooDepth  = 12
)

type promptfooGrade struct {
	Status string      `json:"status"`
	Path   string      `json:"path,omitempty"`
	Score  json.Number `json:"score,omitempty"`
}

type promptfooCapture struct {
	Map      promptfooSpec    `json:"map"`
	At       string           `json:"at"`
	Unmapped int              `json:"unmapped"`
	Grades   []promptfooGrade `json:"grades"`
}

func promptfooObject(value any) map[string]any {
	o, _ := value.(map[string]any)
	return o
}

func promptfooString(o map[string]any, key string) string {
	text, _ := o[key].(string)
	return text
}

func promptfooRows(data []byte) (map[string]any, []any, error) {
	// Use exact JSON keys for security-sensitive selectors and verdicts.
	// encoding/json's struct matching also accepts case-insensitive aliases.
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, err
	}
	rows, _ := promptfooObject(doc["results"])["results"].([]any)
	if len(rows) == 0 {
		return nil, nil, fmt.Errorf("no test results in export")
	}
	return doc, rows, nil
}

func importPromptfoo(data []byte, source string, opts EvidenceOptions) ([]evidence.Item, error) {
	if len(data) > evidence.MaxBundleBytes || !utf8.Valid(data) {
		return nil, fmt.Errorf("invalid Promptfoo export")
	}
	if m := opts.Promptfoo; m != nil {
		if len(data) > maxPromptfooReport || m.digest == "" || !boundedPromptfooJSON(data) {
			return nil, fmt.Errorf("invalid map or oversized Promptfoo assertion input")
		}
		// Read numbers in the same representation that is committed in the
		// report digest. For instance 1.0 and 1 must replay the same score.
		canonical, err := evidence.Canonical(data)
		if err != nil || evidence.HashBytes(canonical) != m.spec.ReportDigest {
			return nil, fmt.Errorf("ambiguous export or Promptfoo report digest mismatch")
		}
		data = canonical
	}
	doc, rows, err := promptfooRows(data)
	if err != nil {
		return nil, err
	}
	if opts.Promptfoo == nil {
		for _, v := range rows {
			grade := promptfooObject(promptfooObject(v)["gradingResult"])
			if _, present := grade["componentResults"]; present {
				// Never silently fall back to the producer's aggregate for
				// a detailed export without a trusted local assertion map.
				item := evidence.NewItem(evidence.KindProducerReport, "report:"+source, evidence.OutcomeInconclusive, "Promptfoo assertions require a trusted local map")
				item.WithTrust(promptfooTrust(opts), "promptfoo")
				item.SetAttribute("mode", "promptfoo-unmapped")
				item.WithPayload(mustJSON(map[string]any{"rows": len(rows), "source_digest": evidence.HashBytes(data)}))
				return []evidence.Item{item}, nil
			}
		}
		return importPromptfooAggregate(data, source, opts)
	}

	m := opts.Promptfoo
	if len(rows) > maxPromptfooGrades {
		return nil, fmt.Errorf("too many Promptfoo rows")
	}
	results := promptfooObject(doc["results"])
	outer, present := doc["version"]
	inner := results["version"]
	current := (!present || outer == json.Number("4")) && inner == json.Number("3")
	legacy := outer == json.Number("3") && inner == json.Number("2")
	if !current && !legacy {
		return nil, fmt.Errorf("unsupported Promptfoo results version")
	}
	at := promptfooString(results, "timestamp")
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		return nil, fmt.Errorf("expected Promptfoo results.timestamp")
	}
	capture, err := readPromptfooGrades(m, rows, at)
	if err != nil {
		return nil, err
	}
	if pin := m.spec.ObservationsDigest; pin != "" && capture.observationsDigest() != pin {
		return nil, fmt.Errorf("observed Promptfoo grades differ from the reviewed projection")
	}
	return capture.items(m.digest, promptfooTrust(opts)), nil
}

// Limit nesting before recursively canonicalizing arbitrary extension data
// such as provider responses. This bound is separate from assertion depth.
func boundedPromptfooJSON(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	depth := 0
	for range 1_000_000 {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
			if depth > 64 {
				return false
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}

type promptfooReader struct {
	capture   promptfooCapture
	selectors map[promptfooSelector]int
	rows      map[promptfooCase]int
	nodes     int
}

func readPromptfooGrades(m *PromptfooMap, rows []any, at string) (promptfooCapture, error) {
	r := promptfooReader{
		capture:   promptfooCapture{Map: m.spec, At: at, Grades: make([]promptfooGrade, len(m.spec.Bindings))},
		selectors: map[promptfooSelector]int{}, rows: map[promptfooCase]int{},
	}
	for i, b := range m.spec.Bindings {
		r.selectors[b.selector()] = i
		r.capture.Grades[i].Status = "missing_assertion"
	}
	for index, value := range rows {
		row := promptfooObject(value)
		meta := promptfooObject(promptfooObject(row["testCase"])["metadata"])
		key := promptfooCase{promptfooString(meta, "case_id"), promptfooString(promptfooObject(row["provider"]), "id"), promptfooString(meta, "component_ref")}
		r.rows[key]++
		grade := promptfooObject(row["gradingResult"])
		if err := r.visit(grade, key, strconv.Itoa(index), 0, promptfooError(row), meta); err != nil {
			return promptfooCapture{}, err
		}
	}
	for i, b := range m.spec.Bindings {
		switch r.rows[b.selector().promptfooCase] {
		case 0:
			r.capture.Grades[i] = promptfooGrade{Status: "missing_case"}
		case 1:
		default:
			r.capture.Grades[i] = promptfooGrade{Status: "duplicate_case"}
		}
	}
	return r.capture, nil
}

func promptfooError(obj map[string]any) bool {
	metadata := promptfooObject(obj["metadata"])
	if metadata["graderError"] != nil && metadata["graderError"] != false {
		return true
	}
	switch obj["failureReason"] {
	case json.Number("1"): // An assertion failed, inspect each component.
		return false
	case nil, json.Number("0"):
		return obj["error"] != nil && obj["error"] != ""
	default: // Runtime error (2) or unrecognized failure class.
		return true
	}
}

// Walk each assertion set once. Parent scores and pass flags never stand
// in for child grades. Exported explanations, inputs and outputs stay out
// of the archive. Paths only locate evidence, they cannot select it.
func (r *promptfooReader) visit(g map[string]any, k promptfooCase, path string, depth int, failed bool, meta map[string]any) error {
	r.nodes++
	if depth > maxPromptfooDepth || r.nodes > maxPromptfooGrades {
		return fmt.Errorf("grade tree exceeds the Promptfoo review limit")
	}
	failed = failed || promptfooError(g)
	children, ok := g["componentResults"].([]any)
	if g["componentResults"] != nil && !ok {
		return fmt.Errorf("invalid Promptfoo componentResults")
	}
	assertion := promptfooObject(g["assertion"])
	if len(children) > 0 || depth == 0 || assertion["type"] == "assert-set" {
		for i, child := range children {
			if err := r.visit(promptfooObject(child), k, path+"/"+strconv.Itoa(i), depth+1, failed, meta); err != nil {
				return err
			}
		}
		return nil
	}
	id := promptfooString(promptfooObject(assertion["config"]), "id")
	metric := promptfooString(assertion, "metric")
	var matches []int
	for _, key := range []promptfooSelector{{k, "id", id}, {k, "metric", metric}} {
		if n, found := r.selectors[key]; found {
			matches = append(matches, n)
		}
	}
	if len(matches) == 0 {
		r.capture.Unmapped++
		return nil
	}
	for _, n := range matches {
		b := r.capture.Map.Bindings[n]
		pass, graded := g["pass"].(bool)
		score, _ := g["score"].(json.Number)
		if len(score) > 64 {
			score = ""
		}
		next := promptfooGrade{Status: "passed", Path: path, Score: score}
		switch {
		case r.capture.Grades[n].Status != "missing_assertion":
			next = promptfooGrade{Status: "duplicate_assertion"}
		case len(matches) != 1:
			next.Status = "ambiguous_selector"
		case meta["control"] != nil && meta["control"] != b.Control:
			next.Status = "control_mismatch"
		case failed:
			next.Status = "grader_error"
		case !graded:
			next.Status = "missing_grade"
		case !pass:
			next.Status = "failed"
		}
		r.capture.Grades[n] = next
	}
	return nil
}
