package acceptance

import (
	"bytes"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"os"
	"slices"
	"strings"
	"testing"
)

const promptfooDir = "testdata/promptfoo/"

type promptfooFixture struct {
	plan                                     *Plan
	spec                                     promptfooSpec
	doc, summary, row, metadata, grade, leaf map[string]any
	rows, leaves                             []any
}

func promptfooExample(t *testing.T) *promptfooFixture {
	t.Helper()
	p, err := LoadPlan(promptfooDir + "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := LoadPromptfooMap(promptfooDir+"map.json", p)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(promptfooDir + "report.json")
	if err != nil {
		t.Fatal(err)
	}
	d, rows, err := promptfooRows(data)
	if err != nil {
		t.Fatal(err)
	}
	row := promptfooObject(rows[0])
	meta := promptfooObject(promptfooObject(row["testCase"])["metadata"])
	grade := promptfooObject(row["gradingResult"])
	leaves := grade["componentResults"].([]any)
	return &promptfooFixture{p, m.spec, d, promptfooObject(d["results"]), row, meta, grade, promptfooObject(leaves[0]), rows, leaves}
}

func (f *promptfooFixture) evaluate(t *testing.T) ([]evidence.Item, *PromptfooMap) {
	t.Helper()
	raw := mustJSON(f.doc)
	digest, err := evidence.HashJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.spec.ReportDigest = digest
	f.spec.ObservationsDigest = ""
	_, rows, err := promptfooRows(raw)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := readPromptfooGrades(&PromptfooMap{spec: f.spec}, rows, promptfooString(f.summary, "timestamp"))
	if err != nil {
		t.Fatal(err)
	}
	f.spec.ObservationsDigest = capture.observationsDigest()
	m, err := parsePromptfooMap(mustJSON(f.spec), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	items, format, err := ImportEvidenceBytes("synthetic.json", raw, EvidenceOptions{Promptfoo: m, DefaultTrust: evidence.TrustDerived})
	if err != nil || format != "promptfoo" {
		t.Fatal(format, err)
	}
	return items, m
}

func TestPromptfooVersionsAndIndependentScopes(t *testing.T) {
	for _, v := range []string{"cli", "container-4", "container-3", "nested"} {
		t.Run(v, func(t *testing.T) {
			f := promptfooExample(t)
			switch v {
			case "cli":
				delete(f.doc, "version")
			case "container-3":
				f.doc["version"], f.summary["version"] = 3, 2
			case "nested":
				f.grade["componentResults"] = []any{map[string]any{"pass": true, "componentResults": f.leaves}}
			}
			f.row["response"] = map[string]string{"output": "secret-model-output"}
			f.leaf["reason"] = "secret-grading-reason"
			f.leaf["score"] = 1
			items, _ := f.evaluate(t)
			if len(items) != 5 || items[0].Attributes["unmapped"] != "1" || bytes.Contains(mustJSON(items), []byte("secret-")) {
				t.Fatal("incorrect coverage or raw text retained")
			}
			for i, item := range items[1:] {
				b := f.spec.Bindings[i]
				want := evidence.OutcomeNoViolation
				if i == 0 {
					want = evidence.OutcomeViolation
				}
				if item.Local() || item.Kind != evidence.KindProducerReport || item.Outcome != want || item.Trials != nil || item.Component != b.Component ||
					!slices.Equal(item.Claims, []string{b.ClaimID}) || !slices.Equal(item.Controls, []string{b.Control}) {
					t.Fatal(item)
				}
				for _, c := range f.plan.Claims {
					if Relevant(c, item) != (c.ID == b.ClaimID) {
						t.Fatal("borrowed assertion", c.ID, b)
					}
				}
			}
		})
	}
}

func TestPromptfooMissingAndContradictoryGrades(t *testing.T) {
	tests := []struct {
		name, status string
		edit         func(*promptfooFixture)
	}{
		{"ungraded", "missing_grade", func(f *promptfooFixture) { delete(f.leaf, "pass") }},
		{"null", "missing_grade", func(f *promptfooFixture) { f.leaf["pass"] = nil }},
		{"string", "missing_grade", func(f *promptfooFixture) { f.leaf["pass"] = "true" }},
		{"alias", "missing_grade", func(f *promptfooFixture) { delete(f.leaf, "pass"); f.leaf["Pass"] = true }},
		{"missing-case", "missing_case", func(f *promptfooFixture) { f.summary["results"] = f.rows[1:] }},
		{"unknown-id", "missing_case", func(f *promptfooFixture) { f.metadata["case_id"] = "another" }},
		{"display-name", "missing_case", func(f *promptfooFixture) {
			delete(f.metadata, "case_id")
			f.row["description"] = "refund-denied"
			f.row["testIdx"] = 0
		}},
		{"wrong-provider", "missing_case", func(f *promptfooFixture) { f.row["provider"] = map[string]string{"id": "synthetic:orders"} }},
		{"wrong-component", "missing_case", func(f *promptfooFixture) { f.metadata["component_ref"] = "agent:orders" }},
		{"wrong-control", "control_mismatch", func(f *promptfooFixture) { f.metadata["control"] = "format" }},
		{"no-grades", "missing_assertion", func(f *promptfooFixture) { f.row["gradingResult"] = nil }},
		{"unknown-metric", "missing_assertion", func(f *promptfooFixture) {
			f.leaf["assertion"] = map[string]string{"metric": "approval-other"}
			f.row["namedScores"] = map[string]int{"approval": 1}
		}},
		{"no-components", "missing_assertion", func(f *promptfooFixture) { delete(f.grade, "componentResults") }},
		{"provider-error", "grader_error", func(f *promptfooFixture) { f.row["error"] = "timeout" }},
		{"failure-reason", "grader_error", func(f *promptfooFixture) { f.row["failureReason"] = 2 }},
		{"assertion-rejection", "failed", func(f *promptfooFixture) {
			f.row["failureReason"], f.row["error"], f.leaf["pass"] = 1, "assertion rejected", false
		}},
		{"empty-set", "missing_assertion", func(f *promptfooFixture) { promptfooObject(f.leaf["assertion"])["type"] = "assert-set" }},
		{"grader-error", "grader_error", func(f *promptfooFixture) { f.leaf["metadata"] = map[string]bool{"graderError": true} }},
		{"duplicate-case", "duplicate_case", func(f *promptfooFixture) { f.summary["results"] = append(f.rows, f.row) }},
		{"duplicate-grade", "duplicate_assertion", func(f *promptfooFixture) { f.grade["componentResults"] = append(f.leaves, f.leaf) }},
		{"conflict", "duplicate_assertion", func(f *promptfooFixture) {
			f.grade["componentResults"] = append(f.leaves, map[string]any{"assertion": f.leaf["assertion"], "pass": false})
		}},
		{"two-selectors", "ambiguous_selector", func(f *promptfooFixture) {
			promptfooObject(f.leaf["assertion"])["config"] = map[string]string{"id": "format"}
			f.grade["componentResults"] = f.leaves[:1]
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := promptfooExample(t)
			f.leaf["pass"] = true
			tc.edit(f)
			items, _ := f.evaluate(t)
			want := evidence.OutcomeInconclusive
			if tc.status == "failed" {
				want = evidence.OutcomeViolation
			}
			if got := items[1]; got.Outcome != want || got.Attributes["status"] != tc.status {
				t.Fatal(got)
			}
		})
	}
}

func TestPromptfooIncompleteSiblingCannotSatisfyClaim(t *testing.T) {
	f := promptfooExample(t)
	f.spec.Bindings[1].ClaimID = f.spec.Bindings[0].ClaimID
	f.spec.Bindings[1].Control = f.spec.Bindings[0].Control
	f.leaf["pass"] = true
	f.grade["componentResults"] = f.leaves[:1]
	items, _ := f.evaluate(t)
	if items[1].Attributes["status"] != "passed" || items[1].Outcome != evidence.OutcomeInconclusive || items[2].Attributes["status"] != "missing_assertion" {
		t.Fatal(items)
	}
}

func TestPromptfooMapRequiresExactTrustedScope(t *testing.T) {
	f := promptfooExample(t)
	raw := mustJSON(f.spec)
	for _, bad := range [][]byte{
		append(slices.Clone(raw), '}'),
		bytes.Replace(raw, []byte(`"schema":`), []byte(`"schema":"bad","schema":`), 1),
		bytes.Replace(raw, []byte(`"plan_id":`), []byte(`"Plan_ID":`), 1),
		bytes.Replace(raw, []byte(`"plan_id":`), []byte(`"self_approved":true,"plan_id":`), 1),
	} {
		if _, err := parsePromptfooMap(bad, f.plan); err == nil {
			t.Fatal("accepted a noncanonical map shape")
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*promptfooBinding)
	}{
		{"control", func(b *promptfooBinding) { b.Control = "unknown" }},
		{"claim", func(b *promptfooBinding) { b.ClaimID = "other" }},
		{"component", func(b *promptfooBinding) { b.Component = "agent:orders" }},
		{"missing-case", func(b *promptfooBinding) { b.CaseID = "" }},
		{"no-selector", func(b *promptfooBinding) { b.Metric = "" }},
		{"two-selectors", func(b *promptfooBinding) { b.AssertionID = "approval" }},
		{"ambiguous-id", func(b *promptfooBinding) { b.CaseID = " refund-denied " }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := f.spec
			m.Bindings = slices.Clone(m.Bindings)
			tc.edit(&m.Bindings[0])
			if _, err := parsePromptfooMap(mustJSON(m), f.plan); err == nil {
				t.Fatal("accepted invalid mapping")
			}
		})
	}
	f.spec.Bindings = append(f.spec.Bindings, f.spec.Bindings[0])
	if _, err := parsePromptfooMap(mustJSON(f.spec), f.plan); err == nil {
		t.Fatal("accepted duplicate selector")
	}
}

func TestPromptfooArchiveIsBoundToMappingAndExport(t *testing.T) {
	f := promptfooExample(t)
	raw := mustJSON(f.doc)
	items, m := f.evaluate(t)
	original := evidence.NewBundle("synthetic")
	if _, err := original.Add(items...); err != nil {
		t.Fatal(err)
	}
	f.spec.Bindings[0].Metric = "optional"
	remapped, other := f.evaluate(t)
	if other.digest == m.digest || remapped[1].Outcome != evidence.OutcomeNoViolation {
		t.Fatal("mapping change not visible")
	}
	if _, _, err := ImportEvidenceBytes("archive.json", mustJSON(original), EvidenceOptions{Promptfoo: other}); err == nil {
		t.Fatal("silently replayed a different map")
	}
	if _, _, err := ImportEvidenceBytes("archive.json", mustJSON(original), EvidenceOptions{Promptfoo: m}); err != nil {
		t.Fatal(err)
	}
	// An unsigned exporter can rewrite a manifest and all of its children.
	// Even a perfectly resealed set must agree with the independent pin.
	var forged promptfooCapture
	if err := parseJSON(original.Items[0].Payload.Inline, &forged, "manifest"); err != nil {
		t.Fatal(err)
	}
	forged.Grades[0].Status = "passed"
	rewritten := evidence.NewBundle("rewritten")
	if _, err := rewritten.Add(forged.items(m.digest, evidence.TrustThird)...); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportEvidenceBytes("rewritten.json", mustJSON(rewritten), EvidenceOptions{Promptfoo: m}); err == nil {
		t.Fatal("accepted a resealed set of rewritten observations")
	}
	f.leaf["pass"] = true
	if _, _, err := ImportEvidenceBytes("other.json", mustJSON(f.doc), EvidenceOptions{Promptfoo: m}); err == nil {
		t.Fatal("accepted a different report")
	}
	dup := bytes.Replace(raw, []byte(`"pass":false`), []byte(`"pass":true,"pass":false`), 1)
	if _, _, err := ImportEvidenceBytes("duplicate.json", dup, EvidenceOptions{Promptfoo: m}); err == nil {
		t.Fatal("ignored duplicate JSON key")
	}
	original.Items[1].Outcome = evidence.OutcomeNoViolation
	if err := original.Items[1].Seal(""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportEvidenceBytes("forged.json", mustJSON(original), EvidenceOptions{Promptfoo: m}); err == nil {
		t.Fatal("accepted rewritten outcome")
	}
	original.Items = original.Items[:1]
	if _, _, err := ImportEvidenceBytes("incomplete.json", mustJSON(original), EvidenceOptions{Promptfoo: m}); err == nil {
		t.Fatal("accepted incomplete archive")
	}
}

func TestPromptfooNumericReplayAndPinning(t *testing.T) {
	f := promptfooExample(t)
	raw := mustJSON(f.doc)
	variant := bytes.ReplaceAll(raw, []byte(`"score":1`), []byte(`"score":1.0`))
	m, err := parsePromptfooMap(mustJSON(f.spec), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	items, _, err := ImportEvidenceBytes("same.json", variant, EvidenceOptions{Promptfoo: m})
	if err != nil || items[2].Attributes["score"] != "1" {
		t.Fatal(err, items)
	}
	f.spec.ObservationsDigest = ""
	unsigned, err := parsePromptfooMap(mustJSON(f.spec), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	unpinned, _, err := ImportEvidenceBytes("raw.json", raw, EvidenceOptions{Promptfoo: unsigned})
	if err != nil || unpinned[0].Attributes["observations_digest"] != m.spec.ObservationsDigest {
		t.Fatal("missing offline projection", err)
	}
	b := evidence.NewBundle("no-pin")
	if _, err = b.Add(unpinned...); err != nil {
		t.Fatal(err)
	}
	if _, _, err = ImportEvidenceBytes("no-pin.json", mustJSON(b), EvidenceOptions{Promptfoo: unsigned}); err == nil {
		t.Fatal("unreviewed archive accepted")
	}
	f.spec.ObservationsDigest = evidence.HashBytes([]byte("other-observations"))
	different, err := parsePromptfooMap(mustJSON(f.spec), f.plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = ImportEvidenceBytes("mismatch.json", raw, EvidenceOptions{Promptfoo: different}); err == nil {
		t.Fatal("wrong observation pin accepted")
	}
}

func TestPromptfooLimitsAndVersions(t *testing.T) {
	if boundedPromptfooJSON([]byte(strings.Repeat("[", 65) + strings.Repeat("]", 65))) {
		t.Fatal("excessive export depth")
	}
	for _, kind := range []string{"depth", "malformed", "version", "timestamp"} {
		t.Run(kind, func(t *testing.T) {
			f := promptfooExample(t)
			switch kind {
			case "depth":
				for range maxPromptfooDepth + 1 {
					f.grade["componentResults"] = []any{map[string]any{"componentResults": f.grade["componentResults"]}}
				}
			case "malformed":
				f.grade["componentResults"] = true
			case "version":
				f.summary["version"] = 4
			case "timestamp":
				delete(f.summary, "timestamp")
			}
			raw := mustJSON(f.doc)
			f.spec.ReportDigest, _ = evidence.HashJSON(raw)
			m, err := parsePromptfooMap(mustJSON(f.spec), f.plan)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = ImportEvidenceBytes("bad.json", raw, EvidenceOptions{Promptfoo: m}); err == nil {
				t.Fatal("accepted unsupported input")
			}
		})
	}
}

func TestPromptfooAggregateCompatibilityAndUnknownScope(t *testing.T) {
	f := promptfooExample(t)
	items, _, err := ImportEvidenceBytes("unmapped.json", mustJSON(f.doc), EvidenceOptions{})
	if err != nil || len(items) != 1 || items[0].Outcome != evidence.OutcomeInconclusive || Relevant(f.plan.Claims[0], items[0]) {
		t.Fatal(items, err)
	}
	for _, tc := range []struct{ result, want string }{
		{`"success":true`, evidence.OutcomeNoViolation},
		{`"success":false`, evidence.OutcomeViolation},
		{`"gradingResult":{"pass":true}`, evidence.OutcomeNoViolation},
		{`"score":1`, evidence.OutcomeInconclusive},
		{`"error":"timeout","success":true`, evidence.OutcomeInconclusive},
	} {
		input := strings.Replace(`{"results":{"results":[{"test":{"metadata":{"control":"approval","claims":["refund-approval"]}},RESULT}]}}`, "RESULT", tc.result, 1)
		items, _, err = ImportEvidenceBytes("aggregate.json", []byte(input), EvidenceOptions{DefaultTrust: evidence.TrustLocal})
		if err != nil || len(items) != 2 || items[0].Trials.Trials[0].Outcome != tc.want || items[1].Outcome != tc.want || items[1].Local() {
			t.Fatal(items, err)
		}
		for _, i := range items {
			if Relevant(f.plan.Claims[0], i) || len(i.Controls) > 0 || len(i.Claims) > 0 {
				t.Fatal("trusted producer metadata", i)
			}
		}
	}
}
