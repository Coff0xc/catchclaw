package portable

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestOriginalSampleStable(t *testing.T) {
	raw := Sample()
	standalone := project(t, raw)
	mapped := linked(t, raw, assets(t))
	// Frozen before introducing the opt-in trace projection.
	if standalone.TraceCoverage != nil || mapped.TraceCoverage != nil ||
		evidence.HashBytes(jsonOf(t, standalone)) != "sha256:2d72a3b70b2bf25e22f25960da267d34dbf5843e313710bf1506b01180d7ff6b" ||
		evidence.HashBytes(jsonOf(t, mapped)) != "sha256:3523788f6c829d4e1dc5694ef441afc3e7c801200ca71f8bcf081f52e7ad0969" {
		t.Fatal("legacy portable projection changed")
	}
}

func scenario(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := TraceScenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rowFor(t *testing.T, coverage *TraceCoverage, citation string) TraceSpan {
	t.Helper()
	for _, s := range coverage.Spans {
		if slices.Contains(s.Evidence, citation) {
			return s
		}
	}
	t.Fatalf("missing trace citation %q", citation)
	return TraceSpan{}
}

func TestTraceExercises(t *testing.T) {
	if _, err := TraceScenario("other"); err == nil {
		t.Fatal("unknown exercise accepted")
	}
	first := TraceSample()
	first[0] = '!'
	if !bytes.Equal(TraceSample(), scenario(t, "default")) {
		t.Fatal("shared mutable sample")
	}
	for _, tc := range []struct {
		name     string
		calls    int
		expected TraceSummary
	}{
		{"default", 3, TraceSummary{Traces: 3, Spans: 5, Roots: 1, ParentReferences: 4, ParentsMatched: 2, SamplingKnown: 4, Sampled: 3, FlagUnset: 1, SamplingUnknown: 1, Duplicates: 1, Gaps: 3, LateParents: 1}},
		{"before-parent", 1, TraceSummary{Traces: 1, Spans: 1, ParentReferences: 1, SamplingKnown: 1, Sampled: 1, Gaps: 1}},
		{"after-parent", 1, TraceSummary{Traces: 1, Spans: 2, Roots: 1, ParentReferences: 1, ParentsMatched: 1, SamplingKnown: 2, Sampled: 2, LateParents: 1}},
		{"cycle", 2, TraceSummary{Traces: 1, Spans: 2, ParentReferences: 2, SamplingKnown: 2, Sampled: 2, Gaps: 2}},
		{"conflict", 2, TraceSummary{Traces: 1, Spans: 2, ParentReferences: 2, SamplingKnown: 1, Sampled: 1, SamplingUnknown: 1, Duplicates: 1, Gaps: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := scenario(t, tc.name)
			r := project(t, raw)
			mapped := linked(t, raw, assets(t))
			c := r.TraceCoverage
			if c == nil || !bytes.Equal(jsonOf(t, c), jsonOf(t, mapped.TraceCoverage)) {
				t.Fatal("coverage depends on inventory")
			}
			t.Logf("%s %+v %+v", tc.name, c.Summary, r.Summary)
			if c.Summary != tc.expected || c.Summary.Spans != len(c.Spans) || r.Summary.Calls != tc.calls ||
				r.Summary.Pending != tc.calls || r.Summary.Mapped != 0 || len(r.Candidates) != tc.calls {
				t.Fatal(c.Summary, r.Summary)
			}
			if tc.name == "default" && (mapped.Summary.Mapped != 2 || mapped.Summary.Pending != 1) {
				t.Fatal(mapped.Summary)
			}
			seen := map[string]bool{}
			for _, s := range c.Spans {
				if seen[s.ID] || !evidence.IsHash(s.ID) || !evidence.IsHash(s.TraceKey) || len(s.Evidence) == 0 || s.Reasons == nil ||
					s.KnownAt.After(r.KnownAt) || !slices.IsSorted(s.Evidence) || !slices.IsSorted(s.Reasons) {
					t.Fatal("invalid row", s)
				}
				seen[s.ID] = true
				if (s.ParentID != "") != (s.ParentState == "matched") || s.ParentID != "" && !slices.ContainsFunc(c.Spans, func(parent TraceSpan) bool {
					return parent.ID == s.ParentID && parent.TraceKey == s.TraceKey && parent.ID != s.ID && s.LateParent == parent.KnownAt.After(s.KnownAt)
				}) {
					t.Fatal("invalid direct parent", s)
				}
				if s.CandidateID != "" && !slices.ContainsFunc(r.Candidates, func(v Candidate) bool { return v.Level == "called" && v.ID == s.CandidateID }) {
					t.Fatal("invented operation", s)
				}
				if tc.name == "cycle" && (s.ParentState != "cycle" || !slices.Contains(s.Reasons, "parent_cycle")) {
					t.Fatal(s)
				}
				if tc.name == "conflict" && s.ParentState != "conflict" {
					t.Fatal(s)
				}
			}
		})
	}
}

const spanBase = "span-batch#/resourceSpans/0/scopeSpans/0/spans/"

func TestTraceCoverageBoundaries(t *testing.T) {
	r := project(t, TraceSample())
	c := r.TraceCoverage
	tool := rowFor(t, c, spanBase+"0")
	if !tool.LateParent || tool.Operation != "execute_tool" || tool.OpenInferenceKind != "TOOL" || len(tool.Evidence) != 2 ||
		tool.Sampling != "sampled" || len(tool.Reasons) != 0 {
		t.Fatal(tool)
	}
	model := rowFor(t, c, spanBase+"1")
	if model.ParentID != tool.ID || model.Sampling != "flag_unset" || !slices.Equal(model.Reasons, []string{"sampling_flag_unset"}) {
		t.Fatal(model)
	}
	orphan := rowFor(t, c, spanBase+"2")
	if orphan.ParentState != "missing" || orphan.Sampling != "unknown" || !slices.Equal(orphan.Reasons, []string{"parent_missing", "sampling_unknown"}) {
		t.Fatal(orphan)
	}
	foreign := rowFor(t, c, spanBase+"3")
	if foreign.ParentState != "other_trace" || !slices.Equal(foreign.Reasons, []string{"parent_other_trace"}) || foreign.CandidateID != "" || foreign.Operation != "" {
		t.Fatal(foreign)
	}
	early := project(t, scenario(t, "before-parent"))
	late := project(t, scenario(t, "after-parent"))
	before, after := rowFor(t, early.TraceCoverage, spanBase+"0"), rowFor(t, late.TraceCoverage, spanBase+"0")
	if before.ParentState != "missing" || before.ID != after.ID || before.KnownAt != after.KnownAt || after.ParentID == "" ||
		!after.LateParent || len(after.Reasons) != 0 || !bytes.Equal(jsonOf(t, early.Candidates), jsonOf(t, late.Candidates)) {
		t.Fatal("parent changed the underlying attempt", before, after)
	}
}

func TestTraceMetadataNeverUsesPrivateFields(t *testing.T) {
	x := fixture(t)
	x.in.TraceReview = new(true)
	want := project(t, x.raw(t))
	if want.TraceCoverage.Summary.SamplingUnknown != 3 || want.TraceCoverage.Summary.Spans != 3 || want.TraceCoverage.Summary.Gaps != 3 {
		t.Fatal(want.TraceCoverage)
	}
	before := jsonOf(t, want)
	x.span().Name = "SECRET_NAME"
	x.span().TraceState = new("SECRET_TRACESTATE")
	x.span().Status.Message = new("SECRET_STATUS")
	x.span().Attributes = append(x.span().Attributes, attribute{"input.value", json.RawMessage(`{"stringValue":"SECRET_MESSAGE"}`)},
		attribute{"output.value", json.RawMessage(`{"arrayValue":{"values":[{"stringValue":"SECRET_OUTPUT"}]}}`)})
	x.span().Links = new([]json.RawMessage{json.RawMessage(`{"traceId":"SECRET_LINK"}`)})
	x.span().Events = new([]json.RawMessage{json.RawMessage(`{"name":"SECRET_EVENT"}`)})
	if !bytes.Equal(before, jsonOf(t, project(t, x.raw(t)))) {
		t.Fatal("private fields influenced the projection")
	}
	for _, s := range []string{"SECRET", "DEMO_PRIVATE", x.span().TraceID, x.span().SpanID, "input.value", "output.value", "links", "events"} {
		if strings.Contains(string(before), s) {
			t.Fatal("private or raw fields in projection")
		}
	}
}
