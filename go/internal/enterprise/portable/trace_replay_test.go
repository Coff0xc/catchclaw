package portable

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func traceInput(t *testing.T, name string) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal(scenario(t, name), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func changeSpans(t *testing.T, ex *Export, edit func(*resourceSpans, *scopeSpans)) {
	t.Helper()
	var doc traceExport
	if err := json.Unmarshal(ex.Data, &doc); err != nil {
		t.Fatal(err)
	}
	res := &doc.Resources[0]
	edit(res, &res.Scopes[0])
	ex.Data = jsonOf(t, doc)
}

func rejectTrace(t *testing.T, in Input) {
	t.Helper()
	r, err := Evaluate(jsonOf(t, in))
	if err == nil || r.TraceCoverage != nil || len(r.Candidates) > 0 || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatal("expected safe rejection without partial results")
	}
}

func TestTraceReorderingAndLateParents(t *testing.T) {
	in := traceInput(t, "default")
	want := project(t, jsonOf(t, in))
	slices.Reverse(in.Exports)
	if !bytes.Equal(jsonOf(t, want), jsonOf(t, project(t, jsonOf(t, in)))) {
		t.Fatal("delivery order changed report")
	}
	x := traceInput(t, "after-parent")
	parent := x.Exports[1]
	parent.KnownAt = x.At.Add(-90 * time.Second)
	x.Exports = append(x.Exports, parent)
	r := project(t, jsonOf(t, x))
	if r.TraceCoverage.Summary.Duplicates != 1 || r.TraceCoverage.Summary.LateParents != 0 || r.TraceCoverage.Summary.Gaps != 0 ||
		r.Summary.Duplicates != 0 || rowFor(t, r.TraceCoverage, spanBase+"0").LateParent {
		t.Fatal("earliest parent delivery did not resolve metadata", r.TraceCoverage)
	}
	x = traceInput(t, "after-parent")
	x.Exports[1].KnownAt = x.KnownAt.Add(time.Nanosecond)
	rejectTrace(t, x)
	x = traceInput(t, "after-parent")
	x.Exports[1].KnownAt = x.At.Add(-2 * time.Minute)
	rejectTrace(t, x)
}

func TestConflictingTraceMetadataNeverSelectsAParent(t *testing.T) {
	in := traceInput(t, "conflict")
	coverage := project(t, jsonOf(t, in)).TraceCoverage
	c := rowFor(t, coverage, spanBase+"0")
	if c.ParentID != "" || c.ParentState != "conflict" || c.Sampling != "unknown" || !slices.Contains(c.Reasons, "span_conflict") {
		t.Fatal(c)
	}
	d := rowFor(t, coverage, spanBase+"1")
	if d.ParentID != "" || !slices.Equal(d.Reasons, []string{"parent_conflict"}) {
		t.Fatal(d)
	}
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) { slices.Reverse(g.Spans) })
	if got := project(t, jsonOf(t, in)).TraceCoverage; !bytes.Equal(jsonOf(t, coverage), jsonOf(t, got)) {
		t.Fatal("same span conflict changed with arrival order", got)
	}
	// The original, stricter rule for conflicting call candidates still
	// rejects the whole document before any trace coverage can escape.
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) {
		g.Spans[0].Attributes[1].Value = json.RawMessage(`{"stringValue":"other-target"}`)
	})
	rejectTrace(t, in)
}

func TestTraceScopeIsPartOfIdentity(t *testing.T) {
	in := traceInput(t, "after-parent")
	before := project(t, jsonOf(t, in))
	beforeSpan := rowFor(t, before.TraceCoverage, spanBase+"0")
	in.TenantID = "alternate-tenant"
	changeSpans(t, &in.Exports[0], func(r *resourceSpans, _ *scopeSpans) {
		r.Resource.Attributes[0].Value = json.RawMessage(`{"stringValue":"alternate-tenant"}`)
	})
	rejectTrace(t, in)
	changeSpans(t, &in.Exports[1], func(r *resourceSpans, _ *scopeSpans) {
		r.Resource.Attributes[0].Value = json.RawMessage(`{"stringValue":"alternate-tenant"}`)
	})
	after := rowFor(t, project(t, jsonOf(t, in)).TraceCoverage, spanBase+"0")
	if after.ID == beforeSpan.ID || after.TraceKey == beforeSpan.TraceKey || after.ParentID == beforeSpan.ParentID || after.CandidateID == beforeSpan.CandidateID {
		t.Fatal("identifiers crossed scopes")
	}
}

func TestTraceParentScopeSamplingAndMetadata(t *testing.T) {
	in := traceInput(t, "after-parent")
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) {
		s := &g.Spans[0]
		s.TraceID = strings.ToUpper(s.TraceID)
		s.ParentID = new("a23456789abcde05")
		s.Flags = new(uint32(0x301))
	})
	changeSpans(t, &in.Exports[1], func(_ *resourceSpans, g *scopeSpans) {
		g.Spans[0].SpanID = "A23456789ABCDE05"
		g.Spans[0].Flags = new(uint32(0x300))
	})
	c := project(t, jsonOf(t, in)).TraceCoverage
	if c.Summary.ParentsMatched != 1 || c.Summary.FlagUnset != 1 || c.Summary.Sampled != 1 || c.Summary.Gaps != 1 {
		t.Fatal("case or unrelated flag bits changed parent match", c)
	}
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) {
		s := &g.Spans[0]
		s.Attributes[len(s.Attributes)-1].Value = json.RawMessage(`{"stringValue":"AGENT"}`)
	})
	m := rowFor(t, project(t, jsonOf(t, in)).TraceCoverage, spanBase+"0")
	if !slices.Equal(m.Reasons, []string{"kind_conflict"}) || m.Operation != "execute_tool" || m.OpenInferenceKind != "AGENT" {
		t.Fatal("conflicting markers silently changed the operation", m)
	}
}

func TestTraceGapsPropagateWithoutInferredCalls(t *testing.T) {
	for _, tc := range []struct {
		name, state, reason string
		edit                func(*scopeSpans)
	}{
		{"self parent", "cycle", "parent_cycle", func(g *scopeSpans) { g.Spans[0].ParentID = &g.Spans[0].SpanID }},
		{"empty root", "root", "", func(g *scopeSpans) { g.Spans[0].ParentID = new("") }},
		{"two roots", "root", "multiple_roots", func(g *scopeSpans) {
			g.Spans[0].ParentID = nil
			root := g.Spans[0]
			root.SpanID = "abcdefabcdefabcd"
			g.Spans = append(g.Spans, root)
		}},
		{"broken ancestor", "matched", "ancestor_gap", func(g *scopeSpans) {
			upstream := g.Spans[0]
			upstream.SpanID = *g.Spans[0].ParentID
			upstream.ParentID = new("abcdefabcdefabcd")
			g.Spans = append(g.Spans, upstream)
		}},
		{"cycle ancestor", "conflict", "parent_conflict", func(g *scopeSpans) {
			upstream := g.Spans[0]
			upstream.SpanID = *g.Spans[0].ParentID
			upstream.ParentID = &upstream.SpanID
			g.Spans = append(g.Spans, upstream)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := traceInput(t, "before-parent")
			changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) { tc.edit(g) })
			r := project(t, jsonOf(t, in))
			s := rowFor(t, r.TraceCoverage, spanBase+"0")
			if s.ParentState != tc.state || tc.reason != "" && !slices.Contains(s.Reasons, tc.reason) || tc.reason == "" && len(s.Reasons) > 0 {
				t.Fatal(s)
			}
			if s.CandidateID == "" || r.Summary.Mapped != 0 || r.Summary.Pending != r.Summary.Calls {
				t.Fatal("claim promoted or lost")
			}
		})
	}
}

func TestTraceContextOnlyAndOptIn(t *testing.T) {
	in := traceInput(t, "after-parent")
	in.Exports = in.Exports[1:]
	r := project(t, jsonOf(t, in))
	if r.Summary != (Summary{}) || r.Candidates == nil || len(r.Candidates) != 0 || r.TraceCoverage.Summary.Roots != 1 ||
		r.TraceCoverage.Spans[0].CandidateID != "" {
		t.Fatal("context became an action", r)
	}
	in.TraceReview = new(false)
	rejectTrace(t, in)
	misplaced := traceInput(t, "before-parent")
	changeSpans(t, &misplaced.Exports[0], func(r *resourceSpans, _ *scopeSpans) {
		r.Resource.Attributes = append(r.Resource.Attributes, attribute{inferenceKind, json.RawMessage(`{"stringValue":"CHAIN"}`)})
	})
	rejectTrace(t, misplaced)
	x := fixture(t)
	x.in.TraceReview = new(false)
	if project(t, x.raw(t)).TraceCoverage != nil {
		t.Fatal("disabled review returned coverage")
	}
	x.in.TraceReview = new(true)
	x.in.Exports = x.in.Exports[:1]
	rejectTrace(t, x.in)
	for _, tc := range []struct {
		name string
		edit func(*span)
	}{
		{"invalid key", func(s *span) { s.Attributes[0].Key = "OpenInference.Span.Kind" }},
		{"unsupported value", func(s *span) { s.Attributes[0].Value = json.RawMessage(`{"stringValue":"PRIVATE_UNSUPPORTED"}`) }},
		{"private value type", func(s *span) { s.Attributes[0].Value = json.RawMessage(`{"bytesValue":"PRIVATE_MESSAGE"}`) }},
		{"duplicate semantic marker", func(s *span) { s.Attributes = append(s.Attributes, s.Attributes[0]) }},
		{"illegal target identifier", func(s *span) {
			s.Attributes = append(s.Attributes, attribute{"catchclaw.target.ref", json.RawMessage(`{"stringValue":"PRIVATE / target"}`)})
		}},
		{"missing marker", func(s *span) { s.Attributes = nil }},
		{"invalid parent", func(s *span) { s.ParentID = new("0000000000000000") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := traceInput(t, "after-parent")
			changeSpans(t, &n.Exports[1], func(_ *resourceSpans, g *scopeSpans) { tc.edit(&g.Spans[0]) })
			rejectTrace(t, n)
		})
	}
}

func TestTraceEmbeddingsAndFlagMask(t *testing.T) {
	in := traceInput(t, "before-parent")
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) {
		s := &g.Spans[0]
		s.Attributes[0].Value = json.RawMessage(`{"stringValue":"embeddings"}`)
		s.Attributes[len(s.Attributes)-1].Value = json.RawMessage(`{"stringValue":"EMBEDDING"}`)
		s.Kind = 3
		s.ParentID = nil
		other := *s
		other.Flags = new(uint32(0x301))
		other.Name = "PRIVATE_NAME"
		other.Attributes = append(slices.Clone(s.Attributes), attribute{"input.value", json.RawMessage(`{"stringValue":"PRIVATE_TEXT"}`)})
		g.Spans = append(g.Spans, other)
	})
	r := project(t, jsonOf(t, in))
	c := r.TraceCoverage
	if len(c.Spans) != 1 || c.Summary.Gaps != 0 || c.Summary.Duplicates != 1 || c.Summary.Sampled != 1 ||
		c.Spans[0].OpenInferenceKind != "EMBEDDING" || c.Spans[0].Operation != "embeddings" ||
		bytes.Contains(jsonOf(t, r), []byte("PRIVATE")) {
		t.Fatal("non-sampling bits or excluded metadata changed the record", c)
	}
}

func TestTraceRawDeliveryLimitAndLongChain(t *testing.T) {
	in := traceInput(t, "after-parent")
	in.Exports = in.Exports[1:]
	duplicate := in.Exports[0]
	duplicate.ID = "repeated-context"
	changeSpans(t, &in.Exports[0], func(_ *resourceSpans, g *scopeSpans) {
		base := g.Spans[0]
		g.Spans = make([]span, MaxTraceSpans)
		for i := range g.Spans {
			n := base
			n.SpanID = fmt.Sprintf("%016x", i+1)
			if i > 0 {
				n.ParentID = &g.Spans[i-1].SpanID
			}
			g.Spans[i] = n
		}
	})
	c := project(t, jsonOf(t, in)).TraceCoverage
	if c.Summary.Spans != MaxTraceSpans || c.Summary.Roots != 1 || c.Summary.Gaps != 0 || c.Summary.ParentsMatched != MaxTraceSpans-1 {
		t.Fatal("long chain truncated", c.Summary)
	}
	// The extra span is a replay of one existing span. Limits count input
	// rows across exports before any deduplication.
	changeSpans(t, &duplicate, func(_ *resourceSpans, g *scopeSpans) { g.Spans[0].SpanID = "0000000000000001" })
	in.Exports = append(in.Exports, duplicate)
	rejectTrace(t, in)
	slices.Reverse(in.Exports)
	rejectTrace(t, in)
}
