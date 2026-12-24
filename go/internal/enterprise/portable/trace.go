package portable

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// MaxTraceSpans limits the raw span deliveries in an opt-in trace review,
// including replays and spans with only OpenInference context.
const MaxTraceSpans = 4096

const inferenceKind = "openinference.span.kind"

// TraceCoverage describes only the received synthetic spans. No count
// estimates operations missing from an exporter or a sampling population.
type TraceCoverage struct {
	Summary TraceSummary `json:"summary"`
	Spans   []TraceSpan  `json:"spans"`
}

type TraceSummary struct {
	Traces           int `json:"traces"`
	Spans            int `json:"spans"`
	Roots            int `json:"roots"`
	ParentReferences int `json:"parent_references"`
	ParentsMatched   int `json:"parents_matched"`
	SamplingKnown    int `json:"sampling_known"`
	Sampled          int `json:"sampled"`
	FlagUnset        int `json:"flag_unset"`
	SamplingUnknown  int `json:"sampling_unknown"`
	Duplicates       int `json:"duplicates"`
	Gaps             int `json:"gaps"`
	LateParents      int `json:"late_parents"`
}

// The opaque keys are scoped to this tenant, region and environment.
// ParentID names another row only when a direct observation matches.
// A context-only row has no candidate and cannot establish an operation.
type TraceSpan struct {
	ID                string    `json:"id"`
	TraceKey          string    `json:"trace_key"`
	CandidateID       string    `json:"candidate_id,omitempty"`
	ParentID          string    `json:"parent_id,omitempty"`
	ParentState       string    `json:"parent_state"`
	Sampling          string    `json:"sampling"`
	Operation         string    `json:"operation,omitempty"`
	OpenInferenceKind string    `json:"openinference_kind,omitempty"`
	KnownAt           time.Time `json:"known_at"`
	LateParent        bool      `json:"late_parent"`
	Reasons           []string  `json:"reasons"`
	Evidence          []string  `json:"evidence"`
}

type spanKey struct{ trace, span string }

// Keep only the attributes needed for the reviewed projection. Nothing from
// a prompt, event, status, link or free-form label enters this comparison.
type traceFact struct {
	claim                       claim
	parent, sampling, inference string
	kind                        int
}

type traceNode struct {
	fact                              traceFact
	row                               TraceSpan
	hasParent, conflict, kindMismatch bool
	parent                            *traceNode
	visit, position                   int
	rooted                            bool
}

type traceIndex struct {
	nodes      map[spanKey]*traceNode
	spanIDs    map[string]bool
	roots      map[string]int
	deliveries int
}

func newTraceIndex() *traceIndex {
	return &traceIndex{nodes: map[spanKey]*traceNode{}, spanIDs: map[string]bool{}, roots: map[string]int{}}
}

func sampling(flags *uint32) string {
	if flags == nil {
		return "unknown"
	}
	if *flags&1 == 1 {
		return "sampled"
	}
	return "flag_unset"
}

func incompatible(op, oi string) bool {
	if oi == "" || op == "" {
		return false
	}
	switch op {
	case "chat":
		return oi != "LLM"
	case "embeddings":
		return oi != "EMBEDDING"
	case "execute_tool":
		return oi != "TOOL"
	default:
		return oi != "AGENT"
	}
}

func (p *projection) observeSpan(s span, c claim, oi, ref string, known time.Time) {
	k := spanKey{trace: strings.ToLower(s.TraceID), span: strings.ToLower(s.SpanID)}
	fact := traceFact{claim: c, sampling: sampling(s.Flags), inference: oi, kind: s.Kind}
	if s.ParentID != nil {
		fact.parent = strings.ToLower(*s.ParentID)
	}
	n := p.trace.nodes[k]
	identity := k.trace + "/" + k.span
	if n == nil {
		n = &traceNode{fact: fact, row: TraceSpan{
			ID: p.scopedID("review-span", identity), TraceKey: p.scopedID("review-trace", k.trace),
			Operation: c.kind, OpenInferenceKind: oi, Sampling: fact.sampling, KnownAt: known.UTC(), Reasons: []string{},
		}}
		p.trace.nodes[k] = n
		p.trace.spanIDs[k.span] = true
		p.trace.roots[k.trace] = 0
	} else if n.fact != fact {
		// Disagreement about trace metadata cannot select a parent by
		// arrival order. The original candidate conflict policy still applies.
		n.conflict = true
		n.row.Operation, n.row.OpenInferenceKind = "", ""
		if n.row.Sampling != fact.sampling {
			n.row.Sampling = "unknown"
		}
	}
	if c.level == "called" {
		n.row.CandidateID = p.scopedID(c.level, identity)
	}
	if known.Before(n.row.KnownAt) {
		n.row.KnownAt = known.UTC()
	}
	n.hasParent = n.hasParent || fact.parent != ""
	n.kindMismatch = n.kindMismatch || incompatible(c.kind, oi)
	n.row.Evidence = append(n.row.Evidence, ref)
}

func (n *traceNode) gap(reason string) { n.row.Reasons = append(n.row.Reasons, reason) }

func (x *traceIndex) connect(k spanKey, n *traceNode) {
	parent := x.nodes[spanKey{trace: k.trace, span: n.fact.parent}]
	switch {
	case n.conflict:
		n.row.ParentState = "conflict"
		n.gap("span_conflict")
	case n.fact.parent == "":
		x.roots[k.trace]++
		n.row.ParentState = "root"
	case parent == nil && x.spanIDs[n.fact.parent]:
		// The same local ID in a different trace is never a parent.
		n.row.ParentState = "other_trace"
		n.gap("parent_other_trace")
	case parent == nil:
		n.row.ParentState = "missing"
		n.gap("parent_missing")
	case parent.conflict:
		n.row.ParentState = "conflict"
		n.gap("parent_conflict")
	default:
		n.parent = parent
		n.row.ParentState = "matched"
	}
}

// Each span has at most one parent. Mark the current path iteratively and
// finalize each node once, even for a long chain entering a cycle.
func follow(start *traceNode) {
	const visiting, visited = 1, 2
	var path []*traceNode
	cur := start
	for cur != nil && cur.visit == 0 {
		cur.visit, cur.position = visiting, len(path)
		path = append(path, cur)
		cur = cur.parent
	}
	if cur != nil && cur.visit == visiting {
		for _, member := range path[cur.position:] {
			member.row.ParentState = "cycle"
			member.parent = nil
			member.gap("parent_cycle")
		}
	}
	for i := len(path) - 1; i >= 0; i-- {
		n := path[i]
		n.visit = visited
		switch {
		case n.row.ParentState == "root":
			n.rooted = true
		case n.parent == nil:
			continue
		case n.parent.row.ParentState == "cycle":
			n.row.ParentState = "conflict"
			n.gap("parent_conflict")
		default:
			n.row.ParentID = n.parent.row.ID
			n.row.LateParent = n.parent.row.KnownAt.After(n.row.KnownAt)
			n.rooted = n.parent.rooted
			if !n.rooted {
				n.gap("ancestor_gap")
			}
		}
	}
}

func (x *traceIndex) coverage() *TraceCoverage {
	for k, n := range x.nodes {
		x.connect(k, n)
	}
	out := &TraceCoverage{Spans: make([]TraceSpan, 0, len(x.nodes))}
	count := &out.Summary
	count.Traces, count.Spans = len(x.roots), len(x.nodes)
	count.Duplicates = x.deliveries - count.Spans
	for k, n := range x.nodes {
		follow(n)
		if x.roots[k.trace] > 1 {
			n.gap("multiple_roots")
		}
		if n.kindMismatch {
			n.gap("kind_conflict")
		}
		if n.hasParent {
			count.ParentReferences++
		}
		if n.row.ParentState == "root" {
			count.Roots++
		}
		if n.row.ParentID != "" {
			count.ParentsMatched++
		}
		if n.row.LateParent {
			count.LateParents++
		}
		switch n.row.Sampling {
		case "sampled":
			count.Sampled++
		case "flag_unset":
			count.FlagUnset++
			n.gap("sampling_flag_unset")
		default:
			count.SamplingUnknown++
			n.gap("sampling_unknown")
		}
		if len(n.row.Reasons) > 0 {
			count.Gaps++
		}
		slices.Sort(n.row.Reasons)
		slices.Sort(n.row.Evidence)
		n.row.Evidence = slices.Compact(n.row.Evidence)
		out.Spans = append(out.Spans, n.row)
	}
	count.SamplingKnown = count.Sampled + count.FlagUnset
	slices.SortFunc(out.Spans, func(a, b TraceSpan) int {
		return cmp.Or(cmp.Compare(a.TraceKey, b.TraceKey), cmp.Compare(a.ID, b.ID))
	})
	return out
}
