package catalog

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// TraceQuery is scoped to one input. RootID is a registration, never an alias
// or a display name. A zero limit selects the corresponding bounded default.
type TraceQuery struct {
	RootID    string    `json:"root_id"`
	Direction string    `json:"direction,omitempty"`
	MaxDepth  int       `json:"max_depth,omitempty"`
	MaxNodes  int       `json:"max_nodes,omitempty"`
	MaxEdges  int       `json:"max_edges,omitempty"`
	At        time.Time `json:"at,omitzero"`
	KnownAt   time.Time `json:"known_at,omitzero"`
}

type TraceSummary struct {
	Nodes     int  `json:"nodes"`
	Edges     int  `json:"edges"`
	Cycles    int  `json:"cycles"`
	Calls     int  `json:"calls"`
	Transfers int  `json:"transfers"`
	Effects   int  `json:"effects"`
	Gaps      int  `json:"gaps"`
	Truncated bool `json:"truncated"`
}

type TraceNode struct {
	Registration
	Depth int      `json:"depth"`
	Path  []string `json:"path"`
}

// Traversal keeps configured paths separate from independently observed acts.
// Cycles lists the members of each cyclic component in the returned subgraph.
// Gaps and source coverage apply to the whole snapshot, including disconnected
// subjects whose paths cannot be determined.
type Traversal struct {
	Scope
	At            time.Time      `json:"at"`
	KnownAt       time.Time      `json:"known_at"`
	Query         TraceQuery     `json:"query"`
	CatalogDigest string         `json:"catalog_digest"`
	Summary       TraceSummary   `json:"summary"`
	Nodes         []TraceNode    `json:"nodes"`
	Edges         []Relation     `json:"edges"`
	Activities    []Relation     `json:"activities"`
	Cycles        [][]string     `json:"cycles"`
	Sources       []SourceStatus `json:"sources"`
	Gaps          []Gap          `json:"gaps"`
	Limits        []string       `json:"limits"`
}

func (q *TraceQuery) normalize(at, known time.Time) error {
	if q.Direction == "" {
		q.Direction = "forward"
	}
	if q.MaxDepth == 0 {
		q.MaxDepth = 6
	}
	if q.MaxNodes == 0 {
		q.MaxNodes = 128
	}
	if q.MaxEdges == 0 {
		q.MaxEdges = 512
	}
	if !identifiers(q.RootID) || (q.Direction != "forward" && q.Direction != "reverse") ||
		q.MaxDepth < 1 || q.MaxDepth > 16 || q.MaxNodes < 1 || q.MaxNodes > 512 || q.MaxEdges < 1 || q.MaxEdges > 2048 {
		return errors.New("expected a registered root, forward or reverse direction and bounded trace limits")
	}
	if q.At.IsZero() && q.KnownAt.IsZero() {
		q.At, q.KnownAt = at, known
	}
	if at.IsZero() || known.Before(at) || q.At.IsZero() || q.KnownAt.Before(q.At) || q.At.After(at) || q.KnownAt.After(known) {
		return errors.New("trace requires ordered at and known_at within the supplied catalog cutoffs")
	}
	q.At, q.KnownAt = q.At.UTC(), q.KnownAt.UTC()
	return nil
}

// Trace reprojects native catalog input at the requested pair of cutoffs.
// Reusing filtered relations for an earlier view could leak a late correction.
func Trace(raw []byte, q TraceQuery) (Traversal, error) {
	in, err := decode(raw)
	if err != nil {
		return Traversal{}, err
	}
	if err := q.normalize(in.At, in.KnownAt); err != nil {
		return Traversal{}, err
	}
	if !q.At.Equal(in.At) || !q.KnownAt.Equal(in.KnownAt) {
		in.At, in.KnownAt = q.At, q.KnownAt
		raw, err = json.Marshal(in)
		if err != nil {
			return Traversal{}, err
		}
	}
	current, err := Evaluate(raw)
	if err != nil {
		return Traversal{}, err
	}
	return TraceReport(current, q)
}

// TraceReport walks a trusted in-memory Evaluate result. It cannot time travel
// from a projection or accept a supplied conclusion as a source document.
func TraceReport(current Report, q TraceQuery) (Traversal, error) {
	if err := q.normalize(current.At, current.KnownAt); err != nil {
		return Traversal{}, err
	}
	if current.Schema != ReportSchema || current.Mode != "synthetic" || !identifiers(current.TenantID, current.Region, current.Environment) ||
		!q.At.Equal(current.At) || !q.KnownAt.Equal(current.KnownAt) {
		return Traversal{}, errors.New("expected the matching catalog projection at both cutoffs")
	}
	index, err := indexTrace(current, q)
	if err != nil {
		return Traversal{}, err
	}
	digest, err := evidence.HashValue(current)
	if err != nil {
		return Traversal{}, err
	}
	result := Traversal{
		Scope: current.Scope, At: q.At, KnownAt: q.KnownAt, Query: q, CatalogDigest: digest,
		Sources: current.Sources, Gaps: current.Gaps, Edges: []Relation{}, Activities: []Relation{}, Limits: []string{},
	}
	result.walk(index)
	return result, nil
}
