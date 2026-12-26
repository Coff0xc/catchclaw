// Package accessreview routes two independent offline checks. It never
// equates an asset registration with a deployment from a different scope.
package accessreview

import (
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	InputSchema   = "catchclaw.access-review-input/v1"
	Schema        = "catchclaw.access-review/v1"
	MaxInputBytes = ingest.MaxInputBytes
)

type Input struct {
	Schema string              `json:"schema"`
	Mode   string              `json:"mode"`
	Kind   string              `json:"kind"`
	Source json.RawMessage     `json:"source"`
	Query  *catalog.TraceQuery `json:"query,omitempty"`
}

type PolicyReport struct {
	Baseline exposure.Matrix    `json:"baseline"`
	Readback exposure.Matrix    `json:"readback"`
	Followup *exposure.Matrix   `json:"followup,omitempty"`
	Sources  []crmreview.Source `json:"sources"`
}

type Report struct {
	Schema   string `json:"schema"`
	Mode     string `json:"mode"`
	ReadOnly bool   `json:"read_only"`
	Kind     string `json:"kind"`
	catalog.Scope
	At      time.Time          `json:"at"`
	KnownAt time.Time          `json:"known_at"`
	Graph   *catalog.Traversal `json:"graph,omitempty"`
	Policy  *PolicyReport      `json:"policy,omitempty"`
}

// Evaluate accepts native synthetic inputs only. The kind selects exactly
// one parser. Neither branch consumes saved reports or selected verdicts.
func Evaluate(raw []byte) (Report, error) {
	var in Input
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil ||
		in.Schema != InputSchema || in.Mode != "synthetic" {
		return Report{}, errors.New("expected a synthetic access review input")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(in)
	if err != nil || typedErr != nil || wire != typed {
		return Report{}, errors.New("expected exact access review fields and canonical timestamps")
	}
	out := Report{Schema: Schema, Mode: in.Mode, ReadOnly: true, Kind: in.Kind}
	switch in.Kind {
	case "catalog":
		if in.Query == nil {
			return Report{}, errors.New("catalog requires a trace query")
		}
		graph, err := catalog.Trace(in.Source, *in.Query)
		if err != nil {
			return Report{}, err
		}
		out.Scope, out.At, out.KnownAt, out.Graph = graph.Scope, graph.At, graph.KnownAt, &graph
	case "crm":
		if in.Query != nil {
			return Report{}, errors.New("CRM review uses its own checkpoint times")
		}
		current, err := crmreview.Evaluate(in.Source)
		if err != nil {
			return Report{}, err
		}
		policy, err := CompareCRM(current)
		if err != nil {
			return Report{}, err
		}
		out.Scope = catalog.Scope{TenantID: current.TenantID, Region: current.Region, Environment: current.Environment}
		out.At, out.KnownAt, out.Policy = current.At, current.KnownAt, &policy
	default:
		return Report{}, errors.New("expected access review kind catalog or crm")
	}
	return out, nil
}
