package runtimeconnector

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Result contains only the validated producer document and local counters.
// Data can be supplied as-is to a separately authorized runtime producer.
type Result struct {
	Data       []byte
	Calls      int
	Duplicates int
	Skipped    int
}

type observed struct{ start, end time.Time }

type projection struct {
	connector           *Connector
	spans               map[string]observed
	duplicates, skipped int
}

// Convert accepts one local ExportTraceServiceRequest in OTLP JSON encoding.
// Every selected call must be bound and every binding must be observed. This
// proves manifest coverage only. The output never asserts complete sampling.
func (c *Connector) Convert(raw []byte, now time.Time) (Result, error) {
	if c == nil || !c.registration.active(now) {
		return Result{}, errInactive
	}
	if len(raw) > MaxDocumentBytes {
		return Result{}, errLimit
	}
	doc, ok := document(raw, false)
	if !ok {
		return Result{}, errShape
	}
	groups, err := array(doc, "resourceSpans")
	if err != nil {
		return Result{}, err
	}
	p := projection{connector: c, spans: map[string]observed{}}
	for _, group := range groups {
		resource, _ := group.(object)
		if err := c.registration.resource(resource); err != nil {
			return Result{}, err
		}
		scopes, err := array(resource, "scopeSpans")
		if err != nil {
			return Result{}, err
		}
		for _, item := range scopes {
			scope, _ := item.(object)
			if err := p.scope(scope); err != nil {
				return Result{}, err
			}
		}
	}
	if len(p.spans) != len(c.bindings) {
		return Result{}, errMissing
	}
	return p.export(now)
}

func (p *projection) scope(group object) error {
	scope, _ := group["scope"].(object)
	name := asString(scope["name"])
	spans, err := array(group, "spans")
	if err != nil {
		return err
	}
	for _, item := range spans {
		span, ok := item.(object)
		if !ok {
			return errShape
		}
		if err := p.span(name, span); err != nil {
			return err
		}
	}
	return nil
}

func (p *projection) span(scope string, span object) error {
	trace, id := asString(span["traceId"]), asString(span["spanId"])
	if !validID(trace, 32) || !validID(id, 16) {
		return errSpan
	}
	key := strings.ToLower(trace + "/" + id)
	b, bound := p.connector.bindings[key]
	attrs, err := attributes(span, "gen_ai.operation.name", "gen_ai.tool.name")
	if err != nil {
		return err
	}
	if attrs["gen_ai.operation.name"] != "execute_tool" {
		// Never allow a registered identity to masquerade as a filtered span.
		if bound || (attrs["gen_ai.tool.name"] != "" && attrs["gen_ai.operation.name"] == "") {
			return errSpan
		}
		p.skipped++
		return nil
	}
	if !bound || b.ToolName != attrs["gen_ai.tool.name"] {
		return errUnbound
	}
	r := p.connector.registration
	if scope != r.InstrumentationScope {
		return errScope
	}
	if span["kind"] != json.Number("1") || asString(span["name"]) == "" || !validStatus(span) {
		return errSpan
	}
	start, ok := timestamp(span["startTimeUnixNano"])
	end, valid := timestamp(span["endTimeUnixNano"])
	if !ok || !valid || start.Before(r.WindowStart) || end.Before(start) || end.After(r.WindowEnd) {
		return errTime
	}
	seen := observed{start, end}
	if previous, exists := p.spans[key]; exists {
		if previous != seen {
			return errConflict
		}
		p.duplicates++
		return nil
	}
	p.spans[key] = seen
	return nil
}

type toolObservation struct {
	ingest.ToolCall
	ObservedAt time.Time `json:"observed_at"`
}

type export struct {
	Schema    string            `json:"schema"`
	TenantID  string            `json:"tenant_id"`
	Region    string            `json:"region"`
	SourceID  string            `json:"source_id"`
	Scope     ingest.Scope      `json:"scope"`
	DataClass string            `json:"data_class"`
	Revision  string            `json:"source_revision"`
	BatchID   string            `json:"batch_id"`
	Mode      string            `json:"mode"`
	Page      ingest.Page       `json:"page"`
	StartedAt time.Time         `json:"started_at"`
	EndedAt   time.Time         `json:"ended_at"`
	Sampling  string            `json:"sampling"`
	Records   []toolObservation `json:"records"`
}

func (p *projection) export(now time.Time) (Result, error) {
	r := p.connector.registration
	x := export{Schema: ingest.ToolCallsSchema, TenantID: r.TenantID, Region: r.Region,
		SourceID: r.Source.ID, Scope: r.Source.Scope, DataClass: r.DataClass, Revision: r.Revision,
		Mode: "delta", Page: ingest.Page{Number: 1, Total: 1}, Sampling: "unknown",
		StartedAt: r.WindowStart.UTC(), EndedAt: r.WindowEnd.UTC()}
	for _, key := range slices.Sorted(maps.Keys(p.spans)) {
		b := p.connector.bindings[key]
		call := ingest.ToolCall{Activity: b.Activity, TraceID: b.TraceID, SpanID: b.SpanID,
			SpanOperation: "execute_tool", CorrelationID: b.CorrelationID}
		x.Records = append(x.Records, toolObservation{call, p.spans[key].start})
	}
	// Base replay identity solely on the allowlisted projection. A discarded
	// prompt, span name or header must not influence even the batch digest.
	digest, err := evidence.HashValue(x)
	if err != nil {
		return Result{}, errRuntime
	}
	x.BatchID = digest
	data, err := json.Marshal(x)
	if err != nil || len(data) > ingest.MaxRuntimeBytes {
		return Result{}, errLimit
	}
	batch, err := ingest.NormalizeRuntime(p.connector.route, data, now)
	if err != nil || len(batch.Observations) != len(x.Records) {
		return Result{}, errRuntime
	}
	return Result{Data: data, Calls: len(x.Records), Duplicates: p.duplicates, Skipped: p.skipped}, nil
}
