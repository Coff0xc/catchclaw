package portable

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

// A constrained ExportTraceServiceRequest. Names, status text, events and
// links may include prompts or results. None of these become evidence.
type traceExport struct {
	Resources []resourceSpans `json:"resourceSpans"`
}

type resourceSpans struct {
	Resource struct {
		Attributes []attribute `json:"attributes"`
		Dropped    *uint32     `json:"droppedAttributesCount,omitempty"`
	} `json:"resource"`
	Scopes    []scopeSpans `json:"scopeSpans"`
	SchemaURL *string      `json:"schemaUrl,omitempty"`
}

type scopeSpans struct {
	Scope     json.RawMessage `json:"scope,omitempty"`
	Spans     []span          `json:"spans"`
	SchemaURL *string         `json:"schemaUrl,omitempty"`
}

type span struct {
	TraceID           string             `json:"traceId"`
	SpanID            string             `json:"spanId"`
	ParentID          *string            `json:"parentSpanId,omitempty"`
	TraceState        *string            `json:"traceState,omitempty"`
	Flags             *uint32            `json:"flags,omitempty"`
	Name              string             `json:"name"`
	Kind              int                `json:"kind"`
	Start             string             `json:"startTimeUnixNano"`
	End               string             `json:"endTimeUnixNano"`
	Attributes        []attribute        `json:"attributes"`
	DroppedAttributes *uint32            `json:"droppedAttributesCount,omitempty"`
	Events            *[]json.RawMessage `json:"events,omitempty"`
	DroppedEvents     *uint32            `json:"droppedEventsCount,omitempty"`
	Links             *[]json.RawMessage `json:"links,omitempty"`
	DroppedLinks      *uint32            `json:"droppedLinksCount,omitempty"`
	Status            *struct {
		Code    *int    `json:"code,omitempty"`
		Message *string `json:"message,omitempty"`
	} `json:"status,omitempty"`
}

func hexID(s string, size int) bool {
	if len(s) != size || strings.Trim(s, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func epoch(value string) time.Time {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != value {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func (s span) observation(actor catalog.Endpoint, review bool) (claim, string, error) {
	if !hexID(s.TraceID, 32) || !hexID(s.SpanID, 16) || strings.TrimSpace(s.Name) == "" ||
		(s.ParentID != nil && *s.ParentID != "" && (!hexID(*s.ParentID, 16) || !review && strings.EqualFold(*s.ParentID, s.SpanID))) {
		return claim{}, "", fmt.Errorf("invalid span identifiers or missing name")
	}
	if s.Status != nil && s.Status.Code != nil && (*s.Status.Code < 0 || *s.Status.Code > 2) {
		return claim{}, "", fmt.Errorf("invalid span status")
	}
	allowed := []string{operation, "catchclaw.target.ref", "catchclaw.target.source_id", "catchclaw.target.binding_id"}
	if review {
		allowed = append(allowed, inferenceKind)
		for _, attr := range s.Attributes {
			if attr.Key != inferenceKind && strings.EqualFold(attr.Key, inferenceKind) {
				return claim{}, "", fmt.Errorf("invalid OpenInference key")
			}
		}
	}
	labels, err := selectAttributes(s.Attributes, allowed...)
	if err != nil {
		return claim{}, "", err
	}
	op, oi := labels[operation], labels[inferenceKind]
	if oi != "" && !slices.Contains([]string{"CHAIN", "AGENT", "LLM", "TOOL", "EMBEDDING", "RETRIEVER"}, oi) {
		return claim{}, "", fmt.Errorf("unsupported OpenInference span kind")
	}
	const internalSpan, clientSpan = 1, 3
	contextOnly := op == "" && oi != ""
	validKind := s.Kind == clientSpan || s.Kind == internalSpan && (contextOnly || op == "execute_tool" || op == "invoke_agent")
	if !validKind || (!contextOnly && !slices.Contains([]string{"chat", "embeddings", "execute_tool", "invoke_agent"}, op)) {
		return claim{}, "", fmt.Errorf("unsupported operation or span kind")
	}
	var target catalog.Endpoint
	if !contextOnly || labels["catchclaw.target.ref"] != "" || labels["catchclaw.target.source_id"] != "" || labels["catchclaw.target.binding_id"] != "" {
		target, err = labels.endpoint("catchclaw.target.", labels["catchclaw.target.ref"])
		if err != nil {
			return claim{}, "", err
		}
	}
	start, end := epoch(s.Start), epoch(s.End)
	if start.IsZero() || end.IsZero() {
		return claim{}, "", fmt.Errorf("expected positive decimal Unix nanoseconds")
	}
	c := claim{kind: op, from: actor, to: target, start: start, end: end}
	if !contextOnly {
		c.level = "called"
	}
	return c, oi, nil
}

func (p *projection) traces(ex Export) error {
	var doc traceExport
	if !strict(ex.Data, &doc) || len(doc.Resources) == 0 {
		return fmt.Errorf("invalid OTLP JSON trace profile")
	}
	for i, resource := range doc.Resources {
		if p.trace != nil && slices.ContainsFunc(resource.Resource.Attributes, func(a attribute) bool { return strings.EqualFold(a.Key, inferenceKind) }) {
			return fmt.Errorf("OpenInference span kind cannot be a resource attribute")
		}
		labels, err := selectAttributes(resource.Resource.Attributes, tenant, region, environment, dataClass, "catchclaw.actor.ref", "catchclaw.actor.source_id", "catchclaw.actor.binding_id")
		if err != nil || !labels.scoped(p.report.Scope) || len(resource.Scopes) == 0 {
			return fmt.Errorf("resourceSpans[%d] requires the selected synthetic scope and spans", i)
		}
		actor, err := labels.endpoint("catchclaw.actor.", labels["catchclaw.actor.ref"])
		if err != nil {
			return fmt.Errorf("resourceSpans[%d]: %w", i, err)
		}
		for j, group := range resource.Scopes {
			if len(group.Spans) == 0 {
				return fmt.Errorf("empty instrumentation scope")
			}
			if p.trace != nil {
				if len(group.Spans) > MaxTraceSpans-p.trace.deliveries {
					return fmt.Errorf("trace review exceeds %d input spans", MaxTraceSpans)
				}
				p.trace.deliveries += len(group.Spans)
			}
			for k, s := range group.Spans {
				path := fmt.Sprintf("/resourceSpans/%d/scopeSpans/%d/spans/%d", i, j, k)
				c, oi, err := s.observation(actor, p.trace != nil)
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
				identity := strings.ToLower(s.TraceID + "/" + s.SpanID)
				if c.level == "" {
					// A context marker alone has no call or target semantics.
					err = p.accept(ex, c)
				} else {
					err = p.add(ex, identity, path, c)
				}
				if err != nil {
					return err
				}
				if p.trace != nil {
					p.observeSpan(s, c, oi, ex.ID+"#"+path, ex.KnownAt)
				}
			}
		}
	}
	return nil
}
