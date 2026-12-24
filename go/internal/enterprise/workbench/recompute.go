package workbench

import (
	"embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

const reviewSchema = "catchclaw.workbench-review-input/v1"

//go:embed material/*.json
var material embed.FS

// reviewInput carries only synthetic source documents and cutoffs. The
// policy's output directory is never opened. Neither are local source paths.
type reviewInput struct {
	Schema   string            `json:"schema"`
	Policy   json.RawMessage   `json:"policy"`
	Exports  []json.RawMessage `json:"exports"`
	Change   json.RawMessage   `json:"change"`
	BeforeAt time.Time         `json:"before_at"`
	At       time.Time         `json:"at"`
	FollowAt time.Time         `json:"follow_at,omitzero"`
	MaxAgeMS int64             `json:"max_age_ms"`
}

type reviewTarget struct {
	key        caseKey
	ingress    perimeter.Change
	dependency supply.Change
}

func targetFor(kind string, raw []byte) (reviewTarget, error) {
	var t reviewTarget
	switch kind {
	case "ingress":
		if err := ingest.DecodeDocument(raw, &t.ingress); err != nil {
			return t, err
		}
		c := t.ingress
		t.key = caseKey{Scope: scoped(c.TenantID, c.Region, c.Scope), Kind: kind, Subject: c.EndpointID, Binding: c.BindingID, Route: c.RouteRef}
	case "supply":
		if err := ingest.DecodeDocument(raw, &t.dependency); err != nil {
			return t, err
		}
		c := t.dependency
		t.key = caseKey{Scope: scoped(c.TenantID, c.Region, c.Scope), Kind: kind, Subject: c.DeploymentID, Context: c.AdvisoryID, Slot: c.DependencyID, Binding: c.BindingID, Origin: c.SupplyComponent}
	default:
		return t, fmt.Errorf("this case type does not support repair verification")
	}
	return t, nil
}

func (t reviewTarget) matches(c *Case) bool {
	id, err := t.key.id()
	return err == nil && id == c.ID
}

// Select fixtures by full case identity, never by the display name alone.
func sampleInput(c *Case) (reviewInput, bool) {
	var input reviewInput
	var name string
	switch c.Kind {
	case "ingress":
		name = "perimeter"
	case "supply":
		name = "supply"
	default:
		return input, false
	}
	var src struct {
		Policy  json.RawMessage   `json:"policy"`
		Exports []json.RawMessage `json:"exports"`
		Changes []json.RawMessage `json:"changes"`
	}
	data, err := material.ReadFile("material/" + name + ".json")
	if err != nil || json.Unmarshal(data, &src) != nil {
		return input, false
	}
	for _, change := range src.Changes {
		target, err := targetFor(c.Kind, change)
		if err != nil || !target.matches(c) {
			continue
		}
		// These are the same effective and knowledge cutoffs as replay.sh.
		at := time.Date(2026, 12, 20, 12, 21, 0, 0, time.UTC)
		before := at.Add(-20 * time.Minute)
		if c.Kind == "supply" {
			before = at.Add(-16 * time.Minute)
		}
		input = reviewInput{Schema: reviewSchema, Policy: src.Policy, Exports: src.Exports, Change: change,
			BeforeAt: before, At: at, MaxAgeMS: (24 * time.Hour).Milliseconds()}
		if c.Subject == "support-mcp" || c.Subject == "mcp-live" {
			input.FollowAt = at.Add(10 * time.Minute)
		}
		return input, true
	}
	return input, false
}

func (in reviewInput) normalize(c *Case) (ingest.Policy, []ingest.Batch, error) {
	p, err := ingest.ParsePolicy(in.Policy)
	if err != nil || p.TenantID != c.Scope.TenantID || p.Region != c.Scope.Region || p.Purpose != "risk_assessment" || p.DataClass != "synthetic" {
		return p, nil, fmt.Errorf("expected synthetic policy for the selected tenant and region")
	}
	for _, source := range p.Sources {
		if source.Scope != c.Scope.Scope {
			return p, nil, fmt.Errorf("policy includes another environment or connector")
		}
	}
	var batches []ingest.Batch
	seen := map[string]bool{}
	for i, raw := range in.Exports {
		var header struct {
			Source string `json:"source_id"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return p, nil, fmt.Errorf("invalid export %d", i+1)
		}
		route, err := p.Authorize(header.Source, p.Region)
		if err != nil {
			return p, nil, err
		}
		b, err := ingest.Normalize(route, raw, time.Now())
		if err != nil {
			return p, nil, fmt.Errorf("export %d: %w", i+1, err)
		}
		if seen[b.Run.RunID] {
			return p, nil, fmt.Errorf("duplicate source run in export %d", i+1)
		}
		seen[b.Run.RunID] = true
		batches = append(batches, b)
	}
	return p, batches, nil
}

func (in reviewInput) compute(c *Case) ([]byte, error) {
	if in.Schema != reviewSchema || len(in.Exports) == 0 || len(in.Exports) > 32 || in.MaxAgeMS < 1 || in.MaxAgeMS > int64((1<<63-1)/time.Millisecond) {
		return nil, fmt.Errorf("expected %s with 1–32 exports and a positive max_age_ms", reviewSchema)
	}
	t, err := targetFor(c.Kind, in.Change)
	if err != nil || !t.matches(c) {
		return nil, fmt.Errorf("change does not match the selected case scope, binding or advisory")
	}
	p, batches, err := in.normalize(c)
	if err != nil {
		return nil, err
	}
	q := inventory.Query{TenantID: p.TenantID, Region: p.Region, Scope: c.Scope.Scope, At: in.At}
	points := sourceview.Checkpoints{BeforeAt: in.BeforeAt, FollowAt: in.FollowAt}
	age := time.Duration(in.MaxAgeMS) * time.Millisecond
	var result any
	switch c.Kind {
	case "ingress":
		query := perimeter.Query{Query: q, MaxAge: age, Endpoint: t.ingress.EndpointID}
		result, err = perimeter.Verify(query, points, t.ingress, p, batches)
	case "supply":
		query := supply.Query{Query: sourceview.Query{Query: q, MaxAge: age}, SupplySlot: t.dependency.SupplySlot, AdvisoryID: t.dependency.AdvisoryID}
		result, err = supply.Verify(query, points, t.dependency, p, batches)
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
