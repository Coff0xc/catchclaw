package catalog

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Cap both input size and joins, not only bytes on the wire.
const (
	maxAssets = 4096
	maxChecks = 16384
	maxRows   = 32768
)

func identifiers(values ...string) bool {
	for _, value := range values {
		if !ingest.EvidenceReference(value) {
			return false
		}
	}
	return true
}

func label(value string) bool {
	return value != "" && len(value) <= 512 && value == strings.TrimSpace(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func (t Text) valid() bool { return label(t.EN) && label(t.ZH) }

func (w Window) valid() bool {
	return !w.ValidFrom.IsZero() && !w.KnownAt.IsZero() && w.ValidFrom.Before(w.ValidUntil) &&
		(w.RevokedAt.IsZero() && w.RevocationKnownAt.IsZero() ||
			!w.RevokedAt.IsZero() && !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt))
}

func (b Binding) valid() bool {
	if !identifiers(b.ExternalRef, b.BindingID, b.Evidence) || !b.Window.valid() {
		return false
	}
	if b.Component != nil {
		return b.Component.Valid() && b.RouteRef == "" && identifiers(b.DependencyID, b.AdvisoryID)
	}
	return b.DependencyID == "" && b.AdvisoryID == "" && (b.RouteRef == "" || identifiers(b.RouteRef))
}

func endpointOK(e Endpoint, sources map[string]Source) bool {
	return sources[e.SourceID].Role == "posture" && identifiers(e.ExternalRef, e.BindingID)
}

func (l Link) valid(role string) bool {
	if !identifiers(l.Kind, l.Evidence) || l.At.IsZero() {
		return false
	}
	switch role {
	case "potential":
		return l.OperationRef == "" && l.ResultRef == "" && l.CallRef == ""
	case "called":
		return identifiers(l.OperationRef) && l.CallRef == "" && l.ResultRef == ""
	case "transferred", "business_effect":
		return identifiers(l.OperationRef, l.CallRef, l.ResultRef) && l.CallRef != l.Evidence
	}
	return false
}

func (b Batch) validate(scope Scope, sources map[string]Source) error {
	source, ok := sources[b.SourceID]
	if !ok || b.Scope != scope || b.DataClass != "synthetic" || !identifiers(b.ID) || b.At.IsZero() || b.KnownAt.Before(b.At) {
		return fmt.Errorf("batch requires a registered source, matching synthetic scope and ordered cutoffs")
	}
	if source.Role == "posture" && len(b.Subjects)+len(b.Links) > 0 || source.Role != "posture" && len(b.Facts) > 0 {
		return fmt.Errorf("batch contents conflict with the registered source role")
	}
	rows := map[string]bool{}
	for _, f := range b.Facts {
		if !identifiers(f.ExternalRef, f.BindingID, f.Evidence) || rows[f.Evidence] || f.Attributes == nil || len(f.Attributes) > 64 {
			return fmt.Errorf("invalid fact identity or duplicate evidence")
		}
		rows[f.Evidence] = true
		for k, v := range f.Attributes {
			if !identifiers(k, v) {
				return fmt.Errorf("attributes require short, opaque field IDs and values")
			}
		}
	}
	for _, e := range b.Subjects {
		if !endpointOK(e, sources) {
			return fmt.Errorf("invalid relation coverage subject")
		}
	}
	for _, l := range b.Links {
		if !l.valid(source.Role) || l.At.After(b.At) || rows[l.Evidence] || !endpointOK(l.From, sources) || !endpointOK(l.To, sources) {
			return fmt.Errorf("invalid relation endpoints, role, evidence or event time")
		}
		rows[l.Evidence] = true
	}
	return nil
}

func uniqueKnown(ids []string, registry map[string]bool) bool {
	seen := map[string]bool{}
	for _, id := range ids {
		if !identifiers(id) || seen[id] || (registry != nil && !registry[id]) {
			return false
		}
		seen[id] = true
	}
	return len(ids) > 0
}

func (r Rule) valid(role string, kinds map[string]bool) bool {
	if !identifiers(r.ID, r.Revision, r.Field) || !r.Title.valid() || !r.Action.valid() ||
		!slices.Contains([]string{"low", "medium", "high", "critical"}, r.Severity) || !uniqueKnown(r.Kinds, kinds) || len(r.Values) > 64 {
		return false
	}
	if role == "posture" {
		switch r.Operator {
		case "one_of", "none_of":
			return uniqueKnown(r.Values, nil)
		case "at_most":
			if len(r.Values) != 1 || !identifiers(r.Values[0]) {
				return false
			}
			_, err := strconv.ParseUint(r.Values[0], 10, 64)
			return err == nil
		}
		return false
	}
	return role != "" && (r.Operator == "requires_relation" || r.Operator == "forbids_relation") && uniqueKnown(r.Values, kinds)
}

func decode(raw []byte) (Input, error) {
	var in Input
	if !utf8.Valid(raw) || len(raw) > ingest.MaxInputBytes {
		return in, fmt.Errorf("expected UTF-8 JSON up to 8 MiB")
	}
	if err := ingest.DecodeDocument(raw, &in); err != nil {
		return in, fmt.Errorf("catalog input: %w", err)
	}
	// encoding/json accepts multiple spellings of field names. Disallow
	// case aliases and omitted required fields on the untrusted upload path.
	wire, err := evidence.HashJSON(raw)
	if err != nil {
		return in, err
	}
	typed, err := evidence.HashValue(in)
	if err != nil || wire != typed {
		return in, fmt.Errorf("use exact catalog field names, canonical timestamps and all required fields")
	}
	return in, nil
}

// validate returns the operator registry only after all documents, including
// superseded snapshots, have passed shape and scope checks.
func (in *Input) validate() (map[string]Source, error) {
	if in.Schema != InputSchema || in.Mode != "synthetic" || !identifiers(in.TenantID, in.Region, in.Environment) || in.At.IsZero() || in.KnownAt.Before(in.At) {
		return nil, fmt.Errorf("expected %s with synthetic scope and ordered at / known_at", InputSchema)
	}
	if len(in.Assets) == 0 || len(in.Assets) > maxAssets || len(in.Kinds) > 128 || len(in.Sources) == 0 || len(in.Sources) > 128 ||
		len(in.Rules) > 256 || len(in.Batches) > 512 || len(in.Bindings) > maxRows || in.Bindings == nil || in.Batches == nil || in.Rules == nil {
		return nil, fmt.Errorf("catalog collections missing or outside allowed limits")
	}
	kinds := map[string]bool{}
	for i, k := range in.Kinds {
		if !identifiers(k.ID) || !k.Title.valid() || kinds[k.ID] {
			return nil, fmt.Errorf("invalid or duplicate kinds[%d]", i)
		}
		kinds[k.ID] = true
	}
	assets := map[string]bool{}
	population := map[string]int{}
	for i, a := range in.Assets {
		if !identifiers(a.ID) || !label(a.Name) || a.Owner != "" && !identifiers(a.Owner) || !kinds[a.Kind] || assets[a.ID] {
			return nil, fmt.Errorf("invalid or duplicate assets[%d]", i)
		}
		population[a.Kind]++
		assets[a.ID] = true
	}
	sources := map[string]Source{}
	for i, v := range in.Sources {
		if !identifiers(v.ID, v.Connector, v.Authority) || !v.valid() || sources[v.ID].ID != "" || v.MaxAgeSeconds <= 0 || v.MaxAgeSeconds > 366*86400 ||
			!slices.Contains([]string{"posture", "potential", "called", "transferred", "business_effect"}, v.Role) {
			return nil, fmt.Errorf("invalid or duplicate sources[%d]", i)
		}
		sources[v.ID] = v
	}
	for i, b := range in.Bindings {
		if !assets[b.AssetID] || sources[b.SourceID].Role != "posture" || !b.valid() {
			return nil, fmt.Errorf("invalid bindings[%d]", i)
		}
	}
	rules := map[string]bool{}
	checks := 0
	for i, r := range in.Rules {
		if !r.valid(sources[r.SourceID].Role, kinds) || rules[r.ID] {
			return nil, fmt.Errorf("invalid or duplicate rules[%d]", i)
		}
		rules[r.ID] = true
		for _, k := range r.Kinds {
			checks += population[k]
		}
		if checks > maxChecks {
			return nil, fmt.Errorf("catalog exceeds %d applicable checks", maxChecks)
		}
	}
	rows := 0
	for i, b := range in.Batches {
		rows += len(b.Facts) + len(b.Links) + len(b.Subjects)
		if rows > maxRows {
			return nil, fmt.Errorf("catalog exceeds %d observations", maxRows)
		}
		if err := b.validate(in.Scope, sources); err != nil {
			return nil, fmt.Errorf("batches[%d]: %w", i, err)
		}
	}
	return sources, nil
}
