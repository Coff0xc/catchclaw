package portable

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

const (
	tenant      = "catchclaw.tenant_id"
	region      = "catchclaw.region"
	environment = "catchclaw.environment"
	dataClass   = "catchclaw.data_class"
	operation   = "gen_ai.operation.name"
)

// These names are local extensions to the two profiles. No display name,
// runtime address or dependency label is used as a fallback identity.
type fields map[string]string

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type attribute struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
}

func selectFields(entries []property, allowed ...string) (fields, error) {
	if len(entries) > 128 {
		return nil, fmt.Errorf("too many properties")
	}
	out := fields{}
	seen := map[string]bool{}
	for _, entry := range entries {
		k := entry.Name
		if k == "" || seen[k] {
			return nil, fmt.Errorf("missing or duplicate property key")
		}
		seen[k] = true
		if slices.Contains(allowed, k) {
			if !refs(entry.Value) {
				return nil, fmt.Errorf("invalid profile reference")
			}
			out[k] = entry.Value
		} else if strings.HasPrefix(strings.ToLower(k), "catchclaw.") || strings.EqualFold(k, operation) {
			return nil, fmt.Errorf("misplaced or unrecognized profile property")
		}
	}
	return out, nil
}

func selectAttributes(entries []attribute, allowed ...string) (fields, error) {
	if len(entries) > 128 {
		return nil, fmt.Errorf("too many attributes")
	}
	properties := make([]property, len(entries))
	for i, entry := range entries {
		properties[i].Name = entry.Key
		// Ignore messages, tool arguments, status text, credentials and all
		// other private values. Only supported selectors are decoded.
		if !slices.Contains(allowed, entry.Key) {
			continue
		}
		var value struct {
			Text string `json:"stringValue"`
		}
		if !strict(entry.Value, &value) {
			return nil, fmt.Errorf("profile attribute requires one stringValue")
		}
		properties[i].Value = value.Text
	}
	return selectFields(properties, allowed...)
}

func (f fields) scoped(s catalog.Scope) bool {
	return f[tenant] == s.TenantID && f[region] == s.Region && f[environment] == s.Environment && f[dataClass] == "synthetic"
}

func (f fields) endpoint(prefix, externalRef string) (catalog.Endpoint, error) {
	e := catalog.Endpoint{ExternalRef: externalRef, SourceID: f[prefix+"source_id"], BindingID: f[prefix+"binding_id"]}
	if !refs(e.ExternalRef) || (e.SourceID == "") != (e.BindingID == "") {
		return catalog.Endpoint{}, fmt.Errorf("expected an opaque reference with either both binding fields or neither")
	}
	return e, nil
}
