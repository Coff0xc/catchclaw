package runtimeconnector

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type object = map[string]any

// Operator files use the exact lower-case field names of the local contract.
// Disallow case aliases before decoding into structs with encoding/json.
func localDocument(raw []byte, out any) (object, bool) {
	fields, ok := document(raw, true)
	return fields, ok && ingest.DecodeDocument(raw, out) == nil
}

func document(raw []byte, local bool) (object, bool) {
	if len(raw) > MaxDocumentBytes || !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, false
	}
	var doc object
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil || doc == nil || !shape(doc, local, 0) {
		return nil, false
	}
	// Verify exact duplicate keys with the same check as runtime intake. Keep
	// the original json.Number tokens so nanosecond timestamps stay lossless.
	if !local {
		if _, err := evidence.Canonical(raw); err != nil {
			return nil, false
		}
	}
	return doc, true
}

func shape(v any, local bool, depth int) bool {
	if depth > 32 {
		return false
	}
	switch x := v.(type) {
	case object:
		names := map[string]bool{}
		for k, item := range x {
			name := strings.ToLower(k)
			if len(k) == 0 || k[0] < 'a' || k[0] > 'z' || names[name] ||
				(local && (name != k || len(k) != utf8.RuneCountInString(k))) ||
				(!local && strings.Contains(k, "_")) || !shape(item, local, depth+1) {
				return false
			}
			names[name] = true
		}
	case []any:
		for _, item := range x {
			if !shape(item, local, depth+1) {
				return false
			}
		}
	}
	return true
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// Only named string attributes can influence selection. Other AnyValue
// payloads, including nested messages, remain transient and are never copied.
func attributes(m object, allowed ...string) (map[string]string, error) {
	result := map[string]string{}
	if _, ok := m["attributes"]; !ok {
		return result, nil
	}
	values, ok := m["attributes"].([]any)
	if !ok {
		return nil, errAttributes
	}
	seen := map[string]bool{}
	for _, entry := range values {
		kv, _ := entry.(object)
		key := asString(kv["key"])
		if key == "" || seen[key] {
			return nil, errAttributes
		}
		seen[key] = true
		for _, wanted := range allowed {
			if key != wanted {
				continue
			}
			value, _ := kv["value"].(object)
			s := asString(value["stringValue"])
			if len(value) != 1 || s == "" {
				return nil, errAttributes
			}
			result[key] = s
		}
	}
	return result, nil
}

func (r Registration) resource(group object) error {
	resource, _ := group["resource"].(object)
	a, err := attributes(resource, "service.name", "service.namespace", "deployment.environment.name", "cloud.region", "tenant.id", "tenant_id")
	if err != nil {
		return err
	}
	if a["service.name"] != r.ServiceName || a["service.namespace"] != r.TenantID ||
		a["deployment.environment.name"] != r.Source.Scope.Environment || a["cloud.region"] != r.Region ||
		(a["tenant.id"] != "" && a["tenant.id"] != r.TenantID) || (a["tenant_id"] != "" && a["tenant_id"] != r.TenantID) {
		return errScope
	}
	return nil
}

// A decimal JSON string or integer is accepted. Fractions, exponents, zero
// and values outside the representable positive Unix-nanosecond range fail.
func timestamp(raw any) (time.Time, bool) {
	s := asString(raw)
	if n, ok := raw.(json.Number); ok {
		s = n.String()
	}
	ns, err := strconv.ParseInt(s, 10, 64)
	if err != nil || ns <= 0 || strconv.FormatInt(ns, 10) != s {
		return time.Time{}, false
	}
	return time.Unix(0, ns).UTC(), true
}

func array(m object, key string) ([]any, error) {
	xs, ok := m[key].([]any)
	if !ok || len(xs) == 0 {
		return nil, errShape
	}
	return xs, nil
}

func validStatus(span object) bool {
	raw, ok := span["status"]
	if !ok {
		return true
	}
	status, ok := raw.(object)
	if !ok {
		return false
	}
	code, ok := status["code"]
	return !ok || code == json.Number("0") || code == json.Number("1") || code == json.Number("2")
}
