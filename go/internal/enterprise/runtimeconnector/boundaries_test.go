package runtimeconnector_test

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

func TestNoPartialProjection(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		edit   func(*sample)
	}{
		"wrong tenant policy":  {"source_not_authorized", func(f *sample) { f.policy.TenantID = "other" }},
		"wrong data class":     {"source_not_authorized", func(f *sample) { f.reg.DataClass = "field" }},
		"tenant claim":         {"resource_scope_mismatch", func(f *sample) { change(f.resource(), 0, "other") }},
		"unregistered service": {"resource_scope_mismatch", func(f *sample) { change(f.resource(), 1, "other") }},
		"environment":          {"resource_scope_mismatch", func(f *sample) { change(f.resource(), 2, "other") }},
		"region":               {"resource_scope_mismatch", func(f *sample) { change(f.resource(), 3, "other") }},
		"scope name":           {"resource_scope_mismatch", func(f *sample) { f.scope()["scope"].(obj)["name"] = "other" }},
		"mixed tenants": {"resource_scope_mismatch", func(f *sample) {
			f.native["resourceSpans"] = append(f.native["resourceSpans"].([]any), obj{"resource": obj{"attributes": []any{kv("service.namespace", "other")}}})
		}},
		"contradictory extra tenant": {"resource_scope_mismatch", func(f *sample) {
			r := f.resource()["resource"].(obj)
			r["attributes"] = append(r["attributes"].([]any), kv("tenant.id", "other"))
		}},
		"operator scope":      {"source_not_authorized", func(f *sample) { f.reg.Source.Scope.Connector = "other" }},
		"different authority": {"source_not_authorized", func(f *sample) { f.reg.Source.AuthorityRef = "other" }},
		"missing authority":   {"invalid_registration", func(f *sample) { f.reg.Source.AuthorityRef = "" }},
		"wrong purpose":       {"source_not_authorized", func(f *sample) { f.policy.Purpose = "risk_assessment" }},
		"wrong schema":        {"source_not_authorized", func(f *sample) { f.policy.Sources[0].Schema = ingest.BusinessSchema }},
		"co-owned approval": {"source_not_authorized", func(f *sample) {
			another := f.policy.Sources[0]
			another.ID = "other"
			another.Schema = ingest.ApprovalsSchema
			f.policy.Sources = append(f.policy.Sources, another)
		}},
		"co-owned ledger": {"source_not_authorized", func(f *sample) {
			another := f.policy.Sources[0]
			another.ID = "other"
			another.Schema = ingest.BehaviorLedgerSchema
			f.policy.Sources = append(f.policy.Sources, another)
		}},
		"revoked":              {"registration_inactive", func(f *sample) { f.reg.Revoked = true }},
		"expired":              {"registration_inactive", func(f *sample) { f.reg.ExpiresAt = now }},
		"not collected":        {"registration_inactive", func(f *sample) { f.reg.WindowEnd = now.Add(time.Second) }},
		"window outside grant": {"invalid_registration", func(f *sample) { f.reg.NotBefore = f.reg.WindowStart.Add(time.Second) }},
		"missing local proof":  {"invalid_binding", func(f *sample) { f.reg.Bindings[0].ProofRef = "" }},
		"wrong version":        {"invalid_registration", func(f *sample) { f.reg.Schema = "next/v2" }},
		"wrong task field":     {"invalid_binding", func(f *sample) { f.reg.Bindings[1].Activity.TaskID = "*" }},
		"duplicate binding": {"invalid_binding", func(f *sample) {
			b := f.reg.Bindings[0]
			b.TraceID = strings.ToUpper(b.TraceID)
			b.Activity.ActorRef = "different"
			f.reg.Bindings = append(f.reg.Bindings, b)
		}},
		"no stable span":        {"invalid_tool_span", func(f *sample) { f.span(0)["spanId"] = "0000000000000000" }},
		"missing trace":         {"invalid_tool_span", func(f *sample) { delete(f.span(0), "traceId") }},
		"unbound call":          {"tool_binding_mismatch", func(f *sample) { f.span(0)["spanId"] = "1111111111111111" }},
		"wrong tool":            {"tool_binding_mismatch", func(f *sample) { change(f.span(0), 1, "other") }},
		"not execution":         {"invalid_tool_span", func(f *sample) { change(f.span(0), 0, "chat") }},
		"no operation":          {"invalid_tool_span", func(f *sample) { f.span(0)["attributes"] = []any{kv("gen_ai.tool.name", "request_refund")} }},
		"no explicit tool name": {"tool_binding_mismatch", func(f *sample) { f.span(0)["attributes"] = []any{kv("gen_ai.operation.name", "execute_tool")} }},
		"fake tool in name":     {"invalid_tool_span", func(f *sample) { delete(f.span(0), "attributes") }},
		"ambiguous attribute value": {"invalid_attributes", func(f *sample) {
			f.span(0)["attributes"].([]any)[1].(obj)["value"].(obj)["intValue"] = "3"
		}},
		"duplicate attribute": {"invalid_attributes", func(f *sample) {
			f.span(0)["attributes"] = append(f.span(0)["attributes"].([]any), kv("gen_ai.operation.name", "execute_tool"))
		}},
		"invalid enum":            {"invalid_tool_span", func(f *sample) { f.span(0)["kind"] = "SPAN_KIND_INTERNAL" }},
		"string status":           {"invalid_tool_span", func(f *sample) { f.span(0)["status"] = obj{"code": "STATUS_CODE_OK"} }},
		"missing timestamp":       {"span_outside_window", func(f *sample) { delete(f.span(0), "startTimeUnixNano") }},
		"backwards span":          {"span_outside_window", func(f *sample) { f.span(0)["endTimeUnixNano"] = f.span(2)["startTimeUnixNano"] }},
		"before collection":       {"span_outside_window", func(f *sample) { f.span(0)["startTimeUnixNano"] = f.reg.WindowStart.UnixNano() - 1 }},
		"after collection":        {"span_outside_window", func(f *sample) { f.span(0)["endTimeUnixNano"] = f.reg.WindowEnd.UnixNano() + 1 }},
		"fraction":                {"span_outside_window", func(f *sample) { f.span(0)["startTimeUnixNano"] = "1736078520000000037.5" }},
		"overflow":                {"span_outside_window", func(f *sample) { f.span(0)["endTimeUnixNano"] = "99999999999999999999" }},
		"conflicting duplicate":   {"span_conflict", func(f *sample) { f.span(3)["startTimeUnixNano"] = f.span(2)["endTimeUnixNano"] }},
		"missing expected member": {"registered_span_missing", func(f *sample) { f.scope()["spans"] = f.spans()[1:] }},
		"late unexpected member": {"tool_binding_mismatch", func(f *sample) {
			extra := maps.Clone(f.span(0))
			extra["spanId"] = "1111111111111111"
			f.scope()["spans"] = append(f.spans(), extra)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture(t)
			tc.edit(f)
			r, err := f.convert(t)
			if err == nil || err.Error() != tc.reason || r.Data != nil || r.Calls != 0 || r.Skipped != 0 || r.Duplicates != 0 {
				t.Fatalf("expected %s and no output, got %v (%d bytes)", tc.reason, err, len(r.Data))
			}
		})
	}
}

func TestRegistrationAndBusinessTimeEdges(t *testing.T) {
	f := fixture(t)
	c, err := rc.Open(encode(t, f.policy), encode(t, f.reg), f.reg.WindowEnd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Convert(encode(t, f.native), f.reg.ExpiresAt); err == nil || err.Error() != "registration_inactive" {
		t.Fatal("expired after open")
	}
	if _, err := c.Convert(encode(t, f.native), f.reg.WindowEnd.Add(-time.Nanosecond)); err == nil {
		t.Fatal("clock moved before export")
	}
	f.span(0)["startTimeUnixNano"] = f.reg.WindowStart.UnixNano()
	f.span(0)["endTimeUnixNano"] = f.reg.WindowEnd.UnixNano()
	if _, err := c.Convert(encode(t, f.native), f.reg.ExpiresAt.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
}

func kv(k, v string) obj { return obj{"key": k, "value": obj{"stringValue": v}} }
func change(parent obj, n int, text string) {
	if resource, ok := parent["resource"].(obj); ok {
		parent = resource
	}
	parent["attributes"].([]any)[n].(obj)["value"] = obj{"stringValue": text}
}
