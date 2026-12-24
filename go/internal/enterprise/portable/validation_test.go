package portable

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRejectUntrustedImports(t *testing.T) {
	privateValue := json.RawMessage(`{"stringValue":"DEMO_PRIVATE"}`)
	for _, tc := range []struct {
		name string
		edit func(*exercise)
	}{
		{"wrong schema", func(x *exercise) { x.in.Schema = ReportSchema }},
		{"customer input", func(x *exercise) { x.in.Mode = "production" }},
		{"foreign region", func(x *exercise) { x.in.Region = "another" }},
		{"out of order cutoffs", func(x *exercise) { x.in.KnownAt = x.in.At.Add(-time.Minute) }},
		{"not yet known", func(x *exercise) { x.in.Exports[1].KnownAt = x.in.KnownAt.Add(time.Second) }},
		{"unsafe citation", func(x *exercise) { x.in.Exports[0].ID = "DEMO_PRIVATE#/source" }},
		{"unknown profile", func(x *exercise) { x.in.Exports[0].Profile = "next" }},
		{"unrecognized BOM", func(x *exercise) { x.bom.Format = "other" }},
		{"unrecognized BOM spec", func(x *exercise) { x.bom.SpecVersion = "1.7" }},
		{"missing BOM identity", func(x *exercise) { x.bom.Serial = "" }},
		{"bad BOM revision", func(x *exercise) { x.bom.Version = 0 }},
		{"foreign BOM tenant", func(x *exercise) { x.bom.Metadata.Properties[0].Value = "foreign" }},
		{"foreign BOM environment", func(x *exercise) { x.bom.Metadata.Properties[2].Value = "other" }},
		{"wrong BOM data class", func(x *exercise) { x.bom.Metadata.Properties[3].Value = "live" }},
		{"duplicate BOM property", func(x *exercise) {
			x.bom.Metadata.Properties = append(x.bom.Metadata.Properties, x.bom.Metadata.Properties[0])
		}},
		{"oversized BOM properties", func(x *exercise) { x.bom.Metadata.Properties = make([]property, 129) }},
		{"future BOM snapshot", func(x *exercise) { x.bom.Metadata.Timestamp = x.in.At.Add(time.Second) }},
		{"component outside profile", func(x *exercise) { x.bom.Components[0].Type = "unsupported" }},
		{"component missing name", func(x *exercise) { x.bom.Components[0].Name = " " }},
		{"ambiguous reference", func(x *exercise) { x.bom.Components[1].Ref = x.bom.Components[0].Ref }},
		{"BOM link", func(x *exercise) { x.bom.Components[1].Ref = "urn:cdx:remote" }},
		{"invalid reference", func(x *exercise) { x.bom.Components[1].Ref = "DEMO_PRIVATE /path" }},
		{"partial component binding", func(x *exercise) { *x.bom.Components[1].Properties = (*x.bom.Components[1].Properties)[:1] }},
		{"unknown reserved field", func(x *exercise) { (*x.bom.Components[1].Properties)[0].Name = "catchclaw.tenant_id" }},
		{"missing dependency source", func(x *exercise) { (*x.bom.Dependencies)[0].Ref = "unknown" }},
		{"invalid dependency target", func(x *exercise) { (*x.bom.Dependencies)[0].DependsOn[0] = "unknown" }},
		{"repeat target", func(x *exercise) { d := &(*x.bom.Dependencies)[0]; d.DependsOn = append(d.DependsOn, d.DependsOn[0]) }},
		{"self reference", func(x *exercise) { d := &(*x.bom.Dependencies)[0]; d.DependsOn[0] = d.Ref }},
		{"empty resource", func(x *exercise) { x.trace.Resources = nil }},
		{"foreign trace region", func(x *exercise) { x.trace.Resources[0].Resource.Attributes[1].Value = privateValue }},
		{"foreign trace tenant", func(x *exercise) { x.trace.Resources[0].Resource.Attributes[0].Value = privateValue }},
		{"mixed scopes", func(x *exercise) {
			r := x.trace.Resources[0]
			r.Resource.Attributes = slices.Clone(r.Resource.Attributes)
			r.Resource.Attributes[2].Value = privateValue
			x.trace.Resources = append(x.trace.Resources, r)
		}},
		{"trace not synthetic", func(x *exercise) { x.trace.Resources[0].Resource.Attributes[3].Value = privateValue }},
		{"missing actor binding field", func(x *exercise) {
			x.trace.Resources[0].Resource.Attributes = x.trace.Resources[0].Resource.Attributes[:6]
		}},
		{"empty instrumentation scope", func(x *exercise) { x.trace.Resources[0].Scopes[0].Spans = nil }},
		{"zero trace id", func(x *exercise) { x.span().TraceID = strings.Repeat("0", 32) }},
		{"invalid span hex", func(x *exercise) { x.span().SpanID = strings.Repeat("Z", 16) }},
		{"short span id", func(x *exercise) { x.span().SpanID = "abcd" }},
		{"self parent", func(x *exercise) { x.span().ParentID = new(x.span().SpanID) }},
		{"wrong time format", func(x *exercise) { x.span().Start = "1.5" }},
		{"zero end", func(x *exercise) { x.span().End = "0" }},
		{"negative duration", func(x *exercise) { x.span().End = "1" }},
		{"future span", func(x *exercise) { x.span().End = "2000000000000000000" }},
		{"invalid span status", func(x *exercise) { x.span().Status.Code = new(3) }},
		{"server span", func(x *exercise) { x.span().Kind = 2 }},
		{"unsupported operation", func(x *exercise) { x.span().Attributes[0].Value = privateValue }},
		{"invalid binding", func(x *exercise) {
			x.span().Attributes[1].Value = json.RawMessage(`{"stringValue":"DEMO_PRIVATE/path"}`)
		}},
		{"incorrect value type", func(x *exercise) { x.span().Attributes[1].Value = json.RawMessage(`{"boolValue":true}`) }},
		{"multiple value types", func(x *exercise) {
			x.span().Attributes[1].Value = json.RawMessage(`{"stringValue":"DEMO_PRIVATE","intValue":"42"}`)
		}},
		{"partial target mapping", func(x *exercise) { x.span().Attributes = x.span().Attributes[:3] }},
		{"duplicate target", func(x *exercise) { x.span().Attributes = append(x.span().Attributes, x.span().Attributes[1]) }},
		{"misplaced scope", func(x *exercise) { x.span().Attributes = append(x.span().Attributes, attribute{tenant, privateValue}) }},
		{"attribute overflow", func(x *exercise) { x.span().Attributes = make([]attribute, 129) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := fixture(t)
			tc.edit(&x)
			report, err := Evaluate(x.raw(t))
			if err == nil || len(report.Candidates) > 0 {
				t.Fatal("accepted invalid input or returned a partial projection")
			}
			if strings.Contains(err.Error(), "DEMO_PRIVATE") {
				t.Fatal("private content returned on error")
			}
		})
	}
}

func TestWireGuardsAndNoErrorEcho(t *testing.T) {
	raw := Sample()
	for i, bad := range [][]byte{
		{0xff}, bytes.Repeat([]byte(" "), 8*1024*1024+1), append(Sample(), []byte("{}")...),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1),
		bytes.Replace(raw, []byte(`"tenant_id"`), []byte(`"tenant_id":"DEMO_PRIVATE","tenant_id"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"DEMO_PRIVATE_SENSITIVE_HEADER":true,"schema"`), 1),
		bytes.Replace(raw, []byte(`"traceId"`), []byte(`"TraceId"`), 1),
		bytes.Replace(raw, []byte(`"traceId"`), []byte(`"DEMO_PRIVATE_TRACE_FIELD":true,"traceId"`), 1),
		bytes.Replace(raw, []byte(`"bomFormat"`), []byte(`"DEMO_PRIVATE_BOM_FIELD":true,"bomFormat"`), 1),
	} {
		if _, err := Evaluate(bad); err == nil || strings.Contains(err.Error(), "DEMO_PRIVATE") {
			t.Fatalf("wire guard %d", i)
		}
	}
}

func TestNoGraphNoInferenceAndEarlierDelivery(t *testing.T) {
	x := fixture(t)
	x.span().ParentID = new("")
	x.bom.Components[1].Version = new("")
	if project(t, x.raw(t)).Summary.UnknownVersions != 2 {
		t.Fatal("missing release treated as known")
	}
	x.bom.Dependencies = nil
	if project(t, x.raw(t)).Summary.Dependencies != 0 {
		t.Fatal("inferred dependency")
	}
	x = fixture(t)
	earlier := x.in.Exports[0]
	earlier.KnownAt = x.in.KnownAt.Add(-time.Minute)
	x.in.Exports = append(x.in.Exports, earlier)
	result := project(t, jsonOf(t, x.in))
	if !find(t, result, "inventory", "mcp-live", "").KnownAt.Equal(earlier.KnownAt) {
		t.Fatal("ignored earlier delivery")
	}
}

func TestRecordLimitIncludesReplays(t *testing.T) {
	p := projection{total: maxRecords}
	if err := p.add(Export{}, "", "", claim{}); err == nil || !strings.Contains(err.Error(), "portable records") {
		t.Fatal("unbounded replay")
	}
}
