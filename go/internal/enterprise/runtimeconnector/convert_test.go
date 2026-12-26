package runtimeconnector_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

var now = time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)

type obj = map[string]any
type sample struct {
	policy ingest.Policy
	reg    rc.Registration
	native obj
}

func raw(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixture(t *testing.T) *sample {
	t.Helper()
	f := &sample{}
	for name, p := range map[string]any{"policy": &f.policy, "registration": &f.reg, "traces.otlp": &f.native} {
		if err := json.Unmarshal(raw(t, name), p); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *sample) resource() obj  { return f.native["resourceSpans"].([]any)[0].(obj) }
func (f *sample) scope() obj     { return f.resource()["scopeSpans"].([]any)[0].(obj) }
func (f *sample) spans() []any   { return f.scope()["spans"].([]any) }
func (f *sample) span(n int) obj { return f.spans()[n].(obj) }

func (f *sample) convert(t *testing.T) (rc.Result, error) {
	t.Helper()
	c, err := rc.Open(encode(t, f.policy), encode(t, f.reg), now)
	if err != nil {
		return rc.Result{}, err
	}
	return c.Convert(encode(t, f.native), now)
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T) *rc.Connector {
	t.Helper()
	c, err := rc.Open(raw(t, "policy"), raw(t, "registration"), now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNativeProjection(t *testing.T) {
	c := open(t)
	data := raw(t, "traces.otlp")
	result, err := c.Convert(data, now)
	if err != nil || result.Calls != 2 || result.Skipped != 1 || result.Duplicates != 1 {
		t.Fatalf("projection counters: %d/%d/%d %v", result.Calls, result.Skipped, result.Duplicates, err)
	}
	f := fixture(t)
	route, err := f.policy.AuthorizeRuntime(f.reg.Source.ID, f.reg.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeRuntime(route, result.Data, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	run := batch.Run
	if len(batch.Observations) != 2 || run.Format != ingest.ToolCallsSchema || run.Sampling != "unknown" || run.Completeness != "complete" ||
		run.Purpose != ingest.RuntimePurpose || run.Scope != f.reg.Source.Scope || !run.StartedAt.Equal(f.reg.WindowStart) || !run.EndedAt.Equal(f.reg.WindowEnd) ||
		run.BatchID != "sha256:0babe5cc11bb844f02ba325ecd5d10b2e408041a094a459caa3fa382e89b2745" {
		t.Fatal("runtime envelope or stable projection changed")
	}
	for _, obs := range batch.Observations {
		var call ingest.ToolCall
		if ingest.DecodeDocument(obs.Facts, &call) != nil {
			t.Fatal("not a tool observation")
		}
		i := slices.IndexFunc(f.reg.Bindings, func(b rc.Binding) bool { return b.SpanID == call.SpanID })
		if i < 0 {
			t.Fatal("span outside operator registration")
		}
		b := f.reg.Bindings[i]
		if obs.Kind != ingest.ToolCallKind || obs.Lineage.Trust != "reported" || obs.ExternalEventID != b.TraceID+"/"+b.SpanID ||
			!obs.ObservedAt.Equal(f.reg.WindowStart.Add(time.Duration(i+1)*time.Minute+37*time.Nanosecond)) ||
			!obs.IngestedAt.Equal(now.Add(time.Minute)) || call.Activity != b.Activity || call.CorrelationID != b.CorrelationID ||
			call.ModelCallID != "" || call.Decision != "" || call.Probe != nil || call.SpanOperation != "execute_tool" {
			t.Fatal("lost time or attribution, or inferred another evidence class")
		}
	}
	for _, forbidden := range []string{"PRIVATE-FIXTURE", "tool.call.", "tool_decision", "arguments", "lookup_order", "request_refund", "authorization", "operator-link", "prompt", "service.name", "headers", "status"} {
		if bytes.Contains(result.Data, []byte(forbidden)) || bytes.Contains(encode(t, batch), []byte(forbidden)) {
			t.Fatal("private or unapproved attribute retained")
		}
	}
	// Neither filtered values, file order, duplicate spans, integer timestamp
	// encoding nor the clock of this read influence the runtime identity.
	masked := bytes.ReplaceAll(data, []byte("PRIVATE-FIXTURE"), []byte("DIFFERENT-FIXTURE"))
	if err := json.Unmarshal(masked, &f.native); err != nil {
		t.Fatal(err)
	}
	f.span(0)["startTimeUnixNano"] = json.Number(f.span(0)["startTimeUnixNano"].(string))
	f.span(0)["name"] = "different private name"
	f.span(0)["flags"] = 1
	f.scope()["spans"] = f.spans()[:3]
	slices.Reverse(f.spans())
	slices.Reverse(f.reg.Bindings)
	second, err := f.convert(t)
	if err != nil || !bytes.Equal(result.Data, second.Data) || second.Duplicates != 0 {
		t.Fatalf("redelivery changed bytes: %v", err)
	}
	again, err := c.Convert(data, now.Add(time.Hour))
	if err != nil || !bytes.Equal(again.Data, result.Data) {
		t.Fatal("local conversion time changed evidence")
	}
}

func TestFailClosedJSON(t *testing.T) {
	c := open(t)
	body := string(raw(t, "traces.otlp"))
	for name, payload := range map[string][]byte{
		"duplicate key":     []byte(strings.Replace(body, "\"kind\": 1", "\"kind\": 3, \"kind\": 1", 1)),
		"case alias":        []byte(strings.Replace(body, "\"kind\": 1", "\"Kind\": 1, \"kind\": 1", 1)),
		"incorrect field":   []byte(strings.Replace(body, "startTimeUnixNano", "start_time_unix_nano", 1)),
		"trailing document": []byte(body + "{}"),
		"bad encoding":      append([]byte(body), 255),
		"excessive depth":   []byte(strings.Repeat("{\"child\":", 40) + "{}" + strings.Repeat("}", 40)),
		"oversize":          bytes.Repeat([]byte("x"), rc.MaxDocumentBytes+1),
		"no groups":         []byte("{\"resourceSpans\":[]}"),
	} {
		t.Run(name, func(t *testing.T) {
			r, err := c.Convert(payload, now)
			if err == nil || r.Data != nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
				t.Fatal("invalid document escaped or leaked")
			}
		})
	}
	reg := string(raw(t, "registration"))
	for _, edit := range []string{
		strings.Replace(reg, "\"revoked\": false,", "", 1),
		strings.Replace(reg, "\"revoked\": false", "\"revoked\": null", 1),
		strings.Replace(reg, "\"revoked\": false", "\"revoked\": true, \"revoked\": false", 1),
		strings.Replace(reg, "\"revoked\": false", "\"Revoked\": true, \"revoked\": false", 1),
		strings.Replace(reg, "\"revoked\": false", "\"tool_decision\": \"PRIVATE-FIXTURE\", \"revoked\": false", 1),
	} {
		if _, err := rc.Open(raw(t, "policy"), []byte(edit), now); err == nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") {
			t.Fatal("ambiguous registration accepted or echoed")
		}
	}
}
