package catalog

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func exercise(t *testing.T) Input {
	t.Helper()
	in, err := decode(Sample())
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func project(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Evaluate(jsonOf(t, in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func source(t *testing.T, in Input, id string) *Source {
	t.Helper()
	for i, v := range in.Sources {
		if v.ID == id {
			return &in.Sources[i]
		}
	}
	t.Fatalf("unknown fixture source %s", id)
	return nil
}

func batch(t *testing.T, in Input, id string) *Batch {
	t.Helper()
	for i, v := range in.Batches {
		if v.SourceID == id {
			return &in.Batches[i]
		}
	}
	t.Fatalf("unknown fixture batch %s", id)
	return nil
}

func mapping(t *testing.T, in Input, sourceID, assetID string) *Binding {
	t.Helper()
	for i, b := range in.Bindings {
		if b.SourceID == sourceID && b.AssetID == assetID {
			return &in.Bindings[i]
		}
	}
	t.Fatalf("unknown mapping %s/%s", sourceID, assetID)
	return nil
}

func check(t *testing.T, r Report, id, rule, want string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.AssetID == id && f.RuleID == rule {
			if f.Decision != want {
				t.Fatalf("%s/%s expected %s got %+v", id, rule, want, f)
			}
			return f
		}
	}
	t.Fatalf("missing check %s/%s", id, rule)
	return Finding{}
}

func TestSampleCountsCoverageAndDistinctImpact(t *testing.T) {
	r, err := Evaluate(Sample())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%+v, %d controls, %d checks, %d relationships", r.Summary, len(r.Rules), len(r.Findings), len(r.Relations))
	want := Summary{Registered: 21, Covered: 19, Risks: 8, Pending: 2, Unclaimed: 1}
	if len(r.Kinds) != 16 || len(r.Rules) != 20 || len(r.Assets) != 21 || r.Summary != want {
		t.Fatalf("summary %+v, gaps %+v", r.Summary, r.Gaps)
	}
	if r.TenantID != "example-enterprise" || r.Region != "eu-demo" || r.Environment != "prod-sim" {
		t.Fatal(r.Scope)
	}
	for _, id := range []string{"mcp-live", "mcp-secondary"} {
		check(t, r, id, "MCP-01", risk)
	}
	check(t, r, "mcp-unknown", "MCP-01", pending)
	check(t, r, "agent-ops", "RUN-01", risk)
	check(t, r, "agent-ops", "DLP-01", expected)
	check(t, r, "support-docs", "RAG-01", risk)
	check(t, r, "support-principal", "IAM-01", risk)
	check(t, r, "support-memory", "MEM-01", expected)
	if check(t, r, "support-memory", "MEM-02", pending).Reason != "source_stale" {
		t.Fatal("stale audit lost")
	}
	if check(t, r, "agent-support", "DLP-01", risk).Observed != "external-assistant" {
		t.Fatal("wrong transfer target")
	}
	for _, s := range r.Sources {
		if s.ID == "memory-audit" {
			if s.State != "stale" || s.Registered != 1 || s.Covered != 0 {
				t.Fatal(s)
			}
		} else if s.State != "reported" {
			t.Fatal(s)
		}
	}
	n := map[string]int{}
	for _, edge := range r.Relations {
		n[edge.Level]++
		if edge.From == "agent-ops" && edge.Level != "potential" {
			t.Fatal("declared access became an observed action")
		}
		if edge.Level == "business_effect" && (edge.To != "helpdesk" || !slices.Contains(edge.Evidence, "call-ticket-03")) {
			t.Fatal(edge)
		}
		if edge.Level == "transferred" && (edge.To != "external-assistant" || !slices.Contains(edge.Evidence, "outbound-02")) {
			t.Fatal(edge)
		}
	}
	if n["potential"] != 22 || n["called"] != 3 || n["business_effect"] != 1 || n["transferred"] != 1 {
		t.Fatal(n)
	}
	for _, b := range r.Bindings {
		if !b.Covers(r.At.Add(-30*time.Minute), r.At.Add(-30*time.Minute)) || !b.Covers(r.At, r.KnownAt) {
			t.Fatal(b)
		}
	}
	for _, a := range r.Assets {
		if a.ID == "mcp-live" && len(a.Connectors) != 3 {
			t.Fatalf("connectors %+v", a)
		}
	}
	if strings.Contains(string(jsonOf(t, r)), "T-17") || strings.Contains(string(jsonOf(t, r)), "demo-eu") {
		t.Fatal("unrelated refund appeared")
	}
}

func TestDeterministicReplay(t *testing.T) {
	in := exercise(t)
	want := jsonOf(t, project(t, in))
	slices.Reverse(in.Assets)
	slices.Reverse(in.Sources)
	slices.Reverse(in.Kinds)
	slices.Reverse(in.Bindings)
	slices.Reverse(in.Rules)
	slices.Reverse(in.Batches)
	for _, b := range in.Batches {
		slices.Reverse(b.Links)
		slices.Reverse(b.Facts)
	}
	in.Batches = append(in.Batches, in.Batches[0])
	got := jsonOf(t, project(t, in))
	if !bytes.Equal(want, got) {
		t.Fatal("input order or repeated delivery changed the projection")
	}
}

func TestDataOnlyExtension(t *testing.T) {
	in := exercise(t)
	kind := "browser_worker"
	a := Registration{ID: "managed-desktop", Kind: kind, Name: "桌面助手", Owner: "it-team"}
	in.Kinds = append(in.Kinds, Kind{ID: kind, Title: Text{"Managed browser", "受管浏览器"}})
	in.Assets = append(in.Assets, a)
	b := *mapping(t, in, "registry", "agent-support")
	b.AssetID, b.ExternalRef, b.BindingID, b.Evidence = a.ID, "desktop-01", "desktop-v1", "binding-desktop"
	in.Bindings = append(in.Bindings, b)
	snap := batch(t, in, "registry")
	snap.Facts = append(snap.Facts, Fact{ExternalRef: b.ExternalRef, BindingID: b.BindingID, Evidence: "policy-desktop", Attributes: map[string]string{"profile": "shared", "ttl": "61"}})
	initial := project(t, in)
	if initial.Summary.Covered != 19 || !slices.ContainsFunc(initial.Gaps, func(g Gap) bool { return g.Subject == a.ID && g.Reason == "no_applicable_control" }) {
		t.Fatal("untested kind counted as covered")
	}
	rule := Rule{ID: "DESK-1", Revision: "v1", Kinds: []string{kind}, Title: Text{"Isolated browser", "浏览器隔离"}, Severity: "high", SourceID: "registry", Field: "profile", Operator: "one_of", Values: []string{"isolated"}, Action: Text{"Use an isolated profile.", "改用独立配置。"}}
	in.Rules = append(in.Rules, rule)
	rule.ID, rule.Field, rule.Operator, rule.Values = "DESK-2", "ttl", "at_most", []string{"60"}
	in.Rules = append(in.Rules, rule)
	r := project(t, in)
	check(t, r, a.ID, "DESK-1", risk)
	id := check(t, r, a.ID, "DESK-2", risk).ID
	snap.Facts[len(snap.Facts)-1].Attributes["ttl"] = "60"
	in.Rules[len(in.Rules)-1].Revision = "v2"
	next := project(t, in)
	if check(t, next, a.ID, "DESK-2", expected).ID != id || next.Summary.Covered != 20 {
		t.Fatal("rule or asset identity changed")
	}
}
