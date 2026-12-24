package catalog

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestRejectUntrustedCatalog(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *Input)
	}{
		{"foreign-schema", func(t *testing.T, in *Input) { in.Schema = ReportSchema }},
		{"live-mode", func(t *testing.T, in *Input) { in.Mode = "production" }},
		{"source-scope", func(t *testing.T, in *Input) { in.Batches[0].TenantID = "other" }},
		{"source-region", func(t *testing.T, in *Input) { in.Batches[0].Region = "other" }},
		{"source-environment", func(t *testing.T, in *Input) { in.Batches[0].Environment = "other" }},
		{"source-data-class", func(t *testing.T, in *Input) { in.Batches[0].DataClass = "customer" }},
		{"unknown-source", func(t *testing.T, in *Input) { in.Batches[0].SourceID = "missing" }},
		{"unknown-actor-source", func(t *testing.T, in *Input) { batch(t, *in, "trace").Subjects[0].SourceID = "missing" }},
		{"invalid-grant", func(t *testing.T, in *Input) { in.Sources[0].RevokedAt = in.At }},
		{"invalid-cutoff", func(t *testing.T, in *Input) { in.KnownAt = in.At.Add(-time.Second) }},
		{"unregistered-asset", func(t *testing.T, in *Input) { in.Bindings[0].AssetID = "missing" }},
		{"partial-supplier-key", func(t *testing.T, in *Input) { mapping(t, *in, "components", "mcp-live").AdvisoryID = "" }},
		{"mixed-case-keys", func(t *testing.T, in *Input) { mapping(t, *in, "components", "mcp-live").RouteRef = "route" }},
		{"invalid-route", func(t *testing.T, in *Input) { mapping(t, *in, "gateway", "support-mcp").RouteRef = "url/invalid" }},
		{"duplicate-asset", func(t *testing.T, in *Input) { in.Assets = append(in.Assets, in.Assets[0]) }},
		{"duplicate-kind", func(t *testing.T, in *Input) { in.Kinds = append(in.Kinds, in.Kinds[0]) }},
		{"duplicate-rule", func(t *testing.T, in *Input) { in.Rules = append(in.Rules, in.Rules[0]) }},
		{"duplicate-source", func(t *testing.T, in *Input) { in.Sources = append(in.Sources, in.Sources[0]) }},
		{"duplicate-fact", func(t *testing.T, in *Input) { b := batch(t, *in, "registry"); b.Facts = append(b.Facts, b.Facts[0]) }},
		{"duplicate-link", func(t *testing.T, in *Input) { b := batch(t, *in, "trace"); b.Links = append(b.Links, b.Links[0]) }},
		{"batch-id-reuse", func(t *testing.T, in *Input) {
			b := in.Batches[0]
			b.Complete = false
			in.Batches = append(in.Batches, b)
		}},
		{"wrong-source-role", func(t *testing.T, in *Input) { batch(t, *in, "design").Facts = batch(t, *in, "registry").Facts }},
		{"unknown-role", func(t *testing.T, in *Input) { in.Sources[0].Role = "custom" }},
		{"self-confirmed", func(t *testing.T, in *Input) { l := &batch(t, *in, "ledger").Links[0]; l.CallRef = l.Evidence }},
		{"potential-with-receipt", func(t *testing.T, in *Input) { batch(t, *in, "design").Links[0].ResultRef = "pretend" }},
		{"missing-link-time", func(t *testing.T, in *Input) { batch(t, *in, "trace").Links[0].At = time.Time{} }},
		{"future-event", func(t *testing.T, in *Input) { batch(t, *in, "trace").Links[0].At = in.At }},
		{"unbounded-text", func(t *testing.T, in *Input) { in.Assets[0].Name = "not\na label" }},
		{"null-attributes", func(t *testing.T, in *Input) { batch(t, *in, "registry").Facts[0].Attributes = nil }},
		{"raw-attribute", func(t *testing.T, in *Input) {
			batch(t, *in, "registry").Facts[0].Attributes["input"] = "free text is not allowed"
		}},
		{"invalid-operator", func(t *testing.T, in *Input) { in.Rules[0].Operator = "execute" }},
		{"no-action", func(t *testing.T, in *Input) { in.Rules[0].Action.ZH = "" }},
		{"wrong-role-operator", func(t *testing.T, in *Input) { in.Rules[0].SourceID = "trace" }},
		{"invalid-limit", func(t *testing.T, in *Input) { in.Rules[0].Operator = "at_most"; in.Rules[0].Values = []string{"-10"} }},
		{"duplicate-selection", func(t *testing.T, in *Input) { in.Rules[0].Kinds = []string{"agent", "agent"} }},
		{"null-rules", func(t *testing.T, in *Input) { in.Rules = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.mutate(t, &in)
			if _, err := Evaluate(jsonOf(t, in)); err == nil {
				t.Fatal("untrusted document accepted")
			}
		})
	}
}

func TestRejectAmbiguousWireFormat(t *testing.T) {
	raw := Sample()
	for i, bad := range [][]byte{
		{0xff}, bytes.Repeat([]byte(" "), 8*1024*1024+1),
		append(Sample(), []byte("{}")...),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"schema":"duplicate","schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"extension":true,"schema"`), 1),
	} {
		if _, err := Evaluate(bad); err == nil {
			t.Fatalf("accepted wire variant %d", i)
		}
	}
}

func TestExpandedWorkLimits(t *testing.T) {
	in := exercise(t)
	for i := 0; i < 1000; i++ {
		in.Assets = append(in.Assets, Registration{ID: fmt.Sprintf("another-%d", i), Kind: "agent", Name: "Helper"})
	}
	for i := 0; i < 20; i++ {
		r := in.Rules[0]
		r.ID = fmt.Sprintf("rule-%d", i)
		in.Rules = append(in.Rules, r)
	}
	if _, err := in.validate(); err == nil {
		t.Fatal("unbounded policy fanout")
	}
	in = exercise(t)
	b := batch(t, in, "design")
	b.Subjects = make([]Endpoint, maxRows+1)
	if _, err := in.validate(); err == nil {
		t.Fatal("unbounded snapshot")
	}
}

func TestMissingOwnerAndUnusedPolicy(t *testing.T) {
	in := exercise(t)
	in.Assets[0].Owner = ""
	in.Kinds = append(in.Kinds, Kind{ID: "unseen", Title: Text{EN: "Unseen", ZH: "尚未接入"}})
	in.Rules[0].Kinds = []string{"unseen"}
	r := project(t, in)
	if !hasGap(r, "unassigned_owner") || !hasGap(r, "no_registered_assets") {
		t.Fatal(r.Gaps)
	}
}

func TestConcurrentEvaluationIsIndependent(t *testing.T) {
	copyOfSample := Sample()
	copyOfSample[0] = '!'
	if Sample()[0] == '!' {
		t.Fatal("mutable embedded fixture")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			r, err := Evaluate(Sample())
			if err != nil || r.Summary.Covered != 19 || !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.RuleID == "GOV-01" }) {
				t.Errorf("inconsistent result %+v %v", r.Summary, err)
			}
		})
	}
	wg.Wait()
}
