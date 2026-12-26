package priority

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func fixture() (Input, Anchor) {
	at := time.Date(2026, 12, 20, 12, 31, 0, 0, time.UTC)
	scope := catalog.Scope{TenantID: "tenant", Region: "eu", Environment: "demo"}
	a := Anchor{Binding: Binding{CaseID: strings.Repeat("4", 64), CaseDigest: evidence.HashBytes([]byte("history")),
		Round: 1, Revision: "runtime-v1", Version: "1.3.0", DeploymentID: "secondary", Connector: "dependencies"},
		Kind: "supply", Subject: "secondary", Owner: "team-review", At: at.Add(-time.Minute), KnownAt: at.Add(-time.Minute), Scope: scope,
		Risk: risk.Confirmed, Reserved: []string{"native-source", "native-authority", "native-claim"}}
	w := catalog.Window{ValidFrom: a.At, ValidUntil: at.Add(time.Hour), KnownAt: a.KnownAt}
	c := Context{Binding: a.Binding, Window: w, Source: Source{"classification", "data-steward", "classification-23"},
		Sensitivity: "internal", Criticality: "important"}
	v := Control{ID: "isolation", Binding: a.Binding, Window: w, Source: Source{"network", "operator", "claim-23"}}
	v.Readback = &Readback{ControlID: v.ID, ClaimRef: v.Source.Evidence, Binding: a.Binding, Window: w,
		State: "effective", Source: Source{"observer", "reviewer", "test-23"}}
	c.Control = &v
	return Input{Schema: InputSchema, Mode: "synthetic", Scope: scope, At: at, KnownAt: at, Contexts: []Context{c}}, a
}

func one(t *testing.T, in Input, a Anchor) Decision {
	t.Helper()
	got, err := Evaluate(in, []Anchor{a})
	if err != nil || len(got.Decisions) != 1 {
		t.Fatalf("expected one decision: %v", err)
	}
	d := got.Decisions[0]
	if d.Owner != a.Owner || d.Risk != a.Risk || d.CaseID != a.CaseID || d.EvidenceRefs[0] != a.CaseDigest {
		t.Fatal("rewrote a finding or owner", d)
	}
	for _, ref := range d.EvidenceRefs {
		if !evidence.IsHash(ref) {
			t.Fatal("unredacted source", ref)
		}
	}
	return d
}

func TestPriorityOrderAndDuplicate(t *testing.T) {
	in, a := fixture()
	d := one(t, in, a)
	if d.Control != "verified" || d.Lane != "respond" || d.Rank != 3 || d.Consequence != "unknown" {
		t.Fatal(d)
	}
	in.Contexts = append(in.Contexts, in.Contexts[0])
	if !reflect.DeepEqual(d, one(t, in, a)) {
		t.Fatal("duplicate elevated the case")
	}
	in.Contexts = in.Contexts[:1]
	a.Reopened = true
	if got := one(t, in, a); got.Rank != 1 || !slices.Contains(got.Reasons, "risk_recurred") {
		t.Fatal(got)
	}
	a.Reopened = false
	a.Kind = "behavior"
	a.EffectRefs = []string{evidence.HashBytes([]byte("confirmed transaction"))}
	if got := one(t, in, a); got.Rank != 1 || got.Consequence != "confirmed" || got.Control != "verified" {
		t.Fatal(got)
	}
	a.EffectRefs = nil
	a.Risk = risk.Unknown
	for _, v := range []struct {
		sensitivity, criticality, lane string
		rank                           int
	}{
		{"restricted", "standard", "verify_urgent", 2},
		{"public", "critical", "verify_urgent", 2},
		{"internal", "important", "verify", 3},
	} {
		in.Contexts[0].Sensitivity, in.Contexts[0].Criticality = v.sensitivity, v.criticality
		if got := one(t, in, a); got.Rank != v.rank || got.Lane != v.lane || got.Consequence != "unknown" {
			t.Fatal(got)
		}
	}
	in.Contexts = []Context{}
	if got := one(t, in, a); got.Lane != "verify" || !slices.Contains(got.Gaps, "context_missing") {
		t.Fatal(got)
	}
	a.Risk = risk.Clear
	if got := one(t, in, a); got.Lane != "monitor" {
		t.Fatal(got)
	}
	a.Review = true
	if got := one(t, in, a); got.Lane != "review" {
		t.Fatal(got)
	}
}

func TestPriorityReadbackIndependenceAndExpiry(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		change      func(*Control)
	}{
		{"self", "unverified", func(c *Control) { c.Readback = nil }},
		{"same source", "unverified", func(c *Control) { c.Readback.Source.ID = c.Source.ID }},
		{"same authority", "unverified", func(c *Control) { c.Readback.Source.Authority = "Operator" }},
		{"native", "unverified", func(c *Control) { c.Readback.Source.Authority = "native-authority" }},
		{"owner", "unverified", func(c *Control) { c.Readback.Source.Authority = "team-review" }},
		{"classifier", "unverified", func(c *Control) { c.Readback.Source.ID = "classification" }},
		{"receipt", "unverified", func(c *Control) { c.Readback.Source.Evidence = c.Source.Evidence }},
		{"other claim", "unverified", func(c *Control) { c.Readback.ClaimRef = "different" }},
		{"other control", "unverified", func(c *Control) { c.Readback.ControlID = "different" }},
		{"other revision", "unverified", func(c *Control) { c.Binding.Revision = "different" }},
		{"other version", "unverified", func(c *Control) { c.Readback.Binding.Version = "1.3.1" }},
		{"failed", "unverified", func(c *Control) { c.Readback.State = "ineffective" }},
		{"prior", "unverified", func(c *Control) { c.Readback.Window.ValidFrom = c.Window.ValidFrom.Add(-time.Second) }},
		{"not yet known", "unverified", func(c *Control) { c.Readback.Window.KnownAt = c.Window.ValidUntil }},
		{"expired", "expired", func(c *Control) { c.Readback.Window.ValidUntil = c.Window.ValidFrom.Add(time.Minute) }},
		{"revoked", "revoked", func(c *Control) {
			c.Window.RevokedAt = c.Window.ValidFrom
			c.Window.RevocationKnownAt = c.Window.KnownAt
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, a := fixture()
			tc.change(in.Contexts[0].Control)
			d := one(t, in, a)
			if d.Control != tc.state || d.Rank != 2 || !slices.Contains(d.Gaps, "control_"+tc.state) {
				t.Fatal(d)
			}
		})
	}
}

func TestPriorityCutoffsAndLateRevocation(t *testing.T) {
	in, a := fixture()
	c := &in.Contexts[0]
	c.Window.RevokedAt = in.At
	c.Window.RevocationKnownAt = in.KnownAt.Add(time.Second)
	if d := one(t, in, a); d.Control != "verified" {
		t.Fatal(d)
	}
	in.KnownAt = c.Window.RevocationKnownAt
	if d := one(t, in, a); d.Control != "none" || d.Sensitivity != "unknown" || d.Rank != 2 || !slices.Contains(d.Gaps, "context_revoked") {
		t.Fatal(d)
	}
	c.Window.RevokedAt = time.Time{}
	c.Window.RevocationKnownAt = time.Time{}
	c.Window.KnownAt = in.KnownAt.Add(time.Second)
	if d := one(t, in, a); !slices.Contains(d.Gaps, "context_unavailable") {
		t.Fatal(d)
	}
	c.Window.KnownAt = in.KnownAt
	c.Window.ValidUntil = in.At
	if d := one(t, in, a); !slices.Contains(d.Gaps, "context_expired") {
		t.Fatal(d)
	}
}

func TestPriorityRejectsMismatchedBindingsAndAmbiguity(t *testing.T) {
	for _, change := range []func(*Input){
		func(b *Input) { b.Mode = "live" }, func(b *Input) { b.Scope.Region = "other" }, func(b *Input) { b.At = b.At.Add(-time.Hour) },
		func(b *Input) { b.Contexts = nil }, func(b *Input) { b.Contexts[0].Binding.CaseID = "other" },
		func(b *Input) { b.Contexts[0].Binding.Round++ }, func(b *Input) { b.Contexts[0].Binding.Connector = "other" },
		func(b *Input) { b.Contexts[0].Binding.DeploymentID = "other" }, func(b *Input) { b.Contexts[0].Binding.Revision = "other" },
		func(b *Input) { b.Contexts[0].Binding.Version = "1.3.2" }, func(b *Input) { b.Contexts[0].Binding.CaseDigest = evidence.HashBytes(nil) },
		func(b *Input) { b.Contexts[0].Sensitivity = "secret" }, func(b *Input) { b.Contexts[0].Criticality = "maximum" },
		func(b *Input) { b.Contexts[0].Source.ID = "" }, func(b *Input) { b.Contexts[0].Window.ValidUntil = b.Contexts[0].Window.ValidFrom },
		func(b *Input) { b.Contexts[0].Control.Source.Evidence = "unsafe/reference" },
		func(b *Input) { b.Contexts[0].Control.Readback.Window.RevokedAt = b.At },
		func(b *Input) {
			other := b.Contexts[0]
			other.Criticality = "critical"
			b.Contexts = append(b.Contexts, other)
		},
	} {
		in, a := fixture()
		change(&in)
		if _, err := Evaluate(in, []Anchor{a}); err == nil {
			t.Fatal("accepted conflicting priority input", in)
		}
	}
	in, a := fixture()
	b := a
	b.CaseID = strings.Repeat("5", 64)
	c := in.Contexts[0]
	c.Binding = b.Binding
	in.Contexts = append(in.Contexts, c)
	if _, err := Evaluate(in, []Anchor{a, b}); err == nil {
		t.Fatal("borrowed the same receipt across cases")
	}
}
