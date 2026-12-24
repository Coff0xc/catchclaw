package catalog

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func hasGap(r Report, reason string) bool {
	return slices.ContainsFunc(r.Gaps, func(g Gap) bool { return g.Reason == reason })
}

func hasLevel(r Report, level string) bool {
	return slices.ContainsFunc(r.Relations, func(e Relation) bool { return e.Level == level })
}

func TestEffectiveTimeAndLateCorrection(t *testing.T) {
	in := exercise(t)
	original := batch(t, in, "gateway")
	corrected := *original
	corrected.ID = "gateway-replacement"
	corrected.Facts = []Fact{{Evidence: "corrected", ExternalRef: original.Facts[0].ExternalRef, BindingID: original.Facts[0].BindingID, Attributes: map[string]string{"authentication": "required"}}}
	corrected.KnownAt = in.KnownAt.Add(time.Minute)
	in.Batches = append(in.Batches, corrected)
	r := project(t, in)
	check(t, r, "support-mcp", "NET-01", risk)
	if bytes.Contains(jsonOf(t, r), []byte("corrected")) {
		t.Fatal("future knowledge leaked")
	}
	in.KnownAt = corrected.KnownAt
	got := check(t, project(t, in), "support-mcp", "NET-01", expected)
	if !slices.Contains(got.Evidence, "corrected") || !slices.Contains(got.Evidence, mapping(t, in, "gateway", "support-mcp").Evidence) {
		t.Fatal(got)
	}

	// A late older batch and a future batch cannot displace this correction.
	older := *batch(t, in, "gateway")
	older.ID = "older"
	older.At = older.At.Add(-time.Minute)
	older.KnownAt = in.KnownAt.Add(time.Minute)
	ahead := older
	ahead.ID = "future"
	ahead.At = in.At.Add(time.Minute)
	in.Batches = append(in.Batches, older, ahead)
	in.KnownAt = older.KnownAt
	check(t, project(t, in), "support-mcp", "NET-01", expected)

	tie := corrected
	tie.ID = "tied"
	in.Batches = append(in.Batches, tie)
	conflict := project(t, in)
	if check(t, conflict, "support-mcp", "NET-01", pending).Reason != "source_conflict" || conflict.Summary.Conflicts != 1 {
		t.Fatal(conflict.Gaps)
	}
	slices.Reverse(in.Batches)
	if !bytes.Equal(jsonOf(t, conflict), jsonOf(t, project(t, in))) {
		t.Fatal("tie depends on delivery order")
	}

	// An incomplete newer snapshot creates a visible gap, never a fallback.
	partial := corrected
	partial.ID, partial.At, partial.Complete = "partial", in.At, false
	in.Batches = append(in.Batches, partial)
	if check(t, project(t, in), "support-mcp", "NET-01", pending).Reason != "source_incomplete" {
		t.Fatal("partial snapshot masked")
	}
	in.Batches = slices.DeleteFunc(in.Batches, func(b Batch) bool { return b.SourceID == "gateway" })
	if check(t, project(t, in), "support-mcp", "NET-01", pending).Reason != "source_not_observed" {
		t.Fatal("missing source masked")
	}
}

func TestLateRevocationAndWindowBoundaries(t *testing.T) {
	for _, test := range []struct {
		name   string
		target func(*testing.T, Input) *Window
	}{
		{"source", func(t *testing.T, in Input) *Window { return &source(t, in, "trace").Window }},
		{"binding", func(t *testing.T, in Input) *Window { return &mapping(t, in, "runtime", "agent-support").Window }},
	} {
		t.Run(test.name, func(t *testing.T) {
			in := exercise(t)
			w := test.target(t, in)
			w.RevokedAt = in.At.Add(-8 * time.Minute)
			w.RevocationKnownAt = in.KnownAt.Add(time.Minute)
			if !w.Covers(w.ValidFrom, w.KnownAt) || w.Covers(w.ValidUntil, w.ValidUntil) || w.Covers(in.At, in.At.Add(-time.Minute)) ||
				!w.Covers(in.At, in.KnownAt) || w.Covers(w.RevokedAt, w.RevocationKnownAt) {
				t.Fatal(*w)
			}
			before := project(t, in)
			if bytes.Contains(jsonOf(t, before), []byte("revoked_at")) {
				t.Fatal("unseen revocation leaked")
			}
			check(t, before, "agent-support", "DLP-01", risk)
			in.KnownAt = w.RevocationKnownAt
			after := project(t, in)
			if hasLevel(after, "called") || hasLevel(after, "transferred") || hasLevel(after, "business_effect") || !hasLevel(after, "potential") {
				t.Fatal("withdrawal did not retract dependent claims")
			}
			check(t, after, "agent-support", "DLP-01", pending)
			check(t, after, "agent-ops", "RUN-01", risk)
		})
	}
}

func TestAmbiguousBindingAndLateResolution(t *testing.T) {
	in := exercise(t)
	current := *mapping(t, in, "components", "mcp-live")
	prior := current
	prior.AssetID = "mcp-secondary"
	prior.Evidence = "former-binding"
	prior.RevokedAt = in.At.Add(-10 * time.Minute)
	prior.RevocationKnownAt = in.KnownAt.Add(time.Minute)
	in.Bindings = append(in.Bindings, prior)
	r := project(t, in)
	if !hasGap(r, "binding_conflict") || slices.ContainsFunc(r.Bindings, func(b Binding) bool { return b.Endpoint == current.Endpoint }) {
		t.Fatal("ambiguous identity exposed")
	}
	check(t, r, "mcp-live", "MCP-01", pending)
	check(t, r, "mcp-secondary", "MCP-01", pending)
	in.KnownAt = prior.RevocationKnownAt
	r = project(t, in)
	check(t, r, "mcp-live", "MCP-01", risk)
	for _, b := range r.Bindings {
		if b.Endpoint == current.Endpoint {
			if b.Covers(prior.RevokedAt.Add(-time.Second), in.KnownAt) || b.Covers(in.At, in.At) || !b.Covers(prior.RevokedAt, in.KnownAt) {
				t.Fatal("retroactive match", b)
			}
			return
		}
	}
	t.Fatal("resolved mapping missing")
}

func TestConnectorNamespaceCollisionAndRotation(t *testing.T) {
	in := exercise(t)
	alternate := *source(t, in, "gateway")
	alternate.ID = "shadow"
	in.Sources = append(in.Sources, alternate)
	b := *mapping(t, in, "gateway", "support-mcp")
	b.SourceID, b.AssetID, b.Evidence = alternate.ID, "mcp-live", "shadow-binding"
	in.Bindings = append(in.Bindings, b)
	conflict := project(t, in)
	check(t, conflict, "support-mcp", "NET-01", pending)
	if !hasGap(conflict, "binding_conflict") {
		t.Fatal(conflict.Gaps)
	}
	in.Bindings[len(in.Bindings)-1].ValidFrom = in.At.Add(time.Minute)
	r := project(t, in)
	check(t, r, "support-mcp", "NET-01", risk)
	for _, v := range r.Bindings {
		if v.SourceID == "gateway" && !v.ValidUntil.Equal(in.At.Add(time.Minute)) {
			t.Fatal("crossed scheduled replacement", v)
		}
	}
	old := mapping(t, in, "gateway", "support-mcp")
	old.BindingID = "rotated"
	r = project(t, in)
	check(t, r, "support-mcp", "NET-01", pending)
	if r.Summary.Unclaimed != 2 {
		t.Fatal("same name joined after rotation", r.Summary)
	}
}

func TestIndependentClaims(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		mutate       func(*testing.T, Input)
	}{
		{"same-authority", "unconfirmed_call", func(t *testing.T, in Input) {
			source(t, in, "egress").Authority = strings.ToUpper(source(t, in, "trace").Authority)
		}},
		{"orphan-receipt", "unconfirmed_call", func(t *testing.T, in Input) { batch(t, in, "egress").Links[0].CallRef = "missing" }},
		{"wrong-operation", "unconfirmed_call", func(t *testing.T, in Input) { batch(t, in, "egress").Links[0].OperationRef = "ticket-03" }},
		{"wrong-target", "unconfirmed_call", func(t *testing.T, in Input) {
			batch(t, in, "egress").Links[0].To = mapping(t, in, "registry", "model-live").Endpoint
		}},
		{"early-receipt", "unconfirmed_call", func(t *testing.T, in Input) { batch(t, in, "egress").Links[0].At = in.At.Add(-7 * time.Minute) }},
		{"unknown-target", "unresolved_destination", func(t *testing.T, in Input) { batch(t, in, "egress").Links[0].To.BindingID = "unknown" }},
		{"unknown-actor", "unclaimed", func(t *testing.T, in Input) { batch(t, in, "egress").Links[0].From.BindingID = "unknown" }},
		{"out-of-window-event", "outside_observation_window", func(t *testing.T, in Input) { source(t, in, "egress").MaxAgeSeconds = 60 }},
		{"reused-receipt", "receipt_conflict", func(t *testing.T, in Input) {
			b := batch(t, in, "egress")
			l := b.Links[0]
			l.Evidence = "duplicate-result"
			b.Links = append(b.Links, l)
		}},
		{"ambiguous-operation", "call_conflict", func(t *testing.T, in Input) {
			b := batch(t, in, "trace")
			l := b.Links[1]
			l.Evidence = "other-call"
			l.To.BindingID = "unmapped"
			b.Links = append(b.Links, l)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.mutate(t, in)
			r := project(t, in)
			check(t, r, "agent-support", "DLP-01", pending)
			if !hasGap(r, tc.reason) || hasLevel(r, "transferred") || !hasLevel(r, "business_effect") {
				t.Fatalf("unexpected claims %+v", r.Gaps)
			}
		})
	}
}

func TestAbsenceRequiresScopeAndPositiveRiskSurvivesGap(t *testing.T) {
	in := exercise(t)
	b := batch(t, in, "design")
	b.Links = slices.DeleteFunc(b.Links, func(l Link) bool { return l.Kind == "assumes" })
	check(t, project(t, in), "agent-ops", "IAM-02", risk)
	b.Subjects = nil
	r := project(t, in)
	check(t, r, "agent-ops", "IAM-02", pending)
	check(t, r, "agent-ops", "RUN-01", risk)
	if !slices.ContainsFunc(r.Assets, func(a Asset) bool { return a.ID == "agent-ops" && a.Decision == risk }) {
		t.Fatal("unrelated gap hid verified risk")
	}
	batch(t, in, "egress").Subjects = nil
	r = project(t, in)
	check(t, r, "agent-support", "DLP-01", risk)
	check(t, r, "agent-ops", "DLP-01", pending)
}

func TestQuarantineFactConflictAndInvalidNumbers(t *testing.T) {
	in := exercise(t)
	b := batch(t, in, "registry")
	i := slices.IndexFunc(b.Facts, func(v Fact) bool { return v.ExternalRef == "ref-agent-ops" })
	b.Facts[i].Attributes["budget"] = "NaN"
	if check(t, project(t, in), "agent-ops", "RUN-01", pending).Reason != "invalid_number" {
		t.Fatal("invalid number accepted")
	}
	second := b.Facts[i]
	second.Evidence = "second-budget"
	second.Attributes = map[string]string{"budget": "5000"}
	b.Facts = append(b.Facts, second)
	r := project(t, in)
	if !hasGap(r, "fact_conflict") || check(t, r, "agent-ops", "RUN-01", pending).Reason != "ambiguous_observation" {
		t.Fatal(r.Gaps)
	}
	check(t, r, "agent-support", "RUN-01", expected)
}

func TestScopedStableIdentity(t *testing.T) {
	in := exercise(t)
	before := project(t, in)
	source(t, in, "registry").Connector = "replacement-registry"
	for i := range in.Assets {
		in.Assets[i].Name = "Same display name"
	}
	renamed := project(t, in)
	if renamed.Assets[0].Key != before.Assets[0].Key || renamed.Assets[0].Key == renamed.Assets[1].Key {
		t.Fatal("identity relies on display names")
	}
	in.Region = "us-demo"
	for i := range in.Batches {
		in.Batches[i].Scope = in.Scope
	}
	other := project(t, in)
	if other.Assets[0].Key == before.Assets[0].Key || other.Findings[0].ID == before.Findings[0].ID || other.Relations[0].ID == before.Relations[0].ID {
		t.Fatal("scope keys collided")
	}
}
