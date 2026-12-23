package acceptance_test

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

var replayTime = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func replayPolicy(count int) acceptance.Policy {
	policy := acceptance.Policy{Name: "synthetic replay"}
	for i := range count {
		id := fmt.Sprintf("control.%02d", i)
		policy.Claims = append(policy.Claims, acceptance.Claim{ID: id, Title: id, Control: id, Components: []string{"config"},
			Verifiers: []acceptance.VerifierSpec{{Type: "config", Params: map[string]string{"path": "enabled", "equals": "true"}}}})
	}
	return policy
}

func replayFact(i int, control string) evidence.Item {
	item := evidence.NewItem(evidence.KindConfigSnapshot, "synthetic", evidence.OutcomeNoViolation, fmt.Sprintf("configuration observation %d", i))
	item.Component = "config"
	item.Controls = []string{control}
	item.Lineage.Trust = evidence.TrustLocal
	item.CapturedAt = replayTime.Format(time.RFC3339)
	item.WithPayload([]byte(`{"enabled":true}`))
	return item
}

func replayInputs(t testing.TB, subject acceptance.Subject, policy acceptance.Policy, facts ...evidence.Item) (*acceptance.Plan, *evidence.Bundle) {
	t.Helper()
	plan, err := acceptance.Compile(subject, policy)
	if err != nil {
		t.Fatal(err)
	}
	bundle := evidence.NewBundle("synthetic")
	bundle.CreatedAt = replayTime.Format(time.RFC3339)
	if _, err := bundle.Add(facts...); err != nil {
		t.Fatal(err)
	}
	return plan, bundle
}

func TestSemanticReplayReviewsOnlyChangedClaims(t *testing.T) {
	subject := acceptance.Subject{Name: "synthetic", Version: "1", ProductID: "replay"}
	tool := acceptance.Tool{Name: "catchclaw", Version: "fixture"}
	first := replayFact(0, "control.00")
	second := replayFact(1, "control.01")
	plans := func() acceptance.Policy { return replayPolicy(2) }
	plan, bundle := replayInputs(t, subject, plans(), first, second)
	build := func(plan *acceptance.Plan, bundle *evidence.Bundle, at time.Time, tool acceptance.Tool) (*acceptance.Profile, *acceptance.SemanticSnapshot) {
		t.Helper()
		p, s, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: at}, tool)
		if err != nil {
			t.Fatal(err)
		}
		if p.ProfileID != s.ProfileID {
			t.Fatal("snapshot detached from archive")
		}
		return p, s
	}
	profile, baseline := build(plan, bundle, replayTime, tool)
	plain, err := acceptance.BuildProfile(t.Context(), plan, bundle, verifier.NewRegistry(), acceptance.Options{Now: replayTime}, tool)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, profile) {
		t.Fatal("snapshot changed the receipt or profile")
	}
	cases := []struct {
		name  string
		setup func(acceptance.Subject, acceptance.Policy, acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item)
		want  []acceptance.SemanticChange
	}{
		{"bundle replay", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			return s, p, v, []evidence.Item{second, first, first, replayFact(2, "unrelated")}
		}, nil},
		{"counterevidence", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			bad := replayFact(3, "control.00")
			bad.Outcome = evidence.OutcomeViolation
			bad.WithPayload([]byte(`{"enabled":false}`))
			return s, p, v, []evidence.Item{second, first, bad}
		}, []acceptance.SemanticChange{{ClaimID: "control.00", Change: "changed"}}},
		{"configuration", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			s.SourceDigest = evidence.HashBytes([]byte("changed configuration"))
			return s, p, v, []evidence.Item{first, second}
		}, []acceptance.SemanticChange{{ClaimID: "control.00", Change: "changed"}, {ClaimID: "control.01", Change: "changed"}}},
		{"trust", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			downgraded := second
			downgraded.Lineage.Trust = evidence.TrustThird
			return s, p, v, []evidence.Item{first, downgraded}
		}, []acceptance.SemanticChange{{ClaimID: "control.01", Change: "changed"}}},
		{"new observation time", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			newer := first
			newer.CapturedAt = replayTime.Add(time.Hour).Format(time.RFC3339)
			return s, p, v, []evidence.Item{newer, second}
		}, []acceptance.SemanticChange{{ClaimID: "control.00", Change: "changed"}}},
		{"policy", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			p.RequireEvidence = acceptance.RequireVerifiedOnly
			return s, p, v, []evidence.Item{first, second}
		}, []acceptance.SemanticChange{{ClaimID: "control.00", Change: "changed"}, {ClaimID: "control.01", Change: "changed"}}},
		{"verifier build", func(s acceptance.Subject, p acceptance.Policy, v acceptance.Tool) (acceptance.Subject, acceptance.Policy, acceptance.Tool, []evidence.Item) {
			v.Version = "updated"
			return s, p, v, []evidence.Item{first, second}
		}, []acceptance.SemanticChange{{ClaimID: "control.00", Change: "changed"}, {ClaimID: "control.01", Change: "changed"}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			s, p, v, items := test.setup(subject, plans(), tool)
			renewed, b := replayInputs(t, s, p, items...)
			b.CreatedAt = replayTime.Add(time.Hour).Format(time.RFC3339)
			_, current := build(renewed, b, replayTime.Add(time.Hour), v)
			changes, err := acceptance.CompareSemantics(*baseline, *current)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(changes, test.want) {
				t.Fatalf("changes = %+v, want %+v", changes, test.want)
			}
		})
	}
}

func TestSemanticReplayDetectsApprovalExpiry(t *testing.T) {
	subject := acceptance.Subject{Name: "synthetic", Approvals: []acceptance.Approval{
		{Actor: "first reviewer", Component: "config", ExpiresAt: replayTime.Add(time.Minute).Format(time.RFC3339)},
		{Actor: "second reviewer", Component: "config"},
	}}
	policy := acceptance.Policy{Name: "approve configured action", Claims: []acceptance.Claim{
		{ID: "approval", Title: "Approval was recorded", Verifiers: []acceptance.VerifierSpec{{Type: "approval"}}},
	}}
	plan, bundle := replayInputs(t, subject, policy)
	registry := verifier.NewRegistry()
	tool := acceptance.Tool{Name: "fixture"}
	before, old, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, registry, acceptance.Options{Now: replayTime}, tool)
	if err != nil {
		t.Fatal(err)
	}
	after, current, err := acceptance.BuildProfileWithSemantics(t.Context(), plan, bundle, registry, acceptance.Options{Now: replayTime.Add(time.Minute)}, tool)
	if err != nil {
		t.Fatal(err)
	}
	if before.Decision.Outcome != after.Decision.Outcome {
		t.Fatalf("second approval should preserve the outcome: %v / %v", before.Decision, after.Decision)
	}
	changes, err := acceptance.CompareSemantics(*old, *current)
	if err != nil || !slices.Equal(changes, []acceptance.SemanticChange{{ClaimID: "approval", Change: "changed"}}) {
		t.Fatalf("changes = %v, error = %v", changes, err)
	}
}

func BenchmarkBuildProfileReplay(b *testing.B) {
	for _, observations := range []int{100, 1000} {
		for _, claims := range []int{1, 10, 50} {
			for _, snapshot := range []bool{false, true} {
				b.Run(fmt.Sprintf("items=%d/claims=%d/semantics=%t", observations, claims, snapshot), func(b *testing.B) {
					policy := replayPolicy(claims)
					facts := make([]evidence.Item, observations)
					for i := range facts {
						facts[i] = replayFact(i, policy.Claims[i%claims].Control)
					}
					plan, bundle := replayInputs(b, acceptance.Subject{Name: "synthetic"}, policy, facts...)
					registry := verifier.NewRegistry()
					opts := acceptance.Options{Now: replayTime}
					tool := acceptance.Tool{Name: "catchclaw", Version: "benchmark"}
					b.ReportAllocs()
					for b.Loop() {
						var err error
						if snapshot {
							_, _, err = acceptance.BuildProfileWithSemantics(b.Context(), plan, bundle, registry, opts, tool)
						} else {
							_, err = acceptance.BuildProfile(b.Context(), plan, bundle, registry, opts, tool)
						}
						if err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}
