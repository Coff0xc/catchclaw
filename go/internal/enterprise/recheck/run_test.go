package recheck

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/verifier"
)

type exercise struct {
	dir   string
	cache string
	root  *os.Root
}

func setup(t *testing.T) exercise {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "receiver")
	if err := Init(dir); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	root, err := os.OpenRoot(cache)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return exercise{dir, cache, root}
}

func (e exercise) path(name string) string { return filepath.Join(e.dir, name+".json") }

func raw(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func sample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (e exercise) run(t *testing.T, config, name string) Report {
	t.Helper()
	out, err := Run(t.Context(), e.path(config), sample(t, name), e.root, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out.Results {
		if r.FullMatch == nil || !*r.FullMatch {
			t.Fatal("missing full comparison")
		}
		if r.Status == "denied" {
			if r.Profile != nil || r.ComparisonCalls != 0 || r.VerifierCalls != 0 {
				t.Fatal("denied request read a result or invoked verification")
			}
			continue
		}
		if r.Profile == nil || r.Profile.CheckIntegrity() != nil || r.ComparisonCalls != 1 {
			t.Fatal("invalid native profile or missing independent invocation")
		}
	}
	return out
}

func (e exercise) seed(t *testing.T) Report {
	t.Helper()
	out := e.run(t, "current", "default")
	if out.Misses != 1 || out.VerifierCalls != 1 || !slices.Equal(out.Results[0].Reasons, []string{"cold"}) {
		t.Fatalf("unexpected first receipt %+v", out.Results)
	}
	return out
}

func TestHitMatchesIndependentNativeBuild(t *testing.T) {
	e := setup(t)
	initial := e.seed(t)
	hit, err := Run(t.Context(), e.path("current"), Sample(), e.root, false)
	if err != nil || hit.Hits != 1 || hit.VerifierCalls != 0 || hit.ComparisonCalls != 0 || hit.Results[0].FullMatch != nil {
		t.Fatalf("expected a verifier-free hit %v %+v", err, hit.Results)
	}
	profile := hit.Results[0].Profile
	receipt := profile.Receipts[0]
	if receipt.Evidence != acceptance.EvidenceVerified || receipt.Security != acceptance.SecuritySatisfied ||
		receipt.ReceiptHash != initial.Results[0].Profile.Receipts[0].ReceiptHash {
		t.Fatal("native evidence changed on reuse")
	}
	var in Input
	if err := decode(Sample(), &in); err != nil {
		t.Fatal(err)
	}
	r, err := loadReceiver(e.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := acceptance.Compile(r.Bindings[0].Subject, r.Policy)
	if err != nil {
		t.Fatal(err)
	}
	native, err := acceptance.BuildProfile(t.Context(), plan, &in.Requests[0].Bundle, verifier.NewRegistry(),
		acceptance.Options{Now: r.At, EnforceIntegrity: true}, r.Verifier)
	if err != nil || !reflect.DeepEqual(raw(t, profile), raw(t, native)) {
		t.Fatalf("direct native build differs %v", err)
	}
	again := e.run(t, "current", "default")
	if again.Hits != 1 || again.VerifierCalls != 0 || again.ComparisonCalls != 1 {
		t.Fatal("comparison counted as primary verification")
	}
	bypass, err := Run(t.Context(), e.path("current"), Sample(), nil, false)
	if err != nil || bypass.VerifierCalls != 1 || bypass.Results[0].Status != "full" ||
		!reflect.DeepEqual(raw(t, bypass.Results[0].Profile), raw(t, profile)) {
		t.Fatal("full rollback differs")
	}
}

func TestDependencyMatrix(t *testing.T) {
	for _, tc := range []struct{ receiver, scenario, reason string }{
		{"current", "corrected", "evidence_changed"},
		{"current", "producer", "evidence_changed"},
		{"current", "missing", "evidence_changed"},
		{"current", "source-revision", "sources_changed"},
		{"expired", "default", "receipt_expired"},
		{"lifetime", "default", "lifetime_changed"},
		{"stale", "default", "evidence_stale"},
		{"policy", "default", "policy_changed"},
		{"upgrade", "default", "verifier_changed"},
		{"reevaluated", "default", "evaluation_time_changed"},
		{"renewed", "default", "grants_changed"},
		{"rotated", "default", "trust_rotated"},
		{"revoked", "default", "trust_revoked"},
	} {
		t.Run(tc.receiver+"-"+tc.scenario, func(t *testing.T) {
			e := setup(t)
			e.seed(t)
			out := e.run(t, tc.receiver, tc.scenario)
			row := out.Results[0]
			if out.Misses != 1 || out.VerifierCalls != 1 || !slices.Contains(row.Reasons, tc.reason) {
				t.Fatalf("expected %s got %+v", tc.reason, row)
			}
			receipt := row.Profile.Receipts[0]
			switch {
			case tc.scenario == "producer":
				if receipt.Evidence != acceptance.EvidenceSupported {
					t.Fatalf("promoted producer evidence %+v", receipt)
				}
			case tc.scenario == "corrected":
				if receipt.Security != acceptance.SecurityViolated {
					t.Fatalf("ignored corrected evidence %+v", receipt)
				}
			case tc.scenario == "missing" || tc.receiver == "stale":
				if receipt.Evidence != acceptance.EvidenceMissing || receipt.Security != acceptance.SecurityUnknown {
					t.Fatal("missing or stale evidence promoted")
				}
			}
			next := e.run(t, tc.receiver, tc.scenario)
			if tc.receiver != "stale" && (next.Hits != 1 || next.VerifierCalls != 0) {
				t.Fatalf("freshly checked profile was not reusable %+v", next.Results)
			}
			if next.Results[0].Profile.Receipts[0].Evidence != receipt.Evidence {
				t.Fatal("evidence level changed during reuse")
			}
		})
	}
}

func TestMixedBatch(t *testing.T) {
	e := setup(t)
	if out := e.run(t, "current", "seed-batch"); out.VerifierCalls != 3 {
		t.Fatal("expected three primed bindings")
	}
	mixed := e.run(t, "current", "mixed")
	if mixed.Hits != 1 || mixed.Misses != 2 || mixed.Denied != 1 || mixed.VerifierCalls != 2 || mixed.ComparisonCalls != 3 {
		t.Fatalf("mixed %+v", mixed)
	}
	if mixed.Results[0].Status != "hit" || mixed.Results[1].Profile.Receipts[0].Security != acceptance.SecurityViolated ||
		mixed.Results[2].Profile.Receipts[0].Evidence != acceptance.EvidenceSupported || mixed.Results[3].Reasons[0] != "grant_inactive" {
		t.Fatalf("incorrect batch routing %+v", mixed.Results)
	}
	if repeated := e.run(t, "current", "mixed"); repeated.Hits != 3 || repeated.Denied != 1 || repeated.VerifierCalls != 0 {
		t.Fatal("unexpected calls on mixed retry")
	}
}

func TestLostPermissions(t *testing.T) {
	e := setup(t)
	e.seed(t)
	if out := e.run(t, "withdrawn", "default"); out.Denied != 1 || out.Results[0].Reasons[0] != "grant_inactive" {
		t.Fatal("withdrawal ignored")
	}
	for name, change := range map[string]func(*Request){
		"tenant":        func(q *Request) { q.Scope.TenantID = "other" },
		"region":        func(q *Request) { q.Scope.Region = "other" },
		"environment":   func(q *Request) { q.Scope.Environment = "other" },
		"subject":       func(q *Request) { q.Subject = "elsewhere" },
		"binding":       func(q *Request) { q.BindingID = "other" },
		"source":        func(q *Request) { q.Sources[0].SourceID = "other" },
		"authority":     func(q *Request) { q.Sources[0].AuthorityRef = "other" },
		"grant":         func(q *Request) { q.Sources[0].GrantRef = "other" },
		"coverage":      func(q *Request) { q.Sources = []Source{} },
		"tamper":        func(q *Request) { q.Bundle.Items[0].Payload.Inline = json.RawMessage(`{"approval_required":false}`) },
		"external-file": func(q *Request) { q.Bundle.Items[0].Payload.Ref = "outside" },
		"self-local":    func(q *Request) { q.Bundle.Notes = "not independently registered" },
		"other-source": func(q *Request) {
			item := &q.Bundle.Items[0]
			item.Source = "other"
			if err := item.Seal(""); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var in Input
			if err := decode(Sample(), &in); err != nil {
				t.Fatal(err)
			}
			change(&in.Requests[0])
			out, err := Run(t.Context(), e.path("current"), raw(t, in), e.root, true)
			if err != nil || out.Denied != 1 || out.VerifierCalls+out.ComparisonCalls != 0 || out.Results[0].Profile != nil ||
				out.Results[0].FullMatch == nil || !*out.Results[0].FullMatch {
				t.Fatalf("unauthorized hit %v %+v", err, out)
			}
		})
	}
}

func TestCancellationAndNoUploadedResult(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(ctx, e.path("current"), Sample(), e.root, false); err == nil {
		t.Fatal("canceled run published")
	}
	initial := e.seed(t)
	for _, bad := range [][]byte{raw(t, initial), raw(t, initial.Results[0].Profile), raw(t, initial.Results[0].Profile.Receipts[0]), []byte(`{"schema":"a","schema":"b"}`)} {
		if _, err := Run(t.Context(), e.path("current"), bad, e.root, true); err == nil {
			t.Fatal("uploaded result was accepted")
		}
	}
	if out := e.run(t, "current", "default"); out.Hits != 1 {
		t.Fatal("rejected result changed cache")
	}
}

func TestTwoNativeVerifiersAndSemanticFormatting(t *testing.T) {
	e := setup(t)
	e.seed(t)
	var values map[string]any
	if err := json.Unmarshal(Sample(), &values); err != nil {
		t.Fatal(err)
	}
	same, err := Run(t.Context(), e.path("current"), raw(t, values), e.root, true)
	if err != nil || same.Hits != 1 || same.VerifierCalls != 0 {
		t.Fatal("JSON formatting changed identity")
	}
	receiver, err := loadReceiver(e.path("current"))
	if err != nil {
		t.Fatal(err)
	}
	claim := &receiver.Policy.Claims[0]
	claim.Verifiers = append(claim.Verifiers, acceptance.VerifierSpec{Type: verifier.TypeSchema})
	write(t, e.path("current"), raw(t, receiver.Receiver))
	recomputed, err := Run(t.Context(), e.path("current"), Sample(), e.root, true)
	if err != nil || recomputed.VerifierCalls != 2 || recomputed.ComparisonCalls != 2 ||
		!slices.Contains(recomputed.Results[0].Reasons, "verifier_changed") {
		t.Fatalf("miss failed to run both verifiers %v %+v", err, recomputed.Results)
	}
	hit, err := Run(t.Context(), e.path("current"), Sample(), e.root, true)
	if err != nil || hit.Hits != 1 || hit.VerifierCalls != 0 || hit.ComparisonCalls != 2 {
		t.Fatalf("multi-verifier hit %v %+v", err, hit.Results)
	}
}

func TestClockRollback(t *testing.T) {
	e := setup(t)
	e.seed(t)
	e.run(t, "expired", "default")
	out := e.run(t, "current", "default")
	if !slices.Contains(out.Results[0].Reasons, "receiver_clock_rollback") || out.VerifierCalls != 1 {
		t.Fatal("future receipt reused")
	}
}
