package perimeter

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/localreview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var postureClock = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func postureFixture(t *testing.T) (localreview.Registration, postureInput) {
	t.Helper()
	registration, raw := PostureReviewSample()
	var r localreview.Registration
	var in postureInput
	if json.Unmarshal(registration, &r) != nil || json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid synthetic posture fixture")
	}
	return r, in
}

func postureMarshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func postureEvaluate(t *testing.T, registration localreview.Registration, in postureInput) PostureReviewReport {
	t.Helper()
	report, err := EvaluatePostureReview(postureMarshal(t, registration), postureMarshal(t, in), postureClock)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func postureFind(t *testing.T, point PosturePointReport, endpoint string) PostureFinding {
	t.Helper()
	for _, f := range point.Findings {
		if f.EndpointID == endpoint {
			return f
		}
	}
	t.Fatal("endpoint missing", endpoint)
	return PostureFinding{}
}

func TestPostureReviewCoverageAndIndependentRecurrence(t *testing.T) {
	registration, data := PostureReviewSample()
	r, err := EvaluatePostureReview(registration, data, postureClock)
	if err != nil || r.Schema != PostureReportSchema || len(r.Checkpoints) != 6 || r.DataClass != "synthetic" ||
		!evidence.IsHash(r.RegistrationDigest) || !evidence.IsHash(r.EvidenceDigest) || len(r.RejectedCaptures) != 0 {
		t.Fatal("invalid posture report", err)
	}
	first := r.Checkpoints[0]
	if len(first.Findings) != 9 || first.InventoryEndpoints == nil || *first.InventoryEndpoints != 9 || len(first.Receipts) != 3 {
		t.Fatal("missing initial coverage")
	}
	for _, receipt := range first.Receipts {
		if !evidence.IsHash(receipt.InputDigest) || !evidence.IsHash(receipt.SourceRun) || receipt.ReceivedAt.After(first.KnownAt) {
			t.Fatal("invalid independent receipt", receipt)
		}
	}
	for _, c := range []struct {
		endpoint, decision string
		reasons            []string
	}{
		{"api-healthy", "expected", nil},
		{"api-private", "confirmed_risk", []string{"unexpected_public_exposure"}},
		{"mcp-public", "confirmed_risk", []string{"public_authentication_weakened"}},
		{"mcp-dual-risk", "confirmed_risk", []string{"unexpected_public_exposure", "public_authentication_weakened"}},
		{"mcp-unknown", "needs_evidence", []string{"visibility_not_reconciled"}},
		{"api-wrong-gateway", "needs_evidence", []string{"gateway_binding_mismatch"}},
		{"api-wrong-external", "needs_evidence", []string{"external_binding_mismatch"}},
		{"mcp-missing-external", "needs_evidence", []string{"external_endpoint_not_observed"}},
	} {
		f := postureFind(t, first, c.endpoint)
		if f.Decision != c.decision || !slices.Equal(f.Reasons, c.reasons) || !f.ConsistentDecision() {
			t.Fatal("unexpected posture classification", c.endpoint, f.Decision, f.Reasons)
		}
	}
	for _, endpoint := range []string{"api-private", "mcp-public"} {
		initial := postureFind(t, first, endpoint)
		fixed := postureFind(t, r.Checkpoints[1], endpoint)
		beforeReceipt := postureFind(t, r.Checkpoints[2], endpoint)
		recurred := postureFind(t, r.Checkpoints[3], endpoint)
		incomplete := postureFind(t, r.Checkpoints[4], endpoint)
		last := postureFind(t, r.Checkpoints[5], endpoint)
		if !fixed.ObservedRestored || fixed.Decision != "expected" || beforeReceipt.Recurred || beforeReceipt.Decision == "confirmed_risk" ||
			!recurred.Recurred || recurred.Decision != "confirmed_risk" || incomplete.Decision != "needs_evidence" ||
			last.Decision != "confirmed_risk" || last.Recurred ||
			recurred.FindingID != initial.FindingID || fixed.FindingID != initial.FindingID {
			t.Fatal("missing or premature repair/recurrence", endpoint, fixed, beforeReceipt.Decision, recurred.Recurred)
		}
	}
	oldIntent := postureFind(t, first, "api-intent-change")
	newIntent := postureFind(t, r.Checkpoints[1], "api-intent-change")
	if oldIntent.FindingID == newIntent.FindingID || newIntent.Decision != "expected" || newIntent.ObservedRestored || newIntent.Recurred {
		t.Fatal("changed intent inherited prior posture repair")
	}
	if r.Checkpoints[4].Coverage[2].Role != "external" || r.Checkpoints[4].Coverage[2].State != "incomplete_snapshot" {
		t.Fatal("external coverage did not retain partial-page uncertainty")
	}
	repeat, err := EvaluatePostureReview(registration, data, postureClock)
	if err != nil || !reflect.DeepEqual(r, repeat) {
		t.Fatal("fixed review clock did not reproduce the report")
	}
}

func postureChangeCapture(t *testing.T, c *localreview.Capture, mutate func(map[string]any)) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(c.Document, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	c.Document = postureMarshal(t, doc)
}

func TestPostureReviewAuthorizationAndUnknownHolds(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		mutate       func(*localreview.Registration, *postureInput)
	}{
		{"missing observer", "external_not_observed", func(_ *localreview.Registration, in *postureInput) {
			in.Captures = slices.DeleteFunc(in.Captures, func(c localreview.Capture) bool { return c.SourceID == "registered-independent-observer" })
		}},
		{"withdrawn observer grant", "external_authorization_inactive", func(r *localreview.Registration, _ *postureInput) {
			revoked := true
			r.Sources[2].Revoked = &revoked
		}},
		{"expired gateway grant", "gateway_authorization_inactive", func(r *localreview.Registration, _ *postureInput) {
			r.Sources[1].ExpiresAt = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"shared source authority", "sources_not_independent", func(r *localreview.Registration, _ *postureInput) {
			r.Sources[1].AuthorityRef = r.Sources[2].AuthorityRef
		}},
		{"operator authority reused", "sources_not_independent", func(r *localreview.Registration, _ *postureInput) {
			r.OperatorAuthorityRef = r.Sources[2].AuthorityRef
		}},
		{"tenant mismatch", "external_capture_rejected", func(_ *localreview.Registration, in *postureInput) {
			postureChangeCapture(t, &in.Captures[2], func(doc map[string]any) { doc["tenant_id"] = "other" })
		}},
		{"region mismatch", "external_capture_rejected", func(_ *localreview.Registration, in *postureInput) {
			postureChangeCapture(t, &in.Captures[2], func(doc map[string]any) { doc["region"] = "other" })
		}},
		{"scope mismatch", "external_capture_rejected", func(_ *localreview.Registration, in *postureInput) {
			postureChangeCapture(t, &in.Captures[2], func(doc map[string]any) {
				doc["scope"] = map[string]string{"environment": "other", "connector": "other"}
			})
		}},
		{"collection before grant", "external_capture_rejected", func(r *localreview.Registration, _ *postureInput) {
			r.Sources[2].NotBefore = time.Date(2026, 6, 1, 11, 2, 0, 0, time.UTC)
		}},
		{"ambiguous receipt", "external_ambiguous_snapshot", func(_ *localreview.Registration, in *postureInput) {
			copyOf := in.Captures[2]
			postureChangeCapture(t, &copyOf, func(doc map[string]any) {
				row := doc["records"].([]any)[0].(map[string]any)
				row["visibility"], row["authentication"] = "private", "unknown"
			})
			in.Captures = append(in.Captures, copyOf)
		}},
		{"partial external", "external_incomplete_snapshot", func(_ *localreview.Registration, in *postureInput) {
			postureChangeCapture(t, &in.Captures[2], func(doc map[string]any) { doc["page"] = map[string]int{"number": 1, "total": 2} })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, in := postureFixture(t)
			c.mutate(&r, &in)
			f := postureFind(t, postureEvaluate(t, r, in).Checkpoints[0], "api-private")
			if f.Decision != "needs_evidence" || !slices.Contains(f.Reasons, c.reason) || f.ObservedRestored || f.Recurred {
				t.Fatal("missing or unauthorized observations produced a definite conclusion", f.Decision, f.Reasons)
			}
		})
	}
	r, in := postureFixture(t)
	in.MaxAgeSeconds, in.EndpointID = 30, "api-private"
	point := postureEvaluate(t, r, in).Checkpoints[0]
	f := postureFind(t, point, "api-private")
	if f.Decision != "needs_evidence" || !slices.Contains(f.Reasons, "asset_stale_snapshot") || point.InventoryEndpoints != nil {
		t.Fatal("stale inventory became conclusive", f, point.InventoryEndpoints)
	}
	r, in = postureFixture(t)
	in.Captures = slices.DeleteFunc(in.Captures, func(c localreview.Capture) bool { return c.SourceID == "registered-asset-owner" })
	point = postureEvaluate(t, r, in).Checkpoints[0]
	if len(point.Findings) != 0 || point.InventoryEndpoints != nil {
		t.Fatal("missing inventory became an empty known denominator")
	}
	in.EndpointID = "api-private"
	f = postureFind(t, postureEvaluate(t, r, in).Checkpoints[0], "api-private")
	if f.Decision != "needs_evidence" || !slices.Contains(f.Reasons, "asset_not_observed") {
		t.Fatal("a specifically requested endpoint did not preserve missing inventory")
	}
}

func TestLocalFieldReviewDoesNotWidenSyntheticOrCanaryRoute(t *testing.T) {
	r, in := postureFixture(t)
	r.DataClass, in.DataClass = "field", "field"
	for i := range in.Captures {
		postureChangeCapture(t, &in.Captures[i], func(doc map[string]any) { doc["data_class"] = "field" })
	}
	report := postureEvaluate(t, r, in)
	if report.DataClass != "field" || postureFind(t, report.Checkpoints[0], "api-private").Decision != "confirmed_risk" {
		t.Fatal("explicit local field registration did not support supplied evidence")
	}
	policy := r.Policy(ingest.PerimeterReviewPurpose)
	q := Query{Query: inventory.Query{TenantID: r.TenantID, Region: r.Region, Scope: r.Scope, At: in.Checkpoints[0].At},
		KnownAt: in.Checkpoints[0].KnownAt, MaxAge: time.Hour}
	if _, err := Discover(q, policy, nil); err == nil {
		t.Fatal("old synthetic route admitted the new field policy")
	}
	if _, err := policy.Authorize("registered-gateway-owner", r.Region); err == nil {
		t.Fatal("new posture policy widened old import")
	}
	if _, err := policy.AuthorizeRuntime("registered-gateway-owner", r.Region); err == nil {
		t.Fatal("new posture policy widened runtime intake")
	}
	r.Sources[2].Schema = ingest.IngressCanarySchema
	if _, err := EvaluatePostureReview(postureMarshal(t, r), postureMarshal(t, in), postureClock); err == nil {
		t.Fatal("a canary source was registered on a local observation-only route")
	}
}

func TestPostureReviewDeniedRegistrationAndInput(t *testing.T) {
	for _, mutate := range []func(*localreview.Registration, *postureInput){
		func(r *localreview.Registration, _ *postureInput) { revoke := true; r.Revoked = &revoke },
		func(r *localreview.Registration, _ *postureInput) { r.Revoked = nil },
		func(r *localreview.Registration, _ *postureInput) { r.ExpiresAt = postureClock },
		func(_ *localreview.Registration, in *postureInput) { in.EndpointID = "https://example.invalid" },
		func(_ *localreview.Registration, in *postureInput) { in.TenantID = "other" },
		func(_ *localreview.Registration, in *postureInput) {
			in.Checkpoints[0].KnownAt = postureClock.Add(time.Hour)
		},
	} {
		r, in := postureFixture(t)
		mutate(&r, &in)
		if _, err := EvaluatePostureReview(postureMarshal(t, r), postureMarshal(t, in), postureClock); err == nil {
			t.Fatal("invalid or withdrawn authorization yielded a report")
		}
	}
}

func TestPostureHistoryRequiresFreshIndependentReadback(t *testing.T) {
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	f := PostureFinding{Finding: Finding{Decision: "confirmed_risk", Gateway: &ingest.IngressGateway{EffectiveRevision: "first"},
		External: &ingest.IngressObserver{}, Evidence: []Citation{{Role: "gateway", ObservedAt: base}, {Role: "external", ObservedAt: base}}}}
	var history postureHistory
	history.observe(&f)
	f.Decision, f.Gateway.EffectiveRevision = "expected", "next"
	f.Evidence[0].ObservedAt = base.Add(time.Hour)
	history.observe(&f)
	if f.ObservedRestored {
		t.Fatal("gateway change alone fabricated a repair")
	}
	f.Evidence[1].ObservedAt = base.Add(time.Hour)
	f.Gateway.EffectiveRevision = "first"
	history.observe(&f)
	if f.ObservedRestored {
		t.Fatal("unchanged gateway revision fabricated a repair")
	}
	f.Gateway.EffectiveRevision = "next"
	history.observe(&f)
	if !f.ObservedRestored {
		t.Fatal("both fresh sources and changed gateway revision did not establish repair observation")
	}
	f.Decision = "confirmed_risk"
	f.Evidence[1].ObservedAt = base.Add(2 * time.Hour)
	history.observe(&f)
	if f.Recurred {
		t.Fatal("stale gateway fabricated recurrence")
	}
	f.Evidence[0].ObservedAt = base.Add(2 * time.Hour)
	history.observe(&f)
	if !f.Recurred {
		t.Fatal("independent renewed risk evidence did not establish recurrence")
	}
}
