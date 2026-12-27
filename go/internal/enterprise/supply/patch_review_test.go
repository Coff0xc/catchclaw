package supply

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var patchClock = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func reviewSample(t *testing.T) (patchRegistration, patchInput) {
	t.Helper()
	rawRegistration, rawInput := PatchReviewSample()
	var registration patchRegistration
	var in patchInput
	if json.Unmarshal(rawRegistration, &registration) != nil || json.Unmarshal(rawInput, &in) != nil {
		t.Fatal("invalid sample")
	}
	return registration, in
}

func marshalPatch(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func evaluatePatch(t *testing.T, registration patchRegistration, in patchInput) PatchReviewReport {
	t.Helper()
	report, err := EvaluatePatchReview(marshalPatch(t, registration), marshalPatch(t, in), patchClock)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func deployment(t *testing.T, report PatchPointReport, id string) PatchFinding {
	t.Helper()
	for _, finding := range report.Findings {
		if finding.DeploymentID == id {
			return finding
		}
	}
	t.Fatal("deployment missing", id)
	return PatchFinding{}
}

func TestPatchReviewIndependentVersionAndRecurrence(t *testing.T) {
	registrationData, evidenceData := PatchReviewSample()
	report, err := EvaluatePatchReview(registrationData, evidenceData, patchClock)
	if err != nil || report.Schema != PatchReportSchema || report.DataClass != "synthetic" ||
		!evidence.IsHash(report.RegistrationDigest) || !evidence.IsHash(report.EvidenceDigest) || len(report.Checkpoints) != 6 ||
		len(report.RejectedCaptures) != 0 {
		t.Fatal("unexpected sample report", err)
	}
	first := report.Checkpoints[0]
	if len(first.Findings) != 10 || len(first.Receipts) != 3 {
		t.Fatal("incomplete sample", first.Coverage)
	}
	for _, receipt := range first.Receipts {
		if !evidence.IsHash(receipt.InputDigest) || !evidence.IsHash(receipt.SourceRun) || receipt.ReceivedAt.After(first.KnownAt) {
			t.Fatal("invalid evidence receipt", receipt)
		}
	}
	main := deployment(t, first, "deployment-main")
	if main.Decision != "affected" || main.Recommendation == nil || main.PatchState != "recommended_for_review" ||
		main.Recommendation.TargetVersion != "1.2.4" || main.Recommendation.PatchRef != "synthetic-patch-1-2-4" ||
		main.Recommendation.NoticeRef != "synthetic-vendor-notice-mcp" || main.Recommendation.AuthorityRef != "synthetic-publisher" ||
		main.Recommendation.Evidence.Role != "vendor" || len(main.Evidence) != 3 || !evidence.IsHash(main.FindingID) {
		t.Fatal("valid vendor patch path missing", main)
	}
	for _, c := range []struct{ id, decision, reason, patchReason string }{
		{"deployment-branch", "affected", "vendor_version_statement", "vendor_patch_availability_unconfirmed"},
		{"deployment-unaffected", "unaffected", "vendor_version_statement", "version_statement_not_affected"},
		{"deployment-version-unknown", "needs_evidence", "deployed_version_unknown", "deployed_version_unknown"},
		{"deployment-dialect", "needs_evidence", "version_scheme_unsupported", "version_scheme_unsupported"},
		{"deployment-outside", "needs_evidence", "version_not_covered_by_advisory", "version_not_covered_by_advisory"},
		{"deployment-conflict", "needs_evidence", "conflicting_version_statements", "conflicting_version_statements"},
		{"deployment-other-publisher", "needs_evidence", "vendor_authority_mismatch", "vendor_authority_mismatch"},
		{"deployment-mirror", "needs_evidence", "vendor_record_missing", "vendor_record_missing"},
	} {
		f := deployment(t, first, c.id)
		if f.Decision != c.decision || f.Reason != c.reason || f.PatchReason != c.patchReason || f.Recommendation != nil {
			t.Fatal("unexpected branch or evidence state", c.id, f.Decision, f.Reason, f.PatchReason)
		}
	}
	model := deployment(t, first, "deployment-model")
	if model.Decision != "affected" || model.Recommendation == nil || model.Recommendation.TargetVersion != "release-b" {
		t.Fatal("exact opaque version recommendation missing", model)
	}
	for i, want := range []struct {
		decision, reason string
		fixed, recurred  bool
	}{
		{"affected", "vendor_version_statement", false, false},
		{"fixed", "vendor_version_statement", true, false},
		{"affected", "vendor_version_statement", false, true},
		{"needs_evidence", "vendor_advisory_withdrawn", false, false},
		{"needs_evidence", "vendor_advisory_withdrawn", false, false},
		{"affected", "vendor_version_statement", false, false},
	} {
		f := deployment(t, report.Checkpoints[i], "deployment-main")
		if f.FindingID != main.FindingID || f.Decision != want.decision || f.Reason != want.reason ||
			f.ObservedFix != want.fixed || f.Recurred != want.recurred || (f.Recommendation != nil) != (want.decision == "affected") {
			t.Fatal("history, withdrawal or known-time mismatch", i, f.Decision, f.Reason, f.ObservedFix, f.Recurred)
		}
	}
	repeat, err := EvaluatePatchReview(registrationData, evidenceData, patchClock)
	if err != nil || !reflect.DeepEqual(report, repeat) {
		t.Fatal("fixed authorization and evidence clocks did not reproduce")
	}
}

func changeCapture(t *testing.T, c *patchCapture, mutate func(map[string]any)) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(c.Document, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	c.Document = marshalPatch(t, doc)
}

func TestPatchReviewRetainsRuntimeOnlySlot(t *testing.T) {
	r, in := reviewSample(t)
	changeCapture(t, &in.Captures[0], func(doc map[string]any) {
		doc["records"] = slices.DeleteFunc(doc["records"].([]any), func(raw any) bool {
			return raw.(map[string]any)["deployment_id"] == "deployment-main"
		})
	})
	report := evaluatePatch(t, r, in)
	for i, point := range report.Checkpoints {
		f := deployment(t, point, "deployment-main")
		if len(point.Findings) != 10 || f.Decision != "needs_evidence" || f.Reason != "inventory_record_missing" ||
			f.PatchState != "needs_evidence" || f.PatchReason != f.Reason || f.Dependency != nil || f.Runtime == nil ||
			f.FindingID != "" || f.Recommendation != nil || f.NoticeRef != "" || f.ObservedFix || f.Recurred ||
			len(f.Evidence) != 1 || f.Evidence[0].Role != "runtime" || !evidence.IsHash(f.Evidence[0].Observation) ||
			!evidence.IsHash(f.Evidence[0].SourceRun) || f.Evidence[0].ObservedAt.After(point.At) {
			t.Fatal("unconfirmed runtime-only slot lost evidence or received a vendor decision", i, f)
		}
		if f.Runtime.DeploymentID != "deployment-main" || f.Runtime.DependencyID != "primary" ||
			f.Runtime.ResolvedVersion != []string{"1.2.3", "1.2.4", "1.2.3", "1.2.3", "1.2.3", "1.2.3"}[i] {
			t.Fatal("runtime observation changed", i, f.Runtime)
		}
		if !slices.ContainsFunc(point.Receipts, func(receipt PatchReceipt) bool {
			return receipt.SourceID == "authorized-runtime" && receipt.SourceRun == f.Evidence[0].SourceRun &&
				!receipt.ReceivedAt.After(point.KnownAt)
		}) {
			t.Fatal("runtime-only evidence cannot be matched to a received capture", i)
		}
	}
	in.DeploymentID = "deployment-main"
	filtered := evaluatePatch(t, r, in)
	for i, point := range filtered.Checkpoints {
		if len(point.Findings) != 1 || !reflect.DeepEqual(point.Findings[0], deployment(t, report.Checkpoints[i], "deployment-main")) {
			t.Fatal("deployment filter changed runtime-only evidence", i)
		}
	}
}

func TestPatchReviewMissingInventoryDoesNotChooseAmbiguousRuntime(t *testing.T) {
	r, in := reviewSample(t)
	in.Captures = slices.DeleteFunc(in.Captures, func(c patchCapture) bool { return c.SourceID == "authorized-inventory" })
	// A second reported version in the same slot is not a unique readback.
	changeCapture(t, &in.Captures[0], func(doc map[string]any) {
		rows := doc["records"].([]any)
		alternative := map[string]any{}
		for key, value := range rows[0].(map[string]any) {
			alternative[key] = value
		}
		alternative["event_id"] = "runtime-alternative"
		alternative["resolved_version"] = "1.2.4"
		alternative["effective_revision"] = "runtime-alternative"
		doc["records"] = append(rows, alternative)
	})
	point := evaluatePatch(t, r, in).Checkpoints[0]
	if len(point.Findings) != 10 {
		t.Fatal("runtime slots omitted when inventory was not observed")
	}
	main := deployment(t, point, "deployment-main")
	if main.Decision != "needs_evidence" || main.Reason != "inventory_not_observed" || main.Runtime != nil ||
		len(main.Evidence) != 0 || main.Recommendation != nil || main.FindingID != "" {
		t.Fatal("ambiguous runtime-only slot became a definitive observation", main)
	}
	other := deployment(t, point, "deployment-branch")
	if other.Decision != "needs_evidence" || other.Reason != "inventory_not_observed" || other.Runtime == nil || len(other.Evidence) != 1 {
		t.Fatal("unambiguous runtime-only observations were omitted", other)
	}
}

func TestPatchReviewUnavailableRuntimeDoesNotIntroduceSlots(t *testing.T) {
	for _, c := range []struct {
		name, state string
		mutate      func(*patchRegistration, *patchInput)
	}{
		{"rejected", "capture_rejected", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[0], func(doc map[string]any) { doc["tenant_id"] = "different-tenant" })
		}},
		{"revoked", "authorization_inactive", func(r *patchRegistration, _ *patchInput) {
			revoked := true
			r.Sources[1].Revoked = &revoked
		}},
		{"stale", "stale_snapshot", func(_ *patchRegistration, in *patchInput) { in.MaxAgeSeconds = 30 }},
		{"not yet received", "not_observed", func(_ *patchRegistration, in *patchInput) {
			in.Captures[0].ReceivedAt = in.Captures[0].ReceivedAt.Add(time.Hour)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, in := reviewSample(t)
			in.Captures = slices.DeleteFunc(in.Captures, func(c patchCapture) bool { return c.SourceID == "authorized-inventory" })
			c.mutate(&r, &in)
			point := evaluatePatch(t, r, in).Checkpoints[0]
			if len(point.Findings) != 0 || point.Coverage[1].Role != "runtime" || point.Coverage[1].State != c.state {
				t.Fatal("unavailable runtime data introduced deployment slots", point.Coverage, point.Findings)
			}
			in.DeploymentID, in.DependencyID = "deployment-main", "primary"
			f := deployment(t, evaluatePatch(t, r, in).Checkpoints[0], "deployment-main")
			if f.Decision != "needs_evidence" || f.Reason != "inventory_not_observed" || f.Runtime != nil ||
				len(f.Evidence) != 0 || f.Recommendation != nil {
				t.Fatal("explicit target gained evidence from unavailable runtime", f)
			}
		})
	}
}

func TestPatchReviewAuthorizationAndCoverageHolds(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		mutate       func(*patchRegistration, *patchInput)
	}{
		{"missing vendor", "vendor_not_observed", func(_ *patchRegistration, in *patchInput) {
			in.Captures = slices.DeleteFunc(in.Captures, func(c patchCapture) bool { return c.SourceID == "authorized-vendor" })
		}},
		{"revoked producer", "vendor_authorization_inactive", func(r *patchRegistration, _ *patchInput) {
			revoked := true
			r.Sources[2].Revoked = &revoked
		}},
		{"shared authority", "sources_not_independent", func(r *patchRegistration, _ *patchInput) {
			r.Sources[0].AuthorityRef = r.Sources[1].AuthorityRef
		}},
		{"operator same as source", "sources_not_independent", func(r *patchRegistration, _ *patchInput) {
			r.OperatorAuthorityRef = r.Sources[0].AuthorityRef
		}},
		{"source capture tenant mismatch", "runtime_capture_rejected", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["tenant_id"] = "other" })
		}},
		{"outside source grant", "runtime_capture_rejected", func(r *patchRegistration, _ *patchInput) {
			// The registration remains active, but the first runtime export's
			// collection began before the narrower source grant.
			r.Sources[1].NotBefore = time.Date(2026, 6, 1, 11, 2, 0, 0, time.UTC)
		}},
		{"incomplete vendor page", "vendor_incomplete_snapshot", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[2], func(doc map[string]any) { doc["page"] = map[string]int{"number": 1, "total": 2} })
		}},
		{"runtime binding mismatch", "deployed_identity_mismatch", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) {
				doc["records"].([]any)[0].(map[string]any)["binding_id"] = "wrong-binding"
			})
		}},
		{"conflicting vendor receipt", "vendor_ambiguous_snapshot", func(_ *patchRegistration, in *patchInput) {
			duplicate := in.Captures[2]
			changeCapture(t, &duplicate, func(doc map[string]any) {
				doc["records"].([]any)[0].(map[string]any)["notice_ref"] = "different-notice"
			})
			in.Captures = append(in.Captures, duplicate)
		}},
		{"conflicting vendor records", "vendor_record_ambiguous", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[2], func(doc map[string]any) {
				rows := doc["records"].([]any)
				alternative := map[string]any{}
				for k, value := range rows[0].(map[string]any) {
					alternative[k] = value
				}
				alternative["event_id"] = "conflicting-notice"
				alternative["notice_ref"] = "conflicting-notice"
				doc["records"] = append(rows, alternative)
			})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, in := reviewSample(t)
			c.mutate(&r, &in)
			f := deployment(t, evaluatePatch(t, r, in).Checkpoints[0], "deployment-main")
			if f.Decision != "needs_evidence" || f.Reason != c.reason || f.Recommendation != nil {
				t.Fatal("missing or rejected evidence became definitive", f.Decision, f.Reason)
			}
		})
	}
	r, in := reviewSample(t)
	in.MaxAgeSeconds = 30
	in.DeploymentID, in.DependencyID = "deployment-main", "primary"
	f := deployment(t, evaluatePatch(t, r, in).Checkpoints[0], "deployment-main")
	if f.Decision != "needs_evidence" || f.Reason != "inventory_stale_snapshot" || f.Recommendation != nil {
		t.Fatal("stale snapshot became definitive", f)
	}
}

func TestPatchReviewNarrowFieldAuthorizationAndLegacyExact(t *testing.T) {
	r, in := reviewSample(t)
	r.DataClass, in.DataClass = "field", "field"
	for i := range in.Captures {
		changeCapture(t, &in.Captures[i], func(doc map[string]any) { doc["data_class"] = "field" })
	}
	report := evaluatePatch(t, r, in)
	if report.DataClass != "field" || deployment(t, report.Checkpoints[0], "deployment-main").Recommendation == nil {
		t.Fatal("approved local field-format review did not work")
	}
	if _, err := r.Policy(ingest.SupplyReviewPurpose).Authorize("authorized-inventory", r.Region); err == nil {
		t.Fatal("review policy widened the old synthetic risk route")
	}
	if _, err := r.Policy(ingest.SupplyReviewPurpose).AuthorizeRuntime("authorized-inventory", r.Region); err == nil {
		t.Fatal("review policy widened runtime intake")
	}
	r.Sources[2].Schema = ingest.SupplyAdvisorySchema
	for i := range in.Captures {
		if in.Captures[i].SourceID != "authorized-vendor" {
			continue
		}
		changeCapture(t, &in.Captures[i], func(doc map[string]any) {
			doc["schema"] = ingest.SupplyAdvisorySchema
			for _, raw := range doc["records"].([]any) {
				row := raw.(map[string]any)
				releases := []ingest.SupplyRelease{}
				if row["status"] == "active" {
					switch row["component_kind"] {
					case "model":
						releases = []ingest.SupplyRelease{{Version: "release-a", State: "affected"}, {Version: "release-b", State: "fixed"}}
					default:
						releases = []ingest.SupplyRelease{{Version: "1.2.3", State: "affected"}, {Version: "1.2.4", State: "fixed"}}
					}
				}
				delete(row, "notice_ref")
				delete(row, "version_scheme")
				delete(row, "statements")
				delete(row, "patches")
				row["releases"] = releases
			}
		})
	}
	legacy := evaluatePatch(t, r, in)
	f := deployment(t, legacy.Checkpoints[0], "deployment-main")
	if f.Decision != "affected" || f.PatchReason != "vendor_patch_path_missing" || f.Recommendation != nil {
		t.Fatal("legacy fixed version list was mistaken for a patch recommendation", f)
	}
	if !deployment(t, legacy.Checkpoints[1], "deployment-main").ObservedFix || !deployment(t, legacy.Checkpoints[2], "deployment-main").Recurred {
		t.Fatal("legacy observation history changed")
	}
}

func TestPatchReviewPluginIdentity(t *testing.T) {
	r, in := reviewSample(t)
	for i := range in.Captures {
		changeCapture(t, &in.Captures[i], func(doc map[string]any) {
			for _, raw := range doc["records"].([]any) {
				row := raw.(map[string]any)
				if row["component_kind"] == "model" {
					row["component_kind"] = "plugin"
				}
			}
		})
	}
	f := deployment(t, evaluatePatch(t, r, in).Checkpoints[0], "deployment-model")
	if f.Dependency == nil || f.Dependency.Kind != "plugin" || f.Decision != "affected" ||
		f.Recommendation == nil || f.Recommendation.TargetVersion != "release-b" {
		t.Fatal("plugin identity or its exact version did not project", f)
	}
}

func TestPatchReviewDeniedOrMalformedRegistration(t *testing.T) {
	for _, mutate := range []func(*patchRegistration, *patchInput){
		func(r *patchRegistration, _ *patchInput) { revoked := true; r.Revoked = &revoked },
		func(r *patchRegistration, _ *patchInput) { r.Revoked = nil },
		func(r *patchRegistration, _ *patchInput) { r.ExpiresAt = patchClock },
		func(_ *patchRegistration, in *patchInput) { in.TenantID = "foreign" },
		func(_ *patchRegistration, in *patchInput) { in.Checkpoints[0].KnownAt = patchClock.Add(time.Hour) },
	} {
		r, in := reviewSample(t)
		mutate(&r, &in)
		if _, err := EvaluatePatchReview(marshalPatch(t, r), marshalPatch(t, in), patchClock); err == nil {
			t.Fatal("unauthorized or malformed input produced a report")
		}
	}
}
