package supply

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func changeMainRuntime(t *testing.T, capture *patchCapture, mutate func(map[string]any)) {
	t.Helper()
	changeCapture(t, capture, func(doc map[string]any) {
		for _, raw := range doc["records"].([]any) {
			row := raw.(map[string]any)
			if row["deployment_id"] == "deployment-main" {
				mutate(row)
				return
			}
		}
		t.Fatal("missing synthetic main runtime record")
	})
}

func originalRuntimeConflict(t *testing.T, r patchRegistration, capture patchCapture) PatchRuntimeConflict {
	t.Helper()
	route, err := r.Policy(ingest.SupplyReviewPurpose).AuthorizeSupplyReview(capture.SourceID, r.Region)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ingest.NormalizeSupplyReview(route, capture.Document, capture.ReceivedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, observation := range batch.Observations {
		var row ingest.SupplyRuntime
		if ingest.DecodeDocument(observation.Facts, &row) != nil {
			t.Fatal("invalid synthetic runtime facts")
		}
		if row.DeploymentID == "deployment-main" {
			return PatchRuntimeConflict{ReportedRuntime: row, Evidence: sourceview.Citation{
				Role: "runtime", SourceRun: batch.Run.RunID, Observation: observation.ID,
				Revision: observation.Revision, ObservedAt: *observation.ObservedAt,
			}}
		}
	}
	t.Fatal("normalized runtime record missing")
	return PatchRuntimeConflict{}
}

func assertPendingRuntimeConflict(t *testing.T, point PatchPointReport, want PatchRuntimeConflict, reason string) {
	t.Helper()
	f := deployment(t, point, "deployment-main")
	if f.Dependency == nil || f.Runtime != nil || f.RuntimeConflict == nil || !reflect.DeepEqual(*f.RuntimeConflict, want) ||
		f.Decision != "needs_evidence" || f.Reason != reason || f.PatchState != "needs_evidence" || f.PatchReason != reason ||
		f.Recommendation != nil || len(f.MatchedStatements) != 0 || f.ObservedFix || f.Recurred {
		t.Fatal("mismatching runtime was lost or used as the inventory component version", f)
	}
	if slices.ContainsFunc(f.Evidence, func(proof sourceview.Citation) bool { return proof.Role == "runtime" }) {
		t.Fatal("unbound runtime observation appeared among matching citations", f.Evidence)
	}
	if f.RuntimeConflict.Evidence.ObservedAt.After(point.At) || !slices.ContainsFunc(point.Receipts, func(receipt PatchReceipt) bool {
		return receipt.SourceID == "authorized-runtime" && receipt.SourceRun == want.Evidence.SourceRun &&
			!receipt.ReceivedAt.After(point.KnownAt)
	}) {
		t.Fatal("conflict observation did not match the authorized received capture")
	}
}

func TestPatchReviewRetainsConflictingRuntimeEvidence(t *testing.T) {
	for _, tc := range []struct{ field, value string }{
		{"binding_id", "different-binding"}, {"component_kind", "plugin"}, {"publisher_ref", "different-publisher"},
		{"product_ref", "different-product"}, {"origin_ref", "different-origin"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			r, in := reviewSample(t)
			changeMainRuntime(t, &in.Captures[1], func(row map[string]any) { row[tc.field] = tc.value })
			want := originalRuntimeConflict(t, r, in.Captures[1])
			report := evaluatePatch(t, r, in)
			assertPendingRuntimeConflict(t, report.Checkpoints[0], want, "deployed_identity_mismatch")
			for _, point := range report.Checkpoints[1:] {
				if f := deployment(t, point, "deployment-main"); f.RuntimeConflict != nil || f.ObservedFix || f.Recurred {
					t.Fatal("earlier unbound report created a false repair history", f)
				}
			}
			if !reflect.DeepEqual(report, evaluatePatch(t, r, in)) {
				t.Fatal("conflicting runtime evidence changed across fixed-clock replay")
			}
			in.DeploymentID, in.DependencyID = "deployment-main", "primary"
			filtered := evaluatePatch(t, r, in)
			if len(filtered.Checkpoints[0].Findings) != 1 || !reflect.DeepEqual(filtered.Checkpoints[0].Findings[0], deployment(t, report.Checkpoints[0], "deployment-main")) {
				t.Fatal("deployment filtering changed conflicting runtime evidence")
			}
		})
	}
	r, in := reviewSample(t)
	// The middle observation reports a fixed version for a different binding.
	changeMainRuntime(t, &in.Captures[3], func(row map[string]any) { row["binding_id"] = "different-fixed-binding" })
	report := evaluatePatch(t, r, in)
	assertPendingRuntimeConflict(t, report.Checkpoints[1], originalRuntimeConflict(t, r, in.Captures[3]), "deployed_identity_mismatch")
	if initial := deployment(t, report.Checkpoints[0], "deployment-main"); initial.Decision != "affected" || initial.RuntimeConflict != nil {
		t.Fatal("the later conflicting readback changed earlier evidence", initial)
	}
	if later := deployment(t, report.Checkpoints[2], "deployment-main"); later.Decision != "affected" || later.Recurred || later.RuntimeConflict != nil {
		t.Fatal("the unbound fixed version was counted as repair or recurrence", later)
	}

	r, in = reviewSample(t)
	changeMainRuntime(t, &in.Captures[1], func(row map[string]any) { row["binding_id"] = "conflicting-binding" })
	r.Sources[0].AuthorityRef = r.Sources[1].AuthorityRef
	report = evaluatePatch(t, r, in)
	assertPendingRuntimeConflict(t, report.Checkpoints[0], originalRuntimeConflict(t, r, in.Captures[1]), "sources_not_independent")

	// Exercise the authorized field-format branch with the same synthetic
	// documents. Unknown reported version must remain unknown.
	r, in = reviewSample(t)
	r.DataClass, in.DataClass = "field", "field"
	for i := range in.Captures {
		changeCapture(t, &in.Captures[i], func(doc map[string]any) { doc["data_class"] = "field" })
	}
	changeMainRuntime(t, &in.Captures[1], func(row map[string]any) {
		row["binding_id"] = "different-binding"
		delete(row, "resolved_version")
	})
	report = evaluatePatch(t, r, in)
	want := originalRuntimeConflict(t, r, in.Captures[1])
	if report.DataClass != "field" || want.ReportedRuntime.ResolvedVersion != "" {
		t.Fatal("synthetic field-format conflict did not preserve unknown version")
	}
	assertPendingRuntimeConflict(t, report.Checkpoints[0], want, "deployed_identity_mismatch")
}

func TestPatchReviewConflictRequiresCurrentUniqueRuntime(t *testing.T) {
	for _, tc := range []struct {
		name, coverage, reason string
		mutate                 func(*patchRegistration, *patchInput)
	}{
		{"ambiguous record", "reported", "runtime_record_ambiguous", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) {
				rows := doc["records"].([]any)
				alternative := map[string]any{}
				for key, value := range rows[0].(map[string]any) {
					alternative[key] = value
				}
				alternative["event_id"] = "different-runtime-record"
				alternative["binding_id"] = "another-binding"
				doc["records"] = append(rows, alternative)
			})
		}},
		{"ambiguous snapshot", "ambiguous_snapshot", "runtime_ambiguous_snapshot", func(_ *patchRegistration, in *patchInput) {
			alternative := in.Captures[1]
			changeMainRuntime(t, &alternative, func(row map[string]any) { row["binding_id"] = "another-binding" })
			in.Captures = append(in.Captures, alternative)
		}},
		{"stale runtime", "stale_snapshot", "runtime_stale_snapshot", func(_ *patchRegistration, in *patchInput) {
			in.MaxAgeSeconds = 600
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["started_at"] = "2026-06-01T10:59:59Z" })
		}},
		{"revoked", "authorization_inactive", "runtime_authorization_inactive", func(r *patchRegistration, _ *patchInput) {
			revoked := true
			r.Sources[1].Revoked = &revoked
		}},
		{"expired", "authorization_inactive", "runtime_authorization_inactive", func(r *patchRegistration, _ *patchInput) {
			r.Sources[1].ExpiresAt = patchClock
		}},
		{"rejected tenant", "capture_rejected", "runtime_capture_rejected", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["tenant_id"] = "different-tenant" })
		}},
		{"rejected scope", "capture_rejected", "runtime_capture_rejected", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["scope"].(map[string]any)["connector"] = "different-connector" })
		}},
		{"incomplete snapshot", "incomplete_snapshot", "runtime_incomplete_snapshot", func(_ *patchRegistration, in *patchInput) {
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["page"] = map[string]int{"number": 1, "total": 2} })
		}},
		{"not yet received", "not_observed", "runtime_not_observed", func(_ *patchRegistration, in *patchInput) {
			in.Captures[1].ReceivedAt = in.Checkpoints[0].KnownAt.Add(time.Minute)
		}},
		{"observation after cutoff", "snapshot_after_cutoff", "runtime_snapshot_after_cutoff", func(_ *patchRegistration, in *patchInput) {
			in.Checkpoints[0].KnownAt = in.Checkpoints[0].At.Add(5 * time.Minute)
			changeCapture(t, &in.Captures[1], func(doc map[string]any) { doc["ended_at"] = "2026-06-01T11:12:00Z" })
			changeMainRuntime(t, &in.Captures[1], func(row map[string]any) { row["observed_at"] = "2026-06-01T11:11:00Z" })
			in.Captures[1].ReceivedAt = in.Checkpoints[0].At.Add(3 * time.Minute)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, in := reviewSample(t)
			changeMainRuntime(t, &in.Captures[1], func(row map[string]any) { row["binding_id"] = "conflicting-binding" })
			tc.mutate(&r, &in)
			point := evaluatePatch(t, r, in).Checkpoints[0]
			f := deployment(t, point, "deployment-main")
			if point.Coverage[1].Role != "runtime" || point.Coverage[1].State != tc.coverage || f.Dependency == nil ||
				f.Decision != "needs_evidence" || f.Reason != tc.reason || f.Runtime != nil || f.RuntimeConflict != nil ||
				f.Recommendation != nil || f.ObservedFix || f.Recurred ||
				slices.ContainsFunc(f.Evidence, func(proof sourceview.Citation) bool { return proof.Role == "runtime" }) {
				t.Fatal("unavailable or ambiguous runtime data entered the conflict report", point.Coverage, f)
			}
		})
	}
}
