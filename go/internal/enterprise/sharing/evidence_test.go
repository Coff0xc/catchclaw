package sharing

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIdentityAndIndependenceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		edit         func(*testing.T, *Input)
	}{
		{"missing actor owner", "missing_owner", func(t *testing.T, in *Input) { in.Registry.Assets[11].Owner = "" }},
		{"missing service owner", "missing_owner", func(t *testing.T, in *Input) { in.Registry.Assets[8].Owner = "" }},
		{"unknown asset", "unverified_identity", func(t *testing.T, in *Input) { in.Reviews[3].AssetID = "unregistered" }},
		{"wrong identity role", "unverified_identity", func(t *testing.T, in *Input) { in.Reviews[3].ActorID = "approved-ai" }},
		{"absent mapping", "unverified_binding", func(t *testing.T, in *Input) { in.Registry.Bindings = slices.Delete(in.Registry.Bindings, 3, 4) }},
		{"stale identity", "unverified_binding", func(t *testing.T, in *Input) { in.Registry.Sources[0].MaxAgeSeconds = 5 }},
		{"unattested actor", "unverified_binding", func(t *testing.T, in *Input) {
			in.Registry.Batches[0].Facts[11].Attributes["identity_verified"] = "unknown"
		}},
		{"ambiguous identity", "unverified_binding", func(t *testing.T, in *Input) {
			alternate := in.Registry.Bindings[3]
			alternate.AssetID = "knowledge-partner"
			alternate.Evidence = "other-owner"
			in.Registry.Bindings = append(in.Registry.Bindings, alternate)
		}},
		{"same display name", "target_conflict", func(t *testing.T, in *Input) {
			// Both services use the same display name. The other user account is not interchangeable.
			receipt(t, *in, "audit", "R-04").Service = in.Reviews[2].Service
		}},
		{"rebound user", "target_conflict", func(t *testing.T, in *Input) { receipt(t, *in, "transfer", "R-04").Actor.BindingID = "reassigned" }},
		{"wrong operation", "target_conflict", func(t *testing.T, in *Input) { receipt(t, *in, "classification", "R-04").OperationRef = "task-R-06" }},
		{"source outside authorization", "source_unauthorized", func(t *testing.T, in *Input) { source(t, *in, "transfer").ValidFrom = in.At.Add(-time.Minute) }},
		{"review ended", "review_unauthorized", func(t *testing.T, in *Input) { in.Reviews[3].ValidUntil = in.At }},
		{"event before binding", "outside_binding_window", func(t *testing.T, in *Input) {
			r := receipt(t, *in, "policy", "R-04")
			r.At = in.Registry.Bindings[3].ValidFrom.Add(-time.Minute)
			source(t, *in, "policy").ValidFrom = r.At
			in.Reviews[3].ValidFrom = r.At
		}},
		{"duplicate authority", "authority_conflict", func(t *testing.T, in *Input) {
			source(t, *in, "transfer").Authority = strings.ToUpper(source(t, *in, "audit").Authority)
		}},
		{"duplicate connector", "authority_conflict", func(t *testing.T, in *Input) {
			source(t, *in, "classification").Connector = source(t, *in, "transfer").Connector
		}},
		{"registry attests itself", "authority_conflict", func(t *testing.T, in *Input) { source(t, *in, "approval").Authority = in.Registry.Sources[0].Authority }},
		{"citation reuse", "authority_conflict", func(t *testing.T, in *Input) {
			receipt(t, *in, "audit", "R-04").Evidence = in.Reviews[3].AuthorizationRef
		}},
		{"contradictory access", "receipt_conflict", func(t *testing.T, in *Input) {
			row := receipt(t, *in, "audit", "R-04")
			row.State, row.ContentRef = "denied", ""
		}},
		{"ambiguous receipt", "receipt_conflict", func(t *testing.T, in *Input) {
			row := *receipt(t, *in, "audit", "R-04")
			row.Evidence = "alternate-audit"
			in.Receipts = append(in.Receipts, row)
		}},
		{"one reference multiple states", "receipt_conflict", func(t *testing.T, in *Input) {
			row := *receipt(t, *in, "classification", "R-04")
			row.State = "public"
			in.Receipts = append(in.Receipts, row)
		}},
		{"citation copied between operations", "receipt_conflict", func(t *testing.T, in *Input) { receipt(t, *in, "audit", "R-06").Evidence = "audit-R-04" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.edit(t, &in)
			r := project(t, in)
			f := finding(t, r, "R-04")
			if f.Decision != "needs_evidence" || f.Reason != tc.reason || f.ActorID != "" || f.Exposure != unknown || f.Access != unknown || f.Service != unknown ||
				f.Transfer != unknown || f.Classification != unknown || len(f.RiskReasons) > 0 || len(f.Trail) > 0 {
				t.Fatal("claim escaped quarantine", f)
			}
			if strings.HasSuffix(tc.reason, "_conflict") && r.Summary.Conflicts == 0 {
				t.Fatal("conflict missing from summary")
			}
			slices.Reverse(in.Receipts)
			if !bytes.Equal(jsonOf(t, r), jsonOf(t, project(t, in))) {
				t.Fatal("conflict depends on receipt order")
			}
		})
	}
}

func TestEvidenceTimingAndReferences(t *testing.T) {
	for _, tc := range []struct {
		name, reason, access, transfer string
		edit                           func(*testing.T, *Input)
	}{
		{"invisible audit", "missing_audit", unknown, unknown, func(t *testing.T, in *Input) { receipt(t, *in, "audit", "R-04").KnownAt = in.KnownAt.Add(time.Second) }},
		{"expired audit", "expired_audit", unknown, unknown, func(t *testing.T, in *Input) { source(t, *in, "audit").MaxAgeSeconds = 60 }},
		{"different audit reference", "unconfirmed_transfer", "observed", unknown, func(t *testing.T, in *Input) { receipt(t, *in, "transfer", "R-04").AuditRef = "other-audit" }},
		{"payload substitution", "unconfirmed_transfer", "observed", unknown, func(t *testing.T, in *Input) { receipt(t, *in, "transfer", "R-04").ContentRef = "wrong-content" }},
		{"no audit content", "unconfirmed_transfer", "observed", unknown, func(t *testing.T, in *Input) { receipt(t, *in, "audit", "R-04").ContentRef = "" }},
		{"early receipt", "unconfirmed_transfer", "observed", unknown, func(t *testing.T, in *Input) {
			receipt(t, *in, "transfer", "R-04").At = receipt(t, *in, "audit", "R-04").At.Add(-time.Second)
		}},
		{"future transfer", "missing_transfer", "observed", unknown, func(t *testing.T, in *Input) {
			row := receipt(t, *in, "transfer", "R-04")
			row.At = in.At.Add(time.Minute)
			row.KnownAt = row.At
		}},
		{"early classification", "unconfirmed_classification", "observed", "confirmed", func(t *testing.T, in *Input) {
			receipt(t, *in, "classification", "R-04").At = receipt(t, *in, "transfer", "R-04").At.Add(-time.Second)
		}},
		{"different transfer", "unconfirmed_classification", "observed", "confirmed", func(t *testing.T, in *Input) { receipt(t, *in, "classification", "R-04").TransferRef = "transfer-R-06" }},
		{"different content", "unconfirmed_classification", "observed", "confirmed", func(t *testing.T, in *Input) { receipt(t, *in, "classification", "R-04").ContentRef = "artifact-R-06" }},
		{"expired classification", "expired_classification", "observed", "confirmed", func(t *testing.T, in *Input) { source(t, *in, "classification").MaxAgeSeconds = 5 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.edit(t, &in)
			f := finding(t, project(t, in), "R-04")
			if f.Decision != "needs_evidence" || f.Reason != tc.reason || f.Access != tc.access || f.Transfer != tc.transfer || f.Classification != unknown ||
				(f.ContentRef != "") != (tc.transfer == "confirmed") || slices.Contains(f.Evidence, "classification-R-04") {
				t.Fatal("unexpected conclusion", f)
			}
		})
	}
}

func TestPolicyWindowsAndDeniedAccess(t *testing.T) {
	in := exercise(t)
	r := receipt(t, in, "approval", "R-03")
	r.At, r.KnownAt = in.At, in.At
	late := finding(t, project(t, in), "R-03")
	if late.Service != unknown || late.Access != "observed" || late.Decision != "needs_evidence" || late.Reason != "late_approval" {
		t.Fatal("late policy changed earlier use", late)
	}
	in = exercise(t)
	receipt(t, in, "policy", "R-01").ValidUntil = in.At
	expired := finding(t, project(t, in), "R-01")
	if expired.Exposure != unknown || expired.Decision != "needs_evidence" || expired.ActorID != "" {
		t.Fatal("expired sharing policy attributed", expired)
	}
	in = exercise(t)
	in.Reviews[0].AllowedAudience = "external"
	allowed := finding(t, project(t, in), "R-01")
	if allowed.Exposure != "external" || allowed.Decision != "needs_evidence" || allowed.ActorID != "" || allowed.Access != unknown {
		t.Fatal("availability inferred use", allowed)
	}
	in = exercise(t)
	receipt(t, in, "approval", "R-03").State = "approved"
	if f := finding(t, project(t, in), "R-03"); f.Decision != "expected" || f.Transfer != "blocked" {
		t.Fatal(f)
	}
}

func TestNoGapsCanHideIndependentRisks(t *testing.T) {
	in := exercise(t)
	receipt(t, in, "policy", "R-04").State = "external"
	receipt(t, in, "approval", "R-04").State = "unapproved"
	many := finding(t, project(t, in), "R-04")
	if !slices.Equal(many.RiskReasons, []string{"sensitive_transfer", "unapproved_use", "external_sharing"}) {
		t.Fatal(many)
	}
	receipt(t, in, "classification", "R-04").State = "public"
	public := finding(t, project(t, in), "R-04")
	if public.Severity != "high" || public.Reason != "unapproved_use" || public.Classification != "public" {
		t.Fatal(public)
	}
	source(t, in, "approval").MaxAgeSeconds = 1
	other := finding(t, project(t, in), "R-04")
	if other.Reason != "external_sharing" || !slices.Contains(other.Gaps, "expired_approval") {
		t.Fatal(other)
	}
	in = exercise(t)
	in.Receipts = []Receipt{}
	result := project(t, in)
	if result.Summary.Pending != len(in.Reviews) || result.Summary.Expected != 0 || result.Summary.Risks != 0 {
		t.Fatal(result.Summary)
	}
}

func TestUnseenRegistryBatchCannotRewriteIdentityEvidence(t *testing.T) {
	in := exercise(t)
	before := jsonOf(t, project(t, in))
	later := exercise(t).Registry.Batches[0]
	later.KnownAt = in.KnownAt.Add(time.Hour)
	later.Facts[3].Evidence = "future-identity"
	in.Registry.Batches = append(in.Registry.Batches, later)
	if !bytes.Equal(before, jsonOf(t, project(t, in))) {
		t.Fatal("later identity evidence leaked")
	}
}
