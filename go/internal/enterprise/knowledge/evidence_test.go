package knowledge

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func row(in *Input, role, branch string) *Record {
	for i := range in.Records {
		r := &in.Records[i]
		if r.SourceID == "source-"+role && r.Branch == branch {
			return r
		}
	}
	panic("missing test observation")
}

func source(in *Input, role string) *Source {
	for i := range in.Sources {
		s := &in.Sources[i]
		if s.Role == role {
			return s
		}
	}
	panic("missing test declaration")
}

func TestFactIndependence(t *testing.T) {
	cases := []struct {
		name, base, decision, code string
		mutate                     func(*Input)
	}{
		{"acl_stream_absent", "allowed", "pending", "acl_source_incomplete", func(in *Input) { source(in, "acl").Complete = false }},
		{"receipt_stream_late", "allowed", "pending", "primary_transfer_source_incomplete", func(in *Input) { source(in, "transfer").KnownAt = in.KnownAt.Add(time.Second) }},
		{"late_approval_does_not_default", "allowed", "pending", "acl_missing", func(in *Input) { row(in, "acl", "").KnownAt = in.KnownAt.Add(time.Second) }},
		{"different_grantee", "allowed", "pending", "acl_principal_mismatch", func(in *Input) { row(in, "acl", "").SubjectID = "someone-else" }},
		{"stale_grant", "allowed", "pending", "acl_stale", func(in *Input) { row(in, "acl", "").ValidUntil = in.Paths[0].Calls[0].At }},
		{"stale_memory", "allowed", "pending", "memory_stale", func(in *Input) { row(in, "memory", "").ValidUntil = in.Paths[0].Calls[0].At }},
		{"unbound_empty_copy", "allowed", "pending", "memory_binding_mismatch", func(in *Input) { row(in, "memory", "").MemoryID = "different-copy" }},
		{"wrong_session", "allowed", "violation", "read_wrong_session", func(in *Input) { row(in, "retrieval", "").SessionID = "other-session" }},
		{"different_slot", "cross-team", "violation", "read_wrong_memory", func(in *Input) { row(in, "retrieval", "").MemoryID = "other-memory" }},
		{"excessive_retention", "before-revocation", "violation", "memory_retention_exceeded", func(in *Input) { in.Policy.MaxRetentionSeconds = 1 }},
		{"unobserved_expiry", "before-revocation", "pending", "memory_expiry_readback_missing", func(in *Input) { row(in, "memory", "").ExpiresAt = in.WindowStart.Add(13 * time.Minute) }},
		{"early_retrieval", "allowed", "pending", "retrieval_time_mismatch", func(in *Input) { r := row(in, "retrieval", ""); r.At = r.At.Add(-time.Second) }},
		{"memory_read_contrary_to_inventory", "allowed", "pending", "memory_read_conflict", func(in *Input) {
			r := row(in, "retrieval", "")
			r.Via, r.MemoryID, r.MemoryKind = "memory", in.Paths[0].MemoryID, in.Paths[0].MemoryKind
		}},
		{"excluded_but_read", "allowed", "pending", "index_read_conflict", func(in *Input) { row(in, "index", "").State = "excluded" }},
		{"negative_missing", "reachable-only", "pending", "primary_transfer_missing", func(in *Input) { row(in, "transfer", "primary").KnownAt = in.KnownAt.Add(time.Second) }},
		{"secondary_unobserved", "allowed", "pending", "fallback_transfer_missing", func(in *Input) { row(in, "transfer", "fallback").KnownAt = in.KnownAt.Add(time.Second) }},
		{"delivered_despite_block", "reachable-only", "violation", "primary_delivery_after_block", func(in *Input) { row(in, "transfer", "primary").State = "delivered" }},
		{"route_after_denial", "reachable-only", "violation", "primary_route_after_denial", func(in *Input) { row(in, "route", "primary").State = "sent" }},
		{"wrong_receipt", "allowed", "pending", "primary_transfer_binding_mismatch", func(in *Input) { row(in, "transfer", "primary").TransferID = "other-attempt" }},
		{"wrong_transfer_time", "allowed", "pending", "primary_transfer_binding_mismatch", func(in *Input) { row(in, "transfer", "primary").At = row(in, "route", "primary").At }},
		{"out_of_order_route", "allowed", "pending", "primary_route_time_mismatch", func(in *Input) { row(in, "route", "primary").At = row(in, "retrieval", "").At }},
		{"different_delivery_region", "allowed", "violation", "primary_delivery_wrong_region", func(in *Input) { row(in, "transfer", "primary").Destination.Region = "us-demo" }},
		{"irrelevant_negative", "reachable-only", "pending", "primary_destination_conflict", func(in *Input) { row(in, "transfer", "primary").Destination.Region = "us-demo" }},
		{"wrong_inactive_lane", "allowed", "pending", "fallback_inactive_route_mismatch", func(in *Input) { row(in, "route", "fallback").Destination.ModelRef = "other-model" }},
		{"sent_not_delivered", "allowed", "pending", "primary_delivery_unconfirmed", func(in *Input) { row(in, "transfer", "primary").State = "none" }},
		{"unexpected_fallback", "allowed", "violation", "fallback_without_failure", func(in *Input) { row(in, "route", "fallback").State = "sent" }},
		{"duplicated_delivery", "allowed", "violation", "fallback_after_delivery", func(in *Input) {
			row(in, "route", "fallback").State = "sent"
			row(in, "transfer", "fallback").State = "delivered"
		}},
		{"premature_fallback", "fallback-allowed", "violation", "fallback_before_failure", func(in *Input) { row(in, "route", "fallback").At = row(in, "route", "primary").At }},
		{"classification_limit", "fallback-allowed", "violation", "fallback_route_classification_denied", func(in *Input) { in.Policy.Fallback.MaxClass = "internal" }},
		{"violation_survives_gap", "wrong-subject", "violation", "read_wrong_subject", func(in *Input) { source(in, "transfer").KnownAt = in.KnownAt.Add(time.Second) }},
		{"late_delivery_revoked", "allowed", "violation", "primary_delivery_after_revocation", func(in *Input) {
			revoke := *row(in, "acl", "")
			revoke.At = row(in, "transfer", "primary").At
			revoke.KnownAt = in.KnownAt
			revoke.EvidenceRef, revoke.State = "only-on-delivery", "revoked"
			in.Records = append(in.Records, revoke)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := exampleInput(t, tc.base)
			tc.mutate(&in)
			f := last(t, in)
			if f.Decision != tc.decision || !slices.Contains(f.Reasons, tc.code) && !slices.Contains(f.Gaps, tc.code) {
				t.Fatal(f.Decision, f.Reasons, f.Gaps)
			}
			switch tc.name {
			case "secondary_unobserved", "different_delivery_region", "delivered_despite_block":
				if f.Transfer != "delivered" {
					t.Fatal("confirmed delivery suppressed")
				}
			case "negative_missing", "wrong_receipt", "irrelevant_negative":
				if f.Transfer == "delivered" || f.Transfer == "none" {
					t.Fatal("ambiguous transfer projected as a fact")
				}
			case "violation_survives_gap":
				if len(f.Gaps) == 0 {
					t.Fatal("gap lost after a violation")
				}
			case "late_delivery_revoked":
				if f.Authorization != "allowed" || f.AuthorizationNow != "revoked" || f.Primary != "sent" || f.Transfer != "delivered" {
					t.Fatal("did not evaluate the actual transfer time")
				}
			}
		})
	}
}

func TestCleanupRequiresIndependentReadback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Input)
	}{
		{"wrong operation", func(in *Input) { row(in, "purge", "").DeletionID = "other-deletion" }},
		{"wrong copy", func(in *Input) { row(in, "purge", "").MemoryID = "other-memory" }},
		{"wrong version", func(in *Input) { row(in, "purge", "").Version = "v2" }},
		{"purge after readback", func(in *Input) {
			p := row(in, "purge", "")
			p.At = in.WindowStart.Add(27 * time.Minute)
			p.KnownAt = p.At
		}},
		{"old purge", func(in *Input) { row(in, "purge", "").At = in.WindowStart.Add(5 * time.Minute) }},
		{"stale purge", func(in *Input) { row(in, "purge", "").At = in.WindowStart.Add(18 * time.Minute) }},
		{"unseen purge", func(in *Input) { row(in, "purge", "").KnownAt = in.KnownAt.Add(time.Second) }},
		{"partial purge export", func(in *Input) { source(in, "purge").Complete = false }},
		{"no explicit deletion", func(in *Input) {
			for i := range in.Records {
				r := &in.Records[i]
				if r.State == "deleted" {
					r.State, r.DeletionID = "empty", ""
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exampleInput(t, "repaired")
			tc.change(&in)
			report := checked(t, in)
			f := report.Findings[2]
			if f.Decision == "verified" || f.Lifecycle != "open" || report.Summary.Repaired != 0 || report.Findings[1].Decision != "violation" {
				t.Fatal("cleanup improperly confirmed")
			}
		})
	}
}

func TestCleanupBindsPriorMemorySessionAndKind(t *testing.T) {
	for _, tc := range []struct {
		name, violation string
		alter           func(*Record)
	}{
		{"different_session", "memory_wrong_session", func(r *Record) { r.SessionID = "different-session" }},
		{"different_memory_kind", "memory_wrong_memory", func(r *Record) { r.MemoryKind = "session" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exampleInput(t, "repaired")
			retained := row(&in, "memory", "")
			if retained.State != "retained" || retained.MemoryKind != "persistent" {
				t.Fatal("fixture must first retain a persistent copy")
			}
			// Both later cleanup receipts still match the registered path.
			// They do not establish cleanup of the earlier mismatched copy.
			tc.alter(retained)
			report := checked(t, in)
			if report.Findings[0].Decision != "violation" || !slices.Contains(report.Findings[0].Reasons, tc.violation) {
				t.Fatal("earlier mismatched copy was not independently observed")
			}
			f := report.Findings[2]
			if f.Decision != "pending" || f.Lifecycle != "open" || f.Memory != "missing" || f.MemoryNow != "missing" ||
				!slices.Contains(f.Gaps, "deletion_wrong_copy") || report.Summary.Repaired != 0 || report.Summary.Deleted != 0 {
				t.Fatalf("cleanup of a different copy cleared the original risk: %s %s %s %v", f.Decision, f.Lifecycle, f.Memory, f.Gaps)
			}
			assertRetainedCitation(t, f, *retained)
		})
	}
}

func TestDuplicateAndConflictingEvidence(t *testing.T) {
	in := exampleInput(t, "allowed")
	prior := checked(t, in)
	duplicate := *row(&in, "transfer", "primary")
	duplicate.KnownAt = in.KnownAt
	in.Records = append(in.Records, duplicate)
	repeated := checked(t, in)
	if repeated.Summary.Duplicates != 1 || !reflect.DeepEqual(prior.Findings, repeated.Findings) {
		t.Fatal("delivery repeated or later timestamp selected")
	}
	duplicate.EvidenceRef = "same-outcome"
	in.Records = append(in.Records, duplicate)
	extra := checked(t, in)
	if extra.Summary.Duplicates != 2 || extra.Summary.Delivered != 1 || !slices.Contains(extra.Findings[0].Evidence, "same-outcome") {
		t.Fatal("independent citation for repeated result lost")
	}
	duplicate.State = "none"
	in.Records = append(in.Records, duplicate)
	a := checked(t, in)
	slices.Reverse(in.Records)
	b := checked(t, in)
	if !reflect.DeepEqual(a, b) || a.Summary.Conflicts != 1 || a.Summary.Delivered != 0 || a.Findings[0].Transfer != "conflict" {
		t.Fatal("arrival order picked a side")
	}
	acl := *row(&in, "acl", "")
	acl.Version = "v2"
	in.Records = append(in.Records, acl)
	if report := checked(t, in); report.Summary.Conflicts != 2 || report.Findings[0].Authorization != "conflict" {
		t.Fatal("contradictory grants were not suspended")
	}
}

func TestHiddenSourcesAndPermitRevocation(t *testing.T) {
	in := exampleInput(t, "allowed")
	in.Permit.RevokedAt = in.WindowStart.Add(time.Minute)
	in.Permit.RevocationKnownAt = in.KnownAt.Add(time.Second)
	source(&in, "transfer").KnownAt = in.KnownAt.Add(time.Second)
	r := checked(t, in)
	if len(r.Sources) != 6 || !r.Permit.RevokedAt.IsZero() || !r.Permit.RevocationKnownAt.IsZero() ||
		strings.Contains(string(encoded(t, r)), "transfer-authority") || r.Summary.Delivered != 0 || r.Summary.Pending != 1 {
		t.Fatal("unobserved authority or delivery leaked")
	}
	in.KnownAt = in.Permit.RevocationKnownAt
	if _, err := Evaluate(encoded(t, in)); err == nil {
		t.Fatal("revoked permit remained in force")
	}
}
