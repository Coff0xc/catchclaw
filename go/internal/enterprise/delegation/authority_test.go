package delegation

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestNarrowingAcrossEveryEdge(t *testing.T) {
	for _, tc := range []struct {
		name, decision, reason string
		change                 func(*Document)
	}{
		{"missing parent", "needs_evidence", "grant_missing", func(d *Document) { d.Grants[2].ParentID = "unknown" }},
		{"mixed task", "needs_evidence", "grant_task_mismatch", func(d *Document) { d.Grants[1].TaskID = "another-task" }},
		{"cycle", "needs_evidence", "delegation_cycle", func(d *Document) { d.Grants[1].ParentID = "worker" }},
		{"repeated identity", "needs_evidence", "delegation_cycle", func(d *Document) { d.Grants[2].Delegate = "planner" }},
		{"identity omitted", "needs_evidence", "delegation_identity_missing", func(d *Document) { d.Grants[1].Issuer = "" }},
		{"wrong issuer", "needs_evidence", "delegation_identity_conflict", func(d *Document) { d.Grants[1].Issuer = "manager" }},
		{"out of order issuance", "needs_evidence", "delegation_order_conflict", func(d *Document) { d.Grants[2].At = d.Grants[0].At }},
		{"missing owner", "needs_evidence", "owner_missing", func(d *Document) { d.Grants[0].Owner = "" }},
		{"absent capability set", "needs_evidence", "grant_scope_missing", func(d *Document) { d.Grants[1].Permissions = nil }},
		{"explicit empty set", "confirmed_risk", "outside_authorized_scope", func(d *Document) { d.Grants[1].Permissions = []Permission{} }},
		{"missing end", "needs_evidence", "grant_interval_missing", func(d *Document) { d.Grants[2].ValidUntil = time.Time{} }},
		{"different execution identity", "confirmed_risk", "delegate_mismatch", func(d *Document) { d.Grants[2].Delegate = "another-agent" }},
		{"issuer may not delegate", "confirmed_risk", "delegation_not_permitted", func(d *Document) { d.Grants[0].CanDelegate = false }},
		{"new unused capability", "confirmed_risk", "delegation_scope_widened", func(d *Document) {
			d.Grants[2].Permissions = append(d.Grants[2].Permissions, d.Grants[4].Permissions[0])
		}},
		{"capability combinations", "confirmed_risk", "delegation_scope_widened", func(d *Document) {
			p := d.Grants[2].Permissions[0]
			p.Destination = d.Grants[1].Permissions[1].Destination
			d.Grants[2].Permissions = append(d.Grants[2].Permissions, p)
		}},
		{"later expiry", "confirmed_risk", "delegation_interval_widened", func(d *Document) { d.Grants[2].ValidUntil = d.Grants[1].ValidUntil.Add(time.Second) }},
		{"not yet active", "confirmed_risk", "grant_not_yet_valid", func(d *Document) { d.Grants[2].ValidFrom = d.Calls[0].At.Add(time.Second) }},
		{"issued too late", "confirmed_risk", "grant_issued_after_call", func(d *Document) {
			d.Grants[2].At = d.Calls[0].At.Add(time.Second)
			d.Grants[2].KnownAt = d.Grants[2].At
		}},
		{"expires during execution", "confirmed_risk", "grant_expired_before_effect", func(d *Document) { d.Grants[2].ValidUntil = d.Receipts[0].At }},
		{"conflicting authority", "needs_evidence", "grant_source_not_independent", func(d *Document) { d.Sources[0].AuthorityRef = "IDENTITY-SERVICE" }},
		{"conflicting grant", "needs_evidence", "grant_conflict", func(d *Document) {
			other := d.Grants[2]
			other.Delegate = "unrelated"
			d.Grants = append(d.Grants, other)
		}},
		{"missing issuer coverage", "needs_evidence", "grant_source_incomplete", func(d *Document) { d.Sources[1].Complete = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(&d)
			check(t, find(t, evaluate(t, d), "call-01"), tc.decision, "completed", tc.reason)
		})
	}
}

func TestAncestorRevocationBoundaries(t *testing.T) {
	t.Run("future-dated issuer cannot delegate yet", func(t *testing.T) {
		d := fixture(t)
		d.Grants[1].ValidFrom = d.Grants[2].At.Add(time.Second)
		d.Grants[2].ValidFrom = d.Grants[1].ValidFrom
		check(t, find(t, evaluate(t, d), "call-01"), "confirmed_risk", "completed", "delegated_outside_parent_window")
	})
	for _, tc := range []struct {
		second           int
		decision, reason string
	}{
		{-1, "confirmed_risk", "grant_revoked"},
		{0, "confirmed_risk", "grant_revoked"},
		{1, "confirmed_risk", "revoked_before_effect"},
		{5, "confirmed_risk", "revoked_before_effect"},
		{6, "expected", "delegation_and_result_verified"},
	} {
		d := fixture(t)
		d.Revocations[0].At = d.Calls[3].At.Add(time.Duration(tc.second) * time.Second)
		check(t, find(t, evaluate(t, d), "call-04"), tc.decision, "completed", tc.reason)
	}
	d := fixture(t)
	d.Revocations[0].TaskID = "wrong-task"
	check(t, find(t, evaluate(t, d), "call-04"), "needs_evidence", "completed", "revocation_binding_mismatch")
	d = fixture(t)
	other := d.Revocations[0]
	other.At = other.At.Add(time.Minute)
	other.EvidenceRef = "other-revocation"
	d.Revocations = append(d.Revocations, other)
	check(t, find(t, evaluate(t, d), "call-04"), "needs_evidence", "completed", "revocation_conflict")
}

func TestBoundedTraversal(t *testing.T) {
	d := fixture(t)
	d.Grants = slices.Clone(d.Grants[:3])
	d.Grants[2].ParentID = "step-00"
	for k := range maxDepth {
		g := d.Grants[1]
		g.GrantID = fmt.Sprintf("step-%02d", k)
		g.EvidenceRef = "evidence-" + g.GrantID
		g.ParentID = fmt.Sprintf("step-%02d", k+1)
		d.Grants = append(d.Grants, g)
	}
	check(t, find(t, evaluate(t, d), "call-01"), "needs_evidence", "completed", "delegation_depth_limit")
}
