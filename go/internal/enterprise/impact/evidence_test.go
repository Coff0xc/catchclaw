package impact

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

func expectGap(t *testing.T, r Report, reason string) {
	t.Helper()
	if !slices.ContainsFunc(r.Gaps, func(g Gap) bool { return g.Reason == reason }) {
		t.Fatalf("expected %q among %+v", reason, r.Gaps)
	}
}

func TestSameNameDoesNotLinkAndEachProofMatters(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*Claim, *fixture)
	}{
		{"same name", "runtime_call_unverified", func(m *Claim, f *fixture) {
			b := f.assets.Bindings[1]
			m.Actor, m.AgentID = b.Endpoint, b.AssetID
		}},
		{"different generation", "actor_unverified", func(m *Claim, _ *fixture) { m.Actor.BindingID += "-new" }},
		{"other task", "call_binding_mismatch", func(m *Claim, _ *fixture) { m.TaskID += "-other" }},
		{"other operation", "runtime_call_unverified", func(m *Claim, _ *fixture) { m.OperationID += "-other" }},
		{"other tool", "call_binding_mismatch", func(m *Claim, _ *fixture) { m.Permission.Tool += "-other" }},
		{"other target", "call_binding_mismatch", func(m *Claim, _ *fixture) { m.Permission.Target += "-other" }},
		{"other grant", "delegation_unverified", func(m *Claim, _ *fixture) { m.GrantID = "root-301" }},
		{"other call", "call_binding_mismatch", func(m *Claim, _ *fixture) { m.CallID += "-other" }},
		{"runtime evidence", "runtime_call_unverified", func(m *Claim, _ *fixture) { m.RuntimeRef += "-other" }},
		{"adjacent time", "runtime_call_unverified", func(m *Claim, _ *fixture) { m.Call.At = m.Call.At.Add(time.Nanosecond) }},
		{"other availability", "call_evidence_unverified", func(m *Claim, _ *fixture) { m.Call.KnownAt = m.Call.KnownAt.Add(time.Nanosecond) }},
		{"other citation", "call_evidence_unverified", func(m *Claim, _ *fixture) { m.Call.EvidenceRef += "-other" }},
		{"other authority", "call_evidence_unverified", func(m *Claim, _ *fixture) { m.Call.AuthorityRef += "-other" }},
		{"approval too early", "mapping_predates_evidence", func(_ *Claim, f *fixture) { f.mapping.Mappings[0].KnownAt = f.mapping.At.Add(-time.Second) }},
		{"outside permit at call", "call_evidence_unverified", func(m *Claim, f *fixture) { f.mapping.Permit.ValidFrom = m.Call.At.Add(time.Second) }},
		{"rebound tool evidence", "call_binding_mismatch", func(_ *Claim, f *fixture) { f.events.Calls[0].OperationID += "-other" }},
		{"changed observation", "runtime_call_unverified", func(_ *Claim, f *fixture) { f.assets.Batches[2].Links[0].Evidence += "-other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := exercise(t, "default")
			tc.change(f.mapping.Mappings[0].Claim, &f)
			r := f.evaluate(t)
			if r.Summary.Called != 2 || r.Summary.Linked != 1 || r.Summary.Effects != 1 || r.Summary.Delivered != 0 || r.Links[0].CallID != "call-1" {
				t.Fatal(r.Summary, r.Gaps)
			}
			expectGap(t, r, tc.reason)
		})
	}
}

func TestCurrentRegistryAndAuthorityAreRequired(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*fixture)
	}{
		{"no actor owner", "actor_unverified", func(f *fixture) { f.assets.Assets[0].Owner = "" }},
		{"no deployment owner", "deployment_unverified", func(f *fixture) { f.assets.Assets[2].Owner = "" }},
		{"missing actor posture", "actor_unverified", func(f *fixture) { f.assets.Batches[0].Facts = f.assets.Batches[0].Facts[1:] }},
		{"unverified deployment", "deployment_unverified", func(f *fixture) { f.assets.Batches[0].Facts[2].Attributes["identity_verified"] = "no" }},
		{"generation ambiguous", "actor_unverified", func(f *fixture) {
			b := f.assets.Bindings[0]
			b.BindingID, b.Evidence = "another-generation", "another-proof"
			f.assets.Bindings = append(f.assets.Bindings, b)
		}},
		{"other collector", "catalog_source_changed", func(f *fixture) { f.assets.Sources[2].Connector += "-other" }},
		{"other inventory authority", "catalog_source_changed", func(f *fixture) { f.assets.Sources[0].Authority += "-other" }},
		{"runtime stale", "catalog_source_changed", func(f *fixture) { f.assets.Sources[2].MaxAgeSeconds = 10 }},
		{"incomplete posture", "catalog_source_changed", func(f *fixture) { f.assets.Batches[0].Complete = false }},
		{"authorization source rotated", "delegation_unverified", func(f *fixture) { f.events.Sources[0].AuthorityRef += "-other" }},
		{"delegation source rotated", "delegation_unverified", func(f *fixture) { f.events.Sources[1].AuthorityRef += "-other" }},
		{"authority alias", "authority_conflict", func(f *fixture) {
			f.mapping.Permit.AuthorityRef = strings.ToUpper(f.mapping.Permit.Authorization.AuthorityRef)
		}},
		{"tool repeats collector", "call_evidence_unverified", func(f *fixture) {
			f.events.Sources[2].AuthorityRef = strings.ToUpper(f.mapping.Permit.Runtime.Authority)
			for _, c := range f.mapping.Mappings {
				c.Claim.Call.AuthorityRef = f.events.Sources[2].AuthorityRef
			}
		}},
		{"expired permit", "permit_inactive", func(f *fixture) { f.mapping.Permit.ValidUntil = f.mapping.At }},
		{"unknown permit", "permit_inactive", func(f *fixture) { f.mapping.Permit.KnownAt = f.mapping.KnownAt.Add(time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := exercise(t, "default")
			tc.change(&f)
			r := f.evaluate(t)
			if r.Summary.Linked != 0 || r.Summary.Effects != 0 || r.Summary.Delivered != 0 {
				t.Fatal(r.Summary, r.Gaps)
			}
			expectGap(t, r, tc.reason)
		})
	}
}

func TestOutcomesNeedIndependentProof(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*Claim, *fixture)
	}{
		{"withdrawn receipt pin", "receipt_unverified", func(m *Claim, _ *fixture) { m.Receipt, m.Transfer = nil, nil }},
		{"receipt source", "receipt_unverified", func(m *Claim, _ *fixture) { m.Receipt.SourceID = m.Call.SourceID }},
		{"receipt from other operation", "receipt_unverified", func(_ *Claim, f *fixture) { f.events.Receipts[0].OperationID += "-other" }},
		{"ledger id", "receipt_unverified", func(_ *Claim, f *fixture) { f.events.Receipts[0].ReceiptID += "-other" }},
		{"ledger time", "receipt_unverified", func(m *Claim, _ *fixture) { m.Receipt.At = m.Receipt.At.Add(time.Nanosecond) }},
		{"boundary receipt", "transfer_unverified", func(_ *Claim, f *fixture) { f.events.Transfers[0].ReceiptID += "-other" }},
		{"delivery id only", "transfer_unverified", func(_ *Claim, f *fixture) { f.events.Transfers[0].TransferID += "-other" }},
		{"delivery source", "transfer_unverified", func(m *Claim, _ *fixture) { m.Transfer.AuthorityRef = m.Receipt.AuthorityRef }},
		{"other destination", "transfer_unverified", func(_ *Claim, f *fixture) { f.events.Transfers[0].Destination += "-other" }},
		{"other class", "transfer_unverified", func(_ *Claim, f *fixture) { f.events.Transfers[0].DataClass += "-other" }},
		{"incomplete transfer source", "transfer_unverified", func(_ *Claim, f *fixture) { f.events.Sources[4].Complete = false }},
		{"delivery not pinned", "transfer_unverified", func(m *Claim, _ *fixture) { m.Transfer = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := exercise(t, "default")
			tc.change(f.mapping.Mappings[0].Claim, &f)
			r := f.evaluate(t)
			effects := 2
			if tc.reason == "receipt_unverified" {
				effects--
			}
			if r.Summary.Linked != 2 || r.Summary.Effects != effects || r.Summary.Delivered != 0 ||
				r.Links[0].Transfer != "unconfirmed" || r.Links[0].TransferID != "" || r.Links[0].Destination != "" || r.Links[0].DataClass != "" {
				t.Fatal(r.Summary, r.Links)
			}
			expectGap(t, r, tc.reason)
		})
	}
}

func TestNegativeResultsAreNotPositiveEffects(t *testing.T) {
	f := exercise(t, "default")
	f.events.Receipts[1].Outcome, f.mapping.Mappings[1].Claim.Receipt.Outcome = "denied", "denied"
	f.events.Transfers[0].Outcome, f.mapping.Mappings[0].Claim.Transfer.Outcome = "blocked", "blocked"
	r := f.evaluate(t)
	if r.Summary.Linked != 2 || r.Summary.Effects != 1 || r.Summary.Delivered != 0 || r.Summary.Pending != 0 ||
		r.Links[1].Effect != "denied" || r.Links[0].Transfer != "blocked" {
		t.Fatal(r.Summary, r.Links)
	}
}

func TestLateRevocationInActualDelegationReport(t *testing.T) {
	f := exercise(t, "default")
	f.events.Revocations = append(f.events.Revocations, delegation.Revocation{
		Event:   delegation.Event{SourceID: "events-authorization", EvidenceRef: "late-revoke", At: f.mapping.At.Add(-11 * time.Minute), KnownAt: f.mapping.At.Add(15 * time.Minute)},
		GrantID: "worker-301", TaskID: "task-301",
	})
	for _, minutes := range []time.Duration{10, 15, 25} {
		k := f.mapping.At.Add(minutes * time.Minute)
		f.events.KnownAt, f.assets.KnownAt, f.mapping.KnownAt = k, k, k
		r := f.evaluate(t)
		_, d := f.reports(t)
		if d.Summary.Completed != 2 || d.Summary.Delivered != 1 || r.Summary.Called != 2 {
			t.Fatal("original observations changed", d.Summary, r.Summary)
		}
		if minutes < 15 {
			if r.Summary.Linked != 2 || r.Summary.Delivered != 1 {
				t.Fatal("future revocation leaked", r)
			}
			continue
		}
		if r.Summary.Linked != 0 || r.Summary.Delivered != 0 || d.Summary.Confirmed != 2 {
			t.Fatal("revocation ignored at or after knowledge time", d.Summary, r.Summary)
		}
		expectGap(t, r, "delegation_unverified")
	}
}

func TestIndependentFixtureAndReportFingerprints(t *testing.T) {
	f := exercise(t, "default")
	before := f.evaluate(t)
	f.assets.Assets[2].ID, f.assets.Bindings[2].AssetID, f.mapping.Permit.DeploymentID = "alt-router", "alt-router", "alt-router"
	next := f.evaluate(t)
	if next.Summary != before.Summary || next.DeploymentKey == before.DeploymentKey || next.CatalogDigest == before.CatalogDigest ||
		next.DelegationDigest != before.DelegationDigest || next.Links[0].ID == before.Links[0].ID || next.Links[0].DeploymentID != "alt-router" {
		t.Fatal("catalog did not recompute", next)
	}
	f.events.Receipts = f.events.Receipts[1:]
	changed := f.evaluate(t)
	if changed.Summary.Effects != 1 || changed.Summary.Delivered != 0 || changed.DelegationDigest == next.DelegationDigest || changed.CatalogDigest != next.CatalogDigest {
		t.Fatal("ledger did not recompute", changed)
	}
	again := exercise(t, "default").evaluate(t)
	if !bytes.Equal(jsonOf(t, before), jsonOf(t, again)) {
		t.Fatal("fixture was modified")
	}
}

func TestOtherRelationshipsStayOutsideTheDeployment(t *testing.T) {
	f := exercise(t, "default")
	// Keep this other endpoint and operation in the catalog. The relation
	// does not target the permitted deployment.
	other := f.assets.Batches[2].Links[0]
	other.OperationRef, other.Evidence = "op-unrelated", "evidence-unrelated"
	other.To = f.assets.Bindings[1].Endpoint
	f.assets.Batches[2].Links = append(f.assets.Batches[2].Links, other)
	metadata := f.assets.Batches[1].Links[1]
	metadata.Kind, metadata.Evidence = "can_read_metadata", "evidence-metadata"
	f.assets.Batches[1].Links = append(f.assets.Batches[1].Links, metadata)
	r := f.evaluate(t)
	if r.Summary != exercise(t, "default").evaluate(t).Summary || bytes.Contains(jsonOf(t, r), []byte("evidence-unrelated")) ||
		bytes.Contains(jsonOf(t, r), []byte("evidence-metadata")) {
		t.Fatal("unrelated evidence escaped its boundary", r)
	}
}

func TestReferencesCannotStandInForIndependentEvidence(t *testing.T) {
	f := exercise(t, "default")
	f.mapping.Mappings[0].EvidenceRef = f.events.Grants[0].EvidenceRef
	r := f.evaluate(t)
	expectGap(t, r, "authority_conflict")
	if len(r.Links) != 1 || r.Links[0].CallID != "call-1" {
		t.Fatal(r)
	}

	f = exercise(t, "default")
	f.assets.Batches[2].ID = f.events.Grants[1].EvidenceRef
	r = f.evaluate(t)
	expectGap(t, r, "authority_conflict")
	if len(r.Links) != 0 {
		t.Fatal(r)
	}
}
