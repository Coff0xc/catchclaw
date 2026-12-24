package impact

import (
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func (m Claim) binding() delegation.Binding {
	return delegation.Binding{TaskID: m.TaskID, OperationID: m.OperationID, CallID: m.CallID, GrantID: m.GrantID, Actor: m.Actor.ExternalRef}
}

// The delegation evaluator calculates its digest after removing delivery
// metadata. Check that metadata separately, then reconstruct the exact typed
// event. A repeated operation can otherwise cite a different call's receipt.
func (p Proof) fact() delegation.Event { return delegation.Event{SourceID: p.SourceID, At: p.At.UTC()} }

func (x *review) verify(m *Claim, f delegation.Finding, role string, proof Proof, event any) bool {
	s, ok := x.collectors[proof.SourceID]
	if !ok || !s.Complete || s.Role != role || s.AuthorityRef != proof.AuthorityRef ||
		!independent(proof.AuthorityRef, x.permit.AuthorityRef, x.permit.Inventory.Authority, x.permit.Runtime.Authority,
			x.permit.Authorization.AuthorityRef, x.permit.Delegation.AuthorityRef) ||
		!independent(proof.SourceID, x.permit.Inventory.SourceID, x.permit.Runtime.SourceID, x.permit.Authorization.SourceID, x.permit.Delegation.SourceID) {
		return false
	}
	for _, other := range x.collectors {
		if other.SourceID != s.SourceID && strings.EqualFold(other.AuthorityRef, s.AuthorityRef) {
			return false
		}
	}
	citations := x.citations[proof.EvidenceRef]
	if len(citations) != 1 || !slices.Contains(f.EvidenceRefs, proof.EvidenceRef) {
		return false
	}
	cite := citations[0]
	at, known := x.report.At, x.report.KnownAt
	if cite.SourceID != proof.SourceID || cite.Role != role || !cite.At.Equal(proof.At) || !cite.KnownAt.Equal(proof.KnownAt) ||
		cite.At.After(at) || cite.KnownAt.After(known) || !x.permit.Covers(cite.At, known) ||
		!x.bindings[m.Actor].Covers(cite.At, known) || !x.bindings[x.permit.Deployment].Covers(cite.At, known) {
		return false
	}
	digest, err := evidence.HashValue(event)
	return err == nil && digest == cite.Digest
}

// Grant validation stays with delegation. Additionally restrict the chain
// to the explicitly permitted authorities and citations that were available
// when the operator approved the mapping.
func (x *review) grants(f delegation.Finding, known time.Time) ([]string, bool) {
	var evidenceRefs []string
	var authorization, delegated int
	for _, ref := range f.EvidenceRefs {
		entries := x.citations[ref]
		for _, cite := range entries {
			var allowed Authority
			switch cite.Role {
			case "authorization":
				allowed = x.permit.Authorization
				authorization++
			case "delegation":
				allowed = x.permit.Delegation
				delegated++
			default:
				continue
			}
			s := x.collectors[cite.SourceID]
			if len(entries) != 1 || cite.SourceID != allowed.SourceID || cite.Digest == "" || s.Role != cite.Role || !s.Complete ||
				s.AuthorityRef != allowed.AuthorityRef || cite.At.IsZero() || cite.KnownAt.Before(cite.At) || cite.KnownAt.After(known) {
				return nil, false
			}
			evidenceRefs = append(evidenceRefs, ref)
		}
	}
	return evidenceRefs, authorization > 0 && delegated >= len(f.GrantIDs)-1
}

// A missing business or delivery receipt does not by itself invalidate
// an independently verified call. Authority and identity issues do.
func permitted(f delegation.Finding, m *Claim) bool {
	if !refs(f.Initiator, f.Agent, f.Owner) || len(f.GrantIDs) == 0 || len(f.Chain) != len(f.GrantIDs)+1 ||
		f.GrantIDs[len(f.GrantIDs)-1] != m.GrantID || f.Chain[0] != f.Initiator || f.Chain[1] != f.Agent ||
		f.Chain[len(f.Chain)-1] != m.Actor.ExternalRef {
		return false
	}
	for _, reason := range f.ReasonCodes {
		if reason == "delegation_and_result_verified" || reason == "business_result_unconfirmed" || reason == "unexpected_transfer" ||
			strings.HasPrefix(reason, "receipt_") || strings.HasPrefix(reason, "transfer_") {
			continue
		}
		return false
	}
	return len(f.ReasonCodes) > 0
}

func (x *review) match(c Change, deployment catalog.Binding) (Link, string) {
	m := c.Claim
	actor := x.bindings[m.Actor]
	if !x.identified(actor, m.AgentID) {
		return Link{}, "actor_unverified"
	}
	runtime := x.sources[x.permit.Runtime.SourceID]
	for _, known := range []time.Time{x.permit.KnownAt, deployment.KnownAt, actor.KnownAt, runtime.KnownAt, x.sources[m.Actor.SourceID].KnownAt} {
		if known.After(c.KnownAt) {
			return Link{}, "mapping_predates_evidence"
		}
	}
	edges := x.calls[m.OperationID]
	if len(edges) != 1 {
		return Link{}, "runtime_call_unverified"
	}
	edge := edges[0]
	want := unique([]string{runtime.BatchID, deployment.Evidence, actor.Evidence, m.RuntimeRef})
	if edge.From != m.AgentID || edge.SourceID != runtime.ID || !edge.At.Equal(m.Call.At) || len(want) != 4 ||
		!slices.Equal(want, edge.Evidence) {
		return Link{}, "runtime_call_unverified"
	}
	f, ok := x.findings[m.CallID]
	if !ok || !f.At.Equal(m.Call.At) || f.TaskID != m.TaskID || f.OperationID != m.OperationID || f.Delegate != m.Actor.ExternalRef ||
		f.Permission != m.Permission {
		return Link{}, "call_binding_mismatch"
	}
	grants, valid := x.grants(f, c.KnownAt)
	if !permitted(f, m) || !valid {
		return Link{}, "delegation_unverified"
	}
	call := delegation.Call{Event: m.Call.fact(), Binding: m.binding(), Permission: m.Permission}
	if !x.verify(m, f, "tool", m.Call, call) {
		return Link{}, "call_evidence_unverified"
	}
	for _, ref := range []string{x.permit.EvidenceRef, c.EvidenceRef} {
		if slices.Contains(edge.Evidence, ref) || len(x.citations[ref]) != 0 {
			return Link{}, "authority_conflict"
		}
	}
	for _, ref := range edge.Evidence {
		if len(x.citations[ref]) != 0 {
			return Link{}, "authority_conflict"
		}
	}
	asset := x.assets[m.AgentID]
	id := evidence.HashBytes([]byte(strings.Join([]string{ReportSchema, x.report.DeploymentKey, deployment.BindingID, asset.Key,
		actor.BindingID, c.ID, edge.ID, f.ID}, "/")))
	return Link{ID: id, MappingID: c.ID, Revision: c.Revision, AgentID: asset.ID, AgentKey: asset.Key, DeploymentID: deployment.AssetID,
		DeploymentKey: x.report.DeploymentKey, RelationID: edge.ID, FindingID: f.ID, TaskID: f.TaskID, OperationID: f.OperationID,
		CallID: f.CallID, Actor: f.Delegate, Tool: f.Tool, Target: f.Target, At: f.At.UTC(), Effect: "unconfirmed", Transfer: "unconfirmed",
		Evidence: append(append(grants, x.permit.EvidenceRef, c.EvidenceRef, m.Call.EvidenceRef), edge.Evidence...)}, ""
}

func (x *review) outcomes(c Change, link *Link) {
	m := c.Claim
	f := x.findings[m.CallID]
	r := m.Receipt
	if r == nil || len(f.ReceiptIDs) != 1 || f.ReceiptID != r.ReceiptID || f.ReceiptIDs[0] != r.ReceiptID || f.Effect != r.Outcome || r.At.Before(f.At) {
		x.gap(c.ID, m.AgentID, "receipt_unverified", m.Call.EvidenceRef)
		return
	}
	receipt := delegation.Receipt{Event: r.fact(), Binding: m.binding(), Permission: m.Permission, ReceiptID: r.ReceiptID, Outcome: r.Outcome}
	if !x.verify(m, f, "business", r.Proof, receipt) {
		x.gap(c.ID, m.AgentID, "receipt_unverified", m.Call.EvidenceRef)
		return
	}
	link.Effect, link.ReceiptID = f.Effect, r.ReceiptID
	link.Evidence = append(link.Evidence, r.EvidenceRef)
	if link.Effect != "completed" {
		return
	}
	if f.Transfer == "not_requested" && m.Transfer == nil && m.Permission.Movement == "local" {
		link.Transfer = "not_requested"
		return
	}
	t := m.Transfer
	if t == nil || f.Transfer != t.Outcome || f.ObservedDataClass != t.DataClass || f.ObservedDestination != t.Destination || t.At.Before(r.At) {
		x.gap(c.ID, m.AgentID, "transfer_unverified", r.EvidenceRef)
		return
	}
	transfer := delegation.Transfer{Event: t.fact(), Binding: m.binding(), ReceiptID: r.ReceiptID, TransferID: t.TransferID,
		Tool: m.Permission.Tool, Target: m.Permission.Target, DataClass: t.DataClass, Destination: t.Destination, Outcome: t.Outcome}
	if !x.verify(m, f, "transfer", t.Proof, transfer) {
		x.gap(c.ID, m.AgentID, "transfer_unverified", r.EvidenceRef)
		return
	}
	link.Transfer, link.TransferID, link.Destination, link.DataClass = t.Outcome, t.TransferID, t.Destination, t.DataClass
	link.Evidence = append(link.Evidence, t.EvidenceRef)
}
