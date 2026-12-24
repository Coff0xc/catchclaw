package impact

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func endpoint(e catalog.Endpoint) bool { return refs(e.SourceID, e.ExternalRef, e.BindingID) }
func (s Source) valid() bool           { return refs(s.SourceID, s.Connector, s.Authority) }
func (p Permit) valid() bool {
	if !refs(p.EvidenceRef, p.AuthorityRef, p.DeploymentID) || !endpoint(p.Deployment) || !p.Inventory.valid() || !p.Runtime.valid() ||
		!refs(p.Authorization.SourceID, p.Authorization.AuthorityRef, p.Delegation.SourceID, p.Delegation.AuthorityRef) ||
		p.Inventory.SourceID != p.Deployment.SourceID || p.KnownAt.IsZero() || p.ValidFrom.IsZero() || !p.ValidFrom.Before(p.ValidUntil) {
		return false
	}
	if p.RevokedAt.IsZero() {
		return p.RevocationKnownAt.IsZero()
	}
	return !p.RevokedAt.Before(p.ValidFrom) && !p.RevokedAt.After(p.ValidUntil) && !p.RevocationKnownAt.Before(p.RevokedAt)
}

func (p Permit) independent() bool {
	return independent(p.AuthorityRef, p.Inventory.Authority, p.Runtime.Authority, p.Authorization.AuthorityRef, p.Delegation.AuthorityRef) &&
		independent(p.Inventory.SourceID, p.Runtime.SourceID, p.Authorization.SourceID, p.Delegation.SourceID) &&
		independent(p.Inventory.Connector, p.Runtime.Connector)
}

func (p Proof) valid(knownAt time.Time) bool {
	return refs(p.SourceID, p.AuthorityRef, p.EvidenceRef) && !p.At.IsZero() && !p.KnownAt.Before(p.At) && !p.KnownAt.After(knownAt)
}

func (c Change) valid() bool {
	if !refs(c.ID, c.EvidenceRef) || c.Revision < 1 || c.Revision > 1_000_000 || c.KnownAt.IsZero() {
		return false
	}
	if c.Action == "unbind" {
		return c.Claim == nil
	}
	m := c.Claim
	if c.Action != "bind" || m == nil || !endpoint(m.Actor) || !m.Call.valid(c.KnownAt) || !refs(m.AgentID, m.RuntimeRef, m.TaskID, m.OperationID, m.CallID, m.GrantID) {
		return false
	}
	p := m.Permission
	if !refs(p.Tool, p.Target, p.DataClass, p.Destination) || (p.Movement != "local" && p.Movement != "transfer") {
		return false
	}
	if r := m.Receipt; r != nil {
		if !r.valid(c.KnownAt) || !refs(r.ReceiptID) || (r.Outcome != "completed" && r.Outcome != "denied") {
			return false
		}
	}
	if t := m.Transfer; t != nil {
		if m.Receipt == nil || !t.valid(c.KnownAt) || !refs(t.TransferID, t.Destination, t.DataClass) || (t.Outcome != "delivered" && t.Outcome != "blocked") {
			return false
		}
	}
	return true
}

func decode(raw []byte, assets catalog.Report, d delegation.Report) (Input, error) {
	var in Input
	if len(raw) > 2<<20 || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil {
		return Input{}, fmt.Errorf("expected a single UTF-8 impact document up to 2 MiB")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(in)
	if err != nil || typedErr != nil || wire != typed || in.Schema != InputSchema || in.Mode != "synthetic" || !refs(in.TenantID, in.Region, in.Environment, in.Connector) ||
		in.At.IsZero() || in.KnownAt.Before(in.At) || !in.Permit.valid() || in.Mappings == nil || len(in.Mappings) > 1024 {
		return Input{}, fmt.Errorf("expected %s with an authorized synthetic scope and ordered cutoffs", InputSchema)
	}
	if assets.Schema != catalog.ReportSchema || assets.Mode != in.Mode || assets.TenantID != in.TenantID || assets.Region != in.Region || assets.Environment != in.Environment ||
		d.Schema != delegation.ReportSchema || d.DataClass != in.Mode || d.Scope != in.Scope ||
		!assets.At.Equal(in.At) || !assets.KnownAt.Equal(in.KnownAt) || !d.At.Equal(in.At) || !d.KnownAt.Equal(in.KnownAt) {
		return Input{}, fmt.Errorf("both reports must match the authorized scope, connector and both cutoffs")
	}
	for i, c := range in.Mappings {
		if !c.valid() {
			return Input{}, fmt.Errorf("invalid mapping at index %d", i)
		}
	}
	return in, nil
}

// Choose the newest visible revision per ID. A tombstone or correction is
// authoritative even when it yields no link. Never retry an older mapping.
func (in Input) revisions() ([]Change, map[string]bool) {
	items := slices.DeleteFunc(slices.Clone(in.Mappings), func(c Change) bool { return c.KnownAt.After(in.KnownAt) })
	slices.SortFunc(items, func(a, b Change) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Revision, b.Revision), a.KnownAt.Compare(b.KnownAt))
	})
	conflicts := map[string]bool{}
	var out []Change
	for _, c := range items {
		if len(out) == 0 || c.ID != out[len(out)-1].ID {
			out = append(out, c)
			continue
		}
		before := out[len(out)-1]
		if c.Revision == before.Revision {
			a, _ := evidence.HashValue(c)
			b, _ := evidence.HashValue(before)
			if a != b {
				conflicts[c.ID] = true
			}
		} else if !c.KnownAt.After(before.KnownAt) {
			conflicts[c.ID] = true
		} else if c.EvidenceRef == before.EvidenceRef {
			conflicts[c.ID] = true
		}
		out[len(out)-1] = c
	}
	used := map[string]string{}
	for _, c := range out {
		if c.Claim == nil || conflicts[c.ID] {
			continue
		}
		m := c.Claim
		keys := []string{"proof/" + c.EvidenceRef, "call/" + m.CallID, "operation/" + m.OperationID, "proof/" + m.RuntimeRef, "proof/" + m.Call.EvidenceRef}
		if m.Receipt != nil {
			keys = append(keys, "receipt/"+m.Receipt.ReceiptID, "proof/"+m.Receipt.EvidenceRef)
		}
		if m.Transfer != nil {
			keys = append(keys, "transfer/"+m.Transfer.TransferID, "proof/"+m.Transfer.EvidenceRef)
		}
		for _, k := range keys {
			if k == "proof/"+in.Permit.EvidenceRef {
				conflicts[c.ID] = true
			}
			if id, ok := used[k]; ok {
				conflicts[id], conflicts[c.ID] = true, true
			}
			used[k] = c.ID
		}
	}
	return out, conflicts
}

func independent(values ...string) bool {
	seen := map[string]bool{}
	for _, v := range values {
		key := strings.ToLower(v)
		if key == "" || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
