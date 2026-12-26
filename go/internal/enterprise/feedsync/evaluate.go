package feedsync

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

// Evaluate replays a synthetic exercise using distinct effective and receipt
// cutoffs. The embedded policy grants no access to a persistent receiver.
func Evaluate(raw []byte) (Report, error) {
	var in Input
	if err := decode(raw, &in); err != nil {
		return Report{}, err
	}
	if in.Schema != InputSchema || in.Mode != synthetic || in.Scope != in.Contract.scope() || in.Connector != in.Contract.Inventory.Scope.Connector {
		return Report{}, errors.New("expected an exact scoped ingress sync exercise")
	}
	r, err := newReceiver(in.Contract, in.At, in.KnownAt)
	if err != nil {
		return Report{}, err
	}
	return r.evaluate(in.Pages)
}

func (r receiver) evaluate(receipts []Receipt) (Report, error) {
	l, err := r.replay(receipts)
	if err != nil {
		return Report{}, err
	}
	c := r.contract
	out := Report{Schema: ReportSchema, Mode: synthetic, Trust: "declared_synthetic_sources", ReadOnly: true,
		Scope: c.scope(), Connector: c.Inventory.Scope.Connector, At: r.at, KnownAt: r.known, State: "complete",
		Summary: Summary{Registered: len(r.assets), Duplicates: l.duplicates}, Routes: []Route{}, Leads: []Lead{}, Gaps: []Gap{}}
	batches := []ingest.Batch{r.inventory}
	for _, s := range l.streams {
		status, current := r.project(s, &out)
		if current != nil {
			batches = append(batches, current.batch)
		} else if status.State == "unauthorized" {
			out.State = "blocked"
		} else if out.State == "complete" {
			out.State = "partial"
		}
		out.Sources = append(out.Sources, status)
		out.Summary.Usable += status.Usable
		out.Summary.Stale += status.Stale
		out.Summary.Outstanding += status.Outstanding
		out.Summary.Unclaimed += status.Unclaimed
		out.Summary.PendingPages += status.PendingPages
	}
	q := perimeter.Query{Query: inventory.Query{TenantID: c.Policy.TenantID, Region: c.Policy.Region,
		Scope: c.Inventory.Scope, At: r.at}, KnownAt: r.known, MaxAge: inventoryAge}
	out.Perimeter, err = perimeter.Discover(q, c.Policy, batches)
	if err != nil {
		return Report{}, err
	}
	if len(out.Perimeter.Findings) != len(r.assets) {
		return Report{}, errors.New("inventory denominator changed during discovery")
	}
	for _, f := range out.Perimeter.Findings {
		if f.Asset == nil || *f.Asset != r.assets[f.EndpointID] || !f.ConsistentDecision() {
			return Report{}, errors.New("unreconciled registered ingress finding")
		}
		owner := f.Asset.OwnerRef
		route := Route{IngressBinding: f.Asset.IngressBinding, Owner: owner, Assignee: owner, Decision: f.Decision, Reason: "expected"}
		if len(f.Reasons) > 0 {
			route.Reason = f.Reasons[0]
		}
		switch f.Decision {
		case "confirmed_risk":
			out.Summary.Confirmed++
		case "expected":
			out.Summary.Expected++
		case "needs_evidence":
			out.Summary.NeedsEvidence++
			switch {
			case f.Gateway == nil:
				route.Assignee = r.sources[0].grant.AuthorityRef
			case f.External == nil:
				route.Assignee = r.sources[1].grant.AuthorityRef
			}
		default:
			return Report{}, errors.New("unknown ingress decision")
		}
		out.Routes = append(out.Routes, route)
	}
	slices.SortFunc(out.Leads, func(a, b Lead) int { return strings.Compare(a.EndpointID, b.EndpointID) })
	return out, nil
}

func (r receiver) project(s *stream, out *Report) (SourceStatus, *snapshot) {
	g := s.grant
	status := SourceStatus{Role: s.role, SourceID: g.SourceID, AuthorityRef: g.AuthorityRef, State: "current", Outstanding: len(r.assets)}
	start, end := r.bounds(r.last)
	if !g.Window.Covers(r.at, r.known) || !g.Window.Covers(r.known, r.known) ||
		!g.Window.Covers(start, r.known) || !g.Window.Covers(end, r.known) {
		status.State = "unauthorized"
		out.Gaps = append(out.Gaps, Gap{SourceID: g.SourceID, StartedAt: start, EndedAt: end, Reason: "grant_not_active", MissingPages: []int{}})
		return status, nil
	}
	good := s.committed
	for i, w := range s.slots {
		first, last := r.bounds(i)
		gap := Gap{SourceID: g.SourceID, StartedAt: first, EndedAt: last, MissingPages: []int{}}
		current := w.complete
		status.PendingPages += len(w.parts)
		if current != nil && (good == nil || current.header.Export.StartedAt.After(good.header.Export.StartedAt)) {
			status.PendingPages += current.header.Export.Page.Total
			gap.Reason = "waiting_predecessor"
		}
		switch {
		case w.conflict != "":
			gap.Reason = w.conflict
			status.State = "conflict"
		case w.pending != nil:
			gap.Reason = "missing_pages"
			for n := 1; n <= w.pending.Export.Page.Total; n++ {
				if _, ok := w.parts[n]; !ok {
					gap.MissingPages = append(gap.MissingPages, n)
				}
			}
			if status.State == "current" {
				status.State = "pending"
			}
		case current == nil:
			gap.Reason = "missing_window"
			if status.State == "current" {
				status.State = "missing"
			}
		}
		if gap.Reason != "" {
			out.Gaps = append(out.Gaps, gap)
		}
	}
	if good == nil {
		return status, nil
	}
	x := good.header.Export
	status.Cursor, status.BatchID, status.Revision = x.Cursor, x.BatchID, x.Revision
	status.StartedAt, status.EndedAt, status.KnownAt = x.StartedAt, x.EndedAt, good.known
	status.FactsDigest = good.batch.Run.InputDigest
	if status.State == "current" && good.header.Export.StartedAt.Before(r.at.Add(-time.Duration(r.contract.MaxAgeSeconds)*time.Second)) {
		status.State = "stale"
		out.Gaps = append(out.Gaps, Gap{SourceID: g.SourceID, StartedAt: start, EndedAt: end, Reason: "snapshot_expired", MissingPages: []int{}})
	}
	if status.State != "current" {
		if status.State == "missing" {
			status.State = "stale"
		}
		status.Stale = len(good.batch.Observations)
		return status, nil
	}
	for _, o := range good.batch.Observations {
		var b ingest.IngressBinding
		if !extractBinding(o, &b) {
			continue
		}
		if a, ok := r.assets[b.EndpointID]; ok && b == a.IngressBinding {
			status.Usable++
			status.Outstanding--
		} else if s.role == external {
			status.Unclaimed++
			out.Leads = append(out.Leads, Lead{IngressBinding: b, Owner: r.inventoryOwner, Provider: g.AuthorityRef, EvidenceRef: o.ID, ObservedAt: *o.ObservedAt})
		}
	}
	return status, good
}
