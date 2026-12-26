package workbench

import (
	"encoding/json"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

// A target ID comes from the host caseKey and therefore pins the complete
// connector-local binding, including supplier or route. A text reference on
// an assignment is not an issue ID, change plan or independent approval.
func (w snapshot) reconcileTicket(raw []byte, who principal) (ticket.Report, error) {
	return ticket.Reconcile(raw, []ticket.Policy{ticketPolicy(false), ticketPolicy(true)}, func(t ticket.Target, at, known time.Time) (ticket.Fact, error) {
		c := w.byID[t.CaseID]
		if c == nil || c.Lifecycle == nil || len(c.Events) == 0 {
			return ticket.Fact{}, nil
		}
		if who.Role == "operator" {
			if a := w.assignments[c.ID]; a.OwnerChanged || a.Assignee != "" && a.Assignee != who.Name {
				return ticket.Fact{}, ticket.ErrScope
			}
		}
		if !ticketScope().allows(c.Scope) {
			return ticket.Fact{}, ticket.ErrScope
		}
		if !caseVisibleAt(c, at, known) {
			return ticket.Fact{}, nil
		}
		e := c.Events[0]
		f := ticket.Fact{Scope: catalog.Scope{TenantID: c.Scope.TenantID, Region: c.Scope.Region, Environment: c.Scope.Environment},
			CaseID: c.ID, Kind: c.Kind, Connector: c.Scope.Connector, OwnerRef: c.Owner, CaseDigest: w.caseHistoryDigest(c),
			Decision: c.Decision, Lifecycle: *c.Lifecycle, At: e.At, KnownAt: e.KnownAt}
		switch c.Kind {
		case "supply":
			// A failed comparison can contain evidence from a different
			// binding. Do not borrow that component's version.
			a := readAdvisoryEvidence(w.Artifacts[e.Artifact])[c.ID]
			f.DeploymentID, f.BindingID = a.binding.DeploymentID, a.binding.BindingID
			runtime, dep := a.finding.Runtime, a.finding.Dependency
			if dep != nil && dep.OwnerRef != f.OwnerRef {
				return ticket.Fact{}, nil
			}
			if runtime != nil && dep != nil && runtime.SupplyBinding == a.binding && runtime.SupplyComponent == dep.SupplyComponent {
				f.Revision, f.Version = runtime.EffectiveRevision, runtime.ResolvedVersion
			}
		case "ingress":
			ticketIngress(&f, w.Artifacts[e.Artifact])
		}
		f.Review = ticketReview(c)
		if v := w.caseContext(c.ID); v != nil && v.At.Equal(at) && v.KnownAt.Equal(known) && v.CaseDigest == f.CaseDigest &&
			v.Revision == f.Revision && v.Version == f.Version && len(v.Links) > 0 {
			if paired := w.analyses["impact"].related; paired != nil && paired.Workspace {
				f.Links = v.Links
				f.Findings = paired.Delegation.Findings
			}
		}
		return f, nil
	})
}

// A compound verification keeps the original case key even if the
// readback changed the binding. Check the current asset in the raw file.
func ticketIngress(f *ticket.Fact, a Artifact) {
	var v perimeter.Verification
	if json.Unmarshal(a.Raw, &v) != nil {
		return
	}
	var r perimeter.Report
	switch v.Schema {
	case "catchclaw.ingress-risk/v1":
		if json.Unmarshal(a.Raw, &r) != nil {
			return
		}
	case "catchclaw.ingress-verification/v1":
		r = v.Readback
		if v.FollowUp != nil {
			r = *v.FollowUp
		}
	default:
		return
	}
	for _, finding := range r.Findings {
		asset := finding.Asset
		if asset == nil || asset.OwnerRef != f.OwnerRef {
			continue
		}
		id, err := ingressEntry(a, r, finding).key.id()
		if err != nil || id != f.CaseID {
			continue
		}
		f.BindingID, f.DeploymentID = asset.BindingID, asset.DeploymentID
		if g := finding.Gateway; g != nil && g.IngressBinding == asset.IngressBinding {
			f.Revision = g.EffectiveRevision
		}
		return
	}
}

func ticketAttribute(e Event, label string) string {
	for _, fact := range e.Facts {
		if fact.Label == label {
			return fact.Value
		}
	}
	return ""
}

// A later compatible observation can preserve a successful verification.
// Do not dig past a contrary review to find a more convenient old one.
func ticketReview(c *Case) *ticket.Review {
	if !c.Lifecycle.CloseRecommended || c.Lifecycle.Conflict {
		return nil
	}
	for _, e := range c.Events {
		v := e.Review
		if v == nil {
			continue
		}
		if !v.CloseRecommended || e.signal.Facts != c.Events[0].signal.Facts || e.Decision != "ready_to_close" {
			return nil
		}
		r := &ticket.Review{ChangeRef: v.ChangeRef, Revision: ticketAttribute(e, "expected_revision"),
			Version: ticketAttribute(e, "expected_version"), AppliedAt: v.AppliedAt, VerifiedAt: e.signal.ObservedAt}
		seen := map[string]bool{}
		for _, check := range v.Checks {
			if check.Evidence == nil || check.State != "passed" || seen[check.Label] {
				return nil
			}
			seen[check.Label] = true
		}
		if c.Kind == "supply" && len(v.Checks) == 1 {
			r.Independent = true
			r.CheckRef = v.Checks[0].Label
		} else if c.Kind == "ingress" {
			r.Independent = len(seen) == 2 && seen["authorized"] && seen["unauthorized"]
		}
		return r
	}
	return nil
}
