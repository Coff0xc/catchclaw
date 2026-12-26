package ticket

import (
	"bytes"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	ErrScope   = errors.New("ticket material is outside the authorized scope")
	errInvalid = errors.New("expected one bounded synthetic ticket exchange")
)

func refs(values ...string) bool {
	for _, v := range values {
		if !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func validTime(t time.Time) bool { return !t.IsZero() && t.Location() == time.UTC }

func validWindow(w catalog.Window) bool {
	if !validTime(w.ValidFrom) || !validTime(w.ValidUntil) || !validTime(w.KnownAt) || !w.ValidFrom.Before(w.ValidUntil) {
		return false
	}
	if w.RevokedAt.IsZero() {
		return w.RevocationKnownAt.IsZero()
	}
	return validTime(w.RevokedAt) && validTime(w.RevocationKnownAt) && !w.RevokedAt.Before(w.ValidFrom) &&
		!w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt)
}

func (b Binding) valid() bool {
	return refs(b.SiteRef, b.ProjectID, b.IssueID) && evidence.IsHash(b.PlanRef)
}

func (t Transition) valid() bool {
	return refs(t.ID, t.From, t.To) && (t.Resolution == "" || refs(t.Resolution))
}

func (d Delivery) valid() bool {
	e := d.Event
	return validTime(d.ReceivedAt) && validTime(e.Time) && !d.ReceivedAt.Before(e.Time) &&
		e.SpecVersion == "1.0" && e.Type == eventType && e.ContentType == "application/json" && refs(e.ID) &&
		len(e.Source) > 0 && len(e.Source) <= 128 && len(e.Subject) > 0 && len(e.Subject) <= 128 && e.Data.Binding.valid() && e.Data.Transition.valid()
}

func (p Plan) valid() bool {
	if !refs(p.ID) || p.Revision == 0 || len(p.Targets) == 0 || len(p.Targets) > maxTargets {
		return false
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if seen[t.CaseID] || !evidence.IsHash(evidence.HashPrefix+t.CaseID) || t.Round == 0 ||
			!refs(t.Connector, t.DeploymentID, t.BindingID, t.OwnerRef, t.ChangeRef, t.Revision) {
			return false
		}
		switch t.Kind {
		case "supply":
			if !refs(t.Version, t.CheckRef) {
				return false
			}
		case "ingress":
			if t.Version != "" || t.CheckRef != "" {
				return false
			}
		default:
			return false
		}
		seen[t.CaseID] = true
	}
	return true
}

func (o Observation) valid() bool {
	return validTime(o.At) && validTime(o.KnownAt) && !o.KnownAt.Before(o.At) &&
		refs(o.ReaderRef, o.EvidenceRef) && o.Binding.valid()
}

func (in *Input) valid() bool {
	p := in.Permit
	if in.Schema != InputSchema || in.Mode != "synthetic" || !refs(in.TenantID, in.Region, in.Environment, p.EvidenceRef, p.AuthorityRef) ||
		!validTime(in.At) || !validTime(in.KnownAt) || in.KnownAt.Before(in.At) || !validWindow(p.Window) ||
		!p.valid() || !in.Plan.valid() || in.Deliveries == nil || len(in.Deliveries) > maxDeliveries {
		return false
	}
	for _, d := range in.Deliveries {
		if !d.valid() {
			return false
		}
	}
	if h := in.History; h != nil {
		if !h.valid() || h.Pages == nil || len(h.Pages) > maxPages {
			return false
		}
		count := 0
		for _, page := range h.Pages {
			count += len(page.Changes)
			if count > maxChanges || page.Start < 0 || page.Start > maxChanges || page.Total < 0 || page.Total > maxChanges || page.Changes == nil {
				return false
			}
			for _, change := range page.Changes {
				if !change.valid() || !validTime(change.At) || change.At.After(h.At) {
					return false
				}
			}
		}
	}
	r := in.Readback
	return r == nil || r.valid() && validTime(r.UpdatedAt) && !r.UpdatedAt.After(r.At) &&
		refs(r.ChangeID, r.StatusID) && (r.Resolution == "" || refs(r.Resolution))
}

func decode(raw []byte) (Input, error) {
	var in Input
	if len(raw) > MaxBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 2048 ||
		bytes.Count(raw, []byte("[")) > maxPages+3 || ingest.DecodeDocument(raw, &in) != nil || !in.valid() {
		return Input{}, errInvalid
	}
	wire, e1 := evidence.HashJSON(raw)
	typed, e2 := evidence.HashValue(in)
	if e1 != nil || e2 != nil || wire != typed {
		return Input{}, errInvalid
	}
	return in, nil
}

func (p Policy) valid() bool {
	return p.Plan.valid() && validWindow(p.Window) &&
		refs(p.Scope.TenantID, p.Scope.Region, p.Scope.Environment, p.Issue.SiteRef, p.Issue.ProjectID, p.Issue.IssueID,
			p.GrantAuthority, p.ReaderRef, p.PermitRef) && p.ReaderRef != p.GrantAuthority &&
		p.EventSource == "urn:catchclaw:synthetic:ticket:"+p.Issue.SiteRef &&
		p.ReaderRef != p.EventSource && p.GrantAuthority != p.EventSource
}

func (p Policy) binding() Binding {
	ref, _ := evidence.HashValue(p.Plan)
	return Binding{Issue: p.Issue, PlanRef: ref}
}

// The caller may narrow the exercise permit but cannot enlarge the host
// window or replace the controlled allowlist with the imported plan.
func (p Policy) authorize(in Input) string {
	a := in.Permit
	if a.Issue != p.Issue {
		return "ticket_moved"
	}
	if a.AuthorityRef != p.GrantAuthority || a.EvidenceRef != p.PermitRef || a.KnownAt.Before(p.Window.KnownAt) ||
		a.ValidFrom.Before(p.Window.ValidFrom) || a.ValidUntil.After(p.Window.ValidUntil) {
		return "grant_mismatch"
	}
	for _, w := range []catalog.Window{p.Window, a.Window} {
		if !w.RevokedAt.IsZero() && !w.RevocationKnownAt.After(in.KnownAt) && !w.RevokedAt.After(in.KnownAt) {
			return "grant_revoked"
		}
		if !w.Covers(in.At, in.KnownAt) || !w.Covers(in.KnownAt, in.KnownAt) {
			return "grant_inactive"
		}
	}
	ref, err := evidence.HashValue(in.Plan)
	if err != nil || ref != a.PlanRef || a.Binding != p.binding() {
		return "stale_plan"
	}
	for _, d := range in.Deliveries {
		if !in.visible(d.Event.Time, d.ReceivedAt) {
			continue
		}
		if d.Event.Data.Issue != p.Issue || d.Event.Subject != "issue/"+p.Issue.IssueID {
			return "ticket_moved"
		}
		if d.Event.Data.PlanRef != a.PlanRef {
			return "stale_plan"
		}
		if d.Event.Source != p.EventSource || !in.allowed(d.Event.Time) {
			return "source_mismatch"
		}
	}
	var observations []Observation
	if in.History != nil {
		observations = append(observations, in.History.Observation)
	}
	if in.Readback != nil {
		observations = append(observations, in.Readback.Observation)
	}
	for _, o := range observations {
		if !in.visible(o.At, o.KnownAt) {
			continue
		}
		if o.Issue != p.Issue {
			return "ticket_moved"
		}
		if o.PlanRef != a.PlanRef {
			return "stale_plan"
		}
		if o.ReaderRef != p.ReaderRef || o.EvidenceRef == a.EvidenceRef || !in.allowed(o.At) {
			return "source_mismatch"
		}
	}
	return ""
}

func (in Input) visible(at, known time.Time) bool {
	return !at.After(in.At) && !known.After(in.KnownAt)
}
func (in Input) allowed(at time.Time) bool {
	return !at.Before(in.Permit.KnownAt) && in.Permit.Covers(at, in.KnownAt)
}
