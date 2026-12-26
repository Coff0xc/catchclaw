package dispatch

import (
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

// evaluate reuses exactly the same Go projections as the offline CLI. A clock
// change alone can never supply a missing observation, business result or fix.
func (d *ingressSource) evaluate(s *state, _ time.Time) ([]Task, error) {
	q := d.query(s.Phase)
	report, err := perimeter.Discover(q, d.policy, d.batches)
	if err != nil {
		return nil, err
	}
	if s.Phase == phaseDiscovery {
		if err := s.publish(report); err != nil {
			return nil, err
		}
	}
	old := make(map[string]Task, len(s.Tasks))
	priorSubjects := make(map[string]Task, len(s.Tasks))
	for _, t := range s.Tasks {
		old[t.CaseID] = t
		priorSubjects[t.Subject] = t
	}
	tasks := make([]Task, 0, len(report.Findings)+len(s.Leads))
	for _, f := range report.Findings {
		if f.Asset == nil {
			if _, exists := priorSubjects[f.EndpointID]; !exists {
				return nil, errors.New("unresolved initial inventory binding")
			}
			continue
		}
		v, err := d.assessment(q, s.Phase, d.batches, *f.Asset)
		if err != nil {
			return nil, err
		}
		t, err := d.task(report, f, v)
		if err != nil {
			return nil, err
		}
		prior := old[t.CaseID]
		var result any = report
		if v.CaseID != "" {
			result = v
			// Preserve the original repair and every materially new finding.
			// A periodic replay still records its own coverage and receipts.
			if s.Phase == phaseRepair || prior.Decision != t.Decision || t.Decision != "ready_to_close" {
				if err := s.publish(v); err != nil {
					return nil, err
				}
			}
		} else if t.Decision == "expected" && (prior.Decision == "confirmed_risk" || prior.Reason == "change_reference_missing") {
			t.Decision, t.Status, t.Reason = "needs_evidence", "needs_evidence", "change_reference_missing"
			t.Assignee = d.byRole["gateway"].AuthorityRef
		} else if s.Phase != phaseDiscovery && prior.Decision != t.Decision {
			one := report
			one.Findings = []perimeter.Finding{f}
			result = one
			if err := s.publish(one); err != nil {
				return nil, err
			}
		}
		if err := s.bindResult(&t, result); err != nil {
			return nil, err
		}
		if in, ok := s.Submitted[t.CaseID]; ok && in.Grant == s.Grant && in.Revision == t.Revision && in.KnownAt.After(q.At) && pendingExternal(t) {
			t, err = d.supplement(s, t, in)
			if err != nil {
				return nil, err
			}
		}
		tasks = append(tasks, t)
	}
	for _, lead := range s.Leads {
		if lead.Status != "claimed" {
			continue
		}
		if !d.owners.permits(lead.binding(), q) {
			continue
		}
		if slices.ContainsFunc(tasks, func(t Task) bool { return t.Subject == lead.Subject }) {
			return nil, errors.New("conflicting registrations for the claimed asset")
		}
		r, err := d.claimedReport(q, lead)
		if err != nil {
			return nil, err
		}
		t, err := d.task(r, r.Findings[0], perimeter.Verification{})
		if err != nil {
			return nil, err
		}
		if t.CaseID != lead.ID {
			return nil, errors.New("claimed check changed binding")
		}
		if err := s.publish(r); err != nil {
			return nil, err
		}
		tasks = append(tasks, t)
	}
	// An incomplete or stale inventory does not retire assets. Keep their
	// previous scoped identities in the denominator until a replacement is
	// verified. Never copy an old decision into an uncovered window.
	for _, t := range tasks {
		delete(priorSubjects, t.Subject)
	}
	for _, oldTask := range s.Tasks {
		if _, missing := priorSubjects[oldTask.Subject]; !missing {
			continue
		}
		source := d.byRole["asset"]
		r := Request{Role: "asset", SourceID: source.ID, Assignee: source.AuthorityRef, Status: "missing", MissingSince: q.At}
		tasks = append(tasks, Task{CaseID: oldTask.CaseID, Check: oldTask.Check, Subject: oldTask.Subject, BindingID: oldTask.BindingID,
			RouteRef: oldTask.RouteRef, Owner: oldTask.Owner, Assignee: r.Assignee, Decision: "needs_evidence", Status: "needs_evidence",
			Reason: "asset_registration_unconfirmed", At: q.At, KnownAt: q.KnownAt, Requests: []Request{r}})
	}
	return tasks, nil
}
