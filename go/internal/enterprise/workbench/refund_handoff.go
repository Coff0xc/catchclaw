package workbench

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// These values describe a reported decision. This projection is never used to
// approve an operation, resolve a conflict or update a case. Empty means unknown.
type refundAmounts struct {
	Currency string `json:"currency"`
	Limit    string `json:"limit_minor"`
	Gross    string `json:"gross_minor"`
	Net      string `json:"net_minor"`
	Excess   string `json:"historical_excess_minor"`
}

// Extract once while the typed report is available. Never parse an original
// for every row on each inbox refresh or round a minor unit in the browser.
func reportedAmounts(r verification.BehaviorReport) *refundAmounts {
	if r.Schema != verification.BehaviorReportSchema || r.Rules != verification.BehaviorRuleRevision ||
		r.Mode != "synthetic_reported" || r.At.IsZero() || r.KnownAt.Before(r.At) {
		return nil
	}
	out := &refundAmounts{}
	if len(r.Currency) != 3 {
		return out
	}
	for _, ch := range r.Currency {
		if ch < 'A' || ch > 'Z' {
			return out
		}
	}
	out.Currency = r.Currency
	covered := func(format string) bool {
		ok := false
		for _, s := range r.Coverage {
			if s.Format != format {
				continue
			}
			if ok || s.State != "reported" || len(s.RunRefs) == 0 || s.LastComplete == nil ||
				s.LastComplete.Before(r.At) || s.WindowStart == nil || s.WindowStart.After(r.At) {
				return false
			}
			for _, ref := range s.RunRefs {
				if !evidence.IsHash(ref) {
					return false
				}
			}
			ok = true
		}
		return ok
	}
	if covered(ingest.BehaviorGrantsSchema) && len(r.Authorizations) == 1 {
		g := r.Authorizations[0]
		if g.TaskID == r.RootTaskID && g.Decision == "approved" && g.Currency == r.Currency &&
			g.LimitMinor != nil && *g.LimitMinor >= 0 {
			out.Limit = minorAmount(g.LimitMinor)
		}
	}
	if covered(ingest.BehaviorLedgerSchema) {
		out.Gross = minorAmount(r.GrossMinor)
		out.Net = minorAmount(r.NetMinor)
		out.Excess = minorAmount(r.ExcessMinor)
	}
	return out
}

type refundHandoff struct {
	Schema     string `json:"schema"`
	Case       string `json:"case_id"`
	Task       string `json:"root_task_id"`
	Decision   string `json:"decision"`
	At         string `json:"at"`
	KnownAt    string `json:"known_at"`
	Round      string `json:"round"`
	Assignment string `json:"assignment_version,omitempty"`
	Due        string `json:"due_at,omitempty"`
	refundAmounts
	Revision string `json:"revision,omitempty"`
}

func (w snapshot) currentHandoff(c *Case) (assignment, bool) {
	if c == nil || c.Lifecycle == nil {
		return assignment{}, false
	}
	a := w.assignments[c.ID]
	return a, !a.OwnerChanged && a.Round == c.Lifecycle.Round && (a.Status == "assigned" || a.Status == "acknowledged")
}

// Check the actual assignee before filtering identifiers for display.
func (w snapshot) mayShare(c *Case, p principal) bool {
	a, active := w.currentHandoff(c)
	return p.can(evidenceAccess) && (p.Role != "operator" || !a.OwnerChanged && (!active || a.Assignee == p.Name))
}

func (w snapshot) refundFacts(c *Case, p principal) *refundHandoff {
	if c == nil || c.Kind != "behavior" || c.Lifecycle == nil || c.Lifecycle.Conflict ||
		len(c.Events) == 0 || c.Events[0].refund == nil || briefRef(c.Subject) == "" || !w.mayShare(c, p) {
		return nil
	}
	e := c.Events[0]
	if e.Decision != c.Decision || !e.At.Equal(c.At) {
		return nil
	}
	out := &refundHandoff{
		Schema: "catchclaw.synthetic-refund-handoff/v1", Case: c.ID, Task: c.Subject, Decision: c.Decision,
		At: briefTime(e.At), KnownAt: briefTime(e.KnownAt), Round: strconv.FormatUint(c.Lifecycle.Round, 10),
		refundAmounts: *e.refund,
	}
	if a, ok := w.currentHandoff(c); ok && briefRef(a.Assignee) != "" && !a.Due.IsZero() {
		out.Due = briefTime(a.Due)
		out.Assignment = strconv.FormatUint(a.Version, 10)
	}
	digest, err := evidence.HashValue(out)
	if err != nil {
		return nil
	}
	out.Revision = strings.TrimPrefix(digest, "sha256:")
	return out
}

// Re-read assignment, rights and case under the same lock as the audit entry.
// A stale link cannot silently download facts from a newer handoff.
func (s *session) exportRefundHandoff(res http.ResponseWriter, req *http.Request) {
	who := actor(req)
	id := req.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.current.byID[id]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	if !s.current.mayShare(c, who) {
		http.Error(res, "handoff is restricted", http.StatusForbidden)
		return
	}
	row := s.current.refundFacts(c, who)
	if row == nil || row.Revision != req.PathValue("revision") {
		http.Error(res, "refresh the current case", http.StatusConflict)
		return
	}
	if err := s.commit(s.current, logChange(who, "brief", id, briefRef(c.Owner))); err != nil {
		http.Error(res, err.Error(), http.StatusInternalServerError)
		return
	}
	res.Header().Set("Content-Disposition", `attachment; filename="refund-handoff.json"`)
	writeJSON(res, row)
}
