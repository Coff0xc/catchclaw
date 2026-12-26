package workbench

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Navigation is computed under the same read lock as checkView.Links. Its rows
// align with one published feed revision. There is no write or receipt path.
type feedNavigation struct {
	Revision string       `json:"revision"`
	At       time.Time    `json:"at"`
	KnownAt  time.Time    `json:"known_at"`
	Reason   string       `json:"reason,omitempty"`
	Routes   []feedTarget `json:"routes,omitempty"`
	Leads    []feedTarget `json:"leads,omitempty"`
}

type feedTarget struct {
	Ref      string `json:"ref,omitempty"`
	TaskID   string `json:"task_id,omitempty"`
	LeadID   string `json:"lead_id,omitempty"`
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func (w snapshot) feedNavigation(v checkView, now time.Time) *feedNavigation {
	a := w.analyses["feedsync"]
	r, ok := a.report.(feedView)
	if !ok || a.digest == "" {
		return nil
	}
	n := &feedNavigation{Revision: a.digest, At: r.At, KnownAt: r.KnownAt}
	if reason := r.navigationBlock(v, now); reason != "" {
		n.Reason = reason
		return n
	}
	// The dispatch digest changes on same-ID receipts, reassignment and
	// withdrawal too. A prior URL must never select a new task by display name.
	pin := func(t feedTarget) feedTarget {
		if t.Reason != "" {
			return t
		}
		ref, err := evidence.HashValue([]string{"feed-check/v1", a.digest, w.dispatchDigest, t.TaskID, v.Links[t.TaskID], t.LeadID})
		if err != nil || w.dispatchDigest == "" {
			return feedTarget{Reason: "unavailable"}
		}
		t.Ref = ref
		return t
	}
	for i := range r.Routes {
		n.Routes = append(n.Routes, pin(r.taskTarget(i, v)))
	}
	for _, row := range r.Leads {
		n.Leads = append(n.Leads, pin(r.leadTarget(row, v)))
	}
	return n
}

func (r feedView) navigationBlock(v checkView, now time.Time) string {
	switch {
	case !v.Authorized || v.Grant == 0:
		return "check_revoked"
	case r.TenantID != v.Scope.TenantID || r.Region != v.Scope.Region ||
		r.Environment != v.Scope.Environment || r.Connector != v.Scope.Connector:
		return "scope_changed"
	case r.State == "blocked":
		return "source_revoked"
	case !r.ReadOnly || r.State != "complete" || len(r.Gaps) != 0 || len(r.Sources) != 2:
		return "incomplete"
	case v.ScheduleError:
		return "unavailable"
	case v.Round == 0 || len(v.Tasks) == 0:
		return "not_started"
	}
	for _, source := range r.Sources {
		if source.State != "current" || source.FactsDigest == "" || source.CursorRef == "" {
			return "incomplete"
		}
	}
	for _, t := range v.Tasks {
		switch {
		case t.Grant != v.Grant || t.Check != "ingress":
			return "check_revoked"
		case now.Before(t.IssuedAt) || !now.Before(t.ExpiresAt):
			return "expired"
		case !r.At.Equal(t.At):
			return "window_changed"
		case !r.matchesSources(t.Requests):
			return "source_changed"
		}
	}
	return ""
}

func (r feedView) matchesSources(requests []dispatch.Request) bool {
	var gateway, external bool
	for _, src := range r.Sources {
		for _, req := range requests {
			if req.Role == src.Role && req.SourceID == src.SourceID && req.Assignee == src.authority {
				switch src.Role {
				case "gateway":
					gateway = true
				case "external":
					external = true
				}
				break
			}
		}
	}
	return gateway && external
}

func (r feedView) taskTarget(i int, v checkView) feedTarget {
	row := r.Routes[i]
	for _, t := range v.Tasks {
		if row.EndpointID != t.Subject || row.BindingID != t.BindingID || row.RouteRef != t.RouteRef || row.Owner != t.Owner {
			continue
		}
		if t.Revision == "" || t.Revision != r.effective[row.IngressBinding] {
			return feedTarget{Reason: "version_changed"}
		}
		if v.Links[t.ID] == "" {
			return feedTarget{Reason: "unavailable"}
		}
		return feedTarget{TaskID: t.ID, Decision: row.Decision}
	}
	return feedTarget{Reason: "binding_changed"}
}

func (r feedView) leadTarget(row feedLead, v checkView) feedTarget {
	for _, l := range v.Leads {
		if row.Endpoint != l.Subject || row.Binding != l.BindingID || row.route != l.RouteRef {
			continue
		}
		if l.Status == "claimed" {
			return feedTarget{Reason: "claimed"}
		}
		if l.Status != "pending" || !l.Claimable {
			return feedTarget{Reason: "not_pending"}
		}
		if row.Owner != l.Owner || !row.ObservedAt.Equal(l.LastSeen) {
			return feedTarget{Reason: "binding_changed"}
		}
		for _, src := range r.Sources {
			if src.Role == "external" && src.authority == l.Provider {
				return feedTarget{LeadID: l.ID}
			}
		}
		return feedTarget{Reason: "source_changed"}
	}
	return feedTarget{Reason: "binding_changed"}
}
