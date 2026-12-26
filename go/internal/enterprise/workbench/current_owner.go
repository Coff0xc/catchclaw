package workbench

import (
	"maps"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

// A partial report may carry a descriptor without its inventory citation.
// Only a cited descriptor can attribute the deployment. Imported citations
// have already been checked against the registered source, run and cutoff.
func (e Event) citedOwner(kind, owner string) string {
	var role string
	switch kind {
	case "ingress":
		role = "asset"
	case "supply":
		role = "inventory"
	default:
		return owner
	}
	for _, ref := range e.Evidence {
		if ref.Role == role {
			return owner
		}
	}
	return ""
}

// currentDeploymentID checks the selected case only. A workspace-wide lookup
// must separately resolve other bindings in the same scope and slot.
func currentDeploymentID(c *Case) string {
	if c == nil || c.Owner == "" || c.Lifecycle == nil || c.Lifecycle.Conflict || len(c.Events) == 0 {
		return ""
	}
	e := c.Events[0]
	if e.Owner != c.Owner || e.citedOwner(c.Kind, e.Owner) == "" {
		return ""
	}
	switch c.Kind {
	case "ingress":
		return ticketAttribute(e, "deployment")
	case "supply":
		return c.Subject
	default:
		return ""
	}
}

// Events are already sorted by effective and knowledge time. Only the
// projection may resolve competing evidence, not the file-order tie breaker.
func projectEvents(kind string, events []Event) (string, risk.Projection, string) {
	signals := make([]risk.Signal, 0, len(events))
	for _, e := range events {
		signals = append(signals, e.prior...)
		signals = append(signals, e.signal)
	}
	projection, decision := risk.Project(signals)
	first := events[0]
	owner := first.Owner
	if kind == "ingress" || kind == "supply" {
		if projection.Conflict {
			return "", projection, decision
		}
		// The findings hash excludes citations. Tied reports must also
		// agree that the current owner is evidenced.
		for _, e := range events[1:] {
			if !e.At.Equal(first.At) || !e.KnownAt.Equal(first.KnownAt) {
				break
			}
			if e.Owner != owner {
				return "", projection, decision
			}
		}
	}
	return owner, projection, decision
}

// Mark only the current assignment. Its journal version remains the write
// cursor, and all assignments and previous snapshots keep their original data.
func (w *snapshot) retireOwnerAssignments(before map[string]*Case) {
	copied := false
	for id, a := range w.assignments {
		c := w.byID[id]
		if a.OwnerChanged || c == nil || (c.Kind != "ingress" && c.Kind != "supply") {
			continue
		}
		if before != nil {
			if old := before[id]; old != nil && old.Owner == c.Owner {
				continue
			}
		} else if !w.ownerChangedSinceAssignment(c, a) {
			continue
		}
		if !copied {
			w.assignments = maps.Clone(w.assignments)
			copied = true
		}
		a.OwnerChanged = true
		w.assignments[id] = a
	}
}

// On restart the workspace is rebuilt once from all original reports.
// Reconstruct the visible owner at the assignment and every subsequent
// atomic publication for this case only (at most maxReports). A transfer
// back must never reactivate an earlier recipient. A late import that does
// not change the projected owner must not retire the current one.
func (w snapshot) ownerChangedSinceAssignment(c *Case, a assignment) bool {
	assigned := w.inbox.delivery[c.ID].assigned.Revision
	legacy := a.OwnerRef == "" && !a.OwnerPending
	if assigned == 0 || !legacy && a.OwnerRef != c.Owner {
		return true
	}
	cutoffs := []uint64{assigned}
	for _, e := range c.Events {
		rev := w.inbox.published[e.Artifact].Revision
		if rev == 0 {
			return true
		}
		if rev > assigned {
			cutoffs = append(cutoffs, rev)
		}
	}
	slices.Sort(cutoffs)
	visible := make([]Event, 0, len(c.Events))
	for _, rev := range slices.Compact(cutoffs) {
		visible = visible[:0]
		for _, e := range c.Events {
			if w.inbox.published[e.Artifact].Revision <= rev {
				visible = append(visible, e)
			}
		}
		if len(visible) == 0 {
			return true
		}
		owner, _, _ := projectEvents(c.Kind, visible)
		if owner != c.Owner {
			return true
		}
		if legacy && rev == assigned {
			// The old UI selected the baseline on a review and the first
			// sorted report on conflict. Never silently rebind that choice.
			if visible[0].legacyOwner != owner {
				return true
			}
		}
	}
	return false
}
