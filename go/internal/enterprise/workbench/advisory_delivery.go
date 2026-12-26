package workbench

import (
	"maps"
	"slices"
	"time"
)

// A changed action is separate from a new deployment finding. Preserve the
// existing case-wide publication and each reader's ordinary read position.
// Only the recipient of a valid prior receipt has a second position.
type actionUpdate struct {
	CaseID    string `json:"case_id"`
	Recipient string `json:"recipient"`
	Receipt   string `json:"prior_receipt"`
	Authority string `json:"authority"`
}

type actionPosition struct {
	actionUpdate
	stamp updateStamp
	read  bool
}

// Treat a change of recipient, mandate, account revision or assignment as a
// different authority. Do not write any bearer, policy or raw brief to state.
func (a deliveryAuthority) actionAuthority(w snapshot, c *Case, recipient string) string {
	if a.exercise || !confirmedCase(c) || !a.scope.allows(c.Scope) {
		return ""
	}
	item, active := w.currentHandoff(c)
	trail := w.inbox.delivery[c.ID]
	g, account := a.grants[c.ID], a.operators[recipient]
	if !active || recipient == "" || item.Assignee != recipient || account == "" || g.CaseID != c.ID ||
		g.Assignee != recipient || g.Owner != c.Owner || a.now.Before(g.From) || !a.now.Before(g.Until) ||
		trail.assigned.Revision == 0 {
		return ""
	}
	return auditID(struct {
		Grant      responsibility
		Account    string
		Assignment uint64
	}{g, account, trail.assigned.Revision})
}

func (a deliveryAuthority) currentAction(w snapshot, c *Case) (actionPosition, bool) {
	if c == nil {
		return actionPosition{}, false
	}
	r, ok := w.inbox.actions[c.ID]
	if !ok || r.stamp.Revision <= w.inbox.changed[c.ID].Revision || r.Authority == "" ||
		r.Authority != a.actionAuthority(w, c, r.Recipient) {
		return actionPosition{}, false
	}
	return r, true
}

// Recompute the two grouped views once. A newer sibling alone is insufficient:
// require a different operational instruction for the same unchanged case.
func actionRows(w snapshot) map[string]advisoryDeployment {
	rows := map[string]advisoryDeployment{}
	for _, group := range w.advisories() {
		for _, d := range group.Deployments {
			rows[d.CaseID] = d
		}
	}
	return rows
}

func (a deliveryAuthority) renewedActions(before, after snapshot, r *change) {
	if a.exercise || r.Added == 0 || len(before.inbox.delivery) == 0 || len(a.grants) == 0 {
		return
	}
	var prior, current map[string]advisoryDeployment
	for i := range after.Cases {
		c := &after.Cases[i]
		old := before.byID[c.ID]
		trail := before.inbox.delivery[c.ID]
		received := trail.receipt
		if c.Kind != "supply" || !confirmedCase(c) || !confirmedCase(old) || received.Revision == "" ||
			received.Stamp.Revision <= trail.assigned.Revision || received.Stamp.At.IsZero() ||
			old.Events[0].Artifact != c.Events[0].Artifact || slices.Contains(r.Changed, c.ID) {
			continue
		}
		if prior == nil {
			prior, current = actionRows(before), actionRows(after)
		}
		x, y := prior[c.ID], current[c.ID]
		if x.Action == "" || y.Action == "" || x.Action == y.Action && slices.Equal(x.FixedVersions, y.FixedVersions) && slices.Equal(x.Missing, y.Missing) {
			continue
		}
		authority := a.actionAuthority(before, old, received.Actor)
		if authority == "" || authority != a.actionAuthority(after, c, received.Actor) {
			continue
		}
		previous, _ := before.brief(c.ID)
		next, _ := after.brief(c.ID)
		accepted, _ := a.authorize(before, old, previous)
		needed, _ := a.authorize(after, c, next)
		if accepted == nil || accepted.Exercise || accepted.Revision != received.Revision || needed == nil || needed.Revision == received.Revision {
			continue
		}
		r.ActionUpdates = append(r.ActionUpdates, actionUpdate{CaseID: c.ID, Recipient: received.Actor, Receipt: received.Revision, Authority: authority})
	}
}

func (a deliveryAuthority) updatesCurrent(w snapshot, updates []actionUpdate) bool {
	for _, update := range updates {
		if update.Authority == "" || update.Authority != a.actionAuthority(w, w.byID[update.CaseID], update.Recipient) {
			return false
		}
	}
	return true
}

// Rebuild only recorded publications, using the original transaction clock.
// Existing v1 journals without action updates keep their original read marks.
// Replay never depends on the restoring user's credentials or the current time.
func (b *inbox) applyActions(r change, restore bool) error {
	if len(r.ActionUpdates) == 0 {
		return nil
	}
	if r.Added == 0 || r.At.IsZero() || len(r.ActionUpdates) > 128 {
		return errInvalidState
	}
	if !restore {
		b.actions = maps.Clone(b.actions)
	}
	if b.actions == nil {
		b.actions = map[string]actionPosition{}
	}
	for _, update := range r.ActionUpdates {
		id := update.CaseID
		t := b.delivery[id]
		// On replay, migrateInbox reconstructs missing pre-inbox publications
		// after the entire journal. Assignment and receipt are required now.
		if id == "" || update.Recipient == "" || !auditHash(update.Authority) || !auditHash(update.Receipt) ||
			t.receipt.Actor != update.Recipient || t.receipt.Revision != update.Receipt ||
			t.assigned.Revision == 0 || t.receipt.Stamp.Revision <= t.assigned.Revision ||
			t.receipt.Stamp.Revision >= r.Sequence || !restore && b.changed[id].Revision == 0 || slices.Contains(r.Changed, id) ||
			b.actions[id].stamp.Revision >= r.Sequence || b.actions[id].Receipt == update.Receipt {
			return errInvalidState
		}
		b.actions[id] = actionPosition{actionUpdate: update, stamp: r.stamp()}
	}
	return nil
}

func (b *inbox) readAction(r change, restore bool) (bool, error) {
	position, ok := b.actions[r.CaseID]
	if !ok || position.stamp.Revision != r.ReadRevision {
		return false, nil
	}
	if position.read || r.Actor != position.Recipient || !(principal{Role: r.Role}).can(manage) ||
		r.ReadRevision <= b.changed[r.CaseID].Revision || r.ReadRevision <= b.delivery[r.CaseID].assigned.Revision ||
		r.Added != 0 {
		return true, errInvalidState
	}
	if !restore {
		b.actions = maps.Clone(b.actions)
	}
	position.read = true
	b.actions[r.CaseID] = position
	return true, nil
}

func (a deliveryAuthority) noticePosition(w snapshot, c *Case, p principal) (updateStamp, bool, bool) {
	if r, ok := a.currentAction(w, c); ok && p.Name == r.Recipient && p.can(manage) {
		return r.stamp, r.read, true
	}
	base := w.inbox.changed[c.ID]
	read := base.Revision != 0 && w.inbox.seen[reader{p.Name, p.Role}][c.ID] == base.Revision
	return base, read, false
}

// Decorate the HTTP response only. Neither translated labels nor this
// publication time are part of the v1 brief's approval digest.
type confirmedBrief struct {
	Revision string    `json:"revision"`
	At       time.Time `json:"at"`
	Exercise bool      `json:"exercise"`
}

type deliveredBrief struct {
	caseBrief
	Confirmed *confirmedBrief `json:"confirmed,omitempty"`
}

func (w snapshot) briefDelivery(b caseBrief, p principal) deliveredBrief {
	out := deliveredBrief{caseBrief: b}
	v := b.Confirmation
	trail := w.inbox.delivery[b.CaseID]
	if v != nil && trail.receipt.Revision == v.Revision && trail.opened.Revision == v.Revision &&
		trail.receipt.Actor == p.Name && trail.opened.Actor == p.Name &&
		trail.receipt.Stamp.Revision > trail.assigned.Revision && !trail.receipt.Stamp.At.IsZero() {
		out.Confirmed = &confirmedBrief{Revision: v.Revision, At: trail.receipt.Stamp.At, Exercise: v.Exercise}
	}
	return out
}
