package workbench

import (
	"maps"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// An administrator designates one account to receive evidence for a specific
// owner and case within the policy boundary. This is never a login grant.
type responsibility struct {
	Dispatch *ownerRoute `json:"dispatch,omitempty"`
	CaseID   string      `json:"case_id"`
	Owner    string      `json:"owner"`
	Assignee string      `json:"assignee"`
	Approval string      `json:"approval_ref"`
	From     time.Time   `json:"not_before"`
	Until    time.Time   `json:"expires_at"`
}

func validResponsibilities(rows []responsibility) bool {
	if len(rows) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if !auditHash(evidence.HashPrefix+r.CaseID) || seen[r.CaseID] ||
			briefRef(r.Owner) == "" || briefRef(r.Assignee) == "" || briefRef(r.Approval) == "" ||
			r.From.IsZero() || !r.From.Before(r.Until) {
			return false
		}
		seen[r.CaseID] = true
	}
	return true
}

type deliveryAuthority struct {
	owner     *ownerAuthority
	exercise  bool
	scope     boundary
	grants    map[string]responsibility
	operators map[string]string
	now       time.Time
}

// Read the responsibility and the non-secret account revision from the
// same local policy version. Directory mode also requires a current mapping.
func (a accessControl) deliveryAuthority() deliveryAuthority {
	return a.deliveryAuthorityAt(time.Now().UTC())
}

func (a accessControl) deliveryAuthorityAt(now time.Time) deliveryAuthority {
	auth := deliveryAuthority{exercise: a.path == "", scope: a.scope, now: now.UTC()}
	if auth.exercise {
		return auth
	}
	p, modified, err := a.versionedPolicy()
	if err != nil || p.Identity != a.identityFile || p.OwnerRealm != a.ownerRealm || len(p.Responsibilities) == 0 && a.ownerRealm == "" {
		return auth
	}
	auth.grants = make(map[string]responsibility, len(p.Responsibilities))
	auth.owner = a.ownerAuthority(p, auth.now)
	for _, r := range p.Responsibilities {
		auth.grants[r.CaseID] = r
	}
	if a.directory != nil {
		auth.operators = a.eligibleOperators(directoryPolicy(p, modified))
	} else if p.Identity == "" {
		auth.operators = localOperatorRevisions(p, modified, auth.now)
	}
	return auth
}

type confirmation struct {
	Owner    bool   `json:"owner,omitempty"`
	Revision string `json:"revision"`
	Exercise bool   `json:"exercise"`
}

type deliveryStep struct {
	Stamp    updateStamp
	Revision string
	Actor    string
}

type deliveryTrail struct {
	owner           *ownerProof
	accepted        updateStamp
	assigned        updateStamp
	opened, receipt deliveryStep
}

// Rebuild just the current positions from the complete journal, independently
// of the 256 most recent visible activities. An ordinary acceptance or a read
// never acquires an evidence binding during a replay.
func (b *inbox) applyDelivery(r change, restore bool) error {
	if len(r.Files) > 0 {
		if !restore {
			b.published = maps.Clone(b.published)
		}
		if b.published == nil {
			b.published = map[string]updateStamp{}
		}
		for _, f := range r.Files {
			b.published[f.ID] = r.stamp()
		}
	}
	trail := b.delivery[r.CaseID]
	if err := trail.applyOwner(r); err != nil {
		return err
	}
	if r.Confirmation == nil && r.Action != "assign" && r.OwnerSubject == "" {
		return nil
	}
	if r.Confirmation == nil && r.Action == "assign" {
		if r.Assignment == nil || r.CaseID == "" {
			return errInvalidState
		}
		trail.assigned = r.stamp()
	} else if r.Confirmation != nil {
		if r.CaseID == "" || trail.assigned.Revision == 0 || !auditHash(r.Confirmation.Revision) ||
			r.Actor == "" || !(principal{Role: r.Role}).can(manage) || r.Assignment != nil || r.Added != 0 {
			return errInvalidState
		}
		step := deliveryStep{r.stamp(), r.Confirmation.Revision, r.Actor}
		switch r.Action {
		case "brief":
			if trail.opened.Revision != step.Revision {
				trail.opened = step
			}
		case "acknowledge":
			if trail.opened.Revision != step.Revision || trail.opened.Actor != r.Actor ||
				trail.opened.Stamp.Revision <= trail.assigned.Revision || trail.receipt.Revision == step.Revision {
				return errInvalidState
			}
			trail.receipt = step
		default:
			return errInvalidState
		}
	}
	if !restore {
		b.delivery = maps.Clone(b.delivery)
	}
	if b.delivery == nil {
		b.delivery = map[string]deliveryTrail{}
	}
	b.delivery[r.CaseID] = trail
	return nil
}

func confirmedCase(c *Case) bool {
	return c != nil && c.Lifecycle != nil && !c.Lifecycle.Conflict && len(c.Events) > 0 &&
		(c.Lifecycle.Risk == risk.Confirmed || c.Decision == "reopened")
}

func (a deliveryAuthority) authorize(w snapshot, c *Case, brief caseBrief) (*confirmation, string) {
	if !confirmedCase(c) || !brief.supported || brief.Owner == "" || brief.Owner != c.Owner {
		return nil, "evidence"
	}
	item, active := w.currentHandoff(c)
	trail := w.inbox.delivery[c.ID]
	if !active || trail.assigned.Revision == 0 || item.Assignee == "" || item.Assignee != brief.Assignee {
		return nil, "assignment"
	}
	grant, account := a.grants[c.ID], a.operators[item.Assignee]
	if grant.Dispatch != nil {
		return a.authorizeOwner(w, c, brief)
	}
	if !a.exercise && (!a.scope.allows(c.Scope) || grant.CaseID != c.ID || grant.Owner != c.Owner ||
		grant.Assignee != item.Assignee || account == "" || a.now.Before(grant.From) || !a.now.Before(grant.Until)) {
		return nil, "authority"
	}
	e := c.Events[0]
	published := w.inbox.published[e.Artifact]
	changed := w.inbox.changed[c.ID]
	if action, ok := a.currentAction(w, c); ok {
		changed = action.stamp
	}
	artifact := w.Artifacts[e.Artifact]
	if published.Revision == 0 || changed.Revision == 0 || !auditHash(artifact.digest) {
		return nil, "evidence"
	}
	// Include the relevant report and publication, not unrelated later journal
	// events, language settings or a generic acceptance of the same assignment.
	v := auditID(struct {
		Schema, Case, Decision, Digest, Brief, Owner, Assignee, Account string
		Exercise                                                        bool
		Round, Assignment, Publication, Change                          uint64
		Grant                                                           responsibility
	}{"catchclaw.handoff-receipt/v1", c.ID, c.Decision, artifact.digest, auditID(brief), c.Owner, item.Assignee, account,
		a.exercise, c.Lifecycle.Round, trail.assigned.Revision, published.Revision, changed.Revision, grant})
	if v == "" {
		return nil, "evidence"
	}
	return &confirmation{Revision: v, Exercise: a.exercise}, ""
}

func (a deliveryAuthority) recipient(w snapshot, c *Case, p principal, brief caseBrief) *confirmation {
	if !p.can(manage) || !w.mayShare(c, p) || (!a.exercise && p.Name != brief.Assignee) {
		return nil
	}
	value, _ := a.authorize(w, c, brief)
	if value != nil && a.grants[c.ID].Dispatch != nil {
		proof := w.inbox.delivery[c.ID].owner
		if proof == nil || !proof.holder(p) {
			return nil
		}
	}
	return value
}
