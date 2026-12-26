package workbench

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

// A revision is the journal sequence of a change to the current finding.
// Replacing a label, importing history or viewing an old report cannot
// acknowledge (or create) a subsequent notification.
type updateStamp struct {
	Revision uint64    `json:"revision"`
	At       time.Time `json:"at"`
	Source   string    `json:"source"`
}

type reader struct{ name, role string }

type inbox struct {
	actions   map[string]actionPosition
	published map[string]updateStamp
	delivery  map[string]deliveryTrail
	last      updateStamp
	changed   map[string]updateStamp
	seen      map[reader]map[string]uint64
}

func (a activity) stamp() updateStamp {
	return updateStamp{Revision: a.Sequence, At: a.At, Source: a.Action}
}

func currentChanged(old, c *Case) bool {
	if old == nil || old.Decision != c.Decision || old.Owner != c.Owner || *old.Lifecycle != *c.Lifecycle ||
		!old.advisoryReissuedAt.Equal(c.advisoryReissuedAt) {
		return true
	}
	a, b := old.Events[0], c.Events[0]
	// Repeated observations of an unchanged deployment refresh its timestamp,
	// but should not create a new action for the same risk.
	if (a.refund == nil) != (b.refund == nil) || a.refund != nil && *a.refund != *b.refund {
		return true
	}
	return a.signal.Facts != b.signal.Facts || a.signal.ChangeRef != b.signal.ChangeRef ||
		!slices.Equal(a.Reasons, b.Reasons) || !slices.Equal(a.Coverage, b.Coverage)
}

func (w snapshot) recordChanges(before snapshot, r *change) {
	if r.Added == 0 {
		return
	}
	for i := range w.Cases {
		c := &w.Cases[i]
		if currentChanged(before.byID[c.ID], c) {
			r.Changed = append(r.Changed, c.ID)
		}
	}
}

func (b *inbox) apply(r change, restore bool) error {
	if (r.Action == "seen") != (r.ReadRevision != 0) ||
		r.ReadRevision >= r.Sequence || (r.Added == 0 && len(r.Changed) > 0) {
		return errInvalidState
	}
	if err := b.applyDelivery(r, restore); err != nil {
		return err
	}
	if err := b.applyActions(r, restore); err != nil {
		return err
	}
	if r.Added > 0 {
		b.last = r.stamp()
		if !restore {
			b.changed = maps.Clone(b.changed)
		}
		if b.changed == nil {
			b.changed = map[string]updateStamp{}
		}
		for _, id := range r.Changed {
			b.changed[id] = b.last
		}
	}
	if r.ReadRevision == 0 {
		return nil
	}
	if handled, err := b.readAction(r, restore); handled {
		return err
	}
	who := reader{r.Actor, r.Role}
	if r.CaseID == "" || r.Actor == "" || r.Role == "" || r.Added != 0 ||
		r.ReadRevision <= b.seen[who][r.CaseID] ||
		(b.changed[r.CaseID].Revision != 0 && r.ReadRevision != b.changed[r.CaseID].Revision) {
		return errInvalidState
	}
	if !restore {
		b.seen = maps.Clone(b.seen)
		if b.seen != nil {
			b.seen[who] = maps.Clone(b.seen[who])
		}
	}
	if b.seen == nil {
		b.seen = map[reader]map[string]uint64{}
	}
	if b.seen[who] == nil {
		b.seen[who] = map[string]uint64{}
	}
	b.seen[who][r.CaseID] = r.ReadRevision
	return nil
}

// Pre-inbox journals have no deltas. Recover the publication of the
// leading event once, using the original batch and never the restore time.
func (w snapshot) migrateInbox(files map[string]updateStamp) error {
	for _, c := range w.Cases {
		if w.inbox.changed[c.ID].Revision == 0 {
			v := files[c.Events[0].Artifact]
			if v.Revision == 0 || w.inbox.changed == nil {
				return errInvalidState
			}
			w.inbox.changed[c.ID] = v
		}
	}
	for id := range w.inbox.changed {
		if w.byID[id] == nil {
			return errInvalidState
		}
	}
	for _, marks := range w.inbox.seen {
		for id, rev := range marks {
			if w.inbox.changed[id].Revision < rev {
				return errInvalidState
			}
		}
	}
	return nil
}

type notice struct {
	updateStamp
	ID       string         `json:"id"`
	Reason   string         `json:"reason"`
	Priority int            `json:"priority"`
	Unread   bool           `json:"unread"`
	Latest   bool           `json:"latest"`
	KnownAt  time.Time      `json:"known_at"`
	Refund   *refundHandoff `json:"refund_facts,omitempty"`
}

func rank(c Summary) (int, string) {
	switch {
	case c.Decision == "reopened":
		return 0, "recurrence"
	case c.Kind == "behavior" && c.Lifecycle.Risk == risk.Confirmed:
		return 1, "business"
	case c.Lifecycle.Reason == "verification_required":
		return 4, "review"
	case c.Lifecycle.Risk == risk.Confirmed:
		return 2, "risk"
	case c.Lifecycle.Risk == risk.Unknown:
		return 3, "incomplete"
	case c.Lifecycle.CloseRecommended:
		return 4, "review"
	default:
		return 5, "monitor"
	}
}

func (w snapshot) notices(p principal) []notice {
	return w.noticesFor(p, deliveryAuthority{})
}

func (w snapshot) noticesFor(p principal, auth deliveryAuthority) []notice {
	out := make([]notice, 0, len(w.Cases))
	for _, c := range w.Cases {
		stamp, read, renew := auth.noticePosition(w, &c, p)
		n := notice{updateStamp: stamp, ID: c.ID, KnownAt: c.Events[0].KnownAt}
		n.Refund = w.refundFacts(&c, p)
		n.Priority, n.Reason = rank(c.Summary)
		if renew {
			n.Reason = "action_changed"
		}
		n.Latest = n.Revision == w.inbox.last.Revision
		n.Unread = n.Revision > 0 && !read
		out = append(out, n)
	}
	slices.SortStableFunc(out, func(a, b notice) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(b.Revision, a.Revision))
	})
	return out
}

func (s *session) markRead(res http.ResponseWriter, req *http.Request) {
	var expected struct {
		Revision uint64 `json:"revision"`
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 128))
	if err != nil || ingest.DecodeDocument(raw, &expected) != nil || expected.Revision == 0 {
		http.Error(res, "select a current notice revision", http.StatusBadRequest)
		return
	}
	status, message := s.recordRead(actor(req), req.PathValue("id"), expected.Revision)
	if status != http.StatusOK {
		http.Error(res, message, status)
		return
	}
	writeJSON(res, expected)
}

func (s *session) recordRead(p principal, id string, revision uint64) (int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.current
	if w.byID[id] == nil {
		return http.StatusNotFound, "unknown case"
	}
	stamp, read, _ := s.access.deliveryAuthority().noticePosition(w, w.byID[id], p)
	if stamp.Revision != revision {
		return http.StatusConflict, "notice changed"
	}
	if !read {
		r := logChange(p, "seen", id, "")
		r.ReadRevision = revision
		if err := s.commit(w, r); err != nil {
			return http.StatusInternalServerError, err.Error()
		}
	}
	return http.StatusOK, ""
}
