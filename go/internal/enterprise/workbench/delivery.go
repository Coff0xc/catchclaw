package workbench

import (
	"net/http"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// The expected digest only leaves in the authorized brief. Re-evaluate the
// current case, recipient and active grant after staging the journal write.
func (s *session) canPublishConfirmation(r change, p principal) bool {
	w := s.current
	brief, ok := w.brief(r.CaseID)
	if !ok || r.Confirmation == nil {
		return false
	}
	auth := s.deliveryAuthorityLocked(time.Now().UTC())
	v := auth.recipient(w, w.byID[r.CaseID], p, brief)
	if v == nil || *v != *r.Confirmation {
		return false
	}
	trail := w.inbox.delivery[r.CaseID]
	if r.Action == "acknowledge" && (trail.opened.Revision != v.Revision || trail.opened.Actor != p.Name || trail.receipt.Revision == v.Revision) {
		return false
	}
	if s.access.ownerCase(r.CaseID) {
		return p.lease != nil && p.lease.subject == r.OwnerSubject && s.access.current(p)
	}
	return s.access.currentBinding(p, brief.Assignee, auth.operators[brief.Assignee])
}

func (s *session) confirmDelivery(res http.ResponseWriter, req *http.Request) {
	var cmd struct {
		Revision string `json:"revision"`
	}
	raw, err := ingest.ReadBounded(http.MaxBytesReader(res, req.Body, 256))
	if err != nil || ingest.DecodeDocument(raw, &cmd) != nil || !auditHash(cmd.Revision) {
		http.Error(res, "select the current handoff summary", http.StatusBadRequest)
		return
	}
	digest, err := evidence.HashJSON(raw)
	if err != nil || digest != auditID(cmd) {
		http.Error(res, "unexpected receipt fields", http.StatusBadRequest)
		return
	}
	id, p := req.PathValue("id"), actor(req)
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.current
	c := w.byID[id]
	if c == nil {
		http.NotFound(res, req)
		return
	}
	if item, active := w.currentHandoff(c); active && s.access.path != "" && item.Assignee != p.Name {
		http.Error(res, "only the current assignee can confirm delivery", http.StatusForbidden)
		return
	}
	brief, ok := w.brief(id)
	auth := s.deliveryAuthorityLocked(time.Now().UTC())
	v := auth.recipient(w, c, p, brief)
	trail := w.inbox.delivery[id]
	if !ok || v == nil || cmd.Revision != v.Revision || trail.opened.Actor != p.Name ||
		trail.opened.Revision != v.Revision || trail.opened.Stamp.Revision <= trail.assigned.Revision {
		http.Error(res, "reopen the current summary and check the assignment and responsibility", http.StatusConflict)
		return
	}
	if trail.receipt.Revision != v.Revision {
		r := logChange(p, "acknowledge", id, "evidence-receipt/v1")
		r.Confirmation = v
		if s.access.ownerCase(id) {
			r.Target, r.OwnerSubject = ownerReceiptTarget, p.lease.subject
		}
		if err := s.commit(w, r); err != nil {
			http.Error(res, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	writeJSON(res, s.current.inbox.delivery[id].receipt.Stamp)
}

type deliveryRow struct {
	Owner           *ownerView `json:"owner,omitempty"`
	ID              string     `json:"id"`
	State           string     `json:"state"`
	Read            bool       `json:"read"`
	Accepted        bool       `json:"accepted"`
	Observed        time.Time  `json:"observed_at,omitzero"`
	KnownAt         time.Time  `json:"known_at,omitzero"`
	Published       time.Time  `json:"published_at,omitzero"`
	Assigned        time.Time  `json:"assigned_at,omitzero"`
	Opened          time.Time  `json:"opened_at,omitzero"`
	Received        time.Time  `json:"received_at,omitzero"`
	Previous        time.Time  `json:"previous_receipt_at,omitzero"`
	Elapsed         *int64     `json:"elapsed_ms,omitempty"`
	ObservedElapsed *int64     `json:"observed_elapsed_ms,omitempty"`
}

func deliveryDelay(start, end time.Time) *int64 {
	if start.IsZero() || end.IsZero() || start.After(end) {
		return nil
	}
	d := end.Sub(start)
	if !start.Add(d).Equal(end) {
		return nil
	}
	ms := d.Milliseconds()
	return &ms
}

func (a deliveryAuthority) row(w snapshot, c *Case, p principal) *deliveryRow {
	if !confirmedCase(c) {
		return nil
	}
	e := c.Events[0]
	change := w.inbox.changed[c.ID]
	_, read, _ := a.noticePosition(w, c, p)
	if action, ok := a.currentAction(w, c); ok {
		change = action.stamp
	}
	published := w.inbox.published[e.Artifact]
	if change.Revision > published.Revision {
		published = change
	}
	row := &deliveryRow{ID: c.ID, State: "assignment", Published: published.At, Observed: e.signal.ObservedAt, KnownAt: e.KnownAt,
		Read: read}
	trail := w.inbox.delivery[c.ID]
	row.Previous = trail.receipt.Stamp.At
	row.Owner = a.ownerView(w, c, p)
	item, active := w.currentHandoff(c)
	if !active {
		return row
	}
	row.Assigned = trail.assigned.At
	row.Accepted = item.Status == "acknowledged" && (row.Owner == nil || row.Owner.Current)
	brief, _ := w.brief(c.ID)
	binding, reason := a.authorize(w, c, brief)
	if binding == nil {
		row.State = reason
		return row
	}
	row.State = "assigned"
	if !row.Previous.IsZero() {
		row.State = "stale"
	}
	if trail.opened.Revision != binding.Revision {
		return row
	}
	row.Opened = trail.opened.Stamp.At
	row.State = "opened"
	if trail.receipt.Revision != binding.Revision {
		return row
	}
	row.Received, row.Previous = row.Previous, time.Time{}
	if binding.Exercise {
		row.State = "exercise"
		return row
	}
	row.State = "received"
	// Preserve a genuine receipt with an inconsistent clock, but exclude the
	// interval from latency statistics until it can be measured.
	if row.Assigned.After(row.Opened) || row.Published.After(row.Opened) || row.Opened.After(row.Received) {
		return row
	}
	row.Elapsed = deliveryDelay(row.Published, row.Received)
	if row.Owner == nil && !row.Observed.After(row.Published) && !row.Observed.After(row.KnownAt) {
		row.ObservedElapsed = deliveryDelay(row.Observed, row.Received)
	}
	return row
}

type deliveryTimes struct {
	Samples int     `json:"samples"`
	Median  float64 `json:"median_ms"`
	P90     int64   `json:"p90_ms"`
}

func summarizeDelivery(d []int64) *deliveryTimes {
	n := len(d)
	if n == 0 {
		return nil
	}
	slices.Sort(d)
	return &deliveryTimes{n, (float64(d[(n-1)/2]) + float64(d[n/2])) / 2, d[(9*n-1)/10]}
}

type deliverySummary struct {
	Rows            []deliveryRow  `json:"rows"`
	Received        int            `json:"received"`
	Exercises       int            `json:"exercises"`
	Uncertain       int            `json:"uncertain"`
	FromPublication *deliveryTimes `json:"from_publication,omitempty"`
	FromObservation *deliveryTimes `json:"from_observation,omitempty"`
}

func (a deliveryAuthority) summary(w snapshot, p principal) *deliverySummary {
	out := &deliverySummary{Rows: []deliveryRow{}}
	var publication, observation []int64
	for i := range w.Cases {
		c := &w.Cases[i]
		row := a.row(w, c, p)
		if row == nil {
			if c.Lifecycle != nil && (c.Lifecycle.Conflict || c.Lifecycle.Risk == risk.Unknown) {
				out.Uncertain++
			}
			continue
		}
		out.Rows = append(out.Rows, *row)
		switch row.State {
		case "received":
			out.Received++
			if row.Elapsed != nil {
				publication = append(publication, *row.Elapsed)
			}
			if row.ObservedElapsed != nil {
				observation = append(observation, *row.ObservedElapsed)
			}
		case "exercise":
			out.Exercises++
		}
	}
	out.FromPublication = summarizeDelivery(publication)
	out.FromObservation = summarizeDelivery(observation)
	return out
}
