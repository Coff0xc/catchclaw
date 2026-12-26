package ticket

import (
	"cmp"
	"slices"
	"time"
)

// These are local workflow IDs from the exercise policy. A display label
// such as "Done", or a lingering resolution after reopening, never decides
// whether a transition actually represents completion.
const (
	openID         = "10000"
	activeID       = "10001"
	doneID         = "10002"
	reopenedID     = "10003"
	fixedID        = "20001"
	maxSnapshotAge = 15 * time.Minute
)

func workflow(t Transition) string {
	if t.From == t.To {
		return ""
	}
	if t.To == doneID {
		if t.Resolution == fixedID && (t.From == activeID || t.From == reopenedID) {
			return "done"
		}
		return ""
	}
	if t.Resolution != "" {
		return ""
	}
	switch t.To {
	case activeID:
		if t.From == openID || t.From == reopenedID {
			return "in_progress"
		}
	case reopenedID:
		if t.From == doneID {
			return "reopened"
		}
	}
	return ""
}

// First deduplicate the producer's delivery ID, then the new transport IDs
// that cite the same logical status change. Retain the first receipt time.
func (in Input) notices(out *External) (map[string]Delivery, bool) {
	type key struct{ source, id string }
	deliveries := map[key]Event{}
	changes := map[string]Delivery{}
	for _, d := range in.Deliveries {
		e := d.Event
		if !in.visible(e.Time, d.ReceivedAt) {
			continue
		}
		k := key{e.Source, e.ID}
		if old, ok := deliveries[k]; ok && old != e {
			return nil, false
		}
		deliveries[k] = e
		if old, ok := changes[e.Data.ID]; ok {
			if old.Event.Data != e.Data || !old.Event.Time.Equal(e.Time) {
				return nil, false
			}
			out.Duplicates++
			if !d.ReceivedAt.Before(old.ReceivedAt) {
				continue
			}
		}
		changes[e.Data.ID] = d
	}
	out.Notices = len(changes)
	return changes, true
}

// Ranges are indexed by export position. The issuer's opaque change ID is
// not a sequence number. A partial page cannot prove a complete history.
func (in Input) timeline() ([]Change, string) {
	h := in.History
	if h == nil || !in.visible(h.At, h.KnownAt) || len(h.Pages) == 0 {
		return nil, "history_incomplete"
	}
	pages := slices.Clone(h.Pages)
	slices.SortFunc(pages, func(a, b Page) int { return cmp.Compare(a.Start, b.Start) })
	total := pages[0].Total
	rows := make([]Change, 0, total)
	seen := map[string]bool{}
	prior := openID
	var at time.Time
	for _, page := range pages {
		end := page.Start + len(page.Changes)
		if page.Start != len(rows) || page.Total != total || end > total || len(page.Changes) == 0 || page.Last != (end == total) {
			return nil, "history_incomplete"
		}
		for _, row := range page.Changes {
			if !in.allowed(row.At) {
				return nil, "history_outside_grant"
			}
			if seen[row.ID] || !row.At.After(at) || row.From != prior {
				return nil, "history_conflict"
			}
			if workflow(row.Transition) == "" {
				return nil, "workflow_unknown"
			}
			seen[row.ID] = true
			at, prior = row.At, row.To
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 || len(rows) != total {
		return nil, "history_incomplete"
	}
	return rows, ""
}

func (in Input) external() External {
	var out External
	messages, ok := in.notices(&out)
	if !ok {
		return externalState(External{}, "conflict", "delivery_conflict")
	}
	rows, reason := in.timeline()
	switch reason {
	case "":
	case "history_conflict":
		return externalState(out, "conflict", reason)
	default:
		return externalState(out, "unconfirmed", reason)
	}
	h := in.History
	out.Changes, out.Pages = len(rows), len(h.Pages)
	out.HistoryKnownAt = h.KnownAt
	latest := rows[len(rows)-1]
	unmatched := len(messages)
	for _, row := range rows {
		if d, found := messages[row.ID]; found {
			if d.Event.Data.Transition != row.Transition || !row.At.Equal(d.Event.Time) {
				return externalState(out, "conflict", "delivery_conflict")
			}
			unmatched--
		}
	}
	if unmatched > 0 {
		return externalState(out, "unconfirmed", "history_incomplete")
	}
	d, ok := messages[latest.ID]
	if !ok {
		return externalState(out, "unconfirmed", "delivery_missing")
	}
	out.ReceivedAt = d.ReceivedAt
	r := in.Readback
	if r == nil || !in.visible(r.At, r.KnownAt) {
		return externalState(out, "unconfirmed", "readback_missing")
	}
	if !r.At.Equal(h.At) || in.At.Sub(r.At) > maxSnapshotAge {
		return externalState(out, "unconfirmed", "readback_stale")
	}
	// The independent readback must refer to the latest visible change,
	// not simply a previously observed status with the same name.
	for _, m := range in.Deliveries {
		if !in.visible(m.Event.Time, m.ReceivedAt) {
			continue
		}
		if m.Event.ID == r.EvidenceRef || m.Event.ID == h.EvidenceRef || m.Event.ID == in.Permit.EvidenceRef {
			return externalState(out, "conflict", "source_reused")
		}
	}
	if r.EvidenceRef == h.EvidenceRef {
		return externalState(out, "conflict", "source_reused")
	}
	if r.ChangeID != latest.ID || !r.UpdatedAt.Equal(latest.At) || r.StatusID != latest.To || r.Resolution != latest.Resolution {
		return externalState(out, "conflict", "readback_conflict")
	}
	out.ReadAt, out.KnownAt = r.At, r.KnownAt
	// Only the first delivery for the latest transition is required.
	// Late retries of earlier notifications cannot move confirmation.
	out.ConfirmedAt = r.KnownAt
	for _, t := range []time.Time{h.KnownAt, d.ReceivedAt} {
		if t.After(out.ConfirmedAt) {
			out.ConfirmedAt = t
		}
	}
	out.StatusID, out.EffectiveAt = latest.To, latest.At
	out.Evidence = []string{in.Permit.EvidenceRef, h.EvidenceRef, r.EvidenceRef}
	return externalState(out, workflow(latest.Transition), "history_and_readback_match")
}
