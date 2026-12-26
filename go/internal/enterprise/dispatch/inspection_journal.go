package dispatch

import (
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// inspectionHistory reads only the opaque references in the existing event
// stream. Closed plans need no material from a previous installation. Keep
// just the open assignments and the last check, not a report for every round.
type inspectionHistory struct {
	plan         string
	grant, round uint64
	at           time.Time
	running      bool
	checked      string
	open         map[string]Event
}

func (h *inspectionHistory) observe(v Event) bool {
	switch v.Kind {
	case "inspection_enabled":
		if h.plan != "" || v.Subject != "inspection" || !evidence.IsHash(v.Reason) || v.Grant == 0 {
			return false
		}
		*h = inspectionHistory{plan: v.Reason, grant: v.Grant, round: v.Round, at: v.At, open: make(map[string]Event)}
	case "inspection_disabled":
		if h.plan == "" || h.running || h.checked == "" || v.Subject != "inspection" || v.Reason != h.plan ||
			v.Grant != h.grant || v.Round != h.round {
			return false
		}
		*h = inspectionHistory{}
	case "revoked", "authorized":
		return h.plan == ""
	case "round_started":
		if h.plan == "" {
			return true
		}
		// A catch-up tick may process several windows at exactly the same time.
		if h.running || v.Grant != h.grant || v.Round != h.round+1 || (h.checked == "" && !h.at.Equal(v.At)) {
			return false
		}
		h.running, h.round, h.at, h.checked = true, v.Round, v.At, ""
	case "round_complete":
		if h.plan == "" {
			return true
		}
		if !h.inRound(v) || h.checked == "" {
			return false
		}
		h.running = false
	case "inspection_checked":
		if !h.inRound(v) || h.checked != "" || v.Subject != "inspection" || !evidence.IsHash(v.Reason) {
			return false
		}
		h.checked = v.Reason
	case "inspection_assigned", "inspection_refreshed", "inspection_superseded":
		if !h.inRound(v) || h.checked != "" || !evidence.IsHash(v.Reason) {
			return false
		}
		original, ok := h.open[v.Reason]
		if v.Kind == "inspection_assigned" {
			if ok {
				return false
			}
			h.open[v.Reason] = v
		} else if !ok || original.Subject != v.Subject {
			return false
		} else if v.Kind == "inspection_superseded" {
			delete(h.open, v.Reason)
		}
	}
	return true
}

func (h *inspectionHistory) inRound(v Event) bool {
	return h.running && h.grant == v.Grant && h.round == v.Round && h.at.Equal(v.At)
}

func (h *inspectionHistory) matches(current *Inspection) bool {
	if current == nil {
		return h.plan == ""
	}
	if h.running || h.plan != current.Report.Revision || h.grant != current.Grant || h.round != current.Round ||
		!h.at.Equal(current.CheckedAt) || len(h.open) != len(current.Handoffs) {
		return false
	}
	for _, item := range current.Handoffs {
		original, ok := h.open[item.ID]
		if !ok || original.Subject != item.Kind || original.Round != item.SinceRound || !original.At.Equal(item.AssignedAt) {
			return false
		}
	}
	digest, err := evidence.HashValue(current)
	return err == nil && digest == h.checked
}
