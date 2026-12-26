package dispatch

import (
	"slices"
	"time"
)

// ReceiptWindow describes only the current synthetic discovery example.
// The task carries both deadlines. This projection is never persisted.
type ReceiptWindow struct {
	TaskID string `json:"task_id"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// CurrentReceipt uses the dispatch clock, not the evidence clock or the
// handoff deadline. A new round can preserve an older on-call escalation.
func (v Snapshot) CurrentReceipt(now time.Time) *ReceiptWindow {
	if !v.Authorized || v.Phase != phaseDiscovery || v.Mode != "synthetic" || v.Grant == 0 || v.Round == 0 ||
		v.Scope.TenantID != "example-enterprise" || v.Scope.Region != "eu-demo" ||
		v.Scope.Environment != "prod-sim" || v.Scope.Connector != "public-ingress" {
		return nil
	}
	var t *Task
	for i := range v.Tasks {
		if v.Tasks[i].Subject == "unobserved-mcp" {
			if t != nil {
				return nil
			}
			t = &v.Tasks[i]
		}
	}
	if t == nil || t.ID == "" {
		return nil
	}
	window := &ReceiptWindow{TaskID: t.ID, Status: "unavailable"}
	switch {
	case t.Check != "ingress" || t.Grant != v.Grant || t.CaseID == "" || t.Revision != "gateway-v1" ||
		t.BindingID != "unobserved-mcp-binding-v1" || t.RouteRef != "unobserved-mcp.entry.example":
		window.Reason = "request_changed"
	case t.IssuedAt.IsZero() || !t.IssuedAt.Equal(v.LastAt) || !t.ExpiresAt.Equal(t.IssuedAt.Add(receiptLifetime)) ||
		now.Before(t.IssuedAt) || len(v.Events) > 0 && now.Before(v.Events[len(v.Events)-1].At):
		window.Reason = "invalid_clock"
	case slices.ContainsFunc(t.Requests, func(r Request) bool {
		return r.Role == "external" && r.Status == "reported" && len(r.Observations) > 0
	}):
		window.Status, window.Reason = "received", "external_evidence_present"
	case !pendingExternal(*t) || t.At.IsZero() || !t.KnownAt.Equal(t.At):
		window.Reason = "not_waiting"
	case !now.Before(t.ExpiresAt):
		window.Status, window.Reason = "expired", "receipt_cutoff"
	default:
		window.Status, window.Reason = "waiting", "external_evidence_missing"
	}
	return window
}

// CurrentExample binds an explicit selection to its original task even if
// the timer has advanced since the page was rendered. The write still goes
// through the ordinary receipt verifier with a fresh server timestamp.
func CurrentExample(v Snapshot, taskID string, now time.Time) (Command, bool) {
	window := v.CurrentReceipt(now)
	if window == nil || window.Status != "waiting" || window.TaskID != taskID {
		return Command{}, false
	}
	return ExampleReceipt(v)
}
