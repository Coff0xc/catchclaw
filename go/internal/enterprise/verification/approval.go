package verification

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"

func verifyApproval(call observation[ingest.ToolCall], candidates []observation[ingest.ApprovalEvent]) (Claim, Claim) {
	refs := references(candidates)
	approval := Claim{State: "unknown", Reason: "approval_event_missing", Evidence: refs}
	sequence := Claim{State: "unknown", Reason: "approval_order_unproven"}
	switch len(candidates) {
	case 0:
		return approval, sequence
	case 1:
	default:
		approval.Reason = "ambiguous_approval_events"
		return approval, sequence
	}
	observed := candidates[0]
	value := observed.value
	switch {
	case value.Activity.ObjectRef != call.value.Activity.ObjectRef:
		approval.State, approval.Reason = "invalid", "approval_object_mismatch"
	case value.Activity != call.value.Activity:
		approval.State, approval.Reason = "invalid", "approval_scope_mismatch"
	case value.Decision == "denied":
		approval.State, approval.Reason = "invalid", "approval_denied"
	case value.Decision != "approved" || value.ExpiresAt == nil:
		approval.Reason = "approval_grant_unproven"
	case call.at == nil || observed.at == nil:
		approval.Reason = "approval_time_unknown"
	case observed.at.After(*call.at):
		approval.State, approval.Reason = "invalid", "approval_after_call"
		sequence = Claim{State: "after_call", Reason: "approval_after_tool_start", Evidence: refs}
	case observed.at.Equal(*call.at):
		approval.Reason = "approval_time_tied"
		sequence = Claim{State: "indeterminate", Reason: "approval_and_tool_start_tied", Evidence: refs}
	default:
		sequence = Claim{State: "before_call", Reason: "approval_before_tool_start", Evidence: refs}
		if !call.at.Before(*value.ExpiresAt) {
			approval.State, approval.Reason = "invalid", "approval_expired_at_call"
		} else {
			approval.State, approval.Reason = "valid", "approval_scope_and_time_match"
		}
	}
	return approval, sequence
}
