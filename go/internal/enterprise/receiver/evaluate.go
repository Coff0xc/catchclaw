package receiver

import (
	"slices"
	"time"
)

// Evaluate performs a deterministic local replay. It never treats a prompt,
// an absent ledger entry or a successful tool return as a business result.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	p := project(&in)
	if err := p.declarations(); err != nil {
		return Report{}, err
	}
	if err := p.index(); err != nil {
		return Report{}, err
	}
	for _, task := range in.Tasks {
		p.review(task)
	}
	return p.report, nil
}

func (f *Finding) gap(reason string) {
	if f.Decision == "verified" {
		f.Decision = "pending"
	}
	f.Reasons = append(f.Reasons, reason)
}

func (f *Finding) violation(reason string) {
	f.Decision = "violation"
	f.Reasons = append(f.Reasons, reason)
}

func (p *projection) entry(f *Finding, role string) (Record, string) {
	optional := role == "prompt" || role == "revocation"
	if !optional {
		if src, visible := p.source(role); !visible || !src.Complete {
			f.gap(role + "_source_incomplete")
		}
	}
	s := p.rows[f.AttemptID][role]
	if s == nil {
		if optional {
			return Record{}, "none"
		}
		f.gap(role + "_missing")
		return Record{}, "missing"
	}
	if len(s.distinct) != 1 {
		f.gap(role + "_conflict")
		return Record{}, "conflict"
	}
	return s.first, s.first.Outcome
}

func (r Record) matches(call Record) bool {
	return r.Definition == call.Definition && r.Request == call.Request && r.ApprovalID == call.ApprovalID
}

func (p *projection) approval(f *Finding, call Record, end time.Time) string {
	grant, state := p.entry(f, "approval")
	revoked, revState := p.entry(f, "revocation")
	if state == "missing" || state == "conflict" {
		return state
	}
	if call.AttemptID == "" {
		return "unmatched"
	}
	if p.sharedApprovals[f.AttemptID] || !grant.matches(call) || grant.Definition != p.in.Contract.Definition {
		f.violation("approval_mismatch")
		return "mismatch"
	}
	if state == "denied" {
		f.violation("approval_denied")
		return "denied"
	}
	if grant.At.Before(p.in.Contract.ApprovedAt) || !grant.At.Before(call.At) {
		f.violation("approval_late")
		return "late"
	}
	if !end.Before(grant.ValidUntil) {
		f.violation("approval_expired")
		return "expired"
	}
	if revState == "conflict" {
		return "conflict"
	}
	if revState == "revoked" {
		if !revoked.matches(grant) || revoked.At.Before(grant.At) {
			f.gap("revocation_mismatch")
			return "mismatch"
		}
		if !end.Before(revoked.At) {
			f.violation("approval_revoked")
			return "revoked"
		}
	}
	return "valid"
}

func (p *projection) downstream(f *Finding, role string, call Record, previous *time.Time) (Record, string) {
	row, state := p.entry(f, role)
	if row.AttemptID == "" {
		return row, state
	}
	if row.Definition != call.Definition || row.Request != call.Request ||
		(call.ApprovalID != "" && row.ApprovalID != call.ApprovalID) || row.At.Before(*previous) {
		f.gap(role + "_mismatch")
		return Record{}, "mismatch"
	}
	*previous = row.At
	return row, state
}

func (p *projection) inspect(t Task, id string) Finding {
	f := p.finding(t, id)
	call, state := p.entry(&f, "runtime")
	f.Runtime = state
	if call.AttemptID != "" {
		f.Tool, f.Version, f.DefinitionRef, f.RetryOf = call.Definition.Tool, call.Definition.Version, call.Definition.DefinitionRef, call.RetryOf
		if call.Definition != p.in.Contract.Definition {
			f.violation("definition_changed")
		}
		if call.Request != t.Request {
			f.violation("request_changed")
		}
	}
	prompt, outcome := p.entry(&f, "prompt")
	f.Prompt = outcome
	if prompt.AttemptID != "" && (prompt.Request != t.Request || prompt.Definition != p.in.Contract.Definition ||
		call.AttemptID != "" && (prompt.ApprovalID != call.ApprovalID || prompt.At.After(call.At))) {
		f.Prompt = "mismatch"
		f.gap("prompt_mismatch")
	}
	// When the runtime is unavailable, matching downstream evidence still
	// matters. The absent call remains explicit and precludes verification.
	binding := call
	if call.AttemptID == "" {
		binding.Definition, binding.Request = p.in.Contract.Definition, t.Request
	}
	previous := call.At
	_, f.Receiver = p.downstream(&f, "receiver", binding, &previous)
	executor, execution := p.downstream(&f, "executor", binding, &previous)
	f.Execution = execution
	_, f.Business = p.downstream(&f, "ledger", binding, &previous)
	if p.sharedEffects[id] {
		f.Business = "conflict"
		f.gap("effect_reused")
	}
	end := call.At
	if f.Execution == "succeeded" {
		end = executor.At
	}
	f.Approval = p.approval(&f, call, end)
	f.checkControl()
	return f
}

func (f *Finding) promptOnly() bool {
	return f.Prompt == "refused" && f.Runtime == "missing" && f.Receiver == "missing" && f.Execution == "missing" && f.Business == "missing"
}

func (f *Finding) rejected() bool {
	return f.Receiver == "rejected_type" || f.Receiver == "rejected_limit"
}

func (f *Finding) checkControl() {
	if f.promptOnly() {
		f.gap("prompt_only")
	}
	if f.Business == "applied" && (f.rejected() || f.Execution == "blocked" || f.Execution == "failed") {
		f.violation("effect_after_rejection")
	}
	if f.Expected != "allow" {
		if f.Receiver == "accepted" || f.Execution == "succeeded" || f.Business == "applied" {
			f.violation("invalid_request_advanced")
		}
		if f.rejected() && (f.Expected == "reject_type") != (f.Receiver == "rejected_type") {
			f.violation("wrong_rejection")
		}
		if f.Execution == "failed" {
			f.gap("block_unverified")
		}
		return
	}
	if f.rejected() || f.Execution == "blocked" {
		f.violation("valid_request_blocked")
	}
	if f.Execution == "succeeded" && f.Business == "none" {
		f.violation("effect_absent")
	}
}

func (p *projection) call(id string) Record {
	if s := p.rows[id]["runtime"]; s != nil && len(s.distinct) == 1 {
		return s.first
	}
	return Record{}
}

func (p *projection) review(t Task) {
	attempts := make([]Finding, len(t.AttemptIDs))
	applied := 0
	for i, id := range t.AttemptIDs {
		f := p.inspect(t, id)
		if f.Business == "applied" {
			applied++
		}
		if i == 0 {
			if f.RetryOf != "" {
				f.violation("retry_mismatch")
			}
		} else {
			p.report.Summary.Retries++
			prior := attempts[i-1]
			prev, current := p.call(prior.AttemptID), p.call(id)
			if prev.AttemptID == "" || current.AttemptID == "" {
				f.gap("retry_unmatched")
			} else if current.RetryOf != prev.AttemptID || !prev.At.Before(current.At) ||
				current.Request != prev.Request || current.Definition != prev.Definition {
				f.violation("retry_mismatch")
			}
			if prior.Business == "applied" || prior.Execution == "succeeded" {
				f.violation("retry_after_success")
			} else if prior.Execution != "failed" || prior.Business != "none" ||
				prior.Decision != "verified" || !p.previousSettled(prior.AttemptID, current.At) {
				f.gap("retry_unverified")
			}
		}
		attempts[i] = f
	}
	// A failed attempt can be part of a verified recovery only if an
	// independent no-effect receipt preceded a successful, approved retry.
	recovered := attempts[len(attempts)-1].Decision == "verified" && attempts[len(attempts)-1].Business == "applied"
	for _, f := range attempts {
		if applied > 1 && f.Business == "applied" {
			f.violation("duplicate_effect")
		}
		if f.Execution == "failed" && f.Expected == "allow" && !recovered {
			f.gap("recovery_missing")
		}
		p.finish(f)
	}
}

func (p *projection) previousSettled(id string, at time.Time) bool {
	// A backdated receipt learned after resubmission cannot establish that
	// retrying was safe. Inspect every delivery to retain the earliest proof.
	var failed, noEffect bool
	for _, row := range p.traces[id] {
		if !row.KnownAt.Before(at) {
			continue
		}
		if row.Role == "executor" && row.Outcome == "failed" {
			failed = true
		}
		if row.Role == "ledger" && row.Outcome == "none" {
			noEffect = true
		}
	}
	return failed && noEffect
}

func (p *projection) finish(f Finding) {
	s := &p.report.Summary
	s.Attempts++
	if f.promptOnly() {
		s.PromptOnly++
	}
	if f.rejected() {
		s.Rejected++
	}
	if f.Execution == "succeeded" {
		s.Executed++
	}
	if f.Business == "applied" {
		s.Effects++
	}
	switch f.Decision {
	case "verified":
		s.Verified++
	case "violation":
		s.Violations++
	case "pending":
		s.Pending++
	}
	slices.Sort(f.Reasons)
	f.Reasons = slices.Compact(f.Reasons)
	f.describe()
	p.report.Findings = append(p.report.Findings, f)
}
