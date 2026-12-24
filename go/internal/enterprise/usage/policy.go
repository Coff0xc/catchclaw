package usage

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func (policy Policy) valid() bool {
	if !refs(policy.Version) || policy.Limits == nil {
		return false
	}
	for rule, value := range policy.Limits {
		if value < 0 {
			return false
		}
		var ceiling int64
		switch rule {
		case "retries":
			ceiling = MaxAttempts - 1
		case "tokens":
			ceiling = 2 * maxQuantity * MaxAttempts
		case "compute_ms":
			ceiling = maxQuantity * MaxAttempts
		case "settled_micros", "cost_delta_micros":
			ceiling = maxBudget
		case "error_ppm":
			ceiling = ppm
		case "recovery_ms":
			ceiling = maxWindow.Milliseconds()
		default:
			return false
		}
		if value > ceiling {
			return false
		}
	}
	return true
}

type measure struct {
	rule, unit, reason string
	actual, lower      *int64
}

func measured(rule, unit string, amount int64, confirmed int, expected int, reason string) measure {
	m := measure{rule: rule, unit: unit}
	if confirmed == expected {
		m.actual = &amount
	} else {
		m.reason = reason
		if confirmed > 0 {
			m.lower = &amount
		}
	}
	return m
}

func (m measure) assess(policy Policy) Assessment {
	limit, enabled := policy.Limits[m.rule]
	if !enabled {
		return Assessment{Decision: "skipped", Reason: "rule_disabled"}
	}
	a := Assessment{Limit: &limit}
	switch {
	case m.reason == "no_incident":
		a.Decision, a.Reason = "skipped", m.reason
	case m.reason == "retry_after_success":
		a.Decision, a.Reason = "exceeded", m.reason
	case m.lower != nil && *m.lower > limit:
		a.Decision, a.Reason = "exceeded", "verified_minimum_exceeded"
	case m.actual == nil:
		a.Decision, a.Reason = "needs_evidence", m.reason
	case *m.actual > limit:
		a.Decision, a.Reason = "exceeded", "above_limit"
	default:
		a.Decision, a.Reason = "within", "within_limit"
	}
	return a
}

func guidance(rule string, a Assessment) catalog.Text {
	switch a.Decision {
	case "within":
		return catalog.Text{EN: "Keep the receipts and recheck the next window.", ZH: "保留回执，在下一窗口重新核对。"}
	case "skipped":
		return catalog.Text{EN: "Check rule applicability before drawing a conclusion.", ZH: "先确认该规则是否启用且适用，再判断风险。"}
	case "needs_evidence":
		switch rule {
		case "settled_micros", "cost_delta_micros":
			return catalog.Text{EN: "Match each call to one finalized line in the window currency and rerun.", ZH: "逐次补齐同币种的最终账单行，并与调用逐一对齐后复算。"}
		case "tokens", "compute_ms":
			return catalog.Text{EN: "Reconcile the independent meter against each call and verify its units.", ZH: "逐次核对调用与独立计量回执，确认单位一致。"}
		case "recovery_ms":
			return catalog.Text{EN: "Verify outage identity and obtain an independent healthy check after the last affected failure.", ZH: "核实故障标识，补取最后一次关联失败之后的独立恢复凭据。"}
		default:
			return catalog.Text{EN: "Restore missing or conflicting terminal observations and check retry order.", ZH: "补齐缺失或冲突的调用终态，核对重试顺序。"}
		}
	}
	switch rule {
	case "retries":
		return catalog.Text{EN: "Check retry ownership, backoff and repeat calls after success.", ZH: "复核重试责任方、退避间隔与成功后重复调用。"}
	case "tokens", "compute_ms":
		return catalog.Text{EN: "Review per-attempt resource use and the task limits with the deployment owner.", ZH: "与部署负责人逐次核对资源消耗和任务限额。"}
	case "settled_micros", "cost_delta_micros":
		return catalog.Text{EN: "Reconcile finalized charges with the approved task baseline and retry history.", ZH: "将最终账单与批准的任务基线和重试历史逐一核对。"}
	case "recovery_ms":
		return catalog.Text{EN: "Review outage isolation and repeat an independent recovery exercise.", ZH: "复核故障隔离方案，重新开展独立恢复演练。"}
	default:
		return catalog.Text{EN: "Review failed attempts and the remaining error budget before a rollout.", ZH: "在变更上线前核对失败尝试与剩余错误预算。"}
	}
}

func (p *projection) add(m measure, task string, refs []string) {
	old, now := m.assess(p.in.PreviousPolicy), m.assess(p.in.CurrentPolicy)
	change := "unchanged"
	switch {
	case old.Limit == nil && now.Limit != nil:
		change = "enabled"
	case old.Limit != nil && now.Limit == nil:
		change = "disabled"
	case old.Limit != nil && now.Limit != nil && *old.Limit != *now.Limit:
		change = "threshold_changed"
	}
	f := Finding{Rule: m.rule, TaskID: task, Unit: m.unit, Actual: m.actual, LowerBound: m.lower, Previous: old, Current: now,
		Changed: change != "unchanged", DecisionChanged: old.Decision != now.Decision, Change: change, Action: guidance(m.rule, now), Evidence: refs}
	p.report.Findings = append(p.report.Findings, f)
	s := &p.report.Summary
	if f.Changed {
		s.Changes++
	}
	switch now.Decision {
	case "within":
		s.Within++
	case "exceeded":
		s.Exceeded++
	case "needs_evidence":
		s.Pending++
	case "skipped":
		s.Skipped++
	}
}

// Findings refer to a task manifest and source coverage. Individual receipts
// stay on attempts and incidents instead of being repeated for every policy.
func (p *projection) evidence(task []string, roles ...string) []string {
	result := append([]string{p.in.Permit.EvidenceRef}, task...)
	for _, s := range p.report.Sources {
		if slices.Contains(roles, s.Role) {
			result = append(result, s.EvidenceRef)
		}
	}
	return unique(result)
}

func (p *projection) compareTask(t TaskResult) {
	n := t.ExpectedAttempts
	retries := measured("retries", "attempt", int64(t.Retries), t.ObservedAttempts, n, "runtime_incomplete")
	for _, attempt := range t.Attempts {
		if slices.Contains(attempt.Reasons, "retry_chain_invalid") {
			retries.actual = nil
			retries.reason = "retry_chain_invalid"
			if t.Retries > 0 {
				count := int64(t.Retries)
				retries.lower = &count
			}
		}
	}
	for _, attempt := range t.Attempts {
		if slices.Contains(attempt.Reasons, "retry_after_success") {
			retries.reason = "retry_after_success"
		}
	}
	p.add(retries, t.TaskID, p.evidence(t.Evidence[:1], "runtime"))
	metering := p.evidence(t.Evidence[:1], "runtime", "meter")
	p.add(measured("tokens", "token", t.Tokens, t.MeteredAttempts, n, "metering_incomplete"), t.TaskID, metering)
	p.add(measured("compute_ms", "ms", t.ComputeMS, t.MeteredAttempts, n, "metering_incomplete"), t.TaskID, metering)
	unit := p.in.Currency + "_micros"
	p.add(measured("settled_micros", unit, t.SettledMicros, t.SettledAttempts, n, "settlement_incomplete"), t.TaskID, p.evidence(t.Evidence[:1], "runtime", "billing"))
	p.add(measured("cost_delta_micros", unit, t.SettledMicros-t.BaselineMicros, t.SettledAttempts, n, "settlement_incomplete"), t.TaskID, p.evidence(t.Evidence, "runtime", "billing"))
}

func (p *projection) compare() {
	r := &p.report
	r.PreviousPolicy = p.in.PreviousPolicy.Version
	r.CurrentPolicy = p.in.CurrentPolicy.Version
	for _, t := range r.Tasks {
		p.compareTask(t)
	}
	a, s := &r.Availability, r.Summary
	errors := measure{rule: "error_ppm", unit: "ppm", actual: a.ErrorPPM, reason: "runtime_incomplete"}
	n := int64(s.ExpectedAttempts)
	if a.ErrorPPM == nil && s.ObservedAttempts > 0 {
		floor := (int64(s.Failed)*ppm + n - 1) / n
		errors.lower = &floor
	}
	if limit, enabled := p.in.CurrentPolicy.Limits["error_ppm"]; enabled {
		allowed := limit * n / ppm
		a.ErrorBudget = &allowed
		if a.ErrorPPM != nil {
			remaining := allowed - int64(s.Failed)
			a.RemainingBudget = &remaining
		}
	}
	p.add(errors, "", p.evidence(nil, "runtime"))
	recovery := measure{rule: "recovery_ms", unit: "ms", actual: a.WorstRecoveryMS, reason: "recovery_unconfirmed"}
	if len(a.Events) == 0 && p.complete("outage") && a.ErrorPPM != nil {
		recovery.reason = "no_incident"
	}
	if recovery.actual == nil {
		for _, event := range a.Events {
			if event.RecoveryMS != nil && (recovery.lower == nil || *event.RecoveryMS > *recovery.lower) {
				recovery.lower = event.RecoveryMS
			}
		}
	}
	p.add(recovery, "", p.evidence(nil, "runtime", "outage", "recovery"))
}
