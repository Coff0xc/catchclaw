package crmreview

import (
	"fmt"
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func (c *Counts) add(state string) {
	c.Total++
	switch state {
	case "passed":
		c.Passed++
	case "failed":
		c.Failed++
	default:
		c.Pending++
	}
}

func (r *Report) describe() {
	s := &r.Summary
	for _, item := range r.Baseline.Affected {
		s.Affected = append(s.Affected, item.DeploymentID)
	}
	for _, item := range r.Baseline.Protected {
		s.Protected = append(s.Protected, item.DeploymentID)
	}
	// Keep the workbench list aligned with the preview's deployment order.
	// The native case itself retains the kernel's deployment-key order.
	slices.Sort(s.Affected)
	slices.Sort(s.Protected)
	for _, alt := range r.Plan.Alternatives {
		switch alt.Strategy {
		case "split_by_task":
			s.Changes = slices.Clone(alt.BindingChanges)
		case "tighten_shared_binding":
			s.SharedStatus = alt.Status
		}
	}
	s.ExpectedRevision = r.Verification.Change.EffectiveRevision
	s.ObservedRevision = r.Verification.Observed.SourceRevision
	s.CurrentRevision = s.ObservedRevision
	if r.Followup != nil {
		s.CurrentRevision = r.Followup.Exposure.Effective.SourceRevision
	}
	for _, readback := range r.Verification.Readback {
		s.Readback.add(readback.State)
	}
	activity := map[string]verification.ActivityResult{}
	for _, a := range r.Activity.Activity {
		activity[a.CorrelationID] = a
	}
	for _, p := range r.Verification.Probes {
		if p.Expected == "allow" {
			s.Positive.add(p.State)
		} else {
			s.Negative.add(p.State)
		}
		p.Evidence = slices.Clone(p.Evidence)
		c := Check{ProbeCheck: p}
		a := activity[p.CorrelationID]
		if a.Call != nil {
			c.ToolDecision = a.Call.Decision
		}
		c.BusinessState = a.Business.State
		r.Checks = append(r.Checks, c)
	}
	values := []any{len(s.Changes), len(s.Protected), s.Readback.Passed, s.Readback.Total, s.Positive.Passed, s.Positive.Total, s.Negative.Passed, s.Negative.Total}
	r.SummaryEN = fmt.Sprintf("Synthetic preview for %d read-only rebindings and %d protected dependencies. Readback passed %d/%d, allowed actions %d/%d and denied actions %d/%d. No change was applied.", values...)
	r.SummaryZH = fmt.Sprintf("合成预览涉及 %d 个只读绑定调整，保留 %d 个必要依赖。回读通过 %d/%d，正例通过 %d/%d，反例通过 %d/%d。未执行任何变更。", values...)
	r.guidance()
}

func (r *Report) guidance() {
	switch {
	case r.Decision == "reopened":
		r.ActionEN = "A later permission snapshot confirmed the original risk again. Keep the earlier review and prepare a new plan for the reopened case."
		r.ActionZH = "后续权限快照再次确认原风险。保留上轮复核记录，为重开的原案重新生成修复预览。"
	case r.Decision == "ready_to_close":
		r.ActionEN = "The synthetic change approval, effective revision and independent business checks agree. Closure is supported in this exercise only."
		r.ActionZH = "合成变更批准与修复预览、生效版本和独立业务复核一致。仅本次演练支持关单。"
	case r.Summary.Readback.Failed > 0:
		r.ActionEN = "The running permissions still diverge from the plan. Compare the failed deployment with its intended binding and repeat independent readback."
		r.ActionZH = "运行权限仍与预览不符。按部署核对未通过的绑定，再从独立来源回读。"
	case r.Decision == "failed":
		r.ActionEN = "A business check failed. Compare the approval and tool decision with the independent CRM result before repeating both allowed and denied cases."
		r.ActionZH = "业务用例未通过。逐笔核对审批、工具判定和独立 CRM 结果，再重跑正反用例。"
	case !r.KnownAt.Before(r.Plan.Template.ReviewExpiresAt):
		r.ActionEN = "The synthetic review window has expired. Refresh the plan and evidence before considering closure."
		r.ActionZH = "合成复核窗口已过期。请重新生成修复预览并更新证据，暂缓关单。"
	case r.Review.State == "accepted" && r.Followup == nil && r.Approval.State != "accepted":
		r.ActionEN = "Keep the case open. Check the original pre-change approval and the approver's current authority against this plan, executor, deployments and revision."
		r.ActionZH = "暂缓关单。请核对执行前的独立批准记录和审批人的当前授权，逐项确认修复预览、执行人、部署与版本。"
	case r.Review.State == "accepted" || r.Review.Reason == "review_superseded":
		r.ActionEN = "New evidence arrived after the verification cutoff. Repeat the review with the latest export before considering closure."
		r.ActionZH = "复核截止后收到新证据。请纳入最新导出重新复核，暂缓关单。"
	case r.Verification.Decision == "ready_to_close":
		r.ActionEN = "Keep this case pending. Obtain an independent, authorized review of this exact verification record and its source evidence."
		r.ActionZH = "暂缓关单。需由获授权且与执行人独立的复核人确认本次复核记录及对应源证据。"
	case r.Summary.ExpectedRevision != r.Summary.ObservedRevision:
		r.ActionEN = "Obtain a fresh effective permission snapshot matching the change receipt and bind each probe to that revision."
		r.ActionZH = "补齐与变更回执版本一致的生效权限快照，再逐项核对用例绑定的版本。"
	default:
		r.ActionEN = "Keep the case pending. Collect the missing independent readback, approval or business outcome for each incomplete check."
		r.ActionZH = "暂缓关单。按未完成的用例补齐独立回读、审批或业务结果。"
	}
}
