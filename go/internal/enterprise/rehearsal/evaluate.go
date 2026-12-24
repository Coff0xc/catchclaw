package rehearsal

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type outcome struct{ state, reason string }

type replay struct {
	in       Input
	crm      crmreview.Report
	report   Report
	reserved map[string]bool
}

func decode(raw []byte) (Input, string, error) {
	var in Input
	invalid := errors.New("expected one bounded, exact synthetic rehearsal contract")
	// Bound the number of allocations before decoding nested CRM evidence.
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) || bytes.Count(raw, []byte("{")) > 1024 ||
		bytes.Count(raw, []byte("[")) > 256 || bytes.Count(raw, []byte(",")) > 16384 || ingest.DecodeDocument(raw, &in) != nil {
		return Input{}, "", invalid
	}
	wire, err := evidence.HashJSON(raw)
	if err != nil || wire != ref(in) || in.Schema != InputSchema || in.Mode != "synthetic" || !stamp(in.At) || !stamp(in.KnownAt) ||
		in.KnownAt.Before(in.At) || in.KnownAt.Sub(in.At) > time.Hour || in.Deliveries == nil || len(in.Deliveries) > 8 || len(in.Request.Targets) > 32 ||
		(in.Preflight != nil && len(in.Preflight.Bindings) > 32) ||
		(in.Compensation != nil && in.Compensation.Readback != nil && len(in.Compensation.Readback.Bindings) > 32) ||
		!slices.Contains([]string{"none", "leak", "collateral", "resume_failed", "no_effect"}, in.Drill.Fault) {
		return Input{}, "", invalid
	}
	for _, batch := range []*ProbeBatch{in.Drill.During, in.Drill.After} {
		if batch != nil && len(batch.Checks) > 64 {
			return Input{}, "", invalid
		}
	}
	for _, d := range in.Deliveries {
		if !d.validShape() {
			return Input{}, "", invalid
		}
	}
	return in, wire, nil
}

func (d Delivery) validShape() bool {
	switch d.Kind {
	case "submit":
		return d.Fault == "lost" || d.Fault == "unknown" || d.StatusAt.IsZero() && slices.Contains([]string{"none", "interrupted", "partial", "rejected", "drift"}, d.Fault)
	case "duplicate":
		return d.StatusAt.IsZero() && d.Fault == "none"
	case "restart":
		return d.StatusAt.IsZero() && (d.Fault == "none" || d.Fault == "unknown")
	default:
		return false
	}
}

// Evaluate reconstructs the native CRM plan, approval and independent
// verification from exports. An input cannot supply a decision or receipt
// for this rehearsal. Each replay starts with an empty local receiver.
func Evaluate(raw []byte) (Report, error) {
	in, digest, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	crm, err := crmreview.Evaluate(in.CRM)
	if err != nil || crm.Plan.Scope != in.Scope || crm.At.After(in.At) || crm.KnownAt.After(in.KnownAt) ||
		crm.Baseline.OwnerRef == "" || crm.Verification.Validate() != nil {
		return Report{}, errors.New("rehearsal requires a reproducible, visible CRM review in the same synthetic scope")
	}
	p := replay{in: in, crm: crm, reserved: map[string]bool{}}
	p.report = Report{Schema: ReportSchema, Mode: "synthetic", ReadOnly: true, Scope: in.Scope, At: in.At, KnownAt: in.KnownAt,
		FactsDigest: digest, OwnerRef: crm.Baseline.OwnerRef, CaseID: crm.Baseline.ID, PlanRef: crm.Plan.ID, VerificationRef: crm.Verification.ID,
		CRMDecision: crm.Decision, CRMCaseState: crm.Current.State,
		Handoff: Handoff{Targets: []crmreview.ApprovedBinding{}, AppliedTargets: []crmreview.ApprovedBinding{},
			PreviousRevision: crm.Plan.Effective.SourceRevision, EffectiveRevision: crm.Verification.Change.EffectiveRevision},
		Drill: Drill{State: "not_started", ReasonCode: "handoff_required", Probes: []Probe{}}, Events: []Event{}}
	result := p.handoff()
	p.report.Handoff.State, p.report.Handoff.ReasonCode = result.state, result.reason
	if result.state == "applied" {
		result = p.drill()
		p.report.Drill.State, p.report.Drill.ReasonCode = result.state, result.reason
		switch result.state {
		case "recovered":
			result.state = "passed"
		case "paused":
			result.state = "pending"
		}
	}
	p.report.Decision, p.report.ReasonCode = result.state, result.reason
	p.event(in.At, "assessment", result.state, result.reason, digest)
	p.report.describe()
	return p.report, nil
}

func (p *replay) event(at time.Time, kind, state, reason, proof string) {
	p.report.Events = append(p.report.Events, Event{At: at, Kind: kind, State: state, ReasonCode: reason, EvidenceRef: proof})
}

func (r *Report) describe() {
	h := r.Handoff
	r.SummaryZH = fmt.Sprintf("仅内存演练。模拟提交 %d 次，查询状态 %d 次，变更 %d 次，补偿 %d 次。未修改外部系统或案件。", h.Submissions, h.StatusQueries, h.Applications, h.Compensations)
	r.SummaryEN = fmt.Sprintf("In-memory exercise with %d submissions, %d status checks, %d simulated applications and %d compensations. No external system or case was changed.", h.Submissions, h.StatusQueries, h.Applications, h.Compensations)
	switch {
	case r.Decision == "passed":
		r.ActionZH = "已核对单项暂停、其他操作和授权恢复。保留演练记录，现场变更与关单仍需独立证据。"
		r.ActionEN = "Keep the isolation and recovery evidence. Live changes and closure require separate verification."
	case r.Decision == "compensated":
		r.ActionZH = "已回读补偿后的原始绑定。原权限风险仍在，重新评估后再制定方案。"
		r.ActionEN = "The prior bindings were restored in simulation. Reassess the original risk before planning another change."
	case r.Drill.State != "not_started":
		r.ActionZH = "停止演练并转人工核对，检查旁路业务、独立探测和单独恢复批准。"
		r.ActionEN = "Stop for manual review of unaffected services, independent probes and separate recovery authority."
	case h.Submissions > 0 || h.StatusQueries > 0:
		r.ActionZH = "停止重送。按同一请求标识核对接收方状态及独立回读，必要时单独批准补偿。"
		r.ActionEN = "Stop sending changes. Reconcile the original key with receiver status and independent evidence. Authorize compensation separately if needed."
	default:
		r.ActionZH = "尚未模拟提交。核对计划、目标、版本与事前独立批准。"
		r.ActionEN = "No simulated submission. Check the plan, targets, revisions and prior independent approval."
	}
}
