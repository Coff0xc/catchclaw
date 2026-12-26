package ticket

import (
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Lookup must use a single immutable snapshot. A missing fact is distinct
// from an access error, which aborts the whole comparison.
type Lookup func(Target, time.Time, time.Time) (Fact, error)

// Reconcile first checks the server's immutable allowlist. Client-supplied
// names and case IDs never become arbitrary workspace lookups.
func Reconcile(raw []byte, policies []Policy, lookup Lookup) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	var policy *Policy
	for i := range policies {
		p := &policies[i]
		if p.Scope != in.Scope || p.Plan.ID != in.Plan.ID {
			continue
		}
		if policy != nil || !p.valid() {
			return Report{}, errors.New("ambiguous synthetic ticket policy")
		}
		policy = p
	}
	if policy == nil {
		return Report{}, ErrScope
	}
	report := Report{Schema: ReportSchema, Mode: "synthetic", Scope: in.Scope, At: in.At, KnownAt: in.KnownAt, Deployments: []Row{}}
	if reason := policy.authorize(in); reason != "" {
		report.External = externalState(External{}, "blocked", reason)
		return report, nil
	}
	report.Binding = &in.Permit.Binding
	report.External = in.external()
	if lookup == nil {
		return Report{}, errors.New("case lookup unavailable")
	}
	results := map[operation]Outcome{}
	for _, t := range policy.Plan.Targets {
		fact, err := lookup(t, in.At, in.KnownAt)
		if err != nil {
			return Report{}, err
		}
		row := in.review(t, fact)
		switch row.State {
		case "verified":
			report.Summary.Verified++
		case "affected":
			report.Summary.Affected++
		case "reopened":
			report.Summary.Reopened++
		default:
			report.Summary.Pending++
		}
		if row.CaseDigest != "" && row.CurrentRound == t.Round && !fact.Lifecycle.Conflict {
			row.Calls, err = in.independentOutcomes(fact, results)
			if err != nil {
				return Report{}, err
			}
		}
		report.Deployments = append(report.Deployments, row)
	}
	report.Summary.Bindings = len(report.Deployments)
	report.Business = summarize(results)
	return report, nil
}

func (in Input) review(t Target, f Fact) Row {
	r := Row{Target: t}
	if f.CaseID == "" {
		return rowState(r, "pending", "case_missing")
	}
	if f.Scope != in.Scope || f.CaseID != t.CaseID || f.Kind != t.Kind || f.Connector != t.Connector || f.DeploymentID != t.DeploymentID ||
		f.BindingID != t.BindingID || f.OwnerRef != t.OwnerRef || !evidence.IsHash(f.CaseDigest) {
		return rowState(r, "pending", "binding_changed")
	}
	if f.At.IsZero() || f.KnownAt.Before(f.At) || !in.visible(f.At, f.KnownAt) {
		return rowState(r, "pending", "case_after_cutoff")
	}
	l := f.Lifecycle
	r.At, r.KnownAt, r.CurrentRound, r.CaseDigest = f.At, f.KnownAt, l.Round, f.CaseDigest
	if l.Conflict {
		return rowState(r, "pending", "case_conflict")
	}
	r.VersionSeen, r.RevisionSeen = f.Version, f.Revision
	// A returned risk and a failed verification take priority over an
	// obsolete work request. A ticket never clears the case.
	if f.Decision == "reopened" && l.Risk == risk.Confirmed {
		return rowState(r, "reopened", "risk_recurred")
	}
	if l.Risk == risk.Confirmed {
		return rowState(r, "affected", "risk_confirmed")
	}
	if l.Round != t.Round {
		return rowState(r, "pending", "different_round")
	}
	if f.Revision == "" || t.Kind == "supply" && f.Version == "" {
		return rowState(r, "pending", "version_unknown")
	}
	if !l.CloseRecommended || l.Risk != risk.Clear || f.Decision != "ready_to_close" || f.Review == nil {
		return rowState(r, "pending", "review_missing")
	}
	v := f.Review
	if v.ChangeRef != t.ChangeRef || v.CheckRef != t.CheckRef || f.Revision != t.Revision || f.Version != t.Version ||
		v.Revision != t.Revision || v.Version != t.Version {
		return rowState(r, "pending", "different_change")
	}
	if !v.Independent || !in.allowed(v.AppliedAt) || !v.AppliedAt.Before(v.VerifiedAt) || v.VerifiedAt.After(f.At) {
		return rowState(r, "pending", "review_missing")
	}
	r.VerifiedAt = v.VerifiedAt
	return rowState(r, "verified", "independent_review")
}

func externalState(out External, state, reason string) External {
	out.State, out.Reason = state, reason
	switch state {
	case "blocked":
		out.Next = catalog.Text{EN: "Check the site, project, issue, plan and inspection grant with the owner.", ZH: "请责任人核对站点、项目、工单、变更计划与查阅授权。"}
	case "conflict":
		out.Next = catalog.Text{EN: "Reconcile the notification, status history and independent readback before using the ticket status.", ZH: "先核对通知、状态历史与独立回读之间的矛盾，再采用工单状态。"}
	case "unconfirmed":
		out.Next = catalog.Text{EN: "Request the missing history, workflow mapping or a current readback for this exact issue.", ZH: "补取该工单的完整历史、工作流状态映射或当前回读。"}
	case "done":
		out.Next = catalog.Text{EN: "Check every deployment and follow up on any separate business impacts.", ZH: "逐部署核对修复情况，另行追查已确认的业务结果。"}
	default:
		out.Next = catalog.Text{EN: "Track the open ticket separately from each deployment review.", ZH: "分别跟踪未完成的工单和各部署的修复复核。"}
	}
	return out
}

func rowState(r Row, state, reason string) Row {
	r.State, r.Reason = state, reason
	switch reason {
	case "independent_review":
		r.Next = catalog.Text{EN: "Submit the verified revision and business checks for independent closure review.", ZH: "将已验证的修订及业务检查交给独立复核人确认。"}
	case "risk_confirmed":
		r.Next = catalog.Text{EN: "Ask the owner to correct this deployment and repeat the independent checks.", ZH: "请负责人修复该部署，再做独立回读和业务检查。"}
	case "risk_recurred":
		r.Next = catalog.Text{EN: "Investigate the rollback in the reopened case. Keep the prior verification.", ZH: "在重开的原案中排查回退，保留上轮复核证据。"}
	case "version_unknown":
		r.Next = catalog.Text{EN: "Obtain a runtime revision and resolved version for this binding.", ZH: "补取该绑定的运行修订和实际版本。"}
	case "different_change", "different_round":
		r.Next = catalog.Text{EN: "Obtain a plan matching the current case round, change and verification target.", ZH: "补取匹配当前案件轮次、变更与复核目标的计划。"}
	case "review_missing":
		r.Next = catalog.Text{EN: "Request independent readback and passing business checks for the intended revision.", ZH: "补齐预期修订的独立回读和通过的业务检查。"}
	default:
		r.Next = catalog.Text{EN: "Confirm this exact case, binding, owner and evidence window.", ZH: "请核对原案、部署绑定、责任人与取证时段。"}
	}
	return r
}
