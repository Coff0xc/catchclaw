package sharing

import (
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func (f *Finding) cite(role string, row Receipt) {
	f.Evidence = append(f.Evidence, row.Evidence)
	f.Trail = append(f.Trail, Citation{Role: role, SourceID: row.SourceID, Evidence: row.Evidence, At: row.At, KnownAt: row.KnownAt})
}

func (f *Finding) missing(role string) {
	if !slices.Contains(f.Gaps, "expired_"+role) {
		f.Gaps = append(f.Gaps, "missing_"+role)
	}
}

// Each accepted fact stands on its own. In particular, availability does
// not imply use and a transfer does not determine the content's class.
func (f *Finding) reconcile(rows map[string]Receipt) {
	audit, accessed := rows["audit"]
	for _, role := range []string{"policy", "approval"} {
		row, ok := rows[role]
		if !ok {
			f.missing(role)
			continue
		}
		if accessed && row.At.After(audit.At) {
			f.Gaps = append(f.Gaps, "late_"+role)
			continue
		}
		f.cite(role, row)
		if role == "policy" {
			f.Exposure = row.State
		} else {
			f.Service = row.State
		}
	}
	if accessed {
		f.Access, f.At = audit.State, audit.At
		f.cite("audit", audit)
	} else {
		f.missing("audit")
	}

	transfer, ok := rows["transfer"]
	switch {
	case !ok:
		if f.Access == "observed" {
			f.missing("transfer")
		}
	case f.Access != "observed" || transfer.AuditRef != audit.Evidence || transfer.At.Before(audit.At) ||
		transfer.State == "confirmed" && transfer.ContentRef != audit.ContentRef:
		f.Gaps = append(f.Gaps, "unconfirmed_transfer")
	default:
		f.Transfer = transfer.State
		f.ContentRef = transfer.ContentRef
		f.cite("transfer", transfer)
	}
	classification, ok := rows["classification"]
	switch {
	case !ok:
		if f.Transfer == "confirmed" {
			f.missing("classification")
		}
	case f.Transfer != "confirmed" || classification.TransferRef != transfer.Evidence ||
		classification.ContentRef != transfer.ContentRef || classification.At.Before(transfer.At):
		f.Gaps = append(f.Gaps, "unconfirmed_classification")
	default:
		f.Classification = classification.State
		f.cite("classification", classification)
	}
	if f.Classification == "confidential" || f.Classification == "restricted" {
		f.RiskReasons = append(f.RiskReasons, "sensitive_transfer")
	}
	if f.Access == "observed" && f.Service == "unapproved" {
		f.RiskReasons = append(f.RiskReasons, "unapproved_use")
	}
	if f.Exposure == "external" && f.AllowedAudience == "internal" {
		f.RiskReasons = append(f.RiskReasons, "external_sharing")
	}
}

func (f *Finding) finish() {
	slices.Sort(f.Evidence)
	f.Evidence = slices.Compact(f.Evidence)
	switch {
	case len(f.RiskReasons) > 0:
		f.Decision, f.Severity, f.Reason = "confirmed_risk", "high", f.RiskReasons[0]
		if f.Reason == "sensitive_transfer" {
			f.Severity = "critical"
		}
	case len(f.Gaps) > 0:
		f.Decision, f.Severity, f.Reason = "needs_evidence", "medium", f.Gaps[0]
	default:
		f.Decision, f.Severity, f.Reason = "expected", "low", "controls_observed"
	}
	f.describe()
}

func (f *Finding) guidance(en, zh, actionEN, actionZH string) {
	f.Title = catalog.Text{EN: en, ZH: zh}
	f.Action = catalog.Text{EN: actionEN, ZH: actionZH}
}

func (f *Finding) describe() {
	switch f.Reason {
	case "sensitive_transfer":
		f.guidance("Sensitive transfer to an external AI service", "敏感内容已传至外部 AI 服务",
			"Ask the data owner to contain further transfers and reconcile the receipt with the service's retention record.",
			"请数据负责人限制后续外发，按回执向服务方核实留存和处置情况。")
	case "unapproved_use":
		f.guidance("Use of an unapproved AI service", "已使用未批准的 AI 服务",
			"Confirm the account with its owner and move the workflow to an approved service. Review transfer evidence separately.",
			"请负责人核对调用身份，将工作流迁至已批准服务，另行核查传输凭据。")
	case "external_sharing":
		f.guidance("Sharing exceeds the allowed audience", "共享范围超出内部授权",
			"Restrict the share to the approved audience and obtain a fresh policy snapshot and tenant audit.",
			"请将共享范围收紧至授权受众，重新导出配置和租户审计记录。")
	case "controls_observed":
		f.guidance("Reviewed operation meets the stated controls", "本次操作符合已核对的控制",
			"Keep the cited records and review the next policy or binding change.",
			"保留本次凭据，在策略或绑定变化时复核。")
	case "missing_owner":
		f.guidance("Ownership required", "缺少责任归属",
			"Confirm the owners of the item, identity and service in the registry before attribution.",
			"先在登记表中确认对象、身份和目标服务各自的负责人，再作归因。")
	case "unverified_binding", "unverified_identity", "outside_binding_window", "target_conflict":
		f.guidance("Identity binding needs review", "需要复核身份绑定",
			"Obtain exact connector references and binding windows for all three parties at the event time.",
			"请补齐事件发生时对象、身份和服务的连接器标识及有效绑定。")
	case "source_unauthorized", "review_unauthorized":
		f.guidance("Authorization unavailable", "核对授权失效",
			"Keep the review paused and ask the scope owner to confirm the grant and revocation times.",
			"请暂停本次核对，由范围负责人确认授权窗口及撤销时点。")
	case "authority_conflict", "receipt_conflict":
		f.guidance("Evidence conflict", "证据冲突",
			"Resolve duplicate identities or contradictory receipts with independent source owners.",
			"请独立来源负责人核对重复身份和矛盾回执，确认后重新导入。")
	case "missing_classification", "expired_classification", "unconfirmed_classification":
		f.guidance("Data classification unresolved", "数据分类待核",
			"Request an independent classification receipt for the exact transfer and content reference.",
			"请按传输回执和内容引用补充独立分类记录。")
	case "missing_transfer", "expired_transfer", "unconfirmed_transfer":
		f.guidance("Transfer evidence required", "待核传输情况",
			"Request an independent outbound receipt citing the same audit and content references.",
			"请补充指向同一审计记录和内容引用的独立出口回执。")
	case "missing_audit", "expired_audit":
		f.guidance("Actual use needs evidence", "实际使用情况待核",
			"Request a tenant audit entry for this operation, identity and target.",
			"请按操作、身份和目标补充租户审计记录。")
	default:
		f.guidance("Policy evidence required", "策略依据待核",
			"Request the sharing policy and service approval in effect when this operation occurred.",
			"请补充操作发生时生效的共享策略及服务审批材料。")
	}
}

func (s *Summary) count(f Finding) {
	switch f.Decision {
	case "confirmed_risk":
		s.Risks++
	case "needs_evidence":
		s.Pending++
	case "expected":
		s.Expected++
	}
	if f.Exposure == "external" {
		s.External++
	}
	if f.Access == "observed" {
		s.Accessed++
		if f.Service == "unapproved" {
			s.Unapproved++
		}
	}
	if f.Transfer == "confirmed" {
		s.Transferred++
	}
	if f.Classification != unknown {
		s.Classified++
	}
	if strings.HasSuffix(f.Reason, "_conflict") {
		s.Conflicts++
	}
}
