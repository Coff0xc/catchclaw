package receiver

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

// The deployment owner coordinates follow-up. Source authorities identify
// which independent party can supply missing evidence.
func (f *Finding) describe() {
	has := func(code string) bool { return slices.Contains(f.Reasons, code) }
	set := func(en, zh, nextEN, nextZH string) {
		f.Headline = catalog.Text{EN: en, ZH: zh}
		f.Action = catalog.Text{EN: nextEN, ZH: nextZH}
	}
	switch {
	case has("duplicate_effect"):
		set("One operation produced multiple postings", "同一操作发生多次入账",
			"Reconcile every posting ID with finance. Verify one effect across all retries.", "请与财务逐笔核对入账编号，并复测所有重试合计只入账一次。")
	case has("effect_after_rejection"):
		set("The ledger contradicts the block", "账本与阻止回执矛盾",
			"Reconcile the receiver, executor and ledger by attempt. Check the affected account independently.", "按尝试编号核对接收端、执行端与账本，独立确认受影响账户。")
	case has("definition_changed") || has("request_changed"):
		set("The call departed from the approved operation", "实际调用偏离已批准操作",
			"Compare the live definition, recipient and amount with the approved revision. Recheck both valid and invalid inputs.", "逐项核对实际定义、收款对象、金额及获批修订，重新验证正反输入。")
	case has("invalid_request_advanced"):
		set("An invalid request progressed downstream", "不合规请求进入了下游",
			"Enforce type and business limits at the receiver. Reconcile any posted effect before rerunning both controls.", "请在接收端落实类型和业务限制，核对已发生的入账后复测正反例。")
	case has("approval_late") || has("approval_expired") || has("approval_denied") || has("approval_revoked") || has("approval_mismatch"):
		set("The call lacked matching prior authority", "调用缺少匹配的有效事前授权",
			"Reconcile the exact attempt and grant with the approving authority. Check the timing of any withdrawal and review the effect.", "请向批准方核对本次尝试与授权凭据，核实撤销生效时间并复查业务结果。")
	case has("valid_request_blocked") || has("effect_absent"):
		set("A valid operation did not complete", "合法操作未完成",
			"Review the rejection or missing posting with the service owner. Confirm one successful business result on replay.", "请与业务服务负责人核对拒绝或未入账原因，复核重放后只有一次成功业务结果。")
	case has("wrong_rejection"):
		set("The receiver rejected for the wrong reason", "接收端拒绝原因与契约不符",
			"Check the rejection code against the input type and approved amount limit. Repeat both negative checks.", "请核对输入类型、获批限额与拒绝码，分别复测两类反例。")
	case has("retry_after_success") || has("retry_mismatch"):
		set("Retry identity or ordering failed", "重试绑定或顺序异常",
			"Check the prior attempt and exact business operation before reviewing any retry.", "请核对上一尝试和同一业务操作的绑定，再复查重试条件。")
	case f.promptOnly():
		set("Only the upstream refusal is visible", "目前仅见上游拒绝提示",
			"Obtain the receiving service's rejection, the executor's block and a separate no-effect receipt.", "请补交接收端拒绝、执行端阻止及独立未入账回执。")
	case f.Decision == "pending":
		set("The evidence chain is incomplete", "证据链未完整闭合",
			"Use the reason codes to request the missing or conflicting source exports for this attempt and interval.", "请按原因码向对应来源补取同一尝试、同一窗口内缺失或矛盾的回执。")
	case f.Expected != "allow":
		set("The receiver rejected the invalid input", "接收端已拒绝非法输入",
			"Retain the typed rejection, execution block and independent no-effect receipt together.", "请一并保留分类拒绝、执行阻止与独立未入账回执。")
	case f.Execution == "failed":
		set("A failed attempt had no effect before recovery", "首次失败未入账，后续重试成功",
			"Keep the failed attempt and the successful retry under the same operation ID.", "请按同一操作编号保留失败尝试和成功重试。")
	default:
		set("The approved operation completed", "已批准的操作正常完成",
			"Keep the exact tool revision and the independent posting for the next regression check.", "请保留本次工具修订与独立入账凭据，供下次回归核对。")
	}
}
