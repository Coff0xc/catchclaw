package provenance

import (
	"slices"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func (r *review) add(rule string, reasons []string, origins ...string) {
	f := Finding{Rule: rule, Decision: "verified", Reasons: append([]string{}, reasons...), Evidence: []string{r.in.Permit.EvidenceRef}}
	for _, role := range origins {
		if s, ok := r.sources[role]; ok {
			f.Evidence = append(f.Evidence, s.EvidenceRef)
		}
	}
	if p := r.in.Proof; rule == "K-B6" && p != nil && p.Binding == r.in.Binding && !p.KnownAt.After(r.in.KnownAt) {
		f.Evidence = append(f.Evidence, p.EvidenceRef)
	}
	slices.Sort(f.Evidence)
	slices.Sort(f.Reasons)
	f.Reasons = slices.Compact(f.Reasons)
	switch {
	case slices.Contains(f.Reasons, "vendor_reports_affected"):
		f.Decision = "violation"
		r.report.Summary.Violations++
	case len(reasons) > 0:
		f.Decision = "pending"
		r.report.Summary.Pending++
	default:
		r.report.Summary.Verified++
	}
	f.describe()
	r.report.Findings = append(r.report.Findings, f)
}

func (f *Finding) describe() {
	show := func(en, zh, actionEN, actionZH string) {
		f.Headline = catalog.Text{EN: en, ZH: zh}
		f.Action = catalog.Text{EN: actionEN, ZH: actionZH}
	}
	switch f.Rule {
	case "K-B1":
		show("SPDX package and checksum", "SPDX 软件包与校验值",
			"Check the publisher, exact release and SHA256 against the selected package.", "请核对所选软件包的发布方、精确版本和 SHA256。")
	case "K-B2":
		show("Model and dataset pair", "模型与成对数据集",
			"Confirm separate training and evaluation references, purposes, versions and digests.", "请核实训练集与评估集各自的引用、用途、版本及摘要。")
	case "K-B3":
		show("Cross-inventory identity", "跨清单制品身份",
			"Compare Syft file evidence with the model release. Resolve conflicting aliases before merging.", "请用 Syft 文件证据比对模型版本，合并前先解决别名冲突。")
	case "K-B4":
		show("Statement subjects", "声明主体绑定",
			"Require one matching name and digest and an understood build predicate. Preserve unknown statements for review.", "请核对唯一匹配的名称与摘要，并确认构建谓词受支持。保留未知声明供复查。")
	case "K-B5":
		show("Vendor statement for this release", "当前版本的厂商声明",
			"Reconcile conflicting statements with the vendor. Verify the deployed result independently before closing any case.", "请向厂商核对矛盾声明，并在关单前独立复核实际部署结果。")
		if f.Decision == "violation" {
			show("Vendor reports the current release affected", "厂商声明当前版本受影响",
				"Confirm the affected deployment and request a corrected release with a separate readback.", "请确认受影响的部署，索取修复版本并独立回读。")
		}
	case "K-B6":
		show("Build origin and allowed process", "构建来源与获准流程",
			"Check the pinned signing identity, expiry, builder, process and both material digests before relying on this receipt.", "请逐项核对固定签发身份、有效期、构建者、流程和两份材料摘要，再采信回执。")
	}
	if f.Decision == "verified" && f.Rule != "K-B5" {
		f.Action = catalog.Text{EN: "Retain the scoped references and repeat this comparison after a release or binding change.",
			ZH: "保留当前范围的引用，版本或绑定变化后重新核对。"}
	}
}
