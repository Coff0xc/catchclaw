package knowledge

import "github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"

func (f *Finding) describe() {
	set := func(en, zh, nextEN, nextZH string) {
		f.Headline = catalog.Text{EN: en, ZH: zh}
		f.Action = catalog.Text{EN: nextEN, ZH: nextZH}
	}
	switch {
	case f.Lifecycle == "reopened":
		set("Access recurred after verified cleanup", "独立回读确认清除后，风险再次出现",
			"Keep the previous deletion evidence. Reconcile the new index, memory and destination receipts on this path.",
			"保留原清除凭证，按同一路径核对新增索引、记忆与接收回执。")
	case f.Lifecycle == "repaired":
		set("Removal and denial were independently verified", "已独立核实清除和拒绝访问",
			"Keep the original incident. Verify that the next query is still denied and both destinations confirm no delivery.",
			"保留原始事件，下次复查检索仍被拒绝且主备接收端均确认未送达。")
	case f.Decision == "violation" && (f.contains("wrong_region") || f.contains("wrong_model") || f.contains("classification_denied")):
		set("The model route exceeds the approved destination or classification", "模型路由超出获批去向或数据分级",
			"Compare both model versions, regions and classification limits. Request separate delivery receipts for each branch.",
			"逐一核对主备模型版本、区域和分级上限，向两路接收方分别补取送达凭证。")
	case f.Decision == "violation" && (f.contains("wrong_subject") || f.contains("wrong_team") || f.contains("wrong_memory") || f.contains("wrong_session")):
		set("The reader or memory differs from the scoped identity", "读取人、团队或记忆归属不符",
			"Verify the subject, team, session and memory binding with the owner. Replay an unrelated principal as a negative control.",
			"请责任人核对主体、团队、会话与记忆绑定，并用无关主体复测拒绝路径。")
	case f.Decision == "violation" && f.contains("after_revocation"):
		set("Access persisted after revocation", "撤权生效后仍有可达、留存或访问记录",
			"Compare the effective ACL with index sync, deletion read-back, the next denial and both transfer receipts.",
			"按撤权生效时间复查索引同步、记忆删除回读、下一次拒绝记录及主备传输回执。")
	case f.Decision == "violation" && (f.contains("expired") || f.contains("retention_exceeded")):
		set("Memory exceeded its retention limit", "记忆超过保留期限",
			"Obtain the purge completion and a later store read-back for this exact memory ID. Repeat the expired read check.",
			"按记忆编号查验清除完成记录及随后独立的存储回读，再复测到期访问。")
	case f.Decision == "violation" && (f.contains("fallback") || f.contains("delivery_after_block") || f.contains("route_after_denial")):
		set("Model processing continued outside the permitted sequence", "模型调用或送达不符合获批顺序",
			"Check the primary failure, independent no-delivery receipt and fallback ordering against the same request.",
			"围绕同一调用，核实主路失败、独立未送达回执与切换备用路由的先后。")
	case f.Decision == "violation":
		set("Version or classification diverged from the source", "文档版本、权限或分级与源记录不一致",
			"Ask the owner to compare the approved document version, ACL revision and label with each active copy.",
			"请责任人逐份比对生效文档版本、授权修订与数据分级。")
	case f.contains("deletion") || f.contains("repair"):
		set("Deletion still needs independent confirmation", "清除仍缺独立确认",
			"Match a completed purge to a later read-back, then obtain a denied query and both no-delivery receipts.",
			"将清除完成记录与随后回读逐一配对，再补拒绝检索及主备未送达回执。")
	case f.contains("conflict") || f.contains("mismatch"):
		set("Evidence disagrees on this call", "本次调用的证据互相矛盾",
			"Obtain corrected receipts with the same principal, version and transfer ID. Preserve both conflicting records.",
			"保留冲突双方记录，按主体、版本与传输编号另取更正回执。")
	case f.contains("stale") || f.contains("expiry"):
		set("A snapshot does not cover the review time", "快照未覆盖复核时点",
			"Request a fresh ACL, index or store read-back covering the indicated cutoff.",
			"补取覆盖所示截止时点的权限、索引或存储回读。")
	case f.Decision == "pending":
		set("An evidence source is incomplete", "仍有证据待补齐",
			"Use the listed gaps to request the missing export or an independent receipt. Silence does not establish denial.",
			"按缺口列表补取对应来源的完整导出或独立回执，断流不能证明拒绝。")
	case f.Transfer == "delivered":
		set("Authorized read and delivery match", "授权读取与独立送达记录相符",
			"Retain the effective ACL and destination receipt for a future revocation check.",
			"保留当时生效的权限与接收回执，供后续撤权复查。")
	default:
		set("Both recipients confirmed no delivery", "主备接收端均确认未送达",
			"Keep both negative receipts and distinguish index reachability from an actual read.",
			"保留两路未送达回执，分别核对索引可达与实际读取。")
	}
}
