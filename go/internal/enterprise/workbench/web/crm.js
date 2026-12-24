"use strict";

reportViews.set("crm", {title: () => copy("Permission review", "权限修复"), show: crmPage});

const crmLabels = {
  allow: ["Allow","允许"], deny: ["Deny","拒绝"], allowed: ["Allowed","已允许"], denied: ["Denied","已拒绝"],
  read: ["Read","读取"], update: ["Update","更新"], completed_read: ["Read completed","读取成功"],
  no_effect: ["No change","未产生变更"], committed: ["Update committed","更新已入账"],
  reported_unlinked: ["Outcome not linked","结果未关联"], conflict: ["Conflicting results","结果冲突"],
  not_applicable: ["No approval required","无需审批"], absent: ["No approval","未审批"],
  valid: ["Valid approval","有效审批"], expired: ["Expired approval","审批已过期"],
  late: ["Approval after call","调用后审批"], wrong_object: ["Different object","审批对象不符"],
  baseline: ["Baseline","变更前"], verification: ["Verification","修复复核"], followup: ["Follow-up","随访"],
  accepted: ["Independent review passed","独立复核通过"], pending: ["Review pending","待复核"],
  blocked: ["Review blocked","复核未通过"], unknown: ["Unconfirmed","待核实"],
  independent_review_missing: ["Independent receipt missing","缺少独立复核回执"],
  independent_replay_matched: ["Record and source evidence match","复算记录与来源证据一致"],
  reviewer_not_independent: ["The executor cannot review their own work","执行人不能自行复核"],
  reviewer_not_authorized: ["Reviewer lacks authority in this scope","复核人未获此范围授权"],
  review_evidence_mismatch: ["Receipt does not match this evidence","复核回执与当前证据不符"],
  review_superseded: ["New evidence preceded the review","复核前已有新证据"],
  verification_failed: ["A required check failed","必要检查未通过"],
  verification_incomplete: ["Required evidence is incomplete","必要证据不完整"],
  effective_readback_incomplete: ["Incomplete permission readback","权限回读不完整"],
  effective_revision_mismatch: ["Effective revision differs from the receipt","生效权限版本与回执不符"],
  directory_readback_incomplete: ["Incomplete directory readback","目录回读不完整"],
  deployment_scope_changed: ["Deployment set changed","部署范围已变更"],
  deployment_readback_missing_or_stale: ["Deployment missing or stale","缺少最新部署回读"],
  deployment_release_mismatch: ["Application release differs","应用发布版本不符"],
  readback_action_unmodeled: ["Unexpected operation","出现未建模操作"],
  permission_observation_missing_or_stale: ["Permission evidence missing or stale","缺少最新权限观测"],
  effective_control_unresolved: ["Permission condition unconfirmed","生效条件待核实"],
  effective_control_mismatch: ["Access differs from the plan","权限与预览不符"],
  effective_control_matches_plan: ["Access matches the plan","权限与预览一致"],
  probe_evidence_missing: ["Tool event missing","缺少工具调用证据"],
  probe_scope_mismatch: ["Task or target differs","任务或对象不符"],
  probe_business_outcome_missing: ["Missing CRM outcome","缺少 CRM 业务结果"],
  probe_version_or_time_unproven: ["Version or timing unconfirmed","版本或时间待核实"],
  probe_release_mismatch: ["Different application release","应用版本不符"],
  probe_approval_scenario_unproven: ["Approval conditions unconfirmed","审批条件待核实"],
  probe_business_outcome_unproven: ["Unknown or conflicting CRM outcome","CRM 结果未知或冲突"],
  probe_outcome_mismatch: ["Unexpected tool or business result","工具或业务结果不符"],
  probe_outcome_matches_plan: ["Tool and CRM outcomes match","工具和业务结果符合预期"]
};

function crmLabel(key) {
  if (!key) return strings[lang].notRecorded;
  return Object.hasOwn(crmLabels, key) ? copy(...crmLabels[key]) : strings[lang].status[key] || key;
}

function crmPage(data, id) {
  const wrap = analysisHeader(data, reportViews.get("crm").title(),
    copy("Compare approved CRM tasks with running permissions. This synthetic review makes no changes.",
      "对照批准的 CRM 任务与实际权限。合成演练不会执行变更。"),
    copy("Keep approved after-sales updates while removing unnecessary write access from two other agents.",
      "移除两个 Agent 多余的写权限，同时保留售后经审批的更新能力。"),
    [
      ["recovery",copy("Successful repair","完整修复")],
      ["partial-fix",copy("Partial repair","部分修复")],
      ["missing-evidence",copy("Missing outcomes","缺少业务结果")],
      ["business-regression",copy("Business regression","正常业务受阻")],
      ["version-mismatch",copy("Revision mismatch","版本不符")],
      ["self-review",copy("Self-review","执行人自审")],
      ["recurrence",copy("Risk returns","风险复发")]
    ]);
  const r = data.report;
  if (!r) return wrap;
  if (id && id !== r.current.case_id) {
    wrap.append(make("p", copy("The selected case is absent from this input.", "当前材料不含所选案件。"), "notice"));
    return wrap;
  }
  wrap.append(crmOutcome(r), crmPermissions(r), crmVerification(r), crmEvidence(r));
  return wrap;
}

// A verified historical round must never replace the current recommendation.
function crmOutcome(r) {
  const prior = !!r.followup || (r.review.state === "accepted" && !r.close_recommended);
  const headline = r.close_recommended ? copy("Closure supported in this exercise", "本次演练支持关单") :
    r.decision === "reopened" ? copy("Risk returned · keep the case open", "原案重开，暂不可关单") :
    copy("Keep the case open", "暂不可关单");
  const box = panel(headline);
  box.classList.add("crm-outcome", "lifecycle");
  box.dataset.decision = r.decision;
  const bar = make("div", undefined, "panel-title");
  bar.append(box.querySelector("h2"), status(r.decision));
  box.append(bar, make("p", lang === "zh" ? r.action_zh : r.action_en));
  if (r.decision === "reopened") {
    box.append(make("p", copy("Affected again · ", "再次受影响 · ") +
      r.current.affected.map(item => item.deployment_id).join(", "), "notice"));
  }
  const s = r.summary;
  box.append(attributes([
    [copy("Case owner", "案件责任人"), richCell(r.current.owner_ref, copy("Round ", "轮次 ") + (r.current.round || 1))],
    [copy("Latest permission revision", "最新权限版本"), richCell(s.current_revision || "—", r.connector)],
    [prior ? copy("Prior readback", "上轮回读") : copy("Permission readback", "权限回读"),
      richCell(s.observed_revision || "—", copy("Expected ", "期望 ") + s.expected_revision)],
    [prior ? copy("Prior review", "上轮复核") : copy("Independent review", "独立复核"),
      richCell(crmLabel(r.review.state), crmLabel(r.review.reason_code))]
  ]));
  return box;
}

function crmRights(rows, field) {
  const read = rows.find(d => d.operation === "read");
  if (!read || rows.some(d => d.state === "unknown")) return crmLabel("unknown");
  const values = [];
  for (const op of ["read", "update"]) {
    const value = rows.find(d => d.operation === op)?.[field];
    if (typeof value === "boolean") values.push(crmLabel(op) + (value ? copy(" with approval", "需审批") : ""));
  }
  return values.join(" · ") || strings[lang].notRecorded;
}

function crmPermissions(r) {
  const box = panel(copy("Access and proposed changes", "实际权限与修复预览"));
  box.classList.add("crm-permissions", "verify");
  const s = r.summary;
  const latest = r.followup?.exposure || r.readback_exposure;
  if (s.shared_status === "blocked_by_regression") {
    box.append(make("p", copy("Removing shared write access would also block approved updates for ",
      "全局取消共享写权限会阻断以下部署经审批的更新操作 · ") + s.protected.join(", "), "notice"));
  }
  const rows = r.inventory.deployments;
  box.append(resultTable([copy("Agent / deployment", "Agent / 部署"), copy("Approved tasks", "任务授权"),
    copy("Before repair", "修复前权限"), copy("Binding preview", "绑定预览"), copy("Latest access", "最新权限")], rows, d => {
    const before = r.exposure.decisions.filter(x => x.deployment_key === d.deployment_key);
    const now = latest.decisions.filter(x => x.deployment_key === d.deployment_key);
    const change = s.changes.find(c => c.deployment_key === d.deployment_key);
    const tasks = [...new Set(before.flatMap(x => x.approved_tasks || []))];
    const approved = richCell(crmRights(before, "approved_requires_approval"), tasks.join(" · "));
    approved.append(evidenceList([...new Set([d.observation_id, ...before.flatMap(x => x.observation_ids || [])])]));
    const binding = change ? change.from + " → " + change.to : copy("Keep current binding", "保留原绑定");
    const rights = latest.unresolved?.length ? crmLabel("unknown") : crmRights(now, "effective_requires_approval");
    const current = richCell(rights, s.current_revision);
    current.append(evidenceList([...new Set(now.flatMap(x => x.observation_ids || []))]));
    return [richCell(d.asset_ref, [d.deployment_id, d.owner_ref].filter(Boolean).join(" · ")), approved,
      crmRights(before, "effective_requires_approval"), binding, current];
  }));
  const details = crmDetails(copy("Compare both permission previews", "对照两种修复预览"), "crm-alternatives");
  for (const alt of r.plan.alternatives) {
    const global = alt.strategy === "tighten_shared_binding";
    details.append(make("h3", global ? copy("Remove shared writes", "全局收紧共享写权限") :
      copy("Split by approved task", "按批准任务拆分权限")),
      resultTable([copy("Deployment", "部署"), copy("Operation", "操作"), copy("Expected", "应有结果"),
        copy("Before", "变更前"), copy("Projected", "预览结果")], alt.checks, c => [
        c.deployment_id, richCell(crmLabel(c.operation), crmLabel(c.approval)), crmLabel(c.expected), crmLabel(c.before),
        make("span", crmLabel(c.projected), c.projected === c.expected ? "" : "badge risk")
      ]));
  }
  box.append(details);
  return box;
}

function crmDetails(title, className, expanded = false) {
  const details = make("details", undefined, className);
  details.open = expanded;
  details.append(make("summary", title));
  return details;
}

function crmVerification(r) {
  const v = r.verification;
  const s = r.summary;
  const previous = !!r.followup || (r.review.state === "accepted" && !r.close_recommended);
  const box = panel(previous ? copy("Earlier verification", "历史复核") : copy("Verification results", "修复复核结果"));
  box.classList.add("crm-verification", "verify");
  const ratio = item => item.passed + " / " + item.total;
  box.append(make("p", time(v.at) + " · " + copy("Permission revision ", "生效权限版本 ") + (s.observed_revision || "—"), "muted"),
    statCards([[copy("Readbacks passed", "权限回读通过"), ratio(s.readback)],
      [copy("Allowed cases passed", "业务正例通过"), ratio(s.positive)],
      [copy("Denied cases passed", "业务反例通过"), ratio(s.negative)],
      [copy("Pending evidence", "待补证项"), s.readback.pending + s.positive.pending + s.negative.pending]]));
  const readback = crmDetails(copy("Independent readback by deployment", "逐部署独立回读"),
    "crm-readback", s.readback.passed !== s.readback.total);
  readback.append(resultTable([copy("Deployment", "部署"), copy("Expected app release", "期望应用版本"),
    copy("Observed app release", "实际应用版本"), copy("Verification", "核对结果"), copy("Evidence", "证据")],
    v.readback, d => [d.deployment_id, d.expected_release, d.observed_release || "—",
      richCell(status(d.state), crmLabel(d.reason_code)), evidenceList(d.observation_refs)]));
  const checks = crmDetails(copy("Business checks", "业务正反用例") + " · " + r.checks.length,
    "crm-checks", s.positive.passed !== s.positive.total || s.negative.passed !== s.negative.total);
  const ordered = [...r.checks].sort((a, b) => Number(a.state === "passed") - Number(b.state === "passed"));
  checks.append(filterResults(ordered, [copy("Deployment / action", "部署 / 操作"), copy("Approval / expected", "审批 / 期望"),
    copy("Tool / CRM outcome", "工具 / CRM 结果"), copy("Verification", "核对结果"), copy("Evidence", "证据")], c => [
    richCell(c.deployment_id, crmLabel(c.operation)), richCell(crmLabel(c.approval), crmLabel(c.expected)),
    richCell(crmLabel(c.tool_decision), crmLabel(c.business_state)), richCell(status(c.state), crmLabel(c.reason_code)),
    evidenceList([c.correlation_id, ...(c.observation_refs || [])])
  ], {
    options: [["allow",copy("Positive cases", "正例")],["deny",copy("Negative cases", "反例")],
      ...["failed","needs_evidence","passed"].map(key => [key, crmLabel(key)])],
    group: (c, key) => c.expected === key || c.state === key,
    search: c => [c.deployment_id, c.correlation_id, crmLabel(c.operation), crmLabel(c.approval), ...(c.observation_refs || [])],
    hint: copy("Deployment, operation or evidence", "部署、操作或证据编号")
  }));
  box.append(readback, checks);
  return box;
}

function crmEvidence(r) {
  const box = crmDetails(copy("Review receipt and source evidence", "复核回执与来源证据"), "crm-evidence");
  box.classList.add("panel", "panel-inner", "verify");
  const v = r.verification;
  const review = r.review;
  box.append(make("p", copy("The replay runs locally. This synthetic receipt cannot authenticate a real reviewer.",
    "本机执行复算。合成回执不能证明现场复核人的真实身份。"), "muted"),
    attributes([
      [copy("Case ID", "案件编号"),r.current.case_id], [copy("Plan", "修复预览编号"),r.plan.plan_id],
      [copy("Resource", "资源"),r.plan.template.resource], [copy("Review expires", "复核窗口截止"),time(r.plan.template.review_expires_at)],
      [copy("Change / executor", "变更 / 执行人"),richCell(v.change.change_id, v.change.executor_ref)],
      [copy("Execution time in receipt", "回执中的执行时间"),time(v.change.executed_at)],
      [copy("Readback at", "回读时间"),time(v.readback_at)],
      [copy("Reviewer / review time", "复核人 / 复核时间"),richCell(review.reviewer_ref || "—", time(review.at))],
      [copy("Independent review", "独立复核"),richCell(crmLabel(review.state), crmLabel(review.reason_code))],
      [copy("Receipt record", "回执引用的复核记录"),review.verification_ref || "—"],
      [copy("Recomputed verification", "复算记录"),review.recomputed_ref],
      [copy("Receipt evidence", "回执引用的来源摘要"),review.evidence_ref || "—"],
      [copy("Recomputed evidence", "复算来源摘要"),review.recomputed_evidence_ref]
    ]), resultTable([copy("Source", "来源"), copy("Phase", "阶段"), copy("Collection ended", "采集结束"),
      copy("Available", "获知时间"), copy("Run ID / input digest", "批次编号 / 输入摘要")], r.sources,
      row => [row.source_id, crmLabel(row.phase), time(row.ended_at), time(row.available_at), evidenceList([row.run_id,row.input_digest])]));
  return box;
}
