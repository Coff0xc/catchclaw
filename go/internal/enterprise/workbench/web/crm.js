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
  approval_verified: ["Approval verified","变更批准已核实"],
  approval_missing: ["Approval receipt missing","缺少变更批准记录"],
  approval_authority_missing: ["Approval authority missing","缺少审批权限登记"],
  approval_scope_mismatch: ["Different scope","批准范围不符"],
  approval_not_visible: ["Evidence outside the cutoff","批准材料超出截止时间"],
  approval_stale: ["Current approval status missing","缺少当前批准或授权状态"],
  approval_authority_revoked: ["Approver authority revoked","审批权限已撤销"],
  approval_withdrawn: ["Approval withdrawn","批准已撤回"],
  approval_not_independent: ["Approver is not independent","审批人不独立"],
  approval_source_mismatch: ["Invalid approval source","批准来源无效"],
  approval_not_authorized: ["Grant or policy does not match","授权或策略不符"],
  approval_not_granted: ["No affirmative approval","未明确批准"],
  approval_plan_mismatch: ["Wrong plan or case","批准方案或案件不符"],
  approval_change_mismatch: ["Change or executor mismatch","变更或执行人不符"],
  approval_revision_mismatch: ["Permission revision mismatch","批准的权限版本不符"],
  approval_binding_mismatch: ["Deployment or binding mismatch","批准的部署或绑定不符"],
  approval_not_before_execution: ["Prior approval unproven","无法证明事前已获批准"],
  approval_window_invalid: ["Approval or grant outside valid period","批准或授权不在有效期内"],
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
      ["recurrence",copy("Risk returns","风险复发")],
      ["missing-approval",copy("Missing approval","缺少变更批准")],
      ["wrong-plan",copy("Different approved plan","错批其他方案")],
      ["revoked-authority",copy("Authority revoked","审批权限撤销")],
      ["self-approval",copy("Executor self-approval","执行人自批")],
      ["late-approval",copy("Approval after execution","事后补批")],
      ["withdrawn-approval",copy("Approval withdrawn","批准已撤回")]
    ]);
  const r = data.report;
  if (!r) return wrap;
  if (id && id !== r.current.case_id) {
    wrap.append(make("p", copy("The selected case is absent from this input.", "当前材料不含所选案件。"), "notice"));
    return wrap;
  }
  wrap.append(crmOutcome(r), crmPermissions(r));
  if (permitted("operate") && !data.scenario && !data.template_unavailable) wrap.append(draftPanel(data.revision));
  wrap.append(crmPolicy(data.crm_policy), crmVerification(r), crmEvidence(r));
  return wrap;
}

// A verified historical round must never replace the current recommendation.
function crmOutcome(r) {
  const prior = !!r.followup;
  const supported = r.close_recommended && r.approval?.state === "accepted";
  const decision = !supported && r.decision === "ready_to_close" ? "needs_evidence" : r.decision;
  const headline = supported ? copy("Closure supported in this exercise", "本次演练支持关单") :
    r.decision === "reopened" ? copy("Risk returned · keep the case open", "原案重开，暂不可关单") :
    copy("Keep the case open", "暂不可关单");
  const box = panel(headline);
  box.classList.add("crm-outcome", "lifecycle");
  box.dataset.decision = decision;
  const bar = make("div", undefined, "panel-title");
  bar.append(box.querySelector("h2"), status(decision));
  const action = decision !== r.decision ? copy("Confirm independent pre-change approval before considering closure.",
    "请先核对事前独立批准记录，暂缓关单。") : copy(r.action_en, r.action_zh);
  box.append(bar, make("p", action), crmApproval(r));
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

function crmApproval(r) {
  // Older saved reports may have no change approval at all. Never infer one
  // from a successful readback, an executor receipt or a business probe.
  const gate = r.approval || {state:"pending", reason_code:"approval_missing"};
  const title = r.followup ? copy("Approval for the earlier plan", "上轮方案的变更批准") :
    copy("Pre-change approval", "事前变更批准");
  const details = crmDetails(title + " · ", "crm-approval");
  details.dataset.state = gate.state;
  const tone = gate.state === "accepted" ? "ok" : gate.state === "blocked" ? "risk" : "pending";
  details.querySelector("summary").append(make("span", crmLabel(gate.reason_code), "badge " + tone));
  details.append(make("p", copy("This local exercise checks synthetic records. It cannot authenticate a real approver or grant approval. Each business operation is checked separately below.",
    "本机仅核对合成记录，无法验证真实审批人身份，也不会签发批准。业务操作的逐笔审批在下方另行核对。"), "muted"));
  const c = gate.receipt, a = gate.authority;
  if (!c || !a) return details;
  details.append(attributes([
    [copy("Decision source", "批准记录来源"),richCell(c.source_id,c.authority_ref)],
    [copy("Approval reference", "批准记录编号"),c.approval_ref || "—"],
    [copy("Approver", "审批人"),c.approver_ref || "—"],
    [copy("Executor named in approval", "批准记录中的执行人"),c.executor_ref || "—"],
    [copy("Executor on receipt", "执行回执中的执行人"),r.verification.change.executor_ref],
    [copy("Independent reviewer", "独立复核人"),r.review.reviewer_ref || "—"],
    [copy("Approved at", "批准时间"),time(c.approved_at)],
    [copy("Approval record available", "批准记录获知时间"),time(c.available_at)],
    [copy("Executed per receipt", "回执中的执行时间"),time(r.verification.change.executed_at)],
    [copy("Approval expires", "批准到期"),time(c.expires_at)],
    ...(c.withdrawn_at ? [[copy("Approval withdrawn", "批准撤回时间"),time(c.withdrawn_at)]] : []),
    [copy("Approval status observed", "批准状态核对时间"),time(c.observed_at)],
    [copy("Authority registry", "授权登记来源"),richCell(a.source_id,a.authority_ref)],
    [copy("Authorized approver", "获授权审批人"),richCell(a.approver_ref,a.review_role)],
    [copy("Grant / revision on approval", "批准引用的授权 / 策略版本"),richCell(c.grant_ref,c.policy_revision)],
    [copy("Grant / revision on registry", "登记的授权 / 策略版本"),richCell(a.grant_ref,a.revision)],
    [copy("Authority observed", "授权核对时间"),time(a.observed_at)],
    [copy("Authority expires", "权限到期"),time(a.valid_until)],
    ...(a.revoked_at ? [[copy("Authority revoked", "审批权限撤销时间"),time(a.revoked_at)]] : []),
    [copy("Approved change", "批准的变更"),richCell(c.change_id,[c.previous_revision,c.effective_revision].join(" → "))],
    [copy("Executed change", "回执中的变更"),richCell(r.verification.change.change_id,r.verification.change.effective_revision)],
    [copy("Approved plan", "批准的方案"),c.plan_ref || "—"],
    [copy("Recomputed plan", "重新计算的方案"),r.plan.plan_id]
  ]));
  if (c.bindings?.length) {
    details.append(resultTable([copy("Deployment", "部署"), copy("App release", "应用版本"),
      copy("Previous binding", "原绑定"), copy("Approved binding", "批准的绑定")],
      c.bindings, b => [b.deployment_id,b.release,b.from,b.to]));
  }
  return details;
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

// Reuse only the Go projection. These hypotheses never change the case.
function crmPolicy(policy) {
  const box = panel(copy("Which requests could go through?", "哪些请求可能被放行？"));
  box.classList.add("crm-policy", "verify");
  if (!policy) {
    box.append(make("p", copy("Policy comparison unavailable. Check both source snapshots.",
      "暂时无法比对授权，请核对两份源快照。"), "notice"));
    return box;
  }
  const labels = {
    approved:["Approved","有审批"], unapproved:["Not approved","未获审批"], missing:["Evidence missing","审批缺证"],
    grant_absent:["No grant","无授权"], unconditional_grant:["No approval needed","无需审批"],
    approval_satisfied:["Approval matched","审批符合要求"], approval_required:["Approval needed","需审批"],
    approval_context_unknown:["Approval unknown","审批状态未知"], policy_snapshot_unknown:["Snapshot incomplete","策略快照不完整"],
    source_manifest_unconfirmed:["Source unverified","来源未确认"], deployment_not_current:["No current deployment","当前部署缺失"], deployment_not_confirmed:["Unverified deployment","部署未核实"],
    deployment_grants_unknown:["Grants unverified","授权未核实"], authorization_condition_unknown:["Condition missing","授权条件缺失"],
    policy_unavailable:["Decision unavailable","暂时无法判定"], ambiguous_grant:["Ambiguous grant","授权冲突"],
    action_unknown:["Unknown action","动作未知"], subject_unknown:["Unknown identity","身份未知"]
  };
  const explain = key => Object.hasOwn(labels,key) ? copy(...labels[key]) : crmLabel(key);
  const view = (row, actual) => {
    const result = actual ? row.effective : row.approved;
    const tone = result.decision === "unknown" ? " pending" :
      actual && row.approved.decision !== "unknown" && result.decision !== row.approved.decision ? " risk" : "";
    return richCell(make("span", crmLabel(result.decision), "badge"+tone), explain(result.reason));
  };
  box.append(make("p",copy("Each action is checked with approval, without approval and with missing evidence. The rows model permissions. Actual calls and changes need their own receipts.",
    "每个动作分别核对有审批、未获审批和审批缺证三种情况。表中展示权限推演，实际调用和业务变更另须回执。"),"muted"));
  const steps = [["baseline",policy.baseline],["verification",policy.readback],["followup",policy.followup]].filter(([,m])=>m);
  const choose = selectFilter(copy("Checkpoint","核对时点"),steps.map(([phase,m])=>[phase,crmLabel(phase)+" · "+time(m.at)]));
  choose.field.value=steps.at(-1)[0];
  const body=make("div",undefined,"verify");
  const summary=make("p","","muted");
  summary.setAttribute("role","status");
  const label = r => [r.source_id,r.run_id,r.source_revision].filter(Boolean).join(" / ") || strings[lang].notRecorded;
  function refresh() {
    const phase=choose.field.value;
    const current=steps.find(([name])=>name===phase)[1];
    const s=current.summary;
    body.dataset.phase=phase;
    body.replaceChildren(statCards([[copy("Requests","请求组合"),s.total],[copy("Allowed","有效允许"),s.allowed],
      [copy("Denied","有效拒绝"),s.denied],[copy("Unknown","有效权限未知"),s.unknown]]));
    summary.textContent=copy("Excess permissions by action · ","多余权限动作数 · ")+s.excessive+
      copy("  /  Required actions blocked · ","  /  必要动作受阻数 · ")+s.required_missing;
    const refs=crmDetails(copy("Policy versions and evidence","策略版本与核对证据"),"crm-policy-sources");
    refs.append(attributes([[copy("Task policy","任务授权"),label(current.approved)],[copy("Running policy","生效策略"),label(current.effective)]]));
    if (current.unresolved?.length) {
      body.append(make("p",copy("Unresolved evidence. Totals cover the identifiable actions only.","仍有缺证。统计仅覆盖可识别的动作。"),"notice"));
      refs.append(resultTable([copy("Deployment","部署"),copy("Reason","原因"),strings[lang].citations],
        current.unresolved,g=>[g.deployment_ref,explain(g.reason_code),g.observation_id]));
    }
    const rows=filterResults(current.rows || [],[copy("Agent / deployment","Agent / 部署"),copy("Resource / action","资源 / 动作"),
      copy("Approval","审批情境"),copy("Task policy","任务授权"),copy("Running policy","生效策略"),strings[lang].citations],
      r=>[richCell(r.asset_id,r.deployment_id),richCell(r.resource,crmLabel(r.operation)),explain(r.context),view(r,false),view(r,true),evidenceList(r.observation_ids)],{
        options:[["excess",copy("Excess permission","超出任务授权")],["blocked",copy("Required action blocked","必要动作受阻")],
          ["unknown",copy("Missing evidence","缺少证据")],["allow",crmLabel("allow")],["deny",crmLabel("deny")]],
        group:(r,k)=>{
          const a=r.approved.decision, e=r.effective.decision;
          if(k==="excess") return a==="deny" && e==="allow";
          if(k==="blocked") return a==="allow" && e==="deny";
          if(k==="unknown") return a==="unknown" || e==="unknown";
          return e===k;
        },
        search:r=>[r.asset_id,r.deployment_id,r.deployment_key,r.resource,r.operation,crmLabel(r.operation),explain(r.context),
          r.approved.reason,r.effective.reason,explain(r.approved.reason),explain(r.effective.reason),...r.observation_ids],
        hint:copy("Agent, resource or evidence ID","Agent、资源或证据编号")
      });
    rows.classList.add("crm-policy-rows");
    body.append(refs,rows);
  }
  choose.field.onchange=refresh;
  refresh();
  box.append(choose.wrap,summary,body);
  return box;
}

function crmVerification(r) {
  const v = r.verification;
  const s = r.summary;
  const previous = !!r.followup;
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

// The inputs are built-in examples. A preference is never sent to a model,
// ticket repository, approval endpoint or live CRM system.
function draftText(key) {
  const words={
    partial_fix:["Partial repair","部分修复"],recovery:["Successful repair","完整修复"],version_mismatch:["Revision mismatch","版本不符"],
    supported_split:["Separate by task","按任务拆分"],no_change:["No change required","无需变更"],
    missing_citation:["Citation missing","引用不全"],foreign_citation:["Citation from another case","引用属于其他案件"],
    stale_revision:["Old revision","旧修订"],expired_template:["Expired template","模板过期"],
    unapproved_template:["Unapproved template","模板未批准"],scope_mismatch:["Different scope","范围不符"],
    absent_suggestion:["No candidate","没有候选建议"],protected_target:["Protected deployment","受保护部署"],
    missing_readback:["Readback missing","缺少回读"],unneeded_change:["Unnecessary change","多余变更"],
    eligible:["Evidence matched","依据匹配"],revision_changed:["Revision changed","修订已变更"],
    template_expired:["Template expired","模板已过期"],template_unapproved:["Template lacks approval","模板未经批准"],
    template_scope_mismatch:["Template outside scope","模板超出范围"],suggestion_absent:["Candidate unavailable","候选建议不可用"],
    action_not_permitted:["Action outside approved limits","动作超出批准范围"],
    replan_required:["Plan must be recalculated","需重算计划"],needs_evidence:["Request evidence","请补证"],
    split_by_task:["Split access by task","按任务拆分权限"],replan:["Rebuild plan","重新制定计划"],
    approved:["Approved","已批准"],unapproved:["Unapproved","未批准"],expired:["Expired","已过期"],
    plan:["Plan","计划"],check:["Independent check","独立核对"],observation:["Observation","观测"],
    revision:["Revision","修订"],template:["Template","模板"],readback:["Readback","回读"],
    baseline:["Rule","规则建议"],suggestion:["Candidate","候选建议"],dismiss:["Dismiss","忽略"]
  };
  return Object.hasOwn(words,key)?copy(...words[key]):strings[lang].notRecorded;
}

function draftExample(row,matching,hidden) {
  const view=make("section",undefined,"draft-example");
  view.dataset.row=row.row_id;
  const state=make("div",undefined,"actions");
  state.append(make("strong",draftText(row.scenario)),
    make("span",matching?copy("Matches the loaded input","与当前输入一致"):copy("Separate frozen example","独立冻结样例"),"muted"));
  const reason=make("p",(row.fallback?copy("Use the rule · ","回到规则建议 · "):"")+draftText(row.reason_code),row.fallback?"notice":"");
  reason.dataset.fallback=String(row.fallback);
  view.append(state,reason);
  const comparison=make("div",undefined,"draft-comparison");
  if (hidden) comparison.classList.add("dismissed");
  for (const [label,action,correct] of [
    [draftText("baseline"),row.baseline,row.baseline_correct],
    ...(hidden?[]:[[draftText("suggestion"),row.suggestion,row.suggestion_correct]]),
    [copy("Frozen expectation","冻结的预期结果"),row.expected,null]
  ]) {
    const cell=make("article");
    cell.append(make("small",label),make("strong",action?draftText(action.kind):copy("Unavailable","不可用")));
    if (action?.deployments?.length) cell.append(make("span",action.deployments.join(" · ")));
    if (typeof correct==="boolean") {
      const matches=action?.kind===row.expected.kind && JSON.stringify(action?.deployments)===JSON.stringify(row.expected.deployments);
      const rejected=matches ? copy("Same action · evidence check failed","动作相同，依据未通过核对") :
        copy("Did not pass all checks","未通过全部核对");
      cell.append(make("small",correct ? copy("Matches expectation","符合预期") : rejected));
    }
    comparison.append(cell);
  }
  view.append(comparison);
  if (row.missing?.length) view.append(make("p",copy("Missing · ","待补 · ")+row.missing.map(draftText).join(" · "),"draft-missing"));
  const refs=make("details",undefined,"draft-evidence");
  refs.append(make("summary",copy("Check references and template","核对引用和模板")));
  const facts=[
    [copy("Template status","模板状态"),draftText(row.template_state)],
    [copy("Expires","到期"),time(row.template_expires_at)],
    [copy("Expected / observed revision","预期修订 / 实际修订"),(row.expected_revision||"—")+" / "+(row.effective_revision||"—")],
    [copy("Input digest","输入摘要"),row.source_digest],[draftText("plan"),row.plan_ref],[draftText("check"),row.check_ref],
    [draftText("template"),row.template_ref]
  ];
  for (const cite of row.citations||[]) {
    const status=cite.matched?copy("matched","匹配"):copy("unmatched","不符");
    facts.push([draftText(cite.kind)+" · "+status,cite.ref]);
  }
  refs.append(attributes(facts.map(([label,value])=>[label,value||"—"])));
  view.append(refs);
  return view;
}

function draftPanel(inputRevision) {
  const section=panel(copy("Compare repair drafts","修复建议对照"));
  section.classList.add("crm-drafts");
  const intro=make("p",copy("Compare the rule and a synthetic candidate with a frozen answer. No model is called. Your choice records a preference only.",
    "把规则和合成候选与冻结的预期结果逐项核对。全程不调用模型。个人选择只用于复核。"),"muted");
  const note=make("p","","draft-note");
  note.setAttribute("role","status");
  const content=make("div",undefined,"draft-content");
  const path="/api/analysis/crm/drafts";
  const launch=button(copy("Compare examples","对照样例"),()=>load());
  launch.dataset.action="compare-drafts";
  section.append(intro,launch,note,content);
  let selected, pending=false;
  async function load(body) {
    if (pending) return;
    pending=true;
    launch.disabled=true;
    const generation=accessGeneration;
    note.textContent=copy("Rechecking the frozen inputs…","正在复核冻结材料…");
    try {
      const v=body?await submit(path,JSON.stringify(body)):await fetchJSON(path);
      requireCurrentAccess(generation);
      if (!section.isConnected) return;
      if (v.input_revision!==inputRevision) throw new Error("revision");
      renderDrafts(v);
      note.textContent=body ? copy("Preference recorded. Approvals and case status are unchanged.","已记录偏好，批准和案件状态保持不变。") :
        copy("Frozen checks · ","固定核对项 · ")+v.report.score.total;
      launch.textContent=copy("Recalculate","重新对照");
      if (body) focusOutcome(note);
    } catch {
      if (section.isConnected && generation===accessGeneration) {
        content.replaceChildren();
        note.textContent=copy("Load the built-in CRM sample again to check the latest comparison and your history.",
          "请重新载入内置 CRM 样例，核对最新结果和个人记录。");
      }
    } finally {pending=false;launch.disabled=false;}
  }
  function renderDrafts(v) {
    const report=v.report,s=report.score;
    const stats=statCards([[copy("Paired","可配对"),s.paired+" / "+s.total],
      [copy("Rule matches","规则符合预期"),s.baseline_paired_correct+" / "+s.paired],
      [copy("Candidates that passed","候选通过核对"),s.suggestion_correct+" / "+s.paired],
      [copy("Returned to rule","回到规则建议"),s.fallback+" / "+s.total]]);
    const options=report.rows.map(r=>[r.row_id,draftText(r.row_id)]);
    const picker=selectFilter(copy("Example","选择样例"),options);
    const example=make("div");
    function redraw(show=false) {
      const row=report.rows.find(r=>r.row_id===picker.field.value);
      selected=row.row_id;
      const actions=make("div",undefined,"actions");
      const last=v.history.find(item=>item.report_id===report.report_id && item.row_id===row.row_id);
      const hidden=last?.choice==="dismiss" && !show;
      if (hidden) {
        const reveal=button(copy("Show candidate again","再次查看候选"),()=>{redraw(true);picker.field.focus()});
        reveal.dataset.revealDraft="true";
        actions.append(reveal);
      }
      for (const choice of hidden?["baseline"]:["baseline","suggestion","dismiss"]) {
        if (choice==="suggestion" && (row.fallback||!row.suggestion)) continue;
        const label=choice==="dismiss"?draftText(choice):copy("Prefer "+draftText(choice).toLowerCase(),"倾向"+draftText(choice));
        const action=button(label,()=>load({revision:v.revision,report_id:report.report_id,row_id:row.row_id,choice}));
        action.dataset.draftChoice=choice;
        actions.append(action);
      }
      example.replaceChildren(draftExample(row,row.source_digest===v.source_digest,hidden),actions);
      if (last) example.append(make("small",copy("Last preference · ","上次选择 · ")+draftText(last.choice),"muted"));
    }
    picker.field.addEventListener("change",()=>redraw());
    const first=report.rows.find(r=>r.row_id===selected)||report.rows.find(r=>r.source_digest===v.source_digest)||report.rows[0];
    picker.field.value=first.row_id;
    redraw();
    const history=make("details",undefined,"draft-history");
    history.append(make("summary",copy("My review history","我的复核记录")+" · "+v.history.length));
    for (const item of v.history) {
      const line=make("div");
      line.append(make("strong",draftText(item.row_id)+" · "+draftText(item.choice)),make("small",time(item.at)),
        evidenceList([item.report_id,item.basis_ref,item.receipt_id]));
      history.append(line);
    }
    content.replaceChildren(stats,make("small",copy("Scored against independent expectations at ","按冻结时点的独立预期核对 · ")+time(report.at),"muted"),
      picker.wrap,example,history);
  }
  return section;
}
