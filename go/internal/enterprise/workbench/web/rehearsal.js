"use strict";

reportViews.set("rehearsal",{title:()=>copy("Recovery drill","恢复演练"),show:rehearsalPage,decision:code=>rehearsalWord(code.replace(/^drill_/,""))});

const rehearsalLabels={
  "passed":["Passed in simulation","演练通过"],
  "pending":["Needs evidence","待核对"],
  "blocked":["Stopped by a constraint","约束未满足"],
  "compensated":["Previous access restored","已恢复原权限"],
  "failed":["Check failed","检查失败"],
  "applied":["Applied in simulation","模拟生效"],
  "not_started":["Not started","未开始"],
  "recovered":["Verified recovery","已核实恢复"],
  "paused":["During pause","暂停期间"],
  "restored":["After resume","恢复后"],
  "approval":["Approval","审批"],
  "lease":["Short-lived grant","短时许可"],
  "preflight":["Readback before change","变更前回读"],
  "submission":["Submission","提交"],
  "receipt":["Receipt","接收回执"],
  "verification":["Independent review","独立复核"],
  "pause":["Pause","暂停"],
  "probe":["Business check","业务检查"],
  "resume":["Resume","恢复"],
  "assessment":["Assessment","演练结论"],
  "status":["Status query","查询状态"],
  "duplicate":["Repeat delivery","重复投递"],
  "session":["Session","会话"],
  "compensation":["Compensation","补偿"],
  "readback":["Readback","回读"],
  "accepted":["Accepted","已接受"],
  "verified":["Verified","已核实"],
  "sent":["Sent","已提交"],
  "recorded":["Recorded","已记录"],
  "missing":["Missing","缺失"],
  "confirmed":["Confirmed","已确认"],
  "deduplicated":["Deduplicated","已去重"],
  "stopped":["Stopped","已停止"],
  "partial":["Partly applied","部分生效"],
  "approval_verified":["Approval verified","已核实审批"],
  "apply_authorized":["Execution authorized","已有执行许可"],
  "targets_and_revision_match":["Targets and revision match","目标和版本匹配"],
  "contract_received":["Request received","已受理请求"],
  "receiver_record":["Receipt recorded","接收方已记录"],
  "pause_requested":["Pause requested","已申请暂停"],
  "paused_probes_passed":["Checks passed during pause","暂停期间的检查通过"],
  "resume_requested":["Resume requested","已申请恢复"],
  "restored_probes_passed":["Checks passed after resume","恢复后的检查通过"],
  "recovery_verified":["Independent recovery check passed","独立恢复检查通过"],
  "receipt_lost":["Missing receipt","回执丢失"],
  "prior_operation_found":["Existing operation found","找到原操作"],
  "same_receipt":["Original receipt returned","已返回同一回执"],
  "sender_exited":["Sender exited","发送方已退出"],
  "idempotency_conflict":["Changed request under the same key","同一幂等键的请求已变化"],
  "status_required":["Query the previous status","需要查询原状态"],
  "status_unknown":["Result unknown","执行结果未知"],
  "preflight_revision_drift":["Revision changed before submission","提交前版本变化"],
  "apply_lease_invalid":["Execution grant expired","执行许可已失效"],
  "apply_grant_revoked":["Execution grant revoked","执行许可已撤销"],
  "targets_mismatch":["Different targets","变更目标不符"],
  "compensation_authorized":["Compensation authorized","补偿许可已核实"],
  "partial_change_reversed":["Partial change reversed","已撤销部分变更"],
  "previous_bindings_restored":["Original access restored","已恢复原权限"],
  "compensation_revision_drift":["Version changed before compensation","补偿前版本已变化"],
  "partial_change_stopped":["Stopped after partial application","部分生效后停止"],
  "pause_observed":["Pause verified","已观测到暂停"],
  "resume_grant_missing":["Resume permission missing","缺少恢复许可"],
  "resume_not_independent":["Self-approved resume","自行批准恢复"],
  "paused_probe_failed":["Business check failed during pause","暂停时业务检查失败"],
  "paused_probes_incomplete":["Incomplete pause checks","暂停检查不完整"],
  "restored_probes_missing":["No check after resume","恢复后未检查"],
  "restored_probe_failed":["Business failed after resume","恢复后业务异常"],
  "approval_not_independent":["Self-approved change","自行批准变更"],
  "approval_missing":["No change approval","缺少变更审批"],
  "verification_incomplete":["Incomplete verification","核实不完整"],
  "crm_evidence_required":["Incomplete CRM evidence","CRM 证据不足"],
  "crm_review_superseded":["New evidence after CRM review","CRM 复核后出现新证据"],
  "approval_plan_mismatch":["Approval covers a different plan","批准的是另一份计划"],
  "approval_not_before_execution":["Late approval","审批迟到"],
  "verification_failed":["Verification failed","复核失败"],
  "crm_verification_failed":["Business regression in CRM","CRM 正常业务受阻"],
  "handoff_confirmed":["Receipt confirmed","交接已确认"]
};

function rehearsalWord(code) {
  return Object.hasOwn(rehearsalLabels,code) ? copy(...rehearsalLabels[code]) : crmLabel(code);
}

function drillBadge(state) {
  const tone=["recovered","passed","applied"].includes(state) ? "ok" :
    ["failed","blocked"].includes(state) ? "risk" : "pending";
  return make("span",rehearsalWord(state),"badge "+tone);
}

function rehearsalDelivery(r) {
  const h=r.handoff;
  const section=panel(copy("Approved handoff","获批变更与交接"));
  section.classList.add("stack");
  const header=make("div",undefined,"actions");
  header.append(drillBadge(h.state),make("strong",h.previous_revision+" → "+h.effective_revision),
    make("span",copy("Permission revisions · ","权限版本 · ")+r.owner_ref,"muted"));
  const targets=h.targets || [];
  const applied=new Set((h.applied_targets || []).map(a=>a.deployment_id));
  section.append(header,make("p",copy(r.summary_en,r.summary_zh)),
    resultTable([copy("Deployment / release","部署与应用版本"),copy("Previous access","原有权限"),copy("Target access","目标权限"),
      copy("Receipt confirmed","回执确认")],targets,t=>[richCell(t.deployment_id,t.release),t.from,t.to,
      applied.has(t.deployment_id) ? copy("Yes","已确认") : copy("Unconfirmed","未确认")]));
  if (h.compensation_ref || h.compensations) {
    const feedback=h.compensation_verified ?
      copy("Original access restored and independently checked. Reassess the original risk.",
        "已独立核对原权限恢复情况。需重新评估原有风险。") :
      copy("Compensation not verified.","补偿尚未独立核实。");
    section.append(make("p",[feedback,h.compensation_revision].filter(Boolean).join(" · "),"notice"));
  }
  const more=make("details",undefined,"refs");
  more.append(make("summary",copy("Approval, receiver and original review","事前批准、接收方与原复核")),attributes([
    [copy("Prior CRM assessment","原 CRM 结论"),crmLabel(r.crm_decision)],
    [copy("Case","案件"),r.case_id],[copy("Plan","计划"),r.plan_ref],[copy("Approval","审批"),r.approval_ref],
    [copy("Verification","复核"),r.verification_ref],[copy("Request","请求"),h.request_ref],
    [copy("Execution","执行许可"),h.execution_ref],[copy("Receipt","接收回执"),h.receipt_ref],
    [copy("Idempotency key","幂等键"),h.idempotency_key],[copy("Duplicate deliveries","重复投递"),h.duplicates],
    [copy("Compensation","补偿"),h.compensation_ref]
  ].map(([label,value])=>[label,value!==0 && !value ? "—" : value])));
  section.append(more);
  return section;
}

function rehearsalChecks(d) {
  const section=panel(copy("Pause and restore one action","暂停并恢复一项操作"));
  section.classList.add("stack");
  const line=make("div",undefined,"actions");
  line.append(drillBadge(d.state),make("strong",[d.deployment_id,d.resource,d.operation && crmLabel(d.operation),d.revision].filter(Boolean).join(" · ")));
  section.append(line);
  if (d.state==="not_started") return section;
  section.append(make("p",copy(
    "Recovery time runs from the pause to the independent check after resume. Only the operations listed below were tested.",
    "从暂停开始计时，直到恢复后的独立观测通过。影响范围只按下列已核对的操作判断。"),"muted"),
    attributes([[copy("Pause","暂停"),d.paused_at ? shortUTC(d.paused_at) : "—"],[copy("Pause grant","暂停许可"),d.pause_approval_ref || "—"],
      [copy("Resume","恢复请求"),d.resume_at ? shortUTC(d.resume_at) : "—"],[copy("Resume grant","恢复许可"),d.resume_approval_ref || "—"],
      [copy("Recovery verified","核实恢复"),d.restored_at ? shortUTC(d.restored_at) : "—"]]));
  const rows=d.probes || [];
  if (rows.length) {
    const side=rows.filter(x=>x.operation==="read");
    const yes=side.filter(x=>x.state==="passed" && x.business_state==="completed_read");
    section.append(make("strong",copy("Unaffected read checks","读取未受影响的检查")+" · "+yes.length+" / "+side.length),
      filterResults(rows,[copy("Stage / target","阶段与目标"),copy("Action / approval","操作与审批"),copy("Expected / received","预期与实际"),
        copy("Tool / business","工具与业务"),copy("Result","结果")],
        row=>[richCell(rehearsalWord(row.phase),row.deployment_id),richCell(crmLabel(row.operation),crmLabel(row.approval)),
          richCell(crmLabel(row.expected),crmLabel(row.observed)),richCell(crmLabel(row.tool_decision),crmLabel(row.business_state)),
          richCell(drillBadge(row.state),evidenceList(row.evidence_ref ? [row.evidence_ref] : []))],
        {options:["paused","restored","failed","pending"].map(k=>[k,rehearsalWord(k)]),
          group:(row,k)=>row.phase===k || row.state===k,
          search:row=>[row.deployment_id,row.operation,crmLabel(row.operation),crmLabel(row.approval),row.evidence_ref,crmLabel(row.business_state)],
          hint:copy("Deployment, action or result","部署、操作或结果")}));
  }
  return section;
}

function rehearsalPage(data) {
  const wrap=analysisHeader(data,reportViews.get("rehearsal").title(),
    copy("Follow a permission change through retries and recovery. This local exercise never changes a system or closes a case.",
      "跟踪权限变更的重试、暂停和恢复。仅做本机演练，无法修改外部系统或关闭案件。"),
    copy("Simulate a missing receipt, protect unrelated reads, and verify one restoration independently.",
      "模拟接收回执丢失，检查其他读取是否受影响，再核实一次恢复。"),[
    ["default",copy("Full exercise","完整演练")],
    ["recovered",copy("Verified recovery","核实恢复")],
    ["lost-receipt",copy("Receipt lost","回执丢失")],
    ["duplicate",copy("Duplicate delivery","重复投递")],
    ["restart",copy("Sender restart","发送方重启")],
    ["conflict",copy("Conflicting retry","重投内容冲突")],
    ["interrupted",copy("Interrupted after sending","发送后中断")],
    ["unknown",copy("Unknown receiver state","接收状态不明")],
    ["drift",copy("Version drift","变更前版本漂移")],
    ["expired",copy("Expired grant","许可过期")],
    ["revoked",copy("Grant revoked","许可被撤销")],
    ["out-of-scope",copy("Wrong scope","目标越界")],
    ["compensate",copy("Verified compensation","补偿后回读")],
    ["compensation-drift",copy("Drift before compensation","补偿前漂移")],
    ["partial",copy("Partly applied","部分生效")],
    ["paused",copy("Pause only","只核对暂停")],
    ["no-resume",copy("No resume grant","缺少恢复许可")],
    ["self-resume",copy("Self-approved resume","自行批准恢复")],
    ["collateral",copy("Other work blocked","影响其他业务")],
    ["leak",copy("Update still possible","暂停期间仍能更新")],
    ["missing-probe",copy("Incomplete pause checks","缺少暂停检查")],
    ["unverified-resume",copy("Resume unchecked","恢复后未检查")],
    ["no-effect",copy("No business effect","恢复后业务未提交")],
    ["self-approval",copy("Self-approved change","自行批准变更")],
    ["missing-approval",copy("Missing change approval","缺少事前审批")],
    ["missing-evidence",copy("Incomplete CRM evidence","CRM 证据不全")],
    ["recurrence",copy("Risk recurred","风险复发")],
    ["wrong-plan",copy("Different plan","计划不符")],
    ["late-approval",copy("Late approval","审批迟到")],
    ["business-regression",copy("Business regression","正常业务受阻")]
    ]);
  const r=data.report;
  if (!r) return wrap;
  const h=r.handoff,d=r.drill;
  const overview=panel(copy("Exercise result","演练结果"));
  overview.classList.add("stack");
  overview.dataset.drill=[r.decision,h.state,d.state].join("/");
  overview.dataset.reason=r.reason_code;
  const line=make("div",undefined,"actions");
  line.append(drillBadge(r.decision),make("strong",rehearsalWord(r.reason_code)));
  overview.append(line,make("p",copy(r.action_en,r.action_zh)));
  const stats=statCards([[copy("Submissions","提交次数"),h.submissions],[copy("Status queries","状态查询"),h.status_queries],
    [copy("Business checks","业务检查"),d.probes?.length || 0],[copy("Simulated recovery","模拟恢复用时"),d.recovery_ms==null ? "—" : d.recovery_ms+" ms"]]);
  const timeline=panel(copy("Record of operations","逐步记录"));
  timeline.classList.add("stack");
  timeline.append(resultTable([copy("Time","时间"),copy("Action","操作"),copy("Result","结果"),copy("Basis","依据")],
    r.events,e=>[shortUTC(e.at),rehearsalWord(e.kind),richCell(rehearsalWord(e.state),rehearsalWord(e.reason_code)),evidenceList(e.evidence_ref ? [e.evidence_ref] : [])]));
  wrap.append(overview,stats,rehearsalDelivery(r),rehearsalChecks(d),timeline);
  return wrap;
}
