"use strict";

function ticketScenarios() {
  return [
    ["default", copy("One issue, three deployments", "一张工单，三个部署")],
    ["rollback", copy("Rollback after verification", "修复后回退")],
    ["paired", copy("Two cases, shared calls", "两个原案，共享调用")],
    ["late", copy("Late completion notice", "完成通知迟到")],
    ["duplicate", copy("Repeated delivery", "重复通知")],
    ["missing", copy("History page missing", "历史缺页")],
    ["missing-readback", copy("Independent readback missing", "缺少独立回读")],
    ["conflict", copy("Conflicting delivery", "同号通知冲突")],
    ["moved", copy("Issue moved to another project", "工单迁移")],
    ["revoked", copy("Grant revoked", "查阅授权已撤回")],
    ["expired", copy("Grant expired", "查阅授权到期")],
    ["stale-plan", copy("Superseded plan", "旧版计划")]
  ];
}

function ticketBadge(value) {
  const labels = {
    done: copy("Issue marked done", "工单已完成"), in_progress: copy("In progress", "工单处理中"),
    blocked: copy("Outside approved binding", "未通过受权绑定核对"),
    conflict: copy("Conflicting evidence", "证据冲突"), unconfirmed: copy("Status unconfirmed", "工单状态待核"),
    verified: copy("Repair verified", "修复已验证"), affected: copy("Still affected", "仍受影响"),
    pending: copy("Needs evidence", "待补证"), reopened: copy("Reopened", "已重开")
  };
  const tone = ["affected","reopened","conflict"].includes(value) ? "risk" :
    ["pending","unconfirmed","blocked"].includes(value) ? "pending" : value === "verified" ? "ok" : "";
  return make("span", labels[value] || "—", "badge " + tone);
}

function ticketReason(key) {
  const labels = {
    history_and_readback_match: copy("History and readback agree", "历史与独立回读一致"),
    delivery_conflict: copy("Different facts for one event", "同一通知包含不同事实"),
    history_conflict: copy("Inconsistent transitions", "状态变化互相矛盾"),
    readback_conflict: copy("Readback differs from history", "回读与状态历史冲突"),
    history_incomplete: copy("Status history incomplete", "状态历史不完整"),
    history_outside_grant: copy("History outside the approved window", "历史不在授权时段内"),
    delivery_missing: copy("Latest notification missing", "缺少最新通知"),
    readback_missing: copy("Independent readback missing", "缺少独立回读"),
    readback_stale: copy("Observation window mismatch", "回读时段不匹配"),
    source_reused: copy("Evidence reused", "引用重复使用"),
    source_mismatch: copy("Source not authorized", "来源未获授权"),
    workflow_unknown: copy("Status or resolution not mapped", "状态或解决结果无法映射"),
    grant_mismatch: copy("Unexpected grant", "查阅授权不符"),
    grant_revoked: copy("Access revoked", "已撤权"),
    grant_inactive: copy("Grant not active", "查阅授权未生效或已到期"),
    ticket_moved: copy("Site, project or issue changed", "站点、项目或工单已变化"),
    stale_plan: copy("Plan revision mismatch", "计划修订不符"),
    case_missing: copy("No visible matching case", "缺少时点内匹配原案"),
    binding_changed: copy("Deployment or owner changed", "部署或负责人变化"),
    case_after_cutoff: copy("Evidence outside cutoffs", "证据超过截止时点"),
    case_conflict: copy("Case evidence conflict", "原案材料冲突"),
    risk_recurred: copy("Rollback observed", "回退已证实"),
    risk_confirmed: copy("Confirmed risk", "已证实风险"),
    different_round: copy("Earlier round", "原案轮次不符"),
    version_unknown: copy("Unknown version", "版本待查"),
    review_missing: copy("Independent review needed", "待独立复核"),
    different_change: copy("Wrong change or target", "变更或目标不符"),
    independent_review: copy("Readback and business checks passed", "回读与业务检查通过")
  };
  return labels[key] || "—";
}

function ticketRows(report, current) {
  const box = panel(copy("Repair status by deployment", "逐部署复核修复"));
  box.classList.add("ticket-bindings");
  box.append(resultTable([
    copy("Deployment / owner","部署与责任人"), copy("Observed / target","实际与预期"),
    copy("Repair review","修复复核"), copy("Next step","下一步")
  ], report.deployments, row => {
    const item = current && row.case_digest ? link(row.deployment_id,"#case/" + row.case_id,"case-link") : row.deployment_id;
    const observed = [row.effective_version,row.effective_revision].filter(Boolean).join(" · ");
    const target = [row.expected_version,row.expected_revision].filter(Boolean).join(" · ");
    const detail = make("details",undefined,"refs");
    detail.append(make("summary",copy("Review basis","复核依据")),
      attributes([[copy("Binding","绑定"),row.binding_id],[copy("Change","变更"),row.change_ref],
        [copy("Plan / case round","计划与原案轮次"),row.round+" / "+(row.current_round || "—")],
        [strings[lang].at,time(row.at)],[strings[lang].known,time(row.known_at)],
        [copy("Verified at","验证时点"),time(row.verified_at)]]),
      evidenceList([row.case_id,row.case_digest].filter(Boolean)));
    return [richCell(item,row.owner_ref),
      richCell(observed || copy("Unconfirmed","未确认"),copy("Target ","预期 ")+target),
      richCell(ticketBadge(row.state),ticketReason(row.reason)),richCell(bilingual(row.next),detail)];
  }));
  return box;
}

function ticketBusiness(report,current) {
  const box = panel(copy("Independent business receipts","独立业务回执"));
  box.classList.add("ticket-effects");
  const totals = report.business;
  if (!totals) {
    box.append(make("p",copy("No matching call evidence for this window. Business impact remains unknown.",
      "当前时段缺少匹配的调用证据，业务影响仍待核实。"),"muted"));
    return box;
  }
  const rows = new Map();
  for (const deployment of report.deployments) {
    for (const row of deployment.calls || []) rows.set(row.operation_ref,row);
  }
  box.append(make("p",copy("Count shared calls once. A confirmed anomaly can still lack a receipt. Completion and delivery alone do not establish a loss.",
    "多案引用同一笔调用只计一次。已确认的异常可能仍缺回执，同时计入待核。仅有完成或传输回执无法认定业务损失。"),"muted"),
    statCards([[copy("Distinct calls","去重调用"),totals.calls],[copy("Completed","业务完成"),totals.effects],
      [copy("Transfers","确认传输"),totals.delivered],[copy("Anomalies / pending","异常与待核"),totals.abnormal+" / "+totals.pending]]),
    resultTable([copy("Call","调用"),copy("Result","业务结果"),copy("Transfer","传输"),copy("Delegation","委托核对")],
      [...rows.values()],row=>[
        current ? link(row.call_id,"#delegation/"+row.finding_id,"case-link") : row.call_id,
        richCell(delegationLabel(row.effect),row.receipt_id),richCell(delegationLabel(row.transfer),row.transfer_id),status(row.decision)
      ]));
  return box;
}

function ticketResult(report,current) {
  const box=make("div",undefined,"page ticket-result");
  const {external:e,summary:s,business:b,binding}=report;
  Object.assign(box.dataset,{scope:current?"workspace":"exercise",state:e.state,
    verified:s.verified,affected:s.affected,pending:s.pending,reopened:s.reopened,
    calls:b?.calls ?? "",effects:b?.effects ?? "",delivered:b?.delivered ?? ""});
  const header=panel(current ? copy("Current workspace","当前工作区") : copy("Isolated example","独立演练"));
  const line=make("div",undefined,"actions");
  line.append(ticketBadge(e.state),make("strong",ticketReason(e.reason)));
  if (binding) line.append(make("small",[binding.site_ref,binding.project_id,binding.issue_id].join(" / ")));
  header.append(line,make("p",bilingual(e.next),"muted"));
  if (binding) {
    const source=make("details",undefined,"refs");
    source.append(make("summary",copy("Ticket timeline and references","工单时序与引用")),
      attributes([[copy("Scope","范围"),[report.tenant_id,report.region,report.environment].join(" / ")],
        [copy("Status effective","工单状态生效"),time(e.effective_at)],
        [copy("Notification received","对应通知送达"),time(e.received_at)],
        [copy("History available","历史获知"),time(e.history_known_at)],
        [copy("Independent readback","独立回读"),time(e.read_at)],
        [copy("Readback available","回读获知"),time(e.known_at)],
        [copy("Status confirmed","工单状态核实"),time(e.confirmed_at)],
        [copy("History pages / changes","历史页数与变更"),e.pages+" / "+e.changes],
        [copy("Distinct notices / repeats","去重通知与重复项"),e.notices+" / "+e.duplicates],
        [strings[lang].at,time(report.at)],[strings[lang].known,time(report.known_at)]]),
      evidenceList([binding.plan_ref,...(e.evidence||[])]));
    header.append(source);
  }
  box.append(header);
  if (s.bindings) box.append(statCards([[copy("Verified repairs","修复已验证"),s.verified],
    [copy("Still affected","仍受影响"),s.affected],[copy("Pending evidence","待补证"),s.pending],
    [copy("Reopened","已重开"),s.reopened]]),ticketRows(report,current),ticketBusiness(report,current));
  return box;
}

function ticketDownload(blob, name) {
  const url=URL.createObjectURL(blob);
  const anchor=link("",url);
  anchor.download=name;
  anchor.click();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}

function queueLabel(state) {
  const labels={
    matched:["All three deployments match the registered originals.","三个部署均与本机登记的原件一致。"],
    changed:["A review or handoff changed. Recheck each deployment before preparing another batch.",
      "复核依据或交接状态已变化，请逐部署核对后再准备下一批。"],
    unregistered:["Registration failed. Check the queue directory and restart the workbench.","发件箱登记失败，请核对目录后重启工作台。"],
    unavailable:["The queue is busy or inconsistent. Check both local stores and retry.","发件箱被占用或记录不一致，请核对两份本机记录后重试。"],
    blocked:["Ticket access or scope is no longer valid.","工单授权或范围已失效。"],
    different_exchange:["The exchange differs from the registered three-deployment exercise.","工单材料与登记的三部署演练不一致。"],
    paused:["Queue paused","发件箱已暂停"],retired:["Exercise retired","交接演练已退出"],
    expired:["Authorization expired","授权过期"],revoked:["Approval revoked","审批已撤销"],
    superseded:["Replaced by a later review","已由后续复核替换"],withdrawn:["Withdrawn","已撤回"],
    different_evidence:["Review originals differ","复核原件不一致"],
    unlinked:["Separate CLI exercise","独立 CLI 演练"],
    ready:["Ready to prepare","可交接"],backlog:["Waiting for a batch","等待分批"],
    hold_plan:["Review the plan and case round","待核对计划和案件轮次"],
    hold_evidence:["Needs evidence","待补证"],hold_ownership:["Check ownership","待核实负责人"],
    pending_approval:["Needs independent approval","待独立审批"],approved:["Approved, awaiting send","已批准，待发送"],
    reserved:["Reserved, no receipt","已预留，未收回执"],
    awaiting_reconciliation:["Receiver recorded it. Reconcile in CLI.","接收器已记录，待 CLI 对账"],
    delivered:["Received in local simulation","本机模拟已接收"],
    owner_accepted:["Owner accepted in local simulation","本机模拟负责人已接受"]
  };
  return copy(...(Object.hasOwn(labels,state)?labels[state]:labels.unavailable));
}

function ticketQueuePanel(raw,revision,ready) {
  const box=panel(copy("Local handoff simulation","本机交接演练"));
  box.classList.add("ticket-queue");
  const intro=make("p",copy("Read the local outbox and receiver together. A receipt confirms local delivery only. Approval, evidence confirmation and repair remain separate.",
    "同时读取本机发件箱与接收器。回执仅证明本机模拟送达，审批、证据确认和修复复核需分别完成。"),"muted");
  const controls=make("div",undefined,"actions");
  const compare=button(copy("Check local receipts","核对本机回执"),()=>inspect(false));
  compare.dataset.action="ticket-queue-review";
  const download=button(copy("Download handoff references","下载交接引用"),()=>inspect(true));
  download.dataset.action="ticket-queue-download";
  download.hidden=true;
  const note=make("p",undefined,"results");
  note.setAttribute("role","status");
  note.hidden=true;
  const details=make("div");
  controls.append(compare,download);
  box.append(intro,controls,note,details);
  async function inspect(exporting) {
    if (!box.isConnected || compare.disabled) return;
    compare.disabled=download.disabled=true;
    note.hidden=false;
    note.className="results";
    note.textContent=copy("Rechecking current cases and the local queue…","正在重新核对当前原案和本机发件箱…");
    if (!exporting) {
      details.replaceChildren();
      download.hidden=true;
      box.dataset.queueState="loading";
    }
    try {
      const response=await localRequest("/api/tickets/"+(exporting?"handoff":"queue"),{method:"POST",
        headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Ticket-Revision":revision},body:raw});
      if (!response.ok) throw new Error("unavailable");
      const result=exporting ? await response.blob() : await response.json();
      if (!ready() || !box.isConnected) return;
      if (exporting) {
        ticketDownload(result,"ticket-handoff.json");
        note.textContent=copy("References downloaded. Use ticket-queue to compare the originals and seek independent approval.",
          "已下载交接引用。请用 ticket-queue 重算原件，再单独提交审批。");
        return;
      }
      box.dataset.queueState=result.state;
      note.textContent=queueLabel(result.state);
      if (result.queue_at) details.append(make("p",copy("Queue time · ","发件箱合成时间 · ")+time(result.queue_at),"muted"));
      if (result.rows?.length) details.append(resultTable([
        copy("Deployment","部署"),copy("Local handoff","本机交接"),copy("Receipt","接收回执"),
        copy("Prior receipts","历史回执数")],result.rows,row=>{
        const state=make("span",queueLabel(row.state));
        state.dataset.delivery=row.state;
        state.dataset.localDeployment=row.deployment_id;
        const recipient=row.recipient_role==="backup" ? copy("Backup or duty queue","替补或值班队列") :
          row.recipient_role==="owner" ? copy("Owner","负责人") : "";
        const received=row.received_at ? richCell(time(row.received_at),recipient) : "—";
        if (row.receipt_ref) received.append(evidenceList([row.receipt_ref]));
        return [row.deployment_id,state,received,String(row.prior_receipts||0)];
      }));
      download.hidden=!result.can_export || !permitted("operate");
      if (!download.hidden) details.append(make("small",copy("The reference file contains only local identifiers and digests. Preparing, approving and sending are separate CLI actions.",
        "交接文件只包含本机引用和摘要。准备、审批、发送均在 CLI 独立操作。"),"fine-print"));
    } catch {
      if (!ready() || !box.isConnected) return;
      box.dataset.queueState="stale";
      download.hidden=true;
      details.replaceChildren();
      note.className="notice";
      note.textContent=copy("Check your access and run Check current cases again. No handoff was sent.",
        "请核对权限并重新点击「核对当前原案」。本次没有发送交接。");
    } finally {
      compare.disabled=download.disabled=false;
    }
  }
  return box;
}

async function ticketPage(id) {
  const scenarios=ticketScenarios();
  const name=scenarios.some(([key])=>key===id)?id:"default";
  const {wrap}=page(copy("Ticket reconciliation","工单对账"),copy(
    "Compare the external status with each deployment and its actual calls. Synthetic, local and read-only.",
    "分开核对外部工单、各部署修复和实际调用。仅在本机只读处理合成材料。"));
  const controls=make("section",undefined,"panel panel-inner");
  const bar=make("div",undefined,"actions analysis-exercises ticket-exercises");
  const pick=selectFilter(copy("Example","演练场景"),scenarios);
  pick.field.value=name;
  const compare=button(copy("Run example","运行演练"),()=>{
    const target="#ticket/"+pick.field.value;
    if (location.hash===target) render();
    else location.hash=target;
  });
  compare.dataset.action="compare";
  const current=button(copy("Check current cases","核对当前原案"),()=>run("current"),true);
  current.dataset.action="ticket-current";
  bar.append(pick.wrap,compare,current);
  const files=make("details");
  const actions=make("div",undefined,"actions");
  const file=make("input");
  file.type="file";
  file.accept=".json,application/json";
  file.hidden=true;
  file.onchange=()=>{ if (file.files.length) run("upload",file.files[0]); };
  const upload=button(copy("Use ticket JSON","导入工单材料"),()=>file.click());
  upload.dataset.action="ticket-upload";
  const template=button(copy("Ticket template","下载工单模板"),()=>run("template"));
  template.dataset.action="ticket-template";
  const bundle=button(copy("CLI replay bundle","下载 CLI 复算包"),()=>run("bundle"));
  bundle.dataset.action="ticket-bundle";
  actions.append(upload,template,bundle,file);
  files.append(make("summary",copy("Compare a file or download evidence","核对文件或下载材料")),actions,
    make("small",copy("Use the ticket exchange only (up to 256 KiB). The full bundle is for offline CLI replay.",
      "网页仅接收最多 256 KiB 的工单材料。完整复算包供 CLI 离线使用。"),"fine-print"));
  const note=make("p",undefined,"results");
  note.setAttribute("role","status");
  note.hidden=true;
  controls.append(bar,make("small",copy("Run an example independently or match the selected ticket only against existing local reports. Neither changes the workspace.",
    "可运行独立演练，也可将所选工单与已有本机报告核对。两种操作都不会改写工作区。"),"fine-print"),files,note);
  const host=make("div");
  wrap.append(controls,host);
  const generation=accessGeneration;
  const seq=request;
  const ready=()=>seq===request && generation===accessGeneration && wrap.isConnected;
  async function run(action,input) {
    const buttons=[pick.field,compare,current,template,bundle,upload];
    buttons.forEach(b=>{b.disabled=true;});
    note.hidden=false;
    note.className="results";
    note.textContent=copy("Reading local evidence…","正在读取本机材料…");
    const download=action==="bundle"||action==="template";
    if (!download) host.replaceChildren();
    try {
      if (input && input.size>256*1024) throw new Error("size");
      let raw=input;
      if (!raw) {
        const key=(action==="bundle"?"bundle-":"")+pick.field.value;
        const res=await localRequest("/api/tickets/template/"+key);
        if (!res.ok) throw new Error("template");
        raw=await res.blob();
      }
      if (!ready()) return;
      if (download) {
        ticketDownload(raw,action==="bundle"?"ticket-bundle.json":"ticket-exchange.json");
      } else {
        const response=await localRequest("/api/tickets/current",{method:"POST",headers:{"X-CatchClaw-Session":"synthetic"},body:raw});
        if (!response.ok) throw new Error("ticket");
        const report=await response.json();
        if (!ready()) return;
        const result=ticketResult(report,true);
        const revision=response.ticketRevision;
        if (revision) result.append(ticketQueuePanel(raw,revision,ready));
        host.replaceChildren(result);
      }
      note.hidden=true;
    } catch {
      if (ready()) {
        note.className="notice";
        note.textContent=copy("Check the ticket template, workspace scope and access. Refresh before retrying.",
          "请核对工单模板、工作区范围和查阅权限，刷新后重试。");
      }
    } finally {
      file.value="";
      if (ready()) buttons.forEach(b=>{b.disabled=false;});
    }
  }
  try {
    const report=await fetchJSON("/api/tickets/example/"+name);
    requireCurrentAccess(generation);
    host.append(ticketResult(report,false));
  } catch {
    note.hidden=false;
    note.className="notice";
    note.textContent=copy("Example unavailable for this workspace. Check the scope and access.",
      "此工作区无法使用该演练，请核对授权范围。");
  }
  return wrap;
}
