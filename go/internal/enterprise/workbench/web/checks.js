"use strict";

function checkLabels() {
  return {
    ready: copy("Ready", "待启动"), discovery: copy("Initial observation","首次观测"),
    repair: copy("Repair verified","修复复核"), follow: copy("Follow-up","随访"),
    assigned: copy("Assigned","已分派"), escalated: copy("On call","已转值班"),
    complete: copy("Complete","已完成"), pending: copy("Unclaimed","待认领"),
    claimed: copy("Claimed","已认领"), excluded: copy("Excluded","已排除"),
    missing:copy("Missing receipt for this endpoint","缺少此入口的回执"),
    revision_mismatch:copy("Received for a different revision","已收到，修订不符"),
    incomplete:copy("Received, more evidence needed","已收到，仍需补证"),
    not_observed:copy("No observation received","尚未收到观测"),
    stale_snapshot:copy("Snapshot out of date","快照已过期"),
    incomplete_snapshot:copy("Incomplete snapshot","快照不完整"),
    snapshot_after_cutoff:copy("Snapshot after cutoff","快照超出截止时间"),
    ambiguous_snapshot:copy("Conflicting snapshots","快照冲突"),
    not_registered:copy("Source not registered","来源未登记"),
    ambiguous_source:copy("Multiple matching sources","存在多个匹配来源"),
    authority_unregistered:copy("Provider not registered","提供方未登记"),
    manual: copy("Manual","人工"), change: copy("Gateway change","网关变更"),
    periodic: copy("Scheduled","定时"), claim: copy("Claim","认领"),
    resume: copy("Grant renewed","续授权"), timeout: copy("Deadline passed","已逾期"),
    round_started: copy("Round started","开始检查"), round_complete: copy("Round complete","本轮完成"),
    lead_received: copy("New lead","发现线索"), lead_claimed: copy("Ownership verified","已核对归属"),
    controls_as_expected: copy("Controls match the approved policy.", "入口配置和外部观测符合预期。"),
    external_endpoint_not_observed: copy("The external observer did not report this endpoint.", "独立外部来源尚未回报此入口。"),
    gateway_endpoint_not_observed: copy("Gateway readback is missing.", "缺少当前绑定的网关回读。"),
    authentication_not_reconciled: copy("The gateway and independent observer disagree on authentication. More evidence is needed.", "网关与独立观测的鉴权要求不一致，仍需补证。"),
    claimed_gateway_received: copy("Gateway readback received","已接收认领入口的网关回读"),
    follow_up_revision_requires_review: copy("The new revision needs a business check.", "新版本需要独立业务验证。"),
    ownership_confirmed: copy("Ownership confirmed","企业归属已确认"),
    new_observation: copy("New observation","新观测待核对"),
    lead_excluded: copy("Excluded","已排除"), receipt_accepted: copy("Receipt accepted","已接收回执"),
    receipt_archived: copy("Earlier receipt archived","往轮回执已归档"),
    historical_only: copy("Recorded for the original check only.","仅记录在原轮任务。"),
    reassigned: copy("Reassigned","已改派"), enabled: copy("Scheduled","已启用计划"),
    paused: copy("Paused","已暂停"), revoked: copy("Revoked","已撤权"),
    checked: copy("Checked","已检查"), change_received: copy("Change received","收到变更"),
    overdue: copy("Overdue","已逾期"), external: copy("External","独立外部观测"),
    inspection_enabled:copy("Added checks","已加入附加检查"), inspection_disabled:copy("Switched to ingress only","已切回入口检查"),
    inspection_assigned:copy("Local handoff opened","已建本机待办"), inspection_superseded:copy("Prior handoff retired","原待办已失效"),
    inspection_refreshed:copy("Handoff evidence updated","已更新待办依据"),
    inspection_checked:copy("Additional checks completed","已完成附加检查"), inspection:copy("Additional checks","附加检查"),
    permission:inspectionLabel("permission"), component:inspectionLabel("component"), refund:inspectionLabel("refund"),
    ...strings[lang].status
  };
}

function sourceCheckReason(key) {
  const words = {
    preview:["Comparison only. Return to the current result.","独立对照，请返回当前结果。"],
    scope_changed:["Outside this check scope","不在当前检查范围内"],
    view_changed:["This selection has changed. Start again from Source windows.","原定位已失效，请从来源同步重新查看。"],
    incomplete:["Source window incomplete or stale","来源窗口不完整或已过期"],
    check_revoked:["Check authorization inactive","检查授权已失效"],
    source_revoked:["Source access expired or withdrawn","分页来源授权已到期或撤销"],
    not_started:["No check has run yet","尚未发起检查"],
    source_changed:["Different sources or providers","来源或提供方不一致"],
    window_changed:["Different check window","当前检查的时间窗口不同"],
    expired:["Outside the check validity period","不在任务有效期内"],
    binding_changed:["Binding, owner or observation differs","绑定、归属或观测不一致"],
    version_changed:["Gateway revision missing or different","网关生效版本缺失或不同"],
    claimed:["Already claimed in Checks","检查任务中已认领"],
    not_pending:["No lead awaiting confirmation","没有可认领的线索"],
    unavailable:["Current check unavailable","当前任务不可用"]
  };
  return copy(...(Object.hasOwn(words,key) ? words[key] : words.unavailable));
}

// A new GET has already rechecked read access and resolved the current round.
// Never infer a case from the endpoint name or accept a task ID from the URL.
function sourceCheckPage(v, ref) {
  const t=strings[lang], nav=v.source_navigation;
  const {wrap,head}=page(copy("Check matched to a source window","来源窗口对应的检查"),
    copy("Read-only comparison. Submit receipts and confirm ownership separately in Checks.",
      "此页只读。补入回执和核对归属需在检查任务中单独操作。"));
  head.append(link(copy("Source windows","来源同步"),"#feedsync","case-link"),
    link(copy("All checks","全部检查任务"),"#checks","case-link"));
  const match=ref && !nav?.reason && [...(nav?.routes||[]),...(nav?.leads||[])].find(item=>item.ref===ref);
  const task=match?.task_id && v.tasks?.find(item=>item.id===match.task_id && item.grant===v.grant && v.links[item.id]);
  const lead=match?.lead_id && v.leads?.find(item=>item.id===match.lead_id && item.status==="pending" && item.claimable);
  if (!v.authorized || !(task || lead)) {
    const why=!v.authorized ? "check_revoked" : nav?.reason || "view_changed";
    const note=make("p",sourceCheckReason(why),"notice");
    note.dataset.checkFocus=why;
    note.setAttribute("role","alert");
    wrap.append(note);
    return wrap;
  }
  const row=task||lead, labels=checkLabels();
  const box=panel(row.subject);
  box.dataset.checkFocus=task?"task":"lead";
  box.append(attributes([[t.scope,scope(v.scope)],[t.cycle,v.round],
    [copy("Binding","绑定"),row.binding_id],[copy("Route","路由"),row.route_ref],[t.owner,row.owner]]));
  if (task) {
    box.append(resultTable([t.source,t.at,t.known,t.result],[
      [copy("Source windows","来源同步"),time(nav.at),time(nav.known_at),status(match.decision)],
      [copy("Current check","当前任务"),time(task.at),time(task.known_at),status(task.decision)]
    ],cells=>cells));
    const explanation=Object.hasOwn(labels,task.reason)?labels[task.reason]:reason(task.reason);
    box.append(make("p",explanation),attributes([[t.labels.effective_revision,task.revision],
      [copy("Check assignee","任务接手人"),task.assignee],[copy("Task reference","任务引用"),task.id]]),
      resultTable([t.source,copy("Receipt","回执"),copy("Requested from","接收来源")],task.requests,
        req=>[t.roles[req.role]||req.role,translated(labels,req.status),req.assignee]),
      link(t.details,"#case/"+v.links[task.id],"action"));
  } else {
    box.append(make("p",copy("This lead is still unclaimed. It has no registered case in this round.",
      "该线索仍待认领，本轮没有对应的登记案件。")),
      attributes([[t.result,labels.pending],[t.source,lead.provider],
        [copy("Last observed","最近观测"),time(lead.last_seen)],[copy("Lead reference","线索引用"),lead.id]]));
  }
  wrap.append(box);
  return wrap;
}

function pastChecksPanel(v, canEdit, apply, notice) {
  const t = strings[lang];
  const history = panel(copy("Earlier checks","往轮回执"));
  history.dataset.checkArchive = "history";
  history.append(make("p", copy(
    "These requests lacked external evidence when a newer check started. A receipt here records delivery only. Current coverage, cases and assignments stay unchanged.",
    "以下任务在下一轮开始时仍缺少外部证据。往轮回执仅记录送达，不改变本轮覆盖率、案件或派发。"),"muted"));
  const description = {
    received:copy("Archived for this round","已归档到原轮"),
    waiting:copy("No receipt yet","尚未收到"),
    expired:copy("No receipt by cutoff","已过截止时间，未收到"),
    unavailable:copy("Unavailable for reconciliation","暂不可归档")
  };
  const sampleAvailable = v.phase === "discovery" && !v.past_checks.some(p=>p.task.subject==="unobserved-mcp" && p.receipt);
  function addControls(box, past) {
    const id = encodeURIComponent(past.task.id);
    const target = "archive_task=" + id;
    const upload = make("input");
    upload.type = "file";
    upload.accept = ".json,application/json";
    upload.hidden = true;
    upload.dataset.check = "archive-file";
    upload.onchange = async () => {
      const file = upload.files[0];
      if (!file) return;
      try {
        if (file.size > 8*1024**2) {
          notice.textContent = t.checkFiles;
          notice.hidden = false;
          notice.scrollIntoView({block:"nearest"});
          return;
        }
        // The server decodes the original bytes and verifies both selections.
        await apply(null, {file, query:target + "&archive_round=" + past.round});
      } finally { upload.value = ""; }
    };
    const pick = button(copy("Archive original file","归档原回执文件"), () => upload.click());
    pick.dataset.check = "archive-upload";
    box.append(upload,pick);
    if (sampleAvailable && past.task.subject === "unobserved-mcp") {
      const example = button(copy("Archive sample receipt","归档样例回执"), async () => {
        try {
          const cmd = await fetchJSON("/api/checks/example?" + target);
          if (cmd.action !== "archive_receipt" || cmd.archive_round !== past.round || cmd.receipt?.task_id !== past.task.id) {
            throw new Error("archive");
          }
          await apply(cmd);
        } catch {
          notice.textContent = copy("This earlier sample is unavailable. Refresh Checks.","该往轮样例已不可用，请刷新检查任务。");
          notice.hidden = false;
          notice.scrollIntoView({block:"nearest"});
        }
      });
      example.dataset.check = "archive-example";
      box.append(example);
    }
  }
  const headers = [copy("Original request","原任务"),copy("Issued / receipt cutoff","派发时间 / 回执截止"),
    copy("Received / lag from issue","本机接收 / 派发后耗时"),copy("Historical receipt","原轮回执")];
  history.append(resultTable(headers,[...v.past_checks].reverse(),past => {
    const task = past.task, rec = past.receipt;
    const state = v.archive_status?.[task.id] || "unavailable";
    const source = task.requests.find(req=>req.role==="external");
    const row = richCell("R"+past.round+" · "+task.subject, [task.revision,source?.assignee].filter(Boolean).join(" · "));
    const refs = make("details",undefined,"refs");
    refs.append(make("summary",copy("Original request and evidence","原任务和证据")),
      make("small",copy("Original result: ","原轮结论 ")+translated(t.status,task.decision)),
      make("small",copy("Replaced at ","换轮时间 ")+time(past.superseded_at)),
      make("small",copy("Evidence cutoff ","观测截止 ")+time(task.at)),
      make("small",copy("Knowledge cutoff ","获知截止 ")+time(task.known_at)),
      make("small",copy("Grant ","授权 ")+task.grant));
    for (const ref of [task.id,task.binding_id,task.route_ref,source?.source_id]) if (ref) refs.append(make("code",ref));
    if (rec) {
      refs.append(make("small",copy("Observed ","来源观测 ")+time(rec.observed_at)),
        make("small",copy("Known ","来源获知 ")+time(rec.known_at)));
      for (const ref of [rec.source_run_ref,rec.observation_ref,rec.digest]) if (ref) refs.append(make("code",ref));
    }
    row.append(refs);
    const hasTimes = [task.issued_at,rec?.received_at].every(value=>value && !value.startsWith("0001-"));
    const delivery = richCell(time(rec?.received_at), hasTimes && Number.isSafeInteger(rec.lag_ms) && rec.lag_ms >= 0 ?
      rec.lag_ms/1000 + copy(" seconds"," 秒") : undefined);
    const box = make("div",undefined,"task-actions");
    box.dataset.archiveTask = task.id;
    box.dataset.archiveState = state;
    box.append(make("strong",description[state] || description.unavailable));
    if (canEdit && state === "waiting" && !rec) addControls(box,past);
    return [row,richCell(time(task.issued_at),time(task.expires_at)),delivery,box];
  }));
  history.append(make("small",copy("Up to 128 earlier requests. Older requests omitted: ","最多保留 128 项原任务，已移出 ")+
    (v.past_omitted || 0)+copy(". Refresh to recheck deadlines."," 项。刷新后重新核对截止时间。")));
  return history;
}

function claimedGatewayPanel(v, task, canEdit, apply, notice) {
  const t = strings[lang], labels = checkLabels();
  const p = panel(copy("Gateway evidence for the claimed entry","认领入口的网关补证"));
  const lead = v.leads.find(l=>l.id === task.case_id);
  const rec = v.claimed_gateway;
  const current = rec?.task_id === task.id && rec?.round === v.round && rec?.grant === v.grant;
  const available = !rec && task.id === v.gateway_task;
  p.dataset.claimedGateway = rec ? (current ? rec.decision : "historical") : (available ? "waiting" : "unavailable");
  const title = v.links[task.id] ? link(task.subject,"#case/"+v.links[task.id],"case-link") : task.subject;
  p.append(attributes([[copy("Registered entry","已登记入口"),title],[t.owner,task.owner],
    [copy("Binding","绑定"),task.binding_id],[copy("Independent observer","独立观测方"),lead.provider]]));
  if (rec) {
    const result = translated(labels,rec.reason);
    p.append(make("p",current ? result : copy(
      "Earlier receipt only. This check has no new gateway readback. The earlier result stays in the case history.",
      "以下是原轮回执。本轮没有新的网关回读，旧结论保留在案件历史中。"),"notice"));
    p.append(attributes([[copy("Receipt round","回执轮次"),"R"+rec.round],[copy("Result in that round","原轮结论"),status(rec.decision)],
      [t.labels.effective_revision,rec.revision],[copy("Gateway authority","网关来源"),rec.authority_ref],
      [copy("Source observation","来源观测时间"),time(rec.observed_at)],[copy("Known at","获知时间"),time(rec.known_at)],
      [copy("Local delivery","本机接收时间"),time(rec.received_at)]]));
    const refs = make("details",undefined,"refs");
    refs.append(make("summary",copy("Claim and independent sources","认领与独立来源")));
    for (const [name,value] of [[copy("Confirmation","归属确认"),rec.confirmation_ref],
      [copy("Registration","资产登记"),rec.registration_ref],[copy("Gateway run","网关批次"),rec.source_run_ref],
      [copy("Gateway observation","网关观测"),rec.observation_ref],[copy("Independent observation","独立观测"),rec.external_ref],
      [copy("Original request","原任务"),rec.task_id],[copy("Receipt digest","回执摘要"),rec.digest]]) {
      refs.append(make("small",name),make("code",value));
    }
    p.append(refs);
    return p;
  }
  if (!available) {
    p.append(make("p",copy(
      "No eligible readback. Check the original registration, grant and time window. A standalone case report cannot supply a task receipt.",
      "当前没有可用回读。请核对原登记、授权和任务有效期。单独导入案件报告不能补齐任务回执。"),"notice"));
    return p;
  }
  p.append(make("p",copy(
    "The directory and independent observation are on file. Compare one pre-approved synthetic gateway export against them. The two examples are alternatives. Use a fresh workspace for the other one.",
    "资产登记和独立观测均已留存。可选择一份预先登记的合成网关导出核对。两份样例互为对照，另一份需在全新工作区演练。")));
  p.append(attributes([[copy("Gateway authority","网关来源"),task.requests.find(r=>r.role==="gateway")?.assignee || t.notRecorded],
    [copy("Receipt cutoff","回执截止"),time(task.expires_at)]]));
  if (canEdit) {
    const actions = make("div",undefined,"actions");
    for (const [sample,label] of [["aligned",copy("Check sample A · Required authentication","核对样例 A · 强制鉴权")],
      ["disputed",copy("Check sample B · Optional authentication","核对样例 B · 可选鉴权")]]) {
      const b = button(label,async()=>{
        try {
          const cmd = await fetchJSON("/api/checks/example?gateway_task="+encodeURIComponent(task.id)+"&sample="+sample);
          if (cmd.action!=="claimed_gateway" || cmd.receipt?.task_id!==task.id || cmd.receipt?.grant!==v.grant) {
            throw new Error("gateway");
          }
          await apply(cmd);
        } catch {
          notice.textContent = copy("The gateway example is no longer available. Refresh Checks.","该网关样例已不可用，请刷新检查任务。");
          notice.hidden = false;
          notice.scrollIntoView({block:"nearest"});
        }
      });
      b.dataset.check = "gateway-"+sample;
      actions.append(b);
    }
    p.append(actions);
  } else {
    p.append(make("p",copy("An operator can submit the readback.","此页只读，由操作员提交回读。"),"muted"));
  }
  return p;
}

function ownerDeliveryPanel(d) {
  const p=panel(copy("Owner receipts this round","本轮责任人签收"));
  p.dataset.ownerReceipts="true";
  p.append(statCards([
    [copy("Received / assigned","已签收 / 应签收"),d.confirmed+" / "+d.total],
    [copy("Waiting / unmapped","待签收 / 未映射"),d.pending+" / "+d.unmapped],
    [copy("Still waiting / due","到期未签 / 已到期"),d.due_pending+" / "+d.due],
    [copy("Redirected / signed late","已转派 / 逾期签收"),d.escalated+" / "+d.late]
  ]));
  p.append(make("p",copy(
    "Source replies document evidence. Only the designated recipient can stop an owner timer. The repair deadline, independent verification and follow-up stay separate.",
    "来源回执只记录取证。指定责任人签收才会停止本轮签收计时。处置期限、独立复核和随访分别跟进。")));
  const t=d.from_first_local_observation;
  const elapsed=t?copy("First seen locally to receipt","本机首次观测至签收")+" · "+t.samples+copy(" timed"," 项可计时")+" · "+
    copy("median ","中位数 ")+t.median_ms+" ms · P90 "+t.p90_ms+" ms":copy("No comparable interval yet","暂无可比较时长");
  p.append(make("small",elapsed+" · "+copy("Unverified time ","时间不可核 ")+d.unknown_time+" · "+copy(
    "Simulated source time is separate from the local clock. This cannot measure customer response time.",
    "合成来源和本机时钟分开记录，无法推断客户实际响应时长。"),"muted"));
  return p;
}

function currentReceiptControls(v, task, owner, actions, canEdit, apply, notice) {
  const current = v.current_receipt;
  const state = current?.task_id===task.id ? current.status : "unavailable";
  const box = make("div",undefined,"refs");
  box.dataset.currentReceipt = state;
  function deadline(key, label, stamp) {
    const line = make("small",label+" · "+time(stamp?.replace(/\.\d+Z$/, "Z")));
    line.dataset.check=key;
    line.title=stamp||"";
    owner.append(line);
  }
  if (state!=="received") deadline("handoff-due",copy("On-call deadline","转值班时限"),task.due_at);
  deadline("receipt-cutoff",copy("Receipt cutoff","回执截止"),task.expires_at);
  const messages = {
    waiting:copy("The on-call handoff is due after 5 minutes. This request accepts receipts for 15 minutes from issue.",
      "5 分钟转值班。当前任务从派发起 15 分钟内可补证。"),
    expired:canEdit ? copy("Receipt window closed. Start a new check for a fresh request. The original stays in earlier checks.",
      "回执已过期。发起新一轮检查可取得新任务，原任务保留在往轮回执中。") :
      copy("Receipt window closed. Ask an operator to start a new check.","回执已过期。请处置人员发起新一轮检查。"),
    received:copy("External evidence is on file.","已有外部观测依据。"),
    unavailable:copy("Check the current task, grant and service clock.","请核对当前任务、授权与服务时钟。")
  };
  box.append(make("small",translated(messages,state)));
  if (canEdit && state==="waiting") {
    const example=button(copy("Add sample receipt","补入样例回执"),async()=>{
      try {
        const cmd = await fetchJSON("/api/checks/example?current_task="+encodeURIComponent(task.id));
        if (cmd.action!=="receipt" || cmd.receipt?.task_id!==task.id || cmd.receipt.grant!==v.grant || cmd.receipt.revision!==task.revision) {
          throw new Error("receipt");
        }
        await apply(cmd);
      } catch {
        notice.textContent=copy("This request is unavailable. Refresh Checks to see the current round and cutoff.",
          "该任务已不可补证。请刷新检查任务，核对当前轮次和回执截止时间。");
        notice.hidden=false;
        notice.scrollIntoView({block:"nearest"});
      }
    });
    example.dataset.check="current-example";
    box.append(example);
  } else if (canEdit && state==="expired") {
    const retry=button(copy("Start a new check","发起新一轮检查"),()=>apply({action:"manual"}));
    retry.dataset.check="current-retry";
    box.append(retry);
  }
  actions.append(box);
}

// The current plan is operator supplied. Keep the three different denominators
// separate and never join a task to a case or a handoff by name alone.
function inspectionLabel(kind) {
  return {permission:copy("Refund permissions","退款权限"),component:copy("MCP versions","MCP 版本"),
    refund:copy("Refund ledger","退款账本")}[kind];
}

function inspectionReason(code) {
  const reasons={
    effective_condition_broader:copy("Refunds can bypass the approval required by policy. Restore the approval requirement.",
      "当前权限允许跳过退款审批。请恢复审批要求。"),
    payment_snapshot_expired:copy("The payment snapshot expired. A new export is required.","支付快照已过期，需补充新导出。"),
    deployment_unresolved:copy("Confirm the deployment identity and owner.","请核实部署身份与归属。"),
    permission_cell_unresolved:copy("Obtain the approved and effective refund permissions.","请补齐已批准和实际生效的退款权限。"),
    permission_cell_conflict:copy("Resolve conflicting permission records.","请核清冲突的权限记录。"),
    component_binding_changed:copy("Reconcile the component and its registered binding.","请核实组件与已登记绑定。"),
    deployed_version_unknown:copy("Obtain the running version for this deployment.","请补取该部署的实际运行版本。"),
    version_not_covered_by_advisory:copy("Ask the vendor to confirm this release.","请厂商确认此版本的影响范围。"),
    vendor_advisory_withdrawn:copy("The vendor withdrew its advisory.","厂商已撤回公告。"),
    effective_authorization_missing:copy("Evidence of permission at call time is missing.","缺少调用时的有效授权记录。"),
    authorization_revision_mismatch:copy("The effective grant revision differs.","实效授权修订不符。"),
    payment_evidence_missing:copy("Request the missing payment records.","请补取缺失的支付记录。"),
    amount_limit_exceeded:copy("Posted refunds exceeded the approved limit. Reconcile the ledger and approval before estimating any loss.",
      "已入账退款超过批准额度。请逐笔核对审批与账本，暂不能据此认定损失。"),
    within_approval:copy("The ledger matches the grant.","账本记录符合审批要求。")
  };
  return Object.hasOwn(reasons,code)?reasons[code]:reason(code);
}

function inspectionResult(item) {
  if (item.status==="pending") return copy("Needs evidence","待补证");
  return ({
    preserved:copy("Matches policy","符合策略"),excessive:copy("Excess permission","权限过宽"),
    required_missing:copy("Required access missing","缺少必要权限"),
    fixed:copy("Listed fix","公告修复版本"),
    violated:item.reason==="amount_limit_exceeded"?copy("Above limit","超出额度"):copy("Violation","违规")
  })[item.decision] || strings[lang].status[item.decision] || item.decision;
}

function inspectionDetail(item) {
  if (item.status==="expected" && item.decision==="preserved") return copy(
    "Effective access matches the approved refund conditions.","当前生效的权限符合退款审批条件。");
  if (item.reason==="vendor_version_statement") {
    if (item.decision==="fixed") return copy("The vendor lists this fix. Verify the live change and business tests before closure.",
      "厂商已列出修复版本。关单前仍需独立回读和业务复核。");
    if (item.decision==="affected") return copy("The advisory lists this running release as affected. Check the upgrade with the owner.",
      "实际运行版本在公告影响范围内。请与负责人核对升级安排。");
  }
  return inspectionReason(item.reason);
}

// The fixed payment source reports euro cents. Do not reconstruct a limit
// or complete totals from a partial finding, an alias or an earlier round.
function inspectionAmounts(item) {
  const p=item.payment;
  if (item.status==="pending" || item.unresolved_reasons?.length || p?.currency!=="EUR" ||
      ![p.transactions,p.gross_minor,p.historical_excess_minor].every(n=>Number.isSafeInteger(n) && n>=0)) return null;
  const euros=n=>{
    const digits=String(n).padStart(3,"0");
    return "EUR "+digits.slice(0,-2)+"."+digits.slice(-2);
  };
  const total=euros(p.gross_minor), excess=euros(p.historical_excess_minor);
  return [p.transactions+copy(" posted"," 笔入账"),copy(total+" total","合计 "+total),
    copy(excess+" above limit","历史超额 "+excess)];
}

function inspectionHandoff(v,group,item) {
  if (!["confirmed","pending"].includes(item.status) || !item.assignee) return null;
  const matches=(v.inspection.handoffs || []).filter(h=>h.kind===group.kind && h.subject===item.subject);
  const h=matches[0];
  return matches.length===1 && h.id && h.basis && h.assignee===item.assignee && h.since_round>0 &&
    h.since_round<=v.round && h.assigned_at ? h : null;
}

function currentInspection(v) {
  const p=v.inspection_plan, i=v.inspection, r=i?.report;
  if (!v.authorized || !p || !r || i.round!==v.round || i.grant!==v.grant || !i.checked_at || i.checked_at!==v.last_at ||
      r.revision!==p.revision ||
      r.tenant_id!==v.scope.tenant_id || r.region!==v.scope.region || r.environment!==v.scope.environment ||
      r.checks.length!==3) return false;
  for (const [kind,targets] of [["permission",p.permission_targets],["component",p.component_targets],["refund",[p.task]]]) {
    const c=r.checks.find(row=>row.kind===kind);
    if (!c || c.connector!==(kind==="component"?p.component_connector:p.payment_connector) ||
        (kind!=="component" && c.at!==p.payment_at) ||
        c.items.length!==targets.length || targets.some(t=>!c.items.some(item=>item.subject===t))) return false;
  }
  return true;
}

function inspectionScope(p) {
  const box=make("details",undefined,"inspection-scope");
  box.append(make("summary",copy("Targets and source windows","检查对象与来源窗口")),
    attributes([[inspectionLabel("permission"),p.permission_targets.join(" · ")],
      [p.advisory,p.component_targets.join(" · ")],
      [copy("Payment cutoff","支付截止"),p.task+" · "+time(p.payment_at)],
      [copy("Evidence lifetime","证据有效期"),p.lifetime_ms/60000+copy(" minutes"," 分钟")],
      [copy("Registered sources","登记来源"),p.payment_connector+" · "+p.component_connector],
      [copy("Plan revision","计划修订"),make("code",p.revision)]]));
  return box;
}

// GET after each command, including stale selections. A stale screen must
// never leave an earlier assignee or a prepared note in the active page.
async function refreshInspection(source,stale=false) {
  if (!source.isConnected) return;
  const gen=accessGeneration, seq=request;
  if (stale) main.querySelector("[data-inspection]")?.remove();
  await render();
  if (accessGeneration!==gen || request!==seq+1 || location.hash!=="#checks") return;
  const heading=main.querySelector("[data-inspection-heading]");
  if (!stale) {
    focusOutcome(heading || main.querySelector(".notice:not([hidden])"));
    return;
  }
  const message=make("p",copy("The round, plan or access may have changed. Review the latest checks before trying again.",
    "检查轮次、计划或权限可能已变化。请核对最新结果，再重试。"),"notice");
  message.dataset.inspectionNotice="true";
  message.setAttribute("role","alert");
  main.querySelector(".page-head")?.append(message);
  focusOutcome(message);
}

function inspectionNote(v,group,item,h,trigger) {
  const dialog=make("dialog",undefined,"brief inspection-note");
  const title=make("h2",copy("Local handoff note","本机交接摘要"));
  title.id="inspection-note-title";
  dialog.setAttribute("aria-labelledby",title.id);
  const note=make("textarea");
  note.setAttribute("aria-label",title.textContent);
  note.readOnly=true;
  const lines=[copy("Synthetic check","合成检查"),[v.scope.tenant_id,v.scope.region,v.scope.environment].join(" / "),
    "R"+v.round,inspectionLabel(group.kind),group.connector,group.kind==="component" && v.inspection_plan.advisory,
    item.subject,inspectionResult(item),inspectionDetail(item),
    item.version,item.effective_revision,...(inspectionAmounts(item)||[]),...(item.unresolved_reasons||[]).map(inspectionReason),
    copy("Local handoff to ","本机待办交给 ")+h.assignee,copy("Since round ","始于第 ")+h.since_round+copy(""," 轮"),
    copy("Effective ","生效 ")+time(group.at),copy("Known by ","知悉截止 ")+time(v.inspection.report.known_at),
    copy("Handoff ","待办 ")+h.id,copy("Basis ","依据 ")+h.basis,copy("Report ","报告 ")+item.report_digest];
  note.value=lines.filter(Boolean).join(" · ").replace(/[\r\n\t]+/g," ");
  const close=button(copy("Close","关闭"),()=>dialog.close());
  dialog.append(title,make("p",copy(
    "This snapshot was checked again before opening. Use Ctrl+C or ⌘C to copy the selected line. No ticket or receipt has been sent.",
    "打开前已重新核对当前记录。按 Ctrl+C 或 ⌘C 复制选中的一行。未发送工单或签收回执。"),"muted"),note,close);
  dialog.onclose=()=>{
    note.value="";
    dialog.remove();
    if (trigger.isConnected) trigger.focus({preventScroll:true});
  };
  main.append(dialog);
  dialog.showModal();
  note.select();
  note.scrollTop=0;
}

function inspectionNoteButton(v,group,item,h) {
  const trigger=button(copy("Prepare note","准备交接摘要"),async()=>{
    const gen=accessGeneration, seq=request;
    trigger.disabled=true;
    const live=()=>trigger.isConnected && gen===accessGeneration && request===seq && !main.querySelector("dialog[open]");
    try {
      const latest=await fetchJSON("/api/checks");
      if (!live()) return;
      if (!currentInspection(latest) || latest.inspection_plan.selection!==v.inspection_plan.selection ||
          JSON.stringify(latest.inspection)!==JSON.stringify(v.inspection)) {
        await refreshInspection(trigger,true);
        return;
      }
      inspectionNote(v,group,item,h,trigger);
    } catch {
      if (live()) await refreshInspection(trigger,true);
    } finally {
      trigger.disabled=false;
    }
  });
  trigger.dataset.inspectionNote=item.subject;
  trigger.setAttribute("aria-label",trigger.textContent+" · "+item.subject);
  return trigger;
}

function inspectionRow(v,c,item,canEdit) {
  const row=make("article",undefined,"inspection-row");
  row.dataset.inspectionItem=item.subject;
  row.dataset.inspectionState=item.status;
  const mainInfo=make("div",undefined,"inspection-fact");
  const name=make("div",undefined,"actions");
  const tone={confirmed:"risk",expected:"ok",pending:"pending"}[item.status];
  name.append(make("strong",item.subject),make("span",inspectionResult(item),"badge "+tone));
  mainInfo.append(name);
  if (c.kind==="component") mainInfo.append(make("small",[
    item.version||copy("Version unresolved","版本待核实"),item.effective_revision].filter(Boolean).join(" · ")));
  if (c.kind==="refund") {
    const totals=inspectionAmounts(item);
    const amount=make("strong",totals?undefined:copy("Complete amount unavailable","完整金额待核实"),"inspection-amount");
    for (const part of totals||[]) amount.append(make("span",part));
    mainInfo.append(amount);
  }
  mainInfo.append(make("p",inspectionDetail(item)));
  for (const gap of item.unresolved_reasons||[]) mainInfo.append(make("p",inspectionReason(gap),"notice"));
  const handoff=inspectionHandoff(v,c,item);
  const owner=make("div",undefined,"inspection-owner");
  if (handoff) {
    owner.dataset.inspectionSince=handoff.since_round;
    owner.append(make("small",item.status==="pending"?copy("Request evidence from","补证待办"):copy("Local handoff to","处置待办")),
      make("strong",handoff.assignee),make("small",copy("Since round ","始于第 ")+handoff.since_round+copy(""," 轮")));
    if (canEdit) owner.append(inspectionNoteButton(v,c,item,handoff));
  } else {
    owner.append(make("small",item.status==="expected"?copy("No open handoff","无待办"):copy("Handoff not verified","待办未核实")));
  }
  const proof=make("details",undefined,"refs");
  proof.dataset.inspectionProof=item.subject;
  proof.append(make("summary",copy("Evidence and references","证据与引用")+" · "+(item.evidence||[]).length));
  const refs=[[copy("Source","来源"),c.connector],[copy("Finding","判定依据"),item.reason]];
  if (item.binding) refs.push([copy("Binding","绑定"),item.binding]);
  if (item.owner) refs.push([copy("Registered owner","登记负责人"),item.owner]);
  if (handoff) refs.push([copy("Local reference","本机待办编号"),handoff.id],
    [copy("Current basis","本轮待办依据"),handoff.basis],
    [copy("Assigned","分派时间"),time(handoff.assigned_at)]);
  if (item.report_digest) refs.push([copy("Report digest","报告摘要"),item.report_digest]);
  const evidence=make("div");
  for (const ref of item.evidence||[]) evidence.append(make("code",ref));
  if (evidence.childElementCount) refs.push([copy("Observations","观测引用"),evidence]);
  proof.append(attributes(refs));
  mainInfo.append(proof);
  row.append(mainInfo,owner);
  return row;
}

// Re-read the selected publication. Never jump to another handoff by
// subject, or open the ordinary action controls from a triage link.
async function linkedInspection(parts) {
  const [, , id, version]=parts;
  const {wrap,head}=page(copy("Inspection handoff","联合巡检待办"),
    copy("Check the evidence before following up. This local handoff records no ticket delivery or acceptance.",
      "请核对依据后跟进。本机待办不代表工单已送达或有人签收。"));
  head.append(link(copy("Refresh all work items","刷新全部待办"),"#triage","case-link"));
  if (workspace.checks) head.append(link(copy("All checks","全部检查任务"),"#checks","case-link"));
  if (workspace.checks && parts.length===4 && [id,version].every(x=>/^sha256:[0-9a-f]{64}$/.test(x))) {
    const query=new URLSearchParams({inspection:id,version});
    const response=await localRequest("/api/checks?"+query);
    if (response.ok) {
      const v=await response.json();
      if (currentInspection(v)) {
        for (const c of v.inspection.report.checks) {
          const item=c.items.find(x=>inspectionHandoff(v,c,x)?.id===id);
          if (!item) continue;
          const box=panel(inspectionLabel(c.kind)+" · "+copy("Round ","第 ")+v.round+copy(""," 轮"));
          box.classList.add("inspection");
          const row=inspectionRow(v,c,item,false);
          row.dataset.inspectionSelected="true";
          row.querySelector("[data-inspection-proof]").open=true;
          box.append(make("small",[v.scope.tenant_id,v.scope.region,v.scope.environment,
            copy("Effective ","生效 ")+time(c.at),copy("Known by ","知悉截止 ")+time(v.inspection.report.known_at)].join(" · ")),row);
          wrap.append(box);
          return wrap;
        }
      }
    } else if (![409,404].includes(response.status)) throw new Error("Inspection unavailable");
  }
  const note=make("p",copy("The check changed or is unavailable. Refresh the list and select a current handoff.",
    "检查已变化或暂不可用。请刷新清单后重新选择当前待办。"),"notice");
  note.dataset.inspectionStale="true";
  note.setAttribute("role","alert");
  wrap.append(note);
  return wrap;
}

function inspectionResults(v,canEdit) {
  const r=v.inspection.report;
  const body=make("div",undefined,"inspection-body");
  const choices=make("fieldset",undefined,"inspection-options");
  choices.append(make("legend",copy("Select a check to inspect its evidence and handoffs","选择检查项，核对依据和交接对象")));
  const entries=make("div",undefined,"inspection-items");
  entries.id="inspection-items";
  function show(c) {
    entries.dataset.inspectionGroup=c.kind;
    const info=make("div",undefined,"inspection-window");
    const object=c.kind==="component"?v.inspection_plan.advisory:c.kind==="refund"?v.inspection_plan.task:copy("Refund on payments:order","payments:order 退款权限");
    info.append(make("strong",object),make("span",copy("Effective ","生效 ")+time(c.at)),make("span",copy("Known by ","知悉截止 ")+time(r.known_at)));
    entries.replaceChildren(info,...c.items.map(item=>inspectionRow(v,c,item,canEdit)));
  }
  const selected=main.querySelector('input[name="inspection-view"]:checked')?.value || "permission";
  for (const c of r.checks) {
    const card=make("label");
    const input=make("input");
    input.type="radio";
    input.name="inspection-view";
    input.value=c.kind;
    input.checked=c.kind===selected;
    input.setAttribute("aria-controls",entries.id);
    input.onchange=()=>{if(input.checked)show(c);};
    const title=make("span",inspectionLabel(c.kind)+" · "+c.items.length);
    const finding=c.kind==="component"?copy(" affected"," 项受影响"):c.kind==="permission"?copy(" mismatched"," 项偏差"):copy(" flagged"," 项异常");
    const claim=make("strong",c.confirmed+finding);
    const counts=make("small",c.expected+copy(" as expected"," 项符合")+" · "+c.pending+copy(" awaiting evidence"," 项待补证"));
    card.append(input,title,claim,counts);
    card.dataset.inspectionCounts=[c.confirmed,c.expected,c.pending].join("/");
    card.dataset.inspectionKind=c.kind;
    choices.append(card);
    if(input.checked)show(c);
  }
  body.append(choices,entries,make("small",copy(
    "Local handoffs are pending work. No external ticket or acceptance is implied. The three checks have separate evidence.",
    "交接对象对应本机待办，未发外部工单，也不代表已签收。三类检查的证据各自独立。")));
  return body;
}

function inspectionPanel(v,action) {
  const p=v.inspection_plan;
  const active=!!v.inspection;
  const editable=permitted("operate") && !!p.selection;
  const box=make("section",undefined,"panel panel-inner inspection");
  const bar=make("div",undefined,"panel-title");
  const head=make("div");
  const title=make("h2",active?copy("Additional checks · Round ","附加检查 · 第 ")+v.round+copy(""," 轮"):
    copy("Add permission, component and refund checks","加入权限、组件与退款检查"));
  title.dataset.inspectionHeading="true";
  head.append(title);
  box.dataset.inspection=active?"on":"off";
  box.dataset.inspectionRound=v.round;
  bar.append(head);
  box.append(bar);
  if (active && !currentInspection(v)) {
    box.dataset.inspection="unavailable";
    box.append(make("p",copy("These results do not match the current round. Refresh Checks before handoff.",
      "结果与当前检查轮次不符。请刷新检查任务后再交接。"),"notice"));
    return box;
  }
  if (editable) {
    bar.append(active?action(copy("Switch to ingress only","仅保留入口检查"),"ingress_only",{selection:p.selection}):
      action(copy("Include and run now","加入计划并立即检查"),"include_checks",{selection:p.selection},true));
  }
  if (active) {
    const count=v.inspection.report.checks.reduce((total,c)=>total+c.items.filter(item=>inspectionHandoff(v,c,item)).length,0);
    const checked=make("small",copy("Checked locally ","本机执行 ")+time(v.inspection.checked_at.replace(/\.\d+Z$/,"Z"))+
      " · "+copy("Local handoffs ","本机待办 ")+count);
    checked.dataset.inspectionHandoffs=count;
    head.append(checked);
    const mode=v.enabled?copy("Included in manual and scheduled rounds.","已加入人工和定时检查。"):
      copy("Included in each round. Scheduling is off.","已加入每轮检查，定时未启用。");
    box.append(make("p",mode+copy(" Switching back clears these results and handoffs. The schedule stays unchanged.",
      "切回仅查入口会清除本轮附加结果及待办，定时设置保留。"),"muted"));
  } else {
    box.append(make("p",copy(
      "Check "+p.permission_targets.length+" refund permissions, "+p.component_targets.length+" MCP deployments and "+p.task+". Run one round now and include these checks in future rounds. Scheduling stays separate.",
      "核对 "+p.permission_targets.length+" 项退款权限、"+p.component_targets.length+" 个 MCP 部署及 "+p.task+"。加入后立即执行一轮，以后随入口一起检查。定时开关单独设置。")));
  }
  if (!editable) box.append(make("small",copy("View only. An operator or administrator can change the plan.",
    "当前仅可查看。操作员或管理员可调整计划。")));
  box.append(inspectionScope(p));
  if (active) box.append(inspectionResults(v,editable));
  return box;
}

function checkPage(v) {
  if (location.hash.startsWith("#checks/source/")) return sourceCheckPage(v, location.hash.slice("#checks/source/".length));
  const t = strings[lang], labels = checkLabels();
  const canEdit = permitted("operate");
  function explanation(value) {
    return Object.hasOwn(labels, value) ? labels[value] : reason(value);
  }
  const {wrap,head} = page(copy("Checks","检查任务"), copy(
    "Check registered synthetic exports on this machine. The schedule runs while the service is on, even with the browser closed.",
    "在本机核对登记的合成导出。服务运行期间，即使关闭网页，定时检查也会继续。"));
  const notice = make("p", "", "notice");
  notice.hidden = true;
  notice.setAttribute("role","alert");
  head.append(link(copy("Review an offline export","核对离线分页导出"),"#feedsync","case-link"),notice);
  let pending = false;
  async function apply(cmd, upload) {
    if (!wrap.isConnected || pending) return;
    pending = true;
    const planChange=cmd?.action==="include_checks" || cmd?.action==="ingress_only";
    notice.hidden = true;
    const buttons = wrap.querySelectorAll("button:not(:disabled)");
    buttons.forEach(b => { b.disabled = true; });
    try {
      const path = upload ? "/api/checks?"+upload.query : "/api/checks";
      const response = await localRequest(path, {method:"POST",
        headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.grant)},
        body:upload ? upload.file : JSON.stringify({...cmd,request_id:cmd.request_id || crypto.randomUUID()})});
      if (!response.ok) throw new Error((await response.text()).trim());
      if (planChange) await refreshInspection(wrap);
      else if (wrap.isConnected) await render();
    } catch (error) {
      if (planChange || v.inspection && cmd?.action==="revoke") {
        await refreshInspection(wrap,true);
        return;
      }
      notice.textContent = cmd?.action==="receipt" ?
        copy("Receipt not applied. Refresh Checks and verify the current task, grant and cutoff.",
          "回执未生效。请刷新检查任务，核对当前任务、授权与截止时间。") :
        (upload || cmd?.action === "archive_receipt" ?
          copy("Receipt not archived. Check the original request, source, grant and cutoff. ","未归档。请核对原任务、来源、授权和截止时间。") :
          copy("Check not applied. ","本次检查未生效。")) + error.message;
      notice.hidden = false;
      notice.scrollIntoView({block:"nearest"});
    } finally { pending = false; buttons.forEach(b => { b.disabled = false; }); }
  }
  function action(label, name, options = {}, primary = false) {
    const b = button(label, () => apply({action:name,...options}), primary);
    b.dataset.check = name;
    return b;
  }
  const controls = make("div",undefined,"actions");
  const refresh=button(copy("Refresh","刷新"),()=>render());
  refresh.dataset.check="refresh";
  controls.append(refresh);
  head.append(controls);
  if (!v.authorized) {
    wrap.append(make("p",copy("The source grant is revoked. Renewing the grant leaves the schedule paused.","来源授权已撤销。续授权后定时计划仍会暂停。"),"notice"));
    if (permitted("audit")) controls.prepend(action(copy("Renew grant","恢复授权"),"resume",{reason:"local-review"},true));
    return wrap;
  }
  if (v.schedule_error) wrap.append(make("p",copy("The scheduler could not commit a check. Review access and local storage.","定时检查无法写入。请核对授权和本机存储。"),"notice"));
  if (canEdit) {
    if (v.phase === "ready") controls.prepend(action(copy("Simulate gateway change","模拟网关变更"),"change",{},true));
    if (v.phase === "discovery") controls.prepend(action(copy("Verify repair","复核修复"),"repair",{},true));
    if (v.phase === "repair") controls.prepend(action(copy("Check for recurrence","随访复发"),"follow",{},true));
    controls.append(action(copy("Run now","立即检查"),"manual"));
    const upload=make("input");
    upload.type="file"; upload.accept=".json,application/json"; upload.hidden=true;
    upload.onchange=async()=>{
      const f=upload.files[0];
      if(!f)return;
      try {
        if(f.size>8*1024**2)throw new Error(t.checkFiles);
        await applyFile(f);
      } catch (error) {notice.textContent=error.message;notice.hidden=false;}
      finally {upload.value="";}
    };
    async function applyFile(file) {
      // Submit the original bytes so strict JSON validation can catch
      // duplicate fields before an action is selected.
      const response=await localRequest("/api/checks/receipt",{method:"POST",headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.grant)},body:file});
      if(!response.ok)throw new Error((await response.text()).trim());
      await render();
    }
    controls.append(upload,button(copy("Import source response","导入来源回执"),()=>upload.click()));
  }
  const count=v.coverage;
  const preview=v.preview;
  const plan=panel(copy("Check plan","检查计划"));
  plan.classList.add("plan");
  const bar=make("div",undefined,"panel-title");
  const scopeBox=make("div");
  scopeBox.append(make("strong",scope(v.scope)),make("small",[translated(labels,v.phase),t.cycle+" "+v.round, v.enabled ? copy("Next ","下次 ")+time(v.next_at):copy("Schedule off","定时未启用")].join(" · ")));
  bar.append(scopeBox);
  if (canEdit) {
    const schedule=make("div",undefined,"actions");
    if (v.enabled) schedule.append(action(copy("Pause schedule","暂停计划"),"pause",{reason:"operator-pause"}));
    else {
      const every=inputField(copy("Interval (seconds)","间隔（秒）"),v.interval_seconds,"number");
      every.field.min=1; every.field.max=86400; every.field.step=1;
      const enable=button(copy("Enable schedule","启用计划"),()=>{if(every.field.reportValidity())apply({action:"enable",interval_seconds:Number(every.field.value)});});
      enable.dataset.check="enable";
      schedule.append(every.wrap,enable);
    }
    const revoke=button(copy("Revoke grant","撤销授权"),()=>{
      if(confirm(copy("Stop this synthetic source and invalidate pending receipts?","停止此合成来源并使未处理回执失效？")))apply({action:"revoke",reason:"operator-revoke"});
    });
    revoke.dataset.check="revoke";
    schedule.append(revoke);
    bar.append(schedule);
  }
  plan.append(bar);
  const detail=make("details");
  detail.open=!v.round;
  detail.append(make("summary",copy("Preview scope and sources","预览范围与来源")+" · "+preview.expected_tasks+copy(" checks"," 项检查")),
    attributes([[copy("Targets","纳管范围"),(preview.targets||[]).join(" · ")],
      [copy("Executors","执行方"),(preview.executors||[]).join(" · ")],[copy("Missing sources","缺失来源"),(preview.missing_sources||[]).join(" · ") || copy("None","无")],
      [copy("Backup","替补"),preview.backup],[copy("Evidence lifetime","证据有效期"),preview.max_age_ms/1000+copy(" seconds"," 秒")]]));
  plan.append(detail);
  wrap.append(plan);
  if (v.round) {
    const ingress=statCards([[copy("Verified entries / in scope","已核实入口 / 应查入口"),count.verified+" / "+count.total],
      [copy("Entry risks","入口风险"),count.confirmed],[copy("Entries needing evidence","入口待补证"),count.pending],
      [copy("Overdue entry tasks","入口逾期任务"),count.overdue]]);
    ingress.dataset.ingressCoverage="true";
    wrap.append(ingress);
  }
  if (v.inspection_plan) wrap.append(inspectionPanel(v,action));
  if (v.owner_delivery?.total) wrap.append(ownerDeliveryPanel(v.owner_delivery));
  if (v.tasks?.length) {
    const p=panel(copy("Current assignments","本轮派发"));
    p.append(make("p",copy("A task reflects this check window. Its linked case also includes later imports and earlier rounds.","任务只体现本次检查窗口。关联案件还包括其他轮次与后续导入。"),"muted"));
    p.append(resultTable([copy("Ingress","入口"),t.result,copy("Reported receipts","已报告回执"),copy("Assignee / deadline","接手人 / 到期时间"),copy("Action","操作")],v.tasks,task=>{
      const id=v.links[task.id];
      const proof=make("details",undefined,"refs");
      const complete=task.requests.filter(r=>r.status==="reported").length;
      proof.append(make("summary",complete+" / "+task.requests.length));
      for(const r of task.requests) {
        const detail=make("p",[t.roles[r.role]||r.role,translated(labels,r.status),r.assignee].join(" · "));
        detail.dataset.receiptStatus=r.status;
        detail.dataset.receiptRole=r.role;
        proof.append(detail);
        if(r.observed_at)proof.append(make("small",time(r.observed_at)));
        if(r.missing_since)proof.append(make("small",copy("Missing since ","开始缺证 ")+time(r.missing_since)));
        if(r.last_valid_at)proof.append(make("small",copy("Last valid ","上次有效 ")+time(r.last_valid_at)));
        if(r.source_run_ref)proof.append(make("code",r.source_run_ref));
        for(const ref of r.observations||[])proof.append(make("code",ref));
      }
      const operations=make("div",undefined,"task-actions");
      const receipt=v.owner_delivery?.rows?.[task.id];
      if (receipt?.protected) {
        operations.dataset.ownerTask=receipt.state;
        if (id) operations.append(link(copy("Review handoff","核对交接"),"#case/"+id,"case-link"));
        const redirect=(title,code)=>{
          const control=action(title,"reassign",{task_id:task.id,reason:code});
          control.dataset.redirect=code;
          operations.append(control);
        };
        if (canEdit && receipt.can_decline) redirect(copy("Decline and redirect","拒收并转派"),"declined");
        if (canEdit && receipt.can_redirect) redirect(copy("Recipient absent","离岗转派"),"absent");
      } else if (canEdit && ["assigned","needs_evidence"].includes(task.status)) operations.append(action(copy("Send to on-call","转交值班"),"reassign",{task_id:task.id,reason:"manual-handoff"}));
      const sample = task.subject==="unobserved-mcp" && v.phase==="discovery";
      const owner=richCell(task.assignee,sample ? "" : time(task.due_at.replace(/\.\d+Z$/, "Z")));
      if (sample) currentReceiptControls(v,task,owner,operations,canEdit,apply,notice);
      if(!operations.childNodes.length)operations.append(translated(labels,task.status));
      const target=richCell(id?link(task.subject,"#case/"+id,"case-link"):task.subject,[task.revision,translated(labels,task.trigger)].join(" · "));
      const info=make("details",undefined,"refs");
      info.append(make("summary",copy("Task reference","任务引用")),make("code",task.id),make("code",task.binding_id),make("code",task.route_ref),
        make("small",copy("Evidence ","观测 ")+time(task.at)),make("small",copy("Known ","获知 ")+time(task.known_at)),make("small",copy("Grant ","授权 ")+task.grant));
      target.append(info);
      if (receipt) {
        const label=receipt.state==="unmapped"?copy("Recipient not mapped","未映射签收人"):deliveryStatus(receipt.state);
        owner.append(make("small",copy("Owner receipt","责任人签收")+" · "+label));
        if (receipt.received_at) owner.append(make("small",time(receipt.received_at)+(receipt.late?copy(" · Late"," · 逾期签收"):"")));
      } else if (!sample && v.owner_delivery && task.decision==="needs_evidence") {
        owner.append(make("small",copy("Evidence request","补证时限")));
      }
      if(task.overdue)owner.append(make("span",labels.overdue,"badge pending"));
      return [target,richCell(status(task.decision),explanation(task.reason)),proof,owner,operations];
    }));
    wrap.append(p);
  }
  const claimed = v.tasks?.find(task=>task.subject==="candidate-mcp" && v.leads?.some(l=>l.id===task.case_id && l.status==="claimed"));
  if (claimed) wrap.append(claimedGatewayPanel(v,claimed,canEdit,apply,notice));
  if (v.past_checks?.length) wrap.append(pastChecksPanel(v,canEdit,apply,notice));
  if (v.leads?.length) {
    const leads=panel(copy("External leads","外部线索")+" · "+count.unclaimed+copy(" unclaimed"," 条待认领"));
    leads.append(resultTable([copy("Object","对象"),t.source,copy("First / last seen","首次 / 最近观测"),t.result,copy("Action","操作")],v.leads,l=>{
      const ops=make("div",undefined,"task-actions");
      if(l.status==="pending" && canEdit) {
        if(l.claimable)ops.append(action(copy("Verify ownership","核对归属并认领"),"claim",{lead_id:l.id}));
        const why=inputField(copy("Exclusion reference","排除依据编号"),"");
        why.field.placeholder="OPS-42";
        ops.append(why.wrap,button(copy("Exclude for 24h","排除 24 小时"),()=>{if(why.field.reportValidity())apply({action:"exclude",lead_id:l.id,reason:why.field.value.trim()});}));
      } else ops.append(l.owner||time(l.excluded_until));
      return [richCell(l.subject,l.binding_id),richCell(l.provider,l.evidence_ref),richCell(time(l.first_seen),time(l.last_seen)),richCell(translated(labels,l.status),explanation(l.reason)),ops];
    }));
    wrap.append(leads);
  }
  if (v.events?.length) {
    const log=panel(copy("Recent changes","本次变化"));
    log.append(resultTable([copy("Time","操作时间"),t.cycle,copy("Event","事件"),copy("Object","对象"),copy("Details","详情")],[...v.events].reverse(),e=>[
      time(e.at.replace(/\.\d+Z$/, 'Z')),e.round,translated(labels,e.kind),e.kind.startsWith("inspection_")?translated(labels,e.subject):e.subject,
      richCell(explanation(e.reason),e.assignee)
    ]));
    wrap.append(log);
  }
  return wrap;
}
