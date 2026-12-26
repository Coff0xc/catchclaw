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

function checkPage(v) {
  if (location.hash.startsWith("#checks/source/")) return sourceCheckPage(v, location.hash.slice("#checks/source/".length));
  const t = strings[lang], labels = checkLabels();
  const canEdit = permitted("operate");
  function explanation(value) {
    return Object.hasOwn(labels, value) ? labels[value] : reason(value);
  }
  const {wrap,head} = page(copy("Checks","检查任务"), copy(
    "Run the local ingress checks against registered synthetic exports. The scheduler works while this service is running, even with the browser closed.",
    "用已登记的合成导出核对入口。服务运行期间，即使关闭网页，定时检查也会继续。"));
  const notice = make("p", "", "notice");
  notice.hidden = true;
  notice.setAttribute("role","alert");
  head.append(link(copy("Review an offline export","核对离线分页导出"),"#feedsync","case-link"),notice);
  let pending = false;
  async function apply(cmd, upload) {
    if (!wrap.isConnected || pending) return;
    pending = true;
    notice.hidden = true;
    const buttons = wrap.querySelectorAll("button:not(:disabled)");
    buttons.forEach(b => { b.disabled = true; });
    try {
      const path = upload ? "/api/checks?"+upload.query : "/api/checks";
      const response = await localRequest(path, {method:"POST",
        headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.grant)},
        body:upload ? upload.file : JSON.stringify({...cmd,request_id:cmd.request_id || crypto.randomUUID()})});
      if (!response.ok) throw new Error((await response.text()).trim());
      await render();
    } catch (error) {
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
  controls.append(button(copy("Refresh","刷新"), render));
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
  if (v.round) wrap.append(statCards([[copy("Verified / in scope","已核实 / 应查"),count.verified+" / "+count.total],[t.open,count.confirmed],[t.pending,count.pending],[copy("Overdue","逾期"),count.overdue]]));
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
      time(e.at.replace(/\.\d+Z$/, 'Z')),e.round,translated(labels,e.kind),e.subject,richCell(explanation(e.reason),e.assignee)
    ]));
    wrap.append(log);
  }
  return wrap;
}
