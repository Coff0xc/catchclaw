"use strict";

function checkLabels() {
  return {
    ready: copy("Ready", "待启动"), discovery: copy("Initial observation","首次观测"),
    repair: copy("Repair verified","修复复核"), follow: copy("Follow-up","随访"),
    assigned: copy("Assigned","已分派"), escalated: copy("On call","已转值班"),
    complete: copy("Complete","已完成"), pending: copy("Unclaimed","待认领"),
    claimed: copy("Claimed","已认领"), excluded: copy("Excluded","已排除"),
    missing: copy("Missing","缺失"), reported: copy("Received","已收到"),
    manual: copy("Manual","人工"), change: copy("Gateway change","网关变更"),
    periodic: copy("Scheduled","定时"), claim: copy("Claim","认领"),
    resume: copy("Grant renewed","续授权"), timeout: copy("Deadline passed","已逾期"),
    round_started: copy("Round started","开始检查"), round_complete: copy("Round complete","本轮完成"),
    lead_received: copy("New lead","发现线索"), lead_claimed: copy("Ownership verified","已核对归属"),
    controls_as_expected: copy("Controls match the approved policy.", "入口配置和外部观测符合预期。"),
    external_endpoint_not_observed: copy("The external observer did not report this endpoint.", "独立外部来源尚未回报此入口。"),
    gateway_endpoint_not_observed: copy("Gateway readback is missing.", "缺少当前绑定的网关回读。"),
    follow_up_revision_requires_review: copy("The new revision needs a business check.", "新版本需要独立业务验证。"),
    ownership_confirmed: copy("Ownership confirmed","企业归属已确认"),
    new_observation: copy("New observation","新观测待核对"),
    lead_excluded: copy("Excluded","已排除"), receipt_accepted: copy("Receipt accepted","已接收回执"),
    reassigned: copy("Reassigned","已改派"), enabled: copy("Scheduled","已启用计划"),
    paused: copy("Paused","已暂停"), revoked: copy("Revoked","已撤权"),
    checked: copy("Checked","已检查"), change_received: copy("Change received","收到变更"),
    overdue: copy("Overdue","已逾期"), external: copy("External","独立外部观测"),
    ...strings[lang].status
  };
}

function checkPage(v) {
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
  async function apply(cmd) {
    if (!wrap.isConnected || pending) return;
    pending = true;
    notice.hidden = true;
    const buttons = wrap.querySelectorAll("button:not(:disabled)");
    buttons.forEach(b => { b.disabled = true; });
    try {
      const response = await localRequest("/api/checks", {method:"POST",
        headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.grant)},
        body:JSON.stringify({...cmd,request_id:cmd.request_id || crypto.randomUUID()})});
      if (!response.ok) throw new Error((await response.text()).trim());
      await render();
    } catch (error) {
      notice.textContent = copy("Check not applied. ","本次检查未生效。") + error.message;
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
  if (v.tasks?.length) {
    const p=panel(copy("Current assignments","本轮派发"));
    p.append(make("p",copy("A task reflects this check window. Its linked case also includes later imports and earlier rounds.","任务只体现本次检查窗口。关联案件还包括其他轮次与后续导入。"),"muted"));
    p.append(resultTable([copy("Ingress","入口"),t.result,copy("Receipts","回执"),copy("Assignee / deadline","接手人 / 到期时间"),copy("Action","操作")],v.tasks,task=>{
      const id=v.links[task.id];
      const proof=make("details",undefined,"refs");
      const complete=task.requests.filter(r=>r.status==="reported").length;
      proof.append(make("summary",complete+" / "+task.requests.length));
      for(const r of task.requests) {
        proof.append(make("p",[t.roles[r.role]||r.role,translated(labels,r.status),r.assignee].join(" · ")));
        if(r.observed_at)proof.append(make("small",time(r.observed_at)));
        if(r.missing_since)proof.append(make("small",copy("Missing since ","开始缺证 ")+time(r.missing_since)));
        if(r.last_valid_at)proof.append(make("small",copy("Last valid ","上次有效 ")+time(r.last_valid_at)));
        if(r.source_run_ref)proof.append(make("code",r.source_run_ref));
        for(const ref of r.observations||[])proof.append(make("code",ref));
      }
      const operations=make("div",undefined,"task-actions");
      if (canEdit && ["assigned","needs_evidence"].includes(task.status)) operations.append(action(copy("Send to on-call","转交值班"),"reassign",{task_id:task.id,reason:"manual-handoff"}));
      if (canEdit && task.subject==="unobserved-mcp" && v.phase==="discovery" && task.decision==="needs_evidence") {
        operations.append(button(copy("Add sample receipt","补入样例回执"),async()=>{
          try{await apply(await fetchJSON("/api/checks/example"));}
          catch(error){notice.hidden=false;notice.textContent=error.message;}
        }));
      }
      if(!operations.childNodes.length)operations.append(translated(labels,task.status));
      const target=richCell(id?link(task.subject,"#case/"+id,"case-link"):task.subject,[task.revision,translated(labels,task.trigger)].join(" · "));
      const info=make("details",undefined,"refs");
      info.append(make("summary",copy("Task reference","任务引用")),make("code",task.id),make("code",task.binding_id),make("code",task.route_ref),
        make("small",copy("Evidence ","观测 ")+time(task.at)),make("small",copy("Known ","获知 ")+time(task.known_at)),make("small",copy("Grant ","授权 ")+task.grant));
      target.append(info);
      const owner=richCell(task.assignee,time(task.due_at.replace(/\.\d+Z$/, "Z")));
      if(task.overdue)owner.append(make("span",labels.overdue,"badge pending"));
      return [target,richCell(status(task.decision),explanation(task.reason)),proof,owner,operations];
    }));
    wrap.append(p);
  }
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
