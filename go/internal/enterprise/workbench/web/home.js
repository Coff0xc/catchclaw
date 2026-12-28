"use strict";

function shortUTC(value) {
  return time(value?.replace(/\.\d+Z$/, "Z"));
}

function homePage() {
  const o = workspace.overview;
  const empty = !workspace.cases.length && !Object.keys(o.analyses).length && !o.checks?.round;
  const {wrap,head} = page(empty ? copy("Start your first investigation","开启第一次风险核查") : copy("Risk overview","风险概览"));
  wrap.classList.add("home");
  wrap.classList.toggle("home-empty",empty);
  const refresh = button(copy("Refresh","刷新"), () => render());
  refresh.prepend(glyph("reload"));
  const bar = make("div",undefined,"panel-title");
  const actions = make("div",undefined,"actions");
  if (!empty) actions.append(link(triageTitle(),"#triage","action primary"));
  actions.append(refresh);
  bar.append(head.firstElementChild,actions);
  head.append(bar);
  const expired=(o.missing_temporary||[]).filter(k=>k!=="impact" || !o.case_coverage?.recheck);
  if (expired.length) wrap.append(make("p",copy(
    "Temporary analyses have expired. Reload their inputs to use them again. ",
    "部分临时核对已失效。请重新加载相关材料。")+expired.map(triageDomain).join(" · "),"notice"));
  if (empty) {
    head.append(make("p",copy("Trace AI risk to its evidence, identify the responsible team and verify the next action.",
      "追溯 AI 风险的证据，明确责任团队，并核实下一步处置。")));
    const onboarding=make("div",undefined,"home-onboarding");
    if (o.exercises?.length) onboarding.append(guidedStart(o.exercises));
    onboarding.append(homeImport());
    wrap.append(onboarding);
    wrap.append(startPaths());
    return wrap;
  }
  const names = {sample:copy("Built-in exercise","内置演练"),import:copy("Local reports","本地报告"),
    verify:copy("Recalculation","复算"),dispatch:copy("Scheduled or manual check","入口检查"),advisory:copy("Advisory exercise","公告演练")};
  const title = o.last ? [copy("Last report import","最近导入"),names[o.last.source] || o.last.source,shortUTC(o.last.at)].join(" · ") :
    copy("No case reports loaded. Analyses have their own evidence windows.","尚未载入案件报告。专项核对单独列出证据时点。");
  head.append(make("p",title,"overview-date"));
  if (feedback?.guided && workspace.cases.length) {
    const r=feedback.guided;
    const box=make("div",undefined,"receipt");
    box.setAttribute("role","status");
    box.dataset.outcome="import";
    box.append(make("strong",copy("Exercise loaded","已加载演练")),
      make("span",[r.reports+copy(" reports"," 份报告"),r.modules.length+copy(" analyses"," 项核对"),
        r.skipped ? r.skipped+copy(" outside scope"," 份材料超出范围，已跳过") : ""].filter(Boolean).join(" · ")),
      link(copy("Investigate all results","查看全部待核查项"),"#triage"));
    if (r.id==="mcp") {
      for (const item of workspace.cases) box.append(link(item.subject,"#case/"+item.id,"case-link"));
    }
    wrap.append(box);
    feedback=undefined;
  }
  const inspections=o.inspection_queue && homeInspection(o.inspection_queue);
  if (workspace.cases.length) {
    const rows = noticeRows(o);
    const list = inboxPanel(rows,inspections);
    if (o.case_coverage?.recheck && permitted("operate")) wrap.append(restoreCaseLinks(o.case_coverage));
    wrap.append(list.workload);
    importReceipt(wrap);
    const columns=make("div",undefined,"overview-columns");
    const main=make("div",undefined,"overview-main");
    main.append(list.panel);
    if (inspections) main.append(inspections.panel);
    const side=make("aside",undefined,"overview-side");
    side.append(make("h2",copy("Evidence & follow-up","证据与跟进"),"overview-side-heading"),homeSources(o));
    if (o.checks) side.append(checkCoverage(o.checks));
    if (o.delivery?.rows?.length || o.delivery?.uncertain) side.append(deliveryProgress(o.delivery));
    if (o.exception_count) {
      const registry=panel(copy("Exceptions & incidents","风险例外与事件"));
      registry.classList.add("overview-checks");
      registry.append(make("p",copy("Check the earliest expiry and any open incidents.","核对最早截止时间并跟进未结事件。"),"muted"),
        link(copy("Cases on record · ","已登记案件 · ")+o.exception_count,"#exceptions","action"));
      side.append(registry);
    }
    columns.append(main,side);
    wrap.append(columns);
  } else {
    if (inspections) wrap.append(inspections.panel);
    if (o.checks) wrap.append(checkCoverage(o.checks));
    wrap.append(homeSources(o));
    if (permitted("operate")) wrap.append(homeImport());
  }
  wrap.append(analysisWindows(o),startPaths());
  return wrap;
}

function homeImport() {
  const section=make("section",undefined,"home-import");
  const heading=make("div",undefined,"home-import-heading");
  heading.append(glyph("cases"),make("h2",copy("Work with reports","报告导入")));
  section.append(heading);
  if (permitted("operate")) importPanel(section);
  else section.append(make("p",copy("Ask an operator to import reports or start a check. You can read the results here.",
    "当前工作区还没有报告。处置人员导入材料或启动检查后，你可以在这里查看结果。"),"notice"));
  return section;
}

function startPaths() {
  const section = make("section",undefined,"intro-paths");
  section.append(make("h2",copy("Follow a case","按场景核查")));
  const grid = make("div",undefined,"path-grid");
  function path(id, title, note) {
    const a = link("","#"+id,"scenario");
    const text=make("div",undefined,"scenario-copy");
    text.append(make("strong",title),make("span",note));
    a.append(glyph(id),text,glyph("arrow"));
    grid.append(a);
  }
  if (workspace.checks) path("checks",copy("Gateway policy changed","网关策略变更"),
    copy("Check five endpoints, resolve a missing receipt and claim a new lead.","核对五个入口，追查一份缺失回执，认领新线索。"));
  if (workspace.checks) path("advisories",copy("One advisory, three deployments","一条公告，三个部署"),
    copy("Find the running versions and trace an upgrade that was rolled back.","查清实际运行版本，追踪一次修复后的回退。"));
  if (!workspace.scope || (workspace.scope.tenant_id==="demo-eu" && workspace.scope.region==="eu-demo" && workspace.scope.environment==="prod-sim")) path("crm",copy("Reduce CRM write access","收回多余的 CRM 写权限"),
    copy("Check the approved change, readback and legitimate customer requests.","核实事前批准、生效权限和原有业务能否正常办理。"));
  else path("assets",copy("Review your AI inventory","核对 AI 资产"),
    copy("Trace a deployment to its owner, active controls and evidence sources.","从部署追溯责任人、控制措施和证据来源。"));
  section.append(grid);
  return section;
}

function noticeRows(o) {
  const cases = new Map(workspace.cases.map(c => [c.id,c]));
  const deliveries = new Map((o.delivery?.rows || []).map(row => [row.id,row.state]));
  return o.notices.map(n => {
    const c=cases.get(n.id), a=currentAssignment(c, workspace.assignments?.[n.id]);
    return {n,c,delivery:deliveries.get(n.id),a,mine:a && a.assignee===workspace.actor.name,
      overdue:a && Date.parse(a.due_at)<=Date.now()};
  });
}

// Only the urgency controls are shared. A case notice, its unread state,
// and a named owner receipt each keep their own independent denominator.
function homeInspection(queue) {
  const panel=make("section",undefined,"panel panel-inner inspection");
  const summary=inspectionSummary(queue);
  panel.dataset.inspectionQueue=summary.dataset.inspectionQueue;
  delete summary.dataset.inspectionQueue;
  panel.append(summary);
  if (queue.unavailable) return {panel};
  const rows=queue.rows||[];
  const groups={critical:"business",confirmed:"risk",incomplete:"incomplete",review:"review"};
  const selected=f=>groups[f] ? rows.filter(r=>r.group===groups[f]) : rows;
  const header=make("div",undefined,"panel-title");
  const label=make("label",copy("Find a handoff","查找巡检待办"),"filter search");
  const term=make("input");
  term.type="search";
  term.autocomplete="off";
  term.maxLength=160;
  term.placeholder=copy("Object, team or scope","对象、团队或范围");
  term.dataset.inspectionSearch="true";
  label.append(term);
  const count=make("span");
  count.setAttribute("role","status");
  header.append(label,count);
  const items=make("div",undefined,"analysis-windows");
  panel.append(header,items,make("small",copy(
    "These local handoffs are separate from case updates, tickets and signed receipts.",
    "巡检待办单列，与案件变化、工单和签收分别统计。")));
  let filter="all";
  function display(id) {
    filter=id;
    const search=term.value.trim().toLowerCase();
    const visible=selected(id).filter(r=>[r.subject,r.owner,r.assignee,r.scope.tenant_id,r.scope.region,r.scope.environment,
      r.handoff.kind,r.decision,r.reason].some(x=>x?.toLowerCase().includes(search)));
    count.dataset.inspectionMatched=visible.length;
    count.textContent=copy("Matching handoffs · ","符合条件的巡检待办 · ")+visible.length;
    items.replaceChildren();
    for (const r of visible) {
      const a=triageLink(r);
      const badge=make("span",inspectionFinding(r),
        "badge "+(r.group==="incomplete"?"pending":"risk"));
      const head=make("div",undefined,"panel-title");
      head.append(make("strong",r.subject),badge);
      a.replaceChildren(head,make("small",inspectionLabel(r.handoff.kind)+" · "+r.assignee),
        make("small",[r.scope.tenant_id,r.scope.region,r.scope.environment].join(" / ")),make("small",inspectionAge(r)));
      items.append(a);
    }
  }
  term.oninput=()=>display(filter);
  display(filter);
  return {panel,display,count:id=>selected(id).length};
}

function inboxPanel(rows,inspections) {
  const t = strings[lang];
  const names = {
    recurrence:copy("Investigate the recurrence","核查修复后复发的原因"),business:copy("Check the business impact","核实违规造成的业务影响"),
    risk:copy("Plan a fix","安排修复"),incomplete:copy("Resolve evidence gaps","补齐缺失或冲突的证据"),
    action_changed:copy("Required action changed","处置要求已更新"),
    review:copy("Request independent verification","安排独立复核"),monitor:copy("Monitor for changes","持续观察")
  };
  const matches = {
    latest:r=>r.n.latest, unread:r=>r.n.unread, mine:r=>r.mine, overdue:r=>r.overdue,
    all:()=>true, critical:r=>r.n.priority<=1, confirmed:r=>r.n.priority===2,
    incomplete:r=>r.n.reason==="incomplete", review:r=>r.n.reason==="review"
  };
  const labels = {latest:copy("Latest batch","本次变化"),unread:copy("Unread","我的未读"),mine:copy("Assigned to me","分给我"),
    overdue:copy("Overdue","已逾期"),all:t.all,critical:copy("Reopened or business violation","复发或业务异常"),
    confirmed:copy("Other confirmed risks","其他已确认风险"),incomplete:t.pending,review:copy("Awaiting review","待复核")};
  const groups=["critical","confirmed","incomplete","review"];
  const groupCounts=new Map(groups.map(id=>[id,rows.filter(matches[id]).length]));
  const other=rows.length-[...groupCounts.values()].reduce((total,n)=>total+n,0);
  const workload=make("section",undefined,"overview-workload");
  const workloadOverview=make("div",undefined,"workload-overview");
  const workloadNumber=make("div",undefined,"workload-number");
  workloadNumber.append(make("strong",rows.length),make("span",copy("case updates","条案件变化")));
  // A second visual reading of the exact same partition. The existing buttons
  // remain the keyboard-accessible way to filter each status.
  const ns="http://www.w3.org/2000/svg";
  const ring=document.createElementNS(ns,"svg");
  ring.setAttribute("viewBox","0 0 100 100");
  ring.setAttribute("class","workload-ring");
  ring.setAttribute("aria-hidden","true");
  function circle(className) {
    const segment=document.createElementNS(ns,"circle");
    for (const [key,value] of Object.entries({cx:50,cy:50,r:39,pathLength:100,fill:"none",class:className,transform:"rotate(-90 50 50)"})) segment.setAttribute(key,String(value));
    return segment;
  }
  ring.append(circle("ring-track"));
  let position=0;
  if (rows.length && other>=0) {
    for (const [id,n] of [...groupCounts,["other",other]]) {
      if (!n) continue;
      const portion=n/rows.length*100;
      const segment=circle("ring-segment");
      segment.dataset.ringSegment=id;
      segment.setAttribute("stroke-dasharray",portion+" "+(100-portion));
      segment.setAttribute("stroke-dashoffset",String(-position));
      position+=portion;
      ring.append(segment);
    }
  }
  const workloadVisual=make("div",undefined,"workload-visual");
  workloadVisual.append(ring,workloadNumber);
  const distribution=make("div",undefined,"overview-distribution");
  distribution.setAttribute("role","group");
  distribution.setAttribute("aria-label",copy("Breakdown of case updates","案件变化分布"));
  const remaining=make("div",undefined,"workload-meta");
  const unread=make("span");
  remaining.append(unread,make("span",copy("Other updates","其他变化")+" · "+other));
  workloadOverview.append(make("h2",copy("Case workload","案件工作量")),workloadVisual,distribution,remaining);
  const indicators=make("div",undefined,"overview-stats");
  workload.append(workloadOverview,indicators);
  const list=make("section",undefined,"panel inbox");
  const bar = make("div",undefined,"panel-title inbox-title");
  const count = make("span");
  count.setAttribute("role","status");
  const go = link(t.cases + " · " + rows.length,"#cases");
  go.append(glyph("arrow"));
  const inboxHeading=make("div",undefined,"inbox-heading");
  inboxHeading.append(glyph("triage"),make("h2",copy("Case updates","案件变化")));
  bar.append(inboxHeading,go);
  const choices=make("div",undefined,"inbox-tabs");
  const body=make("div",undefined,"inbox-list");
  const more=make("div",undefined,"actions pager");
  const explanation=make("div",undefined,"inbox-note");
  const readFeedback=make("div",undefined,"inbox-feedback");
  readFeedback.setAttribute("role","status");
  explanation.append(count,make("small",copy("Marking as read only affects your view.","标为已读只改变个人阅读进度。")));
  list.append(bar,choices,explanation,readFeedback,body,more);
  let filter="latest", start=0;
  const size=7;
  function refresh(read, animate=false) {
    inspections?.display?.(filter);
    const visible=rows.filter(matches[filter]);
    if (start>=visible.length) start=Math.max(0,start-size);
    for (const f of [indicators,choices]) {
      for (const b of f.children) b.setAttribute("aria-pressed",String(b.dataset.filter===filter));
    }
    const groupSelected=groups.includes(filter);
    distribution.classList.toggle("group-selected",groupSelected);
    ring.classList.toggle("group-selected",groupSelected);
    for (const segment of ring.querySelectorAll(".ring-segment")) segment.classList.toggle("chosen",segment.dataset.ringSegment===filter);
    for (const b of distribution.querySelectorAll("button")) b.setAttribute("aria-pressed",String(b.dataset.segment===filter));
    unread.textContent=copy("Unread","我的未读")+" · "+rows.filter(matches.unread).length;
    count.textContent=["latest","all"].includes(filter)
      ? copy("Monitoring · ","持续观察 · ")+visible.filter(r=>r.n.reason==="monitor").length
      : labels[filter]+" · "+visible.length;
    readFeedback.replaceChildren();
    if (read) readFeedback.append(make("span",copy("Read status saved · ","已保存已读进度 · ")+read.subject));
    body.classList.toggle("user-results",Boolean(read)||animate);
    body.replaceChildren();
    if (!visible.length) body.append(make("p",filter==="latest" ?
      copy("No case changed in the last report batch. Check coverage and earlier unread items.","最近一批报告没有改变案件结论。仍可查看来源覆盖和以前的未读提醒。") :
      copy("No matching updates.","没有符合条件的变化。"),"empty"));
    let confirmed;
    for (const row of visible.slice(start,start+size)) {
      const entry=inboxRow(row,names,refresh);
      if (read?.id===row.c.id) {
        entry.dataset.readConfirmed="true";
        confirmed=entry;
      }
      body.append(entry);
    }
    more.replaceChildren();
    if (visible.length>size) {
      const prev=button(copy("Previous","上一页"),()=>{start-=size;refresh(undefined,true)});
      const next=button(copy("Next","下一页"),()=>{start+=size;refresh(undefined,true)});
      prev.disabled=start===0;
      next.disabled=start+size>=visible.length;
      more.append(prev,make("small",(start+1)+"–"+Math.min(visible.length,start+size)+" / "+visible.length),next);
    }
    for (const b of choices.children) b.textContent=labels[b.dataset.filter]+" "+rows.filter(matches[b.dataset.filter]).length;
    if (read?.focus) {
      const next=body.children[Math.min(read.index,body.children.length-1)];
      (confirmed?.querySelector(".case-link") || next?.querySelector(".case-link") ||
        choices.querySelector('[aria-pressed="true"]') || indicators.querySelector('[aria-pressed="true"]'))?.focus();
    }
  }
  function choose(id) {
    filter=id;
    start=0;
    refresh(undefined,true);
  }
  for (const id of groups) {
    const n=groupCounts.get(id);
    if (!n) continue;
    const segment=make("button",undefined,"distribution-segment");
    segment.type="button";
    segment.disabled=busy;
    segment.dataset.segment=id;
    segment.title=labels[id]+" · "+n;
    segment.setAttribute("aria-label",segment.title);
    segment.style.flexGrow=String(n);
    segment.addEventListener("click",()=>choose(id));
    distribution.append(segment);
  }
  if (other>0) {
    const segment=make("span",undefined,"distribution-segment");
    segment.dataset.segment="other";
    segment.title=copy("Other updates","其他变化")+" · "+other;
    segment.setAttribute("aria-hidden","true");
    segment.style.flexGrow=String(other);
    distribution.append(segment);
  }
  for (const id of [...groups,"latest","unread","mine","overdue","all"]) {
    const b=button("",()=>choose(id));
    b.dataset.filter=id;
    if (groups.includes(id)) {
      const title=make("span",undefined,"indicator-label");
      const dot=make("i",undefined,"indicator-dot");
      dot.setAttribute("aria-hidden","true");
      title.append(dot,make("span",labels[id]));
      const n=groupCounts.get(id);
      const share=make("meter",undefined,"indicator-share");
      share.min=0;
      share.max=rows.length||1;
      share.value=n;
      share.setAttribute("aria-hidden","true");
      b.append(title,make("strong",n),share);
      if (rows.length) b.append(make("small",Math.round(n/rows.length*100)+"% "+copy("of updates","占全部变化")));
      if (inspections?.count) {
        const inspectionCount=inspections.count(id);
        const extra=make("small",copy("Inspection handoffs · ","巡检待办 · ")+inspectionCount);
        extra.dataset.inspectionCount=inspectionCount;
        b.append(extra);
      }
      indicators.append(b);
    } else choices.append(b);
  }
  refresh();
  return {workload,panel:list};
}

function inboxRow({n,c,a,overdue,delivery},names,refresh) {
  const row=make("article",undefined,"inbox-item");
  row.dataset.case=c.id;
  row.dataset.unread=String(n.unread);
  if (n.reason==="action_changed") row.dataset.actionUpdate="true";
  row.dataset.priority=n.priority;
  const info=make("div",undefined,"inbox-context");
  const title=make("div",undefined,"actions inbox-row-title");
  title.append(link(c.subject,"#case/"+c.id,"case-link"),status(c.decision));
  const label=c.advisory_hold ? bilingual(c.advisory_hold.label) :
    c.lifecycle.close_recommended ? copy("Confirm closure recommendation","确认关单建议") : names[n.reason];
  const owner=a ? [a.assignee,assignmentInfo(c,a)].join(" · ") : c.owner;
  info.append(title, make("span",[label,owner].filter(Boolean).join(" · "),overdue ? "late" : ""),
    make("small",[strings[lang][c.kind],c.context,time(c.at),n.known_at!==c.at ? copy("Known ","证据到达 ")+time(n.known_at) : null].filter(Boolean).join(" · ")));
  if (n.reason==="action_changed") {
    info.append(make("small",copy("Action published ","处置要求发布于 ")+time(n.at)));
  }
  if (delivery && delivery!=="assignment") {
    const progress=make("small",deliveryStatus(delivery),"inbox-delivery");
    progress.dataset.delivery=delivery;
    info.append(progress);
  }
  if (n.refund_facts && permitted("original")) {
    title.querySelector(".case-link").dir = "ltr";
    info.append(refundNotice(n.refund_facts));
  }
  const seen=make("div",undefined,"seen");
  row.append(info,seen);
  if (!n.unread) {
    seen.append(glyph("seen"),copy("Read","已读"));
    return row;
  }
  const mark=button(copy("Mark read","标为已读"),async()=>{
    const generation=accessGeneration;
    const hadFocus=document.activeElement===mark;
    mark.disabled=true;
    mark.setAttribute("aria-busy","true");
    mark.textContent=copy("Saving…","正在保存…");
    try {
      await submit("/api/cases/"+n.id+"/read",JSON.stringify({revision:n.revision}));
      if (generation===accessGeneration && row.isConnected) {
        const focus=hadFocus && (document.activeElement===mark || document.activeElement===document.body);
        const index=Array.from(row.parentElement.children).indexOf(row);
        n.unread=false;
        refresh({id:c.id,subject:c.subject,focus,index});
        showDeskFeedback("success");
      }
    } catch {
      if (generation!==accessGeneration || !row.isConnected) return;
      mark.removeAttribute("aria-busy");
      mark.textContent=copy("Mark read","标为已读");
      const error=make("p",copy("Could not save. Refresh and check the latest update.","保存失败，请刷新后核对最新变化。"),"notice");
      error.setAttribute("role","alert");
      info.append(error);
      showDeskFeedback("error");
    }
  });
  mark.dataset.action="mark-read";
  mark.setAttribute("aria-label",mark.textContent+" · "+c.subject);
  seen.append(mark);
  return row;
}

function coverageMeter(value,total,label,key) {
  const meter=make("progress");
  meter.max=total || 1;
  meter.value=value;
  meter.dataset.deskProgress=key;
  meter.setAttribute("aria-label",label);
  return meter;
}

function checkCoverage(v) {
  const box=panel(copy("Ingress coverage","入口覆盖"));
  box.classList.add("overview-checks");
  if (v.schedule_error || !v.authorized) box.append(make("p",v.schedule_error ?
    copy("Update failed. Check the last successful round and source grant.","更新失败。请检查上次成功的结果和来源授权。") :
    copy("Source access was revoked. Review the scope before renewing.","来源授权已撤销。请先复核范围再续授权。"),"notice"));
  if (v.authorized && v.round) {
    const group=new Map();
    const labels=checkLabels();
    for (const task of v.tasks) for (const r of task.requests || []) {
      const key=r.role;
      if (!group.has(key)) group.set(key,{ok:0,total:0,gaps:new Map()});
      const row=group.get(key);
      row.total++;
      if (r.status==="reported") row.ok++;
      else {
        if (!row.gaps.has(r.status)) row.gaps.set(r.status,[]);
        row.gaps.get(r.status).push(task.subject);
      }
    }
    const c=v.coverage;
    box.append(make("strong",c.verified+" / "+c.total+" "+copy("verified","已核实"),"coverage-total"));
    box.append(make("small",copy("Round ","第 ")+v.round+copy(" · "," 轮 · ")+shortUTC(v.last_at)));
    const meter=coverageMeter(c.verified,c.total,copy("Verified endpoints","已核实入口"),"ingress");
    box.append(meter,make("small",copy("Only receipts marked as reported count below.","下方只计入状态为已报告的回执。")));
    for (const [role,r] of group) {
      const row=make("div",undefined,"source-count");
      row.append(make("span",strings[lang].roles[role] || labels[role] || role),make("strong",r.ok+" / "+r.total));
      box.append(row);
      for (const [state,names] of r.gaps) {
        const detail=make("small",translated(labels,state)+" · "+names.join(", "),"late");
        detail.dataset.receiptStatus=state;
        detail.dataset.receiptRole=role;
        box.append(detail);
      }
    }
    if (c.overdue) box.append(make("p",copy("Overdue checks · ","超时检查 · ")+c.overdue,"late"));
    const leads=(v.leads || []).filter(l=>l.status==="pending").sort((a,b)=>Date.parse(a.first_seen)-Date.parse(b.first_seen));
    if (leads.length) {
      const area=make("div",undefined,"home-leads");
      area.append(make("h3",copy("Unclaimed leads","待认领线索")+" · "+leads.length));
      for (const l of leads) {
        const mins=Math.max(0,Math.floor((Date.now()-Date.parse(l.first_seen))/60000));
        const duration=mins>=1440 ? Math.floor(mins/1440)+copy(" d "," 天 ")+Math.floor(mins%1440/60)+copy(" h"," 小时") :
          mins>=60 ? Math.floor(mins/60)+copy(" h "," 小时 ")+(mins%60)+copy(" min"," 分钟") : mins+copy(" min"," 分钟");
        const age=make("small",copy("First seen ","首次发现于 ")+duration+copy(" ago","前")+" · "+l.owner);
        age.title=shortUTC(l.first_seen);
        area.append(link(l.subject,"#checks"),age);
      }
      box.append(area);
    }
  } else if (v.authorized) box.append(make("p",copy("No completed round. Preview the scope and evidence providers first.",
    "尚无已完成的检查。可先预览纳管入口和证据来源。"),"muted"));
  box.append(link(copy("View checks","查看检查任务"),"#checks","action"));
  return box;
}

function deliveryStatus(state) {
  const labels={
    assignment:copy("Assign this round","本轮待分派"),
    assigned:copy("Review this summary","请核对本轮摘要"),
    stale:copy("Review new evidence","依据已更新，需重新核对"),
    authority:copy("Check owner and active mandate","核对责任人和有效授权"),
    evidence:copy("Check evidence and owner","核对证据和归属"),
    opened:copy("Summary opened · awaiting receipt","已查看依据，待确认收到"),
    exercise:copy("Exercise receipt","演练已确认"),
    received:copy("Confirmed by designated account","指定账号已确认")
  };
  return translated(labels,state);
}

function deliveryInterval(ms) {
  if (ms<1000) return ms+" ms";
  if (ms<60000) return Math.round(ms/10)/100+copy(" s"," 秒");
  const minutes=Math.floor(ms/60000);
  if (minutes<60) return minutes+copy(" min "," 分 ")+Math.floor(ms/1000%60)+copy(" s"," 秒");
  const hours=Math.floor(minutes/60);
  if (hours<24) return hours+copy(" h "," 时 ")+(minutes%60)+copy(" min"," 分");
  return Math.floor(hours/24)+copy(" d "," 天 ")+(hours%24)+copy(" h"," 时");
}

function deliveryProgress(d) {
  const box=panel(copy("Evidence handoff","风险交接"));
  box.classList.add("overview-checks","delivery-progress");
  if (!d.rows.length) {
    box.dataset.deliveryPopulation="uncertain";
    box.append(make("strong",copy("No risks eligible for receipt","当前无可签收风险"),"coverage-total"),
      make("small",copy("Uncertain cases · ","待核案件 · ")+d.uncertain),
      make("small",copy("These cases need evidence and do not count toward receipts. No timed receipts.",
        "这些案件待补证，单独统计。暂无可计时回执。"),"muted"));
    return box;
  }
  box.append(make("strong",d.received+" / "+d.rows.length+copy(" acknowledged"," 已确认收到"),"coverage-total"),
    coverageMeter(d.received,d.rows.length,copy("Confirmed handoffs","已确认收到的风险交接"),"handoffs"),
    make("small",copy("Only designated accounts count. Includes reopened cases.","仅统计指定账号的确认，含重开案件。")),
    make("small",copy("Exercise receipts · ","演练回执 · ")+d.exercises+copy("   /   Uncertain · ","   /   待核案件 · ")+d.uncertain,"muted"));
  const timings=[[copy("Local publication","本机发布"),d.from_publication],[copy("Observed in report","报告内观测"),d.from_observation]];
  for(const [name,series] of timings) {
    if (!series) continue;
    const metric=make("div",undefined,"delivery-time");
    const median=copy("Median ","中位 ")+deliveryInterval(series.median_ms);
    metric.append(make("small",name+copy(" to receipt · n=","至确认 · 样本 ")+series.samples),
      make("strong",median+" · P90 "+deliveryInterval(series.p90_ms)));
    metric.title=series.median_ms+" ms · P90 "+series.p90_ms+" ms";
    box.append(metric);
  }
  if (!d.from_publication) box.append(make("small",copy("No timed receipts. Exercises are excluded.","暂无可计时回执。演练不计时。"),"muted"));
  const details=make("details",undefined,"delivery-list");
  details.append(make("summary",copy("Review each handoff","逐案查看进度")));
  const byId=new Map(workspace.cases.map(c=>[c.id,c]));
  for (const item of d.rows) {
    const c=byId.get(item.id);
    if (!c) continue;
    const entry=link(c.subject,"#case/"+item.id);
    entry.append(make("small",deliveryStatus(item.state)));
    details.append(entry);
  }
  box.append(details);
  return box;
}

function restoreCaseLinks(v) {
  const box=make("section",undefined,"restore-links");
  const note=make("span",copy("Four reports and both sources still match the built-in MCP exercise. Recheck the links for this session.",
    "4 份原始报告、资产清单和委托记录仍与内置演练一致。可在本次会话重新核对关联。"));
  note.setAttribute("role","status");
  const reload=button(copy("Recheck MCP links","重新核对 MCP 关联"),async()=>{
    if (busy) return;
    const generation=accessGeneration, before=request;
    busy=true;
    reload.disabled=true;
    note.textContent=copy("Checking the original reports…","正在核对原报告…");
    try {
      await submit("/api/exercises/mcp-recheck",JSON.stringify({revision:v.recheck}));
      if (generation===accessGeneration && before===request) location.hash="#impact";
    } catch {
      if (generation===accessGeneration && before===request) {
        note.textContent=copy("Could not confirm the original inputs. Refresh the overview to check the latest evidence.",
          "未能确认原始材料。请刷新概览，查看最新证据。");
      }
    } finally {
      if (generation===accessGeneration) busy=false;
    }
  });
  reload.dataset.recheck="mcp";
  const info=make("div");
  info.append(make("strong",copy("The case links expired on restart","重启后，案件与调用的临时关联已失效")),note);
  box.append(info,reload);
  return box;
}

function caseCoveragePanel(v) {
  const box=make("div",undefined,"case-coverage");
  const unknown=copy("Unknown","未知");
  function row(name,value) {
    const line=make("div",undefined,"source-count");
    line.append(make("span",name),make("strong",value));
    box.append(line);
  }
  if (v.eligible) {
    const share=n=>n==null ? unknown : n+" / "+v.eligible;
    box.append(make("strong",copy("Ingress and supply cases","入口与供应链案件")));
    row(copy("Linked to assets","能定位资产"),share(v.assets));
    row(copy("Linked to calls","能核对调用"),share(v.business?.cases));
    if (v.business) {
      const b=v.business;
      row(copy("Distinct calls","去重后调用"),b.calls);
      row(copy("Business actions completed","已完成的业务操作"),b.effects);
      row(copy("Confirmed deliveries","已确认送达"),b.delivered);
      box.append(link(copy("Inspect the call evidence","查看调用依据"),"#impact","case-link"));
    } else {
      box.append(make("small",copy("No current case-to-call mapping. Separate samples cannot establish what happened in these cases.",
        "当前没有可用的案件调用映射。单独的样例无法证明这些案件发生了什么。"),"muted"));
    }
  }
  if (v.separate) row(copy("Agent activity counted separately","单列的 Agent 行为案件"),v.separate);
  return box;
}

function homeSources(o) {
  const section=panel(copy("Evidence coverage","证据覆盖"));
  section.classList.add("overview-checks");
  if (o.assets) {
    const a=o.assets;
    const sources=o.sources || [];
    const missing=sources.filter(s=>s.state!=="reported");
    section.append(make("strong",(sources.length-missing.length)+" / "+sources.length+" "+copy("current sources","当前有效来源"),"coverage-total"),
      make("small",copy("At the catalog cutoff · ","资产清单截止时间 · ")+shortUTC(o.analyses.catalog.at)));
    if (sources.length) section.append(coverageMeter(sources.length-missing.length,sources.length,copy("Current evidence sources","当前有效证据来源"),"sources"));
    const states=make("div",undefined,"source-count");
    states.append(make("span",copy("Assets covered","已核实资产")),make("strong",a.covered+" / "+a.registered));
    section.append(states);
    for (const s of missing) section.append(make("small",s.id+" · "+catalogReason("source_"+s.state),"late"));
    section.append(link(copy("View sources","查看证据来源"),"#sources","action"));
  } else section.append(make("p",copy("No asset inventory loaded. Source coverage is unknown.","尚未导入资产清单，无法判断来源覆盖。"),"muted"),
    link(copy("Open inventory","打开资产清单"),"#assets","action"));
  if (o.case_coverage) section.append(caseCoveragePanel(o.case_coverage));
  const uncertain=workspace.cases.filter(c=>c.kind==="supply" && c.lifecycle?.risk==="unknown");
  if (uncertain.length) {
    const detail=make("details",undefined,"uncertain-deployments");
    detail.append(make("summary",copy("Unconfirmed deployments","待核部署")+" · "+uncertain.length));
    for (const c of uncertain) detail.append(link(c.subject,"#case/"+c.id));
    section.append(detail);
  }
  return section;
}

function analysisWindows(o) {
  const box=panel(copy("Separate analyses","专项核对"));
  const records=Object.entries(o.analyses);
  if (!records.length) {
    box.append(make("p",copy("You can compare permissions, delegated actions or sharing records here. These checks have their own scope.",
      "可单独检查权限、跨 Agent 委托和对外共享。每项分析保留自己的范围和证据时点。"),"muted"));
    const actions=make("div",undefined,"actions");
    for (const [id,v] of reportViews) actions.append(link(v.title(),"#"+id,"action"));
    box.append(actions);
    return box;
  }
  box.append(make("p",copy("These evidence windows are separate from case totals.","以下分析按各自的证据时点展示，结果不计入案件总数。"),"muted"));
  const grid=make("div",undefined,"analysis-windows");
  for (const [id,w] of records) {
    const a=link("",id==="catalog" ? "#assets" : "#"+id);
    a.append(make("strong",id==="catalog" ? catalogLabels().assets : reportViews.get(id)?.title() || id),
      make("small",[w.scope.tenant_id,shortUTC(w.known_at),w.transient ? copy("Temporary","临时结果") : ""].filter(Boolean).join(" · ")));
    grid.append(a);
  }
  box.append(grid);
  return box;
}


// The server has already discarded out-of-scope templates. The browser
// submits only a profile identifier and its snapshot revision.
function guidedStart(plans) {
  const preview=workspace.overview.checks;
  if (preview?.authorized && !preview.enabled && !preview.round && !preview.schedule_error) plans=[{id:"shift"},...plans];
  const labels={
    shift:[shiftName(),copy("Investigate a gateway change and a supplier advisory","跟进一次网关变更和一条供应链公告"),
      copy("Start with the first alert. Check who owns each risk, verify a repair and see what changed after rollback.",
        "从第一条告警开始，逐步核对责任人、复核修复，再看回退后哪些案件需要重开。")],
    workspace:[copy("Full workspace","完整工作区"),copy("Start with the highest-priority case","从最紧急的案件入手"),
      copy("Investigate a recurrence, check the business impact and find the missing evidence across analyses.",
        "查看复发和业务异常，按责任人找到待办，回查每条结论依据。")],
    mcp:[copy("MCP cases","MCP 案件"),copy("Follow an exposed service to its actual calls","从入口风险追到实际业务"),
      copy("Compare an API incident and a component advisory. Check where the same two calls went, without counting them twice.",
        "打开入口和公告两个案件，查看指向同两次调用的证据，核对实际送达和业务结果。")],
    deployment:[copy("Shared service","共享服务"),copy("Follow two agents through one deployment","追踪共用同一服务的两个 Agent"),
      copy("Connect the asset and delegation records, then compare actual calls, business effects and delivery receipts.",
        "用相互匹配的清单、委托记录和映射，核对实际调用、业务结果与交付记录。")],
    budget:[copy("Model costs","模型费用"),copy("Follow a retry to the bill","从模型重试追到账单"),
      copy("Open the matched deployment, reconcile metering and settlement and inspect recovery after an interruption.",
        "载入配套部署，逐次核实计量与结算，检查一次故障的隔离和恢复情况。")]
  };
  const card=make("section",undefined,"guided");
  const area=make("div",undefined,"guided-copy");
  const heading=make("div",undefined,"guided-heading");
  heading.append(glyph("home"),make("span",copy("Guided local exercise","本地引导演练")));
  const choices=make("div",undefined,"actions guided-choices");
  const summary=make("div",undefined,"guided-summary");
  summary.setAttribute("aria-live","polite");
  const stats=make("div",undefined,"guided-metrics");
  const visual=make("div",undefined,"guided-visual");
  const more=make("details",undefined,"guided-more");
  const start=button(copy("Start exercise","开始演练"),()=>launch(selected),true);
  start.dataset.action="guided-start";
  start.append(glyph("arrow"));
  const message=make("span");
  message.setAttribute("role","status");
  let selected=plans[0];
  const actions=make("div",undefined,"actions");
  actions.append(start,message);
  const picker=make("div",undefined,"guided-picker");
  picker.append(make("span",copy("Choose an exercise","选择演练场景")),choices);
  area.append(heading,summary,picker,actions);
  const side=make("div",undefined,"guided-breakdown");
  const previewHeading=make("div",undefined,"guided-preview-heading");
  previewHeading.append(make("h3",copy("Exercise preview","演练预览")),make("span",copy("Synthetic data","合成数据")));
  side.append(previewHeading,stats,visual,more);
  card.append(area,side);
  function setPlan(p, animate=false) {
    selected=p;
    card.classList.toggle("user-plan",animate);
    for (const b of choices.children) b.setAttribute("aria-pressed",String(b.dataset.exercise===p.id));
    summary.replaceChildren(make("h2",labels[p.id][1]),make("p",labels[p.id][2]));
    stats.replaceChildren();
    visual.replaceChildren();
    const shift=p.id==="shift";
    const values=shift ? [[shiftSteps().length,copy("Steps","步骤")],[preview.preview.targets.length,copy("Entries at start","初始入口")],[3,copy("Deployments","公告部署")]] :
      [[p.reports,copy("Reports","案件报告")],[p.modules.length,copy("Analyses","专项核对")],[p.scopes,copy("Scopes","独立范围")]];
    for (const [value,unit] of values) {
      const n=make("div");
      n.append(make("strong",value),make("span",unit));
      stats.append(n);
    }
    more.open=false;
    if (shift) {
      const steps=shiftSteps();
      const timeline=make("ol",undefined,"guided-timeline");
      for (const [index,step] of steps.slice(0,3).entries()) {
        const item=make("li");
        item.append(make("span",String(index+1),"step-number"),make("strong",step[0]),make("span",step[1]));
        timeline.append(item);
      }
      visual.append(make("h4",copy("First steps","前 3 步")),timeline,
        make("small",copy("Then ","后续 ")+steps.slice(3).map(step=>step[0]).join(" · ")));
      more.replaceChildren(make("summary",copy("What you’ll do","查看演练步骤")),
        make("p",shiftSteps().map(step=>step[0]).join(" · ")),make("p",shiftSession()));
      return;
    }
    const modules=make("ul",undefined,"guided-module-list");
    for (const id of p.modules.slice(0,4)) {
      const item=make("li");
      item.append(glyph(id),make("span",triageDomain(id)));
      modules.append(item);
    }
    if (p.modules.length) visual.append(make("h4",copy("Analysis included","包含的核对")),modules);
    if (p.modules.length>4) visual.append(make("small",copy("Additional analyses · ","其余专项 · ")+(p.modules.length-4)));
    more.replaceChildren(make("summary",copy("Included analyses","查看演练内容")),
      make("p",p.modules.map(triageDomain).join(" · ")));
    if (p.temporary.length) more.append(make("p",copy("Cleared on restart · ","重启后清空 · ")+p.temporary.map(triageDomain).join(" · ")));
    if (p.skipped) more.append(make("p",copy("Inputs outside this scope · ","超出当前范围，已跳过 · ")+p.skipped));
  }
  for (const plan of plans) {
    const b=button(labels[plan.id][0],()=>setPlan(plan,true));
    b.dataset.exercise=plan.id;
    choices.append(b);
  }
  setPlan(selected);
  async function launch(plan) {
    if (busy) return;
    if (plan.id==="shift") { location.hash="#shift"; return; }
    const generation=accessGeneration, before=request;
    busy=true;
    message.textContent=copy("Checking the inputs…","正在核对材料…");
    for (const b of card.querySelectorAll("button")) b.disabled=true;
    start.setAttribute("aria-busy","true");
    start.querySelector(".glyph").replaceWith(glyph("reload"));
    let route="";
    try {
      const result=await submit("/api/exercises/"+plan.id,JSON.stringify({revision:plan.revision}));
      if (generation!==accessGeneration) return;
      feedback={guided:result};
      if (request===before) route=({deployment:"#impact",budget:"#usage"})[result.id] || "";
    } catch {
      if (generation===accessGeneration) feedback={state:"exercise_unknown"};
    } finally {
      if (generation===accessGeneration) {
        busy=false;
        if (route) location.hash=route;
        else render(request===before ? "import" : "");
      }
    }
  }
  return card;
}
