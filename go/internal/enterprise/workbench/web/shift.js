"use strict";

// This view never stores a local cursor. Even a return from an individual
// case must re-read the current check and the deployment-specific decisions.
function shiftName() {
  return copy("Guided shift","值班演练");
}

function shiftSteps() {
  return [
    [copy("Gateway change","网关变更"),copy("Simulate gateway change","模拟网关变更"),
      copy("Compare the approved access rules with the gateway and the independent observation. Check who should take each finding.",
        "用网关配置和独立观测核对已批准的访问规则，找出应当接手每项问题的团队。")],
    [copy("Repair","修复复核"),copy("Verify the repair","复核修复"),
      copy("Inspect the authentication change on support-mcp. Return here to verify the effective revision, independent readback and both business tests.",
        "打开 support-mcp 查看鉴权变化。返回演练核对实际生效的修订、独立回读和业务正反用例。")],
    [copy("Follow-up","随访"),copy("Check for recurrence","检查是否复发"),
      copy("Check the next gateway revision. Look for the original case ID and the earlier successful review.",
        "核对下一次网关变更。查看是否沿用原案件，并保留上次通过的记录。")],
    [copy("Ownership","归属认领"),copy("Verify and claim candidate-mcp","核对归属并认领 candidate-mcp"),
      copy("The independent observer saw another entry. Confirm its registration and binding before including it in coverage.",
        "独立观测里还出现了一个入口。核对它的登记与绑定后，再将其计入覆盖范围。")],
    [copy("Advisory","公告发现"),copy("Load DEMO-MCP-01","载入 DEMO-MCP-01"),
      copy("Match the advisory to each running deployment. An unknown version needs evidence and stays in the total.",
        "逐个核对公告对应的运行部署。版本不明的部署仍计入总数，单独标记为待补证。")],
    [copy("Upgrade","升级复核"),copy("Verify the mcp-live upgrade","复核 mcp-live 升级"),
      copy("Compare the effective version and business check for mcp-live. Check what remains unknown on the other two deployments.",
        "核对 mcp-live 的生效版本和业务检查，再看另外两个部署还缺哪些证据。")],
    [copy("Rollback","回退"),copy("Load the rollback","载入回退记录"),
      copy("Compare the next runtime observation with the verified version. Check which owner needs a new handoff.",
        "把下次运行观测与已验证的版本对照，找出需要重新接手的责任人。")]
  ];
}

function shiftSession() {
  const text=workspace.persistent
    ? copy("Resume by reopening the same state directory. Closing a tab leaves the service running.",
      "再次打开同一状态目录即可继续。仅关闭网页不会停止服务。")
    : copy("Keep the terminal open. You can reopen this tab until the service stops and clears the session.",
      "请保持终端开启。关闭网页后可以回来继续，停止服务会清空本次会话。");
  const mode=workspace.protected ? copy("Access controlled","受控访问") : copy("Local","本机");
  return mode+" · "+(workspace.persistent?copy("Saved workspace","持久工作区"):copy("Temporary workspace","临时工作区"))+" · "+text;
}

function shiftOther(v) {
  const saved=v.state==="history";
  const paused=v.state==="paused";
  const p=panel(saved ? copy("The complete sample includes the final outcomes","完整样例已经包含最终结果") :
    paused ? copy("Guided steps are paused","演练已暂停") : copy("This workspace follows a different sequence","当前工作区使用了另一组材料或顺序"));
  if (saved) p.append(make("p",copy(
    "All "+v.cases+" original cases are available. Open the latest review and use its history to compare earlier decisions.",
    "可查看全部 "+v.cases+" 个原案。打开最新复核并切换历史记录，即可对照先前结论。")));
  if (paused) p.append(make("p",copy(
    "Check the active source grant and schedule in Checks. This page cannot change them.",
    "请在检查任务页核对来源授权、服务状态和定时计划。此页不会更改这些设置。")));
  p.append(make("p",copy(
    "To walk through the changes from the beginning, launch a second copy without a state directory and open its new local address. This workspace stays intact.",
    "如需从头演练，请另开一个不指定状态目录的工作台，访问新终端打印的本机地址。这里的资料会保留。")));
  const actions=make("div",undefined,"actions");
  actions.append(link(strings[lang].cases,"#cases","action"),link(copy("Checks","检查任务"),"#checks","action"),
    link(copy("Advisories","供应链公告"),"#advisories","action"));
  p.append(actions);
  return p;
}

function shiftGuide(v) {
  const steps=shiftSteps();
  const block=make("section",undefined,"shift-guide");
  const current=steps[v.done];
  const progress=make("div",undefined,"shift-count");
  progress.append(make("strong",v.done+" / "+steps.length+" "+copy("steps complete","步已完成")),
    make("span",copy("Synthetic data","合成数据")));
  const rail=make("ol",undefined,"shift-rail");
  rail.setAttribute("aria-label",copy("Exercise progress","演练进度"));
  steps.forEach(([label],i)=>{
    const item=make("li",undefined,i<v.done?"done":"");
    if (i===v.done) item.setAttribute("aria-current","step");
    item.append(make("span",i<v.done?"✓":i+1),make("span",label));
    rail.append(item);
  });
  const heading=make("h2",current ? current[1] : copy("Prepare the handoff","准备交接"));
  heading.dataset.outcome="shift";
  const detail=current ? current[2] : copy(
    "Compare each reopened case with its earlier review. Hand off the remaining evidence gaps. Finishing the exercise closes no cases.",
    "对照原有复核记录，逐项查看重开的案件，交接仍待补证的条目。完成本次演练不会关闭案件。");
  block.append(progress,rail,heading,make("p",detail));
  const actions=make("div",undefined,"actions");
  const notice=make("p",undefined,"notice");
  notice.setAttribute("role","alert");
  notice.hidden=true;
  if (current && permitted("operate") && v.revision) {
    const title=[copy("Run check","发起检查"),copy("Verify repair","复核修复"),copy("Run follow-up","执行随访"),
      copy("Confirm ownership","确认归属"),copy("Load advisory","载入公告"),copy("Verify upgrade","复核升级"),copy("Load rollback","载入回退")][v.done];
    const action=button(title,async()=>{
      if (action.disabled || !block.isConnected) return;
      action.disabled=true;
      const generation=accessGeneration, seq=request;
      try {
        const response=await localRequest("/api/shift/"+v.next,{method:"POST",
          headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.checks.grant)},
          body:JSON.stringify({revision:v.revision})});
        if (!response.ok || !(await response.json()).applied) throw new Error("shift");
        if (generation===accessGeneration && seq===request && block.isConnected) await render("shift");
      } catch {
        if (generation!==accessGeneration || seq!==request || !block.isConnected) return;
        notice.textContent=copy("Refresh to check the last saved step, your role and the active grant before retrying.",
          "请先刷新，确认最近保存的步骤、当前角色和有效授权，再重试。");
        notice.hidden=false;
        focusOutcome(notice);
      }
    },true);
    action.dataset.shiftStep=v.next;
    action.append(glyph("arrow"));
    actions.append(action);
  } else if (current) {
    block.append(make("p",copy("View only. An operator can take the next step.","当前仅可查看。下一步由操作员执行。")));
  } else {
    actions.append(link(copy("Review loaded cases","查看已载入案件"),"#cases","action primary"));
  }
  actions.append(button(copy("Refresh","刷新"),()=>render("shift")));
  block.append(actions,notice);
  return block;
}

function shiftIngressPanel(v) {
  const c=v.checks, counts=c.coverage;
  const t=strings[lang], labels=checkLabels();
  const p=panel(copy("Gateway access","网关访问"));
  p.classList.add("shift-panel");
  p.dataset.shiftIngress=c.round;
  if (!c.round) {
    p.append(make("p",copy("Initial scope · ","初始范围 · ")+c.preview.targets.length+copy(" registered entries"," 个登记入口")));
    const targets=make("ul",undefined,"shift-targets");
    for(const name of c.preview.targets) targets.append(make("li",name));
    p.append(targets,make("p",copy("New observations outside this list are held for an ownership check.",
      "清单外的新观测会单列，等待核对企业归属。"),"muted"));
  } else {
    p.append(make("p",copy("Local check","本机执行")+" · R"+c.round+" · "+shortUTC(c.last_at),"muted"));
    const numbers=make("div",undefined,"shift-numbers");
    for(const [value,name] of [[counts.verified+" / "+counts.total,copy("Verified","已核实")],
      [counts.confirmed,copy("Risks","确认风险")],[counts.expected,copy("Expected","符合预期")],
      [counts.pending,t.pending],[counts.unclaimed,copy("Unclaimed","待认领")]]) {
      const stat=make("div");
      stat.append(make("strong",value),make("span",name));
      numbers.append(stat);
    }
    p.append(numbers);
    if (c.leads[0]?.status==="pending") p.append(make("p",c.leads[0].subject+" · "+copy(
      "Awaiting ownership, outside this round’s total.","待核对归属，未计入本轮应查数。"),"notice"));
    for (const task of c.tasks) {
      const id=c.links[task.id];
      const row=make("article",undefined,"shift-item");
      row.dataset.shiftTask=task.subject;
      const who=make("div");
      who.append(id?link(task.subject,"#shift/case/"+id,"case-link"):make("strong",task.subject),
        make("small",[task.assignee,task.revision].filter(Boolean).join(" · "),"muted"));
      const why=make("div");
      why.append(status(task.decision),make("small",labels[task.reason]||reason(task.reason)));
      if (task.at && !task.at.startsWith("0001-")) why.append(make("small",copy("Source as of ","来源时点 ")+time(task.at),"muted"));
      row.append(who,why);
      p.append(row);
    }
    if(v.gateway) {
      const s=v.gateway;
      const line=make("div",undefined,"actions shift-summary");
      line.append(make("strong",copy("Current case","最新案件")+" · "+s.subject),status(s.decision),
        link(t.details,"#shift/case/"+s.id,"action"));
      if(s.reviewed) line.append(link(t.reviewHistory,"#shift/review/"+s.id,"action"));
      if(permitted("original")) line.append(briefButton(s.id));
      p.append(line);
    }
  }
  p.append(link(copy("Open checks and source receipts","查看检查任务与来源回执"),"#checks","case-link"));
  return p;
}

function shiftAdvisoryPanel(g) {
  const t=strings[lang];
  const p=panel(g.advisory_id);
  p.dataset.shiftAdvisory=g.id;
  p.classList.add("shift-panel");
  p.append(make("p",g.total+copy(" deployments"," 个部署")+" · "+
    [copy("Affected incl. reopened","受影响（含重开）")+" "+g.affected,t.pending+" "+g.pending,t.status.ready_to_close+" "+g.ready,t.reopened+" "+g.reopened].join(" · ")));
  const grid=make("div",undefined,"shift-deployments");
  for (const d of g.deployments) {
    const box=make("article");
    box.dataset.shiftDeployment=d.deployment_id;
    const links=make("div",undefined,"actions");
    if(d.verified_at && workspace.cases.some(c=>c.id===d.case_id && c.reviewed)) {
      links.append(link(t.reviewHistory,"#shift/review/"+d.case_id,"action"));
    }
    if(permitted("original")) links.append(briefButton(d.case_id));
    box.append(link(d.deployment_id,"#shift/case/"+d.case_id,"case-link"),status(d.decision),
      make("strong",d.owner),make("small",(d.version||copy("Version unknown","版本不明"))+" · "+time(d.observed_at),"muted"),
      make("p",copy(d.action_en,d.action_zh)),links);
    grid.append(box);
  }
  p.append(grid,link(copy("View advisory evidence","查看公告依据"),"#advisories/"+g.id,"case-link"));
  return p;
}

function shiftReturn() {
  const back=workspace.checks ? link(copy("Back to guided shift","返回值班演练"),"#shift","action primary")
    : link(strings[lang].cases,"#cases","action primary");
  back.dataset.shiftReturn="true";
  return back;
}

function shiftUnavailable() {
  const {wrap}=page(copy("This evidence link is no longer available","当前演练无法打开这份证据"));
  wrap.dataset.shiftInspection="unavailable";
  wrap.append(make("p",copy("Open the current results and choose an available case or review.",
    "请回到当前结果，重新选择已有案件或复核记录。"),"notice"),shiftReturn());
  return wrap;
}

// Only the current exercise's registered tasks and featured deployments are
// inspection targets. A case present elsewhere in the workspace is not enough.
function shiftIncludes(v,c) {
  if (!v?.checks || !["active","complete"].includes(v.state) || !c) return false;
  if (c.kind==="ingress") return v.checks.tasks?.some(task =>
    v.checks.links?.[task.id]===c.id && task.subject===c.subject && task.decision===c.decision);
  return c.kind==="supply" && v.bulletin?.deployments.some(d =>
    d.case_id===c.id && d.deployment_id===c.subject && d.decision===c.decision);
}

async function shiftInspection(v,path,seq) {
  const [,mode,id,artifact]=path;
  const reviewing=mode==="review";
  if ((mode!=="case" && !reviewing) || !/^[a-f0-9]{64}$/.test(id || "") ||
      path.length>4 || (path.length===4 && !artifact)) return shiftUnavailable();
  const summary=workspace.cases.find(c=>c.id===id);
  if (!shiftIncludes(v,summary) || (reviewing && !summary.reviewed)) return shiftUnavailable();
  const c=await fetchJSON("/api/cases/"+id);
  if (seq!==request) return;
  if (c.id!==id || c.at!==summary.at || c.reviewed!==summary.reviewed || !shiftIncludes(v,c)) return shiftUnavailable();
  const events=reviewing ? c.events.filter(e=>e.review) : c.events;
  const event=artifact ? events.find(e=>e.artifact===artifact) : events[0];
  if (!event) return shiftUnavailable();

  const t=strings[lang];
  const {wrap,head}=page(c.subject);
  wrap.dataset.shiftInspection=mode;
  const next=v.next ? copy("Next in guided shift · ","演练下一步 · ")+shiftSteps()[v.done][1] :
    copy("Guided shift complete · Prepare the handoff","演练已完成 · 准备交接");
  head.prepend(make("small",next,"muted"));
  head.append(status(c.decision),make("p",[t[c.kind],c.context,scope(c.scope)].filter(Boolean).join(" · ")));
  if(c.owner) head.append(make("p",t.owner+" · "+c.owner));
  const nav=make("div",undefined,"actions");
  nav.append(shiftReturn());
  if (reviewing) nav.append(link(t.details,"#shift/case/"+id,"action"));
  else if (c.reviewed) nav.append(link(t.reviewHistory,"#shift/review/"+id,"action"));
  head.append(nav,make("small",copy("Read-only evidence. Return to the guided shift to continue.",
    "此页仅供查阅证据，请返回值班演练继续。"),"muted"));
  if (c.lifecycle) wrap.append(lifecyclePanel(c.lifecycle,c.advisory_hold));
  if (event!==c.events[0]) wrap.append(make("p",t.historical,"notice"));
  const {split}=reportPanels(c,events,event,reviewing,"#shift/"+mode+"/"+id);
  wrap.append(split);
  return wrap;
}

function shiftPage(v) {
  const {wrap,head}=page(shiftName(),shiftSession());
  wrap.classList.add("shift");
  wrap.dataset.shift=v.state;
  head.append(link(copy("Back to overview","返回工作概览"),"#home","case-link"));
  if (!v.checks) wrap.append(shiftOther(v));
  else {
    wrap.append(shiftGuide(v));
    if(v.bulletin) wrap.append(shiftAdvisoryPanel(v.bulletin));
    wrap.append(shiftIngressPanel(v));
  }
  return wrap;
}
