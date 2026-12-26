"use strict";

function triageTitle() {
  return copy("All work items","全部待办与观察项");
}

function triageSources(data) {
  const box=make("details",undefined,"panel panel-inner triage-sources");
  const missing=data.windows.filter(w=>!w.loaded);
  const live=data.windows.length-missing.length;
  box.open=!data.matched;
  box.append(make("summary",copy("Analysis inputs","专项材料")+" · "+live+" / "+data.windows.length+
    copy(" loaded"," 已载入")),make("p",copy(
    "Each number counts follow-ups in that analysis. Missing inputs give no assurance about risk. Temporary analyses clear on restart.",
    "数字表示每项核对产生的跟进项。材料未载入时，无法判断是否存在风险。临时结果会在重启后清空。"),"muted"));
  const grid=make("div",undefined,"analysis-windows");
  for (const w of data.windows) {
    const a=link("",w.domain==="catalog" ? "#assets" : "#"+w.domain);
    const label=!w.loaded ? copy("No input loaded","未载入材料") : w.domain==="priority" ?
      (data.prioritized||0)+" "+copy("cases prioritized","项案件已分级") : w.signals+" "+copy("to review","项需跟进");
    a.append(make("strong",triageDomain(w.domain)),make("small",label+(w.transient ? copy(" · Temporary"," · 临时") : "")));
    grid.append(a);
  }
  box.append(grid);
  return box;
}

function triageDomain(id) {
  if (id==="cases") return strings[lang].cases;
  if (id==="inspection") return copy("Inspection handoffs","联合巡检待办");
  if (id==="catalog") return catalogLabels().assets;
  return reportViews.get(id)?.title() || id;
}

function triageTarget(row) {
  if (row.domain==="cases") return "#case/"+row.case_id;
  if (row.handoff) return "#checks/inspection/"+row.handoff.id+"/"+row.handoff.version;
  if (row.domain==="catalog") return row.target_id ? "#asset/"+row.target_id : "#sources";
  if (["delegation","sharing","receiver","knowledge","toolchange"].includes(row.domain) && row.target_id) return "#"+row.domain+"/"+row.target_id;
  return "#"+row.domain;
}

function inspectionSummary(queue) {
  const line=make("div",undefined,"panel-title");
  line.dataset.inspectionQueue=queue.unavailable?"unavailable":String(queue.round);
  if (queue.unavailable) {
    line.append(make("p",copy("Inspection handoffs are unavailable. Refresh Checks before following up.",
      "联合巡检待办暂不可用。请刷新检查任务后再核对。"),"notice"));
    return line;
  }
  const opened=queue.opened||0, retained=queue.retained||0;
  line.dataset.inspectionOpened=opened;
  line.dataset.inspectionRetained=retained;
  line.append(make("strong",triageDomain("inspection")+" · "+(opened+retained)),
    make("span",copy("Round ","第 ")+queue.round+copy(" · "," 轮 · ")+
      copy("New ","新增 ")+opened+copy(" · Carried over "," · 沿用 ")+retained));
  return line;
}

function inspectionAge(row) {
  return copy("Since round ","始于第 ")+row.handoff.since_round+copy(""," 轮");
}

function inspectionFinding(row) {
  return inspectionResult({...row,status:row.group==="incomplete"?"pending":"confirmed"});
}

function triageLink(row) {
  const a=link(row.subject,triageTarget(row),"case-link");
  if (row.handoff) a.dataset.inspectionLink=row.handoff.kind;
  return a;
}

function triageWhy(row) {
  if (row.handoff) return inspectionLabel(row.handoff.kind)+" · "+inspectionAge(row);
  if (row.domain==="catalog" && row.label) {
    return copy("Rule · ","规则 · ")+bilingual(row.label)+" / "+catalogReason(row.reason);
  }
  if (row.label) return bilingual(row.label);
  const key=row.reason;
  if (!key) return "";
  switch(row.domain) {
    case "cases": return strings[lang][key] || key;
    case "catalog": return catalogReason(key);
    case "delegation": return key.split("/").map(delegationLabel).join(" · ");
    case "feedsync": return feedLabel(key);
    case "crm": return crmLabel(key);
    case "usage": return translated(usageWords(),key);
    case "portable": return key.split("/").map(k=>translated({...mappingReasons(),...traceLabels()},k)).join(" · ");
    default:return translated({},key);
  }
}

function triageResults(rows,groups) {
  const t=strings[lang];
  return resultTable([copy("Follow-up","处置方向"),copy("Object / task","对象与任务"),copy("Finding","核对结果"),
    copy("Owner / assignee","责任人与经办人"),copy("Scope and cutoffs","范围与截止时间")],rows,v=>{
    const area=triageDomain(v.domain);
    const badge=make("span",groups[v.group],"badge "+
      (["business","recurrence","risk","limit"].includes(v.group) ? "risk" : v.group==="incomplete" ? "pending" : ""));
    const why=triageWhy(v);
    const custom=reportViews.get(v.domain)?.decision;
    const decision=v.handoff ? inspectionFinding(v) :
      custom ? custom(v.decision) : v.decision==="exceeded" ? usageWords().exceeded : t.status[v.decision] || v.decision;
    const timing=make("details",undefined,"refs");
    timing.append(make("summary",v.scope.tenant_id),make("small",v.scope.region+" · "+v.scope.environment),
      make("small",t.at+" · "+shortUTC(v.at)),make("small",t.known+" · "+shortUTC(v.known_at)));
    const direction=richCell(badge,area);
    if (v.priority) {
      const context=make("details",undefined,"refs");
      const toggle=make("summary");
      toggle.append(priorityBadge(v.priority));
      context.append(toggle,make("small",[...v.priority.reasons,...v.priority.gaps].map(priorityWord).join(" · ")),
        link(copy("View priority evidence","查看处置依据"),"#priority","case-link"));
      direction.append(context);
    }
    const subject = richCell(triageLink(v),v.context);
    if (v.deployment) subject.append(make("small",deploymentLabel(v.deployment),"deployment-match"));
    return [direction,subject,
      richCell(why || decision,why ? decision : ""),
      richCell(v.owner || copy("Owner not recorded","未记录责任人"),v.assignee ? copy("Assigned to ","转交给 ")+v.assignee : ""),timing];
  });
}

function triagePage(initial) {
  const generation=request;
  const t=strings[lang];
  const groups={recurrence:t.reopened,business:copy("Business violation","业务异常"),risk:t.open,
    limit:copy("Over budget","预算超限"),evaluation:copy("Evaluation","评测异常"),incomplete:t.pending,review:copy("Review","待复核"),monitor:copy("Monitor","持续观察")};
  const {wrap,head}=page(triageTitle(),copy(
    "Cases and analysis findings share this list. A finding is one check or evidence gap. Several can concern the same event.",
    "这里汇总原有案件和各项核对结果。每条专项发现对应一项检查或缺口，同一事件可能产生多条发现。"));
  const refresh=button(copy("Refresh list","刷新清单"),()=>render());
  refresh.prepend(glyph("reload"));
  const title=make("div",undefined,"panel-title");
  title.append(head.firstElementChild,refresh);
  head.prepend(title);
  wrap.classList.add("triage-page");
  wrap.append(statCards([[t.total,initial.cases],[copy("Analysis findings","专项发现"),initial.signals],
    [copy("Evidence gaps","待补证项"),initial.gaps],[copy("Owner not recorded","未记录责任人"),initial.unowned]]),triageSources(initial));
  const queue=initial.inspection_queue;
  if (queue) {
    const summary=inspectionSummary(queue);
    summary.classList.add("panel","panel-inner");
    if (!queue.unavailable) summary.append(make("small",copy(
      "Local check assignments are separate from cases, analysis findings and signed receipts.",
      "本机巡检待办单列，与案件、专项发现和人工签收分别统计。")));
    wrap.append(summary);
  }
  if (initial.prioritized) {
    const explanation=make("p",copy("Business context applies to ","已有业务分级的案件数 · ")+initial.prioritized+" / "+initial.cases+
      copy(". Unmatched cases retain their original urgency. ","。未匹配的案件保留原顺序。"),"fine-print");
    explanation.append(link(copy("Check the order","核对处理顺序"),"#priority","case-link"));
    wrap.append(explanation);
  }
  if (!initial.matched) {
    const loaded=initial.windows.filter(w=>w.loaded);
    if (loaded.length) {
      const done=panel(copy("No follow-ups in the loaded evidence","已载入的材料暂无待办"));
      done.dataset.empty="reviewed";
      done.append(make("p",copy(
        "These results cover the listed inputs at their own cutoffs. Unloaded sources and later changes remain unverified.",
        "核对仅覆盖已载入的材料，分别以其证据时点为准。尚未载入的来源和后续变化仍需核实。")));
      const actions=make("div",undefined,"actions");
      for (const w of loaded) actions.append(link(triageDomain(w.domain),
        w.domain==="catalog" ? "#assets" : "#"+w.domain,"action"));
      done.append(actions);
      wrap.append(done);
      return wrap;
    }
    const box=panel(copy("Choose an input to begin","选择材料开始核查"));
    box.dataset.empty="new";
    box.append(make("p",copy("Load a case report or choose an analysis above. Totals cover loaded records only.",
      "载入一份案件报告，或从上方选择专项核对。统计只涵盖已载入的记录。")),link(t.cases,"#cases","action primary"));
    wrap.append(box);
    return wrap;
  }
  const section=make("section",undefined,"panel triage-list");
  const form=make("form",undefined,"filters");
  const domains=[["",t.all],["cases",t.cases]];
  if (queue && !queue.unavailable) domains.push(["inspection",triageDomain("inspection")]);
  const domain=selectFilter(copy("Source","来源"),[...domains,...initial.windows.filter(w=>w.loaded && w.domain!=="priority").map(w=>[w.domain,triageDomain(w.domain)])]);
  const group=selectFilter(copy("Follow-up","处置方向"),[["",t.all],...Object.entries(groups)]);
  const scope=selectFilter(t.scope,[["",t.all],...initial.scopes.map((b,i)=>[String(i),[b.tenant_id,b.region,b.environment].join(" / ")])]);
  const owner=selectFilter(t.owner,[["",t.all],["missing",copy("Not recorded","未记录")]]);
  const label=make("label",copy("Search all records","搜索所有记录"),"filter search");
  const term=make("input");
  term.type="search";
  term.autocomplete="off";
  term.maxLength=160;
  term.placeholder=copy("Task, deployment, asset, rule or owner","任务、部署、资产、规则或责任人");
  label.append(term);
  const reset=button(copy("Reset","重置"),()=>{form.reset();search(0);});
  form.append(label,group.wrap,domain.wrap,scope.wrap,owner.wrap,reset);
  const summary=make("div",undefined,"triage-summary");
  const info=make("span");
  info.setAttribute("role","status");
  const previous=button(copy("Previous","上一页"),()=>search(pageNo-1));
  const next=button(copy("Next","下一页"),()=>search(pageNo+1));
  const actions=make("div",undefined,"actions");
  actions.append(previous,next);
  summary.append(info,actions);
  const body=make("div");
  section.append(form,summary,body);
  wrap.append(section);
  let pageNo=0,query=0,timer;
  function display(data) {
    pageNo=data.page;
    const start=data.page*data.size;
    info.textContent=copy("Matches ","符合条件 ")+data.matched+(data.matched ? " · "+(start+1)+"–"+(start+data.rows.length) : "");
    previous.disabled=!pageNo;
    next.disabled=start+data.rows.length>=data.matched;
    section.dataset.matched=data.matched;
    body.replaceChildren(triageResults(data.rows,groups));
  }
  function search(page,delay=0) {
    clearTimeout(timer);
    const turn=++query;
    previous.disabled=next.disabled=true;
    info.textContent=copy("Searching…","正在查询…");
    timer=setTimeout(async()=>{
      if (generation!==request || query!==turn) return;
      try {
        const data={revision:initial.revision,page,domain:domain.field.value,group:group.field.value,
          scope:scope.field.value==="" ? null : initial.scopes[Number(scope.field.value)],
          search:term.value,missing_owner:owner.field.value==="missing"};
        const response=await localRequest("/api/triage",{method:"POST",headers:{"X-CatchClaw-Session":"synthetic","Content-Type":"application/json"},body:JSON.stringify(data)});
        if (query!==turn || generation!==request) return;
        if (!response.ok) throw new Error(response.status);
        const view=await response.json();
        if (query===turn && generation===request) display(view);
      } catch(e) {
        if (query!==turn || generation!==request) return;
        body.replaceChildren();
        delete section.dataset.matched;
        info.textContent=e.message==="409" ? copy("The workspace has changed. Refresh before continuing.","工作区有更新，请刷新后继续。") : t.error;
      }
    },delay);
  }
  for (const f of [scope,group,domain,owner]) f.field.onchange=()=>search(0);
  term.oninput=()=>search(0,175);
  form.onsubmit=e=>{e.preventDefault();search(0);};
  display(initial);
  return wrap;
}
