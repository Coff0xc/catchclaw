"use strict";

reportViews.set("priority", {title:()=>copy("Business priorities","业务处置顺序"), show:priorityPage});

const priorityWords = {
  respond:["Respond","处置"], verify_urgent:["Urgent verification","加急核实"], verify:["Verify","核实"],
  review:["Review","复核"], monitor:["Monitor","观察"],
  critical:["Critical","关键业务"], important:["Important","重要业务"], standard:["Standard","常规业务"],
  public:["Public","公开"], internal:["Internal","内部"], restricted:["Restricted","受限"],
  unknown:["Unknown","未知"], confirmed:["Confirmed","已证实"], clear:["Clear","未见风险"],
  none:["No recorded control","无控制记录"], verified:["Independently checked","已有独立回读"],
  unverified:["Unverified","待核实"], expired:["Expired","已过期"], revoked:["Revoked","已撤回"],
  control_verified:["An independent source confirms a compensating control","独立来源已核实补偿措施"],
  high_impact_reported:["Critical service or restricted data reported","上报为关键业务或受限数据"],
  monitor_current:["Keep watching the current version","持续观察当前版本"],
  confirmed_consequence:["The transaction and its impact are confirmed","交易和后果已获独立证实"],
  verify_risk:["Resolve the evidence gap","补齐风险证据"],
  verify_high_impact:["Check the high-impact gap first","高影响范围缺证，优先核实"],
  risk_recurred:["The risk returned","风险复发"], review_required:["Check the remediation","复核修复结果"],
  risk_confirmed:["The risk is confirmed","风险已证实"], owner_missing:["No owner recorded","负责人缺失"],
  runtime_incomplete:["Running version unclear","运行版本不明"], context_missing:["No business context","无业务分级"],
  context_unavailable:["Context unavailable at this cutoff","截止时点无可用分级"], context_revoked:["Classification withdrawn","分级已撤回"],
  context_expired:["Classification expired","分级已过期"], control_unverified:["Control lacks independent confirmation","补偿措施缺少独立确认"],
  control_expired:["Control expired","补偿措施已过期"], control_revoked:["Control withdrawn","补偿措施已撤回"],
  classification_missing:["Classification incomplete","分级不全"], consequence_unknown:["Business impact unconfirmed","业务后果未证实"]
};

function priorityWord(code) {
  return Object.hasOwn(priorityWords,code) ? copy(...priorityWords[code]) : translated({},code);
}

function priorityBadge(d) {
  const tone=d.lane==="respond"?"risk":d.lane==="monitor"?"":"pending";
  const badge=make("span","P"+d.rank+" · "+priorityWord(d.lane),"badge "+tone);
  badge.dataset.priorityLane=d.lane;
  return badge;
}

function priorityTemplates() {
  const box=panel(copy("Use the cases already in this workspace","按当前案件填写业务分级"));
  const scopes=new Map();
  for(const c of workspace.cases) {
    const label=[c.scope.tenant_id,c.scope.region,c.scope.environment].join(" / ");
    if(!scopes.has(label)) scopes.set(label,c.id);
  }
  box.append(make("p",copy("Choose a scope. Fill in the classification, dates and source references in the template, then import it above. The template contains no original reports.",
    "选择范围，下载模板并填写分级、有效期和来源引用，再从上方导入。模板不含原始报告。"),"muted"));
  const select=selectFilter(strings[lang].scope,Array.from(scopes,([name,id])=>[id,name]));
  const download=link(copy("Download current template","下载当前模板"),"#","action");
  const choose=()=>{download.href="/api/priority/template/"+select.field.value;};
  select.field.onchange=choose;
  choose();
  const bar=make("div",undefined,"actions");
  bar.append(select.wrap,download);
  box.append(bar);
  return box;
}

function priorityPage(data) {
  const rows=[
    ["default",copy("Current MCP cases","当前 MCP 案件")],["shared-mcp",copy("Shared component","共享组件")],
    ["discovery",copy("Initial exposure","初次暴露")],["upgrade",copy("Repair","修复")],
    ["rollback",copy("Rollback","回退")],["missing",copy("Missing classification","缺少分级")],
    ["duplicate",copy("Duplicate alert","重复告警")],["revoked",copy("Control withdrawn","补偿措施撤回")],
    ["expired",copy("Control expired","补偿措施过期")],["self-reported",copy("Unverified control","自报措施")]
  ];
  if (!workspace.scope) rows.push(["refund",copy("Settled refund","退款已结算")],
    ["refund-no-ledger",copy("Same finding, no ledger","同一违规但无账本")]);
  const t=strings[lang],r=data.report;
  const wrap=analysisHeader(r?{...data,report:{...r,...r.scope}}:data,reportViews.get("priority").title(),
    copy("See who should respond and which gaps need urgent verification. Ordering never changes a case or authorizes a fix.",
      "查看谁应先处置、哪些缺证需要加急核实。排序不会改写案件，也不会批准修复。"),
    copy("Compare a rollback, an unknown version and a deployment with an independently confirmed control.",
      "对照修复后回退、版本不明和已独立核实补偿措施的三个部署。"),rows);
  const editable=permitted("operate") && !data.scenario && workspace.cases.length;
  if (!r) {
    if (editable) wrap.append(priorityTemplates());
    return wrap;
  }
  const list=r.decisions||[], active=new Set(workspace.cases.map(c=>c.id));
  const inQueue=d=>!data.scenario && active.has(d.case_id);
  const lanes=["respond","verify_urgent","verify","review","monitor"];
  const count=lane=>list.filter(d=>d.lane===lane).length;
  const summary=panel(copy("Suggested order","建议处理顺序"));
  summary.dataset.priority=[list.length,...lanes.map(count)].join("/");
  summary.classList.add("verify");
  summary.append(statCards([[priorityWord("respond"),count("respond")],[priorityWord("verify_urgent"),count("verify_urgent")],
    [copy("Other checks","常规核对"),count("verify")+count("review")],[priorityWord("monitor"),count("monitor")]]));
  if (!list.length) summary.append(make("p",copy("The case evidence changed. Load a fresh context for this version.",
    "案件证据已更新。请按当前版本重新载入分级。"),"notice"));
  else if (list.some(inQueue)) summary.append(link(triageTitle(),"#triage","case-link"));
  else summary.append(make("p",copy("Isolated comparison. The live queue has not changed.","独立对照，不改变实际队列。"),"muted"));
  summary.append(make("p",copy("Business classifications come from the supplied context. An urgent check can still have an unknown outcome. A verified control never clears the original finding.",
    "业务分级来自上报材料。加急核实仍可能缺少结果证据，已核实的补偿措施也不会消除原始风险。"),"muted"));
  const table=filterResults(list,[copy("Order","顺序"),copy("Subject / owner","对象与负责人"),copy("Risk / outcome","风险与后果"),
    copy("Data / service","数据与业务"),copy("Control / reasons","补偿措施与理由"),copy("Gaps / references","缺证与引用")],d=>{
    const subject=inQueue(d)?link(d.subject,"#case/"+d.case_id,"case-link"):d.subject;
    const refs=richCell(d.gaps.map(priorityWord).join(" · ")||"—",evidenceList(d.evidence_refs));
    return [priorityBadge(d),richCell(subject,d.owner||t.notRecorded),
      richCell(priorityWord(d.risk),copy("Outcome · ","后果 · ")+priorityWord(d.consequence)),
      richCell(priorityWord(d.sensitivity),priorityWord(d.criticality)),
      richCell(priorityWord(d.control),d.reasons.map(priorityWord).join(" · ")),refs];
  },{options:lanes.map(v=>[v,priorityWord(v)]),group:(d,v)=>d.lane===v,
    search:d=>[d.subject,d.case_id,d.owner,d.lane,priorityWord(d.lane),...d.reasons.map(priorityWord),...d.gaps.map(priorityWord)],
    hint:copy("Subject, owner or reason","对象、负责人或原因")});
  table.classList.add("priority-list");
  wrap.append(summary,table);
  if (editable) wrap.append(priorityTemplates());
  return wrap;
}
