"use strict";

reportViews.set("sharing", {title: () => copy("External sharing", "外部共享"), show: sharingPage});

function sharingLabel(value) {
  if (!value) return "—";
  if (lang === "en") return translated({unknown:"Unconfirmed", external:"External", internal:"Internal",
    denied:"Denied", confirmed:"Confirmed", observed:"Observed", unapproved:"Unapproved", blocked:"Blocked"}, value);
  const labels = {
    approved:"已批准", unapproved:"未批准", external:"外部", internal:"内部", observed:"已使用", denied:"已拒绝",
    confirmed:"已确认传输", blocked:"已阻止", unknown:"未证实", confidential:"机密", restricted:"受限", public:"公开",
    policy:"共享策略", approval:"服务审批", audit:"租户审计", transfer:"传输", classification:"数据分类",
    assistant:"助手", knowledge_source:"知识源", external_ai_service:"外部 AI 服务",
    user:"用户",service_identity:"服务身份", sensitive_transfer:"敏感数据外发", unapproved_use:"使用未批准的服务",
    external_sharing:"未授权的外部共享", missing_owner:"负责人待核", target_conflict:"目标不一致",
    source_unauthorized:"来源授权失效", review_unauthorized:"核对授权失效", receipt_conflict:"回执冲突",
    unverified_binding:"绑定未核实", unverified_identity:"身份未核实", outside_binding_window:"绑定已失效", authority_conflict:"来源不独立"
  };
  if (Object.hasOwn(labels,value)) return labels[value];
  const [reason, source] = value.split("_");
  return translated({missing:"缺少",expired:"已过期的",late:"事后提供的",unconfirmed:"未核实的"}, reason) + translated(labels,source);
}

function sharingPage(data, id) {
  const report = data.report;
  const f = report?.findings.find(row=>row.id===id);
  if (f) return sharingDetail(f, report);
  const wrap = analysisHeader(data, reportViews.get("sharing").title(),
    copy("Check who could see an item, whether anyone used it and what the independent transfer record proves.",
      "逐项核对可见受众、实际使用、外部 AI 服务审批和独立传输记录。"),
    copy("Compare eight assistant, knowledge base and external service operations. Some have usage records without evidence of delivery.",
      "八组助手、知识源和第三方服务操作，包含有使用记录却无法证实传输的情况。"));
  if (!report) return wrap;
  if (id) wrap.append(make("p", copy("That operation is missing from the latest input.", "当前输入中没有这笔操作。"),"notice"));
  const s = report.summary;
  const t = strings[lang];
  wrap.append(statCards([[copy("Reviews","核对项"),s.registered],[t.status.confirmed_risk,s.risks],
    [t.status.needs_evidence,s.pending],[t.status.expected,s.expected]]));
  wrap.append(make("p", [[copy("Externally visible","外部可见"),s.external],[copy("Used","已使用"),s.accessed],
    [copy("Unapproved use","未批准使用"),s.unapproved],[copy("Transfers","已传输"),s.transferred],
    [copy("Classified transfers","已确定分类"),s.classified]].map(x=>x.join(" ")).join(" · "), "muted"));
  wrap.append(filterResults(report.findings,[copy("Item / owner","对象 / 负责人"),copy("Assessment","核对结论"),
    copy("Audience / access","受众 / 使用"),copy("AI service","AI 服务"),copy("Transfer / class","传输 / 分类")], f=>[
    richCell(link(f.case_id+" · "+f.asset_id,"#sharing/"+f.id,"case-link"), f.owner),
    richCell(status(f.decision),bilingual(f.title)), richCell(sharingLabel(f.exposure), sharingLabel(f.access)),
    richCell(f.service_id||"—",sharingLabel(f.service)), richCell(sharingLabel(f.transfer),sharingLabel(f.classification))],
    {options:[...["confirmed_risk","needs_evidence","expected"].map(k=>[k,t.status[k]]),
      ["sent",copy("Confirmed transfers","确认传输")],["unapproved",copy("Unapproved use","未批准使用")]],
      group:(f,key)=>f.decision===key || (key==="sent" && f.transfer==="confirmed") || (key==="unapproved" && f.risk_reasons?.includes("unapproved_use")),
      search:f=>[f.case_id,f.asset_id,f.actor_id,f.service_id,f.owner,f.operation_ref,bilingual(f.title)],
      hint:copy("Object, identity, external service or owner","对象、身份、外部服务或负责人")}));
  return wrap;
}

function sharingDetail(f, r) {
  const {wrap} = page(f.case_id+" · "+bilingual(f.title), [r.tenant_id,r.region,r.environment,time(r.known_at)].join(" / "));
  wrap.prepend(link(copy("← All operations","← 全部操作"),"#sharing"));
  const next = panel(copy("Recommended action","处置建议"));
  next.append(status(f.decision),make("p",bilingual(f.action)));
  if (f.gaps?.length) next.append(make("p",copy("Evidence gaps · ","证据缺口 · ")+f.gaps.map(sharingLabel).join(" · "),"notice"));
  const scope = panel(copy("Sharing and service approval","共享和服务审批"));
  scope.append(attributes([[copy("Item","对象"),f.asset_id],[copy("Owner","负责人"),f.owner||"—"],
    [copy("Allowed audience","授权受众"),sharingLabel(f.allowed_audience)],
    [copy("Effective audience","生效受众"),sharingLabel(f.exposure)],
    [copy("Service","目标服务"),f.service_id||"—"], [copy("Approval","审批"),sharingLabel(f.service)]]));
  const outcome = panel(copy("Independent observations","独立观测"));
  outcome.append(attributes([[copy("Use","使用"),sharingLabel(f.access)],
    [copy("Audit identity","审计身份"),f.actor_id ? f.actor_id+" · "+sharingLabel(f.actor_kind) : "—"],
    [copy("Operation","操作"),f.operation_ref||"—"],[copy("Transfer","数据传输"),sharingLabel(f.transfer)],
    [copy("Content reference","内容引用"),f.content_ref||"—"],[copy("Data class","数据分类"),sharingLabel(f.classification)]]));
  const trail = panel(copy("Evidence by source","按来源查看证据"));
  trail.append(resultTable([copy("Role","来源类型"),copy("Evidence","证据"),copy("Effective","生效时间"),copy("Known by","获知时间")],
    f.trail||[], row=>[richCell(sharingLabel(row.role),row.source_id),row.evidence,time(row.at),time(row.known_at)]),evidenceList(f.evidence));
  wrap.append(next,scope,outcome,trail);
  return wrap;
}
