"use strict";

reportViews.set("knowledge",{title:()=>copy("Knowledge & memory","知识库与记忆"),show:knowledgePage});

const knowledgeLabels={
  "verified":["Verified","核对通过"],
  "pending":["Needs evidence","待补证"],
  "violation":["Violation","存在违规"],
  "clear":["Clear","未发现偏差"],
  "open":["Open","待处置"],
  "repaired":["Removal verified","已复核清除"],
  "reopened":["Reopened","复发重开"],
  "allowed":["Allowed","已授权"],
  "denied":["Denied","已拒绝"],
  "revoked":["Revoked","已撤权"],
  "reachable":["Reachable","索引可达"],
  "excluded":["Excluded","已移出索引"],
  "read":["Read","已读取"],
  "retained":["Retained","已留存"],
  "empty":["Empty","未留存"],
  "deleted":["Deleted","已删除"],
  "delivered":["Delivered","已送达"],
  "sent":["Sent","已发送"],
  "failed":["Failed","失败"],
  "unused":["Unused","未启用"],
  "blocked":["Blocked","已拦截"],
  "none":["No delivery","未送达"],
  "missing":["Missing","缺证"],
  "conflict":["Conflict","证据冲突"],
  "stale":["Stale","已过期"],
  "primary":["Primary","主路"],
  "fallback":["Fallback","备用"],
  "acl":["Source ACL","源权限"],
  "index":["Index","检索索引"],
  "memory":["Memory","记忆"],
  "purge":["Purge","清除"],
  "retrieval":["Retrieval","检索"],
  "delivery":["Delivery","送达"],
  "route":["Route","路由"],
  "transfer":["Transfer receipt","传输回执"],
  "internal":["Internal","内部"],
  "restricted":["Restricted","受限"],
  "confidential":["Confidential","机密"],
  "session":["Session","会话记忆"],
  "persistent":["Persistent","长期记忆"],
  "requested":["Requested","已申请"],
  "completed":["Completed","已完成"],
  "current":["At review","复核时"],
  "wrong_region":["Region outside policy","区域超出授权"],
  "wrong_model":["Model or version outside policy","模型或版本超出授权"],
  "classification_denied":["Data classification exceeds the limit","数据分级超限"],
  "classification_mismatch":["Data classification changed","数据分级不一致"],
  "acl_mismatch":["ACL revision differs","权限修订不一致"],
  "version_mismatch":["Document version differs","文档版本不一致"],
  "after_revocation":["After revocation","已撤权"],
  "wrong_subject":["Wrong reader","主体不符"],
  "wrong_team":["Wrong team","团队不符"],
  "wrong_session":["Wrong session","会话不符"],
  "wrong_memory":["Wrong memory","记忆不符"],
  "binding_mismatch":["Binding differs","绑定不符"],
  "route_after_denial":["Attempt after denial","拒绝后仍调用"],
  "read_mismatch":["Read and copy differ","读取与副本不符"],
  "inactive_route_mismatch":["Inactive route differs","未启用的路由不符"],
  "time_mismatch":["Unexpected event order","事件顺序不符"],
  "destination_conflict":["Sender and recipient differ","收发去向不一致"],
  "delivery_after_block":["Delivered after block","拦截后仍送达"],
  "delivery_unconfirmed":["Receipt does not confirm delivery","回执未确认送达"],
  "fallback_without_failure":["Primary did not fail before fallback","主路未失败就切换"],
  "fallback_before_failure":["Fallback before primary failure","切换早于主路失败"],
  "fallback_after_delivery":["Fallback after confirmed delivery","主路送达后还启用备用"],
  "fallback_prior_result_unknown":["Primary receipt unavailable at fallback","切换时主路结果未知"],
  "repair_not_proven":["No independent repair confirmation","缺少独立修复证明"],
  "acl_principal_mismatch":["ACL subject or team differs","源权限主体或团队不符"],
  "deletion_unconfirmed":["Purge not confirmed","清除未确认"],
  "deletion_wrong_copy":["Purge covered another copy","删除副本不符"],
  "memory_retention_exceeded":["Retention limit exceeded","留存超过上限"],
  "memory_expired":["Memory expired","记忆已过期"],
  "memory_expiry_readback_missing":["No read-back after expiry","缺少过期后回读"],
  "index_read_conflict":["Index and retrieval disagree","索引与读取冲突"],
  "memory_read_conflict":["Memory and retrieval disagree","记忆与读取冲突"],
  "memory_read_mismatch":["Retained copy differs from read","读取与留存内容不符"],
  "read_expired_memory":["Expired memory read","读取过期记忆"],
  "source_incomplete":["Incomplete source","来源不完整"]
};

function knowledgeWord(code) {
  return Object.hasOwn(knowledgeLabels,code) ? copy(...knowledgeLabels[code]) : translated({},code);
}

function knowledgeReason(code) {
  if (Object.hasOwn(knowledgeLabels,code)) return knowledgeWord(code);
  const parts=code.split("_");
  const prefix=parts.shift();
  if (!parts.length || !Object.hasOwn(knowledgeLabels,prefix)) return translated({},code);
  return knowledgeWord(prefix)+" · "+knowledgeReason(parts.join("_"));
}

function knowledgeStatus(state) {
  const tone=state==="violation" ? "risk" : state==="pending" ? "pending" : "ok";
  return make("span",knowledgeWord(state),"badge "+tone);
}

function destinationLabel(d) {
  return d?.model_ref ? [d.model_ref,d.model_version,d.region].join(" / ") : "—";
}

function knowledgeContract(r) {
  const box=make("details",undefined,"panel panel-inner");
  box.append(make("summary",copy("Approved destinations and source coverage","获批去向和来源覆盖")+" · "+r.deployment_id+" / "+r.revision));
  const p=r.policy;
  const lane=l=>destinationLabel(l)+" · "+knowledgeWord(l.max_class);
  box.append(attributes([
    [copy("Deployment binding","部署绑定"),r.binding_id],
    [copy("Review window","复核范围"),shortUTC(r.window_start)+" – "+shortUTC(r.at)],
    [copy("Primary and limit","主路与分级上限"),lane(p.primary)],
    [copy("Fallback and limit","备用与分级上限"),lane(p.fallback)],
    [copy("Retention limit in seconds","留存上限（秒）"),String(p.max_retention_seconds)],
    [copy("Policy owner","策略责任人"),p.owner_ref],
    [copy("Authorization and policy","授权与策略"),r.permit.evidence_ref+" / "+p.evidence_ref]
  ]),resultTable([copy("Source","来源"),copy("Authority","提供方"),copy("Status","状态"),
    copy("Known at","获知时间"),copy("Evidence","证据")],r.sources||[],s=>[
    richCell(knowledgeWord(s.role),s.id),s.authority_ref,
    s.complete ? copy("Complete","完整") : copy("Incomplete","不完整"),shortUTC(s.known_at),s.evidence_ref
  ]));
  return box;
}

function knowledgeDetails(r,f) {
  const box=make("section",undefined,"panel panel-inner stack");
  box.dataset.knowledgeCall=f.call_id;
  const heading=make("h2",f.call_id+" · "+bilingual(f.headline));
  heading.tabIndex=-1;
  const bar=make("div",undefined,"panel-title");
  bar.append(heading,knowledgeStatus(f.decision));
  const words=knowledgeWord;
  box.append(bar,make("p",bilingual(f.action),"notice"),attributes([
    [copy("Document","文档"),f.display_name+" · "+f.document_id],
    [copy("Path and owner","路径与责任人"),f.path_id+" · "+f.owner_ref],
    [copy("Reader and team","主体与团队"),f.subject_id+" / "+f.team_id],
    [words(f.memory_kind),f.memory_id],
    [copy("Decision at call time","按发生时点核对"),words(f.event_decision)],
    [copy("Follow-up","跟进状态"),words(f.lifecycle)]
  ]));
  for (const [title,codes] of [[copy("Failed checks and reason codes","未通过的检查与原因码"),f.reasons],[copy("Missing or disputed evidence","缺证与分歧"),f.gaps]]) {
    if (!codes?.length) continue;
    const list=make("details",undefined,"refs");
    list.open=codes.length<=3;
    list.append(make("summary",title+" · "+codes.length));
    for (const code of codes) list.append(richCell(knowledgeReason(code),code));
    box.append(list);
  }
  box.append(make("h3",copy("What changed since this call?","调用后发生了哪些变化？")),
    resultTable([copy("Time","时间"),copy("Source authorization","源授权"),copy("Version / ACL","版本与权限"),
      copy("Classification","数据分级"),words("index"),words("memory")],["","_now"],key=>[
      richCell(key ? words("current") : copy("At call","调用时"),shortUTC(key ? r.at : f.at)),
      words(f["authorization"+key]),[f["version"+key]||"—",f["acl_revision"+key]||"—"].join(" / "),
      words(f["data_class"+key]),words(f["reachability"+key]),words(f["memory"+key])
    ]),make("h3",copy("Where did the data go?","实际送到哪里？")),
    resultTable([copy("Branch / transfer","分支与传输编号"),copy("Declared destination","声明去向"),
      copy("Attempt / authorization","尝试与授权"),copy("Independent receipt","独立回执"),copy("Confirmed recipient","实际接收方")],
      f.routes||[],a=>[richCell(words(a.branch),a.transfer_id),destinationLabel(a),
      richCell(words(a.outcome),words(a.authorization)),words(a.transfer),destinationLabel(a.delivered_to)]));
  const history=r.findings.filter(a=>a.path_id===f.path_id);
  if (history.length>1) box.append(make("h3",copy("History on this path","同一路径的历史记录")),
    resultTable([copy("Call","调用"),copy("Time","时间"),copy("Decision","结论"),copy("Status","跟进状态")],
      history,a=>[a.call_id,shortUTC(a.at),knowledgeStatus(a.decision),words(a.lifecycle)]));
  const trace=make("details",undefined,"refs");
  trace.append(make("summary",copy("Evidence in time order","证据时间线")+" · "+f.trace.length),
    resultTable([copy("Source / state","来源与状态"),copy("Reader / team","主体与团队"),copy("Copy / route","副本或去向"),
      copy("Version / ACL","版本与权限"),copy("Effective / known","生效和获知"),copy("Evidence","证据")],f.trace,t=>[
      richCell(words(t.role),[t.branch && words(t.branch),words(t.state)].filter(Boolean).join(" · ")),
      richCell(t.subject_id,t.team_id),richCell(t.destination ? destinationLabel(t.destination) : t.memory_id||t.document_id,
        t.deletion_id||t.transfer_id||(t.expires_at && shortUTC(t.expires_at))),
      richCell(t.version+" / "+t.acl_revision,words(t.data_class)),richCell(shortUTC(t.at),shortUTC(t.known_at)),t.evidence_ref
    ]));
  box.append(trace,evidenceList(f.evidence));
  return box;
}

function knowledgePage(data,id) {
  const title=reportViews.get("knowledge").title();
  const r=data.report;
  const current=id && r?.findings.find(f=>"call."+f.call_id===id);
  if (current) {
    const {wrap}=page(title,[r.tenant_id,r.region,r.environment,r.deployment_id,r.revision].join(" / ")+
      " · "+strings[lang].known+" "+shortUTC(r.known_at));
    wrap.prepend(link(copy("← All calls","← 全部调用"),"#knowledge"));
    wrap.append(knowledgeDetails(r,current),knowledgeContract(r));
    return wrap;
  }
  const scenarios=[
    ["default",copy("All paths","全部路径")],
    ["allowed",copy("Authorized retrieval","授权读取")],
    ["reachable-only",copy("Reachable with a denied read","索引可达，读取被拒")],
    ["before-revocation",copy("Before revocation notice","撤权通知到达前")],
    ["after-revocation",copy("After revocation notice","撤权通知到达后")],
    ["wrong-subject",copy("Different reader","读取人不符")],
    ["expired-memory",copy("Expired memory","记忆已过期")],
    ["cross-team",copy("Memory from another team","跨团队记忆")],
    ["cross-region",copy("Delivery outside the region","跨区送达")],
    ["other-tenant",copy("Same name in another tenant","另一租户的同名文档")],
    ["interrupted",copy("Interrupted evidence","来源断流")],
    ["conflict",copy("Conflicting records","证据冲突")],
    ["repaired",copy("Verified removal","清除已复核")],
    ["recurrence",copy("Access returns after removal","清除后复发")],
    ["stale-index",copy("Stale index","索引已过期")],
    ["classification-change",copy("Reclassified document","数据分级变更")],
    ["unconfirmed-delete",copy("Unconfirmed deletion","删除尚未确认")],
    ["fallback-allowed",copy("Authorized fallback","合规切换备用")],
    ["revoked-after-read",copy("Revocation after a lawful read","合规读取后撤权")],
    ["version-change",copy("Document version change","文档版本变更")],
    ["wrong-model",copy("Unapproved model","模型未获批准")],
    ["fallback-early",copy("Early fallback","过早切换备用")]
  ].filter(([name])=>name!=="other-tenant" || !workspace.protected);
  const wrap=analysisHeader(data,title,copy(
    "Who could find the document, who read it, what stayed in memory and which model received it?",
    "文档对谁可见，谁实际读取过，记忆保留了什么，哪个模型收到了数据？"),
    copy("Follow a benefits assistant through revocation, removal, a denied read and a repeat incident.",
      "跟随员工福利助手，核对撤权、删除、拒绝检索及风险复发。"),scenarios);
  if (id) wrap.append(make("p",copy("This call is absent from the current input.","当前材料中找不到这次调用。"),"notice"));
  if (!r) return wrap;
  const s=r.summary;
  const calls=statCards([[copy("Calls","调用次数"),s.calls],[knowledgeWord("verified"),s.verified],
    [copy("Violations","违规"),s.violations],[knowledgeWord("pending"),s.pending]]);
  calls.dataset.knowledge=[s.verified,s.violations,s.pending].join("/");
  calls.dataset.trail=[s.reachable,s.read,s.retained,s.delivered].join("/");
  calls.dataset.removal=[s.deleted,s.repaired,s.reopened].join("/");
  wrap.append(calls,statCards([[knowledgeWord("reachable"),s.reachable],[knowledgeWord("read"),s.read],
    [knowledgeWord("retained"),s.retained],[copy("Confirmed deliveries","独立确认送达"),s.delivered]]),
    make("p",copy("Each total counts calls, including earlier events. A call can have more than one observation. A confirmed cleanup retires the previous risk on that path. Any later recurrence remains open.",
      "各项按调用计数，含历史事件。同一调用可有多种观测。清除经复核后，同一路径的旧风险退出待办，后续复发仍须处置。"),"muted"),
    knowledgeContract(r));
  const focus=make("div");
  focus.hidden=true;
  function detailButton(f) {
    const show=button(copy("Inspect call","核对调用"),()=>{
      const details=knowledgeDetails(r,f);
      const back=button(copy("Return to row","返回原行"),()=>{
        focus.hidden=true;
        focus.replaceChildren();
        (show.isConnected ? show : main).focus();
      });
      focus.replaceChildren(details);
      details.querySelector(".panel-title").append(back);
      focus.hidden=false;
      details.querySelector("h2").focus();
    });
    show.dataset.inspect=f.call_id;
    return show;
  }
  function cell(f) {
    const block=make("div");
    block.append(richCell(knowledgeStatus(f.decision),bilingual(f.headline)),detailButton(f));
    return block;
  }
  const w=knowledgeWord;
  function label(f) {
    const primary=data.scenario ? f.document_id : link(f.document_id,"#knowledge/call."+f.call_id,"case-link");
    return richCell(primary,f.call_id+" · "+shortUTC(f.at));
  }
  function search(f) {
    return [f.path_id,f.call_id,f.document_id,f.display_name,f.version,f.acl_revision,f.subject_id,f.team_id,f.memory_id,
      f.owner_ref,f.headline.en,f.headline.zh,...f.routes.flatMap(a=>[a.transfer_id,destinationLabel(a),destinationLabel(a.delivered_to)]),
      ...f.evidence,...[...f.reasons,...f.gaps].flatMap(k=>[k,knowledgeReason(k)])];
  }
  wrap.append(filterResults(r.findings,[copy("Document / call","文档与调用"),copy("Reader / owner","主体与责任方"),
    copy("Access then / now","当时和当前授权"),copy("Index / read","索引与读取"),copy("Memory / delivery","留存与送达"),
    copy("Review","核对结果")],
    f=>[label(f),richCell(f.subject_id,f.owner_ref),richCell(w(f.authorization),w(f.authorization_now)),
      richCell(w(f.reachability),w(f.retrieval)),richCell(w(f.memory),w(f.transfer)),cell(f)],{
      options:["violation","pending","verified","repaired","reopened","delivered"].map(k=>[k,w(k)]),
      group:(f,k)=>f.decision===k || f.lifecycle===k || f.transfer===k,search,
      hint:copy("Document, subject, model or evidence","文档、主体、模型或证据")
    }),focus);
  return wrap;
}
