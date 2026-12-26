"use strict";

reportViews.set("changeimpact",{title:()=>copy("Change impact","变更影响"),show:changeImpactPage,decision:changeImpactLabel});

function changeImpactLabel(key) {
  const labels={
    review:["Needs review","需要复核"],unaffected:["Outside this change","不涉及本次变更"],unverified:["Not verified","待核实"],
    incremental:["Incremental result checked against all tasks","增量结果已做全量对照"],full:["Using the full computation","已切换为全量复算"],
    unknown:["Unknown","未知"],retained:["Still in scope","仍需复核"],entered:["Entered scope","新增复核"],left:["Left scope","退出复核"],unchanged:["Remains out of scope","仍不涉及"],
    "model.revision":["Model version","模型版本"],"tool.contract":["Tool contract","工具契约"],
    "policy.action":["Action policy","动作策略"],"policy.actions":["Action policy","动作策略"],"policy.approval":["Approval threshold","审批阈值"],
    index_missing:["No index","无索引"],index_stale:["Older index","索引过期"],index_damaged:["Damaged index","索引损坏"],
    index_edge_missing:["Indexed link missing","索引缺边"],index_mismatch:["Inconsistent index","索引不一致"],index_binding_mismatch:["Index binding mismatch","索引绑定不符"],
    computation_disagreement:["Computations disagree","两条计算路径结果不同"],binding_correction:["Corrected binding","绑定已更正"],
    label_disagreement:["Reference labels disagree","与独立标注不一致"],labels_unavailable:["No matching reference labels","没有匹配的独立标注"],
    label_mismatch:["Full result differs from reference","全量结果与标注不同"],grant_inactive:["Grant inactive","授权已失效"],
    grant_binding_mismatch:["Grant outside this binding","绑定超出授权"],grant_missing:["Grant required","缺授权"],authority_conflict:["Conflicting authorities","来源授权冲突"],
    binding_mismatch:["Binding mismatch","绑定不符"],identity_unverified:["Identity unknown","身份未核实"],
    configuration_edge_missing:["Deployment link missing","缺部署关系"],catalog_source_unavailable:["Catalog unavailable","目录来源不可用"],
    route_missing:["Missing task route","缺任务路由"],route_history_gap:["Incomplete route history","路由历史缺失"],
    route_predates_graph:["Older task route","路由早于关系图"],route_outside_grant:["Task route not authorized","路由未授权"],
    route_binding_mismatch:["Task route mismatch","任务路由绑定不符"],route_model_missing:["Route has no model","路由缺少模型"],
    setting_binding_mismatch:["Setting binding mismatch","配置绑定错误"],setting_missing:["Setting missing","缺生效配置"],
    setting_not_visible:["Setting unavailable at cutoff","截止时配置未知"],setting_time_mismatch:["Setting time mismatch","配置时点不符"]
  };
  if (Object.hasOwn(labels,key)) return copy(...labels[key]);
  if (key?.startsWith("tool.")) return toolchangeLabel(key.slice(5));
  return key||"—";
}

function changeImpactPage(data) {
  const choices=[
    ["default",copy("All three changes","三类变更")],["tool",copy("Tool input only","仅工具输入")],["model",copy("Model only","仅模型版本")],
    ["policy",copy("Policy only","仅审批策略")],["semantic-noop",copy("Equivalent inputs","等价输入")],
    ["missing-edge",copy("Missing index link","索引缺边")],["damaged-index",copy("Damaged index","索引损坏")],
    ["stale-index",copy("Old index","索引过期")],["disagreement",copy("Conflicting calculations","计算分歧")],
    ["missing-primary-edge",copy("Missing source link","原始关系缺失")],["before-correction",copy("Prior binding","更正前绑定")],
    ["corrected",copy("Corrected binding","绑定已更正")],["before-revocation",copy("Before withdrawal notice","撤权通知到达前")],
    ["revoked",copy("Read grant withdrawn","读取授权撤销")],["scope-loss",copy("Narrower grant","授权范围缩小")],
    ["missing-fact",copy("Missing settings","配置缺失")],["retry",copy("Repeat import","重复导入")],
    ["legacy",copy("Earlier input","旧版输入")],["rollback",copy("Without the index","撤回索引")]
  ];
  const wrap=analysisHeader(data,reportViews.get("changeimpact").title(),
    copy("Which tasks need review after a tool, model or approval policy changes? Check the independent task list and every discrepancy.",
      "工具、模型或审批条件变化后，哪些任务需要复核？对照独立清单，逐项核对漏判与变化原因。"),
    copy("Compare two deployments with the same tool name. Check a missing index link, then withdraw a read grant.",
      "比较两个使用同名工具的部署。先对照索引缺边，再比较读取授权撤回。"),choices);
  const r=data.report;
  if (!r) return wrap;
  const s=r.summary,t=strings[lang];
  const labels=xs=>(xs||[]).map(changeImpactLabel).join(" · ")||"—";
  const decision=v=>v==null?"—":v?copy("In scope","需复核"):copy("Outside scope","不涉及");
  const full=panel(changeImpactLabel(r.method));
  full.classList.add("verify");
  full.dataset.changeimpact=[r.method,r.primary_coverage,r.coverage,s.affected,s.entered,s.left,s.unknown,s.critical_missed_before,s.critical_missed_after].join("/");
  full.append(statCards([[copy("Review tasks","需复核任务"),s.affected],
    [copy("Evaluated / declared","可核实 / 应查"),s.evaluated+" / "+s.declared_tasks],
    [copy("New / removed","新增 / 退出"),s.entered+" / "+s.left],
    [copy("Unknown / not listed","已列待核 / 未列"),s.unknown+" / "+s.unlisted]]));
  const status=ok=>ok==="complete"?copy("Complete","完整"):copy("Insufficient evidence","证据不足");
  full.append(attributes([[copy("Primary evidence","原始依据"),status(r.primary_coverage)],
    [copy("Full traversal","全量遍历"),s.full_visited+" / "+s.declared_tasks],
    [copy("Differences","增量与全量差异"),r.incremental_available?s.differences:"—"],
    [copy("Reference check","全量与标注核对"),status(r.coverage)]]));
  if(r.fallback_reasons.length) full.append(make("p",copy("Why the index could not decide · ","切换全量的原因 · ")+labels(r.fallback_reasons),"notice"));
  if(!r.incremental_available) full.append(make("p",copy("No incremental output was available. All expected tasks count as initially uncovered.",
    "无可用增量结果。下方初始未覆盖数包括全部预期任务。"),"muted"));
  if(r.oracle_id) {
    const numbers=resultTable([copy("Reference tasks","独立标注"),copy("Expected","应复核"),copy("Initially uncovered","初始未覆盖"),copy("Still uncovered","仍未覆盖")],[
      [copy("All","全部"),s.expected,s.missed_before,s.missed_after],[copy("Critical","关键"),s.critical_expected,s.critical_missed_before,s.critical_missed_after]
    ],v=>v);
    numbers.classList.add("impact-misses");
    full.append(numbers,make("p",copy("Extra tasks before and after · ","前后额外复核项 · ")+(r.incremental_available?s.extra_before:"—")+" / "+s.extra_after+
      " · "+r.oracle_id,"muted"));
  } else full.append(make("p",changeImpactLabel("labels_unavailable"),"notice"));
  full.append(make("p",copy("This exercise recommends review only. Missing access or evidence can leave tasks unknown even after a full pass.",
      "此处只建议复核。缺少权限或原始事实时，即使全量遍历也可能无法判断。"),"muted"));
  wrap.append(full);
  const deployments=panel(copy("Changed deployments","部署变化"));
  deployments.classList.add("verify");
  deployments.append(resultTable([copy("Deployment","部署"),t.owner,copy("Model versions","模型修订"),copy("Changes","变化"),copy("Gaps","缺口")],
    r.deployments,v=>[richCell(v.deployment_id,v.binding_id),richCell(v.owner_ref,v.agent_id),[v.model_before,v.model_after].filter(Boolean).join(" → ")||"—",
      labels(v.changes),labels(v.gaps)]));
  wrap.append(deployments);
  const tasks=filterResults(r.tasks,[copy("Task","任务"),copy("Before","原范围"),copy("Incremental","增量"),copy("Full pass","全量"),copy("Reference","标注"),t.result],
    v=>{
      const pick=(value,reasons)=>richCell(v.status==="unverified"?"—":decision(value),labels(reasons));
      return [richCell(v.task_id,v.deployment_id),pick(v.previous,v.previous_reasons),
        r.incremental_available?pick(v.incremental,v.incremental_reasons):"—",pick(v.full,v.full_reasons),
        richCell(decision(v.expected),v.critical?copy("Critical","关键"):""),
        richCell(changeImpactLabel(v.transition),richCell(labels(v.gaps.length?v.gaps:v.reasons),evidenceList(v.evidence)))];
    },{options:["review","entered","left","retained","unverified","unchanged"].map(k=>[k,changeImpactLabel(k)]),
      group:(v,key)=>v.status===key||v.transition===key,search:v=>[v.task_id,v.deployment_id,v.agent_id,v.owner_ref,labels(v.reasons),labels(v.gaps)],
      hint:copy("Task, owner or change","任务、负责人或变化原因")});
  tasks.classList.add("impact-tasks");
  wrap.append(tasks);
  return wrap;
}
