"use strict";

reportViews.set("toolchange",{title:()=>copy("Tool changes","工具变更"),show:toolchangePage});

function toolchangeLabel(key) {
  const labels={
    input:["Input","输入"], output:["Output","输出"], version:["Version","版本"],
    description:["Description","描述"], added:["Added","新增"], removed:["Removed","移除"], changed:["Changed","改动"],
    linked:["Linked","路径命中"], expanded:["Wider review","扩大复核"],
    incomplete_graph:["Incomplete inventory","清单未闭合"], missing_tasks:["Missing task records","缺任务记录"],
    missing_edges:["Missing edges","缺依赖边"], missing_need:["Missing evidence dependency","缺材料依赖"],
    unrooted_need:["Dependency without a tool path","依赖未连到工具"], missing_dimension:["No task path from a changed field","变更项未关联任务"],
    replay_mismatch:["Replay disagreement","重放不一致"], unavailable:["Source unavailable at cutoff","截止时点来源不可用"],
    source_revoked:["Read permission revoked","读取授权已撤回"], outside_window:["Outside the read window","超出授权窗口"],
    self_approved:["No independent authorization","缺独立授权"], wrong_candidate:["Another candidate or revision","候选项或修订不符"],
    grant_mismatch:["Read scope differs","读取范围不符"], not_allowlisted:["Unapproved source","来源未获批"],
    outside_review:["Includes evidence outside this review","包含本次复核无需读取的材料"],
    no_approved_source:["No authorized source","没有已授权的来源"], no_offer:["No evidence proposal","缺补证方案"]
  };
  return Object.hasOwn(labels,key) ? copy(...labels[key]) : key;
}

function toolchangeClocks(at,known) {
  return shortUTC(at)+" · "+copy("Known","获知")+" "+shortUTC(known);
}

function toolchangePath(f) {
  const box=make("div");
  if (!f.paths.length) box.append(make("small",copy("No proven path. Check missing edges.","尚无已证实路径，请核对缺失依赖。")));
  for (const p of f.paths) {
    const line=make("p");
    line.append(make("strong",toolchangeLabel(p.part)),make("small",p.nodes.slice(1).join(" → ")));
    box.append(line);
  }
  box.append(evidenceList(f.evidence));
  for (const h of f.history) {
    const refs=make("details",undefined,"refs");
    refs.append(make("summary",copy("Past call","历史调用")+" · "+h.id),
      make("p",[h.definition_ref,h.tool_revision,h.call_ref,toolchangeClocks(h.at,h.known_at)].join(" · ")),
      make("p",h.receipt_ref ? copy("Received","接收回执")+" · "+h.receipt_ref+" · "+toolchangeClocks(h.receipt_at,h.receipt_known_at) :
        copy("No independent receiver evidence.","未提供独立接收回执。")));
    box.append(refs);
  }
  if (!f.history.length) box.append(make("small",copy("No call records supplied.","未提供调用记录。")));
  return box;
}

function toolchangeFacts(d) {
  const box=make("details",undefined,"refs");
  box.append(make("summary",copy("Binding, sources and replay","绑定、来源与复算")),
    attributes([
      [copy("Shared service","共用服务"),d.service_ref],
      [copy("Caller / receiver","调用方与接收方"),d.caller_ref+" · "+d.receiver_ref],
      [copy("Historical observations","历史观测"),d.call_set_ref+" · "+copy("Calls","调用")+" "+d.calls+" · "+copy("Receipts","回执")+" "+d.receipts],
      [copy("Binding / revision","绑定与修订"),d.binding_id+" · "+d.revision],
      [copy("Tool reference / owner","工具引用与责任方"),d.tool_ref+" · "+d.owner_ref],
      [copy("Read permission / graph","读取授权与依赖图"),d.read_ref+" · "+d.graph_ref+" · "+toolchangeClocks(d.graph_at,d.graph_known_at)],
      [copy("Baseline","基线"),d.baseline_ref+" · "+toolchangeClocks(d.baseline_at,d.baseline_known_at)+" · MCP "+d.baseline_protocol],
      [copy("Candidate","候选"),d.candidate_ref+" · "+toolchangeClocks(d.candidate_at,d.candidate_known_at)+" · MCP "+d.candidate_protocol],
      [copy("Reverse index","反向索引"),d.check.reverse.join(", ") || "—"],
      [copy("Full replay","全量复算"),d.check.full.join(", ") || "—"],
      [copy("Disagreements","复算差异"),d.check.disagreements.join(", ") || "—"]
    ]));
  return box;
}

function toolchangePlan(d) {
  const box=panel(copy("Evidence to request","待申请材料")+" · "+d.deployment_id);
  box.classList.add("stack");
  if (d.uncovered.length) {
    const gaps=make("div",undefined,"notice");
    gaps.append(make("strong",copy("No eligible source","没有可用授权来源")));
    for (const gap of d.uncovered) {
      gaps.append(make("p",gap.need_id+" · "+gap.reasons.map(toolchangeLabel).join(" / ")));
    }
    box.append(gaps);
  }
  box.append(make("p",copy("Estimated person-minutes","预计人分钟")+" · "+d.minutes+
      copy(" for the deployment. Shared requests are counted once.","，按部署汇总，共用申请只计一次。"),"muted"));
  if (d.plan.length) {
    box.append(resultTable([copy("Minutes","分钟"),copy("Request / source","申请与来源"),copy("Read permission","读取授权"),
      copy("Items","材料"),copy("Tasks","任务")],d.plan,
      p=>[String(p.minutes),richCell(p.offer_id,p.source_ref),p.permit_ref,
        p.needs.length===p.authorized_needs.length ? p.needs.join(", ") :
          richCell(p.needs.join(", "),copy("Full request","完整申请")+" · "+p.authorized_needs.join(", ")),
        p.task_ids.join(", ")]));
  }
  return box;
}

function toolchangeReview(d,preview,focus) {
  const box=panel(d.deployment_id+" · "+d.name);
  box.classList.add("stack");
  box.append(make("p",[d.baseline_revision+" → "+d.candidate_revision,
    copy("Tasks in inventory","清单任务")+" "+d.tasks+"/"+d.expected_tasks,
    copy("Recheck","需复核")+" "+d.impacts.length].join(" · "),"muted"),toolchangeFacts(d));
  if (d.expansion.length) {
    box.append(make("p",copy("Reconcile the inventory before narrowing the review.","先补齐依赖清单，再缩小复核范围。")+" "+
      d.expansion.map(toolchangeLabel).join(" / "),"notice"));
  }
  if (!d.changes.length) {
    box.append(make("p",copy("No change in the supported fields.","支持范围内的字段未变更。")));
    return box;
  }
  if (focus) {
    box.append(make("h3",focus.task_id),make("p",bilingual(focus.headline)),make("p",bilingual(focus.action)));
  }
  box.append(resultTable([copy("Area","维度"),copy("Change","变更"),copy("Field","字段"),copy("Before → after","原值 → 新值")],d.changes,
    c=>[toolchangeLabel(c.part),toolchangeLabel(c.kind),make("code",c.path),
      c.before || c.after ? (c.before || "—")+" → "+(c.after || "—") : copy("Values omitted","已省略内容")]));
  if (!d.impacts.length) return box;
  box.append(resultTable([copy("Task / claim","任务与声明"),copy("Review","复核"),copy("Path and evidence references","路径与证据引用"),
      copy("Proposed requests","建议申请"),copy("Uncovered","未覆盖")],
    focus ? [focus] : d.impacts,f=>[
      richCell(preview || focus ? f.task_id : link(f.task_id,"#toolchange/task."+f.task_id,"case-link"),f.claim_id),
      richCell(make("span",toolchangeLabel(f.mode),"badge pending"),bilingual(f.action)),toolchangePath(f),
      richCell(f.offers.join(", ") || "—",f.needs.join(", ")),
      f.uncovered.length ? make("span",f.uncovered.join(", "),"badge risk") : "—"
    ]));
  return box;
}

function toolchangePage(data,id) {
  const r=data.report;
  const title=reportViews.get("toolchange").title();
  const note=copy("Existing call receipts show prior observations only. This review did not run a tool, request evidence or approve a release.",
    "历史调用回执仅反映既有观测。此次复核未调用工具、发出补证请求或批准发布。");
  if (id && r) {
    for (const d of r.deployments) {
      const f=d.impacts.find(item=>"task."+item.task_id===id);
      if (!f) continue;
      const {wrap}=page(title,[r.tenant_id,r.region,r.environment,shortUTC(r.known_at)].join(" / "));
      wrap.prepend(link(copy("← All changes","← 全部变更"),"#toolchange"));
      wrap.append(make("p",note,"muted"),toolchangeReview(d,false,f),toolchangePlan(d));
      return wrap;
    }
  }
  const examples=[
    ["default",copy("Four areas changed","四维变更")],
    ["key-order",copy("Only key order changed","仅调整键序")],
    ["required",copy("New required input","新增必填输入")],
    ["output",copy("New output field","新增输出字段")],
    ["description",copy("Description only","仅描述变化")],
    ["version",copy("Tool version only","仅工具版本变化")],
    ["protocol",copy("Protocol version only","仅协议版本变化")],
    ["missing-edge",copy("Incomplete dependency","缺一条依赖边")],
    ["cycle",copy("Linked cycle","含有回路的依赖")],
    ["before-revocation",copy("Before revocation notice","撤权通知到达前")],
    ["no-source",copy("No offered evidence","没有候选材料")],
    ["both-deployments",copy("Both deployments changed","两个部署均变更")]
  ];
  const wrap=analysisHeader(data,title,copy("Which tasks depend on changed tool fields, and who can supply the missing evidence?",
    "哪些任务依赖变更字段，哪些来源能提供缺少的证据？"),
    copy("Compare two deployments of a same-named tool and check a late withdrawal of read permission.",
      "对比两个含同名工具的部署，核对迟到的读取撤权。"),examples);
  if (id) wrap.append(make("p",copy("This task is absent from the current review.","本次复核未包含该任务。"),"notice"));
  if (!r) return wrap;
  const s=r.summary;
  const stats=statCards([[copy("Deployments changed","变更部署"),s.changed+"/"+s.deployments],
    [copy("Tasks to recheck","需复核任务"),s.affected+"/"+s.expected_tasks],
    [copy("Added by widening","扩大复核新增"),s.expanded],
    [copy("Items with no source","未覆盖材料"),s.uncovered+"/"+s.needed]]);
  stats.dataset.toolchange=[s.changed,s.affected,s.expanded,s.uncovered,s.minutes].join("/");
  wrap.append(stats,make("p",note,"muted"),
    make("p",[copy("Requests","建议申请")+" "+s.recommendations,copy("Person-minutes","人分钟")+" "+s.minutes,
      copy("Calls linked to review tasks","复核任务关联调用")+" "+s.affected_calls+"/"+s.calls,
      copy("Replay differences","复算差异")+" "+s.disagreements].join(" · ")));
  for (const d of r.deployments) {
    wrap.append(toolchangeReview(d,Boolean(data.scenario)));
    if (d.impacts.length) wrap.append(toolchangePlan(d));
  }
  wrap.append(link(copy("Compare tool, model and policy changes in a separate exercise","另开练习，对照工具、模型和策略变化"),
    "#changeimpact","case-link"));
  return wrap;
}
