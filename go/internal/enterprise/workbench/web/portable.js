"use strict";

reportViews.set("portable", {title: () => copy("Inventory & traces", "清单与追踪"), show: portablePage});

function portablePage(data) {
  const wrap = analysisHeader(data, reportViews.get("portable").title(),
    copy("Compare declared dependencies with recorded calls. A trace alone cannot prove authorization, delivery or business impact.",
      "对照配置依赖与调用记录。单条调用轨迹无法证明已获授权、数据已交付或业务已经生效。"),
    copy("Import the synthetic envelope containing a CycloneDX 1.6 inventory and OTLP trace JSON. The results stay in memory.",
      "导入包含 CycloneDX 1.6 清单和 OTLP JSON 追踪记录的合成材料。只在内存中保留筛选后的结果。"),[
      ["default",copy("Sampling and missing parents","采样与缺失父节点")],
      ["before-parent",copy("Before parent arrival","父节点到达前")],["after-parent",copy("After parent arrival","父节点到达后")],
      ["cycle",copy("Parent cycle","父子关系成环")],["conflict",copy("Conflicting span","节点冲突")]
    ],{label:copy("Load trace sample","加载追踪样例"),download:copy("Trace template","追踪模板")});
  const note = make("p", undefined, "notice");
  if (data.scenario) {
    note.append(copy("This trace comparison is isolated. Load the trace sample with your catalog to check asset mappings.",
      "此对照单独计算。要核对资产映射，请先打开资产目录，再回到当前结果加载追踪样例。"));
  } else if (!data.dependency_revision) {
    note.append(copy("No catalog is loaded. Candidates will need evidence. ", "当前没有资产目录，导入后所有候选项都会标为待补证。"),
      link(copy("Load AI assets", "加载 AI 资产"), "#assets"),
      copy(" for the same cutoffs, then reimport the export here.", "后请回到此页重新导入。两份材料的范围和两个截止时点应相同。"));
  } else {
    note.append(copy("Bindings use the loaded catalog. Updating it will clear these temporary results. ",
      "使用当前目录核对绑定。更新目录后临时结果会清空。"), link(copy("View AI assets", "查看资产目录"), "#assets"));
  }
  const report = data.report;
  if (!report) {
    wrap.append(note);
    return wrap;
  }
  const s = report.summary;
  wrap.append(statCards([[copy("Components", "组件"),s.inventory],[copy("Declared dependencies","声明依赖"),s.dependencies],
    [copy("Recorded calls","调用记录"),s.calls],[copy("Mapped to assets","映射到资产"),s.mapped]]), note);
  if (report.trace_coverage) wrap.append(traceCoverage(report));
  const level = {inventory:copy("Inventory","清单"),potential:copy("Configured","已配置"),called:copy("Call","已调用")};
  const reasons = mappingReasons();
  const target = (id, ref) => id ? richCell(link(id, "#asset/" + id, "case-link"), ref !== id ? ref : "") : ref || "—";
  const pending = strings[lang].status.needs_evidence;
  const label = c => c.state === "mapped" ? make("span",copy("Mapped","已映射"),"badge ok") : status(c.state);
  const summary = make("p", [
    pending + " " + s.pending, reasons.unknown_version + " " + s.unknown_versions, copy("Duplicates removed","重复记录") + " " + s.duplicates,
    ...report.profiles
  ].join(" · "), "muted");
  wrap.append(summary, filterResults(report.candidates||[],
    [copy("Evidence type","证据类型"),copy("Source","来源对象"),copy("Target / version","目标 / 版本"),
      copy("Mapping","映射状态"),copy("Observed","观测时间")],
    c=>[richCell(level[c.level], c.kind), target(c.from_asset_id, c.from_ref),
      c.to_ref ? target(c.to_asset_id, c.to_ref) : c.version || reasons.unknown_version,
      richCell(label(c), reasons[c.reason]), richCell(evidenceList(c.evidence),time(c.at))],
    {options:[...Object.entries(level),["needs_evidence",pending],["mapped",copy("Mapped","已映射")]],
      group:(c,k)=>c.level === k || c.state === k, search:c=>[c.kind,c.from_ref,c.to_ref,c.from_asset_id,c.to_asset_id,c.version,...c.evidence],
      hint:copy("Component, asset ID, version or reference","组件、资产 ID、版本或引用")}));
  return wrap;
}

// Parent numbers and trace numbers are local display labels. Matching uses
// full scoped IDs, including on filtered and paginated views.
function traceCoverage(report) {
  const {summary:s,spans}=report.trace_coverage;
  const box=panel(copy("Trace coverage","轨迹覆盖"));
  box.classList.add("trace-coverage","stack");
  box.dataset.gaps=s.gaps;
  const label = traceLabels();
  const order = new Map(spans.map((v,i)=>[v.id,i+1]));
  const groups = new Map(Array.from(new Set(spans.map(v=>v.trace_key)),(k,i)=>[k,i+1]));
  const calls = new Map((report.candidates||[]).map(c=>[c.id,c]));
  const parent = r => {
    const p=order.get(r.parent_id);
    return [translated(label,r.parent_state),p && "#"+p,r.late_parent && copy("Late arrival","父节点迟到")].filter(Boolean).join(" · ");
  };
  function operation(r) {
    const c=calls.get(r.candidate_id);
    const target=c?.to_asset_id ? link(c.to_asset_id,"#asset/"+c.to_asset_id) : c?.to_ref;
    const node=make("div");
    node.append(c ? r.operation || c.kind : copy("Context only","仅上下文"));
    if (target) node.append(make("br"),target);
    if (r.openinference_kind) node.append(make("small","OpenInference · "+r.openinference_kind));
    return node;
  }
  box.append(make("p",copy("Only received spans are counted. Missing records or sampling flags cannot prove an action never happened.",
    "只统计实际收到的节点。证据缺失或采样不明，无法说明某个操作从未发生。"),"muted"));
  box.append(statCards([[copy("Traces","轨迹"),s.traces],[copy("Spans with gaps","有缺口的节点"),s.gaps+" / "+s.spans],
    [copy("Parents matched","已匹配父节点"),s.parents_matched+" / "+s.parent_references],
    [copy("Known sampling","采样已知"),s.sampling_known+" / "+s.spans]]));
  box.append(make("p",[
    copy("Roots","根节点")+" "+s.roots, copy("Late parents","迟到父节点")+" "+s.late_parents,
    copy("Duplicates removed","重复投递")+" "+s.duplicates,
    label.sampled+" "+s.sampled,label.flag_unset+" "+s.flag_unset,label.unknown+" "+s.sampling_unknown
  ].join(" · "),"muted"));
  box.append(filterResults(spans,[copy("Trace / span","轨迹与节点"),copy("Call or context","调用或上下文"),
    copy("Parent / sampling","父节点与采样"),copy("Gaps","缺口"),copy("Known at / evidence","证据时点与引用")],
    r=>[richCell(copy("Trace ","轨迹 ")+groups.get(r.trace_key)+" · #"+order.get(r.id),evidenceList([r.trace_key,r.id,r.candidate_id].filter(Boolean))),
      operation(r),richCell(parent(r),translated(label,r.sampling)),
      r.reasons?.length ? r.reasons.map(code=>translated(label,code)).join(" · ") : copy("No gap identified","未发现缺口"),
      richCell(shortUTC(r.known_at),evidenceList(r.evidence))],
    {options:[["gap",copy("Gaps","存在缺口")],["late",copy("Late parents","父节点迟到")],["context",copy("Context only","仅上下文")],["unknown",label.unknown]],
      group:(r,id)=>({gap:r.reasons?.length,late:r.late_parent,context:!r.candidate_id,unknown:r.sampling==="unknown"})[id],
      search:r=>[r.id,r.trace_key,r.candidate_id,r.operation,r.openinference_kind,parent(r),translated(label,r.sampling),...r.evidence,...(r.reasons||[]).map(k=>translated(label,k))],
      hint:copy("Operation, span, gap or evidence","操作、节点、缺口或证据")}));
  return box;
}

function mappingReasons() {
  return {unknown_version:copy("Unknown version","版本未知"), catalog_required:copy("Catalog required","需要目录"),
    binding_unavailable:copy("No valid binding","缺少有效绑定"), binding_matched:copy("Binding matched","绑定已核对")};
}

function traceLabels() {
  return {
    root:copy("Root","根节点"),matched:copy("Parent found","已找到父节点"),missing:copy("Missing parent","缺少父节点"),
    cycle:copy("Cycle","存在环路"),conflict:copy("Conflicting evidence","证据冲突"),other_trace:copy("Different trace","不在同一轨迹"),
    sampled:copy("Sampled bit set","标记已采样"),flag_unset:copy("Sampled bit clear","未标记采样"),unknown:copy("Sampling unknown","采样未知"),
    parent_missing:copy("Parent missing","父节点缺失"),parent_other_trace:copy("Parent only in a different trace","父节点仅见于别的轨迹"),
    parent_cycle:copy("Parent cycle","父子关系成环"),parent_conflict:copy("Parent conflict","父节点冲突"),
    ancestor_gap:copy("Upstream gap","上游链路有缺口"),multiple_roots:copy("Multiple roots","多个根节点"),
    span_conflict:copy("Conflicting records","同一节点记录冲突"),sampling_unknown:copy("Sampling unknown","采样未知"),
    sampling_flag_unset:copy("Sampled bit clear","采样位未置位"),kind_conflict:copy("Span kind conflict","节点类型冲突")
  };
}
