"use strict";

reportViews.set("portable", {title: () => copy("Inventory & traces", "清单与追踪"), show: portablePage});

function portablePage(data) {
  const wrap = analysisHeader(data, reportViews.get("portable").title(),
    copy("Compare declared dependencies with recorded calls. A trace alone cannot prove authorization, delivery or business impact.",
      "对照配置依赖与调用记录。单条调用轨迹无法证明已获授权、数据已交付或业务已经生效。"),
    copy("Import the synthetic envelope containing a CycloneDX 1.6 inventory and OTLP trace JSON. The results stay in memory.",
      "导入包含 CycloneDX 1.6 清单和 OTLP JSON 追踪记录的合成材料。只在内存中保留筛选后的结果。"));
  const note = make("p", undefined, "notice");
  if (!data.dependency_revision) {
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
  const level = {inventory:copy("Inventory","清单"),potential:copy("Configured","已配置"),called:copy("Call","已调用")};
  const reasons = {unknown_version:copy("Unknown version","版本未知"), catalog_required:copy("Catalog required","需要目录"),
    binding_unavailable:copy("No valid binding","缺少有效绑定"), binding_matched:copy("Binding matched","绑定已核对")};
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
