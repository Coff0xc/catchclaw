"use strict";

const catalogRoutes = ["assets","asset","controls","relations","sources"];

function catalogLabels() {
  return {
    assets: copy("AI assets", "AI 资产"), controls: copy("Control checks", "控制检查"),
    relations: copy("Relationships", "关联路径"), sources: copy("Evidence sources", "证据来源")
  };
}

function catalogReason(code) {
  if (lang === "en") return translated({}, code);
  return translated({source_stale:"来源已过期", source_missing:"来源缺失", source_incomplete:"来源不完整", source_unauthorized:"来源未授权",
    source_conflict:"来源冲突", unclaimed:"待认领", binding_conflict:"绑定冲突", missing_attribute:"缺失属性",
    attribute_verified:"属性已核实", forbidden_relation:"发现禁止的关系", forbidden_value:"属性取值不合规", no_forbidden_relation_in_snapshot:"当前快照未见此关系",
    outside_allowed_values:"超出允许范围", required_relation_observed:"已观测到所需关系", threshold_exceeded:"超过阈值"}, code);
}

function assetPage(data, route, id) {
  const t = strings[lang];
  const label = catalogLabels();
  const intro = {
    assets: copy("Check ownership and coverage across deployed components. Open an asset to see its controls, evidence and linked cases.", "核对已部署组件的归属和覆盖情况。打开资产可查看控制要求、证据与案件。"),
    relations: copy("Configured dependencies describe possible paths. Calls, transfers and business results require separate observations.", "配置关系只表示潜在路径。实际调用、传输和业务结果按各自的观测证据分开列出。"),
    controls: copy("Inspect each rule, observed value, missing input and recommended action.", "逐项查看规则、观测值、证据缺口和修复建议。"),
    sources: copy("Check which authorities supplied current records and which objects still need evidence.", "核对独立来源、可用时间和仍需补证的对象。")
  };
  const r = data.report;
  const key = route === "asset" ? "assets" : route;
  const root = analysisHeader(data, label[key], intro[key], copy("21 assets across 16 types, including agents, models, memory and identity.", "16 类、21 个资产，含 Agent、模型、记忆、身份等组件。"),[],!r && key==="assets" ? {
      label:copy("Load budget inventory","加载预算配套清单"),download:copy("Budget inventory template","预算清单模板")} : undefined);
  if (!r) return root;
  const types = new Map(r.kinds.map(k => [k.id, bilingual(k.title)]));
  const assets = new Map(r.assets.map(a => [a.id, a]));
  const rules = new Map(r.rules.map(k => [k.id, k]));
  const linked = new Map();
  const cases = new Map(workspace.cases.map(c => [c.id, c]));
  for (const item of data.links || []) {
    const c = cases.get(item.case_id);
    if (c) linked.set(item.asset_id, [...(linked.get(item.asset_id) || []), c]);
  }
  function assetName(assetID) {
    const asset = assets.get(assetID);
    return richCell(link(asset?.name || assetID, "#asset/" + assetID, "case-link"), assetID);
  }
  function showCases(asset) {
    const box = make("div");
    for (const c of linked.get(asset) || []) box.append(link(c.subject, "#case/" + c.id, "case-link"), make("small", t.status[c.decision] || c.decision));
    if (!box.childNodes.length) box.append("—");
    return box;
  }
  function showChecks(items) {
    const sorted = [...items].sort((a,b) => priority(a) - priority(b));
    return resultTable([label.assets, copy("Rule", "规则"), t.result, copy("Next action", "处理建议")], sorted, f => {
      const rule = rules.get(f.rule_id);
      const facts = [rule?.field,rule?.operator,...(rule?.values || [])].filter(Boolean).join(" ");
      const name = richCell(bilingual(f.title), [f.rule_id, f.revision, f.severity].join(" · "));
      const detail = make("details", undefined, "refs");
      detail.append(make("summary", copy("Condition", "检查条件")),make("code", rule?.source_id + " / " + facts));
      name.append(detail);
      const observed = richCell(signalBadge(f.decision), [catalogReason(f.reason), f.observed].filter(Boolean).join(" · "));
      observed.append(evidenceList(f.evidence));
      return [assetName(f.asset_id),name,observed,bilingual(f.action)];
    });
  }
  function showRelations(items) {
    const verbs = {assumes:"采用身份",built_from:"构建自",calls:"调用",can_use:"可使用",delegates_to:"委托给",deployed_on:"部署于",indexes:"索引",invokes:"调用",references:"引用",retains:"留存",retrieves:"检索",routes_to:"路由到",runs_on:"运行于",sent_to:"发送至",serves:"服务于",targets:"作用于",updated_ticket:"已更新工单",uses:"使用"};
    return resultTable([copy("From","起点"),copy("Connection","关系"),copy("To","终点"),t.source,t.citations],items, item => [
      assetName(item.from),richCell(signalBadge(item.level),translated(lang==="zh" ? verbs : {},item.kind)),assetName(item.to),
      richCell(item.source_id, time(item.at)),richCell(evidenceList(item.evidence),[item.operation_ref,item.result_ref].filter(Boolean).join(" · "))
    ]);
  }
  if (route === "asset") {
    const a = assets.get(id);
    if (!a) throw new Error("Unknown asset");
    const {wrap,head} = page(a.name, [types.get(a.kind),a.id,a.owner].filter(Boolean).join(" · "));
    head.prepend(link(label.assets,"#assets","breadcrumb"));
    head.append(signalBadge(a.decision));
    const detail=panel(copy("Identity and observations", "资产身份与观测"));
    detail.append(attributes([[copy("Linked cases", "关联案件"),showCases(a.id)],[copy("Connectors", "连接器"),(a.connectors || []).join(" · ") || "—"],
      ...Object.entries(a.attributes || {}),[t.citations,evidenceList(a.evidence)]]));
    const checks=panel(label.controls);
    checks.append(showChecks(r.findings.filter(f=>f.asset_id===id)));
    const graph=panel(label.relations);
    graph.append(showRelations((r.relations || []).filter(e=>e.from===id || e.to===id)));
    const impact = (data.impact_links || []).filter(row=>row.deployment_id===id || row.agent_id===id);
    if (impact.length) wrap.append(impactLinksPanel(impact,true));
    if (data.usage_deployment===id) head.append(link(copy("Usage and service limits","查看用量与预算"),"#usage","action usage-link"));
    wrap.append(detail,checks,graph);
    return wrap;
  }
  const sum = r.summary;
  if (route === "sources") {
    root.append(statCards([[label.sources,r.sources.length],[copy("Current","当前有效"),r.sources.filter(a=>a.state==="reported").length],[copy("Unclaimed","待认领"),sum.unclaimed],[copy("Conflicts","冲突"),sum.conflicts]]));
    const health=panel(copy("Source coverage","来源覆盖"));
    health.append(resultTable([t.source,copy("Authority","责任主体"),t.result,t.coverage,t.at],r.sources,s=>[
      richCell(s.id,s.connector),richCell(s.authority,s.role),signalBadge(s.state),s.covered+" / "+s.registered,richCell(time(s.at),s.batch_id)]));
    const gaps=panel(copy("Unresolved evidence","待核实证据"));
    gaps.append(resultTable([copy("Subject","对象"),copy("Reason","原因"),t.citations],r.gaps||[],g=>[g.subject,catalogReason(g.reason),evidenceList(g.evidence)]));
    root.append(health,gaps);
    return root;
  }
  if (route === "relations") {
    const levels = ["potential","called","transferred","business_effect"];
    const relations=r.relations||[];
    root.append(statCards(levels.map(level=>[signalBadge(level).textContent,relations.filter(e=>e.level===level).length])));
    const p=panel(label.relations);
    const filter=selectFilter(copy("Evidence level","证据类型"),[["",t.all],...levels.map(v=>[v,signalBadge(v).textContent])]);
    const slot=make("div");
    function refresh() { slot.replaceChildren(showRelations(relations.filter(e=>!filter.field.value || e.level===filter.field.value))); }
    filter.field.onchange=refresh;
    refresh();
    p.append(filter.wrap,slot);
    root.append(p);
    return root;
  }
  const control = route==="controls";
  root.append(statCards([[control?copy("Rules","规则"):copy("Registered","已登记"),control?r.rules.length:sum.registered],
    [control?copy("Checks","检查结果"):copy("Fully covered","证据齐全"), control?r.findings.length:sum.covered],
    [copy("Failed checks","确认风险项"),sum.risks],[copy("Unresolved checks","待补证项"),sum.pending]]));
  const p=make("section",undefined,"panel");
  const bar=make("div",undefined,"filters");
  const query=inputField(copy("Search","搜索"),"","search");
  query.field.placeholder=control?copy("Rule, evidence or asset","规则、证据或资产"):copy("Name, owner or ID","名称、负责人或 ID");
  query.wrap.classList.add("search");
  const type=selectFilter(copy("Asset type","资产类型"),[["",t.all],...types]);
  const state=selectFilter(t.result,[["",t.all],...["confirmed_risk","needs_evidence","expected"].map(v=>[v,t.status[v]])]);
  bar.append(query.wrap,type.wrap,state.wrap);
  const list=make("div");
  function refresh() {
    const term=query.field.value.trim().toLowerCase();
    const match=(asset,result,extra="")=>asset && (!type.field.value||asset.kind===type.field.value) &&
      (!state.field.value||state.field.value===result) && [asset.id,asset.owner,asset.name,types.get(asset.kind),extra].join(" ").toLowerCase().includes(term);
    if (control) {
      list.replaceChildren(showChecks(r.findings.filter(f=>match(assets.get(f.asset_id),f.decision,[f.rule_id,bilingual(f.title),...(f.evidence||[])].join(" ")))));
    } else {
      const items=r.assets.filter(a=>match(a,a.decision)).sort((a,b)=>priority(a)-priority(b));
      list.replaceChildren(resultTable([label.assets,copy("Asset type","资产类型"),t.owner,t.result,copy("Linked cases","关联案件")],items,a=>
        [assetName(a.id),types.get(a.kind),a.owner||t.notRecorded,signalBadge(a.decision),showCases(a.id)]));
    }
  }
  query.field.oninput=type.field.onchange=state.field.onchange=refresh;
  refresh();
  p.append(bar,list);
  root.append(p);
  return root;
}
