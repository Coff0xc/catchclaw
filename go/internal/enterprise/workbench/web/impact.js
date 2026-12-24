"use strict";

reportViews.set("impact", {title: () => copy("Deployment impact", "部署影响"), show: impactPage});

function impactPage(data) {
  const r = data.report;
  const wrap = analysisHeader(data, reportViews.get("impact").title(),
    copy("Which agents use the same deployment? Separate configuration, recorded calls, business outcomes and independently observed delivery.",
      "哪些 Agent 共用一个部署？分别查看配置关系、调用记录、已证实的业务结果和独立交付。"),
    copy("Two agents with the same display name share a deployment. Compare updates, withdrawal and missing evidence without replacing the current catalog.",
      "两个同名 Agent 共用一个部署。可分别演练迟到更正、撤回授权和缺证，现有资产目录保持不变。"),
    [
      ["default",copy("Verified bindings","完整映射")],["missing",copy("Missing mapping","缺少映射")],
      ["unbound",copy("Bindings removed","撤回绑定")],["before-correction",copy("Before correction","补正之前")],
      ["corrected",copy("Correction received","收到补正")],["before-revocation",copy("Before withdrawal arrived","获知撤权前")],
      ["revoked",copy("Withdrawal received","获知撤权后")],["rebound",copy("Deployment rebound","同名部署换绑")],
      ["conflict",copy("Conflicting sources","来源冲突")],["no-receipt",copy("Missing ledger","缺少业务回执")],
      ["no-transfer",copy("Missing delivery record","缺少交付回执")]
    ]);
  if (!r) {
    wrap.append(make("p", copy("Upload a three-part bundle, or load the matching asset and delegation documents first and then upload only the binding map.",
      "可上传包含三份来源的材料包。也可先分别导入配套的资产与委托材料，再单独上传映射。"), "muted"));
    return wrap;
  }
  const s = r.summary;
  const src = data.related;
  const labels = new Map(src.catalog.assets.map(a=>[a.id,a]));
  const heading = panel(r.deployment_id);
  heading.dataset.impact = [s.linked,s.effects,s.delivered].join("/");
  heading.append(make("p", src.workspace ? copy("Uses the two active workspace reports.", "使用工作区当前的资产及委托报告。") :
    copy("Self-contained evidence bundle. Other workspace reports are separate.", "使用单独的演练包，与工作区其他材料分开核对。"),"muted"),
    make("p",copy("A link shows a recorded operation on this deployment. Whether it caused a loss requires separate evidence.",
      "关联只能证明该操作使用了此部署。认定这次调用导致业务损失还需要单独的因果证据。")));
  const source = src.delegation.summary;
  const staged = statCards([[copy("Agents with access","已配置 Agent"), s.configured],[copy("Agents observed","有调用记录的 Agent"),s.observed],
    [copy("Calls linked / recorded","已关联 / 已记录调用"),s.linked+" / "+s.called],[copy("Open questions","待核问题"),s.pending]]);
  const byAgent = panel(copy("Use by agent","按 Agent 查看使用情况"));
  const asset = id => {
    const a = labels.get(id);
    const label = a?.name || id;
    return richCell(src.workspace ? link(label, "#asset/" + id,"case-link") : label,id);
  };
  byAgent.append(resultTable([copy("Agent and stable ID","Agent 与稳定 ID"),copy("Calls","实际调用"),
    copy("Linked calls","匹配调用"),copy("Business receipts","生效结果"),copy("Deliveries","确认交付")],
    r.agents||[], a=>[asset(a.agent_id),a.called,a.linked,a.effects,a.delivered]));
  if (src.workspace) byAgent.append(link(copy("Deployment details","查看部署"),"#asset/"+r.deployment_id,"action"));
  const links = panel(copy("Verified links","核实的关联"));
  links.append(resultTable([copy("Call / actor","调用 / 身份"),copy("Task / operation","任务 / 操作"),
    copy("Business effect","业务结果"),copy("Delivery","交付"),copy("Mapping","映射")],r.links||[], e=>[
    richCell(src.workspace ? link(e.call_id, "#delegation/"+e.finding_id,"case-link") : e.call_id,e.actor),
    richCell(e.task_id,e.operation_id),richCell(delegationLabel(e.effect),e.receipt_id),
    richCell(delegationLabel(e.transfer),[e.destination,e.data_class].filter(Boolean).join(" · ")),
    richCell(evidenceList(e.evidence),e.mapping_id+" · v"+e.revision)]));
  wrap.append(heading,staged,byAgent,links);
  if (r.gaps?.length) {
    const gaps = panel(copy("Why a link is missing","哪些关系还不能确认"));
    gaps.append(resultTable([copy("Reference","引用"),copy("Next action","下一步"),copy("Evidence","证据")],r.gaps,
      g=>[richCell(g.mapping_id||g.agent_id||r.deployment_id,g.reason),bilingual(g.action),evidenceList(g.evidence)]));
    wrap.append(gaps);
  }
  const records = make("details", undefined, "panel panel-inner impact-source");
  records.append(make("summary",copy("Independent source records","各来源的独立事实")),
    make("p",copy("All delegation records in this input, including records without a deployment link.",
      "以下是委托材料中的全部记录，包含无法关联至该部署的记录。"),"muted"),
    statCards([[copy("Calls","调用"),source.total],[copy("Completed","完成"),source.completed],
      [copy("Delivered","交付"),source.delivered],[copy("Unconfirmed","待补证"),source.pending]]),
    resultTable([copy("Call","调用"),copy("Principal → actor","发起人 → 执行人"),copy("Effect","结果"),copy("Delivery","交付"),copy("Evidence","证据")],
      src.delegation.findings||[],f=>[richCell(f.call_id,time(f.at)),f.chain.join(" → "),delegationLabel(f.effect),delegationLabel(f.transfer),evidenceList(f.evidence_refs)]),
    evidenceList([r.catalog_digest,r.delegation_digest]));
  wrap.append(records);
  return wrap;
}

function impactLinksPanel(rows, fromAsset) {
  const area = panel(copy("Verified deployment links","已核实的部署关联"));
  area.append(link(copy("Review the mapping", "查看映射依据"),"#impact", "case-link"),
    resultTable([copy("Deployment","部署"),copy("Agent","Agent"),copy("Call","调用")],rows,
      r=>[link(r.deployment_id,"#asset/"+r.deployment_id),link(r.agent_id,"#asset/"+r.agent_id),
        fromAsset ? link(r.call_id,"#delegation/"+r.finding_id) : r.call_id]));
  return area;
}
