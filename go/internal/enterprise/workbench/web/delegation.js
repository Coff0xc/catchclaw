"use strict";

reportViews.set("delegation", {title: () => copy("Delegated actions", "委托与执行"), show: delegationPage});

function delegationLabel(key) {
  if (lang === "en") return translated({
    expected:"As expected", completed:"Completed", delivered:"Delivered", blocked:"Blocked",
    not_requested:"No transfer requested", unconfirmed:"Unconfirmed", denied:"Denied",
    delegation_and_result_verified:"Delegation and result verified",
    repeated_business_effect:"Repeated completion of one operation",
    grant_revoked:"Permission was revoked before the call",
    receipt_missing:"Business receipt missing", transfer_missing:"Transfer receipt missing",
    transfer_destination_mismatch:"Delivered to a different destination"
  }, key);
  const exact = {
    authorization:"原始授权", delegation:"转委托", business:"业务账本", tool:"工具调用", transfer:"交付记录",
    completed:"业务完成", delivered:"已交付", blocked:"已阻止", not_requested:"未请求传输", unconfirmed:"未证实", denied:"业务已拒绝",
    delegation_and_result_verified:"授权链和结果均已核实", repeated_business_effect:"同一业务操作再次生效",
    multiple_effects_for_call:"同一调用产生多笔业务结果", operation_rebound:"同一操作变更了请求范围",
    outside_authorized_scope:"操作超出授权交集", delegation_scope_widened:"转委托扩大了权限",
    delegation_interval_widened:"转委托扩大了有效期", grant_revoked:"调用前已撤权", revoked_before_effect:"生效前已撤权",
    grant_not_yet_valid:"授权未生效", grant_expired:"调用时授权已过期", grant_expired_before_effect:"业务生效前授权已过期",
    grant_issued_after_call:"授权晚于调用", delegation_not_permitted:"上一级禁止转委托", grant_scope_missing:"缺少授权范围",
    delegation_identity_missing:"委托身份缺失", delegation_identity_conflict:"委托身份不匹配", delegate_mismatch:"执行人与受托人不符",
    delegated_outside_parent_window:"转委托发生在上级授权有效期外", delegation_order_conflict:"授权顺序冲突",
    delegation_cycle:"委托链存在环路", delegation_depth_limit:"超出可核查层数", owner_missing:"缺少负责人",
    grant_interval_missing:"授权有效期不明", grant_task_mismatch:"授权任务不符", revocation_binding_mismatch:"撤权记录绑定不符",
    call_binding_incomplete:"调用标识不全", business_result_unconfirmed:"业务结果未证实", receipt_missing:"缺少独立业务回执",
    receipt_binding_mismatch:"回执绑定不符", receipt_outcome_unknown:"回执结果不明", receipt_predates_call:"回执早于调用",
    transfer_missing:"缺少独立传输回执", transfer_binding_mismatch:"传输绑定不符", transfer_outcome_unknown:"传输结果不明",
    transfer_predates_effect:"传输早于业务生效", unexpected_transfer:"发生未请求的交付",
    transfer_destination_mismatch:"实际交付地与请求不符", transfer_class_mismatch:"实际交付类别不符"
  };
  if (Object.hasOwn(exact, key)) return exact[key];
  const [source, ...issue] = key.split("_");
  return translated({call:"调用",receipt:"业务回执",grant:"授权",transfer:"传输",revocation:"撤权"}, source) +
    translated({conflict:"存在冲突", missing:"缺失", source_mismatch:"来源不匹配",
      source_not_independent:"来源不独立", source_incomplete:"来源覆盖不完整"}, issue.join("_"));
}

function delegationPage(data, id) {
  const t = strings[lang];
  const report = data.report;
  const changes = new Map((report?.changes || []).map(c => [c.id, c]));
  const item = report?.findings.find(f => f.id === id);
  if (item) {
    const view = callDetails(report, item, changes.get(id));
    const impact = (data.impact_links || []).filter(row=>row.finding_id===id);
    if (impact.length) view.append(impactLinksPanel(impact,false));
    return view;
  }
  const wrap = analysisHeader(data, reportViews.get("delegation").title(),
    copy("Trace delegated permissions to the actor, then check the business receipt and where data was delivered.",
      "沿委托链核对执行人的权限，再查看下游业务系统的处理结果和独立观测到的交付去向。"),
    copy("Follow nine calls, including an expired grant, a late revocation, a missing receipt and a duplicate business result.",
      "查看九次调用，包含授权过期、迟到撤权、回执缺失与业务重复生效。"));
  if (!report) return wrap;
  if (id) wrap.append(make("p", copy("This call is missing from the current input.", "当前材料中没有该调用。"), "notice"));
  const s = report.summary;
  wrap.append(statCards([[copy("Calls reviewed", "已核对调用"),s.total],[t.status.confirmed_risk,s.confirmed],
    [t.status.needs_evidence,s.pending],[copy("Confirmed deliveries","已证实交付"),s.delivered]]));
  const late = copy("Changed with later evidence", "迟到证据改变结论");
  if (changes.size) {
    const msg = panel(late + " · " + changes.size);
    const first = report.findings.find(f => changes.has(f.id));
    msg.append(link(copy("Inspect the first change", "查看首项变化") + " · " + first.call_id, "#delegation/" + first.id, "case-link"));
    wrap.append(msg);
  }
  wrap.append(filterResults(report.findings, [copy("Call / task","调用 / 任务"), copy("Actor / tool","执行人 / 工具"),
    copy("Assessment","核对结论"),copy("Business result","业务结果"),copy("Transfer","数据传输")], f => [
    richCell(link(f.call_id, "#delegation/" + f.id,"case-link"), f.task_id),
    richCell(f.delegate || "—",f.tool), richCell(status(f.decision),f.reason_codes.map(delegationLabel).join(" · ")),
    richCell(delegationLabel(f.effect), f.receipt_ids.join(", ")),
    richCell(delegationLabel(f.transfer), f.observed_destination)
  ], {options:[...["confirmed_risk","needs_evidence","expected"].map(k=>[k,t.status[k]]), ["changed",late]],
    group:(f,key)=>key === "changed" ? changes.has(f.id) : f.decision === key,
    search:f=>[f.call_id,f.task_id,f.owner,f.operation_id,f.tool,f.delegate,f.destination,f.observed_destination,...f.chain,...f.reason_codes.map(delegationLabel)],
    hint:copy("Call, agent, tool or owner","调用、Agent、工具或负责人")}));
  return wrap;
}

function callDetails(r, f, prior) {
  const t = strings[lang];
  const {wrap} = page(f.call_id, [r.tenant_id, r.region, r.environment, r.connector].join(" / "));
  wrap.prepend(link(copy("← All calls", "← 全部调用"), "#delegation"));
  const result = panel(copy("Decision and supporting facts","结论与依据"));
  result.append(status(f.decision), make("p",f.reason_codes.map(delegationLabel).join(" · ")));
  if (prior) {
    result.append(make("p", copy("This call changed when more evidence became available.", "同一业务时点，后续到达的证据改变了本次判断。"), "notice"),
      attributes([[time(r.at),prior.prior_decision ? [t.status[prior.prior_decision],...prior.prior_reasons.map(delegationLabel)].join(" · ") :
        copy("No record yet","尚无记录")], [time(r.known_at),t.status[f.decision]]]));
  }
  const context = panel(copy("Delegated permissions","委托与权限"));
  context.append(attributes([[copy("Principal → actor","发起人 → 执行人"),f.chain.join(" → ")||"—"],
    [copy("Grant IDs","授权链"),f.grant_ids.join(" → ")||"—"],[copy("Owner","负责人"),f.owner||"—"],
    [copy("Task / operation","任务 / 操作"),[f.task_id,f.operation_id].join(" / ")],
    [copy("Call time","调用时刻"),time(f.at)],[copy("Tool / target","工具 / 目标"),[f.tool,f.target].join(" / ")]]));
  const outcome = panel(copy("Observed outcome","实际结果"));
  outcome.append(attributes([[copy("Business result","业务结果"),delegationLabel(f.effect)],
    [copy("Receipts","业务回执"),f.receipt_ids.join(", ")||"—"], [copy("Requested destination","请求去向"),f.destination||"—"],
    [copy("Transfer","数据传输"),delegationLabel(f.transfer)], [copy("Observed destination","观测去向"),f.observed_destination||"—"],
    [copy("Data class · requested / observed","数据类别 · 请求 / 观测"),[f.data_class||"—",f.observed_data_class||"—"].join(" / ")]]));
  const refs = new Set(f.evidence_refs);
  const records = r.evidence.filter(e=>refs.has(e.evidence_ref)).sort((a,b)=>a.known_at.localeCompare(b.known_at));
  wrap.append(result,context,outcome,resultTable([copy("Evidence","证据"),copy("Source","来源"),copy("Effective","生效时间"),copy("Known by","获知时间")],
    records,e=>[e.evidence_ref,richCell(delegationLabel(e.role), e.source_id),time(e.at),time(e.known_at)]));
  return wrap;
}
