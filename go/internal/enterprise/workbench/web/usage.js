"use strict";

reportViews.set("usage",{title:()=>copy("Usage & budgets","用量与预算"),show:usagePage});

// Convert approved integer units without floating point currency arithmetic.
function decimalUnits(value,digits,minimum=0) {
  if (!Number.isSafeInteger(value)) return "—";
  const text=String(Math.abs(value)).padStart(digits+1,"0");
  const fraction=text.slice(-digits).replace(/0+$/,"").padEnd(minimum,"0");
  return (value<0 ? "−" : "")+text.slice(0,-digits)+(fraction ? "."+fraction : "");
}

function usageMetric(r,key,value) {
  if (!Number.isSafeInteger(value)) return "—";
  switch (key) {
    case "settled_micros": case "cost_delta_micros": return r.currency+" "+decimalUnits(value,6,2);
    case "error_ppm": return decimalUnits(value,4)+"%";
    case "compute_ms": case "recovery_ms": return value+" ms";
    default: return String(value);
  }
}

function usageWords() {
  return {
    within:copy("Within budget","预算内"),exceeded:copy("Exceeded","已超限"),skipped:copy("Skipped","跳过"),
    needs_evidence:copy("Needs evidence","待补证据"),unchanged:copy("Unchanged","不变"),
    threshold_changed:copy("Limit changed","限额变化"),enabled:copy("Newly enabled","新启用"),disabled:copy("Now disabled","已停用"),
    retries:copy("Retries","重试"),tokens:copy("Tokens","令牌用量"),compute_ms:copy("Compute time","计算时长"),
    settled_micros:copy("Settled cost","已结算费用"),cost_delta_micros:copy("Cost vs baseline","相对基线的费用变化"),
    error_ppm:copy("Failed attempts","失败率"),recovery_ms:copy("Recovery time","恢复用时"),
    ok:copy("Succeeded","成功"),success:copy("Succeeded","成功"),timeout:copy("Timed out","超时"),error:copy("Failed","失败"),
    overloaded:copy("Overloaded","过载"),unverified:copy("Unverified","待核实"),unknown:copy("Unknown","未知"),unavailable:copy("Unavailable","不可用"),failed:copy("Failed","失败"),
    conflict:copy("Conflicting evidence","记录冲突"),missing:copy("Missing","缺失")
  };
}

function usagePage(data) {
  const title=reportViews.get("usage").title();
  const exercise=[
    ["default",copy("Full window","完整观察窗口")],
    ["before-settlement",copy("Before settlement","账单到达前")],["after-settlement",copy("After settlement","账单到达后")],
    ["conflict",copy("Conflicting records","回执冲突")],["missing",copy("Missing receipt","回执缺失")],
    ["units",copy("Different units or currency","单位或币种不符")],["outage",copy("Service interrupted","服务中断")],
    ["recovered",copy("Independent recovery evidence","独立恢复记录")],["policy-change",copy("Change policy only","仅改变策略")]
  ];
  const wrap=analysisHeader(data,title,
    copy("Compare runtime attempts, independent metering, settled charges and recovery evidence for one deployment.",
      "按部署核对运行尝试、独立计量、结算账单和服务恢复证据。"),
    copy("Review retries and charges for two tasks on a shared model router. See which findings change under a new budget.",
      "检查共享模型路由上的两项任务。追踪重试和扣费，比较预算变化对判断的影响。"),exercise);
  const r=data.report;
  if (!r) return wrap;
  const w=usageWords(),s=r.summary,v=r.availability;
  const card=panel(copy("Verified window","核对范围"));
  card.classList.add("usage-window","stack");
  card.dataset.settled=s.settled_attempts;
  card.dataset.pending=s.pending;
  card.dataset.failed=s.failed;
  card.dataset.recovered=v.recovered;
  card.dataset.changes=s.changes;
  const a=make("div",undefined,"actions");
  if (data.usage_deployment===r.deployment_id) a.append(link(r.deployment_id,"#asset/"+r.deployment_id,"case-link usage-link"));
  else a.append(make("strong",r.deployment_id));
  a.append(make("span",[r.owner_ref,r.revision].join(" · ")),make("small",shortUTC(r.window_start)+" – "+shortUTC(r.window_end)));
  card.append(a);
  if (!data.usage_deployment) card.append(make("small",copy("Uses the inventory in this export. A matching active catalog is required for a link to the asset page.",
    "按本材料中的资产清单核对。工作区当前清单完全匹配后才显示资产链接。")));
  card.append(statCards([[copy("Tasks","任务"),s.tasks],[copy("Observed attempts","已观测尝试"),s.observed_attempts+" / "+s.expected_attempts],
    [w.retries,s.retries],[w.settled_micros,usageMetric(r,"settled_micros",s.settled_micros)]]));
  card.append(make("p",[copy("Metered","已计量")+" "+s.metered_attempts+" / "+s.expected_attempts,
    copy("Settled","已结算")+" "+s.settled_attempts+" / "+s.expected_attempts,
    w.tokens+" "+s.tokens,w.compute_ms+" "+s.compute_ms+" ms",
    copy("Duplicates","重复回执")+" "+s.duplicates,copy("Conflicts","冲突")+" "+s.conflicts].join(" · "),"muted"));
  if (s.incomplete_attempts || s.pending || s.conflicts || s.settled_attempts<s.expected_attempts) {
    card.append(make("p",copy("Evidence is incomplete. Totals cover verified records only. A proven minimum may already exceed the limit.",
      "仍有缺证。汇总只计算已核实的记录，不能当作最终总额。已证实的最低用量也可能超过限额。"),"notice"));
  }
  const provenance=make("details",undefined,"refs");
  provenance.append(make("summary",copy("Authorization and evidence","授权与证据")),attributes([
    [copy("Binding","部署绑定"),r.binding.binding_id],[copy("Authority","授权方"),r.permit.authority_ref],
    [copy("Approved window","授权时段"),shortUTC(r.permit.valid_from)+" – "+shortUTC(r.permit.valid_until)],
    [copy("Approval reference","授权引用"),r.permit.evidence_ref],
    [copy("Inventory checks","清单核对"),evidenceList(r.inventory_evidence)],
    [copy("Evidence digest","事实摘要"),r.facts_digest]
  ]));
  card.append(provenance);
  wrap.append(card,usageRules(r,w),usageAttempts(r,w),usageReliability(r,w));
  return wrap;
}

function usageRules(r,w) {
  const section=panel(copy("Two policies on the same evidence","同一组证据下的两版策略"));
  section.classList.add("stack","usage-rules");
  const s=r.summary;
  section.append(make("p",r.previous_policy+" → "+r.current_policy+" · "+
    copy("Decision changes","结论改变")+" "+r.findings.filter(f=>f.decision_changed).length+
    " · "+copy("Rule changes","规则改变")+" "+s.changes,"muted"));
  section.append(statCards([[w.exceeded,s.exceeded],[w.needs_evidence,s.pending],[w.within,s.within],[w.skipped,s.skipped]]));
  function judgment(f,v) {
    const tone={within:"ok",exceeded:"risk",needs_evidence:"pending"}[v.decision] || "";
    const result=make("span",translated(w,v.decision),"badge "+tone);
    const extra=usageMetric(r,f.rule,v.limit);
    const why=["within_limit","above_limit"].includes(v.reason) ? "" : usageReason(v.reason);
    return richCell(result,[extra==="—" ? "" : extra,why].filter(Boolean).join(" · "));
  }
  function observed(f) {
    if (f.actual!=null) return usageMetric(r,f.rule,f.actual);
    if (f.lower_bound!=null) return "≥ "+usageMetric(r,f.rule,f.lower_bound);
    return copy("Unverified","待核实");
  }
  section.append(filterResults(r.findings,[copy("Rule / scope","规则与范围"),copy("Observed","实际观测"),
    r.previous_policy,r.current_policy,copy("Follow-up / evidence","后续行动与证据")],
    f=>{
      const action=make("div");
      action.append(bilingual(f.action),evidenceList(f.evidence));
      return [richCell(translated(w,f.rule),f.task_id || r.deployment_id),richCell(observed(f),translated(w,f.change)),
        judgment(f,f.previous),judgment(f,f.current),action];
    },
    {options:["exceeded","needs_evidence","within","skipped"].map(key=>[key,w[key]]).concat([["diff",copy("Decision changed","结论有变化")]]),
      group:(f,key)=>key==="diff" ? f.decision_changed : f.current.decision===key,
      search:f=>[f.task_id,f.rule,translated(w,f.rule),f.current.reason,...(f.evidence||[])],hint:copy("Rule, task or evidence","规则、任务或证据")}));
  return section;
}

function usageReason(code) {
  const zh={
    no_incident:"窗口内无故障",rule_disabled:"规则未启用",verified_minimum_exceeded:"已证实的下限已超标",
    runtime_incomplete:"运行记录不全",metering_incomplete:"计量记录不全",settlement_incomplete:"结算未完成",recovery_unconfirmed:"尚未证实恢复",
    isolation_observed:"已核实隔离时间",isolation_unmatched:"隔离时间不在故障区间内",failure_after_isolation:"隔离生效后仍有失败",
    retry_chain_invalid:"重试前序不匹配",retry_after_success:"成功后再次尝试",
    meter_unmatched:"计量记录无法对应调用",meter_before_call:"计量早于调用",meter_unit_mismatch:"计量单位不符",
    estimate_only:"只有估算，尚未结算",billing_unmatched:"账单无法对应调用",billing_before_call:"账单早于调用",
    currency_mismatch:"币种不符",billing_unit_mismatch:"账单单位不符",
    recovery_unhealthy:"恢复后仍有故障",recovery_not_after_outage:"未在故障后回读",
    failure_before_outage:"失败早于故障记录",failure_after_recovery:"恢复后仍有失败"
  };
  if (lang==="zh") {
    for (const [key,name] of Object.entries({runtime:"运行",meter:"计量",billing:"结算",outage:"故障",recovery:"恢复",isolation:"隔离"})) {
      zh[key+"_missing"]="缺少"+name+"回执";
      zh[key+"_conflict"]=name+"回执冲突";
      zh[key+"_source_incomplete"]=name+"来源覆盖不全";
    }
  }
  return translated(lang==="zh" ? zh : {
    failure_after_isolation:"Failures after isolation",no_incident:"No incidents in this window",
    isolation_unmatched:"Isolation outside a verified outage",isolation_observed:"Verified isolation",
    verified_minimum_exceeded:"Verified minimum exceeds limit"
  },code);
}

function usageAttempts(r,w) {
  const section=panel(copy("Attempts and independent charges","调用尝试与独立账单"));
  section.classList.add("usage-tasks","stack");
  section.append(make("p",copy("Retries stay within their original task. Counts and money use verified records only.",
    "重试归入原任务，只累计已核实的用量和结算记录。"),"muted"));
  section.append(resultTable([copy("Task / model","任务与模型"),copy("Attempts / retries","尝试与重试"),w.tokens,
    copy("Settlement","结算"),w.cost_delta_micros,copy("Evidence","证据")],r.tasks,
    task=>[richCell(task.task_id,task.model_ref),richCell(task.observed_attempts+" / "+task.expected_attempts,w.retries+" "+task.retries),
      richCell(task.tokens,task.compute_ms+" ms"),
      richCell(usageMetric(r,"settled_micros",task.settled_micros),task.settled_attempts+" / "+task.expected_attempts),
      richCell(usageMetric(r,"cost_delta_micros",task.cost_delta_micros),copy("Baseline ","基线 ")+usageMetric(r,"settled_micros",task.baseline_micros)),
      evidenceList(task.evidence)]));
  const refs=make("details");
  refs.append(make("summary",copy("Attempt receipts","逐次调用与结算回执")+" · "+r.summary.expected_attempts));
  const rows=r.tasks.flatMap(t=>t.attempts.map(a=>({...a,task:t.task_id})));
  refs.append(filterResults(rows,[copy("Task / attempt","任务与尝试"),copy("Runtime","运行"),copy("Input / output tokens","输入与输出令牌"),
    copy("Settled / known","已结算与到账时间"),copy("Evidence gaps","证据缺口")],a=>[
      richCell(a.task+" · "+a.attempt_id,a.retry_of ? copy("Retry of ","重试自 ")+a.retry_of : ""),
      richCell(translated(w,a.outcome),shortUTC(a.at)),
      richCell((a.input_tokens??"—")+" / "+(a.output_tokens??"—"),usageMetric(r,"compute_ms",a.compute_ms)),
      richCell(usageMetric(r,"settled_micros",a.settled_micros),a.settled_known_at ? shortUTC(a.settled_known_at) : ""),
      richCell((a.reasons||[]).map(usageReason).join(" · ") || "—",evidenceList(a.evidence))],
    {options:[["gaps",w.needs_evidence],["retry",w.retries]],group:(a,opt)=>opt==="gaps" ? a.reasons?.length : a.retry_of,
      search:a=>[a.task,a.attempt_id,a.retry_of,a.operation,a.line_id,a.incident_id,...a.evidence],hint:copy("Task, attempt or bill line","任务、尝试或账单行")}));
  section.append(refs);
  return section;
}

function usageReliability(r,w) {
  const v=r.availability;
  const box=panel(copy("Error budget and recovery","故障预算与恢复"));
  box.classList.add("usage-recovery","stack");
  box.append(statCards([[w.error_ppm,usageMetric(r,"error_ppm",v.error_ppm)],
    v.remaining_budget<0 ? [copy("Failures over budget","超出预算的失败次数"),-v.remaining_budget] :
      [copy("Remaining failures","剩余失败次数"),v.remaining_budget??"—"],
    [copy("Recoveries verified","已核实恢复"),v.recovered+" / "+v.incidents],
    [copy("Longest verified outage","最长已核实中断"),usageMetric(r,"recovery_ms",v.worst_recovery_ms)]]));
  box.append(make("p",[copy("Observed failures","已观察到的失败")+" "+r.summary.failed,
    copy("Allowed failures","允许失败")+" "+(v.error_budget??"—"),
    copy("Affected tasks","受影响任务")+" "+(v.affected_tasks?.length || 0)].join(" · "),"muted"));
  if (!v.events?.length) return box;
  box.dataset.isolated=v.isolations;
  box.dataset.afterIsolation=v.post_isolation_failures;
  const isolated=copy("Verified isolations","已核实隔离");
  const failed=copy("Observed failures after isolation","隔离后观测到的失败");
  box.append(make("p",isolated+" "+v.isolations+" · "+failed+" "+v.post_isolation_failures,"muted"));
  if (v.post_isolation_failures) box.append(make("p",copy(
    "These failures were recorded at or after isolation. The timing alone cannot establish their cause.",
    "这些失败出现在隔离生效时或之后。仅凭先后顺序无法确认故障原因。"),"notice"));
  const timed=(at,known)=>richCell(shortUTC(at),known ? copy("Received ","收到于 ")+shortUTC(known) : "");
  box.append(resultTable([copy("Incident","故障"),copy("Started","开始"),copy("Isolated","隔离"),
    copy("After isolation","隔离后"),copy("Recovered","恢复"),w.recovery_ms,copy("Evidence","证据")],v.events,
    e=>[richCell(e.incident_id,(e.affected_tasks || []).join(" · ")),timed(e.started_at,e.outage_known_at),
      timed(e.isolated_at,e.isolation_known_at),
      richCell(usageReason(e.isolation_state),e.isolated_at ? [e.post_isolation_failures,...e.post_isolation_tasks].join(" · ") : ""),
      timed(e.recovered_at,e.recovery_known_at),richCell(usageMetric(r,"recovery_ms",e.recovery_ms),(e.reasons||[]).map(usageReason).join(" · ")),evidenceList(e.evidence)]));
  return box;
}
