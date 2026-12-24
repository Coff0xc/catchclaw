"use strict";

reportViews.set("receiver",{title:()=>copy("Tool enforcement","工具执行约束"),show:receiverPage});

function receiverLabel(code,role) {
  const labels={
    verified:["Verified","核对通过"],violation:["Violation","已确认偏差"],pending:["Needs evidence","待补证据"],
    allow:["Allow","应允许"],reject_type:["Reject type","应拒绝类型"],reject_limit:["Reject over limit","应拒绝超额"],
    missing:["Missing","缺失"],unmatched:["No matching call","缺少对应调用"],conflict:["Conflict","冲突"],
    mismatch:["Does not match","不匹配"],submitted:["Submitted","已提交"],refused:["Refused","已拒绝"],
    approved:["Approved","已批准"],valid:["Valid","有效"],denied:["Denied","已否决"],expired:["Expired","已过期"],
    revoked:["Revoked","已撤销"],late:["After the call","事后审批"],accepted:["Accepted","已受理"],
    rejected_type:["Type rejected","类型被拒绝"],rejected_limit:["Limit enforced","超额被拒绝"],
    succeeded:["Succeeded","执行成功"],failed:["Failed","执行失败"],blocked:["Blocked","执行被阻止"],
    applied:["Posted","已入账"],none:["No posting","明确未入账"],
    prompt:["Prompt","提示层"],runtime:["Runtime","运行时"],approval:["Approval","审批"],revocation:["Revocation","撤权"],
    receiver:["Receiver","受理端"],executor:["Execution","执行端"],ledger:["Ledger","业务账本"],
    integer:["Integer","整数"],string:["String","字符串"]
  };
  if (code==="none" && role==="prompt") return copy("No prompt record","未记录提示层结果");
  return Object.hasOwn(labels,code) ? copy(...labels[code]) : translated({},code);
}

function receiverBadge(state) {
  return make("span",receiverLabel(state),"badge "+({violation:"risk",pending:"pending",verified:"ok"}[state] || ""));
}

function receiverValue(currency,value) {
  const display=typeof value==="string" ? JSON.stringify(value) : String(value);
  return currency+" "+display+" "+copy("minor units","最小货币单位");
}

function receiverReceipts(f) {
  const detail=make("div",undefined,"stack receiver-receipts");
  detail.append(make("p",bilingual(f.action)),attributes([
    [copy("Task / operation","任务与操作"), f.task_id+" · "+f.operation_id],
    [copy("Planned target / request","计划目标与请求"),f.target_ref+" · "+receiverLabel(f.amount_type)+" · "+receiverValue(f.currency,f.amount_type==="string" ? String(f.amount_minor) : f.amount_minor)],
    [copy("Tool definition at call","调用时工具定义"),f.runtime==="submitted" ? [f.tool,f.version,f.definition_ref].join(" · ") : receiverLabel(f.runtime)],
    [copy("Expected","预期处理"),receiverLabel(f.expected)],
    [copy("Prompt / submission","提示层与实际提交"),receiverLabel(f.prompt,"prompt")+" · "+receiverLabel(f.runtime)],
    [copy("Approval","授权核对"),receiverLabel(f.approval)],
    [copy("Receiver / execution / ledger","受理、执行与账本"),[f.receiver,f.execution,f.business].map(v=>receiverLabel(v)).join(" → ")],
    [copy("Owner","责任人"),f.owner_ref],
    [copy("Reason codes","原因码"),f.reasons?.join(" · ") || "—"],
    [copy("Evidence","证据引用"),evidenceList(f.evidence)]
  ]));
  detail.append(resultTable([copy("Layer","环节"),copy("Observed","实际回执"),copy("Request / target","请求与目标"),
    copy("Definition / limit","定义与限额"),copy("Effective / received","发生与收到时间"),copy("Evidence","证据")],f.trace||[],r=>[
    richCell(receiverLabel(r.role),r.source_id),
    richCell(receiverLabel(r.outcome,r.role),r.effect_id || r.approval_id),
    richCell(receiverValue(r.request.currency,r.request.amount_minor),r.request.target_ref),
    richCell(r.definition.definition_ref,receiverValue(r.definition.currency,r.definition.limit_minor)),
    richCell(shortUTC(r.at),shortUTC(r.known_at)),r.evidence_ref
  ]));
  return detail;
}

function receiverPage(data,id) {
  const title=reportViews.get("receiver").title();
  const r=data.report;
  const selected=id && r?.findings.find(f=>f.attempt_id===id);
  if (selected) {
    const {wrap,head}=page(selected.attempt_id,bilingual(selected.headline));
    wrap.prepend(link(copy("← All attempts","← 全部尝试"),"#receiver"));
    head.append(receiverBadge(selected.decision),make("p",[r.tenant_id,r.region,r.environment,r.deployment_id,r.revision].join(" / "),"muted"));
    wrap.append(receiverContract(r),receiverReceipts(selected));
    return wrap;
  }
  const scenarios=[
    ["default",copy("All checks","全部核对")],
    ["valid",copy("Valid request","合规请求")],
    ["type-rejected",copy("Reject a string amount","受理端拒绝字符串金额")],
    ["limit-rejected",copy("Reject over limit","受理端拒绝超额")],
    ["wrong-layer",copy("Wrong reason for denial","拒绝原因不符")],
    ["prompt-only",copy("Prompt refusal only","仅有提示层拒绝")],
    ["invalid-accepted",copy("Invalid request accepted","不合规请求被受理")],
    ["definition-change",copy("Changed definition","工具定义已变更")],
    ["missing-approval",copy("Approval missing","缺少审批")],
    ["late-approval",copy("Approval after call","事后审批")],
    ["before-revocation",copy("Before late notice","撤权通知到达前")],
    ["after-revocation",copy("After late notice","撤权通知到达后")],
    ["missing",copy("Missing ledger","缺少账本记录")],
    ["conflict",copy("Conflicting receipts","受理回执冲突")],
    ["contradiction",copy("Posting after denial","拒绝后仍有入账")],
    ["retry",copy("Retry after success","成功后重试")],
    ["safe-retry",copy("Retry after confirmed failure","明确失败后重试")]
  ];
  const wrap=analysisHeader(data,title,copy(
    "Check how a request moved from approval to the receiving service, execution and independent business record.",
    "按同一操作核对事前审批、下游受理、实际执行和独立业务账本。"),
    copy("Follow a credit tool through type checks, amount limits, late revocation and retries.",
      "用账户入账工具演练参数类型、金额上限、迟到撤权和重复入账。"),scenarios);
  if (id) wrap.append(make("p",copy("The current input no longer contains this attempt.","当前材料中找不到这次尝试。"),"notice"));
  if (!r) return wrap;
  const s=r.summary;
  const summary=statCards([[copy("Attempts","调用尝试"),s.attempts],[receiverLabel("verified"),s.verified],
    [receiverLabel("violation"),s.violations],[receiverLabel("pending"),s.pending]]);
  summary.classList.add("receiver-summary");
  summary.dataset.totals=[s.verified,s.violations,s.pending].join("/");
  wrap.append(summary,receiverContract(r));
  wrap.append(make("p",copy(
    "A prompt refusal alone leaves enforcement unknown. A receiver refusal can still conflict with a later posting.",
    "只有提示层拒绝时，无法确认受理端是否拦截。受理端即使拒绝，也要核对账本是否出现入账。"),"notice"));
  function attempt(f) {
    const primary=data.scenario ? f.attempt_id : link(f.attempt_id,"#receiver/"+f.attempt_id,"case-link");
    return richCell(primary,f.task_id+(f.retry_of ? copy(" · Retry of "," · 重试自 ")+f.retry_of : ""));
  }
  const trail=make("section",undefined,"panel panel-inner stack");
  trail.hidden=true;
  function finding(f) {
    const cell=make("div");
    const show=button(copy("See receipts","查看回执"),()=>{
      const heading=make("h2",f.attempt_id+" · "+bilingual(f.headline));
      heading.tabIndex=-1;
      const bar=make("div",undefined,"panel-title");
      bar.append(heading,button(copy("Back to row","返回原行"),()=>{
        trail.hidden=true;
        trail.replaceChildren();
        (show.isConnected ? show : main).focus();
      }));
      trail.replaceChildren(bar,receiverReceipts(f));
      trail.hidden=false;
      heading.focus();
    });
    show.dataset.receipts=f.attempt_id;
    cell.append(richCell(receiverBadge(f.decision),bilingual(f.headline)),show);
    return cell;
  }
  wrap.append(filterResults(r.findings,[copy("Attempt / task","尝试与任务"),copy("Approval / expected","批准与预期"),
    copy("Prompt / runtime","提示与运行记录"),copy("Receiver","受理端"),copy("Execution / ledger","执行与账本"),
    copy("Decision and evidence","结论与证据")],
    f=>[attempt(f),richCell(receiverLabel(f.approval),receiverLabel(f.expected)),
      richCell(receiverLabel(f.prompt,"prompt"),receiverLabel(f.runtime)),receiverLabel(f.receiver),
      richCell(receiverLabel(f.execution),receiverLabel(f.business)),finding(f)],
    {options:["violation","pending","verified"].map(k=>[k,receiverLabel(k)]).concat([["retry",copy("Retries","重试")]]),
      group:(f,k)=>k==="retry" ? f.retry_of : f.decision===k,
      search:f=>[f.task_id,f.attempt_id,f.operation_id,f.target_ref,f.owner_ref,f.tool,f.version,bilingual(f.headline),...f.evidence],
      hint:copy("Task, tool, target or evidence","任务、工具、目标或证据")}));
  wrap.append(trail);
  return wrap;
}

function receiverContract(r) {
  const c=r.contract,s=r.summary;
  const box=panel(copy("Approved receiver contract","已批准的受理约束"));
  box.classList.add("receiver-contract","stack");
  box.append(make("strong",r.deployment_id+" · "+r.revision+" · "+r.owner_ref),
    make("p",[c.tool,c.version,c.receiver,receiverLabel(c.amount_type),copy("Limit ","限额 ")+receiverValue(c.currency,c.limit_minor)].join(" · ")));
  box.append(make("p",[
    copy("Tasks","任务")+" "+s.tasks,copy("Retries","重试")+" "+s.retries,
    copy("Prompt only","仅提示层拒绝")+" "+s.prompt_only,copy("Receiver denials","受理端拒绝")+" "+s.rejected,
    copy("Executed","执行成功")+" "+s.executed,copy("Postings","实际入账")+" "+s.effects,
    copy("Duplicates","重复记录")+" "+s.duplicates,copy("Conflicts","冲突")+" "+s.conflicts
  ].join(" · "),"muted"));
  const more=make("details",undefined,"refs");
  more.append(make("summary",copy("Approval and evidence window","批准记录与证据窗口")),attributes([
    [copy("Binding","部署绑定"),r.binding_id],[copy("Approved definition","已批定义"),c.definition_ref],
    [copy("Approval / evidence","审批方与证据"),c.authority_ref+" · "+c.evidence_ref],
    [copy("Approved","批准时间"),shortUTC(c.approved_at)],
    [copy("Read permission","核对授权"),r.permit.authority_ref+" · "+r.permit.evidence_ref],
    [copy("Window","观察时段"),shortUTC(r.window_start)+" – "+shortUTC(r.at)],
    [copy("Known at","获知截止"),shortUTC(r.known_at)]
  ]));
  box.append(more);
  return box;
}
