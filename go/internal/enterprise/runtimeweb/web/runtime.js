// A fixed, local API surface. Credentials never leave the active session.
const routes = Object.freeze({
  status:"/v1/runtime/status", audit:"/v1/runtime/audit",
  authorize:"/v1/runtime/authorize", correlate:"/v1/runtime/correlate"
});
const reference = {test: v => typeof v==="string" && /^[A-Za-z0-9_.:-]{1,128}$/.test(v)};
const digits = {test: v => typeof v==="number" ? Number.isSafeInteger(v) && v>=0 :
  typeof v==="string" && /^(?:0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v)<=18446744073709551615n};
const digest = /^sha256:[a-f0-9]{64}$/;
const choices = ["sources","authorize","correlate","audit"];
const validDate = value => typeof value === "string" && Number.isFinite(Date.parse(value));
const scoped = s => s && reference.test(s.environment) && reference.test(s.connector);
const key = s => JSON.stringify([s.environment,s.connector]);
const scopeName = s => s.environment+" / "+s.connector;

function invalid(code="invalid_result") { throw new Error(code); }

export function decode(text) {
  // Preserve int64 money and uint64 versions, even beyond Number.MAX_SAFE_INTEGER.
  return JSON.parse(text, (_name, value, context) => {
    if (typeof value!=="number" || Number.isSafeInteger(value)) return value;
    if (context?.source && /^-?[0-9]+$/.test(context.source)) return context.source;
    invalid();
  });
}

export function amount(value, currency) {
  if (value == null) return null;
  const exact=String(value);
  if (!digits.test(exact)) invalid();
  if (currency!=="CNY") return exact+" ("+currency+")";
  const padded=exact.padStart(3,"0");
  return "¥"+padded.slice(0,-2)+"."+padded.slice(-2)+" (CNY)";
}

export function proposal(base, fields) {
  const {amount_minor:minor, ...rest}=fields;
  if (!scoped(base.scope) || !reference.test(base.tenant_id) || !reference.test(base.region)) invalid("invalid_proposal");
  const names=rest.fields.split(",").map(s=>s.trim());
  if (names.length>64 || names.some(v=>!reference.test(v)) || new Set(names).size!==names.length) invalid("fields_invalid");
  if (minor!=="" && (!/^[1-9][0-9]{0,18}$/.test(minor) || BigInt(minor)>9223372036854775807n)) invalid("amount_invalid");
  if ((minor!=="" && !/^[A-Z]{3}$/.test(rest.currency)) || (!minor && (rest.currency || rest.operation==="refund"))) invalid("amount_invalid");
  if (minor && !rest.recipient_ref) invalid("recipient_required");
  // The last field is an integer literal checked above, never a float.
  return JSON.stringify({...base,...rest,fields:names}).slice(0,-1)+',"amount_minor":'+(minor||"null")+"}";
}

export function correlation(base, root, at, known) {
  if (!reference.test(root)) invalid("invalid_correlation_query");
  const validUTC=s=>/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) && validDate(s) &&
    new Date(s).toISOString().slice(0,19)===s.slice(0,19);
  const instant=s=>s.slice(0,19)+(s.includes(".")?s.slice(20,-1):"").padEnd(9,"0");
  if ((at && !validUTC(at)) || (known && !validUTC(known)) || (known && at && instant(known)<instant(at))) invalid("cutoff_invalid");
  return JSON.stringify({...base,root_task_id:root,at:at||undefined,known_at:known||undefined});
}

export function sourceState(s) {
  if (!s.active) return "inactive";
  if (s.gap) return "gap";
  if (!s.last_received_at || String(s.last_sequence)==="0") return "waiting";
  return s.fresh ? "fresh" : "stale";
}

export function checkStatus(report) {
  if (report?.schema!=="catchclaw.runtime-source-status/v1" || !reference.test(report.tenant_id) ||
    !reference.test(report.region) || !validDate(report.captured_at) || !digits.test(report.generation) ||
    (report.data_class!==undefined && !["synthetic","field"].includes(report.data_class)) ||
    typeof report.complete!=="boolean" || !Array.isArray(report.sources) || report.sources.length>128) invalid();
  const seen=new Set();
  for (const s of report.sources) {
    if (!scoped(s.scope) || !reference.test(s.source_id) || seen.has(s.source_id) ||
      !digits.test(s.last_sequence) || ![s.active,s.fresh,s.gap].every(v=>typeof v==="boolean") ||
      (s.last_received_at && !validDate(s.last_received_at)) || typeof s.format!=="string") invalid();
    seen.add(s.source_id);
  }
  return report;
}

export function canUseDemoExamples(report) {
  return report?.data_class==="synthetic" && report.tenant_id==="runtime-demo" && report.region==="local-test";
}

export function receiptValid(r, consumer) {
  return r && r.consumer_id===consumer && validDate(r.at) && digest.test(r.receipt_id) && digest.test(r.result_ref) &&
    Array.isArray(r.scopes) && r.scopes.length>0 && r.scopes.every(scoped) && reference.test(r.subject_ref) &&
    digits.test(r.snapshot_generation) && digits.test(r.config_revision) &&
    ((r.kind==="preflight" && ["allow","deny","hold"].includes(r.decision)) ||
    (r.kind==="admission" && ["admit","deny","hold"].includes(r.decision)) ||
    (r.kind==="correlation" && ["linked","pending"].includes(r.decision)));
}

export function reviewValid(kind,data,consumer,request) {
  const r=data?.result, a=data?.review_receipt;
  if (!receiptValid(a,consumer) || a.decision!==r?.decision || !Array.isArray(r.reasons) || !r.reasons.every(x=>typeof x==="string")) return false;
  if (kind==="authorize") {
    return a.kind==="preflight" && r.schema==="catchclaw.preflight-decision/v1" &&
      a.subject_ref===request.request_id && r.request_id===request.request_id &&
      a.scopes.length===1 && key(a.scopes[0])===key(request.scope) && a.result_ref===r.decision_id &&
      validDate(r.evaluated_at) && digest.test(r.request_digest) && Array.isArray(r.evidence) &&
      (!Object.hasOwn(r,"coverage") || (Array.isArray(r.coverage) && r.coverage.every(x=>
        reference.test(x.source_id) && digits.test(x.through_sequence) && digits.test(x.current_sequence) &&
        BigInt(x.current_sequence)<=BigInt(x.through_sequence) && validDate(x.last_received_at) && digest.test(x.prefix_digest)))) &&
      r.evidence.every(x=>reference.test(x.source_id) && validDate(x.received_at) && validDate(x.ended_at) &&
        digits.test(x.sequence) && digest.test(x.input_digest)) &&
      typeof r.usage_known==="boolean" && digits.test(r.transactions) &&
      (r.used_minor===null || digits.test(r.used_minor)) &&
      (r.decision!=="allow" || (r.usage_known && validDate(r.valid_until) && Date.parse(r.valid_until)>Date.parse(a.at)));
  }
  return a.kind==="correlation" && r.schema==="catchclaw.cross-platform-behavior/v1" &&
    r.tenant_id===request.tenant_id && r.region===request.region && a.subject_ref===request.root_task_id &&
    r.root_task_id===request.root_task_id && validDate(r.at) && validDate(r.known_at) &&
    r.complete===(r.decision==="linked") && r.counts &&
    ["platforms","tasks","delegations","calls","successful_calls","outcomes","business_effects","unresolved"].every(k=>digits.test(r.counts[k])) &&
    ["tasks","attempts","delegations","outcomes","coverage","citations","mappings","missing"].every(k=>Array.isArray(r[k]) &&
      r[k].every(row=>a.scopes.some(s=>key(s)===key(k==="mappings" ? row.endpoint.scope : row.scope))));
}

export function sourceHeads(report,scopes) {
  const wanted=new Set(scopes.map(key));
  return JSON.stringify([report.tenant_id,report.region,report.data_class,report.preflight_mode,report.sources
    .filter(s=>wanted.has(key(s.scope))).map(s=>[key(s.scope),s.source_id,s.last_sequence,s.last_received_at,s.active,s.gap,s.fresh]).sort()]);
}


// Only application-owned explanations are rendered for transport errors.
// Raw response bodies, server text and browser exceptions are never displayed.
const messages = {
  signed_out:["Disconnected. Session cleared.","已断开连接，会话已清除。"],
  unauthorized:["Credentials rejected, expired or revoked. Reconnect with a current consumer grant.","凭据无效、已过期或已撤销。请使用有效的消费者授权重新连接。"],
  consumer_invalid:["Check the consumer ID, generation and individual token.","请核对消费者 ID、授权代次和单个令牌。"],
  denied:["This consumer cannot use this operation or scope.","当前消费者无此操作或范围的权限。"],
  scope_or_mapping_denied:["The root mapping or one of its scopes is unavailable to this consumer.","当前消费者无法使用此根任务映射或所需的全部范围。"],
  unavailable:["The service is unavailable. Refresh to retry. Check receipts before resubmitting a review.","服务不可用。请刷新重试，重新提交核对前先查回执。"],
  invalid_result:["The reply could not be verified. Check receipts before retrying.","无法核对响应。重试前请先查回执。"],
  request_identity_conflict:["This request ID already describes another proposal. Enter a new ID for edits.","此请求 ID 已绑定另一份提议。修改内容后请换用新 ID。"],
  cutoff_invalid:["Use UTC, for example 2026-12-20T10:10:00Z. Knowledge time cannot be earlier than the effective cutoff.","请使用 UTC，例如 2026-12-20T10:10:00Z。获知时间不能早于业务截止时间。"],
  future_cutoff_denied:["A cutoff is later than the current server snapshot.","截止时间晚于当前服务快照。"],
  fields_invalid:["Use distinct field names separated by commas. Up to 64 fields are supported.","用英文逗号分隔不同的字段名，最多 64 个。"],
  amount_invalid:["Enter a positive integer in minor units and a three-letter currency for a refund.","退款金额请用最小货币单位的正整数填写，并指定三位大写币种代码。"],
  recipient_required:["A monetary proposal needs a recipient reference.","含金额的提议需要收款方引用。"],
  invalid_proposal:["Check proposal fields and scope.","请核对提议字段与范围。"],
  invalid_correlation_query:["Check the root task and UTC cutoffs.","请核对根任务和 UTC 截止时间。"],
  retry:["The service declined this request. Check the input and refresh before retrying.","服务未接受请求。请核对输入并刷新后重试。"],
  changed:["Evidence, scope or configuration changed. Submit a new check for the current snapshot.","证据、范围或配置发生变化。请重新核对当前快照。"],
  expired:["This review window ended. Submit a new check.","本次核对窗口已过期，请重新核对。"],
  revoked:["The grant no longer covers this view. Reconnect.","当前授权已不覆盖此视图，请重新连接。"],
  unverified:["Refresh source status before checking again.","请先刷新来源状态，再发起核对。"],
  checking:["Checking the current snapshot…","正在核对当前快照…"],
  loading:["Reading personal receipts…","正在读取个人回执…"],
  paused:["Automatic refresh is paused. This view reflects the last snapshot.","自动刷新已暂停，页面仅反映上次快照。"]
};

const decisions = {
  allow:["Allowed at review","核对时允许"], deny:["Denied","拒绝"], hold:["On hold","挂起"],
  admit:["Admission recorded","曾准入"], linked:["Linked","已关联"], pending:["Pending evidence","待补证"],
  inactive:["Inactive","授权失效"], gap:["Sequence gap","断流"], waiting:["Awaiting data","待接收"],
  fresh:["Recent","近期已接收"], stale:["Stale","已过时"]
};
const reasons = {
  authorization_verified:["The proposal fits the evidence and recorded limits.","提议符合现有证据和已登记的额度。"],
  amount_limit_exceeded:["The total would exceed the approved amount.","累计金额将超出批准额度。"],
  transaction_limit_exceeded:["The approved count has been reached.","已达到批准的交易次数。"],
  authorization_revoked:["The grant was revoked.","授权已撤销。"],
  authorization_expired_or_inactive:["The grant is not active at this time.","授权当前尚未生效或已过期。"],
  authorization_missing:["A matching grant is missing.","缺少匹配的授权。"],
  permission_denied:["The effective permission excludes this action.","生效权限不允许此操作。"],
  permission_revision_mismatch:["The permission revision changed.","权限修订发生变化。"],
  permission_unconfirmed:["Effective permissions are unconfirmed.","生效权限未能确认。"],
  source_inactive:["A required source is inactive.","必要来源的授权已失效。"],
  source_stale:["A required source is out of date.","必要来源已过时。"],
  source_gap:["Check for a missing first receipt or a sequence gap.","请核对首批是否送达，或后续序号是否中断。"],
  source_unobserved:["No receipt is visible at this cutoff.","截止该时点尚无可见收据。"],
  source_incomplete:["Source coverage is incomplete.","来源覆盖不完整。"],
  snapshot_incomplete:["The raw snapshot was truncated.","原始快照已截断。"],
  authority_conflict:["The evidence authorities are not independent.","证据权威来源未满足独立性要求。"],
  source_sampled:["Sampled calls cannot establish full usage.","抽样调用无法证明完整用量。"],
  checkpoint_pending:["The incremental state has not caught up with receipts.","增量状态尚未追上已接收的证据。"],
  source_missing:["A required evidence source is missing.","缺少必要的证据来源。"],
  spending_unconfirmed:["Prior spending is unconfirmed.","既有支出无法确认。"],
  ledger_behind_calls:["The ledger has not caught up with reported calls.","账本截止时间早于调用记录。"],
  incomplete_snapshot:["A complete evidence snapshot is unavailable.","尚无完整的证据快照。"],
  invalid_request:["The proposal has an invalid field.","提议中存在无效字段。"]
};
const fields = [
  ["request_id","Request ID","请求 ID"],["authorization_id","Grant ID","授权 ID"],
  ["actor_ref","Actor","执行主体"],["deployment_id","Deployment","部署 ID"],
  ["task_id","Task","任务 ID"],["resource","Resource","资源"],
  ["operation","Operation","操作"],["object_ref","Object","对象引用"],
  ["recipient_ref","Recipient","收款方引用"],["fields","Fields (comma-separated)","字段（英文逗号分隔）"],
  ["amount_minor","Amount (minor units)","金额（最小单位）"],["currency","Currency","币种"],
  ["policy_revision","Policy revision","策略修订"],["permission_revision","Permission revision","权限修订"]
];

const demoScope = {environment:"prod-sim", connector:"crm-a"};
function sample(over) {
  return {
    request_id:over?"request-11":"request-10", actor_ref:"agent-a", deployment_id:"deployment-a",
    task_id:"task-same", authorization_id:"grant-a", resource:"payment", operation:"refund",
    object_ref:"order-9", recipient_ref:"card-4", fields:"amount, reason",
    amount_minor:over?"6001":"6000", currency:"CNY", policy_revision:"policy-a-v1", permission_revision:"permission-a-v1"
  };
}

const $ = id => document.getElementById(id);
const zh = () => document.documentElement.lang==="zh-Hans";
const tr = (en,cn) => zh()?cn:en;
const explain = code => tr(...(Object.hasOwn(messages,code)?messages[code]:messages.unavailable));

function element(tag, text, className) {
  const e=document.createElement(tag);
  if (text!=null) e.textContent=String(text);
  if (className) e.className=className;
  return e;
}

function list(rows) {
  const dl=element("dl");
  for (const [label,value] of rows) dl.append(element("dt",label),element("dd",value??"—"));
  return dl;
}

function badge(code) {
  const tone=["allow","linked","fresh"].includes(code) ? "good" :
    ["deny","inactive","gap"].includes(code) ? "bad" : "warn";
  const pill=element("span",tr(...decisions[code])+" · "+code,"pill "+tone);
  pill.dataset.state=code;
  return pill;
}

function explanation(codes) {
  return codes.map(code=>Object.hasOwn(reasons,code) ? tr(...reasons[code])+" ("+code+")" : code).join(" · ");
}

function receipt(entry) {
  const box=element("details");
  box.append(element("summary",tr("Receipt and result IDs","回执和结果标识")),list([
    [tr("Receipt","回执 ID"),entry.receipt_id],
    [tr("Result","结果引用"),entry.result_ref],
    [tr("Snapshot","快照代次"),entry.snapshot_generation],
    [tr("Configuration","配置修订"),entry.config_revision],
    [tr("Reviewed","签发时间"),entry.at],
    [tr("Scopes","适用范围"),entry.scopes.map(scopeName).join(" · ")]
  ]));
  return box;
}

function records(parent, title, entries, render, open=false) {
  if (!entries.length) return;
  const box=element("details");
  box.open=open;
  box.append(element("summary",title+" · "+entries.length));
  const more=element("button",tr("Show more","显示更多"));
  more.type="button";
  let index=0;
  function appendPage() {
    const start=index;
    const until=Math.min(index+20,entries.length);
    while (index<until) {
      const article=element("article",null,"record");
      article.append(render(entries[index++]));
      if (index===start+1) {
        article.tabIndex=-1;
        box.insertBefore(article,more);
        if (start) article.focus();
      } else box.insertBefore(article,more);
    }
    more.hidden=index===entries.length;
  }
  more.addEventListener("click",appendPage);
  box.append(more);
  appendPage();
  parent.append(box);
}


function renderAuthorization(parent, r, request) {
  const unknown=tr("Unknown","未知");
  const rows=[
    [tr("Request","请求"),r.request_id],
    [tr("Scope","范围"),scopeName(request.scope)],
    [tr("Review time","核对时间"),r.evaluated_at],
    [tr("Prior transactions","已发生交易数"),r.usage_known?r.transactions:unknown]
  ];
  if (request.amount_minor!=null) {
    const unit=request.currency==="CNY"?"":tr(" (minor units)","（最小单位）");
    rows.push([tr("Proposed","提议金额")+unit,amount(request.amount_minor,request.currency)],
      [tr("Prior spend","既有金额")+unit,r.usage_known?amount(r.used_minor,request.currency)??unknown:unknown]);
  }
  if (r.valid_until) rows.push([tr("Valid before","有效至（不含）"),r.valid_until]);
  parent.append(list(rows),element("p",r.decision==="allow" ?
    tr("Only this proposal was checked. Nothing was executed or reserved. Check again if evidence changes.","仅核对本提议。未执行操作或预留资金，证据变化后请重新核对。") :
    tr("Stop here. Resolve the decision before proceeding.","停止操作，先处理核对结果。"),r.decision==="allow"?"info":"warning"));
  if (r.coverage?.length) {
    parent.append(element("p",tr("Coverage follows committed receipt sequences. It does not establish producer completeness.","增量覆盖依据已提交的连续收据，无法据此确认上游已完整报送。"),"muted"));
    records(parent,tr("Incremental coverage","增量覆盖"),r.coverage,c=>list([
      [tr("Source","来源"),c.source_id],
      [tr("Receipts through","收据覆盖至序号"),c.through_sequence],
      [tr("Selected sequence","业务窗口所选序号"),c.current_sequence],
      [tr("Last receipt","最近接收"),c.last_received_at],
      [tr("Receipt prefix digest","连续收据摘要"),c.prefix_digest]
    ]));
  }
  const proof=element("details");
  proof.append(element("summary",tr("Proposal digest","提议摘要")),element("p",r.request_digest));
  parent.append(proof);
  records(parent,tr("Receiver evidence","接收证据"),r.evidence,e=>list([
    [tr("Source","来源"),e.source_id+" · #"+e.sequence],[tr("Run","来源批次"),e.source_run_id],
    [tr("Collection cutoff","来源截止"),e.ended_at],[tr("Received","接收时间"),e.received_at],
    [tr("Input digest","输入摘要"),e.input_digest]
  ]));
}

function renderCorrelation(parent,r) {
  const c=r.counts;
  parent.append(list([
    [tr("Root task","根任务"),r.root_task_id],
    [tr("Effective cutoff","业务截止"),r.at],[tr("Knowledge cutoff","获知截止"),r.known_at],
    [tr("Linked platforms / required","关联平台 / 应核平台"),c.platforms+" / "+r.mappings.length],
    [tr("Tasks / delegations","任务 / 委托"),c.tasks+" / "+c.delegations],
    [tr("Successful calls / calls","成功调用 / 总调用"),c.successful_calls+" / "+c.calls],
    [tr("Outcome records","结果记录"),c.outcomes],[tr("Business effects","业务影响数"),c.business_effects],
    [tr("Unresolved","待查明"),c.unresolved]
  ]),element("p",r.complete?
    tr("Reported links do not establish authorization, loss or eligibility for closure.","已关联报告中的事实，仍需单独判断授权、损失和关单条件。"):
    tr("The chain is incomplete. Counts only describe visible evidence. Missing evidence is not a zero outcome.","关联链尚不完整。计数仅描述可见证据，缺证时无法推断没有业务影响。"),
    r.complete?"info":"warning"));
  const scope=row=>[tr("Scope","范围"),scopeName(row.scope)];
  const times=row=>[[tr("Effective","发生时间"),row.at],[tr("Known","获知时间"),row.known_at]];
  const task=row=>[tr("Task","任务"),row.task_id];
  const actor=row=>[[tr("Actor","执行主体"),row.actor_ref],[tr("Deployment","部署"),row.deployment_id]];
  const attempt=row=>[tr("Attempt","调用尝试"),row.attempt_id];
  const refs=row=>[tr("Evidence references","证据引用"),row.evidence_refs?.join(" · ")];
  records(parent,tr("Business outcomes","业务结果"),r.outcomes,row=>list([
    scope(row),task(row),attempt(row),[tr("Transaction","交易"),row.transaction_id],
    [tr("Outcome","结果"),row.status],[tr("Reversal of","冲正原交易"),row.reversal_of],...times(row),refs(row)
  ]),true);
  records(parent,tr("Tool calls","工具调用"),r.attempts,row=>list([
    scope(row),task(row),attempt(row),...actor(row),[tr("Operation","操作"),row.operation],
    [tr("Call status","调用状态"),row.status],...times(row),refs(row)
  ]));
  records(parent,tr("Tasks","任务"),r.tasks,row=>list([scope(row),task(row),...actor(row),...times(row),refs(row)]));
  records(parent,tr("Delegations","委托"),r.delegations,row=>list([
    scope(row),[tr("Parent → child","父任务 → 子任务"),row.parent_task_id+" → "+row.child_task_id],
    [tr("Delegation","委托关系"),row.delegator_ref+" → "+row.delegate_ref],...times(row),refs(row)
  ]));
  records(parent,tr("Registered mappings","登记映射"),r.mappings,row=>list([
    scope(row.endpoint),[tr("Mapping","映射状态"),row.status],[tr("Task","任务"),row.current?.native_task_id],
    [tr("Proof","依据"),row.current?.proof_ref],[tr("Revision","修订"),row.current?.revision],
    [tr("Reasons","原因"),explanation(row.reasons)||"—"]
  ]),r.missing.length>0);
  records(parent,tr("Source coverage","来源覆盖"),r.coverage,row=>list([
    scope(row),[tr("Source","来源"),row.source_id+" · "+row.role],
    [tr("Visible batches","可见批次"),row.visible_batches],
    [tr("Coverage","覆盖情况"),row.complete?tr("Complete prefix","前缀完整"):tr("Incomplete","不完整")],
    [tr("Last receipt","最近接收"),row.last_received_at],[tr("Reasons","原因"),explanation(row.reasons)||"—"]
  ]),!r.complete);
  records(parent,tr("Citations","证据引用"),r.citations,row=>list([
    scope(row),[tr("Source","来源"),row.source_id+" · #"+row.sequence],
    [tr("Observation","观测"),row.observation_ref],[tr("Run","批次"),row.source_run_ref],
    [tr("Revision","修订"),row.source_revision],...times(row)
  ]));
}

function renderReview(kind,view) {
  const box=$(kind+"-result");
  box.replaceChildren();
  delete box.dataset.decision;
  if (!view?.data) {
    box.append(element("h2",tr("Review result","核对结果")));
    if (view?.error) box.append(element("p",explain(view.error),view.error==="checking"?"info":"warning"));
    else box.append(element("p",tr("Complete the form and submit a review. The service writes a personal receipt for each completed check.","填写后提交核对。服务会为每次完成的核对保存个人回执。"),"muted"));
    return;
  }
  const {result:r,review_receipt:a}=view.data;
  box.append(element("h2",tr(...decisions[r.decision])+" · "+r.decision));
  if (r.reasons.length) box.append(element("p",explanation(r.reasons)));
  if (kind==="authorize") renderAuthorization(box,r,view.request);
  else renderCorrelation(box,r);
  box.append(receipt(a));
  box.dataset.decision=r.decision;
}

function renderAudit(page, error) {
  const box=$("receipts");
  const open=new Set([...box.querySelectorAll("details[open]")].map(d=>d.dataset.id));
  const focused=document.activeElement.closest("details")?.dataset.id;
  box.replaceChildren();
  if (!page) {
    box.append(element("p",explain(error||"loading"),error?"warning":"muted"));
    return;
  }
  if (page.truncated) box.append(element("p",tr("Limited history. The read limit was reached. Older entries may be missing.","历史读取已达上限，部分较早回执可能未列出。"),"warning"));
  if (!page.entries.length) box.append(element("p",tr("No receipts in the visible window.","可见窗口内暂无回执。"),"muted"));
  for (const a of page.entries) {
    const boxRow=element("article",null,"record");
    const header=element("div",null,"between");
    const title=a.kind==="preflight"?tr("Proposal","提议"):a.kind==="admission"?tr("Admission receipt","准入回执"):tr("Root task","根任务");
    header.append(element("h3",title+" · "+a.subject_ref),badge(a.decision));
    const meta=receipt(a);
    meta.dataset.id=a.receipt_id;
    meta.open=open.has(a.receipt_id);
    boxRow.append(header,element("p",a.at+" · "+a.scopes.map(scopeName).join(" · "),"muted"),meta);
    box.append(boxRow);
    if (focused===a.receipt_id) meta.querySelector("summary").focus({preventScroll:true});
  }
}

function renderSources(report) {
  const sources=report.sources;
  const fresh=sources.filter(s=>sourceState(s)==="fresh").length;
  const needs=sources.length-fresh;
  $("metrics").replaceChildren();
  for (const [title,count,tone] of [[tr("In scope","范围内来源"),sources.length,""],[tr("Recent","近期接收"),fresh,"good"],[tr("Attention","待处理"),needs,needs?"warn":""]]) {
    const card=element("div");
    card.append(element("span",title),element("strong",count,tone));
    $("metrics").append(card);
  }
  const visible=sources.filter(s=>!$("attention").checked || sourceState(s)!=="fresh");
  const table=element("table"), head=table.createTHead().insertRow(), body=table.createTBody();
  const labels=[tr("Source","来源"),tr("Scope","范围"),tr("State","状态"),tr("Sequence","序号"),tr("Received (UTC)","接收时间（UTC）")];
  for (const label of labels) {
    const th=element("th",label);
    th.scope="col";
    head.append(th);
  }
  for (const s of visible) {
    const row=body.insertRow();
    const name=element("span",s.source_id);
    name.append(element("small",s.format));
    [name,element("span",scopeName(s.scope)),badge(sourceState(s)),element("span",s.last_sequence),
      element("span",s.last_received_at||"—")].forEach((value,i)=>{
      const cell=row.insertCell();
      cell.dataset.label=labels[i];
      cell.append(value);
    });
  }
  $("source-list").replaceChildren(visible.length?table:element("p",sources.length?tr("All visible sources have recent receipts.","可见来源均有近期接收记录。"):tr("No visible sources.","当前没有可见来源。"),"muted"));
}

function classify(status,code) {
  if (status===401) return "unauthorized";
  if (status===403) {
    if (code==="scope_or_mapping_denied") return code;
    return ["scope_denied","capability_denied"].includes(code)?"denied":"revoked";
  }
  if (status===409) return code==="request_identity_conflict"?code:"changed";
  if (status===400 && ["future_cutoff_denied","invalid_correlation_query","invalid_proposal"].includes(code)) return code;
  return status>=500?"unavailable":"retry";
}

async function exchange(session,route,body) {
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),9000);
  session.pending=controller;
  const headers={
    Accept:"application/json", Authorization:"Bearer "+session.token,
    "X-CatchClaw-Consumer":session.id, "X-CatchClaw-Consumer-Generation":session.generation
  };
  if (body) headers["Content-Type"]="application/json";
  try {
    const response=await fetch(routes[route],{
      method:body?"POST":"GET", headers, body, mode:"same-origin",credentials:"omit",
      referrerPolicy:"no-referrer",cache:"no-store",redirect:"error",signal:controller.signal
    });
    if (response.status===401) invalid("unauthorized");
    if (response.headers.get("Content-Type")?.split(";")[0]!=="application/json" || !response.body) invalid();
    const reader=response.body.getReader();
    const decoder=new TextDecoder("utf-8",{fatal:true});
    let bytes=0, text="";
    for (;;) {
      const {value,done}=await reader.read();
      if (done) break;
      bytes+=value.byteLength;
      if (bytes>9*1024*1024) {
        controller.abort();
        invalid();
      }
      text+=decoder.decode(value,{stream:true});
    }
    let data;
    try { data=decode(text+decoder.decode()); } catch { invalid(); }
    if (response.status!==200) invalid(classify(response.status,data?.code));
    return data;
  } finally {
    clearTimeout(timer);
    session.pending=null;
  }
}

function scopeList(report) {
  return new Map((report?.sources||[]).map(s=>[key(s.scope),s.scope]));
}

function createInputs() {
  for (const [name,en,cn] of fields) {
    const label=element("label");
    const caption=element("span",en);
    caption.dataset.zh=cn;
    const input=element("input");
    input.id="p-"+name;
    input.maxLength=name==="fields"?8255:name==="amount_minor"?19:name==="currency"?3:128;
    input.autocomplete="off";
    input.spellcheck=false;
    input.required=!["recipient_ref","amount_minor","currency"].includes(name);
    if (name==="amount_minor") input.inputMode="numeric";
    else if (name!=="fields") input.pattern=name==="currency"?"[A-Z]{3}":"[A-Za-z0-9_.:\\-]+";
    label.append(caption,input);
    $("proposal-fields").append(label);
  }
}

function setScopes(scopes) {
  const select=$("scope");
  const available=[...scopes.keys()];
  if (JSON.stringify([...select.options].map(o=>o.value))===JSON.stringify(available)) return;
  const previous=select.value;
  select.replaceChildren();
  for (const [value,scope] of scopes) {
    const option=element("option",scopeName(scope));
    option.value=value;
    select.append(option);
  }
  if (scopes.has(previous)) select.value=previous;
}

function reviewBody(kind,report) {
  const base={tenant_id:report.tenant_id,region:report.region};
  if (kind==="correlate") {
    return correlation(base,$("root-task").value,$("at").value.trim(),$("known-at").value.trim());
  }
  const scope=scopeList(report).get($("scope").value);
  const values=Object.fromEntries(fields.map(([name])=>[name,$("p-"+name).value]));
  return proposal({...base,scope},values);
}

function bindReviews() {
  let session=null, loginMessage="";
  let tab="sources", auto=true;
  const tabs=[...document.querySelectorAll("#views [data-view]")];
  const kinds=["authorize","correlate"];
  const text=[...document.querySelectorAll("[data-zh]")].map(node=>[node,node.textContent,node.dataset.zh]);

  function showLogin(code) {
    loginMessage=code;
    $("login-error").hidden=!code;
    $("login-error").className=code==="signed_out"?"info":"error";
    $("login-error").textContent=code?explain(code):"";
  }

  function showTab(name) {
    tab=name;
    for (const view of choices) $(view).hidden=view!==name;
    for (const btn of tabs) {
      if (btn.dataset.view===name) btn.setAttribute("aria-current","page");
      else btn.removeAttribute("aria-current");
    }
  }

  function updateControls(s) {
    for (const input of $("login").elements) input.disabled=!!s;
    $("refresh").disabled=!!s?.busy;
    for (const kind of kinds) $("run-"+kind).disabled=!!s?.busy || !s?.report;
    $("poll").setAttribute("aria-pressed",String(auto));
    $("poll").textContent=auto?tr("Auto · 5s","每 5 秒刷新"):tr("Auto · off","自动刷新已关");
    $("notice").textContent=!auto?explain("paused"):"";
    $("notice").hidden=auto;
    $("desk").setAttribute("aria-busy",String(!!s?.busy));
  }

  function disconnect(code="") {
    const old=session;
    session=null;
    if (old) {
      clearTimeout(old.timer);
      clearTimeout(old.expiry);
      old.pending?.abort();
      old.token=old.id=old.generation="";
      old.report=old.audit=null;
      old.views={};
    }
    $("login").reset();
    $("proposal").reset();
    $("query").reset();
    $("attention").checked=false;
    for (const name of ["workspace-mode","context","as-of","health","notice","source-list","metrics","scope","authorize-result","correlate-result","receipts"]) {
      $(name).replaceChildren();
      delete $(name).dataset.decision;
    }
    $("desk").hidden=$("logout").hidden=true;
    $("welcome").hidden=false;
    auto=true;
    showTab("sources");
    updateControls(null);
    showLogin(code);
    if (code) $("consumer").focus();
  }

  function displayStatus(s) {
    const report=s.report, flags=[];
    if (!report) {
      $("refund-examples").hidden=$("sample-query").hidden=true;
      for (const id of ["workspace-mode","metrics","source-list","context","as-of"]) $(id).replaceChildren();
      flags.push(explain(s.error||"unavailable"));
    } else {
      const mode=report.preflight_mode==="incremental"?tr("Incremental review","增量核对"):
        report.preflight_mode==="bounded_snapshot"?tr("Bounded review","有界快照核对"):tr("Review mode unspecified","核对模式未提供");
      const raw=report.complete?tr("Raw snapshot complete","原始快照完整"):tr("Raw snapshot truncated","原始快照已截断");
      $("workspace-mode").textContent=report.data_class==="field"?tr("Field · operator-registered evidence","现场 · 运营方登记的证据"):
        report.data_class==="synthetic"?tr("Local synthetic exercise","本机合成演练"):tr("Data class unspecified","数据类别未提供");
      $("context").textContent=report.tenant_id+" · "+report.region+" · "+tr("Snapshot ","快照 ")+report.generation+" · "+raw+" · "+mode;
      $("as-of").textContent=tr("Captured ","采集于 ")+report.captured_at;
      const example=canUseDemoExamples(report);
      $("refund-examples").hidden=!example || !scopeList(report).has(key(demoScope));
      $("sample-query").hidden=!example;
      if (!report.complete) flags.push(tr("Raw snapshot truncated. Refer to each review for its own coverage.","原始快照已截断。每次核对的实际覆盖范围请查看对应结果。"));
      if (report.sources.some(row=>row.gap)) flags.push(tr("A sequence gap was reported. Check source status.","发现来源断流，请检查来源状态。"));
      if (report.sources.some(row=>!row.active)) flags.push(tr("Some source grants are inactive.","部分来源授权已失效。"));
      if (!report.sources.length) flags.push(tr("No registered sources are visible.","当前没有可见的登记来源。"));
      renderSources(report);
    }
    $("health").hidden=!flags.length;
    $("health").textContent=flags.join(" ");
  }

  function review(s,kind,value) {
    if (kind==="authorize") clearTimeout(s.expiry);
    s.views[kind]=value;
    renderReview(kind,value);
  }

  function setReport(s,report) {
    const scopes=scopeList(report);
    const binding=JSON.stringify([report.tenant_id,report.region,[...scopes.keys()].sort()]);
    if (s.binding && s.binding!==binding) invalid("revoked");
    s.binding=binding;
    s.report=report;
    s.error="";
    setScopes(scopes);
    if (s.restoreScope && scopes.has(s.restoreScope)) $("scope").value=s.restoreScope;
    s.restoreScope="";
    for (const kind of kinds) {
      const view=s.views[kind];
      if (view?.data && view.heads!==sourceHeads(report,view.data.review_receipt.scopes)) review(s,kind,{error:"changed"});
    }
    displayStatus(s);
  }

  function schedule(s) {
    clearTimeout(s.timer);
    if (session===s && !s.busy && !document.hidden && auto && s.connected) {
      s.timer=setTimeout(()=>refresh(s),5000);
    }
  }

  function fail(s,code) {
    if (!s.connected || code==="unauthorized" || code==="revoked" || code==="denied") {
      disconnect(code);
      return;
    }
    if (s.report) s.restoreScope=$("scope").value;
    s.report=s.audit=null;
    s.error=s.auditError=code;
    setScopes(new Map());
    displayStatus(s);
    renderAudit(null,code);
    for (const kind of kinds) review(s,kind,{error:"unverified"});
  }

  async function run(s,work) {
    if (!s || s!==session || s.busy) return;
    clearTimeout(s.timer);
    s.busy=true;
    updateControls(s);
    try {
      await work();
    } catch (e) {
      if (s===session) fail(s,errorCode(e));
    } finally {
      if (s===session) {
        s.busy=false;
        updateControls(s);
        if (s.queued) {
          s.queued=false;
          void refresh(s);
        } else schedule(s);
      }
    }
  }

  function errorCode(e) {
    return Object.hasOwn(messages,e?.message)?e.message:"unavailable";
  }

  async function audit(s) {
    try {
      const page=await exchange(s,"audit");
      if (s!==session) return;
      const scopes=scopeList(s.report);
      if (page?.schema!=="catchclaw.runtime-review-receipts/v1" || typeof page.truncated!=="boolean" ||
          !Array.isArray(page.entries) || page.entries.length>100 ||
          !page.entries.every(r=>receiptValid(r,s.id) && r.scopes.every(scope=>scopes.has(key(scope))))) invalid();
      if (JSON.stringify(s.audit)!==JSON.stringify(page)) renderAudit(page);
      s.audit=page;
      s.auditError="";
    } catch (e) {
      if (s!==session) return;
      if (errorCode(e)!=="denied") throw e;
      s.audit=null;
      s.auditError="denied";
      renderAudit(null,s.auditError);
    }
  }

  async function refresh(s) {
    if (s.busy) { s.queued=true; return; }
    await run(s,async ()=>{
      const report=checkStatus(await exchange(s,"status"));
      if (session!==s) return;
      setReport(s,report);
      if (!s.connected) {
        s.connected=true;
        showLogin("");
        $("welcome").hidden=true;
        $("desk").hidden=$("logout").hidden=false;
        for (const kind of kinds) renderReview(kind,null);
        tabs[0].focus();
      }
      if (tab==="audit") await audit(s);
    });
  }


  function watchExpiry(s,data,started) {
    if (data.result.decision!=="allow") return;
    const until=Date.parse(data.result.valid_until);
    // The server owns the decision clock. Subtract the full round-trip as
    // a conservative upper bound on time elapsed since publication.
    const remaining=until-Date.parse(data.review_receipt.at)-(performance.now()-started);
    if (remaining<=0) review(s,"authorize",{error:"expired"});
    else s.expiry=setTimeout(()=>{
      if (session===s && s.views.authorize?.data===data) review(s,"authorize",{error:"expired"});
    },Math.min(remaining,2147483647));
  }

  async function submit(kind) {
    const s=session;
    if (!s?.report || s.busy) return;
    const form=kind==="authorize"?$("proposal"):$("query");
    const output=$(kind+"-result");
    await run(s,async ()=>{
      const started=performance.now();
      review(s,kind,{error:"checking"});
      const controls=[...form.elements].filter(control=>control.type!=="submit");
      for (const input of controls) input.disabled=true;
      try {
        const body=reviewBody(kind,s.report), request=decode(body);
        const before=checkStatus(await exchange(s,"status"));
        if (s!==session) return;
        setReport(s,before);
        const data=await exchange(s,kind,body);
        if (s!==session) return;
        const scopes=scopeList(s.report);
        if (!reviewValid(kind,data,s.id,request) || !data.review_receipt.scopes.every(scope=>scopes.has(key(scope)))) invalid();
        if (kind==="authorize") {
          const visible=new Set(s.report.sources.filter(source=>key(source.scope)===key(request.scope)).map(source=>source.source_id));
          if (data.result.evidence.some(e=>!visible.has(e.source_id)) || data.result.coverage?.some(c=>!visible.has(c.source_id))) invalid();
        }
        const heads=sourceHeads(s.report,data.review_receipt.scopes);
        review(s,kind,{data,request,heads});
        if (kind==="authorize") watchExpiry(s,data,started);
        s.audit=null;
        s.auditError="";
        renderAudit(null);
        s.queued=true;
      } catch (e) {
        if (s!==session) return;
        const code=errorCode(e);
        if (["unauthorized","revoked","unavailable","invalid_result"].includes(code)) throw e;
        review(s,kind,{error:code});
        if (code==="changed") s.queued=true;
      } finally {
        for (const input of controls) input.disabled=false;
      }
      if (s===session && tab===kind) output.focus();
    });
  }

  function translate() {
    const s=session;
    for (const [node,en,cn] of text) node.textContent=tr(en,cn);
    document.title=tr("Runtime desk","运行时工作台")+" · CatchClaw";
    $("views").setAttribute("aria-label",tr("Views","工作台视图"));
    $("language").textContent=tr("简体中文","English");
    $("language").lang=tr("zh-Hans","en");
    showLogin(loginMessage);
    updateControls(s);
    if (s?.connected) {
      displayStatus(s);
      for (const kind of kinds) renderReview(kind,s.views[kind]);
      renderAudit(s.audit,s.auditError);
    }
  }

  $("language").addEventListener("click",()=>{
    document.documentElement.lang=zh()?"en":"zh-Hans";
    translate();
  });
  $("login").addEventListener("submit",event=>{
    event.preventDefault();
    if (session) return;
    const id=$("consumer").value, generation=$("generation").value, token=$("token").value;
    $("login").reset();
    if (!reference.test(id) || !/^[1-9][0-9]{0,19}$/.test(generation) ||
        BigInt(generation)>18446744073709551615n || !/^[!-~]{32,256}$/.test(token)) {
      showLogin("consumer_invalid");
      return;
    }
    session={id,generation,token,connected:false,views:{}};
    showLogin("checking");
    $("logout").hidden=false;
    void refresh(session);
  });
  $("logout").addEventListener("click",()=>disconnect("signed_out"));
  for (const button of tabs) button.addEventListener("click",()=>{
    showTab(button.dataset.view);
    if (tab==="audit" && session) {
      if (!session.audit) renderAudit(null,session.auditError);
      void refresh(session);
    }
  });
  $("poll").addEventListener("click",()=>{
    auto=!auto;
    updateControls(session);
    if (auto) void refresh(session);
    else clearTimeout(session.timer);
  });
  $("refresh").addEventListener("click",()=>void refresh(session));
  $("attention").addEventListener("change",()=>{if (session?.report) renderSources(session.report);});
  for (const kind of kinds) {
    const form=kind==="authorize"?$("proposal"):$("query");
    form.addEventListener("submit",event=>{
      event.preventDefault();
      void submit(kind);
    });
    form.addEventListener("input",()=>{if (session?.views[kind]) review(session,kind,null);});
  }
  for (const over of [false,true]) $(over?"sample-deny":"sample-allow").addEventListener("click",()=>{
    if (!canUseDemoExamples(session?.report) || !scopeList(session.report).has(key(demoScope))) return;
    $("scope").value=key(demoScope);
    for (const [name,value] of Object.entries(sample(over))) $("p-"+name).value=value;
    review(session,"authorize",null);
    $("p-request_id").focus();
  });
  $("sample-query").addEventListener("click",()=>{
    if (!canUseDemoExamples(session?.report)) return;
    $("query").reset();
    $("root-task").value="enterprise-order-9";
    review(session,"correlate",null);
    $("root-task").focus();
  });
  document.addEventListener("visibilitychange",()=>{
    if (!session) return;
    if (document.hidden) clearTimeout(session.timer);
    else if (session.connected) void refresh(session);
  });
  window.addEventListener("pagehide",()=>disconnect());
  disconnect();
  translate();
}

if (typeof document!=="undefined") {
  createInputs();
  bindReviews();
}
