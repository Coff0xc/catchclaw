// A fixed, local API surface. Credentials never leave the active session.
const routes = Object.freeze({
  status:"/v1/runtime/status", audit:"/v1/runtime/audit",
  authorize:"/v1/runtime/authorize", correlate:"/v1/runtime/correlate", assets:"/v1/runtime/assets", relations:"/v1/runtime/relations", assetHistory:"/v1/runtime/assets/history"
});
const reference = {test: v => typeof v==="string" && /^[A-Za-z0-9_.:-]{1,128}$/.test(v)};
const digits = {test: v => typeof v==="number" ? Number.isSafeInteger(v) && v>=0 :
  typeof v==="string" && /^(?:0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v)<=18446744073709551615n};
const digest = /^sha256:[a-f0-9]{64}$/;
const choices = ["sources","assets","authorize","correlate","audit"];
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

// Local time is a display hint. Preserve the exact evidence string separately.
export function localTimeFormatter(locale,timeZone) {
  try {
    return new Intl.DateTimeFormat(locale,{timeZone,year:"numeric",month:"2-digit",day:"2-digit",
      hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23",timeZoneName:"longOffset"});
  } catch {
    return null;
  }
}

export function formattedLocalTime(value,formatter) {
  if (!formatter || !validDate(value)) return null;
  return formatter.format(new Date(value))+" · "+formatter.resolvedOptions().timeZone;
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

function utcKey(s) {
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(s) || !validDate(s) ||
      new Date(s).toISOString().slice(0,19)!==s.slice(0,19)) return "";
  return s.slice(0,19)+(s.includes(".")?s.slice(20,-1):"").padEnd(9,"0");
}

function validateCutoffs(at, known) {
  const effective=utcKey(at), knowledge=utcKey(known);
  if ((at && !effective) || (known && !knowledge) || (known && at && knowledge<effective)) invalid("cutoff_invalid");
}

export function correlation(base, root, at, known) {
  if (!reference.test(root)) invalid("invalid_correlation_query");
  validateCutoffs(at,known);
  return JSON.stringify({...base,root_task_id:root,at:at||undefined,known_at:known||undefined});
}

export function assetQuery(base,scope,at,known,cursor) {
  if (!scoped(scope) || !reference.test(base.tenant_id) || !reference.test(base.region)) invalid("invalid_asset_query");
  validateCutoffs(at,known);
  if (known && !at) invalid("cutoff_invalid");
  const pagination=cursor?{
    after_id:cursor.after_id,generation:String(cursor.generation),config_revision:String(cursor.config_revision)
  }:{};
  if (cursor && (!digest.test(cursor.after_id) || !digits.test(cursor.generation) || !digits.test(cursor.config_revision) ||
      String(cursor.generation)==="0" || String(cursor.config_revision)==="0" || !at || !known)) invalid("invalid_asset_query");
  return {...base,scope,limit:50,at:at||undefined,known_at:known||undefined,...pagination};
}

const assetClasses=["ai","supporting","non_ai","unknown","conflicting"];
const assetChecks=["classification_unresolved","classification_conflict","ownership_unresolved","version_unknown","lifecycle_unknown"];
const assetText=value=>typeof value==="string" && value.length>0 && value.length<=65536;
const optionalAssetText=value=>value===undefined || value==="" || assetText(value);
const historyCursor=/^v1\.[a-f0-9]{206}\.[a-f0-9]{64}$/;

function validAssetRow(asset,page,source) {
  return !!source?.active && !source.gap && asset.tenant_id===page.tenant_id && asset.region===page.region &&
    scoped(asset.scope) && key(asset.scope)===key(page.scope) &&
    digest.test(asset.asset_id) && assetText(asset.native_id) && reference.test(asset.kind) &&
    assetClasses.includes(asset.classification) && assetClasses.includes(asset.reported_classification) &&
    optionalAssetText(asset.owner_ref) && optionalAssetText(asset.version) &&
    ["active","reported","departed","unknown"].includes(asset.owner_status) && ["active","retired","unknown"].includes(asset.lifecycle) &&
    reference.test(asset.reason) && asset.trust==="reported" && digest.test(asset.observation_id) && digest.test(asset.source_run_id) &&
    validDate(asset.observed_at) && validDate(asset.received_at) && typeof asset.revision==="string" && asset.revision.length<=256;
}

export function checkAssetPage(page,report,request) {
  if (page?.schema!=="catchclaw.runtime-asset-page/v1" || page.tenant_id!==report.tenant_id || page.region!==report.region ||
      page.data_class!==report.data_class || !scoped(page.scope) || key(page.scope)!==key(request.scope) ||
      !digits.test(page.generation) || !digits.test(page.config_revision) || String(page.config_revision)!==String(report.config_revision) ||
      (request.generation!==undefined && (String(page.generation)!==String(request.generation) ||
        page.at!==request.at || page.known_at!==request.known_at)) ||
      ![page.captured_at,page.at,page.known_at].every(validDate) || Date.parse(page.at)>Date.parse(page.known_at) || Date.parse(page.known_at)>Date.parse(page.captured_at) ||
      ![page.complete,page.index_ready,page.query_budget_exceeded,page.coverage_fresh].every(v=>typeof v==="boolean") ||
      !digits.test(page.pending_batches) || !Number.isInteger(page.max_source_age_seconds) || page.max_source_age_seconds<1 ||
      page.review_version!=="catchclaw.asset-evidence-review/v1" || !digest.test(page.result_digest) || !digest.test(page.classification_rule_digest) || !digest.test(page.review_rule_digest) ||
      !Array.isArray(page.assets) || page.assets.length>request.limit || !Array.isArray(page.sources) || page.sources.length>128 ||
      !Array.isArray(page.review_items) || page.review_items.length>page.assets.length*4 ||
      (page.next_after!==undefined && page.next_after!=="" && !digest.test(page.next_after))) invalid();
  const knownSources=new Set(report.sources.filter(source=>key(source.scope)===key(request.scope)).map(source=>source.source_id));
  const sources=new Map();
  for (const source of page.sources) {
    if (!knownSources.has(source.source_id) || sources.has(source.source_id) ||
        ![source.active,source.gap,source.known_coverage].every(v=>typeof v==="boolean") || !digits.test(source.last_sequence) || !digits.test(source.indexed_through) ||
        BigInt(source.indexed_through)>BigInt(source.last_sequence) || (source.last_received_at && !validDate(source.last_received_at))) invalid();
    sources.set(source.source_id,source);
  }
  const assets=new Map();
  for (const asset of page.assets) {
    const source=sources.get(asset.source_id);
    if (!validAssetRow(asset,page,source) || assets.has(asset.asset_id)) invalid();
    assets.set(asset.asset_id,asset);
  }
  const seen=new Set();
  for (const item of page.review_items) {
    if (!digest.test(item.finding_id) || seen.has(item.finding_id) || !assets.has(item.asset_id) ||
        assets.get(item.asset_id).observation_id!==item.observation_id || !assetChecks.includes(item.code) ||
        !["review_required","needs_evidence"].includes(item.state)) invalid();
    seen.add(item.finding_id);
  }
  return page;
}

export function assetHistoryQuery(page,asset,before) {
  const base=relationQuery(page);
  if (!digest.test(asset?.asset_id) || !reference.test(asset.source_id) || !assetText(asset.native_id) ||
      !page.assets.some(row=>row.asset_id===asset.asset_id && row.source_id===asset.source_id && row.native_id===asset.native_id) ||
      (before && !historyCursor.test(before))) invalid("invalid_asset_query");
  return {...base,source_id:asset.source_id,asset_id:asset.asset_id,limit:10,before:before||undefined};
}

export function checkAssetHistory(page,report,request,asset) {
  const source=page?.source;
  if (page?.schema!=="catchclaw.runtime-asset-history/v1" || page.tenant_id!==report.tenant_id || page.region!==report.region ||
      page.data_class!==report.data_class || !scoped(page.scope) || key(page.scope)!==key(request.scope) ||
      page.asset_id!==asset.asset_id || page.asset_id!==request.asset_id || source?.source_id!==request.source_id ||
      !report.sources.some(row=>row.source_id===source.source_id && key(row.scope)===key(request.scope)) ||
      !digits.test(page.generation) || !digits.test(page.config_revision) || String(page.generation)!==String(request.generation) ||
      String(page.config_revision)!==String(request.config_revision) || String(page.config_revision)!==String(report.config_revision) ||
      page.at!==request.at || page.known_at!==request.known_at || ![page.captured_at,page.at,page.known_at].every(validDate) ||
      Date.parse(page.at)>Date.parse(page.known_at) || Date.parse(page.known_at)>Date.parse(page.captured_at) ||
      ![page.complete,page.index_ready,page.query_budget_exceeded,page.coverage_fresh,source.active,source.gap,source.known_coverage].every(v=>typeof v==="boolean") ||
      !digits.test(page.pending_batches) || !digits.test(source.last_sequence) || !digits.test(source.indexed_through) ||
      BigInt(source.indexed_through)>BigInt(source.last_sequence) || (source.last_received_at && !validDate(source.last_received_at)) ||
      !Number.isInteger(page.max_source_age_seconds) || page.max_source_age_seconds<1 || !digest.test(page.result_digest) ||
      !digest.test(page.classification_rule_digest) || !Array.isArray(page.versions) || page.versions.length>request.limit ||
      (page.next_before && (!historyCursor.test(page.next_before) || !page.versions.length)) ||
      (page.versions.length ? page.native_id!==asset.native_id : !!page.native_id) ||
      (page.versions.length && (!page.index_ready || page.query_budget_exceeded || !source.known_coverage ||
        String(source.indexed_through)!==String(source.last_sequence)))) invalid();
  const effective=utcKey(page.at), knowledge=utcKey(page.known_at), captured=utcKey(page.captured_at);
  if (!effective || !knowledge || !captured || effective>knowledge || knowledge>captured) invalid();
  const observations=new Set();
  let previous=null;
  for (const row of page.versions) {
    const observed=utcKey(row.observed_at), received=utcKey(row.received_at);
    if (!validAssetRow(row,page,source) || row.asset_id!==asset.asset_id || row.source_id!==source.source_id ||
        row.native_id!==asset.native_id || observations.has(row.observation_id) ||
        !observed || !received || observed>effective || received>knowledge || observed>received ||
        typeof row.receipt_sequence!=="string" || !digits.test(row.receipt_sequence) || BigInt(row.receipt_sequence)===0n ||
        BigInt(row.receipt_sequence)>BigInt(source.last_sequence) ||
        typeof row.receipt_generation!=="string" || !digits.test(row.receipt_generation) || BigInt(row.receipt_generation)===0n ||
        BigInt(row.receipt_generation)>BigInt(page.generation)) invalid();
    const order=[observed,received,BigInt(row.receipt_generation),row.observation_id];
    if (previous) {
      const firstDifference=order.findIndex((part,i)=>part!==previous[i]);
      if (firstDifference<0 || order[firstDifference]>previous[firstDifference]) invalid();
    }
    previous=order;
    observations.add(row.observation_id);
  }
  return page;
}

const relationKinds=["uses_model","uses_mcp","hosted_on"];
const relationReasons=["mapping_not_effective","mapping_revoked","mapping_expired","endpoint_unavailable","endpoint_stale",
  "endpoint_index_pending","endpoint_classification_conflict","endpoint_lifecycle_unresolved","endpoint_kind_mismatch"];

export function relationQuery(page) {
  if (!scoped(page.scope) || !reference.test(page.tenant_id) || !reference.test(page.region) ||
      !digits.test(page.generation) || !digits.test(page.config_revision) || String(page.generation)==="0" || String(page.config_revision)==="0") invalid("invalid_asset_query");
  validateCutoffs(page.at,page.known_at);
  if (!page.at || !page.known_at) invalid("invalid_asset_query");
  return {tenant_id:page.tenant_id,region:page.region,scope:page.scope,at:page.at,known_at:page.known_at,
    generation:String(page.generation),config_revision:String(page.config_revision)};
}

export function checkRelationPage(page,report,request) {
  if (page?.schema!=="catchclaw.runtime-asset-relations/v1" || page.tenant_id!==report.tenant_id || page.region!==report.region ||
      page.data_class!==report.data_class || !scoped(page.scope) || key(page.scope)!==key(request.scope) ||
      !digits.test(page.generation) || !digits.test(page.config_revision) || String(page.generation)!==String(request.generation) ||
      String(page.config_revision)!==String(report.config_revision) || String(page.config_revision)!==String(request.config_revision) ||
      page.at!==request.at || page.known_at!==request.known_at || ![page.at,page.known_at,page.captured_at].every(validDate) ||
      Date.parse(page.at)>Date.parse(page.known_at) || Date.parse(page.known_at)>Date.parse(page.captured_at) ||
      typeof page.complete!=="boolean" || !digest.test(page.result_digest) || !Array.isArray(page.relations) || page.relations.length>256) invalid();
  const sources=new Map(report.sources.map(source=>[source.source_id,source]));
  const witness=asset=>{
    const source=sources.get(asset?.source_id);
    return source?.active && !source.gap && scoped(asset.scope) && key(asset.scope)===key(source.scope) && reference.test(asset.native_id) &&
      reference.test(asset.kind) && digest.test(asset.asset_id) && digest.test(asset.observation_id) && digest.test(asset.source_run_id) &&
      validDate(asset.observed_at) && validDate(asset.received_at) && Date.parse(asset.observed_at)<=Date.parse(page.at) &&
      Date.parse(asset.observed_at)<=Date.parse(asset.received_at) && Date.parse(asset.received_at)<=Date.parse(page.known_at);
  };
  const seen=new Set();
  for (const row of page.relations) {
    if (!reference.test(row?.relation_id) || seen.has(row.relation_id) || !digits.test(row.revision) || String(row.revision)==="0" || !relationKinds.includes(row.kind)) invalid();
    seen.add(row.relation_id);
    if (row.state==="pending") {
      if (!relationReasons.includes(row.reason) || row.from!==undefined || row.to!==undefined || row.proof_ref!==undefined) invalid();
      continue;
    }
    if (row.state!=="linked" || row.reason!=="operator_mapping_matched" || !reference.test(row.proof_ref) || !witness(row.from) || !witness(row.to) ||
        row.from.source_id===row.to.source_id || (key(row.from.scope)!==key(request.scope) && key(row.to.scope)!==key(request.scope))) invalid();
  }
  if (page.complete!==page.relations.every(row=>row.state==="linked")) invalid();
  return page;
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
    typeof report.complete!=="boolean" || !Array.isArray(report.sources) || report.sources.length>128 ||
    (report.config_revision!==undefined && !digits.test(report.config_revision)) ||
    (report.capabilities!==undefined && (!Array.isArray(report.capabilities) || report.capabilities.length>7 ||
      new Set(report.capabilities).size!==report.capabilities.length ||
      report.capabilities.some(c=>!["status","preflight","correlate","audit","admission","operations","assets"].includes(c))))) invalid();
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

function canViewAssets(report) { return !!report?.capabilities?.includes("assets") && digits.test(report.config_revision); }

// A fixed historical observation can remain valid while the source receipt
// crosses the current freshness boundary without a new receiver generation.
// Recheck current source authority and heads separately from freshness.
export function assetViewState(page,report) {
  if (!canViewAssets(report) || page.tenant_id!==report.tenant_id || page.region!==report.region || page.data_class!==report.data_class ||
      String(page.generation)!==String(report.generation) || String(page.config_revision)!==String(report.config_revision)) return "changed";
  const current=new Map(report.sources.filter(source=>key(source.scope)===key(page.scope)).map(source=>[source.source_id,source]));
  for (const source of page.sources) {
    const state=current.get(source.source_id);
    // An inactive inventory source hides its head; status may retain that
    // metadata. Only compare the head of an active source.
    if (!state || source.active!==state.active || (source.active && (source.gap!==state.gap ||
        String(source.last_sequence)!==String(state.last_sequence) || source.last_received_at!==state.last_received_at))) return "changed";
  }
  return page.coverage_fresh && page.sources.length && page.sources.every(source=>current.get(source.source_id).fresh)?"fresh":"stale";
}

function currentAssetFreshness(page,report) {
  // An asset query can finish after the last status request. Use its own
  // capture-time freshness until a newer status has actually been accepted.
  return page.coverage_fresh && (!report || utcKey(report.captured_at)<utcKey(page.captured_at) || assetViewState(page,report)==="fresh");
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
    (!Object.hasOwn(r,"index_progress") || (r.index_progress &&
      ["applied_batches","pending_batches","checkpointed_batches"].every(k=>digits.test(r.index_progress[k])) &&
      typeof r.index_progress.index_ready==="boolean" && typeof r.index_progress.query_budget_exceeded==="boolean" &&
      r.index_progress.index_ready===(BigInt(r.index_progress.pending_batches)===0n) &&
      (!r.complete || (r.index_progress.index_ready && !r.index_progress.query_budget_exceeded)))) &&
    ["platforms","tasks","delegations","calls","successful_calls","outcomes","business_effects","unresolved"].every(k=>digits.test(r.counts[k])) &&
    (!Object.hasOwn(r,"pending_outcomes") || (Array.isArray(r.pending_outcomes) && (!r.complete || !r.pending_outcomes.length) &&
      r.pending_outcomes.every(row=>row?.status==="pending" && scoped(row.scope) && a.scopes.some(s=>key(s)===key(row.scope)) &&
        validDate(row.at) && validDate(row.known_at) && [row.task_id,row.attempt_id,row.transaction_id].every(assetText) &&
        Array.isArray(row.evidence_refs) && row.evidence_refs.length>0 && row.evidence_refs.every(ref=>digest.test(ref))))) &&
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
  invalid_asset_query:["Check the asset scope, time window and page selection.","请核对资产范围、时间窗和分页选择。"],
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
const timeFormatters = new Map();
let evidenceTimeZone;

function element(tag, text, className) {
  const e=document.createElement(tag);
  if (text!=null) e.textContent=String(text);
  if (className) e.className=className;
  return e;
}

function evidenceTime(value) {
  if (!validDate(value)) return element("span",value||"—");
  const wrapper=element("span"), original=element("time",value);
  original.dateTime=value;
  wrapper.append(original);
  const locale=tr("en","zh-Hans");
  if (!timeFormatters.has(locale)) {
    const formatter=localTimeFormatter(locale,evidenceTimeZone);
    if (formatter) evidenceTimeZone=formatter.resolvedOptions().timeZone;
    timeFormatters.set(locale,formatter);
  }
  const local=formattedLocalTime(value,timeFormatters.get(locale));
  if (local) wrapper.append(element("span"," ("+tr("Local time ","本地时间 ")+local+")","local-time"));
  return wrapper;
}

function timeLine(label,value) {
  const line=element("p",label);
  line.append(evidenceTime(value));
  return line;
}

function list(rows) {
  const dl=element("dl");
  for (const [label,value] of rows) {
    const detail=element("dd");
    if (value instanceof Node) detail.append(value);
    else detail.textContent=String(value??"—");
    dl.append(element("dt",label),detail);
  }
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
    [tr("Reviewed","签发时间"),evidenceTime(entry.at)],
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
    [tr("Review time","核对时间"),evidenceTime(r.evaluated_at)],
    [tr("Prior transactions","已发生交易数"),r.usage_known?r.transactions:unknown]
  ];
  if (request.amount_minor!=null) {
    const unit=request.currency==="CNY"?"":tr(" (minor units)","（最小单位）");
    rows.push([tr("Proposed","提议金额")+unit,amount(request.amount_minor,request.currency)],
      [tr("Prior spend","既有金额")+unit,r.usage_known?amount(r.used_minor,request.currency)??unknown:unknown]);
  }
  if (r.valid_until) rows.push([tr("Valid before","有效至（不含）"),evidenceTime(r.valid_until)]);
  parent.append(list(rows),element("p",r.decision==="allow" ?
    tr("Only this proposal was checked. Nothing was executed or reserved. Check again if evidence changes.","仅核对本提议。未执行操作或预留资金，证据变化后请重新核对。") :
    tr("Stop here. Resolve the decision before proceeding.","停止操作，先处理核对结果。"),r.decision==="allow"?"info":"warning"));
  if (r.coverage?.length) {
    parent.append(element("p",tr("Coverage follows committed receipt sequences. It does not establish producer completeness.","增量覆盖依据已提交的连续收据，无法据此确认上游已完整报送。"),"muted"));
    records(parent,tr("Incremental coverage","增量覆盖"),r.coverage,c=>list([
      [tr("Source","来源"),c.source_id],
      [tr("Receipts through","收据覆盖至序号"),c.through_sequence],
      [tr("Selected sequence","业务窗口所选序号"),c.current_sequence],
      [tr("Last receipt","最近接收"),evidenceTime(c.last_received_at)],
      [tr("Receipt prefix digest","连续收据摘要"),c.prefix_digest]
    ]));
  }
  const proof=element("details");
  proof.append(element("summary",tr("Proposal digest","提议摘要")),element("p",r.request_digest));
  parent.append(proof);
  records(parent,tr("Receiver evidence","接收证据"),r.evidence,e=>list([
    [tr("Source","来源"),e.source_id+" · #"+e.sequence],[tr("Run","来源批次"),e.source_run_id],
    [tr("Collection cutoff","来源截止"),evidenceTime(e.ended_at)],[tr("Received","接收时间"),evidenceTime(e.received_at)],
    [tr("Input digest","输入摘要"),e.input_digest]
  ]));
}

function renderCorrelation(parent,r) {
  const c=r.counts;
  parent.append(list([
    [tr("Root task","根任务"),r.root_task_id],
    [tr("Effective cutoff","业务截止"),evidenceTime(r.at)],[tr("Knowledge cutoff","获知截止"),evidenceTime(r.known_at)],
    [tr("Linked platforms / required","关联平台 / 应核平台"),c.platforms+" / "+r.mappings.length],
    [tr("Tasks / delegations","任务 / 委托"),c.tasks+" / "+c.delegations],
    [tr("Successful calls / calls","成功调用 / 总调用"),c.successful_calls+" / "+c.calls],
    [tr("Outcome records","结果记录"),c.outcomes],[tr("Business effects","业务影响数"),c.business_effects],
    [tr("Unresolved","待查明"),c.unresolved]
  ]),element("p",r.complete?
    tr("Reported links do not establish authorization, loss or eligibility for closure.","已关联报告中的事实，仍需单独判断授权、损失和关单条件。"):
    tr("The chain is incomplete. Counts only describe visible evidence. Missing evidence is not a zero outcome.","关联链尚不完整。计数仅描述可见证据，缺证时无法推断没有业务影响。"),
    r.complete?"info":"warning"));
  if (r.index_progress) {
    const index=r.index_progress;
    parent.append(list([
      [tr("Indexed receipt batches","已索引收据批次"),index.checkpointed_batches],
      [tr("Pending receipt batches","待索引收据批次"),index.pending_batches],
      [tr("Applied in this review","本轮已处理批次"),index.applied_batches]
    ]));
    if (!index.index_ready) parent.append(element("p",tr("History is catching up. Submit the review again to continue from the saved position.","历史索引追赶中。再次提交核对，从已保存位置继续。"),"warning"));
    if (index.query_budget_exceeded) parent.append(element("p",tr("The review reached its bounded history budget. Narrow the time window to inspect evidence.","核对已达到有界历史预算。缩短时间窗口以查看证据。"),"warning"));
  }
  const scope=row=>[tr("Scope","范围"),scopeName(row.scope)];
  const times=row=>[[tr("Effective","发生时间"),evidenceTime(row.at)],[tr("Known","获知时间"),evidenceTime(row.known_at)]];
  const task=row=>[tr("Task","任务"),row.task_id];
  const actor=row=>[[tr("Actor","执行主体"),row.actor_ref],[tr("Deployment","部署"),row.deployment_id]];
  const attempt=row=>[tr("Attempt","调用尝试"),row.attempt_id];
  const refs=row=>[tr("Evidence references","证据引用"),row.evidence_refs?.join(" · ")];
  records(parent,tr("Business outcomes","业务结果"),r.outcomes,row=>list([
    scope(row),task(row),attempt(row),[tr("Transaction","交易"),row.transaction_id],
    [tr("Outcome","结果"),row.status],[tr("Reversal of","冲正原交易"),row.reversal_of],...times(row),refs(row)
  ]),true);
  records(parent,tr("Pending business receipts","待定业务回执"),r.pending_outcomes||[],row=>list([
    scope(row),task(row),attempt(row),[tr("Transaction","交易"),row.transaction_id],
    [tr("Receipt status","回执状态"),tr("Pending","待定")],...times(row),refs(row)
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
    [tr("Last receipt","最近接收"),evidenceTime(row.last_received_at)],[tr("Reasons","原因"),explanation(row.reasons)||"—"]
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
    const summary=element("p",null,"muted");
    summary.append(evidenceTime(a.at)," · "+a.scopes.map(scopeName).join(" · "));
    boxRow.append(header,summary,meta);
    box.append(boxRow);
    if (focused===a.receipt_id) meta.querySelector("summary").focus({preventScroll:true});
  }
}

// Keep the table structure in the accessibility tree when the narrow layout
// changes the CSS display of rows and cells. Label the tables by their headings.
function evidenceTable(heading, labels) {
  const table=element("table");
  table.setAttribute("role","table");
  table.setAttribute("aria-labelledby",heading);
  const thead=table.createTHead(), body=table.createTBody(), head=thead.insertRow();
  thead.setAttribute("role","rowgroup");
  body.setAttribute("role","rowgroup");
  head.setAttribute("role","row");
  for (const label of labels) {
    const th=element("th",label);
    th.scope="col";
    th.setAttribute("role","columnheader");
    head.append(th);
  }
  return {table,body};
}

function evidenceCell(row,label,content) {
  row.setAttribute("role","row");
  const cell=row.insertCell();
  cell.setAttribute("role","cell");
  const mobileLabel=element("span",label,"cell-label");
  mobileLabel.setAttribute("aria-hidden","true");
  cell.append(mobileLabel,content);
}

function renderSources(report) {
  const sources=report.sources;
  const fresh=sources.filter(s=>sourceState(s)==="fresh").length;
  const needs=sources.length-fresh;
  const overview=$("source-overview"), meter=$("source-coverage");
  const changed=!overview.hidden && (meter.max!==Math.max(1,sources.length) || meter.value!==fresh);
  meter.max=Math.max(1,sources.length);
  meter.value=fresh;
  meter.hidden=!sources.length;
  $("source-coverage-label").textContent=sources.length?fresh+" / "+sources.length+" "+tr("recent receipts","近期已接收"):tr("No visible sources","当前没有可见来源");
  overview.hidden=false;
  if (changed && !matchMedia("(prefers-reduced-motion: reduce)").matches) overview.dataset.feedback=needs?"warning":"success";
  const metrics=$("metrics");
  const readings=[[tr("Registered","范围内来源"),sources.length,""],[tr("Recent","近期接收"),fresh,"good"],[tr("Needs attention","待处理"),needs,needs?"warn":""]];
  if (!metrics.childElementCount) {
    for (const [title,count,tone] of readings) {
      const metric=element("div");
      metric.append(element("span",title),element("strong",count,tone));
      metrics.append(metric);
    }
  } else {
    readings.forEach(([title,count,tone],i)=>{
      const [label,value]=metrics.children[i].children;
      label.textContent=title;
      value.textContent=count;
      value.className=tone;
    });
  }
  const visible=sources.filter(s=>!$("attention").checked || sourceState(s)!=="fresh");
  $("source-count").textContent=visible.length+" / "+sources.length+" "+tr("visible","可见");
  const labels=[tr("Source","来源"),tr("Scope","范围"),tr("State","状态"),tr("Sequence","序号"),tr("Received (UTC)","接收时间（UTC）")];
  const {table,body}=evidenceTable("source-heading",labels);
  for (const s of visible) {
    const row=body.insertRow();
    const name=element("span",s.source_id,"source-label");
    name.append(element("small",s.format));
    [name,element("span",scopeName(s.scope),"scope-value"),badge(sourceState(s)),element("span",s.last_sequence,"sequence-value"),
      evidenceTime(s.last_received_at)].forEach((value,i)=>evidenceCell(row,labels[i],value));
  }
  $("source-list").replaceChildren(visible.length?table:element("p",sources.length?tr("All visible sources have recent receipts.","可见来源均有近期接收记录。"):tr("No visible sources.","当前没有可见来源。"),"muted"));
}

function clearSourceOverview() {
  $("source-overview").hidden=true;
  delete $("source-overview").dataset.feedback;
  $("source-coverage").max=1;
  $("source-coverage").value=0;
  $("source-coverage-label").textContent="";
  $("source-count").textContent="";
  delete $("source-list").dataset.filterTransition;
}

const assetClassLabels={
  ai:["AI asset","AI 资产"],supporting:["AI supporting asset","AI 支撑资产"],non_ai:["Non-AI asset","普通资产"],
  unknown:["Type unknown","类型未知"],conflicting:["Classification conflict","分类冲突"]
};
const assetCheckLabels={
  classification_unresolved:["Confirm asset type","补充资产类型依据"],classification_conflict:["Resolve classification conflict","核对类型冲突"],
  ownership_unresolved:["Confirm accountable owner","核实责任归属"],version_unknown:["Confirm running version","补充运行版本"],lifecycle_unknown:["Confirm lifecycle","核实生命周期"]
};

function renderAssetNotice(page,report) {
  const fresh=currentAssetFreshness(page,report), notice=$("asset-notice"), messages=[];
  if (!page.index_ready) messages.push(tr("Index is catching up. Pending source batches: ","索引正在补齐，待处理来源批次：")+page.pending_batches);
  if (page.query_budget_exceeded) messages.push(tr("The historical read budget was reached. Shorten the requested window and retry.","历史读取达到预算，请缩短查询窗口后重试。"));
  if (!page.complete) messages.push(tr("Source coverage is incomplete or unknown.","来源覆盖不完整或未知。"));
  if (page.complete && !fresh) messages.push(tr("Some source observations are stale or missing.","部分来源观测已过时或缺失。"));
  if (fresh) messages.push(tr("Registered-source coverage is recent. These are reported facts, subject to independent confirmation.","已登记来源的覆盖近期有效；这些为来源报告事实，仍需独立确认。"));
  const message=messages.join(" ");
  if (notice.textContent!==message) notice.textContent=message;
  notice.className=fresh?"info":"warning";
}

// A history result belongs to its rendered, validated asset disclosure.
// Detached outputs and their results can be collected on page replacement.
const assetHistoryViews=new WeakMap();

function assetDisclosures() {
  const disclosures=new Map();
  for (const button of $("asset-list").querySelectorAll("button[data-asset-history]:not([data-before])")) {
    const detail=button.closest("details"), output=detail.querySelector("[data-asset-history-output]");
    disclosures.set(button.dataset.assetHistory,{open:detail.open,historyDisabled:button.disabled,
      history:assetHistoryViews.get(output),receipts:[...output.querySelectorAll("details")].map(ref=>ref.open),
      olderDisabled:output.querySelector("button[data-before]")?.disabled});
  }
  return disclosures;
}

function renderAssets(page,error,historyLength,report,disclosures) {
  const summary=$("asset-summary"), notice=$("asset-notice"), coverage=$("asset-coverage"), list=$("asset-list");
  if ([coverage,list,$("asset-pagination")].some(container=>container.contains(document.activeElement))) $("asset-heading").focus();
  summary.textContent="";
  coverage.replaceChildren();
  list.replaceChildren();
  $("asset-pagination").hidden=true;
  if (!page) {
    renderAssetRelations(null,"");
    notice.textContent=error?explain(error):tr("Choose an authorized scope to read the current asset directory.","选择获准范围以查看当前资产目录。");
    notice.className=error?"warning":"muted";
    return;
  }
  const reports=page.assets.length;
  summary.textContent=tr("Snapshot ","快照 ")+page.generation+" · "+tr("Visible rows ","本页条目 ")+reports;
  renderAssetNotice(page,report);
  const sources=element("details"), header=element("summary",tr("Source coverage and retrieval clocks","来源覆盖与查询时钟"));
  sources.append(header,timeLine(tr("Effective ","业务截止 "),page.at),timeLine(tr("Known ","获知截止 "),page.known_at),timeLine(tr("Captured ","采集 "),page.captured_at));
  for (const source of page.sources) {
    const label=source.gap?tr("Gap","断流"):!source.active?tr("Inactive","失效"):String(source.last_sequence)==="0"?tr("Waiting","等待首批"):!source.known_coverage?tr("Coverage unknown","覆盖未知"):tr("Registered receipt","登记回执");
    const p=element("p",source.source_id+" · "+label+" · "+tr("Indexed ","已索引 ")+source.indexed_through+" / "+source.last_sequence);
    if (String(source.last_sequence)!=="0") {
      const received=element("small"," · ");
      received.append(evidenceTime(source.last_received_at));
      p.append(received);
    }
    sources.append(p);
  }
  if (!page.sources.length) sources.append(element("p",tr("No compatible registered asset source in this scope.","此范围内尚无兼容的登记资产来源。")));
  sources.append(element("p",tr("Result digest ","结果摘要 ")+page.result_digest,"muted"));
  sources.append(element("p",tr("Classification rule ","分类规则 ")+page.classification_rule_digest,"muted"));
  coverage.append(sources);
  if (!reports) {
    list.append(element("p",page.index_ready&&!page.query_budget_exceeded?tr("No assets in the visible result. Check source coverage.","当前结果中未包含资产，请核对来源覆盖。"):tr("Wait for the index or adjust the time window.","请等待索引补齐或调整时间窗。"),"muted"));
  } else {
    const labels=[tr("Asset and source","资产及来源"),tr("Type","分类"),tr("Owner and version","责任人与版本"),tr("Lifecycle","生命周期"),tr("Review needs","证据待核")];
    const {table,body}=evidenceTable("asset-heading",labels);
    for (const asset of page.assets) {
      const row=body.insertRow(), identity=element("div");
      identity.append(element("strong",asset.native_id),element("p",asset.source_id,"muted"));
      const detail=element("details");
      const disclosure=element("summary",tr("Evidence references","证据引用"));
      disclosure.setAttribute("aria-label",disclosure.textContent+" · "+asset.native_id+" · "+asset.source_id);
      detail.append(disclosure);
      for (const [label,value] of [[tr("Asset ID","资产 ID"),asset.asset_id],[tr("Observation","观测"),asset.observation_id],
        [tr("Source run","来源批次"),asset.source_run_id]]) detail.append(element("p",label+" · "+value));
      detail.append(timeLine(tr("Observed · ","观测时间 · "),asset.observed_at),timeLine(tr("Received · ","接收时间 · "),asset.received_at));
      for (const [label,value] of [[tr("Source revision","来源版本"),asset.revision],[tr("Classification reason","分类依据"),asset.reason]]) detail.append(element("p",label+" · "+value));
      const history=element("button",tr("Version history","版本历史"));
      history.type="button";
      history.dataset.assetHistory=asset.asset_id;
      const historyOutput=element("div");
      historyOutput.dataset.assetHistoryOutput="";
      historyOutput.tabIndex=-1;
      detail.append(history,historyOutput);
      const prior=disclosures?.get(asset.asset_id);
      if (prior) {
        detail.open=prior.open;
        history.disabled=prior.historyDisabled;
        if (prior.history) {
          renderAssetHistory(historyOutput,prior.history.page,prior.history.error);
          historyOutput.querySelectorAll("details").forEach((ref,i)=>{ref.open=prior.receipts[i];});
          const older=historyOutput.querySelector("button[data-before]");
          if (older) older.disabled=!!prior.olderDisabled;
        }
      }
      identity.append(detail);
      const type=element("div");
      type.append(element("span",tr(...assetClassLabels[asset.classification]),"pill "+(["unknown","conflicting"].includes(asset.classification)?"warn":"")),element("p",asset.kind,"muted"));
      const version=element("div");
      version.append(element("p",asset.owner_ref||tr("Owner unknown","责任人未知")),element("p",asset.owner_status,"muted"),element("p",asset.version||tr("Version unknown","版本未知"),"muted"));
      const lifecycle=asset.lifecycle==="active"?tr("Active (reported)","活跃（来源报告）"):asset.lifecycle==="retired"?tr("Retired (reported)","已退役（来源报告）"):tr("Unknown","未知");
      const review=element("div");
      const items=page.review_items.filter(item=>item.asset_id===asset.asset_id);
      for (const item of items) review.append(element("span",tr(...assetCheckLabels[item.code]),"pill warn asset-check"));
      if (!items.length) review.append(element("span",tr("No listed evidence gap on this row","本条未列出证据缺口"),"muted"));
      [identity,type,version,element("span",lifecycle,"pill"),review].forEach((cell,i)=>evidenceCell(row,labels[i],cell));
    }
    list.append(table);
  }
  $("asset-pagination").hidden=false;
  $("asset-page-label").textContent=tr("Page ","第 ")+historyLength+tr(" · Only visible rows are counted"," 页 · 仅计算可见条目");
}

function renderAssetHistory(output,page,error) {
  assetHistoryViews.set(output,{page,error});
  output.replaceChildren();
  const notice=element("p",error?explain(error):
    !page?.index_ready?tr("Asset index is catching up. Retry this history query.","资产索引正在补齐，请重新查询历史。"):
    page.query_budget_exceeded?tr("The history query reached its work budget.","历史查询达到工作量上限。"):
    page.versions.length?tr("Reported versions in this page","本页来源报告版本")+" · "+page.versions.length:
    tr("No observation is visible at these cutoffs. Check source coverage.","两个截止时点内无可见观测，请核对来源覆盖。"),"muted");
  notice.setAttribute("role","status");
  output.append(notice);
  if (!page) return;
  if (!page.versions.length) return;
  const list=element("ol");
  for (const version of page.versions) {
    const row=element("li");
    const lifecycle=version.lifecycle==="retired"?tr("Retired (reported)","已退役（来源报告）"):
      version.lifecycle==="active"?tr("Active (reported)","活跃（来源报告）"):tr("Unknown","未知");
    row.append(element("strong",(version.version||tr("Version unknown","版本未知"))+" · "+lifecycle),
      element("p",version.owner_ref||tr("Owner unknown","责任人未知"),"muted"),
      timeLine(tr("Observed ","观测 "),version.observed_at),timeLine(tr("Received ","接收 "),version.received_at));
    const refs=element("details");
    refs.append(element("summary",tr("Receipt and observation","回执与观测")),
      element("p",tr("Sequence ","序号 ")+version.receipt_sequence+" · "+tr("Generation ","代次 ")+version.receipt_generation),
      element("p",version.source_run_id),element("p",version.observation_id));
    row.append(refs);
    list.append(row);
  }
  output.append(list);
  if (page.next_before) {
    const more=element("button",tr("Older versions","更早版本"));
    more.type="button";
    more.dataset.assetHistory=page.asset_id;
    more.dataset.before=page.next_before;
    output.append(more);
  }
}

const relationKindLabels={uses_model:["Uses model","使用模型"],uses_mcp:["Uses MCP","使用 MCP"],hosted_on:["Hosted on","承载于"]};
const relationReasonLabels={mapping_not_effective:["Mapping not yet effective","登记尚未生效"],mapping_revoked:["Mapping withdrawn","关系登记已撤回"],
  mapping_expired:["Mapping expired","关系登记已过期"],endpoint_unavailable:["Endpoint evidence missing or unavailable","端点证据缺失或不可用"],
  endpoint_stale:["Source evidence stale","来源证据已过时"],endpoint_index_pending:["Asset index catching up","资产索引补齐中"],
  endpoint_classification_conflict:["Asset classification conflict","资产分类冲突"],endpoint_lifecycle_unresolved:["Asset lifecycle unresolved","资产生命周期未核实"],
  endpoint_kind_mismatch:["Asset kind does not match the registered relation","资产类型和登记关系不符"]};

function renderAssetRelations(page,error) {
  const notice=$("relation-notice"), list=$("relation-list");
  if (list.contains(document.activeElement)) $("relation-heading").focus();
  list.replaceChildren();
  notice.textContent="";
  notice.className=error?"warning":"muted";
  if (!page) {
    if (error) notice.textContent=explain(error);
    return;
  }
  notice.textContent=page.complete?tr("Visible registered relations","可见的已登记关系"):tr("Some registered relations need more evidence.","部分已登记关系仍缺证。");
  if (!page.relations.length) {
    list.append(element("p",tr("No registered relation is visible in both authorized scopes.","双方获准范围内暂无可见的登记关系。"),"muted"));
    return;
  }
  const labels=[tr("Relation","关系"),tr("From","起点"),tr("To","终点"),tr("Evidence","证据")];
  const {table,body}=evidenceTable("relation-heading",labels);
  const witness=(asset,relation,direction)=>{
    const item=element("div");
    item.append(element("strong",asset.native_id),element("p",asset.kind+" · "+asset.source_id,"muted"),element("p",scopeName(asset.scope),"muted"));
    const detail=element("details");
    const disclosure=element("summary",tr("Asset evidence","资产证据"));
    disclosure.setAttribute("aria-label",disclosure.textContent+" · "+relation.relation_id+" · "+direction+" · "+asset.native_id+" · "+asset.source_id);
    detail.append(disclosure,element("p",asset.asset_id),element("p",asset.observation_id),
      timeLine(tr("Observed ","观测 "),asset.observed_at),timeLine(tr("Received ","接收 "),asset.received_at));
    item.append(detail);
    return item;
  };
  for (const relation of page.relations) {
    const row=body.insertRow(), title=element("div");
    title.append(element("strong",tr(...relationKindLabels[relation.kind])),element("p",relation.relation_id+" · "+tr("Revision ","版本 ")+relation.revision,"muted"));
    let from=element("span","—"), to=element("span","—"), evidence=element("div");
    if (relation.state==="linked") {
      from=witness(relation.from,relation,labels[1]); to=witness(relation.to,relation,labels[2]);
      evidence.append(element("span",tr("Linked (reported)","已关联（来源报告）"),"pill"),element("p",relation.proof_ref,"muted"));
    } else {
      evidence.append(element("span",tr("Pending","待核"),"pill warn"),element("p",tr(...relationReasonLabels[relation.reason]),"muted"));
    }
    [title,from,to,evidence].forEach((cell,i)=>evidenceCell(row,labels[i],cell));
  }
  list.append(table);
}

function classify(status,code) {
  if (status===401) return "unauthorized";
  if (status===403) {
    if (code==="scope_or_mapping_denied") return code;
    return ["scope_denied","capability_denied"].includes(code)?"denied":"revoked";
  }
  if (status===409) return code==="request_identity_conflict"?code:"changed";
  if (status===400 && ["future_cutoff_denied","invalid_correlation_query","invalid_proposal","invalid_asset_query"].includes(code)) return code;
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

function fillScopes(select,scopes) {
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

function setScopes(scopes) {
  fillScopes($("scope"),scopes);
  fillScopes($("asset-scope"),scopes);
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
  const activities={
    connect:["Connecting locally…","正在连接本机…"], refresh:["Refreshing evidence…","正在刷新证据…"],
    "run-authorize":["Checking authorization…","正在核对授权…"],
    "run-correlate":["Tracing the task…","正在核对任务…"],
    "asset-query":["Reading assets…","正在读取资产…"], "asset-first":["Reading assets…","正在读取资产…"],
    "asset-prev":["Reading assets…","正在读取资产…"], "asset-next":["Reading assets…","正在读取资产…"]
  };

  function motionAllowed() {
    return !matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function pulse(node,tone) {
    if (motionAllowed()) node.dataset.feedback=tone;
  }

  function showLogin(code) {
    const changed=loginMessage!==code;
    loginMessage=code;
    $("login-error").hidden=!code;
    $("login-error").className=["signed_out","checking"].includes(code)?"info":"error";
    $("login-error").textContent=code?explain(code):"";
    if (changed) {
      delete $("login-error").dataset.feedback;
      if (code && !["signed_out","checking"].includes(code)) pulse($("login-error"),"danger");
    }
  }

  function showTab(name) {
    const changed=tab!==name;
    tab=name;
    for (const view of choices) {
      $(view).hidden=view!==name;
      if (view!==name) delete $(view).dataset.enter;
    }
    if (changed && motionAllowed()) $(name).dataset.enter="true";
    for (const btn of tabs) {
      if (btn.dataset.view===name) btn.setAttribute("aria-current","page");
      else btn.removeAttribute("aria-current");
    }
    $("desk-heading").textContent=tabs.find(button=>button.dataset.view===name).textContent.trim();
  }

  function updateTheme() {
    const dark=document.documentElement.dataset.theme==="dark";
    $("theme").setAttribute("aria-pressed",String(dark));
    const label=tr("Dark theme","深色主题");
    $("theme").setAttribute("aria-label",label);
    $("theme").title=label;
  }

  function leaveUnavailableAssets() {
    const active=document.activeElement;
    const focusLost=$("assets").contains(active) || active===tabs.find(button=>button.dataset.view==="assets");
    if (tab==="assets") showTab("sources");
    if (focusLost) tabs.find(button=>button.dataset.view===tab).focus();
  }

  function updateControls(s) {
    for (const input of $("login").elements) input.disabled=!!s;
    $("refresh").disabled=!!s?.busy;
    for (const kind of kinds) $("run-"+kind).disabled=!!s?.busy || !s?.report;
    const assetAccess=canViewAssets(s?.report);
    tabs.find(button=>button.dataset.view==="assets").hidden=!assetAccess;
    $("asset-query").disabled=!!s?.busy || !assetAccess;
    $("asset-first").disabled=!!s?.busy || !assetAccess;
    $("asset-prev").disabled=!!s?.busy || !assetAccess || (s?.assetHistory?.length||0)<2;
    $("asset-next").disabled=!!s?.busy || !assetAccess || !s?.assetPage?.next_after;
    $("poll").setAttribute("aria-pressed",String(auto));
    $("poll").textContent=auto?tr("Auto · 5s","每 5 秒刷新"):tr("Auto · off","自动刷新已关");
    $("notice").textContent=!auto?explain("paused"):"";
    $("notice").hidden=auto;
    $("desk").setAttribute("aria-busy",String(!!s?.busy));
    const active=s?.busy?s.activity:null;
    for (const button of Object.keys(activities)) $(button).setAttribute("aria-busy",String(active===button));
    const message=active?tr(...activities[active]):"";
    if ($("request-state").textContent!==message) $("request-state").textContent=message;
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
      old.assetPage=null;
      old.relationPage=null;
      old.assetHistory=[];
      old.views={};
    }
    $("login").reset();
    $("proposal").reset();
    $("query").reset();
    $("asset-form").reset();
    $("attention").checked=false;
    $("local-time").checked=false;
    $("desk").classList.remove("show-local-time");
    timeFormatters.clear();
    evidenceTimeZone=undefined;
    for (const name of ["workspace-mode","workspace-state","context","as-of","health","notice","source-list","metrics","scope","asset-scope","authorize-result","correlate-result","receipts"]) {
      $(name).replaceChildren();
      delete $(name).dataset.decision;
    }
    clearSourceOverview();
    for (const name of ["health","asset-notice","authorize-result","correlate-result","login-error"]) delete $(name).dataset.feedback;
    renderAssets(null,"",0);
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
    $("workspace-state").textContent=report?tr("Local snapshot available","本机快照可用"):tr("Local snapshot unavailable","本机快照不可用");
    $("workspace-state").parentElement.dataset.availability=report?"available":"unavailable";
    if (!report) {
      $("refund-examples").hidden=$("sample-query").hidden=true;
      for (const id of ["workspace-mode","metrics","source-list","context","as-of"]) $(id).replaceChildren();
      clearSourceOverview();
      flags.push(explain(s.error||"unavailable"));
    } else {
      const mode=report.preflight_mode==="incremental"?tr("Incremental review","增量核对"):
        report.preflight_mode==="bounded_snapshot"?tr("Bounded review","有界快照核对"):tr("Review mode unspecified","核对模式未提供");
      const raw=report.complete?tr("Raw snapshot complete","原始快照完整"):tr("Raw snapshot truncated","原始快照已截断");
      $("workspace-mode").textContent=report.data_class==="field"?tr("Field · operator-registered evidence","现场 · 运营方登记的证据"):
        report.data_class==="synthetic"?tr("Local synthetic exercise","本机合成演练"):tr("Data class unspecified","数据类别未提供");
      $("context").textContent=report.tenant_id+" · "+report.region+" · "+tr("Snapshot ","快照 ")+report.generation+" · "+raw+" · "+mode;
      $("as-of").replaceChildren(tr("Captured ","采集于 "),evidenceTime(report.captured_at));
      const example=canUseDemoExamples(report);
      $("refund-examples").hidden=!example || !scopeList(report).has(key(demoScope));
      $("sample-query").hidden=!example;
      if (!report.complete) flags.push(tr("Raw snapshot truncated. Refer to each review for its own coverage.","原始快照已截断。每次核对的实际覆盖范围请查看对应结果。"));
      if (report.sources.some(row=>row.gap)) flags.push(tr("A sequence gap was reported. Check source status.","发现来源断流，请检查来源状态。"));
      if (report.sources.some(row=>!row.active)) flags.push(tr("Some source grants are inactive.","部分来源授权已失效。"));
      if (!report.sources.length) flags.push(tr("No registered sources are visible.","当前没有可见的登记来源。"));
      renderSources(report);
    }
    const health=$("health"), previous=health.textContent;
    health.hidden=!flags.length;
    health.textContent=flags.join(" ");
    if (health.textContent!==previous) {
      delete health.dataset.feedback;
      if (flags.length) pulse(health,"warning");
    }
  }

  function review(s,kind,value) {
    if (kind==="authorize") clearTimeout(s.expiry);
    const previous=s.views[kind];
    s.views[kind]=value;
    renderReview(kind,value);
    const output=$(kind+"-result");
    delete output.dataset.feedback;
    const decision=value?.data?.result.decision;
    if (decision) pulse(output,["allow","linked"].includes(decision)?"success":decision==="deny"?"danger":"warning");
    else if (value?.error && value.error!=="checking" && value.error!==previous?.error) pulse(output,"warning");
  }

  function setReport(s,report) {
    const scopes=scopeList(report);
    const binding=JSON.stringify([report.tenant_id,report.region,[...scopes.keys()].sort()]);
    if (s.binding && s.binding!==binding) invalid("revoked");
    s.binding=binding;
    s.report=report;
    s.error="";
    setScopes(scopes);
    if (!canViewAssets(report) || (s.assetPage && assetViewState(s.assetPage,report)==="changed")) {
      if (!canViewAssets(report)) leaveUnavailableAssets();
      s.assetPage=null;
      s.relationPage=null;
      s.relationError="";
      s.assetHistory=[];
      renderAssets(null,canViewAssets(report)?"changed":"denied",0);
    } else if (s.assetPage) renderAssetNotice(s.assetPage,report);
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
    leaveUnavailableAssets();
    s.assetPage=null;
    s.relationPage=null;
    s.relationError="";
    s.assetHistory=[];
    renderAssets(null,code,0);
    s.error=s.auditError=code;
    setScopes(new Map());
    displayStatus(s);
    renderAudit(null,code);
    for (const kind of kinds) review(s,kind,{error:"unverified"});
  }

  async function run(s,activity,work) {
    if (!s || s!==session || s.busy) return;
    clearTimeout(s.timer);
    s.busy=true;
    s.activity=activity;
    updateControls(s);
    try {
      await work();
    } catch (e) {
      if (s===session) fail(s,errorCode(e));
    } finally {
      if (s===session) {
        s.busy=false;
        s.activity=null;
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

  function currentAssetQuery(s) {
    const scope=scopeList(s.report).get($("asset-scope").value);
    return assetQuery(s.report?{tenant_id:s.report.tenant_id,region:s.report.region}:{},scope,
      $("asset-at").value.trim(),$("asset-known-at").value.trim());
  }

  async function readAssetPage(s,request,previousHistory=[]) {
    try {
      const response=await exchange(s,"assets",JSON.stringify(request));
      if (session!==s || s.assetDirty) return;
      const page=checkAssetPage(response,s.report,request);
      s.assetHistory=[...previousHistory,request];
      s.assetPage=page;
      s.assetError="";
      s.relationPage=null;
      s.relationError="";
      renderAssets(page,"",s.assetHistory.length,s.report);
      await readRelationPage(s,page);
    } catch (e) {
      if (session!==s) return;
      const code=errorCode(e);
      if (code==="unauthorized" || code==="revoked") throw e;
      s.assetPage=null;
      s.relationPage=null;
      s.relationError="";
      s.assetHistory=[];
      s.assetError=code;
      if (code==="invalid_asset_query" || code==="cutoff_invalid") s.assetDirty=true;
      renderAssets(null,code,0);
    }
  }

  async function readRelationPage(s,page) {
    s.relationPage=null;
    s.relationError="";
    renderAssetRelations(null,"");
    try {
      const request=relationQuery(page);
      const response=await exchange(s,"relations",JSON.stringify(request));
      if (session!==s || s.assetDirty || s.assetPage!==page) return;
      s.relationPage=checkRelationPage(response,s.report,request);
      renderAssetRelations(s.relationPage,"");
    } catch (e) {
      if (session!==s || s.assetDirty || s.assetPage!==page) return;
      const code=errorCode(e);
      if (["unauthorized","revoked","changed"].includes(code)) throw e;
      s.relationError=code;
      renderAssetRelations(null,code);
    }
  }

  async function firstAssetPage(s) {
    try {
      await readAssetPage(s,currentAssetQuery(s));
    } catch (e) {
      if (session!==s) return;
      const code=errorCode(e);
      if (code==="unauthorized" || code==="revoked") throw e;
      s.assetPage=null;
      s.relationPage=null;
      s.relationError="";
      s.assetHistory=[];
      s.assetError=code;
      if (code==="invalid_asset_query" || code==="cutoff_invalid") s.assetDirty=true;
      renderAssets(null,code,0);
    }
  }

  async function navigateAssetPage(direction,activity) {
    const s=session;
    if (!s?.report || !canViewAssets(s.report) || s.busy) return;
    const trigger=document.activeElement;
    const navigating=["asset-query","asset-first","asset-prev","asset-next"].includes(trigger?.id);
    await run(s,activity,async ()=>{
      s.assetDirty=false;
      if (direction==="first") { await firstAssetPage(s); return; }
      const page=s.assetPage;
      if (!page) return;
      if (direction==="previous") {
        if (s.assetHistory.length<2) return;
        const history=s.assetHistory.slice(0,-1);
        await readAssetPage(s,history.at(-1),history.slice(0,-1));
        return;
      }
      if (!page.next_after) return;
      const request=assetQuery({tenant_id:page.tenant_id,region:page.region},page.scope,page.at,page.known_at,
        {after_id:page.next_after,generation:page.generation,config_revision:page.config_revision});
      await readAssetPage(s,request,s.assetHistory);
    });
    if (s===session && tab==="assets") {
      pulse($("asset-notice"),s.assetPage?.index_ready && currentAssetFreshness(s.assetPage,s.report) && !s.assetError && !s.relationError?"success":"warning");
      if (navigating && (document.activeElement===document.body || document.activeElement===trigger)) $("asset-heading").focus();
    }
  }

  async function navigateAssetHistory(button) {
    const s=session, page=s?.assetPage;
    if (!s?.report || !page || !canViewAssets(s.report) || s.assetDirty || s.busy) return;
    const asset=page.assets.find(row=>row.asset_id===button.dataset.assetHistory);
    const output=button.closest("details")?.querySelector("[data-asset-history-output]");
    // The next-page control is in the same evidence disclosure.
    if (!asset || !output) return;
    const currentOutput=()=>{
      if (session!==s || s.assetDirty || s.assetPage!==page) return null;
      if (output.isConnected) return output;
      // A language-only redraw may replace the output while a read is pending.
      const current=[...$("asset-list").querySelectorAll("button[data-asset-history]:not([data-before])")]
        .find(control=>control.dataset.assetHistory===asset.asset_id);
      return current?.closest("details")?.querySelector("[data-asset-history-output]");
    };
    const before=button.dataset.before;
    button.disabled=true;
    await run(s,"asset-query",async ()=>{
      const request=assetHistoryQuery(page,asset,before);
      try {
        const response=await exchange(s,"assetHistory",JSON.stringify(request));
        const target=currentOutput();
        if (!target) return;
        renderAssetHistory(target,checkAssetHistory(response,s.report,request,asset),"");
      } catch (e) {
        const target=currentOutput();
        if (!target) return;
        const code=errorCode(e);
        if (["unauthorized","revoked","denied","changed"].includes(code)) throw e;
        renderAssetHistory(target,null,code);
      }
    });
    const target=currentOutput();
    if (target) target.closest("details").querySelectorAll("button[data-asset-history]").forEach(control=>{control.disabled=false;});
    if (button.isConnected) button.disabled=false;
    else if (target && document.activeElement===document.body) target.focus();
  }

  async function refresh(s) {
    if (s.busy) { s.queued=true; return; }
    await run(s,s.connected?"refresh":"connect",async ()=>{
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
      if (tab==="assets" && canViewAssets(s.report) && !s.assetDirty) {
        if (!s.assetPage || !s.assetPage.index_ready) await firstAssetPage(s);
        else await readRelationPage(s,s.assetPage);
      }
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
    await run(s,"run-"+kind,async ()=>{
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
    showTab(tab);
    updateTheme();
    showLogin(loginMessage);
    updateControls(s);
    if (s?.connected) {
      displayStatus(s);
      for (const kind of kinds) renderReview(kind,s.views[kind]);
      renderAudit(s.audit,s.auditError);
      renderAssets(s.assetPage,s.assetError,s.assetHistory?.length||0,s.report,assetDisclosures());
      renderAssetRelations(s.relationPage,s.relationError);
    }
  }

  $("language").addEventListener("click",()=>{
    document.documentElement.lang=zh()?"en":"zh-Hans";
    translate();
  });
  $("theme").addEventListener("click",()=>{
    document.documentElement.dataset.theme=document.documentElement.dataset.theme==="dark"?"light":"dark";
    updateTheme();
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
    if (tab==="assets" && session) void refresh(session);
  });
  $("poll").addEventListener("click",()=>{
    auto=!auto;
    updateControls(session);
    if (auto) void refresh(session);
    else clearTimeout(session.timer);
  });
  $("refresh").addEventListener("click",()=>void refresh(session));
  $("attention").addEventListener("change",()=>{
    if (!session?.report) return;
    renderSources(session.report);
    if (motionAllowed()) $("source-list").dataset.filterTransition="true";
  });
  $("local-time").addEventListener("change",()=>$("desk").classList.toggle("show-local-time",$("local-time").checked));
  $("asset-form").addEventListener("submit",event=>{event.preventDefault(); void navigateAssetPage("first","asset-query");});
  $("asset-form").addEventListener("input",()=>{
    if (!session) return;
    session.assetDirty=true;
    session.assetPage=null;
    session.relationPage=null;
    session.relationError="";
    session.assetHistory=[];
    session.assetError="";
    renderAssets(null,"",0);
    updateControls(session);
  });
  $("asset-first").addEventListener("click",()=>void navigateAssetPage("first","asset-first"));
  $("asset-prev").addEventListener("click",()=>void navigateAssetPage("previous","asset-prev"));
  $("asset-next").addEventListener("click",()=>void navigateAssetPage("next","asset-next"));
  $("asset-list").addEventListener("click",event=>{
    const button=event.target.closest("button[data-asset-history]");
    if (button) void navigateAssetHistory(button);
  });
  $("main").addEventListener("animationend",event=>{
    if (event.animationName==="runtime-feedback") delete event.target.dataset.feedback;
    if (event.animationName==="runtime-enter") delete event.target.dataset.enter;
    if (event.animationName==="runtime-filter") delete event.target.dataset.filterTransition;
  });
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
