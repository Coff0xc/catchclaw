import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {amount,assetHistoryQuery,assetQuery,assetViewState,canUseDemoExamples,checkAssetHistory,checkAssetPage,checkRelationPage,checkStatus,correlation,decode,formattedLocalTime,localTimeFormatter,proposal,receiptValid,relationQuery,reviewValid,sourceHeads,sourceState} from "../web/runtime.js";

const scope={environment:"prod-sim",connector:"crm-a"}, base={tenant_id:"runtime-demo",region:"local-test"};
const otherScope={...scope,connector:"billing-b"};
const at="2026-12-20T10:00:00Z", hash="sha256:"+"a".repeat(64);
const row={scope,source_id:"a-calls",active:true,fresh:true,gap:false,last_sequence:1,last_received_at:at,format:"calls"};
const report={...base,schema:"catchclaw.runtime-source-status/v1",captured_at:at,generation:5,complete:true,sources:[row]};
const actor="demo-reviewer";
const receipt={kind:"preflight",at,receipt_id:hash,result_ref:hash,consumer_id:actor,scopes:[scope],config_revision:1,snapshot_generation:5,subject_ref:"a1",decision:"allow"};
const decision={schema:"catchclaw.preflight-decision/v1",request_id:"a1",request_digest:hash,evaluated_at:at,
  decision_id:hash,decision:"allow",reasons:["authorization_verified"],usage_known:true,used_minor:4000,transactions:1,
  valid_until:"2026-12-20T10:05:00Z",evidence:[]};
const proposalFields={operation:"refund",recipient_ref:"r1",amount_minor:"6000",currency:"CNY",fields:"amount, reason"};

test("Local evidence time includes the offset at the historical instant and falls back safely",()=>{
  const original="2026-01-01T02:03:04.123456789Z";
  const english=localTimeFormatter("en","America/New_York");
  const chinese=localTimeFormatter("zh-Hans","America/New_York");
  for (const formatter of [english,chinese]) {
    const winter=formattedLocalTime(original,formatter);
    assert.match(winter,/2025/);
    assert.match(winter,/21:03:04/);
    assert.match(winter,/-05:00/);
    assert.match(winter,/America\/New_York$/);
    assert.match(formattedLocalTime("2026-07-01T02:03:04Z",formatter),/-04:00/);
    assert.equal(formattedLocalTime("unknown",formatter),null);
  }
  assert.equal(localTimeFormatter("en","Unavailable/Zone"),null);
  assert.equal(formattedLocalTime(original,null),null);
});

test("Only seven fixed API paths, no executable strings or saved identity",async ()=>{
  const asset=name=>readFile(new URL("../web/"+name,import.meta.url),"utf8");
  const js=await asset("runtime.js"), html=await asset("index.html");
  assert.deepEqual([...js.matchAll(/"\/v1\/runtime\/([a-z]+(?:\/[a-z]+)?)"/g)].map(m=>m[1]).sort(),["assets","assets/history","audit","authorize","correlate","relations","status"]);
  assert.doesNotMatch(js,/\b(?:eval|Function|XMLHttpRequest|EventSource|WebSocket|innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage|indexedDB|console|cookie|sendBeacon|location|window\.name|clipboard|postMessage|window\.open|document\.write|window\.history)\b/);
  assert.doesNotMatch(html,/\b(?:src|href)=["'](https?:)?\/\/|<input\b[^>]*\bname=|\bon\w+=/i);
  assert.match(js,/redirect:"error"/);
  assert.match(js,/mode:"same-origin"/);
  assert.match(js,/credentials:"omit"/);
  assert.match(js,/cache:"no-store"/);
  assert.match(html,/type="password".*id="token"/);
  assert.match(html,/id="login" autocomplete="off"/);
  const ids=[...html.matchAll(/ id="([^"]+)"/g)].map(m=>m[1]);
  assert.equal(new Set(ids).size,ids.length);
  for (const [,id] of js.matchAll(/\$\("([a-z-]+)"\)/g)) {
    if (!id.startsWith("p-")) assert.ok(ids.includes(id),id);
  }
});

test("Relation responses pin both clocks, scopes and current authorization",()=>{
  const other={...row,source_id:"model-source",scope:otherScope};
  const status=checkStatus({...report,data_class:"field",capabilities:["status","assets"],config_revision:3,sources:[row,other]});
  const request=relationQuery({...base,scope,at,known_at:at,generation:5,config_revision:3});
  const witness={asset_id:hash,observation_id:hash,source_run_id:hash,native_id:"owned-agent",source_id:row.source_id,scope,kind:"agent",observed_at:at,received_at:at};
  const model={...witness,asset_id:"sha256:"+"b".repeat(64),native_id:"owned-model",source_id:other.source_id,scope:otherScope,kind:"model"};
  const linked={relation_id:"registered-edge",revision:1,kind:"uses_model",state:"linked",reason:"operator_mapping_matched",proof_ref:"operator-proof",from:witness,to:model};
  const pending={relation_id:"pending-edge",revision:1,kind:"uses_model",state:"pending",reason:"endpoint_unavailable"};
  const page={...base,scope,schema:"catchclaw.runtime-asset-relations/v1",data_class:"field",generation:5,config_revision:3,captured_at:at,at,known_at:at,
    complete:false,result_digest:hash,relations:[linked,pending]};
  assert.equal(checkRelationPage(page,status,request),page);
  assert.throws(()=>checkRelationPage(page,{...status,sources:[row]},request));
  assert.throws(()=>checkRelationPage(page,{...status,sources:[row,{...other,active:false}]},request));
  for (const changed of [
    {...page,scope:otherScope},{...page,generation:6},{...page,config_revision:4},{...page,complete:true},
    {...page,relations:[linked,{...pending,proof_ref:"hidden-proof"}]},{...page,relations:[linked,{...pending,from:witness}]},
    {...page,relations:[{...linked,to:{...model,source_id:"hidden-source"}},pending]},
    {...page,relations:[{...linked,to:{...model,received_at:"2026-12-21T00:00:00Z"}},pending]},
    {...page,relations:[linked,linked]}
  ]) assert.throws(()=>checkRelationPage(changed,status,request));
});

test("Asset requests and responses remain scoped, paged and version-bound",()=>{
  const status=checkStatus({...report,data_class:"field",capabilities:["status","assets"],config_revision:3});
  const request=assetQuery(base,scope,"","");
  const asset={...base,scope,source_id:row.source_id,asset_id:hash,native_id:"owned-agent",kind:"agent",classification:"ai",
    reported_classification:"ai",reason:"kind_ai_component",trust:"reported",owner_status:"reported",owner_ref:"team-a",lifecycle:"active",
    observation_id:hash,source_run_id:hash,observed_at:at,received_at:at,revision:"r1"};
  const item={finding_id:hash,asset_id:hash,code:"version_unknown",state:"needs_evidence",observation_id:hash};
  const page={...base,scope,schema:"catchclaw.runtime-asset-page/v1",data_class:"field",generation:5,config_revision:3,
    captured_at:at,at,known_at:at,complete:true,index_ready:true,pending_batches:0,query_budget_exceeded:false,coverage_fresh:true,
    max_source_age_seconds:300,classification_rule_digest:hash,review_version:"catchclaw.asset-evidence-review/v1",review_rule_digest:hash,result_digest:hash,
    sources:[{source_id:row.source_id,active:true,gap:false,last_sequence:1,indexed_through:1,known_coverage:true,last_received_at:at}],assets:[asset],review_items:[item],next_after:hash};
  assert.equal(checkAssetPage(page,status,request),page);
  const next=assetQuery(base,scope,at,at,{after_id:hash,generation:"9007199254740993",config_revision:3});
  assert.equal(next.generation,"9007199254740993");
  assert.throws(()=>checkAssetPage(page,status,next));
  assert.throws(()=>assetQuery(base,scope,"",at,{after_id:hash,generation:5,config_revision:3}));
  assert.throws(()=>assetQuery(base,scope,"",at));
  assert.throws(()=>assetQuery(base,scope,"2026-02-30T00:00:00Z",""));
  for (const changed of [
    {...page,tenant_id:"other-tenant"},{...page,scope:otherScope},{...page,config_revision:4},
    {...page,sources:[{...page.sources[0],source_id:"other-source"}]},{...page,sources:[{...page.sources[0],active:false}]},
    {...page,assets:[{...asset,scope:otherScope}]},{...page,assets:[asset,asset]},
    {...page,review_items:[{...item,asset_id:"sha256:"+"b".repeat(64)}]},{...page,classification_rule_digest:"unknown"},
    {...page,review_rule_digest:"unknown"}
  ]) assert.throws(()=>checkAssetPage(changed,status,request));
});

test("Asset history pins exact source identity, receipt clocks and decimal revisions",()=>{
  const generation="9007199254740993", configRevision="9007199254740994";
  const status=checkStatus({...report,data_class:"field",capabilities:["status","assets"],config_revision:configRevision});
  const asset={...base,scope,source_id:row.source_id,asset_id:hash,native_id:"legacy/中文 deployment",kind:"agent",classification:"ai",
    reported_classification:"ai",reason:"kind_ai_component",trust:"reported",owner_status:"reported",owner_ref:"team-a",lifecycle:"retired",
    observation_id:hash,source_run_id:hash,observed_at:at,received_at:at,revision:"r2"};
  const current={...base,scope,generation,config_revision:configRevision,at,known_at:at,assets:[asset]};
  const cursor="v1."+"a".repeat(206)+"."+"b".repeat(64);
  const request=assetHistoryQuery(current,asset,cursor);
  assert.equal(request.generation,generation);
  assert.equal(request.config_revision,configRevision);
  assert.equal(request.asset_id,asset.asset_id);
  assert.equal(request.native_id,undefined);
  assert.equal(request.before,cursor);
  const source={source_id:row.source_id,active:true,gap:false,last_sequence:2,indexed_through:2,known_coverage:true,last_received_at:at};
  const version={...asset,receipt_sequence:"2",receipt_generation:generation};
  const result={...base,scope,schema:"catchclaw.runtime-asset-history/v1",data_class:"field",asset_id:hash,native_id:asset.native_id,source,
    generation,config_revision:configRevision,captured_at:at,at,known_at:at,complete:true,index_ready:true,pending_batches:0,
    query_budget_exceeded:false,coverage_fresh:true,max_source_age_seconds:300,classification_rule_digest:hash,result_digest:hash,
    versions:[version],next_before:cursor};
  assert.equal(checkAssetHistory(result,status,request,asset),result);
  assert.equal(checkAssetHistory({...result,native_id:undefined,versions:[],next_before:undefined},status,request,asset).versions.length,0);
  assert.throws(()=>assetHistoryQuery(current,{...asset,source_id:"unrelated"}));
  assert.throws(()=>assetHistoryQuery({...current,generation:Number(generation)},asset,cursor));
  for (const changed of [
    {...result,asset_id:"sha256:"+"c".repeat(64)}, {...result,native_id:"another"}, {...result,config_revision:"9007199254740995"},
    {...result,scope:otherScope}, {...result,source:{...source,active:false}}, {...result,next_before:"invalid"},
    {...result,versions:[{...version,receipt_sequence:"3"}]}, {...result,versions:[{...version,receipt_generation:"9007199254740994"}]},
    {...result,versions:[{...version,received_at:"2026-12-21T00:00:00Z"}]}, {...result,versions:[{...version,received_at:at.replace("Z",".000000001Z")}]},
    {...result,versions:[version,version]}
  ]) assert.throws(()=>checkAssetHistory(changed,status,request,asset));
});

test("Integer proposals, exact decoded money and revisions, no lossy formatting",()=>{
  const toBody=patch=>proposal({...base,scope},{...proposalFields,...patch});
  assert.equal(amount(6000,"CNY"),"¥60.00 (CNY)");
  assert.equal(amount(0,"CNY"),"¥0.00 (CNY)");
  assert.equal(amount(null,"CNY"),null);
  assert.equal(decode(toBody({})).amount_minor,6000);
  for (const exact of ["9007199254740992","9007199254740993","9223372036854775807"]) {
    assert.ok(toBody({amount_minor:exact}).endsWith('"amount_minor":'+exact+"}"));
    assert.equal(decode(toBody({amount_minor:exact})).amount_minor,exact);
  }
  assert.equal(amount("9223372036854775807","CNY"),"¥92233720368547758.07 (CNY)");
  assert.equal(decode('{"generation":18446744073709551615}').generation,"18446744073709551615");
  for (const amount_minor of ["","0","-1","+1","01","6e3","60.01","0.01","9223372036854775808","6000,1"]) {
    assert.throws(()=>toBody({amount_minor}),/amount_invalid/);
  }
  assert.throws(()=>toBody({fields:"amount,amount"}),/fields_invalid/);
  assert.throws(()=>toBody({recipient_ref:""}),/recipient_required/);
  assert.equal(decode(toBody({amount_minor:"",operation:"update",currency:""})).amount_minor,null);
});

test("Cutoffs default to service time and respect both clocks",()=>{
  const empty=decode(correlation(base,"registered","",""));
  assert.deepEqual(empty,{...base,root_task_id:"registered"});
  assert.equal(decode(correlation(base,"registered",at,at)).known_at,at);
  assert.throws(()=>correlation(base,"registered",at,"2026-12-20T09:59:59Z"),/cutoff_invalid/);
  assert.throws(()=>correlation(base,"registered","2026-12-20",""),/cutoff_invalid/);
  assert.throws(()=>correlation(base,"registered","2026-02-31T00:00:00Z",""),/cutoff_invalid/);
  assert.throws(()=>correlation(base,"registered","2026-12-20T10:00:00.000000002Z","2026-12-20T10:00:00.000000001Z"),/cutoff_invalid/);
  assert.throws(()=>correlation(base,"","",""),/invalid_correlation_query/);
});

test("Freshness, gap, scope heads and raw completeness are separate",()=>{
  assert.equal(checkStatus(report),report);
  assert.throws(()=>checkStatus({...report,tenant_id:undefined}));
  assert.throws(()=>checkStatus({...report,sources:[row,row]}));
  assert.equal(sourceState(row),"fresh");
  assert.equal(sourceState({...row,fresh:false}),"stale");
  assert.equal(sourceState({...row,last_received_at:undefined,last_sequence:0}),"waiting");
  assert.equal(sourceState({...row,gap:true}),"gap");
  assert.equal(sourceState({...row,active:false}),"inactive");
  const before=sourceHeads(report,[scope]);
  const unrelated={...row,scope:otherScope,source_id:"b-calls"};
  assert.equal(sourceHeads({...report,sources:[unrelated,row],complete:false,generation:12},[scope]),before);
  for (const changes of [{active:false},{gap:true},{fresh:false},{last_sequence:2}]) {
    assert.notEqual(sourceHeads({...report,sources:[{...row,...changes}]},[scope]),before);
  }
});

test("A fixed asset view keeps historical data across freshness changes but invalidates changed authority or source heads",()=>{
  const selected={source_id:row.source_id,active:true,gap:false,last_sequence:"1",last_received_at:at};
  const status=checkStatus({...report,data_class:"field",capabilities:["status","assets"],config_revision:3});
  const page={...base,scope,data_class:"field",captured_at:at,generation:"5",config_revision:"3",coverage_fresh:true,sources:[selected]};
  assert.equal(assetViewState(page,status),"fresh");
  const later={...status,captured_at:"2026-12-20T10:06:00Z"};
  assert.equal(assetViewState(page,{...later,sources:[{...row,fresh:false}]}),"stale");
  assert.equal(page.coverage_fresh,true); // The digest still describes the original page.
  assert.equal(assetViewState(page,{...later,sources:[row,{...row,source_id:"other-source",scope:otherScope,fresh:false}]}),"fresh");
  assert.equal(assetViewState({...page,coverage_fresh:false},later),"stale");
  for (const change of [
    {active:false},{gap:true},{last_sequence:2},{last_received_at:"2026-12-20T10:01:00Z"},{scope:otherScope}
  ]) assert.equal(assetViewState(page,{...later,sources:[{...row,...change}]}),"changed");
  for (const change of [{capabilities:["status"]},{config_revision:4},{generation:6},{sources:[]},{tenant_id:"other-tenant"}]) {
    assert.equal(assetViewState(page,{...later,...change}),"changed");
  }
  const inactive={...selected,active:false,last_sequence:"0",last_received_at:undefined};
  assert.equal(assetViewState({...page,coverage_fresh:false,sources:[inactive]},
    {...later,sources:[{...row,active:false,fresh:false}]}),"stale");
});

test("Field workspaces never get synthetic defaults, including matching tenant names",()=>{
  const synthetic={...report,data_class:"synthetic"};
  const field={...report,data_class:"field"};
  assert.equal(canUseDemoExamples(checkStatus(synthetic)),true);
  assert.equal(canUseDemoExamples(checkStatus(field)),false);
  assert.equal(canUseDemoExamples(checkStatus(report)),false);
  assert.throws(()=>checkStatus({...report,data_class:"unrecognized"}));
  assert.notEqual(sourceHeads(synthetic,[scope]),sourceHeads(field,[scope]));
});

test("A personal receipt cannot stand in for a different review, scope or permission",()=>{
  const valid=(r=decision,a=receipt)=>reviewValid("authorize",{result:r,review_receipt:a},actor,{scope,request_id:"a1"});
  assert.ok(valid());
  for (const change of [{consumer_id:"other"},{kind:"admission"},{scopes:[otherScope]},{decision:"hold"},{result_ref:"sha256:"+"1".repeat(64)}]) {
    assert.equal(valid(decision,{...receipt,...change}),false);
  }
  assert.equal(valid({...decision,valid_until:at}),false);
  assert.equal(valid({...decision,usage_known:false}),false);
  const coverage={source_id:"a-calls",through_sequence:3,last_received_at:at,current_sequence:2,prefix_digest:hash};
  assert.equal(valid({...decision,coverage:[coverage]}),true);
  assert.equal(valid({...decision,coverage:[{...coverage,current_sequence:4}]}),false);
  assert.equal(valid({...decision,coverage:[{...coverage,prefix_digest:"incomplete"}]}),false);
  assert.equal(receiptValid({...receipt,decision:"admit"},actor),false);
  for (const decision of ["admit","deny","hold"]) {
    assert.equal(receiptValid({...receipt,kind:"admission",decision},actor),true);
  }
});

test("A correlation cannot disclose outcomes outside the reviewed scopes",()=>{
  const counts={platforms:1,tasks:1,delegations:0,calls:1,successful_calls:1,outcomes:1,business_effects:1,unresolved:0};
  const result={...base,schema:"catchclaw.cross-platform-behavior/v1",at,known_at:at,root_task_id:"a1",decision:"linked",complete:true,counts,
    reasons:[],tasks:[{scope}],attempts:[{scope}],outcomes:[{scope}],delegations:[],citations:[],mappings:[{endpoint:{scope}}],missing:[],coverage:[]};
  const review_receipt={...receipt,kind:"correlation",decision:"linked"};
  const valid=patch=>reviewValid("correlate",{result:{...result,...patch},review_receipt},actor,{...base,root_task_id:"a1"});
  assert.ok(valid({}));
  const index_progress={checkpointed_batches:306,applied_batches:50,pending_batches:0,index_ready:true,query_budget_exceeded:false};
  assert.ok(valid({index_progress}));
  assert.equal(valid({index_progress:{...index_progress,index_ready:false,pending_batches:1}}),false);
  assert.equal(valid({index_progress:{...index_progress,query_budget_exceeded:true}}),false);
  assert.equal(valid({complete:false}),false);
  assert.equal(valid({outcomes:[{scope:otherScope}]}),false);
  const pending={scope,task_id:"task-a",attempt_id:"call-a",transaction_id:"transaction-a",status:"pending",
    at,known_at:at,evidence_refs:[receipt.receipt_id]};
  const pendingValid=patch=>reviewValid("correlate",{result:{...result,decision:"pending",complete:false,...patch},
    review_receipt:{...review_receipt,decision:"pending"}},actor,{...base,root_task_id:"a1"});
  assert.ok(pendingValid({pending_outcomes:[pending]}));
  assert.equal(pendingValid({pending_outcomes:[{...pending,scope:otherScope}]}),false);
  assert.equal(pendingValid({pending_outcomes:[{...pending,status:"settled"}]}),false);
  assert.equal(pendingValid({pending_outcomes:[{...pending,evidence_refs:[]}]}),false);
  assert.equal(valid({pending_outcomes:[pending]}),false);
  assert.ok(valid({pending_outcomes:[]}));
  assert.equal(valid({root_task_id:"wrong"}),false);
});
