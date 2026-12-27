import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {amount,canUseDemoExamples,checkStatus,correlation,decode,proposal,receiptValid,reviewValid,sourceHeads,sourceState} from "../web/runtime.js";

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

test("Only four fixed API paths, no executable strings or saved identity",async ()=>{
  const asset=name=>readFile(new URL("../web/"+name,import.meta.url),"utf8");
  const js=await asset("runtime.js"), html=await asset("index.html");
  assert.deepEqual([...js.matchAll(/"\/v1\/runtime\/([a-z]+)"/g)].map(m=>m[1]).sort(),["audit","authorize","correlate","status"]);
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
  assert.equal(valid({complete:false}),false);
  assert.equal(valid({outcomes:[{scope:otherScope}]}),false);
  assert.equal(valid({root_task_id:"wrong"}),false);
});
