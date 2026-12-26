import assert from "node:assert/strict";
import {join} from "node:path";

const q=JSON.stringify;
const panel="[data-refund-timeline]";
const run="[data-refund-action=compare]";
const reload="[data-refund-action=reload]";
const matched="[data-refund-result=matched]";
const latest="[data-source=refund]";
const digest="sha256:5469fcdb0f2dbd90fd45f42f9e2a6f519e1325035dee3897ece9d5f912db3715";
const cut="10:10:00";

// Check the rendered figures against the independently verified fixture.
function displayedCheckpoints() {
  const fields=node=>Array.from(node.querySelectorAll("dd"),field=>field.textContent);
  return Array.from(document.querySelectorAll("[data-refund-stage]"),node=>({
    track:node.closest("[data-refund-track]").dataset.refundTrack,
    stage:node.dataset.refundStage,
    time:node.querySelector("time").dateTime,
    decision:node.querySelector("[data-refund-decision]").dataset.refundDecision,
    amounts:fields(node.querySelector(".refund-amounts")),
    citations:node.querySelector("summary").textContent,
    facts:fields(node.querySelector("details")),
    body:node.innerText
  }));
}

function checkRows(rows,lang) {
  const expected=[
    ["attempted","10:01:00","unknown",0,null,null,8,7],
    ["first_settlement","10:02:00","unknown",1,null,null,9,7],
    ["second_settlement","10:03:00","violated",2,120,20,10,7],
    ["original",cut,"violated",2,120,20,10,7],
    ["balanced",cut,"satisfied",2,100,0,10,7],
    ["interrupted","10:10:15","unknown",2,100,0,10,8],
    ["reconciled","10:10:45","satisfied",2,100,0,10,9],
    ["revoked","10:11:00","violated",2,100,0,11,10]
  ];
  const zh=lang==="zh";
  const amount=n=>n===null?(zh?"未知":"Unknown"):n+".00 CNY";
  const stamp=t=>"2026-12-20 "+t+" UTC";
  assert.equal(rows.length,expected.length);
  for(const [index,[stage,t,decision,count,gross,excess,refs,generation]] of expected.entries()) {
    const row=rows[index];
    assert.deepEqual([row.track,row.stage,row.time,row.decision],
      [index<4?"original":"control",stage,"2026-12-20T"+t+"Z",decision]);
    assert.deepEqual(row.amounts,[String(count),amount(gross),amount(excess)]);
    assert.equal(row.citations,(zh?"证据":"Evidence")+" · "+refs);
    assert.deepEqual(row.facts,[stamp(index<4?t:cut),stamp(index<4?cut:t),"2",amount(gross),"0",
      index===5?"business-ledger":zh?"无":"None",String(generation),zh?"一致":"Matched"]);
  }
  assert.match(rows[1].body,zh?/任务总额未知/:/task total is unknown/);
  assert.match(rows[5].body,/business-ledger/);
  assert.match(rows[7].body,zh?/调用时审批已撤销/:/revoked at call time/);
}

// Publish a real comparison report as a separate, deliberate import. The open
// case keeps its old preview until the user explicitly reloads the page.
async function publishLaterReport(path) {
  const second=await localRequest(path+"/refund/1");
  if (!second.ok) return false;
  const body=new FormData();
  body.append("reports",await second.blob(),"late-revocation.json");
  const imported=await localRequest("/api/reports",{method:"POST",body,
    headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Import":"v1"}});
  if (!imported.ok) return false;
  const result=await imported.json();
  return result.state==="published" && result.added===1;
}

// The two temporary failures are injected once per language, without tying
// up another local check. Observe only status codes for actual requests.
function observeTimeline(path) {
  const send=window.fetch.bind(window);
  const statuses=window.__timelineStatuses=[];
  window.fetch=async (...args)=>{
    if (args[0]===path && window.__timelineFailure) {
      const status=window.__timelineFailure;
      delete window.__timelineFailure;
      return new Response(null,{status});
    }
    const response=await send(...args);
    if (args[0]===path) statuses.push(response.status);
    return response;
  };
}

export async function refundTimeline({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,
  exists,measure,textOf,ready,api,lookup,report,chooseCase,upload,holdResponse,releaseResponse}) {
  stage("Refund timeline · effective and known times");
  const args=["--state",join(runtime,"timeline")];
  const load=async()=>{
    await upload(join(samples,"refund-behavior.json"),"main [data-import-reports]");
    await wait("refund in risk list",ready+" && "+exists(".cases-table .case-link"));
    await chooseCase("T-17");
    await wait("refund report",ready+" && "+exists(".refund-current"));
  };
  const addComparison=async()=>{
    await js("document.querySelector('.refund-comparison select').value='late-revocation'");
    await click(latest);
    await wait("late revocation in ordinary history",exists(".refund-entry[open] dl")+" && "+exists(run));
  };
  await serve(...args);
  await navigate("cases","en");
  await load();
  const original=await lookup("T-17");
  const path="/api/cases/"+original.id;
  const endpoint=path+"/refund-timeline";
  const binding=()=>js("fetchJSON("+q(path)+",{headers:{'X-CatchClaw-Refund':'timeline'}}).then(c=>c.refund_timeline||null)");
  const observe=()=>js("("+observeTimeline.toString()+")("+q(endpoint)+")");
  const publish=async()=>assert(await js("("+publishLaterReport.toString()+")("+q(path)+")"));
  const preview=await binding();
  const initial=await api(path);
  assert.equal(initial.refund_timeline,undefined);
  assert.equal(preview.artifact,initial.events[0].artifact);
  assert.equal(preview.original_digest,digest);
  assert.match(preview.revision,/^sha256:[a-f0-9]{64}$/);
  assert(await js(exists(run)+" && !"+exists(matched)));
  await observe();
  for(const [lang,width] of [["en",1440],["zh",320]]) {
    if (lang==="zh") {
      await click("#language");
      await wait("translated case without previous timeline",ready+" && document.documentElement.lang.startsWith('zh') && "+
        exists(run)+" && !"+exists(matched));
      await addComparison();
      assert.deepEqual(await binding(),preview);
    }
    const before=await api(path);
    assert.equal(await textOf(run),lang==="zh"?"核对退款轨迹":"Compare refund timelines");
    for (const [code,en,zh] of [[429,"Another timeline check is running","另一项轨迹核对正在进行"],
                               [503,"The local workbench could not complete the check","本机工作台暂时无法完成核对"]]) {
      await js("window.__timelineFailure="+code);
      await click(run);
      const alert="[data-refund-timeline=retry] [role=alert]";
      await wait("manual retry after "+code,exists(alert+":focus")+" && "+exists(run+":enabled:not([hidden])"));
      assert((await textOf(alert)).includes(lang==="zh"?zh:en));
      assert.equal(await textOf(run),lang==="zh"?"重新核对轨迹":"Retry timeline check");
      assert(!await js(exists("[data-refund-stage],"+reload+":not([hidden])")));
      assert.equal(await js("window.__timelineStatuses.length"),lang==="en"?0:1,"The page retried without a click");
    }
    await click(run);
    await wait("eight checked windows",exists(matched+":focus")+" && "+exists(run+"[aria-expanded=true]"));
    assert.equal(await textOf(matched),lang==="zh"?"八个时点均与全量回放一致":"All eight checkpoints match full replay");
    assert.match(await textOf("[data-refund-track=control]"),lang==="zh"?/已确认的违规仍然保留/:/cannot erase a proven violation/);
    await measure("refund-timeline",lang,width,matched);
    checkRows(await js("("+displayedCheckpoints.toString()+")()"),lang);
    const missing="[data-refund-stage=first_settlement]";
    const gap="[data-refund-stage=interrupted]";
    await click(missing+" summary");
    await click(gap+" summary");
    await wait("two independent evidence windows",exists(missing+" details[open]")+" && "+exists(gap+" details[open]"));
    await measure("refund-timeline-gap",lang,width,gap);
    assert.deepEqual(await api(path),before,"Read-only timeline changed report, handoff or comparison history");
    await click(run);
    assert(await js(exists(run+"[aria-expanded=false]:focus")+" && !"+exists("[data-refund-stage]")));
  }
  assert.deepEqual(await js("window.__timelineStatuses"),[200,200]);
  assert.deepEqual(await lookup("T-17"),original);
  const saved=await api(path);
  assert.equal(saved.comparisons.length,1);
  await leave();
  await serve(...args);
  await navigate("case/"+original.id,"en");
  assert.deepEqual(await api(path),saved);
  assert(await js(exists(run)+" && !"+exists(matched)));

  stage("Refund timeline · case changes while a successful reply is delayed");
  await holdResponse(endpoint,"body");
  await click(run);
  await wait("old report body held","window.__smokeHold.status===200");
  await publish();
  await releaseResponse();
  await wait("superseded result withheld",exists("[data-refund-timeline=stale]")+" && "+exists(reload+":not([hidden])"));
  assert(!await js(exists("[data-refund-stage]")));
  await click(reload);
  await wait("only ordinary comparisons remain",ready+" && !"+exists(panel)+" && "+exists(latest));
  assert.equal(await binding(),null);
  assert.equal((await api(path)).events.length,2);
  await leave();

  stage("Refund timeline · protected workspace and former reviewer");
  const policy=join(runtime,"timeline-access.json");
  const tokens=issueLocalTokens(policy,"--tenant","demo-eu");
  await serve("--state",join(runtime,"timeline-roles"),"--access",policy);
  await navigate("cases","zh",true);
  await signIn(tokens,"operator");
  await load();
  await observe();
  assert.equal(await binding(),null);
  assert(!await js(exists(panel)));
  const post={method:"POST",headers:{"X-CatchClaw-Session":"synthetic"},body:q(preview)};
  await js("localRequest("+q(endpoint)+","+q(post)+").catch(()=>null)");
  assert.deepEqual(await js("window.__timelineStatuses"),[403]);
  await click("#logout");
  await wait("no current login",exists(".login"));
  assert.equal(await js("fetch("+q(endpoint)+","+q({...post,credentials:"omit"})+").then(r=>r.status)"),401);
  await signIn(tokens,"reviewer");
  await wait("reviewer can compare",ready+" && "+exists(run));
  await addComparison();
  await holdResponse(endpoint,"body");
  await click(run);
  await wait("authorized reviewer response held","window.__smokeHold.status===200");
  await click("#logout");
  await signIn(tokens,"viewer");
  await js("document.getElementById('language').focus()");
  await releaseResponse();
  assert(await js(exists("#language:focus")+" && !"+exists(panel+",[data-refund-stage]")));
  assert.equal(await binding(),null);
  await click("#logout");
  await signIn(tokens,"admin");
  await wait("administrator preview",ready+" && "+exists(run));
  await publish();
  await click(run);
  await wait("stale preview rejected",exists("[data-refund-timeline=stale] [role=alert]:focus"));
  assert.equal(await js("window.__timelineStatuses.at(-1)"),409);
  assert.match(await textOf(panel),/案件已变化/);
  assert(!await js(exists("[data-refund-stage]")));
  await click(reload);
  await wait("new report after explicit reload",ready+" && !"+exists(panel)+" && "+exists(latest));
  await leave();
  report.cases.refundTimeline={windows:8,tracks:2,fullReplay:8,languages:["en","zh"],widths:[1440,320],
    casesChangedByReading:0,ordinaryHistoryRestored:true,stale:409,unauthorized:401,forbidden:403,
    lateReport:"ignored",lateReviewer:"ignored",simulatedManualRetry:[429,503]};
}
