import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

// Each journey uses a fresh local service. A second language must show the
// same observation time and disposition, even on a different page.
export async function continuityJourney(h) {
  await advisoryCorrection(h);
  await sourceNavigation(h);
  await caseCoverage(h);
  await archivePriorReceipts(h);
  await claimedReadback(h);
  await currentReceipts(h);
}

async function advisoryCorrection({ runtime, samples, stage, serve, leave, navigate, upload, lookup, wait,
                                    api, textOf, exists, matrix, chooseCase, report }) {
  stage("Shared advisory withdrawal and independent runtime history");
  await serve();
  await navigate("cases");
  const discovery=join(samples,"supply-discovery.json");
  const load=async(file,n)=>{
    await upload(file);
    await wait("committed report "+n,"document.querySelector('main .panel-title summary')?.innerText.includes("+JSON.stringify(String(n))+") && !!document.querySelector('.cases-table tbody')");
  };
  // Change only the vendor statement. The earlier runtime evidence must
  // never be reinterpreted as a second observation of the running version.
  async function statement(withdrawn) {
    const doc=JSON.parse(await readFile(discovery,"utf8"));
    doc.findings=doc.findings.slice(0,1);
    const f=doc.findings[0];
    assert.equal(f.deployment_id,"mcp-live");
    doc.at=doc.known_at=withdrawn?"2026-12-20T12:45:00Z":"2026-12-20T12:50:00Z";
    const proof=f.evidence.find(e=>e.role==="vendor");
    proof.observed_at=withdrawn?"2026-12-20T12:44:00Z":"2026-12-20T12:49:00Z";
    proof.observation_ref="sha256:"+(withdrawn?"5":"6").repeat(64);
    proof.source_run_ref="sha256:"+(withdrawn?"7":"8").repeat(64);
    doc.coverage.find(r=>r.role==="vendor").source_run_ref=proof.source_run_ref;
    if (withdrawn) {
      f.advisory.status="withdrawn";
      f.advisory.releases=[];
      f.decision="needs_evidence";
      f.reason_code="vendor_advisory_withdrawn";
    }
    const file=join(runtime,withdrawn?"withdrawn.json":"corrected.json");
    await writeFile(file,JSON.stringify(doc));
    await load(file,withdrawn?3:4);
  }
  async function totals() {
    const {groups}=await api("/api/advisories");
    const g=groups.find(r=>r.advisory_id==="DEMO-MCP-01");
    return [g.affected,g.pending,g.ready,g.reopened];
  }
  await load(discovery,1);
  await load(join(samples,"supply-mcp-repair.json"),2);
  assert.deepEqual(await totals(),[1,1,1,0]);
  const before=await lookup("mcp-secondary");
  await statement(true);
  const held=await lookup("mcp-secondary");
  assert.equal(held.at,before.at);
  assert.equal(held.decision,"needs_evidence");
  assert.equal(held.advisory_hold.local_decision,"affected");
  assert.equal(held.advisory_hold.vendor_at,"2026-12-20T12:44:00Z");
  assert.deepEqual(await totals(),[0,3,0,0]);
  assert.match(await textOf(".cases-table tbody"),/厂商已撤回公告/);
  await chooseCase("mcp-secondary");
  await wait("retained earlier observation",exists(".advisory-hold a"));
  await matrix("advisory-withdrawal",[1280,320],async lang=>{
    await wait("withdrawal translation",exists(".advisory-hold a"));
    const page=await textOf(".advisory-hold");
    assert.match(page,lang==="zh"?/厂商已撤回公告/:/vendor withdrew the advisory/);
    assert.match(page,/12:44/);
  });
  await navigate("cases");
  await statement(false);
  const corrected=await lookup("mcp-secondary");
  assert.equal(corrected.decision,"affected");
  assert.equal(corrected.id,before.id);
  assert(!corrected.advisory_hold);
  const result=await totals();
  assert.deepEqual(result,[1,2,0,0]);
  report.cases.advisoryCorrection={held:3,corrected:result,originalRetained:true};
  await leave();
}

async function sourceNavigation({ stage, serve, leave, navigate, wait, api, textOf, exists, matrix, js,
                                  rows, click, sampleModule, compareScenario, report }) {
  stage("Read-only source gaps, current task, claim and round changes");
  await serve();
  const all=()=>api("/api/checks");
  const target=name=>"[data-check-target="+name+"]";
  const focus=name=>"[data-check-focus="+name+"]";
  await sampleModule("feedsync",rows(target("not_started"),6));
  assert.equal((await all()).round,0);
  await navigate("checks");
  await click("[data-check=change]");
  await wait("first check",exists("[data-check=claim]"));
  const first=await all();
  assert(!first.enabled);
  await navigate("feedsync");
  await wait("five tasks and one lead",rows(target("task"),5)+" && "+rows(target("lead"),1));
  await click(target("task")+' a[aria-label$="unobserved-mcp"]');
  await wait("scoped task",exists(focus("task")));
  const old=await js("location.hash.slice(1)");
  const missing=first.tasks.find(t=>t.subject==="unobserved-mcp");
  await matrix("source-check",[1280,320],async()=>{
    const page=await textOf(focus("task"));
    assert.match(page,/12:01/);
    assert.match(page,/12:02/);
    assert(await js(exists(focus("task")+' a[href="#case/'+first.links[missing.id]+'"]')));
    assert(!await js(exists("[data-check=claim],[data-check=enable]")));
  });
  await navigate("feedsync");
  await wait("lead link",exists(target("lead")+" a"));
  await click(target("lead")+" a");
  await wait("unclaimed record",exists(focus("lead")));
  assert.match(await textOf(focus("lead")),/candidate-mcp/);
  assert(!await js(exists('main [data-check=claim],main a[href^="#case/"]')));
  assert.deepEqual((await all()).coverage,first.coverage);
  await click('main a[href="#checks"]');
  await wait("explicit claim",exists("[data-check=claim]"));
  await click("[data-check=claim]");
  await wait("new denominator","document.querySelector('.stats strong')?.innerText.endsWith(' / 6')");
  const claimed=await all();
  assert.equal(claimed.coverage.total,6);
  assert.equal(claimed.coverage.unclaimed,0);
  await navigate(old);
  await wait("outdated target",exists(focus("view_changed")));
  assert(!await js(exists('main a[href^="#case/"]')));
  await navigate("feedsync");
  await wait("claimed lead",exists(target("claimed")));
  await compareScenario("feedsync","interrupted",exists(target("preview")));
  assert(!await js(exists('a[href^="#checks/source/"]')));
  await navigate("checks");
  await wait("repair available",exists("[data-check=repair]"));
  await click("[data-check=repair]");
  await wait("profile changed",exists("[data-check=follow]"));
  await navigate("feedsync");
  await wait("observation mismatch",rows(target("window_changed"),5)+" || "+rows(target("window_changed"),6));
  assert(!await js(exists('a[href^="#checks/source/"]')));
  assert(!(await all()).enabled);
  report.cases.sourceNavigation={tasks:5,leads:1,oldLinkRejected:true,noScheduling:true};
  await leave();
}

async function caseCoverage({runtime,stage,serve,leave,navigate,api,wait,exists,matrix,click,measure,report,textOf}) {
  stage("Catalog, original cases, independent calls and explicit replay after restart");
  const current=async()=>(await api("/api/home")).overview.case_coverage;
  const start=async name=>{
    await navigate("home","zh");
    await wait("available exercise",exists("[data-exercise="+name+"]"));
    await click("[data-exercise="+name+"]");
    await click("[data-action=guided-start]");
    await wait("current evidence",exists(".case-coverage"));
  };
  await serve();
  await start("workspace");
  const w=await api("/api/home"), c=w.overview.case_coverage;
  assert.deepEqual([w.cases.length,c.eligible,c.separate,c.assets],[14,13,1,6]);
  assert(!c.business && !c.recheck);
  await matrix("case-coverage",[1280,320],async lang=>{
    const content=await textOf(".case-coverage");
    assert.match(content,/6 \/ 13/);
    assert.match(content,lang==="zh"?/未知/:/Unknown/);
  });
  await leave();
  const args=["--state",join(runtime,"mcp-evidence")];
  await serve(...args);
  await start("mcp");
  const baseline=await current();
  assert.deepEqual(baseline.business,{cases:2,calls:2,effects:2,delivered:1});
  const cases=await api("/api/cases");
  const button="[data-recheck=mcp]";
  for(const lang of ["zh","en"]) {
    await leave();
    await serve(...args);
    await navigate("home",lang);
    await wait("operator recheck",exists(button));
    const paused=await current();
    assert(!paused.business && paused.recheck);
    assert.equal(paused.assets,2);
    await measure("recheck-links",lang,320,".restore-links");
    await click(button);
    await wait("re-evaluated calls",exists('[data-impact="2/2/1"]'));
    assert.deepEqual(await current(),baseline);
    assert.deepEqual(await api("/api/cases"),cases);
    await navigate("home",lang);
    await wait("mapping active",exists('.case-coverage a[href="#impact"]'));
    await measure("linked-calls",lang,1280,".case-coverage");
  }
  report.cases.caseCoverage={eligible:13,assets:6,activity:1,restarts:2,...baseline.business};
  await leave();
}

async function archivePriorReceipts({ runtime, stage, serve, leave, navigate, api, click, js, wait,
                                      exists, upload, measure, report }) {
  stage("Separate current checks and prior round receipts");
  const archive="[data-check-archive=history]";
  const received="[data-archive-state=received]";
  const current=()=>api("/api/checks");
  for(const [lang,mode] of [["en","example"],["zh","file"]]) {
    const args=["--state",join(runtime,"receipt-"+mode)];
    await serve(...args);
    await navigate("checks",lang);
    await click("[data-check=change]");
    await wait("first gap",exists("[data-check=manual]")+" && document.querySelector('.stats strong')?.innerText==='4 / 5'");
    const first=await current();
    const original=await api("/api/checks/example");
    const archived=original.receipt.task_id;
    assert.equal(first.round,1);
    assert(first.tasks.some(task=>task.id===archived));
    await click("[data-check=manual]");
    await wait("earlier request",exists("[data-archive-state=waiting] [data-check=archive-example]"));
    const second=await current();
    const cases=await api("/api/cases");
    assert.equal(second.round,2);
    assert(!second.tasks.some(task=>task.id===archived));
    assert.equal(second.archive_status[archived],"waiting");
    await measure("earlier-check",lang,320,archive);
    if(mode==="example") await click("[data-check=archive-example]");
    else {
      const file=join(runtime,"round-one.json");
      await writeFile(file,JSON.stringify(original),{flag:"wx",mode:0o600});
      await upload(file,"input[data-check=archive-file]");
    }
    await wait("archived for original cycle",exists(received));
    assert(!await js(exists(received+" button")));
    const after=await current();
    assert.equal(after.archive_status[archived],"received");
    assert.equal(after.past_checks.length,1);
    const prior=after.past_checks[0];
    assert.equal(prior.task.id,archived);
    assert.equal(prior.round,1);
    assert(prior.receipt.observed_at && prior.receipt.received_at && prior.receipt.lag_ms>=0);
    assert.deepEqual(after.tasks,second.tasks);
    assert.deepEqual(after.coverage,second.coverage);
    assert.equal(after.coverage.verified,4);
    assert.equal(after.coverage.pending,1);
    assert.deepEqual(await api("/api/cases"),cases);
    await measure("archived-receipt",lang,1366,archive);
    await leave();
    await serve(...args);
    await navigate("checks",lang);
    await wait("receipt after restart",exists(received));
    assert.deepEqual((await current()).past_checks,after.past_checks);
    assert.deepEqual(await api("/api/cases"),cases);
    await measure("archived-receipt",lang,320,archive);
    await leave();
  }
  report.cases.archivedReceipts={round:1,currentRound:2,verified:4,pending:1,channels:["example","file"],restarts:2};
}

async function claimedReadback({runtime,stage,serve,leave,navigate,api,click,js,wait,exists,measure,report,textOf}) {
  stage("Reconcile a newly claimed entry and preserve the original gateway evidence");
  const current=()=>api("/api/checks");
  const result={};
  for(const [sample,decision,verified] of [["aligned","expected",5],["disputed","needs_evidence",4]]) {
    const args=["--state",join(runtime,"claimed-"+sample)];
    const selector=value=>"[data-claimed-gateway="+value+"]";
    const button="[data-check=gateway-"+sample+"]";
    await serve(...args);
    await navigate("checks","en");
    await click("[data-check=change]");
    await wait("unclaimed",exists("[data-check=claim]"));
    const first=await current();
    assert.deepEqual([first.coverage.total,first.coverage.unclaimed],[5,1]);
    assert(!first.gateway_task);
    await click("[data-check=claim]");
    await wait("eligible gateway request",exists(selector("waiting")+" "+button));
    const before=await current();
    assert.deepEqual([before.coverage.total,before.coverage.verified,before.coverage.pending],[6,4,2]);
    const task=before.tasks.find(t=>t.subject==="candidate-mcp");
    assert(task && before.gateway_task===task.id);
    assert(!before.claimed_gateway);
    await measure("claim-request-"+sample,"en",320,selector("waiting"));
    await click(button);
    await wait("gateway compared with registration and independent observation",exists(selector(decision)));
    const after=await current();
    const g=after.claimed_gateway;
    assert.equal(g.task_id,task.id);
    assert.equal(g.round,2);
    assert.equal(g.grant,before.grant);
    assert.equal(g.revision,"candidate-gateway-v1");
    assert.notEqual(g.external_ref,g.observation_ref);
    assert.equal(g.decision,decision);
    assert.equal(g.reason,sample==="aligned"?"controls_as_expected":"authentication_not_reconciled");
    assert.deepEqual([after.coverage.total,after.coverage.verified,after.coverage.pending],[6,verified,6-verified]);
    const original=v=>v.tasks.filter(t=>t.subject!=="candidate-mcp");
    assert.deepEqual(original(after),original(before));
    assert.equal(original(after).length,5);
    assert(!await js(exists(button)));
    const cases=await api("/api/cases");
    for(const lang of ["en","zh"]) {
      if (lang==="zh") await click("#language");
      await wait("current readback","document.documentElement.lang.startsWith("+JSON.stringify(lang)+") && "+exists("main[aria-busy=false] "+selector(decision)));
      const box=await textOf(selector(decision));
      assert.match(box,lang==="zh"?/认领入口的网关补证/:/Gateway evidence for the claimed entry/);
      assert.match(box,/candidate-mcp/);
      if(sample==="disputed") assert.match(box,lang==="zh"?/鉴权要求不一致/:/disagree on authentication/);
      await measure("claim-result-"+sample,lang,lang==="zh"?320:1366,selector(decision));
    }
    await leave();
    await serve(...args);
    await navigate("checks","zh");
    await wait("gateway receipt survived restart",exists(selector(decision)));
    assert.deepEqual((await current()).claimed_gateway,g);
    assert.deepEqual(await api("/api/cases"),cases);
    await click("[data-check=manual]");
    await wait("previous gateway result",exists(selector("historical")));
    const next=await current();
    assert.equal(next.round,3);
    assert.deepEqual(next.claimed_gateway,g);
    assert.deepEqual([next.coverage.verified,next.coverage.pending],[4,2]);
    assert(!await js(exists(button)));
    await measure("claim-history-"+sample,"zh",320,selector("historical"));
    result[sample]={decision,verified,pending:6-verified,originalEntriesUnchanged:5,nextRoundVerified:4};
    await leave();
  }
  report.cases.claimedReadback=result;
}

// Optional wall-clock run. Keep the server alive with a blank tab between
// checks. The ordinary suite exercises the same UI without a 15-minute delay.
export async function deadlineJourney({browser,runtime,stage,serve,leave,navigate,api,js,click,wait,until,exists,
                                       textOf,measure,ready,report,delay}) {
  stage("Server time, on-call escalation and current receipt expiry");
  const args=["--state",join(runtime,"actual-window")];
  const status=v=>"[data-current-receipt="+v+"]";
  const current=()=>api("/api/checks");
  await serve(...args);
  await navigate("checks","en");
  await click("[data-check=change]");
  await wait("current request",exists(status("waiting")));
  const first=await current();
  const initial=first.tasks.find(t=>t.subject==="unobserved-mcp");
  assert.equal(first.current_receipt.task_id,initial.id);
  const time=field=>Date.parse(initial[field]);
  assert.equal(time("due_at")-time("issued_at"),300000);
  assert.equal(time("expires_at")-time("issued_at"),900000);
  async function away(field) {
    await browser.call("Page.navigate",{url:"about:blank"});
    await wait("blank tab","location.href==='about:blank'");
    const remaining=time(field)-Date.now();
    assert(remaining>0 && remaining<=905000);
    await delay(remaining+250);
  }
  await away("due_at");
  const escalation=await until("5-minute on-call change",async()=>{
    const s=await current();
    return s.tasks.find(t=>t.id===initial.id && t.overdue);
  });
  assert.equal(escalation.assignee,"on-call");
  assert.equal((await current()).current_receipt.status,"waiting");
  await navigate("checks","zh");
  await wait("after on-call and before cutoff",exists(status("waiting")+" [data-check=current-example]"));
  await measure("current-on-call","zh",320,status("waiting"));
  await away("expires_at");
  assert.equal((await current()).current_receipt.status,"expired");
  await leave();
  await serve(...args);
  for(const [lang,width] of [["en",1280],["zh",320]]) {
    await navigate("checks",lang);
    await wait("expired current request",exists(status("expired")+" [data-check=current-retry]"));
    assert(!await js(exists("[data-check=current-example]")));
    assert.match(await textOf(status("expired")),lang==="zh"?/回执已过期/:/Receipt window closed/);
    await measure("current-expired",lang,width,status("expired"));
  }
  await click("[data-check=current-retry]");
  await wait("new current task",ready+" && "+exists(status("waiting")+" [data-check=current-example]"));
  const next=await current();
  assert.equal(next.round,2);
  assert.notEqual(next.current_receipt.task_id,initial.id);
  assert.equal(next.archive_status[initial.id],"expired");
  await click("[data-check=current-example]");
  await wait("new observation",exists(status("received")));
  assert.equal((await current()).coverage.verified,5);
  report.cases.receiptClocks={onCall:"waiting",expired:"expired",restored:true,original:initial.issued_at,
    onCallAt:initial.due_at,cutoff:initial.expires_at,newRequest:next.last_at,verified:5};
  await leave();
}

async function currentReceipts({stage,serve,leave,navigate,api,js,click,wait,exists,measure,textOf,ready,report}) {
  stage("Separate observation cutoffs, missing reports and revision gaps");
  const current=()=>api("/api/checks");
  const waiting="[data-current-receipt=waiting]";
  const example="[data-check=current-example]";
  const cutoff="[data-check=receipt-cutoff]";
  const due="[data-check=handoff-due]";
  const mismatch="[data-receipt-status=revision_mismatch][data-receipt-role=business]";
  const missing="[data-receipt-status=missing][data-receipt-role=external]";
  for(const [lang,width] of [["en",1280],["zh",320]]) {
    await serve();
    await navigate("checks",lang);
    await click("[data-check=change]");
    await wait("waiting on original task",exists(waiting+" "+example));
    const first=await current();
    const row=first.tasks.find(t=>t.id===first.current_receipt.task_id);
    assert.equal(row.subject,"unobserved-mcp");
    assert.equal(await js("document.querySelector('[data-check=receipt-cutoff]').title"),row.expires_at);
    assert.equal(await js("document.querySelector('[data-check=handoff-due]').title"),row.due_at);
    assert.match(await textOf(cutoff),lang==="zh"?/回执截止/:/Receipt cutoff/);
    assert.match(await textOf(due),lang==="zh"?/转值班时限/:/On-call deadline/);
    assert.match(await textOf(waiting),/15/);
    await measure("receipt-window",lang,width,waiting);
    await click(example);
    await wait("receipt matched the current task",exists("[data-current-receipt=received]"));
    const received=await current();
    assert.equal(received.current_receipt.task_id,row.id);
    assert.equal(received.current_receipt.status,"received");
    assert.equal(received.coverage.verified,5);
    assert(!await js(exists(example)));
    await measure("receipt-confirmed",lang,width,"[data-current-receipt=received]");
    await leave();
    // Leave the original gap open in a separate run. A reported check of
    // v2 must not be introduced as proof of business behavior on v3.
    await serve();
    await navigate("checks",lang);
    for (const [name,next] of [["change","repair"],["repair","follow"]]) {
      await click("[data-check="+name+"]");
      await wait("advance "+name,exists("[data-check="+next+"]"));
    }
    await click("[data-check=follow]");
    await wait("business revision mismatch",ready+" && "+exists(mismatch));
    const after=await current();
    assert.deepEqual([after.coverage.total,after.coverage.verified,after.coverage.pending],[5,3,2]);
    assert(!after.current_receipt);
    const expected=lang==="zh"?/已收到，修订不符/:/Received for a different revision/;
    const absent=lang==="zh"?/缺少此入口的回执/:/Missing receipt for this endpoint/;
    for(const [key,match] of [[mismatch,expected],[missing,absent]]) {
      await js("document.querySelector("+JSON.stringify(key)+").closest('details').open=true");
      assert.match(await textOf(key),match);
    }
    await measure("receipt-difference",lang,width,mismatch);
    await navigate("home",lang);
    await wait("two kinds of gaps",exists(".overview-checks "+mismatch)+" && "+exists(".overview-checks "+missing));
    assert.match(await textOf(".overview-checks "+mismatch),expected);
    assert.match(await textOf(".overview-checks "+mismatch),/agent-admin/);
    assert.match(await textOf(".overview-checks "+missing),/unobserved-mcp/);
    await measure("receipt-overview",lang,width,".overview-checks");
    await leave();
  }
  report.cases.currentReceipts={current:5,followUp:3,missing:1,wrongRevision:1};
}
