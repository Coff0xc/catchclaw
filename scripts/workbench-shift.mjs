import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {join} from "node:path";
import {historyChecks} from "./workbench-history.mjs";

// Only inside the isolated test document. Delay a real local read, without
// changing its payload, and count copy attempts without using the clipboard.
function watchBriefReads() {
  const probe=window.__shiftBrief={writes:0,reads:0};
  Object.defineProperty(navigator,"clipboard",{configurable:true,value:{writeText:async()=>{probe.writes++;}}});
  const send=window.fetch.bind(window);
  const wait=()=>new Promise(resolve=>{probe.release=()=>{delete probe.release;delete probe.hold;resolve();};});
  window.fetch=async(path,init)=>{
    if (probe.hold==="compare" && new Headers(init?.headers).get("X-CatchClaw-Brief")==="compare") await wait();
    const response=await send(path,init);
    if (path==="/api/shift") {
      probe.reads++;
      if (probe.hold==="reload") {
        delete probe.hold;
        const read=response.json.bind(response);
        response.json=async()=>{ const data=await read(); await wait(); return data; };
      }
    }
    return response;
  };
}

export async function shiftJourney({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,
                                    exists,measure,textOf,ready,api,lookup,report,expectRevoke}) {
  stage("First run, evidence-backed gateway and advisory walkthrough");
  const inspectHistory=historyChecks({api,click,exists,js,measure,navigate,ready,report,samples,stage,textOf,wait});
  const guide=await readFile(new URL("../docs/enterprise/guided-shift.md",import.meta.url),"utf8");
  const steps=["change","repair","follow","claim","discovery","upgrade","rollback"];
  const action=name=>"[data-shift-step="+name+"]";
  const selection=n=>n<7?action(steps[n]):"[data-shift=complete]";
  const next=async n=>{
    const failure=".shift-guide .notice[role=alert]:not([hidden])";
    await wait("guided step "+n,ready+" && "+exists(selection(n)+","+failure));
    assert(!await js(exists(failure)),"Step "+n+" was rejected. The shift still used an old revision.");
    const v=await api("/api/shift");
    assert.equal(v.done,n);
    assert.deepEqual(await js("(()=>{const meter=document.querySelector('.shift-meter');return [meter.value,meter.max]})()"),[n,steps.length]);
    assert.equal(v.next,steps[n]);
    assert.equal(Boolean(v.revision),n!==7);
    if (n) assert(await js(exists("[data-outcome=shift]:focus")));
    if (n<7) assert(!v.impact_revision && !await js(exists(impactOpen)));
    assert(!v.checks.enabled);
    return v;
  };
  // Opening even a summary without a designated recipient records an audited
  // read. The user must be able to take the next step without a manual reload.
  const briefFor=id=>"[data-handoff-summary='"+id+"']";
  const dialog="dialog.brief[open]";
  const done=dialog+" button:last-of-type";
  const probe="window.__shiftBrief";
  const watch=()=>js("("+watchBriefReads.toString()+")()");
  const posting=v=>{
    const options={method:"POST",headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Grant":String(v.checks.grant)},
      body:JSON.stringify({revision:v.revision})};
    return js("localRequest('/api/shift/"+v.next+"',"+JSON.stringify(options)+").then(response=>response.status)");
  };
  async function openBrief(id) {
    await click(briefFor(id));
    await wait("read-only handoff summary",exists(dialog+" textarea"));
    assert(!await js(exists(dialog+" [data-confirm-receipt]")));
  }
  async function betweenSteps(id,lang,width) {
    const prior=await api("/api/shift");
    const cases=await api("/api/cases");
    stage("Close a handoff before "+prior.next+" · "+lang);
    await openBrief(id);
    await measure("shift-brief-"+prior.next,lang,width,dialog);
    if (prior.done===1) await click(done);
    else await js("document.querySelector('dialog.brief').close()");
    await wait("same next action after closing",ready+" && !"+exists("dialog.brief")+" && "+exists(action(prior.next)+":enabled"));
    assert(await js(exists(briefFor(id)+":focus")),"Focus did not return to this case in the refreshed shift");
    const current=await api("/api/shift");
    assert.notEqual(current.revision,prior.revision,"Audited read did not rotate the shift revision");
    assert.deepEqual([current.state,current.done,current.next],[prior.state,prior.done,prior.next]);
    assert.equal(await posting(prior),409);
    assert.deepEqual(await api("/api/cases"),cases);
    // The next real click in the outer loop, without navigating away, must work.
  }
  const summary=async(name,lang)=>{
    const path="main [data-shift-deployment="+name+"] button";
    await click(path);
    await wait("handoff summary",exists("dialog.brief[open] textarea"));
    const text=await js("document.querySelector('dialog.brief textarea').value");
    assert(text.includes(name) && text.includes("owner-"+name) && text.includes("DEMO-MCP-01"));
    await measure("shift-summary",lang,390,"dialog.brief");
    await js("document.querySelector('dialog.brief').close()");
    await wait("dialog closed",ready+" && !"+exists("dialog.brief")+" && "+exists(path+":focus"));
  };
  const inspection=mode=>"[data-shift-inspection="+mode+"]";
  const impactOpen="[data-shift-impact=open]";
  const impactTotals='[data-shift-distinct="1/2/2/1"]';
  const proof=call=>"[data-shift-proof="+call+"]";
  async function blockedImpact(path,lang,locked=false) {
    if (locked) {
      await js("location.hash="+JSON.stringify("#"+path));
    } else await navigate(path,lang);
    await wait("unavailable business comparison",ready+" && "+exists(inspection("impact-unavailable")));
    assert(!await js(exists("[data-shift-call],[data-shift-distinct],"+impactOpen)));
    assert.doesNotMatch(await textOf("main"),/case-publisher|ledger-proof|worker-301/);
    await click(back);
    await wait("return from business comparison",ready+" && "+exists("[data-shift]"));
  }
  async function reviewImpact(lang,width,original,live,serviceArgs) {
    const before=await api("/api/shift"), cases=await api("/api/cases");
    stage("Guided business comparison · "+lang);
    assert.match(before.impact_revision,/^sha256:[a-f0-9]{64}$/,"Missing per-actor guided business revision");
    assert.equal(before.revision,undefined);
    const path="shift/impact/"+before.impact_revision;
    assert.equal(await textOf(impactOpen),lang==="zh"?"核对业务结果":"Check business outcomes");
    await click(impactOpen);
    await wait("distinct business impact",ready+" && "+exists(impactTotals));
    assert.equal(await js("location.hash"),"#"+path);
    assert.equal(await textOf("main h1"),lang==="zh"?"两案业务结果":"Business outcomes across two cases");
    assert.equal(await textOf(back),lang==="zh"?"返回交接":"Back to handoff");
    assert(!await js(exists(writeActions)));
    assert(await js(exists("[data-configured-only=case-analyst]")));
    assert.deepEqual(await js("Array.from(document.querySelectorAll('main .stat strong'),s=>s.textContent)"),["1","2","2","1"]);
    assert.deepEqual((await js("Array.from(document.querySelectorAll('main a.case-link'),a=>a.hash.split('/').pop())")).sort(),[original,live].sort());
    stage("Guided business evidence · "+lang);
    assert.doesNotMatch(await textOf("main"),/T-17|plugin-other|candidate-mcp/,"Unexpected business case");
    assert.match(await textOf(".page-head"),lang==="zh"?/业务损失/:/prove a loss/,"Missing scope guard");
    for (const w of [width===320?1440:320,width]) await measure("shift-impact",lang,w,".page-head");
    for (let i=0;i<2;i++) {
      const call="call-"+i;
      const box="[data-shift-call="+call+"]";
      const body=await textOf(box);
      for(const fact of [call,"case-publisher","task-301","operation-"+i,"root-301","worker-301","receipt-"+i,
        lang==="zh"?"授权范围内":"Within granted scope",i?(lang==="zh"?"未请求传输":"No transfer requested"):"delivery-0"]) assert(body.includes(fact),fact);
      assert.equal(body.includes("delivery-0"),!i);
      await click(proof(call)+" > summary");
      const evidence=await textOf(proof(call));
      for (const ref of ["shift-ingress-"+call,"shift-supply-"+call,"proof-planner","proof-worker","tool-proof-"+i,"ledger-proof-"+i]) {
        assert(evidence.includes(ref),ref);
      }
      assert.equal(evidence.includes("delivery-proof-0"),!i);
      const refs=["proof-planner","proof-worker","tool-proof-"+i,"ledger-proof-"+i];
      if(!i) refs.push("delivery-proof-0");
      assert(refs.slice(1).every((r,j)=>evidence.indexOf(r)>evidence.indexOf(refs[j])),"Evidence must follow the action timeline");
      if (!i) for (const w of [width===320?1440:320,width]) await measure("shift-impact-proof",lang,w,proof(call));
    }
    await click(staged("case",original));
    await expectInspection("case",original,"support-mcp");
    await js("history.back()");
    await wait("recomputed after back",ready+" && "+exists(impactTotals));
    await returnToStep(7);
    await blockedImpact("shift/impact/sha256:"+"0".repeat(64),lang);
    await blockedImpact(path+"/other",lang);
    if (serviceArgs.length) {
      await leave();
      await serve(...serviceArgs);
      await navigate(path,lang);
      assert(await js(exists(impactTotals)));
      await returnToStep(7);
    }
    assert.deepEqual(await api("/api/shift"),before);
    assert.deepEqual(await api("/api/cases"),cases);
    return path;
  }
  const staged=(mode,id)=>'a[href="#shift/'+mode+'/'+id+'"]';
  const back="[data-shift-return]";
  const writeActions="main .verify,main .handoff,main [data-shift-step],main [data-source],main button,main input";
  let inspections=0, unavailable=0;
  async function expectInspection(mode,id,subject,original=true) {
    const prefix="#shift/"+mode+"/"+id;
    await wait("guided "+mode+" "+subject,ready+" && "+exists(inspection(mode))+" && "+exists(back));
    assert.equal(await js("location.hash.split('/').slice(0,3).join('/')"),prefix);
    assert.equal(await textOf("main h1"),subject);
    assert(!await js(exists(writeActions)),"Guided inspection exposed ordinary controls");
    assert(await js(exists("#shift-link[aria-current=page]")));
    assert.equal(await js(exists('main a[href^="/api/reports/"]')),original);
    assert(await js(exists("main .history [aria-current=true]")));
    assert(await js("Array.from(document.querySelectorAll('main .history a')).every(a=>a.hash.startsWith("+JSON.stringify(prefix+"/")+"))"));
    assert(!await js(exists('main a[href^="#case/"],main a[href^="#review/"]')));
    inspections++;
  }
  async function returnToStep(n) {
    await click(back);
    await wait("return to current guided step",ready+" && location.hash==='#shift' && "+exists(selection(n)));
  }
  async function changedDuringHandoff(lang,width) {
    stage("Recheck the current case inside the guided shift · "+lang);
    await serve();
    await navigate("shift",lang);
    await click(action("change"));
    const first=await next(1);
    await js("window.__beforeShiftReload=true;location.reload()");
    await wait("same step after browser reload","!window.__beforeShiftReload && "+ready+" && "+exists(action("repair")));
    await watch();
    await openBrief(first.gateway.id);
    await js(probe+".hold='compare'");
    await click(dialog+" [data-brief-copy]");
    await wait("comparison not yet sent",probe+".release!==undefined");
    await click(done);
    await wait("comparison still pending","!"+exists("dialog.brief")+" && "+exists(action("repair")+":disabled"));
    assert.equal(await js(probe+".reads"),0,"Shift read raced the pending comparison");
    await js(probe+".release()");
    await wait("resumed after final audited read",ready+" && "+exists(briefFor(first.gateway.id)+":focus"));
    assert.equal(await js(probe+".reads"),1);
    assert.equal((await api("/api/shift")).done,1);
    // Change the case using another deliberate, current request while its
    // previous summary remains open. No click here can run the next step.
    for (const [n,name] of [[1,"support-mcp"],[5,"mcp-live"]]) {
      if (n===5) {
        for (let i=2;i<n;i++) {
          await click(action(steps[i]));
          await next(i+1);
        }
      }
      const id=(await lookup(name)).id;
      await openBrief(id);
      assert.equal(await posting(await api("/api/shift")),200);
      await click(dialog+" [data-brief-copy]");
      await wait("stale handoff",exists(dialog+" [data-brief-warning=stale]"));
      assert.equal(await js(probe+".writes"),0);
      assert.equal(await textOf(dialog+" [data-brief-refresh]"),lang==="zh"?"查看当前案件":"View current case");
      await measure("shift-brief-stale-"+n,lang,width,dialog);
      await click(dialog+" [data-brief-refresh]");
      await expectInspection("case",id,name);
      assert.equal(await js("location.hash"),"#shift/case/"+id);
      await returnToStep(n+1);
      assert.equal((await api("/api/shift")).done,n+1);
    }
    await leave();
  }
  async function stale(path,lang) {
    await navigate("shift/"+path,lang);
    assert(await js(exists(inspection("unavailable"))));
    assert(!await js(exists("main .history,main .lifecycle,main a[href^='/api/'],"+writeActions)));
    assert.match(await textOf("main h1"),lang==="zh"?/无法打开/:/no longer available/);
    unavailable++;
  }
  async function inspectStep(v,lang,width) {
    const n=v.done;
    const before=await api("/api/cases");
    const support=v.gateway.id, subject=v.gateway.subject;
    const selected=n<=4 ? ".shift-summary " : "[data-shift-deployment=mcp-live] ";
    const all=async name=>{for (const w of [width===320?1440:320,width]) await measure(name,lang,w,".page-head");};
    const review=async(id,name)=>{
      await click(selected+staged("review",id));
      await expectInspection("review",id,name);
      const reviewPage=await textOf("main .split");
      assert.match(reviewPage,lang==="zh"?/业务检查|业务用例/:/Business checks/);
      if (n===3 || n===7) {
        const first="main .history li:last-child a";
        const earlier=await js("document.querySelector("+JSON.stringify(first)+").hash");
        await click(first);
        await wait("read previous review",ready+" && "+exists('main .history a[aria-current=true][href="'+earlier+'"]'));
        await returnToStep(n);
        await navigate(earlier.slice(1),lang);
        await expectInspection("review",id,name);
        assert.equal(await js("document.querySelector('main .history a[aria-current=true]').hash"),earlier);
        assert.match(await textOf("main .page-head"),lang==="zh"?/重开/:/Reopened/);
        assert.match(await textOf("main"),lang==="zh"?/历史报告/:/earlier report/);
        assert.match(await textOf("main .split .stack:last-child .panel-inner > .badge.ok"),lang==="zh"?/建议关单/:/Closure recommended/);
      }
      await all(n<4?"shift-repair-"+n:"shift-advisory-"+n);
      const artifact=await js("document.querySelector('main .history a[aria-current=true]').hash.split('/').at(-1)");
      await click(".page-head [data-report-link=case]");
      await expectInspection("case",id,name);
      assert.equal(await js("location.hash"),"#shift/case/"+id+"/"+artifact);
      await returnToStep(n);
    };
    if (n===1) {
      assert(!v.gateway.reviewed);
      assert(!await js(exists(selected+staged("review",support))));
      await click(selected+staged("case",support));
      await expectInspection("case",support,subject);
      assert(!await js(exists('main a[href^="#shift/review/"]')));
      assert.match(await textOf(back),lang==="zh"?/返回值班演练/:/Back to guided shift/);
      assert.match(await textOf(".page-head small"),lang==="zh"?/演练下一步/:/Next in guided shift/);
      await all("shift-inspection");
      await js("history.back()");
      await wait("browser back to shift",ready+" && "+exists(selection(n)));
      await js("history.forward()");
      await expectInspection("case",support,subject);
      for (const locale of [lang==="zh"?"en":"zh",lang]) {
        await click("#language");
        await wait("translate case","document.documentElement.lang.startsWith("+JSON.stringify(locale)+") && "+ready);
        await expectInspection("case",support,subject);
        assert.match(await textOf(back),locale==="zh"?/返回值班演练/:/Back to guided shift/);
      }
      await returnToStep(n);
      await stale("review/"+support,lang);
      await returnToStep(n);
      await stale("case/"+support+"/missing",lang);
      await returnToStep(n);
    } else if (n<=3) {
      await review(support,subject);
    } else if (n===4) {
      for (const task of v.checks.tasks) {
        const id=v.checks.links[task.id];
        await click("[data-shift-task="+task.subject+"] "+staged("case",id));
        await expectInspection("case",id,task.subject);
        await returnToStep(n);
      }
    } else {
      for (const d of v.bulletin.deployments) {
        const id=d.case_id, name=d.deployment_id, box="[data-shift-deployment="+name+"] ";
        const hasReview=n>5 && name==="mcp-live";
        assert.equal(await js(exists(box+staged("review",id))),hasReview);
        if (hasReview) await review(id,name);
        else if (n===5) {
          await click(box+staged("case",id));
          await expectInspection("case",id,name);
          assert(!await js(exists(staged("review",id))));
          await returnToStep(n);
        }
      }
      if (n===5) {
        // A real workspace case outside this exercise must not be substituted.
        const other=await lookup("plugin-other");
        await stale("case/"+other.id,lang);
        await returnToStep(n);
      }
    }
    const after=await api("/api/shift");
    assert.deepEqual([after.state,after.done,after.next,after.revision],[v.state,n,v.next,v.revision]);
    assert.deepEqual(await api("/api/cases"),before,"Inspection changed the workspace");
    if (n===3 || n===7) {
      // Reading originals is audited and can rotate the step revision. Check
      // the saved progress after those reads and use the freshly loaded page.
      const id=n===3?support:v.bulletin.deployments.find(d=>d.deployment_id==="mcp-live").case_id;
      await inspectHistory("guided",id,lang,width);
      const resumed=await api("/api/shift");
      assert.deepEqual([resumed.state,resumed.done,resumed.next,resumed.impact_revision],[v.state,n,v.next,v.impact_revision]);
      assert.deepEqual(await api("/api/cases"),before);
    }
  }
  for (const [lang,width] of [["en",1440],["zh",320]]) {
    const instructions=guide.split('<a id="'+lang+'"></a>')[1]?.split('<a id="')[0];
    assert(instructions,"Missing guided shift instructions in "+lang);
    const args=lang==="en"?[]:["--state",join(runtime,"shift-state")];
    await serve(...args);
    await navigate("home",lang);
    assert(await js(exists('[data-exercise=shift][aria-pressed=true]')));
    assert(await js(exists('[data-exercise=workspace]')+" && "+exists("[data-action=load-reports]")));
    const wide=width===320?1440:320;
    for(const w of [wide,width]) await measure("shift-start",lang,w);
    await click("[data-action=guided-start]");
    const initial=await next(0);
    assert.equal(initial.cases,0);
    assert.equal(initial.checks.preview.targets.length,5);
    assert.match(await textOf(".shift .page-head"),lang==="zh"?/持久工作区/:/Temporary workspace/);
    for(const w of [wide,width]) await measure("shift-preview",lang,w);
    let original,live;
    for (const [i,step] of steps.entries()) {
      const heading=(await textOf("[data-outcome=shift]")).trim();
      const button=(await textOf(action(step))).trim();
      assert(instructions.includes("| "+(i+1)+". "+heading+" | "+button+" | "),"Guide and controls differ for "+lang+" "+step);
      await click(action(step));
      const v=await next(i+1);
      const c=v.checks.coverage;
      const support=await lookup("support-mcp");
      if (!i) {
        original=support.id;
        assert.deepEqual([c.verified,c.total,c.confirmed,c.expected,c.pending,c.unclaimed],[4,5,2,2,1,1]);
        const tasks=v.checks.tasks;
        assert.equal(tasks.find(t=>t.subject==="support-mcp").assignee,"team-support-mcp");
        assert.equal(tasks.find(t=>t.subject==="unobserved-mcp").decision,"needs_evidence");
      }
      assert.equal(v.gateway.id,original);
      assert.equal(v.gateway.decision,support.decision);
      if (i===1) assert.equal(support.decision,"ready_to_close");
      if (i>=2) {
        assert.equal(support.decision,"reopened");
        assert.equal(support.lifecycle.round,2);
      }
      if (i>=3) assert.deepEqual([c.total,c.unclaimed],[6,0]);
      assert.equal(await js("document.querySelectorAll('[data-shift-task]').length"),c.total);
      assert(!await js("document.querySelector('main').innerText.includes('undefined')"));
      if (i>=4) {
        const g=v.bulletin;
        assert.equal(g.advisory_id,"DEMO-MCP-01");
        assert.deepEqual([g.affected,g.pending,g.ready,g.reopened],[[2,1,0,0],[1,1,1,0],[2,1,0,1]][i-4]);
        const dep=g.deployments.find(d=>d.deployment_id==="mcp-live");
        if(i===4) live=dep.case_id;
        assert.equal(dep.case_id,live);
        assert.equal(dep.reopened,i===6);
        for (const d of g.deployments) {
          const text=await textOf("[data-shift-deployment="+d.deployment_id+"]");
          assert(text.includes(d.owner) && text.includes(lang==="zh"?d.action_zh:d.action_en));
        }
        for (const w of [wide,width]) await measure("shift-"+step,lang,w,"[data-shift-advisory]");
      } else {
        for (const w of [wide,width]) await measure("shift-"+step,lang,w,"[data-shift-ingress]");
      }
      await inspectStep(v,lang,width);
      if (i===1 || i===4) {
        const current=await api("/api/cases");
        if (lang==="zh") {
          await leave();
          await serve(...args);
        } else {
          await click("#home-link");
          await wait("overview with current reports",exists(".home"));
        }
        const subject=i===1?"support-mcp":"mcp-live", mode=i===1?"review":"case";
        const id=i===1?original:live;
        await navigate("shift/"+mode+"/"+id,lang);
        await expectInspection(mode,id,subject);
        await returnToStep(i+1);
        assert.deepEqual(await api("/api/cases"),current);
      }
      if (i===0 || i===4) await betweenSteps(i===0?original:live,lang,width);
    }
    await summary("mcp-live",lang);
    await js("window.scrollTo(0,0)");
    for(const w of [wide,width]) await measure("shift-complete",lang,w);
    const beforeHandoff=await reviewImpact(lang,width,original,live,args);
    await navigate("case/"+original,lang);
    const handoff=".handoff-controls";
    await wait("ordinary case handoff",ready+" && "+exists(handoff+" input[placeholder]"));
    await js("document.querySelector('.handoff-controls [data-handoff=assignee]').value='shift-lead';"+
      "document.querySelector('.handoff-controls input[placeholder]').value='SHIFT-01';void 0");
    await click(handoff+" button");
    await wait("assigned current shift",ready+" && document.querySelectorAll('.handoff-controls button').length===2");
    await js("document.querySelector('.handoff-controls input[placeholder]').value='SHIFT-02';void 0");
    await click(handoff+" button:last-child");
    await wait("handoff accepted",ready+" && document.querySelector('details[data-handoff=history]')?.textContent.includes('SHIFT-02')");
    await blockedImpact(beforeHandoff,lang);
    await wait("business comparison after handoff",ready+" && "+exists(impactOpen));
    await click(impactOpen);
    await wait("handoff preserved the distinct totals",ready+" && "+exists(impactTotals));
    const frozenPath=await js("location.hash.slice(1)");
    assert.notEqual(frozenPath,beforeHandoff);
    await returnToStep(7);
    // A schedule pauses the guide even though the same reports are still stored.
    await navigate("checks",lang);
    await js("document.querySelector('.plan input').value='3600'");
    await click("[data-check=enable]");
    await wait("schedule active",exists("[data-check=pause]"));
    await blockedImpact(frozenPath,lang);
    await stale("review/"+original,lang);
    await click(back);
    await wait("guided inspection paused",exists("[data-shift=paused]"));
    assert(!await js(exists("[data-shift-step]")));
    await leave();
    await serve();
    await navigate("home",lang);
    await click("[data-action=load-reports]");
    await wait("full case history",ready+" && workspace.cases.length===14");
    const cases=await api("/api/cases");
    await click("#shift-link");
    await wait("history guidance",exists("[data-shift=history]"));
    assert(!await js(exists("[data-shift-step]")));
    assert.deepEqual(await api("/api/cases"),cases);
    for (const w of [wide,width]) await measure("shift-history",lang,w);
    await blockedImpact(frozenPath,lang);
    await stale("case/"+original,lang);
    await click(back);
    await wait("full sample stays in history",exists("[data-shift=history]"));
    for (const id of [original,live]) await inspectHistory("ordinary",id,lang,width);
    // The ordinary deep links and the independent verifier remain available.
    await navigate("case/"+original,lang);
    assert(await js(exists("[data-source=repair]")));
    await click("[data-source=repair]");
    await wait("independent review",ready+" && location.hash.startsWith('#review/"+original+"/') && "+exists(".runs a"));
    assert(!await js(exists(back)));
    const deep=await js("location.hash.slice(1)");
    await navigate("cases",lang);
    await navigate(deep,lang);
    assert(await js(exists(".runs a")));
    assert.equal(await js("document.querySelector('main .history a[aria-current=true]').hash"),"#"+deep);
    assert.equal((await lookup("support-mcp")).decision,"reopened");
    await leave();
    await changedDuringHandoff(lang,width);
  }
  await serve("--reports",samples);
  await navigate("shift","en");
  assert(!await js(exists("#shift-link,[data-shift-step]")));
  assert.equal(await js("fetch('/api/shift').then(r=>r.status)"),404);
  await stale("case/"+(await lookup("support-mcp")).id,"en");
  assert.equal(await js("document.querySelector('[data-shift-return]').hash"),"#cases");
  for (const [lang,width] of [["en",1440],["zh",320]]) {
    for (const subject of ["support-mcp","mcp-live"]) {
      await inspectHistory("manifest",(await lookup(subject)).id,lang,width);
    }
  }
  await leave();

  const policy=join(runtime,"shift-access.json");
  const tokens=issueLocalTokens(policy);
  await serve("--access",policy,"--state",join(runtime,"protected-shift"));
  await navigate("shift","en",true);
  await signIn(tokens,"operator");
  await wait("protected guided steps",exists(action("change")));
  await click(action("change"));
  await wait("protected change",exists(action("repair")));
  await click(action("repair"));
  await wait("protected repair",exists(action("follow")));
  const gateway=await js("fetchJSON('/api/shift').then(v=>v.gateway)");
  await watch();
  await openBrief(gateway.id);
  await js(probe+".hold='reload'");
  await click(done);
  await wait("operator shift body held",probe+".release!==undefined");
  for (const role of ["viewer","reviewer"]) {
    await click("#logout");
    await signIn(tokens,role);
    await wait("read-only step",exists("[data-shift=active]"));
    assert(!await js(exists("[data-shift-step]")));
    assert.match(await textOf(".shift-guide"),/View only/);
    if (role==="viewer") {
      await js("document.querySelector('#language').focus();"+probe+".release()");
      await js("new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))");
      assert(await js(exists("#language:focus")),"Previous sign-in moved the new reader’s focus");
      assert(!await js(exists("dialog.brief,[data-handoff-summary],[data-shift-step]")));
      await measure("shift-viewer","en",320);
    }
    await click(".shift-summary "+staged("review",gateway.id));
    await expectInspection("review",gateway.id,gateway.subject,role==="reviewer");
    assert.equal(await js(exists("[data-checkpoint-artifact]")),role==="reviewer","Checkpoint details must follow original-evidence permission");
    await measure("shift-"+role+"-history","en",role==="viewer"?320:1440);
    const artifact=await js("document.querySelector('main .history a[aria-current=true]').hash.split('/').at(-1)");
    for (const mode of ["case","review"]) {
      await click(".page-head [data-report-link="+mode+"]");
      await expectInspection(mode,gateway.id,gateway.subject,role==="reviewer");
      assert.equal(await js("location.hash"),"#shift/"+mode+"/"+gateway.id+"/"+artifact);
    }
    await click(back);
    await wait("still read-only",ready+" && "+exists("[data-shift=active]"));
    assert(!await js(exists("[data-shift-step]")));
  }
  await click("#logout");
  await signIn(tokens,"operator");
  for (const step of steps.slice(2)) {
    await wait("remaining protected step "+step,ready+" && "+exists(action(step)));
    await click(action(step));
  }
  await wait("operator business comparison",ready+" && "+exists(impactOpen));
  await click(impactOpen);
  await wait("operator verified counts",ready+" && "+exists(impactTotals));
  const operatorRoute=await js("location.hash.slice(1)");
  await returnToStep(7);
  for (const role of ["viewer","reviewer","admin"]) {
    await click("#logout");
    await signIn(tokens,role);
    await wait("role-aware completed shift",ready+" && "+exists(selection(7)));
    assert.equal(await js(exists(impactOpen)),role==="admin");
    await blockedImpact(operatorRoute,"en",true);
  }
  await click(impactOpen);
  await wait("administrator verified counts",ready+" && "+exists(impactTotals));
  const adminRoute=await js("location.hash.slice(1)");
  assert.notEqual(adminRoute,operatorRoute);
  await returnToStep(7);
  await click("#checks-link");
  await wait("authorized source",ready+" && "+exists("[data-check=revoke]"));
  expectRevoke();
  await click("[data-check=revoke]");
  await wait("source grant revoked",ready+" && "+exists("[data-check=resume]"));
  await blockedImpact(adminRoute,"en",true);
  assert(await js(exists("[data-shift=paused]")));
  await click("#checks-link");
  await wait("renewal possible",ready+" && "+exists("[data-check=resume]"));
  await click("[data-check=resume]");
  await wait("grant renewed",ready+" && "+exists("[data-check=enable]"));
  await blockedImpact(adminRoute,"en",true);
  assert(!await js(exists(impactOpen)));
  await leave();
  report.cases.shiftBrief={languages:["en","zh"],closedBefore:["repair","upgrade"],oldRevision:409,
    delayedComparison:"waited",staleTargets:["support-mcp","mcp-live"],lateOperatorRead:"ignored"};
  report.cases.shiftImpact={cases:2,configuredOnly:1,calls:2,effects:2,delivered:1,
    writable:false,restart:"identical",afterHandoff:true,roles:["operator","admin"],blocked:["viewer","reviewer","old revision","revoked","renewed","other history"]};
  report.cases.shift={steps:steps.length,workflows:2,initial:[4,5],claimed:6,deployments:3,recurrences:2,
    inspections,unavailable,restarts:2,history:14,viewer:"read_only",reviewer:"read_only",manifest:"unchanged"};
}
