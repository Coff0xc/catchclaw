import assert from "node:assert/strict";
import {join} from "node:path";

export async function shiftJourney({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,
                                    exists,measure,textOf,ready,api,lookup,report}) {
  stage("First run, evidence-backed gateway and advisory walkthrough");
  const steps=["change","repair","follow","claim","discovery","upgrade","rollback"];
  const action=name=>"[data-shift-step="+name+"]";
  const selection=n=>n<7?action(steps[n]):"[data-shift=complete]";
  const next=async n=>{
    await wait("guided step "+n,ready+" && "+exists(selection(n)));
    const v=await api("/api/shift");
    assert.equal(v.done,n);
    assert.equal(v.next,steps[n]);
    assert.equal(Boolean(v.revision),n!==7);
    if (n) assert(await js(exists("[data-outcome=shift]:focus")));
    assert(!v.checks.enabled);
    return v;
  };
  const summary=async(name,lang)=>{
    const path="main [data-shift-deployment="+name+"] button";
    await click(path);
    await wait("handoff summary",exists("dialog.brief[open] textarea"));
    const text=await js("document.querySelector('dialog.brief textarea').value");
    assert(text.includes(name) && text.includes("owner-"+name) && text.includes("DEMO-MCP-01"));
    await measure("shift-summary",lang,390,"dialog.brief");
    await js("document.querySelector('dialog.brief').close()");
    await wait("dialog closed","!"+exists("dialog.brief"));
  };
  for (const [lang,width] of [["en",1440],["zh",320]]) {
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
      if (i===1 || i===4) {
        const current=await api("/api/cases");
        if (lang==="zh") {
          await leave();
          await serve(...args);
        } else {
          await click("#home-link");
          await wait("overview with current reports",exists(".home"));
        }
        await navigate("shift",lang);
        await wait("resume step",exists(selection(i+1)));
        assert.deepEqual(await api("/api/cases"),current);
      }
    }
    await summary("mcp-live",lang);
    await js("window.scrollTo(0,0)");
    for(const w of [wide,width]) await measure("shift-complete",lang,w);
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
    await leave();
  }
  await serve("--reports",samples);
  await navigate("shift","en");
  assert(!await js(exists("#shift-link,[data-shift-step]")));
  assert.equal(await js("fetch('/api/shift').then(r=>r.status)"),404);
  await leave();

  const policy=join(runtime,"shift-access.json");
  const tokens=issueLocalTokens(policy);
  await serve("--access",policy,"--state",join(runtime,"protected-shift"));
  await navigate("shift","en",true);
  await signIn(tokens,"operator");
  await wait("protected guided steps",exists(action("change")));
  await click(action("change"));
  await wait("protected change",exists(action("repair")));
  await click("#logout");
  await signIn(tokens,"viewer");
  await wait("read-only step",exists("[data-shift=active]"));
  assert(!await js(exists("[data-shift-step]")));
  assert.match(await textOf(".shift-guide"),/View only/);
  await measure("shift-viewer","en",320);
  await leave();
  report.cases.shift={steps:steps.length,workflows:2,initial:[4,5],claimed:6,deployments:3,recurrences:2,
    restarts:2,history:14,viewer:"read_only",manifest:"unchanged"};
}
