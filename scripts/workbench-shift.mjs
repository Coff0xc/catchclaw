import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {join} from "node:path";

export async function shiftJourney({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,
                                    exists,measure,textOf,ready,api,lookup,report}) {
  stage("First run, evidence-backed gateway and advisory walkthrough");
  const guide=await readFile(new URL("../docs/enterprise/guided-shift.md",import.meta.url),"utf8");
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
  const inspection=mode=>"[data-shift-inspection="+mode+"]";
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
      await click(".page-head "+staged("case",id));
      await expectInspection("case",id,name);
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
    }
    await summary("mcp-live",lang);
    await js("window.scrollTo(0,0)");
    for(const w of [wide,width]) await measure("shift-complete",lang,w);
    // A schedule pauses the guide even though the same reports are still stored.
    await navigate("checks",lang);
    await js("document.querySelector('.plan input').value='3600'");
    await click("[data-check=enable]");
    await wait("schedule active",exists("[data-check=pause]"));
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
    await stale("case/"+original,lang);
    await click(back);
    await wait("full sample stays in history",exists("[data-shift=history]"));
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
  }
  await serve("--reports",samples);
  await navigate("shift","en");
  assert(!await js(exists("#shift-link,[data-shift-step]")));
  assert.equal(await js("fetch('/api/shift').then(r=>r.status)"),404);
  await stale("case/"+(await lookup("support-mcp")).id,"en");
  assert.equal(await js("document.querySelector('[data-shift-return]').hash"),"#cases");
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
  for (const role of ["viewer","reviewer"]) {
    await click("#logout");
    await signIn(tokens,role);
    await wait("read-only step",exists("[data-shift=active]"));
    assert(!await js(exists("[data-shift-step]")));
    assert.match(await textOf(".shift-guide"),/View only/);
    if (role==="viewer") await measure("shift-viewer","en",320);
    await click(".shift-summary "+staged("review",gateway.id));
    await expectInspection("review",gateway.id,gateway.subject,role==="reviewer");
    await measure("shift-"+role+"-history","en",role==="viewer"?320:1440);
    await click(back);
    await wait("still read-only",ready+" && "+exists("[data-shift=active]"));
    assert(!await js(exists("[data-shift-step]")));
  }
  await leave();
  report.cases.shift={steps:steps.length,workflows:2,initial:[4,5],claimed:6,deployments:3,recurrences:2,
    inspections,unavailable,restarts:2,history:14,viewer:"read_only",reviewer:"read_only",manifest:"unchanged"};
}
