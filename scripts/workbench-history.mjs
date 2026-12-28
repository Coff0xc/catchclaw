// Part of workbench-smoke.mjs --shift-only. Only local synthetic reports
// already authorized by the workbench are read, via the existing CDP context.
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {join} from "node:path";

export function historyChecks({api,click,exists,js,measure,navigate,ready,report,samples,stage,textOf,wait}) {
  const results=report.cases.historyNavigation=[];
  const q=JSON.stringify;
  const shown='main .history a[aria-current="true"]';
  const jump=key=>'.page-head [data-report-link="'+key+'"]';
  const utc=value=>value.replace("T"," ").replace(/Z$/," UTC");
  const noReview=lang=>lang==="zh"?"这份报告没有对应的修复复核。":"This report has no repair review.";

  return async function inspect(mode,id,lang,width) {
    const guided=mode==="guided", manifest=mode==="manifest";
    const c=await api("/api/cases/"+id);
    stage("Report continuity · "+mode+" · "+c.subject+" · "+lang);
    const repair=c.events.find(e=>e.review && e.decision==="ready_to_close");
    const original=c.events.at(-1);
    const latest=c.events[0];
    assert(repair && !original.review && latest.review);
    assert.equal(latest.decision,"reopened");
    assert.equal(new Set([original,repair,latest].map(e=>e.artifact)).size,3);
    const root=guided?"#shift/":"#";
    const path=(view,e)=>root+view+"/"+id+(e?"/"+e.artifact:"");
    const item=(view,e)=>'.history a[href="'+path(view,e)+'"]';
    const labels=lang==="zh" ?
      {confirmed_risk:"风险已确认",affected:"受影响",ready_to_close:"建议关单",reopened:"案件已重开"} :
      {confirmed_risk:"Risk confirmed",affected:"Affected",ready_to_close:"Closure recommended",reopened:"Reopened"};
    const writes="main .handoff-controls,main .verify,main [data-source],main [data-shift-step]";
    const waitFor=(view,e)=>wait(mode+" "+view+" "+e.artifact,ready+" && "+exists(shown+'[href="'+path(view,e)+'"]'));
    const checked=async(view,e)=>{
      await waitFor(view,e);
      const facts='main [data-report-facts="'+e.artifact+'"]';
      const values=await js("Array.from(document.querySelectorAll("+q(facts+" dd")+"),d=>d.textContent).slice(0,3)");
      assert.deepEqual(values,[labels[e.decision],utc(e.at),utc(e.known_at)]);
      assert.equal(await textOf(".page-head .badge"),labels.reopened);
      if (guided || manifest) assert(!await js(exists(writes)));
      const href=await js("document.querySelector("+q(facts+" a")+").getAttribute('href')");
      assert.equal(href,"/api/reports/"+e.artifact);
      assert.equal(await js(exists(jump("current"))),e!==latest);
      const provenance=c.checkpoint_evidence.find(report=>report.artifact===e.artifact);
      assert(provenance,"The selected report has no checkpoint provenance");
      const panel='main [data-checkpoint-artifact="'+e.artifact+'"]';
      assert.deepEqual(await js("Array.from(document.querySelectorAll("+q(panel+" [data-checkpoint]")+"),r=>r.dataset.checkpoint)"),
        provenance.checkpoints.map(checkpoint=>checkpoint.stage));
      for (const checkpoint of provenance.checkpoints) {
        const section=panel+' [data-checkpoint="'+checkpoint.stage+'"]';
        assert.deepEqual(await js("Array.from(document.querySelectorAll("+q(section+" dd")+"),d=>d.textContent)"),
          [utc(checkpoint.at),utc(checkpoint.known_at)]);
        assert.deepEqual(await js("Array.from(document.querySelectorAll("+q(section+" tbody tr")+"),r=>[r.cells[0].querySelector('small').textContent,r.cells[1].textContent,r.cells[3].textContent])"),
          checkpoint.evidence.map(ref=>[ref.source_id,ref.observation,utc(ref.observed_at)]));
      }
      return href;
    };
    // The response is valid UTF-8 JSON. Compare the original strings before
    // parsing, including whitespace and line endings. Never log report data.
    const readOriginal=async href=>{
      const raw=await js("localRequest("+q(href)+").then(r=>r.ok?r.text():null)");
      assert(typeof raw==="string" && raw.length>0,"No original report returned");
      return raw;
    };
    const visit=async(view,e)=>{
      const selector=jump(view);
      assert.equal(await js("document.querySelector("+q(selector)+").hash"),path(view,e));
      await click(selector);
      const href=await checked(view,e);
      assert.equal(await js("location.hash"),path(view,e));
      return href;
    };

    if (!guided) await navigate("cases",lang);
    const entry=(guided?"main ":".cases-table ")+'a[href="'+path("case")+'"]';
    await click(entry);
    await waitFor("case",latest);
    await click(item("case",repair));
    const href=await checked("case",repair);
    const raw=await readOriginal(href);
    const parsed=JSON.parse(raw);
    assert.deepEqual([parsed.decision,parsed.readback.at,parsed.readback.known_at],[repair.decision,repair.at,repair.known_at]);
    // The guided gateway is produced by dispatch. Its bytes are independent
    // of the sample directory. The other journeys load the original fixtures.
    if (!guided || c.kind==="supply") {
      const sample=await readFile(join(samples,c.kind+"-mcp-repair.json"),"utf8");
      assert(raw===sample,"Repair bytes differ from the loaded sample");
    }
    assert.equal(await textOf(jump("current")),lang==="zh"?"查看当前案件":"View current case");
    const reviewed=await visit("review",repair);
    assert(await readOriginal(reviewed)===raw,"Review opened another report");
    await measure("history-"+mode+"-"+c.kind,lang,width,".page-head");
    const details=await visit("case",repair);
    assert(await readOriginal(details)===raw,"Case opened another report");
    await js("history.back()");
    await checked("review",repair);
    await js("history.forward()");
    await checked("case",repair);
    await click(item("case",original));
    await checked("case",original);
    assert((await textOf(".page-head")).includes(noReview(lang)));
    assert(!await js(exists(jump("review"))));
    await click(jump("current"));
    const current=await checked("case",latest);
    assert.equal(await js("location.hash"),path("case"));
    const currentRaw=await readOriginal(current);
    assert(raw!==currentRaw,"Repair and recurrence returned identical bytes");
    const recurrence=JSON.parse(currentRaw);
    assert.deepEqual([recurrence.decision,recurrence.follow_up.at,recurrence.follow_up.known_at],
      [latest.decision,latest.at,latest.known_at]);
    const checkpoints=c.checkpoint_evidence.find(report=>report.artifact===latest.artifact).checkpoints;
    assert.deepEqual(checkpoints.map(checkpoint=>[checkpoint.stage,checkpoint.at,checkpoint.known_at]),[
      ["baseline",recurrence.baseline.at,recurrence.baseline.known_at],
      ["readback",recurrence.readback.at,recurrence.readback.known_at],
      ["follow_up",recurrence.follow_up.at,recurrence.follow_up.known_at]
    ]);
    assert(checkpoints[1].evidence.some(ref=>ref.role==="business"));
    assert(!checkpoints[2].evidence.some(ref=>ref.role==="business"));

    const noLeak="main .history,main [data-report-facts],main a[href^='/api/'],"+writes;
    for (const malformed of [path("case",repair)+"/extra",path("case")+"/"]) {
      await js("window.__smokePreviousView=document.querySelector('main').firstElementChild;location.hash="+q(malformed));
      await wait("reject malformed report link","!window.__smokePreviousView.isConnected && location.hash==="+q(malformed)+" && "+
        exists(guided?'main [data-shift-inspection="unavailable"]':"main .message[role=alert]"));
      await js("delete window.__smokePreviousView");
      assert(!await js(exists(noLeak)));
    }
    await navigate(path("case").slice(1)+"/r999",lang);
    assert(!await js(exists(noLeak)),"An unavailable report fell back to the latest");
    await navigate(path("review",original).slice(1),lang);
    assert((await textOf("main")).includes(noReview(lang)));
    assert(!await js(exists(noLeak)),"A discovery-only link silently selected another review");
    if (guided) {
      await click("[data-shift-return]");
      await wait("resume shift after history",ready+" && location.hash==='#shift' && "+exists("[data-shift]"));
    }
    assert.deepEqual(await api("/api/cases/"+id),c,"Inspection changed saved case evidence");
    results.push({mode,subject:c.subject,lang,width,originalBytes:"same",cutoffs:"same",checkpointEvidence:"matched",current:"reopened",unavailable:"blocked"});
  };
}
