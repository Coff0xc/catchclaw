// Run via workbench-smoke.mjs --scale. Only the generated #271 corpus is in scope.
import assert from "node:assert/strict";
import { findDeployment } from "./workbench-deployment.mjs";
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

const q = JSON.stringify;
const subject = i => "scale-" + String(i).padStart(4,"0");
const decision = i => i%10 < 4 ? "confirmed_risk" : i%10 < 6 ? "needs_evidence" : "expected";
const first = ".inbox-item .case-link";
const table = ".cases-table .case-link";
const field = ".filters input[type=search]";
const picker = "main input[type=file]";
const current = ".history a[aria-current=true]";
const text = sel => "document.querySelector("+q(sel)+")?.textContent";
const round = v => Number(v.toFixed(2));

async function fixture(base,n,count) {
  const files=[], dates=[];
  let bytes=0;
  for(let i=1;i<=count;i++) {
    const path=join(base,String(n),"report-0"+i+".json");
    assert.equal(await realpath(path),path,"Use the exported files inside the generated directory");
    const data=await readFile(path);
    const r=JSON.parse(data);
    assert.equal(r.schema,"catchclaw.ingress-risk/v1");
    assert.equal(r.tenant_id,"example-enterprise");
    assert.equal(r.region,"eu-demo");
    assert.deepEqual(r.scope,{environment:"prod-sim",connector:"public-ingress"});
    assert.equal(r.at,"2026-12-20T12:0"+i+":00Z");
    assert.equal(r.findings.length,n);
    r.findings.forEach((f,j)=>{
      assert.equal(f.endpoint_id,subject(j));
      assert.equal(f.asset.binding_id,"binding-"+subject(j).slice(-4));
      assert.equal(f.asset.owner_ref,"scale-team-"+(j%5));
      assert.equal(f.decision,decision(j));
    });
    dates.unshift(r.at);
    files.push(path);
    bytes+=data.length;
  }
  return {files,dates,bytes};
}

// No polling over the debugging transport on the page clock. The condition must
// hold on a rendered frame, then survive another animation frame.
function onScreen(ready,condition) {
  return `async start=>{
    const ok=()=> (`+ready+`) && (`+condition+`);
    while (performance.now()-start<12000) {
      await new Promise(requestAnimationFrame);
      if(!ok()) continue;
      await new Promise(requestAnimationFrame);
      if(ok()) return performance.now()-start;
    }
    return -1;
  }`;
}

export async function scaleJourney({directory,fullList,browser,stage,serve,leave,viewport,navigate,
    api,js,ready,wait,exists,measure,visibleContent,report}) {
  const base=await realpath(directory);
  report.cases.scaleList=fullList ? "full" : "paged";
  const results=report.cases.scale=[];
  async function timed(selector,condition,value) {
    const elapsed=await js(`(async()=>{
      const node=document.querySelector(`+q(selector)+`);
      if(!node || node.disabled || !node.getClientRects().length) return -1;
      const start=performance.now();
      `+(value===undefined ? "node.click();" :
        "node.value="+q(value)+"; node.dispatchEvent(new Event('input',{bubbles:true}));")+`
      return (`+onScreen(ready,condition)+`)(start);
    })()`);
    assert(Number.isFinite(elapsed) && elapsed>=0,"No fresh view for "+selector);
    await visibleContent();
    return round(elapsed);
  }
  // The narrow header collapses the navigation panel after every route.
  async function openMenu() {
    await js("document.querySelector('#nav-toggle[aria-expanded=false]')?.getClientRects().length && document.querySelector('#nav-toggle').click()");
  }
  async function upload(files) {
    const {root}=await browser.call("DOM.getDocument");
    const {nodeId}=await browser.call("DOM.querySelector",{nodeId:root.nodeId,selector:picker});
    assert(nodeId,"Missing report import");
    // Start at the real change event. Browser file selection and CDP setup
    // happen before that, not inside the measured import.
    await js(`document.querySelector(`+q(picker)+`).addEventListener("change",()=>{
        window.__scaleImport=(`+onScreen(ready,text(first)+"==='scale-0000' && document.querySelector('.inbox-item .case-link').getClientRects().length")+`)(performance.now());
      },{capture:true,once:true})`);
    await browser.call("DOM.setFileInputFiles",{nodeId,files});
    const elapsed=await js("window.__scaleImport");
    assert(Number.isFinite(elapsed) && elapsed>=0,"Import did not yield the first actionable case");
    await visibleContent();
    return round(elapsed);
  }
  async function detail(c,dates) {
    const events=(await api("/api/cases/"+c.id)).events;
    assert.deepEqual(events.map(e=>e.at),dates);
    assert(events.every(e=>e.decision===c.decision));
    const paths=events.map(e=>"#case/"+c.id+"/"+e.artifact);
    assert.deepEqual(await js("Array.from(document.querySelectorAll('.history a'),a=>a.hash)"),paths);
    assert.equal(await js("document.querySelector("+q(current)+")?.hash"),paths[0]);
    return paths.at(-1);
  }
  // Check reachability outside the timings. Return to the full list instead
  // of walking the pages before the measured search for a later deployment.
  async function verifyAll(cases, target, width) {
    await openMenu();
    await timed("#cases-link",exists(field)+" && "+exists(table));
    const page=()=>js("Array.from(document.querySelectorAll("+q(table)+"),a=>a.textContent)");
    const forward=".case-pager button:last-child", back=".case-pager button:first-child";
    const n=cases.size;
    const paged=await js("!!document.querySelector('.case-pager')");
    if(fullList) {
      assert(!paged,"Expected a build with the original unpaged list");
      assert.deepEqual((await page()).sort(),[...cases.keys()].sort());
      return 1;
    }
    assert(paged,"Missing list controls");
    assert(await js("Array.from(document.querySelectorAll('.cases-table tbody tr')).every(row=>{"+
      "const badge=row.querySelector('.compact-owner'); return badge && badge.textContent.includes(row.cells[2].textContent)"+
      " && (!!badge.getClientRects().length)==="+(width===390)+";})"),"Owner missing or duplicated");
    const count=Math.ceil(n/50);
    const seen=[];
    const shown=await js("!!document.querySelector('.case-pager')?.getClientRects().length");
    assert.equal(shown,n>50,"Page controls do not match the filtered list");
    for(let i=0;i<count;i++) {
      if(i) await js("document.querySelector("+q(forward)+").click()");
      const names=await page();
      assert.equal(names.length,Math.min(50,n-seen.length));
      if(i===0 && n===500) assert(!names.includes(target.subject),"Expected a later risk");
      seen.push(...names);
      assert.equal(await js("document.querySelector("+q(back)+").disabled"),i===0);
      assert.equal(await js("document.querySelector("+q(forward)+").disabled"),i===count-1);
    }
    assert.deepEqual([...seen].sort(),[...cases.keys()].sort(),"Every authorized case appears once");
    if(count>1) {
      assert(await js("document.activeElement.matches("+q(back)+")"));
      await js("document.querySelector("+q(back)+").click()");
      assert.deepEqual(await page(),seen.slice((count-2)*50,(count-1)*50));
      await js("document.querySelector('.table-wrap + .case-pager button:last-child').click()");
      assert(await js("document.activeElement.matches('.results')"));
      assert.deepEqual(await page(),seen.slice((count-1)*50));
    }
    await timed(field,listOf(target),target.subject);
    assert(!await js("document.querySelector('.case-pager').getClientRects().length"));
    await timed(field,"document.querySelectorAll("+q(table)+").length==="+Math.min(50,n),"");
    assert.deepEqual(await page(),seen.slice(0,50),"Clearing the filter returns to page one");
    await js("(()=>{const stateField=document.querySelector('.filters label:last-child select'); stateField.value='pending'; stateField.dispatchEvent(new Event('change'))})()");
    const pending=seen.filter(name=>cases.get(name).decision==="needs_evidence");
    assert.deepEqual(await page(),pending.slice(0,50));
    await timed(field,"document.querySelectorAll("+q(table)+").length==="+(n/10),"scale-team-4");
    assert.deepEqual(await page(),pending.filter(name=>cases.get(name).owner==="scale-team-4"));
    await timed(field,"document.querySelector('.empty')?.getClientRects().length && !document.querySelector("+q(table)+")","missing-case");
    return count;
  }
  const detailOf=c=>"location.hash==="+q("#case/"+c.id)+" && "+text(".page-title h1")+"==="+q(c.subject)+" && "+exists(current);
  const listOf=c=>text(table)+"==="+q(c.subject)+" && document.querySelectorAll("+q(table)+").length===1";
  for(const n of [10,100,500]) for(const reports of [1,3]) {
    const {files,dates,bytes}=await fixture(base,n,reports);
    for(const lang of ["en","zh"]) for(const width of [1440,390]) {
      const key="scale-"+n+"x"+reports;
      stage("#272 "+key+" "+lang+" "+width);
      const ms={};
      const started=performance.now();
      await serve();
      await viewport(width);
      ms.setup=round(performance.now()-started);
      const nav=performance.now();
      await navigate("home",lang);
      await wait("report picker",exists(picker)+" && "+exists(".choices button:not(:disabled)"));
      ms.navigate=round(performance.now()-nav);
      ms.import=await upload(files);
      await measure(key+"-home",lang,width);
      const w=await api("/api/home");
      assert.equal(w.reports,reports);
      assert.equal(w.cases.length,n);
      const cases=new Map(w.cases.map(c=>[c.subject,c]));
      assert.equal(cases.size,n);
      for(let i=0;i<n;i++) {
        const c=cases.get(subject(i));
        assert.equal(c?.kind,"ingress");
        assert.equal(c.owner,"scale-team-"+(i%5));
        assert.equal(c.decision,decision(i));
        assert.equal(c.at,dates[0]);
      }
      const top=cases.get(subject(0)), target=cases.get(subject(n-7));
      ms.firstDetail=await timed(first,detailOf(top));
      await detail(top,dates);
      await openMenu();
      await timed("#home-link",text(first)+"==="+q(top.subject));
      ms.refresh=await timed(".home .page-head button","!node.isConnected && "+text(first)+"==="+q(top.subject));
      await openMenu();
      ms.list=await timed("#cases-link",exists(field)+" && "+exists(table));
      await measure(key+"-cases",lang,width);
      ms.filter=await timed(field,listOf(target),target.subject);
      ms.targetDetail=await timed(table,detailOf(target));
      const oldest=await detail(target,dates);
      if(reports>1) ms.history=await timed(".history li:last-child a",
        "location.hash==="+q(oldest)+" && document.querySelector("+q(current)+")?.hash==="+q(oldest));
      await measure(key+"-detail",lang,width);
      const pages=await verifyAll(cases,target,width);
      // Leave the archived subject-search timer unchanged. Exercise the
      // separate deployment lookup after all measured interactions.
      if (!fullList && n===500 && reports===3) {
        await findDeployment({navigate,js,wait,exists,ready,api,measure},target,lang,width);
      }
      results.push({deployments:n,reports,bytes,cases:n,events:n*reports,lang,width,pages,ms});
      await leave();
    }
  }
  assert.equal(results.length,24);
}
