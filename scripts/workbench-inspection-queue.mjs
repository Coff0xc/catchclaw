import assert from "node:assert/strict";
import { join } from "node:path";

const q = JSON.stringify;
const summary = "[data-inspection-queue]";
const payment = "a[data-inspection-link=refund]";
const selected = "[data-inspection-selected=true]";
const stale = "[data-inspection-stale]";
const key = "PAY-421";

export async function inspectionQueueJourney({runtime,stage,serve,leave,navigate,click,js,wait,exists,ready,
  textOf,measure,api,report,viewport}) {
  const href = sel=>js("document.querySelector("+q(sel)+")?.hash");
  const type = (sel,value)=>js("(()=>{const f=document.querySelector("+q(sel)+");f.value="+q(value)+
    ";f.dispatchEvent(new Event('input',{bubbles:true}));})()");
  const filter = name=>"[data-filter="+name+"]";
  const valid = selector=>ready+" && "+exists(selector);
  const all = [];
  for (const [lang,width] of [["en",1440],["zh",320]]) {
    stage("Current inspection handoffs from the overview and queue · "+lang);
    const args=["--state",join(runtime,"handoff-queue-"+lang)];
    await serve(...args);
    await viewport(width);
    await navigate("checks",lang);
    const advance = async (action,round)=>{
      await click("[data-check="+action+"]");
      await wait("round "+round,valid('[data-inspection-round="'+round+'"]'));
      return api("/api/checks");
    };
    const first=await advance("include_checks",1);
    const find = (v,subject)=>v.inspection.handoffs.find(x=>x.subject===subject);
    const initial=find(first,key);
    const verifyPayment = async (v,screen)=>{
      await wait("opened current evidence",valid(selected+" [data-inspection-proof=PAY-421][open]"));
      const content=await textOf(selected);
      for (const token of [key,"team-payments",find(v,key).id,find(v,key).basis,"EUR 175.00","EUR 15.00"]) {
        assert(content.includes(token),"Unexpected selected payment: "+token);
      }
      assert(!await js(exists("[data-inspection-note]")),"A read should not start a new handoff");
      assert.equal(await js("document.querySelectorAll('[data-inspection-item]').length"),1);
      if (screen) await measure("payment-from-"+screen,lang,width,selected);
    };
    const checkCounts=async(v,opened,retained)=>{
      await navigate("home",lang);
      await wait("separate inspection counts",valid(summary+' [data-inspection-opened="'+opened+'"][data-inspection-retained="'+retained+'"]'));
      const home=await api("/api/home");
      assert.equal(home.cases.length,5);
      assert(!home.cases.some(c=>c.subject===key || c.subject==="T-17"));
      const rows=home.overview.inspection_queue.rows;
      assert.equal(rows.length,opened+retained);
      assert.equal(rows.filter(r=>r.subject===key && r.group==="business").length,1);
      assert.deepEqual(rows.map(r=>r.handoff.id).sort(),v.inspection.handoffs.map(h=>h.id).sort());
      assert(await js(exists(filter("critical")+' [data-inspection-count="1"]')));
      await click(filter("critical"));
      await wait("payment distinct from cases",valid(summary+' [data-inspection-matched="1"]'));
      const link=await href(summary+" "+payment);
      assert(link.startsWith("#checks/inspection/"+find(v,key).id+"/sha256:"));
      assert(!link.includes(key) && !link.includes("team-payments"));
      return link;
    };
    const old=await checkCounts(first,5,0);
    await type("[data-inspection-search]","team-payments");
    assert.equal(await href(summary+" "+payment),old);
    await type("[data-inspection-search]","T-17");
    assert(!await js(exists(summary+" "+payment)));
    await type("[data-inspection-search]",key);
    await measure("inspection-queue-home",lang,width,summary);
    await click(summary+" "+payment);
    await verifyPayment(first,"home");

    await navigate("triage",lang);
    const queue=".triage-list";
    await wait("mixed queue",valid(queue+'[data-matched="10"]'));
    await js("(()=>{const f=document.querySelector('.triage-list select option[value=inspection]').parentElement;"+
      "f.value='inspection';f.dispatchEvent(new Event('change'));})()");
    await wait("inspection domain",valid(queue+'[data-matched="5"]'));
    for (const term of ["team-payments","T-17","pay-421"]) {
      await type(queue+" input[type=search]",term);
      await wait("queue search for "+term,valid(queue+'[data-matched="'+(term==="T-17"?0:1)+'"]'));
      if (term!=="T-17") assert.equal(await href(queue+" "+payment),old);
    }
    await measure("inspection-queue-triage",lang,width,queue);
    await click(queue+" "+payment);
    await verifyPayment(first,"triage");
    assert.deepEqual(await api("/api/checks"),first,"Reading a queue changed the inspection");
    await navigate("checks",lang);
    const repaired=await advance("repair",2);
    const newer=await checkCounts(repaired,0,4);
    assert.notEqual(newer,old);
    assert.equal(find(repaired,key).id,initial.id);
    assert(!find(repaired,"mcp-live"));
    const reject=async link=>{
      await navigate(link.slice(1),lang);
      await wait("retired inspection URL",valid(stale));
      assert(!await js(exists(selected)));
      assert(!(await textOf("main")).includes(key));
    };
    await reject(old);
    await measure("inspection-queue-stale",lang,width,stale);
    await navigate("checks",lang);
    const rollback=await advance("follow",3);
    const latest=await checkCounts(rollback,1,4);
    assert.notEqual(find(rollback,"mcp-live").id,find(first,"mcp-live").id);
    assert.equal(find(rollback,key).id,initial.id);
    await leave();
    await serve(...args);
    await navigate(latest.slice(1),lang);
    await verifyPayment(rollback);
    await navigate("checks",lang);
    await click("[data-check=ingress_only]");
    await wait("back to ingress only",valid("[data-inspection=off]"));
    await reject(latest);
    await navigate("home",lang);
    assert(!await js(exists(summary)));
    await leave();
    all.push({lang,width,checks:[5,4,5],oldLinksRejected:2,restarted:true});
  }
  report.cases.inspectionQueue=all;
}
