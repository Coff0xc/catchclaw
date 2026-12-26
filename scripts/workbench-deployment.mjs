import assert from "node:assert/strict";

const q = JSON.stringify;
const field = ".filters input[type=search]";

// Only synthetic local sessions with permission to inspect the original.
// Resolve the ID from the actual authoritative report, independently of the
// summary fields and of the search results.
export async function findDeployment({navigate,js,wait,exists,ready,api,measure}, c, lang, width) {
  const item = await api("/api/cases/"+c.id);
  const event = item.events[0];
  const raw = await api("/api/reports/"+event.artifact);
  const source = raw.follow_up || raw.readback || raw;
  const found = source.findings.filter(x=>x.endpoint_id===c.subject);
  assert.equal(found.length,1);
  const id = found[0].asset.deployment_id;
  assert(id && id!==c.subject && found[0].evidence.some(p=>p.role==="asset"));
  assert.equal(event.facts.find(x=>x.label==="deployment")?.value,id);
  const apply = async value=>js("(()=>{const f=document.querySelector("+q(field)+");f.value="+q(value)+
    ";f.dispatchEvent(new Event('input',{bubbles:true}));})()");
  for (const list of ["cases",...(c.reviewed?["reviews"]:[]),"triage"]) {
    const area = list==="triage" ? ".triage-list" : ".cases-table";
    const link = area+" a.case-link";
    const label = area+" .deployment-match";
    if (await js("location.hash")==="#"+list) await navigate("home",lang);
    await navigate(list,lang);
    await wait("search available",exists(field)+" && "+exists(link));
    const count = "document.querySelectorAll("+q(link)+").length";
    const initial = await js(count);
    assert(initial>1);
    const match = count+"===1 && "+exists(label);
    await apply("  "+id.toUpperCase()+"  ");
    await wait("single deployment",match);
    assert.equal(await js("document.querySelector("+q(link)+").textContent"),c.subject);
    assert.equal(await js("document.querySelector("+q(label)+").textContent"),(lang==="zh"?"部署 · ":"Deployment · ")+id);
    await measure("find-"+c.subject+"-"+list,lang,width,label);
    await apply("");
    await wait("cleared deployment",count+"==="+initial+" && !("+exists(label)+")");
    await apply(id);
    await wait("repeat lookup",match);
    await js("document.querySelector("+q(link)+").click()");
    const path = (list==="reviews"?"#review/":"#case/")+c.id;
    await wait("case from deployment",ready+" && location.hash==="+q(path)+" && "+exists(".history a[aria-current=true]"));
    assert.equal(await js("document.querySelector('.page-title h1').textContent"),c.subject);
    assert.equal(await js("document.querySelector('.history a[aria-current=true]').hash"),path+"/"+event.artifact);
    assert(await js(exists("main a[href='/api/reports/"+event.artifact+"']")));
  }
}

export async function deploymentJourney(h) {
  const {stage,serve,navigate,click,wait,lookup,leave,report} = h;
  stage("Find the current deployment from every case list");
  await serve();
  await navigate("cases","en");
  await click(".choice button");
  await wait("sample loaded","document.querySelectorAll('.cases-table tbody tr').length===14");
  const c=await lookup("support-mcp");
  assert(c.reviewed);
  for (const [lang,width] of [["en",1440],["zh",320]]) {
    await findDeployment(h,c,lang,width);
  }
  report.cases.deploymentSearch={subject:c.subject,lists:3,languages:2};
  await leave();
}
