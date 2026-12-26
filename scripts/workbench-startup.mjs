// Run via workbench-smoke.mjs --startup en-local. Keep the same interception,
// isolated profile, local service, viewport and readiness checks as #272.
import assert from "node:assert/strict";
import { join } from "node:path";

const ms=value=>Math.round(value*100)/100;
const roles=["local","operator","viewer","manifest","control"];
function clockValues(values) {
  return Object.fromEntries(Object.entries(values).map(([key,t])=>{
    assert(Number.isFinite(t) && t>=0,"Invalid page clock");
    return [key,ms(t)];
  }));
}

export function startupMode(value) {
  const [lang,role,...rest]=value.split("-");
  assert(!rest.length && ["en","zh"].includes(lang) && roles.includes(role),"Expected en or zh with local, operator, viewer, manifest or control");
  return {lang,role};
}

// Installed before the application scripts. Observe existing controls only.
// The first frame must be followed by another actionable frame. A scoped
// login has its own clock starting at submit, excluding token preparation.
function installClocks() {
  if (location.protocol!=="http:" || location.pathname!=="/") return;
  const first={entry:performance.now(),scripts:0};
  window.__ccStartup=first;
  document.addEventListener("load",event=>{
    if (event.target.tagName!=="SCRIPT") return;
    first.scripts++;
    const now=performance.now();
    first.firstScriptLoad??=now;
    first.lastScriptLoad=now;
  },true);
  function track(view) {
    const start=performance.now();
    const sample=()=>{
      const page=document.querySelector("main[aria-busy=false]");
      const login=page?.querySelector(".login input:not(:disabled)");
      const candidate=login || page?.querySelector(".choices button:not(:disabled), .page-head button:not(:disabled), .cases-table .case-link");
      const now=performance.now();
      if (candidate?.getClientRects().length && (login || page.querySelector("h1"))) {
        if (view.frame!==undefined) {
          view.action=now;
          return;
        }
        view.frame=now;
      } else delete view.frame;
      if (now-start<12000) requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
  }
  document.addEventListener("DOMContentLoaded",()=>track(first),{once:true});
  document.addEventListener("submit",event=>{
    if (!event.target.closest(".login")) return;
    first.unlocked={submit:performance.now()};
    track(first.unlocked);
  },true);
}

// Access URLs only within the page. Export counters and durations, never page
// names, endpoints, paths, request headers, data, absolute times or identities.
function readClocks() {
  const {entry,scripts,firstScriptLoad,lastScriptLoad,frame,action,unlocked}=window.__ccStartup;
  const [nav]=performance.getEntriesByType("navigation");
  const resources=performance.getEntriesByType("resource");
  const group=type=>resources.filter(r=>r.initiatorType===type);
  const assets=[...group("script"),...group("link")];
  const details=group("fetch");
  const max=property=>Math.max(...assets.map(row=>row[property]));
  const first=details[0];
  const [paint]=performance.getEntriesByName("first-contentful-paint","paint");
  return {
    counts:{scripts,downloads:group("script").length,styles:group("link").length,requests:details.length,
      bytes:assets.reduce((n,r)=>n+r.decodedBodySize,0)},
    marks:{fetch:nav.fetchStart,dns:nav.domainLookupStart,connect:nav.connectStart,connected:nav.connectEnd,
      request:nav.requestStart,firstByte:nav.responseStart,document:nav.responseEnd,
      entry,interactive:nav.domInteractive,firstAsset:Math.min(...assets.map(r=>r.startTime)),
      lastAsset:max("responseEnd"),slowestAsset:max("duration"),firstScriptLoad,lastScriptLoad,
      dcl:nav.domContentLoadedEventEnd,load:nav.loadEventEnd,paint:paint?.startTime,
      apiStart:first?.startTime,apiResponse:first?.responseEnd,frame,action},
    signed:unlocked && {postToApi:details.at(-1).startTime-unlocked.submit,
      lastResponse:details.at(-1).responseEnd-unlocked.submit,action:unlocked.action-unlocked.submit}
  };
}

async function controlDocument(browser,openStyle,wait,js) {
  const start=performance.now(),driver={};
  browser.startupRequest=type=>{if(type==="Document") driver.firstPause??=ms(performance.now()-start);};
  await openStyle();
  await wait("direct embedded style","document.contentType==='text/css' && performance.getEntriesByType('navigation')[0].loadEventEnd>0");
  delete browser.startupRequest;
  driver.navigate=ms(performance.now()-start);
  const metrics=await js(`(()=>{
    const [nav]=performance.getEntriesByType("navigation");
    const requests=performance.getEntriesByType("resource").filter(e=>["script","fetch"].includes(e.initiatorType)).length;
    return {request:nav.requestStart,document:nav.responseEnd,dcl:nav.domContentLoadedEventEnd,requests};
  })()`);
  assert.equal(metrics.requests,0);
  await browser.call("Page.navigate",{url:"about:blank"});
  await wait("blank tab","location.href==='about:blank'");
  return {driver,marks:clockValues(metrics)};
}

export async function startupJourney({mode,browser,stage,serve,leave,navigate,js,wait,exists,
    samples,viewport,issueLocalTokens,runtime,signIn,report,openStyle}) {
  const {lang}=mode,role=mode.role==="control"?"local":mode.role;
  let control;
  const locked=role==="operator"||role==="viewer";
  const policy=join(runtime,"startup-access.json");
  const tokens=locked && issueLocalTokens(policy);
  const args=locked?["--access",policy]:role==="manifest"?["--reports",samples]:[];
  const visits=[];
  const {identifier}=await browser.call("Page.addScriptToEvaluateOnNewDocument",{source:"("+installClocks.toString()+")()"});
  const read=async()=>js("("+readClocks.toString()+")()");
  const stats=async()=>Object.fromEntries((await browser.call("Performance.getMetrics")).metrics.map(m=>[m.name,m.value]));
  for (const visit of ["first","sameService","newService"]) {
    stage("#275 "+lang+" "+mode.role+" "+visit);
    const driver={};
    if (visit!=="sameService") {
      const start=performance.now();
      await serve(...args);
      driver.service=ms(performance.now()-start);
    }
    const size=performance.now();
    await viewport(1440);
    driver.viewport=ms(performance.now()-size);
    if (mode.role==="control" && visit==="first") control=await controlDocument(browser,openStyle,wait,js);
    await browser.call("Performance.enable");
    const startStats=await stats();
    const start=performance.now();
    browser.startupRequest=(type,api)=>{
      if(type==="Document") driver.firstPause??=ms(performance.now()-start);
      if(type==="Script") driver.scriptPause??=ms(performance.now()-start);
      if(api) driver.apiPause??=ms(performance.now()-start);
    };
    await navigate("home",lang,locked);
    if(role==="local") await wait("report picker",exists("main input[type=file]")+" && "+exists(".choices button:not(:disabled)"));
    driver.navigate=ms(performance.now()-start);
    await wait("two actionable frames","!!window.__ccStartup.action && performance.getEntriesByType('navigation')[0].loadEventEnd>0");
    const endStats=await stats();
    await browser.call("Performance.disable");
    delete browser.startupRequest;
    const cpu={};
    for(const field of ["ScriptDuration","V8CompileDuration","TaskDuration","LayoutDuration"]) {
      const duration=endStats[field]-startStats[field];
      if(Number.isFinite(duration) && duration>=0) cpu[field]=ms(duration*1000);
    }
    if(locked) {
      assert(!await js(exists("#cases-link,.choices,.cases-table")));
      await signIn(tokens,role);
      await wait("authorized workspace","!!window.__ccStartup.unlocked?.action");
    }
    assert(await js("document.documentElement.lang.startsWith("+JSON.stringify(lang)+")"));
    assert.equal(await js("workspace.interactive"),role!=="manifest");
    if (role==="manifest") {
      assert(!await js(exists("#checks-link,main input[type=file],.choices")));
      assert(await js(exists(".cases-table .case-link")));
    } else {
      assert.equal(await js("workspace.cases.length"),0);
      assert.equal(await js("!!document.querySelector('.choices button:not(:disabled)')"),role!=="viewer");
    }
    const metrics=await read();
    assert.equal(metrics.counts.scripts,metrics.counts.downloads);
    assert(metrics.counts.scripts && metrics.counts.styles);
    assert(metrics.counts.requests>0);
    assert(metrics.marks.apiResponse<=metrics.marks.action && metrics.marks.frame<=metrics.marks.action);
    assert.equal(!!metrics.signed,locked);
    assert(driver.firstPause && driver.apiPause && driver.scriptPause);
    visits.push({visit,driver,cpu,counts:metrics.counts,marks:clockValues(metrics.marks),
      signed:metrics.signed && clockValues(metrics.signed)});
    if(visit==="first") {
      await browser.call("Page.navigate",{url:"about:blank"});
      await wait("blank tab","location.href==='about:blank'");
    } else await leave();
  }
  await browser.call("Page.removeScriptToEvaluateOnNewDocument",{identifier});
  report.cases.startup={lang,role,control,visits};
}
