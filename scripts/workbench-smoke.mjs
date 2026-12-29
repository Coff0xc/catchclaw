#!/usr/bin/env node
// Node 24+, no npm modules. Each run owns its workspaces, browser and ports.
import assert from "node:assert/strict";
import { handoffJourney } from "./workbench-handoffs.mjs";
import { ownerChangeJourney } from "./workbench-owner-change.mjs";
import { deploymentJourney } from "./workbench-deployment.mjs";
import { shiftJourney } from "./workbench-shift.mjs";
import { inspectionJourney } from "./workbench-inspection.mjs";
import { ownerJourney } from "./workbench-owner.mjs";
import { queueJourney } from "./workbench-queue.mjs";
import { continuityJourney, deadlineJourney } from "./workbench-continuity.mjs";
import { scaleJourney } from "./workbench-scale.mjs";
import { startupJourney, startupMode } from "./workbench-startup.mjs";
import { refundTimeline } from "./workbench-refund-timeline.mjs";
import { importJourney } from "./workbench-import.mjs";
import { keyboardJourney } from "./workbench-keyboard.mjs";
import { spawn, execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile, access } from "node:fs/promises";
import { get } from "node:http";
import { tmpdir } from "node:os";
import { createServer } from "node:net";
import { dirname, join, relative, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const { values: options } = parseArgs({ options: {
  startup: {type:"string"},
  bin: {type: "string"}, scale: {type:"string"}, "scale-full-list": {type:"boolean"}, chrome: {type: "string"}, "full-cli": {type:"boolean"},
  "ticket-bin": {type:"string"}, "queue-only": {type:"boolean"},
  "handoff-only": {type:"boolean"}, "inspection-only": {type:"boolean"}, "shift-only": {type:"boolean"}, "owner-only": {type:"boolean"}, "deadline-only": {type:"boolean"}, "continuity-only": {type:"boolean"}, "draft-only": {type:"boolean"}, "refund-only": {type:"boolean"}, "import-only": {type:"boolean"}, "keyboard-only": {type:"boolean"}, "identity-test": {type:"boolean"}, screenshots: {type:"boolean"}, "core-only": {type:"boolean"}, help: {type:"boolean"}
}});
if (options.help) {
  console.log("node scripts/workbench-smoke.mjs --bin path/to/catchclaw-workbench [--chrome path/to/chrome] [--startup en-local] [--scale generated-report-directory [--scale-full-list]] [--full-cli] [--screenshots] [--ticket-bin path/to/ticket-queue] [--core-only | --import-only | --keyboard-only | --refund-only | --draft-only | --handoff-only | --shift-only | --inspection-only | --owner-only | --deadline-only | --continuity-only | --queue-only]");
  process.exit(0);
}
const startup=options.startup===undefined?null:startupMode(options.startup);
if (startup) assert(Object.keys(options).every(k=>["bin","chrome","startup","full-cli"].includes(k)),
  "Run --startup without screenshots or other journeys");
assert(!options["scale-full-list"] || options.scale, "Use --scale-full-list only with a baseline scale run");
if (options.scale !== undefined) {
  assert(options.scale && !Object.keys(options).some(k => k.endsWith("-only") || ["identity-test","screenshots","ticket-bin"].includes(k)),
    "Run --scale separately, without screenshots or other journeys");
}
assert(Number(process.versions.node.split(".")[0]) >= 24 && typeof WebSocket !== "undefined", "Use Node 24 or newer");
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const samples = join(root, "go/internal/enterprise/workbench/sample");
const base = join(root, "dist/platform-100/smoke-check");
const binary = await realpath(resolve(options.bin || process.env.CATCHCLAW_BIN ||
  join(base, process.platform === "win32" ? "catchclaw-workbench.exe" : "catchclaw-workbench")));
const prefix = options["full-cli"] ? ["risk", "workbench"] : [];
async function findChrome() {
  if (options.chrome || process.env.CHROME_BIN) return realpath(resolve(options.chrome || process.env.CHROME_BIN));
  for (const file of [
    "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ...[process.env.ProgramFiles, process.env.LOCALAPPDATA, process.env["ProgramFiles(x86)"]]
      .filter(Boolean).map(p => join(p, "Google/Chrome/Application/chrome.exe")),
  ]) {
    try { await access(file); return realpath(file); } catch {}
  }
  throw new Error("Set CHROME_BIN to an installed Chrome or Chromium executable");
}
const chrome = await findChrome();
await mkdir(base, {recursive:true});
assert.equal(await realpath(base), join(await realpath(root),"dist/platform-100/smoke-check"), "Smoke directory must be inside the checkout");
const run = await mkdtemp(join(await realpath(base), "run-"));
// Chrome creates process singleton Unix sockets below TMPDIR. A deep checkout
// plus the profile and generated socket names can exceed the system limit.
// Keep the disposable directory private and keep only evidence under dist.
const scratchParent = process.platform === "linux" ? await realpath(tmpdir()) : run;
const runtime = await mkdtemp(join(scratchParent, "cc-"));
const durations = new Map();
const sensitive = new Set();
function observe(key, duration) {
  assert(Number.isFinite(duration) && duration>=0,"Invalid elapsed time");
  if (!durations.has(key)) durations.set(key,[]);
  durations.get(key).push(Number(duration.toFixed(2)));
}
function statistics() {
  return Object.fromEntries([...durations].map(([name,raw])=>{
    const ordered = raw.slice().sort((a,b)=>a-b);
    const percentile = n=>ordered[Math.ceil(n*ordered.length/100)-1];
    return [name,{n:ordered.length,p50:percentile(50),p95:percentile(95),p99:percentile(99),max:ordered.at(-1),samples:raw}];
  }));
}
function redact(message) {
  for (const value of sensitive) message=message.replaceAll(value,"[redacted]");
  return message.replace(/Bearer\s+\S+/gi,"[redacted]").slice(0,400);
}
function issueLocalTokens(policy,...preset) {
  // Stdout contains disposable secrets. Do not serialize it, including in failures.
  try {
    const {tokens}=JSON.parse(execFileSync(binary,[...prefix,"--init-access",policy,...preset],
      {...spawnOptions,encoding:"utf8",timeout:15000,stdio:["ignore","pipe","pipe"]}));
    for (const role of ["operator","admin","viewer","reviewer"]) {
      assert(typeof tokens[role]==="string" && tokens[role].length>=26);
      sensitive.add(tokens[role]);
    }
    return tokens;
  } catch { throw new Error("Local access initialization failed"); }
}
async function signIn(tokens,role) {
  await wait("login",exists(".login input"));
  await js("document.querySelector('.login input').value="+q(tokens[role])+"; void 0");
  await click(".login button");
  await wait(role,exists("#cases-link")+" && !"+exists(".login")+" && "+ready+
    " && document.querySelector('#environment')?.textContent.includes("+q("local-"+role)+")");
}

// No browser profile or API cookie is shared across runs. All timing
// samples use one foreground tab, one action at a time and local fixtures.
const report = {node:process.version,browser:"",cases:{},layouts:[],renderChecks:0,
  workload:{uiConcurrency:1,foregroundTabs:1,source:"synthetic",host:"loopback"},errors:[]};
const children = new Set();
let app, browser, origin, serial = 0;
let step = "startup";
const inherited=Object.fromEntries(Object.entries(process.env).filter(([key])=>
  /^(PATH|SYSTEMROOT|WINDIR|COMSPEC|PATHEXT|LANG|LC_ALL|CHROME_DEVEL_SANDBOX|SYSTEMDRIVE|APPDATA|LOCALAPPDATA|USERPROFILE|USERDOMAIN|USERNAME|HOMEDRIVE|HOMEPATH|ALLUSERSPROFILE|PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|PROGRAMW6432|PUBLIC|PROCESSOR_ARCHITECTURE|NUMBER_OF_PROCESSORS|OS)$/i.test(key)));
const env = {...inherited, HOME:runtime,TMP: runtime, TEMP:runtime, TMPDIR:runtime, NO_PROXY:"127.0.0.1,localhost",
  XDG_CONFIG_HOME:runtime, XDG_CACHE_HOME:runtime, XDG_STATE_HOME:runtime, CHROME_CONFIG_HOME:runtime};
const spawnOptions = {cwd:runtime, windowsHide:true, env};
const sink = createServer(socket => socket.destroy());

function start(file, args) {
  const child = spawn(file, args, {...spawnOptions, stdio:["ignore","pipe","pipe"]});
  children.add(child);
  const job = {child, output:"", done:false};
  for (const stream of [child.stdout, child.stderr]) stream.on("data", data => {
    if (job.output.length < 32768) job.output += data.toString();
  });
  job.exit = new Promise(resolve => {
    const finish = () => { job.done = true; children.delete(child); resolve(); };
    child.once("error", finish);
    child.once("exit", finish);
  });
  return job;
}

async function stop(job, graceful = false) {
  if (!job || job.done) return;
  if (!graceful) job.child.kill(process.platform === "win32" ? "SIGTERM" : "SIGINT");
  await Promise.race([job.exit,delay(5000, undefined, {ref:false})]);
  if (!job.done) {
    job.child.kill("SIGKILL");
    await Promise.race([job.exit,delay(5000, undefined, {ref:false})]);
  }
  assert(job.done, "Owned process did not exit");
}

for (const signal of ["SIGTERM","SIGINT"]) process.once(signal, () => {
  for (const child of children) child.kill();
  process.exit(130);
});

async function until(label, check, timeout = 15000) {
  const end = Date.now()+timeout;
  do {
    if (report.errors.length) throw new Error(report.errors[0]);
    const value = await check();
    if (value) return value;
    await delay(65);
  } while (Date.now() < end);
  throw new Error("Timed out waiting for "+label);
}

async function serve(...args) {
  assert(!app || app.done);
  app = start(binary,[...prefix,"--port","0",...args]);
  origin = await until("loopback server", () => {
    assert(!app.done,"Workbench exited during startup");
    return app.output.match(/CatchClaw workbench: (http:\/\/127\.0\.0\.1:\d+)\//)?.[1];
  });
}

function api(path) {
  assert(/^\/api\/[a-z0-9/-]+$/.test(path));
  return new Promise((resolve,reject) => {
    const req = get({hostname:"127.0.0.1",port:new URL(origin).port,path,agent:false},res => {
      let text="";
      res.setEncoding("utf8");
      res.on("data",chunk => {text+=chunk;});
      res.on("end",()=>{
        try { assert.equal(res.statusCode,200); resolve(JSON.parse(text)); }
        catch(error) { reject(error); }
      });
      res.on("error",reject);
    });
    req.setTimeout(5000,()=>req.destroy(new Error("Local API timeout")));
    req.on("error",reject);
  });
}

// Only the opt-in Go integration test supplies the two ephemeral loopback
// listeners. Simulate the issuer's consent redirect in this isolated tab.
// Never disable TLS checks or let the browser contact a remote provider.
const mockIssuer=options["identity-test"] ? process.env.CATCHCLAW_TEST_ISSUER : "";
async function mockAuthorization(url,requestId) {
  assert(/^https:\/\/127\.0\.0\.1:\d+$/.test(mockIssuer));
  assert(/^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
  assert.equal(url.origin,mockIssuer);
  assert.equal(url.pathname,"/authorize");
  assert.equal(url.searchParams.get("redirect_uri"),origin+"/api/identity/callback");
  assert.equal(url.searchParams.get("code_challenge_method"),"S256");
  assert(!url.searchParams.has("proof"));
  const location=await new Promise((resolve,reject)=>{
    const req=get(origin+"/authorize"+url.search,{headers:{"X-Local-Test":process.env.CATCHCLAW_TEST_PROOF}},res=>{
      res.resume();
      if(res.statusCode!==302) reject(new Error("Synthetic authorization failed"));
      else resolve(res.headers.location);
    });
    req.setTimeout(4000,()=>req.destroy());
    req.on("error",reject);
  });
  const target=new URL(location);
  assert.equal(target.origin,origin);
  assert.equal(target.pathname,"/api/identity/callback");
  assert.equal(target.searchParams.get("state"),url.searchParams.get("state"));
  await browser.call("Fetch.fulfillRequest",{requestId,responseCode:302,responseHeaders:[
    {name:"Location",value:location},{name:"Cache-Control",value:"no-store"},{name:"Referrer-Policy",value:"no-referrer"}]});
}

async function identityBrowser() {
  stage("#158 local issuer consent and browser sign-out");
  origin=process.env.CATCHCLAW_TEST_APP;
  assert(/^https:\/\/127\.0\.0\.1:\d+$/.test(mockIssuer) && /^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
  assert(/^[a-zA-Z0-9]{26,64}$/.test(process.env.CATCHCLAW_TEST_PROOF));
  await browser.call("Page.navigate",{url:origin+"/?lang=zh&tz=Asia%2FShanghai#home"});
  await wait("organization button",exists("[data-identity-action=start]")+" && !"+exists(".login input"));
  await click("[data-identity-action=start]");
  await wait("signed in",exists("#cases-link")+" && !"+exists(".login")+" && "+ready+
    " && workspace.actor.name==='local-operator' && workspace.actor.role==='operator'");
  assert(await js("lang==='zh' && display.zone==='Asia/Shanghai' && location.hash==='#home' && !/[?&](code|proof|state|iss)=/.test(location.search)"));
  assert(await js("sessionStorage.length===0 && localStorage.length===0 && !document.cookie && !!accessToken && !document.documentElement.outerHTML.includes(accessToken)"));
  assert(await js("!document.querySelector('#audit-link') && permitted('operate') && !permitted('verify')"));
  await js("window.__priorLocalLogin=accessToken; void 0");
  await click("#logout");
  await wait("local sign-out",exists("[data-identity-action=start]")+" && !accessToken && !workspace");
  await until("server sign-out",async()=>await js("fetch('/api/session',{headers:{Authorization:'Bearer '+window.__priorLocalLogin},credentials:'omit'}).then(r=>r.status===401)"));
  await js("delete window.__priorLocalLogin");
  report.cases.identity={authorization:"mock redirect",role:"operator",localRevocation:true};
  await browser.call("Page.navigate",{url:"about:blank"});
}

async function openBrowser() {
  const started=performance.now();
  const profile = join(runtime,"profile-"+(++serial));
  await mkdir(profile);
  // All browser background traffic is directed to a private rejecting listener.
  // The page itself may only load resources on the current workspace origin.
  const job = start(chrome,[
    "--headless=new", "--disable-gpu", "--disable-dev-shm-usage", "--user-data-dir="+profile,
    "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
    "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
    "--disable-sync", "--disable-extensions", "--disable-component-update", "--disable-default-apps",
    "--disable-breakpad", "--disable-crash-reporter", "--disable-quic", "--disable-domain-reliability",
    "--disable-features=MediaRouter,OptimizationHints,Translate", "--disable-background-timer-throttling",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
    "--proxy-server=http://127.0.0.1:"+sink.address().port, "--proxy-bypass-list=127.0.0.1", "about:blank"
  ]);
  browser = {job};
  const address = await until("isolated Chrome profile",async()=>{
    if (job.done) {
      // Never print raw browser output, URLs, profile names or token material.
      const category = [
        [/socket.*too long|path too long|sockaddr/i, "socket path length"],
        [/sandbox|namespace|apparmor/i, "browser isolation"],
        [/library|shared object/i, "shared library"],
        [/permission denied/i, "file permission"],
        [/profile|singleton/i, "profile initialization"]
      ].find(([pattern]) => pattern.test(job.output))?.[1] || "unknown";
      throw new Error("Isolated Chrome exited during startup ("+category+", "+(job.child.exitCode ?? job.child.signalCode ?? "spawn")+")");
    }
    const ready = await readFile(join(profile,"DevToolsActivePort"),"utf8").catch(()=>"");
    const [port,endpoint] = ready.trim().split(/\r?\n/);
    if (/^\d+$/.test(port) && /^\/devtools\/browser\/[a-zA-Z0-9-]+$/.test(endpoint)) {
      return "ws://127.0.0.1:"+port+endpoint;
    }
  },25000);
  const socket = new WebSocket(address);
  browser.socket = socket;
  await new Promise((resolve,reject)=>{
    const timeout = setTimeout(()=>reject(new Error("CDP timeout")),10000);
    socket.onopen = ()=>{clearTimeout(timeout);resolve();};
    socket.onerror = ()=>{clearTimeout(timeout);reject(new Error("Chrome connection failed"));};
  });
  const pending = new Map();
  let counter=0;
  function send(method,params={},sessionId) {
    const id=++counter;
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{pending.delete(id);reject(new Error("CDP timeout "+method));},15000);
      pending.set(id,{resolve,reject,timer,method});
      socket.send(JSON.stringify({method,params,id,sessionId}));
    });
  }
  browser.send = send;
  socket.onclose = ()=>{
    for (const p of pending.values()) {clearTimeout(p.timer);p.reject(new Error("CDP disconnected"));}
    pending.clear();
  };
  socket.onmessage = e=>{
    const m=JSON.parse(e.data);
    const p=pending.get(m.id);
    if (p) {
      pending.delete(m.id);
      clearTimeout(p.timer);
      if (m.error) p.reject(new Error("CDP command failed: "+p.method));
      else p.resolve(m.result);
      return;
    }
    const v=m.params;
    if (m.method==="Page.javascriptDialogOpening") {
      const accept = browser.expectRevoke && v.type==="confirm" &&
        v.message==="Stop this synthetic source and invalidate pending receipts?";
      browser.expectRevoke=false;
      if (!accept) report.errors.push(step+" unexpected browser prompt");
      send("Page.handleJavaScriptDialog",{accept:!!accept},m.sessionId)
        .catch(()=>report.errors.push(step+" failed to handle the prompt"));
    }
    if (m.method==="Fetch.requestPaused") {
      const url = new URL(v.request.url);
      if (startup) {
        // Never let a diagnostics failure strand a paused request or skip cleanup.
        try { browser?.startupRequest?.(v.resourceType,url.pathname.startsWith("/api/")); }
        catch { report.errors.push("Unable to measure a startup request"); }
      }
      if (mockIssuer && url.origin===mockIssuer && url.pathname==="/authorize" && v.request.method==="GET") {
        mockAuthorization(url,v.requestId).catch(()=>{
          report.errors.push("Synthetic consent redirect rejected");
          send("Fetch.failRequest",{requestId:v.requestId,errorReason:"BlockedByClient"},m.sessionId).catch(()=>{});
        });
        return;
      }
      const allowed = url.origin===origin || url.href==="about:blank" || url.protocol==="data:";
      if (!allowed) report.errors.push(step+" attempted a non-workspace request");
      const action = allowed ? "Fetch.continueRequest" : "Fetch.failRequest";
      send(action,allowed ? {requestId:v.requestId} : {requestId:v.requestId,errorReason:"BlockedByClient"},m.sessionId)
        .catch(()=>{if (!job.done) report.errors.push(step+" could not process a page request ("+action+" · "+v.resourceType+")");});
    }
    if (m.method==="Runtime.exceptionThrown") {
      const detail=v.exceptionDetails;
      report.errors.push(step+" uncaught JavaScript exception at line "+(detail.lineNumber+1));
    }
    if (m.method==="Runtime.consoleAPICalled" && ["error","assert"].includes(v.type)) report.errors.push(step+" console."+v.type);
    if (m.method==="Log.entryAdded" && v.entry.level==="error" && v.entry.source==="javascript") report.errors.push(step+" JavaScript log error");
  };
  report.browser=(await send("Browser.getVersion")).product;
  const {targetId} = await send("Target.createTarget",{url:"about:blank"});
  const {sessionId} = await send("Target.attachToTarget",{targetId,flatten:true});
  browser.call = (method,params)=>send(method,params,sessionId);
  const pageChecks=["Page.enable","Runtime.enable","Log.enable","Fetch.enable"];
  for (const method of pageChecks) await browser.call(method);
  // A second, temporary operator view is used only in functional checks.
  // Attach the same request interception and error observers before loading it.
  browser.withAdvisoryPeer=async action=>{
    assert(/^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
    const {targetId:peer}=await send("Target.createTarget",{url:"about:blank",background:true});
    try {
      const {sessionId:second}=await send("Target.attachToTarget",{targetId:peer,flatten:true});
      for (const method of pageChecks) await send(method,{},second);
      const url=origin+"/?lang=en#advisories";
      await send("Page.navigate",{url},second);
      const evaluate=async expression=>{
        const result=await send("Runtime.evaluate",{expression,awaitPromise:true,returnByValue:true},second);
        assert(!result.exceptionDetails,"Second operator view failed");
        return result.result.value;
      };
      const expect=(name,expression)=>until(name,()=>evaluate(expression));
      await expect("second operator ready","location.href==="+q(url)+" && "+ready);
      await action(evaluate,expect);
    } finally {
      await send("Target.closeTarget",{targetId:peer});
      await send("Target.activateTarget",{targetId});
    }
  };
  await send("Target.activateTarget",{targetId});
  observe("browserLaunch",performance.now()-started);
}

async function closeBrowser() {
  if (!browser) return;
  if (browser.send && browser.socket.readyState===WebSocket.OPEN) await browser.send("Browser.close").catch(()=>{});
  await stop(browser.job,true);
  browser.socket?.close();
  browser=undefined;
}

async function js(expression) {
  const v=await browser.call("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
  if (v.exceptionDetails) throw new Error("Page evaluation failed during "+step+" ("+(v.exceptionDetails.exception?.className || "unknown")+")");
  return v.result.value;
}
const q = JSON.stringify;
async function visibleContent() {
  const publicResult=await js(String.raw`(()=>{
    if(location.protocol!=="http:") return {clean:true,private:true};
    const clean=!/\[object (?:HTML|Object|NodeList|SVG|Text)|\b(?:undefined|NaN)\b/i.test(document.body.innerText);
    const surfaces=[document.body.outerHTML,location.href,JSON.stringify(localStorage),JSON.stringify(sessionStorage),document.cookie];
    return {clean,private:!`+q([...sensitive])+`.some(value=>surfaces.some(surface=>surface.includes(value)))};
  })()`);
  assert(publicResult.clean,"Unrendered placeholder in the visible page");
  assert(publicResult.private,"Access material exposed in the browser");
  report.renderChecks++;
}
const wait = async(what, expression, timeout)=>{
  await until(what,async()=>{
    try {return await js(expression);}
    catch(error) {
      if (error.message.startsWith("CDP command failed")) return false;
      throw new Error(what+" · "+error.message);
    }
  },timeout);
  await visibleContent();
};
async function select(selector,value) {
  const selected=await js(`(()=>{
    const field=document.querySelector(`+q(selector)+`);
    if(!field || field.disabled) return false;
    field.value=`+q(value)+`;
    if(field.value!==`+q(value)+`) return false;
    field.dispatchEvent(new Event("change",{bubbles:true}));
    return true;
  })()`);
  assert(selected,"Missing option "+value);
}
// Require an actual rerender even if consecutive comparisons yield the
// same decision. Checking a matching URL alone can read the previous view.
async function redraw(selector,condition) {
  const elapsed=await js(`(async()=>{
    const action=document.querySelector(`+q(selector)+`);
    if (!action || action.disabled) return -1;
    const start=performance.now();
    action.click();
    while (action.isConnected || !(`+ready+`) || !(`+condition+`)) {
      if (performance.now()-start>12000) return -1;
      await new Promise(requestAnimationFrame);
    }
    await new Promise(requestAnimationFrame);
    return performance.now()-start;
  })()`);
  assert(elapsed>=0,"No fresh result for "+selector);
  await visibleContent();
  return elapsed;
}
async function compareScenario(module,scenario,expected) {
  await select(".analysis-exercises select",scenario);
  await redraw("[data-action=compare]", "location.hash==="+q("#"+module+"/compare/"+scenario)+" && ("+expected+")");
}
async function sampleModule(module,expected) {
  await navigate(module,"en");
  await wait(module+" loading controls",exists('a[href="/api/analysis/'+(module==="assets"?"catalog":module)+'/sample"]'));
  return redraw("main .panel-title .actions button:first-child",expected);
}
async function checkAnalysis(module,revision) {
  const active=await api("/api/analysis/"+module);
  assert.equal(active.revision,revision,"Comparison replaced the published "+module+" report");
  return active;
}
const exists = selector => "!!document.querySelector("+q(selector)+")";
const rows = (selector,n) => "document.querySelectorAll("+q(selector)+").length==="+n;
const click = selector => js("document.querySelector("+q(selector)+").click()");
const textOf = selector => js("document.querySelector("+q(selector)+").innerText");
const chooseCase = name => js("Array.from(document.querySelectorAll('.case-link')).find(a=>a.textContent==="+q(name)+").click()");
const ready = "!!document.querySelector('main[aria-busy=false] h1') && !document.querySelector('main .message')";
async function navigate(route,lang="zh",locked=false) {
  const url = origin+"/?lang="+lang+"#"+route;
  await js("window.__smokePreviousView = document.querySelector('main')?.firstElementChild; void 0");
  await browser.call("Page.navigate",{url});
  await wait(route,"location.href==="+q(url)+" && !window.__smokePreviousView?.isConnected && ("+(locked?exists(".login input"):ready)+")");
  await js("delete window.__smokePreviousView");
}
async function leave() {
  await browser.call("Page.navigate",{url:"about:blank"});
  await wait("blank tab","location.href==='about:blank'");
  await stop(app);
}

async function upload(file,selector="main input[type=file]") {
  const {root} = await browser.call("DOM.getDocument");
  const {nodeId} = await browser.call("DOM.querySelector",{nodeId:root.nodeId,selector});
  assert(nodeId,"No report picker");
  await browser.call("DOM.setFileInputFiles",{nodeId,files:Array.isArray(file)?file:[file]});
}

// Wait for the language redraw and two layout passes before measuring.
async function viewport(width) {
  await browser.call("Emulation.setDeviceMetricsOverride",{width,height:width===390?876:960,deviceScaleFactor:1,mobile:width===390});
}
async function measure(name,lang,width,anchor) {
  await viewport(width);
  await wait("viewport","innerWidth==="+width+" && document.documentElement.lang.startsWith("+q(lang)+") && "+ready);
  await js("document.fonts.ready.then(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true)))))");
  if (anchor) {
    await js("document.querySelector("+q(anchor)+").scrollIntoView({behavior:'instant',block:'start',inline:'nearest'})");
    const visible=await js("document.querySelector("+q(anchor)+").getBoundingClientRect().top < innerHeight");
    assert(visible,"Expected section in view · "+name);
  }
  const result=await js("({viewport:innerWidth,clientWidth:document.documentElement.clientWidth,documentWidth:document.documentElement.scrollWidth,bodyWidth:document.body.scrollWidth})");
  await visibleContent();
  report.layouts.push({name,lang,...result});
  assert(Math.max(result.documentWidth,result.bodyWidth)<=result.clientWidth, "Horizontal overflow "+name+" "+lang+" at "+width);
  if (options.screenshots) {
    await js("Promise.race([Promise.allSettled(document.getAnimations().filter(animation=>animation.playState==='running'&&Number.isFinite(animation.effect?.getComputedTiming().endTime)).map(animation=>animation.finished)),new Promise(resolve=>setTimeout(resolve,850))]).then(()=>true)");
    const shot=await browser.call("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});
    await writeFile(join(run,name+"-"+lang+"-"+width+".png"),Buffer.from(shot.data,"base64"));
  }
}
async function matrix(name,widths=[1366,390],setup) {
  const current=await js("document.documentElement.lang.startsWith('zh')?'zh':'en'");
  for (const lang of [current,current==="zh"?"en":"zh"]) {
    if (current!==lang) await click("#language");
    await wait(name+" translation","document.documentElement.lang.startsWith("+q(lang)+") && "+ready);
    if (setup) await setup(lang);
    for (const width of widths) await measure(name,lang,width);
  }
}

function stage(name) {
  step = name;
  console.log("[smoke] "+name);
}
async function lookup(subject) {
  const matches=(await api("/api/cases")).cases.filter(c=>c.subject===subject);
  assert.equal(matches.length,1,"Expected one case for "+subject);
  return matches[0];
}
async function lifecycle() {
  stage("#100 independent verification");
  await serve();
  await navigate("cases");
  await upload(join(samples,"ingress-discovery.json"));
  await wait("five findings",rows(".cases-table tbody tr",5));
  const firstPreviewSubject=await textOf(".cases-table .case-link");
  await click(".cases-table .case-preview-button");
  await wait("case evidence preview opens","!!document.querySelector('#case-preview[open]')");
  assert.equal(await textOf(".case-preview-hero h3"),firstPreviewSubject);
  assert(await js(exists("#case-preview .lifecycle")),"Authorized case lifecycle is available in the preview");
  await browser.call("Input.dispatchKeyEvent",{type:"rawKeyDown",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
  await browser.call("Input.dispatchKeyEvent",{type:"keyUp",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
  await wait("case preview closes with keyboard and restores focus","!byId('case-preview') && document.activeElement===document.querySelector('.cases-table .case-preview-button')");
  const pendingCount=Number(await textOf('[data-list-metric="pending"] strong'));
  await click('[data-list-metric="pending"]');
  await wait("metric filters actual pending findings",rows(".cases-table tbody tr",pendingCount)+" && document.querySelector('[data-list-metric=pending]').getAttribute('aria-pressed')==='true'");
  await click('[data-list-metric="all"]');
  await wait("metric restores full list",rows(".cases-table tbody tr",5));
  const original=await lookup("agent-admin");
  const repair=join(samples,"ingress-api-repair.json");
  const healthy=join(runtime,"healthy.json");
  await writeFile(healthy,JSON.stringify(JSON.parse(await readFile(repair,"utf8")).readback));
  await upload(healthy);
  await wait("pending review","document.querySelector('.cases-table tbody')?.innerText.includes('待独立复核') && document.querySelector('main .panel-title summary')?.innerText.includes('2')");
  await chooseCase("agent-admin");
  await wait("retained risk","document.querySelector('.lifecycle')?.innerText.includes('原风险仍待独立复核')");
  assert.equal(await textOf(".page-title .badge"),"风险已确认");
  const pending=await lookup("agent-admin");
  assert.equal(pending.id,original.id);
  assert.equal(pending.lifecycle.close_recommended,false);
  await click("#cases-link");
  await wait("cases",exists(".cases-table .case-link"));
  await upload(repair);
  await wait("third report","document.querySelector('main .panel-title summary')?.innerText.includes('3')");
  await chooseCase("agent-admin");
  await wait("matched review","document.querySelector('.lifecycle')?.innerText.includes('本轮复核支持关单')");
  assert.equal(await textOf(".page-title .badge"),"建议关单");
  const beforeProjection=await api("/api/cases");
  const earliest=(await api("/api/cases/"+original.id)).events.at(-1);
  await click("[data-case-projection] > summary");
  await js("document.querySelector('[data-case-projection-at]').value="+q(earliest.at)+
    ";document.querySelector('[data-case-projection-known]').value="+q(earliest.known_at));
  await click("[data-action=case-projection]");
  await wait("replayed original finding","document.querySelector('[data-case-projection-status=projected]')?.dataset.caseProjectionDecision==="+q(original.decision));
  assert.equal(await textOf(".page-title .badge"),"建议关单","Historical read changed the current case header");
  assert.match(await js("document.querySelector('[data-case-projection-revision]').value"),/^[1-9][0-9]*$/);
  assert.deepEqual(await api("/api/cases"),beforeProjection,"Historical replay changed the case list");
  await measure("case-projection","zh",320,"[data-case-projection]");
  await matrix("lifecycle");
  assert.match(await textOf(".lifecycle"),/Verification supports closure/);
  const after=await lookup("agent-admin");
  assert.equal(after.id,original.id);
  assert.equal(after.lifecycle.close_recommended,true);
  report.cases.lifecycle={findings:5, healthyReadbackAlone:false, independentReview:true, stableCase:true, historicalProjection:true};
  await leave();
}

async function accessControl() {
  stage("#101 scoped roles and handoff");
  const policy=join(runtime,"policy.json");
  const tokens=issueLocalTokens(policy);
  const args=["--state",join(runtime,"secure"),"--access",policy];
  const login=role=>signIn(tokens,role);
  async function audit() {
    await click("#audit-link");
    await wait("four persisted actions",rows("main tbody tr",4));
  }
  await serve(...args);
  await navigate("cases","zh",true);
  await login("operator");
  await click(".choice button");
  await wait("in-scope cases",rows(".cases-table tbody tr",13));
  assert(!await js("document.body.innerText.includes('T-17')"));
  assert(!await js("!!document.querySelector('#audit-link:not([hidden])')"));
  await chooseCase("support-mcp");
  await wait("handoff controls",exists(".handoff-controls"));
  await js("document.querySelectorAll('.handoff-controls input')[1].value='OPS-42'");
  await click(".handoff-controls button");
  await wait("assigned",rows(".handoff-controls button",2));
  await js("document.querySelectorAll('.handoff-controls input')[1].value='OPS-43'");
  await click(".handoff-controls button:last-child");
  await wait("acknowledged","document.querySelector('.handoff')?.innerText.includes('已接手')");
  await click("#logout");
  await login("reviewer");
  await wait("review",exists("[data-source=repair]"));
  assert(!await js(exists(".handoff-controls")));
  await click("[data-source=repair]");
  // A case can display the new run before the review route and its focused
  // receipt finish rendering. Sign out only from that completed revision.
  await wait("review recorded",ready+" && "+exists("[data-outcome=verify]:focus")+
    " && Array.from(document.querySelectorAll('.runs a')).some(a=>a.hash===location.hash)");
  await click("#logout");
  await login("viewer");
  await wait("read-only result",exists(".runs"));
  assert(!await js(exists('main a[href^="/api/"],.handoff-controls,[data-source=repair]')));
  await click("[data-case-projection] > summary");
  await click("[data-action=case-projection]");
  await wait("viewer historical projection",exists("[data-case-projection-status=projected]"));
  assert(!await js(exists('[data-case-projection] a[href^="/api/"]')),"Projection exposed original references to a viewer");
  const denied=await js("fetch('/api/audit',{headers:{Authorization:"+q("Bearer "+tokens.viewer)+"},redirect:'error'}).then(r=>r.status)");
  assert.equal(denied,403,"The viewer must not have audit access");
  await click("#logout");
  await login("admin");
  await audit();
  await matrix("audit");
  await leave();
  stage("#101 restart with the original scope");
  await serve(...args);
  await navigate("cases","zh",true);
  await login("admin");
  await wait("restored cases",rows(".cases-table tbody tr",13));
  await chooseCase("support-mcp");
  await wait("restored handoff",exists(".runs")+" && document.querySelector('.handoff')?.innerText.includes('已接手')");
  await audit();
  report.cases.access={roles:4, scopedCases:13, viewerAuditStatus:denied, auditEntries:4, restored:true};
  await leave();
}

async function catalog() {
  stage("#102 inventory, controls, sources and relationships");
  await serve();
  await navigate("cases");
  await click(".choice button");
  await wait("sample cases",rows(".cases-table tbody tr",14));
  await matrix("cases");
  await click("#assets-link");
  await wait("inventory",exists("main .actions button")+" && "+ready+" && !"+exists(".cases-table"));
  await click("main .actions button");
  await wait("inventory examples",rows(".data-table tbody tr",21));
  assert(await js(rows('.data-table a[href^="#case/"]',6)));
  await matrix("assets");
  await click('.data-table a[href="#asset/support-mcp"]');
  await wait("asset with a case",exists('main .description a[href^="#case/"]'));
  await matrix("asset");
  if (!options["core-only"]) {
    const traceRun=".asset-trace .actions button";
    const traceDepth=".asset-trace .actions label:nth-of-type(2) select";
    const traceDirection=".asset-trace .actions label:first-of-type select";
    await matrix("asset-dependencies",expandedWidths,async lang=>{
      await click(traceRun);
      await wait("multi-hop paths",rows(".trace-paths tbody tr",20)+" && "+rows(".trace-observed tbody tr",5));
      assert.deepEqual(await js("Array.from(document.querySelectorAll('.asset-trace .stat strong'),n=>n.textContent)"),["20","3","1","1"]);
      assert((await textOf(".trace-paths")).includes("support-mcp → agent-support"));
      assert((await textOf(".trace-observed")).includes("ticket-03"));
      assert((await textOf(".asset-trace")).includes(lang==="zh"?"实际观测":"Recorded activity"));
      await click(".trace-evidence > summary");
      assert(await js(rows(".trace-evidence .data-grid:first-of-type tbody tr",22)));
    });
    await select(traceDepth,"1");
    assert(!(await js(exists(".trace-paths"))));
    await click(traceRun);
    await wait("bounded path warning",exists(".trace-limit"));
    await select(traceDirection,"reverse");
    await click(traceRun);
    await wait("no inferred transfers",rows(".trace-paths tbody tr",1)+" && "+rows(".trace-observed tbody tr",0));
  }
  await click("main .description a.case-link");
  await wait("linked case","document.querySelector('.page-title')?.innerText.includes('support-mcp')");
  assert(await js(exists('main a[href^="#asset/"]')));
  await matrix("case");
  for (const [route,count] of [["controls",47],["sources",9],["relations",27]]) {
    await click("#"+route+"-link");
    await wait(route,"document.querySelector('main .data-table tbody')?.rows.length==="+count);
    await matrix(route);
  }
  await js("(()=>{const f=document.querySelector('main select');f.value='business_effect';f.dispatchEvent(new Event('change'));})()");
  await wait("one business effect","document.querySelector('main .data-table tbody')?.rows.length===1");
  await click("#reviews-link");
  await wait("repair reviews",exists(".cases-table tbody tr"));
  await matrix("reviews");
  const catalog=(await api("/api/analysis/catalog")).report;
  const byKind={};
  for(const asset of catalog.assets) byKind[asset.kind]=(byKind[asset.kind]||0)+1;
  Object.assign(report.workload,{assets:catalog.assets.length,assetKinds:byKind,registeredBindings:catalog.bindings.length});
  report.cases.catalog={cases:14, assets:21, linkedCases:6, controls:47, sources:9, relations:27, businessEffects:1,
    dependencyTrace:options["core-only"]?undefined:{assets:20,configured:22,calls:3,transfers:1,effects:1}};
  await leave();
}

async function dispatch() {
  stage("#103 receipts, follow-up and lead ownership");
  const args=["--state",join(runtime,"checks")];
  const current=()=>api("/api/checks");
  const coverage=label=>wait(label,"document.querySelector('.stats strong')?.innerText==="+q(label));
  await serve(...args);
  await navigate("checks");
  await click("[data-check=change]");
  await coverage("4 / 5");
  assert(await js(rows("main tbody a.case-link",5)));
  assert(await js(exists("[data-check=claim]")));
  const first=await current();
  assert.deepEqual(first.coverage,{verified:4,total:5,confirmed:2,expected:2,pending:1,unclaimed:1,overdue:0});
  const supportID=v=>v.links[v.tasks.find(t=>t.subject==="support-mcp").id];
  const original=supportID(first);
  assert(original);
  assert.equal((await lookup("support-mcp")).id,original);
  await js("Array.from(document.querySelectorAll('main button')).find(b=>b.innerText==='补入样例回执').click()");
  await coverage("5 / 5");
  assert.equal((await current()).coverage.pending,0);
  await click("[data-check=reassign]");
  await wait("handoff","document.querySelector('main tbody')?.innerText.includes('on-call')");
  await click("[data-check=repair]");
  await wait("repair",exists("[data-check=follow]"));
  const repaired=await lookup("support-mcp");
  assert.equal(repaired.id,original);
  assert.equal(repaired.decision,"ready_to_close");
  await click("[data-check=follow]");
  await coverage("3 / 5");
  assert.match(await textOf("main tbody"),/案件已重开/);
  const reopened=await lookup("support-mcp");
  assert.equal(reopened.id,original);
  assert.equal(reopened.decision,"reopened");
  assert.equal(reopened.lifecycle.round,2);
  assert.equal(reopened.lifecycle.close_recommended,false);
  await click("[data-check=claim]");
  await coverage("3 / 6");
  await matrix("checks");
  await js("document.querySelector('.plan input').value='2'");
  await click("[data-check=enable]");
  await wait("enabled",exists("[data-check=pause]"));
  stage("#103 scheduler without an open browser");
  await closeBrowser();
  const before=await current();
  assert(before.enabled);
  const after=await until("scheduled round while Chrome was closed",async()=>{
    const live=await current();
    return live.round>before.round && live;
  },10000);
  assert(!after.schedule_error);
  assert.equal(supportID(after),original);
  await openBrowser();
  await navigate("checks","en");
  await click("[data-check=pause]");
  await wait("paused",exists("[data-check=enable]"));
  const paused=await current();
  assert(!paused.enabled);
  assert.equal(paused.events.filter(e=>e.kind==="reopened").length,1);
  assert.equal(paused.coverage.total,6);
  assert.equal(paused.coverage.unclaimed,0);
  await leave();
  stage("#103 restore a paused queue");
  await serve(...args);
  await navigate("checks","en");
  await wait("restored controls",exists("[data-check=enable]"));
  await delay(3100);
  const restored=await current();
  assert.deepEqual(restored,paused,"A paused queue changed across restart");
  assert.equal(supportID(restored),original);
  assert.equal((await lookup("support-mcp")).decision,"reopened");
  stage("#103 revoke and renew a synthetic source grant");
  browser.expectRevoke=true;
  await click("[data-check=revoke]");
  await wait("revoked grant",exists("[data-check=resume]"));
  const revoked=await current();
  assert(!revoked.authorized && !revoked.enabled);
  assert.equal(Object.keys(revoked.links).length,0);
  await click("[data-check=resume]");
  await wait("renewed grant",exists("[data-check=enable]"));
  const renewed=await current();
  assert(renewed.authorized && !renewed.enabled && renewed.grant>paused.grant);
  report.cases.dispatch={initial:first.coverage, afterReceipt:5, afterClaim:6, reopened:1,
    browserClosedFrom:before.round, browserClosedTo:after.round, pausedAt:paused.round, restored:true,
    renewedGrant:renewed.grant, enabledAfterRenewal:renewed.enabled};
  await leave();
}

async function advisories() {
  stage("#104 scoped supplier bulletin and bilingual handoff");
  await serve();
  await navigate("advisories");
  const counts=[];
  let original;
  for (const [action,next,affected,verified,reopened] of [
    ["discovery","upgrade",2,0,0],["upgrade","rollback",1,1,0],["rollback",null,2,0,1]
  ]) {
    await click("[data-stage="+action+"]");
    await wait(action,next ? exists("[data-stage="+next+"]") : exists(".advisory-work .notice"));
    assert(await js(rows(".advisory-work .deployment",3)));
    assert.match(await textOf(".advisory-heading"),/DEMO-MCP-01/);
    const {groups}=await api("/api/advisories");
    const match=groups.filter(g=>g.advisory_id==="DEMO-MCP-01" && g.publisher_ref==="cirrus" && g.origin_ref==="registry-b");
    assert.equal(match.length,1);
    const g=match[0];
    assert.deepEqual([g.total,g.affected,g.pending,g.ready,g.reopened],[3,affected,1,verified,reopened]);
    counts.push({action, affected:g.affected, pending:g.pending, ready:g.ready, reopened:g.reopened});
    const live=g.deployments.find(d=>d.deployment_id==="mcp-live");
    original??=live.case_id;
    assert.equal(live.case_id,original);
    assert.equal(g.deployments.filter(d=>!!d.alert_id).length,reopened);
    assert.equal(live.reopened,!!reopened);
    const visible=await textOf(".advisory-work");
    for (const item of g.deployments) {
      assert(visible.includes(item.owner));
      assert(visible.includes(item.action_zh));
    }
  }
  await matrix("advisories");
  // Inspect the read-only dialog in both languages, without changing the OS clipboard.
  for (const lang of ["en","zh"]) {
    if (lang==="zh") await click("#language");
    await wait("advisory list",ready+" && "+exists(".deployment button"));
    await js("Array.from(document.querySelectorAll('.deployment')).find(d=>d.querySelector('.case-link').textContent==='mcp-live').querySelector('button').click()");
    await wait("handoff summary",exists("dialog.brief[open] textarea[readonly]"));
    const brief=()=>js("document.querySelector('dialog.brief textarea').value");
    const first=await brief();
    assert.equal(/[\u4e00-\u9fff]/.test(first),lang==="zh");
    for (const item of [original,"DEMO-MCP-01","owner-mcp-live","runtime-rollback","dependency-smoke","1.3.1"]) {
      assert(first.includes(item),"Missing selected deployment evidence");
    }
    assert.doesNotMatch(first,/mcp-secondary|mcp-unknown|owner-plugin|supply-recurrence\.json/);
    for (const width of [1366,390]) {
      await measure("brief",lang,width);
      assert(await js("(()=>{const d=document.querySelector('dialog.brief'); const r=d.getBoundingClientRect();return r.left>=0 && r.right<=innerWidth && d.scrollWidth<=d.clientWidth;})()"),"Overflow in handoff dialog");
    }
    await click("dialog.brief button:nth-of-type(2)");
    assert.equal(/[\u4e00-\u9fff]/.test(await brief()),lang!=="zh");
    await click("dialog.brief button:last-of-type");
    await wait("dismiss summary","!"+exists("dialog.brief"));
  }
  report.cases.advisories={steps:counts, stableCase:true, isolatedBrief:true};
  await leave();
}

const expandedWidths=[1440,390];
const checkedStats=async(selector,want)=>{
  const got=await js("Array.from(document.querySelectorAll("+q(selector+" .stat strong")+"),e=>e.innerText)");
  assert.deepEqual(got,want.map(String),"Unexpected values in "+selector);
};
async function investigations() {
  stage("#105 delegated permissions and late evidence");
  await serve();
  await sampleModule("delegation",rows(".data-table tbody tr",9));
  const d=(await api("/api/analysis/delegation")).report;
  await checkedStats("main .stats",[9,5,2,3]);
  assert.equal(d.evidence.length,29);
  const late=d.findings.find(f=>f.call_id==="call-04");
  assert(late.reason_codes.includes("grant_revoked") && late.effect==="completed");
  const changed=d.changes.find(item=>item.id===late.id);
  assert.equal(changed.prior_decision,"expected");
  await matrix("delegation",expandedWidths);
  await select("main .filters select","changed");
  await wait("changed call only",rows(".data-table tbody tr",d.changes.length));
  await click('.data-table a[href="#delegation/'+late.id+'"]');
  await wait("grant and receipt",exists("main .notice")+" && "+rows(".data-table tbody tr",late.evidence_refs.length));
  const displayed=await textOf("main");
  assert(displayed.includes(late.chain.join(" → ")) && late.receipt_ids.every(ref=>displayed.includes(ref)));
  await matrix("delegated-call",expandedWidths);
  report.cases.delegation={...d.summary,changes:d.changes.length,evidence:d.evidence.length};

  stage("Sharing, usage and independent delivery");
  await sampleModule("sharing",rows(".data-table tbody tr",8));
  const sharing=(await api("/api/analysis/sharing")).report;
  await checkedStats("main .stats",[8,3,3,2]);
  const restricted=sharing.findings.find(f=>f.case_id==="R-04");
  const unconfirmed=sharing.findings.find(f=>f.case_id==="R-02");
  assert.equal(unconfirmed.access,"observed");
  assert.notEqual(unconfirmed.transfer,"confirmed");
  assert.equal(restricted.classification,"restricted");
  await matrix("sharing",expandedWidths);
  await select("main .filters select","sent");
  await wait("independently verified transfers",rows(".data-table tbody tr",2));
  assert(!await js("document.querySelector('.data-table').innerText.includes('R-02')"));
  await click('.data-table a[href="#sharing/'+restricted.id+'"]');
  await wait("sensitive disclosure trail",rows(".data-table tbody tr",5));
  assert((await textOf(".data-table")).includes("classification-R-04"));
  await matrix("sharing-evidence",expandedWidths);
  report.cases.sharing=sharing.summary;

  stage("Deployment mapping, later corrections and withdrawn scope");
  await sampleModule("impact",exists('[data-impact="2/2/1"]'));
  const initial=await api("/api/analysis/impact");
  assert(!initial.related.workspace && initial.report.agents.length===2);
  const impactCases={default:"2/2/1",missing:"0/0/0",unbound:"0/0/0","before-correction":"1/1/0",
    corrected:"2/2/1","before-revocation":"2/2/1",revoked:"0/0/0",rebound:"0/0/0",conflict:"0/0/0",
    "no-receipt":"2/0/0","no-transfer":"2/2/0"};
  await matrix("impact",expandedWidths);
  for(const [scenario,value] of Object.entries(impactCases)) {
    await compareScenario("impact",scenario,exists('[data-impact="'+value+'"]'));
    if (scenario==="revoked") {
      await click(".impact-source summary");
      assert(await js(rows(".impact-source tbody tr",2)));
      await checkedStats(".impact-source",[2,2,1,0]);
    }
  }
  await checkAnalysis("impact",initial.revision);
  report.cases.impact={configuredAgents:initial.report.agents.length,comparisons:impactCases};
  await leave();
}

async function portable() {
  stage("Catalog mapping and trace candidates");
  await serve();
  await sampleModule("portable",rows(".data-table tbody tr",14));
  await checkedStats("main .stats",[6,5,3,0]);
  const unlinked=await api("/api/analysis/portable");
  assert(unlinked.transient && unlinked.report.summary.pending===14);
  await sampleModule("assets",rows(".data-table tbody tr",21));
  await navigate("portable","en");
  await wait("current catalog",exists("[data-action=load-alternate]"));
  await redraw("main .panel-title .actions button:first-child",rows(".data-table tbody tr",14));
  const linked=await api("/api/analysis/portable");
  assert(linked.dependency_revision && linked.report.summary.pending===4);
  await checkedStats("main .stats",[6,5,3,10]);
  await matrix("portable",expandedWidths);
  await select(".panel .filters select","mapped");
  await wait("catalog matches",rows(".data-table tbody tr",10));
  await select(".panel .filters select","called");
  await wait("recorded calls",rows(".data-table tbody tr",3));
  stage("#128 trace context and late parent");
  await redraw("[data-action=load-alternate]",exists('.trace-coverage[data-gaps="3"]')+" && "+rows(".trace-coverage tbody tr",5));
  const active=await api("/api/analysis/portable");
  assert(active.transient && active.report.trace_coverage.spans.length===5);
  await matrix("trace",expandedWidths);
  await select(".trace-coverage select","context");
  await wait("context records",rows(".trace-coverage tbody tr",2));
  const gaps={default:3,"before-parent":1,"after-parent":0,cycle:2,conflict:2};
  for(const [scenario,value] of Object.entries(gaps)){
    await compareScenario("portable",scenario,exists('.trace-coverage[data-gaps="'+value+'"]'));
  }
  await checkAnalysis("portable",active.revision);
  report.cases.portable={unlinked:14,mapped:10,calls:3,traceSpans:5,context:2,gaps};
  await leave();
}

async function crm() {
  stage("#117/#124 CRM legacy evidence and independent approval");
  await serve();
  await navigate("crm","en");
  const endpoint="/api/analysis/crm";
  const legacy=await api(endpoint+"/sample");
  assert(legacy.change_approval && legacy.approval_authority);
  delete legacy.change_approval;
  delete legacy.approval_authority;
  const file=join(runtime,"legacy-input.json");
  await writeFile(file,JSON.stringify(legacy));
  await upload(file);
  const state=(decision,approval)=>exists('.crm-outcome[data-decision="'+decision+'"] .crm-approval[data-state="'+approval+'"]');
  await wait("prior evidence without approval",state("needs_evidence","pending"));
  const held=(await api(endpoint)).report;
  assert(!held.close_recommended && held.review.state==="accepted" && held.verification.decision==="ready_to_close");
  await redraw("main .panel-title .actions button:first-child",state("ready_to_close","accepted"));
  const loaded=await api(endpoint);
  const source=loaded.report;
  assert(source.read_only && source.close_recommended && source.approval.reason_code==="approval_verified");
  assert(q(held.verification)===q(source.verification),"Approval rewrote native verification");
  const policy=loaded.crm_policy;
  assert.deepEqual([policy.baseline.summary.excessive,policy.readback.summary.excessive,policy.readback.summary.unknown],[2,0,1]);
  const policyStage=".crm-policy > label select";
  const policyRows=".crm-policy-rows tbody tr";
  const permissions=()=>js("Array.from(document.querySelectorAll('.crm-policy .stat strong'),n=>n.textContent)");
  await matrix("crm",expandedWidths,async lang=>{
    await click(".crm-approval summary");
    const detail=await textOf(".crm-approval");
    for(const id of ["reviewer:crm-change-board","executor:crm-change","reviewer:crm-independent","change-policy","change-decisions"]) {
      assert(detail.includes(id),"Missing approval role or independent source");
    }
    assert(detail.includes(lang==="zh"?"事前变更批准":"Pre-change approval"));
    assert(await js(rows(".crm-approval tbody tr",2)));
    assert.deepEqual(await permissions(),["18","10","7","1"]);
    assert(await js(rows(policyRows,18)));
    await select(policyStage,"baseline");
    assert.deepEqual(await permissions(),["18","16","1","1"]);
    await select(".crm-policy-rows select","excess");
    assert(await js(rows(policyRows,6)));
    await select(".crm-policy-rows select","unknown");
    assert(await js(rows(policyRows,1)));
    await select(policyStage,"verification");
    assert(await js(rows(policyRows,18)));
    await click(".crm-policy-sources > summary");
    assert((await textOf(".crm-policy-sources")).includes("r18"));
    assert((await textOf(".crm-policy")).includes(lang==="zh"?"未获审批":"Not approved"));
  });
  const examples=[
    ["recovery","ready_to_close","accepted",3,4,8],["partial-fix","failed","accepted",2,4,8],
    ["missing-evidence","needs_evidence","accepted",3,0,0],["business-regression","failed","accepted",3,3,8],
    ["version-mismatch","needs_evidence","blocked",0,0,0],["self-review","needs_evidence","accepted",3,4,8],
    ["recurrence","reopened","accepted",3,4,8],
    ...["missing-approval","wrong-plan","revoked-authority","self-approval","late-approval","withdrawn-approval"]
      .map(name=>[name,"needs_evidence",name==="missing-approval"?"pending":"blocked",3,4,8])
  ];
  for(const [name,decision,approval,readback,positive,negative] of examples) {
    await compareScenario("crm",name,state(decision,approval));
    const stats=await js("Array.from(document.querySelectorAll('.crm-verification .stat strong'),n=>n.textContent)");
    assert.deepEqual(stats.slice(0,3),[readback+" / 3",positive+" / 4",negative+" / 8"],name);
    assert(await js(rows(".crm-readback tbody tr",3)+" && "+rows(".crm-checks tbody tr",12)));
    if(name==="recurrence") {
      assert((await textOf(".crm-outcome")).includes("r19"));
      assert((await textOf(".crm-verification")).includes("r18"));
      assert(await js(exists('.crm-policy [data-phase="followup"]')));
      await click(".crm-policy-sources > summary");
      assert((await textOf(".crm-policy-sources")).includes("r19"));
      await select(".crm-policy-rows select","excess");
      assert(await js(rows(policyRows,3)));
    }
    if(name==="self-approval") {
      await matrix("crm-blocked",expandedWidths,async lang=>{
        const reason=await textOf(".crm-approval summary");
        assert(reason.includes(lang==="zh"?"审批人不独立":"Approver is not independent"));
      });
    }
  }
  await click('.analysis-exercises a[href="#crm"]');
  await wait("current CRM restored",state("ready_to_close","accepted"));
  await checkAnalysis("crm",loaded.revision);
  report.cases.crm={exercises:examples.length,policyCells:18,excessiveActions:[2,0,1],priorApprovalCounterexamples:6,heldLegacy:true,sameNativeVerification:true,
    checks:{readback:3,positive:4,negative:8}};
  await leave();
}

async function draftReview() {
  stage("#222 optional CRM draft review and return to rules");
  const args=["--state",join(runtime,"crm-drafts")];
  const current="/api/analysis/crm", endpoint=current+"/drafts";
  const choose=".draft-content select";
  const launch="[data-action=compare-drafts]";
  const prefer="[data-draft-choice=suggestion]";
  const drop="[data-draft-choice=dismiss]";
  const baseline="[data-draft-choice=baseline]";
  const count=async n=>wait("preference history "+n,rows(".draft-history > div",n));
  const summary=async()=>api(endpoint);
  await serve(...args);
  await navigate("crm","en");
  await click("[data-action=load-analysis]");
  await wait("CRM sample for drafts",exists(launch));
  const original=await api(current);
  const first=await summary();
  assert(first.report.read_only && first.history.length===0);
  const score=first.report.score;
  assert.deepEqual([score.total,score.paired,score.baseline_correct,score.baseline_paired_correct,score.suggestion_correct,score.fallback],[13,12,13,12,2,11]);
  for (const lang of ["en","zh"]) {
    if (lang==="zh") await navigate("crm",lang);
    await wait("draft comparison button",exists(launch));
    await click(launch);
    await wait("eligible stable plan",exists(choose)+" && "+exists(prefer));
    await select(choose,"supported_split");
    await click(".draft-evidence summary");
    assert((await textOf(".draft-evidence")).includes("sha256:"));
    await measure("draft-review",lang,1280,".crm-drafts");
    for(const row of first.report.rows) {
      await select(choose,row.row_id);
      await wait("row "+row.row_id,exists('.draft-example[data-row="'+row.row_id+'"]'));
      const dismissed=lang==="zh" && row.row_id==="supported_split";
      assert.equal(await js(exists(prefer)),!dismissed && !row.fallback && Boolean(row.suggestion),row.row_id);
      assert.equal(await js(exists(".draft-missing")),Boolean(row.missing?.length),row.row_id);
      assert(await js(exists(baseline)));
    }
    await select(choose,"foreign_citation");
    assert(!await js(exists(prefer)));
    assert((await textOf(".draft-comparison")).includes(lang==="zh"?"动作相同，依据未通过核对":"Same action · evidence check failed"));
    await click(".draft-evidence summary");
    await measure("draft-withheld",lang,320,".draft-example");
    if(lang==="en"){
      await select(choose,"supported_split");
      await click(prefer);
      await count(1);
      await click(drop);
      await count(2);
      assert(await js(exists(".draft-comparison.dismissed")));
      await leave();
      await serve(...args);
    } else {
      await select(choose,"supported_split");
      await wait("prior dismissal",exists("[data-reveal-draft]"));
      await click("[data-reveal-draft]");
      await click(baseline);
      await count(3);
      await click(".draft-history summary");
      await measure("draft-history",lang,390,".draft-history");
    }
  }
  const last=await summary();
  assert.deepEqual(last.history.map(v=>v.choice),["baseline","dismiss","suggestion"]);
  assert.equal(last.report.report_id,first.report.report_id);
  assert.deepEqual(await api(current),original);
  report.cases.repairDrafts={...score,choices:last.history.length,restored:true,unchanged:true};
  await leave();
}

async function verifyRefundHandoff(before) {
  const original = await readFile(join(samples,"refund-behavior.json"),"utf8");
  const cli = JSON.parse(execFileSync(binary,[...prefix,"--analyze","refund","--input",
    join(root,"go/internal/enterprise/refundreview/sample.json")],{encoding:"utf8",timeout:20000}));
  const id=before.id, path="/api/cases/"+id;
  const source=await api(path);
  const originalURL="/api/reports/"+source.events[0].artifact;
  const exact=()=>js("fetch("+q(originalURL)+").then(r=>r.text())");
  assert.equal(await exact(),original,"Original report changed");
  const stale = await js("document.querySelector('.refund-current a').getAttribute('href')");
  await js("document.querySelector('.handoff-controls input[placeholder]').value='PAY-207'");
  await click(".handoff-controls button");
  await wait("deadline in refund facts",exists(".refund-current [data-refund=due_at]"));
  const current=await api(path), f=current.refund_facts;
  const n=(await api("/api/home")).overview.notices.find(x=>x.id===id);
  assert.deepEqual(n.refund_facts,f);
  assert.equal(f.root_task_id,"T-17");
  assert.equal(f.case_id,id);
  assert.equal(f.due_at,current.handoffs[0].due_at);
  for (const key of ["at","known_at","root_task_id","decision","currency"]) assert.equal(f[key],cli[key],key);
  for (const key of ["gross_minor","net_minor","historical_excess_minor"]) assert.equal(f[key],String(cli[key]),key);
  assert.equal(f.limit_minor,String(cli.authorizations[0].limit_minor));
  assert.equal(await js("fetch("+q(stale)+").then(r=>r.status)"),409);
  const screens = [
    ["en","Asia/Kolkata","UTC+05:30",false],["zh-Hans","America/New_York","UTC-05:00",false],
    ["zh-Hant-HK","Asia/Kolkata","UTC+05:30",true]
  ];
  const utc = x => x.replace("T"," ").replace(/Z$/," UTC");
  for(const [language,zone,offset,rtl] of screens){
    const lang=language==="zh-Hans"?"zh":"en";
    await navigate("home",language+"&tz="+encodeURIComponent(zone));
    const zoneName=await js("new Intl.DateTimeFormat('en',{timeZone:"+q(zone)+"}).resolvedOptions().timeZone");
    await wait("localized notice",exists(".inbox-item .refund-notice")+
      " && display.zone==="+q(zoneName)+" && document.documentElement.lang.startsWith("+q(lang)+")");
    if (rtl) {
      assert(await js("display.languageFallback===true"));
      await js("document.documentElement.dir='rtl'");
    }
    const amounts=async scope=>js("Object.fromEntries(Array.from(document.querySelector("+q(scope)+").querySelectorAll('bdi[dir=ltr][data-refund]'),v=>[v.dataset.refund,v.textContent]))");
    const brief=await amounts(".refund-notice");
    for(const [key,want] of Object.entries({limit_minor:"100.00 CNY",gross_minor:"120.00 CNY",net_minor:"120.00 CNY",historical_excess_minor:"20.00 CNY"})){
      assert.equal(brief[key],want);
    }
    assert(brief.due_at.includes(utc(f.due_at)) && brief.due_at.includes(zoneName));
    await click(".inbox-item .case-link");
    await wait("localized case",exists(".refund-current a"));
    const fields=await amounts(".refund-current");
    for(const [key,value] of Object.entries(brief)) assert.equal(fields[key],value,key);
    assert.equal(fields.root_task_id,f.root_task_id);
    assert(fields.at.includes(utc(cli.at)) && fields.at.includes(offset));
    assert(fields.known_at.includes(utc(cli.known_at)) && fields.known_at.includes(zoneName));
    const href = await js("document.querySelector('.refund-current a').getAttribute('href')");
    assert.equal(href,path+"/refund/handoff/"+f.revision);
    assert.deepEqual(await api(href),f);
    if (zone==="America/New_York") {
      const clocks=await js("['2026-11-01T05:30:00Z','2026-11-01T06:30:00Z'].map(displayTime)");
      assert(clocks[0].includes("01:30:00 UTC-04:00") && clocks[1].includes("01:30:00 UTC-05:00"));
    }
    assert.equal(await js("refundValue('9007199254740993','CNY')"),"90071992547409.93 CNY");
    assert.equal(await js("refundValue('0','CNY')"),"0.00 CNY");
    assert.notEqual(await js("refundValue('','CNY')"),"0.00 CNY");
    await measure(rtl?"refund-rtl":"refund-handoff",lang,rtl?320:390);
  }
  assert.equal(await exact(),original,"Presentation or handoff changed the original");
  report.cases.refundHandoff={locales:screens.map(row=>row[0]),fullPrecision:true,representations:4,expiredLink:409};
}

async function protectedDelivery() {
  stage("#214 designated evidence receipt and withdrawal");
  const policy=join(runtime,"delivery.json");
  const tokens=issueLocalTokens(policy);
  const args=["--state",join(runtime,"delivery"),"--access",policy];
  await serve(...args);
  await navigate("cases","en",true);
  await signIn(tokens,"operator");
  await click(".choice button");
  await wait("cases for handoff",rows(".cases-table tbody tr",13));
  await chooseCase("support-mcp");
  await wait("unassigned handoff",exists(".delivery-detail[data-state=assignment]"));
  const id=await js("location.hash.split('/').at(-1)");
  assert.match(id,/^[a-f0-9]{64}$/);
  await js("document.querySelector('.handoff-controls input[placeholder]').value='ONCALL-12'");
  await click(".handoff-controls button");
  await wait("assigned without mandate",exists(".delivery-detail[data-state=authority]"));
  const source=JSON.parse(await readFile(policy,"utf8"));
  const stamp=offset=>new Date(Date.now()+offset).toISOString().replace(/\.\d+Z$/,"Z");
  const responsibility={case_id:id,owner:"team-support-mcp",assignee:"local-operator",approval_ref:"local-approval-9",
    not_before:stamp(-3600000),expires_at:stamp(3600000)};
  const allow=async enabled=>writeFile(policy,JSON.stringify(enabled?{...source,responsibilities:[responsibility]}:source));
  await allow(true);
  await click("[data-handoff-summary]");
  const action="dialog[open] [data-confirm-receipt]";
  await wait("designated evidence brief",exists(action));
  assert.equal(await textOf(action),"Confirm evidence received");
  await allow(false);
  await click(action);
  await wait("withdrawn in dialog","document.querySelector('dialog .actions [role=status]')?.textContent.includes('Reopen')");
  const toggle="dialog[open] [data-brief-language]";
  await click(toggle);
  const title=await textOf("dialog h2");
  assert.equal(title,"交接摘要");
  assert.equal(await js("document.querySelector('dialog').getAttribute('aria-label')"),title);
  assert.equal(await js("document.querySelector('dialog textarea').getAttribute('aria-label')"),title);
  assert.equal(await js("document.querySelector('dialog').lang"),"zh-Hans");
  assert.equal(await textOf(action),"确认收到本轮依据");
  assert.equal(await textOf("dialog button:first-of-type"),"复制摘要");
  assert.equal(await textOf("dialog button:last-of-type"),"完成");
  assert.match(await textOf("dialog .actions"),/请重新打开摘要/);
  assert(await js(exists(action+":disabled")));
  // Exercise the fallback and successful feedback without touching a
  // clipboard outside this isolated document.
  await js("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error()}}});void 0");
  await click("dialog button:first-of-type");
  await wait("manual copy fallback","document.querySelector('dialog .actions').innerText.includes('请使用键盘复制')");
  assert.match(await textOf("dialog .actions"),/请重新打开摘要/);
  await js("navigator.clipboard.writeText=async()=>{};void 0");
  await click("dialog button:first-of-type");
  await wait("copy feedback","document.querySelector('dialog .actions').innerText.includes('已复制')");
  await js("delete navigator.clipboard");
  assert.match(await textOf("dialog .actions"),/请重新打开摘要/);
  await measure("denied-receipt-chinese","en",320,"dialog.brief");
  await click(toggle);
  assert.equal(await textOf(action),"Confirm evidence received");
  assert.equal(await textOf("dialog h2"),"Handoff summary");
  assert.match(await textOf("dialog .actions"),/Reopen/);
  assert(!await js(exists("[data-confirmed]")));
  assert(await js(exists(action+":disabled")));
  await measure("denied-receipt-english","en",1280,"dialog.brief");
  assert(!await js(exists("[data-confirmed]")));
  await js("document.querySelector('dialog[open]').close()");
  await wait("withdrawn mandate",exists(".delivery-detail[data-state=authority]:focus"));
  await allow(true);
  await leave();
  await serve(...args);
  await navigate("case/"+id,"zh",true);
  await signIn(tokens,"operator");
  await wait("mandate restored",exists(".delivery-detail[data-state=assigned]"));
  await click("[data-handoff-summary]");
  await wait("authorized evidence brief",exists(action));
  assert.equal(await textOf(action),"确认收到本轮依据");
  await click(action);
  await wait("accepted by designated account",exists("dialog [data-confirmed=true]"));
  await js("document.querySelector('dialog[open]').close()");
  await wait("receipt in timeline",exists(".delivery-detail[data-state=received]:focus"));
  await click("#home-link");
  await wait("receipt timing",exists(".delivery-progress")+" && document.querySelector('.delivery-progress')?.textContent.includes('P90')");
  const timing=await js("workspace.overview.delivery");
  assert.equal(timing.received,1);
  await wait("receipt also visible in the inbox",exists(".inbox-item [data-delivery=received]"));
  assert.equal(await js("deliveryInterval(492300243)"),"5 天 16 时");
  assert.equal(timing.exercises,0);
  assert.equal(timing.from_publication.samples,1);
  assert.equal(timing.from_publication.median_ms,timing.from_publication.p90_ms);
  assert.equal(timing.rows.find(row=>row.id===id).accepted,false);
  await measure("authorized-delivery","zh",390,".delivery-progress");
  await leave();
  await serve(...args);
  await navigate("home","en",true);
  await signIn(tokens,"operator");
  const restored=await js("workspace.overview.delivery");
  assert.deepEqual(restored,timing);
  assert.deepEqual(await js("[0,1500,60500,3661000,492300243].map(deliveryInterval)"),["0 ms","1.5 s","1 min 0 s","1 h 1 min","5 d 16 h"]);
  await measure("authorized-delivery","en",1280);
  await allow(false);
  await click("#cases-link");
  await wait("cases after withdrawal",rows(".cases-table tbody tr",13));
  await click("#home-link");
  await wait("withdrawal removes timing",exists(".delivery-progress")+" && workspace.overview.delivery.received===0");
  assert(!await js("Boolean(workspace.overview.delivery.from_publication)"));
  report.cases.authorizedDelivery={current:1,interrupted:true,restart:true,afterWithdrawal:0,eligible:timing.rows.length};
  await leave();
}

async function verifyDelivery(id,args) {
  const entry="/api/cases/"+id;
  const getRow=async()=> (await api(entry)).delivery;
  const state=async()=> (await api("/api/home")).overview.delivery;
  assert.equal((await getRow()).state,"assigned");
  for (const lang of ["zh","en"]) {
    await navigate("case/"+id,lang);
    await click("[data-handoff-summary]");
    const action="dialog[open] [data-confirm-receipt]";
    if (lang==="zh") {
      await wait("evidence summary",exists(action));
      assert.equal(await textOf(action),"演练确认收到");
      assert.equal((await getRow()).state,"opened");
      assert.equal((await state()).exercises,0);
      await click(action);
      await wait("confirmed receipt",exists("dialog[open] [data-confirmed=true]"));
    } else {
      await wait("persisted acknowledgment",exists("dialog[open] [data-brief-receipt=confirmed]"));
      assert(!await js(exists(action)));
      assert.match(await textOf("dialog [data-brief-receipt]"),/Confirmed in exercise/);
    }
    await js("document.querySelector('dialog[open]').close()");
    await wait("current exercise receipt",exists(".delivery-detail[data-state=exercise]"));
    await click(".delivery-detail summary");
    await measure("evidence-receipt",lang,390,".delivery-detail");
    const d=await state(), row=await getRow();
    assert.deepEqual(d.rows,[row]);
    assert(row.received_at && row.published_at && row.assigned_at && row.opened_at);
    assert.equal(d.received,0);
    assert.equal(d.exercises,1);
    assert(!d.from_publication && !d.from_observation && !row.accepted);
    await navigate("home",lang);
    await click(".delivery-list summary");
    assert((await textOf(".delivery-list a")).includes("T-17"));
    assert((await textOf(".delivery-list a")).includes(lang==="en"?"Exercise receipt":"演练已确认"));
    await measure("handoff-progress",lang,320,".delivery-progress");
    if (lang==="zh") {
      await leave();
      await serve(...args);
      assert.deepEqual(await getRow(),row);
    }
  }
  report.cases.evidenceReceipt={languages:2,exerciseOnly:true,restored:true};
}

async function refunds() {
  stage("Refund replay, exact amounts and persistent history");
  const args=["--state",join(runtime,"refund")];
  await serve(...args);
  await navigate("cases","en");
  await upload(join(samples,"refund-behavior.json"));
  await wait("one refund case",rows(".cases-table tbody tr",1));
  await chooseCase("T-17");
  await wait("refund controls",exists("[data-source=refund]"));
  const before=await lookup("T-17");
  const scenarios=[
    ["default","violated","12000","12000","2000"],["duplicate","violated","12000","12000","2000"],
    ["missing-ledger","unknown","","",""],["within-limit","satisfied","10000","10000","0"],
    ["before-revocation","satisfied","10000","10000","0"],["late-revocation","violated","10000","10000","0"],
    ["reversal","violated","12000","6000","2000"]
  ];
  const details=()=>api("/api/cases/"+before.id);
  for(const [i,[name,decision,gross,net,excess]] of scenarios.entries()) {
    await select(".refund-comparison select",name);
    await click("[data-source=refund]");
    await wait("refund "+name,exists('.refund-entry[data-comparison="'+(i+1)+'"][open] dl'));
    const row=(await details()).comparisons.at(-1);
    assert.deepEqual([row.source,row.decision,row.gross_minor,row.net_minor,row.excess_minor],
      [name,decision,gross,net,excess]);
    assert.equal(row.transactions,name==="missing-ledger"?0:2);
    assert.equal(row.reversals,name==="reversal"?1:0);
  }
  const history=(await details()).comparisons;
  assert.deepEqual(await lookup("T-17"),before,"Recalculation modified the published case");
  await matrix("refund",expandedWidths,async()=>{
    const last='.refund-entry[data-comparison="7"]';
    if (!await js(exists(last+"[open]"))) await click(last+" summary");
    await wait("reversal amounts",exists(last+" dl"));
    const text=await textOf(last);
    for(const value of ["120.00 CNY","60.00 CNY","20.00 CNY"]) assert(text.includes(value));
  });
  await leave();
  await serve(...args);
  await navigate("case/"+before.id,"zh");
  assert(await js(rows(".refund-entry",7)));
  assert(q((await details()).comparisons)===q(history),"Comparisons changed after restart");
  await verifyRefundHandoff(before);
  await verifyDelivery(before.id,args);
  report.cases.refund={comparisons:history.length,caseUnchanged:true,restored:true,duplicateCountedOnce:true,lateRevocation:"violated"};
  await leave();
  await refundTimeline({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,exists,measure,
    textOf,ready,api,lookup,report,chooseCase,upload,holdResponse,releaseResponse});
}

async function exceptions() {
  stage("#129 independent incidents and expiry");
  const args=["--state",join(runtime,"exceptions")];
  await serve(...args);
  await navigate("cases","zh");
  await upload(join(samples,"ingress-discovery.json"));
  await wait("confirmed ingress risk",rows(".cases-table tbody tr",5));
  const c=await lookup("support-mcp");
  const endpoint="/api/cases/"+c.id+"/exception";
  await chooseCase("support-mcp");
  await wait("exception link",exists(".exception-link"));
  await click(".exception-link");
  await wait("exception controls",exists("#exception-scenario"));
  const hasState=value=>exists('.exception-outcome [data-exception-state="'+value+'"]');
  const exercises=[
    ["accepted","active"],["false-positive","active"],["expired","expired"],
    ["departed","needs_review"],["revoked","needs_review"],["self-approval","blocked"],
    ["missing-approval","needs_review"],["missing-control","needs_review"],["failed-control","needs_review"],
    ["expired-control","expired"],["mitigated","active"]
  ];
  let incident;
  for (const [i,[scenario,state]] of exercises.entries()) {
    await select("#exception-scenario",scenario);
    await redraw("[data-action=import-exception]",hasState(state)+" && "+rows(".exception-history tbody tr",i+1));
    const r=await api(endpoint);
    incident??=r.incidents[0];
    assert.deepEqual([r.version,r.state,r.active,r.incidents.length],[i+1,state,state==="active",1]);
    assert.deepEqual(r.incidents[0],incident);
    assert(incident.state==="open" && (await textOf(".exception-incidents")).includes(incident.incident_ref));
  }
  await matrix("exception",expandedWidths);
  // Shorten only the independent observation window. No request or approval
  // is altered. The browser must notice expiry without a manual refresh.
  const bounded=await api(endpoint+"/example/accepted");
  bounded.control.expires_at=new Date((Math.ceil(Date.now()/1000)+4)*1000).toISOString().replace(".000Z","Z");
  const file=join(runtime,"bounded.json");
  await writeFile(file,JSON.stringify(bounded));
  await upload(file,".exception-controls input[type=file]");
  await wait("fresh control",hasState("active")+" && "+rows(".exception-history tbody tr",12));
  await wait("automatic control expiry",hasState("expired"),10000);
  const expired=await api(endpoint);
  assert(expired.review_due && expired.reason_code==="control_expired" && expired.history[0].state==="active");
  assert.deepEqual(await lookup("support-mcp"),c,"An exception changed the original risk");
  await click("#exceptions-link");
  await wait("review due",exists('main .data-table [data-exception-state="expired"]'));
  await matrix("exception-queue",expandedWidths);
  await leave();
  await serve(...args);
  await navigate("exception/"+c.id,"en");
  await wait("durable exception",hasState("expired")+" && "+rows(".exception-history tbody tr",12));
  await click("#cases-link");
  await wait("repair upload",rows(".cases-table tbody tr",5)+" && "+exists("main input[type=file]")+" && "+ready);
  await upload(join(samples,"ingress-mcp-repair.json"));
  await wait("independent repair","document.querySelector('main summary')?.textContent.includes('2')");
  assert.equal((await lookup("support-mcp")).decision,"ready_to_close");
  await navigate("exception/"+c.id,"zh");
  await wait("open incident after repair",exists(".exception-incidents")+" && "+hasState("needs_review"));
  assert(!await js(exists("#exception-scenario")));
  const recovered=await api(endpoint);
  assert.deepEqual(recovered.incidents,[incident]);
  assert.equal(recovered.version,12);
  report.cases.exceptions={exercises:11,imports:12,automaticDeadline:true,restored:true,openIncidents:1,repairDoesNotCloseIncident:true};
  await leave();
}

async function usage() {
  stage("#133 settlement, availability and independent recovery");
  await serve();
  await sampleModule("usage",exists('.usage-window[data-settled="5"][data-failed="3"][data-recovered="1"][data-pending="0"]'));
  assert(await js(rows(".usage-rules tbody tr",12)+" && !"+exists("a.usage-link")));
  const active=await api("/api/analysis/usage");
  await matrix("usage",expandedWidths);
  const expected={default:{settled:5,failed:3,pending:0,recovered:1},
    "before-settlement":{settled:4,pending:2},"after-settlement":{settled:5,pending:0},
    conflict:{settled:4},missing:{settled:4},units:{settled:3},outage:{recovered:0},recovered:{recovered:1},
    "policy-change":{settled:5,failed:3}};
  for (const [scenario,attributes] of Object.entries(expected)) {
    const matches=".usage-window"+Object.entries(attributes).map(([key,v])=>'[data-'+key+'="'+v+'"]').join("");
    await compareScenario("usage",scenario,exists(matches)+" && "+rows(".usage-rules tbody tr",12));
    const {report:raw}=await api("/api/analysis/usage/compare/"+scenario);
    const view=await js("({...document.querySelector('.usage-window').dataset})");
    assert.deepEqual([+view.settled,+view.failed,+view.recovered,+view.pending],
      [raw.summary.settled_attempts,raw.summary.failed,raw.availability.recovered,raw.summary.pending]);
    if (scenario==="before-settlement") {
      assert(!await js("/line-gen-3|billing-gen-3/.test(document.body.textContent)"));
      await matrix("usage-pending",expandedWidths);
    }
    if (scenario==="policy-change") {
      assert.equal(raw.facts_digest,active.report.facts_digest);
      assert.equal(raw.summary.skipped,2);
    }
    if (scenario==="conflict") assert.equal(raw.summary.conflicts,1);
  }
  await checkAnalysis("usage",active.revision);
  await navigate("assets","en");
  await wait("matching budget inventory",exists("[data-action=load-alternate]"));
  await redraw("[data-action=load-alternate]",exists('a[href="#asset/router-live"]'));
  await navigate("usage","zh");
  await wait("deployment in active inventory",exists('.usage-window a.usage-link[href="#asset/router-live"]'));
  await click(".usage-window a.usage-link");
  await wait("matching router",exists('main a.usage-link[href="#usage"]'));
  await click("main a.usage-link");
  await wait("return to active budget",exists('.usage-window[data-settled="5"]'));
  report.cases.usage={comparisons:Object.keys(expected).length,rules:12,settled:5,failed:3,recovered:1,separateInventory:true};
  await leave();
}

async function pairedImpact() {
  stage("Two exact source revisions, reverse links and invalidation");
  await serve();
  const packet=await api("/api/analysis/impact/sample");
  assert(packet.assets && packet.delegation && packet.mapping);
  async function write(module,document,expected) {
    await navigate(module,"en");
    await wait(module+" template",exists('a[href="/api/analysis/'+(module==="assets"?"catalog":module)+'/sample"]'));
    const file=join(runtime,"paired-"+module+".json");
    await writeFile(file,q(document));
    await upload(file);
    await wait(module+" upload",ready+" && "+exists(".fine-print")+" && "+expected);
  }
  await write("assets",packet.assets,exists("main .data-table tbody"));
  await write("delegation",packet.delegation,rows("main .data-table tbody tr",2));
  await write("impact",packet.mapping,rows('main .data-table a[href^="#delegation/"]',2));
  const paired=await api("/api/analysis/impact");
  assert(paired.related.workspace && paired.report.links.length===2);
  const first=paired.report.links[0];
  const asset="asset/"+paired.report.deployment_id;
  const call="delegation/"+first.finding_id;
  await click('main a[href="#'+call+'"]');
  await wait("call to deployed service",exists('main a[href="#impact"]')+" && "+exists('main a[href="#'+asset+'"]'));
  await click('main a[href="#'+asset+'"]');
  await wait("deployment to delegated call",exists('main a[href="#'+call+'"]'));
  await matrix("impact-asset",expandedWidths);
  // A refreshed export with the same labels still has a distinct source
  // revision. The old mapping must not attach to this replacement.
  await navigate("assets","zh");
  await wait("asset update",exists(".fine-print")+" && "+exists('a[href="/api/analysis/catalog/sample"]'));
  const replacement=join(runtime,"revised-assets.json");
  await writeFile(replacement,q(packet.assets)+"\n");
  await upload(replacement);
  await until("paired revision cleared",async()=>!(await api("/api/analysis/impact")).report);
  const revised=await api("/api/analysis/delegation");
  assert(!revised.impact_links?.length);
  await navigate(call,"en");
  await wait("call after catalog replacement","document.querySelector('h1')?.innerText==="+q(first.call_id));
  assert(!await js(exists('main a[href="#impact"]')));
  report.cases.impact.workspaceLinks=2;
  report.cases.impact.staleLinksRemoved=true;
  await leave();
}

async function timedHome(width,lang) {
  await serve();
  await viewport(width);
  const started=performance.now();
  await navigate("home",lang);
  assert(await js("document.querySelector('.home .choice button:not(:disabled)')?.getClientRects().length>0"));
  const navigation=performance.now()-started;
  observe("homeNavigationToAction",navigation);
  await measure("home-empty",lang,width);
  const sample=await redraw(".choice button",exists(".inbox-item .case-link"));
  observe("sampleToFirstCase",sample);
  const w=await api("/api/home");
  assert.equal(w.reports,10);
  assert.equal(w.cases.length,14);
  const ringValues=await js("Array.from(document.querySelectorAll('.workload-ring .ring-segment'),segment=>[segment.dataset.ringSegment,Number(segment.getAttribute('stroke-dasharray').split(' ')[0])])");
  assert(Math.abs(ringValues.reduce((sum,[,value])=>sum+value,0)-100)<.001,"Ring must represent the complete real workload");
  assert(Math.abs(ringValues.find(([key])=>key==='critical')[1]-100*3/14)<.001,"Critical ring segment must use the real denominator");
  assert.deepEqual(await js("(()=>{const meter=document.querySelector('[data-filter=critical] meter');return [meter.value,meter.max]})()"),[3,14]);
  assert.deepEqual(w.overview.notices.slice(0,3).map(n=>n.reason),["recurrence","recurrence","business"]);
  const top=await js("Array.from(document.querySelectorAll('.inbox-item .case-link'),a=>a.textContent).slice(0,3)");
  assert.deepEqual(top,["support-mcp","mcp-live","T-17"]);
  await measure("home",lang,width);
  assert(await js(rows(".inbox-item",7)));
  await click(".inbox .pager button:last-child");
  await wait("second page","document.querySelector('.inbox .pager button:last-child')?.disabled && "+rows(".inbox-item",7));
  assert(!await js("document.querySelector('.inbox-list').innerText.includes('T-17')"));
  await click(".inbox .pager button:first-child");
  const results=await js(`(async()=>{
    const values=[];
    for(let i=0;i<5;i++){
      const filter=i%2?"all":"critical";
      const start=performance.now();
      const target=document.querySelector("[data-filter="+filter+"]");
      target.click();
      await new Promise(requestAnimationFrame);
      await new Promise(requestAnimationFrame);
      const count=document.querySelectorAll(".inbox-item").length;
      if(count!==(i%2?7:3)||target.getAttribute("aria-pressed")!=="true")return [];
      if(i%2?document.querySelector('.workload-ring.group-selected'):!document.querySelector('[data-ring-segment=critical].chosen'))return [];
      values.push(performance.now()-start);
    }
    return values;
  })()`);
  assert.equal(results.length,5,"Unexpected filter count or selection");
  for (const v of results) observe("homeFilter",v);
  for(let i=0;i<3;i++) observe("homeRefresh",await redraw(".home .page-head button",exists(".inbox-item .case-link")));
  if (!report.workload.caseEvents) {
    let events=0;
    for (const c of w.cases) events+=(await api("/api/cases/"+c.id)).events.length;
    const deployments=new Set(w.cases.filter(c=>c.kind==="supply").map(c=>q([c.scope,c.subject])));
    Object.assign(report.workload,{reports:w.reports,cases:w.cases.length,caseEvents:events,
      supplyDeployments:deployments.size,initialNotices:w.overview.notices.length});
  }
  report.cases.home.samples.push({lang,width,navigation:Number(navigation.toFixed(2)),sample:Number(sample.toFixed(2))});
  await leave();
}

async function home() {
  stage("#104 homepage, update priority and timed interaction");
  report.cases.home={prioritized:3,paged:14,filterMatches:3,samples:[]};
  for(const lang of ["en","zh"]) {
    for(const width of expandedWidths) await timedHome(width,lang);
  }
}

async function operationsMatrix() {
  stage("Independent comparison across registered analyses");
  await serve();
  const checks=[
    ["changeimpact","changeimpact",r=>{const s=r.summary; return [r.method,r.primary_coverage,r.coverage,s.affected,s.entered,s.left,s.unknown,s.critical_missed_before,s.critical_missed_after];}],
    ["feedsync","feedsync",r=>{const s=r.summary; return [r.state,s.registered,s.confirmed,s.expected,s.needs_evidence,s.unclaimed,s.usable,s.stale,s.outstanding,s.duplicates,s.pending_pages];}],
    ["calibration","calibration",r=>[r.state,r.summary.samples,r.summary.families,r.summary.regressions,r.summary.recoveries,r.summary.unknown_strata]],
    ["knowledge","knowledge",r=>[r.summary.verified,r.summary.violations,r.summary.pending]],
    ["receiver","totals",r=>[r.summary.verified,r.summary.violations,r.summary.pending]],
    ["priority","priority",r=>[r.decisions.length,...["respond","verify_urgent","verify","review","monitor"].map(v=>r.decisions.filter(d=>d.lane===v).length)]],
    ["handoff","handoff",r=>[r.state,r.summary.complete_pairs,r.summary.complete_rows,r.summary.critical,r.summary.waiting,r.summary.duplicates]],
    ["rehearsal","drill",r=>[r.decision,r.handoff.state,r.drill.state]],
    ["provenance","provenance",r=>[r.summary.verified,r.summary.pending,r.summary.violations]],
    ["governance","human",r=>[r.state,r.signature_state]],
    ["regression","regression",r=>[r.summary.unique_samples,r.summary.families,r.summary.fixtures,r.summary.baselines,r.summary.unknown_languages]]
  ];
  for (const [name,field,tally] of checks) {
    stage("Validating "+name+" against the Go response");
    const selector="[data-"+field+"]";
    const tallyShown=()=>js("document.querySelector("+q(selector)+").getAttribute("+q("data-"+field)+")");
    await sampleModule(name,exists(selector));
    const active=await api("/api/analysis/"+name);
    const expected=tally(active.report).join("/");
    assert.equal(await tallyShown(),expected);
    await matrix(name,expandedWidths,async()=>assert.equal(await tallyShown(),expected));
    const choices=await js("Array.from(document.querySelectorAll('.analysis-exercises select option'),v=>v.value)");
    assert(choices.length>1,name+" missing comparison cases");
    if (name==="changeimpact") {
      assert.equal(choices.length,19);
      assert.equal(expected,"incremental/complete/complete/5/4/2/0/0/0");
      assert(await js(rows(".impact-misses tbody tr",2)));
      assert(await js(rows(".impact-tasks tbody tr",8)));
      await select(".impact-tasks select","entered");
      await wait("entered the review",rows(".impact-tasks tbody tr",4));
      await select(".impact-tasks select","left");
      await wait("left the review",rows(".impact-tasks tbody tr",2));
    }
    if (name==="feedsync") {
      assert.equal(choices.length,15);
      assert.equal(expected,"complete/5/2/2/1/1/9/0/1/0/0");
      assert(await js(rows(".feed-windows tbody tr",2)));
      assert(await js(rows(".feed-routes tbody tr",5)));
      assert((await textOf(".feed-leads")).includes("candidate-mcp"));
      assert(!JSON.stringify(active.report).includes("external-c1"));
    }
    if (name==="calibration") {
      assert.equal(choices.length,13);
      assert.equal(expected,"comparable/72/24/6/1/0");
      assert(await js(exists('[data-worst="ar"]')));
      assert(await js(rows(".calibration-strata > .data-grid tbody tr",6)));
      await select(".calibration-pairs select","regression");
      await wait("six changed decisions",rows(".calibration-pairs tbody tr",6));
      await select(".calibration-pairs select","recovery");
      await wait("one recovery",rows(".calibration-pairs tbody tr",1));
      await click(".calibration-method > summary");
      assert(await js(rows(".calibration-method[open] tbody tr",7)));
    }
    if (name==="handoff") {
      assert.equal(choices.length,18);
      assert.equal(active.report.expansion_recommended,false);
      assert.equal(active.report.summary.net_minutes,80);
      assert.equal(active.report.summary.net_including_setup,0);
      assert.equal(await textOf("[data-handoff] .stat:last-child strong"),"0");
      assert.equal(active.report.summary.complete_rows,12);
      assert.equal(active.report.timing.find(m=>m.name==="from_occurrence").catchclaw.p90_seconds,960);
    }
    for (const scenario of choices) {
      const ref=await api("/api/analysis/"+name+"/compare/"+scenario);
      step = name+" / "+scenario;
      if (name==="regression" && ref.report.state==="blocked") {
        await compareScenario(name,scenario,exists('.notice[data-state="blocked"]'));
        assert(!await js(exists(selector)+" || "+exists("[data-evaluation]")),"blocked score leaked");
      } else {
        await compareScenario(name,scenario,exists(selector));
        assert.equal(await tallyShown(),tally(ref.report).join("/"),name+" "+scenario);
        if(name==="changeimpact") {
          const r=ref.report,s=r.summary;
          assert(r.suggestions_only && !r.can_execute && !r.can_close);
          if(["missing-edge","disagreement"].includes(scenario)) {
            assert.equal(r.method,"full");
            assert.deepEqual([s.critical_missed_before,s.critical_missed_after],[1,0]);
            assert.deepEqual(await js("Array.from(document.querySelectorAll('.impact-misses tr:last-child td'),v=>v.textContent).slice(1)"),["3","1","0"]);
          }
          if(["scope-loss","revoked"].includes(scenario)) {
            assert.deepEqual([s.full_visited,s.evaluated,s.unknown,s.critical_missed_after],[8,4,4,1]);
            assert(!await js("document.querySelector('main').innerText.includes('case-publisher')"));
            await select(".impact-tasks select","unverified");
            await wait("withdrawn links",rows(".impact-tasks tbody tr",4));
          }
          if(scenario==="retry") assert.deepEqual(r,active.report);
        }
        if(name==="feedsync") {
          const r=ref.report;
          if (r.state!=="complete") {
            assert.equal(r.summary.needs_evidence,5);
            assert(await js(exists(".feed-gaps tbody tr")));
            assert(!await js(exists(".feed-leads")));
          }
          if(scenario==="revoked") {
            assert.equal(r.state,"blocked");
            assert(!r.sources[1].cursor_ref);
          }
          if(scenario==="corrected") {
            const [now,prior]=[r.sources[1],active.report.sources[1]];
            assert.equal(now.cursor_ref,prior.cursor_ref);
            assert.notEqual(now.facts_digest,prior.facts_digest);
            assert.equal(r.summary.confirmed,1);
          }
          if(scenario==="resume") {
            const full=await api("/api/analysis/feedsync/compare/complete");
            assert.deepEqual(r,full.report);
          }
        }
        if(name==="calibration") {
          if(scenario==="revoked") {
            assert.equal(ref.report.state,"blocked");
            assert(!await js(exists(".calibration-pairs, .calibration-strata, [data-calibration] .stat")));
          } else if(scenario.endsWith("-drift")) {
            assert.equal(ref.report.state,"incomparable");
            assert.equal(ref.report.summary.recoveries,0);
            assert(!await js(exists("[data-worst], .calibration-method")));
          } else if(["missing-epoch","low-sample"].includes(scenario)) {
            assert(ref.report.summary.unknown_strata>0);
            assert(await js(exists('[data-worst="unknown"]')));
          }
        }
        if(name==="priority") {
          const target=ref.report.decisions.find(d=>d.subject==="mcp-secondary");
          if(["revoked","expired","self-reported"].includes(scenario)) assert.equal(target.rank,2);
          if(scenario==="duplicate") assert.equal(ref.report.decisions.length,13);
          if(scenario.startsWith("refund")) {
            const d=ref.report.decisions.find(d=>d.subject==="T-17");
            assert.equal(d.rank,scenario==="refund"?1:2);
            assert.equal(d.consequence,scenario==="refund"?"confirmed":"unknown");
          }
        }
        if(name==="handoff" && scenario==="wrong-owner") {
          assert.equal(ref.report.state,"stop");
          assert.equal(await textOf("[data-handoff] .stat:last-child strong"),"—");
          await select("main .filters select","critical");
          await wait("mismatched owner row",rows("main .filters + div tbody tr",1));
          assert((await textOf("main .filters + div")).includes(ref.report.rows.find(r=>r.catchclaw.state==="critical").deployment_id));
        }
      }
    }
    await checkAnalysis(name,active.revision);
    report.cases[name]={expected,comparisons:choices.length};
  }
  await leave();
}

async function businessPriorities() {
  stage("#184 business impact, unknown outcome and activation");
  await serve();
  await navigate("cases","en");
  await click(".choice button");
  await wait("original cases",rows(".cases-table tbody tr",14));
  const before=await api("/api/triage");
  assert(!before.prioritized);
  await sampleModule("priority",exists("[data-priority]"));
  const data=await api("/api/analysis/priority");
  assert.equal(data.report.decisions.length,13);
  const priority=target=>data.report.decisions.find(row=>row.subject===target);
  assert.equal(priority("mcp-live").rank,1);
  assert.equal(priority("mcp-unknown").lane,"verify_urgent");
  assert.equal(priority("mcp-secondary").control,"verified");
  assert.equal(priority("mcp-secondary").rank,3);
  const templatePath=await js("document.querySelector('main a[href^=\"/api/priority/template/\"]').getAttribute('href')");
  const template=await api(templatePath);
  assert(!template.reports && template.contexts.length>0);
  assert(template.contexts.every(c=>c.sensitivity==="unknown" && c.criticality==="unknown" && !c.control));
  await select(".priority-list select","verify_urgent");
  assert((await textOf(".priority-list")).includes("mcp-unknown"));
  await click('main [data-priority] a[href="#triage"]');
  await wait("triage annotations",rows(".triage-page [data-priority-lane]",13));
  const queue=await api("/api/triage");
  assert.equal(queue.cases,before.cases);
  assert.equal(queue.matched,before.matched);
  assert.equal(queue.prioritized,13);
  const ranks=queue.rows.filter(r=>r.priority).map(r=>r.priority.rank);
  assert.deepEqual(ranks,[...ranks].sort((a,b)=>a-b));
  await matrix("triage",expandedWidths,async()=>{
    await wait("urgent check",exists('.triage-page [data-priority-lane="verify_urgent"]'));
    await click('.triage-page summary:has([data-priority-lane="verify_urgent"])');
    assert(await js(exists('.triage-page details[open] a[href="#priority"]')));
  });
  await checkAnalysis("priority",data.revision);
  report.cases.businessOrder={cases:before.cases,prioritized:queue.prioritized,originalCountPreserved:true};
  await leave();
}

async function changesAndTickets() {
  stage("Tool change coverage and separate ticket states");
  await serve();
  const match=value=>exists('[data-toolchange="'+value+'"]');
  await sampleModule("toolchange",match("1/4/0/1/18"));
  const active=await api("/api/analysis/toolchange");
  await matrix("toolchange",expandedWidths);
  await compareScenario("toolchange","missing-edge",match("1/4/3/1/18"));
  await compareScenario("toolchange","before-revocation",match("1/4/0/0/25"));
  await checkAnalysis("toolchange",active.revision);
  await navigate("ticket","en");
  const checkTicket=(verified,affected,pending,reopened)=>exists(
    '.ticket-result[data-scope="exercise"][data-verified="'+verified+'"][data-affected="'+affected+'"][data-pending="'+pending+'"][data-reopened="'+reopened+'"]');
  await wait("three independent deployments",checkTicket(1,1,1,0)+" && "+rows(".ticket-bindings tbody tr",3));
  await matrix("ticket",expandedWidths);
  await click("[data-action=ticket-current]");
  await wait("ordinary comparison without queue",exists('.ticket-result[data-scope="workspace"]'));
  assert(!await js(exists(".ticket-queue")),"A queue must be explicitly configured");
  const run=async (scenario,expected)=>{
    await select(".ticket-exercises select",scenario);
    await redraw("[data-action=compare]",expected);
  };
  await run("rollback",checkTicket(0,1,1,1));
  await run("paired",exists('.ticket-result[data-calls="2"][data-effects="2"][data-delivered="1"]'));
  await matrix("ticket-pair",expandedWidths);
  assert.equal((await api("/api/cases")).cases.length,0);
  report.cases.toolchange={affected:4,uncovered:1,expanded:3};
  report.cases.ticket={bindings:3,reopened:1,paired:[2,2,1]};
  await leave();
}

async function browserPreferences() {
  stage("Language, time zones, full keyboard navigation and text expansion");
  await serve();
  await testDisplayInBrowser();
  report.cases.display={fallback:true,timezones:2,keyboard:true,pseudoRTL:true};
  await leave();
}

async function testDisplayInBrowser() {
  await browser.call("Page.navigate",{url:origin+"/?lang=zh-Hant-HK&tz=Bad/Zone#home"});
  await wait("script fallback",ready+" && location.search.includes('Hant') && document.documentElement.lang==='en' && !byId('display-note').hidden");
  assert.equal(await js("display.zone"),"UTC");
  assert(await js("byId('display-note').innerText.includes('English') && byId('display-note').innerText.includes('time zone')"));
  await js("document.getElementById('clock').focus()");
  const key=async (key,code,no,modifiers=0)=>{
    const text=key==="Enter" ? "\r" : "";
    await browser.call("Input.dispatchKeyEvent",{type:text ? "keyDown" : "rawKeyDown",key,code,windowsVirtualKeyCode:no,modifiers,text,unmodifiedText:text});
    await browser.call("Input.dispatchKeyEvent",{type:"keyUp",key,code,windowsVirtualKeyCode:no,modifiers});
  };
  await click("#theme");
  await wait("dark theme applied", "document.documentElement.dataset.theme==='dark' && byId('theme').getAttribute('aria-pressed')==='true' && !document.documentElement.dataset.themeSwitching");
  await measure("home-dark", "en", 1366);
  await click("#theme");
  await wait("light theme restored", "document.documentElement.dataset.theme==='light'");
  await click("#rail-control");
  await wait("desktop navigation collapsed", "document.documentElement.hasAttribute('data-rail-collapsed') && byId('nav').inert && byId('rail-control').getAttribute('aria-expanded')==='false'");
  await delay(260);
  await measure("navigation-collapsed", "en", 1366);
  await key("/","Slash",191);
  await wait("keyboard reopens navigation", "!document.documentElement.hasAttribute('data-rail-collapsed') && !byId('nav').inert && byId('nav-search')===document.activeElement");
  await key("Escape","Escape",27);
  await browser.call("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"reduce"}]});
  assert.equal(await js("getComputedStyle(document.documentElement).getPropertyValue('--cc-enter').trim()"),"0ms");
  assert.equal(await js("getComputedStyle(document.documentElement).getPropertyValue('--cc-feedback').trim()"),"0ms");
  assert.equal(await js("getComputedStyle(document.documentElement).getPropertyValue('--cc-slide').trim()"),"0ms");
  await js("window.__motionActivities=[beginDeskActivity(),beginDeskActivity()]");
  await wait("pending foreground work", "!byId('desk-activity').hidden");
  assert.equal(await js("getComputedStyle(byId('desk-activity').firstElementChild).animationName"),"none");
  await js("window.__motionActivities.shift()()");
  assert.equal(await js("byId('desk-activity').hidden"),false,"First completion hid another active request");
  await js("window.__motionActivities.shift()(); delete window.__motionActivities");
  await wait("all foreground work complete", "byId('desk-activity').hidden");
  await key("k","KeyK",75,2);
  await wait("permitted page search opens", "!!document.querySelector('#page-search-dialog[open] input:focus')");
  assert.equal(await js("getComputedStyle(byId('page-search-dialog')).animationDuration"),"0s");
  await js("(()=>{const field=byId('page-search-dialog').querySelector('input'); field.value='tools schema'; field.dispatchEvent(new Event('input',{bubbles:true}));})()");
  await wait("page metadata search", "byId('page-search-dialog').querySelector('.page-search-result')?.getAttribute('href')==='#toolchange'");
  await key("ArrowDown","ArrowDown",40);
  assert.equal(await js("document.activeElement.getAttribute('href')"),"#toolchange");
  await key("Escape","Escape",27);
  await wait("search focus restored", "!byId('page-search-dialog') && document.activeElement===byId('nav-command')");
  await browser.call("Emulation.setEmulatedMedia",{features:[]});
  await js("document.getElementById('clock').focus()");
  assert(await js("document.activeElement===byId('clock')"),"Time zone button did not receive focus");
  await key("Enter","Enter",13);
  assert(await js("byId('clock-dialog')?.open"),"Enter did not open the time zone dialog");
  await wait("keyboard dialog","document.querySelector('#clock-dialog[open] select')===document.activeElement");
  await key("Escape","Escape",27);
  await wait("dialog focus restore","!byId('clock-dialog') && document.activeElement===byId('clock')");
  await click("#clock");
  await select("#clock-dialog select","America/New_York");
  await click("[data-clock-apply]");
  await wait("compare zone", "display.zone==='America/New_York' && !display.zoneFallback && !byId('clock-dialog') && " + ready);
  const clocks=await js("['2026-11-01T05:30:00Z','2026-11-01T06:30:00Z'].map(time)");
  assert(clocks[0].includes("01:30:00 UTC-04:00") && clocks[1].includes("01:30:00 UTC-05:00"));
  await click("#language");
  await wait("explicit language", "byId('display-note').hidden && location.search.includes('zh-Hans') && location.search.includes('New_York') && document.documentElement.lang==='zh-Hans' && "+ready);
  await js("window.__smokePreviousDocument=true");
  await browser.call("Page.reload",{ignoreCache:true});
  await wait("display URL reload","!window.__smokePreviousDocument && "+ready+" && display.zone==='America/New_York' && document.documentElement.lang==='zh-Hans'");
  await click("#clock");
  await wait("display dialog","byId('clock-dialog')?.open");
  assert.equal(await js("document.querySelector('#clock-dialog select').value"),"America/New_York");
  await measure("clock","zh",390);
  await select("#clock-dialog select","Asia/Shanghai");
  await click("[data-clock-apply]");
  await wait("selected time zone","!byId('clock-dialog') && display.zone==='Asia/Shanghai' && "+ready);
  await click("[data-exercise=mcp]");
  await wait("case exercise",exists("[data-action=guided-start]"));
  await click("[data-action=guided-start]");
  await wait("paired cases",ready+" && workspace?.cases?.length===2");
  const before=await api("/api/cases");
  await js("location.hash='#case/'+workspace.cases[0].id");
  await wait("local time displayed",exists("[data-case-impact]")+" && document.querySelector('main').innerText.includes('Asia/Shanghai') && "+ready);
  await matrix("clock-case",[1366,390]);
  assert.deepEqual(await api("/api/cases"),before,"display affected business state");
  // Pseudo RTL and expanded labels stress the layout. No localization claim.
  await js(`(()=>{
    document.documentElement.dir="rtl";
    for(const node of document.querySelectorAll("h1, h2, summary, .nav-section a, .top-actions button, main button")){
      for (const text of node.childNodes) if(text.nodeType===3 && text.textContent.trim()){
        text.textContent="["+text.textContent+" · אבג "+text.textContent.slice(0,9)+"]";
      }
    }
  })()`);
  for(const width of [1366,390,320]) await measure("mixed-direction","en",width);
  await js("location.hash='#cases'");
}

// Delay a local response without changing its body or status.
async function holdResponse(path,phase) {
  await js(`(()=>{
    const body=`+q(phase)+`==="body";
    const target=body?Response.prototype:window;
    const method=body?"json":"fetch";
    const original=target[method];
    const hold=window.__smokeHold={};
    target[method]=async function(...args){
      const value=await original.apply(this,args);
      const response=body?this:value;
      if(new URL(response.url).pathname===`+q(path)+` && !hold.status){
        target[method]=original;
        hold.status=response.status;
        await new Promise(resolve=>{hold.release=resolve});
        hold.returned=true;
      }
      return value;
    };
  })()`);
}
async function releaseResponse() {
  await js("window.__smokeHold.release()");
  await wait("late response returned","window.__smokeHold.returned===true");
  await js("new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))");
  await js("delete window.__smokeHold");
  await visibleContent();
}

async function personal() {
  stage("#104 personal unread state and restart");
  const policy=join(runtime,"personal.json");
  const tokens=issueLocalTokens(policy);
  const args=["--state",join(runtime,"personal"),"--access",policy];
  const login=role=>signIn(tokens,role);
  const mark=".inbox-item:first-child [data-action=mark-read]";
  const total=async()=>Number((await textOf("[data-filter=unread]")).match(/\d+$/)[0]);
  async function expire(role) {
    const access=JSON.parse(await readFile(policy,"utf8"));
    const user=access.users.find(u=>u.role===role);
    assert(user,"No generated test user");
    user.expires="2000-01-01T00:00:00Z";
    await writeFile(policy,JSON.stringify(access));
  }
  await serve(...args);
  await navigate("home","en",true);
  await login("operator");
  await redraw(".choice button",exists(mark));
  assert.equal(await total(),13);
  await click("#logout");
  await login("viewer");
  assert(!await js(exists("main input[type=file]")));
  const subject=await textOf(".inbox-item:first-child .case-link");
  await click(mark);
  await wait("personal read","!"+exists(mark)+" && "+exists(".inbox-item .seen svg"));
  await wait("confirmed operation toast", "!byId('desk-feedback').hidden && byId('desk-feedback').dataset.tone==='success'");
  assert.equal(await total(),12);
  await click("#logout");
  assert(await js("byId('desk-feedback').hidden"),"Outcome feedback must clear on logout");
  await login("operator");
  assert.equal(await total(),13);
  assert(await js(exists(mark)));
  await leave();
  await serve(...args);
  await navigate("home","zh",true);
  await login("viewer");
  assert.equal(await total(),12);
  assert.equal(await textOf(".inbox-item:first-child .case-link"),subject);
  assert(!await js(exists(mark)));
  await click("#logout");
  await login("admin");
  assert.equal(await total(),13);

  stage("#122 delayed body, stale 401 and idle session expiry");
  await holdResponse("/api/audit","body");
  await click("#audit-link");
  await wait("real administrator audit body","window.__smokeHold.status===200");
  await click("#logout");
  await login("viewer");
  await releaseResponse();
  assert(await js(exists(".cases-table")+" && !"+exists("#audit-link")));
  assert(!await js("document.body.innerText.includes('local-admin')"));
  // Delay the actual 401 until another user is signed in.
  await expire("viewer");
  await holdResponse("/api/home","headers");
  await click("#home-link");
  await wait("real expired viewer response","window.__smokeHold.status===401");
  await click("#logout");
  await login("reviewer");
  await releaseResponse();
  assert(await js(exists(".inbox")+" && document.querySelector('#environment').textContent.includes('local-reviewer')"));
  assert.equal(await total(),13);
  await expire("reviewer");
  await wait("idle session invalidation",exists(".login .notice")+" && !"+exists(".inbox-item,#home-link,.case-link"),20000);
  assert(!await js("document.body.innerText.includes('local-reviewer') || document.body.innerText.includes("+q(subject)+")"));
  await login("operator");
  assert.equal(await total(),13);
  await click("#logout");
  await wait("login cleared",exists(".login input")+" && document.querySelector('.login input').value===''");
  report.cases.personal={original:13,viewerUnread:12,otherUnread:13,restart:true,lateAuditBodyIgnored:true,staleUnauthorizedIgnored:true,idleExpired:true};
  await leave();
}

async function readOnly() {
  stage("#104 read-only manifest");
  await serve("--reports",samples);
  await navigate("home","zh");
  await wait("manifest cases",rows(".cases-table tbody tr",14));
  const w=await api("/api/home");
  assert(!w.interactive && !w.overview && !w.persistent);
  assert(!await js(exists("#home-link,#exceptions-link,#audit-link,.import-panel,input[type=file],.choice,.inbox-item")));
  await chooseCase("support-mcp");
  await wait("manifest detail",exists(".lifecycle"));
  assert(!await js(exists(".handoff-controls,[data-source],.exception-link")));
  const rejected=await js("fetch('/api/sample',{method:'POST',headers:{'X-CatchClaw-Session':'synthetic'}}).then(r=>r.status)");
  assert([404,405].includes(rejected),"Manifest unexpectedly accepted a mutation");
  await matrix("manifest",[1440,390]);
  report.cases.readOnly={cases:w.cases.length,writeStatus:rejected};
  await leave();
}

try {
  await new Promise((resolve,reject)=>{
    sink.once("error",reject);
    sink.listen(0,"127.0.0.1",resolve);
  });
  await openBrowser();
  const queue=()=>queueJourney({executable:options["ticket-bin"],runtime,root,browser,stage,serve,leave,js,until,
    navigate,wait,click,exists,rows,api,measure,report});
  const handoffs=async()=>{
    const h={runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,exists,measure,textOf,ready,api,lookup,report,upload};
    await handoffJourney({...h,withAdvisoryPeer:browser.withAdvisoryPeer});
    await ownerChangeJourney(h);
    await deploymentJourney(h);
  };
  const shift=()=>shiftJourney({runtime,samples,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,exists,measure,textOf,ready,api,lookup,report,expectRevoke:()=>{ browser.expectRevoke=true; }});
  const inspection=()=>inspectionJourney({runtime,samples,browser,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,until,
    exists,measure,textOf,ready,api,viewport,report});
  const owners=()=>ownerJourney({runtime,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,exists,measure,textOf,ready,report});
  const continuity=()=>continuityJourney({runtime,samples,stage,serve,leave,navigate,api,lookup,wait,exists,rows,click,chooseCase,
    matrix,measure,textOf,js,upload,sampleModule,compareScenario,ready,report});
  const imports=()=>importJourney({runtime,samples,serve,leave,stage,navigate,wait,ready,exists,js,click,textOf,
    measure,api,upload,issueLocalTokens,signIn,withAdvisoryPeer:browser.withAdvisoryPeer,report});
  const keyboard=()=>keyboardJourney({browser,js,wait,serve,leave,navigate,exists,viewport,measure,lookup,api,stage,report});
  if(startup) await startupJourney({mode:startup,browser,stage,serve,leave,navigate,js,wait,exists,
    samples,viewport,issueLocalTokens,runtime,signIn,report,
    openStyle:()=>browser.call("Page.navigate",{url:origin+"/assets/home.css"})});
  else if(options.scale) await scaleJourney({directory:resolve(options.scale),fullList:!!options["scale-full-list"],
    browser,stage,serve,leave,viewport,navigate,api,js,ready,wait,exists,measure,visibleContent,report});
  else if(options["identity-test"]) await identityBrowser();
  else if(options["import-only"]) await imports();
  else if(options["keyboard-only"]) await keyboard();
  else if(options["refund-only"]) {await refunds(); await protectedDelivery();}
  else if(options["queue-only"]) await queue();
  else if(options["handoff-only"]) await handoffs();
  else if(options["shift-only"]) await shift();
  else if(options["inspection-only"]) await inspection();
  else if(options["owner-only"]) await owners();
  else if(options["deadline-only"]) await deadlineJourney({browser,runtime,stage,serve,leave,navigate,api,js,click,wait,until,exists,textOf,measure,ready,report,delay});
  else if(options["continuity-only"]) await continuity();
  else if(options["draft-only"]) await draftReview();
  else {
    if(!options["core-only"]) {
      await browserPreferences();
      await keyboard();
      await operationsMatrix();
      await businessPriorities();
      await changesAndTickets();
      if(options["ticket-bin"]) await queue();
      await home();
      await investigations();
      await pairedImpact();
      await continuity();
      await owners();
      await shift();
      await inspection();
      await handoffs();
      await portable();
      await usage();
      await crm();
      await draftReview();
      await refunds();
      await protectedDelivery();
      await exceptions();
      await personal();
      await readOnly();
      await imports();
    }
    await lifecycle();
    await accessControl();
    await catalog();
    await dispatch();
    if (!options["core-only"]) await advisories();
  }
} catch(error) {
  report.errors.push(step+" — "+error.message);
} finally {
  for (const cleanup of [closeBrowser,()=>stop(app)]) {
    try { await cleanup(); } catch(error) { report.errors.push(error.message); }
  }
  sink.close();
  try {
    // Delete only our verified, direct child. Preserve summary and optional captures.
    assert.equal(await realpath(runtime),runtime);
    assert.match(relative(scratchParent,runtime),/^cc-[A-Za-z0-9]{6}$/);
    await rm(runtime,{recursive:true,force:true,maxRetries:5,retryDelay:250});
  } catch { report.errors.push("Unable to clean private test directory"); }
  report.errors=report.errors.map(redact);
  report.milliseconds=statistics();
  report.status=report.errors.length ? "failed" : "passed";
  const path=join(run,"summary.json");
  await writeFile(path,JSON.stringify(report,null,2)+"\n");
  const measured=report.cases.startup ? report.cases.startup.visits.length+" timed visits" : report.layouts.length+" layouts";
  console.log("[smoke] "+report.status+" · "+measured+" · "+relative(root,path));
  if (report.errors.length) {
    for (const err of new Set(report.errors)) console.error(err);
    process.exitCode=1;
  }
}
