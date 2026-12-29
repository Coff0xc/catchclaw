// Opt-in. Run through TestRuntimeBrowser, never against an operator profile.
// Stdout carries only fixed progress labels and commands to the Go fixture.
import {spawn} from "node:child_process";
import {once} from "node:events";
import {readFile,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {createInterface} from "node:readline";
import {setTimeout as sleep} from "node:timers/promises";

const pipe=createInterface({input:process.stdin});
const lines=pipe[Symbol.asyncIterator]();
const next=async()=>JSON.parse((await lines.next()).value);
function emit(name) { process.stdout.write(name+"\n"); }
function ensure(condition) { if (!condition) throw new Error("check failed"); }
async function command(name) { emit(name); ensure(await next()===true); }
const {origin,tokens,profile,mode}=await next();
const fieldMode=mode!=="synthetic";
ensure(/^http:\/\/127\.0\.0\.1:\d+$/.test(origin));
const chrome=spawn(process.env.CATCHCLAW_RUNTIME_CHROME,[
  "--headless=new","--incognito","--disable-background-networking","--disable-default-apps",
  "--no-first-run","--no-default-browser-check","--disable-sync","--disable-extensions",
  "--disable-component-update","--disable-gpu","--disable-breakpad","--disable-crash-reporter",
  "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
  "--no-proxy-server","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0",
  "--user-data-dir="+profile,"about:blank"
],{stdio:"ignore",windowsHide:true});
const exited=once(chrome,"exit");
let socket, check=0, serial=0, unsafe=false, jsError=false, failStatus=false, browserConnected=false;
let holdRoute="", heldRequest="";
const pending=new Map(), counts=new Map();
const allowed=new Map([
  ["/runtime/","GET"],["/runtime/runtime.css","GET"],["/runtime/runtime.js","GET"],
  ["/runtime/design.css","GET"],["/runtime/inter.woff2","GET"],["/runtime/mono.woff2","GET"],
  ["/v1/runtime/status","GET"],["/v1/runtime/audit","GET"],
  ["/v1/runtime/authorize","POST"],["/v1/runtime/correlate","POST"],["/v1/runtime/assets","POST"],["/v1/runtime/relations","POST"],["/v1/runtime/assets/history","POST"]
]);
async function connect() {
  const deadline=Date.now()+30000;
  while (Date.now()<deadline && chrome.exitCode===null && chrome.signalCode===null) {
    let candidate;
    try {
      const [port]=(await readFile(join(profile,"DevToolsActivePort"),"utf8")).split(/\r?\n/);
      ensure(/^\d+$/.test(port));
      const target=await fetch("http://127.0.0.1:"+port+"/json/list",{redirect:"error",signal:AbortSignal.timeout(1000)});
      const tab=(await target.json()).find(t=>t.type==="page" && t.url==="about:blank");
      ensure(tab?.webSocketDebuggerUrl.startsWith("ws://127.0.0.1:"+port+"/devtools/page/"));
      candidate=new WebSocket(tab.webSocketDebuggerUrl);
      await once(candidate,"open",{signal:AbortSignal.timeout(1500)});
      socket=candidate;
      browserConnected=true;
      return;
    } catch {
      if (candidate) {
        try { candidate.close(); } catch { /* Startup retry owns this unused socket. */ }
      }
      await sleep(100);
    }
  }
  throw new Error("no browser");
}

function send(method,params={}) {
  return new Promise((resolve,reject)=>{
    const id=++serial;
    const timer=setTimeout(()=>{pending.delete(id);reject(new Error("timeout"));},5000);
    pending.set(id,msg=>{
      clearTimeout(timer);
      if (msg.error) reject(new Error("browser command failed"));
      else resolve(msg.result);
    });
    socket.send(JSON.stringify({id,method,params}));
  });
}

function intercept(msg) {
  const {requestId,request}=msg.params;
  const url=new URL(request.url);
  const ok=url.origin===origin && allowed.get(url.pathname)===request.method && !url.search && !url.hash;
  if (!ok) unsafe=true;
  counts.set(url.pathname,(counts.get(url.pathname)||0)+1);
  const fail=failStatus && url.pathname==="/v1/runtime/status";
  if (fail) failStatus=false;
  if (ok && !fail && url.pathname===holdRoute) {
    holdRoute="";
    heldRequest=requestId;
    return;
  }
  const action=ok && !fail?send("Fetch.continueRequest",{requestId}):
    send("Fetch.failRequest",{requestId,errorReason:"Failed"});
  action.catch(()=>{unsafe=true;});
}

async function releaseHeldRequest() {
  const stop=Date.now()+5000;
  while (!heldRequest && Date.now()<stop) await sleep(30);
  ensure(heldRequest);
  await send("Fetch.continueRequest",{requestId:heldRequest});
  heldRequest="";
}

async function evaluate(expression) {
  const response=await send("Runtime.evaluate",{expression,returnByValue:true});
  ensure(!response.exceptionDetails);
  return response.result.value;
}
async function wait(predicate,timeout=5000) {
  check++;
  const stop=Date.now()+timeout;
  do {
    ensure(!jsError && !unsafe);
    if (await evaluate(predicate)) return;
    await sleep(60);
  } while (Date.now()<stop);
  throw new Error("condition not met");
}
const field=selector=>"document.querySelector("+JSON.stringify(selector)+")";
async function click(selector) {
  await wait(field(selector)+"?.getClientRects().length && !"+field(selector)+".disabled");
  await evaluate(field(selector)+".click()");
}
async function view(name) {
  const selector='[data-view="'+name+'"]';
  await wait(field(selector)+"?.getClientRects().length && !"+field(selector)+".disabled");
  ensure(await evaluate("(()=>{const button="+field(selector)+";const changed=button.getAttribute('aria-current')!=='page';button.click();return !changed || getComputedStyle("+field("#"+name)+").animationName==='runtime-enter';})()"));
  await wait(field(selector)+".getAttribute('aria-current')==='page' && "+
    field("#desk-heading")+".textContent==="+field(selector)+".textContent.trim()");
}
const idle=()=>wait("document.querySelector('#desk').getAttribute('aria-busy')==='false'");
async function key(key,code) {
  const params={key,code:key,windowsVirtualKeyCode:code,nativeVirtualKeyCode:code};
  await send("Input.dispatchKeyEvent",key==="Enter"?{...params,type:"keyDown",text:"\r"}:{...params,type:"rawKeyDown"});
  await send("Input.dispatchKeyEvent",{...params,type:"keyUp"});
}
async function size(width) {
  await send("Emulation.setDeviceMetricsOverride",{width,height:840,deviceScaleFactor:1,mobile:false});
  await wait("window.innerWidth==="+width+" && document.documentElement.scrollWidth<=window.innerWidth");
}
// Optional evidence from the isolated synthetic exercise only. The caller creates the output directory.
async function capture(name,width=1366) {
  const output=process.env.CATCHCLAW_RUNTIME_SCREENSHOT_DIR;
  if (!output || fieldMode) return;
  await size(width);
  await evaluate("window.scrollTo(0,0)");
  await sleep(280);
  const {data}=await send("Page.captureScreenshot",{format:"png",fromSurface:true});
  await writeFile(join(output,name+".png"),Buffer.from(data,"base64"));
}
async function evidenceAccessibility(name,headers,disclosures=[]) {
  const {nodes}=await send("Accessibility.getFullAXTree");
  const byID=new Map(nodes.map(node=>[node.nodeId,node]));
  const table=nodes.find(node=>!node.ignored && node.role?.value==="table" && node.name?.value===name);
  ensure(table);
  function descendants(node) {
    const children=(node.childIds||[]).map(id=>byID.get(id)).filter(Boolean);
    return children.flatMap(child=>[child,...descendants(child)]);
  }
  const visible=descendants(table).filter(node=>!node.ignored);
  ensure(JSON.stringify(visible.filter(node=>node.role?.value==="columnheader").map(node=>node.name?.value))===JSON.stringify(headers));
  const cells=visible.filter(node=>node.role?.value==="cell");
  ensure(cells.length>=headers.length);
  // The mobile visual headings must not be repeated in the cell's accessible name.
  ensure(cells.every(cell=>!headers.some(header=>descendants(cell).some(node=>!node.ignored && node.role?.value==="StaticText" && node.name?.value===header))));
  for (const disclosure of disclosures) ensure(visible.some(node=>node.name?.value===disclosure));
}
async function login(id,token) {
  await wait("!document.querySelector('#welcome').hidden && !document.querySelector('#connect').disabled");
  await evaluate("document.querySelector('#consumer').focus()");
  await send("Input.insertText",{text:id});
  await key("Tab",9);
  await wait("document.activeElement.id==='generation'");
  await send("Input.insertText",{text:"1"});
  await key("Tab",9);
  await wait("document.activeElement.id==='token'");
  await send("Input.insertText",{text:token});
  if (fieldMode) await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"reduce"}]});
  holdRoute="/v1/runtime/status";
  await key("Enter",13);
  await wait("document.querySelector('#connect').disabled && document.querySelector('#connect').getAttribute('aria-busy')==='true' && document.querySelector('#request-state').textContent && document.querySelector('#login-error').classList.contains('info') && getComputedStyle(document.querySelector('#connect'),'::before').visibility==='visible'");
  ensure(await evaluate("getComputedStyle(document.querySelector('#connect'),'::before').animationName==="+JSON.stringify(fieldMode?"none":"runtime-spin")));
  await releaseHeldRequest();
  if (fieldMode) await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"no-preference"}]});
}
async function cleared() {
  await wait("!document.querySelector('#welcome').hidden && document.querySelector('#desk').hidden && "+
    "!document.querySelector('#local-time').checked && !document.querySelector('#desk').classList.contains('show-local-time') && "+
    "[...document.querySelectorAll('input:not([type=checkbox])')].every(input=>!input.value) && "+
    "!document.querySelector('#receipts').childElementCount && !document.querySelector('#authorize-result').childElementCount && !document.querySelector('#request-state').textContent && !document.querySelector('[aria-busy=true]') && "+
    "document.querySelector('#source-overview').hidden && document.querySelector('#source-coverage').value===0 && !document.querySelector('#source-coverage-label').textContent && !document.querySelector('#source-count').textContent && "+
    "!document.querySelector('#source-list').childElementCount && !document.querySelector('#asset-list').childElementCount && !document.querySelector('#relation-list').childElementCount && !localStorage.length && !sessionStorage.length && !document.cookie");
}
async function review(kind,decision) {
  const result=field("#"+kind+"-result");
  const button=field("#run-"+kind);
  await idle();
  const tone=["allow","linked"].includes(decision)?"success":decision==="deny"?"danger":"warning";
  await evaluate("var feedbackObserved=false;var feedbackWatch=new MutationObserver(()=>{if ("+result+".dataset.feedback==="+JSON.stringify(tone)+" && getComputedStyle("+result+").animationName==='runtime-feedback') feedbackObserved=true;});feedbackWatch.observe("+result+",{attributes:true,attributeFilter:['data-feedback']})");
  holdRoute="/v1/runtime/"+kind;
  await evaluate(button+".click();"+button+".click()");
  await wait(button+".disabled && "+button+".getAttribute('aria-busy')==='true' && getComputedStyle("+button+",'::before').animationName==='runtime-spin' && getComputedStyle(document.querySelector('.request-progress'),'::before').animationName==='runtime-progress'");
  await releaseHeldRequest();
  await wait(result+".dataset.decision==="+JSON.stringify(decision));
  ensure(await evaluate("feedbackWatch.disconnect();feedbackObserved"));
  await idle();
  await wait("document.activeElement==="+result+" && "+button+".getAttribute('aria-busy')==='false' && !document.querySelector('#request-state').textContent");
}
const text=(selector,literal)=>field(selector)+".textContent.includes("+JSON.stringify(literal)+")";

async function fieldJourney() {
  await login("asset-reviewer",tokens["asset-reviewer"]);
  await wait(text("#workspace-mode","Field")+" && document.querySelectorAll('#source-list [data-state=waiting]').length===2");
  await wait("document.querySelector('#refund-examples').hidden && document.querySelector('#sample-query').hidden");
  emit("ready");
  await view("assets");
  await wait(field("#desk")+".getAttribute('aria-busy')==='false'",12500);
  await command("seed");
  const snapshotReady=[
    text("#asset-list","owned-agent"),text("#asset-list","owned-accounting"),text("#asset-list","owned-host"),
    text("#asset-list","AI asset"),text("#asset-list","Non-AI asset"),text("#asset-list","Confirm lifecycle"),
    text("#relation-list","owned-agent"),text("#relation-list","owned-model"),text("#relation-list","approved-model-relation"),
    "document.querySelector('#desk').getAttribute('aria-busy')==='false'"
  ].join(" && ");
  // A status refresh can clear both lists while a newer asset index catches
  // up. Observe every required asset, label and relation in one idle snapshot.
  await wait(snapshotReady,12500);
  ensure(await evaluate(field("#poll")+".getAttribute('aria-pressed')==='true'"));
  await click("#poll");
  await wait(field("#poll")+".getAttribute('aria-pressed')==='false' && "+field("#desk")+".getAttribute('aria-busy')==='false'",12500);
  // Drain any refresh already started, then use the ordinary refresh control
  // with auto polling paused before inspecting the accessibility tree.
  const beforeRefresh=counts.get("/v1/runtime/status");
  const beforeRelations=counts.get("/v1/runtime/relations");
  await click("#refresh");
  await wait(snapshotReady+" && "+field("#poll")+".getAttribute('aria-pressed')==='false'",12500);
  ensure(counts.get("/v1/runtime/status")>beforeRefresh && counts.get("/v1/runtime/relations")>beforeRelations);
  await size(1366);
  await evidenceAccessibility("AI asset inventory",["Asset and source","Type","Owner and version","Lifecycle","Review needs"],["Evidence references · owned-agent · directory"]);
  await evidenceAccessibility("Registered asset relations",["Relation","From","To","Evidence"],["Asset evidence · registered-model-edge · From · owned-agent · directory","Asset evidence · registered-model-edge · To · owned-model · model-directory"]);
  await size(320);
  await evidenceAccessibility("AI asset inventory",["Asset and source","Type","Owner and version","Lifecycle","Review needs"]);
  await evidenceAccessibility("Registered asset relations",["Relation","From","To","Evidence"]);
  await evaluate("document.querySelector('#asset-list summary').focus()");
  await key("Enter",13);
  await wait("document.querySelector('#asset-list details').open && document.activeElement===document.querySelector('#asset-list summary')");
  await click("#asset-list button[data-asset-history]");
  await wait(text("[data-asset-history-output]","Reported versions in this page"));
  await click("[data-asset-history-output] summary");
  await wait(text("[data-asset-history-output]","Sequence"));
  await idle();
  const firstHistory=field("[data-asset-history-output]");
  const historyWitnessExpression="JSON.stringify([..."+firstHistory+".querySelectorAll('time')].map(node=>node.dateTime).concat([..."+firstHistory+".querySelectorAll(':scope details p:not(:first-of-type)')].map(node=>node.textContent)))";
  const historyWitness=await evaluate(historyWitnessExpression);
  const assetReads=counts.get("/v1/runtime/assets"), historyReads=counts.get("/v1/runtime/assets/history");
  emit("history-loaded");
  await size(320);
  await click("#language");
  await wait(text("#asset-list","普通资产")+" && "+text("#asset-list","核实生命周期"));
  await wait(text("[data-asset-history-output]","本页来源报告版本"));
  ensure(await evaluate("document.querySelector('#asset-list details').open && document.querySelector('[data-asset-history-output] details').open && "+
    historyWitnessExpression+"==="+JSON.stringify(historyWitness)));
  ensure(counts.get("/v1/runtime/assets")===assetReads && counts.get("/v1/runtime/assets/history")===historyReads);
  emit("history-localized");
  await click("#language");
  await wait(text("[data-asset-history-output]","Reported versions in this page")+" && document.querySelector('[data-asset-history-output] details').open");
  // Hold the first history read for a different asset, so previously cached
  // output cannot mask a response discarded during the language change.
  const secondAsset="#asset-list tbody tr:nth-child(2)", secondHistory=secondAsset+" [data-asset-history-output]";
  const secondButton=field(secondAsset+" button[data-asset-history]");
  await click(secondAsset+" summary");
  ensure(await evaluate("!"+field(secondHistory)+".childElementCount"));
  holdRoute="/v1/runtime/assets/history";
  await click(secondAsset+" button[data-asset-history]");
  await wait(secondButton+".disabled && document.querySelector('#desk').getAttribute('aria-busy')==='true'");
  await click("#language");
  await wait(text("[data-asset-history-output]","本页来源报告版本")+" && "+secondButton+".disabled && !"+field(secondHistory)+".childElementCount");
  await releaseHeldRequest();
  await idle();
  await wait(text(secondHistory,"本页来源报告版本")+" && !"+secondButton+".disabled");
  ensure(await evaluate("document.querySelector('#asset-list details').open && "+firstHistory+".querySelector('details').open && "+
    historyWitnessExpression+"==="+JSON.stringify(historyWitness)+" && "+field(secondHistory)+".querySelector(':scope details p:last-of-type').textContent!=="+firstHistory+".querySelector(':scope details p:last-of-type').textContent"));
  ensure(counts.get("/v1/runtime/assets")===assetReads && counts.get("/v1/runtime/assets/history")===historyReads+1);
  emit("history-inflight");
  await wait(text("#relation-list","已关联（来源报告）"));
  await wait("document.activeElement.id==='asset-heading'");
  await evidenceAccessibility("AI 资产与证据",["资产及来源","分类","责任人与版本","生命周期","证据待核"],["证据引用 · owned-agent · directory"]);
  await evidenceAccessibility("已登记资产关系",["关系","起点","终点","证据"],["资产证据 · registered-model-edge · 起点 · owned-agent · directory","资产证据 · registered-model-edge · 终点 · owned-model · model-directory"]);
  await evaluate("document.querySelector('#asset-first').focus()");
  await key("Enter",13);
  await idle();
  await wait("document.activeElement.id==='asset-heading' && "+text("#asset-list","owned-agent"));
  ensure(await evaluate("[...document.querySelectorAll('[data-asset-history-output]')].every(output=>!output.childElementCount)"));
  await evaluate("document.querySelector('#relation-list summary').focus()");
  await key("Enter",13);
  await command("revoke-model");
  await click("#refresh");
  await wait(text("#relation-list","端点证据缺失或不可用")+" && !"+text("#relation-list","owned-model")+" && !"+text("#relation-list","approved-model-relation"),12500);
  await idle();
  await wait("document.activeElement.id==='relation-heading'");
  await evaluate("document.querySelector('#asset-list summary').focus()");
  failStatus=true;
  await click("#refresh");
  await idle();
  await wait("document.activeElement.dataset.view==='sources' && document.activeElement.getAttribute('aria-current')==='page' && document.querySelector('#assets').hidden && "+
    "document.querySelector('[data-view=assets]').hidden && !document.querySelector('#asset-list').childElementCount && !document.querySelector('#relation-list').childElementCount && "+text("#health","服务不可用"));
  await evaluate("document.querySelector('#language').focus()");
  await click("#refresh");
  await idle();
  await wait("document.activeElement.id==='language' && !document.querySelector('[data-view=assets]').hidden");
  await evaluate("document.querySelector('[data-view=assets]').focus()");
  await key("Enter",13);
  await wait(text("#asset-list","owned-agent")+" && "+text("#relation-list","端点证据缺失或不可用"),12500);
  await wait("document.activeElement.dataset.view==='assets'");
  emit("review");
  await click("#logout");
  await cleared();
  await wait("document.activeElement.id==='consumer'");
  ensure(!unsafe && !jsError);
  emit("done");
}

async function assetFreshnessJourney() {
  await login("asset-reviewer",tokens["asset-reviewer"]);
  await wait("document.querySelectorAll('#source-list [data-state=waiting]').length===2");
  await click("#poll");
  await idle();
  await view("assets");
  await idle();
  emit("ready");
  await command("seed");
  await click("#refresh");
  await wait(text("#asset-list","owned-agent")+" && "+text("#asset-notice","Registered-source coverage is recent"));
  await idle();
  await size(320);
  await evaluate("document.querySelector('#asset-list summary').focus()");
  await key("Enter",13);
  await wait("document.querySelector('#asset-list details').open");
  await click("#asset-list button[data-asset-history]");
  await wait(text("[data-asset-history-output]","Reported versions in this page"));
  await idle();
  await evaluate("document.querySelector('[data-asset-history-output] summary').focus()");
  await key("Enter",13);
  await wait("document.querySelector('[data-asset-history-output] details').open");
  const summary=await evaluate(field("#asset-summary")+".textContent");
  const references=await evaluate(field("[data-asset-history-output]")+".textContent");
  const assetReads=counts.get("/v1/runtime/assets"), historyReads=counts.get("/v1/runtime/assets/history");
  emit("fresh");
  // The service's 15-second source age bound passes without a new receipt,
  // configuration change or system-clock adjustment. Keep the original
  // history disclosure and keyboard selection while refreshing real status.
  const deadline=Date.now()+22000;
  while (Date.now()<deadline) {
    await sleep(500);
    await click("#refresh");
    await idle();
    if (await evaluate("document.querySelectorAll('#source-list [data-state=stale]').length===2")) break;
  }
  await wait("document.querySelectorAll('#source-list [data-state=stale]').length===2");
  emit("source-stale");
  await wait(text("#asset-notice","Some source observations are stale")+" && !"+text("#asset-notice","Registered-source coverage is recent"));
  ensure(await evaluate(field("#asset-summary")+".textContent==="+JSON.stringify(summary)));
  ensure(await evaluate(field("[data-asset-history-output]")+".textContent==="+JSON.stringify(references)+" && "+
    field("[data-asset-history-output] details")+".open && document.activeElement==="+field("[data-asset-history-output] summary")));
  ensure(counts.get("/v1/runtime/assets")===assetReads && counts.get("/v1/runtime/assets/history")===historyReads);
  await size(1366);
  emit("stale");
  // Withdrawal changes current authority and must remove the old history,
  // even though the focused reference and its original receipt still exist.
  await command("revoke-directory");
  await click("#refresh");
  await idle();
  await wait("!"+text("#asset-list","owned-agent")+" && !document.querySelector('[data-asset-history-output]') && document.activeElement.id==='asset-heading'");
  await click("#language");
  await wait(text("#asset-notice","来源覆盖不完整或未知"));
  await click("#logout");
  await cleared();
  ensure(!unsafe && !jsError);
  emit("done");
}

async function journey() {
  await connect();
  socket.addEventListener("message",event=>{
    const msg=JSON.parse(event.data);
    if (msg.id) {
      pending.get(msg.id)?.(msg);
      pending.delete(msg.id);
    } else if (msg.method==="Fetch.requestPaused") intercept(msg);
    else if (msg.method==="Runtime.exceptionThrown" || msg.method==="Runtime.consoleAPICalled") jsError=true;
  });
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Accessibility.enable");
  await send("Emulation.setTimezoneOverride",{timezoneId:"America/New_York"});
  await send("Fetch.enable",{patterns:[{urlPattern:"*"}]});
  await send("Page.navigate",{url:origin+"/runtime/"});
  await wait("document.readyState==='complete' && document.querySelector('#p-request_id')");
  if (process.env.CATCHCLAW_RUNTIME_SCREENSHOT_DIR && !fieldMode) {
    await wait("[...document.fonts].some(font=>font.family==='Inter' && font.status==='loaded')");
    await capture("01-login-light");
  }
  await size(320);
  await key("Tab",9);
  await wait("document.activeElement.matches('.skip')");
  await key("Enter",13);
  await wait("document.activeElement.id==='main'");
  await wait("document.documentElement.dataset.theme==='light' && [...document.fonts].some(font=>font.family==='Inter' && font.status==='loaded')");
  ensure(counts.get("/runtime/design.css")>=1 && counts.get("/runtime/inter.woff2")>=1);
  await click("#theme");
  await wait("document.documentElement.dataset.theme==='dark' && getComputedStyle(document.documentElement).colorScheme==='dark' && document.querySelector('#theme').getAttribute('aria-pressed')==='true'");
  await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"reduce"}]});
  await wait("getComputedStyle(document.querySelector('#theme')).transitionDuration.split(',').every(value=>value.trim()==='0s') && getComputedStyle(document.querySelector('.theme-sun')).animationName==='none'");
  await send("Emulation.setEmulatedMedia",{features:[{name:"prefers-reduced-motion",value:"no-preference"}]});
  await click("#login summary");
  await wait("document.querySelector('#login details').open && getComputedStyle(document.querySelector('#login details > p')).animationName==='runtime-reveal'");
  await click("#login summary");
  if (fieldMode) {
    await click("#theme");
    await wait("document.documentElement.dataset.theme==='light' && document.querySelector('#theme').getAttribute('aria-pressed')==='false'");
  }
  await cleared();
  if (mode==="field_asset_freshness") return assetFreshnessJourney();
  if (fieldMode) return fieldJourney();
  await login("crm-reader",tokens["reviewer-demo"]);
  await wait(text("#login-error","rejected"));
  await cleared();
  await login("reviewer-demo",tokens["reviewer-demo"]);
  await wait("document.querySelectorAll('#source-list [data-state=waiting]').length===10");
  await wait("!document.querySelector('#source-overview').hidden && document.querySelector('#source-coverage').max===10 && document.querySelector('#source-coverage').value===0 && "+text("#source-count","10 / 10"));
  await wait("[...document.fonts].some(font=>font.family.includes('JetBrains Mono') && font.status==='loaded')");
  ensure(counts.get("/runtime/mono.woff2")>=1);
  await evidenceAccessibility("Evidence sources",["Source","Scope","State","Sequence","Received (UTC)"]);
  await size(1366);
  await evidenceAccessibility("Evidence sources",["Source","Scope","State","Sequence","Received (UTC)"]);
  ensure(await evaluate("document.querySelector('#attention').click();getComputedStyle(document.querySelector('#source-list')).animationName==='runtime-filter'"));
  await wait("document.querySelectorAll('#source-list tbody tr').length===10");
  await click("#attention");
  emit("ready");

  await view("authorize");
  await click("#sample-allow");
  await review("authorize","hold");
  await wait(text("#authorize-result","Unknown"));
  await view("correlate");
  await click("#sample-query");
  await review("correlate","pending");
  await view("sources");
  emit("missing");

  const before=counts.get("/v1/runtime/status");
  await command("seed");
  await wait("document.querySelectorAll('#source-list [data-state=fresh]').length===10",12500);
  await wait("document.querySelector('#source-coverage').max===10 && document.querySelector('#source-coverage').value===10 && "+text("#source-coverage-label","10 / 10"));
  ensure(counts.get("/v1/runtime/status")>before);
  await wait("!document.querySelector('#authorize-result').dataset.decision && !document.querySelector('#correlate-result').dataset.decision");
  await click("#poll");
  await idle();
  await capture("02-sources-dark");
  if (process.env.CATCHCLAW_RUNTIME_SCREENSHOT_DIR) {
    await click("#theme");
    await capture("03-sources-light");
    await capture("04-sources-mobile",320);
    await size(1366);
    await click("#theme");
  }
  const local="#source-list .local-time", raw="#source-list time";
  await wait(field(raw)+"?.dateTime==="+field(raw)+"?.textContent && getComputedStyle("+field(local)+").display==='none'");
  const original=await evaluate(field(raw)+".dateTime");
  const priorRequests=[...counts.values()].reduce((sum,count)=>sum+count,0);
  await click("#local-time");
  await wait("getComputedStyle("+field(local)+").display!=='none' && "+text(local,"America/New_York")+" && "+field(raw)+".textContent==="+JSON.stringify(original));
  ensure([...counts.values()].reduce((sum,count)=>sum+count,0)===priorRequests);
  await size(320);
  await view("assets");
  await wait(text("#asset-list","deployment-a")+" && "+text("#asset-list","Confirm running version"));
  await wait(text("#asset-list","AI asset"));
  await idle();
  await size(320);
  await size(1366);
  await capture("05-assets-dark");
  await click("#asset-list summary");
  await wait("document.querySelector('#asset-list details').open");
  await wait("document.querySelector('#asset-list time').dateTime===document.querySelector('#asset-list time').textContent && "+text("#asset-list .local-time","America/New_York"));
  await click("#asset-list button[data-asset-history]");
  await wait(text("[data-asset-history-output]","Reported versions in this page"));
  await capture("05-assets-history-dark");
  await view("authorize");
  await review("authorize","allow");
  await wait(text("#authorize-result","¥40.00")+" && "+text("#authorize-result","¥60.00")+" && "+text("#authorize-result","Incremental coverage"));
  await capture("06-authorization-dark");
  await size(320);
  await click("#language");
  await wait(text("#authorize-result","增量覆盖")+" && "+text("#authorize-result","核对时允许"));
  await wait(text("#authorize-result .local-time","本地时间")+" && "+text("#authorize-result .local-time","America/New_York")+" && document.querySelector('#authorize-result time').dateTime===document.querySelector('#authorize-result time').textContent");
  await click("#local-time");
  await wait("getComputedStyle(document.querySelector('#authorize-result .local-time')).display==='none' && document.querySelector('#authorize-result time').getClientRects().length>0");
  await size(320);
  emit("review");

  await evaluate("const minor=document.querySelector('#p-amount_minor');minor.value='6001';minor.dispatchEvent(new Event('input',{bubbles:true}))");
  await wait("!document.querySelector('#authorize-result').dataset.decision");
  await click("#run-authorize");
  await wait(text("#authorize-result","已绑定"));
  await click("#sample-deny");
  await review("authorize","deny");
  await wait(text("#authorize-result","amount_limit_exceeded"));
  emit("conflict");

  await view("correlate");
  await review("correlate","linked");
  await wait(text("#correlate-result","crm-a")+" && "+text("#correlate-result","billing-b")+
    " && document.querySelectorAll('#correlate-result details[open] .record').length===2");
  await size(320);
  await size(1366);
  emit("effects");

  await view("audit");
  await wait("document.querySelectorAll('#receipts .record').length===5");
  await click("#receipts summary");
  await wait("document.querySelector('#receipts details').open");
  await idle();
  await click("#refresh");
  await idle();
  await wait("document.querySelector('#receipts details').open");
  ensure(counts.get("/v1/runtime/authorize")===4 && counts.get("/v1/runtime/correlate")===2);
  await size(320);
  emit("receipts");

  await view("authorize");
  await click("#sample-allow");
  await review("authorize","allow");
  await command("gap");
  await click("#refresh");
  await wait(text("#health","断流")+" && !document.querySelector('#authorize-result').dataset.decision");
  await review("authorize","hold");
  await wait(text("#authorize-result","source_gap"));
  await view("sources");
  await click("#attention");
  await wait("document.querySelectorAll('#source-list tbody tr').length===1 && document.querySelector('#source-list [data-state=gap]')");
  await wait("document.querySelector('#source-coverage').value===9 && "+text("#source-count","1 / 10"));
  failStatus=true;
  await click("#refresh");
  await wait(text("#health","服务不可用")+" && !document.querySelector('#source-list').childElementCount && document.querySelector('#source-overview').hidden && document.querySelector('#source-coverage').value===0 && document.querySelector('#run-authorize').disabled");
  await click("#refresh");
  await wait("document.querySelector('#source-list [data-state=gap]')");
  await wait("document.querySelector('#scope').value.includes('crm-a')");
  await idle();
  await click("#local-time");
  await wait(text("#source-list .local-time","America/New_York")+" && document.querySelector('#local-time').checked");
  await send("Emulation.setTimezoneOverride",{timezoneId:"Asia/Shanghai"});
  await click("#language");
  await wait(text("#source-list .local-time","America/New_York")+" && "+text("#source-list .local-time","Local time"));
  await click("#language");
  await wait(text("#source-list .local-time","America/New_York")+" && "+text("#source-list .local-time","本地时间"));
  await click("#logout");
  await cleared();
  emit("disconnected");

  await login("crm-reader",tokens["crm-reader"]);
  await wait("document.querySelectorAll('#source-list tbody tr').length===7 && !document.body.textContent.includes('billing-b')");
  await wait("!document.querySelector('#local-time').checked && getComputedStyle(document.querySelector('#source-list .local-time')).display==='none'");
  await click("#local-time");
  await wait(text("#source-list .local-time","Asia/Shanghai")+" && document.querySelector('#source-list time').dateTime===document.querySelector('#source-list time').textContent");
  await click("#language");
  await wait(text("#source-list .local-time","Asia/Shanghai")+" && "+text("#source-list .local-time","Local time"));
  await click("#language");
  await wait(text("#source-list .local-time","Asia/Shanghai")+" && "+text("#source-list .local-time","本地时间"));
  await wait("document.querySelector('[data-view=assets]').hidden && !document.querySelector('#asset-list').childElementCount");
  await view("audit");
  await wait(text("#receipts","暂无回执"));
  await view("correlate");
  await click("#sample-query");
  await click("#run-correlate");
  await wait(text("#correlate-result","无此操作")+" && !document.querySelector('#correlate-result').dataset.decision");
  await size(320);
  emit("limited");

  await command("revoke");
  await click("#refresh");
  await wait(text("#login-error","已撤销"));
  await cleared();
  emit("revoked");

  await login("reviewer-demo",tokens["reviewer-demo"]);
  await view("audit");
  await wait("document.querySelectorAll('#receipts .record').length===7");
  await send("Page.reload",{ignoreCache:true});
  await wait("document.readyState==='complete' && document.querySelector('#p-request_id') && !document.querySelector('#welcome').hidden && document.documentElement.dataset.theme==='light'");
  await cleared();
  ensure(!unsafe && !jsError);
  emit("done");
}

try {
  await journey();
} catch {
  // The Go fixture may retry only an actual DevTools startup failure, before
  // any navigation, credential entry, or evidence mutation has occurred.
  process.exitCode=unsafe?249:jsError?248:!browserConnected?250:Math.min(247,check+1);
} finally {
  if (socket?.readyState===WebSocket.OPEN) {
    socket.send(JSON.stringify({id:++serial,method:"Browser.close"}));
    socket.close();
  }
  const timer=setTimeout(()=>chrome.kill(),3500);
  await exited;
  clearTimeout(timer);
  pipe.close();
}
