import assert from "node:assert/strict";
import {writeFile} from "node:fs/promises";
import {join} from "node:path";

// The server receives real multipart requests. Interfere with the reply
// only after consuming the local service's complete successful response.
function probeImports() {
  const original = window.fetch.bind(window);
  const probe = window.__receiptProbe = {writes:0, reads:0, lost:0};
  window.fetch = async (path, init) => {
    if (init?.method !== "POST" || !/^\/api\/(sample|reports)(\/inspect)?$/.test(path)) return original(path, init);
    const inspect = path.endsWith("/inspect");
    if (inspect) probe.reads++;
    else probe.writes++;
    const response = await original(path,init);
    if (inspect || !probe.fault || !response.ok) return response;
    const receipt = await response.json();
    const mode = probe.fault;
    probe.fault = "";
    if (mode === "drop" && receipt.added > 0) {
      probe.lost++;
      throw new TypeError("synthetic transport interruption");
    }
    response.json = async () => ({...receipt, skipped:-1, reason:"private-value"});
    return response;
  };
}

export async function importJourney(h) {
  const {runtime,samples,serve,leave,stage,navigate,wait,ready,exists,js,click,textOf,
    measure,api,upload,issueLocalTokens,signIn,withAdvisoryPeer,report} = h;
  const input = "[data-import-reports]", check = "[data-compare-reports]";
  const outcome = "[data-import-state]";
  const saved = join(runtime,"receipt-workspace"), bad = join(runtime,"private-value.json");
  const first = join(samples,"ingress-discovery.json"), unseen = join(samples,"ingress-api-repair.json");
  await writeFile(bad,'{"private-value":');
  const submit = async (selector, files, state) => {
    await js("window.__priorReceipt=document.querySelector('[data-import-state]'); void 0");
    if (files) await upload(files,selector);
    else await click(selector);
    await wait(state,ready+" && !window.__priorReceipt?.isConnected && "+exists("[data-import-state="+state+"]"));
    await js("delete window.__priorReceipt");
    const message=await textOf(outcome);
    assert(!message.includes("private-value"));
    return message;
  };
  stage("#288 reject an entire batch, recover a dropped reply and inspect without writing");
  await serve("--state",saved);
  await navigate("cases","en");
  await js("("+probeImports.toString()+")()");
  assert.match(await submit(input,[first,bad],"rejected"),/File 2.*UTF-8/);
  assert.equal((await api("/api/cases")).reports,0);
  await measure("import-rejected","en",1440,outcome);
  await click("#language");
  await wait("Chinese guidance",ready+" && document.querySelector('[data-import-state]')?.innerText.includes('第 2 份文件')");
  await measure("import-rejected","zh",390,outcome);
  await js("window.__receiptProbe.fault='drop'");
  assert.match(await submit(input,first,"unknown"),/可能已保存/);
  assert.equal((await api("/api/cases")).reports,1);
  assert.match(await textOf(outcome),/最近写入/);
  await measure("import-uncertain","zh",390,outcome);
  await click("#language");
  await wait("English unconfirmed",ready+" && document.querySelector('[data-import-state]')?.innerText.includes('Import unconfirmed')");
  await measure("import-uncertain","en",1440,outcome);
  assert.deepEqual(await js("window.__receiptProbe"),{writes:2,reads:0,lost:1,fault:""});

  await withAdvisoryPeer(async(peer,expect)=>{
    await expect("independent advisory available",exists("[data-stage=discovery]"));
    await peer("document.querySelector('[data-stage=discovery]').click()");
    await expect("another publication",ready+" && "+exists("[data-stage=upgrade]"));
  });
  const before = await api("/api/home");
  assert(before.reports>1);
  assert.match(await submit(check,[first,unseen],"inspected"),/1 present · 1 missing/);
  await measure("import-compared","en",390,outcome);
  assert.match(await submit(check,first,"inspected"),/All selected reports are present/);
  assert.equal((await api("/api/home")).overview.last.revision,before.overview.last.revision);
  assert.deepEqual(await js("[window.__receiptProbe.writes,window.__receiptProbe.reads]"),[2,2]);
  assert.match(await submit(input,first,"published"),/Already imported[\s\S]*1 duplicate skipped/);
  await js("window.__receiptProbe.fault='malformed'");
  assert.match(await submit(input,first,"unknown"),/Import unconfirmed/);
  assert.equal((await api("/api/home")).overview.last.revision,before.overview.last.revision);
  await leave();

  stage("#288 restart and reconcile the same selection");
  await serve("--state",saved);
  await navigate("cases","zh");
  assert(!await js(exists(outcome)));
  await click(".import-compare summary");
  assert.match(await submit(check,first,"inspected"),/均已存在/);
  await measure("import-restored","zh",390,outcome);
  assert.equal((await api("/api/cases")).reports,before.reports);
  await leave();

  stage("#288 restrict file comparison to an authorized operator");
  const policy=join(runtime,"receipt-policy.json");
  const tokens=issueLocalTokens(policy);
  await serve("--state",join(runtime,"import-protected"),"--access",policy);
  await navigate("home","en",true);
  await signIn(tokens,"operator");
  assert.match(await submit(input,join(samples,"refund-behavior.json"),"rejected"),/tenant, region and environment/);
  assert.match(await submit("[data-action=compare-sample]",null,"inspected"),/9 selected · 9 distinct · 0 present/);
  await measure("import-scoped","en",390,outcome);
  await click("#logout");
  await signIn(tokens,"viewer");
  assert(!await js(exists(outcome+","+input+","+check)));
  await click("#logout");
  await signIn(tokens,"operator");
  assert(!await js(exists(outcome)));
  await leave();
  report.cases.importReceipts = {mixedRejected:true, droppedAfterSave:true, unrelatedPublication:true,
    duplicate:true, malformedReceipt:true, readOnlyComparison:true, restored:true, isolatedRoles:true};
}
