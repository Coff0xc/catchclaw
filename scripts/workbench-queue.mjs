import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

// The test CLI owns all writes. The workbench reads the sender and the
// receiver on demand. Never construct a substitute file for the download.
export async function queueJourney({ executable, runtime, root, browser, stage, serve, leave, js, until,
                                      navigate, wait, click, exists, rows, api, measure, report }) {
  assert(executable,"Pass --ticket-bin with a locally built ticket-queue program");
  const bin=await realpath(executable);
  const queue=join(runtime,"outbox");
  const args=["--state",join(runtime,"queue-workspace"),"--ticket-queue",queue];
  const downloads=join(runtime,"handoff");
  const file=join(downloads,"ticket-handoff.json");
  const approval=join(root,"go","cmd","ticket-queue","testdata","secondary.json");
  const cli=(action,second,...opts)=>{
    const clock=second===undefined?[]:["--at","2026-12-20T12:55:"+String(second).padStart(2,"0")+"Z"];
    return JSON.parse(execFileSync(bin,["--state",queue,"--action",action,...clock,...opts],
      {encoding:"utf8",windowsHide:true,timeout:20000}));
  };
  stage("Verify the downloaded ticket batch and reconcile one lost reply");
  await mkdir(downloads,{mode:0o700});
  cli("init");
  await serve(...args);
  await navigate("advisories","en");
  for (const [now,next] of [["discovery","upgrade"],["upgrade","rollback"]]) {
    await click("[data-stage="+now+"]");
    await wait("advisory "+now,exists("[data-stage="+next+"]"));
  }
  const cases=await api("/api/cases");
  const box=".ticket-queue";
  const button="[data-action=ticket-queue-review]";
  const download="[data-action=ticket-queue-download]";
  const row=id=>"[data-local-deployment="+id+"]";
  async function current(lang) {
    await navigate("ticket",lang);
    await wait("independent example",exists(".ticket-result[data-scope=exercise]"));
    assert(!await js(exists(box)),"Queue attributed to example data");
    await click("[data-action=ticket-current]");
    await wait("current cases","!document.querySelector('[data-action=ticket-current]').disabled");
    assert(await js(exists(".ticket-result[data-scope=workspace] "+button)),"Missing handoff controls");
  }
  const observations=[];
  async function inspect(delivery,state="matched") {
    await click(button);
    await wait("local transfer "+delivery,exists(box+"[data-queue-state="+state+"]")+" && "+
      exists(row("mcp-secondary")+"[data-delivery="+delivery+"]")+" && "+rows(box+" [data-delivery]",3));
    const statuses=await js("Object.fromEntries(Array.from(document.querySelectorAll('.ticket-queue [data-delivery]'),el=>[el.dataset.localDeployment,el.dataset.delivery]))");
    assert.equal(statuses["mcp-secondary"],delivery);
    assert.equal(Object.values(statuses).includes("owner_accepted"),false);
    observations.push(delivery);
    return statuses;
  }
  async function capture(name,lang) {
    for(const width of [1366,320]) await measure(name,lang,width,box);
  }
  await current("en");
  const initial=await inspect("ready");
  assert.deepEqual(Object.values(initial).sort(),["hold_evidence","ready","ready"]);
  await capture("queue-ready","en");
  await browser.send("Browser.setDownloadBehavior",{behavior:"allow",downloadPath:downloads});
  try {
    await click(download);
    const handoff=await until("browser handoff download",()=>readFile(file,"utf8").catch(error=>{
      if(error.code!=="ENOENT") throw error;
      return null;
    }));
    const doc=JSON.parse(handoff);
    assert.deepEqual(Object.keys(doc).sort(),["exchange_ref","item_refs","mode","queue_ref","schema"]);
    assert.equal(doc.schema,"catchclaw.synthetic-ticket-handoff/v1");
    assert.equal(doc.mode,"synthetic");
    assert.equal(doc.item_refs.length,3);
    assert.equal(new Set(doc.item_refs).size,3);
  } finally {
    await browser.send("Browser.setDownloadBehavior",{behavior:"default"});
  }
  cli("prepare",0,"--handoff",file,"--limit","2");
  await inspect("pending_approval");
  cli("approve",10,"--approval",approval);
  await inspect("approved");
  cli("send",11,"--request","demo-1","--stop","before");
  await inspect("reserved");
  cli("send",12,"--request","demo-1","--stop","after");
  await inspect("awaiting_reconciliation");
  await capture("queue-pending","en");
  await leave();
  await serve(...args);
  await current("zh");
  await inspect("awaiting_reconciliation");
  await capture("queue-pending","zh");
  cli("reconcile",13);
  cli("send",14,"--request","demo-1");
  await inspect("delivered");
  const receipt=()=>js("document.querySelector('[data-local-deployment=mcp-secondary]').closest('tr').cells[2].innerText");
  assert.notEqual(await receipt(),"—");
  await capture("queue-delivered","zh");
  await current("en");
  await inspect("delivered");
  await capture("queue-delivered","en");
  cli("revoke",15,"--approval-id","secondary-fix-1");
  await inspect("revoked","changed");
  assert.equal(await receipt(),"—");
  assert.equal(await js("document.querySelector('[data-local-deployment=mcp-secondary]').closest('tr').cells[3].innerText"),"1");
  assert(await js("document.querySelector('[data-action=ticket-queue-download]').hidden"));
  await capture("queue-revoked","en");
  assert.deepEqual(await api("/api/cases"),cases,"Local delivery changed the original cases");
  await navigate("advisories","zh");
  await click("[data-stage=rollback]");
  await wait("rollback",exists(".advisory-work .notice"));
  await current("zh");
  await click(button);
  await wait("do not reuse a receipt after rollback",exists(row("mcp-live")+"[data-delivery=hold_plan]"));
  await capture("queue-rollback","zh");
  report.cases.ticketQueue={downloaded:3,observations,unchangedCases:true,historicalReceipts:1,restart:true};
  await leave();
}
