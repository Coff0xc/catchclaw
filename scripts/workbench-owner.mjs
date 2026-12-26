import assert from "node:assert/strict";
import {join} from "node:path";

// Only synthetic, short-lived principals created for this browser run.
export async function ownerJourney({runtime,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,
                                    exists,measure,textOf,ready,report}) {
  stage("Designated owner, receipt clock and on-call redirection");
  const policy=join(runtime,"owner-policy.json");
  const tokens=issueLocalTokens(policy,"--owner-demo","support-mcp");
  const summary="[data-owner-receipts]";
  const detail=".delivery-detail[data-owner]";
  const field=".handoff-controls input[placeholder='OPS-42']";
  const read=()=>js("fetchJSON('/api/checks').then(v=>({owner:v.owner_delivery,coverage:v.coverage,round:v.round}))");
  const check=async()=>{
    await click("#checks-link");
    await wait("owner status",ready+" && "+exists(summary));
    return read();
  };
  const assign=async(role)=>{
    await click("[data-owner-task] a");
    await wait("registered recipient",ready+" && "+exists(field)+" && "+exists(".handoff-controls select:disabled"));
    assert.equal(await js("document.querySelector('.handoff-controls select').value"),"local-"+role);
    await js("document.querySelector("+JSON.stringify(field)+").value='OPS-42';void 0");
    await click(".handoff-controls button");
    await wait("owner assigned",exists(field)+" && !"+exists(".handoff-controls select")+" && "+ready);
  };
  const confirm=async(lang)=>{
    const accept="dialog.brief [data-confirm-receipt]";
    await js("document.querySelector("+JSON.stringify(field)+").value='OPS-43';void 0");
    await click(".handoff-controls button");
    await wait("owner accepted",ready+" && !"+exists(field)+" && "+exists("[data-handoff-summary]"));
    const assigned=await read();
    assert.equal(assigned.owner.confirmed,0);
    await click("[data-handoff-summary]");
    await wait("evidence available for the designated owner",exists(accept));
    assert.equal((await read()).owner.confirmed,0);
    const switchBrief="dialog [data-brief-language]";
    const instruction="dialog.brief p.muted";
    await click(switchBrief);
    assert.match(await textOf(instruction),lang==="zh"?/stops the owner timer/:/只停止本机这一项的责任人计时/);
    assert.equal(await textOf(accept),lang==="zh"?"Confirm evidence received":"确认收到本轮依据");
    assert.equal((await read()).owner.confirmed,0);
    await measure("owner-translation",lang,lang==="zh"?1366:320,"dialog.brief");
    await click(accept);
    await wait("owner accepted the material",exists("dialog [data-confirmed=true]"));
    const saved="dialog [data-brief-receipt=confirmed]";
    assert.match(await textOf(saved),lang==="zh"?/Receipt recorded/:/已签收/);
    const rev=await js("document.querySelector('dialog code').title");
    await click(switchBrief);
    assert.match(await textOf(saved),lang==="zh"?/已签收/:/Receipt recorded/);
    assert(!await js(exists(accept+":not([hidden])")));
    assert.doesNotMatch(await textOf(instruction),/stops the owner timer|只停止本机/);
    assert.equal(await js("document.querySelector('dialog code').title"),rev);
    await js("document.querySelector('dialog.brief').close()");
    await wait("independent repair timer",exists(".delivery-detail[data-owner=received]:focus"));
    const receipt=await textOf(detail);
    assert.match(receipt,lang==="zh"?/签收计时已停止/:/owner timer has stopped/);
    assert.match(receipt,lang==="zh"?/处置期限/:/Remediation due/);
    await measure("owner-timers",lang,320,detail);
    const after=await check();
    assert.deepEqual(after.coverage,assigned.coverage);
    assert.deepEqual([after.owner.total,after.owner.confirmed,after.owner.pending,after.owner.unmapped],[2,1,1,1]);
    assert.equal(after.owner.from_first_local_observation.samples,1);
    assert(await js(exists("[data-owner-task=received]")));
    await measure("owner-summary",lang,1366,summary);
    return after;
  };
  for (const [lang,redirect] of [["en",false],["zh",true]]) {
    const args=["--state",join(runtime,"owner-"+lang),"--access",policy];
    await serve(...args);
    await navigate("checks",lang,true);
    await signIn(tokens,"operator");
    await click("[data-check=change]");
    await wait("pending owner",exists(summary)+" && "+exists("[data-owner-task] a"));
    const before=await read();
    assert.deepEqual([before.owner.total,before.owner.confirmed,before.owner.pending,before.owner.unmapped],[2,0,2,1]);
    await measure("owner-pending",lang,320,summary);
    await assign("operator");
    if (redirect) {
      await check();
      await click("[data-redirect=declined]");
      await wait("on-call assigned",ready+" && !"+exists("[data-redirect=declined]"));
      const backup=await read();
      assert.deepEqual([backup.owner.confirmed,backup.owner.escalated],[0,1]);
      await click("#logout");
      await signIn(tokens,"admin");
      await wait("backup access",exists("[data-owner-task] a"));
      assert(!await js(exists("[data-redirect]")));
      await assign("admin");
    }
    const after=await confirm(lang);
    assert.equal(after.owner.escalated,redirect?1:0);
    await leave();
    await serve(...args);
    await navigate("checks",lang,true);
    await signIn(tokens,"viewer");
    await wait("view receipt after restart",exists(summary));
    assert.equal((await read()).owner.confirmed,1);
    assert(!await js(exists("[data-redirect], [data-check=change]")));
    await measure("owner-restored",lang,390,summary);
    await leave();
  }
  report.cases.ownerReceipts={assigned:2,confirmed:1,unmapped:1,unchangedSourceCoverage:true,redirects:1,restarts:2};
}
