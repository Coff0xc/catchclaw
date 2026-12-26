import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";

export async function ownerChangeJourney({runtime,stage,serve,leave,navigate,click,wait,exists,js,textOf,ready,measure,upload,api,lookup,report}) {
  stage("Replace one current owner without inheriting the old assignment");
  const field = ".handoff-controls [data-handoff=assignee]";
  const history = "details[data-handoff=history]";
  const current = "[data-handoff=current]";
  const changed = "[data-handoff=owner-changed]";
  const assign = async (name, ref) => {
    await wait("assignment controls",ready+" && "+exists(field));
    await js("document.querySelector("+JSON.stringify(field)+").value="+JSON.stringify(name)+";"+
      "document.querySelector('.handoff-controls input[placeholder]').value="+JSON.stringify(ref)+";void 0");
    await click(".handoff-controls button");
    await wait("new handoff",ready+" && document.querySelector('[data-handoff=current]')?.textContent.includes("+JSON.stringify(name)+")");
  };
  for (const [subject,lang,width] of [["support-mcp","en",1366],["mcp-live","zh",320]]) {
    const args = ["--state",join(runtime,"owner-restore-"+lang)];
    await serve(...args);
    await navigate("cases",lang);
    await click(".choice button");
    await wait("original reports","document.querySelectorAll('.cases-table tbody tr').length===14");
    const before = await lookup(subject);
    const path = "/api/cases/"+before.id;
    await navigate("case/"+before.id,lang);
    await assign("initial-team","OPS-74");
    const input = await api(path+"/material");
    const update = structuredClone(input.exports[0]);
    update.batch_id = update.source_revision = "transfer-122900";
    update.started_at = update.ended_at = "2026-12-20T12:29:00Z";
    let hits = 0;
    for (const row of update.records) {
      row.event_id = "transfer-122900-"+row.event_id;
      row.observed_at = update.started_at;
      if ((subject==="mcp-live" ? row.deployment_id : row.endpoint_id)===subject) {
        assert.equal(row.owner_ref,before.owner);
        row.owner_ref = "team-current";
        hits++;
      }
    }
    assert.equal(hits,1);
    input.exports.push(update);
    input.follow_at = "2026-12-20T12:32:00Z";
    const file = join(runtime,"owner-change-"+lang+".json");
    await writeFile(file,JSON.stringify(input));
    await upload(file,".verify input[type=file]");
    await wait("current owner and prior handoff",ready+" && "+exists(".handoff[data-assignment=unassigned] "+changed));
    const latest = await lookup(subject);
    assert.equal(latest.owner,"team-current");
    assert.equal(latest.decision,"reopened");
    assert.equal(latest.lifecycle.round,2);
    assert.equal(latest.id,before.id);
    assert(!await js(exists(current)));
    assert.match(await textOf(".page-head"),/team-current/);
    await click(history+" summary");
    const previous = await textOf(history);
    assert(previous.includes(before.owner) && previous.includes("initial-team") && previous.includes("OPS-74"));
    await measure("owner-changed",lang,width,".handoff");
    await assign("new-recipient","OPS-75");
    await leave();
    await serve(...args);
    await navigate("case/"+latest.id,lang);
    await wait("current assignment recovered",exists(current));
    assert(!await js(exists(changed)));
    assert.match(await textOf(current),/new-recipient/);
    assert.match(await textOf(".page-head"),/team-current/);
    await click(history+" summary");
    assert.match(await textOf(history),/initial-team/);
    await measure("owner-reassigned",lang,width===320?1366:320,".handoff");
    await leave();
  }
  report.cases.ownerChange = {subjects:["support-mcp","mcp-live"],changes:2,reassigned:2,restarted:2};
}
