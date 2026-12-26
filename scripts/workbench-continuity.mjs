import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

// Each journey uses a fresh local service. A second language must show the
// same observation time and disposition, even on a different page.
export async function continuityJourney(h) {
  await advisoryCorrection(h);
}

async function advisoryCorrection({ runtime, samples, stage, serve, leave, navigate, upload, lookup, wait,
                                    api, textOf, exists, matrix, chooseCase, report }) {
  stage("Shared advisory withdrawal and independent runtime history");
  await serve();
  await navigate("cases");
  const discovery=join(samples,"supply-discovery.json");
  const load=async(file,n)=>{
    await upload(file);
    await wait("committed report "+n,"document.querySelector('main .panel-title summary')?.innerText.includes("+JSON.stringify(String(n))+") && !!document.querySelector('.cases-table tbody')");
  };
  // Change only the vendor statement. The earlier runtime evidence must
  // never be reinterpreted as a second observation of the running version.
  async function statement(withdrawn) {
    const doc=JSON.parse(await readFile(discovery,"utf8"));
    doc.findings=doc.findings.slice(0,1);
    const f=doc.findings[0];
    assert.equal(f.deployment_id,"mcp-live");
    doc.at=doc.known_at=withdrawn?"2026-12-20T12:45:00Z":"2026-12-20T12:50:00Z";
    const proof=f.evidence.find(e=>e.role==="vendor");
    proof.observed_at=withdrawn?"2026-12-20T12:44:00Z":"2026-12-20T12:49:00Z";
    proof.observation_ref="sha256:"+(withdrawn?"5":"6").repeat(64);
    proof.source_run_ref="sha256:"+(withdrawn?"7":"8").repeat(64);
    doc.coverage.find(r=>r.role==="vendor").source_run_ref=proof.source_run_ref;
    if (withdrawn) {
      f.advisory.status="withdrawn";
      f.advisory.releases=[];
      f.decision="needs_evidence";
      f.reason_code="vendor_advisory_withdrawn";
    }
    const file=join(runtime,withdrawn?"withdrawn.json":"corrected.json");
    await writeFile(file,JSON.stringify(doc));
    await load(file,withdrawn?3:4);
  }
  async function totals() {
    const {groups}=await api("/api/advisories");
    const g=groups.find(r=>r.advisory_id==="DEMO-MCP-01");
    return [g.affected,g.pending,g.ready,g.reopened];
  }
  await load(discovery,1);
  await load(join(samples,"supply-mcp-repair.json"),2);
  assert.deepEqual(await totals(),[1,1,1,0]);
  const before=await lookup("mcp-secondary");
  await statement(true);
  const held=await lookup("mcp-secondary");
  assert.equal(held.at,before.at);
  assert.equal(held.decision,"needs_evidence");
  assert.equal(held.advisory_hold.local_decision,"affected");
  assert.equal(held.advisory_hold.vendor_at,"2026-12-20T12:44:00Z");
  assert.deepEqual(await totals(),[0,3,0,0]);
  assert.match(await textOf(".cases-table tbody"),/厂商已撤回公告/);
  await chooseCase("mcp-secondary");
  await wait("retained earlier observation",exists(".advisory-hold a"));
  await matrix("advisory-withdrawal",[1280,320],async lang=>{
    await wait("withdrawal translation",exists(".advisory-hold a"));
    const page=await textOf(".advisory-hold");
    assert.match(page,lang==="zh"?/厂商已撤回公告/:/vendor withdrew the advisory/);
    assert.match(page,/12:44/);
  });
  await navigate("cases");
  await statement(false);
  const corrected=await lookup("mcp-secondary");
  assert.equal(corrected.decision,"affected");
  assert.equal(corrected.id,before.id);
  assert(!corrected.advisory_hold);
  const result=await totals();
  assert.deepEqual(result,[1,2,0,0]);
  report.cases.advisoryCorrection={held:3,corrected:result,originalRetained:true};
  await leave();
}
