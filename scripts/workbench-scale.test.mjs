// Check the published observations, independent of live Chrome and clock speed.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const root=new URL("../docs/enterprise/",import.meta.url);
const archive=JSON.parse(readFileSync(new URL("workbench-browser-scale.json",root),"utf8"));
const guide=readFileSync(new URL("workbench-browser-scale.md",root),"utf8");
const sizes=new Map([[10,14531],[100,137993],[500,686713]]);
const clocks=["setup","navigate","import","firstDetail","refresh","list","filter","targetDetail"];
const keys=obj=>Object.keys(obj).sort();

function check(runs) {
  assert.deepEqual(runs.map(r=>r.id),["B1","A1","A2","B2","B3","A3"]);
  for(const run of runs) {
    assert.deepEqual(keys(run),["id","rows"]);
    assert.equal(run.rows.length,24);
    const seen=new Set();
    for(const r of run.rows) {
      assert.deepEqual(keys(r),["bytes","cases","deployments","events","lang","ms","pages","reports","width"]);
      const n=r.deployments;
      assert(sizes.has(n) && [1,3].includes(r.reports));
      assert(["en","zh"].includes(r.lang) && [390,1440].includes(r.width));
      assert.equal(r.bytes,sizes.get(n)*r.reports);
      assert.equal(r.cases,n);
      assert.equal(r.events,n*r.reports);
      assert.equal(r.pages,run.id.startsWith("A") ? 1 : Math.ceil(n/50));
      const key=[n,r.reports,r.lang,r.width].join("-");
      assert(!seen.has(key),"Duplicate workload");
      seen.add(key);
      assert.deepEqual(keys(r.ms),[...clocks,...(r.reports===3 ? ["history"] : [])].sort());
      for(const value of Object.values(r.ms)) assert(Number.isFinite(value) && value>0);
    }
  }
}

function summary(runs,n,metric) {
  const parts=[String(n),"`"+metric+"`"];
  for(const version of ["A","B"]) {
    const values=runs.filter(run=>run.id.startsWith(version)).flatMap(run=>run.rows)
      .filter(row=>row.deployments===n && Object.hasOwn(row.ms,metric))
      .map(row=>row.ms[metric]).sort((a,b)=>a-b);
    const count=metric==="history" ? 12 : 24;
    assert.equal(values.length,count);
    if(version==="A") parts.push(String(count));
    for(const p of [0.5,0.95,1]) parts.push(values[Math.ceil(values.length*p)-1].toFixed(2));
  }
  return "| "+parts.join(" | ")+" |";
}

test("the browser archive covers every combination and reproduces each published percentile",()=>{
  assert.deepEqual(keys(archive),["browser","go","node","platform","runs","schema"]);
  assert.equal(archive.schema,"catchclaw.workbench-browser-scale/v1");
  assert.equal(archive.platform,"windows-amd64");
  assert.match(archive.node,/^v24\.\d+\.\d+$/);
  assert.match(archive.browser,/^Chrome\/159\.[\d.]+$/);
  assert.equal(archive.go,"1.27.5");
  check(archive.runs);
  const rows=new Set(guide.split(/\r?\n/));
  for(const n of sizes.keys()) for(const metric of [...clocks,"history"]) {
    const row=summary(archive.runs,n,metric);
    assert(rows.has(row),row);
  }
});

test("missing, duplicated and unmeasured journeys cannot count as complete",()=>{
  for(const change of [
    runs=>runs.pop(),
    runs=>runs[0].rows.pop(),
    runs=>{runs[0].rows[1]=runs[0].rows[0];},
    runs=>{runs[0].rows.at(-1).pages=1;},
    runs=>{runs[0].rows[0].events=0;},
    runs=>{runs[1].rows.at(-1).ms.history=null;},
    runs=>{runs[1].rows.at(-1).ms.navigate=0;},
    runs=>{runs[1].rows.at(-1).path="local";},
  ]) {
    const runs=structuredClone(archive.runs);
    change(runs);
    assert.throws(()=>check(runs),assert.AssertionError);
  }
});
