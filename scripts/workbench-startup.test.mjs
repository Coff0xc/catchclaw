// Recompute the archived study without a browser or a timing threshold.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { startupMode } from "./workbench-startup.mjs";

const root=new URL("../docs/enterprise/",import.meta.url);
const archive=JSON.parse(readFileSync(new URL("workbench-startup.json",root),"utf8"));
const guide=readFileSync(new URL("workbench-startup.md",root),"utf8");
const first=["en-local","en-control","zh-operator","en-viewer","zh-manifest",
  "zh-control","zh-local","en-manifest","zh-viewer","en-operator"];
const order=[...first,...[...first].reverse(),"zh-local","zh-control","en-control","en-local"];
const schema=(row,keys)=>assert.deepEqual(Object.keys(row).sort(),keys.split(" ").sort());
function clocks(row,keys) {
  schema(row,keys);
  for(const value of Object.values(row)) assert(Number.isFinite(value) && value>=0,"Expected relative timing");
}
function ordered(...values) {
  for(let i=1;i<values.length;i++) assert(values[i]>=values[i-1],"Nonmonotonic timestamps");
}

function validate(data) {
  schema(data,"schema platform go node browser runs");
  assert.equal(data.schema,"catchclaw.workbench-startup/v1");
  assert.equal(data.platform,"windows-amd64");
  assert.equal(data.go,"1.27.5");
  assert.match(data.node,/^v24\.\d+\.\d+$/);
  assert.match(data.browser,/^Chrome\/159\.\d+\.\d+\.\d+$/);
  assert.equal(data.runs.length,order.length);
  for(const [i,run] of data.runs.entries()) {
    const {lang,role}=startupMode(order[i]);
    const control=role==="control";
    const locked=role==="viewer" || role==="operator";
    schema(run,"launch lang role visits"+(control?" control":""));
    assert.equal(run.lang,lang);
    assert.equal(run.role,control?"local":role);
    assert(run.launch>0 && Number.isFinite(run.launch));
    if(control) {
      schema(run.control,"driver marks");
      clocks(run.control.driver,"firstPause navigate");
      clocks(run.control.marks,"request document dcl requests");
      const c=run.control.marks;
      assert.equal(c.requests,0);
      ordered(c.request,c.document,c.dcl);
    }
    assert.deepEqual(run.visits.map(v=>v.visit),["first","sameService","newService"]);
    for(const v of run.visits) {
      schema(v,"visit driver cpu counts marks"+(locked?" signed":""));
      assert.deepEqual(v.counts,{scripts:34,downloads:34,styles:2,requests:locked?2:1,bytes:560678});
      clocks(v.driver,"viewport firstPause scriptPause apiPause navigate"+(v.visit==="sameService"?"":" service"));
      ordered(v.driver.firstPause,v.driver.scriptPause,v.driver.apiPause,v.driver.navigate);
      clocks(v.cpu,"ScriptDuration V8CompileDuration TaskDuration LayoutDuration");
      const m=v.marks;
      clocks(m,"fetch dns connect connected request firstByte document entry interactive firstAsset "+
        "lastAsset slowestAsset firstScriptLoad lastScriptLoad dcl load paint apiStart apiResponse frame action");
      ordered(m.fetch,m.dns,m.connect,m.connected,m.request,m.firstByte,m.document,m.interactive,m.dcl,m.load);
      ordered(m.firstAsset,m.lastAsset,m.dcl);
      ordered(m.firstScriptLoad,m.lastScriptLoad,m.dcl);
      ordered(m.apiStart,m.apiResponse,m.frame,m.action);
      if(locked) {
        clocks(v.signed,"postToApi lastResponse action");
        ordered(v.signed.postToApi,v.signed.lastResponse,v.signed.action);
      }
    }
  }
}

function publishedTables(runs) {
  const median=values=>[...values].sort((a,b)=>a-b)[Math.ceil(values.length/2)-1];
  const format=v=>v===undefined?"—":v.toFixed(2);
  const row=parts=>"| "+parts.join(" | ")+" |";
  const times=values=>[Math.min(...values),median(values),Math.max(...values)].map(format);
  const summary=(name,values)=>row([name,values.length,...times(values)]);
  const direct=runs.filter(r=>!r.control);
  const controls=runs.filter(r=>r.control);
  const empty=direct.filter(r=>r.role==="local");
  const fresh=direct.map(r=>r.visits[0]);
  const phases=[
    summary("profile",runs.map(r=>r.launch)),
    summary("service",runs.flatMap(r=>r.visits.filter(v=>v.visit!=="sameService").map(v=>v.driver.service))),
    summary("pause",fresh.map(v=>v.driver.firstPause)),
    summary("request",fresh.map(v=>v.marks.request)),
    summary("request / action (%)",fresh.map(v=>100*v.marks.request/v.marks.action)),
    summary("document transfer",fresh.map(v=>v.marks.document-v.marks.request)),
    summary("assets",fresh.map(v=>v.marks.lastAsset-v.marks.firstAsset)),
    summary("script",fresh.map(v=>v.cpu.ScriptDuration)),
    summary("compile",fresh.map(v=>v.cpu.V8CompileDuration)),
    summary("document to action",fresh.map(v=>v.marks.action-v.marks.document)),
    summary("first document · style",controls.map(r=>r.control.marks.request)),
    summary("style then home",controls.map(r=>r.control.driver.navigate+r.visits[0].driver.navigate)),
    ...["en","zh"].map(lang=>summary("home · "+lang,empty.filter(r=>r.lang===lang).map(r=>r.visits[0].driver.navigate)))
  ];
  const visits=[];
  for(const role of ["local","operator","viewer","manifest","control"]) {
    const group=role==="control"?controls:direct.filter(r=>r.role===role);
    for(const visit of role==="control"?["first"]:["first","sameService","newService"]) {
      const sample=group.map(r=>r.visits.find(v=>v.visit===visit));
      const columns=[
        median(sample.map(v=>v.marks.request)),
        median(sample.map(v=>v.marks.apiResponse-v.marks.apiStart)),
        median(sample.map(v=>v.marks.action)),
        median(sample.filter(v=>v.signed).map(v=>v.signed.action))
      ];
      visits.push(row([role,visit,sample.length,...times(sample.map(v=>v.driver.navigate)),...columns.map(format)]));
    }
  }
  return {phases,visits};
}

test("startup mode accepts only the fixed local combinations",()=>{
  for(const value of ["","zh","en-admin","en-manifest-extra","en-local-","fr-viewer","zh-local/"]) {
    assert.throws(()=>startupMode(value));
  }
});

test("every startup and control is scoped, complete and reproduces the published rows",()=>{
  validate(archive);
  const {phases,visits}=publishedTables(archive.runs);
  const lines=new Set(guide.split(/\r?\n/));
  for(const line of [...phases,...visits]) assert(lines.has(line),line);
});

test("reject missing visits, extra identity fields, wrong order and inconsistent clocks",()=>{
  for(const change of [
    r=>r[0].visits.pop(),
    r=>{ r[0].visits[0].marks.identity="synthetic"; },
    r=>{ r[1].control.marks.requests=1; },
    r=>{ r[0].visits[0].marks.request=r[0].visits[0].marks.action+1; },
    r=>{ r[2].visits[1].signed.action=-1; },
    r=>{ [r[2],r[3]]=[r[3],r[2]]; }
  ]) {
    const data=structuredClone(archive);
    change(data.runs);
    assert.throws(()=>validate(data));
  }
});
