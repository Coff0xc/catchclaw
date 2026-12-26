// Exercise the shipped selection and link builders without a browser.
// The shift smoke test separately verifies the rendered UI and report bytes.
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import test from "node:test";
import {runInNewContext} from "node:vm";

const code=await readFile(new URL("../go/internal/enterprise/workbench/web/app.js",import.meta.url),"utf8");
const container=()=>({children:[],dataset:{},append(...nodes){this.children.push(...nodes);}});
function page(language) {
  return runInNewContext(code+"\n({reportSelection,reportLinks,reportStatus})",{
    display:{language},copy:(en,zh)=>language==="zh"?zh:en,
    document:{getElementById:()=>({addEventListener(){}}),createElement:container},
    addEventListener(){},startIdentity(){}
  });
}
const repair={artifact:"r8",at:"2026-12-20T12:21:00Z",known_at:"2026-12-20T12:22:00Z",review:{}};
const current={artifact:"r10",at:"2026-12-20T12:31:00Z",known_at:"2026-12-20T12:34:00Z",review:{}};
const discovery={artifact:"r6",at:"2026-12-20T12:05:00Z",known_at:"2026-12-20T12:05:00Z"};
const c={id:"d".repeat(64),kind:"supply",reviewed:true,events:[current,repair,discovery]};

test("only an omitted artifact selects the newest entry",()=>{
  const {reportSelection}=page("en");
  for (const reviewing of [true,false]) {
    assert.equal(reportSelection(c,reviewing).event,current);
    for (const artifact of ["","r9","r8/other","R8",null]) {
      assert.equal(reportSelection(c,reviewing,artifact).event,undefined);
    }
  }
  const absent=reportSelection(c,true,discovery.artifact);
  assert(!absent.event && absent.missingReview);
  assert(!reportSelection(c,true,"r9").missingReview);
});

for (const lang of ["en","zh"]) {
  test("case and review keep the selected report in both routes · "+lang,()=>{
    const {reportSelection,reportLinks}=page(lang);
    for (const guided of [true,false]) {
      const root=guided?"#shift/":"#";
      for (const reviewing of [true,false]) {
        const nav=container();
        const {event}=reportSelection(c,reviewing,repair.artifact);
        assert.equal(event,repair);
        reportLinks(nav,c,event,reviewing,guided);
        const target=reviewing?"case":"review";
        assert.equal(nav.children[0].href,root+target+"/"+c.id+"/r8");
        assert.equal(nav.children[1].href,root+"case/"+c.id);
        assert.equal(nav.children[1].textContent,lang==="zh"?"查看当前案件":"View current case");
      }
      const first=container();
      reportLinks(first,c,discovery,false,guided);
      assert.match(first.children[0].textContent,lang==="zh"?/没有对应的修复复核/:/no repair review/);
      assert.deepEqual(first.children.filter(n=>n.href).map(n=>n.href),[root+"case/"+c.id]);
    }
  });
}

test("a newer ordinary observation has no paired review and keeps the previous review reachable",()=>{
  const {reportLinks,reportSelection}=page("en");
  const fresh={...current,artifact:"r11",review:undefined};
  const v={...c,events:[fresh,...c.events]};
  assert.equal(reportSelection(v,false).event,fresh);
  assert.equal(reportSelection(v,true).event,current);
  assert.equal(reportSelection(v,true,"r11").event,undefined);
  const nav=container();
  reportLinks(nav,v,fresh,false);
  assert.equal(nav.children[1].dataset.reportLink,"latest-review");
  assert.equal(nav.children[1].href,"#review/"+c.id+"/r10");
});

test("equal cutoffs do not merge reports or call a tied report earlier",()=>{
  const {reportStatus,reportSelection}=page("en");
  const tied={...current,artifact:"r9"};
  const v={...c,events:[current,tied,repair,discovery]};
  const {event}=reportSelection(v,true,"r9");
  assert.equal(event,tied);
  const wrap=container();
  reportStatus(wrap,v,event);
  assert.match(wrap.children[0].textContent,/same cutoffs/);
  reportStatus(wrap,v,repair);
  assert.match(wrap.children[1].textContent,/earlier report/);
  reportStatus(wrap,v,current);
  assert.equal(wrap.children.length,2);
});
