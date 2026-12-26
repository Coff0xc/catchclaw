import assert from "node:assert/strict";
import { join } from "node:path";
import { inspectionQueueJourney } from "./workbench-inspection-queue.mjs";

// Exercise the local application and the registered synthetic sources. All
// transitions use the UI. The independent GETs below check what was committed.
export async function inspectionJourney(ctx) {
  const {runtime,samples,browser,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,until,
    exists,measure,textOf,ready,api,viewport,report}=ctx;
  const on="[data-inspection=on]", off="[data-inspection=off]";
  const action=name=>"[data-check="+name+"]";
  const round=n=>'[data-inspection-round="'+n+'"]';
  const card=kind=>"[data-inspection-kind="+kind+"]";
  const row=subject=>"[data-inspection-item="+subject+"]";
  const proof=subject=>"[data-inspection-proof="+subject+"]";
  const prepare=subject=>"[data-inspection-note="+subject+"]";
  const read=()=>api("/api/checks");
  const visible=selector=>ready+" && "+exists(selector);
  const group=(v,kind)=>v.inspection.report.checks.find(c=>c.kind===kind);
  const item=(v,kind,subject)=>group(v,kind).items.find(x=>x.subject===subject);
  const handoff=(v,kind,subject)=>v.inspection.handoffs.find(h=>h.kind===kind && h.subject===subject);
  const controls=action("include_checks")+","+action("ingress_only")+",[data-inspection-note]";
  const noOldData=async()=>{
    assert(!await js(exists("[data-inspection-item],[data-inspection-since],[data-inspection-note],.inspection-note")));
    assert.doesNotMatch(await textOf("main"),/team-returns|team-payments|owner-mcp-live|175\.00|15\.00/);
  };
  let keyboard=0,notes=0;
  const code={Tab:9,Enter:13,Escape:27,ArrowRight:39};
  async function key(name) {
    const base={key:name,code:name,windowsVirtualKeyCode:code[name]};
    await browser.call("Input.dispatchKeyEvent",name==="Enter"?{type:"keyDown",...base,text:"\r",unmodifiedText:"\r"}:{type:"rawKeyDown",...base});
    await browser.call("Input.dispatchKeyEvent",{type:"keyUp",...base});
    keyboard++;
  }
  async function tabTo(selector) {
    for(let i=0;i<55;i++) {
      if(await js("document.activeElement?.matches("+JSON.stringify(selector)+")")) {
        const visible=await js("(()=>{const e=document.activeElement,r=e.getBoundingClientRect();return !!r.width && !!r.height && r.bottom>0 && r.top<innerHeight && !e.closest('[inert],[aria-hidden=true],[hidden]')})()");
        assert(visible,"Covered keyboard target "+selector);
        return;
      }
      await key("Tab");
    }
    assert.fail("Keyboard could not reach "+selector);
  }
  async function inspectRole(role,expected) {
    const {nodes}=await browser.call("Accessibility.getFullAXTree");
    const node=nodes.find(n=>!n.ignored && n.role?.value===role && n.properties?.some(p=>p.name==="focused" && p.value.value));
    assert(node?.name?.value.includes(expected),"Missing accessible "+role+" "+expected);
  }
  async function choose(kind) {
    await click(card(kind)+" input");
    await wait("current "+kind,visible("[data-inspection-group="+kind+"]"));
  }
  async function checkCard(v,kind,editable=true) {
    const c=group(v,kind);
    const counts=[c.confirmed,c.expected,c.pending].join("/");
    assert.equal(await js("document.querySelector("+JSON.stringify(card(kind))+").dataset.inspectionCounts"),counts);
    assert.equal(await js("document.querySelectorAll('[data-inspection-item]').length"),c.items.length);
    for (const it of c.items) {
      const h=handoff(v,kind,it.subject), el=row(it.subject);
      const state=await js("document.querySelector("+JSON.stringify(el)+").dataset.inspectionState");
      assert.equal(state,it.status);
      const text=await textOf(el);
      if (it.version) assert(text.includes(it.version));
      if (it.effective_revision) assert(text.includes(it.effective_revision));
      if (it.status==="expected") {
        assert.equal(h,undefined);
        assert(!await js(exists(el+" [data-inspection-since]")));
      } else {
        assert(h && text.includes(h.assignee) && h.assignee===it.assignee);
        assert(await js(exists(el+' [data-inspection-since="'+h.since_round+'"]')));
      }
      assert.equal(await js(exists(prepare(it.subject))),!!h && editable);
    }
  }
  const checkOff=async(v,lang)=>{
    assert(v.authorized && !v.inspection && v.inspection_plan.selection);
    assert.deepEqual(v.inspection_plan.permission_targets,["payments-agent","returns-assistant"]);
    assert.deepEqual(v.inspection_plan.component_targets,["mcp-live","mcp-secondary","mcp-unknown"]);
    assert.equal(v.inspection_plan.task,"PAY-421");
    assert.equal(await textOf(action("include_checks")),lang==="zh"?"加入计划并立即检查":"Include and run now");
    await noOldData();
  };
  const checkRound=async(v,n,phase)=>{
    const current=v.inspection;
    assert.equal(v.phase,phase);
    assert.equal(v.round,n);
    assert.equal(current.round,n);
    assert.equal(current.checked_at,v.last_at);
    assert.equal(current.grant,v.grant);
    assert.equal(current.report.revision,v.inspection_plan.revision);
    assert.equal(current.report.checks.length,3);
    assert.equal(current.handoffs.length,phase==="repair"?4:5);
    assert(await js(exists('[data-inspection-handoffs="'+current.handoffs.length+'"]')));
    assert.equal(await textOf("[data-ingress-coverage] strong"),v.coverage.verified+" / "+v.coverage.total);
    assert.equal(await js("document.querySelectorAll('[data-inspection-kind]').length"),3);
    const expected=phase==="repair"?[1,1,1]:[2,0,1];
    assert.deepEqual(current.report.checks.map(c=>[c.confirmed,c.expected,c.pending]),[[1,1,0],expected,[1,0,0]]);
    assert.equal(group(v,"permission").at,"2026-12-20T12:00:00Z");
    assert.equal(group(v,"refund").at,"2026-12-20T12:00:00Z");
    const refund=item(v,"refund","PAY-421");
    assert.deepEqual(refund.payment,{transactions:2,currency:"EUR",gross_minor:17500,historical_excess_minor:1500});
    assert.equal(refund.assignee,"team-payments");
    assert.equal(item(v,"permission","returns-assistant").assignee,"team-returns");
    assert.equal(item(v,"component","mcp-unknown").assignee,"platform-team");
    assert.doesNotMatch(await textOf(on),/T-17|agent-admin|undefined|NaN/);
    assert(!await js("document.body.outerHTML.includes("+JSON.stringify(v.inspection_plan.selection)+")"));
  };
  async function verifyNote(v,kind,subject,keys=false,capture) {
    const h=handoff(v,kind,subject), it=item(v,kind,subject);
    if(keys) {
      await tabTo(prepare(subject));
      await inspectRole("button",subject);
      await key("Enter");
    } else await click(prepare(subject));
    await wait("revalidated note",exists("dialog.inspection-note[open] textarea"));
    const note=await js("(()=>{const e=document.querySelector('.inspection-note textarea');return {text:e.value,selected:e.readOnly&&document.activeElement===e&&e.selectionStart===0&&e.selectionEnd===e.value.length}})()");
    assert(note.selected && !/[\r\n\t]/.test(note.text),"Expected a single selected, read-only line");
    for(const value of [subject,h.assignee,h.id,h.basis,it.report_digest,group(v,kind).connector,"R"+v.round]) assert(note.text.includes(value),"Missing handoff detail "+value);
    assert(!note.text.includes(v.inspection_plan.selection));
    if (kind==="refund") {
      assert.match(note.text,/EUR 175\.00/);
      assert.match(note.text,/EUR 15\.00/);
      assert.doesNotMatch(note.text,/T-17|team-returns|mcp-live/);
    }
    if (capture) {
      const [lang,width]=capture;
      await measure("inspection-note",lang,width,"dialog.inspection-note");
      assert(await js("(()=>{const d=document.querySelector('.inspection-note');return d.scrollWidth<=d.clientWidth})()"));
      assert.equal(await js("document.querySelector('.inspection-note textarea').scrollTop"),0);
    }
    if(keys) await key("Escape");
    else await click(".inspection-note button");
    await wait("handoff dismissed","!"+exists(".inspection-note"));
    await wait("focus restored",exists(prepare(subject)+":focus"));
    notes++;
  }
  async function reviewEvidence(v,kind,subject,keys=false,capture) {
    const target=proof(subject);
    if (keys) {
      await tabTo(target+" > summary");
      await key("Enter");
    } else await click(target+" > summary");
    await wait("view current proof",exists(target+"[open]"));
    if (capture) await measure("inspection-evidence",capture[0],capture[1],target);
    const text=await textOf(target);
    const it=item(v,kind,subject), h=handoff(v,kind,subject);
    for(const value of [it.report_digest,it.reason,it.binding,...it.evidence,h?.id,h?.basis].filter(Boolean)) {
      assert(text.includes(value),"Current evidence missing for "+subject);
    }
    if (keys) await key("Enter");
    else await click(target+" > summary");
  }
  async function changeRound(actionName,n,phase) {
    await click(action(actionName));
    await wait("additional round "+n,visible(on+round(n)));
    const updated=await read();
    await checkRound(updated,n,phase);
    return updated;
  }
  const summary=[];
  for (const [lang,width] of [["en",1440],["zh",320]]) {
    const keyboardRun=lang==="en", args=["--state",join(runtime,"inspection-"+lang)];
    stage("Opt in from an empty scope · "+lang);
    await serve(...args);
    await viewport(width);
    await navigate("checks",lang);
    const initial=await read();
    assert.equal(initial.round,0);
    assert(!initial.enabled);
    await checkOff(initial,lang);
    await click(".inspection-scope summary");
    const targets=await textOf(".inspection-scope");
    for (const x of ["mcp-live","mcp-secondary","mcp-unknown","payments-agent","returns-assistant","payments-shift",
      "dependency-inventory","12:00:00","DEMO-MCP-01","PAY-421"]) assert(targets.includes(x),x);
    for (const w of [width===320?1440:320,width]) await measure("inspection-preview",lang,w,off);
    await click(".inspection-scope summary");
    if (keyboardRun) {
      await tabTo(action("include_checks"));
      await inspectRole("button","Include and run now");
      await key("Enter");
    } else await click(action("include_checks"));
    await wait("first combined round",visible(on)+" && "+exists("[data-inspection-heading]:focus"));
    const first=await read();
    await checkRound(first,1,"discovery");
    assert.deepEqual(first.coverage,{verified:4,total:5,confirmed:2,expected:2,pending:1,unclaimed:1,overdue:0});
    assert(!first.enabled);
    assert.match(await textOf(on),lang==="zh"?/定时未启用/:/Scheduling is off/);
    await checkCard(first,"permission");
    assert.match(await textOf(row("returns-assistant")),lang==="zh"?/跳过退款审批/:/bypass the approval/);
    assert.match(await textOf(row("payments-agent")),lang==="zh"?/符合策略/:/Matches policy/);
    for (const w of [width===320?1440:320,width]) await measure("inspection-permissions",lang,w,on);
    if (keyboardRun) {
      await tabTo(card("permission")+" input");
      await inspectRole("radio","Refund permissions");
      await key("ArrowRight");
      await wait("components selected",exists("[data-inspection-group=component]"));
      await inspectRole("radio","MCP versions");
    } else await choose("component");
    await checkCard(first,"component");
    assert.match(await textOf(row("mcp-unknown")),lang==="zh"?/补取该部署/:/Obtain the running version/);
    for (const w of [width===320?1440:320,width]) await measure("inspection-components",lang,w,on);
    if (keyboardRun) {
      await key("ArrowRight");
      await wait("refund selected",exists("[data-inspection-group=refund]"));
      await inspectRole("radio","Refund ledger");
    } else await choose("refund");
    await checkCard(first,"refund");
    const amount=await textOf(".inspection-amount");
    assert.match(amount,/EUR 175\.00/);
    assert.match(amount,/EUR 15\.00/);
    await reviewEvidence(first,"refund","PAY-421",keyboardRun,[lang,width]);
    assert.match(await textOf(row("PAY-421")),lang==="zh"?/不能据此认定损失/:/estimating any loss/);
    await verifyNote(first,"refund","PAY-421",keyboardRun,[lang,width]);
    assert.deepEqual(await read(),first,"Viewing evidence changed a round");
    for (const w of [390,width]) await measure("inspection-ledger",lang,w,on);
    await choose("permission");
    await verifyNote(first,"permission","returns-assistant");
    await choose("component");
    await verifyNote(first,"component","mcp-unknown");
    await reviewEvidence(first,"component","mcp-live");

    stage("Upgrade, rollback, and unchanged assignments · "+lang);
    const repaired=await changeRound("repair",2,"repair");
    await checkCard(repaired,"component");
    assert.equal(handoff(repaired,"component","mcp-live"),undefined);
    assert.equal(item(repaired,"component","mcp-live").version,"1.3.1");
    assert.match(await textOf(row("mcp-live")),lang==="zh"?/仍需独立回读/:/Verify the live change/);
    await reviewEvidence(repaired,"component","mcp-secondary");
    await measure("inspection-upgrade",lang,width,on);
    const followed=await changeRound("follow",3,"follow");
    await checkCard(followed,"component");
    const old=handoff(first,"component","mcp-live"), fresh=handoff(followed,"component","mcp-live");
    assert.notEqual(fresh.id,old.id);
    assert.equal(fresh.since_round,3);
    assert.equal(item(followed,"component","mcp-live").version,"1.3.0");
    assert(!(await textOf(on)).includes(old.id));
    for(const subject of ["mcp-secondary","mcp-unknown"]) {
      const series=[first,repaired,followed].map(v=>handoff(v,"component",subject));
      assert(series.every(h=>h.id===series[0].id && h.since_round===1 && h.assigned_at===series[0].assigned_at));
      assert.equal(new Set(series.map(h=>h.basis)).size,3);
      assert.equal(new Set([first,repaired,followed].map(v=>item(v,"component",subject).effective_revision)).size,3);
      await reviewEvidence(followed,"component",subject);
    }
    assert.equal(followed.events.filter(e=>e.kind==="inspection_refreshed").length,4);
    await verifyNote(followed,"component","mcp-live");
    await measure("inspection-rollback",lang,width,on);
    const manual=await changeRound("manual",4,"follow");
    assert.deepEqual(manual.inspection.handoffs,followed.inspection.handoffs);
    await leave();
    await serve(...args);
    await navigate("checks",lang);
    const restored=await read();
    assert.deepEqual(restored.inspection,manual.inspection);
    await checkCard(restored,"permission");

    stage("Scheduled refresh and stale actions · "+lang);
    await js("document.querySelector('.plan input').value='2'");
    await click(action("enable"));
    await wait("scheduler active",visible(action("pause")));
    const scheduled=await read();
    assert(scheduled.enabled && scheduled.inspection);
    const tick=async before=>until("fresh scheduled check",async()=>{
      const next=await read();
      return next.round>before.round && next.inspection?.round===next.round && next;
    },10000);
    await tick(scheduled);
    await click(prepare("returns-assistant"));
    await wait("stale note blocked",visible("[data-inspection-notice]:focus"));
    assert(!await js(exists(".inspection-note")));
    await measure("inspection-stale",lang,width,".page-head");
    await click(action("refresh"));
    await wait("current schedule",visible(on)+" && !"+exists("[data-inspection-notice]"));
    await tick(await read());
    await click(action("ingress_only"));
    await wait("stale selection blocked",visible("[data-inspection-notice]:focus"));
    assert(await js(exists(on)));
    await click(action("pause"));
    await wait("scheduler paused",visible(action("enable")));
    const paused=await read();
    assert(!paused.enabled && paused.inspection && paused.round>=6);
    assert.deepEqual(paused.inspection.handoffs,restored.inspection.handoffs);
    assert(paused.tasks.some(t=>t.trigger==="periodic"));

    stage("Return to ingress without revoking the grant · "+lang);
    await click(action("ingress_only"));
    await wait("ingress only",visible(off)+" && "+exists("[data-inspection-heading]:focus"));
    const back=await read();
    await checkOff(back,lang);
    assert.equal(back.grant,paused.grant);
    assert.equal(back.round,paused.round);
    assert.deepEqual(back.coverage,paused.coverage);
    assert.deepEqual(back.tasks,paused.tasks);
    await click(action("manual"));
    await wait("new ingress round",visible(off+round(back.round+1)));
    const original=await read();
    assert.equal(original.round,back.round+1);
    assert(!original.inspection);
    await leave();
    await serve(...args);
    await navigate("checks",lang);
    await checkOff(await read(),lang);
    if (keyboardRun) {
      stage("Change scope without losing an active schedule");
      await js("document.querySelector('.plan input').value='4'");
      await click(action("enable"));
      await wait("ingress scheduler active",visible(action("pause")));
      await click(action("include_checks"));
      await wait("included on active schedule",visible(on));
      const combined=await read();
      assert(combined.enabled && combined.inspection);
      await click(action("ingress_only"));
      await wait("schedule preserved",visible(off)+" && "+exists(action("pause")));
      const ingress=await read();
      assert(ingress.enabled && ingress.round===combined.round && !ingress.inspection);
      assert.equal(ingress.interval_seconds,combined.interval_seconds);
      await until("scheduled ingress alone",async()=>{
        const state=await read();
        return state.round>ingress.round && state.enabled && !state.inspection;
      },10000);
      await click(action("pause"));
      await wait("stop after ingress tick",visible(action("enable")));
      await checkOff(await read(),lang);
    }
    await leave();
    summary.push({lang,handoffs:[5,4,5],refreshes:4,scheduler:true,staleNote:"blocked",staleSwitch:"blocked",restarts:2});
  }

  stage("Read-only evidence and source withdrawal");
  const policy=join(runtime,"inspection-policy.json");
  const tokens=issueLocalTokens(policy);
  const args=["--access",policy,"--state",join(runtime,"inspection-protected")];
  await serve(...args);
  await viewport(1440);
  await navigate("checks","en",true);
  const protectedView=()=>js("fetchJSON('/api/checks')");
  await signIn(tokens,"viewer");
  await wait("read-only preview",visible(off));
  assert(!await js(exists(controls)));
  assert.equal((await protectedView()).inspection_plan.selection,undefined);
  await click("#logout");
  await signIn(tokens,"operator");
  await click(action("include_checks"));
  await wait("protected inspection",visible(on));
  const authorized=await protectedView();
  await checkRound(authorized,1,"discovery");
  await verifyNote(authorized,"permission","returns-assistant");
  for (const role of ["viewer","reviewer"]) {
    await click("#logout");
    await signIn(tokens,role);
    await wait("read-only plan",visible(on));
    const v=await protectedView();
    assert.equal(v.inspection_plan.selection,undefined);
    assert.deepEqual(v.inspection,authorized.inspection);
    assert(!await js(exists(controls)));
    assert.match(await textOf(on),/View only/);
    await choose("component");
    await checkCard(v,"component",false);
    await reviewEvidence(v,"component","mcp-unknown");
    await measure("inspection-"+role,"en",role==="viewer"?320:1440,on);
  }
  await click("#logout");
  await signIn(tokens,"admin");
  browser.expectRevoke=true;
  await click(action("revoke"));
  await wait("revoked inspection",visible(action("resume")));
  const revoked=await protectedView();
  assert(!revoked.authorized && !revoked.inspection && !revoked.inspection_plan);
  assert(!await js(exists("[data-inspection]")));
  await noOldData();
  await measure("inspection-revoked","en",320,".page-head");
  await click(action("resume"));
  await wait("renewed with ingress only",visible(off));
  const renewed=await protectedView();
  await checkOff(renewed,"en");
  assert.equal(renewed.grant,authorized.grant+1);
  await click(action("include_checks"));
  await wait("review under new grant",visible(on));
  const again=await protectedView();
  assert(again.inspection.handoffs.every(h=>!authorized.inspection.handoffs.some(old=>old.id===h.id)));
  await leave();
  await serve("--reports",samples);
  await navigate("checks","en");
  assert(!await js(exists("#checks-link,[data-inspection],"+controls)));
  await leave();
  await inspectionQueueJourney(ctx);
  report.cases.inspection={paths:summary,schedulePreserved:true,keyboard,notes,readOnly:["viewer","reviewer"],withdrawal:"cleared",renewal:"opt-in",reports:"unavailable"};
}
