import assert from "node:assert/strict";
import {readFile,writeFile} from "node:fs/promises";
import {join} from "node:path";
import {briefFreshness} from "./workbench-brief-freshness.mjs";

export async function handoffJourney(h) {
  await briefFreshness(h);
  await relatedAction(h);
  await advisoryCounts(h);
  await currentRound(h);
}

async function relatedAction({runtime,stage,issueLocalTokens,serve,leave,navigate,signIn,js,click,wait,exists,
                              measure,textOf,ready,report}) {
  stage("Changed action for an acknowledged sibling deployment");
  const policy=join(runtime,"action-policy.json");
  const tokens=issueLocalTokens(policy);
  const args=["--access",policy,"--state",join(runtime,"action-update")];
  const login=async(lang,where)=>{
    await serve(...args);
    await navigate(where,lang,true);
    await signIn(tokens,"operator");
  };
  const active=async()=>js("fetchJSON('/api/home').then(v=>v.overview)");
  const receipt="dialog[open] [data-brief-receipt=confirmed]";
  const confirm="dialog[open] [data-confirm-receipt]";
  const changed=".inbox-item[data-action-update=true]";
  const dismiss=async()=>{
    await js("document.querySelector('dialog.brief').close()");
    await wait("per-recipient receipt",ready+" && "+exists(".delivery-detail[data-state=received]:focus"));
  };
  const receive=async lang=>{
    await click("[data-handoff-summary]");
    await wait("version awaiting confirmation",exists(confirm));
    await click(confirm);
    await wait("receipt date and revision",exists(receipt+" code"));
    assert.match(await textOf(receipt),lang==="en"?/Evidence receipt confirmed/:/已确认收到本轮依据/);
    const revision=await js("document.querySelector('dialog.brief code').title");
    await dismiss();
    await click("[data-handoff-summary]");
    await wait("reopened confirmed brief",exists(receipt));
    assert(!await js(exists(confirm)));
    assert.equal(await js("document.querySelector('dialog.brief code').title"),revision);
    await measure("confirmed-action",lang,lang==="en"?1280:320,"dialog.brief");
    const when=await textOf(receipt);
    await click("dialog [data-brief-language]");
    assert.match(await textOf(receipt),lang==="zh"?/Evidence receipt confirmed/:/已确认收到本轮依据/);
    assert.equal((await textOf(receipt)).split(" · ")[1],when.split(" · ")[1]);
    assert.equal(await js("document.querySelector('dialog.brief code').title"),revision);
    assert(!await js(exists(confirm)));
    await measure("confirmed-translation",lang,lang==="zh"?1280:320,"dialog.brief");
    await click("dialog [data-brief-language]");
    assert.equal(await textOf(receipt),when);
    await dismiss();
    return revision;
  };
  await login("en","advisories");
  await click("[data-stage=discovery]");
  await wait("deployment list",exists("[data-stage=upgrade]"));
  const id=await js("workspace.cases.find(c=>c.subject==='mcp-secondary').id");
  const source=JSON.parse(await readFile(policy,"utf8"));
  const at=offset=>new Date(Date.now()+offset).toISOString().replace(/\.\d+Z$/,"Z");
  await writeFile(policy,JSON.stringify({...source,responsibilities:[{case_id:id,owner:"owner-mcp-secondary",
    assignee:"local-operator",approval_ref:"review-board-19",not_before:at(-3600000),expires_at:at(3600000)}]}));
  const entry=".inbox-item[data-case='"+id+"']";
  const mark=entry+" [data-action=mark-read]";
  await click("#home-link");
  await wait("initial unread action",exists(mark));
  await click(mark);
  await wait("first action read","!"+exists(mark));
  await click("#cases-link");
  await wait("loaded risk list",exists("a[href='#case/"+id+"']"));
  await click("a[href='#case/"+id+"']");
  await wait("case assignment",exists(".handoff-controls input[placeholder]"));
  await js("document.querySelector('.handoff-controls input[placeholder]').value='ACTION-42';void 0");
  await click(".handoff-controls button");
  await wait("authorized assignment",exists(".delivery-detail[data-state=assigned]"));
  const first=await receive("en");
  const row=o=>o.delivery.rows.find(r=>r.id===id);
  const notice=o=>o.notices.find(n=>n.id===id);
  const before=await active();
  assert.equal(before.delivery.received,1);
  assert.equal(notice(before).unread,false);
  await click("#advisories-link");
  await wait("independent live update",exists("[data-stage=upgrade]"));
  await click("[data-stage=upgrade]");
  await wait("sibling needs current runtime",exists("[data-stage=rollback]"));
  await click("#home-link");
  await wait("assigned action changed",exists(changed+" [data-action=mark-read]"));
  const held=await active();
  assert.equal(held.delivery.received,0);
  assert.equal(notice(held).reason,"action_changed");
  assert.equal(notice(held).unread,true);
  assert.equal(row(held).state,"stale");
  assert.equal(row(held).published_at,notice(held).at);
  assert.notEqual(row(held).published_at,row(before).published_at);
  for (const name of ["observed_at","known_at","assigned_at"]) assert.equal(row(held)[name],row(before)[name]);
  await measure("renew-action","en",1280,changed);
  await leave();
  await login("zh","home");
  await wait("restored notice",exists(changed));
  assert.match(await textOf(changed),/处置要求已更新/);
  await measure("renew-action","zh",320,changed);
  await click(changed+" a");
  await wait("review changed deployment",exists(".delivery-detail[data-state=stale]"));
  const second=await receive("zh");
  assert.notEqual(first,second);
  const after=await active();
  assert.equal(after.delivery.received,1);
  assert.equal(row(after).published_at,notice(held).at);
  assert.equal(row(held).previous_receipt_at,row(before).received_at);
  assert(!row(after).previous_receipt_at);
  assert.notEqual(row(after).received_at,row(before).received_at);
  // JS Date stores milliseconds, while Go truncates after subtracting.
  const elapsed=Date.parse(row(after).received_at)-Date.parse(row(after).published_at);
  assert(Math.abs(row(after).elapsed_ms-elapsed)<=1);
  await click("#advisories-link");
  await wait("same advisory",exists("[data-stage=rollback]"));
  await click("[data-stage=rollback]");
  await wait("single rollback",ready+" && !"+exists("[data-stage=rollback]"));
  const end=await active();
  assert.deepEqual(row(end),row(after));
  assert.equal(notice(end).revision,notice(after).revision);
  assert.equal(await js("workspace.cases.filter(c=>c.decision==='reopened').length"),1);
  await leave();
  report.cases.renewedAction={receipts:[1,0,1],siblingObservationUnchanged:true,reopened:1,restarts:1};
}

async function advisoryCounts({stage,serve,leave,navigate,api,js,click,wait,exists,textOf,measure,ready,report}) {
  stage("Monitor fixed versions and locate unmatched supply cases");
  const unlinked=".advisory-unmatched[open] [data-case] a.case-link";
  const monitoring=".advisory-counts [data-disposition=monitoring]";
  const row=".advisory-work .deployment[data-action=monitor]";
  for(const full of [false,true]) {
    await serve();
    if (full) {
      await navigate("home","zh");
      await click("[data-action=load-reports]");
      await wait("all original cases",ready+" && workspace.cases.length===14");
    } else {
      await navigate("advisories","en");
      await click("[data-stage=discovery]");
      await wait("partial deployment reports",exists("[data-stage=upgrade]"));
    }
    const data=await api("/api/advisories");
    const linked=data.groups.flatMap(g=>g.deployments.map(d=>d.case_id));
    assert.deepEqual([data.supply_total,linked.length,new Set(linked).size,data.unmatched.length],[8,7,7,1]);
    assert.equal(data.unmatched[0].subject,"plugin-other");
    assert(!linked.includes(data.unmatched[0].case_id));
    for(const g of data.groups) {
      assert.equal(g.total,g.affected+g.pending+g.ready+g.monitoring);
      assert(g.reopened<=g.affected);
    }
    const g=data.groups.find(g=>g.advisory_id==="DEMO-PLUGIN-01");
    const totals=[g.total,g.affected,g.pending,g.ready,g.monitoring];
    assert.deepEqual(totals,full?[3,0,1,1,1]:[3,1,1,0,1]);
    for(const [lang,width] of [["en",1366],["zh",320]]) {
      await navigate("advisories/"+g.id,lang);
      await wait("visible observation count",exists(monitoring)+" && "+exists(row));
      assert.match(await textOf(monitoring),lang==="zh"?/持续观察/:/Monitoring/);
      assert.equal(await textOf(monitoring+" strong"),"1");
      assert.deepEqual(await js("Array.from(document.querySelectorAll('.advisory-counts strong'),n=>Number(n.innerText))"),totals);
      assert.match(await textOf(row),/plugin-clean/);
      assert.equal(await textOf(unlinked),"plugin-other");
      assert.equal(await js("document.querySelector("+JSON.stringify(unlinked)+").hash"),"#case/"+data.unmatched[0].case_id);
      await measure(full?"advisory-reconciled":"advisory-counts",lang,width,".advisory-counts");
      await measure(full?"unmatched-reconciled":"advisory-unmatched",lang,width,".advisory-unmatched");
    }
    await click(unlinked);
    await wait("specific unmatched case",ready+" && location.hash==='#case/"+data.unmatched[0].case_id+"'");
    assert.match(await textOf("main"),/plugin-other/);
    await leave();
  }
  report.cases.advisoryTotals={total:8,linked:7,unmatched:1,monitoredPlugin:1};
}

async function currentRound({runtime,stage,serve,leave,navigate,js,click,wait,exists,textOf,measure,ready,lookup,api,report}) {
  stage("Reassign reopened cases without inheriting the previous round");
  const field=".handoff-controls [data-handoff=assignee]";
  const history="details[data-handoff=history]";
  const current="[data-handoff=current]";
  const evidence=".delivery-progress[data-delivery-population=uncertain]";
  const assign=async(name,ref)=>{
    await js("document.querySelector("+JSON.stringify(field)+").value="+JSON.stringify(name)+";"+
      "document.querySelector('.handoff-controls input[placeholder]').value="+JSON.stringify(ref)+";void 0");
    await click(".handoff-controls button");
  };
  const filter=async name=>{
    await js("(()=>{const q=document.querySelector('.filter.search input[type=search]');q.value="+JSON.stringify(name)+
      ";q.dispatchEvent(new Event('input'));})()");
  };
  for (const [lang,subject] of [["en","support-mcp"],["zh","mcp-live"]]) {
    const gateway=subject==="support-mcp";
    const args=["--state",join(runtime,"round-"+lang)];
    await serve(...args);
    await navigate(gateway?"checks":"advisories",lang);
    await click(gateway?"[data-check=change]":"[data-stage=discovery]");
    await wait("first observation",exists(gateway?"[data-check=repair]":"[data-stage=upgrade]"));
    const id=(await lookup(subject)).id;
    const link=".cases-table a[href='#case/"+id+"']";
    const first=async()=> (await api("/api/cases")).assignments[id];
    await navigate("case/"+id,lang);
    await wait("initial assignment",exists(field));
    await assign("previous-team","OPS-41");
    await wait("assignment stored",exists(current));
    assert.match(await textOf(current),/previous-team/);
    const earlier=await first();
    if (gateway) {
      await navigate("checks",lang);
      await click("[data-check=repair]");
      await wait("independent repair",exists("[data-check=follow]"));
      for (const [locale,width] of [["en",1366],["zh",320]]) {
        await navigate("home",locale);
        await wait("evidence-only handoff",exists(evidence));
        const label=await textOf(evidence);
        assert.match(label,locale==="en"?/No risks eligible for receipt/:/当前无可签收风险/);
        assert.match(label,locale==="en"?/Uncertain cases · 1/:/待核案件 · 1/);
        assert.doesNotMatch(label,/0\s*\/\s*0/);
        assert(!await js(exists(evidence+" .delivery-time, "+evidence+" .delivery-list")));
        await measure("no-eligible-handoff",locale,width,evidence);
        if (locale==="en") { await leave(); await serve(...args); }
      }
      await navigate("checks",lang);
      await click("[data-check=follow]");
      await wait("gateway recurrence",ready+" && !"+exists("[data-check=follow]"));
    } else {
      // Advance the same workspace independently of this tab. The old
      // version is still valid but its observed round is now stale.
      await js("submit('/api/advisories/sample/upgrade').then(()=>submit('/api/advisories/sample/rollback')).then(()=>true)");
      await assign("wrong-team","OPS-99");
      await wait("reject stale tab","document.querySelector('.handoff .results')?.innerText.includes('已重开')");
      await measure("rejected-handoff",lang,320,".handoff");
    }
    assert.deepEqual(await first(),earlier);
    const reopened=await lookup(subject);
    assert.equal(reopened.id,id);
    assert.equal(reopened.decision,"reopened");
    assert.equal(reopened.lifecycle.round,earlier.round+1);
    await navigate("cases",lang);
    await wait("reopened case listed",exists(link));
    await filter("previous-team");
    assert(!await js(exists(link)),"Prior assignee matched an unassigned round for "+subject);
    await filter(subject);
    await click(link);
    await wait("unassigned current round",exists(".handoff[data-assignment=unassigned] [data-handoff=pending]"));
    assert(!await js(exists(current)));
    assert.equal(await js("document.querySelector("+JSON.stringify(field)+").value"),"");
    assert.match(await textOf("[data-handoff=pending]"),lang==="zh"?/本轮待分派/:/Assign this round/);
    await click(history+" summary");
    assert.match(await textOf(history),/previous-team.*OPS-41/);
    assert.match(await textOf(history+" [data-handoff=previous-due]"),lang==="zh"?/上轮到期/:/Previous round due/);
    await measure("reopened-handoff",lang,lang==="zh"?320:1366,".handoff");
    await assign("next-team","OPS-42");
    await wait("new assignee",exists(current));
    assert.match(await textOf(current),/next-team/);
    const next=await first();
    assert.equal(next.version,earlier.version+1);
    assert.equal(next.round,reopened.lifecycle.round);
    await leave();
    await serve(...args);
    await navigate("cases",lang);
    await filter("next-team");
    await click(link);
    await wait("recovered assignment",exists(current));
    await click(history+" summary");
    assert.match(await textOf(current),/next-team/);
    assert.match(await textOf(history),/previous-team.*OPS-41/);
    assert.doesNotMatch(await textOf(history),/wrong-team|OPS-99/);
    assert.deepEqual(await first(),next);
    await measure("reassigned-handoff",lang,lang==="zh"?1366:320,".handoff");
    await leave();
  }
  report.cases.reopenedHandoffs={subjects:["support-mcp","mcp-live"],staleRejected:1,restarts:3,uncertain:1};
}
