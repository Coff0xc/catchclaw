import assert from "node:assert/strict";
import {join} from "node:path";

// Run in the isolated test document. No native clipboard access, even on
// success. The network tests still use the real, authorized local endpoint.
function installProbe() {
  const probe=window.__briefProbe={writes:[],checks:0,receipts:0};
  const clipboard={writeText:async value=>{
    if(probe.deny) throw Error("Simulated clipboard refusal");
    probe.writes.push(value);
  }};
  Object.defineProperty(navigator,"clipboard",{configurable:true,value:clipboard});
  const original=window.fetch.bind(window);
  window.fetch=async (path,init)=>{
    if(String(path).endsWith("/receipt")) probe.receipts++;
    if(new Headers(init?.headers).get("X-CatchClaw-Brief")!=="compare") return original(path,init);
    probe.checks++;
    if(probe.offline) throw Error("Simulated read failure");
    const response=await original(path,init);
    if(!probe.hold && !probe.change) return response;
    const read=response.json.bind(response);
    response.json=async()=>{
      const value=await read();
      if(probe.hold) {
        probe.hold=false;
        await new Promise(resolve=>{probe.release=resolve;});
      }
      if(probe.change) value[probe.change]+=" changed";
      return value;
    };
    return response;
  };
  return navigator.clipboard===clipboard;
}

const dialog="dialog.brief[open]";
const text=dialog+" textarea";
const copy=dialog+" [data-brief-copy]";
const toggle=dialog+" [data-brief-language]";
const refresh=dialog+" [data-brief-refresh]";
const done=dialog+" button:last-of-type";
const probe="window.__briefProbe";
const q=JSON.stringify;

export async function briefFreshness(h) {
  const {stage,serve,leave,navigate,wait,js,lookup,click,exists,textOf,measure,ready,report,withAdvisoryPeer}=h;
  stage("Two local tabs · recheck the handoff before copying");
  const value=()=>js("document.querySelector("+q(text)+").value");
  const writes=()=>js(probe+".writes");
  const status=name=>exists(dialog+" [data-brief-copy-status="+name+"]");
  const open=async id=>{
    await click("[data-handoff-summary='"+id+"']");
    await wait("original bilingual summary",status("ready"));
  };
  const close=async()=>{
    await click(done);
    await wait("summary closed","!"+exists("dialog.brief"));
  };
  const prepare=async()=>{
    await click("[data-stage=discovery]");
    await wait("upgrade available",exists("[data-stage=upgrade]"));
    await click("[data-stage=upgrade]");
    await wait("reviewed deployment",ready+" && "+exists("[data-stage=rollback]"));
    assert(await js("("+installProbe.toString()+")()"));
  };
  const hold=async()=>{
    await js(probe+".hold=true");
    await click(copy);
    await wait("checked response in flight","typeof "+probe+".release==='function'");
  };
  const release=async()=>{
    await js("new Promise(resolve=>{__briefProbe.release();delete __briefProbe.release;setTimeout(()=>resolve(true),0);})");
  };
  const keyboard=()=>js("(()=>{const t=document.querySelector("+q(text)+");t.focus();t.select();"+
    "return t.dispatchEvent(new Event('copy',{bubbles:true,cancelable:true}));})()");
  for(const [lang,width] of [["en",1366],["zh",320]]) {
    await serve();
    await navigate("advisories",lang);
    await prepare();
    const {id}=await lookup("mcp-live");
    await open(id);
    const old=await value();
    assert.match(old,lang==="en"?/Round 1 · Closure recommended/:/第 1 轮 · 建议关单/);
    await withAdvisoryPeer(async(peer,expect)=>{
      await expect("second tab at upgrade",exists("[data-stage=rollback]"));
      // An assignment to an unrelated deployment advances the journal.
      await peer(`(async()=>{
        const c=workspace.cases.find(c=>c.subject==='mcp-secondary');
        await submit('/api/cases/'+c.id+'/handoff',JSON.stringify({version:0,action:'assign',assignee:'peer-shift',
          reference:'separate-task',due_at:new Date(Date.now()+3600000).toISOString()}));
        return true;
      })()`);
      await click(copy);
      await wait("unchanged text copied",status("copied"));
      assert.deepEqual(await writes(),[old]);
      await peer("document.querySelector('[data-stage=rollback]').click()");
      await expect("second tab reopened exactly this case",ready+" && workspace.cases.some(c=>c.id==="+q(id)+" && c.decision==='reopened' && c.lifecycle.round===2)");
    });
    assert.equal(await value(),old);
    await click(copy);
    await wait("refuse old recommendation",status("stale"));
    assert.match(await textOf("[data-brief-warning=stale]"),lang==="en"?/Nothing was copied/:/未复制/);
    assert.equal(await value(),old);
    assert(await js(exists(copy+":disabled")));
    assert.equal(await keyboard(),false);
    await measure("brief-previous-round",lang,width,dialog);
    await click(toggle);
    assert.match(await textOf("[data-brief-warning=stale]"),lang==="en"?/未复制/:/Nothing was copied/);
    assert.match(await value(),lang==="en"?/建议关单/:/Closure recommended/);
    assert.deepEqual(await writes(),[old]);
    await click(refresh);
    await wait("explicit return to current case",ready+" && !"+exists(dialog)+" && location.hash==="+q("#case/"+id)+" && "+exists("[data-handoff-summary]"));
    await open(id);
    const fresh=await value();
    assert.match(fresh,lang==="en"?/Round 2 · Reopened/:/第 2 轮 · 已重开/);
    assert.equal(await keyboard(),false);
    await wait("checked keyboard copy",status("copied"));
    assert.deepEqual(await writes(),[old,fresh]);
    if(lang==="en") {
      await js(probe+".deny=true");
      await click(copy);
      await wait("verified manual selection",status("manual"));
      assert(await js("(()=>{const t=document.querySelector("+q(text)+");return t.selectionStart===0 && t.selectionEnd===t.value.length;})()"));
      assert.equal(await keyboard(),true);
      await js(probe+".deny=false");
      const reads=await js(probe+".checks");
      await hold();
      await click(copy);
      assert.equal(await js(probe+".checks"),reads+1);
      // Switch away and back. The earlier response cannot win, even after
      // another copy succeeded in the original language.
      await click(toggle);
      await click(toggle);
      await click(copy);
      await wait("new copy wins",status("copied"));
      await release();
      await hold();
      await close();
      await release();
      assert.deepEqual(await writes(),[old,fresh,fresh]);
      for(const field of ["zh","owner"]) {
        await open(id);
        await js(probe+".change="+q(field));
        await click(copy);
        await wait("refuse changed "+field,status("stale"));
        await js("delete "+probe+".change");
        await close();
      }
      await open(id);
      await js(probe+".offline=true");
      await click(copy);
      await wait("lost authorization or connectivity",status("unavailable"));
      assert.equal(await value(),"");
      assert(await js(exists(text+"[hidden]")));
      await click(toggle);
      assert.equal(await value(),"");
      assert.deepEqual(await writes(),[old,fresh,fresh]);
    }
    assert.equal(await js(probe+".receipts"),0);
    await leave();
  }

  const policy=join(h.runtime,"copy-policy.json"),tokens=h.issueLocalTokens(policy);
  await serve("--access",policy);
  await navigate("advisories","en",true);
  await h.signIn(tokens,"operator");
  await prepare();
  await open(await js("workspace.cases.find(c=>c.subject==='mcp-live').id"));
  await hold();
  await click("#logout");
  await wait("signed out while checking",exists(".login input")+" && !"+exists(dialog));
  await release();
  assert.deepEqual(await writes(),[]);
  assert.equal(await js(probe+".receipts"),0);
  await leave();
  report.cases.briefFreshness={tabs:2,rounds:[1,2],languages:["en","zh"],staleWrites:0,receiptWrites:0,
    manualFallback:true,unrelatedUpdate:true,closedAndSignedOut:true,lateResponseIgnored:true};
}
