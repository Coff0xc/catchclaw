// This journey sends keyboard events only. Page code observes the result,
// changes the layout for stress tests, or simulates a failed receiver.
import assert from "node:assert/strict";

export async function keyboardJourney(ctx) {
  const {browser,js,wait,serve,leave,navigate,exists,viewport,measure,lookup,api,stage,report}=ctx;
  const q=JSON.stringify;
  const routeReady="document.querySelector('main[aria-busy=false]') && ";
  const active=s=>"document.activeElement?.matches("+q(s)+")";
  const results=[];
  let sequence;
  const codes={Tab:9,Enter:13,Escape:27,ArrowDown:40,ArrowUp:38,Home:36,"/":191," ":32};
  async function press(key,reverse=false) {
    const isLetter=/^[a-z]$/.test(key);
    const code=isLetter?"Key"+key.toUpperCase():key==="/"?"Slash":key===" "?"Space":key;
    const text=key==="Enter"?"\r":key.length===1?key:"";
    const value={key,code,windowsVirtualKeyCode:isLetter?key.toUpperCase().charCodeAt(0):codes[key],modifiers:reverse?8:0};
    await browser.call("Input.dispatchKeyEvent",{type:text?"keyDown":"rawKeyDown",...value,text,unmodifiedText:text});
    await browser.call("Input.dispatchKeyEvent",{type:"keyUp",...value});
    sequence.keystrokes++;
  }

  // Inspect only the browser accessibility tree. The expected text is never
  // taken from a DOM attribute on the element under test.
  async function focused(selector,role,expected) {
    await wait("focus on "+selector,routeReady+active(selector));
    const {nodes}=await browser.call("Accessibility.getFullAXTree");
    const target=nodes.find(node=>!node.ignored && node.role?.value===role &&
      node.properties?.some(f=>f.name==="focused" && f.value.value===true));
    const name=target?.name?.value;
    assert(name && (!expected || name.includes(expected)),"Missing "+role+" with name "+(expected||selector)+" in the focused accessibility node");
    const visible=await js(`(()=>{
      const a=document.activeElement,r=a.getBoundingClientRect();
      const x=(Math.max(r.left,0)+Math.min(r.right,innerWidth))/2;
      const y=(Math.max(r.top,0)+Math.min(r.bottom,innerHeight))/2;
      return !!r.width && !!r.height && a.contains(document.elementFromPoint(x,y)) &&
        !a.closest("[hidden],[inert],[aria-hidden=true]") && getComputedStyle(a).visibility==="visible";
    })()`);
    assert(visible,"Hidden or covered keyboard target "+selector);
    sequence.stops.push({role,name});
  }

  async function tabTo(selector,reverse=false) {
    for(let i=0;i<45;i++) {
      if(await js(active(selector))) return;
      await press("Tab",reverse);
      const reachable=await js(`(()=>{
        const el=document.activeElement;
        return el!==document.body && !el.disabled && !!el.getClientRects().length &&
          !el.closest("[inert],[aria-hidden=true],[hidden]");
      })()`);
      assert(reachable,"Keyboard left the visible controls before "+selector);
    }
    assert.fail("Unable to reach "+selector+" within 45 tab stops");
  }

  async function changePage() {
    await press("/");
    await focused("#nav-search","searchbox");
    for (const key of "tools schema") await press(key);
    await press("ArrowDown");
    await focused('[href="#toolchange"]',"link");
    await press("Enter");
    await wait("tool inputs",routeReady+exists('button[data-action="load-analysis"]'));
    await tabTo('button[data-action="load-analysis"]');
    await focused('button[data-action="load-analysis"]',"button");
    await press("Enter");
    await wait("real change counts",routeReady+exists('[data-toolchange="1/4/0/1/18"]'));
    await focused('[data-outcome="analysis"]',"status");
    await tabTo('.case-link[href^="#toolchange/task."]');
    await focused('.case-link[href^="#toolchange/task."]',"link");
    await press("Enter");
    await wait("task review",routeReady+exists('main a[href="#toolchange"]'));
    await focused("main","main");
    await press("Tab");
    await focused('main a[href="#toolchange"]',"link");
    await press("Enter");
    await wait("back to tool changes",routeReady+exists('[data-toolchange="1/4/0/1/18"]'));
    await focused("main","main");
    await tabTo(".analysis-exercises select");
    await focused(".analysis-exercises select","combobox");
    await press("Home");
    for(let i=0;i<7;i++) await press("ArrowDown");
    assert.equal(await js("document.activeElement.value"),"missing-edge");
    await press("Tab");
    await focused('[data-action="compare"]',"button");
    await press("Enter");
    await wait("wider review",routeReady+exists('[data-toolchange="1/4/3/1/18"]'));
    await focused("main","main");
    await tabTo('.analysis-exercises a[href="#toolchange"]');
    await press("Enter");
    await wait("unchanged active report",routeReady+exists('[data-toolchange="1/4/0/1/18"]'));
  }
  async function inspectLayout(lang) {
    // Emulated pinch zoom and a narrow CSS viewport are separate checks.
    const follow='button[data-source="follow"]';
    await measure("review-keyboard-reflow",lang,683);
    await browser.call("Emulation.setPageScaleFactor",{pageScaleFactor:2});
    assert(await js("visualViewport.scale>=1.99"),"Unable to test visual zoom");
    await tabTo(follow,true);
    await focused(follow,"button");
    const onScreen=await js(`new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>{
      const r=document.activeElement.getBoundingClientRect(), v=visualViewport;
      resolve(r.bottom>v.offsetTop && r.top<v.offsetTop+v.height &&
        r.right>v.offsetLeft && r.left<v.offsetLeft+v.width);
    })))`);
    assert(onScreen,"Follow-up is outside the zoomed viewport");
    await browser.call("Emulation.setPageScaleFactor",{pageScaleFactor:1});
    await js("document.documentElement.dir='rtl';void 0");
    await tabTo('button[data-source="repair"]',true);
    await focused('button[data-source="repair"]',"button");
    await measure("review-keyboard-rtl",lang,320);
    await press("Tab");
    await focused(follow,"button");
    await js("document.documentElement.dir='ltr';void 0");
  }

  await browser.call("Accessibility.enable");
  try {
    for (const lang of ["en","zh"]) {
      stage("Keyboard case, verification and tool review in "+lang);
      const zh=lang==="zh";
      sequence={lang,keystrokes:0,stops:[]};
      const width=zh?390:1366;
      await serve();
      await viewport(width);
      await navigate("home",lang);
      await browser.call("Emulation.setEmulatedVisionDeficiency",{type:"achromatopsia"});
      await press("Tab");
      await focused("#skip","link");
      await press("Enter");
      await focused("main","main");
      const load='[data-action="load-reports"]';
      await tabTo(load);
      await focused(load,"button",zh?"加载合成样例":"Load sample");

      // Inject only a transient transport error. All successful responses
      // and both verification decisions come from the actual local binary.
      await js(`(()=>{
        const original=window.fetch;
        window.fetch=function(...args){
          if(new URL(args[0],location.href).pathname==="/api/sample"){
            window.fetch=original;
            return Promise.reject(new TypeError("Synthetic interruption"));
          }
          return original.apply(this,args);
        };
      })()`);
      await press("Enter");
      await focused('[data-outcome="import"][role="alert"]',"alert");
      assert.equal((await api("/api/cases")).cases.length,0);
      await tabTo(load,true);
      await focused(load,"button");
      await press("Enter");
      await focused('[data-outcome="import"].receipt',"status","14");
      assert.equal((await api("/api/cases")).cases.length,14);
      const c=await lookup("support-mcp");
      await press("Tab");
      await focused('[data-outcome="import"] a',"link","support-mcp");
      await press("Enter");
      await wait("the current risk",routeReady+exists(".lifecycle")+" && location.hash==="+q("#case/"+c.id));
      await focused("main","main","support-mcp");
      const reopened=zh?"案件已重开":"Reopened";
      assert.equal(await js("document.querySelector('.page-title .badge').innerText"),reopened);
      for (const [i,source] of ["repair","follow"].entries()) {
        const control='button[data-source="'+source+'"]';
        await tabTo(control,i>0);
        await focused(control,"button");
        await press("Enter");
        await wait("verification number "+(i+1),routeReady+"document.querySelector('[data-outcome=verify]')?.innerText.includes('#"+(i+1)+"')");
        await focused('[data-outcome="verify"]',"status",i===0?(zh?"建议关单":"Closure recommended"):reopened);
        assert.equal(await js("document.querySelector('.page-title .badge').innerText"),reopened);
      }
      const checked=await api("/api/cases/"+c.id);
      assert.equal(checked.runs.length,2);
      assert.equal(checked.decision,"reopened");
      assert.deepEqual(checked.runs.map(r=>r.decision).sort(),["ready_to_close","reopened"]);
      await measure("review-keyboard",lang,width);
      await inspectLayout(lang);
      await viewport(width);
      await changePage();
      await measure("change-keyboard",lang,width);
      await browser.call("Emulation.setEmulatedVisionDeficiency",{type:"none"});
      results.push(sequence);
      await leave();
    }
    report.cases.keyboard=results;
  } finally {
    await browser.call("Accessibility.disable");
  }
}
