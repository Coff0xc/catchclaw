"use strict";

const navPaths = {
  shift: "M4 5h9a4 4 0 0 1 0 8H8a3 3 0 0 0 0 6h12M15 15l5 4-5 4M4 3v4",
  home: "M3 4h7v9H3zM14 4h7v5h-7zM3 17h7v3H3zM14 13h7v7h-7z",
  triage:"M3 4h12M3 9h9M3 14h5M16 11a4 4 0 1 0 0 8 4 4 0 1 0 0-8M19 18l3 3",
  checks: "M5 4h14v17H5zM9 2h6v4H9zM8 13l3 3 5-6",
  cases: "M5 5h14v14H5zM9 9h6M9 13h4M9 16h2",
  exceptions: "M5 3h14v3c0 3-3 5-5 6 2 1 5 3 5 6v3H5v-3c0-3 3-5 5-6-2-1-5-3-5-6zM9 7h6M8 18h8",
  reviews: "M20 10V5l-5-2H4v8q0 7 8 10 8-3 8-10M8 11l3 3 5-6",
  advisories: "M3 9v6h4l11 4V5L7 9zM7 15l2 5h3l-2-4M21 10v4",
  assets:"M3 7l9-4 9 4v10l-9 4-9-4zM3 7l9 5 9-5M12 12v9",
  controls:"M3 6h8m4 0h6M3 12h3m4 0h11M3 18h10m4 0h4M11 4h4v4h-4zM6 10h4v4H6zM13 16h4v4h-4z",
  relations:"M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4",
  sources:"M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0v12c0 4 16 4 16 0V6M4 12c0 4 16 4 16 0",
  delegation:"M3 8h16l-4-4m4 4-4 4M21 16H5l4-4m-4 4 4 4",
  feedsync:"M3 6h17l-4-4M21 18H4l4 4M6 10v4m6-4v4m6-4v4",
  portable:"M3 12h4l3-8 4 16 3-8h4",
  sharing:"M13 5h6v6M19 5 9 15M10 5H4v15h15v-6",
  crm:"M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 15v2",
  receiver:"M4 5h16v13H4zM8 2v6m8-6v6M8 13l3 3 5-6M9 21h6",
  knowledge:"M3 4h6l3 2 3-2h6v15h-6l-3 2-3-2H3zM12 6v15M6 8h3M15 8h3M6 12h3M15 12h3",
  governance:"M16 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 10l2 2 4-5",
  provenance:"M12 2l8 4v5c0 5-3 9-8 11-5-2-8-6-8-11V6zM8 11l3 3 5-6",
  priority:"M4 19h16M6 15h12M6 9h8M6 4h4M19 4v7m-3-4 3-3 3 3",
  handoff:"M4 5h16M4 12h16M4 19h16M8 3v18m8-18v18",
  rehearsal:"M3 12a9 9 0 1 0 2-6.2M3 3v6h6m1 0v6m4-6v6",
  changeimpact:"M3 6h12l-3-3m3 3-3 3M3 18h12l-3-3m3 3-3 3M20 4v16",
  toolchange:"M4 6h15m-5-4 5 4-5 4M20 18H5l5-4m-5 4 5 4",
  calibration:"M3 4v16h18M7 16V9m5 7V4m5 12v-5",
  regression:"M5 20V4h14v16H5M8 8h8M8 12l2 2 5-4M8 17h6",
  ticket:"M3 5h18v5a2 2 0 0 0 0 4v5H3v-5a2 2 0 0 0 0-4zM15 5v3m0 3v2m0 3v3",
  usage:"M4 20V9l5 3 5-7 6 4v11zM4 16h16",
  impact:"M5 20V10m7 10V4m7 16v-6M3 20h18",
  audit:"M4 11a8 8 0 1 1 2 7M4 5v6h5M12 7v5l3 2",
  reload:"M4 11a8 8 0 1 1 2 7M4 5v6h5",
  search:"M10.5 3.5a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM16 16l5 5",
  moon:"M20 15.5A8.5 8.5 0 0 1 8.5 4 8.5 8.5 0 1 0 20 15.5Z",
  sun:"M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z",
  rail:"M4 4h16v16H4zM9 4v16M13.5 9l-2.5 3 2.5 3",
  alert:"M12 3l9 17H3zM12 9v5m0 3h.01",
  info:"M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 11v6m0-10h.01",
  preview:"M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6zM12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z",
  close:"M6 6l12 12M18 6 6 18",
  menu:"M4 6h16M4 12h16M4 18h16",
  arrow:"M4 12h15m-6-6 6 6-6 6",
  seen:"M5 12l5 5 9-10"
};

function glyph(id) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox","0 0 24 24");
  svg.setAttribute("aria-hidden","true");
  svg.setAttribute("class","glyph");
  const line = document.createElementNS(ns, "path");
  line.setAttribute("d",navPaths[id] || navPaths.cases);
  svg.append(line);
  return svg;
}

// Keep search local to permitted navigation entries. Never add report
// evidence, imported labels or hidden administrative links to this index.
const routeHints={
  shift:"guided shift steps changes deploy 逐步 值班 演练",
  home:"overview start sample guided workspace 样例 演练 工作概览 开始",
  triage:"all work items inbox assigned missing owner evidence 待办 缺证 认领",
  checks:"checks dispatch perimeter changes schedule 入口 派发 检查 网关",
  cases:"cases risk list search import refund 案件 风险 导入 退款",
  reviews:"reviews repair recovery recurrence 修复 复核 复发",
  ticket:"ticket status external workflow deployment done service desk 工单 对账 部署 交接",
  exceptions:"acceptance expiration review 风险例外 到期",
  advisories:"supply chain advisories plugins mcp dependencies 供应链 公告 插件 依赖",
  assets:"catalog inventory endpoint deployments mcp 资产 清单 入口 部署",
  sources:"coverage missing evidence 来源 证据 覆盖",
  controls:"controls rules findings 配置 控制 规则",
  relations:"graph relationships impact 关系 关联",
  delegation:"agent task approval grant revoke handoff 委托 授权 审批 撤权",
  feedsync:"feed windows gateway observer source data pages cursor evidence delivery coverage 来源 同步 缺页 窗口 网关 外部观测 游标 覆盖 断点",
  portable:"spdx cyclonedx sbom otlp trace opentelemetry 清单 追踪 观测",
  sharing:"external sharing guest tenant 外部共享 访客 租户",
  crm:"crm permissions access approval revoke 权限 审批 撤权",
  impact:"deployment business outcomes transfers 部署 影响 业务结果 传输",
  changeimpact:"change impact model version approval policy thresholds index missing tasks increment full 变更 影响 模型 策略 增量 复核 全量 关键 漏判",
  toolchange:"mcp tools schema change versions coverage plan 工具 变更 参数 描述 补证",
  receiver:"execution type tool limit refusal 工具 执行 额度 拒绝",
  knowledge:"retrieval memory model document rag knowledge acl 知识库 记忆 文档 检索 撤权",
  governance:"human review owner approval sign 责任人 变更 复核 签名",
  provenance:"model provenance datasets build vex sbom 模型 来源 构建 数据集",
  priority:"priority impact order sensitive missing compensation P1 P2 P3 P4 优先级 关键 加急 敏感 补偿 处置顺序",
  handoff:"compare pilot owner receipt handoff hours efficiency time MCP 交接 试点 误归 对照 人工 耗时",
  rehearsal:"recovery drill outage 恢复 演练 断流",
  calibration:"comparison calibration scorer false allow multilingual drift workflow 评测对比 评分器 校准 误放行 样本",
  regression:"evaluation languages tests regression 多语言 回归 评测",
  usage:"cost budget token models expense invoice 费用 结算 预算 账单",
  audit:"audit trail log receipt export 操作日志 审计 回执 交付"
};

function navGroups() {
  const t=strings[lang];
  const operations=[];
  if (workspace.interactive) operations.push(["home",copy("Overview","工作概览")],["triage",triageTitle()]);
  if (workspace.checks) operations.push(["checks",copy("Checks","检查任务")],["shift",shiftName()]);
  operations.push(["cases",t.cases],["reviews",t.reviews]);
  if (!workspace.interactive) return [["",operations]];
  operations.push(["advisories",copy("Advisories","供应链公告")],["exceptions",copy("Exceptions","风险例外")]);
  if (permitted("original")) operations.push(["ticket",copy("Ticket reconciliation","工单对账")]);
  const areas=new Map([
    ["inventory",[copy("Assets & sources","资产与来源"),Object.entries(catalogLabels())]],
    ["data",[copy("Data access","数据访问"),[]]],
    ["operations",[copy("Agent actions","Agent 业务行为"),[]]],
    ["assurance",[copy("Testing & governance","验证与治理"),[]]]
  ]);
  for (const script of document.querySelectorAll("script[data-module]")) {
    const {module,section,retention}=script.dataset;
    if (module==="catalog" || section==="case") continue;
    const view=reportViews.get(module);
    if (view && areas.has(section)) areas.get(section)[1].push([module,view.title(),retention]);
  }
  const groups=[[copy("Workspace","处置工作区"),operations],...areas.values()];
  if (permitted("audit")) groups.push([copy("Administration","管理"),[["audit",copy("Activity log","操作日志")]]]);
  return groups;
}

// The desktop rail is a display preference for this tab. Its contents and
// keyboard order remain available through the command palette while hidden.
let railCollapsed=false;
const desktopRail=matchMedia("(min-width: 811px)");
function updateRail(live=Boolean(workspace?.interactive)) {
  const control=byId("rail-control");
  const collapsed=live && desktopRail.matches && railCollapsed;
  const label=collapsed?copy("Show navigation","展开导航"):copy("Hide navigation","收起导航");
  control.hidden=!live;
  control.title=label;
  control.setAttribute("aria-label",label);
  control.setAttribute("aria-expanded",String(!collapsed));
  control.replaceChildren(glyph("rail"));
  byId("nav").inert=collapsed;
  document.documentElement.toggleAttribute("data-rail-collapsed",collapsed);
  control.onclick=()=>{railCollapsed=!railCollapsed;updateRail();};
}
desktopRail.addEventListener("change",()=>updateRail());

function navigation(route) {
  closePageSearch(false);
  closeCasePreview(false);
  const live=workspace.interactive;
  const selected=({case:"cases",review:"reviews",asset:"assets",exception:"exceptions"})[route] || route || (live ? "home" : "cases");
  const nav=byId("nav");
  nav.setAttribute("aria-label",strings[lang].workbench);
  const links=make("div",undefined,"nav-panel");
  links.id="nav-panel";
  const toggle=make("button",undefined,"nav-toggle");
  toggle.type="button";
  toggle.id="nav-toggle";
  toggle.setAttribute("aria-expanded","false");
  toggle.setAttribute("aria-controls",links.id);
  toggle.append(glyph("menu"),copy("Menu","导航"));
  toggle.onclick=()=>toggle.setAttribute("aria-expanded",String(toggle.getAttribute("aria-expanded")!=="true"));
  const groups=[];
  let selectedLabel="";
  for (const [title,items] of navGroups()) {
    const group=make(live ? "details" : "div",undefined,"nav-section");
    const matched=items.some(([id])=>id===selected);
    group.open=groups.length===0 || matched || items.length===1;
    if (live) group.append(make("summary",title,"nav-group"));
    const entries=[];
    for (const [id,label,retention] of items) {
      const item=link("","#"+id);
      item.id=id+"-link";
      item.append(glyph(id),make("span",label));
      if (workspace.persistent && retention==="temporary") {
        const tag=make("small",copy("Temp","临时"),"nav-temp");
        tag.title=copy("Clears on restart","重启后需要重新载入");
        item.append(tag);
      }
      if (id===selected) {
        item.setAttribute("aria-current","page");
        toggle.append(make("span",label));
        selectedLabel=label;
      }
      item.addEventListener("click",()=>toggle.setAttribute("aria-expanded","false"));
      group.append(item);
      entries.push({item,terms:[title,label,id,routeHints[id]||""].join(" ").toLowerCase()});
    }
    groups.push({group,entries});
  }
  if (live) links.append(navSearch(groups,toggle));
  links.append(...groups.map(v=>v.group));
  if (workspace.scope) links.append(make("small",[workspace.scope.tenant_id,workspace.scope.region,workspace.scope.environment].join(" / "),"scope-note"));
  nav.replaceChildren(toggle,links);
  const breadcrumb=byId("workspace-route");
  breadcrumb.textContent=selectedLabel;
  breadcrumb.hidden=!selectedLabel;
  updateRail(live);
  const command=byId("nav-command");
  command.hidden=!live;
  command.replaceChildren(glyph("search"),make("span",copy("Find a page","查找页面")),make("kbd","Ctrl/⌘ K"));
  command.setAttribute("aria-label",copy("Find a page","查找页面"));
  command.onclick=openPageSearch;
  if (live && matchedBelow(links)) {
    const current=links.querySelector("[aria-current]");
    links.scrollTop=Math.max(0,current.offsetTop-links.clientHeight*.65);
  }
}

function closePageSearch(restoreFocus = true) {
  const dialog = byId("page-search-dialog");
  if (!dialog) return;
  dialog.close();
  dialog.remove();
  const trigger = byId("nav-command");
  if (restoreFocus && !trigger.hidden) trigger.focus();
}

function openPageSearch() {
  if (!workspace?.interactive || busy || document.querySelector("dialog[open]")) return;
  const entries = navGroups().flatMap(([group, items]) => items.map(([id,label]) => ({
    group, id, label, terms: [group,id,label,routeHints[id]||""].join(" ").toLowerCase()
  })));
  const dialog = make("dialog", undefined, "page-search-dialog");
  dialog.id = "page-search-dialog";
  dialog.setAttribute("aria-labelledby", "page-search-heading");
  const header = make("div", undefined, "page-search-head");
  const title = make("h2", copy("Find a page", "查找页面"));
  title.id = "page-search-heading";
  const dismiss = make("button", "", "page-search-close");
  dismiss.type = "button";
  dismiss.setAttribute("aria-label", copy("Close search", "关闭搜索"));
  dismiss.append(glyph("close"));
  dismiss.onclick = () => closePageSearch();
  header.append(title, dismiss);
  const label = make("label", undefined, "page-search-field");
  const input = make("input");
  input.type = "search";
  input.autocomplete = "off";
  input.maxLength = 80;
  input.placeholder = copy("Search permitted pages", "搜索获准页面");
  input.setAttribute("aria-label", input.placeholder);
  label.append(glyph("search"),input);
  const status = make("p", "", "page-search-status");
  status.setAttribute("role", "status");
  const results = make("div", undefined, "page-search-results");
  function refresh() {
    const words = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const matches = entries.filter(entry => words.every(word => entry.terms.includes(word)));
    results.replaceChildren();
    for (const entry of matches) {
      const item = link("", "#" + entry.id, "page-search-result");
      const text = make("div");
      text.append(make("strong", entry.label), make("small", entry.group));
      item.append(glyph(entry.id), text, glyph("arrow"));
      item.addEventListener("click", () => closePageSearch(false));
      results.append(item);
    }
    status.textContent = matches.length ? matches.length + copy(" matching pages", " 个匹配页面") : copy("No matching pages", "没有匹配的页面");
  }
  input.oninput = refresh;
  input.onkeydown = event => {
    if (event.isComposing) return;
    const first = results.querySelector("a");
    if (!first) return;
    if (event.key === "ArrowDown") { event.preventDefault(); first.focus(); }
    else if (event.key === "Enter") { event.preventDefault(); first.click(); }
  };
  results.onkeydown = event => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const current = document.activeElement;
    const neighbor = event.key === "ArrowDown" ? current.nextElementSibling : current.previousElementSibling;
    (neighbor || input).focus();
  };
  dialog.addEventListener("cancel", event => { event.preventDefault(); closePageSearch(); });
  dialog.append(header, label, status, results);
  document.body.append(dialog);
  refresh();
  dialog.showModal();
  input.focus();
}

function matchedBelow(links) {
  const current=links.querySelector("[aria-current]");
  return links.clientHeight && current && current.getBoundingClientRect().bottom>links.getBoundingClientRect().bottom;
}

function navSearch(groups,toggle) {
  const box=make("div",undefined,"nav-search");
  const field=make("input");
  field.id="nav-search";
  field.type="search";
  field.autocomplete="off";
  field.maxLength=80;
  field.placeholder=copy("Find a page","搜索页面");
  field.setAttribute("aria-label",field.placeholder);
  field.setAttribute("aria-keyshortcuts","/");
  const note=make("small");
  note.setAttribute("role","status");
  const key=make("kbd","/");
  key.setAttribute("aria-hidden","true");
  const row=make("label");
  row.append(field,key);
  box.append(row,note);
  let before,first;
  function refresh() {
    const words=field.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    first=undefined;
    let count=0;
    if (words.length && !before) before=groups.map(g=>g.group.open);
    groups.forEach(({group,entries},idx)=>{
      let shown=false;
      for (const {item,terms} of entries) {
        item.hidden=!words.every(w=>terms.includes(w));
        if (!item.hidden) {
          shown=true;
          first ||= item;
          count++;
        }
      }
      group.hidden=!shown;
      if (before) group.open=words.length ? shown : before[idx];
    });
    if (!words.length) before=undefined;
    key.hidden=!!field.value;
    note.hidden=!words.length;
    note.textContent=count ? count+copy(" matches"," 个匹配页面") : copy("No matching pages","没有匹配的页面");
  }
  field.oninput=refresh;
  field.onkeydown=e=>{
    if (e.isComposing) return;
    if (e.key==="Escape") {
      e.preventDefault();
      if (field.value) {
        field.value="";
        refresh();
      } else {
        toggle.setAttribute("aria-expanded","false");
        if (toggle.getClientRects().length) toggle.focus();
        else main.focus({preventScroll:true});
      }
    } else if ((e.key==="Enter" || e.key==="ArrowDown") && first) {
      e.preventDefault();
      if (e.key==="Enter") first.click();
      else first.focus();
    }
  };
  refresh();
  return box;
}

document.addEventListener("keydown",e=>{
  if (!e.defaultPrevented && !e.isComposing && (e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase()==="k" && workspace?.interactive && !busy) {
    e.preventDefault();
    openPageSearch();
    return;
  }
  if (e.defaultPrevented || e.isComposing || e.key!=="/" || e.ctrlKey || e.metaKey || e.altKey ||
    e.target.isContentEditable || e.target.closest?.("input,textarea,select,[contenteditable]")) return;
  const field=byId("nav-search");
  if (!field) return;
  e.preventDefault();
  if (railCollapsed && desktopRail.matches) { railCollapsed=false; updateRail(); }
  byId("nav-toggle").setAttribute("aria-expanded","true");
  field.focus();
  field.select();
});
