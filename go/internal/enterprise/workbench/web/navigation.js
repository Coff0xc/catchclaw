"use strict";

const navPaths = {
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
  portable:"M3 12h4l3-8 4 16 3-8h4",
  sharing:"M13 5h6v6M19 5 9 15M10 5H4v15h15v-6",
  crm:"M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 15v2",
  receiver:"M4 5h16v13H4zM8 2v6m8-6v6M8 13l3 3 5-6M9 21h6",
  knowledge:"M3 4h6l3 2 3-2h6v15h-6l-3 2-3-2H3zM12 6v15M6 8h3M15 8h3M6 12h3M15 12h3",
  governance:"M16 21v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0M16 10l2 2 4-5",
  provenance:"M12 2l8 4v5c0 5-3 9-8 11-5-2-8-6-8-11V6zM8 11l3 3 5-6",
  rehearsal:"M3 12a9 9 0 1 0 2-6.2M3 3v6h6m1 0v6m4-6v6",
  regression:"M5 20V4h14v16H5M8 8h8M8 12l2 2 5-4M8 17h6",
  usage:"M4 20V9l5 3 5-7 6 4v11zM4 16h16",
  impact:"M5 20V10m7 10V4m7 16v-6M3 20h18",
  audit:"M4 11a8 8 0 1 1 2 7M4 5v6h5M12 7v5l3 2",
  reload:"M4 11a8 8 0 1 1 2 7M4 5v6h5",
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

function navigation(route) {
  const t = strings[lang];
  const live = workspace.interactive;
  const operations = [];
  if (live) operations.push(["home",copy("Overview","工作概览")],["triage",triageTitle()]);
  if (workspace.checks) operations.push(["checks",copy("Checks","检查任务")]);
  operations.push(["cases",t.cases],["reviews",t.reviews]);
  if (live) operations.push(["advisories",copy("Advisories","供应链公告")]);
  if (live) operations.push(["exceptions",copy("Exceptions","风险例外")]);
  const groups = [[copy("Workspace","处置工作区"), operations]];
  if (live) {
    groups.push([copy("Inventory","资产与证据"),Object.entries(catalogLabels())]);
    groups.push([copy("Investigations","专项核对"),Array.from(reportViews, ([id,v]) => [id,v.title()])]);
    if (permitted("audit")) groups.push([copy("Administration","管理"),[["audit",copy("Activity log","操作日志")]]]);
  }
  const selected = ({case:"cases",review:"reviews",asset:"assets",exception:"exceptions"})[route] || route || (live ? "home" : "cases");
  const nav = byId("nav");
  nav.setAttribute("aria-label", t.workbench);
  const links = make("div",undefined,"nav-panel");
  links.id = "nav-panel";
  const toggle = make("button",undefined,"nav-toggle");
  toggle.type = "button";
  toggle.id = "nav-toggle";
  toggle.setAttribute("aria-expanded","false");
  toggle.setAttribute("aria-controls",links.id);
  toggle.append(glyph("menu"),copy("Menu","导航"));
  toggle.onclick = () => toggle.setAttribute("aria-expanded", String(toggle.getAttribute("aria-expanded") !== "true"));
  for (const [title,items] of groups) {
    if (live) links.append(make("div",title,"nav-group"));
    for (const [id,label] of items) {
      const item = link("", "#" + id);
      item.id = id + "-link";
      item.append(glyph(id),label);
      if (selected === id) {
        item.setAttribute("aria-current","page");
        toggle.append(make("span",label));
      }
      item.addEventListener("click", () => toggle.setAttribute("aria-expanded","false"));
      links.append(item);
    }
  }
  if (workspace.scope) {
    links.append(make("small", [workspace.scope.tenant_id,workspace.scope.region,workspace.scope.environment].join(" / "), "scope-note"));
  }
  nav.replaceChildren(toggle, links);
}
