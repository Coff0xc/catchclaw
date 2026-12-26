"use strict";

// Common controls for offline analyzers. Render only text nodes from imports.
function statCards(pairs) {
  const row = make("div", undefined, "stats");
  for (const [title, value] of pairs) {
    const card = make("div", undefined, "stat");
    card.append(make("strong", value), make("span", title));
    row.append(card);
  }
  return row;
}

function richCell(title, note) {
  const box = make("div");
  box.append(title ?? "—");
  if (note) box.append(note instanceof Node ? note : make("small", note));
  return box;
}

function evidenceList(refs) {
  if (!refs?.length) return make("small", strings[lang].noEvidence);
  const details = make("details", undefined, "refs");
  details.append(make("summary", copy("Evidence", "证据") + " · " + refs.length));
  for (const id of refs) details.append(make("code", id));
  return details;
}

function resultTable(headers, rows, cells) {
  const parent = make("div", undefined, "data-grid");
  const pageSize = 50;
  let offset = 0;
  function refresh() {
    const grid = table(headers, "data-table");
    for (const item of rows.slice(offset, offset + pageSize)) {
      const row = grid.body.insertRow();
      cells(item).forEach((value, i) => {
        const td = row.insertCell();
        td.dataset.label = headers[i];
        td.append(value ?? "—");
      });
    }
    parent.replaceChildren(rows.length ? grid.wrap : make("p", copy("No matching records.", "没有匹配的记录。"), "empty"));
    if (rows.length > pageSize) {
      const nav = make("div", undefined, "actions pager");
      const prev = button(copy("Previous", "上一页"), () => { offset -= pageSize; refresh(); });
      const next = button(copy("Next", "下一页"), () => { offset += pageSize; refresh(); });
      prev.disabled = !offset;
      next.disabled = offset + pageSize >= rows.length;
      nav.append(prev, make("span", (offset + 1) + "–" + Math.min(rows.length, offset + pageSize) + " / " + rows.length), next);
      parent.append(nav);
    }
  }
  refresh();
  return parent;
}

function analysisHeader(data, title, intro, example, scenarios = [], alternate) {
  const {wrap} = page(title, intro);
  const report = data.report;
  const box = make("section", undefined, "panel panel-inner");
  const bar = make("div", undefined, "panel-title");
  const source = make("div");
  if (report) {
    source.append(make("strong", [report.tenant_id, report.region, report.environment].join(" / ")),
      make("small", strings[lang].at + " · " + time(report.at) + "  ·  " + strings[lang].known + " · " + time(report.known_at)));
  } else {
    source.append(make("h2", copy("Explore the sample", "体验合成样例")), make("p", example, "muted"));
  }
  bar.append(source);
  const note = make("p", "", "results");
  note.hidden = true;
  note.setAttribute("role", "status");
  if (permitted("operate") && !data.scenario) {
    const path = "/api/analysis/" + data.module;
    const choices = make("div", undefined, "actions");
    const file = make("input");
    file.type = "file";
    file.accept = ".json,application/json";
    file.hidden = true;
    const load = button(strings[lang].sample, () => run(), !report);
    load.dataset.action = "load-analysis";
    const upload = button(copy("Import JSON", "导入 JSON"), () => file.click(), Boolean(report));
    const extra = alternate && button(alternate.label, () => run(undefined, "alternate"));
    if (extra) extra.dataset.action = "load-alternate";
    async function run(input, source = "sample") {
      note.hidden = false;
      note.textContent = copy("Validating source evidence…", "正在核对来源证据…");
      upload.disabled = load.disabled = true;
      if (extra) extra.disabled = true;
      try {
        if (input?.size > 8 * 1024 ** 2) throw new Error(strings[lang].checkFiles);
        const response = await localRequest(path + (input ? "/upload" : "/"+source), {
          method: "POST", headers: {"X-CatchClaw-Session":"synthetic", "X-CatchClaw-Revision": data.revision,
            "X-CatchClaw-Dependency": data.dependency_revision || ""}, body: input
        });
        if (!response.ok) throw new Error((await response.text()).trim());
        if (note.isConnected) await render("analysis");
      } catch (error) {
        note.textContent = strings[lang].invalid + " " + error.message;
        note.className = "notice";
        note.setAttribute("role","alert");
        focusOutcome(note);
      } finally { file.value = ""; upload.disabled = load.disabled = false; if (extra) extra.disabled = false; }
    }
    file.onchange = () => { if (file.files.length) run(file.files[0]); };
    if (!data.template_unavailable) {
      choices.append(load);
      if (extra) choices.append(extra);
    }
    choices.append(file, upload);
    if (!data.template_unavailable) choices.append(link(copy("Input template", "输入模板"), path + "/sample", "action"));
    else source.append(make("small", copy("The example belongs to a different workspace. Import a scoped synthetic document.",
      "内置演练属于其他工作区，请导入符合当前范围的合成材料。")));
    if (extra && !data.template_unavailable) choices.append(link(alternate.download, path+"/alternate", "action"));
    bar.append(choices);
  } else if (!report) source.append(make("p", copy("An operator can load this analysis.", "请由处置人员导入核对材料。")));
  box.append(bar, note);
  note.dataset.outcome = "analysis";
  if (data.pair && reportViews.has(data.pair.module)) {
    const pair=make("div",undefined,"actions analysis-exercises");
    pair.append(make("strong",copy("Matching source evidence","已核对同一份来源材料")),
      link(reportViews.get(data.pair.module).title(),"#"+data.pair.module+"/pair/"+data.pair.revision,"action"));
    box.append(pair);
  }
  if (permitted("operate") && scenarios.length && !data.template_unavailable) {
    const tests = make("div",undefined,"actions analysis-exercises");
    const pick = selectFilter(copy("Compare a scenario", "对照场景"),scenarios);
    if (data.scenario) pick.field.value = data.scenario;
    const compare = button(copy("Run comparison","运行对照"),()=>{
      const next = "#" + data.module + "/compare/" + pick.field.value;
      if (location.hash === next) render();
      else location.hash = next;
    });
    compare.dataset.action = "compare";
    tests.append(pick.wrap,compare);
    if (data.scenario) {
      tests.append(link(copy("Return to current result", "返回当前结果"),"#"+data.module,"action"),
        make("small", copy("This exercise is isolated. The active workspace has not changed.",
          "独立演练，不会改写工作区当前结果。")));
    }
    box.append(tests);
  }
  if (report && permitted("operate") && !data.scenario) {
    box.append(make("small", data.transient ?
      copy("Session results only. The original export is discarded.", "只在本次会话保留核对结果，原始导出不会保存。") :
      copy("A new input replaces this view for the same scope. Export your own source separately.", "新输入会替换此范围内的当前视图。请另行保留原始材料。"), "fine-print"));
  }
  wrap.append(box);
  return wrap;
}

function bilingual(text) {
  return text?.[lang] || text?.en || text?.zh || "—";
}

function translated(dict, code) {
  return Object.hasOwn(dict, code) ? dict[code] : code?.replaceAll("_", " ") || "—";
}

function signalBadge(value) {
  const labels = {
    ...strings[lang].status, stale: copy("Stale", "已过期"), not_observed: copy("Not observed", "未观测"),
    incomplete: copy("Incomplete", "不完整"), unauthorized: copy("Unauthorized", "未授权"), conflict: copy("Conflict", "冲突"),
    called: copy("Called", "已有调用"), potential: copy("Configured", "配置关系"),
    transferred: copy("Transferred", "已确认传输"), business_effect: copy("Business effect", "已确认业务结果")
  };
  const tone = riskStates.has(value) ? "risk" : goodStates.has(value) || value === "reported" ? "ok" :
    pendingStates.has(value) || ["stale","incomplete","unauthorized","conflict","not_observed"].includes(value) ? "pending" : "";
  return make("span", translated(labels, value), "badge " + tone);
}

// Module definitions come exclusively from the embedded application.
const reportViews = new Map();

function filterResults(rows, headers, cells, {options, group, search, hint}) {
  const area = make("section", undefined, "panel");
  const filters = make("div", undefined, "filters");
  const label = make("label", copy("Search records", "查找记录"), "filter search");
  const input = make("input");
  input.type = "search";
  input.placeholder = hint;
  label.append(input);
  const choose = selectFilter(copy("Show", "显示"), [["", copy("All", "全部")], ...options]);
  const count = make("small");
  count.setAttribute("role", "status");
  const body = make("div");
  function refresh() {
    const needle = input.value.trim().toLowerCase();
    const selected = rows.filter(row =>
      (!choose.field.value || group(row, choose.field.value)) &&
      (!needle || search(row).join(" ").toLowerCase().includes(needle)));
    count.textContent = selected.length + " / " + rows.length;
    body.replaceChildren(resultTable(headers, selected, cells));
  }
  input.oninput = choose.field.onchange = refresh;
  filters.append(label, choose.wrap, count);
  area.append(filters, body);
  refresh();
  return area;
}
