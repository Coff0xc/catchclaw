"use strict";

// Store only a small receipt. Files, paths, raw errors and response text must
// not survive a request or be copied to a subsequent role.
const importReasons = new Map([
  ["format", ["Choose one or more .json report files.", "请选择扩展名为 .json 的报告文件。"]],
  ["json", ["Export a single UTF-8 JSON document with unique keys per file.", "每份文件应为单个 UTF-8 JSON 文档，字段名不能重复。"]],
  ["size", ["Check that the file is readable and no larger than 8 MiB.", "检查文件能否读取，每份不能超过 8 MiB。"]],
  ["capacity", ["Check the batch and workspace limits of 32 reports and 32 MiB in total.", "核对本批和工作区的容量上限，最多 32 份报告，合计 32 MiB。"]],
  ["report", ["Select a supported synthetic Go case report. Leave out the manifest and raw inputs.", "请选择受支持的 Go 合成案件报告，去掉清单和原始输入。"]],
  ["conflict", ["Check the evidence, report version and time against the existing history. Regenerate inconsistent reports.", "对照已有历史检查证据、版本和时间，重新生成不一致的报告。"]],
  ["scope", ["Check the tenant, region and environment against the authorized workspace.", "请核对报告的租户、区域、环境是否与授权工作区一致。"]],
  ["sample", ["Check whether the built-in sample covers this workspace.", "请确认内置样例是否覆盖该工作区。"]]
]);

function parseImportReceipt(status, r, inspect, count) {
  const number = (v, min = 0, max = 32) => Number.isSafeInteger(v) && v >= min && v <= max;
  const unknown = {state: "unknown"};
  if (status === 400 && r?.state === "rejected" && importReasons.has(r.reason) &&
      number(r.position ?? 0, 0, count || 32)) return {state:"rejected", reason:r.reason, position:r.position};
  if (status !== 200 || !number(r?.reports) || !number(r?.cases, 0, Number.MAX_SAFE_INTEGER)) return unknown;
  const {reports, cases} = r;
  if (inspect) {
    const {selected, distinct, present, revision} = r;
    if (r.state !== "inspected" || !number(selected, 1) || (count && selected !== count) ||
        !number(distinct, 1, selected) || !number(present, 0, Math.min(distinct, reports)) ||
        distinct - present + reports > 32 || !number(revision, 0, Number.MAX_SAFE_INTEGER)) return unknown;
    return {state:"inspected", selected, distinct, present, reports, cases, revision};
  }
  const {added, skipped} = r;
  if (r.state !== "published" || !reports || !number(added, 0, reports) || !number(skipped) ||
      !number(added + skipped, 1) || (count && added + skipped !== count)) return unknown;
  return {state:"published", added, skipped, reports, cases};
}

async function requestImport(files, inspect) {
  let body;
  if (files) {
    if (!files.length || files.length > 32 || files.reduce((sum, f) => sum + f.size, 0) > 32 * 1024 ** 2)
      return {state:"rejected",reason:"capacity"};
    body = new FormData();
    for (const [index,f] of files.entries()) {
      if (!/\.json$/i.test(f.name)) return {state:"rejected",reason:"format",position:index+1};
      if (f.size > 8 * 1024 ** 2) return {state:"rejected",reason:"size",position:index+1};
      body.append("reports", f);
    }
  }
  const path = (files ? "/api/reports" : "/api/sample") + (inspect ? "/inspect" : "");
  const response = await localRequest(path, {
    method:"POST", headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Import":"v1"}, body
  });
  return parseImportReceipt(response.status, await response.json(), inspect, files?.length);
}

async function addReports(files, inspect = false) {
  if (busy || !permitted("operate")) return;
  busy = true;
  const generation = accessGeneration;
  const from = location.hash;
  feedback = {state:"loading", inspect};
  render();
  let result;
  try {
    result = await requestImport(files, inspect);
  } catch {
    // A dropped reply can follow a commit. Never retry on the user's behalf.
    result = {state:"unknown"};
  } finally {
    if (generation === accessGeneration) {
      feedback = {...result, sample:!files, inspect};
      busy = false;
      render(location.hash === from ? "import" : "");
    }
  }
}

function compareControls() {
  const file = make("input");
  file.type = "file";
  file.accept = ".json,application/json";
  file.hidden = file.multiple = true;
  file.dataset.compareReports = "";
  file.addEventListener("change", () => { if (file.files.length) addReports([...file.files], true); });
  const compare = button(copy("Check files without importing","仅核对文件，不导入"), () => file.click());
  compare.dataset.action = "compare-reports";
  const sample = button(copy("Check built-in sample","核对内置样例"), () => addReports(undefined, true));
  sample.dataset.action = "compare-sample";
  const group = make("div", undefined, "actions");
  group.append(file, compare, sample);
  return group;
}

function importPanel(wrap) {
  const t = { ...strings[lang] };
  if (workspace.persistent) t.limits = copy("Synthetic reports only. Up to 32 files, 8 MiB each and 32 MiB total, saved in the local workspace.", "仅限合成报告。最多 32 份，每份 8 MiB，合计 32 MiB，保存到本机工作区。");
  if (workspace.protected) t.exampleInfo = copy("Load only the reports matching this workspace scope.", "只加载与当前工作区范围完全一致的样例报告。");
  const empty = workspace.reports === 0;
  const file = make("input");
  file.type = "file";
  file.accept = ".json,application/json";
  file.hidden = file.multiple = true;
  file.dataset.importReports = "";
  file.addEventListener("change", () => { if (file.files.length) addReports([...file.files]); });
  const load = button(t.sample, () => addReports(), empty);
  load.dataset.action = "load-reports";
  const upload = button(t.import, () => file.click(), !empty);
  wrap.append(file);
  if (empty) {
    const choices = make("div", undefined, "choices");
    for (const [title, description, action] of [[t.example, t.exampleInfo, load], [t.own, t.inputHelp, upload]]) {
      const card = panel(title);
      card.classList.add("choice");
      card.append(make("p", description, "muted"), action);
      choices.append(card);
    }
    wrap.append(choices, make("small", t.limits));
  } else {
    const bar = make("div", undefined, "panel panel-inner panel-title");
    const actions = make("div", undefined, "actions");
    actions.append(load, upload);
    const details = make("details");
    details.append(make("summary", `${workspace.reports} ${t.reports}`), make("small", t.inputHelp + " " + t.limits));
    bar.append(details, actions);
    wrap.append(bar);
  }
  if (!feedback || feedback.guided || feedback.state === "published") {
    const more = make("details",undefined,"import-compare");
    more.append(make("summary",copy("Check for existing reports","核对已导入的报告")),compareControls());
    wrap.append(more);
  }
  importReceipt(wrap);
}

function importReceipt(wrap) {
  const r = feedback;
  if (!r || r.guided || !permitted("operate")) return;
  const t = strings[lang];
  const last = workspace.overview?.last || workspace.latest_import;
  const changed = r.state === "inspected" && ((last?.revision || 0) !== r.revision ||
    workspace.reports !== r.reports || workspace.cases.length !== r.cases);
  const alert = ["unknown","rejected","exercise_unknown"].includes(r.state) || changed ||
    (r.state === "inspected" && r.present < r.distinct);
  const box = make("div", undefined, (alert ? "notice" : "receipt") + " import-result");
  box.setAttribute("role", alert ? "alert" : "status");
  box.dataset.outcome = "import";
  box.dataset.importState = r.state;
  if (r.state === "loading") {
    box.textContent = t.adding;
  } else if (r.state === "published") {
    box.append(make("strong", r.added ? copy("Import confirmed","导入已确认") : copy("Already imported","报告已存在")),
      make("span",r.added+" "+t.added+" · "+r.skipped+" "+(r.skipped === 1 ? copy("duplicate skipped",t.skipped) : t.skipped)+" · "+r.cases+copy(" cases"," 个案件")));
    if (last) box.append(make("small",copy("Latest publication · ","最近写入 · ")+shortUTC(last.at)));
    const example = workspace.cases.find(c => c.subject === "support-mcp" && c.kind === "ingress");
    if (r.sample && example) box.append(link(t.openExample, "#case/"+example.id));
  } else {
    if (r.state === "rejected") {
      const file = r.position ? copy("File "+r.position+" · ","第 "+r.position+" 份文件 · ") : "";
      box.append(make("strong",r.inspect ? copy("Could not check this selection","未能核对此批材料") :
        copy("Batch rejected. None of these files were imported.","本批已拒绝，没有导入其中任何文件。")),
        make("span",file+copy(...importReasons.get(r.reason))));
    } else if (r.state === "inspected") {
      box.append(make("strong", changed ? copy("Reports changed. Check again.","报告已变化，请重新核对。") :
        r.present === r.distinct ? copy("All selected reports are present","所选报告均已存在") :
        copy("Some selected reports are missing","部分所选报告尚未导入")));
      if (!changed) box.append(make("span",copy(
        r.selected+" selected · "+r.distinct+" distinct · "+r.present+" present · "+(r.distinct-r.present)+" missing",
        "已选 "+r.selected+" 份 · 去重后 "+r.distinct+" 份 · 已有 "+r.present+" 份 · 缺少 "+(r.distinct-r.present)+" 份")));
      box.append(make("span",copy("This check did not import anything. It cannot identify which upload saved a report.",
        "本次核对没有写入报告，无法证明是哪次导入保存了这些内容。")));
    } else if (r.state === "exercise_unknown") {
      box.append(make("strong",copy("Exercise unconfirmed. Check the workspace before trying again.",
        "演练结果未确认，请先核对工作区再决定是否重试。")));
    } else {
      box.append(make("strong", r.inspect ? copy("Check unavailable. No import was requested.","暂时无法核对，本次未发起导入。") :
        copy("Import unconfirmed. It may already have been saved.","未收到导入确认，报告可能已保存。")),
        make("span",copy("Select the same files or sample to check before retrying. Other operators may also publish reports.",
          "重试前请核对同一批文件或样例，其他操作员也可能刚导入了报告。")));
    }
    box.append(make("small", [workspace.reports+" "+(workspace.reports === 1 ? copy("report",t.reports) : t.reports), workspace.cases.length+copy(" cases"," 个案件"),
      last ? copy("Last publication · ","最近写入 · ")+shortUTC(last.at) : copy("No publication recorded","暂无写入记录")].join(" · ")),
      compareControls());
  }
  wrap.append(box);
}
