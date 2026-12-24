"use strict";

const strings = {
  en: {
    session: "Local · Synthetic session", start: "Explore your first case", intro: "Load the sample or select synthetic JSON reports from the Go CLI.",
    sample: "Load sample", import: "Import Go reports", adding: "Validating reports…", reports: "reports", added: "added", skipped: "duplicates skipped",
    example: "Follow a repair through rollback", exampleInfo: "Start with 14 cases across public ingress, supplier risk and refunds. Open support-mcp to see why a repaired endpoint reopened.",
    own: "Bring your own reports", inputHelp: "Choose one or more JSON reports for activity, ingress, supply or their repair reviews. Select the reports themselves, without workspace.json.",
    limits: "Synthetic data only · Up to 32 reports per session, 8 MiB each, 32 MiB total. Stored in memory until the local process stops.",
    invalid: "Import failed. No changes were made.", retry: "Check your files and try again.", openExample: "Open support-mcp", checkFiles: "Check the file count, format and size.",
    workbench: "Risk workbench", environment: "Local synthetic data · Read only", skip: "Skip to content", cases: "Risk list", reviews: "Repair reviews",
    casesIntro: "Find affected deployments and tasks, see missing evidence, and review what happened after a change.",
    reviewsIntro: "Read the original finding, effective readback and business checks behind each recommendation.",
    total: "Cases", open: "Confirmed risk", pending: "Pending evidence", reopened: "Reopened", search: "Search cases", searchHint: "Task, endpoint, deployment or owner",
    kind: "Risk area", subject: "Case", result: "Decision", all: "All", review: "Review", owner: "Owner", scope: "Scope", at: "Effective time (UTC)", known: "Known at (UTC)",
    noResults: "No cases match these filters.", count: "cases shown", loading: "Loading reports…", error: "Unable to open the report", tryList: "Back to risk list",
    history: "Report history", details: "Case details", facts: "Observed facts", citations: "Evidence references", coverage: "Source coverage", raw: "Open original Go report",
    reviewHistory: "Review history", noReview: "This case has no repair review in the workspace.", conflict: "Reports at identical cutoffs disagree. Review the original evidence before deciding.",
    historical: "Viewing an earlier report. The status at the top reflects the latest evidence.", noEvidence: "This report contains no evidence references.",
    change: "Change", caseID: "Kernel case ID", applied: "Applied at (UTC)", baseline: "Before change", readback: "Effective readback", follow: "Follow-up", checks: "Business checks",
    source: "Source / role", observation: "Observation", run: "Source run", revision: "Revision", notRecorded: "Unrecorded", noChecks: "No business checks were reported.",
    close: "Closure recommended for this review", hold: "Closure not recommended for this review", tenant: "Tenant / region / environment / connector",
    behavior: "Agent activity", ingress: "Public ingress", supply: "Supply chain",
    roles: { inventory: "Inventory", runtime: "Runtime", vendor: "Vendor notice", business: "Business check", asset: "Asset register", gateway: "Gateway", external: "External observation" },
    status: { affected: "Affected", confirmed_risk: "Risk confirmed", violated: "Violation confirmed", reopened: "Reopened", ready_to_close: "Closure recommended", failed: "Verification failed", business_failed: "Business failed", needs_evidence: "Needs evidence", unknown: "Unknown", conflicting_reports: "Conflicting reports", unaffected: "Unaffected", expected: "As expected", satisfied: "Within policy", fixed: "Vendor-fixed version", passed: "Passed", reported: "Reported", complete: "Complete" },
    labels: { transactions: "Settled transactions", attempts: "Execution attempts", gross_minor: "Settled amount (minor units)", excess_minor: "Excess (minor units)", currency: "Currency", deployment: "Deployment", expected_visibility: "Expected visibility", effective_revision: "Effective revision", visibility: "Observed visibility", authentication: "Observed authentication", dependency: "Dependency slot", product: "Product", publisher: "Publisher", origin: "Distribution origin", effective_version: "Effective version", expected_revision: "Expected revision", expected_version: "Expected version", authorized: "Authorized request", unauthorized: "Unauthorized request" },
    values: { public: "Public", private: "Private", required: "Required", optional: "Optional", none: "None" },
    reasons: { unexpected_public_exposure: "A private endpoint was observed on the public internet.", public_authentication_weakened: "The public endpoint allowed optional or missing authentication.", deployed_version_unknown: "The running release was not resolved.", vendor_version_statement: "The notice explicitly lists the deployed release.", affected_dependency_recurred: "The deployment returned to an affected release.", confirmed_ingress_risk_recurred: "A later observation confirmed the ingress risk again.", fixed_version_and_business_verified: "The specified fixed release and business check were verified.", controls_and_business_checks_verified: "Control readback and business checks passed." }
  },
  zh: {
    session: "本机 · 合成数据会话", start: "从第一起风险开始", intro: "一键体验样例，或导入 Go 命令行生成的合成 JSON 报告。",
    sample: "加载合成样例", import: "导入 Go 报告", adding: "正在校验报告…", reports: "份报告", added: "份新增", skipped: "份重复已跳过",
    example: "看看修复后为什么又重开了", exampleInfo: "样例含 14 个案件，覆盖公网入口、供应链和退款。打开 support-mcp，查看入口修复和策略回退前后的证据。",
    own: "已有合成报告", inputHelp: "可多选行为、入口、供应链及相应的复核 JSON 报告。请直接选择报告文件，跳过清单 workspace.json。",
    limits: "仅限合成数据。每次会话最多 32 份报告，单份 8 MiB，合计 32 MiB。数据只保存在本机内存，服务退出后清空。",
    invalid: "导入失败，原工作区保持不变。", retry: "请核对文件后重试。", openExample: "查看 support-mcp", checkFiles: "请检查文件数量、格式和大小。",
    workbench: "风险工作台", environment: "本地合成数据 · 只读", skip: "跳到内容", cases: "风险列表", reviews: "修复复核",
    casesIntro: "查看受影响的部署和任务、缺少的证据，以及变更后的实际结果。",
    reviewsIntro: "查阅修复建议所依据的原始发现、实际生效回读和业务检查。",
    total: "案件", open: "已确认风险", pending: "待补证据", reopened: "已重开", search: "搜索案件", searchHint: "任务、入口、部署或责任人",
    kind: "风险领域", subject: "案件", result: "结论", all: "全部", review: "查看复核", owner: "责任人", scope: "范围", at: "生效时点（UTC）", known: "证据可用时点（UTC）",
    noResults: "没有符合筛选条件的案件。", count: "个案件", loading: "正在读取报告…", error: "无法打开报告", tryList: "返回风险列表",
    history: "报告历史", details: "案件详情", facts: "已观测事实", citations: "证据引用", coverage: "来源覆盖", raw: "打开 Go 原始报告",
    reviewHistory: "复核历史", noReview: "当前工作区还没有此案件的修复复核报告。", conflict: "同一时点的报告结论冲突。请核对原始证据后再处理。",
    historical: "当前查看的是历史报告。标题处的状态以最新证据为准。", noEvidence: "此报告没有证据引用。",
    change: "变更记录", caseID: "内核案件 ID", applied: "变更生效时点（UTC）", baseline: "修复前", readback: "修复后回读", follow: "后续观察", checks: "业务检查",
    source: "来源／角色", observation: "观测引用", run: "采集批次", revision: "修订", notRecorded: "未记录", noChecks: "尚无业务检查结果。",
    close: "本次复核建议关单", hold: "本次复核暂不建议关单", tenant: "租户／地区／环境／连接器",
    behavior: "Agent 行为", ingress: "公网入口", supply: "供应链",
    roles: { inventory: "依赖清单", runtime: "运行回读", vendor: "厂商公告", business: "业务检查", asset: "资产清单", gateway: "网关", external: "外部观测" },
    status: { affected: "受影响", confirmed_risk: "风险已确认", violated: "违规已确认", reopened: "案件已重开", ready_to_close: "建议关单", failed: "复核失败", business_failed: "业务失败", needs_evidence: "待补证据", unknown: "未知", conflicting_reports: "报告冲突", unaffected: "不受影响", expected: "符合预期", satisfied: "符合策略", fixed: "厂商确认的修复版本", passed: "通过", reported: "已报告", complete: "完整" },
    labels: { transactions: "已结算交易数", attempts: "执行尝试次数", gross_minor: "已结算金额（最小货币单位）", excess_minor: "超额（最小货币单位）", currency: "币种", deployment: "部署", expected_visibility: "预期可见范围", effective_revision: "生效修订", visibility: "观测可见范围", authentication: "观测鉴权", dependency: "依赖槽位", product: "产品", publisher: "发布方", origin: "分发来源", effective_version: "生效版本", expected_revision: "预期修订", expected_version: "预期版本", authorized: "获准请求", unauthorized: "未获准请求" },
    values: { public: "公网", private: "私有", required: "必须鉴权", optional: "鉴权可选", none: "无鉴权" },
    reasons: { unexpected_public_exposure: "预期为私有的入口可在公网访问。", public_authentication_weakened: "公网入口的鉴权变为可选或缺失。", deployed_version_unknown: "实际运行版本无法确认。", vendor_version_statement: "厂商公告明确列出了实际部署版本。", affected_dependency_recurred: "部署回退到了受影响版本。", confirmed_ingress_risk_recurred: "后续观测再次确认入口风险。", fixed_version_and_business_verified: "指定的修复版本与业务检查均通过复核。", controls_and_business_checks_verified: "控制回读与业务正反用例均通过。" }
  }
};

const riskStates = new Set(["affected", "confirmed_risk", "violated", "reopened", "failed", "business_failed"]);
const pendingStates = new Set(["needs_evidence", "unknown", "conflicting_reports"]);
const goodStates = new Set(["ready_to_close", "expected", "fixed", "unaffected", "satisfied", "passed"]);
const byId = id => document.getElementById(id);
const main = byId("content");
const params = new URLSearchParams(location.search);
let lang = (params.get("lang") || navigator.language).startsWith("zh") ? "zh" : "en";
let workspace;
let request = 0;
let feedback;
let busy = false;

function make(tag, content, className) {
  const e = document.createElement(tag);
  if (content !== undefined) e.textContent = content;
  if (className) e.className = className;
  return e;
}

function link(label, href, className) {
  const a = make("a", label, className);
  a.href = href;
  return a;
}

function status(value) {
  const tone = riskStates.has(value) ? "risk" : pendingStates.has(value) ? "pending" : goodStates.has(value) ? "ok" : "";
  return make("span", strings[lang].status[value] || value || strings[lang].notRecorded, `badge ${tone}`);
}

function reason(value) {
  return strings[lang].reasons[value] || value;
}

function time(value) {
  return value && !value.startsWith("0001-") ? value.replace("T", " ").replace(/Z$/, " UTC") : strings[lang].notRecorded;
}

function scope(value) {
  return [value.tenant_id, value.region, value.environment, value.connector].join(" / ");
}

async function fetchJSON(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function submit(path, body) {
  const response = await fetch(path, { method: "POST", headers: { "X-CatchClaw-Session": "synthetic" }, body });
  if (!response.ok) throw new Error((await response.text()).trim());
  return response.json();
}

function button(label, action, primary = false) {
  const b = make("button", label, primary ? "action primary" : "action");
  b.type = "button";
  b.disabled = busy;
  b.addEventListener("click", action);
  return b;
}

async function addReports(files) {
  if (busy) return;
  busy = true;
  feedback = { loading: true };
  render();
  try {
    let body;
    if (files) {
      if (files.length > 32 || files.some(f => f.size > 8 * 1024 ** 2 || !/\.json$/i.test(f.name)) ||
          files.reduce((sum, f) => sum + f.size, 0) > 32 * 1024 ** 2) throw new Error(strings[lang].checkFiles);
      body = new FormData();
      for (const f of files) body.append("reports", f);
    }
    feedback = { result: await submit(files ? "/api/reports" : "/api/sample", body), sample: !files };
  } catch (error) {
    feedback = { error: error.message };
  } finally {
    busy = false;
    render();
  }
}

function importPanel(wrap) {
  const t = strings[lang];
  const empty = workspace.reports === 0;
  const file = make("input");
  file.type = "file";
  file.accept = ".json,application/json";
  file.hidden = file.multiple = true;
  file.addEventListener("change", () => { if (file.files.length) addReports([...file.files]); });
  const load = button(t.sample, () => addReports(), empty);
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
  if (feedback) {
    const box = make("div", undefined, feedback.error ? "notice" : "receipt");
    box.setAttribute("role", feedback.error ? "alert" : "status");
    if (feedback.loading) box.textContent = t.adding;
    if (feedback.error) box.textContent = [t.invalid, feedback.error, t.retry].join(" ");
    if (feedback.result) {
      const r = feedback.result;
      box.append(`${r.added} ${t.added} · ${r.skipped} ${t.skipped} · ${r.cases} ${t.count}`);
      const example = workspace.cases.find(c => c.subject === "support-mcp" && c.kind === "ingress");
      if (feedback.sample && example) box.append(link(t.openExample, `#case/${example.id}`));
    }
    wrap.append(box);
  }
}

function page(title, description) {
  const wrap = make("div", undefined, "page");
  const head = make("div", undefined, "page-head");
  head.append(make("h1", title));
  if (description) head.append(make("p", description));
  wrap.append(head);
  return { wrap, head };
}

function table(headers, className) {
  const wrap = make("div", undefined, "table-wrap");
  const grid = make("table", undefined, className);
  const headings = grid.createTHead().insertRow();
  for (const title of headers) {
    const th = make("th", title);
    th.scope = "col";
    headings.append(th);
  }
  wrap.append(grid);
  return { wrap, body: grid.createTBody() };
}

function selectFilter(label, options) {
  const wrap = make("label", label, "filter");
  const field = make("select");
  for (const [value, name] of options) {
    const option = make("option", name);
    option.value = value;
    field.append(option);
  }
  wrap.append(field);
  return { wrap, field };
}

function matchState(c, value) {
  return !value || (value === "open" && riskStates.has(c.decision)) || (value === "pending" && pendingStates.has(c.decision)) || c.decision === value;
}

function priority(c) {
  if (c.decision === "reopened") return 0;
  if (riskStates.has(c.decision)) return 1;
  if (pendingStates.has(c.decision)) return 2;
  return 3;
}

function listPage(reviews) {
  const t = strings[lang];
  const start = workspace.interactive && !workspace.reports;
  const { wrap } = start ? page(t.start, t.intro) : page(reviews ? t.reviews : t.cases, reviews ? t.reviewsIntro : t.casesIntro);
  if (workspace.interactive && (!reviews || start)) importPanel(wrap);
  if (start) return wrap;
  const items = workspace.cases.filter(c => !reviews || c.reviewed).sort((a, b) => priority(a) - priority(b));
  const stats = make("div", undefined, "stats");
  for (const [label, count] of [
    [t.total, items.length], [t.open, items.filter(c => riskStates.has(c.decision)).length],
    [t.pending, items.filter(c => pendingStates.has(c.decision)).length], [t.reopened, items.filter(c => c.decision === "reopened").length]
  ]) {
    const card = make("div", undefined, "stat");
    card.append(make("strong", count), make("span", label));
    stats.append(card);
  }
  const panel = make("section", undefined, "panel");
  const filters = make("div", undefined, "filters");
  const searchLabel = make("label", t.search, "filter search");
  const search = make("input");
  search.type = "search";
  search.placeholder = t.searchHint;
  searchLabel.append(search);
  const kind = selectFilter(t.kind, [["", t.all], ["behavior", t.behavior], ["ingress", t.ingress], ["supply", t.supply]]);
  const state = selectFilter(t.result, [["", t.all], ["open", t.open], ["pending", t.pending], ["reopened", t.reopened], ["ready_to_close", t.status.ready_to_close]]);
  filters.append(searchLabel, kind.wrap, state.wrap);
  const results = make("p", "", "results");
  results.setAttribute("aria-live", "polite");
  const grid = table([t.subject, t.result, t.owner, t.scope, t.at], "cases-table");
  const empty = make("p", t.noResults, "empty");
  panel.append(filters, results, grid.wrap, empty);
  wrap.append(stats, panel);

  function renderRows() {
    const q = search.value.trim().toLocaleLowerCase();
    const visible = items.filter(c => (!kind.field.value || c.kind === kind.field.value) && matchState(c, state.field.value) &&
      [c.subject, c.context, c.owner, t[c.kind], scope(c.scope)].join(" ").toLocaleLowerCase().includes(q));
    grid.body.replaceChildren();
    for (const c of visible) {
      const row = grid.body.insertRow();
      const first = row.insertCell();
      first.append(link(c.subject, `${reviews ? "#review/" : "#case/"}${c.id}`, "case-link"), make("small", [t[c.kind], c.context].filter(Boolean).join(" · ")));
      row.insertCell().append(status(c.decision));
      row.insertCell().textContent = c.owner || t.notRecorded;
      row.insertCell().textContent = scope(c.scope);
      row.insertCell().textContent = time(c.at);
    }
    results.textContent = `${visible.length} ${t.count}`;
    grid.wrap.hidden = visible.length === 0;
    empty.hidden = visible.length !== 0;
  }

  search.addEventListener("input", renderRows);
  kind.field.addEventListener("change", renderRows);
  state.field.addEventListener("change", renderRows);
  renderRows();
  return wrap;
}

function panel(title) {
  const inner = make("section", undefined, "panel panel-inner");
  inner.append(make("h2", title));
  return inner;
}

function attributes(pairs) {
  const dl = make("dl", undefined, "description");
  for (const [label, value] of pairs) {
    const row = make("div");
    const dd = make("dd");
    dd.append(value);
    row.append(make("dt", label), dd);
    dl.append(row);
  }
  return dl;
}

function historyPanel(c, events, selected, reviewing) {
  const t = strings[lang];
  const p = panel(reviewing ? t.reviewHistory : t.history);
  const ul = make("ol", undefined, "history");
  for (const event of events) {
    const a = link("", `${reviewing ? "#review/" : "#case/"}${c.id}/${event.artifact}`);
    a.append(status(event.decision), make("small", time(event.at)));
    if (event === selected) a.setAttribute("aria-current", "true");
    const li = make("li");
    li.append(a);
    ul.append(li);
  }
  p.append(ul);
  return p;
}

function factsPanel(event) {
  const t = strings[lang];
  const p = panel(t.facts);
  const title = p.firstElementChild;
  const bar = make("div", undefined, "panel-title");
  bar.append(title, link(t.raw, `/api/reports/${event.artifact}`, "action"));
  p.append(bar, attributes([
    [t.result, status(event.decision)], [t.at, time(event.at)], [t.known, time(event.known_at)],
    ...event.facts.map(f => [t.labels[f.label] || f.label, t.values[f.value] || f.value])
  ]));
  if (event.reasons.length) {
    const list = make("ul", undefined, "reason-list");
    for (const value of event.reasons.filter(Boolean)) list.append(make("li", reason(value)));
    p.append(list);
  }
  return p;
}

function evidencePanel(event) {
  const t = strings[lang];
  const p = panel(t.citations);
  const refs = [...event.evidence, ...(event.review?.checks || []).flatMap(c => c.evidence ? [c.evidence] : [])];
  if (event.coverage.length) {
    p.append(attributes(event.coverage.map(c => [t.roles[c.role] || c.role, status(c.state)])));
  }
  if (!refs.length) {
    p.append(make("p", t.noEvidence, "muted"));
    return p;
  }
  const grid = table([t.source, t.observation, t.run]);
  grid.wrap.classList.add("evidence");
  for (const ref of refs) {
    const row = grid.body.insertRow();
    row.insertCell().textContent = t.roles[ref.role] || ref.role || "—";
    row.insertCell().append(make("code", ref.observation));
    const run = row.insertCell();
    run.append(make("code", ref.run));
    if (ref.revision) run.append(make("small", `${t.revision} ${ref.revision}`));
  }
  p.append(grid.wrap);
  return p;
}

function reviewPanel(event) {
  const t = strings[lang];
  const r = event.review;
  const p = panel(t.review);
  const notice = make("p", r.close_recommended ? t.close : t.hold, r.close_recommended ? "badge ok" : "notice");
  const fields = [[t.change, r.change_ref], [t.applied, time(r.applied_at)], [t.caseID, r.kernel_case_id],
    [t.baseline, status(r.baseline)], [t.readback, status(r.readback)]];
  if (r.follow_up) fields.push([t.follow, status(r.follow_up)]);
  p.append(notice, attributes(fields), make("h3", t.checks));
  if (!r.checks.length) {
    p.append(make("p", t.noChecks, "muted"));
  } else {
    p.append(attributes(r.checks.map(c => {
      const item = make("span");
      item.append(status(c.state));
      if (c.reason) item.append(make("small", ` ${reason(c.reason)}`));
      return [t.labels[c.label] || c.label, item];
    })));
  }
  return p;
}

function detailPage(c, reviewing, selectedId) {
  const t = strings[lang];
  const { wrap, head } = page(c.subject);
  head.prepend(link(reviewing ? t.reviews : t.cases, reviewing ? "#reviews" : "#cases", "breadcrumb"));
  const title = head.querySelector("h1");
  const heading = make("div", undefined, "page-title");
  heading.append(title, status(c.decision));
  head.append(heading, make("p", [t[c.kind], c.context, scope(c.scope)].filter(Boolean).join(" · ")));
  if (c.owner) head.append(make("p", `${t.owner} · ${c.owner}`));
  const actions = make("div", undefined, "actions");
  if (reviewing) actions.append(link(t.details, `#case/${c.id}`, "action"));
  else if (c.reviewed) actions.append(link(t.review, `#review/${c.id}`, "action primary"));
  head.append(actions);

  const events = reviewing ? c.events.filter(e => e.review) : c.events;
  const event = selectedId ? events.find(e => e.artifact === selectedId) : events[0];
  if (!event) {
    wrap.append(make("p", reviewing && !events.length ? t.noReview : t.error, "notice"));
    return wrap;
  }
  if (c.decision === "conflicting_reports") wrap.append(make("p", t.conflict, "notice"));
  if (event !== c.events[0]) wrap.append(make("p", t.historical, "notice"));
  const split = make("div", undefined, "split");
  const stack = make("div", undefined, "stack");
  if (reviewing) stack.append(reviewPanel(event));
  stack.append(factsPanel(event), evidencePanel(event));
  split.append(historyPanel(c, events, event, reviewing), stack);
  wrap.append(split);
  return wrap;
}

async function render() {
  const seq = ++request;
  const t = strings[lang];
  document.documentElement.lang = lang === "zh" ? "zh-Hans" : "en";
  document.title = `CatchClaw · ${t.workbench}`;
  byId("language").textContent = lang === "zh" ? "English" : "中文";
  byId("language").lang = lang === "zh" ? "en" : "zh-Hans";
  for (const [id, text] of [["workspace-name", t.workbench], ["skip", t.skip], ["cases-link", t.cases], ["reviews-link", t.reviews], ["environment", t.environment]]) {
    byId(id).textContent = text;
  }
  const [route, id, artifact] = location.hash.slice(1).split("/");
  const reviewing = route === "review" || route === "reviews";
  byId("cases-link").removeAttribute("aria-current");
  byId("reviews-link").removeAttribute("aria-current");
  byId(reviewing ? "reviews-link" : "cases-link").setAttribute("aria-current", "page");
  main.setAttribute("aria-busy", "true");
  try {
    const data = await fetchJSON("/api/cases");
    if (seq !== request) return;
    workspace = data;
    byId("environment").textContent = workspace.interactive ? t.session : t.environment;
    let view;
    if (route === "case" || route === "review") {
      if (!/^[a-f0-9]{64}$/.test(id || "")) throw new Error("Unknown case");
      const c = await fetchJSON(`/api/cases/${id}`);
      if (seq !== request) return;
      view = detailPage(c, reviewing, artifact);
    } else {
      view = listPage(reviewing);
    }
    if (seq === request) main.replaceChildren(view);
  } catch {
    if (seq === request) {
      const message = make("div", undefined, "panel message");
      message.append(make("h1", t.error), link(t.tryList, "#cases"));
      main.replaceChildren(message);
    }
  } finally {
    if (seq === request) main.setAttribute("aria-busy", "false");
  }
}

byId("language").addEventListener("click", () => { lang = lang === "zh" ? "en" : "zh"; render(); });
byId("skip").addEventListener("click", e => { e.preventDefault(); main.focus(); });
addEventListener("hashchange", () => {
  render().then(() => {
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  });
});
render();
