"use strict";

const strings = {
  en: {
    lifecycle: "Current case", stateLabel: "Case status", latestObservation: "Latest observation", lastReview: "Last verification", cycle: "Round", waiting: "Awaiting verification",
    states: { open: "Open", pending_verification: "Awaiting verification", monitoring: "Monitoring", verified_closed: "Verified closed" },
    guidance: {
      risk_confirmed: "A risk is confirmed. Check the affected resource and contact its owner.",
      observation_clear: "The observation matches the expected state.",
      verification_required: "A normal observation is on file. The original risk stays open pending independent verification.",
      verification_passed: "Verification supports closure. No external case has been closed.",
      verification_failed: "The repair failed verification. Review the readback and business checks.",
      evidence_incomplete: "Request the missing evidence before making a decision.",
      conflicting_reports: "Compare the conflicting sources before making a decision.",
      risk_recurred: "The risk returned. Investigate the latest change and preserve the previous verification.",
      stale_review: "A later change requires a new verification."
    },
    verify: "Recalculate a repair", verifyIntro: "Run the Go verifier on the sample source exports and change record. No live systems are contacted.",
    noSample: "No built-in change matches this case. Provide a synthetic evidence file for the same scope and binding.",
    unsupported: "No repair review is available for this case.",
    repair: "Verify the repair", withFollow: "Verify with follow-up", upload: "Verify my evidence", template: "Download sample evidence",
    checkReasons: { business_result_matches: "The request got the expected response.", business_result_mismatch: "The response differed from the expected outcome.", business_checks_incomplete: "The authorized and unauthorized checks are incomplete.", business_check_failed: "A business check failed.", business_check_missing: "A required business check is missing.", business_cutoff_or_revision_mismatch: "The evidence time or revision does not match the change.", effective_revision_mismatch: "The gateway is running a different revision.", effective_version_or_revision_mismatch: "The running version or revision differs from the change.", business_result_not_confirmed: "An independent business result is still required.", business_regression: "The business check failed after the upgrade.", independent_business_result: "Independent business result.", business_source_not_independent: "The business check shares a source with other evidence.", not_observed: "No observation is available." },
    materialHelp: "Use one workbench-review-input/v1 JSON file (up to 8 MiB) with the synthetic policy, source exports, change and cutoffs. A report alone cannot be recalculated.",
    running: "Checking source exports and business results…", runError: "Unable to recalculate.", computed: "Go verification complete", runs: "Verification runs", digest: "Input digest", runSource: { repair: "Sample repair", follow: "Sample with follow-up", upload: "Uploaded evidence" },
    session: "Local · Synthetic session", start: "Explore your first case", intro: "Load the sample or select synthetic JSON reports from the Go CLI.",
    sample: "Load sample", import: "Import Go reports", adding: "Validating reports…", reports: "reports", added: "added", skipped: "duplicates skipped",
    example: "Follow a repair through rollback", exampleInfo: "Start with 14 cases across public ingress, supplier risk and refunds. Open support-mcp to see why a repaired endpoint reopened.",
    own: "Bring your own reports", inputHelp: "Choose one or more JSON reports for activity, ingress, supply or their repair reviews. Select the reports themselves, without workspace.json.",
    limits: "Synthetic data only · Up to 32 reports per session, 8 MiB each, 32 MiB total. Stored in memory until the local process stops.",
    openExample: "Open support-mcp", checkFiles: "Check the file count, format and size.",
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
    lifecycle: "当前案件", stateLabel: "处置状态", latestObservation: "最近一次观测", lastReview: "最近一次复核", cycle: "轮次", waiting: "待独立复核",
    states: { open: "待处置", pending_verification: "待独立复核", monitoring: "持续观察", verified_closed: "复核后已关闭" },
    guidance: {
      risk_confirmed: "风险已确认。请核对影响范围，联系对应负责人。",
      observation_clear: "最近一次观测符合预期。",
      verification_required: "已收到正常观测，原风险仍待独立复核。",
      verification_passed: "本轮复核支持关单。外部工单状态未变。",
      verification_failed: "修复未通过复核，请检查实际生效状态和业务结果。",
      evidence_incomplete: "请先向来源负责人补齐证据。",
      conflicting_reports: "请核对相互冲突的来源，再决定如何处置。",
      risk_recurred: "风险再次出现。请核对最近一次变更，保留上轮复核证据。",
      stale_review: "最近的变更需要重新复核。"
    },
    verify: "复算修复结果", verifyIntro: "用合成样例的原始导出和变更记录调用 Go 内核复核，全程离线。",
    noSample: "此案件没有匹配的内置变更记录。请提供同一范围、同一绑定的合成复核材料。",
    unsupported: "当前案件没有可用的修复复核。",
    repair: "复算修复结果", withFollow: "复算并纳入随访", upload: "导入材料并复算", template: "下载样例复核材料",
    checkReasons: { business_result_matches: "请求结果符合预期。", business_result_mismatch: "请求结果不符合预期。", business_checks_incomplete: "获准和未获准请求的检查尚不完整。", business_check_failed: "业务检查未通过。", business_check_missing: "缺少必需的业务检查。", business_cutoff_or_revision_mismatch: "证据时点或生效修订与变更不符。", effective_revision_mismatch: "网关生效修订与变更不符。", effective_version_or_revision_mismatch: "运行版本或生效修订与变更不符。", business_result_not_confirmed: "仍需独立的业务验证结果。", business_regression: "升级后业务检查失败。", independent_business_result: "来自独立业务检查。", business_source_not_independent: "业务检查与其他证据的来源重合。", not_observed: "尚未取得观测记录。" },
    materialHelp: "请选择一份 workbench-review-input/v1 JSON 文件（最多 8 MiB），包含合成策略、来源导出、变更记录和复核时点。只有结果报告无法复算。",
    running: "正在核对来源导出与业务结果…", runError: "复算未完成。", computed: "Go 内核复算完成", runs: "复算记录", digest: "输入摘要", runSource: { repair: "样例修复", follow: "样例含随访", upload: "导入材料" },
    session: "本机 · 合成数据会话", start: "从第一起风险开始", intro: "一键体验样例，或导入 Go 命令行生成的合成 JSON 报告。",
    sample: "加载合成样例", import: "导入 Go 报告", adding: "正在校验报告…", reports: "份报告", added: "份新增", skipped: "份重复已跳过",
    example: "追踪一次修复后的复发", exampleInfo: "样例含 14 个案件，覆盖公网入口、供应链和退款。打开 support-mcp，查看入口修复和策略回退前后的证据。",
    own: "已有合成报告", inputHelp: "可多选行为、入口、供应链及相应的复核 JSON 报告。请直接选择报告文件，跳过清单 workspace.json。",
    limits: "仅限合成数据。每次会话最多 32 份报告，单份 8 MiB，合计 32 MiB。数据只保存在本机内存，服务退出后清空。",
    openExample: "查看 support-mcp", checkFiles: "请检查文件数量、格式和大小。",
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
let lang = display.language;
let workspace;
let request = 0;
let feedback;
let busy = false;
let verification;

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
  return strings[lang].reasons[value] || strings[lang].checkReasons[value] || refundReason(value);
}

function time(value) {
  return displayTime(value);
}

function scope(value) {
  return [value.tenant_id, value.region, value.environment, value.connector].join(" / ");
}

async function fetchJSON(path, init) {
  const response = await localRequest(path, init);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function submit(path, body) {
  const response = await localRequest(path, { method: "POST", headers: { "X-CatchClaw-Session": "synthetic" }, body });
  if (!response.ok) throw new Error((await response.text()).trim());
  return response.json();
}

function button(label, action, primary = false) {
  const b = make("button", label, primary ? "action primary" : "action");
  b.type = "button";
  b.disabled = busy;
  b.addEventListener("click", event => {
    const result = action.call(b, event);
    if (result && typeof result.then === "function" && b.isConnected) {
      b.setAttribute("aria-busy", "true");
      Promise.resolve(result).finally(() => b.removeAttribute("aria-busy"));
    }
  });
  return b;
}

function page(title, description) {
  const wrap = make("div", undefined, "page");
  const head = make("div", undefined, "page-head");
  const heading = make("h1", title);
  heading.id = "page-heading";
  head.append(heading);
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
  if (value === "open") return c.lifecycle?.risk === "confirmed" || riskStates.has(c.decision);
  if (value === "pending") return pendingStates.has(c.decision) || c.lifecycle?.reason === "evidence_incomplete";
  if (value === "waiting") return c.lifecycle?.state === "pending_verification" && !c.lifecycle.close_recommended;
  return !value || c.decision === value;
}

function priority(c) {
  if (c.decision === "reopened") return 0;
  if (riskStates.has(c.decision)) return 1;
  if (pendingStates.has(c.decision)) return 2;
  return 3;
}

function deploymentLabel(id) {
  return id ? copy("Deployment · ", "部署 · ") + id : "";
}

let previewTrigger;
function closeCasePreview(restoreFocus=true) {
  const dialog=byId("case-preview");
  if (!dialog) return;
  dialog.close();
  dialog.remove();
  if (restoreFocus && previewTrigger?.isConnected) previewTrigger.focus();
  previewTrigger=undefined;
}

// Preview only the case fields already available in the authorized list; the
// complete historical evidence stays in the existing detail route.
function openCasePreview(c,reviewing,trigger) {
  if (!workspace || busy || document.querySelector("dialog[open]")) return;
  const t=strings[lang];
  const dialog=make("dialog",undefined,"case-preview");
  dialog.id="case-preview";
  dialog.setAttribute("aria-labelledby","case-preview-heading");
  const head=make("div",undefined,"case-preview-head");
  const title=make("h2",copy("Case preview","案件速览"));
  title.id="case-preview-heading";
  const dismiss=button("",()=>closeCasePreview());
  dismiss.classList.add("case-preview-close");
  dismiss.setAttribute("aria-label",copy("Close preview","关闭速览"));
  dismiss.append(glyph("close"));
  head.append(title,dismiss);
  const body=make("div",undefined,"case-preview-body");
  const hero=make("div",undefined,"case-preview-hero");
  hero.append(status(c.decision),make("h3",c.subject),make("p",[t[c.kind],c.context].filter(Boolean).join(" · "),"muted"));
  const assignment=currentAssignment(c,workspace.assignments?.[c.id]);
  body.append(hero,attributes([[t.owner,c.owner||t.notRecorded],[t.scope,scope(c.scope)],[t.at,time(c.at)],
    ...(assignment?[[copy("Assigned to","当前分派"),[assignment.assignee,assignmentInfo(c,assignment)].filter(Boolean).join(" · ")]]:[])]));
  if (c.lifecycle) body.append(lifecyclePanel(c.lifecycle,c.advisory_hold));
  else if (c.advisory_hold) body.append(make("p",bilingual(c.advisory_hold.label),"notice"));
  const footer=make("div",undefined,"case-preview-footer");
  const detail=link(reviewing?t.review:t.details,(reviewing?"#review/":"#case/")+c.id,"action primary");
  detail.append(glyph("arrow"));
  detail.addEventListener("click",()=>closeCasePreview(false));
  footer.append(detail);
  dialog.append(head,body,footer);
  dialog.addEventListener("cancel",e=>{e.preventDefault();closeCasePreview();});
  previewTrigger=trigger;
  document.body.append(dialog);
  dialog.showModal();
  dismiss.focus();
}

function listPage(reviews) {
  const t = strings[lang];
  const start = workspace.interactive && permitted("operate") && !workspace.reports;
  const { wrap } = start ? page(t.start, t.intro) : page(reviews ? t.reviews : t.cases, reviews ? t.reviewsIntro : t.casesIntro);
  if (workspace.interactive && permitted("operate") && (!reviews || start)) importPanel(wrap);
  if (start) return wrap;
  wrap.classList.add("case-list-page");
  const items = workspace.cases.filter(c => !reviews || c.reviewed).sort((a, b) => priority(a) - priority(b));
  const stats = make("div", undefined, "stats list-metrics");
  const metricButtons=[];
  for (const [key,label,count,icon] of [
    ["",t.total,items.length,"cases"], ["open",t.open,items.filter(c=>matchState(c,"open")).length,"alert"],
    ["pending",t.pending,items.filter(c=>matchState(c,"pending")).length,"sources"], ["reopened",t.reopened,items.filter(c=>c.decision==="reopened").length,"rehearsal"]
  ]) {
    const card=button("",()=>{state.field.value=key;filterRows(true)});
    card.classList.add("stat","list-metric");
    card.dataset.listMetric=key||"all";
    const caption=make("span",undefined,"metric-label");
    caption.append(glyph(icon),make("span",label));
    const meter=make("progress");
    meter.max=items.length||1;
    meter.value=count;
    meter.setAttribute("aria-hidden","true");
    card.append(caption,make("strong",count),meter);
    metricButtons.push({card,key});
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
  const state = selectFilter(t.result, [["", t.all], ["open", t.open], ["pending", t.pending], ["waiting", t.waiting], ["reopened", t.reopened], ["ready_to_close", t.status.ready_to_close]]);
  filters.append(searchLabel, kind.wrap, state.wrap);
  const results = make("p", "", "results");
  results.setAttribute("aria-live", "polite");
  const grid = table([t.subject, t.result, t.owner, t.scope, t.at], "cases-table");
  const empty = make("p", t.noResults, "empty");
  function makePager(below) {
    const wrap = make("div", undefined, "actions case-pager");
    const previous = button(copy("Previous", "上一页"), () => turn(-1, below));
    const next = button(copy("Next", "下一页"), () => turn(1, below));
    wrap.append(previous, next);
    return { wrap, previous, next };
  }
  const top = makePager(false), bottom = makePager(true);
  panel.append(filters, results, top.wrap, grid.wrap, bottom.wrap, empty);
  wrap.append(stats, panel);

  // Search the complete authorized list, then render only the current page.
  // Keep the controls mounted so a page change cannot lose the active filter.
  const size = 50;
  let visible, offset, query;
  function deploymentMatch(c) {
    const id = workspace.deployments?.[c.id];
    return query && id?.toLowerCase().includes(query) ? id : "";
  }
  function filterRows(animate=false) {
    query = search.value.trim().toLowerCase();
    visible = items.filter(c => (!kind.field.value || c.kind === kind.field.value) && matchState(c, state.field.value) &&
      (deploymentMatch(c) || [c.subject, c.context, c.owner, currentAssignment(c, workspace.assignments?.[c.id])?.assignee,
        t[c.kind], scope(c.scope)].join(" ").toLowerCase().includes(query)));
    offset = 0;
    for (const {card,key} of metricButtons) card.setAttribute("aria-pressed",String(key===state.field.value));
    renderRows(animate);
  }

  function turn(delta, below) {
    const position = offset + delta * size;
    if (position < 0 || position >= visible.length) return;
    offset = position;
    renderRows(true);
    if (below) {
      results.tabIndex = -1;
      results.focus({preventScroll:true});
      results.scrollIntoView({block:"start"});
    } else if ((delta < 0 && top.previous.disabled) || (delta > 0 && top.next.disabled)) {
      (delta < 0 ? top.next : top.previous).focus();
    }
  }

  function renderRows(animate=false) {
    grid.body.replaceChildren();
    grid.body.classList.toggle("filtered",animate);
    const end = Math.min(visible.length, offset + size);
    for (const c of visible.slice(offset, end)) {
      const row = grid.body.insertRow();
      const first = row.insertCell();
      const lead=make("div",undefined,"case-cell-lead");
      const quick=button(copy("Preview","速览"),()=>openCasePreview(c,reviews,quick));
      quick.classList.add("case-preview-button");
      quick.setAttribute("aria-label",copy("Preview ","速览 ")+c.subject);
      quick.prepend(glyph("preview"));
      lead.append(link(c.subject, `${reviews ? "#review/" : "#case/"}${c.id}`, "case-link"),quick);
      first.append(lead,make("small", [t[c.kind], c.context].filter(Boolean).join(" · ")));
      const matched = deploymentMatch(c);
      if (matched) first.append(make("small", deploymentLabel(matched), "deployment-match"));
      const outcome = row.insertCell();
      outcome.append(status(c.decision));
      if (c.advisory_hold) outcome.append(make("small", bilingual(c.advisory_hold.label)));
      if (matchState(c, "waiting")) outcome.append(make("small", t.waiting));
      const owner = row.insertCell();
      owner.textContent = c.owner || t.notRecorded;
      const item = currentAssignment(c, workspace.assignments?.[c.id]);
      if (item) owner.append(make("small", item.assignee + " · " + assignmentInfo(c, item)));
      const team = [c.owner, item?.assignee].filter(Boolean).join(" · ");
      if (team) first.append(make("small", t.owner + " · " + team, "compact-owner"));
      row.insertCell().textContent = scope(c.scope);
      row.insertCell().textContent = time(c.at);
    }
    for (const pager of [top, bottom]) {
      pager.previous.disabled = busy || offset === 0;
      pager.next.disabled = busy || end === visible.length;
      pager.wrap.hidden = visible.length <= size;
    }
    const range = top.wrap.hidden ? "" : (offset + 1) + "–" + end + " / ";
    results.textContent = range + visible.length + " " + t.count;
    grid.wrap.hidden = visible.length === 0;
    empty.hidden = visible.length !== 0;
  }

  search.addEventListener("input",()=>filterRows());
  kind.field.addEventListener("change",()=>filterRows(true));
  state.field.addEventListener("change",()=>filterRows(true));
  filterRows();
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

function historyPanel(path, events, selected, reviewing) {
  const t = strings[lang];
  const p = panel(reviewing ? t.reviewHistory : t.history);
  const ul = make("ol", undefined, "history");
  for (const event of events) {
    const a = link("", path + "/" + event.artifact);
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
  p.dataset.reportFacts = event.artifact;
  const title = p.firstElementChild;
  const bar = make("div", undefined, "panel-title");
  bar.append(title);
  if (permitted("original")) bar.append(link(t.raw, `/api/reports/${event.artifact}`, "action"));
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

function evidencePanel(c, event) {
  const t = strings[lang];
  const p = panel(t.citations);
  const provenance = c.checkpoint_evidence?.find(report => report.artifact === event.artifact);
  if (event.coverage.length) {
    if (provenance) p.append(make("h3", copy("Source coverage at the displayed cutoff", "所选截止时点的来源覆盖")));
    p.append(attributes(event.coverage.map(c => [t.roles[c.role] || c.role, status(c.state)])));
  }
  if (provenance?.checkpoints.length) {
    const labels = { observation: t.facts, baseline: t.baseline, readback: t.readback, follow_up: t.follow };
    p.dataset.checkpointArtifact = event.artifact;
    for (const checkpoint of provenance.checkpoints) {
      const section = make("section");
      section.dataset.checkpoint = checkpoint.stage;
      section.append(make("h3", labels[checkpoint.stage]), attributes([
        [t.at, checkpoint.at ? time(checkpoint.at) : t.notRecorded],
        [t.known, checkpoint.known_at ? time(checkpoint.known_at) : t.notRecorded]
      ]));
      if (!checkpoint.bound) {
        section.append(make("p", copy("Checkpoint evidence is withheld because the case binding did not match.", "此检查点的案件绑定不一致，证据未展示。"), "notice"));
      } else if (!checkpoint.evidence.length) {
        section.append(make("p", t.noEvidence, "muted"));
      } else {
        const grid = table([t.source, t.observation, t.run, copy("Observed at", "观测时刻")]);
        grid.wrap.classList.add("evidence");
        for (const ref of checkpoint.evidence) {
          const row = grid.body.insertRow();
          const source = row.insertCell();
          source.append(make("span", t.roles[ref.role] || ref.role || "—"), make("small", ref.source_id || t.notRecorded));
          row.insertCell().append(make("code", ref.observation));
          const run = row.insertCell();
          run.append(make("code", ref.run));
          if (ref.revision) run.append(make("small", `${t.revision} ${ref.revision}`));
          row.insertCell().textContent = ref.observed_at ? time(ref.observed_at) : t.notRecorded;
        }
        section.append(grid.wrap);
      }
      p.append(section);
    }
    return p;
  }
  const refs = [...event.evidence, ...(event.review?.checks || []).flatMap(c => c.evidence ? [c.evidence] : [])];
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

function reviewPanel(event, advisoryHold) {
  const t = strings[lang];
  const r = event.review;
  const p = panel(t.review);
  const notice = advisoryHold && r.close_recommended ?
    make("p", copy("This report recommended closure. The current advisory review requires more evidence.",
      "这份原始报告曾建议关单。当前公告核对仍需补证。"), "notice") :
    make("p", r.close_recommended ? t.close : t.hold, r.close_recommended ? "badge ok" : "notice");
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

async function runReview(c, source, file) {
  if (busy) return;
  const from = location.hash;
  busy = true;
  const generation = accessGeneration;
  verification = { id: c.id, loading: true };
  render();
  try {
    if (file && file.size > 8 * 1024 ** 2) throw new Error(strings[lang].checkFiles);
    const result = await submit(`/api/cases/${c.id}/verify/${source}`, file);
    requireCurrentAccess(generation);
    verification = { id: c.id, result };
    const target = `#review/${c.id}/${result.artifact}`;
    if (location.hash === from && target !== from) {
      verification.destination = target;
      location.hash = target;
    }
  } catch (error) {
    if (generation === accessGeneration) verification = { id: c.id, error: error.message };
  } finally {
    if (generation === accessGeneration) {
      busy = false;
      if (!verification?.destination) render(location.hash === from ? "verify" : "");
    }
  }
}

function verificationPanel(c, event) {
  const t = strings[lang];
  if (!c.actions?.length) return make("small", t.unsupported);
  const p = make("section", undefined, "panel panel-inner verify");
  const sample = c.actions.includes("repair");
  p.append(make("h2", t.verify), make("p", sample ? t.verifyIntro : t.noSample, "muted"));
  const actions = make("div", undefined, "actions");
  for (const source of ["repair", "follow"]) {
    if (!c.actions.includes(source)) continue;
    const b = button(source === "repair" ? t.repair : t.withFollow, () => runReview(c, source), source === "repair");
    b.dataset.source = source;
    actions.append(b);
  }
  const file = make("input");
  file.type = "file";
  file.accept = ".json,application/json";
  file.hidden = true;
  file.addEventListener("change", () => { if (file.files.length) runReview(c, "upload", file.files[0]); });
  actions.append(file, button(t.upload, () => file.click(), !sample));
  if (sample) actions.append(link(t.template, `/api/cases/${c.id}/material`, "material"));
  p.append(actions, make("small", t.materialHelp));
  if (verification?.id === c.id) {
    const v = verification;
    const message = make("div", undefined, v.error ? "notice" : "receipt");
    message.setAttribute("role", v.error ? "alert" : "status");
    message.dataset.outcome = "verify";
    if (v.loading) message.textContent = t.running;
    if (v.error) message.textContent = t.runError + " " + v.error;
    if (v.result?.artifact === event.artifact) {
      message.append(`${t.computed} · #${v.result.number} · ${t.runSource[v.result.source]}`, status(v.result.decision));
    }
    if (message.childNodes.length) p.append(message);
  }
  return p;
}

function runsPanel(c) {
  const t = strings[lang];
  const p = panel(t.runs);
  const ol = make("ol", undefined, "history runs");
  for (const run of c.runs) {
    const item = make("li");
    const a = link("", `#review/${c.id}/${run.artifact}`);
    a.append(make("strong", `#${run.number} · ${t.runSource[run.source]}`), status(run.decision), make("small", time(run.started)));
    const digest = make("details");
    digest.append(make("summary", t.digest), make("code", run.input_digest));
    item.append(a, digest);
    ol.append(item);
  }
  p.append(ol);
  return p;
}

function lifecyclePanel(l, hold) {
  const t = strings[lang];
  const p = panel(t.lifecycle);
  p.classList.add("lifecycle");
  if (hold) {
    const warning = make("div", undefined, "notice advisory-hold");
    warning.append(make("strong", bilingual(hold.label)), make("p", copy(
      "Closure is on hold. The deployment records below retain their original dates and results.",
      "当前暂停关单。下方部署记录保留各自的原始时间和结论。")));
    warning.append(attributes([
      [copy("Vendor observation", "厂商声明观测时间"), time(hold.vendor_at)],
      [copy("Vendor evidence cutoff", "厂商声明取证截止时间"), time(hold.vendor_known_at)],
      [copy("Deployment-only assessment", "仅依据部署记录的结论"), t.status[hold.local_decision] || t.notRecorded]
    ]));
    if (workspace.interactive) warning.append(link(copy("Check advisory", "查看公告"), "#advisories/"+hold.group_id, "case-link"));
    p.append(warning);
  } else p.append(make("p", t.guidance[l.reason] || reason(l.reason), l.conflict ? "notice" : "muted"));
  const state = l.close_recommended ? status("ready_to_close") : t.states[l.state] || l.state;
  p.append(attributes([[t.stateLabel, state], [t.latestObservation, status(l.observation)],
    [t.lastReview, l.verification ? status(l.verification) : t.notRecorded], [t.cycle, String(l.round)]]));
  return p;
}

// An omitted report selects the newest entry on that page. An explicit
// report must belong to this case, and to its reviews on a review route.
function reportSelection(c, reviewing, artifact) {
  const events = reviewing ? c.events.filter(e => e.review) : c.events;
  const event = artifact === undefined ? events[0] : events.find(e => e.artifact === artifact);
  const missingReview = reviewing && !event && c.events.some(e => e.artifact === artifact);
  return { events, event, missingReview };
}

function noReportReview() {
  return copy("This report has no repair review.", "这份报告没有对应的修复复核。");
}

function reportLinks(nav, c, event, reviewing, guided = false) {
  const t = strings[lang];
  const root = guided ? "#shift/" : "#";
  const details = root + "case/" + c.id;
  const reviews = root + "review/" + c.id;
  const add = (key, label, href, primary = false) => {
    const a = link(label, href, primary ? "action primary" : "action");
    a.dataset.reportLink = key;
    nav.append(a);
  };
  if (reviewing) {
    add("case", t.details, details + "/" + event.artifact);
  } else if (event.review) {
    add("review", guided ? t.reviewHistory : t.review, reviews + "/" + event.artifact, !guided);
  } else if (c.kind === "ingress" || c.kind === "supply") {
    nav.append(make("small", noReportReview(), "muted"));
    const latestReview = event === c.events[0] && c.reviewed && c.events.find(e => e.review);
    if (latestReview) {
      add("latest-review", copy("Latest available review", "查看本案最近一次复核"), reviews + "/" + latestReview.artifact);
    }
  }
  if (event !== c.events[0]) add("current", copy("View current case", "查看当前案件"), details);
}

function reportStatus(wrap, c, event) {
  const t = strings[lang];
  if (c.lifecycle) wrap.append(lifecyclePanel(c.lifecycle, c.advisory_hold));
  else if (c.decision === "conflicting_reports") wrap.append(make("p", t.conflict, "notice"));
  const latest = c.events[0];
  if (event === latest) return;
  const tied = event.at === latest.at && event.known_at === latest.known_at;
  wrap.append(make("p", tied ? copy("Another report at the same cutoffs is selected. The case status above is current.",
    "当前查看的是相同时点的另一份报告。标题处显示案件当前状态。") : t.historical, "notice"));
}

function caseProjectionPanel(c, event) {
  const t = strings[lang];
  const box = make("details", undefined, "panel panel-inner");
  box.dataset.caseProjection = c.id;
  box.append(make("summary", copy("Replay case at two cutoffs", "按双时点重放案件")),
    make("p", copy("Replay accepted original reports at both report cutoffs. A publication revision pins the local set of reports; leave it blank to use the latest.",
      "按报告的有效与获知时点重放已接纳原件。填写发布修订号可以固定本机原件集合，留空使用最新集合。"), "muted"));
  const controls = make("div", undefined, "filters");
  function field(label, value, limit) {
    const row = make("label", label, "filter search");
    const input = make("input");
    input.type = "text";
    input.value = value;
    input.maxLength = limit;
    input.autocomplete = "off";
    row.append(input);
    controls.append(row);
    return input;
  }
  const at = field(t.at, event.at, 40);
  at.dataset.caseProjectionAt = "";
  const known = field(t.known, event.known_at, 40);
  known.dataset.caseProjectionKnown = "";
  const publication = workspace.interactive ? field(copy("Publication revision (optional)", "发布修订号（可选）"), "", 20) : null;
  if (publication) publication.dataset.caseProjectionRevision = "";
  const message = make("p");
  message.setAttribute("role", "status");
  const output = make("div", undefined, "stack");
  const replay = button(copy("Replay projection", "重放历史投影"), async () => {
    const generation = accessGeneration, seq = request;
    const query = new URLSearchParams({at: at.value, known_at: known.value});
    if (publication?.value) query.set("publication_revision", publication.value);
    replay.disabled = true;
    const inputs = [at, known, publication].filter(Boolean);
    for (const input of inputs) input.disabled = true;
    output.replaceChildren();
    delete output.dataset.caseProjectionStatus;
    delete output.dataset.caseProjectionDecision;
    message.textContent = copy("Replaying accepted reports…", "正在重放已接纳报告…");
    try {
      const view = await fetchJSON("/api/cases/" + c.id + "/projection?" + query.toString());
      if (generation !== accessGeneration || seq !== request || !box.isConnected) return;
      if (publication && view.publication_revision) publication.value = view.publication_revision;
      message.textContent = view.case ? copy("Historical projection ready", "历史投影已生成") :
        copy("No report matches these cutoffs. The historical state is unknown.", "两个截止时点内无符合条件的报告，历史状态未知。");
      const fields = [[t.at, time(view.at)], [t.known, time(view.known_at)],
        [copy("Basis reports", "参与重放的报告"), String(view.basis_reports)],
        [copy("Basis digest", "重放依据摘要"), make("code", view.basis_digest)]];
      if (view.publication_revision) fields.push([copy("Publication revision", "发布修订号"), view.publication_revision]);
      if (view.case) {
        const record = view.case;
        output.dataset.caseProjectionDecision = record.decision;
        fields.push([t.result, status(record.decision)], [t.stateLabel, t.states[record.lifecycle.state] || record.lifecycle.state],
          [t.lastReview, record.lifecycle.verification ? status(record.lifecycle.verification) : t.notRecorded],
          [copy("Reason", "处置原因"), t.guidance[record.lifecycle.reason] || reason(record.lifecycle.reason)],
          [t.owner, record.owner || t.notRecorded], [t.cycle, String(record.lifecycle.round)]);
        if (record.advisory_hold) fields.push([copy("Advisory evidence", "公告依据"), bilingual(record.advisory_hold.label)]);
      }
      output.append(attributes(fields));
      output.dataset.caseProjectionStatus = view.status;
      if (view.events.length) {
        const history = make("details");
        history.append(make("summary", copy("Included case events", "参与重放的案件事件") + " · " + view.events.length));
        const grid = table([t.at, t.known, t.result, copy("Event identity", "事件标识")]);
        for (const e of view.events) {
          const row = grid.body.insertRow();
          row.insertCell().textContent = time(e.at);
          row.insertCell().textContent = time(e.known_at);
          row.insertCell().append(status(e.decision));
          row.insertCell().append(make("code", e.event_id));
        }
        history.append(grid.wrap);
        output.append(history);
      }
      if (permitted("original") && view.originals?.length) {
        const originals = make("details");
        originals.append(make("summary", copy("Original report references", "原件引用") + " · " + view.originals.length));
        const list = make("ul", undefined, "reason-list");
        for (const a of view.originals) {
          const item = make("li");
          item.append(link(a.filename, "/api/reports/" + a.artifact), make("small", a.original_digest));
          list.append(item);
        }
        originals.append(list);
        output.append(originals);
      }
    } catch {
      if (generation === accessGeneration && seq === request && box.isConnected) {
        message.textContent = copy("Could not replay. Check the RFC 3339 cutoffs and publication revision, or refresh the case.",
          "无法重放。请核对 RFC 3339 截止时点和发布修订号，或刷新案件。");
      }
    } finally {
      if (generation === accessGeneration && seq === request && box.isConnected) {
        replay.disabled = false;
        for (const input of inputs) input.disabled = false;
      }
    }
  });
  replay.dataset.action = "case-projection";
  controls.append(replay);
  box.append(controls, message, output);
  return box;
}

function detailPage(c, reviewing, selectedId) {
  const t = strings[lang];
  const { wrap, head } = page(c.subject);
  wrap.classList.add("case-detail");
  head.classList.add("case-heading");
  head.prepend(link(reviewing ? t.reviews : t.cases, reviewing ? "#reviews" : "#cases", "breadcrumb"));
  const title = head.querySelector("h1");
  const heading = make("div", undefined, "page-title");
  heading.append(title, status(c.decision));
  head.append(heading, make("p", [t[c.kind], c.context, scope(c.scope)].filter(Boolean).join(" · ")));
  if (c.owner) head.append(make("p", `${t.owner} · ${c.owner}`));
  const { events, event, missingReview } = reportSelection(c, reviewing, selectedId);
  if (!event) {
    const reason = missingReview ? noReportReview() : reviewing && !events.length ? t.noReview : t.error;
    wrap.append(make("p", reason, "notice"), missingReview
      ? link(t.details, "#case/" + c.id + "/" + selectedId, "action")
      : link(copy("View current case", "查看当前案件"), "#case/" + c.id, "action"));
    return wrap;
  }
  const actions = make("div", undefined, "actions");
  for (const item of c.assets || []) actions.append(link(copy("View asset", "查看关联资产") + " · " + item.asset_id, "#asset/" + item.asset_id, "action"));
  reportLinks(actions, c, event, reviewing);
  if (workspace.interactive && permitted("original")) actions.append(briefButton(c.id));
  if (workspace.interactive) actions.append(link(copy("Exceptions & incidents","例外与历史事件"),"#exception/"+c.id,"action exception-link"));
  head.append(actions);

  reportStatus(wrap, c, event);
  wrap.append(caseProjectionPanel(c, event));
  if (workspace.interactive && c.business_impact) wrap.append(caseImpactPanel(c,event));
  if (workspace.interactive && c.kind === "behavior") {
    if (c.refund_facts && event.artifact === c.events[0].artifact && permitted("original")) {
      title.dir = "ltr";
      wrap.append(refundCurrent(c.refund_facts));
    }
    if (permitted("verify") || c.comparisons?.length) wrap.append(refundPanel(c,event.artifact));
  } else if (workspace.interactive && permitted("verify")) wrap.append(verificationPanel(c, event));
  if (workspace.interactive && (permitted("operate") || c.handoffs?.length)) wrap.append(handoffPanel(c));
  const path = (reviewing ? "#review/" : "#case/") + c.id;
  const { split, rail } = reportPanels(c, events, event, reviewing, path);
  if (c.runs?.length) rail.append(runsPanel(c));
  wrap.append(split);
  return wrap;
}

// Share the saved evidence without bringing ordinary case actions into guided views.
function reportPanels(c, events, event, reviewing, path) {
  const split = make("div", undefined, "split");
  const stack = make("div", undefined, "stack");
  if (reviewing) stack.append(reviewPanel(event, c.advisory_hold));
  stack.append(factsPanel(event), evidencePanel(c, event));
  const rail = make("div", undefined, "stack");
  rail.append(historyPanel(path, events, event, reviewing));
  split.append(rail, stack);
  return { split, rail };
}

// Use the already validated, visible result. Do not leave report content in
// a document-level announcement after a session or role change.
function focusOutcome(node) {
  if (!node?.isConnected || node.hidden) return;
  node.dataset.motionStatus = node.getAttribute("role") === "alert" ? "error" :
    node.classList.contains("notice") ? "warning" : node.classList.contains("receipt") ? "success" : "updated";
  showDeskFeedback(node.dataset.motionStatus);
  node.tabIndex = -1;
  const name = Array.from(node.childNodes, item => item.textContent.trim()).filter(Boolean).join(" ");
  node.setAttribute("aria-label", name);
  node.focus();
}

function finishView(intent) {
  if (!["import","analysis","verify","route","shift"].includes(intent)) return;
  const outcome = main.querySelector('[data-outcome="'+intent+'"]') || main.querySelector('[data-outcome="error"]');
  if (outcome) {
    if (outcome.dataset.outcome === "analysis" && outcome.hidden) {
      outcome.textContent = copy("Analysis updated. Review the findings below.", "核对结果已更新，请查看下方明细。");
      outcome.hidden = false;
    }
    focusOutcome(outcome);
  } else if (intent === "route" || intent === "verify") {
    main.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
}

async function render(intent = "") {
  const seq = ++request;
  const initialView=!workspace;
  const finishActivity = intent || !workspace ? beginDeskActivity() : () => {};
  const previousMeters = new Map(Array.from(main.querySelectorAll("progress[data-desk-progress]"),
    meter => [meter.dataset.deskProgress, [meter.value, meter.max]]));
  const t = strings[lang];
  document.documentElement.lang = lang === "zh" ? "zh-Hans" : "en";
  document.documentElement.dir = "ltr";
  displayControls();
  document.title = `CatchClaw · ${t.workbench}`;
  byId("language").textContent = lang === "zh" ? "English" : "中文";
  byId("language").lang = lang === "zh" ? "en" : "zh-Hans";
  for (const [id, text] of [["workspace-name", t.workbench], ["skip", t.skip], ["environment", t.environment]]) {
    byId(id).textContent = text;
  }
  const parts = location.hash.slice(1).split("/");
  const [route, id, artifact] = parts;
  const reviewing = route === "review" || route === "reviews";
  main.setAttribute("aria-label", t.workbench);
  main.setAttribute("aria-labelledby", "page-heading");
  main.setAttribute("aria-busy", "true");
  try {
    const home = !route || route === "home";
    const list = home || route === "cases" || route === "reviews";
    const data = await fetchJSON(home ? "/api/home" : "/api/cases",
      list ? {headers: {"X-CatchClaw-Deployments": "current", ...(feedback ? {"X-CatchClaw-Import":"v1"} : {})}} : undefined);
    if (seq !== request) return;
    if (workspace && (workspace.actor.name !== data.actor.name || workspace.actor.role !== data.actor.role)) feedback = undefined;
    workspace = data;
    if (!permitted("operate")) feedback = undefined;
    workspaceNav(route);
    let view;
    if (workspace.interactive && home) {
      view = homePage();
    } else if (route === "shift" && (workspace.checks || parts.length > 1)) {
      const shift = workspace.checks ? await fetchJSON("/api/shift") : null;
      if (seq !== request) return;
      view = parts.length === 1 ? shiftPage(shift) : await shiftInspection(shift, parts, seq);
    } else if (workspace.interactive && route === "triage") {
      const results = await fetchJSON("/api/triage");
      if (seq !== request) return;
      view = triagePage(results);
    } else if (workspace.interactive && permitted("original") && route === "ticket") {
      view = await ticketPage(id);
    } else if (workspace.interactive && reportViews.has(route)) {
      const preview = id === "compare" && /^[a-z0-9-]{1,64}$/.test(artifact || "");
      const endpoint = "/api/analysis/" + route + (preview ? "/compare/" + artifact : "");
      const current = await fetchJSON(endpoint);
      if (id === "pair" && (!artifact || current.pair?.revision !== artifact)) {
        const stale = page(copy("Linked inputs changed","关联材料已变化"));
        stale.wrap.append(make("p",copy("The previous pair is no longer current. Refresh both reports before comparing them.",
          "原关联已失效，请重新核对两份报告。"),"notice"),
          link(copy("See current report","查看当前报告"),"#"+route,"action"));
        view=stale.wrap;
      } else {
        view = reportViews.get(route).show(current, preview || id === "pair" ? "" : id);
      }
    } else if (workspace.interactive && route === "exceptions") {
      view = exceptionQueue(await fetchJSON("/api/exceptions"));
    } else if (workspace.interactive && route === "exception") {
      if (!/^[a-f0-9]{64}$/.test(id || "")) throw new Error("Unknown case");
      const result = await fetchJSON("/api/cases/"+id+"/exception");
      if (seq !== request) return;
      view = exceptionPage(result);
    } else if (workspace.interactive && route === "advisories") {
      view = advisoryPage(await fetchJSON("/api/advisories"), id);
    } else if (route === "checks" && id === "inspection") {
      view = await linkedInspection(parts);
    } else if (workspace.checks && route === "checks") {
      view = checkPage(await fetchJSON("/api/checks"));
    } else if (workspace.interactive && catalogRoutes.includes(route)) {
      view = assetPage(await fetchJSON("/api/analysis/catalog"), route, id);
    } else if (route === "audit" && workspace.interactive && permitted("audit")) {
      const log=await fetchJSON("/api/audit");
      if (seq !== request) return;
      let status=null;
      if (workspace.protected && workspace.persistent) {
        try { status=await fetchJSON("/api/audit/export"); }
        catch { if (seq !== request || !workspace) return; }
      }
      if (seq !== request) return;
      view=auditPage(log,status);
    } else if (route === "case" || route === "review") {
      if (!/^[a-f0-9]{64}$/.test(id || "") || parts.length > 3 || artifact === "") throw new Error("Unknown case");
      const c = await fetchJSON(`/api/cases/${id}`, {headers:{"X-CatchClaw-Refund":"timeline"}});
      if (seq !== request) return;
      view = detailPage(c, reviewing, artifact);
    } else {
      view = listPage(reviewing);
    }
    if (seq === request) {
      if (intent === "route" || initialView) view.classList.add("route-enter");
      for (const meter of view.querySelectorAll("progress[data-desk-progress]")) {
        const previous = previousMeters.get(meter.dataset.deskProgress);
        if (previous && (meter.value !== previous[0] || meter.max !== previous[1])) {
          meter.classList.add("progress-updated");
          if (meter.dataset.deskProgress === "shift") view.classList.add("step-updated");
        }
      }
      main.replaceChildren(view);
    }
  } catch {
    if (seq === request) {
      const message = make("div", undefined, "panel message");
      message.setAttribute("role", "alert");
      message.dataset.outcome = "error";
      message.append(make("h1", t.error), link(t.tryList, "#cases"));
      main.replaceChildren(message);
    }
  } finally {
    finishActivity();
    if (seq === request) {
      main.setAttribute("aria-busy", "false");
      finishView(intent);
    }
  }
}

byId("language").addEventListener("click", () => {
  lang = lang === "zh" ? "en" : "zh";
  display.languageFallback = false;
  saveDisplay();
  render();
});
byId("skip").addEventListener("click", e => { e.preventDefault(); main.focus(); });
// Only explicit pointer or keyboard activation animates a disclosure. Opening
// groups during rendering, evidence updates or navigation stays instantaneous.
addEventListener("click", event => {
  const details = event.target.closest?.("summary")?.parentElement;
  if (details?.tagName === "DETAILS") details.classList.toggle("user-disclosure", !details.open);
});
addEventListener("hashchange", () => {
  const verified = verification?.destination === location.hash;
  if (verification) delete verification.destination;
  render(verified ? "verify" : "route");
});
startIdentity();
