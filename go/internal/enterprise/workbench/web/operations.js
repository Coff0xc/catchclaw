"use strict";

let accessToken = "";
let accessError = false;
let accessGeneration = 0;
let accessTimer;
let sessionRequests = new AbortController();
const deskActivities = new Set();
let activityTimer;
let deskFeedbackTimer;
const copy = (en, zh) => lang === "zh" ? zh : en;
const permitted = permission => workspace?.permissions?.includes(permission) === true;

// An indeterminate indicator exists only while real foreground work is active.
// Delay its appearance so fast requests do not flash a progress bar.
function beginDeskActivity() {
  const operation = Symbol();
  deskActivities.add(operation);
  if (deskActivities.size === 1) {
    activityTimer = setTimeout(() => { byId("desk-activity").hidden = false; }, 120);
  }
  return () => {
    if (!deskActivities.delete(operation) || deskActivities.size) return;
    clearTimeout(activityTimer);
    byId("desk-activity").hidden = true;
  };
}

// Only a semantic state is repeated here. Original labels, subjects and
// evidence stay in their scoped outcome element and are never copied to the toast.
function showDeskFeedback(tone) {
  const toast=byId("desk-feedback");
  clearTimeout(deskFeedbackTimer);
  const labels={success:copy("Operation confirmed","操作已确认"),warning:copy("Review the notice","请查看提示"),error:copy("Operation needs attention","操作需要处理"),updated:copy("Workspace updated","工作区已更新")};
  const icons={success:"seen",warning:"alert",error:"alert",updated:"info"};
  toast.dataset.tone=tone;
  const message=make("div",undefined,"desk-feedback-message");
  message.append(glyph(icons[tone]),make("span",labels[tone]));
  toast.replaceChildren(message,make("div",undefined,"desk-feedback-time"));
  toast.hidden=false;
  deskFeedbackTimer=setTimeout(()=>{toast.hidden=true;toast.replaceChildren();},2800);
}

function rotateAccess(token) {
  accessGeneration++;
  clearTimeout(accessTimer);
  sessionRequests.abort();
  sessionRequests = new AbortController();
  accessToken = token;
  busy = false;
  feedback = verification = undefined;
  deskActivities.clear();
  clearTimeout(activityTimer);
  byId("desk-activity").hidden = true;
  clearTimeout(deskFeedbackTimer);
  byId("desk-feedback").hidden=true;
  byId("desk-feedback").replaceChildren();
}

function requireCurrentAccess(generation) {
  if (generation !== accessGeneration) throw new Error(copy("Access changed", "登录状态已变化"));
}

async function localRequest(path, init = {}) {
  const archiveRoute = init.method === "POST"
    ? /^\/api\/checks\?archive_task=sha256%3A[0-9a-f]{64}&archive_round=[1-9][0-9]{0,19}$/.test(path)
    : (!init.method || init.method === "GET") && /^\/api\/checks\/example\?(?:archive|current)_task=sha256%3A[0-9a-f]{64}$/.test(path);
  const gatewaySample = (!init.method || init.method === "GET") &&
    /^\/api\/checks\/example\?gateway_task=sha256%3A[0-9a-f]{64}&sample=(aligned|disputed)$/.test(path);
  const inspectionRead = (!init.method || init.method === "GET") &&
    /^\/api\/checks\?inspection=sha256%3A[0-9a-f]{64}&version=sha256%3A[0-9a-f]{64}$/.test(path);
  const projectionRead = (!init.method || init.method === "GET") &&
    /^\/api\/cases\/[0-9a-f]{64}\/projection\?at=[0-9TZ.%A-F+:-]{1,64}&known_at=[0-9TZ.%A-F+:-]{1,64}(?:&publication_revision=[1-9][0-9]{0,19})?$/.test(path);
  if (!archiveRoute && !gatewaySample && !inspectionRead && !projectionRead && !/^\/api\/[a-z0-9/-]+$/.test(path)) throw new Error("Invalid local route");
  const headers = new Headers(init.headers);
  const generation = accessGeneration;
  if (accessToken) headers.set("Authorization", "Bearer " + accessToken);
  const finish = init.method === "POST" ? beginDeskActivity() : () => {};
  let response;
  try {
    response = await fetch(path, { ...init, headers, redirect: "error", credentials: "omit", signal: sessionRequests.signal });
  } finally {
    finish();
  }
  requireCurrentAccess(generation);
  if (response.status === 401) {
    directorySignIn = response.headers.get("X-CatchClaw-Identity") === "oidc";
    accessError = Boolean(accessToken) || accessError;
    clearAccess();
    throw new Error("Access required");
  }
  if (response.status === 403) throw new Error(copy("Your current role cannot perform this action.", "当前角色没有此操作权限。"));
  // A logout and sign-in can happen after the headers, even using the same
  // credential. Body reads belong to one login generation only.
  async function read(kind) {
    const value = await response[kind]();
    requireCurrentAccess(generation);
    return value;
  }
  return {ok: response.ok, status: response.status, json: () => read("json"),
    ticketRevision: response.headers.get("X-CatchClaw-Ticket-Revision"),
    text: () => read("text"), blob: () => read("blob")};
}

function scheduleAccessCheck() {
  clearTimeout(accessTimer);
  if (workspace?.protected && accessToken) accessTimer = setTimeout(revalidateAccess, 10000);
}

async function revalidateAccess() {
  if (!workspace?.protected || !accessToken) return;
  const generation = accessGeneration;
  const identity = workspace.actor;
  clearTimeout(accessTimer);
  try {
    const current = await fetchJSON("/api/session");
    requireCurrentAccess(generation);
    if (current.name !== identity.name || current.role !== identity.role) throw new Error("Access changed");
    scheduleAccessCheck();
  } catch {
    if (generation === accessGeneration) {
      accessError = true;
      clearAccess();
    }
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") revalidateAccess();
});
addEventListener("pagehide", () => { if (accessToken) clearAccess(); });

function clearAccess() {
  endIdentitySession();
  request++;
  rotateAccess("");
  workspace = undefined;
  closePageSearch(false);
  closeCasePreview(false);
  byId("nav-command").hidden = true;
  byId("workspace-route").hidden=true;
  railCollapsed=false;
  updateRail(false);
  byId("nav").replaceChildren();
  byId("environment").textContent = copy("Local access", "本机访问");
  byId("logout").hidden = true;
  main.replaceChildren(loginPage());
  main.setAttribute("aria-busy", "false");
}

function loginPage() {
  const shell = make("section", undefined, "login-shell");
  const intro = make("div", undefined, "login-intro");
  const title = make("h1", copy("AI security workbench", "AI 安全工作台"));
  title.id = "page-heading";
  intro.append(title, make("p", copy("Review authorized assets, risk cases and supporting evidence in your local workspace.", "在本地工作区核对获准资产、风险案件及证据。")));
  const p = panel(copy("Open your workspace", "打开工作区"));
  p.classList.add("login");
  shell.append(intro,p);
  if (directorySignIn) { identityForm(p); return shell; }
  p.append(make("p", copy("Use the temporary token provided by the local operator. Refreshing this page clears it.", "请输入本机管理员提供的临时访问令牌。刷新页面会清除令牌。")));
  const form = make("form", undefined, "actions");
  const label = make("label", copy("Access token", "访问令牌"), "filter");
  const input = make("input");
  input.type = "password";
  input.autocomplete = "off";
  input.required = true;
  input.maxLength = 256;
  label.append(input);
  const enter = make("button", copy("Sign in", "进入工作区"), "action primary");
  enter.type = "submit";
  form.append(label, enter);
  form.addEventListener("submit", e => {
    e.preventDefault();
    accessError = false;
    rotateAccess(input.value.trim());
    input.value = "";
    enter.disabled = true;
    enter.setAttribute("aria-busy", "true");
    render();
  });
  p.append(form);
  if (accessError) p.append(make("p", copy("Access expired, was revoked or is unavailable. Request a current token.", "令牌无效、已过期或访问已撤销。请获取有效令牌。"), "notice"));
  return shell;
}

function workspaceNav(route) {
  const t = strings[lang];
  navigation(route);
  const out = byId("logout");
  scheduleAccessCheck();
  out.hidden = !workspace.protected;
  out.textContent = copy("Sign out", "退出");
  out.onclick = () => { accessError = false; clearAccess(); };
  const environment = workspace.persistent ? copy("Local storage · Synthetic", "本机存储 · 合成数据") : workspace.interactive ? t.session : t.environment;
  byId("environment").textContent = workspace.protected ? workspace.actor.name + " · " + environment : environment;
}

function inputField(label, value, type = "text") {
  const wrap = make("label", label, "filter");
  const field = make("input");
  field.type = type;
  field.value = value;
  field.required = true;
  field.maxLength = 128;
  wrap.append(field);
  return {wrap, field};
}

function currentAssignment(c, item) {
  return item && !item.owner_changed && c?.lifecycle && item.round === c.lifecycle.round && ["assigned", "acknowledged"].includes(item.status) ? item : null;
}

function assignmentInfo(c, item) {
  const owner=c.delivery?.owner;
  if (owner && !owner.current) return copy("Previous assignment","上次分派");
  if (owner ? owner.repair_overdue : Date.parse(item.due_at) <= Date.now()) return copy("Overdue", "已逾期");
  return item.status === "acknowledged" ? copy("Acknowledged", "已接手") : copy("Assigned", "已分派");
}

function deliveryDetail(d) {
  const box=make("div",undefined,"delivery-detail");
  box.dataset.state=d.state;
  const status=make("strong",deliveryStatus(d.state));
  if (d.state==="assignment") status.dataset.handoff="pending";
  box.append(status);
  const read=d.read?copy("Read by you","你已读"):copy("Unread by you","你未读");
  const assigned=d.accepted?copy("Assignment accepted","已确认接手"):copy("Assignment not accepted","未确认接手");
  box.append(make("small",read+" · "+assigned));
  if (d.owner) {
    const o=d.owner;
    box.dataset.owner=d.state;
    box.append(attributes([
      [o.on_call?copy("Named backup","指定替补"):copy("Designated recipient","指定签收人"),o.recipient || copy("Check authority","待核对授权")],
      [copy("Owner receipt due","责任人签收时限"),o.due_at?time(o.due_at):strings[lang].notRecorded],
      [copy("Remediation due","处置期限"),o.repair_due_at?time(o.repair_due_at):strings[lang].notRecorded]
    ]));
    let hint=copy("Check the active task, evidence and authorization before assigning this case.","请先核对当前任务、依据和授权，再分派案件。");
    if (d.state==="received") hint=copy("The owner timer has stopped. Remediation, independent verification and follow-up are still tracked separately.",
      "签收计时已停止。处置、独立复核和随访仍需分别跟进。");
    else if (o.current && d.accepted) hint=copy("The designated recipient must open Handoff summary and confirm this evidence.",
      "已接手。请指定签收人打开「交接摘要」核对并确认收到本轮依据。");
    else if (o.current) hint=copy("The designated recipient must acknowledge the assignment before reviewing the evidence.",
      "请指定签收人先确认接手，再核对交接摘要。");
    else if (o.recipient) hint=copy("Assign this check to the registered recipient. A prior receipt cannot be reused.",
      "请将本轮检查分派给登记的签收人。先前回执不能沿用。");
    box.append(make("p",hint),link(copy("Review owner timers","查看签收时限"),"#checks","case-link"));
  } else if (["assigned","stale","opened"].includes(d.state)) {
    box.append(make("p",copy("Open Handoff summary to confirm receipt of this evidence. The work decision stays separate.",
      "打开「交接摘要」核对依据并确认收到。确认回执不会改变案件判断。")));
  }
  const history=make("details");
  history.append(make("summary",copy("Delivery timeline","交接时间线")));
  const rows=[[copy("Observation in report","报告内观测"),d.observed_at],[copy("Known through","取证截止"),d.known_at],
    [copy("Local publication","本机发布"),d.published_at],[copy("Assignment","分派"),d.assigned_at],
    [copy("Summary opened","查看本轮依据"),d.opened_at],[copy("Evidence receipt","确认收到"),d.received_at]];
  if (d.previous_receipt_at) rows.push([copy("Previous receipt · excluded","历史回执 · 已排除"),d.previous_receipt_at]);
  history.append(attributes(rows.map(([label,value])=>[label,value?time(value):strings[lang].notRecorded])),
    make("small",copy("Source change time and staff effort are unknown. This records local actions only.",
      "原始变更时刻和实际工时未知。这里仅记录本机操作。"),"muted"));
  if (d.elapsed_ms!==undefined) history.append(make("p",copy("Local publication to receipt","本机发布至确认")+" · "+d.elapsed_ms+" ms"));
  if (d.observed_elapsed_ms!==undefined) history.append(make("p",copy("Observation to receipt","报告内观测至确认")+" · "+d.observed_elapsed_ms+" ms"));
  box.append(history);
  return box;
}

function handoffPanel(c) {
  const p = panel(copy("Case handoff", "案件交接"));
  p.classList.add("handoff");
  if (c.delivery) p.append(deliveryDetail(c.delivery));
  // The latest version guards every write, even when it belongs to an earlier round.
  const latest = c.handoffs?.[0];
  const current = currentAssignment(c, latest);
  if (latest?.owner_changed) {
    const change = make("p", copy("Deployment ownership changed or needs evidence. Check the current owner and assign again.", "部署归属已变更或待补证。请核对当前负责人并重新分派。"));
    change.dataset.handoff = "owner-changed";
    p.append(change);
  }
  const owner = c.delivery?.owner;
  p.dataset.assignment = current?.status || "unassigned";
  if (current) {
    const info = attributes([[copy("Assignee", "接手人"), current.assignee], [copy("Handoff", "进度"), assignmentInfo(c, current)],
      [owner?copy("Remediation due","处置期限"):copy("Due", "到期"), time(current.due_at)], [copy("Reference", "交接编号"), current.reference]]);
    info.dataset.handoff = "current";
    p.append(info);
  } else if (latest && !c.delivery) {
    const pending = make("strong", deliveryStatus("assignment"));
    pending.dataset.handoff = "pending";
    p.append(pending);
  }
  if (permitted("operate") && (!owner || owner.can_accept || (owner.can_assign && !owner.current))) {
    const form = make("div", undefined, "handoff-controls");
    const title = copy("Assignee ID", "接手人 ID");
    const choose = latest && !current && !owner;
    const candidates = (workspace.assignees || []).map(n => [n, n]);
    if (choose) candidates.unshift(["", copy("Choose an assignee", "选择本轮接手人")]);
    const assignee = workspace.protected ? selectFilter(title, candidates) :
      inputField(title, choose ? "" : current?.assignee || c.owner || workspace.actor.name);
    assignee.field.dataset.handoff = "assignee";
    if (workspace.protected) {
      assignee.field.required = true;
      const selected = workspace.assignees?.includes(current?.assignee) ? current.assignee : workspace.actor.name;
      assignee.field.value = choose ? "" : selected;
      if (owner) {
        assignee.field.value=owner.recipient || "";
        assignee.field.disabled=true;
      }
    }
    const due = inputField(copy("Due in hours", "处置时限（小时）"), 24, "number");
    due.field.min = 1;
    due.field.max = 8760;
    const ref = inputField(copy("Work reference", "交接编号"), "");
    ref.field.placeholder = "OPS-42";
    const response = make("p", "", "results");
    response.setAttribute("role", "status");
    async function save(action) {
      if (busy || !ref.field.reportValidity()) return;
      if (action === "assign" && (!assignee.field.reportValidity() || !due.field.reportValidity())) return;
      const cmd = {action, reference: ref.field.value.trim(), version: latest?.version || 0, expected_round:c.lifecycle?.round};
      if (c.kind === "ingress" || c.kind === "supply") cmd.expected_owner = c.owner || "";
      if (action === "assign") {
        cmd.assignee = assignee.field.value.trim();
        cmd.due_at = owner?.repair_due_at || new Date(Date.now() + Number(due.field.value) * 3600000).toISOString();
      }
      busy = true;
      const generation = accessGeneration;
      try {
        await submit("/api/cases/" + c.id + "/handoff", JSON.stringify(cmd));
        requireCurrentAccess(generation);
        busy = false;
        await render();
      } catch (error) {
        response.textContent = error.message==="case round changed, refresh the case"
          ? copy("This case reopened. Refresh and check the current round before assigning it.","案件已重开。请刷新并核对本轮依据后再分派。")
          : error.message==="case owner changed, refresh the case"
          ? copy("Deployment ownership changed. Refresh and check the current owner before assigning it.", "部署归属已变更。请刷新并核对当前负责人后再分派。")
          : error.message;
      } finally { if (generation === accessGeneration) busy = false; }
    }
    if (!owner?.can_accept) {
      form.append(assignee.wrap);
      if (!owner?.repair_due_at) form.append(due.wrap);
    }
    form.append(ref.wrap);
    if (!owner?.can_accept) form.append(button(current ? copy("Reassign", "改派") : copy("Assign", "分派"), () => save("assign"), true));
    if (owner ? owner.can_accept : current?.status === "assigned" && (!workspace.protected || current.assignee === workspace.actor.name)) {
      form.append(button(copy("Acknowledge", "确认接手"), () => save("acknowledge")));
    }
    p.append(form, response);
  }
  if (c.handoffs?.length) {
    const log = make("details");
    log.dataset.handoff = "history";
    log.append(make("summary", copy("Handoff history", "交接历史") + " · " + c.handoffs.length));
    for (const h of c.handoffs) {
      const previous = h.round !== c.lifecycle?.round;
      const round = h.round ? copy("Round ", "轮次 ") + h.round : copy("Earlier assignment", "历史分派");
      const entry = make("p", [round, time(h.updated_at), h.actor, h.status === "assigned" ? copy("assigned", "分派") : copy("acknowledged", "确认接手"), h.assignee, h.reference].join(" · "));
      if (h.owner_ref) entry.append(" · ", copy("Owner then ", "当时负责人 ") + h.owner_ref);
      if (h.owner_pending) entry.append(" · ", copy("Owner then unknown", "当时负责人待补证"));
      const label = previous ? copy("Previous round due", "上轮到期") : copy("Due", "到期");
      const deadline = make("small", label + " · " + time(h.due_at), "muted");
      if (previous) deadline.dataset.handoff = "previous-due";
      entry.append(" · ", deadline);
      log.append(entry);
    }
    p.append(log);
  }
  return p;
}

function auditPage(log,status) {
  const {wrap} = page(copy("Activity log", "操作日志"), copy("Latest 256 recorded actions. Total recorded ", "展示最近 256 项操作，已记录总数为 ") + log.total);
  const grid = table([copy("Time (UTC)", "时间（UTC）"), copy("Actor", "操作人"), copy("Action", "动作"), copy("Target", "对象"), strings[lang].subject], "audit-table");
  const names = {sample: "加载样例", import: "导入报告", verify: "复算", assign: "分派", acknowledge: "确认接手", material: "下载复核材料", original: "读取原件", analysis: "核对输入", regression_pack: "导出评测回放包"};
  if (workspace.protected && workspace.persistent) wrap.append(auditTransfer(status));
  const delivery={
    audit_pending:copy("Audit page exported","导出审计记录页"),
    audit_failed:copy("Handoff failed","记录交付失败"),
    audit_retried:copy("Handoff retried","重试审计交付"),
    audit_acknowledged:copy("Receipt matched","已核对审计回执"),
    regression_pack:copy("Export regression replay","导出评测回放包")
  };
  names.dispatch = "入口检查";
  names.advisory = "载入公告";
  names.seen = "标为已读";
  names.exception = "核对限时例外";
  names.refund = "退款复算";
  names["refund-report"] = "读取退款复算结果";
  names.brief = "生成交接摘要";
  for (const item of log.entries || []) {
    const row = grid.body.insertRow();
    row.insertCell().textContent = time(item.at.replace(/\.\d+Z$/, "Z"));
    row.insertCell().textContent = item.actor + " · " + item.role;
    const receipt=item.action==="acknowledge" && ["evidence-receipt/v1","evidence-receipt/v2"].includes(item.target);
    row.insertCell().textContent = receipt ? copy("Confirmed evidence receipt","确认收到本轮依据") : Object.hasOwn(delivery,item.action) ? delivery[item.action] : copy(item.action,names[item.action] || item.action);
    row.insertCell().textContent = item.target || "+" + (item.added || 0);
    const c = workspace.cases.find(c => c.id === item.case_id);
    const cell = row.insertCell();
    if (c) cell.append(link(c.subject, "#case/" + c.id));
    for (const td of row.cells) td.dataset.label = row.closest("table").tHead.rows[0].cells[td.cellIndex].textContent;
  }
  const p = make("section", undefined, "panel");
  p.append(log.entries?.length ? grid.wrap : make("p", copy("No actions recorded yet.", "尚无操作记录。"), "empty"));
  wrap.append(p);
  return wrap;
}

// Keep credentials in the request header even for a protected download.
// No token is placed in a link, persistent browser storage or a report.
async function protectedDownload(event) {
  const a = event.target.closest("a");
  if (!workspace?.protected || !a?.getAttribute("href")?.startsWith("/api/")) return;
  event.preventDefault();
  const generation = accessGeneration;
  try {
    const path = a.getAttribute("href");
    const response = await localRequest(path);
    if (!response.ok) throw new Error("HTTP " + response.status);
    const file = await response.blob();
    requireCurrentAccess(generation);
    const url = URL.createObjectURL(file);
    const download = link("", url);
    download.download = path.includes("/refund/handoff/") ? "refund-handoff.json" : path.startsWith("/api/priority/template/") ? "priority-context.json" : path.endsWith("/alternate") ? path.split("/")[3]+"-alternate.json" : path.includes("/exception/example/") ? "exception-sample.json" : path.endsWith("/refund/sample") ? "refund-input.json" : path.endsWith("/material") ? "review-input.json" : path.endsWith("/sample") ? path.split("/")[3] + "-sample.json" : "go-report.json";
    download.click();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  } catch (err) {
    if (generation === accessGeneration && workspace) main.prepend(make("p", err.message, "notice"));
  }
}
document.addEventListener("click", protectedDownload);
