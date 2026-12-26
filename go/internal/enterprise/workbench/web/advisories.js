"use strict";

async function readHandoffBrief(id, mode) {
  const data = await fetchJSON("/api/cases/" + id + "/brief", {
    cache: "no-store", headers: {"X-CatchClaw-Brief":mode}
  });
  if (data?.case_id !== id || !Number.isSafeInteger(data.round) || data.round < 1 ||
      typeof data.owner !== "string" || typeof data.assignee !== "string" ||
      !["decision","zh","en"].every(key => typeof data[key] === "string" && data[key].length) ||
      !/^sha256:[a-f0-9]{64}$/.test(data.content_revision)) {
    throw new Error(copy("Unable to check this summary.", "无法核对本次摘要。"));
  }
  return data;
}

// Receipt permission and confirmation history can change without changing
// what the operator is allowed to share. Check both translations as a pair.
function sameHandoffBrief(a, b) {
  return ["case_id","round","decision","owner","assignee","zh","en","content_revision"]
    .every(key => a[key] === b[key]);
}

function briefButton(id, context) {
  const trigger = button(copy("Handoff summary", "交接摘要"), async () => {
    if (trigger.disabled || !trigger.isConnected || main.getAttribute("aria-busy") === "true") return;
    const generation = accessGeneration, seq = request, origin = location.hash;
    const current = () => trigger.isConnected && generation === accessGeneration && seq === request && origin === location.hash;
    context?.lock(trigger);
    trigger.disabled = true;
    try {
      const data = await readHandoffBrief(id, "open");
      if (!current()) return;
      const refresh = data.confirmation && permitted("operate");
      const {dialog, settle} = briefDialog(id, data, generation, refresh);
      dialog.onclose = async () => {
        dialog.remove();
        if (context || refresh) await settle();
        if (!current()) return;
        if (dialog.returnValue === "current") {
          const route = context?.route || "#case/" + id;
          if (location.hash === route) await render("route");
          else location.hash = route;
          return;
        }
        if (context) await context.resume();
        else if (refresh) {
          await render();
          if (generation !== accessGeneration || seq + 1 !== request || origin !== location.hash) return;
          const detail = main.querySelector(".delivery-detail");
          if (detail) focusOutcome(detail);
        }
      };
      main.append(dialog);
      dialog.showModal();
    } catch (error) {
      if (!current()) return;
      if (context) await context.resume(error);
      else trigger.insertAdjacentElement("afterend",make("small",error.message,"notice"));
    } finally { if (!context) trigger.disabled = false; }
  });
  trigger.dataset.handoffSummary = id;
  return trigger;
}

// Only the dialog's presentation changes. Hold the original case, revision
// and confirmation state until it closes and the caller checks them again.
function briefDialog(id, data, generation, mayConfirm) {
  let language = lang;
  const local = (en, zh) => language === "zh" ? zh : en;
  const dialog = make("dialog", undefined, "brief");
  const title = make("h2");
  const instruction = make("p", undefined, "muted");
  const saved = make("p", undefined, "notice");
  saved.setAttribute("role", "status");
  const text = make("textarea");
  text.readOnly = true;
  const actions = make("div", undefined, "actions");
  const result = make("span", "", "muted");
  result.setAttribute("role", "status");
  const copyResult = make("span", "", "muted");
  copyResult.setAttribute("role", "status");
  copyResult.hidden = true;
  let failed = false;
  let receipt = data.confirmed && {...data.confirmed, owner: !!data.confirmation?.owner};

  let attempt = 0, state = "ready", writing = false;
  // A user can dismiss the dialog before a comparison or receipt reaches
  // the journal. Wait for those requests, never for clipboard permission.
  const pending = new Set();
  async function audited(operation) {
    pending.add(operation);
    try { return await operation; }
    finally { pending.delete(operation); }
  }
  let manual;
  const active = () => generation === accessGeneration && dialog.open && dialog.isConnected;
  const blocked = () => state === "stale" || state === "unavailable";
  const copyText = button("", () => copySelection(0, text.value.length), true);
  copyText.dataset.briefCopy = "true";
  const switchLanguage = button("", () => {
    attempt++;
    manual = undefined;
    if (!blocked()) state = "ready";
    language = language === "zh" ? "en" : "zh";
    present();
  });
  switchLanguage.dataset.briefLanguage = "true";
  const currentCase = button("", () => dialog.close("current"));
  currentCase.dataset.briefRefresh = "true";
  const close = button("", () => dialog.close());
  actions.append(copyText, switchLanguage);
  let confirm;
  if (mayConfirm && !receipt) {
    confirm = button("", async () => {
      confirm.disabled = true;
      try {
        requireCurrentAccess(generation);
        const stamp = await audited(submit("/api/cases/" + id + "/receipt", JSON.stringify({revision:data.confirmation.revision})));
        requireCurrentAccess(generation);
        if (!active()) return;
        receipt = {...data.confirmation, at:stamp.at};
        confirm.dataset.confirmed = "true";
        confirm.hidden = true;
        present();
        saved.tabIndex = -1;
        saved.focus();
      } catch {
        failed = true;
        showFailure();
      }
    });
    confirm.dataset.confirmReceipt = "true";
    actions.append(confirm);
  }
  actions.append(currentCase, close, result, copyResult);

  function copyFeedback() {
    const checking = state === "checking";
    copyText.disabled = checking || writing || blocked();
    currentCase.hidden = !blocked();
    currentCase.textContent = local("View current case", "查看当前案件");
    copyResult.dataset.briefCopyStatus = state;
    copyResult.hidden = state === "ready" || blocked();
    copyResult.textContent = checking ? local("Checking current evidence…", "正在核对当前证据…") :
      state === "copied" ? local("Copied", "已复制") :
      state === "manual" ? local("Text selected. Copy it with your keyboard.", "已选中文本，请使用键盘复制。") : "";
  }

  async function copySelection(start, end) {
    if (!active() || copyText.disabled || start >= end) return;
    const sequence = ++attempt, requested = language;
    const valid = () => active() && sequence === attempt && requested === language;
    manual = undefined;
    state = "checking";
    copyFeedback();
    async function recheck() {
      let latest;
      try {
        latest = await audited(readHandoffBrief(id, "compare"));
      } catch {
        // Never select the old text as a fallback after a failed read.
      }
      if (!valid()) return false;
      if (latest && sameHandoffBrief(data, latest) && text.value === data[requested]) return true;
      state = latest ? "stale" : "unavailable";
      present();
      currentCase.focus();
      return false;
    }
    if (!await recheck() || !valid()) return;
    writing = true;
    try {
      await navigator.clipboard.writeText(data[requested].slice(start, end));
      if (valid()) state = "copied";
    } catch {
      // A browser permission prompt can outlive the reviewed evidence.
      if (valid() && await recheck() && valid()) {
        state = "manual";
        manual = {start, end};
        text.focus();
        text.setSelectionRange(start, end);
      }
    } finally {
      writing = false;
      if (active()) copyFeedback();
    }
  }

  // Native keyboard/context-menu copies follow the same check. The exact
  // selection prepared after a clipboard refusal is available once.
  text.addEventListener("copy", event => {
    const start = text.selectionStart, end = text.selectionEnd;
    if (active() && state === "manual" && manual?.start === start && manual.end === end && text.value === data[language]) {
      manual = undefined;
      state = "ready";
      copyFeedback();
      return;
    }
    event.preventDefault();
    void copySelection(start, end);
  });
  text.addEventListener("blur", () => {
    if (state !== "manual") return;
    manual = undefined;
    state = "ready";
    copyFeedback();
  });

  function showFailure() {
    if (failed) result.textContent = local("Reopen the summary and check the assignment and authorization.",
      "请重新打开摘要，核对最新分派和接收授权。");
  }

  function present() {
    dialog.lang = language === "zh" ? "zh-Hans" : "en";
    title.textContent = local("Handoff summary", "交接摘要");
    dialog.setAttribute("aria-label", title.textContent);
    text.setAttribute("aria-label", title.textContent);
    instruction.textContent = data.confirmation?.owner && !receipt ?
      local("Confirm only after checking this evidence. This stops the owner timer for this local check. It does not verify a repair or close the case.",
        "请核对本轮依据后签收。签收只停止本机这一项的责任人计时，修复仍需独立复核，案件不会自动关闭。") :
      local("Only this case is included. Check the recipient before sharing.", "仅包含当前案件。交接前请核对接收人。");
    if (blocked()) {
      instruction.textContent = state === "stale"
        ? local("Previous summary. This case changed. Nothing was copied. Open the current case before sharing.",
          "历史摘要。案件已经变化，未复制。请先查看当前案件再交接。")
        : local("Unable to verify the current summary or access. Nothing was copied. Reopen the case to retry.",
          "无法核对当前摘要或访问权限，未复制。请重新打开案件后再试。");
      instruction.className = "notice";
      instruction.setAttribute("role", "alert");
      instruction.dataset.briefWarning = state;
      if (confirm) confirm.disabled = true;
      if (state === "unavailable") {
        text.value = "";
        text.hidden = true;
        saved.replaceChildren();
        receipt = undefined;
      }
    }
    if (!text.hidden && text.value !== data[language]) {
      text.value = data[language];
      text.setSelectionRange(0, 0);
      text.scrollTop = 0;
    }
    copyFeedback();
    switchLanguage.textContent = local("中文", "English");
    switchLanguage.lang = local("zh-Hans", "en");
    copyText.textContent = local("Copy text", "复制摘要");
    close.textContent = local("Done", "完成");
    if (confirm) confirm.textContent = data.confirmation.exercise ?
      local("Confirm in exercise", "演练确认收到") : local("Confirm evidence received", "确认收到本轮依据");
    showFailure();
    saved.hidden = !receipt;
    if (!receipt) return;
    saved.dataset.briefReceipt = "confirmed";
    const label = receipt.owner ?
      local("Receipt recorded. Remediation and follow-up remain separate", "已签收。本轮处置与随访仍需分别完成") :
      receipt.exercise ? local("Confirmed in exercise", "已在演练中确认") :
        local("Evidence receipt confirmed", "已确认收到本轮依据");
    const revision = make("code", receipt.revision.slice(0,19));
    revision.title = receipt.revision;
    saved.replaceChildren(label + " · " + time(receipt.at) + local(" · Version ", " · 版本 "), revision);
  }
  present();
  dialog.append(title, instruction, saved, text, actions);
  return {dialog, settle: () => Promise.allSettled(pending)};
}

function advisoryCoverage(wrap,picker,data) {
  if (!data.supply_total) return;
  const rows=data.unmatched||[];
  const linked=data.supply_total-rows.length;
  picker.append(make("p",copy(
    `Workspace supply cases · ${data.supply_total} total · ${linked} linked to advisories · ${rows.length} unmatched`,
    `工作区供应链案件 · 共 ${data.supply_total} 项 · 已关联公告 ${linked} 项 · 未匹配 ${rows.length} 项`),"muted"));
  if (!rows.length) return;
  const section=make("details",undefined,"panel panel-inner advisory-unmatched");
  section.open=rows.length<=3;
  section.append(make("summary",copy("Cases without an exact advisory match","尚未匹配公告的案件")+" · "+rows.length),
    make("p",copy("These cases sit outside all advisory totals. Check each deployment’s binding and supplier evidence.",
      "以下案件单独列出，未计入任何公告。请逐案核实部署绑定和供应商依据。"),"muted"));
  for (const item of rows) {
    const row=make("div",undefined,"actions");
    row.dataset.case=item.case_id;
    const open=link(item.subject,"#case/"+item.case_id,"case-link");
    open.title=item.case_id;
    const reason=item.reason==="advisory_id_missing" ? copy("Missing advisory ID","缺少公告编号") :
      copy("Exact match unconfirmed","缺少精确匹配依据");
    row.append(open,make("small",reason+" · "+item.case_id.slice(0,12)));
    section.append(row);
  }
  wrap.append(section);
}

function advisoryCounts(group) {
  const t=strings[lang];
  const fields=[
    ["total",copy("Deployments","部署")],
    ["affected",copy("Affected incl. reopened","受影响（含重开）")],
    ["pending",t.pending],
    ["ready",t.status.ready_to_close],
    ["monitoring",copy("Monitoring","持续观察")]
  ];
  const row=statCards(fields.map(([key,label])=>[label,group[key]??t.notRecorded]));
  row.classList.add("advisory-counts");
  fields.forEach(([key],i)=>{row.children[i].dataset.disposition=key;});
  return row;
}

function advisoryPage(data, selected) {
  const t = strings[lang];
  const {wrap} = page(copy("Supplier advisories","供应链公告"),copy(
    "Find the exact product and origin. Verify each deployment against its own running version and observation time.",
    "按产品、发布方和分发来源核对公告。每个部署独立判断，分别显示运行版本与最后观测时间。"));
  const groups=data.groups||[];
  const active=groups.find(g=>g.id===selected)||groups.find(g=>g.advisory_id==="DEMO-MCP-01")||groups[0];
  const actions=make("div",undefined,"actions");
  const picker=make("section",undefined,"panel panel-inner");
  if (permitted("operate") && data.next) {
    const stages={discovery:copy("1 · Load discovery","1 · 载入发现"),upgrade:copy("2 · Verify upgrade","2 · 载入升级复核"),rollback:copy("3 · Load rollback","3 · 载入回退")};
    const demo=button(stages[data.next], async () => {
      demo.disabled=true;
      try {
        await submit("/api/advisories/sample/"+data.next);
        if (!demo.isConnected) return;
        if (location.hash!=="#advisories") location.hash="#advisories";
        else await render();
      } catch(e) {
        demo.disabled=false;
        picker.append(make("p",e.message,"notice"));
      }
    },true);
    demo.dataset.stage=data.next;
    actions.append(demo);
    picker.append(make("h2",copy("Walk through DEMO-MCP-01","演练 DEMO-MCP-01")),
      make("p",copy("Load the original Go reports one step at a time. Existing evidence stays in the workspace.", "依次载入三份 Go 报告，已有证据保留在当前工作区。"),"muted"));
  }
  if (active) {
    const options = groups.map(g=>[g.id,[g.advisory_id,g.product_ref,g.publisher_ref,g.origin_ref,g.scope.tenant_id,g.scope.region,g.scope.environment,g.scope.connector].join(" · ")]);
    const select = selectFilter(copy("Advisory and scope","公告与范围"),options);
    select.field.value=active.id;
    select.field.onchange=()=>{location.hash="#advisories/"+select.field.value;};
    actions.append(select.wrap);
  }
  picker.append(actions);
  wrap.append(picker);
  advisoryCoverage(wrap,picker,data);
  if (!active) {
    if (!data.supply_total && (!data.next || !permitted("operate"))) picker.append(make("p",copy("No matched bulletin.","尚无匹配公告。"),"muted"));
    return wrap;
  }
  const summary=panel(active.advisory_id+" · "+active.product_ref);
  summary.classList.add("advisory-heading");
  summary.append(make("p",[active.publisher_ref,active.origin_ref,scope(active.scope)].join(" / "),"muted"));
  const versions=make("div",undefined,"actions");
  for(const item of active.releases||[]) versions.append(richCell(status(item.state),item.version));
  const states={active:copy("Active","有效"),withdrawn:copy("Withdrawn","已撤回"),unconfirmed:copy("Unconfirmed","未证实"),conflicting_reports:t.conflict};
  summary.append(attributes([[copy("Vendor statement","公告状态"),translated(states,active.status)],
    [copy("Source observed","来源观测"),time(active.vendor_at)],
    [copy("Vendor evidence cutoff","厂商声明取证截止时间"),time(active.vendor_known_at)],
    [copy("Listed releases","公告列明版本"),versions.childNodes.length?versions:t.notRecorded]]));
  wrap.append(summary,advisoryCounts(active));
  const list=make("section",undefined,"panel panel-inner");
  list.classList.add("advisory-work");
  list.append(make("h2",copy("Actions by deployment","逐部署处置")));
  if (active.monitoring) list.append(make("p",copy(
    "Keep monitoring vendor-fixed and unaffected versions. A closure recommendation requires independent verification.",
    "厂商列为已修复或不受影响的版本仍需持续观察。建议关单须先通过独立复核。"),"muted"));
  if(active.reopened) list.append(make("p",t.reopened+" · "+active.reopened,"notice"));
  for(const d of active.deployments) {
    const block=make("article",undefined,"deployment");
    block.dataset.case=d.case_id;
    block.dataset.action=d.action;
    const heading=make("div",undefined,"panel-title");
    heading.append(link(d.deployment_id,"#case/"+d.case_id,"case-link"),status(d.decision));
    const facts=make("div",undefined,"deployment-facts");
    for(const [name,value] of [[t.owner,d.owner],[t.labels.effective_version,d.version],[t.revision,d.revision],[copy("Last observation","最近观测"),time(d.observed_at)]]){
      facts.append(richCell(make("small",name),null));
      facts.lastChild.append(make("strong",value||t.notRecorded));
    }
    const nav=make("div",undefined,"actions");
    nav.append(link(t.details,"#case/"+d.case_id,"action"));
    if (d.verified_at)nav.append(link(t.reviewHistory,"#review/"+d.case_id,"action"));
    if (permitted("original"))nav.append(briefButton(d.case_id));
    block.append(heading,facts,make("p",copy(d.action_en,d.action_zh)));
    if (d.verified_at) block.append(make("small",[copy("Previous verification","已有复核"),d.verified_version,time(d.verified_at),d.business_check].filter(Boolean).join(" · "),"muted"));
    block.append(nav);
    list.append(block);
  }
  wrap.append(list);
  return wrap;
}
