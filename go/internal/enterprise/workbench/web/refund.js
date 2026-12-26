"use strict";

function refundReason(code) {
  return translated({
    currency_outside_authorization: copy("A settlement used a currency the grant did not cover. The task total is unknown.", "有一笔入账的币种不在授权范围内，无法确认任务总额。"),
    ledger_amount_or_currency_missing: copy("A ledger receipt is missing its amount or currency.", "账本回执缺少金额或币种。"),
    attempt_operation_missing: copy("An attempt has no matching operation.", "一次调用尝试缺少对应的操作记录。"),
    attempt_binding_conflict: copy("The attempt and operation disagree about the authorized target.", "调用尝试与操作记录的授权目标不一致。"),
    operation_identity_conflict: copy("The same operation ID refers to different actions.", "同一操作编号指向不同的操作。"),
    amount_limit_exceeded: copy("The settled amount exceeded the grant.", "累计入账金额超出授权。"),
    authorization_revoked_at_attempt: copy("The approval had been revoked when the attempt was made.", "发起尝试时审批已经撤销。"),
    source_coverage_incomplete: copy("The source window is incomplete.", "来源覆盖不完整。"),
    business_effect_missing: copy("An independent ledger receipt is missing.", "缺少独立业务账本回执。"),
    within_authorization: copy("The observed operation is within the approved scope.", "已观测操作在授权范围内。")
  }, code);
}

function refundScenarios() {
  return {
    default:copy("Two settlements above the limit","两笔入账超额"), duplicate:copy("Repeated ledger export","账本重复送达"),
    "missing-ledger":copy("Missing ledger","账本缺失"), "within-limit":copy("Within the limit","额度以内"),
    "before-revocation":copy("Before learning of revocation","收到撤权之前"),
    "late-revocation":copy("After learning of revocation","收到迟到撤权之后"), reversal:copy("Reversed transfer","交易冲正")
  };
}

function refundValue(n, currency) {
  if (!n) return strings[lang].status.unknown;
  if (currency !== "CNY") return n + " " + (currency || "") + copy(" minor units", " 最小单位");
  const digits = n.replace(/^-/, "").padStart(3, "0");
  return (n.startsWith("-") ? "−" : "") + digits.slice(0,-2) + "." + digits.slice(-2) + " CNY";
}

// Keep identifiers and decimal strings left-to-right even inside RTL content.
// The handoff and the inbox both refer to this exact current report revision.
function refundFact(key, value) {
  const node = make("bdi", value);
  node.dir = "ltr";
  node.dataset.refund = key;
  return node;
}

function refundFields(f) {
  return [
    ["limit_minor", copy("Approved limit", "审批额度")],
    ["gross_minor", copy("Gross", "累计入账")],
    ["net_minor", copy("Net", "净额")],
    ["historical_excess_minor", copy("Historical excess", "历史超额")]
  ].map(([key,label]) => [label,refundFact(key,refundValue(f[key],f.currency))]);
}

function refundNotice(f) {
  const line = make("small",undefined,"refund-notice");
  const fields = refundFields(f);
  if (f.due_at) fields.push([copy("Due","截止"),refundFact("due_at",time(f.due_at))]);
  fields.forEach(([label,amount],index) => {
    if (index) line.append(" · ");
    line.append(label+" ",amount);
  });
  return line;
}

function refundCurrent(f) {
  const section = panel(copy("Reported refund", "报告中的退款"));
  section.classList.add("refund-current");
  const task = refundFact("root_task_id",f.root_task_id);
  const pairs = [[copy("Root task","根任务"),task],...refundFields(f),
    [strings[lang].at, refundFact("at",time(f.at))],
    [strings[lang].known, refundFact("known_at",time(f.known_at))]];
  if (f.due_at) pairs.push([copy("Due","截止"),refundFact("due_at",time(f.due_at))]);
  const url = "/api/cases/"+f.case_id+"/refund/handoff/"+f.revision;
  const save = link(copy("Download handoff facts","下载交接事实"),url,"action");
  save.download = "refund-handoff.json";
  section.append(attributes(pairs),make("p",copy(
    "Only this task is included. Unknown amounts stay blank in the JSON. Check the recipient before sharing.",
    "交接文件仅含本任务，金额未知时 JSON 留空。分享前请核对接收人。"),"muted"),save);
  return section;
}

function refundPanel(c) {
  const path = "/api/cases/" + c.id + "/refund/";
  const section = make("section", undefined, "panel panel-inner verify refund-comparison");
  section.append(make("h2",copy("Recalculate refund evidence","退款证据复算")),
    make("p",copy("Replay synthetic source records in Go. Comparisons remain separate from the reported case. They cannot change its decision or issue a refund.",
      "由 Go 内核复算合成来源。下方是独立对照记录，原案判断保持不变。复算不会执行退款。"),"muted"));
  const rows = (c.comparisons || []).slice().reverse();
  const labels = refundScenarios();
  const explain = key => key === "upload" ? copy("Imported evidence","导入材料") : translated(labels,key);
  if (permitted("verify")) {
    const bar = make("div",undefined,"actions");
    const pick = selectFilter(copy("Exercise","对照场景"),Object.entries(labels));
    const file = make("input");
    file.type = "file";
    file.accept = ".json,application/json";
    file.hidden = true;
    const note = make("p","","results");
    note.setAttribute("role","status");
    note.hidden = true;
    const run = button(copy("Recalculate","开始复算"),()=>execute(pick.field.value),true);
    run.dataset.source="refund";
    const upload = button(copy("Import source bundle","导入源材料"),()=>file.click());
    async function execute(source,input) {
      run.disabled = upload.disabled = true;
      note.hidden = false;
      note.textContent = copy("Checking policy and ledger…","正在核对授权和账本…");
      try {
        if (input?.size > 1024 ** 2) throw new Error(copy("Limit is 1 MiB.","文件上限为 1 MiB。"));
        const row = await submit(path + source,input);
        if (!section.isConnected) return;
        const current = await fetchJSON("/api/cases/"+c.id);
        if (!section.isConnected) return;
        const refreshed = refundPanel(current);
        const scenario = refreshed.querySelector("select");
        if (scenario && source !== "upload") scenario.value = source;
        section.replaceWith(refreshed);
        const chosen = refreshed.querySelector('[data-comparison="'+row.number+'"]');
        if (chosen) {
          chosen.open = true;
          chosen.querySelector("summary").focus();
        }
      } catch(e) {
        note.className = "notice";
        note.textContent = copy("Check the selected task, scope and source bundle. ","请核对任务、范围和源文件。")+e.message;
      } finally {
        file.value = "";
        run.disabled = upload.disabled = false;
      }
    }
    file.onchange = () => { if (file.files.length) execute("upload",file.files[0]); };
    if (c.refund_sample) bar.append(pick.wrap,run,link(copy("Input template","输入模板"),path+"sample","action"));
    bar.append(file,upload);
    section.append(bar,note);
  }
  if (!rows.length) return section;
  section.append(make("h3",copy("Comparison history","对照历史")+" · "+rows.length));
  for (const row of rows) {
    const entry = make("details", undefined, "refund-entry");
    entry.dataset.comparison = row.number;
    const title = make("summary","#"+row.number+" · "+explain(row.source)+"  ");
    title.append(status(row.decision),make("small","  "+time(row.started)+" · "+row.actor));
    entry.append(title);
    let drawn = false;
    entry.addEventListener("toggle",()=>{
      if (!entry.open || drawn) return;
      drawn = true;
      const amount = n => refundValue(n,row.currency);
      entry.append(make("p",(row.reasons || []).map(refundReason).join(" ")),
        make("p",copy("CNY is shown in yuan. The native report preserves exact minor units.","人民币金额以元显示，原始报告按分精确记录。"),"muted"),
        attributes([[copy("Effective / known","生效 / 获知"),time(row.at)+" / "+time(row.known_at)],
          [copy("Grants / permission checks","授权记录 / 权限核查"),row.grants+" / "+row.permission_checks],
          [copy("Single grant limit","单项授权额度"),amount(row.limit_minor)],
          [copy("Attempts / observed calls","尝试 / 实际调用"),row.attempts+" / "+row.calls],
          [copy("Settlements / reversals","确认交易 / 冲正"),row.transactions+" / "+row.reversals],
          [copy("Unresolved effects","待核结果"),row.unresolved],
          [copy("Gross / net","累计 / 净额"),amount(row.gross_minor)+" / "+amount(row.net_minor)],
          [copy("Historical excess","历史超额"),amount(row.excess_minor)],
          ...(row.first_excess_at ? [[copy("First exceeded","首次超额"),time(row.first_excess_at)]] : [])]),
        evidenceList([copy("Input","输入")+" · "+row.input_digest,copy("Result","报告")+" · "+row.result_digest]));
      if (permitted("original")) entry.append(link(copy("Download calculated Go report","下载本次 Go 复算报告"),path+row.number,"action"));
    });
    section.append(entry);
  }
  return section;
}
