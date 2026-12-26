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

function refundCase(id) {
  return fetchJSON("/api/cases/"+id,{cache:"no-store",headers:{"X-CatchClaw-Refund":"timeline"}});
}

function refundTimelineBinding(c, selected) {
  const b=c.refund_timeline;
  if (permitted("verify") && b && b.artifact===selected && b.artifact===c.events?.[0]?.artifact &&
      /^r[1-9][0-9]*$/.test(b.artifact) && [b.revision,b.original_digest].every(v=>/^sha256:[a-f0-9]{64}$/.test(v))) return b;
}

// Two separate series. Names and ordering belong to this synthetic exercise.
// Decisions, amounts, coverage and the comparison with replay come from Go.
function refundStages() {
  return {
    original:[
      ["attempted",copy("Two calls","两次调用")],
      ["first_settlement",copy("First settlement","第一笔入账")],
      ["second_settlement",copy("Second settlement","第二笔入账")],
      ["original",copy("Reported result","原案结果")]
    ],
    control:[
      ["balanced",copy("Within the limit","额度以内")],
      ["interrupted",copy("Ledger interrupted","账本断流")],
      ["reconciled",copy("Ledger reconciled","账本对账完成")],
      ["revoked",copy("Revocation received","收到迟到撤权")]
    ]
  };
}

function refundTimelineMatches(result, stages) {
  const count=n=>Number.isSafeInteger(n) && n>=0;
  const list=items=>Array.isArray(items) && items.every(s=>typeof s==="string" && s);
  return Object.entries(stages).every(([track,steps])=>{
    const rows=result[track];
    return Array.isArray(rows) && rows.length===steps.length && steps.every(([stage],i)=>{
      const row=rows[i];
      return row?.stage===stage && row.full_replay===true && row.currency==="CNY" &&
        ["satisfied","unknown","violated"].includes(row.decision) &&
        [row.at,row.known_at].every(s=>typeof s==="string" && Number.isFinite(Date.parse(s))) &&
        [row.generation,row.calls,row.transactions,row.unresolved,row.citations].every(count) &&
        [row.gross_minor,row.net_minor,row.excess_minor].every(n=>n===null || Number.isSafeInteger(n)) &&
        list(row.reasons) && list(row.gaps);
    });
  });
}

function refundCheckpoint(row,label,clock) {
  const card=make("li");
  card.dataset.refundStage=row.stage;
  const timestamp=make("time",new Date(row[clock]).toISOString().slice(11,19)+" UTC");
  timestamp.dateTime=row[clock];
  timestamp.dir="ltr";
  const heading=make("h5",label);
  const decision=status(row.decision);
  decision.dataset.refundDecision=row.decision;
  card.append(timestamp,heading,decision);

  const amount=value=>refundValue(value===null ? "" : String(value),row.currency);
  const amounts=attributes([
    [copy("Settlements","入账笔数"),String(row.transactions)],
    [copy("Gross","累计入账"),amount(row.gross_minor)],
    [copy("Excess","超额"),amount(row.excess_minor)]
  ]);
  amounts.classList.add("refund-amounts");
  card.append(amounts);

  const gaps=row.gaps;
  if (gaps.length) card.append(make("p",copy("Coverage gap · ","覆盖缺口 · ")+gaps.join(", "),"notice"));
  if (row.reasons.includes("business_effect_missing")) {
    card.append(make("p",row.transactions ? copy(
      "One receipt is still missing. The task total is unknown.",
      "另一笔仍缺账本回执，任务总额未知。") : copy(
      "A successful call does not prove settlement.",
      "调用成功不能证明资金已经到账。")));
  } else if (row.reasons.includes("authorization_revoked_at_attempt")) {
    card.append(make("p",copy("Approval had already been revoked at call time. The evidence arrived later.",
      "调用时审批已撤销，撤权证据较晚才送达。")));
  } else if (row.reasons.length) {
    card.append(make("p",row.reasons.map(refundReason).join(" ")));
  }

  const detail=make("details");
  detail.append(make("summary",copy("Evidence","证据")+" · "+row.citations),
    attributes([
      [copy("Effective through","业务截止"),time(row.at)],
      [copy("Known by","获知截止"),time(row.known_at)],
      [copy("Observed calls","实际调用"),String(row.calls)],
      [copy("Net","净额"),amount(row.net_minor)],
      [copy("Unmatched receipts","归属不明的回执"),String(row.unresolved)],
      [copy("Source gaps","断流来源"),gaps.join(", ") || copy("None","无")],
      [copy("Generation","事件库代数"),String(row.generation)],
      [copy("Full replay","全量回放"),copy("Matched","一致")]
    ]));
  card.append(detail);
  return card;
}

function refundTimelineResults(result, stages) {
  const heading=make("h4",copy("All eight checkpoints match full replay","八个时点均与全量回放一致"));
  heading.dataset.refundResult="matched";
  const sections=[heading,make("p",copy(
    "These are two separate synthetic examples. Never add their amounts. A match checks the calculation with the evidence available at that time.",
    "两组合成材料彼此独立，金额不能相加。一致只说明两种算法对当时可见证据的判断相同。"),"muted")];
  for (const [track,steps] of Object.entries(stages)) {
    const original=track==="original";
    const rows=result[track];
    const group=make("section");
    group.dataset.refundTrack=track;
    group.append(make("h4",original ? copy("Reported case · 60 + 60 CNY","原案 · 60 + 60 元") :
      copy("Independent comparison · 50 + 50 CNY","独立对照 · 50 + 50 元")));
    const note=original ? copy("Evidence known by ","固定获知截止时间为 ")+time(rows[0].known_at)+copy(
      ". Follow the business clock to see when settlements exceeded the 100 CNY limit.",
      "。按业务时间查看累计入账何时超过 100 元审批额度。") :
      copy("Business activity through ","固定业务截止时间为 ")+time(rows[0].at)+copy(
      ". Follow the evidence as it arrives. An interruption weakens coverage. It cannot erase a proven violation.",
      "。按获知时间查看新证据。断流只影响来源覆盖，已确认的违规仍然保留。");
    group.append(make("p",note,"muted"));
    const list=make("ol");
    list.setAttribute("role","list");
    list.setAttribute("aria-label",original ? copy("Effective times","业务时间") : copy("Evidence arrival times","获知时间"));
    rows.forEach((row,i)=>list.append(refundCheckpoint(row,steps[i][1],original?"at":"known_at")));
    group.append(list);
    sections.push(group);
  }
  const evidence=make("details",undefined,"refs");
  evidence.append(make("summary",copy("Original report digest","原案报告摘要")),make("code",result.original_digest));
  sections.push(evidence);
  return sections;
}

function refundTimeline(c, binding) {
  const panel=make("section",undefined,"refund-timeline");
  panel.dataset.refundTimeline="ready";
  const title=make("h3",copy("When did the refund exceed approval?","退款何时超出审批额度？"));
  const instruction=make("p",copy(
    "Compare settlement and evidence times in a temporary local event store. The store is removed after the check. No comparison is saved.",
    "用本机临时事件库对照入账和获知时间。核对结束即清理事件库，不新增对照历史。"),"muted");
  const notice=make("p","","muted");
  notice.setAttribute("role","status");
  notice.hidden=true;
  const content=make("div",undefined,"refund-series");
  content.id="refund-checkpoints";
  content.hidden=true;
  const show=copy("Compare refund timelines","核对退款轨迹");
  const open=button(show,read);
  open.dataset.refundAction="compare";
  open.setAttribute("aria-expanded","false");
  open.setAttribute("aria-controls",content.id);
  const reload=button(copy("Reload current case","重新打开当前案件"),()=>{
    const route="#case/"+c.id;
    if (location.hash===route) render("route");
    else location.hash=route;
  });
  reload.dataset.refundAction="reload";
  reload.hidden=true;
  const heading=make("div",undefined,"panel-title");
  heading.append(title,open);
  panel.append(heading,instruction,notice,content,reload);

  function unavailable(code) {
    const stale=code===409, retry=code===429 || code===503;
    panel.dataset.refundTimeline=stale?"stale":retry?"retry":"unavailable";
    content.replaceChildren();
    content.hidden=true;
    open.hidden=!retry;
    reload.hidden=retry;
    if (retry) open.textContent=copy("Retry timeline check","重新核对轨迹");
    notice.className="notice";
    notice.setAttribute("role","alert");
    if (code===429) notice.textContent=copy(
      "Another timeline check is running. Wait for it to finish, then retry.",
      "另一项轨迹核对正在进行。请等它完成后再试。");
    else if (code===503) notice.textContent=copy(
      "The local workbench could not complete the check. Try again later.",
      "本机工作台暂时无法完成核对。请稍后重试。");
    else if (stale) notice.textContent=copy(
      "This case changed. Reload it and check the latest report before trying again.",
      "案件已变化。请重新打开当前案件，核对最新报告后再试。");
    else notice.textContent=copy(
      "Could not verify all checkpoints. Reload the case and check your access and the original report.",
      "未能核对全部时点。请重新打开案件，确认当前权限和原始报告。");
    focusOutcome(notice);
  }

  async function read() {
    if (open.hidden || open.disabled || !panel.isConnected || !permitted("verify")) return;
    if (!content.hidden) {
      content.hidden=true;
      content.replaceChildren();
      open.textContent=show;
      open.setAttribute("aria-expanded","false");
      panel.dataset.refundTimeline="ready";
      open.focus();
      return;
    }
    const generation=accessGeneration, seq=request, origin=location.hash;
    const active=()=>panel.isConnected && generation===accessGeneration && seq===request &&
      location.hash===origin && permitted("verify");
    const matches=token=>token?.artifact===binding.artifact && token.revision===binding.revision &&
      token.original_digest===binding.original_digest;
    panel.dataset.refundTimeline="checking";
    open.disabled=true;
    notice.className="muted";
    notice.removeAttribute("aria-label");
    notice.setAttribute("role","status");
    notice.hidden=false;
    notice.textContent=copy("Checking both examples against full replay…","正在逐时点核对两组材料与全量回放…");
    try {
      const response=await localRequest("/api/cases/"+c.id+"/refund-timeline",{
        method:"POST",headers:{"X-CatchClaw-Session":"synthetic"},body:JSON.stringify(binding)
      });
      if (!active()) return;
      if (!response.ok) return unavailable(response.status);
      const result=await response.json();
      if (!active()) return;
      if (result?.case_id!==c.id || !matches(result)) return unavailable(409);
      const stages=refundStages();
      if (!refundTimelineMatches(result,stages)) return unavailable();
      // Another tab can publish a new report after calculation but before
      // this response arrives. Never show a superseded result on the old page.
      const current=await refundCase(c.id);
      if (!active()) return;
      if (current.id!==c.id || !matches(refundTimelineBinding(current,binding.artifact))) return unavailable(409);
      const parts=refundTimelineResults(result,stages);
      content.replaceChildren(...parts);
      notice.hidden=true;
      content.hidden=false;
      open.textContent=copy("Hide timelines","收起轨迹");
      open.setAttribute("aria-expanded","true");
      panel.dataset.refundTimeline="matched";
      focusOutcome(parts[0]);
    } catch {
      if (active()) unavailable();
    } finally { if (active()) open.disabled=false; }
  }
  return panel;
}

function refundPanel(c, selected) {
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
      const generation=accessGeneration, seq=request, origin=location.hash;
      const active=()=>section.isConnected && generation===accessGeneration && seq===request && origin===location.hash;
      run.disabled = upload.disabled = true;
      note.hidden = false;
      note.textContent = copy("Checking policy and ledger…","正在核对授权和账本…");
      try {
        if (input?.size > 1024 ** 2) throw new Error(copy("Limit is 1 MiB.","文件上限为 1 MiB。"));
        const row = await submit(path + source,input);
        if (!active()) return;
        const current = await refundCase(c.id);
        if (!active()) return;
        const refreshed = refundPanel(current,selected);
        const scenario = refreshed.querySelector("select");
        if (scenario && source !== "upload") scenario.value = source;
        section.replaceWith(refreshed);
        const chosen = refreshed.querySelector('[data-comparison="'+row.number+'"]');
        if (chosen) {
          chosen.open = true;
          chosen.querySelector("summary").focus();
        }
      } catch(e) {
        if (!active()) return;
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
    const binding=refundTimelineBinding(c,selected);
    if (binding) section.append(refundTimeline(c,binding));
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
