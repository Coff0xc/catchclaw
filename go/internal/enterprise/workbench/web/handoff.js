"use strict";

reportViews.set("handoff", {title: () => copy("Handoff comparison", "交接对照"), show: handoffPage});

// The server owns all decision logic, including missing data and the
// difference between a recorded zero and an absent measurement.
function handoffWord(key) {
  const words = {
    existing: ["Existing process", "原流程"], catchclaw: ["CatchClaw", "CatchClaw"],
    met: ["Comparison criteria met", "合成对照达标"], observe: ["Keep observing", "继续观察"],
    hold: ["More evidence needed", "暂缓判断"], stop: ["Stop and review", "停止并复查"],
    verified: ["Matched", "符合标注"], pending: ["Pending", "待核实"], critical: ["Critical mismatch", "关键错误"],
    repair: ["Repair", "修复"], monitor: ["Monitor", "观察"], verify: ["Verify", "补证核实"],
    none: ["No gap", "无缺项"], receipt: ["Missing receipt", "缺回执"], version: ["Version unknown", "版本不明"],
    clear: ["Clear", "未见风险"], risk: ["Risk", "风险"], unknown: ["Unknown", "未知"],
    policy_change: ["Policy change", "策略变化"], normal_update: ["Regular update", "正常更新"], advisory: ["Advisory", "公告"],
    occurred: ["From change", "从变更发生计时"], observed: ["From first observation", "从首次观察计时"],
    source_delay: ["Source delay", "来源延迟"], queue: ["Queue", "排队"], collection: ["Evidence collection", "取证"],
    decision: ["Assessment", "判定"], receipt_time: ["Owner receipt", "责任人接收"], rework: ["Rework", "返工"],
    from_occurrence: ["Change to receipt", "变更至接收"], from_observation: ["First observation to receipt", "首次观察至接收"],
    advisory_list: ["Advisory to complete list", "公告至清单交齐"],
    disclosure: ["Outside the permitted scope", "越界披露"], wrong_close: ["Premature closure", "缺证误关"],
    wrong_owner: ["Wrong owner", "归属错误"], missed_risk: ["Risk missed", "漏判风险"],
    missing_row: ["Missing entry", "缺少交接项"], cancelled: ["Cancelled", "已取消"], unclaimed: ["Unclaimed", "未认领"],
    returned: ["Returned for rework", "已退回"], unfinished: ["Unfinished", "未完成"],
    decision_mismatch: ["Different risk assessment", "风险判断不符"], action_mismatch: ["Wrong action", "处置建议不符"],
    critical_error: ["Critical error in delivery", "交接出现关键错误"],
    incomplete_handoff: ["Incomplete handoff", "交接未完成"], evidence_gap: ["Unresolved evidence gap", "证据缺口未核实"],
    duplicate_delivery: ["Duplicate delivery", "重复交接"], missing_effort: ["Missing labor record", "缺工时记录"],
    unknown_origin: ["No change timestamp", "原始发生时间未知"], mapping_changed: ["Mapping could not be reused", "映射未能复用"],
    slower_delivery: ["No consistent time gain", "交付未持续提速"], no_net_saving: ["No consistent labor saving", "未持续节省人工"],
    comparison_met: ["Both rounds passed the comparison", "两轮均满足比较条件"]
  };
  return Object.hasOwn(words, key) ? copy(...words[key]) : key?.replaceAll("_", " ") || "—";
}

function handoffValue(value, unit = "") {
  return value == null ? "—" : value.toLocaleString(lang === "zh" ? "zh-Hans" : "en", {maximumFractionDigits: 2}) + unit;
}

function handoffSection(title, headers, items, cells) {
  const p = panel(title);
  p.classList.add("stack");
  p.append(resultTable(headers, items, cells));
  return p;
}

function handoffEffort(s) {
  const fields = [
    ["investigation", copy("Investigation", "调查")], ["review", copy("Verification", "复核")],
    ["supplement", copy("Follow-up", "补证")], ["false_positive", copy("False positives", "处理误报")],
    ["maintenance", copy("Maintenance", "维护")], ["minutes", copy("Recurring work", "日常合计")],
    ["onboarding", copy("One-time setup", "一次性接入")], ["missing", copy("Missing records (count)", "缺失记录数")]
  ];
  const cost = (effort, key) => key === "onboarding" && !effort.onboarding_recorded ? "—" : handoffValue(effort[key]);
  const p = handoffSection(copy("Labor by activity", "分项工时"),
    [copy("Person-minutes", "人分钟"), handoffWord("existing"), "CatchClaw"], fields,
    ([key, label]) => [label, cost(s.existing, key), cost(s.catchclaw, key)]);
  const note = s.payback_rounds == null ?
    copy("No payback estimate available.", "当前无法估计回收周期。") :
    copy("Estimated rounds to recover setup costs", "按合成差额估算的接入回收轮次") + " · " + handoffValue(s.payback_rounds);
  p.append(make("p", note + " " + copy("Setup is separate. Missing effort prevents a net comparison.",
    "一次性接入单列。缺工时记录时不计算净节约。"), "muted"));
  return p;
}

function handoffTiming(metrics) {
  const header = copy("Median / P90 in seconds", "中位数 / P90，单位为秒");
  function distribution(d) {
    const main = [handoffValue(d.median_seconds), handoffValue(d.p90_seconds)].join(" / ");
    const note = [copy("Completed ", "完成 ") + d.completed + "/" + d.total,
      copy("Unknown ", "未知 ") + d.unknown, copy("Waiting ", "等待 ") + d.waiting + " (" + d.waiting_seconds + " s)"];
    return richCell(main, note.join(" · "));
  }
  const p = handoffSection(copy("Time to a correct handoff", "正确交接耗时"),
    [header, handoffWord("existing"), "CatchClaw"], metrics, m =>
      [handoffWord(m.name === "receipt" ? "receipt_time" : m.name), distribution(m.existing), distribution(m.catchclaw)]);
  p.append(make("p", copy("Missing start times are reported separately. Unfinished deliveries have no completion time.",
    "起始时间缺失时单列统计。未交付或复核未通过时不计完成耗时。"), "muted"));
  return p;
}

function handoffPairs(pairs) {
  function run(x) {
    const summary = x.completed + "/" + x.total + " · " + handoffValue(x.seconds, " s");
    const note = [copy("Person-minutes ", "人分钟 ") + handoffValue(x.minutes),
      copy("Rework ", "返工 ") + x.rework, copy("Pending ", "等待 ") + x.waiting + " (" + x.waiting_seconds + " s)"];
    const item = richCell(summary, note.join(" · "));
    const more = make("details");
    more.append(make("summary", copy("Delivery details", "交付明细")));
    for (const [key, label] of [
      ["on_time", copy("On time", "按时")], ["overdue", copy("Overdue", "超时")], ["cancelled", copy("Cancelled", "取消")],
      ["unclaimed", copy("Unclaimed", "未认领")], ["misassigned", copy("Wrong owner", "误归")],
      ["false_positive", copy("False positives", "误报")], ["missed", copy("Missed risks", "漏判")],
      ["unknown", copy("Unknown", "未知")], ["duplicates", copy("Duplicates", "重复")]
    ]) more.append(make("small", label + " · " + x[key]));
    more.append(make("small", shortUTC(x.started_at) + " → " + shortUTC(x.observed_through)));
    item.append(more);
    return item;
  }
  return handoffSection(copy("Paired changes and advisories", "配对变更与公告"),
    [copy("Pair and start event", "配对与起点"), handoffWord("existing"), "CatchClaw"], pairs, p => [
      richCell(p.pair_id, handoffWord(p.kind) + " · " + handoffWord(p.origin)), run(p.existing), run(p.catchclaw)
    ]);
}

function handoffRounds(rounds) {
  return handoffSection(copy("Two consecutive rounds", "连续两轮对照"),
    [copy("Round / ran first", "轮次与先后"), copy("Mapping", "映射"), copy("Completed / total", "完成数 / 总数"),
      copy("Minutes saved", "节约人分钟")], rounds, r => [
      richCell(r.round_id, handoffWord(r.first)),
      richCell(r.mapping_ref, r.reused ? copy("Reused", "沿用") : copy("Changed", "有变更")),
      richCell(r.complete_pairs + "/" + r.pairs, r.complete_pairs !== r.pairs ? handoffWord("incomplete_handoff") :
        r.faster ? copy("Faster handoff", "交付提速") : copy("No time gain", "交付未提速")),
      richCell(handoffValue(r.net_minutes), handoffValue(r.existing_minutes) + " → " + handoffValue(r.catchclaw_minutes))
    ]);
}

function handoffDetails(rows) {
  const choices = [
    ["critical", handoffWord("critical")], ["pending", handoffWord("pending")],
    ["rework", handoffWord("rework")], ["verified", handoffWord("verified")]
  ];
  function detail(f) {
    const box = make("div");
    if (f.state) {
      const tone = f.state === "critical" ? "risk" : f.state === "verified" ? "ok" : "pending";
      box.append(make("span", handoffWord(f.state), "badge " + tone));
    }
    box.append(make("p", f.owner_ref || "—"));
    const facts = [f.decision, f.action, f.gap].filter(Boolean).map(handoffWord);
    if (facts.length) box.append(make("small", facts.join(" · ")));
    if (f.state) {
      const note = f.seconds == null ? copy("Waiting ", "等待 ") + f.waiting_seconds + " s" : f.seconds + " s";
      box.append(make("small", note + " · " + handoffWord("rework") + " " + f.rework));
      if (f.state !== "verified" && f.reasons?.length) box.append(make("small", f.reasons.map(handoffWord).join(" · ")));
    }
    const refs = [f.evidence_ref, f.receipt_ref].filter(Boolean);
    if (refs.length) box.append(evidenceList(refs));
    return box;
  }
  return filterResults(rows,
    [copy("Deployment and pair", "部署与配对"), copy("Frozen label", "冻结标注"), handoffWord("existing"), "CatchClaw"],
    r => [richCell(r.deployment_id, [r.pair_id, r.binding_id, r.revision].join(" · ")),
      detail(r.expected), detail(r.existing), detail(r.catchclaw)], {
      options: choices,
      group: (r, group) => {
        const both = [r.existing, r.catchclaw];
        if (group === "verified") return both.every(f => f.state === group);
        return both.some(f => group === "rework" ? f.rework > 0 : f.state === group);
      },
      search: r => [r.deployment_id, r.binding_id, r.pair_id, r.revision, ...[r.expected, r.existing, r.catchclaw]
        .flatMap(f => [f.owner_ref, f.evidence_ref, f.receipt_ref])],
      hint: copy("Deployment, owner or reference", "部署、责任人或引用")
    });
}

function handoffPage(data) {
  const examples = [
    ["default", copy("Two successful rounds", "两轮均符合条件")],
    ["missing", copy("Missing deployment row", "缺一项部署记录")], ["missing-run", copy("Missing process run", "缺少一次流程记录")],
    ["missing-cost", copy("Missing labor record", "缺工时记录")], ["unknown-version", copy("Version unknown", "版本不明")],
    ["cancelled", copy("Cancelled handoff", "交接已取消")], ["unclaimed", copy("Owner has not claimed it", "尚未认领")],
    ["missed-risk", copy("Missed risk", "漏判风险")], ["unfinished", copy("Unfinished handoff", "交接未完成")],
    ["duplicate", copy("Duplicate delivery", "重复交付")], ["wrong-owner", copy("Wrong owner", "归属错误")],
    ["wrong-close", copy("Premature closure", "缺证误关")], ["disclosure", copy("Scope violation", "越界披露")],
    ["rework", copy("Returned for rework", "退回后重新交付")], ["slower", copy("Slower delivery", "交付变慢")],
    ["mapping-change", copy("New mapping needed", "映射无法复用")],
    ["unknown-origin", copy("Missing change time", "缺变更时间")], ["extra-cost", copy("Higher maintenance cost", "维护成本上升")]
  ];
  const wrap = analysisHeader(data, reportViews.get("handoff").title(),
    copy("Did both teams get the right action sooner, including corrections and missing evidence?",
      "算上返工和补证，两个团队能更快收到正确的处置建议吗？"),
    copy("Compare two rounds of MCP changes and bulletins against independent labels. This local exercise sends no messages.",
      "用独立标注核对两轮 MCP 变更和公告。仅做本地演练，不向外发送消息。"), examples);
  const r = data.report;
  if (!r) return wrap;
  const s = r.summary;
  const overview = panel(copy("Synthetic comparison", "合成对照"));
  overview.classList.add("stack");
  overview.dataset.handoff = [r.state, s.complete_pairs, s.complete_rows, s.critical, s.waiting, s.duplicates].join("/");
  const status = make("div", undefined, "actions");
  const tone = r.state === "met" ? "ok" : r.state === "stop" ? "risk" : "pending";
  status.append(make("span", handoffWord(r.state), "badge " + tone), make("strong", bilingual(r.action)));
  const stats = statCards([
    [copy("Complete pairs", "交齐的配对"), s.complete_pairs + "/" + s.pairs],
    [copy("Matched deployments across pairs", "配对中符合标注的部署项"), s.complete_rows + "/" + s.rows],
    [copy("Critical errors", "关键错误"), s.critical],
    [copy("Net minutes saved incl. setup", "含接入净节约人分钟"), handoffValue(s.net_including_setup)]
  ]);
  const digest = make("details");
  digest.append(make("summary", copy("Frozen labels", "冻结标注摘要")), make("code", r.frozen_digest),
    make("p", [r.service_ref, r.label_ref, r.reviewer_ref, r.verifier_ref].join(" · ")));
  const costLine = make("p", [
    copy("Recurring minutes saved", "日常节约人分钟") + " · " + handoffValue(s.net_minutes),
    copy("Setup minutes, existing → CatchClaw", "接入人分钟，原流程 → CatchClaw") + " · " +
      [s.existing, s.catchclaw].map(e => handoffValue(e.onboarding_recorded ? e.onboarding : null)).join(" → ")
  ].join("   /   "));
  overview.append(status, stats, costLine);
  if (r.state !== "met") overview.append(make("p", (r.reasons || [r.reason]).map(handoffWord).join(" · "), "notice"));
  overview.append(
    make("p", [
      copy("Teams ", "团队 ") + s.teams, copy("Deployments ", "部署 ") + s.deployments, copy("Pending ", "等待 ") + s.waiting,
      copy("Unknown ", "未知 ") + s.unknown, copy("Duplicates ", "重复 ") + s.duplicates
    ].join(" · "), "muted"), digest,
    make("small", copy("Errors and gaps count both processes. This example cannot establish customer savings or authorize expansion.",
      "错误和缺项统计两套流程。合成结果无法证明客户收益，也不授权扩大接入。")));
  wrap.append(overview, handoffRounds(r.rounds), handoffPairs(r.pairs),
    make("h2", copy("Review each deployment", "逐项核对部署")), handoffDetails(r.rows),
    handoffTiming(r.timing), handoffEffort(s));
  return wrap;
}
