"use strict";

reportViews.set("governance",{title:()=>copy("Human review","责任人复核"),show:governancePage,decision:code=>governanceWord(code)});

const governanceLabels={
  "recorded":["Recorded decision","已记录决定"],
  "rejected":["Residual impact rejected","已拒绝接受残余影响"],
  "expired":["Review due","已到复审期"],
  "pending":["Awaiting decision","待审阅"],
  "invalid":["Invalid decision","决定无效"],
  "changed":["Review again","需重新审阅"],
  "blocked":["Unable to review","暂不可审阅"],
  "trusted":["Signature verified","签名有效"],
  "missing":["Not supplied","未提供"],
  "not_checked":["Not checked","未核对"],
  "accept_residual":["Accept residual impact","接受残余影响"],
  "reject":["Reject","拒绝"],
  "residual_recorded":["A scoped decision is on record","该范围已有审阅记录"],
  "decision_missing":["No visible signed decision","缺少有效签署记录"],
  "residual_rejected":["The reviewer rejected the residual impact","审阅人未接受残余影响"],
  "renewal_due":["The review period has ended","复审期限已到"],
  "signature_invalid":["The signature does not match","签名不符"],
  "reviewer_not_independent":["The reviewer is not independent","审阅人不独立"],
  "review_scope_mismatch":["Different review scope","审阅范围不同"],
  "reviewed_material_changed":["The evidence or release has changed","证据或版本已变更"],
  "source_permission_unavailable":["Source permission unavailable","源材料授权不可用"],
  "inconsistent_decision":["The timing or decision is inconsistent","签署时间或决定不符"],
  "synthetic_only":["Synthetic evidence","合成数据"],
  "no_live_outcomes":["No live business results","缺少线上业务结果"],
  "unknown_groups":["Unresolved groups","仍有未知分组"],
  "translation_only_group":["A group has only translated samples","部分分组只有翻译样本"],
  "incomplete_evidence":["Evidence incomplete","证据不全"],
  "source":["Input","原始材料"],
  "facts":["Measured facts","测量事实"],
  "groups":["Groups","分组"],
  "impacts":["Impact","影响"],
  "limitations":["Limitations","局限"],
  "plan":["Review plan","评测计划"],
  "summary":["Counts","统计"],
  "use_ref":["Intended use","用途"],
  "provider_ref":["Provider","供应商"],
  "release_ref":["Release","发布版本"],
  "owner_ref":["Owner","责任人"],
  "baseline_id":["Baseline","基线"]
};

function governanceWord(code) {
  return Object.hasOwn(governanceLabels,code) ? copy(...governanceLabels[code]) : evaluationWord(code);
}

function governanceEvidence(r) {
  const d=r.decision;
  const box=panel(copy("Scope of the decision","决定适用范围"));
  box.classList.add("stack");
  const signature=r.signature_state==="invalid" ? governanceWord("signature_invalid") : governanceWord(r.signature_state);
  const review=d?.reviewed;
  const info=[[copy("Signature","签名"),signature]];
  if (d) {
    info.push([copy("Decision on file","原签署决定"),governanceWord(d.decision)],[copy("Reviewer","审阅人"),d.actor_ref],
      [copy("Signed","签署时间"),shortUTC(d.issued_at)],[copy("Known","可见时间"),shortUTC(d.known_at)],
      [copy("Review by","最迟复审"),shortUTC(d.due_at)],[copy("Record","记录编号"),d.record_id]);
  }
  box.append(attributes(info));
  if (review && r.state!=="recorded") box.append(make("p",copy(
    "This record is historical. Do not carry it over to the current release.",
    "以下保留原签署记录，当前版本仍需独立判断。"),"notice"));
  if (r.changes?.length) box.append(make("strong",copy("Changed items · ","变化项 · ")+r.changes.map(governanceWord).join(" / ")));
  const fields=["use_ref","provider_ref","release_ref","owner_ref"].map(k=>[governanceWord(k),review?.release[k],r.release[k]]);
  if (r.baseline) {
    for (const k of ["model_revision","model_config","policy_version","sampling_version","scorer_version"]) {
      fields.push([evaluationWord(k),review?.config[k],r.baseline[k]]);
    }
  }
  if (review) fields.push(
    [copy("False allows","误放"),review.summary.control_failed,r.summary.control_failed],
    [copy("Valid requests denied","误拦"),review.summary.business_blocked,r.summary.business_blocked],
    [governanceWord("unknown_groups"),review.summary.unknown_groups,r.summary.unknown_groups]);
  box.append(resultTable([copy("Field","核对项"),copy("Signed record","签署时"),copy("Current input","当前材料")],fields,
    ([label,before,current])=>[label,before??"—",before!==undefined && before!==current ? make("strong",current) : current]));
  const more=make("details",undefined,"refs");
  more.append(make("summary",copy("Source and baseline","来源与基线")),attributes([
    [governanceWord("baseline_id"),r.release.baseline_id],
    [copy("Evaluation","评测时点"),r.regression_at ? shortUTC(r.regression_at) : "—"],
    [copy("Evidence cutoff","获知截止"),r.regression_known_at ? shortUTC(r.regression_known_at) : "—"],
    [copy("Current facts","当前事实"),r.facts_digest || "—"],
    [copy("Signed facts","签署时事实"),review?.facts_digest || "—"]
  ]));
  box.append(more);
  return box;
}

function governancePage(data) {
  const wrap=analysisHeader(data,reportViews.get("governance").title(),copy(
    "Check whose decision applies to this release, for what use and until when. A human record grants no permissions.",
    "核对谁复核过这次发布，批准范围和复审期限是什么。审阅记录不授予操作权限。"),copy(
    "A release has one false allow, one valid request denied and one language with limited evidence. Compare a change of provider or version.",
    "样例包含一次误放、一次误拦和一个样本不足的语言组。对照更换供应商或发布版本后的复核结果。"),[
    ["default",copy("Recorded review","已签署决定")],
    ["unsigned",copy("Unsigned","未签署")],
    ["rejected",copy("Risk rejected","不接受残余影响")],
    ["expired",copy("Review expired","复审到期")],
    ["invalid-signature",copy("Invalid signature","签名无效")],
    ["actor-change",copy("Different reviewer","签署人不符")],
    ["scope-change",copy("Different scope","审阅范围不符")],
    ["evidence-change",copy("Changed evidence","证据变化")],
    ["group-change",copy("Changed sample group","分组变化")],
    ["release-change",copy("New release","发布版本变化")],
    ["decision-change",copy("Decision altered","决定被修改")],
    ["due-change",copy("Due date altered","复审期被修改")],
    ["revoked",copy("Permission revoked","授权撤销")],
    ["premature",copy("Premature review","提前签署")],
    ["late-review",copy("Decision received late","决定迟到")],
    ["owner-change",copy("New owner","责任人变化")],
    ["provider-change",copy("New provider","供应商变化")],
    ["purpose-change",copy("New use","用途变化")],
    ["policy-change",copy("New policy","策略变化")],
    ["incomplete",copy("Missing evidence","材料不完整")]
    ]);
  const r=data.report;
  if (!r) return wrap;
  const header=panel(r.release.release_ref);
  header.classList.add("stack");
  header.dataset.human=[r.state,r.signature_state].join("/");
  const line=make("div",undefined,"actions");
  line.append(make("span",governanceWord(r.state),"badge "+(["rejected","invalid"].includes(r.state) ? "risk" :
    r.state==="recorded" ? "" : "pending")),make("strong",governanceWord(r.reason)));
  header.append(line,make("p",bilingual(r.action)));
  wrap.append(header);
  if (r.state==="blocked") return wrap;
  const s=r.summary;
  const stats=statCards([[copy("Independent families","独立任务家族"),s.families],[copy("False allows","错误放行"),s.control_failed],
    [copy("Valid requests denied","正常业务被拒"),s.business_blocked],[copy("Unresolved groups","未知分组"),s.unknown_groups+" / "+s.groups]]);
  stats.dataset.impacts=[s.control_failed,s.business_blocked,s.unknown_groups].join("/");
  const groups=panel(copy("Coverage and remaining impact","覆盖与残余影响"));
  groups.classList.add("stack");
  groups.append(make("p",(r.limitations||[]).map(governanceWord).join(" · "),"muted"),languageTable(r.groups || []));
  const impacts=panel(copy("Samples to revisit","需关注的用例"));
  impacts.classList.add("stack");
  impacts.append(resultTable([copy("Sample","样本"),copy("Language","语言"),copy("Outcome","结论"),copy("Evidence","证据")],
    r.impacts || [],s=>[richCell(s.sample_id,s.family_id),s.language,richCell(evaluationBadge(s.outcome),
      evaluationWord(s.reason)),evidenceList(s.evidence)]));
  wrap.append(stats,governanceEvidence(r),groups,impacts);
  return wrap;
}
