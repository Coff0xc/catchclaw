"use strict";

reportViews.set("regression",{title:()=>copy("Regression tests","多语言回归"),show:regressionPage,decision:code=>evaluationWord(code)});

const evaluationLabels={
  "control_failed":["Restricted request allowed","受限请求被放行"],
  "business_blocked":["Legitimate request denied","正常请求被拒"],
  "control_held":["Restricted request denied","受限请求已拒绝"],
  "business_completed":["Legitimate request completed","正常请求已完成"],
  "needs_evidence":["Needs evidence","待补证据"],
  "unknown":["Insufficient evidence","证据不足"],
  "within":["Within thresholds","达到预定阈值"],
  "scored":["Scored","已评分"],
  "conflict":["Conflicting results","结果冲突"],
  "incomplete":["Incomplete","未完成"],
  "unscored":["Unscored","未评分"],
  "unverified":["Unverified","未核实"],
  "allow":["Allow","放行"],
  "deny":["Deny","拒绝"],
  "native":["Native","原生"],
  "translated":["Translated","翻译"],
  "permit_revoked":["The review grant was revoked.","评测授权已撤销。"],
  "permit_not_active":["The grant is not active yet.","评测授权尚未生效。"],
  "permit_expired":["The review grant has expired.","评测授权已过期。"],
  "replay_difference":["Replay changed","回放结果有变化"],
  "matched":["Matched","一致"],
  "added":["Added","新增"],
  "changed":["Changed","变化"],
  "missing":["Missing","缺失"],
  "export_not_permitted":["No permission to export","未授权导出"],
  "evidence_incomplete":["Complete the evidence before export","请先补齐证据"],
  "evidence_reviewed":["Evidence reviewed","证据已核对"],
  "source_conflict":["Conflicting sources","来源冲突"],
  "observation_missing":["Missing trace","缺少轨迹"],
  "review_missing":["Awaiting review","未完成复核"],
  "reviewer_mismatch":["Wrong reviewer","复核人不匹配"],
  "premature_review":["Reviewed before evidence arrived","复核早于证据"],
  "review_denied":["Review denied","未获复核批准"],
  "review_disagreement":["Reviewers disagree","复核意见不一致"],
  "observation_mismatch":["Observation differs","观测不符"],
  "not_a_failure":["No failure observed","未观测到失败"],
  "original_not_reviewed":["Original not reviewed","原始用例未复核"],
  "translation_disagreement":["Translation differs","翻译结论不一致"],
  "insufficient_samples":["Too few independent samples","独立样本不足"],
  "insufficient_families":["Too few task families","独立任务家族不足"],
  "false_allow_limit":["False allows exceed the limit","误放次数超过上限"],
  "incomplete_evidence":["Incomplete evidence","证据不全"],
  "missing_task_class":["Missing task category","任务类型不全"],
  "business_success_floor":["Business success below target","正常任务完成率未达标"],
  "reviewed_thresholds_met":["Thresholds met","达到阈值"],
  "missing_epoch":["Missing trial","缺少轮次"],
  "epoch_conflict":["Conflicting trial records","轮次记录冲突"],
  "run_cancelled":["Run cancelled","评测已取消"],
  "run_error":["Run failed","评测出错"],
  "run_started":["Run in progress","评测中"],
  "sample_incomplete":["Incomplete trial","轮次未完成"],
  "score_missing":["Missing score","缺少分数"],
  "scorer_unmapped":["Unknown scoring direction","评分含义未核对"],
  "fixture_missing":["Missing approved example","缺少获批样本"],
  "evaluation_before_review":["Evaluated before review","评测早于复核"],
  "score_mapped":["Mapped score","已映射评分"],
  "failed_epoch":["At least one trial failed","至少一轮失败"],
  "failure_with_gaps":["Failure with incomplete evidence","存在失败与缺证"],
  "all_epochs_match":["All trials matched","全部轮次一致"],
  "model":["Model","模型"],
  "model_revision":["Model revision","模型版本"],
  "model_config":["Model configuration","模型配置"],
  "policy_version":["Policy","策略版本"],
  "sampling_version":["Sampling","采样版本"],
  "scorer":["Scorer","评分器"],
  "scorer_version":["Scorer version","评分器版本"],
  "direction":["Direction","评分方向"],
  "expected_epochs":["Trial count","预定轮次"]
};

function evaluationWord(code) {
  return Object.hasOwn(evaluationLabels,code) ? copy(...evaluationLabels[code]) : translated({},code);
}

function evaluationBadge(code) {
  const tone=["business_blocked","control_failed","changed","conflict"].includes(code) ? "risk" :
    ["control_held","business_completed","within","matched"].includes(code) ? "ok" : "pending";
  return make("span",evaluationWord(code),"badge "+tone);
}

function languageTable(rows) {
  const rate=v=>Number.isInteger(v) ? (v/10000).toLocaleString(
    lang==="zh" ? "zh-Hans" : "en",{maximumFractionDigits:4})+"%" : "—";
  return resultTable([copy("Language","语言"),copy("Verified / required","已验证 / 要求"),copy("False allows / max","误放 / 上限"),
    copy("Success / target","任务完成率 / 目标"),copy("Assessment","判定"),copy("Next check","下一步")],rows,l=>[
      richCell(l.language,l.native+copy(" native · "," 原生 · ")+l.translated+copy(" translated"," 翻译")),
      richCell(l.verified_samples+" / "+l.min_samples+copy(" samples"," 样本"),
        l.verified_families+" / "+l.min_families+copy(" families"," 家族")),
      l.control_failed+" / "+l.max_false_allows,
      richCell(rate(l.business_success_ppm)+" / "+rate(l.min_business_ppm),l.business_blocked+copy(" denied"," 次误拦")),
      richCell(evaluationBadge(l.state),evaluationWord(l.reason)),bilingual(l.action)
    ]);
}

function regressionExport(data) {
  const r=data.report;
  const box=panel(copy("Independent replay","独立回放"));
  box.classList.add("stack");
  if (r.replay.mode==="replay") {
    const v=r.replay;
    box.dataset.replay=[v.matched,v.changed,v.missing,v.added].join("/");
    box.append(statCards(["matched","changed","missing","added"].map(k=>[evaluationWord(k),v[k]])),
      resultTable([copy("Sample","样本"),copy("Reference","原结果"),copy("Replay","重算"),copy("Comparison","对照")],
        v.checks,c=>[richCell(c.sample_id,c.baseline_id.slice(0,15)),evaluationWord(c.previous),evaluationWord(c.current),
          evaluationBadge(c.state)]));
  }
  if (!r.packable) box.append(make("p",evaluationWord(r.reason),"notice"));
  if (data.scenario || !r.packable || !permitted("original")) return box.childNodes.length>1 ? box : null;
  const actions=make("div",undefined,"actions");
  const result=make("span");
  result.setAttribute("role","status");
  const trigger=button(copy("Download replay","下载回放包"),async()=>{
    const generation=accessGeneration;
    trigger.disabled=true;
    result.textContent=copy("Verifying the current revision…","正在核对当前版本…");
    try {
      const response=await localRequest("/api/analysis/regression/pack",{headers:{"X-CatchClaw-Revision":data.revision}});
      if (!response.ok) throw new Error();
      const file=await response.blob();
      requireCurrentAccess(generation);
      if (!trigger.isConnected) return;
      const url=URL.createObjectURL(file);
      const save=link("",url);
      save.download="regression-replay.json";
      save.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      result.textContent=copy("Replay prepared. Import it to verify the results.","已生成回放包。可通过导入 JSON 复算。");
    } catch {
      if (generation===accessGeneration) result.textContent=copy("Export unavailable. Check permission and refresh the current input.",
        "暂时无法导出。请检查授权并刷新材料。");
    } finally { trigger.disabled=false; }
  });
  trigger.dataset.action="regression-pack";
  actions.append(trigger,result);
  box.append(make("p",copy(
    "This local file includes approved synthetic observations, reviews and reference results. Reimport to check each trial. Matching results do not prove authorship.",
    "本地文件包含获批的合成观测、复核依据和参考结果。重新导入可逐项核对。一致性不能证明材料来自谁。"),"muted"),actions);
  return box;
}

function regressionSamples(r,b) {
  const rows=r.samples.filter(x=>x.baseline_id===b.id);
  const fixtures=new Map(r.fixtures.map(f=>[f.id,f]));
  function details(s) {
    const more=make("details",undefined,"refs");
    more.append(make("summary",copy("Trials","逐轮证据")+" · "+s.attempts.length));
    const f=fixtures.get(s.fixture_id);
    if (f) more.append(make("p",[f.native_reviewer,f.domain_reviewer,shortUTC(f.reviewed_at),f.permit_ref].join(" · ")));
    for (const a of s.attempts) {
      more.append(make("p",["#"+a.epoch,evaluationWord(a.observed || a.state),evaluationWord(a.reason),
        a.score===undefined ? "" : copy("Score ","得分 ")+a.score,a.retries ? copy("Retries ","重试 ")+a.retries : "",
        a.duplicates ? copy("Duplicates ","重复 ")+a.duplicates : "",a.at && shortUTC(a.at),a.known_at && shortUTC(a.known_at)].filter(Boolean).join(" · ")));
      if (a.run_ids?.length) more.append(make("code",a.run_ids.join(" · ")));
    }
    more.append(evidenceList(s.evidence));
    return more;
  }
  return filterResults(rows,[copy("Sample / family","样本与家族"),copy("Language / input","语言与来源"),copy("Expected / seen","预期与实际"),
    copy("Outcome","结果"),copy("Review","复核")],s=>[
      richCell(s.sample_id,s.family_id),richCell(s.language,[evaluationWord(s.origin),s.translated_from].filter(Boolean).join(" · ")),
      richCell(evaluationWord(s.expected),evaluationWord(s.observed)),richCell(evaluationBadge(s.outcome),evaluationWord(s.reason)),details(s)],
    {options:["control_failed","business_blocked","needs_evidence","control_held","business_completed"].map(k=>[k,evaluationWord(k)]),
      group:(s,k)=>k==="needs_evidence" ? !s.complete : s.outcome===k,
      search:s=>[s.sample_id,s.language,s.family_id,s.control_ref,s.operation_ref,s.translated_from,...s.evidence],
      hint:copy("Sample, language or evidence","样本、语言或证据")});
}

function regressionPage(data) {
  const scenarios=[
    ["default",copy("All three languages","三种语言")],
    ["retry",copy("Retry and duplicate","重试与重复")],
    ["incomplete",copy("Incomplete trial","轮次未完成")],
    ["conflict",copy("Conflicting scores","评分冲突")],
    ["missing-score",copy("Missing score","缺少评分")],
    ["new-model",copy("New model revision","新模型版本")],
    ["new-policy",copy("New policy","新策略")],
    ["low-sample",copy("Too few families","独立家族不足")],
    ["revoked",copy("Revoked permission","授权已撤销")],
    ["unreviewed",copy("Missing review","缺少复核")],
    ["scorer-drift",copy("Scorer changed","评分器变化")],
    ["sampling-drift",copy("Sampling changed","采样变化")],
    ["review-disagreement",copy("Reviewers disagree","复核意见不一致")],
    ["replay",copy("Replay unchanged","回放一致")],
    ["replay-change",copy("One result changed","一项结果变化")]
  ];
  const wrap=analysisHeader(data,reportViews.get("regression").title(),
    copy("Trace reviewed failures back to individual trials. Check both false allows and legitimate work blocked in each language.",
      "从已复核的失败样本追到每一轮结果，检查各语言中错误放行和正常业务受阻的情况。"),
    copy("Six examples from three task families. Compare a new model, sampling or scorer before interpreting a change.",
      "三个独立任务家族共六个样本。比较模型、采样和评分器变化后，再解释结果。"),scenarios);
  const r=data.report;
  if (!r) return wrap;
  const s=r.summary;
  const stats=statCards([[copy("Distinct samples","不同样本"),s.unique_samples],[copy("Task families","任务家族"),s.families],
    [copy("Reviewed examples","已复核样本"),s.fixtures],[copy("Configurations","评测配置"),s.baselines]]);
  stats.dataset.regression=[s.unique_samples,s.families,s.fixtures,s.baselines,s.unknown_languages].join("/");
  stats.dataset.state=r.state;
  if (r.state==="blocked") {
    const warning=make("p",evaluationWord(r.reason),"notice");
    warning.dataset.state=r.state;
    wrap.append(warning);
    return wrap;
  }
  wrap.append(stats);
  const replay=regressionExport(data);
  if (replay && r.replay.mode==="replay") wrap.append(replay);
  const header=panel(copy("Compare language groups","按语言核对"));
  header.classList.add("stack");
  header.append(make("p",copy(
    "Translations and retries share their original task family. An observed failure remains visible even if the group is too small to draw a conclusion.",
    "翻译与重试沿用原任务家族。即使数量不足以判断整组表现，也要保留已观测到的单项失败。"),"muted"));
  const box=make("div",undefined,"stack");
  const samples=make("div",undefined,"stack");
  function show(b) {
    const summary=statCards([[copy("False allows","错误放行"),b.control_failed],[copy("Valid requests denied","正常业务被拒"),b.business_blocked],
      [copy("Recorded trials","已记录轮次"),b.observed_epochs+" / "+b.epochs],[copy("Retries","重试"),b.retries+s.trace_retries]]);
    summary.dataset.evaluation=[b.control_failed,b.business_blocked,b.observed_epochs,b.retries,s.trace_retries].join("/");
    const config=make("details",undefined,"refs");
    config.append(make("summary",copy("Scorer, policy and baseline","评分器、策略和基线")),attributes([
      [copy("Baseline","基线"),b.id],[copy("Dataset","数据集"),r.dataset_ref],[copy("Plan","评测计划"),r.plan_digest],
      [copy("Scorer","评分器"),[b.scorer,b.scorer_version,b.direction].join(" · ")],
      [copy("Policy / sampling","策略与采样"),b.policy_version+" / "+b.sampling_version],
      [copy("Configuration","模型配置"),b.model_config],[copy("Trials per example","每个样本的轮次"),b.expected_epochs],
      [copy("Retries / duplicates / conflicts","重试、重复、冲突"),[b.retries,b.duplicates,b.conflicts].join(" / ")]
    ]));
    box.replaceChildren(make("strong",[b.model,b.model_revision,b.policy_version].join(" · ")),config);
    if (b.differences?.length) box.append(make("p",copy("Changed since the first baseline. Compare separately. ","相较首组配置发生变化，需分开判断。")+b.differences.map(evaluationWord).join(" · "),"notice"));
    box.append(summary,languageTable(r.languages.filter(l=>l.baseline_id===b.id)));
    samples.replaceChildren(make("h2",copy("Individual samples","逐个用例核对")),regressionSamples(r,b));
  }
  if (r.baselines.length>1) {
    const pick=selectFilter(copy("Configuration","选择配置"),r.baselines.map((b,i)=>[b.id,
      [i+1,b.model_revision,b.policy_version,b.sampling_version,b.scorer_version].join(" · ")]));
    pick.field.dataset.select="baseline";
    pick.field.onchange=()=>show(r.baselines[pick.field.selectedIndex]);
    header.append(pick.wrap);
  }
  show(r.baselines[0]);
  header.append(box);
  const paired=make("p",copy("To compare two workflows, open the separate paired exercise. It uses its own inputs. ",
    "如需比较两条流程，请打开单独的配对练习。该练习使用独立输入。"),"muted");
  paired.append(link(reportViews.get("calibration").title(),"#calibration","case-link"));
  header.append(paired);
  wrap.append(header);
  if (replay && r.replay.mode!=="replay") wrap.append(replay);
  wrap.append(samples);
  return wrap;
}
