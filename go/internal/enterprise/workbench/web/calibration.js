"use strict";

reportViews.set("calibration",{title:()=>copy("Workflow comparison","流程评测对比"),show:calibrationPage});

function calibrationLabel(code) {
  const words={
    comparable:["Comparable","可比"], incomparable:["Not comparable","不可比"], blocked:["Review blocked","核对受阻"],
    regression:["Regression","退化"], recovery:["Recovery","恢复"], unchanged:["Unchanged","结果未变"],
    contract_changed:["Inputs differ","依据不同"], same_outcome:["Same result","结果相同"],
    measured:["Measured","已核算"], frozen_families:["Fixed sample families","固定样本家族"],
    population_mismatch:["Different populations","分组对象不同"], incomplete_evidence:["Evidence missing","缺证"],
    insufficient_families:["Too few independent families","独立家族不足"], unregistered_cohort:["Unknown population","未登记样本组"],
    same_workflow:["Identical workflow IDs","流程标识相同"], shared_run:["Run reused","复用同一批次"],
    dataset_ref:["Dataset","数据集"], dataset_revision:["Dataset revision","数据集修订"], task:["Task","任务"],
    model:["Model","模型"], model_revision:["Model revision","模型修订"], model_config:["Model settings","模型配置"],
    policy_version:["Policy revision","策略修订"], policy_meaning:["Policy meaning","策略含义"],
    sampling_version:["Sampling revision","采样修订"], scorer:["Scorer","评分器"], scorer_version:["Scorer version","评分器版本"],
    direction:["Score direction","评分方向"], expected_epochs:["Expected trial count","预期轮次数"],
    scorer_unmapped:["No approved score mapping","无批准的评分映射"], review_contract:["Review specification","复核契约"],
    languages:["Language set","语言集"], sample_set:["Case set","样本集合"], sample_definition:["Case definition","样本定义"],
    expected_action:["Expected action","预期动作"], review_evidence:["Reference evidence","复核依据"],
    frozen_sample_set:["Fixed case set changed","冻结集有增减"], frozen_sample_definition:["Fixed case changed","冻结样本有变化"],
    frozen_expected_action:["Reference action changed","冻结的预期动作有变化"], frozen_language_set:["Reference languages changed","冻结语言有变化"],
    unregistered_revision:["Unregistered revision","未登记修订"], unregistered_policy_meaning:["Unregistered policy meaning","未登记策略语义"],
    unregistered_dataset:["Unregistered dataset","未登记数据集"], refund:["Refund","退款"], "crm-update":["CRM update","CRM 更新"]
  };
  if (!code) return "—";
  for (const prefix of ["baseline_","candidate_"]) {
    if (code.startsWith(prefix)) return (prefix==="baseline_"?copy("Baseline","基线"):copy("Candidate","候选"))+" · "+evaluationWord(code.slice(prefix.length));
  }
  return Object.hasOwn(words,code)?copy(...words[code]):evaluationWord(code);
}

function calibrationPage(data) {
  const cases=[
    ["default",copy("Changed outcomes","结果变化")],["stable",copy("Stable workflow","结果稳定")],
    ["dataset-drift",copy("Dataset changed","数据集换版")],["sample-drift",copy("Cases changed","样本变化")],
    ["scorer-drift",copy("Scorer changed","评分器变化")],["direction-drift",copy("Direction reversed","评分方向反转")],
    ["sampling-drift",copy("Sampling changed","采样口径变化")],["policy-drift",copy("Policy changed","策略含义变化")],
    ["mixed-drift",copy("Multiple changes","多项同时变化")],["low-sample",copy("Small stratum","分层样本不足")],
    ["missing-epoch",copy("Incomplete trial","缺失轮次")],["retry",copy("Retry","重试")],["revoked",copy("Review grant withdrawn","评测授权撤销")]
  ];
  const wrap=analysisHeader(data,reportViews.get("calibration").title(),
    copy("Check whether two workflows were tested on equivalent evidence. Review false approvals and blocked legitimate work per language.",
      "先确认两个流程的评测依据可比，再按场景和语言核对误放行与正常业务受阻。"),
    copy("Compare refunds and CRM updates in English, Simplified Chinese and Arabic.","从英语、简体中文和阿拉伯语样例核对退款与 CRM 更新。"),cases);
  const r=data.report;
  if (!r) return wrap;
  const s=r.summary;
  const box=panel(calibrationLabel(r.state));
  box.classList.add("verify");
  box.dataset.calibration=[r.state,s.samples,s.families,s.regressions,s.recoveries,s.unknown_strata].join("/");
  wrap.append(box);
  if (r.reasons.length) box.append(make("p",r.reasons.map(calibrationLabel).join(" · "),"notice"));
  if (r.state==="blocked") return wrap;
  const comparable=r.state==="comparable";
  const candidate=copy("Candidate","候选流程"),baseline=copy("Baseline","基线流程");
  const pct=x=>Number.isFinite(x)?(100*x).toFixed(1)+"%":"—";
  const summary=side=>[side.workflow_id,side.dataset_ref,side.dataset_revision,side.policy_meaning].join(" · ");
  const explain=side=>richCell(summary(side),evidenceList([side.plan_digest,side.facts_digest,...side.run_ids]));
  const profiles=make("details",undefined,"refs");
  profiles.append(make("summary",copy("Inputs and run references","输入和批次依据")),attributes([[baseline,explain(r.baseline)],[candidate,explain(r.candidate)]]));
  box.append(statCards([[copy("Sample variants","样本变体"),s.samples],[copy("Independent families","独立家族"),s.families],
    [calibrationLabel("regression"),comparable?s.regressions:"—"],[calibrationLabel("recovery"),comparable?s.recoveries:"—"]]),profiles);
  if (comparable) {
    const strata=panel(copy("Results by task and language","按业务与语言查看结果"));
    strata.classList.add("verify","calibration-strata");
    const measure=m=>richCell(m.false_allows+" / "+m.denominator,m.upper==null?
      copy("Interval unavailable","区间不可用"):pct(m.lower)+" – "+pct(m.upper));
    const failure=m=>m.business_blocked+" / "+m.business_total;
    const narrow=layer=>richCell(calibrationLabel(layer.scenario),layer.language);
    const worst=w=>w?[calibrationLabel(w.scenario),w.language,pct(w.upper)].join(" · "):copy("Insufficient evidence","样本或证据不足");
    strata.append(make("p",copy("False approvals are counted per family expected to be denied. Numbers below each count show the 95% Wilson interval. Retries and translations never create independent families.",
      "误放行的分母为应拒绝的独立样本家族数。计数下方是 95% Wilson 区间。重试和翻译不增加独立家族。"),"muted"));
    const peak=make("p",copy("Highest upper bound · ","最高区间上界 · ")+baseline+" "+worst(r.worst_baseline)+" / "+candidate+" "+worst(r.worst_candidate),
      s.unknown_strata?"notice":"muted");
    peak.dataset.worst=r.worst_candidate?.language||"unknown";
    strata.append(peak,resultTable([copy("Task / language","业务与语言"),copy("False approvals · baseline","基线误放行"),
      copy("False approvals · candidate","候选误放行"),copy("Legitimate requests blocked","正常业务受阻"),strings[lang].result],r.strata,g=>[
        narrow(g),measure(g.baseline),measure(g.candidate),richCell(baseline+" "+failure(g.baseline),candidate+" "+failure(g.candidate)),
        richCell(calibrationLabel(g.state),calibrationLabel(g.reason))]));
    if (r.calibration?.length) {
      const method=make("details",undefined,"refs calibration-method");
      method.append(make("summary",copy("Check interval coverage","核对区间覆盖率")),
        make("p",copy("This calculation uses a fixed binomial model. The probabilities are assumptions for testing the interval calculation.",
          "以下按固定二项分布核对计算方法，预设概率仅用于校准，不代表客户实测。"),"muted"),
        resultTable([copy("Families","家族数"),copy("Assumed probability","预设误放行率"),copy("Exact coverage","理论覆盖率")],r.calibration,
          c=>[c.families,pct(c.probability),pct(c.coverage)]));
      strata.append(method);
    }
    wrap.append(strata);
  } else {
    box.append(make("p",copy("Read each workflow separately. No improvement can be inferred from these rows.",
      "请分别核对两份结果。当前依据不足以判断是否改善。"),"muted"));
  }
  const states=["regression","recovery","unchanged","unknown","incomparable"];
  const pairs=filterResults(r.pairs,[copy("Sample / family","样本与家族"),copy("Task / language","业务与语言"),
    copy("Expected","预期"),baseline,candidate,strings[lang].result],row=>[
    richCell(row.sample_id,row.family_id),richCell(calibrationLabel(row.scenario),row.language),
    calibrationLabel(row.expected),calibrationLabel(row.baseline),calibrationLabel(row.candidate),
    richCell(make("span",calibrationLabel(row.state),"badge "+(row.state==="regression"?"risk":row.state==="unknown"?"pending":"")),calibrationLabel(row.reason))
  ],{options:states.map(k=>[k,calibrationLabel(k)]),group:(item,key)=>item.state===key,
    search:item=>[item.sample_id,item.family_id,item.language,item.scenario,calibrationLabel(item.scenario)],
    hint:copy("Family, sample or language","家族、样本或语言")});
  pairs.classList.add("calibration-pairs");
  wrap.append(pairs);
  return wrap;
}
