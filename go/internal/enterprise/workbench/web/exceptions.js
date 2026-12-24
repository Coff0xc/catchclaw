"use strict";

function exceptionText(id) {
  const words = {
    active:["Evidence current","依据有效"],none:["No exception","暂无例外"],needs_review:["Recheck needed","需重新核对"],
    expired:["Expired","已到期"],blocked:["Rejected","未通过"],open:["Open incident","事件未结"],
    accepted_until:["Time-limited acceptance","限时风险接受"],mitigated:["Temporary mitigation","临时缓解"],false_positive:["False-positive review","误报核实"],
    effective:["Effective","已生效"],disproved:["Contradicted by observation","独立观测已反证"],failed:["Failed","失败"],unknown:["Unknown","未知"],
    no_exception:["No evidence submitted","尚未提交材料"],evidence_matched:["Evidence matches this round","证据与本轮一致"],
    case_changed:["Case or assignee changed","案件或受理人已变化"],risk_not_confirmed:["Risk not confirmed","风险尚未确认"],
    assignee_unconfirmed:["Assignee not confirmed","受理人待确认"],wrong_requester:["Requester mismatch","申请人不符"],
    exception_expired:["Acceptance window ended","例外期限已过"],authority_missing:["Grant missing","缺少授权"],
    identity_departed:["Approver or requester left","审批人或申请人已离职"],authority_revoked:["Grant revoked","授权已撤销"],
    identity_changed:["Identity changed","身份已变化"],authority_expired:["Grant expired","授权已过期"],
    authority_stale:["Stale grant evidence","授权证据已过期"],approval_missing:["Approval missing","缺少批准"],
    self_approval:["Self-approval","自行审批"],approval_unauthorized:["Approver lacks authority","审批人无权批准"],
    approval_invalid:["Invalid approval","批准无效"],approval_mismatch:["Approval mismatch","批准记录不符"],
    control_missing:["Missing control evidence","缺少控制证据"],control_not_independent:["Observer is not independent","观察人不独立"],
    control_expired:["Control evidence expired","控制证据已过期"],control_failed:["Control failed","补偿控制失效"],
    control_unproven:["Control not verified","控制待核实"],counterexample_missing:["Counterexample missing","缺少反证"],
    clock_before_record:["Check workstation clock","请核对本机时钟"]
  };
  return Object.hasOwn(words,id) ? copy(...words[id]) : id || "—";
}

function exceptionBadge(r) {
  const b=make("span",exceptionText(r.state),"badge "+(r.active ? "ok" : r.state==="blocked" ? "risk" : r.state==="none" ? "" : "pending"));
  b.dataset.exceptionState=r.state;
  return b;
}

let exceptionTimer;
function checkDeadline(rows,container) {
  clearTimeout(exceptionTimer);
  const times=rows.filter(r=>r.active && r.review_at).map(r=>Date.parse(r.review_at));
  if (!times.length) return;
  const deadline=Math.min(...times);
  function schedule() {
    const delay=Math.max(250, Math.min(3600000, deadline-Date.now()+150));
    exceptionTimer=setTimeout(()=>{
      if (!container.isConnected) return;
      if (Date.now()>=deadline) render();
      else schedule();
    },delay);
  }
  schedule();
}

function exceptionQueue(rows) {
  const t=strings[lang];
  const {wrap}=page(copy("Exceptions & incidents","风险例外与事件"),
    copy("Verify a time-limited decision against the current case. An exception never closes a case or a historical incident.",
      "按当前案件核对限时例外。即使例外有效，原风险和历史事件仍各自跟进。"));
  const byCase=new Map(workspace.cases.map(c=>[c.id,c]));
  const reviewed=new Set(rows.map(r=>r.case_id));
  const pending=rows.filter(r=>r.review_due);
  wrap.append(statCards([[copy("Cases reviewed","已登记案件"),rows.length],[copy("Current exceptions","有效例外"),rows.filter(r=>r.active).length],
    [copy("Recheck needed","待重新核对"),pending.length],[copy("Open incident records","未结事件记录"),rows.reduce((n,r)=>n+r.incidents.length,0)]]));
  if(rows.length){
    const card=panel(copy("Recheck queue","复查队列"));
    card.append(resultTable([t.subject,copy("Evidence","例外依据"),copy("Assignee","受理人"),copy("Earliest deadline","最早截止"),copy("Incidents","事件")],
      rows,r=>[richCell(link(byCase.get(r.case_id)?.subject || r.case_id,"#exception/"+r.case_id,"case-link"),exceptionText(r.kind)),
      richCell(exceptionBadge(r),exceptionText(r.reason_code)),r.assignee_ref,shortUTC(r.review_at),r.incidents.length]));
    wrap.append(card);
  } else wrap.append(make("p",copy("No exceptions on file. Open a confirmed risk to try the exercise.",
    "暂无例外记录。可从下方的已确认风险开始演练。"),"receipt"));
  const fresh=workspace.cases.filter(c=>c.lifecycle?.risk==="confirmed" && !reviewed.has(c.id));
  const next=panel(copy("Other confirmed risks","尚未登记例外的已确认风险"));
  if (!fresh.length) next.append(link(t.cases,"#cases"));
  else next.append(resultTable([t.subject,t.result,t.owner,t.scope],fresh,c=>[
    link(c.subject,"#exception/"+c.id,"case-link"),status(c.decision),c.owner || "—",scope(c.scope)]));
  wrap.append(next);
  checkDeadline(rows,wrap);
  return wrap;
}

function exceptionPage(r) {
  const c=workspace.cases.find(item=>item.id===r.case_id);
  if (!c) throw new Error("Unknown case");
  const t=strings[lang], {wrap,head}=page(copy("Exception review","例外核对")+" · "+c.subject);
  head.prepend(link(copy("Exceptions & incidents","风险例外与事件"),"#exceptions","breadcrumb"));
  const bar=make("div",undefined,"actions");
  bar.append(link(copy("Open case","查看原案"),"#case/"+c.id,"case-link"),status(c.decision),
    make("small",scope(r.scope)+" · "+copy("Round ","轮次 ")+r.round),button(copy("Refresh","刷新"),()=>render()));
  head.append(bar);
  const card=panel(copy("Current evidence","本轮依据"));
  card.classList.add("exception-outcome");
  const result=make("div",undefined,"actions");
  result.append(exceptionBadge(r),make("strong",exceptionText(r.reason_code)));
  card.append(result,make("p",lang==="zh" ? r.action_zh : r.action_en));
  if (r.version) {
    card.append(attributes([
      [copy("Exception","例外类型"),exceptionText(r.kind)],[copy("Recheck by","最晚复核时间"),shortUTC(r.review_at)],
      [copy("Requester","申请人"),r.requester_ref],[copy("Approver","审批人"),r.approver_ref || "—"],
      [copy("Assignee","当前受理人"),r.assignee_ref || "—"],[copy("Acceptance ends","申请期限"),shortUTC(r.expires_at)],
      [copy("Grant ends","授权期限"),shortUTC(r.grant_expires_at)],[copy("Control evidence ends","控制证据期限"),shortUTC(r.control_expires_at)]
    ]));
    const refs=make("details",undefined,"refs");
    refs.append(make("summary",copy("Evidence references","证据引用")),attributes([
      [copy("Request","申请"),r.request_ref],[copy("Approval","批准"),r.approval_ref || "—"],
      [copy("Basis","申请依据"),r.basis_ref],[copy("Current case evidence","本轮案件证据"),r.evidence_ref],
      [copy("Control","补偿控制"),r.control_ref],[copy("Observation","控制观测"),exceptionText(r.control_state)],
      [copy("Supporting evidence","控制证据"),r.control_evidence_ref || "—"]]));
    card.append(refs);
  }
  wrap.append(card);
  if (permitted("operate") && r.eligible) wrap.append(exceptionInput(r));
  if (r.incidents.length) {
    const events=panel(copy("Open incidents","未结历史事件"));
    events.classList.add("exception-incidents");
    events.append(make("p",copy("Recovery of access controls does not resolve the original business impact.",
      "恢复访问控制后，仍要跟进已经发生的业务影响。"),"muted"),
      resultTable([copy("Incident","事件"),t.owner,copy("First reported","登记时间"),copy("Evidence","证据")],r.incidents,
        i=>[richCell(i.incident_ref,exceptionText(i.state)),i.owner_ref,shortUTC(i.opened_at),i.evidence_ref]));
    wrap.append(events);
  }
  if (r.history.length) {
    const history=panel(copy("At the time of each import","历次导入时的核对结果"));
    history.classList.add("exception-history");
    history.append(resultTable([copy("Version","版本"),copy("Reviewed","核对时间"),t.result,copy("Request / approval","申请与批准")],r.history,
      item=>[richCell("#"+item.version,exceptionText(item.kind)),shortUTC(item.at),richCell(exceptionText(item.state),exceptionText(item.reason_code)),
        richCell(item.request_ref,item.approval_ref)]));
    wrap.append(history);
  }
  checkDeadline([r],wrap);
  return wrap;
}

function exceptionInput(r) {
  const path="/api/cases/"+r.case_id+"/exception";
  const area=panel(copy("Check a synthetic export","核对合成材料"));
  const scenarios=[
    ["accepted",exceptionText("accepted_until")],["mitigated",exceptionText("mitigated")],
    ["false-positive",exceptionText("false_positive")],["expired",exceptionText("exception_expired")],
    ["departed",exceptionText("identity_departed")],["revoked",exceptionText("authority_revoked")],
    ["failed-control",exceptionText("control_failed")],["expired-control",exceptionText("control_expired")],
    ["self-approval",exceptionText("self_approval")],["missing-control",exceptionText("control_missing")],
    ["missing-approval",exceptionText("approval_missing")]
  ];
  const pick=selectFilter(copy("Example","演练场景"),scenarios);
  pick.field.id="exception-scenario";
  const run=button(copy("Import exercise","导入演练"),()=>save(),true);
  run.dataset.action="import-exception";
  const file=make("input");
  file.type="file";
  file.accept=".json,application/json";
  file.hidden=true;
  file.onchange=()=>{if(file.files.length) save(file.files[0])};
  const upload=button(copy("Import JSON","导入 JSON"),()=>file.click());
  const template=link(copy("Download example","下载场景材料"),path+"/example/"+pick.field.value,"action");
  template.download="exception-sample.json";
  pick.field.onchange=()=>{template.href=path+"/example/"+pick.field.value};
  const controls=make("div",undefined,"actions exception-controls");
  controls.append(pick.wrap,run,file,upload,template);
  const note=make("p",undefined,"notice");
  note.hidden=true;
  note.setAttribute("role","status");
  area.append(make("p",copy("Each import adds to this case’s local history. Only synthetic references up to 16 KiB. No approval will be issued.",
    "导入将在此案的本机历史中增加一条核对记录。仅接受 16 KiB 以内的合成引用，不会签发批准。"),"muted"),controls,note);
  async function save(input) {
    const generation=accessGeneration;
    upload.disabled=run.disabled=pick.field.disabled=true;
    note.hidden=false;
    note.textContent=copy("Checking evidence…","正在核对材料…");
    try {
      if (input?.size>16384) throw new Error(copy("Limit 16 KiB.","文件不能超过 16 KiB。"));
      let body=input;
      if (!body) {
        const sample=await fetchJSON(path+"/example/"+pick.field.value);
        if (sample.version!==r.version || sample.subject?.evidence_ref!==r.evidence_ref ||
            sample.subject?.assignment_version!==r.assignment_version || sample.subject?.round!==r.round ||
            sample.subject?.assignee_revision!==r.assignee_revision)
          throw new Error(copy("The case has changed. Refresh first.","案件已有变化，请先刷新。"));
        body=JSON.stringify(sample);
      }
      requireCurrentAccess(generation);
      if (!area.isConnected) return;
      await submit(path,body);
      if (generation===accessGeneration && area.isConnected) await render();
    } catch(e) {
      note.textContent=copy("Import failed. Check the case version, scope and evidence, then refresh. ",
        "导入失败，请核对版本、范围和支撑材料后刷新。")+e.message;
    } finally {
      upload.disabled=run.disabled=pick.field.disabled=false;
      file.value="";
    }
  }
  return area;
}
