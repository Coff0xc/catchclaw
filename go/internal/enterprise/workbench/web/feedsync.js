"use strict";

reportViews.set("feedsync",{title:()=>copy("Source windows","来源同步"),show:feedPage});

function feedLabel(key) {
  const words={
    complete:["All pages received","分页已收齐"],partial:["Incomplete window","来源窗口不完整"],
    blocked:["Check source access","需核对来源授权"],current:["Up to date","已更新"],
    pending:["Waiting for pages","待补页"],missing:["Window missing","缺少窗口"],
    stale:["Previous window only","仅旧窗口"],conflict:["Inconsistent sources","记录冲突"],
    unauthorized:["Grant inactive","授权失效"],missing_pages:["Missing pages","缺页"],
    missing_window:["Missing window","窗口中断"],snapshot_expired:["Expired evidence","证据过期"],
    cursor_conflict:["Cursor mismatch","游标不符"],grant_not_active:["Access expired or withdrawn","授权已到期或撤销"],
    reused_provenance:["Same origin reused","复用了同一来源"],batch_conflict:["Batch mismatch","批次冲突"],
    correction_conflict:["Conflicting changes","更正冲突"],unknown_predecessor:["Prior window unknown","前序窗口未知"],
    waiting_predecessor:["Needs an earlier window","等待前序窗口"],event_conflict:["Conflicting observations","观测冲突"],
    binding_conflict:["Different binding","不同绑定"],page_conflict:["Conflicting page","分页冲突"]
  };
  if (Object.hasOwn(words,key)) return copy(...words[key]);
  const labels=checkLabels();
  if (Object.hasOwn(labels,key)) return labels[key];
  return reason(key);
}

// One read for the whole table, including later client-side pages. Never
// resolve a comparison, or pair rows from two different feed revisions.
async function feedCheckLookup(data) {
  if (data.scenario) return {reason:"preview"};
  if (!workspace.checks) return {reason:"scope_changed"};
  try {
    const v = await fetchJSON("/api/checks");
    const nav = v.source_navigation;
    if (!nav || !data.revision || nav.revision !== data.revision) return {reason:"view_changed"};
    return nav;
  } catch {
    return {reason:"unavailable"};
  }
}

function feedCheckCell(lookup, group, row) {
  const cell = make("span",copy("Checking…","核对中…"));
  lookup.then(nav => {
    const target = nav[group]?.[row.index];
    if (nav.reason || !target?.ref) {
      const why = nav.reason || target?.reason || "unavailable";
      cell.dataset.checkTarget = why;
      cell.textContent = sourceCheckReason(why);
      return;
    }
    const lead = group === "leads";
    const text = lead ? copy("View pending lead","查看待认领项") : copy("View this check","查看本轮任务");
    const a = link(text,"#checks/source/"+target.ref,"case-link");
    a.setAttribute("aria-label",text+" · "+row.value.endpoint_id);
    cell.dataset.checkTarget = lead ? "lead" : "task";
    cell.replaceChildren(a);
  });
  return cell;
}

function feedPage(data) {
  const scenarios=[
    ["default",copy("One window","一个完整窗口")],
    ["interrupted",copy("Interrupted export","分页中断")],
    ["resume",copy("Resume the export","补入缺页")],
    ["complete",copy("Two complete windows","两个完整窗口")],
    ["reordered",copy("Pages out of order","分页乱序")],
    ["duplicate",copy("Repeated page","原样重试")],
    ["missing-page",copy("One missing page","缺一页")],
    ["missing-window",copy("Window skipped","中间窗口缺失")],
    ["cursor-conflict",copy("Conflicting cursor","游标冲突")],
    ["before-correction",copy("Before correction","更正到达前")],
    ["corrected",copy("Later correction","迟到更正")],
    ["revoked",copy("Grant withdrawn","授权撤销")],
    ["reused-provenance",copy("Reused source","来源复用")],
    ["stale",copy("Outdated snapshot","旧窗口过期")],
    ["status",copy("No pages received","尚未收件")]
  ];
  const wrap=analysisHeader(data,reportViews.get("feedsync").title(),
    copy("Check the gateway and external observer separately. Missing pages can change which endpoint needs attention.",
      "分别查看网关和独立观测的进度，确认缺页会影响哪些入口。"),
    copy("Replay the original gateway and observer pages for five endpoints. A separate lead needs ownership review.",
      "用两个来源的原始分页重放五个入口，另有一条线索需要认领。"),scenarios);
  const r=data.report;
  if (!r) return wrap;
  const s=r.summary,t=strings[lang];
  const box=panel(feedLabel(r.state));
  box.classList.add("verify");
  box.dataset.feedsync=[r.state,s.registered,s.confirmed,s.expected,s.needs_evidence,s.unclaimed,s.usable,s.stale,s.outstanding,s.duplicates,s.pending_pages].join("/");
  box.append(make("p",copy("This is an isolated replay of declared synthetic sources. Receiving all pages does not guarantee an observation for every endpoint. No checks, assignments or case changes are sent.",
    "独立重放合成来源。收齐所有分页后，仍可能缺少个别入口的观测。此处只显示建议，不会发起检查、转派或改变案件。"),"muted"));
  box.append(statCards([[copy("Registered","登记入口"),s.registered],[t.status.confirmed_risk,s.confirmed],[t.status.expected,s.expected],[t.status.needs_evidence,s.needs_evidence]]));
  box.append(make("p",[
    copy("Usable records","可用记录")+" "+s.usable,copy("Missing records","缺失记录")+" "+s.outstanding,
    copy("Older records","旧记录")+" "+s.stale,copy("Repeated pages","重复页")+" "+s.duplicates,
    copy("Pages held","暂存页")+" "+s.pending_pages,copy("Unclaimed","待认领")+" "+s.unclaimed].join(" · ")));
  if(workspace.checks) box.append(link(copy("Open active checks","查看当前检查任务"),"#checks","case-link"));
  wrap.append(box);
  const windows=panel(copy("Latest complete windows","最近完整窗口"));
  windows.classList.add("feed-windows","verify");
  const interval=v=>v.started_at && v.ended_at?richCell(time(v.started_at),time(v.ended_at)):"—";
  windows.append(make("p",copy("The first reference identifies the last accepted cursor. The second identifies the facts. A correction can change facts at the same cursor.",
    "第一项摘要标识最后接受的游标，第二项标识该窗口的事实。迟到更正可在同一游标下改变事实。"),"muted"),
    resultTable([t.observation,t.result,copy("From / through","起止时间"),t.known,copy("Usable / missing / old","可用、缺失、旧记录"),copy("References","摘要")],r.sources,v=>[
      richCell(t.roles[v.role]||v.role,v.source_id),feedLabel(v.state),interval(v),v.known_at?time(v.known_at):"—",
      [v.usable,v.outstanding,v.stale].join(" / "),v.cursor_ref?evidenceList([v.cursor_ref,v.facts_digest].filter(Boolean)):"—"]));
  if(r.gaps.length) {
    const gap=resultTable([t.observation,t.result,copy("Gap interval","未覆盖窗口"),copy("Missing pages","待补页码")],r.gaps,v=>[
      v.source_id,feedLabel(v.reason),interval(v),v.missing_pages?.join(", ")||"—"]);
    gap.classList.add("feed-gaps");
    windows.append(gap);
  }
  wrap.append(windows);
  const lookup=feedCheckLookup(data);
  const indexed=(value,index)=>({value,index});
  const locate=copy("Current check","定位检查");
  const routes=panel(copy("Registered endpoints","已登记入口"));
  routes.classList.add("feed-routes","verify");
  routes.append(make("p",copy("Open a matching check to compare its result and timing. A match never supplies missing evidence.",
    "打开对应任务可对照结果和时间。定位不会补入缺失的证据。"),"muted"),
    resultTable([t.ingress,t.owner,t.result,copy("Recommended contact","建议接手人"),locate],r.routes.map(indexed),row=>{
      const v=row.value;
      return [richCell(v.endpoint_id,v.binding_id),v.owner,richCell(status(v.decision),v.reason==="expected"?"":feedLabel(v.reason)),
        v.decision==="expected"?"—":v.assignee,feedCheckCell(lookup,"routes",row)];
    }));
  wrap.append(routes);
  if(r.leads.length) {
    const leads=panel(copy("Separate ownership review","清单外线索"));
    leads.classList.add("feed-leads","verify");
    leads.append(resultTable([t.ingress,copy("Observed","观测时间"),copy("Ownership team","认领团队"),locate],r.leads.map(indexed),row=>{
      const v=row.value;
      return [richCell(v.endpoint_id,v.binding_id),time(v.observed_at),v.owner,feedCheckCell(lookup,"leads",row)];
    }));
    wrap.append(leads);
  }
  return wrap;
}
