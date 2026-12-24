"use strict";

reportViews.set("provenance",{title:()=>copy("Model provenance","模型来源"),show:provenancePage});

const originLabels={
  "verified":["Verified","核对通过"],
  "pending":["Needs evidence","待补证据"],
  "violation":["Affected","受影响"],
  "trusted":["Signature verified","签名有效"],
  "invalid":["Invalid signature","签名无效"],
  "untrusted":["Untrusted key","密钥未受信"],
  "mismatch":["Binding mismatch","绑定不符"],
  "expired":["Expired","已过期"],
  "missing":["Missing","未提供"],
  "conflict":["Conflict","存在冲突"],
  "separate":["Separate record","单列"],
  "aligned":["Aligned","身份一致"],
  "dataset_version_missing":["Dataset version missing","数据集版本缺失"],
  "inventory_or_subject_unresolved":["Inventory or subject unconfirmed","清单或主体待核实"],
  "materials_unresolved":["Build inputs unconfirmed","构建材料待核实"],
  "alias_or_digest_conflict":["Conflicting name or digest","名称或摘要冲突"],
  "inventory_alignment_missing":["No matching inventory evidence","无法对齐清单证据"],
  "unsupported_predicate":["Unknown statement type","声明类型未知"],
  "statement_missing":["Missing statement","声明缺失"],
  "subject_binding_unresolved":["Subject not verified","主体未核实"],
  "proof_mismatch":["Binding or scope mismatch","绑定或范围不符"],
  "subject_identity_conflict":["Different build subject","构建主体不符"],
  "vendor_status_conflict":["Conflicting vendor statements","厂商声明冲突"],
  "builder_untrusted":["Builder not approved","构建者未获批准"],
  "build_process_mismatch":["Process differs from approval","构建流程与批准项不同"],
  "proof_untrusted":["Signer not trusted","签发身份未受信"],
  "proof_missing":["No independent receipt","缺少独立回执"],
  "proof_expired":["Receipt has expired","回执已过期"],
  "proof_invalid":["Invalid receipt","回执无效"],
  "vendor_reports_affected":["Vendor lists this release as affected","厂商明确列出当前版本"],
  "training":["Training","训练"],
  "evaluation":["Evaluation","评测"],
  "fixed":["Fixed","已修复"],
  "not_affected":["Not affected","未受影响"],
  "affected":["Affected","受影响"],
  "under_investigation":["Under investigation","调查中"]
};

function originWord(code) {
  return Object.hasOwn(originLabels,code) ? copy(...originLabels[code]) : translated({},code);
}

function originCheck(state) {
  const tone=state==="verified" ? "ok" : state==="violation" ? "risk" : "pending";
  return make("span",originWord(state),"badge "+tone);
}

function originTable(title,headers,rows,cells,open=false) {
  const box=make("details",undefined,"panel panel-inner");
  box.open=open;
  box.append(make("summary",title+" · "+(rows?.length||0)),resultTable(headers,rows || [],cells));
  return box;
}

function provenancePage(data) {
  const wrap=analysisHeader(data,reportViews.get("provenance").title(),
    copy("Which model is deployed, what built it and which vendor statements cover this release?",
      "当前部署的是哪个模型？哪些数据集参与了构建？厂商声明针对哪个版本？"),
    copy("Compare five independent exports for a credit assistant. Test a valid receipt from an unapproved builder.",
      "对照授信助手的五份来源记录，检查签名有效但构建者未获批的情况。"),[
    ["default",copy("All six checks","六项核对")],
    ["missing-version",copy("Missing dataset version","数据集版本缺失")],
    ["alias-conflict",copy("Conflicting alias","别名冲突")],
    ["foreign-version",copy("Different package version","清单版本不符")],
    ["unknown-predicate",copy("Unknown statement type","构建声明类型未知")],
    ["missing-statement",copy("Missing statement","缺少构建声明")],
    ["other-subject",copy("Different subject","声明主体不符")],
    ["vex-conflict",copy("Contradictory advisory","厂商声明冲突")],
    ["untrusted-builder",copy("Unapproved builder","构建者未获批")],
    ["missing-material",copy("Missing build material","缺少构建材料")],
    ["other-process",copy("Different process","构建流程不符")],
    ["untrusted-key",copy("Unknown signer","签发者未受信")],
    ["missing-proof",copy("Missing proof","缺少回执")],
    ["expired-proof",copy("Expired proof","回执过期")],
    ["scope-mismatch",copy("Wrong scope","授权范围不符")],
    ["tampered",copy("Modified receipt","回执已修改")],
    ["affected",copy("Current release affected","当前版本受影响")]
    ]);
  const r=data.report;
  if (!r) return wrap;
  const a=r.artifact,b=r.build,s=r.summary;
  const top=statCards([[originWord("verified"),s.verified],[originWord("pending"),s.pending],
    [originWord("violation"),s.violations],[copy("Matched subjects","匹配主体"),s.matched+" / "+s.subjects]]);
  top.dataset.provenance=[s.verified,s.pending,s.violations].join("/");
  top.dataset.proof=b.signature;
  const target=panel(a.name+" · "+a.version);
  target.classList.add("stack");
  target.append(attributes([
    [copy("Deployment","部署"),r.deployment_id+" · "+r.revision],
    [copy("Dependency / binding","依赖与绑定"),r.dependency_id+" · "+r.binding_id],
    [copy("Owner","责任方"),r.owner_ref],[copy("Package","软件包"),a.purl],[copy("Digest","制品摘要"),a.digest]
  ]));
  const first=[...r.findings].sort((x,y)=>Number(x.decision==="verified")-Number(y.decision==="verified"));
  const rules=panel(copy("What the evidence supports","证据能支持哪些结论"));
  rules.classList.add("stack");
  rules.append(resultTable([copy("Check","核对项"),copy("Result","结论"),copy("Reason","依据"),copy("Next action","下一步")],
    first,f=>[richCell(bilingual(f.headline),f.rule),originCheck(f.decision),
      richCell(f.reasons?.length ? f.reasons.map(originWord).join(" · ") : copy("Matched","相符"),evidenceList(f.evidence)),bilingual(f.action)]));
  wrap.append(top,target,rules);
  const build=panel(copy("Build and signature","构建与签名"));
  build.classList.add("stack");
  build.append(make("p",copy(
    "A verified signature covers a receipt. Also check the builder, process, subject and input digests in K-B6.",
    "签名有效说明回执已验签。请同时核对 K-B6 中的构建者、流程、主体和输入摘要。"),"muted"),
    attributes([[copy("Receipt signature","回执签名"),originWord(b.signature)],
      [copy("Builder","构建者"),b.builder || "—"],[copy("Process","流程"),b.build_type || "—"],
      [copy("Statement type","声明类型"),b.predicate_type || "—"],[copy("Statement digest","声明摘要"),b.statement_digest || "—"]]));
  const digest=copy("Digest","摘要");
  wrap.append(build,
    originTable(copy("Statement subjects","声明主体"),[copy("Name","名称"),digest,copy("Current artifact","当前制品")],r.subjects,
      x=>[x.name,x.digest,x.matched ? copy("Match","匹配") : copy("Other subject","其他主体")],true),
    originTable(copy("Build materials","构建材料"),[copy("Reference","引用"),digest],b.materials,x=>[x.name,x.digest]),
    originTable(copy("Datasets","数据集"),[copy("Purpose","用途"),copy("Dataset","数据集"),copy("Version","版本"),digest],
      r.datasets,x=>[originWord(x.purpose),x.ref,x.version || "—",x.digest || "—"]),
    originTable(copy("SPDX packages","SPDX 软件包"),[copy("Software","软件"),"PURL",digest,copy("Checksums","校验值")],r.packages,
      x=>[richCell(x.name,x.version),x.purl,x.digest || "—",(x.checksums||[]).map(v=>v.algorithm+" · "+v.checksumValue).join(" / ") || "—"]),
    originTable(copy("Cross-inventory identity","跨清单身份"),["PURL",copy("Aliases","别名"),copy("Sources","来源"),digest,copy("Status","状态")],
      r.components,x=>[x.purl || "—",(x.aliases||[]).join(" · "),(x.origins||[]).join(" · "),(x.digests||[]).join(" · "),originWord(x.state)]),
    originTable(copy("Vendor statements by release","各版本厂商声明"),[copy("Advisory","公告"),"PURL",copy("Vendor status","厂商状态"),copy("Basis","依据")],r.products,
      x=>[x.advisory,x.purl,originWord(x.status),x.basis],s.violations>0),
    originTable(copy("Source exports","来源导出"),[copy("Document","文档"),copy("Authority","签发方"),
      copy("Effective / known (UTC)","生效与获知（UTC）"),digest],
      r.sources,x=>[richCell(x.role,x.id),richCell(x.authority_ref,x.evidence_ref),richCell(shortUTC(x.at),shortUTC(x.known_at)),x.digest]));
  return wrap;
}
