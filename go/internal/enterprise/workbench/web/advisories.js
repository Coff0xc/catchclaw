"use strict";

function briefButton(id) {
  const title = copy("Handoff summary", "交接摘要");
  const triggerButton = button(title, async event => {
    const trigger = event.currentTarget;
    trigger.disabled = true;
    try {
      const data = await fetchJSON("/api/cases/" + id + "/brief");
      if (!trigger.isConnected) return;
      const dialog = make("dialog", undefined, "brief");
      dialog.setAttribute("aria-label", title);
      const text = make("textarea");
      text.setAttribute("aria-label", title);
      text.readOnly = true;
      text.value = data[lang];
      const actions = make("div", undefined, "actions");
      const result = make("span", "", "muted");
      result.setAttribute("role","status");
      const saved = make("p",undefined,"notice");
      saved.setAttribute("role","status");
      let receipt = data.confirmed && {...data.confirmed,owner:!!data.confirmation?.owner};
      function showReceipt(zh) {
        saved.hidden = !receipt;
        if (!receipt) return;
        saved.dataset.briefReceipt = "confirmed";
        const label = receipt.owner ? (zh ? "已签收。本轮处置与随访仍需分别完成" : "Receipt recorded. Remediation and follow-up remain separate") :
          receipt.exercise ? (zh ? "已在演练中确认" : "Confirmed in exercise") :
          (zh ? "已确认收到本轮依据" : "Evidence receipt confirmed");
        const revision = make("code",receipt.revision.slice(0,19));
        revision.title = receipt.revision;
        saved.replaceChildren(label+" · "+time(receipt.at)+(zh ? " · 版本 " : " · Version "),revision);
      }
      showReceipt(lang==="zh");
      const switchLanguage = button(lang === "zh" ? "English" : "中文", () => {
        const zh = text.value !== data.zh;
        text.value = zh ? data.zh : data.en;
        switchLanguage.textContent = zh ? "English" : "中文";
        showReceipt(zh);
        result.textContent = "";
      });
      const copyText = button(copy("Copy text", "复制摘要"),async()=>{
        try {
          await navigator.clipboard.writeText(text.value);
          result.textContent=copy("Copied","已复制");
        } catch {
          text.focus();
          text.select();
          result.textContent=copy("Text selected. Copy it with your keyboard.","已选中文本，请使用键盘复制。");
        }
      },true);
      const generation=accessGeneration;
      const refresh=data.confirmation && permitted("operate");
      actions.append(copyText,switchLanguage);
      if (refresh && !receipt) {
        const label=data.confirmation.exercise ? copy("Confirm in exercise","演练确认收到") : copy("Confirm evidence received","确认收到本轮依据");
        const confirm=button(label,async()=>{
          confirm.disabled=true;
          try {
            requireCurrentAccess(generation);
            const stamp=await submit("/api/cases/"+id+"/receipt",JSON.stringify({revision:data.confirmation.revision}));
            requireCurrentAccess(generation);
            receipt={...data.confirmation,at:stamp.at};
            showReceipt(text.value===data.zh);
            confirm.dataset.confirmed="true";
            confirm.hidden=true;
            saved.tabIndex=-1;
            saved.focus();
          } catch {
            result.textContent=copy("Reopen the summary and check the assignment and authorization.",
              "请重新打开摘要，核对最新分派和接收授权。");
          }
        });
        confirm.dataset.confirmReceipt="true";
        actions.append(confirm);
      }
      actions.append(button(copy("Done","完成"),()=>dialog.close()),result);
      const instruction=data.confirmation?.owner && !receipt ?
        copy("Confirm only after checking this evidence. This stops the owner timer for this local check. It does not verify a repair or close the case.",
          "请核对本轮依据后签收。签收只停止本机这一项的责任人计时，修复仍需独立复核，案件不会自动关闭。") :
        copy("Only this case is included. Check the recipient before sharing.", "仅包含当前案件。交接前请核对接收人。");
      dialog.append(make("h2",title),make("p",instruction,"muted"),saved,text,actions);
      dialog.onclose=async()=>{
        const current=trigger.isConnected && generation===accessGeneration;
        dialog.remove();
        if (refresh && current) {
          await render();
          const detail=main.querySelector(".delivery-detail");
          if (detail) focusOutcome(detail);
        }
      };
      main.append(dialog);
      dialog.showModal();
      text.setSelectionRange(0, 0);
      text.scrollTop = 0;
    } catch (error) {
      if(trigger.isConnected) trigger.insertAdjacentElement("afterend",make("small",error.message,"notice"));
    } finally { trigger.disabled = false; }
  });
  triggerButton.dataset.handoffSummary=id;
  return triggerButton;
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
  if (!active) {
    if(!data.next || !permitted("operate")) picker.append(make("p",copy("No matched bulletin. Import a synthetic supply report.", "尚无匹配公告，请导入合成供应链报告。"),"muted"));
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
  wrap.append(summary,statCards([[copy("Deployments","部署"),active.total],[copy("Affected incl. reopened","受影响（含重开）"),active.affected],
    [t.pending,active.pending],[t.status.ready_to_close,active.ready]]));
  const list=make("section",undefined,"panel panel-inner");
  list.classList.add("advisory-work");
  list.append(make("h2",copy("Actions by deployment","逐部署处置")));
  if(active.reopened) list.append(make("p",t.reopened+" · "+active.reopened,"notice"));
  for(const d of active.deployments) {
    const block=make("article",undefined,"deployment");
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
