"use strict";

function auditTransfer(status) {
  const panelTitle=copy("Offline audit export","离线交付审计记录");
  const box=panel(panelTitle);
  box.classList.add("stack");
  const actionBar=make("div",undefined,"actions");
  const message=make("div",undefined,"muted");
  message.setAttribute("role","status");
  const refresh=button(copy("Refresh journal","刷新日志"),()=>render());
  const labels={
    empty:copy("No exportable activity","暂无可交付记录"),
    ready:copy("Ready to export","可导出"),
    pending:copy("Awaiting a receipt","待核对回执"),
    failed:copy("Retry required","需重试"),
    retried:copy("Retry awaiting confirmation","已重试，待核实"),
    acknowledged:copy("Receipt matched","已核对回执")
  };
  if (!status) {
    box.append(make("p",copy("Unable to reconstruct the export history. Check this workspace before retrying.",
      "无法还原交付记录。请先核实工作区再重试。"),"notice"),refresh);
    return box;
  }
  const state=status.state, pending=["pending","retried"].includes(state);
  box.dataset.delivery=state;
  const headline=make("div",undefined,"actions");
  headline.append(make("strong",labels[state]),make("span",copy(
    "Only verifies a local file. It does not confirm delivery to an external system.",
    "仅核对本机文件。外部系统是否收到需另行确认。"),"muted"));
  box.append(headline,statCards([[copy("Confirmed through","已确认至"),status.through],
    [copy("Snapshot total","快照总数"),status.high_water],[copy("Page","当前页"),status.page],
    [copy("Attempts","交付尝试"),status.attempts]]));
  if (status.newer) box.append(make("p",copy("More activity has arrived. Finish this snapshot before exporting the next one.",
    "已有新记录。当前快照核对完毕后，可继续导出新增部分。"),"notice"));
  if (status.batch_id) {
    const more=make("details",undefined,"refs");
    more.append(make("summary",copy("Batch details","批次信息")+" · "+status.count+copy(" records"," 条")),
      attributes([[copy("Source","工作区标识"),status.source_id],[copy("Page digest","本页摘要"),status.batch_id],
        [copy("Last confirmed receipt","最近确认的回执"),status.receipt_id || "—"]]));
    box.append(more);
  }
  const guide=make("p",copy(
    "Export up to 64 redacted entries per page. Check the page here or with the offline command. Load the matching receipt to continue. Delivery actions stay in the journal and do not enter the export.",
    "每页最多导出 64 条脱敏记录。可在本页或用离线命令核对文件。再导入对应回执，继续下一页。交付动作保留在操作日志中，导出时排除。"),"muted");
  const generation=accessGeneration;
  let sending=false;
  async function send(op,file) {
    if (sending || !box.isConnected || generation!==accessGeneration) return;
    sending=true;
    for (const el of actionBar.querySelectorAll("button")) el.disabled=true;
    message.textContent=copy("Checking the current batch…","正在核对当前批次…");
    try {
      if (file && file.size>(op==="verify" ? 128*1024 : 4096)) {
        message.textContent=copy("File too large. Use one audit page or one receipt.","文件过大。请选择单页记录或一份回执。");
        return;
      }
      const res=await localRequest("/api/audit/export/"+op,{method:"POST",body:file,
        headers:{"X-CatchClaw-Session":"synthetic","X-CatchClaw-Revision":status.revision}});
      if (!res.ok) {
        message.textContent=res.status===409 ?
          copy("The journal or file does not match. Refresh and check the original batch.",
            "日志已变化或文件不匹配。请刷新并核对原批次。") :
          copy("Check the file format, size and record order.","请核对文件格式、大小与记录顺序。");
        return;
      }
      if (op==="page" || op==="verify") {
        const content=await res.blob();
        requireCurrentAccess(generation);
        if (!box.isConnected) return;
        const url=URL.createObjectURL(content);
        const a=link("",url);
        a.download=op==="page" ? "audit-page.json" : "audit-receipt.json";
        a.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
        if (op==="verify") {
          message.textContent=copy("Receipt prepared. Load it after verifying the batch.","已生成回执。核实批次后请导入确认。");
          return;
        }
      } else await res.json();
      if (box.isConnected && generation===accessGeneration) await render();
    } catch {
      if (box.isConnected && generation===accessGeneration) message.textContent=copy(
        "The action could not be confirmed. Refresh to check the journal before retrying.",
        "暂时无法确认结果。重试前请刷新查看操作日志。");
    } finally {
      sending=false;
      for (const el of actionBar.querySelectorAll("button")) el.disabled=false;
    }
  }
  function add(op,label,input=false,primary=false) {
    const file=make("input");
    file.type="file";
    file.accept=".json,application/json";
    file.hidden=true;
    if (input) {
      file.dataset.file=op;
      file.onchange=()=>{
        const f=file.files[0];
        file.value="";
        if (f) send(op,f);
      };
      actionBar.append(file);
    }
    const b=button(label,()=>input ? file.click() : send(op),primary);
    b.dataset.audit=op;
    actionBar.append(b);
  }
  if (status.has_more) {
    add("page",state==="failed" ? copy("Retry same page","重试原页") : pending ? copy("Download again","再次下载") :
      state==="acknowledged" ? copy("Export next page","导出下一页") : copy("Export first page","导出第一页"),false,!pending);
  }
  if (pending) {
    add("verify",copy("Verify a page","核对记录页"),true);
    add("receipt",copy("Load receipt","导入回执"),true,true);
    add("failed",copy("Mark as failed","记录交付失败"));
  }
  actionBar.append(refresh);
  box.append(guide,actionBar,message);
  return box;
}
