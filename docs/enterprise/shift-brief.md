# 查看交接摘要后继续值班演练 · Resume after a handoff summary

[中文](#zh) · [English](#en) · [七步演练 / Guided shift](guided-shift.md) · [复制前核对 / Copy checks](brief-freshness.md)

<a id="zh"></a>

## 关掉摘要会执行下一步吗？

不会。打开或核对摘要都会留下读取记录，即使无人可以签收，当前步骤的版本也会变化。关闭摘要后，工作台等待读取和已提交的签收请求完成，再读取服务端保存的进度。若原按钮仍在，焦点回到同一案件的**交接摘要**。下一步由操作员或管理员明确点击。

1. 新开本机合成工作区，选择**值班演练 → 开始演练 → 发起检查**。打开 `support-mcp` 的**交接摘要**，选择**完成**。第一步仍已完成，可直接点**复核修复**。
2. 第五步**载入公告**后，打开 `mcp-live` 的摘要再关闭。页面仍停在第五步，可直接点**复核升级**。建议关单仍需独立处置，载入回退后原案会重开。
3. 若另一位操作者在你阅读时推进了演练，复制前的核对发现案件变化会阻止复制。选择**查看当前案件**，在演练内查看最新证据，再选**返回值班演练**。无权查看、暂停或链接失效时请重新核对当前范围。

若其他操作在页面更新后又改变了版本，服务端仍拒绝旧请求。用演练页的**刷新**核对已保存的步骤、角色和来源授权。不会自动重试。受控工作区整页重载后需要重新登录。普通案件、原始报告权限和签收条件沿用原规则。

<a id="en"></a>

## Does closing a summary advance the exercise?

No. Opening or checking a summary records an audited read and changes the step revision, even when nobody can confirm receipt. On close, the workbench waits for pending checks and any submitted receipt, then reads the saved progress. Focus returns to **Handoff summary** for the same case when available. An operator or administrator chooses the next step.

1. In a new local synthetic workspace, select **Guided shift → Start exercise → Run check**. Open the **Handoff summary** for `support-mcp` and select **Done**. Step 1 is still complete. Select **Verify repair** directly.
2. After **Load advisory** at step 5, open and close the summary for `mcp-live`. Step 5 is still complete. Select **Verify upgrade**. A closure recommendation still needs an independent decision. Loading the rollback reopens the case.
3. If another operator advances the exercise and the case changes, the copy check blocks the old summary. Select **View current case** for the latest evidence inside the exercise, then **Back to guided shift**. Check the current scope if access changed, the exercise paused or the link expired.

A later change can still invalidate a step. Use **Refresh** on the guided page to check the saved step, role and source grant. The server rejects stale requests and the page never retries them automatically. Reloading a protected page requires another sign-in. Ordinary case links, original report permissions and receipt rules stay unchanged.

## 本机复验 · Local verification

在仓库根目录运行。使用 Go、本机依赖、Node 24+ 和独立的 Chrome 或 Chromium 配置。Windows 下给两条命令中的程序名加上 `.exe`。

Run from the repository root with Go, local dependencies, Node 24+ and a separate Chrome or Chromium profile. On Windows, append `.exe` to both references to the binary.

```sh
go -C go test -mod=readonly -count=1 -shuffle=on -run '^Test(Shift|Brief|AdvisoryWalkthroughAndBrief)' ./internal/enterprise/workbench
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --shift-only --screenshots
```

[演练脚本](../../scripts/workbench-shift.mjs)的 `cases.shiftBrief` 记录两种语言、关闭后继续、旧请求返回 409、延迟核对、两案变更后回到当前证据，以及跨登录迟到响应。复验仅用本机合成材料，脚本通过另一条明确提交的请求模拟并行推进，用页面内计数代替系统剪贴板。

The [browser script](../../scripts/workbench-shift.mjs) records both languages, continued progress, stale HTTP 409 responses, delayed checks, guided navigation for both changed cases and a late response after sign-out under `cases.shiftBrief`. It uses local synthetic materials, a separate explicit request to simulate concurrent progress and an in-page counter in place of the system clipboard.

**#290 独立走查。** 修复前，英文首轮查看摘要后，第二步因版本过期被拒绝。修复后，同机 Chrome 159、Node 24.19.0 的 `--shift-only` 走查通过 97 项布局检查和 684 次渲染检查。97 项中有 8 项直接检查本次摘要路径，分别在英文 1440 像素与中文 320 像素下验证关闭前的两个摘要和两案变化后的提示。原版本请求仍返回 409。回退到旧界面时，关闭摘要后先点演练页的**刷新**，再核对下一步。此次未更改服务端接口或存储格式。

**Independent #290 run.** Before the fix, opening the first English summary left step 2 with a rejected revision. On the same host, Chrome 159 and Node 24.19.0 passed 97 layout checks and 684 render checks in `--shift-only` after the fix. Eight layouts covered these summaries and both changed-case warnings at 1440 px in English and 320 px in Chinese. Old revisions still returned 409. On an older build, select **Refresh** in the guided shift after closing the summary and verify the next step. No server API or storage format changed.
