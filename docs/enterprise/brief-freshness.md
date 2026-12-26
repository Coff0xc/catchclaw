# Check a handoff before copying / 复制交接摘要前复核

## English

A summary left open on one screen can describe a repair that has already been rolled back on another. **Copy text** now checks the currently authorized summary for that one case. A copy never signs a receipt, approves a repair or closes a case.

### Try it in two tabs

1. Start the local workbench. In tab A open **Supplier advisories** (`#advisories`), select **Load discovery**, then **Verify upgrade**. Open the **Handoff summary** for `mcp-live`. It should say *Round 1 · Closure recommended*.
2. Open the same loopback address in tab B. In **Supplier advisories**, select **Load rollback**. Check that `mcp-live` reopened in round 2.
3. Return to tab A and select **Copy text**. Expect *Previous summary* and *Nothing was copied*. If the read is still permitted, the dialog keeps the previous text for reference. Switching languages shows the corresponding historical translation. Neither version is copied.
4. Select **View current case** and open **Handoff summary** again. Review the round 2 evidence before copying. The earlier text is never silently replaced with another recommendation.

An unrelated assignment does not invalidate the text. Revoking only receipt permission leaves copying available while the summary remains readable. A failed read, lost access or invalid response cannot trigger a keyboard fallback. If access cannot be checked, the dialog hides its text and offers the current case. Signing out discards the dialog.

### What the check covers

The browser uses `GET /api/cases/{id}/brief` under the original scope, role and assignment checks. The optional `X-CatchClaw-Brief` header selects `open` or `compare`. A comparison records the normal read audit. It does not advance the recipient's opened version, issue a receipt capability or post to `/receipt`. The default response and the existing receipt digest are unchanged.

Before writing, compare `case_id`, `round`, `decision`, `owner`, `assignee`, `zh`, `en` and `content_revision`. The last field is a SHA-256 digest of the scoped case ID, owner, current decision, local facts digest, two texts and round under `catchclaw.brief-content/v1`. It excludes the workspace journal position and receipt status. The digest cannot authorize an action.

Only the active dialog, language selection, request and login can finish a pending check. If the browser refuses a clipboard write, the dialog checks again before selecting the exact text for one manual keyboard copy. That selection expires on loss of focus or a language change. The check is a point-in-time comparison. It cannot recall text already copied or prevent a later change after a selection is prepared. Reopen the case if handing off later.

## 中文

一个标签页保留的修复建议，可能已经在另一个标签页中因回退而失效。选择**复制摘要**时，工作台会按当前权限重新核对这一个案件。复制不会签收、批准修复或关单。

### 用两个标签页复现

1. 启动本机工作台。在标签页 A 进入**供应链公告**（`#advisories`），依次选择**载入发现**和**载入升级复核**。打开 `mcp-live` 的**交接摘要**，应显示“第 1 轮 · 建议关单”。
2. 在标签页 B 打开同一个本机地址，进入公告页并选择**载入回退**。确认 `mcp-live` 已在第 2 轮重开。
3. 回到 A，选择**复制摘要**。应出现“历史摘要”和“未复制”提示。仍有读取权限时，原文会保留供查阅，切换语言也只展示原来的译文。两种语言的旧建议均不会复制。
4. 选择**查看当前案件**，重新打开**交接摘要**。核对第 2 轮证据后再复制。旧摘要不会被另一条建议悄悄替换。

其他案件的分派变化不会妨碍复制。只撤回签收权限且仍可查看摘要时，内容未变即可复制。读取失败、失去查看权限或响应无效时，不进入手动复制流程。无法核实访问权限时隐藏正文并提供返回当前案件的入口。退出登录后关闭摘要。

### 核对范围

浏览器仍访问 `GET /api/cases/{id}/brief`，沿用原有范围、角色和分派检查。请求头 `X-CatchClaw-Brief` 可指定 `open` 或 `compare`。核对会留下原有读取审计，不会推进接收人已打开的版本，不会发放签收凭据，也不调用 `/receipt`。不传该请求头时，原响应格式和签收摘要不变。

复制前逐项比较案件标识、轮次、结论、负责人、接手人、中英文正文和 `content_revision`。该字段采用 `catchclaw.brief-content/v1` 和 SHA-256，覆盖含范围的案件标识、负责人、当前结论、业务事实摘要、两种正文和轮次。工作区日志位置、签收状态均不参与计算。该值不能授予任何权限。

核对结果只对当前弹窗、语言选择、请求和登录状态有效。浏览器拒绝异步写入剪贴板时，工作台再次核对内容，再选中相应文本，允许一次键盘手动复制。失焦或切换语言会取消这次手动复制。核对只保证当时的状态，无法收回已经复制的文字，也不能阻止选中文字后发生的新变化。稍后再交接时请重新打开当前案件。

## Local verification / 本机复验

From the repository root, use Go 1.27.5 with dependencies available locally, Node.js 24 or newer, and a local Chrome installation. The examples use an existing workbench executable. Adjust its path for your build.

从仓库根目录执行，准备 Go 1.27.5、本机依赖、Node.js 24 或更新版本以及本机 Chrome。下例使用已有工作台程序，请按实际构建位置替换路径。

```sh
cd go
go test -mod=readonly -count=1 -shuffle=on -run '^Test(Brief|AdvisoryWalkthrough|Delivery)' ./internal/enterprise/workbench
cd ..
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --handoff-only --screenshots
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --refund-only --screenshots
```

The standalone #285 `--handoff-only` run passed 23 layout checks, including the real two-tab scenario in English at 1366 px and Chinese at 320 px. The separate `--refund-only` run passed 15 layout checks, including designated receipt and withdrawal. These counts cover the isolated runs only. The integrated suite also checks ownership transfers and deployment lookup. The browser uses a document-local simulated clipboard. The Go tests cover same-round owner changes, a reassignment, permission withdrawal, unchanged legacy responses and restart. All inputs are synthetic.

#285 单独运行 `--handoff-only` 时通过 23 项布局检查，包括英文 1366 像素和中文 320 像素的真实双标签页场景。另行运行 `--refund-only` 通过 15 项布局检查，包含指定接收人签收及撤权。数字仅对应这两次独立走查，整合后的脚本另含归属变更和部署检索回归。浏览器只使用页面内的模拟剪贴板。Go 测试覆盖同轮换组、重新分派、撤权、旧响应兼容和重启。所有材料均为合成数据。
