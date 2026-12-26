# 在入口检查中核对权限、组件与退款 · Combined checks

[中文](#zh) · [English](#en) · [#269](https://github.com/Coff0xc/catchclaw/issues/269) · [判定依据 / Evaluation](inspection.md) · [入口计划 / Dispatch](dispatch.md) · [本机运维 / Local setup](local-workspace.md)

<a id="zh"></a>

## 先看一次退款为什么值得跟进

从仓库根目录运行 `go -C go run -buildvcs=false ./cmd/catchclaw-workbench`，打开终端打印的本机地址。用全新的合成工作区进入 **检查任务**（`#checks`）。下面的步骤会推进真实的本机检查轮次。要从头体验[七步值班演练](guided-shift.md)，请另开一个新的内存工作区。

1. 展开 **检查对象与来源窗口**。确认范围为 `example-enterprise / eu-demo / prod-sim`。`payments-shift` 提供权限和退款材料，`dependency-inventory` 提供部署材料。入口检查的五个对象单列。
2. 点 **加入计划并立即检查**。首轮五个入口中四个可判断，两个确认风险、两个符合预期、一个待补证，另有一条待认领线索。附加检查显示五个本机待办。定时开关保持原状。
3. 选 **退款账本**，展开 `PAY-421` 的 **证据与引用**，核对来源、判定依据、当前待办依据、报告摘要与观测引用。两笔独立入账分别为 90 和 85 欧元，批准额度 160 欧元，历史超额 15 欧元。请 `team-payments` 对账。重复检查同一窗口不会新增付款，超额也不足以证明损失。
4. 选 **退款权限**。`payments-agent` 满足获批条件。另一个部署 `returns-assistant` 可以跳过审批，交给 `team-returns` 处理。这里没有证据证明权限偏差或组件版本导致上面的超额。其他租户的 `T-17` 不参与核对。
5. 选 **MCP 版本**，按下表复核 `DEMO-MCP-01`。三个部署、两个权限项、一个退款任务和入口数量各有分母，不能相加计算风险率。

| 操作 | `mcp-live` | 其他两个部署 | 本机附加待办 |
|---|---|---|---:|
| 加入计划并立即检查 | 1.3.0 受影响 | `mcp-secondary` 受影响，`mcp-unknown` 缺版本 | 5 |
| 复核修复 | 1.3.1 命中公告列出的修复版本，原待办失效 | 结论与接手方不变，分别更新依据 | 4 |
| 随访复发 | 回退至 1.3.0，重新分派并生成新编号 | 二者再次更新依据，保留原编号与首次分派时间 | 5 |

已确认项交给登记负责人，缺证项请对应提供方补齐，例如 `platform-team` 补 `mcp-unknown` 的实际版本。命中公告修复版本后，独立回读与业务复核仍是关单条件。本机待办只记录需要跟进的事项，无法证明已发送工单、签收或完成修复。

### 交接、定时与退出

- **准备交接摘要** 会先重新读取当前轮次、范围和证据。若结果已变化，页面刷新并提示重新核对。摘要打开时是一行选中的只读文字。用 Ctrl+C 或 ⌘C 手动复制，Esc 关闭并返回原按钮。也可按 Tab 定位，方向键切换检查项，回车展开证据。已打开的摘要是打开时的快照，过一段时间请关闭后重新准备。
- 本机执行时间和合成来源时间分开显示。权限与退款的生效截止固定为 2026-12-20 12:00 UTC。每轮按新的知悉截止复算。超过一小时需补充新快照。缺证时保留有依据的单项发现，隐藏无法证实的完整金额。
- **立即检查** 与后续计划沿用当前选择。**启用计划** 和 **暂停计划** 单独控制定时，服务运行时浏览器可关闭。**刷新** 读取最新轮次。使用私有 `--state` 目录和原访问策略可在重启后继续。默认内存工作区在进程退出时清空。
- **仅保留入口检查** 清除附加检查当前结果和待办，保留入口授权、入口派发和定时设置。变更历史仍保留不含原文的编号。要回到仅支持入口检查的旧程序，先用当前版本切回并核对，再按本机运维流程停止服务、备份并验证恢复。请勿手工修改活动的 `catchclaw.dispatch-combined/v1` 快照。
- **撤销授权** 后预览、附加结果和待办消失。管理员 **恢复授权** 后仍须重新选择附加检查，定时保持暂停。授权的查看者与复核者可以查看证据，不能改计划或准备交接。仅报告模式（`--reports`）不提供此入口。

此路径只核对预先登记的本机合成材料。它不会访问客户环境、扫描入口、操作支付、联系供应商或推送工单。默认服务信任可访问本机端口的进程，请勿转发。多人使用前请先配置访问策略。

<a id="en"></a>

## Trace a refund overage

From the repository root, run `go -C go run -buildvcs=false ./cmd/catchclaw-workbench` and open the printed loopback address. In an empty synthetic workspace, go to **Checks** (`#checks`). These steps advance the local queue. Use a separate empty in-memory workspace for the [seven-step guided shift](guided-shift.md).

1. Expand **Targets and source windows**. Check the scope `example-enterprise / eu-demo / prod-sim`. The registered sources are `payments-shift` for access and payment records and `dependency-inventory` for deployments. The five ingress entries have their own counts.
2. Select **Include and run now**. Of the five entries, two are at risk, two meet expectations and one needs evidence. One more lead awaits an owner. The additional checks create five local handoffs. The schedule keeps its current setting.
3. Select **Refund ledger**. Expand **Evidence and references** for `PAY-421` to see the source, reason, handoff basis, report digest and observations. Independent postings of EUR 90 and EUR 85 exceed the approved EUR 160 by EUR 15. Ask `team-payments` to reconcile the ledger. Repeated rounds show the same postings. An overage alone cannot establish a loss.
4. Select **Refund permissions**. `payments-agent` meets the approved conditions. A separate deployment, `returns-assistant`, can skip approval. Its handoff goes to `team-returns`. Neither this permission gap nor a component version establishes the cause of the overage. Another tenant's `T-17` is outside this check.
5. Select **MCP versions** to compare `DEMO-MCP-01` across rounds. The three deployments, two permission checks, one payment task and ingress entries use different units. Keep coverage separate.

| Action | `mcp-live` | Other two deployments | Additional handoffs |
|---|---|---|---:|
| Include and run now | 1.3.0 affected | `mcp-secondary` affected, `mcp-unknown` missing its version | 5 |
| Verify repair | 1.3.1 listed as fixed, prior handoff retired | Same work and recipients, evidence refreshed | 4 |
| Check for recurrence | 1.3.0 again, new handoff ID | Evidence updated again, original IDs and assignment times retained | 5 |

Confirmed items go to registered owners. Missing evidence goes to the responsible provider, such as `platform-team` for the running version of `mcp-unknown`. A release listed as fixed still requires independent readback and business tests before closure. Local handoffs identify pending work. They prove neither delivery nor acceptance of a ticket.

### Handoffs, scheduling and withdrawal

- **Prepare note** rereads the current round, scope and evidence. If they changed, review the refreshed results and try again. Copy the selected read-only line with Ctrl+C or ⌘C. Esc closes the dialog and restores focus. Use Tab to reach controls, arrow keys to change checks and Enter to expand evidence. A note is a snapshot at opening time. Reopen it for a fresh comparison.
- The local execution clock is distinct from synthetic source time. Access and payments retain the effective cutoff of 20 December 2026 at 12:00 UTC. Each round considers the evidence known by that round. After one hour the payment window requires new evidence. Gaps suppress unverifiable totals while preserving supported findings.
- **Run now** and later scheduled rounds use the current selection. **Enable schedule** and **Pause schedule** control the timer separately. The service can continue with the browser closed. **Refresh** reads the current round. Restart with the same private `--state` directory and access policy to resume. An in-memory workspace lasts only for the process lifetime.
- **Switch to ingress only** removes the additional results and handoffs. The ingress grant, tasks and schedule remain. Historical events retain opaque references. Before using an older ingress-only build, switch back in the current version, verify the result, back up the stopped workspace and follow local recovery procedures. Never edit the active `catchclaw.dispatch-combined/v1` state by hand.
- **Revoke grant** removes the preview and current results. An administrator can **Renew grant**. Scheduling stays paused and additional checks require a new opt-in. Authorized viewers and reviewers can inspect the evidence. Only operators and administrators can change the plan or prepare notes. Report-only mode (`--reports`) has no Checks workspace.

Only the registered synthetic sources are evaluated on this machine. No customer systems, scans, payment operations, vendor calls or ticket delivery are involved. The default service trusts processes able to reach the local port. Never forward the port. Configure access before sharing a workspace.

## 本机验收 · Local acceptance

从仓库根目录执行。使用已安装的 Go、Node 24 和 Chrome 或 Chromium。Windows 可在输出路径和 `--bin` 参数中同时添加 `.exe`。脚本使用独立的浏览器临时配置，截图与 `summary.json` 位于 `dist/platform-100/smoke-check/run-*/`。

Run from the repository root with Go, Node 24 and Chrome or Chromium installed. On Windows, add `.exe` to both the build output and `--bin` path. The script creates an isolated browser profile and writes screenshots and `summary.json` under `dist/platform-100/smoke-check/run-*/`.

```sh
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --inspection-only --screenshots
node scripts/workbench-smoke.mjs --bin ./workbench-local --core-only --screenshots
node scripts/workbench-smoke.mjs --bin ./workbench-local --shift-only --screenshots
```

[浏览器用例 / Browser journey](../../scripts/workbench-inspection.mjs) · [页面 / UI](../../go/internal/enterprise/workbench/web/checks.js) · [调度与交接 / Scheduling and handoffs](../../go/internal/enterprise/dispatch/inspection.go)

Windows amd64、Go 1.27.5、Node 24.19.0、Chrome 159 的专项演练覆盖中英文、320 / 390 / 1440 像素，检查 29 个布局、42 次键盘操作和 9 份单行摘要。两种语言下均核对四次待办依据刷新、两次重启和旧页面阻断。另验启用中的定时计划切回入口后继续运行、只读角色、撤权与重新加入。没有读取系统剪贴板或验证生产时延。

The focused run used Windows amd64, Go 1.27.5, Node 24.19.0 and Chrome 159. It covered English and Chinese at widths of 320, 390 and 1440 pixels, with 29 layout checks, 42 keyboard actions and nine single-line notes. Both paths verified four handoff evidence updates, two restarts and rejected stale actions. Other checks covered an active schedule after switching back, read-only roles, withdrawal and opt-in after renewal. The test inspected selected text without reading the system clipboard or measuring production latency.
