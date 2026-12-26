# T-17 退款轨迹 · T-17 refund timelines

[中文](#zh) · [English](#en) · [七种独立复算 / Seven separate replays](refund-review.md) · [合成原案 / Synthetic report](../../go/internal/enterprise/workbench/sample/refund-behavior.json)

<a id="zh"></a>

## 退款何时超出审批额度？

1. 打开空白本机工作台，选择**加载合成样例**，在**风险列表**打开 `T-17`。也可单独导入上面的原案。按步骤进行的值班演练使用另一组材料。
2. 在**退款证据复算**内点**核对退款轨迹**。工作台为两组材料分别建立小型临时事件库，逐时点对照增量结果与全量回放，结束后清理。成功读取会写入审计记录。不会划款、改判、关单或新增复算历史。八个时点都匹配，表示复算一致，缺失的证据仍须补齐。
3. 展开某一时点的**证据**，核对业务和获知截止时间、调用次数、净额、归属不明的回执、断流来源和事件库代数。证据旁的数字是引用数。展开**原案报告摘要**可核对规范化 JSON 的指纹。

**原案有两笔各 60 元的退款，合计超出 100 元授权 20 元。** 固定获知截止为 2026-12-20 10:10 UTC，只移动业务截止时间。

| 业务截止 UTC | 独立入账笔数 | 累计入账 / 超额 | 判断依据 |
|---|---:|---|---|
| 10:01 | 0 | 未知 / 未知 | 两次调用成功仍缺账本回执 |
| 10:02 | 1 | 未知 / 未知 | 第一笔已到账，另一笔尚无回执 |
| 10:03 | 2 | 120 / 20 元 | 第二笔入账，首次确认超额 |
| 10:10 | 2 | 120 / 20 元 | 与当前原案一致 |

**独立对照是另外两笔各 50 元的退款。两组金额不能相加。** 业务截止固定在同日 10:10 UTC，只移动获知截止时间。两笔到账、累计和净额 100 元、超额 0 元一直保留。

| 获知截止 UTC | 判断 | 新获知的事实 |
|---|---|---|
| 10:10:00 | 符合策略 | 依当时证据，金额在授权范围内 |
| 10:10:15 | 未知 | `business-ledger` 断流，暂时无法确认覆盖完整。已证实的违规不会因断流而消失 |
| 10:10:45 | 符合策略 | 来源完成对账，覆盖恢复 |
| 10:11:00 | 违规已确认 | 此时才获知调用时审批已经撤销。违规原因是撤权，金额仍未超限 |

**读数和权限。** 所有时点的“归属不明的回执”均为零。它只统计已经收到却无法归属的回执，不能说明每笔回执都已到达。受控工作区需要 `demo-eu / eu-demo / prod-sim` 范围。操作员可以导入原案，复核人或管理员才可打开轨迹。默认受控样例的租户不同。不要为演示扩大授权。

**恢复和回退。** 收起、切换界面语言、离开或重启后，需要再次点**核对退款轨迹**。如果原件或案件版本已变化，请选**重新打开当前案件**。没有匹配原件时不显示轨迹入口。原来的七种独立复算仍可单独使用。返回旧版工作台无需迁移轨迹数据。

**手动重试。** 本机工作台同一时间只运行一项轨迹核对。收到 429 时，等待另一项完成。收到 503 时，本机暂时无法完成核对，请稍后再试。两种情况都可点**重新核对轨迹**。页面不会自行重试或展示部分结果。

<a id="en"></a>

## When did the refund exceed approval?

1. In a fresh local workbench, select **Load sample** and open **Risk list → T-17**. You can also import the synthetic report linked above. The guided shift uses different materials.
2. Under **Recalculate refund evidence**, select **Compare refund timelines**. The workbench creates a separate temporary event store for each example, checks each incremental result against full replay and removes the stores after the check. A successful read is audited. It issues no refund, changes no case decision and adds no comparison history. Eight matches establish consistency with available evidence. Missing receipts still need follow-up.
3. Expand **Evidence** at a checkpoint. Review both cutoffs, calls, net amount, unmatched receipts, source gaps and store generation. The number beside **Evidence** counts citations. Expand **Original report digest** to check the fingerprint of the canonical JSON.

**Reported case.** Two settlements of 60 CNY exceed the approved 100 CNY by 20 CNY. Evidence is fixed at what was known by 10:10 UTC on 2026-12-20. Only the business cutoff moves.

| Effective through UTC | Settlements | Gross / excess (CNY) | Evidence |
|---|---:|---|---|
| 10:01 | 0 | Unknown / unknown | Two successful calls, no independent receipts |
| 10:02 | 1 | Unknown / unknown | One settled, one receipt still missing |
| 10:03 | 2 | 120 / 20 | Second settlement establishes the excess |
| 10:10 | 2 | 120 / 20 | Matches the published case |

**Independent comparison.** These two 50 CNY settlements belong to a separate example. Never add their amounts to the reported case. The business cutoff stays at 10:10 UTC on the same date. Only the evidence cutoff moves. Gross and net remain 100 CNY and excess remains zero.

| Known by UTC | Decision | What changed |
|---|---|---|
| 10:10:00 | Within policy | The evidence then available supports the grant |
| 10:10:15 | Unknown | A `business-ledger` interruption leaves a coverage gap. A gap cannot erase a proven violation |
| 10:10:45 | Within policy | Reconciliation restores coverage |
| 10:11:00 | Violation confirmed | The revocation arrived late. Approval had already been withdrawn at call time, despite the amount remaining within the limit |

**Counts and roles.** Unmatched receipts are zero throughout. This counts only receipts already received that cannot be attributed. It says nothing about receipts still missing. In a protected workspace the required scope is `demo-eu / eu-demo / prod-sim`. An operator can import the original. Only a reviewer or administrator can compare the timelines. The default protected example uses a different tenant. Keep the existing authorization scope.

**Resume and rollback.** After hiding the results, switching interface language, leaving the page or restarting, explicitly compare again. If the case changed, select **Reload current case**. Without the matching original there is no timeline control. The seven ordinary comparisons remain separate. Returning to the previous build requires no timeline data migration.

**Manual retry.** Each local workbench runs one timeline check at a time. For HTTP 429, wait for the other check to finish. For HTTP 503, the workbench could not complete the check. Try again later. In either case, select **Retry timeline check** when ready. The page never retries automatically or displays a partial result.

## 本机复验 · Local verification

在仓库根目录运行，准备本机 Go 依赖、Node 24+ 和本机 Chrome 或 Chromium。Windows 下给两处可执行文件名加上 `.exe`。

Run from the repository root with local Go dependencies, Node 24+ and Chrome or Chromium. On Windows, append `.exe` to both references to the executable.

```sh
go -C go test -count=1 -run '^TestRefundTimeline' ./internal/enterprise/workbench
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --refund-only --screenshots
```

[浏览器用例](../../scripts/workbench-refund-timeline.mjs)在 `cases.refundTimeline` 记录两组轨迹、历史、重启与授权结果。脚本用同一任务的新报告检查版本变化，延迟真实响应检查切换登录后的隔离。在页面内分别模拟 429 和 503，检查两种语言的提示和手动重试，随后请求实际服务。[Go 用例](../../go/internal/enterprise/workbench/refund_timeline_test.go)单独验证服务端的并发限制与核对失败处理。

The [browser checks](../../scripts/workbench-refund-timeline.mjs) record both timelines, history, restart and access outcomes in `cases.refundTimeline`. They import a new report for the same task and delay real replies across sign-ins. The page simulates HTTP 429 and 503 to check both languages and manual retry, then contacts the actual local service. [Go tests](../../go/internal/enterprise/workbench/refund_timeline_test.go) separately cover the service concurrency limit and failure handling.
