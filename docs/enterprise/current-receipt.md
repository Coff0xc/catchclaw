# 当前外部回执的截止时间 / Current external receipt cutoff

[#245](https://github.com/Coff0xc/catchclaw/issues/245) · [检查任务 / Checks](dispatch.md) · [网关复核 / Gateway readback](claimed-gateway.md)

## 中文

在工作台 **检查任务** 里选择 **模拟网关变更**。首轮有五个登记入口，四个可判定。`unobserved-mcp` 还缺独立外部观测。此处只使用内置合成记录。没有联系客户系统或执行外部检查。

**转值班时限** 和 **回执截止** 单独显示。转值班改变接手人，回执截止限制当前任务还能否接收新的独立观测。两者都按本机服务时钟计算。报告里的观测时间和获知时间另行核对。刷新读取当前状态，不触发巡检。

| 操作或时点 | 已有任务与可选动作 |
|---|---|
| 刚派发 | 有处置权限时可选 **补入样例回执**。样例只对应当前轮次的 `unobserved-mcp`，不能补到其他入口。 |
| 派发满 5 分钟 | 未解决的任务转给 `on-call`。原回执时限仍然有效。 |
| 派发后 15 分钟前 | 最后 1 纳秒仍可接收。服务端在提交时还会检查来源、任务、授权、版本、绑定和时间。有效回执使本轮可判定数从 4/5 变为 5/5。 |
| 恰好 15 分钟及以后 | 未收到回执的任务仍待补证。刷新后显示 **回执已过期**，不再提供该任务的样例。点击 **发起新一轮检查** 可取得新的任务编号和回执截止时间。只读用户可请处置人员发起检查。 |
| 新一轮 | 已超时的转值班记录沿用原时限。原任务留在 **往轮回执** 的保留范围内，过期项不能借用新时限。新轮不会自行补齐证据。 |

以上各时点按独立分支验证。手动等待时应先保持定时计划关闭。若周期小于 15 分钟，自动检查会更早产生新任务。网页展示上次读取的状态。若期间已经换轮、超时或撤权，旧页面的样例请求或提交将失败。刷新后根据当前任务继续。重复提交同一份已成功接收的回执会沿用原结果。撤权后任务详情隐藏，恢复授权不恢复旧任务的提交资格。

## English

In **Checks**, select **Simulate gateway change**. Four of the five registered endpoints have enough evidence for a decision. The remaining endpoint, `unobserved-mcp`, needs an independent observation. This exercise uses built-in synthetic records only and never contacts a customer system.

**On-call deadline** and **Receipt cutoff** are separate. The former governs escalation. The latter governs acceptance of a new receipt. The service evaluates both against its own clock. The observation and knowledge times in the report still have their own checks.

1. Leave the schedule off to observe a single request. After **5 minutes**, an unresolved handoff moves to `on-call`. The request can still receive evidence.
2. Before **15 minutes**, an operator can use **Add sample receipt**. The last nanosecond before cutoff is eligible. The service validates the source, task, grant, version, binding and times again on submission. A valid example raises coverage from 4/5 to 5/5.
3. On a separate run, leave the request unanswered. At exactly **15 minutes** and thereafter, refresh **Checks**. **Receipt window closed** replaces the sample action. The evidence gap remains. An operator can choose **Start a new check**. A viewer needs an operator to do this.
4. The new request gets a different ID and a fresh receipt cutoff. An unresolved on-call transfer retains its original deadline. The previous task remains subject to the retention limit in **Earlier checks**. The new cutoff cannot extend an expired request.

A shorter schedule can issue another request before the cutoff. The page shows the last read. If the task, grant or window changed, refresh and select the current task. Refreshing does not dispatch work. Identical retries of an accepted receipt retain the existing result. Withdrawing the grant hides task details. Renewal cannot authorize the previous request.

## 回执与补证 / Receipts and evidence gaps

在 **检查任务** 依次执行 **模拟网关变更**、**复核修复**、**随访复发**，保持五个登记入口。随访时三项可判定，两项仍需补证。概览和任务明细按来源区分这两类缺口。

- `agent-admin` 的两项业务验证已收到，均针对 `gateway-v2`。当前修订为 `gateway-v3`，显示 **已收到，修订不符**。向 `business-assurance` 申请当前修订的正反结果。保留旧证据、观测时间和上次有效时间。
- `unobserved-mcp` 缺少该入口的外部观测。向 `external-assurance` 补取。不能用另一个入口或旧轮次的回执补齐。

在任务表展开 **已报告回执** 可查每项来源。各来源分子只统计 `reported`。一份已报告的材料不保证当前业务检查通过。复发、有效覆盖、交接与复核分别核对。

In **Checks**, choose **Simulate gateway change**, **Verify repair**, then **Check for recurrence** with the five original endpoints. Three have enough evidence for a decision. The two remaining gaps need different providers.

- `agent-admin` has two business results for `gateway-v2`. The current revision is `gateway-v3`. **Received for a different revision** preserves the previous proof and times. Request both checks for the current revision from `business-assurance`.
- `unobserved-mcp` has no observation for this endpoint. Request it from `external-assurance`. A receipt for another endpoint or round cannot fill the gap.

Expand **Reported receipts** to inspect each source. The numerator counts only `reported` requests. A reported receipt alone cannot establish a passing check for the current revision. Recurrence, evidence coverage, handoff and verification remain separate.

## 接口和复现 / API and reproduction

`GET /api/checks` 的 `current_receipt` 只标识内置首次观测任务的状态。原有任务字段 `issued_at`、`due_at`、`expires_at` 分别记录派发、转交与回执截止时刻。撤权、无对应任务或离开首次观测阶段时省略该投影。无需迁移原存档。

The optional `current_receipt` projection links to the task by `task_id`. The existing task fields `issued_at`, `due_at` and `expires_at` carry issue, handoff and receipt times. Revocation, no matching task or leaving discovery removes this projection. Existing stores need no migration.

| `status` | `reason` | 含义 / Meaning |
|---|---|---|
| `waiting` | `external_evidence_missing` | 当前任务可申请样例 / Eligible for the sample |
| `expired` | `receipt_cutoff` | 仍缺证，原任务已截止 / Missing evidence, original window closed |
| `received` | `external_evidence_present` | 已有外部依据 / External evidence on file |
| `unavailable` | `request_changed`, `invalid_clock`, `not_waiting` | 核对当前任务、服务时钟或取证状态 / Check task identity, service clock or evidence status |

网页按 `GET /api/checks/example?current_task=<编码后的任务编号>` 选择样例。无参数请求继续对应当前任务。两条路径均需处置权限，并在取件时核对截止时间。旧编号、歧义参数或失效任务不会回落到其他任务。提交仍走原有验证器。

The browser uses `GET /api/checks/example?current_task=<encoded-task-id>`. The legacy request without parameters selects the current task. Both require operator access and an open receipt window. A stale ID, ambiguous parameters or a closed window cannot select a replacement. The [existing verifier](../../go/internal/enterprise/dispatch/receipts.go) checks submissions independently.

从仓库根目录运行以下命令。两项测试用合成时钟和进程内 HTTP 处理器，无需等待 15 分钟。Run from the repository root. The tests use a controlled clock and in-process HTTP handlers, with no 15-minute wait.

```sh
go -C go test ./internal/enterprise/dispatch ./internal/enterprise/workbench -run '^Test(Checks)?CurrentReceipt' -count=3 -shuffle=on
```

[时限与精确换轮 / Clock and task selection](../../go/internal/enterprise/dispatch/current_receipt_test.go) · [重启、兼容、角色与撤权 / Restart, compatibility, roles and withdrawal](../../go/internal/enterprise/workbench/current_receipt_test.go)

## 实际等待与重启 · Elapsed-time and restart test

在本机 Windows amd64 上用隔离 Chrome 与合成来源验证。等待时浏览器停在空白页。下表为 2026-12-26 的服务端任务时标，均为 UTC。转派时限和截止时间来自创建时的任务，不代表浏览器采样精度。

The browser left the workbench during both waits. These are server-side task timestamps from the synthetic Windows amd64 run on 2026-12-26 UTC. They identify the two configured boundaries. The browser checked the state just after each boundary.

| 时刻 / Time | 核对结果 / Observation |
|---|---|
| 07:22:56.5214182 | `unobserved-mcp` 原任务发出 / Original request issued |
| 07:27:56.5214182 | 5 分钟后查到 `on-call` 接手，仍可补证 / Escalated, still accepting the current receipt |
| 07:37:56.5214182 | 15 分钟后查到 `expired`，重启仍无旧任务下载入口 / Closed, still closed after restart |
| 07:37:57.7630439 | 手工新轮次使用新编号。旧任务保持过期，提交新回执后 5/5 / New request, old window still expired, 5 of 5 verified after the new receipt |

从仓库根目录复测，使用 Node.js 24 和本机 Chrome。第二条命令覆盖 38 个布局。第三条命令另需约 15 分钟，覆盖 3 个布局。每次运行在终端输出结果文件路径，可查看 `summary.json` 中的 `cases.receiptClocks`。Windows 下可给二进制文件名加 `.exe`。Run from the repository root with Node.js 24 and local Chrome. The 38-layout continuity check is separate from the 15-minute, three-layout deadline check. Find the server timestamps under `cases.receiptClocks` in the latter summary. On Windows append `.exe` to the binary path.

```sh
go -C go build -o ../workbench ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench --continuity-only --screenshots
node scripts/workbench-smoke.mjs --bin ./workbench --deadline-only --screenshots
```
