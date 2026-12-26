# 案件复发后的交接 · Handoffs after recurrence

[风险概览 · Overview](overview.md) · [回执口径 · Receipt rules](evidence-delivery.md) · [#250](https://github.com/Coff0xc/catchclaw/issues/250)

## 值班人员如何复现

只用内置合成材料。两条路径分别从空工作区开始。每次启动前在仓库根目录运行以下命令。需要验证重启时，先停止服务，再用同一个 `state` 值重复第二行。

```sh
state=$(mktemp -d)
go -C go run ./cmd/catchclaw-workbench --state "$state"
```

1. **公告回退**。在「一条公告，三个部署」选择「载入发现」。打开 `mcp-live`，将案件分派给 `previous-team`，填写交接编号 `OPS-41`。返回公告页，按顺序选择「载入升级复核」「载入回退」。
2. **网关复发**。在另一空工作区，从「网关策略变更」选择「模拟网关变更」。将 `support-mcp` 分派给 `previous-team`。选择「复核修复」后先看概览，再回到检查页选择「随访复发」。

重开的案件保留原编号。刷新列表，搜索 `previous-team` 应找不到该案。案件显示「本轮待分派」，接手人栏留空。展开「交接历史」可核对当时的轮次、接手人、交接编号和「上轮到期」。用 `OPS-42` 分派给 `next-team` 后，按新接手人能搜到案件。重启后再次核对。

普通账号策略下，复发后需要重新选择接手人。若用下文的受权演练策略，只有当前授权指定的签收人可用于该任务。即使姓名与上轮相同，也需要本轮分派、接手和核对依据。资产责任团队另有记录，仍可按团队名搜索。

## Gateway counts · 网关交接统计

| 操作 / Step | 可签收风险 / Confirmed or reopened | 待核案件 / Uncertain | 可计时回执 / Timed receipts |
| --- | ---: | ---: | ---: |
| 模拟网关变更 / Simulate gateway change | 2 | 1 | 0 |
| 复核修复 / Verify repair | 0 | 1 | 0 |
| 重启 / Restart | 0 | 1 | 0 |
| 随访复发 / Check for recurrence | 1 | 2 | 0 |

只走网关路径且未签收时，修复复核后仍有 `unobserved-mcp` 缺少独立观测。「风险交接」显示「当前无可签收风险」「待核案件 · 1」。此时没有比例、用时分位数或空的逐案列表。授权查看交接进度的角色保持不变。

## Operator walkthrough

Use only built-in synthetic reports. Run the shell example above from the repository root with a fresh directory per scenario. To restart, stop the process and repeat the second command with the same `state` value.

1. Under **One advisory, three deployments**, select **Load discovery**. Assign `mcp-live` to `previous-team` using reference `OPS-41`. Select **Verify upgrade**, then **Load rollback**.
2. In a separate workspace, open **Gateway policy changed** and select **Simulate gateway change**. Assign `support-mcp` to `previous-team`. Select **Verify repair**, review the overview and then choose **Check for recurrence**. Without a receipt, the counts follow the table above. After repair, `unobserved-mcp` still needs an independent observation. **Evidence handoff** shows **No risks eligible for receipt** and **Uncertain cases · 1**. There is no ratio, timing percentile or empty drill-down.

After recurrence, refresh the list. A search for `previous-team` should no longer return this case. **Assign this round** appears with a blank assignee. Expand **Handoff history** to verify the old assignee, reference, round and **Previous round due**. Assign to `next-team` with `OPS-42`, search for the new assignee and restart. The case ID and history remain intact.

With ordinary access policies, choose an eligible account afresh. In the protected exercise below, the current mandate determines the designated recipient. Even a returning recipient needs a new assignment, acceptance and evidence review. The resource owner remains searchable separately.

## 指定签收人演练 · Designated recipient exercise

另用空工作区。初始化时登记 `support-mcp`，妥善保管首次显示的临时凭证。启动后用处置账号走网关路径，检查本轮指定人。Use a separate workspace and keep the one-time credentials private. Sign in as the operator and repeat the gateway scenario. The preset applies only during initialization.

```sh
private=$(mktemp -d)
go -C go run ./cmd/catchclaw-workbench --init-access "$private/access.json" --owner-demo support-mcp
go -C go run ./cmd/catchclaw-workbench --access "$private/access.json" --state "$private/workspace"
```

## 兼容与复测 · Compatibility and checks

- `GET /api/cases` 的 `assignments[id]` 保留末次写入，详情的 `handoffs` 按新到旧排列。The latest assignment is current only when `round == lifecycle.round` and its status is `assigned` or `acknowledged`. 当前搜索与展示按同一条件筛选。
- `POST /api/cases/{id}/handoff` 仍使用末次分派版本。开启新轮次不会重置或递增该版本。网页同时提交所见的 `expected_round`。即使分派版本未变，上轮标签页也不能把任务指派到新轮。HTTP 409 后先刷新。The browser sends both the assignment version and the observed case round. A stale tab receives HTTP 409 even if no one has changed the assignee. Earlier API clients that omit `expected_round` retain their version-only behavior on assignment. Upgrade those clients to guard against stale rounds. No journal migration is needed.
- `GET /api/home` 只为有处置权限的角色返回 `overview.delivery`。待核单列，无计时样本时省略时间统计。Only roles with case management access see these counts. Uncertain cases stay outside the receipt denominator. Missing timing series mean no measured receipts.

```sh
go -C go test ./internal/enterprise/workbench -run '^Test(CurrentRound|Delivery|Owner|Brief|Overview|AdvisoryWalkthrough|ChecksJoinWorkspace|Triage)' -shuffle=on -count=3
```
