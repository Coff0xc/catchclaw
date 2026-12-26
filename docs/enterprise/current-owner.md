# Who owns a deployment now? / 现在谁负责这个部署？

## English

Use the **Owner** on the current case for routing. The **Assignee** is the person handling one handoff. An evidence receipt confirms that a designated recipient reviewed a particular summary. None of these fields authorizes a production change or closes a case.

### Try a transfer locally

From the repository's `go` directory, run the following command with Go 1.27.5 and the repository dependencies available locally. Use a new private directory for this rehearsal. To use the packaged workbench, replace `go run -mod=readonly ./cmd/catchclaw-workbench` with its executable.

```sh
go run -mod=readonly ./cmd/catchclaw-workbench --state ./owner-rehearsal --open
```

1. Select **Load sample** in an empty local session. Open `support-mcp` for ingress or `mcp-live` for a dependency. Both have already reopened in round 2. Assign the case, supply a work reference and choose **Download sample evidence**.
2. Make a separate copy of the downloaded synthetic review input. Duplicate the entire first entry of `exports` and append the duplicate as one new full inventory export. Edit only the duplicate as described below. Set the top-level `follow_at` to `2026-12-20T12:32:00Z`. Keep the policy, original exports, change and business evidence intact.
3. Use **Verify my evidence** with the new JSON file. Expect `team-current` on the case, its triage row and summary, and the matching supplier advisory where applicable. The case stays reopened in round 2. The previous handoff remains in **Handoff history**. Check the new owner, assign again and inspect the new summary. Repeating the same upload records another calculation without another case or report.
4. Stop the process and run the same command with the same directory. Verify the same owner, prior handoff and report history. Omit `--state` for a disposable session that forgets changes on exit.

| Field in appended export / 追加清单字段 | Synthetic value / 合成值 |
| --- | --- |
| `batch_id` and `source_revision` | `transfer-122900` |
| `started_at` and `ended_at` | `2026-12-20T12:29:00Z` |
| Every `records[].observed_at` / 每行 | `2026-12-20T12:29:00Z` |
| Every `records[].event_id` / 每行 | Prefix the original with `transfer-122900-` / 在原值前加此前缀 |
| `owner_ref` on the single row with `endpoint_id=support-mcp` or `deployment_id=mcp-live` / 仅目标行 | `team-current` |

### Evidence and permissions

- The case key pins tenant, region, environment and connector. An ingress review requires the same endpoint, binding, route, deployment, asset and protocol. A supplier review requires the same deployment, dependency slot, binding, component identity, origin and advisory. Use the cited current inventory in the follow-up, or the readback if no follow-up exists. Keep older observations and the original Go reports as history.
- Effective time precedes knowledge time. At a tied cutoff, conflicting reports or disagreement about inventory support leave the owner unset. A missing or different inventory binding, or a descriptor without its asset or inventory citation, cannot supply an owner. Missing runtime evidence can still leave an independently identified owner available to collect it. Attribution alone never proves a repair.
- A transfer retires the previous handoff even within the same risk round. A later transfer back cannot reactivate it. Until reassignment a protected operator cannot use the stale summary or ticket comparison. Authorized reviewers retain their existing read permissions. An old ticket plan remains bound to its original owner, with `pending` and `binding_changed` on a transferred target. The old exception or receipt remains historical.
- The web client sends `expected_owner` alongside the assignment version and round to `POST /api/cases/{id}/handoff`. Refresh after HTTP 409. A retired handoff requires an explicit current owner, using an empty string for an unknown owner. A new handoff records `owner_ref` or `owner_pending`. The latest handoff has `owner_changed=true` while retired. A valid protected receipt additionally requires the current mandate, matching recipient and a freshly opened summary. A local exercise is synthetic.
- Each case is evaluated independently. Separate discovery reports with different case keys remain separate. This check does not establish that every deployment is known or that a different binding has been decommissioned. No external service, customer material or real dispatch is involved.

## 中文

按当前案件的**负责人**确定归属。**接手人**负责一次具体交接。签收仅证明指定接收人复核了相应摘要。三者都不能授权生产变更或直接关单。

### 本机复现

在仓库的 `go` 目录中使用 Go 1.27.5 和本机已准备好的依赖，运行上面的命令。演练使用全新私有目录。若使用发布包，将 `go run -mod=readonly ./cmd/catchclaw-workbench` 替换为工作台程序路径。

1. 在空白本机会话中选择**加载合成样例**。打开入口 `support-mcp` 或供应链部署 `mcp-live`，两者都已在第 2 轮重开。先填写交接编号并分派，再选择**下载样例复核材料**。
2. 另存合成材料，完整复制 `exports` 的第一项并追加到该数组末尾。只按上表修改新增的全量清单，再将顶层 `follow_at` 改为 `2026-12-20T12:32:00Z`。保留原策略、原导出、变更和业务验证证据。
3. 选择**导入材料并复算**。案件、待办、摘要以及相应的供应商公告应显示 `team-current`。案件仍是第 2 轮重开。原分派留在**交接历史**中。核对当前负责人后重新分派并查看新摘要。重复上传只增加复算记录，案件和报告都不会重复。
4. 停止程序，使用相同目录重启。核对当前归属、过往交接和原始报告。省略 `--state` 时只保存在内存中，退出即清空。

### 归属和权限边界

- 案件固定租户、区域、环境和连接器。入口要求端点、绑定、路由、部署、资产和协议一致。供应链要求部署、依赖槽、绑定、组件身份、来源和公告一致。有随访时取随访中有依据的当前清单，否则取修复回读。历史观测和原始 Go 报告继续留存。
- 先比较生效时间，再比较获知时间。同一时点材料冲突或清单依据不一致时，当前负责人留空。缺登记、绑定改变、只有字段却没有对应的资产或依赖清单引用时，也不能沿用旧负责人。仅缺运行证据时，仍可请清单已证实的负责人补证。明确归属不代表修复有效。
- 同一风险轮次发生归属变化，也要重新分派。转回原团队不会恢复旧分派。重新分派前，受限工作区的操作员不能沿用旧分派获取交接摘要或工单核对结果。复核人原有查看权限保持不变。原工单仍绑定此前负责人，换组目标会显示 `pending` 和 `binding_changed`。旧例外和旧签收只保留为历史。
- 工作台调用 `POST /api/cases/{id}/handoff` 时同时提交 `expected_owner`、版本和轮次。遇到 HTTP 409 先刷新。替代已失效的分派时必须明确当前负责人，归属未知时传空字符串。新分派记录 `owner_ref` 或 `owner_pending`。原分派失效且尚未重新分派时，最新记录显示 `owner_changed=true`。受限签收还需匹配有效授权和接收人，并重新打开当前摘要。普通本机演练只使用合成材料。
- 本功能按案件核对归属。不同案件标识的独立发现仍分别保留。结果不代表已覆盖全部部署，也不能推断其他绑定已下线。演练不接入客户系统、不调用外部服务、不派发真实工单。

## Reproduction and rollback / 复测与回退

```sh
go test -mod=readonly -count=1 -shuffle=on -run '^Test(CurrentOwner|CurrentRound|ManifestCheck|Exception|Delivery|Ticket)' ./internal/enterprise/workbench
go run -mod=readonly ./cmd/catchclaw-workbench --reports ./internal/enterprise/workbench/sample --check
```

The original 14-case sample retains its exact `--check` bytes. Tests exercise actual HTTP handlers and local Go verification, reordered and repeated imports, same-cutoff disagreement, a later correction, missing citations, old journals and reassignment. To roll back, stop the test process and open a separate pre-upgrade copy with its matching executable and access policy. Keep the updated journal for review. An older version cannot enforce the new ownership check.

原始 14 案的 `--check` 输出逐字节不变。测试通过真实 HTTP 处理函数和本机 Go 内核核对乱序、重复、同一时点冲突、后续更正、引用缺失、旧日志和重新分派。回退时先停止演练程序，用原版本和对应策略打开升级前另存的副本。保留新日志供复核。旧版本不能执行新的归属检查。

## Browser check · 网页复验

Run `node scripts/workbench-smoke.mjs --bin <standalone-executable> --handoff-only` at the repository root. The [transfer exercise](../../scripts/workbench-owner-change.mjs) uses an isolated local workspace per example. It assigns the second round, uploads a new inventory, checks the former owner in history and the new owner on the case, reassigns and restarts. It checks both layouts at 320 and 1,366 pixels.

本机 Chrome 的交接流程共检查 25 个布局，其中换组对照占 4 个。入口用英文，依赖用中文。两个案件都保留原 ID 和第 2 轮的重开状态，原经办人留在历史。重新分派给另一人后各重启一次，核对新旧责任人和经办记录。
