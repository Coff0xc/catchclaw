# 同轮派发与独立交接 · Scheduling related checks

[#267](https://github.com/Coff0xc/catchclaw/issues/267) · [来源、范围与拒绝用例](inspection.md) · [原入口计划](dispatch.md) · [English](#en)

## 检查一次，分别交接

原有工作区只安排入口核对。合成工作台允许操作员或管理员另行选择联合巡检。启用会立刻发起一轮，以后的人工检查、网关变化、修复、随访和定时轮次都复算新三组。启用附加检查本身不改变定时间隔或开关。若计时器本来就已开启，后续轮次继续自动运行。单项外部回执、查阅旧轮次、分派和暂停不会触发新的联合巡检。

| 首次发现，合成数据 | 覆盖范围 | 需要交接 |
| --- | --- | --- |
| 入口 | 清单中 5 个，2 个风险、2 个符合、1 个缺证。另有 1 条待认领 | `unobserved-mcp` 仍需外部观测。原入口的派单、截止和签收逻辑不变 |
| 运行权限 | 2 个部署的退款操作。1 项权限偏宽、1 项符合 | `team-returns` 核对 `returns-assistant` 的审批要求 |
| MCP 组件 | 3 个部署，2 个受影响、1 个版本未知 | 已确认项分别交部署负责人，版本未知交 `platform-team` 补运行证据 |
| 退款 | 1 个根任务，2 笔入账 | `team-payments` 核对 `PAY-421` 的 15 欧元超额。另一租户的 `T-17` 不参与 |

入口缺证不会推迟支付交接。新增 5 个待办，升级后剩 4 个，回退时恢复为 5 个。`mcp-live` 再次受影响时取得新编号。其余两个 MCP 部署的运行修订也更新，但处置要求不变，保留编号与最初分派时间。新依据另以 `basis` 记录。四次更新不会误算成四次新分派。`fixed` 只表示本轮版本位于公告列明的修复集合，原案仍要独立复核。附加待办归入本地计划，不向第三方发送，不生成签收，不扩大入口的计时分母，也不复制工作台案件。

## 接口和回退

- [工作台](../../go/internal/enterprise/workbench/checks.go) 仍在本机提供 `GET /api/checks`。已授权读者可以看见 `inspection_plan` 和启用后的 `inspection` 投影。只有操作者或管理员获得 `selection`。它绑定当前来源、计划版本、授权代数、轮次和启用状态。角色和来源授权单独核对。
- `POST /api/checks` 的 `action` 选择 `include_checks` 或 `ingress_only`，附本次 `selection` 和本次操作唯一的 `request_id`。沿用页面的本机来源、会话及 `X-CatchClaw-Grant` 检查。重复同一请求只返回当前状态。收到 409 时重新取得计划并核实变更。禁止从回执通道启用，禁止提供判定或新路径。
- [调度器](../../go/internal/enterprise/dispatch/inspection.go)把本轮结果、去重待办、请求标识、入口报告和工作区日志头在同一事务提交。业务时钟只随合成样例推进。每轮的 `checked_at` 记录实际复算时间。不能把重新读取旧导出当成本轮独立外部观测。
- 暂停定时后可以备份、[预检和恢复](recovery-preview.md)。恢复只保留此前状态。重开时校验完整工作区摘要、来源范围、证据、判定和分派。撤销来源授权会清空附加检查并停止定时。管理员续权后，额外检查仍需明确重新开启。
- **升级和回退**　未启用时保留原 `catchclaw.dispatch/v1`。启用时写入 `catchclaw.dispatch-combined/v1`，旧读取器拒绝打开。先暂停定时、保存已验证备份，在当前版本选择仅入口，确认额外检查已清除，再退出工作台。旧版若另有工作区格式限制，应恢复与该版相容的原快照。禁止让旧程序继续处理启用中的新计划。CLI 单独的入口调度器保持原范围。

<a id="en"></a>

## How the plan works

An operator can add the three [independent checks](inspection.md#en) to the local ingress exercise. Existing workspaces stay ingress-only by default. Opting in runs one round immediately. If scheduled, manual, change, repair and follow-up checks run the same three groups alongside ingress. The schedule toggle is independent. Reading history or receiving a single observation does not advance the round.

The first round retains five registered endpoints, four observed outcomes and a separate unclaimed lead. An absent external observation leaves its own evidence request pending. The additional work covers two permission cells, three MCP slots and one independent refund task. The returns team owns the broader grant. The two affected deployments go to their owners. Platform operations supplies the unresolved runtime version. The payment team gets the EUR 15 overage. No link to another tenant or causal conclusion follows.

Current additional assignments move from five to four on upgrade and back to five on rollback. Only the recurrent `mcp-live` finding receives a new assignment. New runtime evidence for two unchanged actions refreshes the basis and preserves their original assignment times. The four evidence updates are not four new assignments. A listed fixed version says nothing about independent closure checks. These local assignments do not send tickets, sign for anyone, expand the ingress deadline count or create copies of cases.

The host exposes a preview through `GET /api/checks`. A current operator or administrator can use `include_checks` or `ingress_only` on the existing checks endpoint with its normal session protections, grant and a fresh selection. The selection binds the current plan, ingress material, activation state, grant and round. A repeated request ID with the same content is safe to retry. A 409 requires a fresh review. The embedded sources remain fixed. `checked_at` is the service clock. Source cutoffs are synthetic, and a repeated local computation does not certify a new observation.

A failed host write rolls back the work items, request ID and round. Pause before making an offline backup. A restart rechecks the material and projection. Revocation stops the timer and removes the extra plan. A renewed grant still requires a new opt-in. To roll back, pause, keep a verified backup, switch to ingress only on the current build, confirm the additional projection is absent and stop the service. The active combined envelope is deliberately rejected by an ingress-only reader. Use a verified compatible snapshot when reverting other workbench formats.

## 恢复时核对来源 · Checking a restored history

同一范围、条数相同也可能来自不同的运行。打开队列时，用既有的顺序读取核对保留的最近事件、附加计划的启停、授权、每轮核对结果的引用和每个在办事项的最初分派。恢复前预览和恢复本身都要通过这一关。此前，同长度日志错配等五个反例能通过装载。修正后[回读测试](../../go/internal/enterprise/dispatch/inspection_journal_test.go)逐一拒绝。保留旧版入口、同一时刻追赶多个窗口、超过最近 128 条事件的不变交接和撤销后重新授权的用例。若整套记录一致回滚，需要外部独立基线才能识别。

A matching scope and event count can describe two different runs. On open, the existing sequential read verifies the retained events, plan transitions, grant, round and current result reference. It checks each active assignment against its original handoff. Both preview and restore reject a mismatch before creating the new workspace. The [readback tests](../../go/internal/enterprise/dispatch/inspection_journal_test.go) reproduce five formerly accepted inconsistencies. Ordinary ingress data, same-time catch-up windows, assignments older than the last 128 events and later grants remain readable. An independent reference is still needed to detect a consistent rollback of the entire store.

## 本机复验 · Local verification

```sh
go -C go test -mod=readonly -shuffle=on -count=5 -run '^TestCombined' ./internal/enterprise/dispatch ./internal/enterprise/workbench
go -C go test -mod=readonly -shuffle=on -count=1 -cover ./internal/enterprise/inspection ./internal/enterprise/dispatch ./internal/enterprise/workbench
```

Windows amd64 · Go 1.27.5 · `GOMAXPROCS=4`

[四项调度测试](../../go/internal/enterprise/dispatch/inspection_test.go)、两项日志回读与[三项工作台测试](../../go/internal/enterprise/workbench/inspection_test.go)各通过五轮。包含六次并发同一请求、写入失败后重试、三次错过的定时轮次、关闭浏览器后的重启、拒绝旧授权、仅入口回退，以及实际备份与预检恢复。三个包的语句覆盖率依次为 91.3%、87.6%、88.9%。这些数据没有覆盖多机调度和真实接收服务。

Four dispatch tests, two readback tests and three workbench tests passed five shuffled runs each. They cover six concurrent duplicates, a failed transaction and retry, three elapsed windows, restart with no browser, stale authorization, explicit rollback and a paused backup with preview and restore. Package statement coverage was 91.3%, 87.6% and 88.9% respectively. No cross-host scheduler or real recipient was tested.
