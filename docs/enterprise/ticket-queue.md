# 工单交接发件箱 · Local ticket outbox

[#220](https://github.com/Coff0xc/catchclaw/issues/220) · [#28](https://github.com/Coff0xc/catchclaw/issues/28) · [K-G16](capabilities.md#group-g) · [工单对账 / Reconciliation](ticket.md)

**这次演练回答谁收到了哪次交接。** 外部工单显示完成时，三个部署仍分别是已独立复核、仍受影响、缺少运行版本。交接回执只能证明本地模拟接收端收到了请求。负责人接受、独立业务结果、工作台证据确认和案件关闭各自独立。

**This drill shows who received each handoff.** One completed ticket still has one independently verified deployment, one affected deployment and one missing runtime version. A local delivery receipt proves receipt only. Owner acceptance, business outcomes, workbench confirmation and case closure remain separate.

## 直接运行 · Run locally

在仓库 `go/` 目录中运行。使用未占用的演练目录。首条命令只运行测试并自动清理临时库。后面的手工示例会保留本机证据，供重新启动后查看。依赖已缓存时可断网运行。

Start in `go/`. Choose an unused directory for the manual exercise. The first command runs the full exercise in temporary files. The manual steps retain both local files for inspection across process restarts. Cached dependencies allow offline use.

```sh
go test -mod=readonly -count=1 -v -run '^TestTicketQueueFullExercise$' ./cmd/ticket-queue
```

以下示例只批准 `mcp-live` 的交接。把所有 `ticket-demo-01` 换成同一个新的本机目录。`--at` 是演练主机指定的 UTC 模拟时钟，在同一队列上不得早于上次成功操作。示例中以真实时间运行也无需等待。

The following example approves only `mcp-live`. Replace every `ticket-demo-01` with the same fresh local path. The host supplies the synthetic UTC clock using `--at`. It cannot precede the last committed operation. No real-time wait is required.

```sh
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action init
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action prepare --scenario default --limit 2 --at 2026-12-20T12:55:00Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action approve --approval cmd/ticket-queue/testdata/live.json --at 2026-12-20T12:55:10Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action send --request batch-1 --stop before --at 2026-12-20T12:55:11Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action send --request batch-1 --stop after --at 2026-12-20T12:55:12Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action send --request batch-1 --at 2026-12-20T12:55:13Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action status
```

| 检查点 / Checkpoint | `receiver_transfers` | `recorded_receipts` |
| --- | ---: | ---: |
| 保留发件项，尚未交付 / Reserved before transfer | 0 | 0 |
| 接收端已提交，发件端尚未得知 / Receiver committed, reply lost | 1 | 0 |
| 同一请求复读 / Same request retried | 1 | 1 |

`status` 的 `outbox[0]` 提供 `delivery_id` 和 `recipient`。下例在 PowerShell 里继续同一演练，模拟负责人拒收，由已批准的替补接手。最后一步冻结队列，未发出的请求不再执行，原有回执仍可回读。

Use `delivery_id` and `recipient` from `outbox[0]` in `status`. The PowerShell continuation simulates an owner declining the assignment. A named backup receives it. Retirement freezes the queue and withdraws unsent work. Existing receipts stay readable.

```powershell
$view = go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action status | ConvertFrom-Json
$first = $view.outbox[0]
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action callback --delivery $first.delivery_id --recipient $first.recipient --reply reject --at 2026-12-20T12:55:14Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action send --request backup-1 --at 2026-12-20T12:55:15Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action rollback --at 2026-12-20T12:55:16Z
go run -mod=readonly ./cmd/ticket-queue --state ticket-demo-01 --action status
```

## 操作边界 · Controls

- **准备**　`prepare` 调用工作台内置样例和原始报告重算入口，复用 [ticket.Reconcile](../../go/internal/enterprise/ticket/reconcile.go)。`--limit` 每批 1 或 2 项，默认为 1。缺少证据、负责人或适用计划分别进入 `hold_evidence`、`hold_ownership`、`hold_plan`，均不派发。新目录使用 `init --unassigned` 可复现缺负责人。重复通知不新增同一证据的交接。
- **批准**　[主部署](../../go/cmd/ticket-queue/testdata/live.json)、[次部署](../../go/cmd/ticket-queue/testdata/secondary.json)、[第二轮](../../go/cmd/ticket-queue/testdata/followup.json)是独立文件。演练目录预登记三份摘要，只有显式提供相符文件后才能批准。有效区间为 2026-12-20 12:55:10 UTC 至 12:59:30 UTC，不含结束时刻。范围、工单、计划摘要、部署绑定、轮次、案件证据、责任人和替补均须匹配。批准人须与申请人、责任人和替补不同，逐批原子校验。
- **交付**　`send` 用 `--request` 固定首批选择。中断后使用同一编号和同一批量恢复。后续待办和替补须另用新编号。`reconcile` 只核对已存在的本地回执。`callback` 接受 `accept`、`reject` 或 `absent`，必须提供原交付编号和接收方。重复同一回复不再交接，矛盾回复会被拒绝。
- **替补**　拒收、缺席或收到回执后 30 秒内无人应答，可转给已批准的 `backup-mcp-live` 或 `eu-duty-queue`。超时由操作员运行 `timeout` 检查，随后另行 `send`。替补也未接手时进入归属复核，不会循环派发。`pause` 停止派发和替补，`resume` 恢复，`revoke --approval-id live-review-1` 永久撤回该批准。
- **复发与退出**　`prepare --scenario rollback` 只模拟风险复发。`mcp-live` 的第 1 轮计划随即失效，旧回读和交接记录保留。`prepare --scenario paired --limit 2` 载入新计划，另行提供 `followup.json`。`--action rollback` 则是永久退出当前队列，保留可读历史。两者都不会改动工单、工作台或部署。

1. **Prepare.** The command rebuilds the existing workbench sample through the original report importer and ticket reconciliation model. `--limit` selects one or two items, default one. Missing evidence, unknown ownership or a stale plan stays in its corresponding hold queue without delivery. Use `init --unassigned` in a fresh directory to omit the secondary owner. Duplicate notices reuse the same work item.
2. **Approve.** Supply one separately registered file from `cmd/ticket-queue/testdata`. The synthetic grants run from 12:55:10 inclusive to 12:59:30 exclusive on 2026-12-20 UTC. The full batch must match scope, issue, plan, deployment binding, case round, evidence, owner and fallback. A distinct approver is mandatory. Registration alone never authorizes dispatch.
3. **Deliver.** A send request fixes its original selection. Reuse that ID and limit after interruption. Use a fresh request for new work and fallback. `reconcile` reads prior receipts without sending. Supply the original recipient and delivery ID to `callback` with `accept`, `reject` or `absent`. Identical callbacks are idempotent. Conflicting replies fail.
4. **Reassign.** Rejection, absence or no reply within 30 seconds of receipt permits one transfer to the named backup or duty queue. Run `timeout` explicitly for overdue replies, then `send`. A second failure returns to ownership review. `pause` blocks sending and reassignment. `resume` restores processing. `revoke --approval-id live-review-1` permanently withdraws that approval.
5. **Handle recurrence and exit.** `prepare --scenario rollback` reproduces a recurrence under the previous plan. `prepare --scenario paired --limit 2` loads the replacement round, which needs `followup.json`. The command `--action rollback` permanently retires this queue. Previous checks and handoff history stay readable. No action changes a deployment, workbench case or external ticket.

## 实测 · Acceptance evidence

```sh
go test -mod=readonly -tags reviewintegration -shuffle=on -count=3 -cover -v ./internal/enterprise/ticket ./cmd/ticket-queue
go vet -mod=readonly -tags reviewintegration ./internal/enterprise/ticket ./cmd/ticket-queue
go test -mod=readonly -count=1 -run '^TestTicket' ./internal/enterprise/workbench
```

Go 1.27.5 · Windows/amd64 · 三轮随机顺序均通过。语句覆盖率为读模型和队列包 88.1%，命令 89.5%。下表各行使用独立演练库。

All three shuffled runs passed. Statement coverage reached 88.1% for the ticket package and 89.5% for the command. Each row uses its own exercise.

| 场景 / Scenario | 接收端传输 / Transfers | 已核回执 / Recorded | 核对点 / Evidence |
| --- | ---: | ---: | --- |
| [完整演练 / Full run](../../go/cmd/ticket-queue/main_test.go) | 7 | 7 | 首轮 2、拒收替补 1、复发轮 2、超时交接 2。6 条部署记录和 45 条审计事件。业务结果仍为 2 次调用、2 次完成、1 次送达。 / Two initial, one backup, two recurrence and two timeout handoffs. Six retained rows, 45 events. Independent business counts remain two calls, two completions and one delivery. |
| [原生命令 / Native CLI](../../go/cmd/ticket-queue/native_test.go) | 2 | 2 | 每轮 15 个进程，跨两次中断，退出后保留 14 条记录。 / Fifteen processes per run, two interruption points, 14 retained events after retirement. |
| [并发及缺席 / Concurrency and absence](../../go/internal/enterprise/ticket/queue_test.go) | 2 | 2 | 12 个并发发送调用和 12 次接收重试只形成 1 次交付，缺席后另有 1 次替补。 / Twelve send calls and twelve receiver retries produce one initial transfer. Absence adds one backup. |
| 交付前撤权 / Withdrawal before receipt | 0 | 0 | 保留无回执的发件记录。 / The reservation stays auditable. |
| 已交付但应答丢失后撤权或退出 / Withdrawal or retirement after a lost reply | 1 | 1 | 先核对原回执，再冻结交接。 / Reconcile the prior receipt before stopping. |

三轮原生命令分别耗时 781.295、784.220、815.527 毫秒，包含进程启动，不含编译。并发及缺席用例分别为 85.825、79.326、91.177 毫秒。误用租户、计划、负责人、证据、审批人或有效期，以及批次中仅一项不匹配，均未留下部分授权。

Native runs took 781.295, 784.220 and 815.527 ms including startup and excluding compilation. The concurrency and absence runs took 85.825, 79.326 and 91.177 ms. Incorrect tenant, plan, owner, evidence, approver, validity or one bad line in a batch left no partial authorization.

## 存储及现场限制 · Storage and field limits

[发件箱](../../go/internal/enterprise/ticket/queue_store.go)和[接收器](../../go/internal/enterprise/ticket/queue_delivery.go)分别写入 `outbox.db`、`receiver.db`。接收端仅处理不透明交付编号与接收方别名，保存自己的时间与回执标识。别名可能包含部署名称。接收方未获工作台权限。任一库缺失、受损、配对错误，或一侧回退导致回执无法对账时停用该演练。保留两份文件供排查，勿删除单个文件重试。每次演练上限为 128 条部署记录、512 次不同发送请求、2,048 个事件。

The [local transaction mechanism](https://pkg.go.dev/go.etcd.io/bbolt@v1.4.3#DB.Update) protects each file separately. The receiver gets an opaque delivery ID and recipient alias and records its own receipt and time. Aliases can include deployment names. No workbench permissions are conveyed. Stop and preserve both files on missing, damaged or mismatched state or unreconcilable one-sided rollback. Each exercise allows 128 work items, 512 distinct send requests and 2,048 events.

演练使用固定的合成审批登记和可信本机时钟。摘要检查不能验证真实人员身份，也不能抵御整对文件被替换。真实接入仍需客户书面授权、独立审批身份、接收端去重和回读契约、权限隔离与现场故障验收。本机数据无法证明生产系统只执行一次。

The exercise trusts a local simulation clock and a fixed synthetic approval register. Digests cannot authenticate real people or protect against replacing both files together. Live onboarding requires customer authorization, independent approver identities, receiver deduplication and readback, access isolation and field failure tests. These results establish no production exactly-once guarantee.
