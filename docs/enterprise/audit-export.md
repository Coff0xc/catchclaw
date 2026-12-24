# 脱敏审计交付 · Redacted audit handover

[工作项 #152](https://github.com/Coff0xc/catchclaw/issues/152) · [路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [K-H10](capabilities.md) · [本机工作区](local-workspace.md) · [备份与恢复](workbench-recovery.md)

工作台最近活动只显示 256 条。管理员可以从持久日志的第一条业务活动开始，按页核对更早的历史。下载被中断时，重新取回同一页。只有原工作区接受对应的本地回执后，下一页才会开放。

The activity view shows the latest 256 entries. A scoped administrator can start at the first eligible action in the persistent journal and review older history page by page. An interrupted download can be repeated. The next page becomes available after the original workspace checks the exact receipt for the outstanding page.

**交付边界**　仅处理本机、单范围的合成工作区。`verified_offline` 表示一页材料通过本地结构和一致性校验。`acknowledged` 表示原工作区已登记匹配的回执。两者都不证明第三方收到、入库或接受材料。这里没有 SIEM 连接器、网络转发、外部凭据或后台重试服务。

**Scope**　One local synthetic workspace, one tenant, one region and one environment. `verified_offline` means the local page checks succeeded. `acknowledged` means the source journal recorded that exact receipt. Neither proves external delivery, ingestion or customer acceptance. This exercise makes no outbound connection and requires no SIEM credentials.

## 从断点继续 · Resume a handover

1. 按[本机启动说明](local-workspace.md)同时配置 `--access` 和 `--state`。管理员登录后加载合成样例。在独立的私有目录保存导出页和回执。不要把文件放进工作区数据库目录。
2. 查看审计交付状态并下载当前页。每页最多 64 条。第一次取页固定本轮上界 `high_water`。下载后重新读取状态，以取得新的 `revision`。
3. 在离线接收端核对文件，或者通过原工作台核对当前页。独立程序调用如下，向标准输出写一份 UTF-8 JSON 回执。可将输出保存为 `audit-receipt.json`。只在命令成功后使用结果。
4. 把这份回执交回原工作区。观察 `through` 是否推进到该页末尾。`has_more` 为真时继续下载。若本次交付失败，显式登记失败，再次下载重试。单纯关闭窗口后仍可恢复待确认页。

Start a [protected persistent workspace](local-workspace.md) with `--access` and `--state`. Sign in as an administrator and load the synthetic example. Save the page outside the database directory. The first request freezes a high-water mark. Refresh the status after downloading. Verify the file locally with the standalone command below, or use the source workbench to check the outstanding page. Save successful standard output as UTF-8 JSON and return that receipt to the originating workspace. Confirm `through` advanced. Continue while `has_more` is true. If a transfer fails, mark it failed and retry the same page. Closing the window leaves the outstanding page recoverable.

```sh
./catchclaw-workbench --audit-receipt audit-page.json
```

[独立校验入口](../../go/internal/enterprise/workbench/audit_export_packet.go) 为 `workbench.AuditReceipt(raw)`。只读取传入字节，返回确定性的回执 JSON 或错误。无需启动工作台、读取策略、接触原始证据或打开数据库。发送端关闭后仍可独立核验。

`workbench.AuditReceipt(raw)` works with the sender closed. It validates one bounded input and returns reproducible receipt bytes or an error. No access file, database, raw evidence or running server is required.

## 状态和请求 · States and requests

| 状态 / State | 下一步 / Next action |
| --- | --- |
| `empty` | 暂无可导出活动 / no eligible activity |
| `ready` | 下载第一页并固定上界 / download the first page and freeze the window |
| `pending` | 核对当前页并登记回执，丢失文件可重复下载 / verify and acknowledge, or download the outstanding page again |
| `failed` | 登记失败后游标保持不动，取回原页重试 / progress is unchanged, retry the same page |
| `retried` | 字节、记录号和批次号保持一致，尝试次数增加 / unchanged bytes and IDs, attempt counter increased |
| `acknowledged` | `has_more` 为真时下载下一页，否则结束 / continue if more records are available |

[HTTP 处理](../../go/internal/enterprise/workbench/audit_export.go) 仅在本机受保护的持久交互工作区开放，要求现有管理员权限。所有 POST 均使用原有同源请求保护，并携带**唯一且最新**的 `X-CatchClaw-Revision`。不接受查询参数。失败登记与回执登记返回更新后的状态。

The workbench guard requires a current administrator and a persistent scoped session. Send each POST through the existing same-origin session with exactly one fresh `X-CatchClaw-Revision`. No route accepts query parameters. A stale revision returns HTTP 409. Refresh status and inspect the current batch before retrying.

| 路由 / Route | 输入 / Input | 结果 / Result |
| --- | --- | --- |
| `GET /api/audit/export` | 空 / empty | 只读状态 / read-only status |
| `POST /api/audit/export/page` | 空 / empty | `audit-page.json` |
| `POST /api/audit/export/verify` | 当前页，最大 128 KiB / current page, ≤128 KiB | `audit-receipt.json`，游标不变 / no progress change |
| `POST /api/audit/export/receipt` | 回执，最大 4 KiB / receipt, ≤4 KiB | 记录匹配的确认 / record an exact match |
| `POST /api/audit/export/failed` | 空 / empty | 标记当前交付失败 / mark this handover failed |

## 复算和隔离 · Verification and isolation

- `catchclaw.audit-page/v1` 仅公开脱敏后的顺序号、UTC 时点、角色、动作、新增报告数量和 `record_id`。角色和动作必须匹配白名单。原始报告、人员、租户、区域、环境、案件、目标、文件名、策略、令牌及凭据摘要均不进入文件。时间、角色及操作量仍可能暴露活动模式，应按内部材料保护。
- `source_id` 在首个 `pending` 时确定。范围、日志首条记录和一次性的公开随机摘要共同区分来源，首次取页前该值为空。`snapshot_id` 绑定来源、固定上界和上界对应的本地日志摘要。`record_id` 绑定来源与允许公开的单条字段。`batch_id` 绑定本页及上一份确认。
- `after` 不包含起点，`through` 包含终点。编号按可导出的业务事件连续排列，跨窗口延续。`newer` 为真表示已有属于下一轮的活动。后续写入不会改变已固定页面。`predecessor` 最多含一份上页回执，避免嵌套历史数据。首个窗口结束后，下一窗口仍须衔接上一页。
- `catchclaw.audit-receipt/v1` 包含来源、快照、边界、批次、上次确认引用和 `receipt_id`。重复交回刚登记的回执，且尚无下一页时，不再增加记录。已开始下一页时拒绝过期回执。未重试的失败页不能直接确认。
- 令牌、角色或范围变化会重新核对当前请求。错版本、错页、跨来源、错序或损坏材料均不推进。独立摘要可以检查内部一致性，无法独立证明来源真实性。即使另一份自洽材料通过离线检查，原工作区仍须从本地日志复算并匹配待确认页。持有本机管理权限并能重写整个数据库的对手超出本演练边界。

Each exported record contains only an ordinal, UTC timestamp, allowed role and action, added-report count and deterministic ID. The packet excludes actor, tenant, region, environment, case, target, filename, credentials, policy and evidence contents. Protect it as internal material because timing and volume can still reveal activity patterns.

The first pending marker fixes an opaque source ID using scope, journal origin and a fresh public digest. An independently initialized workspace cannot reuse the receipt even if its earlier records are identical. The snapshot pins the last eligible record and the window boundary. Record IDs bind the source and allowed fields. The batch includes the previous receipt and the current page. Pages cover `(after, through]` in consecutive export ordinals. New records wait for the next window.

A receipt binds its predecessor, source, snapshot, batch and exact range. A repeated current acknowledgement has no further effect. After the next page starts, the old receipt is refused. Local verification checks consistency. It cannot authenticate a sender on its own. Even a newly self-consistent replacement must match the original pending page before progress is recorded. This exercise assumes a trusted local administrator and disk.

## 持久化与验证 · Persistence and tests

[日志重放](../../go/internal/enterprise/workbench/audit_export_journal.go) 在同一只读事务中逐条核对日志顺序、哈希链、范围和当前头部。当前实现每次请求检查完整日志，耗时随历史长度增长，逐页保留当前材料。它没有常驻索引，也没有测试远端流式吞吐量。状态变动仅通过普通本地事务写入原有 `journal`。`audit_pending`、`audit_failed`、`audit_retried`、`audit_acknowledged` 四种记录不进入导出，避免把投递动作再次投递。经过核验的[备份恢复](workbench-recovery.md)保留原来源、进度和待确认页。

Each request checks the complete journal in one read transaction. Runtime grows with journal history. Only the current page and a previous receipt are needed for materialization. Four delivery markers use the existing journal and are excluded from exported activity. No new storage bucket is required. An exact verified backup preserves the source and outstanding transfer. This implementation has no persistent export index and makes no remote throughput claim.

从 `go/` 目录运行。Run from `go/`.

```sh
go test -count=3 -shuffle=on -run '^TestAuditExport' ./internal/enterprise/workbench
go vet ./internal/enterprise/workbench
```

| 验收 / Test | 预期结果 / Expected result |
| --- | --- |
| [中断与追赶](../../go/internal/enterprise/workbench/audit_export_test.go) | 先固定 269 条，再写入第 270 条。前 5 页结束后单独交付最后一条 / 270 unique actions across 6 pages, 284 journal entries including 14 delivery markers |
| [独立复核](../../go/internal/enterprise/workbench/audit_export_packet_test.go) | 关闭发送端仍可核对，篡改、错序和重复键会被拒绝 / offline verification with the sender closed, malformed or reordered records rejected |
| [权限和并发](../../go/internal/enterprise/workbench/audit_export_access_test.go) | 拒绝同日志异来源和跨范围替换，8 个并发请求只有 1 次状态转换 / independent origins and scope swaps refused, one transition from 8 concurrent requests |
| [恢复和损坏](../../go/internal/enterprise/workbench/audit_export_recovery_test.go) | 恢复后重试字节一致，原回执继续有效，损坏日志停止交付 / byte-identical retry after restore, matching old receipt accepted, damaged history blocked |
