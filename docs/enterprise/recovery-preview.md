# 恢复前查看积压 / Preview the recovery backlog

[规划 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [验收 #255](https://github.com/Coff0xc/catchclaw/issues/255) · [离线备份 / Offline backup](workbench-recovery.md) · [责任人签收 / Owner receipts](owner-receipt.md)

**恢复后如果立即启动工作台，哪些事项需要处理？** `--recovery inspect` 用当前本机时间回答这个问题。暂停周期检查只能停下新一轮检查。启动工作台时，已到期的任务和临时排除的线索仍会被处理。预检和恢复本身均不启动服务或定时器，也不转派、发送、签收或确认审计页。

**What needs attention if I start the restored workspace now?** `--recovery inspect` uses the local clock. Pausing periodic checks stops new rounds. Starting the workspace still processes overdue tasks and expired lead exclusions. Inspection and restore both leave the service and scheduler stopped. Neither operation transfers a task, sends a notification, signs for a recipient or acknowledges an audit page.

## 准备与运行 / Prepare and run

1. 按[离线备份指南](workbench-recovery.md)暂停合成检查、关闭源工作台并备份。使用独立受控记录中的 `snapshot_digest` 设置 `EXPECTED_DIGEST`，保留 `sha256:` 前缀。不要从待检查的文件重新计算预期值。来源目录只含 `snapshot.bin`。

   Pause synthetic checks, stop the source workspace and [create a backup](workbench-recovery.md). Set `EXPECTED_DIGEST` from an independently retained `snapshot_digest`, including its `sha256:` prefix. Never derive the expected value from the file under review. The backup directory contains only `snapshot.bin`.
2. 使用相同租户、区域、环境的有效管理员。访问策略和单行令牌文件应在数据目录外分开保管。预先选择未占用的目标路径。其上级目录必须已存在、受控且可写。预检会在该上级目录中临时重建并回放一份私有副本，正常退出时清理，不创建目标工作区。

   Use a current administrator for the same tenant, region and environment. Keep the access policy and one-line token file separate from data directories. Choose an unused destination under an existing private, writable local directory. Inspection replays a temporary sibling copy, cleans it up on normal exit and leaves the intended destination absent.
3. 已启用[数据驻留](residency.md)时，两条命令均需相同的 `--site ID`、由 `CATCHCLAW_RESIDENCY_SHA256` 独立固定的策略和同区恢复许可。跨区支持目录只接收原有三项计数。

   With [residency](residency.md) enabled, pass the same `--site ID` to both commands. Keep the policy pinned independently with `CATCHCLAW_RESIDENCY_SHA256` and the same-region restore grant current. A cross-region support site remains limited to the original three counts.

从仓库 `go` 目录运行。路径示例对应未启用站点限制的本机合成演练。按实际路径替换，不在命令中传入令牌内容。

Run in the repository’s `go` directory. The example uses local synthetic paths without site restrictions. Substitute your own authorized paths and keep token contents out of command arguments.

**身份目录独立校验。** 使用身份目录的工作区可在预检和恢复命令中附加 `--expect-directory "$EXPECTED_DIRECTORY_DIGEST"`。预期值应由独立目录保管人通过获准的 [directory-sync --status](directory-sync.md) 等受信流程记录当前有效目录的 `directory_digest`，连同范围和代次独立保存。恢复时直接使用该保留值。若现行目录摘要不同、目录失效、权限撤销，或未启用身份目录，命令停止且不创建目标。读取备份前核对摘要，发布前继续核对现行授权和目录版本。仅 JSON 格式变化不影响规范化摘要。

**Independent identity-directory check.** For an identity-backed workspace, append `--expect-directory "$EXPECTED_DIRECTORY_DIGEST"` to inspection and restore. Obtain the current, valid `directory_digest` from the independent directory custodian via an approved [directory-sync --status](directory-sync.md) or equivalent trusted process, retaining it with its scope and generation. Use that independently retained value during recovery. The operation stops if the current digest differs, the directory or authorization is inactive, or the workspace uses local policy without a directory. The digest is compared before reading the backup, and authorization and directory version are rechecked before publication. Formatting-only changes preserve the canonical digest.

```sh
go run -mod=readonly ./cmd/catchclaw-workbench --recovery inspect \
  --source ./backup-001 --target ./restored-001 \
  --access ./private/access.json --token-file ./private/admin.token \
  --tenant example-enterprise --region eu-demo --environment prod-sim \
  --expect "$EXPECTED_DIGEST"
```

## 如何读结果 / Read the result

标准输出仅有一份 `catchclaw.recovery-preview/v1` JSON。没有用户、任务编号、路径、令牌、原始报告、审计页或案件内容。同一事项可能同时需要重签、转派和补证，不能把这些列相加计算案件数。

Standard output contains one `catchclaw.recovery-preview/v1` JSON document. It omits user names, task identifiers, paths, tokens, original reports, audit payloads and case details. Counts can overlap. Adding them would overstate the number of cases.

| 字段 / Field | 含义 / Meaning |
| --- | --- |
| `periodic_checks`, `scheduler_started` | `paused` 表示暂停，`not_configured` 表示该范围没有检查引擎。预检时启动标记始终为 `false`。 / Periodic rounds are paused or no checks are configured for this scope. The scheduler-started flag stays false. |
| `tasks`, `pending_evidence` | 当前任务总数和仍需核实的任务数。缺证、未知和互相冲突均算待核实。 / Current task count and unresolved evidence count, including missing, unknown or conflicting evidence. |
| `owner_receipts_to_renew` | 只统计本次恢复会失效的有效指定人签收。旧签收保留为历史，恢复后须重新分派，由指定人接手、查看并签收。已失效的旧记录不会再次计入。 / Valid named receipts that lose their binding on restore. Retain the historical record and assign, accept, review and sign again. Already stale receipts do not count twice. |
| `will_reassign`, `overdue_after_sweep`, `will_reopen_leads` | 启动后首次处理将新增的转派、处理后的逾期总量、排除到期后会回到待认领队列的线索。已经转派的任务可以逾期，但不会因此再次转派。 / New timeout transfers, total overdue tasks after the first sweep, and excluded leads returning to the queue. An already escalated task can become overdue without another transfer. |
| `current_receipt`, `expired_archived_receipts` | 当前合成外部观测回执窗口与已截止的旧请求数。`expired` 不会解除待补证。没有适用窗口、暂不可用、等待、已收到分别显示 `none`、`unavailable`、`waiting`、`received`。 / Current synthetic external-observation receipt status and number of expired retained windows. An expired request can still need evidence. Other statuses are none, unavailable, waiting and received. |
| `unacknowledged_audit_events`, `pending_audit_page` | 从已确认位置到本次备份末尾的可导出事件数，含冻结页之后的新增事件，排除投递控制记录。未决页显示 `pending`、`failed`、`retried` 或 `none`。 / Exportable events after the confirmed cursor, including newer events beyond a frozen page. Delivery controls are excluded. The outstanding page may be pending, failed, retried or absent. |
| `directory_anchor_matched`, `directory_generation` | 提供 `--expect-directory` 时返回 `true` 与已核对的目录代次。预检未传该参数时省略这两个字段，原有恢复报告的目录代次仍按原契约返回。 / With `--expect-directory`, a successful result returns `true` and the matched directory generation. Unpinned previews omit both fields. Existing recovery reports retain their original directory generation behavior. |

## 可选比对与回退 / Optional comparison and rollback

确认摘要和积压后，如要在恢复时复核本次结果，将 `preview_digest` 赋给 `PREVIEW_DIGEST`，保留相同的源、目标、策略和范围。两条命令都必须提供独立的 `--expect`。预检没有批准效力，也不是普通恢复的必经步骤。普通恢复可省略整个 `--expect-preview` 选项。

After reviewing the counts, optionally set `PREVIEW_DIGEST` to the returned `preview_digest`. Reuse the same source, destination, policy and scope. Both operations require the independent `--expect` digest. The comparison grants no authority. Ordinary restore remains available without a prior inspection by omitting the entire `--expect-preview` option.

如果预检指定 `--expect-directory`，结合 `--expect-preview` 恢复时须使用同一个独立目录摘要。目录发生真实变化时，由独立保管人重新确认后再预检。If inspection used `--expect-directory`, retain the same independently supplied directory digest for a restore matched to `--expect-preview`. For a changed directory, obtain an updated independent anchor and inspect again.

```sh
go run -mod=readonly ./cmd/catchclaw-workbench --recovery restore \
  --source ./backup-001 --target ./restored-001 \
  --access ./private/access.json --token-file ./private/admin.token \
  --tenant example-enterprise --region eu-demo --environment prod-sim \
  --expect "$EXPECTED_DIGEST" --expect-preview "$PREVIEW_DIGEST"
```

带比对的恢复会重新回放。源快照、文件和目标上级目录标识、授权、企业目录版本、站点、具体受影响任务或回执时限发生变化时停止发布。先检查变更，再重新预检。检查结果只描述当时的状态，延迟启动前须留意新的截止时间。恢复后如需回退，先关闭副本，保留两份记录，在当前授权和目录版本仍有效时单独打开原工作区。避免让两个副本同时处理同一份积压。

A bound restore replays the backup again. Changes to the snapshot, local file or destination-parent identities, authorization, directory version, site, affected tasks or receipt windows stop publication. Review the change and inspect again. The forecast applies at comparison time. A delayed start may encounter additional deadlines. For rollback, stop the restored copy, preserve both histories and reopen only the original workspace if current authorization and directory checks still permit it. Avoid running both copies against the same backlog.

## 本机验证 / Local verification

```sh
go test -mod=readonly ./internal/enterprise/workbench -run '^Test(RecoveryPreview|IdentityRecoveryPinsIndependentlyRetainedDirectory|RecoveryDirectoryPinRequiresIdentityAndSupportedMode)' -count=1 -v
CATCHCLAW_RESIDENCY_SMOKE=1 go test -mod=readonly ./internal/enterprise/workbench -run '^TestResidencyStandalone$' -count=1 -v
```

五任务合成演练中，原库有一条有效指定人签收。到期前一纳秒预见零转派，第 5 分钟整为三次转派，第 15 分钟整当前外部回执截止，一项仍待补证。审计失败页含六条事件，另有一条新增，合计七条未确认。用同一时刻的真实恢复副本触发首次处理，核对任务和事件，重启后没有重复转派。测试时钟仅在进程内使用，命令行不接受外部时间。

The five-task synthetic fixture has one valid named receipt to renew. It predicts zero transfers one nanosecond before the deadline and three exactly at minute five. The current external receipt expires at minute fifteen with one evidence gap still open. Six events in the failed page plus one newer event leave seven unconfirmed. The tests compare the actual first sweep at the same instant and check for duplicate transfers after restart. The test clock stays inside the test process.

本功能仅检查同机合成工作台的单份备份，保持原库与备份内容不变。工单发件箱、独立账本和原审计接收端需分别核对。预检不会替接收方确认，也不提供跨库联合恢复、生产复制或可用性承诺。

This exercise covers a single synthetic workspace backup on one host and leaves the original database and backup unchanged. Reconcile the ticket outbox, separate ledger and original audit receiver independently. Inspection cannot acknowledge events for a receiver. Joint recovery across databases, production replication and availability guarantees remain outside this exercise.
