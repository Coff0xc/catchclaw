# 恢复前核对工单送达记录 / Check ticket delivery before recovery

[规划 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [验收 #263](https://github.com/Coff0xc/catchclaw/issues/263) · [三部署交接 / Workspace handoff](ticket-workspace.md) · [恢复预检 / Recovery preview](recovery-preview.md)

**两份库都显示没有送达，能否据此重发？** 两份库可能同时退回了旧版本。先用独立保管的上一次记录，检查发件箱和接收端是否仍保留当时的送达证据。记录不全时，暂停交接并找到独立原件。这个检查不会发件、重试、回写、回退、发布恢复目录或启动服务。

**Both stores show no delivery. Is it safe to send again?** Both stores may have rolled back together. Compare their retained evidence with the last independently held record before deciding what happened. Hold the handoff and locate the independent originals if proof is missing. This check never sends, retries, acknowledges, rolls back a store, publishes a workspace or starts a service.

## 一次跑通 / Run the complete exercise

在仓库 `go` 目录使用 Go 1.27.5 和本地已缓存的依赖。以下测试在私有临时目录中创建合成材料，调用真实工作台处理器生成交接引用，启动两个本机命令行程序的独立进程，模拟中断和回退，然后清理。全程不需要账号、外部服务或监听端口。

Start in the repository’s `go` directory with Go 1.27.5 and cached dependencies. The test creates a private synthetic fixture, obtains handoff references through the actual workspace handler, runs both CLI programs in separate processes, simulates interruption and rollback, then cleans up. It needs no external account, service or listening socket.

**Windows PowerShell**

```powershell
$env:GOPROXY = 'off'
$env:GOMAXPROCS = '2'
$env:CATCHCLAW_RESIDENCY_SMOKE = '1'
go test -mod=readonly -count=1 -v -run '^TestRecoveryDelivery' ./internal/enterprise/workbench
```

**Linux**

```sh
GOPROXY=off GOMAXPROCS=2 CATCHCLAW_RESIDENCY_SMOKE=1 \
  go test -mod=readonly -count=1 -v -run '^TestRecoveryDelivery' ./internal/enterprise/workbench
```

只有 `TestRecoveryDeliveryStandalone` 需要这个环境开关。常规测试始终覆盖三库核对、单边和双边回退、权限、来源、时限、目录和驻留限制。

Only `TestRecoveryDeliveryStandalone` needs the environment switch. Ordinary tests always cover the three stores, one-sided and paired rollbacks, authorization, original evidence, deadlines, registration and residency.

## 保管独立记录 / Keep an independent record

- 在状态可信时，按[三部署交接](ticket-workspace.md)从受保护工作台导出当前交接。使用独立登记的本机合成队列、相同原件和另行批准的样例。暂停工作台周期检查，关闭工作台与队列进程，并完成[离线备份](workbench-recovery.md)。队列须保留有效批准。检查不会恢复已暂停或撤销的交接权限。
- While state is known good, use the [three-deployment handoff](ticket-workspace.md) from a protected workspace with an independently registered synthetic queue, the same originals and a separate approval. Pause periodic workspace checks, stop the workspace and queue processes and make an [offline backup](workbench-recovery.md). The queue needs an active grant. Inspection cannot resume a paused or revoked handoff.
- 将原始 JSON 记录保存在工作台、备份、发件箱和接收库以外的受控位置。由独立保管人另存最新的 `delivery_digest`、备份的 `snapshot_digest`、对应范围、目的地和时间。每次重要进展后重新核对并在原件核实无误后更新独立记录，保留上一版。使用同区、可追溯且不能随三库一起回退的保管渠道。
- Keep the original JSON outside the workspace, backup, outbox and receiving ledger. An independent custodian should separately retain the latest `delivery_digest`, backup `snapshot_digest`, scope, destination and observation time. After meaningful progress, compare again, verify the originals, retain the previous version and update the trusted record. Use traceable, same-region custody that cannot roll back with the three databases.
- 恢复时，从独立渠道取得两个摘要。禁止从当前文件自行计算预期值，也不能在事故后用新生成的基线替代缺失的旧记录。摘要可比较内容，不能证明谁保存了它，或它一定是最新版本。
- At recovery, retrieve both expected digests independently. Never derive them from the files being checked or generate a fresh baseline after an incident to replace a missing prior record. Digests compare content. They cannot establish custody or prove that a supplied record is the latest.

## Windows 操作示例 / Windows operator example

示例使用 PowerShell 7 和本机私有目录。已有 `backup-001/snapshot.bin`、独立访问策略、单行管理员令牌文件、已授权的 `queue/outbox.db` 与 `queue/receiver.db`。选择未占用的目标目录，前后使用相同路径。启用[驻留策略](residency.md)时，在 `$common` 中追加 `--site` 和同区恢复站点，并保留独立策略固定值。支持导出站点不能接收队列或参考文件。

This PowerShell 7 example assumes private local directories, a verified `backup-001/snapshot.bin`, a separate access policy, a one-line administrator token file and the authorized `queue/outbox.db` and `queue/receiver.db`. Select an unused destination and keep these paths stable. With [residency](residency.md) enabled, append `--site` and the same-region restore site to `$common` and retain the independent policy pin. Cross-region support destinations cannot hold the queue or reference file.

```powershell
go build -mod=readonly -o .\workbench.exe ./cmd/catchclaw-workbench
$expected = Read-Host 'Independent snapshot digest'
$common = @(
  '--source', '.\backup-001', '--target', '.\restored-001',
  '--access', '.\private\access.json', '--token-file', '.\private\admin.token',
  '--tenant', 'example-enterprise', '--region', 'eu-demo', '--environment', 'prod-sim',
  '--expect', $expected, '--ticket-queue', '.\queue'
)
```

**首次留存 / Initial capture** — 只有在已核实的正常状态执行一次。`prior_matched=false` 表示只生成了当前观察。原始文件须完整交给保管人。 / Run only on known-good state. `prior_matched=false` means this is an observation only. Transfer the unmodified document to the custodian.

```powershell
if (Test-Path -LiteralPath .\private\initial.json) { throw 'Choose a new record' }
$initial = & .\workbench.exe --recovery delivery-reference @common
if ($LASTEXITCODE -ne 0) { throw 'No baseline available' }
Set-Content -LiteralPath .\private\initial.json -Value $initial -Encoding utf8NoBOM
($initial | ConvertFrom-Json).delivery_digest
```

**事故后比对 / Recovery check** — 取回保管人保存的上一份原始 JSON，保持 UTF-8 单行内容，放在独立私有路径。单独取得预期摘要。 / Retrieve the prior single-line UTF-8 document into a separate private location. Obtain its expected digest through the independent channel.

```powershell
$prior = Read-Host 'Independently retained delivery digest'
$result = & .\workbench.exe --recovery inspect-delivery @common `
  --delivery-reference .\private\retained.json --expect-delivery $prior
if ($LASTEXITCODE -ne 0) { throw 'Hold the handoff and check the originals' }
$result
```

`prior_matched=true` 表示本次回放仍包含已保管的历史证据。对应的原始输出可以作为下一次核对的候选记录。核对会检查工作台备份、拟恢复目录、当前管理员和目录代次、站点策略、队列登记、批准、三项部署依据、事件顺序、每笔原始请求和两端回执。授权集合或登记变化需要重新审核。旧授权不能沿用。

`prior_matched=true` means the current replay still contains the independently retained delivery evidence. Preserve the original output as a candidate for the next comparison. The check binds the workspace backup and destination, current administrator and directory generation, site policy, queue registration, approvals, all three deployment reviews, ordered events, original requests and receipts on both sides. A changed grant set or registration requires a fresh independent review.

## 带独立送达核对的恢复 / Restore with independent delivery continuity

核实送达证据后，如要在发布恢复工作区时继续强制执行该核对，由保管人提供同一备份、拟恢复目录和范围的最新独立保留摘要与完整原始 JSON。恢复命令支持同时提供 `--ticket-queue`、`--delivery-reference` 和 `--expect-delivery` 三项；缺少任一项都拒绝命令。保留相同的 `$common`、独立摘要及访问策略。保持两个队列进程和工作台停止。

To enforce the delivery check through publication of the restored workspace, obtain the latest independently retained digest and complete original JSON for the same backup, intended destination and scope. Restore accepts `--ticket-queue`, `--delivery-reference` and `--expect-delivery` together. Incomplete option sets fail. Keep the same `$common`, independent digest and access policy. Keep the workspace and both queue processes stopped.

```powershell
$restored = & .\workbench.exe --recovery restore @common `
  --delivery-reference .\private\retained.json --expect-delivery $prior
if ($LASTEXITCODE -ne 0) { throw 'Recovery held; verify independently retained records' }
($restored | ConvertFrom-Json).delivery_anchor_matched
```

成功报告中的 `delivery_anchor_matched=true` 表示恢复时重放了两端送达证据，且保留的独立记录通过复核。发布前会重新读取并核对两库和实时授权；参考文件缺失、记录回退、撤销授权或队列不可用时，恢复停止并保持目标目录未创建。该选项也可与普通 `--expect-preview` 一同使用。普通恢复仍保持原有参数和报告格式。

`delivery_anchor_matched=true` in the successful restore report confirms that the delivery evidence was replayed and the independent retained record matched. Immediately before publication, the queue stores and live authorization are checked again. Missing reference material, regression, withdrawn authorization or unavailable stores stop publication and leave the intended directory absent. The option can be combined with the ordinary `--expect-preview`. Existing restore requests retain their original report format.

恢复只发布已验证的工作台数据库；两端队列和备份原件保持原样。工作台、接收端与发件箱的跨库原子恢复及独立保管渠道仍需单独建立并验收。

Restore publishes the verified workspace database and preserves the original queue and backup files. Atomic recovery across the workspace, receiver and outbox, and independent custody still require separately established procedures and acceptance.

## 如何处理结果 / Interpret the result

| 字段 / Field | 处理 / Interpretation |
| --- | --- |
| `pending_send` | 已批准或已预留，当前没有接收证据。不能据此自动重发。 / Approved or reserved with no current receiver proof. Never resend automatically. |
| `receiver_recorded` | 接收端已有原请求，本地尚未确认。保留原请求，单独对账。 / The receiver holds the original request. Reconcile separately under its existing key. |
| `confirmed_receipt` | 双端核对到同一笔送达。业务结果、指定人签收和案件关闭仍要单独验证。 / Both stores agree on delivery. Verify business outcomes, named owner acceptance and closure separately. |
| `awaiting_approval`, `missing_evidence`, `missing_ownership` | 其他部署还缺独立批准、依据或授权责任人。 / Neighboring deployments still lack independent approval, evidence or an authorized owner. |
| 无成功输出 / No successful output | 缺少可信记录、库缺失或占用、授权变化、引用不符或任一端回退。保留原件并暂停。 / Hold and preserve the originals if proof is unavailable, a store is missing or busy, authority changed, references differ or either side regressed. |

`counts` 按当前部署计数。`position` 保留合成队列时间、事件数和按预留顺序排列的送达状态。后备转派可能留下多条历史回执。工作台权限使用本机当前时间，交接批准使用队列记录的合成时间。恢复命令不接受自选时钟。旧记录之后的进展只有在独立保存后才受到下一次比对保护。

`counts` describes current deployments. `position` retains synthetic queue time, event count and delivery stages in reservation order. A backup recipient can add a historical receipt for the same deployment. Workspace access uses the live host clock. Synthetic approvals use recorded queue time. The recovery command accepts no clock override. Later progress is protected only once independently recorded.

Windows 本机演练启动 28 个命令行子进程。接收端记录数和本地确认数依次为 `0/0`、`1/0`、`1/1`，原请求重试后仍为 `1/1`。保留 8 条队列事件，4 次回退均拒绝，撤销授权后的恢复亦被拒绝；可信锚点下恢复成功，重新打开工作区得到相同备份摘要。另一个双部署用例在后备接手后保留 3 条历史送达，当前确认的部署仍为 2 个。发布前回退用例和六种不完整参数组合均拒绝，原始队列与备份保持完整。

The Windows exercise ran 28 CLI processes. Receiver and local acknowledgement counts progressed from `0/0` to `1/0` and `1/1`, remaining `1/1` after retry. Eight queue events remained and all four rollback attempts were refused. Restore after withdrawal was refused. Restoring with the retained anchor succeeded and reopening produced the same backup digest. A separate two-deployment example retained three transfers after rerouting and two currently confirmed deployments. The final-publication rollback and all six incomplete option combinations were refused, with the original queue and backup intact.

[普通恢复预检](recovery-preview.md)与不附带送达核对的恢复命令继续可用。各摘要必须对应各自的独立证据。交接检查无需发布恢复目标，恢复授权与人工签收仍需独立保留。缺失独立材料、独立记录也一起回退，或记录之后尚未外存的变更，都无法靠本机三库单独证明。跨库原子恢复、真实投递、外部审计接收确认和生产可用性承诺需要独立验收。

[Ordinary preview](recovery-preview.md) and restore without the delivery option remain available. Each comparison digest must identify its own independent evidence. Delivery inspection leaves the target absent; recovery authorization and human acknowledgement need their own records. Three local stores alone cannot establish continuity if external material is missing, the independent record also rolled back or later changes were never retained externally. Atomic multi-store restore, live delivery, external audit acknowledgement and production availability require separate acceptance.
