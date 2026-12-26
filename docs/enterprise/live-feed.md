# 实时证据接收 / Live evidence intake

#306 · [本机服务 / Local service](runtime-service.md) · [生产者处理器 / Producer handler](../../go/internal/enterprise/livefeed/http.go) · [输入校验 / Export checks](../../go/internal/enterprise/ingest/runtime.go)

**接收回执只证明本机保存了这份导出。** 业务批准、工具执行、实际结果、人工签收和修复复核均需各自的证据。处理器只接受本机生产者推送。它不启动监听器，不轮询外部目标，也没有读取历史或执行业务变更的接口。

**A receipt confirms that this receiver stored an export.** Approval, tool execution, business outcome, human acknowledgement and repair verification each require their own evidence. The handler accepts loopback pushes only. It opens no listener, polls no external system and exposes no history or action endpoint.

## 先运行合成验证 / Run the synthetic check

从仓库根目录运行，使用 Go 1.27.5 和已缓存依赖。测试用独立临时目录和回环 HTTP。无需客户数据、生产令牌或常驻服务。

Run from the repository root with Go 1.27.5 and cached dependencies. The test starts a temporary loopback HTTP server with disposable state. It requires no customer data, production credentials or running service.

```sh
go -C go test -mod=readonly -count=1 -v ./internal/enterprise/livefeed -run '^TestRefundPushFromDemoFiles$'
go -C go test -mod=readonly -count=1 ./internal/enterprise/ingest ./internal/enterprise/livefeed
```

[退款样例](../../examples/enterprise/behavior/demo)中的 7 个导出文件各发送两次。运营方在请求之外单独登记接收用途及授权。下面是该测试的实际输出。The seven original [refund exports](../../examples/enterprise/behavior/demo) are each sent twice. The operator registers the runtime purpose and grants separately. Observed output follows.

```text
registered=7 accepted=7 replayed=7 observations=19 generation=8 complete=true
```

## 单来源发送与重试 / Send and retry one source

按[服务指南](runtime-service.md)创建新的合成目录并启动自己的回环实例。以下 PowerShell 7 示例只适用于该实例，假设目录为 `./runtime-demo`、监听地址为 `127.0.0.1:8080`。先核对服务启动成功，使用未发送过的演练目录，勿在已过期的演练上重用授权。凭据仅从演练目录读取，不在命令行输入或输出。

Follow the [service guide](runtime-service.md) to initialize a fresh synthetic directory and start your own loopback instance. This PowerShell 7 example assumes `./runtime-demo` and `127.0.0.1:8080`. Confirm that your instance started and the demo grants are current. Use a new exercise with no prior pushes. The example reads its generated credential from the private demo directory without printing it.

```powershell
$dir = './runtime-demo'
$id = 'a-directory'
$headers = @{
    'X-CatchClaw-Source' = $id
    'X-CatchClaw-Generation' = '1'
    'X-CatchClaw-Sequence' = '1'
}
try {
    $demo = Get-Content -Raw -LiteralPath "$dir/demo-credentials.json" | ConvertFrom-Json
    $headers.Authorization = 'Bearer ' + $demo.sources.$id
    foreach ($attempt in 1..2) {
        Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8080/v1/runtime/batches' `
            -Headers $headers -InFile "$dir/exports/$id.json" -ContentType 'application/json' `
            -NoProxy -MaximumRedirection 0 | Select-Object code,sequence,received_at
    }
} finally {
    Remove-Variable -Name demo,headers -ErrorAction SilentlyContinue
}
```

首次应为 `201 accepted`，再次为 `200 replayed`，序号和接收时间一致。仅有目录证据时，其他来源仍待接入。上面的单来源请求和七源测试属于两个独立样例。

Expect `201 accepted` followed by `200 replayed` with the same sequence and receipt time. Other sources remain outstanding. This service example is separate from the seven-source test.

## 接入契约 / Intake contract

- 操作员提供 [`livefeed.Config`](../../go/internal/enterprise/livefeed/config.go)。`policy` 使用 `catchclaw.import-policy/v1`，`purpose` 必须为 `runtime_evidence`，`data_class` 为 `synthetic` 或 `field`。租户、区域、来源、环境、连接器、格式与可选的独立授权引用事先固定。接收库路径由宿主指定。普通离线导入和 CRM 试点的用途保持独立。
- 最多 128 个来源，每源一条 `grants` 记录。字段为 `source_id`、正整数 `generation`、`token_sha256`、`not_before`、`expires_at` 和可选的 `revoked`。接收端按本机时间检查左闭右开的授权窗口。令牌应独立随机生成，32–256 个无空格可打印 ASCII 字符。配置保存其 SHA-256 的 64 位小写十六进制。接收库保存授权绑定和凭据占用历史的二次摘要，不保存原令牌或配置中的令牌摘要。例子中的独立凭据文件只供本机合成演练。
- 唯一入口为 `POST /v1/runtime/batches`。请求体是一个完整的 UTF-8 JSON 导出，最大 1 MiB、1,024 条记录，`source_revision` 最多 256 字节。禁止查询参数、压缩和重复授权头。四个头见上例。每个来源的 `sequence` 从 1 开始，按十进制递增。空的 `records: []` 可表明本次导出没有记录。只接受 `page.number = page.total = 1`，不自动拼接分页。
- 目录、任务授权、有效权限、工具调用、审批、业务结果、任务实例、业务授权、操作尝试、交易效果共十种登记格式。继承各自的字段、金额和采样校验。每条必须有外部事件标识和 `observed_at`，工具调用以 trace/span 标识。要求 `started_at ≤ ended_at ≤ received_at` 且 `observed_at ≤ ended_at`。迟到事实可以早于本次收集窗口。所有观测的 `ingested_at` 取接收端分配的同一时间。

The operator supplies [`livefeed.Config`](../../go/internal/enterprise/livefeed/config.go). The `catchclaw.import-policy/v1` policy requires `runtime_evidence` and either `synthetic` or `field`. Tenant, region, source, environment, connector, format and any authority reference are fixed before intake. The host selects the database. Existing synthetic imports and the CRM pilot keep their own purposes.

Register up to 128 sources, each with one grant containing `source_id`, positive `generation`, `token_sha256`, `not_before`, `expires_at` and optional `revoked`. The receiver checks its own clock against the inclusive start and exclusive end. Use separate random bearer values of 32–256 visible ASCII characters. Store each SHA-256 as 64 lowercase hex digits in the operator configuration. The intake store keeps a grant fingerprint and a hash of each used digest. The separate demo credential file is for local synthetic use only.

Send the four headers above and one UTF-8 JSON export to `POST /v1/runtime/batches`. Maximum size is 1 MiB, 1,024 records and 256 bytes for `source_revision`. Use no query parameters, compression or duplicate authorization headers. Sequence numbers start at decimal 1 per source. A complete single page (1 of 1) may have an empty records array. The receiver does not assemble partial pages.

The ten registered formats cover the agent directory, task authorization, permissions, tool calls, approvals, business outcomes, task instances, business authorizations, invocation attempts and transaction effects. Existing adapter, amount and sampling checks apply. Each record needs an external identity (trace/span for tool calls) and an observation time. Require `started_at ≤ ended_at ≤ received_at` and `observed_at ≤ ended_at`. Late facts may predate collection. Every observation in a batch uses the receiver’s timestamp for `ingested_at`.

## 处理异常 / Operational responses

| 结果 / Response | 下一步 / Next step |
| --- | --- |
| 201 `accepted` | 批次和回执已原子提交，可发送下一序号。The batch and receipt committed together. Advance one sequence. |
| 200 `replayed` | 同序号和规范化输入，保留原接收时间。Same sequence and canonical input. Keep the original receipt. |
| 409 `sequence_gap` | 从 `next_sequence` 起按序重送，直到包含曾跳过的最高序号。Resend from `next_sequence` through the highest skipped number. |
| 409 `sequence_conflict`, `batch_conflict`, `observation_conflict` | 核对已接收序号、批次 ID 和事件修订身份，禁止覆盖。Reconcile sequence, batch ID and event revision. No overwrite occurs. |
| 400, 413, 415 | 修正格式、时间、体积或媒体类型。Correct the export shape, times, size or media type. |
| 401, 403 | 由操作员核对来源、接收范围和当前授权。Check source, receiver scope and current grant with the operator. |
| 503 或响应丢失 / 503 or lost response | 修复本地状态或时钟后按原序号、原内容重试。After checking store and clock, retry unchanged. |

外层服务可以先拒绝请求并返回更笼统的原因码。处理器只返回固定原因码或最小回执，不回显原始请求。原始内容中的敏感字段应在生产者侧移除，允许字段和本地库也需要受控保管。

The host can reject a request earlier with a less specific code. The handler returns only fixed reason codes or a minimal receipt. Producers must remove sensitive values before submission and operators must protect the permitted fields and local database.

## 一致性与回退 / Consistency and rollback

[本地事务](../../go/internal/enterprise/livefeed/commit.go)一起提交规范化批次、回执、身份索引和进度。跳号只登记缺口，既不保存跳号正文也不推进来源序号。并发重投、重启、提交前授权失效和旧配置回退均有合成测试。撤销、轮换或续期需增加该来源授权代次。有效的新代次要求新凭据，显式撤销可保留原摘要。重新授权不会重置序号，同一登记范围内的历史会重新可见。

[只读快照](../../go/internal/enterprise/livefeed/snapshot.go)保留全部来源状态，仅返回有效来源最近的批次，按提交顺序排列。上限为调用方指定值与 256 批中的较小者，另限 16 MiB 批次正文和 100,000 条观测。零表示默认上限。截断时 `Complete=false`，不能据此作出完整授权或关联判断。即使未截断，也要分别检查 `Active`、`Gap`、新鲜度和证据覆盖。只读提取不清理历史，持续运行需要单独的保留和归档方案。

初始快照代数为 1。新提交、缺口高点变化和授权更新推进代数。跨生效和到期时刻也会改变可见代数。相同配置与已确认重投不产生新代数。发布判断前应再次检查 `Generation(ctx)` 及独立的消费者授权。读操作只在进程内记住已见时钟。重启后以最后持久提交时间为下限。

集成[实时证据服务](runtime-service.md)使用 `SnapshotScoped` 按所需范围提取。发布执行前核对时使用 `SourceStates` 重新核对同范围来源状态，不必复制证据批次；元数据视图始终标记 `Complete=false`。其他连接器推送导致全局代数推进时，本范围可继续核对。The composed runtime service uses scoped extraction and a metadata-only `SourceStates` recheck at preflight publication. A separate connector's update does not invalidate the required scope.

回退时先停推送，关闭宿主，保留原始导出、服务控制状态和接收库。核对最后有效回执与来源序号后再恢复，不要用旧库覆盖新提交。单机校验不能独立识别整套状态回滚、证明生产者声明真实，或提供多副本共识。这里只使用了合成数据。真实接入仍需独立授权、数据最小化和运行保障。

[One local transaction](../../go/internal/enterprise/livefeed/commit.go) commits the normalized batch, receipt, identity indexes and progress. A gap records only the highest skipped sequence. The skipped payload is neither buffered nor acknowledged. Increase the source grant generation for rotation, renewal or revocation. Active replacements require unused credentials. Revocation may retain the previous digest. Reauthorization restores visibility to the registered source history without resetting sequence numbers.

[Snapshots](../../go/internal/enterprise/livefeed/snapshot.go) include all source states and return only the newest active batches in commit order. The requested limit is capped at 256 batches, 16 MiB of batch bodies and 100,000 observations. Zero selects the default. Truncation sets `Complete=false`. Withhold complete decisions or correlations on truncated input. Always inspect `Active`, `Gap`, freshness and coverage separately. Reading a suffix never deletes evidence. A continuing deployment needs its own retention and archive process.

Generation starts at 1 and advances on acceptance, a new gap high point, grant changes and validity boundaries. An unchanged reload or a replay adds no generation. Before publishing a decision, recheck `Generation(ctx)` and consumer authority separately. Read-only clock observations live in memory. After restart the last durable update supplies the time floor.

To stop, pause producers, close the host and retain original exports, control state and intake database together. Reconcile the latest receipts and sequences before resuming. Never overwrite new commits with an older store. This local exercise cannot detect a coordinated rollback of all state, establish the truth of producer claims or provide replicated consensus. All tests used synthetic data. Field use remains subject to separate authorization, minimization and operating controls.
