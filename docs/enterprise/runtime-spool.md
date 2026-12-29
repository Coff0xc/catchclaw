# 持续 OTLP 文件接入 / Continuous OTLP file intake

CatchClaw 可常驻读取运营方授权的 OTLP JSON 文件，将已匹配独立任务登记的工具调用送入本机运行时接收端，并在接收确认后持久推进来源序号。生产者与接收端可分别重启。原始追踪由运营方保管。

CatchClaw can continuously read authorized OTLP JSON files, project tool calls matched to independent task registrations, and deliver them to a local runtime receiver. The producer advances its persistent source sequence after an acknowledgement. Producer and receiver can restart independently. The operator retains the original traces.

## 配置 / Setup

1. 按[运行时接收服务](runtime-service.md)配置本机实例。独立登记 `catchclaw.otel-tool-calls-export/v1` 来源、接收端授权代次和生产者凭据。将 `feed.policy` 的内容另存为 `policy.json`。
2. 建立下列专属工作区。策略、连接配置、任务登记和凭据由授权运营方控制，原始追踪仅写入 `exports`。向连接器授予输入读权限和 `state` 写权限。确认为同一授权范围后，从受保护的凭据文件复制生产者令牌至 `credentials/source.token`。不要在命令行、终端输出或工单中使用令牌。在 Unix 上凭据文件权限须为 `0600` 或 `0400`。Windows 上使用私有目录 ACL 限制访问。
3. 为每一个 OTLP `ExportTraceServiceRequest` JSON 文件，按照[独立任务登记规范](runtime-connectors.md)另行生成相同序号的清单。确认采集内容、业务映射、授权期限和授权范围。不支持从追踪自行生成这些可信字段。

1. Provision a local [runtime receiver](runtime-service.md). Independently register the `catchclaw.otel-tool-calls-export/v1` source, producer grant generation and credential. Save only its `feed.policy` as `policy.json`.
2. Create the dedicated workspace below. The authorized operator controls policy, delivery configuration, registrations and credentials. The exporter writes only to `exports`. Give the connector read access to inputs and write access to `state`. Once the scope is verified, copy the producer token from its protected credential file to `credentials/source.token`. Keep the token out of command arguments, output and tickets. On Unix its file mode must be `0600` or `0400`. On Windows restrict access with private directory ACLs.
3. For each native OTLP `ExportTraceServiceRequest` JSON file, independently create the matching sequence manifest following the [registration profile](runtime-connectors.md). Verify collection scope, task mapping and validity. Telemetry cannot provide its own trusted bindings.

```text
spool/
  delivery.json
  policy.json
  credentials/
    source.token
  registrations/
    00000000000000000001.json
  exports/
    00000000000000000001.json
  state/
```

`delivery.json` 的配置示例。`source_id`、`generation`、`endpoint` 必须与运营方登记的运行时接收端一致。Example delivery configuration. Match `source_id`, `generation` and `endpoint` to the runtime receiver registration.

```json
{
  "schema": "catchclaw.otlp-spool/v1",
  "endpoint": "http://127.0.0.1:8080",
  "source_id": "otel-tools",
  "generation": 1,
  "token_file": "credentials/source.token",
  "poll_millis": 1000
}
```

仅允许数字回环 HTTP 地址及明确端口，可使用 `http://[::1]:8080`。请求固定发往 `/v1/runtime/batches`。凭据文件仅接受 32–256 个可打印 ASCII 字符，可有一个末尾换行。不跟随重定向、不使用代理或 DNS、不访问追踪内 URL。轮询间隔可设置 100–60000 ms，启动后采用该间隔。

Use an explicit numeric-loopback HTTP origin such as `http://[::1]:8080`, with a port. The receiver path is `/v1/runtime/batches`. The token file accepts 32–256 printable ASCII characters and an optional trailing newline. Redirects, proxies, DNS and URLs embedded in telemetry are excluded. The interval range is 100–60000 ms, read at startup.

## 运行 / Operation

将工作目录设为授权工作区的父目录，然后执行已构建的连接器。Set the working directory to the authorized workspace's parent, then run the built connector.

```sh
catchclaw-runtime-connector --watch spool
```

一次只处理一个待确认序号，然后等待轮询间隔。使用 `Ctrl+C` 停止。重新使用同一工作区启动将恢复原进度。使用 `--once` 单步处理下一序号，接收成功、重复确认、等待登记或等待文件时退出码为 0，其他挂起原因退出码为 1。

The connector processes one pending sequence per poll. Stop with `Ctrl+C`; restart using the same workspace to resume. For one polling step add `--once`. Exit status is zero for acceptance, replay, waiting for registration or waiting for export, and one for a held sequence.

源端和登记方分别以同一 20 位十进制序号发布新文件，第一份为 `00000000000000000001.json`。建议在同一目录中先写入临时文件、关闭并确认写入成功，然后原子重命名至最终文件名。不要边写边发布。每份策略、登记和导出最多 1 MiB。连接器只尝试下一序号对应的两个文件，不读取其他文件、不越过缺失序号。允许较大的序号先到，但必须等缺失的序号抵达。无需重新启动。

The two independent publishers publish matching filenames using 20-digit decimal sequences starting at `00000000000000000001.json`. Write and close a temporary file in the same directory before atomically renaming to the final name. Each policy, manifest and export has a 1 MiB limit. The connector reads only the two filenames for its next sequence and waits for missing pairs, even when later sequences already exist. No restart is needed.

| Code | 含义 / Meaning |
| --- | --- |
| `waiting_registration`, `waiting_export` | 下一序号还未配齐 / The next pair is incomplete or not yet published |
| `accepted`, `replayed` | 本机接收端已确认对应序号 / The local receiver acknowledged that sequence |
| `registration_inactive`, `source_not_authorized` | 登记过期、撤销或范围不符，提交暂停 / Registration or scope does not authorize submission |
| `credentials_unavailable`, `receiver_denied` | 凭据文件不可用或接收端拒绝，提交暂停 / Missing or invalid credential, or receiver denial |
| `receiver_unavailable` | 接收端暂不可用，等待重投 / Receiver unavailable, awaiting retry |
| `receiver_gap`, `receiver_conflict` | 接收端序号或批次冲突，运营方需核对 / Compare the registered stream with receiver state |
| `pending_projection_changed` | 待确认批次投影发生变化，提交暂停 / Pending projection changed, delivery held |
| `spool_binding_changed` | 策略、接收端或来源变更，或代次回退 / Policy, endpoint or source changed, or generation regressed |
| `spool_cursor_unavailable` | 无法独占、安全打开或提交状态，需人工检查 / Cannot exclusively open or commit the state |

状态输出只含固定原因码、下一序号、是否处于待确认状态、确认序号和接收时间。连续运行仅在状态变化时输出。不会输出文件路径、凭据、追踪内容或任意服务端响应。

Status output contains a fixed reason code, next sequence, pending flag, acknowledged sequence and receipt time. The daemon prints state changes only. Filesystem paths, credentials, trace content and arbitrary server responses are excluded.

## 恢复与约束 / Recovery and limits

- 第一次投递前，`state/cursor.db` 的事务持久封存待确认投影的摘要。仅收到对应序号的 201 `accepted` 或 200 `replayed` 确认才推进。若接收方已提交但响应丢失，进程恢复后使用原序号和原投影重投，获得原接收时间。若待确认投影变化，保留原始登记及导出并恢复已获准投影。不得跳过序号或删除游标来绕过冲突。
- The `state/cursor.db` transaction persists the pending projection digest before delivery. Advance only on a matching 201 `accepted` or 200 `replayed` acknowledgement. If the receiver commits but loses the response, replay the original sequence and projection after restart to recover the original receipt time. If the pending projection changes, preserve the original manifest and export and restore the approved projection. Resolve conflicts with the receiver's recorded sequence and the operator's retained materials.
- 恢复游标时同时核对原始状态的校验和与已发布 v1 JSON 格式。未来版本字段、重复字段、非规范大小写字段及非整数代次会使连接器以 `spool_cursor_unavailable` 停止，原游标字节保持不变，且不输出新的确认进度或开始提交。保留该文件供所属版本或授权迁移工具检查，再与接收端持久序号和已保留登记、导出对账。
- Recovering a cursor checks both its stored byte checksum and the supported v1 JSON contract. Unsupported future fields, duplicate fields, differently cased aliases and non-integer revisions stop the connector with `spool_cursor_unavailable`, with the recovered cursor preserved and no additional delivery or progress claim. Preserve that copy for inspection by its owning version or an authorized migration, and reconcile the retained manifests and exports against the receiver's durable sequence.
- v1 恢复格式必须明确包含字符串 `pending_projection`。空字符串表示当前没有待确认投影，摘要表示原始封存状态。该字段缺失或为 null 时，以 `spool_cursor_unavailable` 结束，保留原文件且不提交新请求。既有兼容的 OTLP 游标已包含此字段，无需迁移。
- The v1 recovery format requires an explicit string `pending_projection`. An empty string records that nothing is pending; a digest records the sealed projection. An absent or null field stops recovery with `spool_cursor_unavailable`, preserving the file and initiating no new delivery. Compatible original OTLP cursors already include this field and require no migration.
- 运行时重新读取策略、交付配置、下一序号登记和凭据。代次只能递增，凭据可轮换。策略、接收端或来源变更需新建授权工作区，并对照接收端序号制定迁移。接收端保持独立实时授权检查。每个工作区只允许一个连接器持有游标。
- The worker rereads policy, delivery configuration, next manifest and credentials. Producer generation can increase and the token can rotate. A change of policy, endpoint or source requires a separately authorized workspace and reconciled sequence migration. The receiver independently evaluates its current grant. Only one connector owns the cursor at a time.
- 保留所有未确认材料。已确认源文件由运营方根据授权保留要求归档或删除。游标不保存原始追踪、投影正文或凭据。工作区及输入文件仍须通过宿主机权限、磁盘加密与留存管控保护。拒收符号链接、特殊文件和任意目录遍历。连接器接受普通 OTLP JSON 文件，OTLP gRPC、HTTP 入口、protobuf、Collector 滚动 JSON 行格式需要独立适配。
- Retain all unacknowledged materials. Archive or remove acknowledged inputs under operator retention policy. The cursor stores neither native traces, projected bodies nor credentials. Protect the workspace and inputs with host permissions, disk encryption and retention controls. Links, special files and arbitrary directory traversal are rejected. This profile accepts ordinary OTLP JSON request files; OTLP gRPC, HTTP ingestion, protobuf and rolling JSON-lines collector exports require separate adapters.
- 接收确认覆盖本次工具调用观察的落库。`sampling=unknown` 始终保留。独立的审批、业务结果及真实平台验证仍是完整行为关联所需证据。
- A receipt acknowledges the tool observations. `sampling=unknown` is preserved. Independent approval, business outcomes and real-platform validation remain necessary for full behavior correlation.

## 本机合成验收 / Local synthetic acceptance

```sh
go -C go test -mod=readonly -count=1 -v ./internal/enterprise/runtimeconnector -run TestSpool
go -C go test -mod=readonly ./cmd/catchclaw-runtime-connector
```

合成测试使用实际普通文件、持久游标数据库及数字回环 HTTP 接收端，验证乱序到达、缺少配对、重复确认、确认丢失、重启恢复、未批准修改、拒收、凭据轮换、游标损坏、并发游标所有者以及重定向限制。真实 OTLP 来源、跨平台导出完整性与独立清单的持续生成需在运营方授权环境复核。

Synthetic tests use actual files, a persistent cursor database and a numeric-loopback HTTP receiver. They exercise out-of-order arrival, missing pairs, repeat acknowledgement, lost receipt, restart, pending mutation, rejection, token rotation, cursor corruption, competing owners and redirect confinement. Real OTLP source behavior, cross-platform export completeness and continuous independent manifest production require field validation under operator authorization.

本机恢复复验覆盖 OTLP 与 Docker 资产目录各自实际已提交、确认丢失的待确认状态。原读取方接受了四个缺少明确待确认状态的合成恢复副本。修正后四个副本均拒绝；恢复原合法副本后，撤销登记仍阻止提交，重新使用原登记才恢复原确认时点。参见[负向复现](benchmarks/ap-spool-pending-envelope-before.txt)及[完整聚焦与实际 CLI 复验](benchmarks/ap-spool-pending-envelope-final.txt)。

The local recovery test covers actual committed batches with lost acknowledgement in the OTLP and Docker catalog profiles. The baseline reader accepted four synthetic recovery copies with unspecified pending state. The corrected reader rejects all four. Reopening the retained compatible copy still respects withdrawn registration, and restoring the original registration recovers the exact original receipt. See [the failing baseline](benchmarks/ap-spool-pending-envelope-before.txt), [the focused recovery and CLI checks](benchmarks/ap-spool-pending-envelope-final.txt) and [the complete related package checks](benchmarks/ap-spool-pending-envelope-packages.txt).
