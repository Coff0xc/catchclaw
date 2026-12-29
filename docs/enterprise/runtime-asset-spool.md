# 持续资产目录接入 / Continuous asset catalog delivery

CatchClaw 可常驻处理已经独立批准的本机 Kubernetes DeploymentList、Docker container inspect、[Ollama 模型目录](local-model-catalog.md) 与 [MCP 配置目录](local-mcp-catalog.md) 导出。它复用运行时接收端的来源授权、序号、持久确认及恢复机制。原始目录及独立任务登记由获准运营方定期发布，程序不会从平台主动获取材料。

CatchClaw can continuously deliver independently approved local Kubernetes DeploymentList, Docker container-inspect, [Ollama model catalog](local-model-catalog.md) and [MCP configuration inventory](local-mcp-catalog.md) exports. It reuses the runtime receiver's source authorization, sequence, durable acknowledgement and recovery. The authorized operator publishes native catalogs and separate manifests. The worker does not query platforms for material.

## 工作区 / Workspace

先完成[原生资产目录登记](local-asset-catalogs.md)及[本机运行时接收服务](runtime-service.md)配置，为同一来源准备当前授权、来源代次和独立凭据文件。以下为合成 Kubernetes 示例。Docker 使用 `catalog_format=docker_container_inspect`，Ollama 使用 `catalog_format=ollama_model_list`，MCP 配置使用 `catalog_format=vscode_mcp_config` 或 `copilot_mcp_config`，均省略 `namespace`。

First complete the [native catalog registration](local-asset-catalogs.md) and [local runtime receiver](runtime-service.md) setup. Provision the same source's current grant, generation and credential file. The example uses a synthetic Kubernetes source. Docker sets `catalog_format=docker_container_inspect`, Ollama uses `catalog_format=ollama_model_list`, and MCP configuration uses `catalog_format=vscode_mcp_config` or `copilot_mcp_config`. All omit `namespace`.

```text
asset-spool/
  policy.json
  delivery.json
  credentials/
    source.token
  registrations/
    00000000000000000001.json
  exports/
    00000000000000000001.json
  state/
```

`policy.json` 保存获准的接收端 `feed.policy`；`delivery.json` 单独固定接入方式、目标和来源。`target_ref` 是获准集群或 Docker 引擎的不透明登记标识，绝非网络地址。`policy.json` stores the receiver's authorized `feed.policy`. A separate `delivery.json` pins the delivery format, target and source. `target_ref` is an opaque registered cluster/engine identifier.

```json
{
  "schema": "catchclaw.asset-catalog-spool/v1",
  "endpoint": "http://127.0.0.1:8080",
  "source_id": "k8s-inventory",
  "generation": 1,
  "token_file": "credentials/source.token",
  "poll_millis": 1000,
  "catalog_format": "kubernetes_deployment_list",
  "target_ref": "cluster-demo",
  "namespace": "demo-ai"
}
```

每个配对的清单必须与上述 `source_id`、格式、目标、命名空间及独立策略完全一致，并针对本次导出的原件摘要、列表版本、UID、名称、证据和有效期完成核对。`scope` 仍由运营方策略决定；原件不能指定接入端、授权、范围或新目标。

Every sequence manifest must match the pinned source, format, target, namespace and independent policy, and verify that native export's digest, list revision, workload IDs, names, evidence and validity. The operator's policy governs scope. Native exports cannot specify a receiver, permission, scope or new target.

仅使用明确数字回环 HTTP 地址、明确端口和预先登记的本机接收端，例如 `http://[::1]:8080`。连接器不使用代理、DNS 或重定向。凭据文件内是 32–256 个可打印 ASCII 字符及可选末尾换行。在 Unix 上只允许所有者访问，在 Windows 上使用私有 ACL。不得向终端、日志或工单输出凭据。

Use an explicitly registered local receiver at a numeric-loopback HTTP origin and port such as `http://[::1]:8080`. The worker uses no proxy, DNS or redirect. A credential file holds 32–256 printable ASCII characters with an optional trailing newline. On Unix allow only owner access; on Windows use private ACLs. Keep credentials out of terminal output, logs and tickets.

## 持续发布 / Continuous publication

1. 在同一授权目录内独立发布 20 位十进制文件名配对，序号从 `00000000000000000001.json` 开始。`registrations` 是独立运营清单，`exports` 是完整原生目录导出。推荐在同一个目录内先写入临时文件、关闭并确认成功，再原子重命名至最终文件名。
2. 在工作区父目录运行连接器。每次轮询仅尝试下一序号，等待缺少清单或导出文件，较高序号可以先到但不能跳过缺失序号。每份文件最大 1 MiB，单页最多 1024 个工作负载。轮询间隔为 100–60000 ms，启动时固定。
3. 停止使用 `Ctrl+C`。再次启动同一工作区时恢复原游标。不需重新启动才能读新文件。`--once` 执行单轮；接收成功、重投成功或仍等文件的退出码为 0，其余挂起退出码为 1。

1. Publish independent pairs with 20-digit decimal filenames starting with `00000000000000000001.json`. `registrations` contains independent operator manifests and `exports` contains complete native catalog documents. Write and close a temporary file in the same directory and then atomically rename it to the final filename.
2. Start from the workspace parent directory. Each poll addresses only the exact next sequence. Later sequences may arrive first, but missing pairs hold the cursor. Limit each document to 1 MiB and each page to 1024 workloads. Poll interval is 100–60000 ms and remains fixed for the running process.
3. Stop with `Ctrl+C`; restart the same workspace to resume the original cursor. New files require no restart. `--once` runs one step and returns zero on acceptance, replay or waiting for files, and one on a held sequence.

```sh
catchclaw-runtime-connector --watch asset-spool
catchclaw-runtime-connector --watch asset-spool --once
```

## 恢复与运行状态 / Recovery and health

程序在第一次请求前，将对应最小化投影摘要事务写入 `state/cursor.db`。仅收到 201 `accepted` 或 200 `replayed` 且序号完全一致的确认才推进。连接中断、接收端停机、接收确认丢失、重启或权限拒收都不会跳过待确认批次。接收端独立检查当前凭据和授权代次。资产清单、策略及接入配置在每轮重新核验，提交前复查登记和授权期限。

Before first delivery the worker transactionally seals the minimized projection digest in `state/cursor.db`. It advances only on a matching 201 `accepted` or 200 `replayed` receipt. Connection loss, receiver outage, ambiguous acknowledgement, restart and authorization denial leave the sequence pending. The receiver independently checks the current credential and grant generation. Every poll revalidates the asset manifest, policy and delivery configuration and rechecks authorization immediately before posting.

状态输出示例 / Example status output:

```json
{
  "code": "waiting_registration",
  "next_sequence": 2,
  "pending": false,
  "catalog_health": {
    "catalog_format": "kubernetes_deployment_list",
    "confirmed_batches": 1,
    "last_confirmed_at": "2026-12-27T09:00:00Z"
  }
}
```

`confirmed_batches` 是本工作区持久确认的批次数，`last_confirmed_at` 是最近接收确认时点，均可重启恢复。`pending=true` 表示本地已封存待确认投影，即使接收端可能已落库也不能对此次操作宣布确认。`waiting_registration` 或 `waiting_export` 仅说明下一对文件未齐；连接器不枚举其他序号，无法据此推断真实队列长度或企业资产总量。

`confirmed_batches` counts this workspace's durably acknowledged batches, and `last_confirmed_at` records its latest confirmed receipt time. Both survive restart. `pending=true` means the projection is locally sealed and awaiting a receipt, even when the receiver may already have committed it. Waiting states describe the exact next pair. Since the worker does not enumerate later files, they do not estimate queue length or the enterprise-wide asset population.

| Code | Meaning |
| --- | --- |
| `accepted`, `replayed` | Durable acknowledgement; next sequence advances |
| `waiting_registration`, `waiting_export` | Next independent pair not yet published |
| `asset_catalog_scope_mismatch`, `asset_catalog_digest_mismatch`, `asset_catalog_binding_mismatch` | Manifest, pinned target, native input or workload identity differs |
| `asset_catalog_registration_changed`, `registration_inactive` | The manifest/config changed before send, or its validity ended or was withdrawn |
| `credentials_unavailable`, `receiver_denied` | Credential unavailable or current receiver grant denied |
| `receiver_unavailable`, `receiver_receipt_invalid` | Outage, connection loss, or unusable receipt; hold/retry |
| `pending_projection_changed` | Proposed minimized data differs from the sealed pending projection |
| `spool_binding_changed`, `receiver_gap`, `receiver_conflict` | Operator stream identity/generation changed, or receiver sequence conflict |

不修改待确认投影后重新投递，须保持原始获准材料、原序号及独立登记。若接收端已接收而确认丢失，同序重投会返回原接收时点。若源登记、策略、接入目标、格式或命名空间需变更，与接收端已确认序号及独立材料核对后单独制定授权迁移。凭据可轮换，代次须递增。不要删除游标或跳号来处理冲突。一个工作区限制为一个游标所有者。

Retain the original approved materials, sequence and manifest when retrying a sealed projection. If the receiver committed but its acknowledgement was lost, replay recovers the original receipt time. A change in policy, source registration, endpoint, target, format or namespace requires separately authorized migration reconciled with the receiver's recorded sequence and retained materials. Credentials may rotate and generation must increase. Resolve conflicts without deleting the cursor or skipping a sequence. One worker owns the cursor at a time.

已有 `catchclaw.otlp-spool/v1` 工作区使用原配置、游标绑定和状态输出继续运行。资产目录使用独立 `catchclaw.asset-catalog-spool/v1` 和显式来源/目标范围。游标不保存原件、原生标识、来源凭据或投影正文。已确认输入归档和删除由运营方按数据留存政策执行。

Existing `catchclaw.otlp-spool/v1` workspaces retain their prior configuration, cursor identity and status output. Asset workspaces use the explicit `catchclaw.asset-catalog-spool/v1` profile and source/target scope. The cursor does not store originals, native identities, credentials or projected bodies. Operators archive and remove acknowledged inputs under their retention policy.

资产目录接入与 OTLP 接入共用持久游标的严格 v1 格式校验。备份恢复后，即使原始状态校验和匹配，无法识别、重复或不符合 v1 约定的字段也会使 `--watch` 在提交前以 `spool_cursor_unavailable` 停止。恢复兼容且经接收端序号对账的留存副本后，可继续原序号和最后确认时点。保留不兼容副本，以便后续版本或单独获准的数据迁移检查。

Asset catalog intake and OTLP intake share the strict durable v1 cursor reader. After restoring a copy, an unrecognized or ambiguous cursor field stops `--watch` with `spool_cursor_unavailable` before delivery, even if the stored checksum matches. A retained compatible copy, reconciled against the receiver's sequence, resumes the original progress and last-confirmed time. Preserve the incompatible file for its owning version or authorized migration.

同一 v1 恢复格式要求显式字符串 `pending_projection`，缺失或 null 的状态不能代替明确记录的空字符串或封存摘要。真实本机接收端确认丢失后的恢复用例和命令入口均验证拒绝这种不完整状态，原文件保持不变。参见[持续文件接入的本机恢复复验](runtime-spool.md)。

The shared v1 recovery format requires an explicit string `pending_projection`. An absent or null state cannot stand for an explicit empty string or sealed digest. The local lost-acknowledgement restoration and command checks verify refusal while preserving the original file. See the [local spool recovery checks](runtime-spool.md).

## 合成验收 / Synthetic verification

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
go -C go vet ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
```

The focused local recovery test closes a real acknowledged OTLP or Docker catalog cursor, exercises unsupported envelopes with matching checksums, and restores the retained compatible copy. The initial reader accepted all six unknown, duplicate and case-aliased cases across the two profiles. The corrected reader rejects those cases and continues to reject fractional generations. Restoring the compatible original delivers the next sequence exactly once. The actual connector CLI also refuses an unsupported closed cursor and resumes the compatible original. Reproduce with `go -C go test -mod=readonly -count=1 -v -run '^TestSpoolRecoveryRejectsUnrecognizedCursorEnvelope$|^TestLegacyOTLPSpoolCursorCompatibility$' ./internal/enterprise/runtimeconnector` and `go -C go test -mod=readonly -count=1 -v -run '^TestAssetCatalogWatch$' ./cmd/catchclaw-runtime-connector`. See [the initial failing checks](benchmarks/ap-spool-recovery-before.txt), [focused recovery and legacy checks](benchmarks/ap-spool-recovery-focused.txt), [actual command tests](benchmarks/ap-spool-recovery-command.txt), and [complete related package results](benchmarks/ap-spool-recovery-packages.txt).

实测使用实际普通文件、Bolt 游标及本机回环 HTTP 接收端，覆盖 Kubernetes 和 Docker 各三批乱序到达、缺配对、重启恢复、接收端不可用、接收后丢失连接、拒收、待确认内容改变、提交前撤权、凭据轮换、代次回退、目标隔离及旧 OTLP 待确认游标兼容。CLI 测试验证 `--once` 的实际接收、连续轮询取消及重启后的持久确认统计。真实平台的原始目录发布及其资产覆盖、客户授权和数据驻留要求需在获准现场继续验证。

Tests use actual files, a Bolt cursor, and a loopback HTTP receiver. They cover three out-of-order batches per native format, missing pairs, restart, outage, a lost connection after actual receipt commit, denial, changed pending projection, withdrawal before delivery, token rotation, generation rollback, target isolation and legacy OTLP pending-cursor compatibility. CLI tests verify `--once` against real intake, continuous polling cancellation and durable confirmation statistics after restart. Native collection, asset population coverage, customer authorization and residency require validation in the approved field environment.
