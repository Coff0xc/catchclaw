# 持续资产目录契约 / Live asset inventory contract

本契约接收客户事先授权的本机资产目录快照与增量观测，保留独立来源、观察时点、实际接收时点、版本、责任和退役证据。可用于个人、自有实验室和企业资产目录。连接器运营方负责确认原始目录的真实范围及各条声明的依据。

The contract receives previously authorized local asset inventory snapshots and deltas. It preserves the registered source, observation time, receipt time, version, ownership and retirement evidence. It supports personal, self-owned lab and enterprise inventories. The operator establishes the source's actual scope and the basis for each claim.

## 接入 / Intake

- 使用 [runtime service](runtime-service.md) 的单序号接收入口 `POST /v1/runtime/batches`。在本机受控 `feed.policy` 中登记 `catchclaw.ai-asset-inventory-export/v1` 来源，声明租户、区域、环境、连接器及非空 `authority_ref`，另行提供当前来源授权及凭据。输入须与独立登记完全一致。
- Use the [runtime service](runtime-service.md) sequence intake at `POST /v1/runtime/batches`. Independently register `catchclaw.ai-asset-inventory-export/v1` in the controlled `feed.policy`, including tenant, region, environment, connector and a nonempty `authority_ref`. Provision a separate current producer grant and credential. The envelope must match the independent registration exactly.
- 输入只能为完整的一页 JSON，每批最多 1 MiB 和 1024 条记录。须使用 `mode=full|delta`、`page={"number":1,"total":1}`、采集起止时间；观测可早于采集开始，但不得晚于采集结束，采集结束不得晚于实际接收。空记录数组表示此批没有资产观察，不推断退役或覆盖全量。
- Send one complete JSON page, limited to 1 MiB and 1024 records. Supply `mode=full|delta`, `page={"number":1,"total":1}`, and the collection start/end. An observation may predate collection but cannot be after collection end. Collection must end by receipt. An empty records array supplies no observation; it does not imply retirement or full population coverage.

参考 [源登记示例](../../examples/enterprise/live-assets/policy.json)、[合成目录批次](../../examples/enterprise/live-assets/inventory.json)及 [JSON Schema](../../schemas/ai-asset-inventory-export-v1.schema.json)。JSON Schema 只校验结构，实际授权、时间顺序、重复键及数据大小由 Go 接收端检查。

See the [source policy example](../../examples/enterprise/live-assets/policy.json), [synthetic inventory batch](../../examples/enterprise/live-assets/inventory.json) and [JSON Schema](../../schemas/ai-asset-inventory-export-v1.schema.json). JSON Schema validates structure. The Go receiver enforces registration, time order, duplicate keys and byte limits.

```json
{
  "event_id": "inventory-event-1",
  "observed_at": "2026-12-27T00:01:00Z",
  "native_id": "orders-agent",
  "kind": "agent_deployment",
  "classification": "ai",
  "owner_ref": "orders-team",
  "version": "1.2.3+build.5",
  "lifecycle": "active"
}
```

`event_id`、RFC3339 `observed_at`、来源内稳定 `native_id`、`kind`、`classification` 和 `lifecycle` 均必需。除版本之外的标识使用 1–128 个 ASCII 字符 `A-Z a-z 0-9 _ . : -`。版本允许额外的 `+`。原生标识带路径、空格或其他字符时，运营方可在本地转换成稳定的不透明标识并保留映射。不得以显示名称或新随机值替代稳定原生标识。

The `event_id`, RFC3339 `observed_at`, source-local stable `native_id`, `kind`, `classification` and `lifecycle` are required. Opaque identifiers use 1–128 ASCII characters from `A-Z a-z 0-9 _ . : -`; versions additionally accept `+`. If a native identifier contains paths, spaces or other characters, maintain a stable opaque mapping locally. A display name or fresh random value is unsuitable for identity.

`owner_ref` 和 `version` 可不提供或使用空字符串。缺少责任方时 `owner_status` 为 `unknown`，存在责任引用时为 `reported`。`lifecycle` 必须明确指定 `active`、`retired` 或 `unknown`。退役后继续保留同一资产标识及历史记录，后续观察可能显示恢复使用。

`owner_ref` and `version` may be omitted or empty strings. Missing ownership yields `owner_status=unknown`, and an ownership reference yields `owner_status=reported`. `lifecycle` must explicitly state `active`, `retired` or `unknown`. Retirement preserves the asset identity and observation history; later observations may report reactivation.

## 分类 / Classification

输入 `classification` 是目录来源的声明，允许 `ai`、`non_ai`、`supporting`、`unknown`。输出同时保存 `reported_classification` 和依据所声明资产类型、受版本控制规则生成的 `classification` 及 `reason`。类型描述本身也来自获准目录，`trust=reported` 表明需独立证据才能确认真实 AI 用途或状态。

Input `classification` is the source's claim (`ai`, `non_ai`, `supporting`, `unknown`). The result retains `reported_classification` alongside `classification` and `reason` derived from the reported asset type by a versioned rule. The type is likewise source-reported; `trust=reported` indicates independent evidence is required to verify actual AI usage or state.

| Result | Kind | Reason |
| --- | --- | --- |
| `ai` | `agent`, `agent_deployment`, `agent_platform`, `model`, `model_endpoint` | `kind_ai_component` |
| `supporting` | `mcp_server`, `agent_tool`, `agent_plugin`, `agent_workflow`, `agent_gateway`, `agent_connector`, `agent_runtime`, `agent_policy_engine`, `agent_identity`, `agent_data_store`, `agent_registry` | `kind_ai_support` |
| `non_ai` | `non_ai_application` | `kind_non_ai_application` |
| `unknown` | `tool`, `plugin`, `workflow`, `gateway`, `api`, `data_store`, `vector_store`, `identity`, `policy_engine`, `connector`, `runtime`, `service`, `host`, `queue`, `registry`, `unknown` | `insufficient_kind_evidence` |

具体类型的明确分类与非 `unknown` 声明不一致时，结果为 `conflicting`、原因 `classification_conflict`。一般类型即便来源称为 `ai` 仍需补充具体用途证据，分类保留 `unknown`。遇到暂无枚举的新类型时，来源可声明 `kind=unknown` 并待后续受控扩展。可用 `assetgraph.ClassificationRuleVersion` 与 `ClassificationRuleDigest()` 获取实际规则版本和摘要。

If a specific kind's classification contradicts a non-`unknown` declaration, the result is `conflicting`, with `classification_conflict`. A generic kind stays `unknown` even if the source claims `ai`; its actual role needs additional evidence. New unenumerated kinds can be submitted as `kind=unknown` until the contract expands. Inspect `assetgraph.ClassificationRuleVersion` and `ClassificationRuleDigest()` for the implemented rule version and digest.

## 标识、历史及兼容 / Identity, history and compatibility

- `assetgraph.ProjectBatch(batch)` 对每条有效资产观察生成一个 `Asset`，按租户、区域、完整范围、注册来源、原生标识计算稳定 SHA-256 `asset_id`。版本、分类、责任、生命周期、接收时间和批次更改均不改变该 ID。同一 `asset_id` 可对应多条独立观察。
- `assetgraph.ProjectBatch(batch)` produces one `Asset` for each valid inventory observation. The stable SHA-256 `asset_id` binds tenant, region, scope, registered source and native ID. Changes to version, class, owner, lifecycle, receipt time or batch do not change it. Multiple independent observations may share an asset ID.
- 旧 `catchclaw.agent-directory-export/v1` 的 `deployment` 使用 `deployment_id` 作为原生标识，`release` 作为版本，保留原责任字段，`kind=agent_deployment`、`classification=ai`、`reason=legacy_agent_deployment`、`lifecycle=unknown`。缺时旧观测仍保持缺时。所有别名和展示用 `asset_ref` 不参与新资产身份，也不进入新投影。
- Legacy `deployment` records from `catchclaw.agent-directory-export/v1` use `deployment_id` as their native ID and `release` as version, retaining their prior owner fields. The projection yields `kind=agent_deployment`, `classification=ai`, `reason=legacy_agent_deployment` and `lifecycle=unknown`. Missing legacy observation time remains missing. Names and `asset_ref` aliases do not establish new identity and are excluded from the projection.
- 相同名字、原生标识或类型的不同来源、不同租户、不同区域、不同环境各自保持独立。源范围迁移须由运营方核实。单批完整性不代表组织全量资产，也不自动从一个目录的缺席推定另一个目录的退役。投影对其他证据格式返回空。
- Sources, tenants, regions and environments keep distinct identities even if names, native IDs or types match. Operators verify any scope migration. Batch completeness cannot establish organization-wide coverage or infer retirement from absence in another directory. Unrelated evidence formats yield an empty projection.

## 拒收与实测 / Rejection and verification

| Code | Meaning |
| --- | --- |
| `invalid_policy`, `source_denied`, `use_denied` | Registration, authority, purpose or permitted data class invalid |
| `tenant_mismatch`, `region_denied`, `source_mismatch`, `format_denied` | Envelope conflicts with independent registration |
| `invalid_export`, `invalid_record` | Malformed/ambiguous JSON, extra fields, non-opaque reference, invalid enum or missing metadata |
| `input_too_large`, `too_many_records`, `incomplete_export`, `invalid_time` | Runtime size, page or temporal contract exceeded |
| `observation_conflict` | Repeated event in the same revision contradicts earlier facts |
| `invalid_asset_batch`, `invalid_asset_observation` | Persisted normalized observation or lineage cannot be projected safely |

生产者不能在资产记录自设授权、声明接收时点或写入 URL、凭据、提示词、配置正文、别名和网络地址。连接器需要预先获准的本机目录导出；本契约没有主动扫描或探测方法。原始材料和受限标识须遵守运营方的权限、数据驻留及留存策略。

The producer cannot grant its own authority, set actual receipt time or include URLs, credentials, prompts, raw configuration, aliases or network addresses. The connector requires a previously authorized local directory export. This contract performs no active discovery or probing. Protect source materials and restricted references under the operator's access, residency and retention policies.

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/ingest ./internal/enterprise/assetgraph
go -C go vet ./internal/enterprise/ingest ./internal/enterprise/assetgraph
```

测试通过实际 `AuthorizeRuntime`、`NormalizeRuntime` 和 `ProjectBatch`，覆盖注册绑定、字段限制、分类冲突、缺证、范围分离、版本更新、明确退役、空批次及旧目录兼容。真实目录授权、导出完整性和用途证据仍需在实际部署方的许可范围评估。

Tests exercise `AuthorizeRuntime`, `NormalizeRuntime` and `ProjectBatch` directly, covering registration binding, field limits, conflict and missing evidence, scope isolation, version changes, explicit retirement, empty batches and legacy compatibility. Real directory authorization, export completeness and usage evidence are assessed within the deployer's approved scope.
