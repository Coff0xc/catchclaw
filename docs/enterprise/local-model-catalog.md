# 本机 Ollama 模型目录接入 / Local Ollama model catalog intake

本适配器接收已经独立授权的本机 Ollama 模型目录 JSON 文件，将模型条目、版本摘要、缺证和分类声明转换为现有运行时资产证据。可用于个人、自有实验室及企业的已授权模型目录流程。

This adapter reads an independently authorized local Ollama model-list JSON file and converts catalog entries, version digests, missing evidence and classification claims into the existing runtime asset evidence. It supports approved personal, self-owned lab and enterprise model inventory workflows.

## 原生格式 / Native format

支持 [Ollama List Models](https://docs.ollama.com/api/tags) 的 `/api/tags` 响应形状 `{"models":[...]}`，仅处理运营方已经获得并允许接入的本机普通文件。官方同一响应类型可来自本机或云目录，所以来源实际归属、本机持有模型权重及运行状态须由独立证据支持。程序不会主动调用模型服务或检索网络资源。

The supported format is the [Ollama List Models](https://docs.ollama.com/api/tags) `/api/tags` response shape `{"models":[...]}`, supplied as a previously authorized local file. The same documented response format can represent local or cloud catalogs. Independent evidence establishes actual source ownership, local model-weight residency and execution state. The program does not contact model services or retrieve network resources.

| Native field | Interpretation |
| --- | --- |
| `name`, `model` | Exact registered name; `model` may be absent, and when present must equal `name`. Names are matched case-sensitively. |
| `modified_at` | Required native RFC3339 modification time, at or before trusted collection end. No inferred receipt time. |
| `digest` | Bare lowercase SHA-256 hexadecimal or `sha256:` label, matched against the independent expected digest; empty/absent may remain unknown. |
| `size` | When present, nonnegative JSON integer; remains local and does not establish model availability or execution. |
| `details` | Native implementation metadata remains local. Family, quantization and tag values are not used to infer version or model identity. |

完整根元素必须只有 `models` 数组。最多 1 MiB、1024 条，拒绝重复键、重复模型身份、不完整数组、额外分页/错误信封。空数组仅表示该批没有模型观察，不能推断退役。

The complete root document contains only a `models` array. At most 1 MiB and 1024 records are accepted. Duplicate keys, duplicate identities, incomplete lists and additional pagination/error envelopes are rejected. An empty array supplies no model observation and cannot establish retirement.

## 独立登记与版本 / Independent registration and version evidence

采用[原生资产目录登记](local-asset-catalogs.md)及 [运行时资产契约](live-asset-contract.md)。配置独立受权来源 `catchclaw.ai-asset-inventory-export/v1`，指定 `format=ollama_model_list`、不透明 `target_ref`、`export_digest`（原件精确字节的 SHA-256）、采集及授权期限、来源修订和 `revoked`。本格式无 `namespace` 或 `list_resource_version`。

Use the [native catalog registration](local-asset-catalogs.md) and [runtime asset contract](live-asset-contract.md). Register an independently permitted `catchclaw.ai-asset-inventory-export/v1` source, `format=ollama_model_list`, an opaque `target_ref`, the exact native file's SHA-256 `export_digest`, collection and authorization windows, source revision and `revoked`. This profile has no namespace or list-resource version.

Ollama 模型列表没有独立的不可变目录槽位 UID。运营方须从自身模型管理记录为每个条目提供稳定 `uid`、精确原生 `name` 和 `proof_ref`，可登记 `owner_ref` 和来源分类声明。运营方已确认的名称变更及内容升级可继续使用同一稳定 UID。相同摘要的不同别名保持不同身份，除非独立运营方证明同一资产并妥善管理身份迁移，连接器不自动合并。

Ollama's model list does not expose an immutable catalog-slot UID. The operator supplies a stable opaque `uid`, exact native `name` and `proof_ref` from its own model management records, along with optional `owner_ref` and declaration of classification. An independently reconciled rename or content upgrade can retain that UID. Different tags with the same digest remain distinct source-local identities; the adapter makes no automatic alias merge.

模型列表契约确定 `kind=model`，可省略绑定中的 `kind` 或显式填 `model`。来源声明允许 `ai`、`non_ai`、`supporting`、`unknown`；若与模型类型不一致，由资产规则生成 `conflicting` 结果。保留 `trust=reported`。非模型类型绑定拒收；名称或标签不用于判断分类。

The model-list contract establishes `kind=model`; the binding may omit `kind` or specify `model`. Source classification can be `ai`, `non_ai`, `supporting` or `unknown`; a contradictory declaration yields `conflicting` under the asset rules. Trust remains `reported`. Other bound kinds are refused. Neither names nor tags form the classification decision.

- 原生 `digest` 和独立绑定 `expected_digest` 均为有效摘要且匹配时，输出规范 `sha256:<64位小写十六进制>` 到资产 `version`。该摘要是获准目录的版本声明，与独立登记交叉核对；没有重新哈希实际模型权重。
- 两者都缺失或为空时，版本仍为空，表示缺少版本证据。
- 一方缺失、非法摘要或不一致时，整个批次挂起，原因 `asset_catalog_version_mismatch`；不得以模型标签或自填 `version` 代替。模型登记中的 `version` 非空字段拒收。

- When the native digest and independent binding's `expected_digest` are both valid and equal, the asset `version` receives the canonical `sha256:<64 lowercase hexadecimal characters>`. This is a source-reported version claim cross-checked against the independent manifest; model weights are not rehashed.
- If both digests are missing or empty, the version remains empty, indicating missing version evidence.
- A missing, malformed or conflicting counterpart withholds the entire batch with `asset_catalog_version_mismatch`. A tag or manually filled `version` cannot substitute for the digest. Model bindings reject nonempty `version` fields.

## 执行 / Run

使用仓库中的完全合成 [策略](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-policy.json)、[登记](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-registration.json) 和 [原生导出](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama.json)。示例登记有效期至 2031-01-01 UTC。在仓库根目录执行以下命令。

Use the fully synthetic [policy](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-policy.json), [registration](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-registration.json) and [native export](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama.json). The registration expires on 2031-01-01 UTC. Run from the repository root.

```sh
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --asset-catalog --policy internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-policy.json --registration internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama-registration.json --input internal/enterprise/runtimeconnector/testdata/asset-catalog/ollama.json --output catalog-ollama.json
```

程序新建 `go/catalog-ollama.json`，并仅输出计数；新投影保留 3 个模型条目，其中 2 个具备匹配版本摘要、1 个版本未知、1 个声明冲突。原生模型名称、标签、家族、参数、量化、原件摘要及本机证明引用不进入投影。`native_id` 将登记目标、格式和运营方稳定 UID 哈希成不透明引用。生命周期 `active` 表示模型出现在该目录中。

The command creates a new `go/catalog-ollama.json` and prints counts only. The example preserves three model entries, two matching version digests, one unknown version and one classification conflict. Native names, tags, families, parameters, quantization details, native file digest and local proof references remain outside the projection. `native_id` hashes the registered target, format and operator-stable UID. Lifecycle `active` denotes presence in the reported catalog.

```json
{"assets":3,"unknown_kind":0}
```

为连续交付，请按[持续资产目录接入](runtime-asset-spool.md)配置独立工作区，选择 `schema=catchclaw.asset-catalog-spool/v1`、`catalog_format=ollama_model_list`、相同 `source_id` 与 `target_ref`，省略 `namespace`。每次发布新的合法原生导出与独立登记配对。序号确认及重启恢复由持久游标处理。只有数值回环本机接收端可用。

For continuous delivery, configure a dedicated [asset catalog spool](runtime-asset-spool.md) workspace with `schema=catchclaw.asset-catalog-spool/v1`, `catalog_format=ollama_model_list`, the matching `source_id` and `target_ref`, and no namespace. Publish each separately approved native export and registration pair. The durable cursor handles acknowledgement and restart. The receiver must be an explicitly registered numeric-loopback listener.

## 合成验收 / Synthetic verification

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
go -C go vet ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
```

测试覆盖真实官方 JSON 形状、独立槽位绑定、摘要匹配/缺失/冲突、别名隔离、准许更名升级、分类冲突、原生私密字段不泄漏、CLI 投影、实际本机运行时写入、丢失确认后重启及同序重投。真实模型实例授权、目录来源、实际模型权重验证、加载状态和全面覆盖仍需客户现场证据。

Tests cover the documented native JSON shape, independent slot binding, digest match/missing/conflict, alias isolation, authorized rename and version upgrade, classification conflict, metadata minimization, CLI projection, actual local runtime intake, restart and replay after an ambiguous acknowledgement. Real model-instance authorization, catalog provenance, weight verification, loading state and complete coverage require field evidence.
