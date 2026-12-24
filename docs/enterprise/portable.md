# 离线导入 AI 清单与调用候选

[Issue #106](https://github.com/Coff0xc/catchclaw/issues/106) · [合成导入文件](../../go/internal/enterprise/portable/sample.json) · [Go 接口](../../go/internal/enterprise/portable/portable.go) · [资产目录](asset-catalog.md)

企业经常已有组件清单和运行跟踪，却缺少把两者与具体部署相互核对的方法。可以先在本地将一份 CycloneDX 清单或一份 OTLP 跟踪导出转成可复查的候选项。两者可以独立使用，也可以同包演练。加载同期资产目录后，候选可关联已登记的部署。导入器只读合成文件，不连接生产系统，不更新目录，不生成放行、修复或关单结论。

## 在工作台核对

1. 在空工作区打开「清单与追踪」，加载样例，14 项均需补证。通过「加载 AI 资产」进入资产目录并加载同期样例，回到本页重新导入。此时有 10 项映射、4 项待补证。点开资产标识查看对应登记项。
2. 用「输入模板」获得带版本的合成封装。网页只接受这一封装及下述子集。更新目录时清空投影。旧页上传时若目录版本已改变，服务会拒绝本次提交。
3. 在独立工作台重启后复查。目录可随 `--state` 恢复，清单和追踪导出需要重新提供。日志只记录执行人和动作。排除的输入字段也不会参与界面显示的修订摘要。

In **Inventory & traces**, load the sample in an empty workspace. Load the matching sample under **AI assets**, return here and load the export again. Inspect 10 mapped records and 4 remaining gaps. The workspace stores no original trace document. Only the filtered projection survives in memory, and replacing the catalog clears it. The standalone command has no catalog, so all 14 records remain pending.

## 复现

在仓库根目录执行以下命令。

```sh
cd go
go run ./cmd/catchclaw-workbench --analyze portable --input internal/enterprise/portable/sample.json
go test -count=1 -v -run TestSampleCandidatesOnly ./internal/enterprise/portable
go test -count=1 -cover ./internal/enterprise/portable
go vet ./internal/enterprise/portable
```

[演练测试](../../go/internal/enterprise/portable/portable_test.go) 先用 `portable.Evaluate(portable.Sample())` 读取独立导出，再把 `catalog.Evaluate(catalog.Sample())` 返回的可信内存结果传给 `portable.EvaluateWithCatalog(raw, assets)`。调用者应检查每次返回的错误。若目录或撤权信息更新，清除旧关联，使用相应快照重新导入。

| 演练 | 清单 | 配置依赖 | 调用候选 | 已映射 | 待补证 | 未知版本 |
|---|---:|---:|---:|---:|---:|---:|
| 独立导出 | 6 | 5 | 3 | 0 | 14 | 1 |
| 关联相同时点的目录 | 6 | 5 | 3 | 10 | 4 | 1 |

`ref-agent-support` 的配置指向 `mcp-live`，另一份导出内的 `worker-42` 记录了一次指向 `runtime-green` 的工具调用。两组不同引用各自具有准确绑定，因而可以在同一对资产上查看配置和运行证据。没有绑定的 SDK、涉及该 SDK 的依赖及临时助手的调用均待核。另一个 MCP 部署虽已识别，但缺版本，仍需补证。未知版本包含在待核数内。

## 约束和输入字段

顶层为 `catchclaw.portable-input/v1`，要求 `mode=synthetic`、`tenant_id`、`region`、`environment`、`at`、`known_at` 和非空的 `exports`。报告为 `catchclaw.portable/v1`。每个导出提供短引用 `id`、版本化 `profile`、接收时间 `known_at`、JSON 对象 `data`。顶层 `at` 截止观察时间，`known_at` 截止可用知识。观察发生且结束后才可接收，超出任一时点的输入整包拒收。

以下四个本地扩展字段必须出现在 BOM 的 `metadata.properties` 和每个 OTLP 资源的 `resource.attributes` 中。前者采用 `name` 与 `value`，后者采用 `key` 与 `value.stringValue`。这些扩展由 CatchClaw 演练定义，导出工具通常需要先做字段映射。

| 字段 | 含义 |
|---|---|
| `catchclaw.tenant_id` | 与封套一致的租户 |
| `catchclaw.region` | 与封套一致的区域 |
| `catchclaw.environment` | 与封套一致的环境 |
| `catchclaw.data_class` | 必须为 `synthetic` |

### CycloneDX

`cyclonedx-1.6/v1` 依据 [CycloneDX 1.6 JSON 文档](https://cyclonedx.org/docs/1.6/json/) 和 [1.6 固定版 JSON Schema](https://github.com/CycloneDX/specification/blob/1.6/schema/bom-1.6.schema.json)。本地配置比通用格式更窄。

- `bomFormat=CycloneDX`、`specVersion=1.6`、`serialNumber` 采用小写 `urn:uuid:…`、`version` 为正整数，`metadata.timestamp` 用 RFC 3339。文档修订号和组件版本分别处理。
- 只读取扁平的 `components`。要求唯一的本地 `bom-ref`、非空名称和受支持的 `type`。类型支持 `application`、`framework`、`library`、`container`、`platform`、`machine-learning-model` 与 `data`。名称、描述和自由文本属性不随结果返回。
- `bom-ref` 作为来源本地引用。要关联目录，在组件的 `properties` 同时提供 `catchclaw.source_id` 和 `catchclaw.binding_id`。两项均缺时保留待核候选，缺其中一项会被拒绝。
- 组件 `version` 只回传一至五段十进制编号，每段 1–8 位，可有 `v` 或 `r` 前缀。缺失及其他标签记为未知，避免携带任意文本。这里没有执行版本排序、漏洞判定或部署生效校验。
- `dependencies` 可省略。提供时，每个来源 `ref` 最多出现一次，`dependsOn` 是已声明引用的去重数组。拒绝自引用、悬空引用及跨文档引用。只输出直接依赖，未列出的边保持未知。没有递归推断调用或数据传输。

### OpenTelemetry

`otlp-trace-json/v1` 使用 [OTLP JSON 编码约定](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding) 和 [OpenTelemetry Trace v1.7.0 消息定义](https://github.com/open-telemetry/opentelemetry-proto/blob/v1.7.0/opentelemetry/proto/trace/v1/trace.proto)。操作名固定参考 [GenAI 语义约定 v1.37.0](https://github.com/open-telemetry/semantic-conventions/blob/v1.37.0/docs/registry/attributes/gen-ai.md)，便于以后独立升级。这里只支持文件导入的一部分字段。

- 结构为 `resourceSpans[].resource.attributes` 和 `resourceSpans[].scopeSpans[].spans[]`。采用 lowerCamelCase。每个资源需要发起方 `catchclaw.actor.ref`，每个跨度需要 `catchclaw.target.ref`。各自可配套 `.source_id` 和 `.binding_id`。例如发起方使用 `catchclaw.actor.source_id` 和 `catchclaw.actor.binding_id`。
- `gen_ai.operation.name` 支持 `chat`、`embeddings`、`execute_tool` 和 `invoke_agent`。接受数值类型的客户端跨度 `kind=3`。工具和 Agent 操作还可采用内部跨度 `kind=1`。成功、失败及未设置状态都只表示观察到调用尝试。
- `traceId` 和 `spanId` 分别要求非全零的 32 和 16 位十六进制，大小写等价。`name` 必须非空。`startTimeUnixNano` 与 `endTimeUnixNano` 采用正十进制字符串，限定为有符号 64 位可表示的纳秒范围，结束不能早于开始。
- 仅解析被允许的选择字段。提示词、消息、工具参数及响应、授权头、名称、状态文本、事件、链接、原始跟踪 ID 和自由文本元数据均不输出。导入不是通用 OTLP 接收端，未覆盖二进制 Protobuf、日志、指标或实时接收。

## 证据、去重和隐私

每个候选的 `evidence` 可通过导出 ID 和 JSON Pointer 定位合成材料。例如 `ai-inventory-v1#/components/1` 指向第二个组件。目录绑定会附加 `catalog:` 开头的依据。候选级别限定为 `inventory`、`potential`、`called`。即便同一目标同时出现三种证据，也不能单凭这些证据推定授权有效、数据已外发或业务动作已成功。

- 候选 ID 包含租户、区域、环境、证据级别和来源身份。BOM 使用序列号、修订及组件引用。跨度使用规范化的跟踪与跨度 ID。重复送达保留最早知悉时间，合并出处，按折叠的候选条数累计 `duplicates`。不同 BOM 修订并列展示，不推断当前生效版本。
- 同一导出 ID 或同一 BOM 修订对应不同内容、同一跨度身份对应不同投影事实、重复 JSON 键及同一对象的重复属性一律拒收。出错不返回局部结果，也不在错误中回显字段内容。
- 只有调用方以同一范围、同一有效时点与知悉时点的目录结果关联，且绑定来源为 `reported` 的 `posture`、标识三元组精确吻合、绑定覆盖事件起止和复核时点，才填充对应 `asset_id`。缺版本优先显示 `unknown_version`。缺目录或缺任一端绑定时分别为 `catalog_required`、`binding_unavailable`。已映射状态 `mapped` 只表示身份核对成功。
- 单份 UTF-8 JSON 上限 8 MiB，最多 64 份导出、每份 BOM 4,096 个组件、每个属性集合 128 项、去重前总计 16,384 条记录。短引用使用 1–128 个 ASCII 字母、数字或 `-_.:`。时间按 Go 规范化 RFC 3339 编码。未知结构字段及大小写别名会被拒绝。
- 引用及允许的字段可在报告中出现。短标识不保证天然无敏感信息。请仅使用专门生成的合成引用，切勿把秘密塞入引用、版本号或范围字段。调用者应丢弃原始上传体，避免记录请求内容，并在更新目录时重新建立关联。

### English quick reference

Use the two offline profiles separately or together. A matching catalog snapshot is optional and must have the same tenant, region, environment and cutoffs. Candidates represent declared components, direct dependencies and observed call attempts. A successful identity match does not establish authorization, transfer or business success. The importer returns allowlisted references and citations only. Keep identifiers synthetic and discard uploaded payloads. Run the commands above for the reproducible exercise.
