# 从 OTLP 追踪核对工具调用 / Reviewing tool calls from OTLP traces

[演练 / Try it](#demo) · [中文](#中文) · [English](#english) · [验收 / Checks](#checks) · [规范 / Specifications](#specifications)

## Demo

转换后如需常驻接入，请使用[持续 OTLP 文件接入](runtime-spool.md)。For ongoing ingestion after projection, use [continuous OTLP file intake](runtime-spool.md).

在仓库根目录执行。先查看[本机来源策略](../../go/internal/enterprise/runtimeconnector/testdata/policy.json)、[独立任务登记](../../go/internal/enterprise/runtimeconnector/testdata/registration.json)和[合成 OTLP 追踪](../../go/internal/enterprise/runtimeconnector/testdata/traces.otlp.json)。示例有效期截止 2031-01-01 00:00 UTC。

Run from the repository root. Inspect the [source policy](../../go/internal/enterprise/runtimeconnector/testdata/policy.json), [operator manifest](../../go/internal/enterprise/runtimeconnector/testdata/registration.json) and [synthetic OTLP file](../../go/internal/enterprise/runtimeconnector/testdata/traces.otlp.json). The example expires at 00:00 UTC on 2031-01-01.

```sh
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --policy internal/enterprise/runtimeconnector/testdata/policy.json --registration internal/enterprise/runtimeconnector/testdata/registration.json --input internal/enterprise/runtimeconnector/testdata/traces.otlp.json --output demo-tool-calls.json
```

程序只在 `go/demo-tool-calls.json` 新建结果。重复运行时换一个新文件名。The command creates `go/demo-tool-calls.json`. Choose a fresh output name for each run.

```json
{"calls":2,"duplicates":1,"skipped":1,"sampling":"unknown"}
```

| 观测 / Observation | 业务时间 / UTC on 2025-01-05 | 本地关联 / Local binding |
| --- | --- | --- |
| `00f067aa0ba902b7` | 12:01:00.000000037 | `ticket-17` · `read` · `cor-1` |
| `76e00608ea498ccc` | 12:02:00.000000037 | `ticket-17` · `refund` · `cor-2` |

`batch_id` = `sha256:0babe5cc11bb844f02ba325ecd5d10b2e408041a094a459caa3fa382e89b2745`

## 中文

这份追踪能支持两次工具调用观察。另一份相同的 span 已去重，一条模型对话已跳过。两次调用的工具是否成功、是否获得审批、是否真的退款，均需其他证据。一个逻辑调用还可能包含底层重试。

### 独立登记

1. 在独立受控目录保存接收端的 `ingest.Policy`。对照现有接收服务时只使用 `feed.policy` 部分。用途须为 `runtime_evidence`，来源须登记为 `catchclaw.otel-tool-calls-export/v1`。不要提供令牌或整份服务配置。
2. 运营方从可信任务记录建立一份 `catchclaw.otlp-tool-registration/v1` 清单。明确租户、区域、数据类别、来源 ID、环境、连接器、报告方、修订、服务名、插桩范围名、提取窗口、授权有效期和 `revoked` 布尔值。调用报告方不能同时充当所给策略中的审批方或业务结果方。不同的主体引用本身不能证明组织独立性。
3. 为本次文件中每个预期工具 span 登记精确的追踪号、span 号、工具名、任务、部署、执行主体、业务对象、操作和 `proof_ref`。若有可靠的业务关联号，可登记 `correlation_id`。从独立记录核实这些字段，不能从提示词、工具实参或模型给出的调用号推断。清单更正时保留旧证明并更换 `source_revision`。
4. 运行演练中的命令，替换四个本机相对路径。工作目录及其子目录须在授权区域内、由本机运营方控制。输入为普通文件，每份上限 1 MiB。拒绝 URL、绝对路径、父目录和间接链接。输出须是尚不存在的文件，已有文件不会被覆盖。

### 解读结果

- 这个接入配置要求 `service.namespace` 与租户 ID 精确相等，`service.name`、`deployment.environment.name`、`cloud.region` 和工具所在的 `scope.name` 也要与登记一致。将租户作为服务命名空间是本例的本机约定。若部署复用命名空间或无法建立可信对应关系，请先补独立证据。
- 只处理单个未压缩的 OTLP JSON `ExportTraceServiceRequest`。选中内部工具 span，要求 `kind=1`、`gen_ai.operation.name=execute_tool` 及精确的 `gen_ai.tool.name`。追踪号与 span 号分别为非全零的 32 位和 16 位十六进制，统一输出为小写。起止时间使用正整数十进制纳秒，支持字符串和 JSON 整数，须落在清单窗口内。观测时间取开始时点。接收方在实际接收时另记获知时间。
- 重复属性、相同标识的矛盾起止时间、错租户、错工具、未登记的执行、缺少预期 span、已撤销或过期都会中止整个投影。先按错误码核对清单与来源，保留原始材料。不会创建部分成功的导出。
- 只向接收端传递获准的标识、调用观察及时间。提示词、请求头、工具参数、结果、模型调用号、自由文本、状态消息和事件均不会进入导出、批次摘要或错误信息。原件仍由运营方保管。追踪号和任务引用本身也应按受限数据处理。
- `sampling=unknown` 始终保留。单页完整只表示本次清单内的所有预期调用已匹配。用于[跨平台关联](cross-platform-behavior.md)时，覆盖仍会因 `source_sampled` 挂起。对接独立业务回执需要对应的 `BusinessSchema` 来源。接收端仍须独立校验当前授权、代次和来源序号。

本命令每次读取本机策略及清单，不发送请求、不开放端口、不签发批准、不运行工具。输出可由另行获准的生产者提交给已有接收端。转换程序不维护撤权历史，运营方须保护并及时更新当前登记。仅使用合成样例检验了本机流程。真实平台接入仍需核实导出完整性、独立映射、身份、合法授权及驻留边界。

## English

The sample supports two tool invocation observations. One duplicate span is collapsed and one model conversation is skipped. Tool success, approval and actual settlement each require separate evidence. A logical tool span may include lower-level retries.

### Independent registration

1. Keep the receiver's `ingest.Policy` in an operator-controlled directory. When using the runtime service, supply only `feed.policy`. The purpose is `runtime_evidence` and the source schema is `catchclaw.otel-tool-calls-export/v1`. Keep tokens and the full service configuration out of the connector.
2. Create an independent `catchclaw.otlp-tool-registration/v1` manifest from trusted records. Pin the tenant, region, data class, source ID, environment, connector, authority, source revision, service and instrumentation scope names, export window, authorization interval and explicit `revoked` boolean. The call producer cannot also serve as an approval or outcome authority in this policy. Operators must verify real organizational independence separately.
3. For every expected tool span in this file, register its exact trace and span IDs, tool name, task, deployment, actor, resource, object, operation and `proof_ref`. Supply `correlation_id` only when independently known. Never derive these bindings from prompts, tool arguments or a model's call ID. Retain prior proof and change `source_revision` on correction.
4. Use the command above with four local relative paths. Keep the working directory and its children under operator control within the authorized region. Each input must be a regular file of at most 1 MiB. URLs, absolute paths, parent traversal and symbolic links are rejected. Choose a new output file. Existing files remain unchanged.

### Reading the result

- This profile requires `service.namespace` to equal the tenant ID. It also checks `service.name`, `deployment.environment.name`, `cloud.region` and the tool's `scope.name` against the registration. Using the tenant as the namespace is a local convention. Shared namespaces require independent tenant evidence before using this profile.
- Supply one uncompressed OTLP JSON `ExportTraceServiceRequest`. Selected internal spans require `kind=1`, `gen_ai.operation.name=execute_tool` and the registered `gen_ai.tool.name`. Trace and span IDs use 32 and 16 hexadecimal digits respectively, must be nonzero and are lowercased on output. Start and end are positive decimal nanoseconds, accepted as strings or JSON integers, inside the declared window. The span start is the observation time. The receiver records knowledge time at intake.
- Duplicate attributes, contradictory timestamps for one span, mismatched tenant or tool, unregistered tool executions, missing expected spans, withdrawal or expiry reject the entire projection. Resolve the reason code against the source and registration while preserving the original materials. Partial projections are withheld.
- The projection includes approved references, invocation observations and clocks. Prompts, headers, arguments, tool results, model call IDs, free text, status messages and events are excluded from output, batch identity and error messages. The operator retains the original file. Treat trace IDs and task references as restricted data too.
- The connector always emits `sampling=unknown`. A complete page accounts for the expected calls in this manifest only. [Cross-platform correlation](cross-platform-behavior.md) therefore remains pending with `source_sampled`. Independent business receipts require a matching `BusinessSchema` source. The receiver separately checks current grants, generation and sequence.

The command reads local operator snapshots on each invocation. It sends no requests, starts no listener, issues no approval and executes no tools. A separately authorized producer may submit the output to the existing intake. Keep the registration current and protected because the converter has no revocation history. This exercise uses only local synthetic files. Live deployment still requires field verification of export completeness, independent mappings, identity, authorization and residency.

## Checks

```sh
go -C go test -mod=readonly -count=3 -shuffle=on -cover ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
go -C go vet ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
```

[投影与最小披露 / Projection and minimization](../../go/internal/enterprise/runtimeconnector/convert_test.go) · [边界 / Boundaries](../../go/internal/enterprise/runtimeconnector/boundaries_test.go) · [本机文件 / Local files](../../go/cmd/catchclaw-runtime-connector/main_test.go) · [进程内 HTTP 接收 / In-process HTTP intake](../../go/cmd/catchclaw-runtime-connector/intake_test.go)

| 合成核对 / Synthetic check | 结果 / Result |
| --- | --- |
| 更改私密占位符、顺序、读取时间 / Change private placeholders, order or read time | 导出逐字节一致 / Identical output bytes |
| 接收端租户不符 / Intake tenant mismatch | 403 · `tenant_mismatch` |
| 首次接收 / Initial receipt | 201 · `accepted` |
| 同序重投 / Replay at the original sequence | 200 · `replayed` · 原接收时点不变 / Original receipt time |
| 改序重投 / Same batch at a new sequence | 409 · `batch_conflict` |
| 撤销生产者授权 / Producer grant withdrawn | 403 · `grant_revoked` · 快照不再披露 / No batch visible |

测试在进程内调用现有 HTTP 处理器，没有建立网络连接。The test invokes the existing HTTP handler in memory without opening a network connection.

## Specifications

OTLP JSON 1.12.0 的字段命名、标识编码与纳秒表示以官方协议为准。The OTLP 1.12.0 specification defines JSON field names, identifier encoding and nanosecond representations. [OTLP JSON](https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding) · [Trace messages](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/trace/v1/trace.proto) · [Trace export](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/collector/trace/v1/trace_service.proto)

GenAI 工具执行约定仍处于开发阶段。本接入仅支持上文所列的明确字段。The GenAI tool execution conventions are in development. Compatibility is limited to the profile above. [Tool execution](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/execute-tool.md) · [Span model](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/model/gen-ai/spans.yaml)

服务命名空间、部署环境和云区域的原始含义参见资源约定。For the native meanings of service namespace, deployment environment and cloud region, see the resource conventions. [Service](https://opentelemetry.io/docs/specs/semconv/resource/service/) · [Environment](https://opentelemetry.io/docs/specs/semconv/resource/deployment-environment/) · [Cloud](https://opentelemetry.io/docs/specs/semconv/resource/cloud/)
