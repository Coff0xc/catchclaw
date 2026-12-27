# 本机 MCP 配置目录接入 / Local MCP configuration inventory

CatchClaw 接收开发者和企业运营方已批准的 VS Code MCP 与 Copilot portable 配置文件，按独立授权登记生成资产目录观察。该适配器识别配置声明的 MCP 条目，并将实际服务版本、运行状态、可访问性和工具权限保留为需要独立证据的未知事项。

CatchClaw accepts VS Code MCP and portable Copilot configuration files approved by an individual developer or enterprise operator and generates asset observations under an independent registration. This adapter inventories configured MCP entries. Actual server versions, execution, endpoint accessibility and tool permissions require separate evidence.

## 原生配置格式 / Native configuration formats

官方 [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) 记录两种配置方式。Copilot portable `mcpServers` 为现行推荐格式；editor-managed `servers` 为已有 Local 兼容配置，官方已标注该工作流计划于 2027 年 2 月退役。适配器分别使用独立 profile，不将两个配置来源自动合并。

The official [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) documents two configuration formats. Portable `mcpServers` is the recommended Copilot format. The prior editor-managed `servers` format maintains compatibility for existing Local configurations, a workflow documented for removal in February 2027. The adapter uses distinct profiles and preserves their separate source identities.

| Profile | Native local file and root object |
| --- | --- |
| `vscode_mcp_config` | Operator-supplied copy of editor-managed workspace `.vscode/mcp.json` or profile `mcp.json`; `servers`, optional `inputs` and `sandbox`. JSONC comments and trailing commas are supported. |
| `copilot_mcp_config` | Operator-supplied copy of Copilot user `mcp-config.json` or workspace-root `.mcp.json`; `mcpServers`, strict JSON. |

VS Code 的 [JSONC 编辑说明](https://code.visualstudio.com/docs/languages/json) 描述行注释、块注释及尾逗号。editor-managed profile 支持这些语法及可选 UTF-8 BOM；原始字节摘要在转换前独立校验。重复键、未闭合注释、缺值、拼接 token、错误 JSON 及超过深度/大小界限均被拒收。portable 保存为严格 JSON；不自动去除注释。可选的 `$schema` 仅作原始配置元数据，不读取或访问其中的 URI。

The VS Code [JSONC documentation](https://code.visualstudio.com/docs/languages/json) describes line and block comments and trailing commas. The editor-managed profile supports these conventions and an optional UTF-8 BOM. It independently verifies the original byte digest before parsing. Duplicate keys, unterminated comments, missing values, joined tokens, malformed JSON and inputs exceeding depth or size limits are refused. Portable files use strict JSON without comment removal. An optional `$schema` remains native metadata and its URI is never dereferenced.

两种原生对象的配置条目均要求显式 `type=stdio|http|sse`。`stdio` 须存在非空 `command`；`http` 和 `sse` 须存在非空 `url`。互相矛盾的 transport 字段、无效的参数/环境或请求头形态将挂起批次。该核验仅针对声明形态，不能证明命令已安装、端点可达、变量可解析或其他运行设置正确。

Both profiles require an explicit `type=stdio|http|sse`. `stdio` needs a nonempty `command`; `http` and `sse` need a nonempty `url`. Contradictory transport fields and malformed argument, environment or header shapes withhold the batch. This is a declaration-shape check. It cannot establish command installation, endpoint reachability, variable resolution or runtime configuration correctness.

## 运营方独立登记 / Independent operator registration

使用 [原生目录登记](local-asset-catalogs.md) 和 [运行时资产契约](live-asset-contract.md)。运营方须明确获准的本机工作区、用户 profile 或 Copilot 配置来源及数据边界，单独提供该文件、来源策略和原件精确 SHA-256 摘要。`target_ref` 是此配置来源的稳定不透明标识；两个 profile 及不同工作区/主机配置应各自独立登记。

Use the [native catalog registration](local-asset-catalogs.md) and [runtime asset contract](live-asset-contract.md). Operators identify the approved local workspace, user profile or Copilot configuration origin and data boundary. They supply the file, source policy and SHA-256 digest of the exact original file independently. `target_ref` is a stable opaque reference to that configuration origin. Different workspaces, hosts and profiles have distinct registrations.

本机清单 schema 使用 `catchclaw.asset-catalog-registration/v1`，`format` 选择上述两个 profile 之一，`namespace` 和 `list_resource_version` 留空。登记须覆盖配置根对象的全部条目；每个条目由可信运营记录独立保有稳定 `uid`、精确原生别名 `name`、`transport`（`stdio`、`http`、`sse`）和 `proof_ref`。名称匹配大小写及 Unicode 原文；不从名称推断资产类型、供应商或版本。

The local manifest uses `catchclaw.asset-catalog-registration/v1`, one of the profiles above and no namespace or list-resource version. Register every native entry with the independently maintained stable `uid`, exact native alias `name`, `transport` (`stdio`, `http`, `sse`) and `proof_ref`. Alias matching uses exact case and Unicode text. Names do not establish type, provider or version.

```json
{
  "uid": "mcp-slot-a",
  "name": "开发工具",
  "transport": "stdio",
  "proof_ref": "mcp-config-proof-a",
  "kind": "mcp_server",
  "classification": "supporting",
  "owner_ref": "developer-team"
}
```

运营方经核实的名称更新可延用同一个登记 UID。配置格式、目标、来源和 UID 哈希成 `native_id`，不自动将相同名字、传输类型或端点的不同来源合并。`source_revision` 是独立登记的配置观察修订；`version` 和 `expected_digest` 不得用于该 profile 的实际服务版本声明。

An operator-verified rename can retain the same registered UID. The configuration format, target and UID form an opaque `native_id`; distinct registered sources do not merge on a shared name, transport or endpoint. `source_revision` is the independent configuration observation revision. This profile does not accept `version` or `expected_digest` as claims of actual server releases.

输出 `kind=mcp_server`，来源分类声明保留为 `reported_classification`，资产规则据类型生成 `supporting` 或 `conflicting` 并保留 `trust=reported`。未提供 owner 时责任未知。`version` 保持空、`lifecycle=unknown`；实际服务版本、启用、连接、调用能力及权限须由独立运行时或发行材料验证。空配置表示该批没有配置观察，不推断退役。

The result uses `kind=mcp_server`, preserves the source's `reported_classification`, and derives `supporting` or `conflicting` under the asset rules, with `trust=reported`. Missing ownership remains unknown. `version` remains empty and `lifecycle=unknown`. Actual server release, enablement, connection, callable tools and permissions require separate runtime or release evidence. An empty configuration supplies no observation and cannot establish retirement.

## 执行 / Run

以下完全合成的本机文件包含三种 transport、不同分类声明、Unicode 别名、敏感占位符以及 editor-managed JSONC。合成清单有效期至 2031-01-01 UTC。

The fully synthetic local fixtures contain all three supported transports, differing classification declarations, Unicode aliases, sensitive placeholders and editor-managed JSONC. The fixture registrations expire on 2031-01-01 UTC.

[策略 / Policy](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/mcp-policy.json) · [VS Code 登记 / Registration](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/vscode-mcp-registration.json) · [VS Code 配置 / Config](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/vscode-mcp.json) · [Copilot 登记 / Registration](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/copilot-mcp-registration.json) · [Copilot 配置 / Config](../../go/internal/enterprise/runtimeconnector/testdata/asset-catalog/copilot-mcp.json)

从仓库根目录运行。Run from the repository root.

```sh
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --asset-catalog --policy internal/enterprise/runtimeconnector/testdata/asset-catalog/mcp-policy.json --registration internal/enterprise/runtimeconnector/testdata/asset-catalog/vscode-mcp-registration.json --input internal/enterprise/runtimeconnector/testdata/asset-catalog/vscode-mcp.json --output catalog-vscode-mcp.json
go -C go run -mod=readonly ./cmd/catchclaw-runtime-connector --asset-catalog --policy internal/enterprise/runtimeconnector/testdata/asset-catalog/mcp-policy.json --registration internal/enterprise/runtimeconnector/testdata/asset-catalog/copilot-mcp-registration.json --input internal/enterprise/runtimeconnector/testdata/asset-catalog/copilot-mcp.json --output catalog-copilot-mcp.json
```

每条命令新建一个最小化运行时资产报告，输出三个条目的计数，包括一条分类冲突。所有运行版本和生命周期均未知。Each command writes a minimized runtime report containing three catalog entries, including a classification conflict. All runtime versions and lifecycles remain unknown.

```json
{"assets":3,"unknown_kind":0}
```

原始别名、命令、参数、工作目录、环境变量及文件路径、请求头、OAuth 资料、端点、权限/工具列表、输入变量及命令和 sandbox 声明不进入报告、批次摘要或日志。`transport` 在独立清单中核对但不进入当前资产报告。运营方须保护并留存原始证明，以便在获准场景独立核对配置或实际运行。适配器不执行命令，不展开变量或提示，不载入环境文件、插件或用户凭据，也不连接任何声明的 endpoint。

Native aliases, commands, arguments, working directories, environment variables/files, headers, OAuth data, endpoints, tool lists, input definitions/commands and sandbox policies remain outside the report, batch digest and logs. The independent manifest checks `transport`, which is not exposed by the current asset projection. Protect and retain the original materials for separately authorized configuration or runtime review. The adapter does not execute commands, resolve variables or prompts, load environment files, plugins or credentials, or contact declared endpoints.

使用 [持续资产目录接入](runtime-asset-spool.md) 交付配置版本。为每个来源创建独立的授权工作区，选择 `catchclaw.asset-catalog-spool/v1`、对应 `catalog_format=vscode_mcp_config|copilot_mcp_config`、精确 `source_id` 和 `target_ref`，不填写 `namespace`。每次配置观察的独立登记及原件配对须保留。接收端只允许预先登记的数字回环地址，游标及健康统计跨重启恢复。

Use [continuous asset catalog delivery](runtime-asset-spool.md) for successive configuration observations. Create a separate approved workspace per source with `catchclaw.asset-catalog-spool/v1`, the matching profile in `catalog_format`, the exact `source_id` and `target_ref`, and no namespace. Preserve each independently registered manifest/file pair. Intake is confined to the registered numeric-loopback receiver. Cursor and health recover after restart.

## 实测与未知 / Verification and missing evidence

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
go -C go vet ./internal/enterprise/runtimeconnector ./cmd/catchclaw-runtime-connector
```

测试覆盖两个官方配置 profile、已批准独立 UID 和传输核对、未知运行状态及版本、分类冲突、同名别名/配置来源隔离、JSONC 正反用例、缺失条目和错误 transport、敏感值不泄漏、CLI 及实际回环运行时连续接收、丢确认和重启重投。测试配置中还包含真实回环地址作为声明陷阱，实测访问次数为零。真实企业配置来源、完整性、实际运行与安全策略有效性仍需独立授权材料。

Tests cover both official profiles, independently registered slot and transport matching, unknown execution/version, declaration conflict, alias/source isolation, positive and negative JSONC cases, missing entries and invalid transports, sensitive-data minimization, CLI and actual loopback runtime delivery with ambiguous acknowledgement and restart. A real loopback server used only as a declared endpoint receives zero requests. Real corporate configuration provenance, population coverage, execution and policy effectiveness need separate approved evidence.
