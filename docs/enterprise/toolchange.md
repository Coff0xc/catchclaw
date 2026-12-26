# 哪些任务需要复核工具变更？ / Which tasks need review after a tool change?

[中文](#zh) · [English](#en) · [#167](https://github.com/Coff0xc/catchclaw/issues/167) · [K-C1、K-E2、K-E4](capabilities.md) · [Go](../../go/internal/enterprise/toolchange/) · [Web](../../go/internal/enterprise/workbench/web/toolchange.js)

<a id="zh"></a>
## 中文

**先看受影响任务，再看能合并申请的材料。** 在工作台打开“工具变更”，载入合成样例。客服和仓储共用一项服务，工具都叫 `lookup_account`。客服部署把 `scope` 设为必填，增加输出字段 `currency`，调整了描述和工具修订号。仓储只调整了键序。

- 8 个任务中有 4 个需要复核。打开 `support-authorize`，沿输入、请求证据、权限证据、验证器、声明到任务的路径核对变更。点击历史调用，核对定义版本和独立接收回执。`support-deliver` 只有调用记录，无法判断接收结果。
- 请求和权限材料合并申请需要 12 人分钟，单独申请合计 17 人分钟。另需 6 人分钟核对说明。接收材料来源的授权已撤回，这一项仍缺证。当前建议总计 18 人分钟。
- 在“对照场景”选择“撤权通知到达前”，确认来源在旧知识时点仍可用，建议总计 25 人分钟。对照只预览，不改写工作区。再选择“缺一条依赖边”，观察一个直接命中怎样扩大为四个待核任务。

**处置边界。** 所有命中都进入待补证。历史回执只说明合成来源记录了接收，不能证明业务后果或因果关系。补证建议没有实际派发，没有接收新证据，也不能批准发布。旧案件和其他工作台任务没有提供本次演练所需的授权映射，不能用同名、同版本或相邻时间拼接。

### 在本机重放

在 `go/` 下执行，或用独立 `catchclaw-workbench` 二进制代替 `go run ./cmd/catchclaw-workbench`。输入文件使用无 BOM 的 UTF-8。Windows PowerShell 5.1 请用工作台下载“输入模板”，以避免重定向更改编码。

```sh
go run ./cmd/catchclaw-workbench --analyze toolchange > toolchange-input.json
go run ./cmd/catchclaw-workbench --analyze toolchange --input toolchange-input.json
go test -shuffle=on -run '^TestToolChange' ./internal/enterprise/toolchange ./internal/enterprise/workbench
```

### 允许的材料

输入 `catchclaw.toolchange-input/v1` 仅接受 `mode = synthetic`。输出 `catchclaw.toolchange/v1` 固定 `suggestions_only = true`。工作台持久化场景可能保存原始输入，**只用无敏感信息的合成定义、短说明和不含业务数据的标识**。不要上传提示词、参数实值、业务正文、密钥或客户日志。导出方负责来源真实性和去敏，分析器不会向声明的来源求证。

1. 全包只有一个 `tenant_id / region / environment`。每个部署的 `service_ref / deployment_id / binding_id / revision / tool_ref` 都必须在读取授权、快照、依赖清单、历史记录和来源许可中精确一致。授权还绑定两个定义、依赖图、调用集和两路观察方。证据引用及任务 ID 全包唯一。服务与名称相同不能跨部署连接。换绑需另建核对，不能当成原工具升级。
2. 时间使用 UTC RFC 3339，毫秒精度。`at` 为事实时点，`known_at` 为已知截止。历史定义早于候选，依赖清单不早于候选。定义和历史观察必须在截止前已知。读取窗口左闭右开，在快照、历史调用、本次时点和已知截止都必须覆盖。迟到撤权自获知后按原生效时间应用。整包读取权失效时拒绝输出，候选来源无权时只排除相关申请。
3. `baseline.tool` 和 `candidate.tool` 是工具定义的受限投影。`protocol` 与导出方提供的 `tool_revision` 分开比较。两版协议的 `inputSchema` 根类型限对象。`outputSchema` 可省略，2025-11-25 限对象，2026-07-28 可为本配置支持的其他显式类型。`title`、`description` 独立列出，包括嵌套属性的说明。报告省略说明原文和枚举值。
4. JSON Schema 只支持显式单一类型，对象的 `properties`、`required`、布尔 `additionalProperties`，带单一 `items` 的数组，字符串的短标识 `enum`、`minLength`、`maxLength`，数值的整数上下限及布尔与空类型。根 `$schema` 如有须为 `https://json-schema.org/draft/2020-12/schema`。键序、必填集合及枚举集合的顺序不产生差异。对象默认允许附加属性。引用、组合、条件、正则、浮点边界、未知关键词或未声明的必填属性均拒绝，不访问远端。路径中的 `/required/scope` 表示集合成员，不能直接当作 JSON Patch 执行。
5. `history.calls` 记录任务、定义、版本、来源和时点。`history.receipts` 仅在独立来源、同一绑定、调用 ID、任务和定义版本一致且回执不早于调用时配对。重复、冲突和跨范围记录拒绝，缺失则标为无回执。任务清单的分母来自 `expected_tasks`，历史调用数仅表示已提供的记录数，不能推断观测完整。
6. 整包上限 512 KiB、4 部署。各部署上限 24 任务、48 个调用及相应回执、12 种证据需求、16 份候选申请。每份预计 1–1440 人分钟。单条标识最长 64 字节，说明 384 字节。单个结构深度最多 5、节点 64、每对象 32 属性、每枚举 16 个值，每个快照最多 384 个比较项。超过边界直接拒绝。

### 为何扩大范围，怎样选来源

从变化的输入、输出、说明或版本四类根出发，反向遍历 `need → validator → claim → task`。每个任务固定一个声明和一个验证器，可共享证据需求。任务按维度关联，字段路径用于解释，不推断参数实值。每个任务和命中的维度保留一条确定的最短路径。每个节点每轮只访问一次。另一路从每个原始任务沿声明逐项重算，按任务和维度比对。两者使用同一份清单，结果一致无法证明上游清单完整。

`complete = false`、任务或边数不足、未知证据引用、无根回路、变更维度没有任务路径或两路不一致时，在本部署内扩大到所有已知任务。没有直接路径的任务标为 `expanded`，不编造路径。缺少未登记任务时另列清单缺口，不能为未知任务估算成本。未覆盖数只计算可命名的材料，不能代替任务分母。

每项申请都核对候选版本、来源与授权的读取范围、独立审批方、授权时段、撤权和每个需求的来源允许清单。一份申请中只要有一项越界就整份排除。按部署对有合法来源的需求求最小总人分钟，平手时依次选申请更少、ID 字典序更早的组合。用最多 4096 个状态逐个比较候选，不加载外部求解器。按成本输出并去重共享材料，未覆盖项保留原因。该估计不含未知工作量、等待时间和跨部署折扣。

即使来源已获准读取一组材料，只要这组材料中含有本次任务复核不需要的项目，整份申请仍会排除并标记 `outside_review`。当两份必要申请包含相同材料时，`authorized_needs` 显示每份申请的完整范围，`needs` 仅记录首次分配给这份申请的材料。基线、候选、依赖图、原始调用和接收回执分别保留发生与获知时间。回执先于调用记录入库时，仍需满足接收实际发生在调用之后或同一时刻。

### 场景 / Scenarios

| `Scenario(name)` | 变更部署 / Changed | 复核 / Review | 扩大新增 / Added | 未覆盖材料 / Missing | 建议数 / Requests | 人分钟 / Minutes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `default` | 1 | 4 | 0 | 1 | 2 | 18 |
| `key-order` | 0 | 0 | 0 | 0 | 0 | 0 |
| `required`, `version`, `protocol`, `cycle` | 1 | 2 | 0 | 0 | 1 | 12 |
| `output` | 1 | 1 | 0 | 1 | 0 | 0 |
| `description` | 1 | 1 | 0 | 0 | 1 | 6 |
| `missing-edge` | 1 | 4 | 3 | 1 | 2 | 18 |
| `before-revocation` | 1 | 4 | 0 | 0 | 3 | 25 |
| `no-source` | 1 | 4 | 0 | 4 | 0 | 0 |
| `both-deployments` | 2 | 8 | 0 | 2 | 4 | 36 |

<a id="en"></a>
## English

Open **Tool changes** and load the sample. Two deployments share a service and a tool name. Only the support deployment requires `scope`, adds `currency` to the output and changes the description and tool revision. Warehouse changes key order alone. Follow `support-authorize` through the two evidence requirements, validator and claim. Expand its previous call to see which revision the receiver observed. The delivery task lacks an independent receipt.

Four of eight tasks need review. A joint request for two items costs 12 estimated person-minutes instead of 17 separately. Checking the instructions takes another six. A late withdrawal removes the ledger source and leaves one item unresolved. Compare `before-revocation` and `missing-edge` using the table above. The CLI commands above run from `go/`. A standalone workbench binary accepts the same arguments.

**Scope.** Use synthetic, redacted definitions and opaque identifiers only. Persisted workspaces may retain the original input. The analyzer validates declared bindings and timestamps locally. It does not authenticate the exporter, connect to a tool, dispatch requests, receive new evidence or approve a release. Historical receipts establish neither business impact nor causation. Other workbench cases lack a matching authorized binding for this exercise.

**Profile.** One tenant, region and environment per input. Service, deployment, binding, binding revision and tool reference must match through the read grant, both snapshots, dependency inventory, historical observation set and source grants. The grant names both independent observers and the precise input references. All evidence references and task IDs are unique within a bundle. A receipt must match the caller's task, call ID and exact definition and arrive no earlier than the call. Missing receipts remain unknown. Counts of supplied calls do not establish completeness.

Use UTC RFC 3339 timestamps with millisecond precision. `at` is the effective cutoff and `known_at` the knowledge cutoff. Windows are half-open. A withdrawal takes effect at its original effective time once known. The review grant must cover the observations, review time and knowledge cutoff. Loss of the review grant rejects the bundle. Loss of one source removes its offer.

Both supported MCP versions require an object input in this profile. Output is optional. The previous profile requires an object output, the current profile accepts other supported explicit types. The exported revision is distinct from the protocol. The JSON Schema 2020-12 subset supports one explicit type, object properties, required names, boolean extra-property policy, homogeneous arrays, bounded string enums and lengths, integer numeric bounds, booleans and null. Unknown keywords, references, composition and unsupported constraints fail closed. Order in objects, required sets or enum sets is immaterial. Description changes include nested annotations. Neither wording nor enum contents appear in reports. Set-member paths explain changes and are not executable patches.

**Review and planning.** A reverse traversal records one shortest witness for each task and changed dimension. A separate pass recomputes each task from its original forward declarations. Both depend on the same inventory. Missing tasks or edges, unknown dependencies, unrooted cycles, unsupported paths for a changed dimension and replay disagreement widen the review to all known tasks of that deployment. No missing task or path is invented. Incomplete inventories need separate reconciliation even if every named evidence item has an offer.

Reject an entire request if any item lacks a matching source, exact candidate revision, independent authority, valid read grant or allowlist entry. Select the cheapest combination covering eligible items per deployment, then prefer fewer requests and lexical ID order. Report unsupported items separately. Shared requests count once. The estimate excludes unknown work, waiting time and cross-deployment discounts. The bounded planner uses at most 4096 states with no external solver. Limits are 512 KiB, four deployments and, per deployment, 24 tasks, 48 observations with matching receipts, 12 needs and 16 offers of 1–1440 minutes. Each schema has at most 64 nodes, depth five and 32 properties per object. Each snapshot has at most 384 comparison entries.

A permitted offer that also reads unrelated items is excluded as `outside_review`. When necessary offers overlap, `authorized_needs` shows the full scope of each request and `needs` assigns credit once per item. Both clocks are shown for definitions, the dependency inventory, calls and receipts. An independently observed receipt can become known before the caller's export, provided the receiving event occurred at or after the call.

## 依据与范围 / Sources and limits

- [MCP versioning](https://modelcontextprotocol.io/specification/versioning) · [2026-07-28 Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) · [2025-11-25 Tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools). 只采用所列字段的离线投影，不导入 SDK，不承诺完整协议或草案兼容。Only the specified offline field projection is used.
- [JSON Schema 2020-12 Validation](https://json-schema.org/draft/2020-12/json-schema-validation). 仅支持上述子集，不对任意实例执行验证。This is a structural comparison profile.
- [来源清单 / Upstream register](upstreams.md) 提供 GUAC、bazel-diff 和 OR-Tools 的设计参考。本实现使用 Go 邻接表及有界集合覆盖。These are design references only.
