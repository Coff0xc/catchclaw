# 企业 AI 资产目录与证据分级

[Issue #102](https://github.com/Coff0xc/catchclaw/issues/102) · [完整合成样例](../../go/internal/enterprise/catalog/sample.json) · [输入与报告类型](../../go/internal/enterprise/catalog/catalog.go)

安全负责人可以从一条已知风险查到涉及的部署、依赖它的 Agent、实际调用证据以及独立业务回执。资产负责人可以按来源查看覆盖分母、缺失材料和具体修复动作。此版本仅接受离线合成材料，评估函数不联网、不执行策略脚本、不修改企业系统。来源身份、授权和数据完整性均为演练声明。它们在真实接入前仍需独立验证。

## 在工作台核对

打开[独立工作台](local-workspace.md)，在「风险列表」和「AI 资产」各加载一次合成样例。两者可以按任意顺序加载。在资产中搜索 `support-mcp`，可以沿「关联案件」查看入口复发，再从案件返回资产。另有五条精确匹配的供应链关联。历史时点、来源、绑定、发布方、分发来源、部署槽位或公告不符时不会仅凭名称建立关联。

「控制检查」列出每条规则的版本、检查条件、实际观测、证据和建议动作。风险数量按检查项计数。「证据来源」列出当前来源及尚未认领的记录。「关联路径」可分别筛选配置、实际调用、传输与独立业务结果。

可在网页下载输入模板、编辑 JSON 后重新导入。新版本仅替换同一范围的当前目录视图。保留更早的源材料请使用独立文件。工作台会拒绝旧页面覆盖、时间倒退和跨范围替换。使用 `--state` 时重启从最近一次有效输入重新计算。

From the repository root, run the same evaluator without a web server. The first command exports the bundled input. The second prints the evaluated report.

```sh
cd go
go run ./cmd/catchclaw-workbench --analyze catalog > catalog-input.json
go run ./cmd/catchclaw-workbench --analyze catalog --input catalog-input.json
```

The interactive application serves the current view at `GET /api/analysis/catalog` and the input template at `GET /api/analysis/catalog/sample`. Operators submit one input to `POST /api/analysis/catalog/upload` or load the internal fixture at `POST /api/analysis/catalog/sample`. Send the current view's revision in `X-CatchClaw-Revision`, initially empty. Local origin, session and access checks still apply.

## 先看一条链路

在仓库根目录运行下列命令。测试读取内嵌样例，核对每个统计值和关键证据。完整文件也可作为 `catalog.Evaluate(raw)` 的输入。调用 `catalog.Sample()` 可获得独立副本。

```sh
cd go
go test -count=1 -v -run TestSampleCountsCoverageAndDistinctImpact ./internal/enterprise/catalog
go test -count=1 -cover ./internal/enterprise/catalog
go vet ./internal/enterprise/catalog
```

| 问题 | 演练中能确认的内容 |
|---|---|
| 哪些组件有风险 | `mcp-live`、`mcp-secondary` 两个部署命中禁用版本，`mcp-unknown` 缺版本，`support-mcp` 网关鉴权为可选。各自有独立绑定。 |
| 谁可能受影响 | 配置显示 `agent-support` 和 `agent-ops` 都可用 `mcp-live`。平台、模型路由、知识库、记忆、身份、凭据引用及工具可沿声明关系查看。 |
| 谁确实调用过 | 运行记录在 12:24 UTC 显示 `agent-support` 调用该部署。仅有配置关系的 `agent-ops` 不能据此推定调用。 |
| 数据是否传输 | 对另一笔操作 `export-02`，调用与独立出口回执指向同一发起方及 `external-assistant`。命中 `DLP-01`。没有材料能说明传输了哪些原文。 |
| 业务系统有什么变化 | 第三笔操作 `ticket-03` 具备工单系统独立修订凭据。没有证据说明这三笔操作之间存在因果，也不会嫁接其他租户的退款。 |

样例有 16 类、21 项登记、9 个来源、20 条规则和 47 个适用检查。19 项的所有适用检查证据齐全，8 个检查命中风险，2 个检查待核，另有 1 个未认领标识。27 条关系中 22 条为配置、3 条为调用、1 条为传输、1 条为业务结果。记忆审计源已过期，记忆分区检查仍可独立通过。

## 数据契约

输入为 `catchclaw.asset-catalog-input/v1`，输出为 `catchclaw.asset-catalog/v1`。单个文档只描述一个 `tenant_id`、`region`、`environment` 组合。每个批次重申相同三元组及 `data_class=synthetic`，顶层 `mode=synthetic`。跨范围批次导致整包拒收，包括被更新批次取代的旧数据。

| 集合 | 建模方式 |
|---|---|
| `kinds` | 类型 ID 和 `title.en`、`title.zh`。样例含模型、平台、Agent、模型服务、MCP、工具、提示词、RAG、记忆、数据集、身份、凭据引用、基础设施、制品、SaaS 和外部入口。 |
| `assets` | 稳定登记 ID、类型、显示名称、可选负责人。对象换代分配新 ID。缺负责人进入 `unassigned_owner`。同名不合并。 |
| `sources` | 来源 ID、连接器命名空间、独立权威方、固定角色、有效窗口、最大新鲜度秒数。来源角色决定允许的证据级别。 |
| `bindings` | 将 `source_id + external_ref + binding_id` 精确映射到单个 `asset_id`，附时间窗和依据。每个连接器命名空间中的同一标识和绑定代次同一时刻只允许一个声明。 |
| `batches` | 每个来源的替换式快照，含 ID、有效时点、知悉时点、完整标志。配置来源提供 `facts`，关系来源提供 `links` 和有完整覆盖声明的发起方 `subjects`。 |
| `rules` | 按类型、来源、字段或关系筛选。每条规则有唯一 ID、修订号、严重度、操作符、值集合、中英文标题和修复动作。 |

同一范围内的稳定登记 ID 决定 `assets[].key`，检查 ID 由登记和规则 ID 决定，修订号单列。跨连接器匹配必须逐个登记映射。关联工作台的入口还要核对路由，供应链还要核对依赖 ID、公告 ID 以及组件类型、发布方、产品和来源。样例的 `gateway` 与 `components` 绑定均覆盖 2026-12-20 12:01–12:31 UTC。使用报告中的有效绑定时还应调用 `Binding.Covers(at, knownAt)` 检查具体案件时点。

### 时间、冲突和撤权

- `at` 表示要复算的有效时点，`known_at` 表示当时可使用的知识上限。时间采用 RFC 3339，推荐 UTC 的 `Z` 表示。知悉时点不能早于投影时点。
- 授权与绑定均使用左闭右开的 `[valid_from, valid_until)`。迟到撤权同时提供 `revoked_at`、`revocation_known_at`。更新知识上限可重算原时点。仅输出当前有效且无歧义的绑定，缩短可用区间以排除历史冲突。关系时间和投影时间都要满足授权。
- 每个来源选取有效时点最近、同一有效时点知悉较晚的快照。相同批次重复送达可重放。相同 ID 内容不同会拒收。不同批次同时并列为 `conflict`。较新的缺证不会回落到较旧的通过结果。
- `reported` 表示来源有完整时效内快照，具体记录仍可能缺失。其余状态为 `not_observed`、`unauthorized`、`stale`、`incomplete`、`conflict`。不能识别的观察对象单列为 `unclaimed`。它们不增加登记分母，也不自动成为受权资产。
- 回放是单次内存投影。要保留历史，请在调用方保存各次输入、规则修订及结果。授权撤销应以更新后的输入重新评估。

### 证据和判定

`posture` 只提供属性。配置关系为 `potential`。运行记录 `called` 要有唯一操作和调用凭据。只有不同权威方引用同一调用、操作、发起方和目标，回执不早于调用且结果凭据唯一时，才可发布 `transferred` 或 `business_effect`。这些级别各自成立。相邻边不能自动提升证据级别。来源独立性在本地由注册表的 `authority` 声明，大写或小写变体视为同一方。

- 属性支持 `one_of`、`none_of` 的精确值匹配，以及 `at_most` 的无符号整数上限。`unknown`、缺失值和无法解析的数值都进入待核。样例 `MCP-01` 仅禁止一个明确版本。厂商版本范围仍由专门的供应链评估器处理。
- `requires_relation` 与 `forbids_relation` 在指定来源内按关系名及目标类型匹配。有效正证可直接判定。要依据“未观察到”作结论，来源还必须明确覆盖该发起方，且无可能漏掉相关边的未解记录。
- `findings` 每个适用检查一条，分别输出 `expected`、`confirmed_risk` 或 `needs_evidence`。缺证不会冲掉同资产上的独立风险。`evidence` 以材料编号引用快照、绑定和记录。关系检查列一个稳定见证，全部记录仍在 `relations`。
- `summary.registered` 和 `covered` 按资产计数。至少有一条适用规则且所有适用规则证据齐全才计入覆盖，有风险也可已覆盖。`risks` 和 `pending` 按检查计数。`unclaimed` 与 `conflicts` 按主体及原因去重。无适用控制和未匹配登记的规则列在 `gaps`。来源统计按各来源的有效登记、声明主体和适用检查对象计数，各来源之间可重叠。

## 不改内核新增组件

[可执行测试](../../go/internal/enterprise/catalog/catalog_test.go) 中的 `TestDataOnlyExtension` 将受管浏览器加入 `kinds` 和 `assets`，配置有效映射及 `registry` 快照中的 `profile`、`ttl`。随后添加两条规则。第一条可写为以下对象。

```json
{
  "id": "DESK-1",
  "revision": "v1",
  "kinds": ["browser_worker"],
  "title": {"en": "Isolated browser", "zh": "浏览器隔离"},
  "severity": "high",
  "source_id": "registry",
  "field": "profile",
  "operator": "one_of",
  "values": ["isolated"],
  "action": {"en": "Use an isolated profile.", "zh": "改用独立配置。"}
}
```

第二条采用 `DESK-2`、`ttl`、`at_most` 和 `["60"]`。测试先观察 61 触发风险，再将观测更新为 60 并核对同一检查 ID。新增一种类型无需增加 Go 枚举。新的运算语义或证据角色仍需代码与测试。

## 输入边界与参考

只接受一个 UTF-8 JSON 文档，上限 8 MiB。字段名区分大小写，拒绝未知字段与重复键，空的可选字段按 [Go 类型标签](../../go/internal/enterprise/catalog/catalog.go) 省略，时间使用 Go 规范化的 RFC 3339 表示。最多 128 类、4,096 项资产、128 个来源、32,768 个绑定、512 个批次、32,768 条观察及主体声明、256 条规则、16,384 个适用检查。标识及属性值只能用 1–128 字节的 ASCII 字母、数字和 `-_.:`。请仅提供合成的短引用及分类值。限制字符集不能保证识别或脱敏所有秘密。不要放入提示词、个人信息、真实凭据或业务原文。

组件、数据和依赖分层参考 [CycloneDX ML-BOM](https://cyclonedx.org/capabilities/mlbom/)。任务和会话上下文分别引用的设计参考 [A2A 规范](https://a2a-protocol.org/latest/specification/)。运行记录的角色参考 [OpenTelemetry 的 GenAI Agent spans](https://opentelemetry.io/docs/specs/semconv/gen-ai/gen-ai-agent-spans/)。这里采用 CatchClaw 自有合成输入契约，不声明对这些标准的完整实现或互操作认证。

### English quick reference

Run the commands above from the repository root. The embedded exercise models a single tenant, region and environment. A change to the JSON registry, mappings, facts and rules is enough to introduce a new component type using the existing operators. Review source health before interpreting negative evidence. Coverage counts assets with all applicable checks evidenced, while risk and pending totals count checks. A configured dependency, an observed call, a transfer receipt and a confirmed business change each carry distinct evidence. A synthetic grant has no authority outside the fixture. No network, customer access, live discovery or remediation is performed by this package.
