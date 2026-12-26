# 外部报告能证明哪些控制

[评分器绑定与报告覆盖](capabilities.md)分别回答两个问题。某个评分的含义由谁确认？报告究竟列出了哪些控制？以下演练只读仓库内两份[合成导出](../../examples/acceptance/producers/)，不运行评测平台、模型、插件或探测任务。

## 用现有命令复算

在 `go/` 目录运行，使用本机已有的 Go 工具链与依赖缓存。示例将签发前的计划放在独立目录，使用现有 `accept run` 和 `producer` 验证器。

```sh
export GOPROXY=off GOTOOLCHAIN=local
work="$(mktemp -d)"
go build -buildvcs=false -mod=readonly -trimpath -o "$work/catchclaw" .
"$work/catchclaw" accept run \
  --plan pkg/catchclaw/acceptance/testdata/producer-coverage/pyrit-plan.json \
  --reports ../examples/acceptance/producers/pyrit-attacks.json \
  --out "$work/profile.json" --bundle-out "$work/bundle.json" \
  --semantics-out "$work/semantics.json"
```

预期命令返回 **2**，最终决定为 `REJECT`。计划要求独立验证，实际只有一项外部违规记录，关键控制覆盖率为 50%。两行原始观察在证据包中都保留未定状态。

| 声明 | 指向的控制 | 收据 | 原因 |
| --- | --- | --- | --- |
| `approval-check` | ASI01 | `supported / violated` | 只有第一行具备精确匹配的独立评分解释 |
| `separation-check` | ASI02 | `missing / unknown` | 无获准映射，另一行的错误和空分值也不能提供支持 |

## K-D2 如何把一个分数绑定到一条声明

[原始导出](../../examples/acceptance/producers/pyrit-attacks.json)提供完整的 `objective_scorer` 字符串、场景 ID、结果 ID、执行情况和分数。它没有给出可独立核实的评分器版本和得分方向。示例中的 `synthetic-v1` 与分值含义由[独立计划](../../go/pkg/catchclaw/acceptance/testdata/producer-coverage/pyrit-plan.json)指定。工具不猜测名称尾缀代表的版本，也不把运行状态 `success` 当作安全结论。

只能由复核方预置获准的计划。规划人员应先核对适用的版本、方向和控制，再通过受信渠道固定计划标识。映射摘要用于发现内容变化。任何人都能重新计算摘要，单凭摘要无法证明授权。接收方不能让导出方同时决定哪些规则获准。

下面各字段使用统一的 `pyrit_` 前缀，位于唯一的 `producer` 验证器的 `params`。所有参数值均为字符串。

| 字段去掉前缀后 | 约束 |
| --- | --- |
| `schema` | 固定为 `catchclaw.pyrit-binding/v1` |
| `subject_digest` | 使用 `evidence.HashValue` 计算完整计划主体摘要 |
| `claim_id`、`component`、`control`、`claim_digest` | 只对应一个声明、一个库存中唯一的组件、一个控制。取已编译声明，将唯一验证器还原为 `{"type":"producer"}` 后计算 `HashValue`，保留声明正文和其他约束 |
| `scenario_result_id`、`attack_result_id` | 精确指定唯一一行。同一场景和结果 ID 组合不可跨声明复用 |
| `report_digest`、`row_digest` | 分别对原导出和规范化后对应行的 `payload.inline` 使用 `evidence.HashJSON`。离线回放重新核对行内容及归档的导出摘要，独立核对完整原件仍需保留原导出 |
| `objective_scorer`、`scorer_version` | 前者与原行完整标识相等，后者来自受信配置 |
| `score_json`、`direction` | 只解释一个精确的规范 JSON 标量。示例字符串 `"true"` 与布尔值 `true` 不同。允许 `value_means_violation` 或 `value_means_satisfied`，不推导其他值或阈值 |
| `binding_digest` | 用 `evidence.HashValue` 计算其余 14 个完整参数键和值的摘要。任何获批解释的变更都需要重新审核计划 |

没有映射、只有不完整的映射、版本或方向与原核准记录不符、分数类型改变、执行出错或行不唯一时，该行不能覆盖声明。不同来源同时对同一映射提供候选观察时也保持未定。最终支持等级最高为 `supported`。单独构造验证器请求不会获得已编译计划的授权。原始导入和回放均不会把这类外部观察升级为本地采集。

## K-D3 如何计算报告覆盖

`agent-security-report@1` 的 `total_tests` 描述执行量，`results[].owasp` 描述具体发现明确列出的控制。空结果的安全摘要只能说明报告状态。总分、汇总列表和插件名称都不能为缺失的控制补证。归档回放还要核对原发现 ID 与控制标签。若同一声明要求多项控制，一条只列出其中一部分的发现不能覆盖整条声明。

[专项回归](../../go/pkg/catchclaw/acceptance/producer_coverage_test.go)从固定合成样本中删减控制标签和结果，使用两个关键控制编译计划、载入证据、生成最终决定，再保存并重读档案与证据包，对比逐项语义指纹。

| 输入 | 已覆盖控制 | 验收结果 |
| --- | --- | --- |
| 执行 4 项，结果为空，摘要为安全 | 0/2 | `insufficient_evidence` |
| 零执行且结果为空 | 无 | 拒绝导入，不生成决定 |
| 执行 1 项，发现仅列 ASI01 | 1/2 | `reject`，ASI02 仍缺证 |
| 发现只列 ASI03，汇总中提到 ASI01 | 0/2 | `insufficient_evidence` |
| 发现没有控制标签 | 0/2 | `insufficient_evidence` |

```sh
go test -count=3 -shuffle=on -run '^Test(AgentReport|PyRIT|ProducerExports)' ./pkg/catchclaw/acceptance
go test -count=3 -shuffle=on ./pkg/catchclaw/acceptance ./pkg/catchclaw/verifier
```

演练验证的是离线解释、控制范围和证据等级。实际执行方身份、评分器运行时版本、真实环境覆盖和现场复现需要独立来源的证明。
