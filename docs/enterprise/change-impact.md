# 这次变更需要重查哪些任务？ / Which tasks need review after a change?

[中文](#zh) · [English](#en) · [#197](https://github.com/Coff0xc/catchclaw/issues/197) · [工具契约](toolchange.md) · [部署影响](impact.md) · [Go](../../go/internal/enterprise/changeimpact/) · [冻结预期](../../go/internal/enterprise/changeimpact/labels.json)

<a id="zh"></a>
## 中文

**默认演练中，8 个任务有 5 个需要复核，含 3 个关键任务。** 两个部署共用服务和工具名 `lookup_account`，两名 Agent 的显示名也相同。客服新增必填输入，仓储改了模型修订和审批阈值。授权只覆盖本机合成材料的读取和分析。全部结果仅供复核，不能授权执行、发布或关单。

1. 在工作台载入变更影响样例。客服的 `support-read` 和 `support-authorize` 因新增必填项进入范围。仓储的 `warehouse-deliver` 与 `warehouse-guidance` 使用了新模型，进入范围。`warehouse-authorize` 的 900 单位请求仍跨过从 1,000 降至 500 的审批阈值，保留在范围内。
2. 上一轮客服试用模型已经撤回，`support-deliver` 和 `support-guidance` 离开本次变更范围。它们的历史案件状态保持原样。`warehouse-read` 一直未受影响。上一轮使用基线工具，模型和策略使用 `previous`。两轮均与同一基线比较。
3. 对照 `missing-edge`。索引缺少关键任务 `warehouse-deliver` 的模型依赖。增量漏掉 1 项，独立全量遍历找回。再看 `missing-fact`。仓储缺少模型与策略候选原件，4 项待核，冻结集中仍有 3 项未覆盖，其中 2 项关键。缺少原件时不能借用旧结论。
4. 对照撤权前后。事实截止为 2026-12-20 12:30 UTC。撤权自 12:19 生效，12:45 才获知。在 12:40 尚可关联客服任务，在 12:55 只保留独立获权的工具任务清单，撤下客服的 Agent 关联、模型和相关证据。仍可遍历 8 项，只能核实仓储 4 项，其中 3 项受影响。另有 4 项待核，完整合成预期中的 2 项未覆盖，其中 1 项关键。

### 本机复现 / Local replay

在仓库 `go/` 下执行。分析命令先导出合成原件，再从文件重新计算。对照场景替换下表的名称即可。使用 UTF-8 无 BOM。Windows PowerShell 5.1 可从工作台直接下载输入，避免重定向改变编码。工作区可能保留导入内容，请勿使用客户日志、凭证、提示词或参数实值。

Run from `go/`. The first invocation exports the synthetic sources. The second recomputes the result. Replace the scenario with any name in the table. Use UTF-8 without a BOM. The browser download avoids legacy PowerShell redirection issues. A persisted workspace may retain the input. Never upload customer records, credentials, prompts or argument values.

```sh
go run ./cmd/catchclaw-workbench --analyze changeimpact --scenario missing-edge > change-input.json
go run ./cmd/catchclaw-workbench --analyze changeimpact --input change-input.json
go test -count=1 -v ./internal/enterprise/changeimpact -run '^TestChangeImpactScenarios$'
go test -count=3 -shuffle=on -cover ./internal/enterprise/changeimpact
go vet ./internal/enterprise/changeimpact
```

### 19 组合成对照 / 19 synthetic comparisons

“漏”按完整合成材料中应复核的任务计数，括号内为其中的关键项。无可用增量索引时，`incremental_available=false`，回退前以空集计未覆盖量，不把未运行的增量路径记作算法分歧。所有场景回退前后多报均为 0。测试另注入一项多报并验证回退能移除它。

Misses use the complete synthetic review set, with the critical subset in parentheses. An unavailable index produces no incremental output. Count all expected tasks as uncovered before fallback in that case. Only an actual comparison can produce a computation disagreement. Every listed row has zero extra tasks before and after fallback. A separate test injects and removes a false positive.

| 场景 / Scenario | 采用 / Used | 应复核 / Expected | 命中 / Affected | 待核 / Unknown | 进入 / In | 离开 / Out | 回退前漏 / Before | 回退后漏 / After |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `default`, `retry`, `before-revocation` | incremental | 5 | 5 | 0 | 4 | 2 | 0 (0) | 0 (0) |
| `tool`, `model` | incremental | 2 | 2 | 0 | 2 | 3 | 0 (0) | 0 (0) |
| `policy` | incremental | 1 | 1 | 0 | 0 | 2 | 0 (0) | 0 (0) |
| `semantic-noop` | incremental | 0 | 0 | 0 | 0 | 3 | 0 (0) | 0 (0) |
| `missing-edge`, `disagreement` | full | 5 | 5 | 0 | 4 | 2 | 1 (1) | 0 (0) |
| `damaged-index`, `stale-index`, `rollback` | full | 5 | 5 | 0 | 4 | 2 | 5 (3) | 0 (0) |
| `missing-primary-edge`, `revoked`, `scope-loss` | full | 5 | 3 | 4 | 2 | 0 | 5 (3) | 2 (1) |
| `before-correction` | full | 5 | 4 | 1 | 4 | 2 | 5 (3) | 1 (1) |
| `corrected` | full | 5 | 5 | 0 | 4 | 2 | 0 (0) | 0 (0) |
| `missing-fact` | full | 5 | 2 | 4 | 2 | 2 | 5 (3) | 3 (2) |
| `legacy` | full | 2 | 2 | 0 | 2 | 3 | 2 (1) | 0 (0) |

### 证据、计算和回退

- 输入 `catchclaw.change-impact-input/v1`，输出 `catchclaw.change-impact/v1`。单个 JSON 上限 1 MiB，合成范围固定到租户、区域和环境。工具输入仍受 512 KiB、4 个部署、每部署 24 个任务的限制。最多 768 条路由修订，每个设置最多 32 个动作。审批阈值与任务单位限 0 至 10 亿整数。标识采用现有证据引用规则，新增字段最长 64 字节。仅接受 UTC 毫秒时点。
- 输入包含 `tools` 与 `assets` 两份原始导出、部署读取许可与三期设置 `deployments`、逐任务路由修订 `routes`，可选派生索引 `index`。按现有 Go 内核重算工具差分和资产目录，使用部署影响的来源契约。服务、部署、绑定、代次、工具、Agent 端点、模型、策略、来源与证据引用必须精确匹配。资产登记需要有效身份观测和独立配置来源的 `potential/can_use` 边。此边只表示配置关系，不证明实际调用、业务后果或因果。
- 工具原件的读取授权失效时，整个输入拒绝。额外的部署关联许可按左闭右开时窗核对相关事件、事实截止和获知截止。许可不足则不建立关联。相同目录批次和相同路由重试去重，冲突拒绝。每个任务选两个截止前可见的最高完整修订，错绑补正必须重新全量遍历。新修订缺证时不回用旧修订。授权来源真实性仍需导出方保证。
- 索引按部署和变更维度读取候选。工具使用原引擎反向依赖路径，模型只选引用该模型的任务，策略比较允许动作和审批分界。名称、规则版本或集合顺序单独变化不会命中。全量路径逐个读取原始任务，使用工具引擎从任务出发的正向遍历，分别计算策略的拒绝、允许、需审批结果。两路共用原始材料校验。每次都运行独立全量参照，不据此声称性能提升。
- [冻结标签](../../go/internal/enterprise/changeimpact/labels.json)独立列出任务、关键性、应复核集合、无权任务和双时点，按规范化原件摘要匹配。派生索引不参与摘要。13 份原始证据组合覆盖 19 个场景。更改原件后未匹配冻结集时，`oracle_id` 为空，三项任务标签为 `null`，不使用汇总的零值推断无漏判。索引缺失、过期、损坏、缺边、错绑纠正、计算或标签分歧均使用全量结果并保留原因。
- `declared_tasks` 是声明分母，`unlisted` 单列无名缺口。`full_visited` 记录遍历任务数，`evaluated` 仅计可求值任务。`primary_coverage` 仅衡量已提供的来源是否齐备。`coverage` 还要求全量结果与冻结预期一致。每条任务分别保留前次、增量、全量、最终原因及证据引用。任何情况下 `suggestions_only=true`，`can_execute=false`，`can_close=false`。
- 回退时从输入移除可选 `index`，保留其余原件不变，重新运行分析命令。可用 `changeimpact.BuildIndex(raw)` 从完整材料重新生成单独的索引 JSON。原有工具变更和资产模块继续读取各自的 v1 原件。没有数据库迁移、模型调用或网络访问。

<a id="en"></a>
## English

**Five of eight tasks need review, including three critical tasks.** The support and warehouse deployments share a service and tool name. Their agents also have identical display names. The support tool now requires another input. Warehouse switches model revision and lowers an approval threshold from 1,000 to 500. The 900-unit authorization task stays in scope. Two support tasks and two warehouse tasks enter. Two earlier support model checks leave because the preview was withdrawn. A task leaving the set has no effect on its historical cases.

**Try the commands and matrix above.** In `missing-edge`, the index omits the model dependency of `warehouse-deliver`. The full pass recovers that critical task. In `disagreement`, a recomputed checksum conceals an incorrect indexed amount. Comparing with the primary route recovers `warehouse-authorize`. In `missing-fact`, the warehouse candidate is absent. Four tasks remain unresolved, including three expected hits and two critical misses. Review the individual reasons and citations before acting.

**Authorization.** Analysis uses UTC event and knowledge cutoffs. A withdrawal effective at 12:19 on 20 December 2026 becomes known at 12:45. At the 12:30 event cutoff, the 12:40 knowledge view still includes the support association. The 12:55 view withholds its agent, settings and evidence. The separately permitted tool inventory remains available. All eight tasks are visited, four can be evaluated, three require review and four stay unknown. The complete synthetic expectation includes two further tasks, one critical. Losing the underlying tool read grant rejects the entire document.

**Evidence contract.** Use one synthetic UTF-8 bundle up to 1 MiB. Keep the original tool export under 512 KiB, with up to four deployments, 24 tasks per deployment, 768 routing revisions overall and 32 permitted actions per setting. Use UTC timestamps at millisecond precision. The evaluator runs the existing tool and catalog engines locally. It pins the registered endpoints, generation, configuration edge, independent authorities, model and policy IDs, revision references and time windows. An exact repeat is idempotent. Conflicts are rejected. Missing evidence on the latest visible revision prevents reuse of an older conclusion. A configured edge does not prove execution or impact. Source authenticity remains the operator's responsibility.

**Independent checks.** The affected-only lookup reads changed tool, model and policy dimensions. The full pass follows forward tool dependencies from the original tasks and evaluates each policy action against both settings. Both use the same primary validation. The separate [curated set](../../go/internal/enterprise/changeimpact/labels.json) pins expected tasks, criticality, authorization and both clocks for 13 normalized source bundles. Index edits cannot select another label set. An unmatched source has no labels and remains unverified. Review `primary_coverage`, `full_visited`, `evaluated`, `unlisted` and `coverage` separately. No row authorizes execution or closure.

**Rollback.** Omit only the optional `index` and replay the same sources for the full-only path. The Go helper `changeimpact.BuildIndex(raw)` returns a replacement index for complete inputs. The original v1 tool and inventory inputs remain readable by their own engines. There is no persistent schema migration. The evaluator always runs the reference pass and provides no latency guarantee. It never executes a model or contacts a live service.
