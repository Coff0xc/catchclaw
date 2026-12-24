# 用量、费用与错误预算 · Usage, charges and error budgets

[工作项 #133](https://github.com/Coff0xc/catchclaw/issues/133) · [路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [能力清单 K-G22、K-E5](capabilities.md) · [合成材料](../../go/internal/enterprise/usage/sample.json) · [输入和报告](../../go/internal/enterprise/usage/types.go)

一次超时请求可能已消耗资源、产生费用，随后还发生重试。最后一次成功也不能证明服务已经恢复。这项离线演练让平台负责人逐次核对调用、计量、最终账单、故障、隔离和恢复，再判断两版预算会得出什么结论。

A timed-out attempt may have consumed resources and incurred charges. Follow every retry, reconcile independent receipts and compare two policies against one observation set. The exercise uses synthetic inputs only. It never calls a model, contacts a billing system, initiates isolation, changes a quota or grants access.

## 从一笔重试开始 · Follow one retry

1. 打开工作台的「用量与预算」，加载合成样例。查看 `usage-compose`。三次调用依次超时、过载、成功，共消耗 4,600 token 和 2,000 毫秒。三笔结算合计 1.30 美元，较 0.70 美元基线高 0.60 美元。第二个任务 `usage-search` 结算 0.20 美元，较基线低 0.05 美元。
2. 选择「账单到达前」。此时第三笔结算尚不可见，只能核实全窗 0.90 美元。选择「账单到达后」，全窗已核实金额升至 1.50 美元。两次复核的原始调用相同。
3. 打开「服务中断」。两项任务虽都有成功重试，独立恢复时间仍然待核。查看「独立恢复记录」，再看隔离生效后仍有失败记录的任务。
4. 切换「仅改变策略」，比较逐条限额、判定与跳过原因。回到当前报告，进入「AI 资产」并选择「加载预算配套清单」。只有目录输入、范围、双时点和实际绑定匹配时，才会出现部署页链接。替换目录会重新核对链接，原始用量报告仍可独立查看。

Load the sample under **Usage & budgets**. The compose task consumed 4,600 tokens and 2,000 ms over three attempts. Its confirmed USD 1.30 is USD 0.60 above baseline. Search cost USD 0.20, below its USD 0.25 reference. Compare **Before settlement** with **After settlement**, then **Service interrupted** with **Independent recovery evidence**. Use **Change policy only** to compare decisions with the same fact digest. Under **AI assets**, choose **Load budget inventory** to inspect the exact approved registration. An unrelated inventory removes the cross-link while preserving both independent analyses.

在仓库的 `go/` 目录运行。已有独立工作台二进制时可用它替换命令中的 `go run ./cmd/catchclaw-workbench`。使用 UTF-8 JSON。

From `go/`, run the standalone workbench against the supplied UTF-8 input. The first command replays one report. The tests exercise all comparisons and the maximum allowed window.

```sh
go run ./cmd/catchclaw-workbench --analyze usage --input internal/enterprise/usage/sample.json
go test -count=1 -v -run 'TestSyntheticScenarios|TestMaximumWindowTotals' ./internal/enterprise/usage
go test -count=3 -shuffle=on -cover ./internal/enterprise/usage
go vet ./internal/enterprise/usage
```

[Go 接口](../../go/internal/enterprise/usage/evaluate.go) 中，`usage.Sample()` 返回独立输入副本，`usage.Scenario(name)` 返回场景材料及错误，`usage.Evaluate(raw)` 返回报告及错误。输入格式为 `catchclaw.usage-input/v1`，报告为 `catchclaw.usage/v1`。遇到错误时须停止使用本次结果。更新导出或知悉截止时间后可重放整个窗口。

The evaluator has no hidden state. Replaying an updated export recalculates its window. Check both errors when calling `Scenario` and `Evaluate`. Invalid input yields no partial report. This bounded replay does not operate a production collector or maintain a streaming checkpoint.

## 对照演练 · Comparison matrix

每行有 2 个任务、5 次预期尝试和 12 个判定。金额仅含已核实的同币种最终账单行，表中使用 USD 微单位。最后四列按当前策略计数。

Every row has two tasks, five expected attempts and twelve decisions. Amounts are verified USD millionths. The last four columns count current policy decisions.

| 场景 / Scenario | 调用 / Calls | 计量 / Metered | 结算 / Settled | USD 微单位 / Micros | 预算内 / Within | 超限 / Exceeded | 待核 / Pending | 跳过 / Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `default` | 5 | 5 | 5 | 1,500,000 | 5 | 7 | 0 | 0 |
| `before-settlement` | 5 | 5 | 4 | 900,000 | 5 | 5 | 2 | 0 |
| `after-settlement` | 5 | 5 | 5 | 1,500,000 | 5 | 7 | 0 | 0 |
| `conflict` | 5 | 5 | 4 | 900,000 | 5 | 5 | 2 | 0 |
| `missing` | 4 | 3 | 4 | 1,350,000 | 0 | 5 | 7 | 0 |
| `units` | 5 | 4 | 3 | 850,000 | 3 | 3 | 6 | 0 |
| `outage` | 5 | 5 | 5 | 1,500,000 | 5 | 6 | 1 | 0 |
| `recovered` | 5 | 5 | 5 | 1,500,000 | 5 | 7 | 0 | 0 |
| `policy-change` | 5 | 5 | 5 | 1,500,000 | 6 | 4 | 0 | 2 |

`before-settlement` 与 `conflict` 有相同小计，处置不同。前者在 12:40 尚未见到 12:45 送达的最终行，后者同次尝试存在冲突的最终行，需要对账。两者都不能把未核实金额当零。默认、结算后、恢复后三项共享同一份完整材料。

Inspect each attempt's `reasons` and `evidence`. A delayed row yields `billing_missing` at the earlier cutoff. Two different visible final lines on one attempt yield `billing_conflict`. Identical subtotals therefore require different follow-up. Default, after-settlement and recovered share the complete export.

## 登记与时间 · Inventory and time

- 示例范围是 `example-enterprise / eu-demo / prod-sim`，部署 `router-live`，类型 `mcp`，版本 `router-r17`，责任方 `platform-team`。许可绑定 `registration / case-router-node-17 / bind-router-live-17` 和证据 `registered-router-live`。[资产内核](asset-catalog.md) 重放 `assets` 的单一登记、来源和绑定。首末快照分别为 11:59、12:29。每个中间有效时点也必须有新鲜、完整、无冲突的登记，且身份已核实、版本一致。上传方不得替换固定的 `usage-revision` 控制。
- 窗口为 2026-12-20 UTC 的 `[12:00, 12:29)`。事件截止 `at` 为 12:30，知悉截止 `known_at` 默认为 12:55。许可、资产来源及绑定必须在窗口起点前或起点时已知，且覆盖起点至事件截止。迟到撤权在撤权凭据可见时生效。来源回执按各自 `known_at` 选择，未来回执不能改变本次计数、冲突、引用或摘要。账单 `at` 表示归属窗口内的使用时点，`known_at` 记录最终行何时可见。独立恢复检查可延续至 `at`。
- 该部署也用于[共享部署演练](impact.md)。本次演练使用独立的任务、操作和回执，不按资产名称、时间接近或相似模型名称关联其他业务案件。工作台还会核对当前资产输入摘要，避免旧绑定复用。

The permit pins the inventory source, connector, authority, deployment kind, owner, revision, endpoint generation and binding evidence. Review `permit`, `binding`, `inventory_source`, `inventory_snapshots` and `inventory_evidence` together. One approved registration must remain verifiable at the start, each intervening snapshot and the final cutoff. Stale gaps, a version that changed and later reverted, a newly known withdrawal or a different binding invalidate the review. The sample shares an asset identity with the deployment exercise but assigns no charges to its agents or operations.

Use UTC timestamps with millisecond precision or coarser. The half-open interval selects usage and incidents. Independent recovery may be observed through `at`. Set `known_at` on the envelope and the embedded inventory together. A late invoice line retains its original usage time. Structurally valid future receipts are invisible until their knowledge time. The earlier comparison uses 12:40 UTC, five minutes before the final compose charge becomes visible.

## 用量与故障核对 · Reconciliation rules

每路声明带有范围、部署、绑定、版本、窗口、来源版本、授权方及证据引用。角色和授权方必须独立。任务清单列出 `task_id`、`operation_id`、`model_ref` 和按顺序排列且全局唯一的 `attempt_ids`。每条调用、计量和账单行必须复述这四项身份。清单决定分母，缺证不会缩小分母。单路声明缺失或 `complete=false` 时不能据此确认该路结果。未注册来源的孤立回执会拒绝整个输入。

All six source declarations share the authorized scope, binding, revision and window. Source IDs and authorities must be independent. Each role can be absent with its rows removed. An incomplete source cannot confirm a result. Runtime, meter and billing rows must match the exact task, operation, model and attempt in the manifest. Each task contains one logical operation and its ordered retries.

| 来源 / Role | 计入条件 / What counts |
| --- | --- |
| `runtime` | 终态为 `success`、`failed`、`timeout` 或 `overloaded`。重试须指向前一次尝试，操作类型相同且时间递增。A retry after a success is flagged even below the numeric retry limit. |
| `meter` | 每次调用后或同时有一条 `unit=token` 的独立回执。Add integer input and output tokens. Track compute milliseconds separately, without converting between units. |
| `billing` | 仅计唯一的 `state=settled`、`unit=currency_micros`、同币种、同尝试的最终行。Accept USD, EUR, CNY or JPY per window. No currency conversion, estimates, refunds, shared lines or inferred prices. |
| `outage` | 从独立故障回执确定开始时间。Only failed calls with the same explicit incident ID and a compatible time can identify affected tasks. |
| `isolation` | 单独记录演练隔离生效时间和此后仍失败的关联任务。A drill receipt cannot prove containment or recovery. Absence of later failures cannot establish effectiveness. |
| `recovery` | 同故障的独立 `healthy` 回执须晚于开始时间和所有已关联失败。An unrelated success, unhealthy observation, missing receipt or contradictory timestamp cannot confirm recovery. |

同一自然身份的相同业务事实只计一次，保留可见证据引用。抵触事实不按文件顺序或到达先后挑选。每次尝试只接受一个最终计量和一条最终账单，每次故障只接受一个开始、一个隔离生效和一个终态检查。多行分摊、冲销、连续健康探针序列需要在上游形成可核对的单一终态，本版本不自行推导。

Repeated deliveries of the same facts count once. A conflicting natural identity has no winner. V1 expects one final meter and charge per attempt, plus one outage start, one isolation observation and one terminal check per incident. It cannot reconcile split invoices, credits, probe histories or changing exchange rates. The caller supplies one nonnegative comparison baseline and its reference per task. Signed cost drift is the final sum minus that baseline. An estimate cannot fill a missing charge.

默认窗口有 3 次失败、5 次尝试。错误率为 600,000 ppm。当前限额 200,000 ppm 允许 1 次失败，剩余预算为 −2。12:02 发生故障，12:04:30 隔离生效，12:05 仍记录到 `usage-search` 的同故障失败，12:06 独立检查确认恢复。恢复用时 240,000 毫秒，比当前目标多 60,000 毫秒。仅凭这些记录无法判断故障原因或损失。

The error rate is the ceiling of `failed × 1,000,000 / expected_attempts`. The allowed failure count is the floor of `limit_ppm × expected_attempts / 1,000,000`. With incomplete runtime coverage, the report withholds the exact rate and remaining budget. Recovery took four minutes, one minute beyond the current target. One search attempt still failed after the recorded isolation. These observations cannot establish causation, financial loss or a production service-level objective.

## 同证据比较 · Comparing policies

[规则实现](../../go/internal/enterprise/usage/policy.go) 冻结可见事实，生成 `facts_digest` 后再计算 `previous_policy` 与 `current_policy`。每个任务分别评估重试数、token、计算毫秒、结算额和相对基线增量，部署层另评估失败率与最慢恢复。政策版本相同却给出不同限额会被拒绝。默认 5 项限额发生变化，实际仅 3 项判定改变。移除规则会得到 `skipped / rule_disabled`，确认窗口没有故障时，恢复规则为 `skipped / no_incident`。

The digest includes the visible projection and observations, including conflicts. It excludes both policy versions, thresholds and duplicate delivery counts. Each finding reports `previous`, `current`, `changed`, `decision_changed`, `change`, evidence and bilingual guidance. A limit change can leave the decision unchanged. Missing evidence yields `needs_evidence` with no exact `actual`. If a proven `lower_bound` already exceeds the limit, the decision is `exceeded` with reason `verified_minimum_exceeded`. A partial subtotal can never establish `within`. The comparison isolates policy effects and cannot attribute a change to model behavior.

## 输入边界与依据 · Limits and references

只接收脱敏、合成、单份 UTF-8 JSON。不得提交提示词、正文、支付资料、令牌或真实客户标识。标识只允许 1–128 个 ASCII 字母、数字及 `-_.:`。严格校验字段、重复键、整数和时点。上限为 8 MiB、31 天、128 个任务、4,096 次尝试、去重前 16,384 条事件、128 个可见故障标识和 2–16 份登记快照。单笔金额上限为 10¹² 微单位，每个计量字段上限为 10⁹。最大汇总 4,096,000,000,000,000 微单位可由浏览器安全整数精确表示。

Supply only opaque synthetic references. The format cannot verify who issued a real approval, validate provider invoices or detect private content deliberately hidden in an ID. No raw prompts, completions, credentials or business text belong in this document. The [limit test](../../go/internal/enterprise/usage/limits_test.go) exercises all 4,096 attempts, 16,384 rows before deduplication and the exact maximum sum. [Validation tests](../../go/internal/enterprise/usage/validation_test.go), [replay tests](../../go/internal/enterprise/usage/evaluate_test.go) and [reliability tests](../../go/internal/enterprise/usage/availability_test.go) cover rejection, late evidence, order, conflict and recovery.

- 调用字段参考 [OpenTelemetry GenAI 语义约定 v1.37.0](https://github.com/open-telemetry/semantic-conventions/blob/v1.37.0/docs/registry/attributes/gen-ai.md)。The profile uses `gen_ai.operation.name` for `chat` and `embeddings`, plus integer `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`. This is a local JSON projection, without full OTLP ingestion.
- 币种与账单金额参考 [FOCUS 1.2 Billed Cost](https://focus.finops.org/docs/specification/v1-2/columns/cost-and-usage/billed-cost/)。The local fields narrow billed cost and billing currency to integer millionths and one explicit finalization state. FOCUS billed cost alone cannot prove settlement or payment. The sample makes no bank-payment claim.
- 错误预算参考 [Google SRE Workbook](https://sre.google/workbook/error-budget-policy/)。The attempt denominator, ppm thresholds, baseline and recovery target are local synthetic choices. Each enterprise must define its own eligible traffic and observation period before applying operational targets.
