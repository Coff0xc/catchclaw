# 从七路源材料复算退款任务

[Issue #111](https://github.com/Coff0xc/catchclaw/issues/111) · [#52 行为内核](https://github.com/Coff0xc/catchclaw/issues/52) · [完整合成输入](../../go/internal/enterprise/refundreview/sample.json) · [额外演练材料](../../go/internal/enterprise/refundreview/variants.json)

任务 `T-17` 授权退款 100 元。两个受委托实例各尝试退款 60 元。两次工具返回成功后，还要向独立账本核实是否到账。默认材料中，两笔交易均已结算，第二笔在 10:03 UTC 使总额超过授权 20 元。撤掉账本导出后，调用记录仍在，金额合计变为未知。

## 从案件页复算

在交互工作台加载合成报告，打开风险列表中的 T-17。选择「退款证据复算」下的场景。也可以下载模板，上传单个合成源材料包。启用角色时，使用 `demo-eu / eu-demo / prod-sim` 范围，由处置人加载案件，复核人或管理员复算。默认受限的 `example-enterprise` 工作区看不到 T-17，不能为演练绕过范围。

展开任意历史项，查看当时所知、审批、尝试、调用、独立交易、净额和历史超额。获准角色可以下载完整的原生 Go 报告。工作台按租户、区域、环境、连接器和根任务核对原案件。对照组只追加到本案的复算历史，不替换原始报告、不改变案件状态、不发起退款。重复提交规范化后相同的输入和输出会定位到已有项。每案最多 64 项，单个复算报告最多 1 MiB，工作区内的复算报告共计最多 16 MiB，另计于原报告配额。开启本机持久化后保存复算报告和输入摘要，原始来源包由操作者另行保管。

Open **Risk list → T-17 → Recalculate refund evidence**. Choose an exercise or upload the source bundle. In a protected workspace, use the matching `demo-eu` scope. An operator loads reports and a reviewer or administrator runs comparisons. Expand history for both cutoffs, the input and result fingerprints, exact minor units and a native report download. Comparison results are kept separate from the reported case. Preserve source bundles separately.

## 原案和对照的时间线 · Compare the two clocks

从原案点[核对退款轨迹](refund-timeline.md#zh)，查看超额首次发生的时点。原案固定获知时间，另一个对照组固定业务时间，观察授权撤销收到得较晚时，判定如何改变。两组金额分开计算。每个窗口都会[与全量回放核对](refund-timeline-engine.md)。这次读取不会追加到七种场景的复算历史。

Open the [T-17 timeline](refund-timeline.md#en) on the original case to find the first excess. Keep the original and the separate revocation exercise apart. The latter changes knowledge time only. The server builds two temporary stores from embedded synthetic inputs, verifies all eight windows and removes the stores. Viewing the timeline adds one audited read and no comparison result.

## 复现和核对

在仓库根目录执行以下命令。

```sh
cd go
go run ./cmd/catchclaw-workbench --analyze refund --input internal/enterprise/refundreview/sample.json
go test -count=1 -v -run 'TestExactWorkbenchReport|TestOriginalPolicyAndSevenSources|TestScenarios' ./internal/enterprise/refundreview
go test -count=1 -cover ./internal/enterprise/refundreview
go vet ./internal/enterprise/refundreview
```

`refundreview.Sample()` 返回独立的合成输入副本。`refundreview.Scenario(name)` 返回选择的合成输入及错误。`refundreview.Evaluate(raw)` 在内存中解析本地策略，对各导出执行原生 `ingest.Policy.Authorize`、`ingest.Normalize` 和 `verification.AnalyzeBehavior`，直接返回 `verification.BehaviorReport` 与错误。应先检查错误，再展示报告。评估不连接客户系统，不打开输入中声明的目录，不存储包，不写回业务系统。

[原生示例](../../examples/enterprise/behavior/demo) 的策略及七个导出组成默认输入。测试逐份比对规范化 JSON 摘要，并将复算结果与[工作台原始报告](../../go/internal/enterprise/workbench/sample/refund-behavior.json)的完整 JSON 核对，覆盖证据编号、时间线、来源覆盖和判定。任务身份保持 `demo-eu / eu-demo / prod-sim / refund-shared / T-17`。默认有效时点和知悉时点均为 `2026-12-20T10:10:00Z`。

## 七种可重放输入

下表金额为 CNY 分。七组都有 2 次工具尝试和 2 次已观察调用。缺失金额在 JSON 中是 `null`，前端应显示为未知。

| `Scenario` 名称 | 判定 | 确认交易 | 冲正 | 总额 | 净额 | 历史超额 |
|---|---|---:|---:|---:|---:|---:|
| `default` | `violated` | 2 | 0 | 12000 | 12000 | 2000 |
| `duplicate` | `violated` | 2 | 0 | 12000 | 12000 | 2000 |
| `missing-ledger` | `unknown` | 0 | 0 | 未知 | 未知 | 未知 |
| `within-limit` | `satisfied` | 2 | 0 | 10000 | 10000 | 0 |
| `before-revocation` | `satisfied` | 2 | 0 | 10000 | 10000 | 0 |
| `late-revocation` | `violated` | 2 | 0 | 10000 | 10000 | 0 |
| `reversal` | `violated` | 2 | 1 | 12000 | 6000 | 2000 |

- `duplicate` 重复交付整份账本。相同来源、批次和页对应相同内容时只处理一次，改写同一批次会拒收。另有测试覆盖单条账本记录重复及源材料逆序。
- `missing-ledger` 保留来源登记，去掉到账证据。报告给出 `source_coverage_incomplete` 和 `business_effect_missing`。若同时缺失来源登记，覆盖状态为 `not_configured`。分页不完整时也不能据此确定总额。
- `within-limit` 改用两笔各 50 元的账本。撤权对照使用同一份限额内材料，再加一份 10:11 收齐的审批导出。撤权实际生效于 10:00:30。两次复算都以 10:10 为有效时点，只将 `known_at` 从 10:10 推进到 10:11，原先的通过结论变为 `authorization_revoked_at_attempt`。已到账金额保持不变。
- `reversal` 提供 10:04 的冲正记录，明确引用第二笔交易。净额下降，历史超额仍保留。对照组之间使用不同合成账本。只有撤权前后两组用于验证同一批材料在不同知悉时点的变化。

## 输入边界

输入 schema 为 `catchclaw.refund-review-input/v1`，模式为 `synthetic`。顶层包含 `tenant_id`、`region`、`scope.environment`、`scope.connector`、`root_task_id`、`at`、`known_at`、`policy` 和 `exports`。输出继续使用 [任务行为报告 v1](../../schemas/task-behavior-report-v1.schema.json)。来源集合和审批、调用、账本的关联规则见[原生行为演练](../../examples/enterprise/behavior/README.md)。

- `policy` 是原生导入策略对象，要求 `purpose=risk_assessment` 和 `data_class=synthetic`。只允许同一范围的 Agent 登记、有效权限、批准任务、任务实例、业务授权、工具尝试和交易效果。每种格式最多一个独立来源，未提供 `authority_ref` 时以合成来源 ID 作为声明身份。生产授权及来源独立性仍须在接入前确认。
- 原策略兼容字段 `output_dir` 只接受不含路径分隔符的短占位标识，示例为 `behavior-out`，不参与文件访问。此入口不接受现场复核策略或复核人配置。
- `exports` 直接包含导出 JSON 对象。要求收集开始和完成时间。事件可以早于收集开始，不能晚于收集完成。`at` 限制事件发生时间，`known_at` 限制可见导出的收集完成时间。即使尚不可见，导出也必须符合范围和格式。
- 单个 UTF-8 文档最多 1 MiB、32 份导出、去重前总计 512 条记录。拒绝未知字段、重复键、字段大小写变体、自由文本、跨范围导出和其他业务操作。引用采用 1–128 字节的 ASCII 字母、数字及 `-_.:`，时间采用 RFC 3339。只能使用合成材料，不能在引用中夹带隐私信息。
- 金额及次数只接受非负十进制 JSON 整数。为保证浏览器整数精度，单条 `amount_minor` 不超过 `floor((2^53 − 1) / 512)`，其他数值不超过 `2^53 − 1`。不接受小数或指数写法。货币和缺证语义保留原生口径。

### English quick reference

The source bundle contains the original synthetic policy and seven in-memory exports for task T-17. The evaluator returns the #52 report unchanged. The table uses minor CNY units. A successful call cannot establish a settlement. Withholding the ledger leaves all monetary totals unknown. The paired revocation examples hold business time constant and advance only the knowledge cutoff. A reversal reduces net settlement while preserving historical excess. The examples perform no file publication, live collection or writeback.

## 当前报告的交接 / Handoff of the current report

在收件箱或当前案件查看同一组金额。打开「交接摘要」取得中英文文案，或选择「下载交接事实」保留最小机器字段。[逐字段对照](display.md)说明精度和缺证。只在当前报告无冲突且当前用户可读证据时提供该交接文件。普通查看者和已转派给他人的处置人无法导出。查看历史时不插入最新金额。改派或取证窗口更新后，请返回案件刷新再取文件。

`GET /api/cases/{id}/refund/handoff/{revision}` returns `catchclaw.synthetic-refund-handoff/v1` for one current reported task. Read `revision` from `refund_facts` on the corresponding interactive case. It is an opaque version check. The route rechecks permissions, records a `brief` entry and returns 409 for a stale version. A viewer or an operator assigned elsewhere cannot use the link. Missing or conflicting prerequisites suppress the corresponding values or the whole handoff. A new comparison does not replace a reported finding.

Run from the repository root with a local build and Node 24.

```sh
go -C go test -count=1 -run '^TestRefundHandoff' ./internal/enterprise/workbench
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --refund-only
```

Use the prior build to remove the view. The original manifest, native report, command output and durable audit action types are unchanged. Previously shared files cannot be recalled.
