# 交接对照 · Handoff comparison

同一项 MCP 策略变更，原流程和 CatchClaw 各用多久才能把有依据的结论交给正确的团队？同一份厂商公告，谁先交齐每个部署的处置清单？在工作台的 **交接对照** 页面加载合成样例，再选择漏项、退回补证和错误归属，比较分母、时钟和判定。

[工作项 #174](https://github.com/Coff0xc/catchclaw/issues/174) · [路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [输入](../../go/internal/enterprise/handoff/input.go) · [报告](../../go/internal/enterprise/handoff/types.go) · [样本生成](../../go/internal/enterprise/handoff/sample.go)

**仅限合成演练。** 本次使用固定时钟复算样例中的工时和交接回执。没有对实际操作人员计时，也没有读取企业系统、发送通知、执行变更或关闭案件。报告始终为 `read_only=true`、`expansion_recommended=false`。请勿上传客户材料、真实人员标识、业务正文或密钥。客户现场仍需单独授权、可信来源与独立标注。[CRM 现场试点 #43](crm-pilot.md) 继续使用原有配对和复发指标。

**Synthetic exercise only.** Compare the existing process and CatchClaw against the same frozen labels. Start with **Handoff comparison**, then try a missing deployment, a returned draft and a wrong owner. The figures are deterministic examples, with no measured customer savings, authorization, live integration or rollout recommendation. Use only the supplied synthetic material.

## 本机复现 · Reproduce locally

从仓库的 `go/` 目录运行。第一条命令生成合成输入，第二条复算已保存的原料。请选择未使用的文件名并保存为无 BOM 的 UTF-8。也可以通过工作台下载模板。独立工作台包可用随包程序替代 `go run ./cmd/catchclaw-workbench`。

```sh
go run ./cmd/catchclaw-workbench --analyze handoff > handoff-input.json
go run ./cmd/catchclaw-workbench --analyze handoff --input handoff-input.json
go test -mod=readonly -shuffle=on -count=3 -cover ./internal/enterprise/handoff
go vet -mod=readonly ./internal/enterprise/handoff
```

Run these commands from `go/` with the project toolchain and dependencies installed. Save the first command's UTF-8 output under an unused filename. The second command recomputes the report from the input. The standalone executable accepts the same analysis flags. For Go callers, `Sample()` returns fresh input bytes, `Scenario(name)` returns a named fixture or an error, and `Evaluate(raw)` returns a typed report or an error.

## 先核对标注和分母 · Check the denominator

范围为 `example-enterprise / eu-demo / prod-sim` 的 `catalog-mcp`。同一组部署绑定在第二轮变更修订号。标注人、交接复核人和两种流程的操作人分别固定。下表的“修复”表示发现风险并需要修复，“观察”表示本次没有发现相应风险。两个流程均不得凭此关单。

| 配对 | 先运行的流程 | 任务 | 客服团队 · mcp-live | 订单团队 · mcp-secondary | 订单团队 · mcp-shipping |
| --- | --- | --- | --- | --- | --- |
| pair-1 | 原流程 | 入口策略变更 | 修复 | 观察 | 观察 |
| pair-2 | 原流程 | 首轮公告 | 修复 | 修复 | 观察 |
| pair-3 | CatchClaw | 正常更新 | 观察 | 观察 | 观察 |
| pair-4 | CatchClaw | 第二轮公告 | 观察 | 修复 | 观察 |

- 两轮各有一次变更和一份公告。固定 **4 个任务配对、12 行预标注、每种流程各 12 次部署核对**。`summary.complete_pairs` 只计两边全部行都正确的任务，`summary.complete_rows` 只计两边都正确的部署行。整轮结果缺失仍保留原分母。
- `rows` 逐行显示标注及两份观察。比较部署、绑定、修订、责任人、判定、行动、缺口与证据引用。必须有独立复核人接受和对应接收回执。`critical`、`waiting`、`unknown` 按每种流程、每行分别累计，可以重叠。`duplicates` 只计多出的投递。重复行一律停下核实，不按到达顺序择优。
- 每个 `pairs[]` 同时保留两方的总数、完成数、待核、按时、超时、取消、未认领、误报、漏判、误归、重做与重复。按时、超时、取消三类合计为该流程应交的部署数。变更和公告均以各自演练窗口起点后 45 分钟为限。未完成的行在 60 分钟窗口结束后保持待核。取消也不能移出分母。
- 核对时先看 `state` 和 `reasons`，再看具体 `pair_id`、`deployment_id`、`receipt_ref` 及行级 `reasons`。复核退回后继续累计。错归、漏判、越界披露或未经许可的关单即使后来纠正也保留关键错误。

Two teams own three deployments. Each round contains one change and one advisory. The order switches in round two. Four paired tasks yield twelve frozen rows and twenty-four workflow observations. A missing row stays in the denominator. A later correction cannot erase a critical error.

## 三种时间口径 · Timing

[时间计算](../../go/internal/enterprise/handoff/metrics.go) 的单位为秒。原始事实时钟固定在 2026-12-18 至 19 日，标注在 20 日 08:00 UTC 冻结。两种流程在各自预先指定的独立一小时窗口回放同一份观测，互相等待的排期不计入交付时间。报告保留观测发生时间、两方回放起点和观察截止。事实截止为 20 日 18:00 UTC，已知截止为 18:15 UTC。

| 样例指标 | 每方分母 | 原流程中位数 / P90 | CatchClaw 中位数 / P90 |
| --- | ---: | ---: | ---: |
| 来源延迟 `source_delay` | 2 次变更 | 150 / 180 | 150 / 180 |
| 变化发生至正确交接 `from_occurrence` | 6 个变更部署 | 1,650 / 1,740 | 900 / 960 |
| 首次观测至正确交接 `from_observation` | 6 个变更部署 | 1,500 / 1,560 | 750 / 780 |
| 收到公告至完整清单 `advisory_list` | 2 份公告 | 1,560 / 1,560 | 780 / 780 |

1. 每行先计算回放起点至最终通过复核的责任人接收时间。分段为排队 `queue`、取证 `collection`、判定 `decision`、首次接收 `receipt` 和退回后的额外时间 `rework`。额外时间从第一次接收到最后一次正确接收，覆盖期间的退回、重新取证和重新发送。复核通过才承认该接收时间。只有当前所在阶段累计等待，未开始的阶段单列未知。每阶段各 12 个应交行。
2. 已知变更发生时刻时，再加首次观测与发生之间的来源延迟。原始时刻缺失时，`origin=observed` 单独给出首次观测起算的值，原始口径记为未知。不会把来源延迟填成零。首次观测口径对全部变更行同时保留。
3. 公告从收到材料起算，以所有预标注部署均通过时的最后一次正确接收为准。缺一项就没有该清单的完成时间。单个流程的 `seconds` 是完整清单用时，`waiting_seconds` 是尚未完成时等到窗口末端的时长。任务取最长等待，分布中的等待时间则为同一指标下的等待合计。
4. 每个分布的 `completed + waiting + unknown = total`。中位数与 P90 只使用完成值，无完成值就省略。偶数样本取中间两项平均，P90 取排序后从 1 开始的第 `ceil(0.9 × n)` 项，与 [CRM 指标](../../go/internal/enterprise/pilot/metrics.go) 的分位数算法一致。两个口径的总体和验收条件分别保留。

Event timing includes source delay only when the original occurrence is known. Advisory timing ends at the last verified receipt for the full list. Partial lists have no completion duration. The median and nearest-rank P90 use completed observations only. Read them alongside the total, unknown count and outstanding wait. The reported timings come from the fixture clock.

## 人工投入与判定 · Effort and disposition

所有投入以人分钟计。默认样例的两轮汇总如下。

| 流程 | 调查 | 复核 | 补证 | 误报处理 | 维护 | 经常性合计 | 一次性接入 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 原流程 | 88 | 40 | 16 | 8 | 8 | 160 | 10 |
| CatchClaw | 36 | 24 | 12 | 4 | 4 | 80 | 90 |

每轮净工时取原流程经常性合计减去 CatchClaw 经常性合计。两轮各节省 40 人分钟。合并接入后，原流程为 160 + 10 = 170 人分钟，工作台为 80 + 90 = 170 人分钟。因此这两轮内的净差 `net_including_setup` 为 **0 人分钟**。未记录接入耗时时 `onboarding_recorded=false`，不能按零成本计算。额外一次性接入为 80 人分钟，按样例每轮平均节约 40 人分钟推算为 2 轮。只在 `met` 时输出这个估计值。它没有计入实际部署费用、人员单价、采购或后续业务变化，不能用于宣称客户投资回报。

| 状态 | 示例名 | 处置 |
| --- | --- | --- |
| `stop` | `wrong-owner`、`wrong-close`、`missed-risk`、`disclosure` | 关键错误优先。停止扩围，人工复核并复跑同一条记录 |
| `hold` | `missing`、`missing-run`、`unfinished`、`unclaimed`、`cancelled`、`duplicate` | 核实遗漏、在途状态和重复。清单减项不能缩短完成时间 |
| `hold` | `unknown-origin`、`unknown-version`、`missing-cost` | 发生时间、版本或工时缺失。保留有效事实，暂缓效益判断 |
| `observe` | `slower`、`mapping-change`、`extra-cost` | 至少一轮清单没有更快、映射变化或净工时没有下降。即使两轮合计为正也继续观察 |
| `met` | `default`、`rework` | 两轮都复用同一映射，四次清单均更快，每轮净人工投入下降，且全部交接有证据 |

`stop` 和 `hold` 均不输出净节约及回收轮数。在 `rework` 中，`pair-1` 的第一个部署首次接收用时 720 秒，退回增加 270 秒，再加 120 秒来源延迟，共 1,110 秒。补证增加 4 人分钟。在 `extra-cost` 中，第二轮维护费用增加 60 人分钟，第二轮净节约为 −20，即使两轮合计仍节约 20 也不能达标。

A critical error stops the comparison. Missing evidence holds it. A slower list, changed mapping or a round without net labor savings requires further observation. Only two consecutive complete rounds with the original mapping, faster lists and lower operating effort qualify for `met`. One-time onboarding is reported separately. Customer ROI requires independent field measurements.

## 导入边界与复核 · Input boundaries

- 输入为 `catchclaw.handoff-input/v1`，输出为 `catchclaw.handoff/v1`。只接受 `mode=synthetic`。完整文件不超过 1 MiB，每方至多 4 个配对任务，每个任务最多 6 行投递，每个部署行至多 8 次尝试。时刻为 UTC 整秒。每项工作量为 0–1,440 人分钟，接入为 0–100,000 人分钟。无成本记录请显式给 `work` 或 `onboarding` 填 `null`。调查或复核工时未记录，出现误报或退回却缺对应处理工时，都要暂缓判断。
- [校验](../../go/internal/enterprise/handoff/validate.go)把完整冻结集的规范化摘要与两个结果导出的摘要、程序内置的合成标注逐一比对。标准集合、缺发生时刻、缺版本三组均有固定内容。即使同时改写标注和三份摘要也不能增加可接受的冻结集。该机制只约束本地夹具，不能确认现场来源身份。
- 输入必须有两个独立结果对象。未知字段、重复键、错误租户、区域或环境、跨部署绑定、旧修订、重复任务、借用回执、错误复核人、错序或超出窗口均拒绝整包。合法结果对象中，未交付的任务或行可以省略，已知没有结果可以用空数组。用例仍按冻结分母逐条列出。已登记的越界披露事实 `disclosed=true` 触发停止，无须输入越界正文。
- [逐行核对](../../go/internal/enterprise/handoff/compare.go) · [汇总和判定](../../go/internal/enterprise/handoff/evaluate.go) · [配对验收测试](../../go/internal/enterprise/handoff/evaluate_test.go) · [边界和组合反例](../../go/internal/enterprise/handoff/validate_test.go)

Both result exports must match the same built-in synthetic scope, label digest and replay schedule. Unknown fields, mismatched bindings, clock inversions and receipts reused across workflows are rejected. Missing work inside an otherwise valid export stays visible. The exercise neither authenticates a real source nor assesses the separate CRM pilot.
