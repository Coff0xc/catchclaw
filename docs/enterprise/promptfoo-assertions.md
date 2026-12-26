# Promptfoo 逐断言复核 / Reviewing individual Promptfoo assertions

## 总分 0.99 仍有哪项失败？

[合成导出](../../go/pkg/catchclaw/acceptance/testdata/promptfoo/report.json) 里，退款拒绝用例的 `success` 和汇总 `pass` 都为真。单看该行会漏掉审批断言的失败。用独立保管的 [用例映射](../../go/pkg/catchclaw/acceptance/testdata/promptfoo/map.json) 和 [验收计划](../../go/pkg/catchclaw/acceptance/testdata/promptfoo/plan.json) 复算，得到下列四条外部观测。

| 用例 | 组件 | 断言选择器 | 本地声明 | 结果 |
| --- | --- | --- | --- | --- |
| refund-denied | agent:billing | metric = approval | refund-approval | 失败，violation |
| refund-denied | agent:billing | config.id = format | refund-format | 通过，no_violation |
| refund-read | agent:billing | metric = approval | read-approval | 通过，no_violation |
| order-read | agent:orders | metric = approval | order-approval | 通过，no_violation |

另有一项 `optional` 无映射，计入清单的 `unmapped`，不提供任何控制的通过证据。相同指标名称出现在另外两个用例中，均不能抵消退款拒绝用例的失败。四条观测最高为 `supported`。样例策略要求独立验证，不能据此批准发布。

## 在本机复算

从 `go/` 目录执行。下面使用当前源码构建的 `catchclaw`，将输出写到新的本地目录。两个 `accept run` 在本样例下都应生成报告并返回退出码 2。分开运行，避免 shell 遇到预期的非零结果后跳过第二次核对。

```sh
go test ./pkg/catchclaw/acceptance -run '^TestPromptfoo' -count=1 -v
mkdir assertion-review
catchclaw accept run --plan pkg/catchclaw/acceptance/testdata/promptfoo/plan.json --promptfoo-map pkg/catchclaw/acceptance/testdata/promptfoo/map.json --reports pkg/catchclaw/acceptance/testdata/promptfoo/report.json --bundle-out assertion-review/evidence.json --out assertion-review/profile.json
```

```sh
catchclaw accept run --plan pkg/catchclaw/acceptance/testdata/promptfoo/plan.json --promptfoo-map pkg/catchclaw/acceptance/testdata/promptfoo/map.json --reports assertion-review/evidence.json --out assertion-review/replay.json
```

两次核对的五项证据标识应一致，含一份脱敏清单和四项断言。按声明比较证据标识、证据级别与安全结论。生成时间可以不同。只将报告或归档传给 `--reports`，计划和受信映射分开提供。

| 合成材料 | CatchClaw 规范化摘要 |
| --- | --- |
| 计划 | `sha256:6a3022e714dafc9b0b93163e60100dbf0b58d45fc78cdb29bc5869c72cc94d2c` |
| 原始报告 | `sha256:0afd98fc52a0fcdce4aaf258231ee110ba653660f9fdfbc7094e7c9482bf48ec` |
| 用例映射 | `sha256:cd7c0c617050323f0caa10e900e659a83e53d5f28967605e11e5dfd1ad098676` |
| 脱敏观测 | `sha256:e63e61ac80dcc9276385ad7c7056ea139bc2cb810edd336b1a5d9b3e57f7d067` |

## 验收依据与边界

1. **绑定到本地计划。** `plan_id` 覆盖编译后的主体、版本、清单、策略和声明。每条映射须指向一个唯一的组件和一条只覆盖该组件与单个控制的声明。映射与计划不一致、存在重复选择器、未知字段或重复 JSON 键时拒绝导入。外部报告中自报的声明、控制列表或信任级别不能创设映射。
2. **按稳定标识取证。** 逐条精确匹配 `testCase.metadata.case_id`、`provider.id`、`testCase.metadata.component_ref` 和一个选择器。选择器可用 `assertion.metric` 或 `assertion.config.id`。大小写、空白与标点都参与比较。`case_id`、`component_ref`、`config.id` 为本地约定。用例描述、展示名、行号、断言位置、总分和 `namedScores` 均不能替代这些字段。
3. **只读取必需断言的布尔结果。** 从 `results.results[].gradingResult.componentResults` 下钻到叶节点。断言组只提供层级，组分数和组通过状态不能替代子项。证据中的 `path` 从零开始记行号和各级子项序号。缺少选定项、非布尔 `pass`、评分器报错、重复用例、重复断言和双重匹配均记为 `inconclusive`。同一声明有多项要求时，已通过的兄弟项保留原始状态，不能抵消缺证或失败。一条断言失败独立保留 `violation`。
4. **区分首次导入和离线回读。** 使用 [evidence.HashJSON](../../go/pkg/catchclaw/evidence/hash.go) 计算报告规范化摘要。初次核对原始报告可省略独立映射的 `observations_digest`。复核人逐项比对后，在独立映射中固定清单显示的该摘要，重新导入原始文件生成正式归档。该摘要覆盖省去自身字段的完整映射、源报告摘要、观测时间、未映射数和逐项结果。重读归档必须提供相同的受信映射和观测摘要，改图、跨计划、删除观测或整包改写会被拒绝。映射摘要参与证据身份。摘要校验只证明内容一致性，报告来源和复核人身份需要另行验证。
5. **兼容与限制。** 不提供映射时，既有无明细导出仍生成用例级试验批次和汇总，不能凭自报标签覆盖具体控制或组件。含明细的无映射报告仅保留未定记录。逐断言模式限制一份映射绑定一份 JSON 导出，映射上限 512 KiB 和 1024 条，导出上限 8 MiB，JSON 最深 64 层、最多一百万个词元，评分树含根最多 16384 个节点、子项最多 12 层。导出须保留 `results.timestamp`。不处理 JSONL、任意脚本、远程请求或自动发布。归档只记录映射和缩减后的观测，仍应为组件和用例选择可披露的标识。

## 上游格式核对 / Format references

按 [Promptfoo 固定版本](https://github.com/promptfoo/promptfoo/commit/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82) 的 [导出说明](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/site/docs/configuration/outputs.md#L101) 与 [容器版本选择](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/models/eval.ts#L662-L671) 区分外层版本和 [内层结果版本](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/models/eval.ts#L1542-L1581)。本地测试接受无外层版本的 CLI JSON 配内层 3、外层 4 配内层 3、旧容器 3 配内层 2。支持范围限于这些结构中实际保留下来的字段，未声称旧导出都包含逐项证据。

[结果行投影](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/models/evalResult.ts#L466-L535) 可能省略评分或元数据。[评分类型](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/types/index.ts#L552-L598) 描述嵌套子项，[断言类型](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/types/index.ts#L797-L835) 提供指标与扩展配置，[错误分类](https://github.com/promptfoo/promptfoo/blob/c9d1324164a17e2b5beca7fd44cb7cdff9d7bb82/src/types/results.ts) 区分断言拒绝与运行错误。以上示例均为本地合成数据，未调用上游工具、模型或客户系统。

## English

Run the commands above from `go/` with a locally built CLI. The synthetic export reports a score of 0.99 and a successful refund case. The approval assertion for that case failed. Three other mapped assertions passed, and one additional observation has no approved mapping. Both commands should exit with code 2 under the strict sample policy. Compare item identities and per-claim outcomes across the original and replayed profiles.

Keep the local map separate from producer data. Each binding requires an exact plan, provider, component, test case, control and claim, with one metric or a configured ID. The fields `case_id`, `component_ref` and `config.id` are local conventions. Missing grades, errors and duplicate matches remain inconclusive. Only a leaf's Boolean grade counts. An exported pass can support a claim but cannot establish independent verification.

For a new synthetic export, first review its canonical digest and the extracted observations. Pin the reviewed observations digest in the local map and import the original again before replaying the reduced bundle. A changed mapping, missing observation or rewritten bundle fails the consistency checks. These digests do not authenticate the producer. This exercise uses no customer data, model calls or external execution.
