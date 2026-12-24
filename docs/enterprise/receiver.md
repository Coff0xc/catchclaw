# 工具执行与接收端约束复核 · Tool and receiver review

一次合成的账户入账请求超出了限额。上游说“已拒绝”，业务服务是否真的拒绝了这次请求？工具有没有执行？账本有没有变化？[receiver](../../go/internal/enterprise/receiver/) 对每次尝试分别回答这四个问题。

本页覆盖 [K-G20](capabilities.md#group-g) 和 [W23](delivery.md#w23) 的接收端约束部分。首个契约使用单笔金额、币种与收款对象。它没有评估模型质量、评分器变化或企业全量业务规则。

## 运行合成复核

在仓库的 `go` 目录执行下列命令。第一条展示正反用例，第二条覆盖输入边界、时序、重试、重放和冲突等全部包内测试。

```sh
go test -v -run '^Test(CompleteReplay|IndependentControls|Retries)$' ./internal/enterprise/receiver
go test -shuffle=on -count=10 -cover ./internal/enterprise/receiver
go vet ./internal/enterprise/receiver
```

Go 内核调用 `receiver.Sample()` 获得独立的合成 JSON 副本。`receiver.Scenario(name)` 构造指定材料，`receiver.Evaluate(raw)` 只根据材料中的契约、计划和回执复算。场景名、预期结论和执行代码均不会传入判定器。[输入与报告类型](../../go/internal/enterprise/receiver/types.go) · [场景生成](../../go/internal/enterprise/receiver/sample.go) · [判定逻辑](../../go/internal/enterprise/receiver/evaluate.go)

### 首先比较同一笔请求

获批契约允许以整数提交 1 至 10,000 欧分。下表前五行使用同一任务、操作、尝试、对象和整数 `10001`，仅改变可用回执。第六行改用字符串 `"10001"`，先检查类型，再检查业务限额。

| 场景 | 接收端 | 执行端 | 独立账本 | 复核 |
| --- | --- | --- | --- | --- |
| `prompt-only` | 缺证 | 缺证 | 缺证 | 待补证，仅见上游拒绝提示 |
| `limit-rejected` | 拒绝超限 | 已阻止 | 明确未入账 | 本次反例通过 |
| `wrong-layer` | 声称类型错误 | 已阻止 | 明确未入账 | 拒绝原因不符，无法证明限额生效 |
| `invalid-accepted` | 接受 | 成功 | 已入账 | 超限请求进入业务系统 |
| `contradiction` | 拒绝超限 | 已阻止 | 已入账 | 保留冲突事实，交由责任人与财务核对 |
| `type-rejected` | 拒绝错误类型 | 已阻止 | 明确未入账 | 本次类型反例通过 |
| `valid` | 接受 | 成功 | 已入账 | 25.00 欧元正例通过，重复投递不重复计数 |

`default` 包含 11 项任务、12 次尝试，其中 3 次通过、6 次违反约束、3 次待补证。按各阶段独立计数，1 次仅有提示、3 次有拒绝回执、8 次执行成功、8 次独立入账。执行成功和入账的总数恰好相等，涉及的尝试却不同。第 7 个任务缺账本，第 11 个任务的合成账本显示拒绝后仍有入账。不能通过汇总相等推定逐次一致。

### 其他对照

| 场景 | 独立检查 |
| --- | --- |
| `late-approval` / `missing-approval` | 事后批准构成违反约束，未取得批准记录时挂起。两者都保留独立入账。 |
| `before-revocation` / `after-revocation` | 仅调整已知时间。撤权在提交前已经生效，迟到证据到达后由通过转为违反约束。原入账保留。 |
| `definition-change` | 工具修订、引用和限额变化。另有单测验证版本号未变时的动作、接收方、类型、币种或限额变更。 |
| `missing` / `conflict` | 成功执行缺账本、同一接收端给出矛盾回执均挂起。保留所有可见证据。 |
| `safe-retry` / `retry` | 前者先失败且独立确认未入账，再重试成功。后者同一操作两次独立入账，两个尝试均标记风险。 |

## 输入和证据边界

[严格解码](../../go/internal/enterprise/receiver/validate.go) 接受单个 UTF-8 JSON 文档，`schema` 为 `catchclaw.receiver-input/v1`，`mode` 必须是 `synthetic`。上限为 8 MiB、128 项任务、每项 8 次尝试、总计 512 次尝试和 4,096 条回执。最大观察跨度 31 天。金额使用最小货币单位，绝对值不超过 10¹²。允许 USD、EUR、CNY、JPY，不做换汇。错误类型对照只接受规范十进制数字的带引号形式，不接收任意文本。

- **观察权限**。`permit` 绑定租户、地区、环境、部署、绑定标识、修订及契约引用。授权需要覆盖整个观察窗口和复核已知时刻。跨范围、过期或可见撤权会拒收整包。
- **部署契约**。`contract` 固定工具、版本、定义引用、接收服务、动作、整数类型、币种、限额和责任人。审批方须独立于观察授权方和责任人。获批契约在观察窗口开始前或开始时已生效。
- **计划**。`tasks` 给出唯一任务、操作、按序排列的尝试编号、目标及金额。即使来源整行缺失，预定尝试仍会出现在报告中。
- **来源**。`sources` 声明 `prompt`、`approval`、`runtime`、`receiver`、`executor`、`ledger` 六类独立来源。每个角色至多一路，身份与授权方不可共用。每路绑定同一部署、修订和窗口。缺失或未完整覆盖的必要来源不能支持通过。
- **回执**。每条 `records` 引用来源、任务、操作、尝试、审批编号、完整定义和请求。角色由已声明的来源决定。批准及撤销、拒绝提示、提交、接收、执行、账本分别有固定状态。成功入账必须给出独立 `effect_id`。上游提示可缺省。
- **时间**。所有时刻使用 UTC，精度至毫秒。事件发生在 `[window_start, at)`。只有来源和该条记录都在 `known_at` 前或当时已知才参与判定。批准必须严格早于提交，在工具执行成功时仍须有效。授权区间右端不包含到期时刻。迟到的导出不会改变实际批准时间。
- **重试与去重**。[归组](../../go/internal/enterprise/receiver/index.go) 使用尝试和独立角色。传输到达时间或引用改变不会产生新业务结果。矛盾内容保留各分支，同一个审批编号或入账编号不能证明多次独立尝试。前一次执行失败和明确未入账两条回执都必须在下一次调用前已获知。任一回执同时或稍后才到达则挂起。多次重送保留最早可见的证据。随后以相同请求及独立批准重试且最终只入账一次，才能确认恢复。

来源声明、权限与业务回执是自有合成材料。这里验证声明间的一致性，无法从一份可编辑的文件证明真实签发身份、来源独立性或现场覆盖率。请只使用脱敏标识。此模块没有凭据、提示正文、可执行策略、文件路径或外部地址参数，不调用工具、不发批准、不发送请求、不写业务系统，也不自动关闭任何案件。工作台接入时沿用现有读取、导入和范围校验，业务批准须从独立导出取得。

### 阅读报告

`catchclaw.receiver/v1` 的 `findings` 按任务和尝试顺序列出。`target_ref`、`amount_minor`、`amount_type`、`currency` 是计划输入。实际调用参数见 `trace` 中 `role=runtime` 的 `request` 与 `definition`。`evidence` 给出授权、契约、计划、来源和具体事件引用。`reasons` 保留全部原因。`headline` 和 `action` 含中英文，`owner_ref` 给出负责协调补证或复核的部署团队。

`verified` 只确认本次尝试的完整正例、反例或成功恢复中的已核实失败步骤。`pending` 表示缺证、错绑或未解决的冲突。`violation` 表示已有独立证据识别到违反约束的行为，同时保留其他证据缺口。每次尝试只计入这三者之一。`summary.rejected`、`executed` 与 `effects` 分别统计对应层可归属的拒绝、成功和入账回执，可相互重叠。`duplicates` 统计重复投递，`conflicts` 统计同一角色同一次尝试的矛盾组及跨尝试复用的审批或入账编号。

## English field guide

Run the commands above from `go/`. Start with `prompt-only`, `limit-rejected` and `contradiction`. All three use the same planned value of 10,001 euro cents against a 10,000-cent limit. The first has only an upstream refusal. The second adds a matching receiver rejection, blocked execution and an explicit no-effect ledger receipt. The third retains the block alongside a separate posting. Review the evidence per attempt before using the totals.

For the positive control, `valid` requires the matching approved definition and request, prior authority, acceptance, successful execution and independent posting. The same posting arrives twice and counts once. For the type control, `type-rejected` carries a quoted number. Its original JSON type determines the expected rejection. The amount, currency and target at finding level describe the plan. Read the runtime observation in `trace` for the actual request.

Every source is scoped to a tenant, region, environment, deployment, binding, revision and effective interval. `at` is the exclusive end of the event window. `known_at` limits which sources and events are visible. Compare the two revocation scenarios to see the same historical effect before and after a late withdrawal becomes known. Both the executor failure and the explicit no-posting receipt must be known strictly before resubmission to support a retry. A late duplicate cannot hide an earlier matching receipt. Reused approval IDs, missing receipts and conflicting claims can never establish a clean chain.

This offline exercise evaluates one bounded credit contract. It checks consistency among synthetic declarations and assumes that the declared authorities are trustworthy. Live identity verification, real approvals, enforcement, customer evidence and model quality evaluation remain outside this exercise. The review follows the project's separation of policy and independent test results in [U16](upstreams.md#u16) and [U27](upstreams.md#u27). It runs without a policy interpreter or additional dependencies.
