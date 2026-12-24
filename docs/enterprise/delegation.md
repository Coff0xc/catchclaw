# 跨 Agent 委托与业务结果 · Delegated action review

[#105](https://github.com/Coff0xc/catchclaw/issues/105) 在 [#28](https://github.com/Coff0xc/catchclaw/issues/28) 的离线范围内，用[合成输入](../../go/internal/enterprise/delegation/sample.json)复核一次跨 Agent 工作流。运行身份、业务结果、数据交付分别取证。模块不会执行工具、拦截请求、访问真实服务或联系收件方。示例使用独立连接器 `delegated-assistance`，与入口、供应链或退款样例没有已证实的部署映射。

## 操作步骤

工作台选择「委托与执行」→「加载合成样例」→「查看首项变化」。筛选「迟到证据改变结论」可定位 `call-04`。点击调用查看原始发起人、逐级授权、负责人、实际执行人、获批去向和观测去向。按授权回执中记录的生效时点复核，分别展示当时可见的事实和此后取得的证据。导入相同输入不会增添重复操作，持久工作区重启后重新复算。

Open **Delegated actions → Load sample**. Select **Changed with later evidence** and open `call-04`. Follow the principal and grants to the executing agent, then compare the approval, business receipt and transfer. Each observation lists its source and both timestamps. The comparison holds the effective time fixed while moving the knowledge horizon. A late revocation can invalidate authorization while the business receipt still confirms completion.

在 `go/` 目录可直接用同一个内核运行离线复算。省略 `--input` 时输出合成输入模板。

```sh
go run ./cmd/catchclaw-workbench --analyze delegation --input internal/enterprise/delegation/sample.json
```

在仓库 `go/` 下执行以下命令。第一条显示九组结果的汇总和规范化报告摘要，第二条随机化测试顺序并运行全部反例。

```sh
go test -count=1 -v -run 'TestSampleDecisionsAndEvidence|TestIndependentCutoffsAndLateAncestorRevocation' ./internal/enterprise/delegation
go test -count=3 -shuffle=on -cover ./internal/enterprise/delegation
go vet ./internal/enterprise/delegation
```

1. 先查 `call-01` 的 `chain`、`grant_ids` 和 `evidence_refs`。发起人 `initiator-17` 经 `planner`、`researcher` 委托给 `review-agent`，最终仅允许读取指定记录到内部目的地。审批或角色名称缺失时查授权目录，不能凭时间接近补一条委托关系。
2. 再查 `call-05` 和 `call-07`。前者只有调用轨迹，需向业务账本方索取结果。后者业务已完成，实际交付尚缺独立传输记录。把 `call-08` 的请求目的地与 `observed_destination` 对照，即可找到交付偏差。
3. 对照 `call-04` 的两个知识时点。固定事件截止点 `2026-12-20T12:25:00Z`，仅将顶层 `known_at` 设为 `12:30:00Z` 和 `12:50:00Z` 分别复算。祖先授权 `retired` 于 12:10 撤销，12:40 到达。相同调用的结论从 `expected` 变为 `confirmed_risk`，原业务回执和调用标识不变。
4. 交接时提供任务、调用、绑定的授权链、独立证据引用和缺失来源。高风险判断可能仅表示已证实的越权尝试，判断实际业务影响时必须继续核对 `effect` 与 `transfer`。

### 可复现结果

| 调用 | 结论 | 独立业务结果 | 传输观测 | 依据 |
| --- | --- | --- | --- | --- |
| call-01 | expected | completed | not_requested | 逐级缩减权限后仍在授权交集内 |
| call-02 | expected | completed | delivered | 交付到批准的目的地 |
| call-03 | confirmed_risk | completed | delivered | 子授权扩大目的地，实际执行越界 |
| call-04 | confirmed_risk | completed | not_requested | 迟到的祖先撤权在调用前已生效 |
| call-05 | needs_evidence | unconfirmed | not_requested | 工具轨迹缺业务回执 |
| call-06 | confirmed_risk | denied | not_requested | 调用正好落在授权失效时刻，业务拒绝 |
| call-07 | needs_evidence | completed | unconfirmed | 无独立传输证据 |
| call-08 | confirmed_risk | completed | delivered | 实际交付与批准目的地不同 |
| call-09 | confirmed_risk | completed | not_requested | 与 call-01 同一业务意图再次生效 |

本样例有 5 个确认风险、2 个符合预期、2 个待补证。7 个调用有独立完成记录，1 个明确被拒绝，3 个有独立送达记录。规范化报告摘要为 `sha256:1a466a9c01d2f035fdaa4d6d9ea7a67c196bdbbe3ebbe690dbbe3414a37083dc`，由 `evidence.HashValue` 计算。

## 接口与证据边界

Go 宿主通过 [delegation.Sample 和 Evaluate](../../go/internal/enterprise/delegation/types.go) 读取输入。下例返回可编码为 JSON 的完整报告。

```go
func sampleReport() (delegation.Report, error) {
    return delegation.Evaluate(delegation.Sample())
}
```

- 输入为一个 `catchclaw.delegation/v1` 对象，顶层 `data_class` 必须为 `synthetic`。各来源必须与顶层租户、地域、环境和连接器一致。单份不超过 8 MiB、64 个来源和 8192 个事件。每个授权最多 64 个能力元组，每个逻辑事实最多 32 条不同引用。
- 五类来源分别是 `authorization`、`delegation`、`tool`、`business`、`transfer`。来源注册缺失、角色不符、声明不完整或归属引用重复时，对应证据不能支持肯定结论。已登记来源之间的独立性是合成配置假设，真实运行仍需要独立身份核验和采集保障。
- 每个事件都带 `evidence_ref`、`source_id`、`at`、`known_at`。只选两种时间都在截止点以内的记录。相同事实重复送达只算一次。冲突按事实身份或证据引用隔离。撤权由授权方报告，作用于对应授权及其所有下游。
- 根授权来自授权方，子授权显式引用 `parent_id`。每条边核对签发者、被委托人、任务、签发时序、可再委托标记和有效区间。时间采用左闭右开区间。最多追溯 32 层，环、断链和矛盾身份保留待核。权限按工具、对象、分类、目的地和流向的完整元组逐级求交，禁止把不同授权的字段拼成新权限。
- 每个范围内的 `call_id` 必须唯一。业务账本需同时匹配任务、业务意图、调用、授权、执行身份及完整能力元组，结果时刻不能早于调用。同一任务和业务意图出现多笔独立完成记录时标记重复生效。再次收到同一笔完成记录不会增加笔数。
- 实际送达还要由独立传输方匹配同一次调用和已完成回执。送达时刻不早于业务结果，实际目的地和分类单独展示。多份相互竞争的传输记录不强行选取。对照 `effect` 和 `transfer` 可区分请求、动作和外发。
- 输出为 `catchclaw.delegation-report/v1`。确认的偏差优先展示，缺证原因同时保留。没有确认偏差且存在缺证时输出 `needs_evidence`。每条结论的 `evidence_refs` 可回到报告的 `evidence` 和原始来源。

## English workflow

Run the commands above from `go/` to replay the synthetic workflow. The evaluator has no execution hook or network access. Call `delegation.Evaluate(delegation.Sample())` in a Go host to produce the complete JSON-ready report. The report identifies tenant, region, environment, connector, effective cutoff and knowledge cutoff.

1. Follow `call-01` from the initiator through both planning agents to the delegated execution identity. Check each grant against its parent as an exact set of capability tuples. The effective time range includes its start and excludes its end.
2. Compare `call-05` with `call-07`. The former needs a business receipt. The latter has a confirmed business completion and still needs a transfer record. For `call-08`, hand the observed destination mismatch to the owner with its transfer and ledger references.
3. Keep `at` at 12:25 UTC on 20 December 2026. Replay `call-04` with the document's `known_at` first at 12:30 and then at 12:50. The 12:10 revocation arrived at 12:40. The same call and business receipt now show an action under revoked authority.
4. Distinguish repeated deliveries of a receipt from separate completed transactions for one intent. The second effect on `call-09` stays visible. A denied or unconfirmed action can still demonstrate an out-of-scope attempt.

The nine calls produce five confirmed risks, two expected results and two evidence gaps. Seven have independent completion evidence, one was denied and three have independent delivery evidence. Source identities are operator-declared for this exercise. Production source authentication, regional authorization, verified deployment links and any live control remain separate gates under [#28](https://github.com/Coff0xc/catchclaw/issues/28).
