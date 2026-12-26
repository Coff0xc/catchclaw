# 一轮巡检中的三个独立结论 · Three independent checks

[#265](https://github.com/Coff0xc/catchclaw/issues/265) · [#28](https://github.com/Coff0xc/catchclaw/issues/28) · [计划与范围](../../go/internal/enterprise/inspection/plan.go) · [判定与证据](../../go/internal/enterprise/inspection/inspection.go) · [English](#en)

## 一条权限偏差与一笔超额退款

`returns-assistant` 的实效权限比批准任务宽，交给 `team-returns`。`payments-agent` 权限符合预期，但 `PAY-421` 仍有两笔独立入账。审批允许 160 欧元，两笔为 90 和 85 欧元，超额 15 欧元，由 `team-payments` 处理。没有证据把另一部署的权限变化或 MCP 版本与超额联系起来。

| 2026-12-20 UTC | 权限检查，2 个操作 | 组件版本，3 个部署 | 退款核对，1 个根任务 |
| --- | --- | --- | --- |
| 12:01 | 1 项超权、1 项符合 | 2 项受影响、1 项缺版本 | 2 笔入账，共 175 EUR，超过批准额度 15 EUR |
| 12:21 | 1 项超权、1 项符合 | 1 项受影响、1 项升级至公告修复版本、1 项缺证 | 同一事实，知悉时刻推进 |
| 12:31 | 1 项超权、1 项符合 | 2 项受影响、1 项缺证 | 同一事实，不重复计款 |

- 范围为 `example-enterprise / eu-demo / prod-sim`。[支付材料](../../go/internal/enterprise/inspection/payments.json) 的 `payments-shift` 与 [组件材料](../../go/internal/enterprise/workbench/material/supply.json) 的 `dependency-inventory` 分别授权。其他租户的 `T-17` 无法替代本次退款。入口调度保持独立的覆盖分母。
- 付款按 12:00 的业务截止核对。授权与实效权限快照在 11:50 生效。两次尝试各自核对当时的权限。各轮按当时已收到的导出来计算。模拟输入以导出结束作为最早可见时点。实效快照晚于工具调用时，即使 12:00 的配置表符合，也不据此确认调用时已有权限。保留有独立账本依据的超额发现，列出未决原因，有缺口时不展示完整总额。
- 当前权限和支付检查引用冻结的窗口，过一小时需要新材料。组件检查选择当次生效时刻，逐项验证发布方、来源、产品、绑定、版本、责任人及 `DEMO-MCP-01`。仅选择已批准的三个 `primary` 依赖槽位。另五行不在本次分母内。`fixed` 仅指命中厂商列出的修复版本。建议关单还需独立回读和业务复核。
- 每个数据包最多 256 KiB、32 份导出。拒绝重复来源批次、错误区域、未批准的来源角色或替换的签发方。缺一份已登记的导出时，仅让依赖该来源的结果待核。重新绑定的对象不得继承旧任务或旧负责人。各自保留原有 Go 报告的摘要和有序引用。核查对象不是同一计量单位，不应加总成一个百分比。
- 这是内置的只读合成检查。单独调用该包不会写工作台、派单、访问真实厂商或执行任何业务动作。移除调用即可回退，不改变原有入口、行为和供应链报告。

<a id="en"></a>

## One permission drift and one separate overage

The returns assistant can refund without the required approval. Its team owns the drift. A different deployment, `payments-agent`, has the expected permissions. For `PAY-421` the finance team approved EUR 160. Independent ledger entries of EUR 90 and 85 establish a EUR 15 overage. Neither the other permission drift nor the software version establishes its cause.

At 12:01, 12:21 and 12:31 UTC on 20 December 2026, the two permission checks show one drift and one match. The three registered MCP slots move from two affected and one unknown to one affected, one at a listed fixed version and one unknown, then back. The same two posted refunds appear in all three views. Never sum them across views. Five other supply records are outside this denominator. A listed fixed version cannot close a case.

The synthetic tenant is `example-enterprise` in `eu-demo / prod-sim`. Its separate payment and dependency connectors have preassigned operator registrations. The other tenant's `T-17` cannot contribute to the payment. Evidence becomes visible at its export end in this fixture. The payment and permission window ends at 12:00 and ages out after one hour. The permissions used to substantiate each attempt must be effective at that attempt. A later snapshot leaves the earlier permission uncertain. A confirmed overage with an unresolved permission keeps its reason and suppresses the aggregate amount.

Each bundle permits at most 256 KiB and 32 exports. Reject duplicate runs, scope changes and unapproved authority assignments. Retain omitted targets as pending. Preserve the order of native evidence and the digest of the corresponding Go report. The package has no publication or delivery rights and makes no external calls. Removing this optional evaluation leaves the original reports and stored data unchanged.

## 本机验收 · Local verification

```sh
go -C go test -mod=readonly -v -count=3 -shuffle=on -cover ./internal/enterprise/inspection
go -C go vet -mod=readonly ./internal/enterprise/inspection
```

[逐项比较](../../go/internal/enterprise/inspection/inspection_test.go)覆盖 3 个时点、6 个检查项、20 路并发复算和边界时刻。[反例](../../go/internal/enterprise/inspection/evidence_test.go)包含缺失、冲突、迟到账本，缺批准、权限晚到、版本不符、登记缺项及换绑。Windows amd64、Go 1.27.5 运行三轮，语句覆盖率 91.3%。生产延迟和客户接入另验。

Three local runs used Go 1.27.5 on Windows amd64. Statement coverage was 91.3%. The tests compare native reports across three instants and six items, with 20 concurrent replays. They exercise missing and conflicting transactions, late records, missing approvals, changed permission revisions, absent components, rebound slots and changed tenant. No production performance or customer connection was tested.
