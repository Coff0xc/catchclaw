# 从 MCP 原案核对调用和实际结果 · Review calls from an MCP case

一个公网入口鉴权变弱，同时其后端 MCP 服务回退到了厂商公告中的受影响版本。哪两个主体有配置权限？谁实际调用了它？哪笔业务已完成、哪次数据传输已确认？从原案进入，依次核对入口或部署、实际调用和独立回执。共同使用服务只能证明关联，不能据此判定攻击成功、数据泄露或实际损失。

A weakened gateway and a component rollback can involve the same service. Inspect each case separately, then count distinct operations across the two cases. A linked operation shows that an approved mapping and matching receipts were available at the specified cutoffs. It does not establish causation, an incident, or a loss.

本演练只接受有界的自有合成 JSON。审批主体、来源独立性和授权区间来自演练声明。本地核对不会验证真实身份、签发审批、调用工具、访问企业系统或改变原案结论。真实环境仍须独立取得授权及可信导出。相关规划见 [#160](https://github.com/Coff0xc/catchclaw/issues/160) 和 [#28](https://github.com/Coff0xc/catchclaw/issues/28)。

## 先跑通一条调用 · Walk through a call

在未加载材料的新工作区显式选择 MCP 演练（`mcp`）。已有案件、分析、调度或历史的工作区不提供覆盖入口。打开 `support-mcp` 或 `mcp-live`，查看责任人、当前修订、补证建议和调用证据。详情中的 `finding_id` 对应实际委托核对记录。原始报告、复核和复发历史保持独立。

In a fresh workspace, choose the MCP exercise explicitly. Start with either case and inspect the linked delegation finding and the independent ledger or delivery reference. In an existing workspace, use the isolated CLI replay below. The exercise never overwrites prior investigations.

| 观察对象 · Subject | 期望结果 · Expected result |
| --- | --- |
| `support-mcp` | 入口 `deployment-support-mcp`，路由 `support-mcp.entry.example`，当前网关 `gateway-v3`。受权映射和两份逐调用路由回执指向 `mcp-live`。 |
| `mcp-live` | `cirrus / catalog-mcp / registry-b`，槽位 `primary`，公告 `DEMO-MCP-01`。回退后 `runtime-rollback / 1.3.0`，不能沿用修复时的 `1.3.1`。 |
| `case-analyst` | 仅配置可达，未确认调用。Configured only. |
| `case-publisher` | `call-0` 有业务回执 `receipt-0` 和传输回执 `delivery-0`。`call-1` 有 `receipt-1`，未要求传输，不借用上一笔回执。 |
| 跨案合计 · Distinct totals | **2 案、2 次调用、2 个已完成业务结果、1 次已确认传输**。Both cases refer to the same two operations. |

两个案件的 `summary` 分别为 `configured=2, observed=1, called=2, linked=2, effects=2, delivered=1, pending=0`。每案前两项按主体计数，接下来的四项按调用计数，最后一项是待补证原因条数。跨案汇总在同一范围和当前投影中按部署键、主体键、任务、操作、调用和委托发现项六项联合去重。核对 [服务端汇总](../../go/internal/enterprise/workbench/linked_cases.go) 和 [工作台影响详情](../../go/internal/enterprise/workbench/web/impact.js)。各案合计不能再次相加。

## 本机离线复算 · Reproduce locally

在仓库 `go/` 目录执行。使用支持原样 UTF-8 重定向的 shell。已安装独立二进制时，可将 `go run ./cmd/catchclaw-workbench` 换为其路径。第一条命令导出演练模板，第二条复算，不读取现有工作区。

```sh
go run ./cmd/catchclaw-workbench --analyze case-impact > case-impact.json
go run ./cmd/catchclaw-workbench --analyze case-impact --input case-impact.json
go test -count=1 ./internal/enterprise/caseimpact
go test -count=1 -run 'TestCaseImpact|TestLinkedCases' ./internal/enterprise/workbench
```

The isolated CLI envelope `catchclaw.case-impact-bundle/v1` uses `mode=synthetic`, four ordinary Go reports in `reports`, the paired `assets` and `delegation` inputs and one `impact` object. The CLI returns `catchclaw.case-impact/v1`. Compare each element of `cases` with `business_impact` in `GET /api/cases/{id}` for an evidence-enabled role on the same reports in the same import order. The workspace-local `artifact` number may differ if the import order changes. The case ID and evidence digest are independent of the display filename.

仅导入 `impact` 子对象时，使用已有 `POST /api/analysis/impact/upload`。请求沿用工作台会话、操作员权限和当前 `X-CatchClaw-Revision`、`X-CatchClaw-Dependency`，不能把 CLI 整包直接发布为工作区分析。目录、委托及相关案件历史均影响依赖修订。读写间任何一个依赖变化均须重新加载核对。重复导入相同结果不产生新变更。原 `--check` 及独立的 [部署影响](impact.md) 分析保留原接口。

## 逐项放行条件 · Evidence gates

1. **原案**。复用原生报告导入器及 `linkAssets`。先核对租户、地域、环境、连接器、绑定和对象。入口须匹配路由和独立外部观测。公告须匹配服务种类、发布方、产品、来源、部署、槽位、公告和实际版本。按最新有效随访取值。完整历史及嵌套基线、回读须同时落在事件和知悉截止时间内。
2. **目录**。有效的姿态来源须有相同负责人、绑定证据、来源责任方、已核实身份及当前修订。公告还要有相同的实际版本。无法从聚合属性区分同来源同资产的多次绑定时挂起。原案中最早到期的证据限制本次关联。
3. **授权**。`catchclaw.case-impact-input/v1` 的 `mapping` 交给原 `impact.Evaluate` 重算。`approvals` 指定案件及完整历史摘要、原始观测和来源批次、目录绑定、后端和受权见证方。申请、观测、有效期和撤回分别检查。批准必须在调用时已经获知，生效区间左闭右开。先前未获知的撤权不会倒改历史复算。
4. **逐笔证明**。`witnesses` 按案件和调用区分，绑定实际时刻、修订、任务、操作、主体、工具、目标、授权、运行观测及映射修订。路由或组件回执须来自获批的独立来源，并在映射确认前获知。每笔业务结果与传输仍由原始委托证据独立确认。只配置可达不会生成调用。
5. **撤回**。一致重投幂等。同键冲突、复用同一回执、未到达、版本错配、过期、撤权或解绑都不产生相应关联。已核实的另一笔可保留。替换目录或委托会清除临时投影。补入原案早期材料会改变该案证据摘要，即使最新决定没有变化，也必须重新核对批准范围。

演练固定范围为 `example-enterprise / eu-demo / prod-sim`。2026-12-20 UTC 12:30 回退观测，12:31 案件复核，12:32 和 12:34 两次调用，12:42 为事件截止，12:55 为知悉截止。跨报告关联依据指定时间复算，不使用浏览器当前时间。每个输入包至多 8 MiB、32 份 Go 报告，映射子对象至多 4 MiB、32 个案件批准和 1024 条见证。拒绝重名键、未声明字段、额外文档、混合范围和非合成模式。

## 反例与可见性 · Negative checks and visibility

在模板副本上做以下修改，每次从相同原始模板开始。只做本机回放。

| 修改 · Change | 验收 · Result |
| --- | --- |
| 令 `impact.approvals` 为 `[]` | 两案均 `unconfirmed`。保留能直接从目录核对的事实，无关联业务或传输。 |
| 删除一个案件中 `call-0` 的见证 | 该案 `partial`，仅余 `call-1`，无确认传输。另一案不受影响。 |
| 把目录组件批次的 `resolved_version` 改为 `1.3.1` | 公告案无法复用 `1.3.0` 的见证，入口仍按独立路由核对。 |
| 复制原有报告和相同见证 | 不得增加任何调用、结果或传输计数。 |
| 重启持久工作区 | 保留原案和可持久材料，移除临时映射。须重新提交并核对才能恢复关联。 |

`linked` 表示给定材料中已核对的关联，`partial` 表示部分证据成立且仍有缺口，`unconfirmed` 表示不能附加跨报告结果。缺失结果不能解读为未发生。缺少可用目录或精确原案时可完全省略该字段。查看角色在该字段内只收到 `state`、数字 `summary` 和双语 `next`。有证据权限的用户可查原报告、责任人、具体调用和证据引用。临时材料不写入工作区日志，日志仅记录分析操作。

A missing link means the available evidence does not support a join. It is never evidence of safety. Viewer projections omit identifiers and raw receipts. Synthetic authority declarations exercise the checking logic only. The application performs no network discovery, account validation, tool execution or production change.
