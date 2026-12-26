# 从首页定位联合巡检待办 · Find an inspection handoff

[#284](https://github.com/Coff0xc/catchclaw/issues/284) · [检查依据](combined-checks.md) · [调度与恢复](inspection-schedule.md) · [分诊清单](triage.md) · [English](#en)

## 找到退款交接

从仓库根目录运行 `go -C go run -mod=readonly -buildvcs=false ./cmd/catchclaw-workbench`，在本机打开终端给出的地址。以下步骤使用全新的合成工作区。不要转发端口。多人使用前先配置[访问策略](local-workspace.md)。

1. 在 **检查任务** 选择 **加入计划并立即检查**。定时开关保持原状。回到 **工作概览**，5 个入口案件、1 条待认领线索与 5 个联合巡检待办分开计数。
2. 点击 **复发或业务异常**。即使原案计数为 0，按钮仍可用。下方单列 1 项巡检待办。搜索 `PAY-421`、`team-payments` 或 `eu-demo`，点开卡片查看本轮退款账本和已展开的证据。超额需要对账，尚不能据此认定损失。
3. 在 **全部待办与观察项** 选择 **来源 → 联合巡检待办** 和范围 `example-enterprise / eu-demo / prod-sim`。按团队或对象搜索。初始有 1 项业务异常、3 项其他确认风险、1 项待补证。缺版本的 `mcp-unknown` 交给 `platform-team` 补证，登记责任人与补证方分别标明。
4. 保留一个旧链接。依次在 **检查任务** 执行下表操作，每次刷新首页核对。旧链接会提示重新选择，任务同名、沿用原编号也不会定位到新证据。**检查任务 → 本次变化** 保留近期交接记录，当前队列只列仍在办的事项。

| 操作 | 当前 | 本轮新增 | 沿用 | 核对重点 |
| --- | ---: | ---: | ---: | --- |
| 加入计划并立即检查 | 5 | 5 | 0 | 退款、权限、组件各有证据窗口 |
| 立即检查 | 5 | 0 | 5 | 轮次更新，原编号保留 |
| 复核修复 | 4 | 0 | 4 | `mcp-live` 待办退出，另两个组件更新证据 |
| 随访复发 | 5 | 1 | 4 | `mcp-live` 使用新编号，其他事项保留首次分派轮次 |

这四轮共 6 次分派、1 次原待办失效、4 次依据刷新。组件版本列入修复集合后仍需独立验证。查看待办不会改变个人已读、人工签收、工单状态、案件处置或调度。其他租户的 `T-17`、临时专项结果和原案各有来源，不能从待办数量推算受影响资产或事故数量。

## 访问边界和失效

- 查看者、复核者、操作员和管理员沿用检查任务的读取权限。查看待办不授予原始导出或修改权限。首页只给出定位所需的附加字段，金额和观测详情留在检查页。网页搜索词不进入链接。
- 暂停定时保留最近有效轮次。使用相同的私有 `--state` 目录和访问策略重启，可再次核对同一份证据。切回 **仅保留入口检查** 或撤销来源授权会移除当前附加待办。管理员恢复授权后需要重新选择计划。无可用来源时不能据此认定零风险。
- 调度失败会暂停展示定位链接。进入新轮次、依据变化或授权失效后，请刷新列表再选。已经打开的页面只反映读取时点。若整个本机工作区被一致回退，仅凭本地链接不能判断回退发生过，需要独立外部基线。

<a id="en"></a>

## Follow a payment from Overview

Run `go -C go run -mod=readonly -buildvcs=false ./cmd/catchclaw-workbench` from the repository root. Open the printed loopback address in a fresh synthetic workspace. Keep the port local and [configure access](local-workspace.md) before sharing.

1. In **Checks**, select **Include and run now**. Scheduling keeps its existing setting. **Overview** shows five ingress cases, one unclaimed lead and five separate inspection handoffs.
2. Select **Reopened or business violation**. A zero case count still allows the one inspection handoff. Search for `team-payments`, `PAY-421` or `eu-demo`. The card opens the exact refund row with evidence expanded. Reconcile the overage before estimating any loss.
3. In **All work items**, choose **Source → Inspection handoffs** and scope `example-enterprise / eu-demo / prod-sim`. One business violation, three other confirmed findings and one evidence request appear. Search for `platform-team` to find the missing version of `mcp-unknown`. Its registered owner and evidence provider have separate roles.
4. Save the current link. **Run now** retains all five assignments. **Verify repair** retires the `mcp-live` handoff and retains four. **Check for recurrence** opens one new assignment and retains the four. Across those four rounds, **Checks → Recent changes** records six assignments, one retirement and four evidence updates. Listing a version as fixed still requires independent verification before closure.

A link from an earlier round asks you to refresh, including when the same subject and assignment ID persist. Pausing the timer preserves the current round. Restart with the same private `--state` directory and policy to recover that publication. Switching to ingress only or revoking the grant clears the lane. Renewal requires a fresh opt-in. A failed update suppresses links until a valid publication is available. An open page represents one read. A consistent rollback of the entire local store requires an independent reference to detect.

## Read contract · 只读接口

`GET /api/home` projects the current additional work under `overview.inspection_queue`. The detailed inspection stays on **Checks**. `GET /api/triage` includes a separate `inspection_queue` summary and paged rows. Use `POST /api/triage` with the existing local session header and access policy to filter without putting the search term into a URL.

```json
{
  "page": 0,
  "domain": "inspection",
  "group": "business",
  "scope": {"tenant_id": "example-enterprise", "region": "eu-demo", "environment": "prod-sim"},
  "search": "team-payments"
}
```

- `opened` and `retained` count work first assigned in this round and work carried forward. A missing counter on an available summary means zero. `unavailable` marks a blocked projection or an explicit request for an inactive source. Ordinary ingress-only responses omit the extension. The manifest-only server provides neither queue nor check routes.
- `cases` and `signals` keep their original denominators. Unfiltered `matched` also includes current handoffs. `gaps` and `unowned` span all sources and may overlap. Subsequent 25-row pages must supply the current `revision`. HTTP 409 requires a fresh first page. Cases, temporary findings, another tenant's `T-17`, tickets, read markers and owner receipts stay independent.
- A handoff link contains only `handoff.id` and `handoff.version`. `GET /api/checks?inspection=<id>&version=<version>` validates both on the same authorized publication. The version binds the current check, plan, scope, grant, round, evidence and assignments. Stale selections return HTTP 409 without substituting a same-name result. Current readers retain their existing check permissions. The local exercise grants no additional access and sends no ticket, acknowledgement, payment or other external request.

普通入口模式不增加字段。激活后，`opened` 表示本轮新增，`retained` 表示沿用，可用状态下省略的计数按 0 处理。`unavailable` 表示暂不可核对。未筛选的 `matched` 包括在办交接，案件和专项总数保持原口径。`gaps` 和 `unowned` 跨来源汇总，可能重叠。每页 25 行，翻页携带 `revision`。详情仅用待办编号和本轮证据版本定位，链接和分页遇到 HTTP 409 均需刷新。仅报告模式没有此入口。

## Local verification · 本机复验

```sh
go -C go test -mod=readonly -count=5 -shuffle=on -run '^TestInspectionTriage' ./internal/enterprise/workbench
go -C go vet -mod=readonly ./internal/enterprise/workbench
```

[合成测试 / Synthetic tests](../../go/internal/enterprise/workbench/inspection_triage_test.go) · [只读投影 / Read model](../../go/internal/enterprise/workbench/inspection_triage.go)

Windows amd64 · Go 1.27.5 · `GOMAXPROCS=2`。六项用例各通过五轮乱序复验，覆盖角色与范围、人工签收、重放与重启、分页与过期版本、不可用状态和并发发布。检查所有待办后，指定签收人计数仍为 0/2。独立签收后再读取仍为 1/2。[浏览器联合巡检验收](combined-checks.md)通过 39 个布局，其中 10 个覆盖新增入口。

The six tests passed five shuffled runs each. They exercise access and scope, independent owner receipts, replay and restart, pagination and stale versions, unavailable results and concurrent publication. Reading every handoff left owner confirmations at 0/2, then 1/2 after an explicit signature. The [combined browser journey](combined-checks.md) passed 39 layouts, including ten for this entry point.
