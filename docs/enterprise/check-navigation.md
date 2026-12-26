# 从来源缺证定位本轮检查 · Find the current check for a source gap

[检查任务 / Dispatch](dispatch.md) · [工作区 / Workspace](local-workspace.md) · [#228](https://github.com/Coff0xc/catchclaw/issues/228)

## 在本机复现 · Run locally

在仓库根目录启动一个空的合成工作台。打开终端输出的本机地址。全程保持定时关闭。使用受信任的本机，不接入真实服务或客户材料。

Start an empty synthetic workbench from the repository root. Open the printed loopback address on a trusted computer. Leave scheduling off. Use only the bundled data.

```sh
cd go
go run ./cmd/catchclaw-workbench
```

### 中文操作

1. 打开 **来源同步**（`#feedsync`），点击 **加载合成样例**。五条登记记录与一条清单外线索显示「尚未发起检查」。刷新或跳转不会启动检查。
2. 在 **检查任务**（`#checks`）点击 **模拟网关变更**。确认两条风险、两条符合预期、一条待补证、另有一条待认领。回到来源同步，五个登记入口均可定位本轮任务。
3. 打开 `unobserved-mcp` 的 **查看本轮任务**。合成样例的生效时点均为 UTC 12:01，来源分页到 12:02 才获知，检查任务截至 12:01。两边仍缺独立观测。**案件详情** 使用当前检查返回的工作台链接。记下定位页地址。
4. 从来源同步打开 `candidate-mcp` 的 **查看待认领项**。此处没有案件链接或认领操作。在 **全部检查任务** 显式核对归属并认领，下一轮登记数增至六。原分页仍有五个登记入口，线索标注「检查任务中已认领」。重开旧定位地址会提示重新查看。
5. 在 **来源同步** 中选择 **分页中断** 或 **授权撤销**，点 **运行对照**。独立对照不提供当前任务的定位。返回当前结果，原任务保持不变。单独在检查任务中补入样例回执，可对照旧分页仍缺证、本轮任务已收到回执。
6. 选择 **复核修复**，再选择 **随访复发**。12:21 与 12:31 所在的检查窗口都已变化，初始分页无法再定位本轮任务。从任务列表查看 `support-mcp` 原案重开。撤销检查授权会移除可用定位。续授权需要管理员，续授权后定时仍保持关闭。

### English walkthrough

1. In **Source windows** (`#feedsync`), select **Load sample**. Five registered endpoints and one external lead show **No check has run yet**. Viewing the page never starts a round.
2. Open **Checks** (`#checks`) and select **Simulate gateway change**. Expect two confirmed risks, two expected results, one evidence gap and one separate lead. Return to Source windows. All five registered rows now have a current task.
3. Select **View this check** for `unobserved-mcp`. Both rows have an effective time of 12:01 UTC. The feed was known at 12:02 and the dispatch cutoff is 12:01. Both still lack independent observations. **Case details** follows the current workspace link. Save the comparison URL.
4. Choose **View pending lead** on `candidate-mcp`. This view has no case link or claim action. In **All checks**, verify ownership explicitly. Six endpoints now enter the next round. The feed still lists five, and its lead shows **Already claimed in Checks**. The saved URL will ask you to start again.
5. In Source windows, run **Interrupted export** or **Grant withdrawn** as a comparison. The isolated preview has no task links. Return to the current result. If you explicitly add the sample receipt in Checks, the task can report evidence while the earlier feed still shows a gap.
6. Select **Verify repair** and **Check for recurrence**. The original feed no longer matches the 12:21 or 12:31 check window. Open `support-mcp` from the task list to see the original case reopen. Revoking the check grant removes navigation. Administrator renewal leaves scheduling off.

## 判定与回退 · Matching and rollback

- 工作台只在当前来源结果存在时，给 `GET /api/checks` 附加临时的 `source_navigation`。读取使用既有工作区权限。分页结果和派发快照在同一把读锁内核对，浏览器在打开定位时重新读取。对照页、CLI、原始导出和待办信号不携带定位。
- 定位要求租户、区域、环境、连接器、来源标识及提供方一致，两路来源当期完整且有授权。登记入口还要匹配入口、绑定、路由、责任人、生效版本和当前案件链接。待认领项要匹配独立观测、提供方、归属团队和可认领状态。仅同名、同游标或同批次均不够。样例中同名的 `initial-external` 在两份材料中分别有四条和五条记录。
- 任务在签发后 15 分钟内可定位。更正分页、补入回执、换轮或撤权后，请返回来源同步重新定位。链接不替代授权，不会写入游标、回执、交接、案件或关单建议。直接使用 **全部检查任务** 即可沿用原流程。重启会清除临时来源视图，使用 `--state` 保存的检查与案件仍由原流程恢复。
- The optional `source_navigation` projection is available on `GET /api/checks` only while a current feed exists. Existing workspace read permission applies. One read lock covers both snapshots. Opening a link fetches the current projection again. Previews, CLI results, source files and triage signals keep their existing contracts.
- Both authorized sources must be current and complete. Tenant, region, environment, connector, source IDs and providers must agree. Tasks also require the endpoint, binding, route, owner, effective gateway revision and current case link. A lead needs the corresponding observation, provider, ownership team and an eligible pending state. The sample exports named `initial-external` contain four and five rows respectively. Batch labels and cursors cannot identify the same evidence.
- A task can be located for 15 minutes after issuance. Reopen Source windows after corrections, receipts, new rounds or grant changes. Navigation grants no access and writes no cursor, receipt, handoff, case or closure recommendation. Use **All checks** to continue the existing workflow. Restart clears the transient feed. Checks and cases saved with `--state` recover independently.

## 本机合成测试 · Synthetic checks

在 `go` 目录运行。Run from `go`.

```sh
go test -mod=readonly -count=1 ./internal/enterprise/workbench -run 'TestFeed(Navigation|Sync)'
```

测试涵盖同游标更正、同任务补证、跨范围和版本不符、访问撤销、暂停、重启及只读请求前后日志与任务状态一致。现场身份、来源真实性和生产时效仍需单独验证。

Tests cover same-cursor corrections, receipts on the same task ID, scope and version mismatches, access withdrawal, pause, restart and unchanged dispatch and journal state across reads. Field identity, source authenticity and production timing still require independent validation.
