# 往轮回执归档 · Earlier check receipts

[检查任务 / Checks](dispatch.md) · [本机工作区 / Local workspace](local-workspace.md) · [#238](https://github.com/Coff0xc/catchclaw/issues/238)

**已归档只说明原任务收到了有效回执。** 本轮任务、原轮结论、覆盖率、案件、责任人和关单建议都保持原样。本页只使用本机已登记的合成材料。来源标识无法证明真实采集者的身份。演练不连接企业、第三方服务或公网目标。

**Archived means that the original request received a valid response.** The current check, original verdict, coverage, cases, owners and closure advice stay unchanged. This rehearsal uses registered local synthetic exports only. Source references do not authenticate a real provider. No enterprise system, third party or public target is contacted.

## 在工作台核对 · Try it in the workbench

在源码的 `go/` 目录中执行下列命令，或直接启动已解压的 `catchclaw-workbench`。打开终端显示的本机地址。默认内存工作区信任能连接该端口的本机进程，退出即清空。需重启验证时先按[本机操作手册](local-workspace.md)配置独立私有目录 `--state` 和本机访问策略 `--access`。

Run this from the source tree's `go/` directory, or open the unpacked `catchclaw-workbench` executable. Use the loopback address printed by the program. The default in-memory workspace trusts local processes that can reach the port and disappears on exit. For restart tests choose a new private `--state` directory and `--access` policy as described in [Local workspace](local-workspace.md).

```sh
go run ./cmd/catchclaw-workbench
```

1. 在空工作区进入 **检查任务**，点击 **模拟网关变更**。R1 应为 4/5 已核实，`unobserved-mcp` 待补证。先不要点本轮的 **补入样例回执**。
2. 点一次 **立即检查** 得到 R2。也可从空工作区直接 **启用计划**，保持 300 秒，在第六分钟刷新。换轮后在 **往轮回执** 找到 R1，展开 **原任务和证据** 核对任务引用、绑定、路由、版本、来源和证据时间。
3. 在 R1 行点 **归档样例回执**。如已保存原 R1 文件，可在独立演练中点 **归档原回执文件**。确认 R1 显示 **已归档到原轮**、接收时间和耗时。R2 仍有 1 项待补证，覆盖率保持 4/5。原回执文件不得用于本轮的 **导入来源回执**。

1. From an empty workspace open **Checks** and select **Simulate gateway change**. R1 shows 4/5 verified with `unobserved-mcp` awaiting evidence. Leave **Add sample receipt** untouched.
2. Select **Run now** once to issue R2. Alternatively select **Enable schedule** in an empty workspace with a 300-second interval and refresh at minute six. Find R1 in **Earlier checks**. Expand **Original request and evidence** to inspect the request ID, binding, route, revision, source and evidence times.
3. On R1 select **Archive sample receipt**. To try a saved R1 file in a separate rehearsal use **Archive original file**. Check for **Archived for this round**, the local receipt time and the elapsed time. R2 still has one pending item and 4/5 verified. **Import source response** rejects a superseded task ID.

## 两组时钟 · Two clocks

| 字段 / Field | 固定测试 / Fixed test | 含义 / Meaning |
| --- | --- | --- |
| `task.issued_at` | T+0 | 本机派发 R1 / Local issue of R1 |
| `superseded_at` | T+5 min | R2 开始，保留 R1 原任务 / R2 starts and the R1 request is retained |
| `receipt.received_at`, `lag_ms` | T+6 min, 360000 | 本机收到并通过校验，耗时从派发起算 / Local validated arrival measured from issue |
| `task.expires_at` | T+15 min | 到点即拒绝，换轮、接管和重启都不续期 / Exclusive cutoff, unaffected by another round, takeover or restart |
| `receipt.observed_at` | 2026-12-20 12:00 UTC | 合成来源实际观测 / Synthetic observation |
| `task.at`, `task.known_at` | 2026-12-20 12:01 UTC | R1 证据和获知截止 / Original effective and knowledge cutoffs |
| `receipt.known_at` | 2026-12-20 12:02 UTC | 来源补证获知时点 / Later knowledge time of the source export |

手动换轮的本机耗时会不同。缺少派发、换轮、过期、网关生效观测或证据时间时拒绝归档，时间缺失不填零。刷新页面可复查截止时间。提交时服务端再次检查时钟、范围、原请求、当前授权与生效版本。定时器按原规则独立处理超时，归档动作不会额外触发转派。

Manual rounds have different local elapsed times. Missing issue, replacement, expiry, gateway observation or evidence times block reconciliation. Missing times are shown as unrecorded. Refresh to see updated deadlines. The server rechecks time, scope, original request, current grant and revision on submission. The timer handles overdue work independently. Archiving never triggers reassignment.

## 接口和权限 · Interface and access

- `GET /api/checks` 返回 `past_checks[]`、有省略时的 `past_omitted` 和按原任务 ID 索引的 `archive_status`。状态为 `waiting`、`received`、`expired` 或 `unavailable`。只读角色可看引用和状态。获取样例或写入需要操作员或管理员。静态 `--reports` 交付不注册这些路由。
- `GET /api/checks` returns `past_checks[]`, an optional `past_omitted` count and `archive_status` by original task ID. States are `waiting`, `received`, `expired` and `unavailable`. Viewers and reviewers have read-only access. Sample retrieval and submission require operator or administrator access. Static `--reports` delivery does not mount these routes.
- R1 仍在本轮时，操作员可通过 `GET /api/checks/example` 留存整份原始合成命令。换轮后将该文件原样提交给 `POST /api/checks?archive_task=<R1-ID>&archive_round=1`。仅接受 `action=receipt`，ID 必须与所选行相同。另一种方式是获取 `GET /api/checks/example?archive_task=<R1-ID>`，将返回的 `action=archive_receipt`、`archive_round=1` 及完整 `receipt` 一起交给 `POST /api/checks`。原 `POST /api/checks/receipt` 继续拒绝旧任务和归档命令。
- While R1 is active an operator can save the entire original synthetic command from `GET /api/checks/example`. After rollover send the unchanged file to `POST /api/checks?archive_task=<R1-ID>&archive_round=1`. Only `action=receipt` with the selected ID is accepted. Alternatively retrieve `GET /api/checks/example?archive_task=<R1-ID>` and post its complete `archive_receipt` command, including `archive_round=1` and the original `receipt`, to `POST /api/checks`. The original `POST /api/checks/receipt` rejects superseded tasks and archive commands.
- 沿用检查接口的同源、会话、当前授权代次和访问策略。归档只保留核对后的时间、来源运行引用、观测引用和回执摘要。相同回执只记一次，内容冲突、跨范围、授权失效、绑定或版本变更均拒绝。同一来源运行在保留的往轮中只能归档一次。内置样例只代表一批，已归档后其他往轮需独立导出。
- Existing same-origin, session, current `X-CatchClaw-Grant` and access checks apply. The receipt record contains validated timestamps, source run and observation references and a digest. Identical submissions record one delivery. Conflicts, scope or binding changes, invalid grants and changed revisions are rejected. One run can be archived only once in the retained history. The bundled sample represents a single run. Further historical deliveries require independent exports.

## 留存与回退 · Retention and rollback

最多保留最近 128 项换轮时仍缺外部证据的任务。高频手动触发可能使未到期的原任务提前移出，页面显示移出数量。最近 128 条派发事件单独计数。持久日志可按[派发接口](dispatch.md)分段读取，事件引用不能替代原请求。撤权隐藏历史，续授权后可查旧记录，旧任务仍不可提交。旧版 v1 快照没有归档字段时，从下一次完整换轮开始保留，缺失的历史无法补造。

The latest 128 superseded requests missing external evidence are retained. Rapid checks can evict an unexpired request. The page shows the omitted count. The 128-event tail is separate. Persistent events can be paged with the [dispatch API](dispatch.md). An event ID alone cannot reconstruct an eligible request. Revocation hides history. Renewal restores visibility without revalidating old grants. Earlier v1 snapshots without retained requests start recording on the next complete rollover.

升级前暂停计划并停止进程，保留匹配程序、策略和受保护快照。按[工作区恢复流程](local-workspace.md#recovery--恢复)恢复到全新私有目录。回退使用归档前的快照和原版程序，旧版读写新增字段不在兼容承诺内。归档前快照应显示未收，归档后快照应多一条派发事件和一条工作区日志。两者的案件和原件数量一致。不要把两个目录的日志或请求键拼接。

Pause the plan and stop the writer before upgrade. Preserve the matching executable, policy and protected snapshot. Follow [workspace recovery](local-workspace.md#recovery--恢复) into a new private directory. For rollback pair the earlier snapshot with its original binary. Older writers may discard new fields. The pre-archive snapshot shows no delivery. The later snapshot adds one dispatch event and one workspace journal entry, with unchanged case and original counts. Never combine journals or request keys from different restores.

在 `go/` 运行合成测试，包含 12 个并发副本、受监督接管、损坏或缺失字段、撤权、旧快照及真实工作台备份与恢复路径。Run these local synthetic checks from `go/` for 12 simultaneous copies, supervised takeover, changed or missing fields, grant loss, old snapshots and the workbench backup and restore path.

```sh
go test -mod=readonly -count=1 -run '^Test(Archive|ChecksArchive)' ./internal/enterprise/dispatch ./internal/enterprise/workbench
go vet ./internal/enterprise/dispatch ./internal/enterprise/workbench
node --check internal/enterprise/workbench/web/checks.js
```
