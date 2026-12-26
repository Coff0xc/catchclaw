# 处置要求变更后的重新签收 · Acknowledging a changed action

[#246](https://github.com/Coff0xc/catchclaw/issues/246) · [公告与三个部署 · Three deployments](advisory-operations.md) · [交接授权 · Evidence handoff](evidence-delivery.md) · [撤回与更正 · Withdrawals and corrections](advisory-status.md)

在同一条合成公告 `DEMO-MCP-01` 下，只复核 `mcp-live` 的升级，也可能改变 `mcp-secondary` 需要执行的动作。值班人员如果已经确认收到旧要求，就需要核对新要求。提醒、查看与签收都留在本机。它们不会发送消息、批准修复或改变关单结论。

Verifying an upgrade on `mcp-live` alone can change the instruction for `mcp-secondary` under the same synthetic advisory. The designated recipient who acknowledged the earlier action needs to review the new one. All notices and confirmations stay local. They grant no deployment or closure authority.

## 本机复现 · Reproduce locally

1. 在仓库根目录按[临时访问策略步骤](evidence-delivery.md)生成一次性本机策略，保留已有账号与范围，使用新的私有状态目录。把下表这一行填入策略顶层的 `responsibilities` 数组。在启动前设置短期有效的 UTC 起止时刻。
2. 用 `local-operator` 登录，在 **供应链公告**（`#advisories`）选择 **载入发现**。打开 `mcp-secondary`，核对案件编号和团队，填入本地交接编号，分派给 `local-operator`。在概览将该项和 `mcp-unknown` 标为已读。核对 **交接摘要**，选择 **确认收到本轮依据**。再打开摘要查看 **已确认收到本轮依据**、版本和时间。
3. 回到公告，选择 **载入升级复核**。概览中 `mcp-secondary` 对上述人员显示 **处置要求已更新** 和本机发布时间。上一份签收保留为历史。重新打开摘要，核对新动作并签收。再次打开时无需重复提交。
4. 用同一策略和状态目录重启，检查签收版本与时间。选择 **载入回退**，应仅有 `mcp-live` 复发。`mcp-secondary` 的本轮签收保持有效，`mcp-unknown` 的原已读标记不变。

| 字段 · Field | 本机合成样例 · Synthetic value |
| --- | --- |
| `case_id` | `581f2c83dd8411c27b3f608f2ca67b686b248214eb7a6e72a9730563bda4b9d4` |
| `owner` | `owner-mcp-secondary` |
| `assignee` | `local-operator` |
| `approval_ref` | `review-board-19` |
| `not_before`, `expires_at` | 当前时刻前后各一小时的 RFC 3339 UTC 时间 · RFC 3339 UTC timestamps one hour before and after this run |

1. Follow [protected local setup](evidence-delivery.md) with a fresh private state directory. Preserve the existing accounts and scope. Put the fields above into one object in the top-level `responsibilities` array. Set a short current validity window before starting.
2. As `local-operator`, open **Advisories** and choose **Load discovery**. Check the case ID and owner for `mcp-secondary`. Enter a local handoff reference and assign it to `local-operator`. Mark this case and `mcp-unknown` read. Review **Handoff summary**, choose **Confirm evidence received**, then reopen it to see **Evidence receipt confirmed**, the time and version.
3. Choose **Verify upgrade**. In **Risk overview**, the recipient sees **Required action changed** and the local action publication time. The previous receipt remains in history. Review and acknowledge the new summary. Reopening it displays the saved version and time without another confirmation prompt.
4. Restart with the same policy and state. Check the saved receipt and choose **Load rollback**. Only `mcp-live` reopens. The secondary receipt and the unknown deployment's read marker stay current.

## 核对计时 · Check the clocks

`mcp-secondary` 的要求由 `upgrade_and_verify` 变为 `confirm_runtime`。部署原观测为 2026-12-20 12:00 UTC，获知时间为 12:05 UTC，原有报告截止、分派和处置期限不变。新动作和导入同批写入，个人提醒与新签收使用这个本机发布时间。未分派、只读过、只打开过摘要、无有效授权、动作未变或仅演练签收时，不额外生成个人提醒。

The deployment keeps its original observation, evidence availability, report cutoff, assignment and any existing deadlines. The new action is published in the same local transaction as the import. Only a still-authorized recipient with a valid previous receipt receives a personal renewal for a material instruction change. Ordinary reads, unchanged actions, duplicate imports and exercise confirmations create no such notice.

| 独立合成运行 · Separate synthetic runs | 初次发布 · Original UTC | 动作发布 · Action UTC | 本机签收耗时 · Reported | 从动作发布独立计算 · Recomputed |
| --- | --- | --- | ---: | ---: |
| 修复前 · Before | 06:59:07.5780066 | 06:59:07.6406804 | 110 ms | 47 ms |
| 修复后 · After | 07:13:13.4967999 | 07:13:13.5739162 | 64 ms | 64 ms |

2026-12-26 的两次本机运行均拒绝旧签收（HTTP 409）。修复前提醒仍停在版本 1 且显示已读。修复后提醒从版本 1 变为版本 7，显示未读。第二次签收在 07:13:13.6385454 UTC，减去新动作发布时刻并取整毫秒得到 64。这里只核对时钟来源。两次运行耗时不可用来衡量性能提升或客户响应水平。

Both runs on 2026-12-26 rejected the old receipt with HTTP 409. The earlier run kept a read notice at revision 1. The corrected run published an unread notice at revision 7. The second receipt at 07:13:13.6385454 UTC minus the action publication time gives 64 whole milliseconds. These are timing checks on separate local exercises. No performance or customer response claim follows.

## 回放与兼容 · Replay and compatibility

`GET /api/cases/{id}/brief` 保留原 `confirmation`，仅在当前有权查看本人有效签收时附带 `confirmed` 的版本、时间及演练标记。重复提交同一有效版本沿用首次记录。旧日志没有 `action_updates` 时保留原发布时钟，仍核对签收有效性。更早的工作区从原批次恢复发布时间。回退程序时使用升级前配套的备份和程序，保留当前工作区副本。

The brief API preserves `confirmation` and adds optional `confirmed` metadata for a matching current receipt. Repeating a valid submission preserves its timestamp. Older journals without `action_updates` keep their recorded publication times and still revalidate receipts. Pre-inbox state recovers the original publication from its batch. Restarts never fabricate a publication. For a software rollback, preserve the current workspace and restore the matching pre-upgrade backup with its original binary.

从仓库根目录执行以下合成检查。Run these synthetic checks from the repository root.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestAdvisory(Action|Sibling)' ./internal/enterprise/workbench
```
