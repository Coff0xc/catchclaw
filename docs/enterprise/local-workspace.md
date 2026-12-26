# Local workspace operations · 本机工作区运维

## Start / 启动

From the repository root, build the standalone program. The Windows file extension is `.exe`. All web assets are embedded. Open the exact loopback address printed by the process. Use Ctrl+C to stop.

从仓库根目录构建独立程序。Windows 使用 `.exe` 后缀。程序内置网页，打开终端显示的本机地址即可。按 Ctrl+C 停止。

```sh
cd go
go build -trimpath -o catchclaw-workbench ./cmd/catchclaw-workbench
./catchclaw-workbench
```

- Without options, one trusted local operator gets an empty, in-memory synthetic workspace. Selecting [Compare refund timelines](refund-timeline.md#en) uses two private temporary databases of embedded synthetic events and removes them before returning. If the process is forcibly terminated, temporary files may remain. The general CLI forwards `catchclaw risk workbench` to the same code.
- `--reports internal/enterprise/workbench/sample` is a separate read-only manifest. Add `--check` for the original JSON shape. Neither option opens stored state.
- `--state ./local-work` persists original bytes, runs, assignments and the action journal in a directory. Use a private directory outside the repository on a trusted disk.
- The process binds only IPv4 loopback. All local processes able to connect are trusted **unless** you enable access control. Do not expose the port through forwarding, a proxy or an external interface.

默认工作区在内存中，退出清空。单独选择[核对退款轨迹](refund-timeline.md#zh)会在系统临时目录建立两个仅含内置合成事件的私有库，结束后清理。进程被强行终止时可能有残留。旧的清单入口仍只读，`--check` 继续输出兼容 JSON。`--state` 选择持久目录。请选择仓库之外、仅本机授权用户可读写的路径。未开启访问控制时，能够连接本机端口的进程均具有完整权限。不要转发端口或向网络发布服务。

## Optional access / 按范围授权

```sh
./catchclaw-workbench --init-access ./access.json
./catchclaw-workbench --access ./access.json --state ./scoped-work
```

The first command creates a new policy and displays four randomly generated temporary tokens once. It refuses to overwrite a file. Protect the terminal and its scrollback. Keep tokens out of URLs, source control, screenshots and issue comments. The browser sends a token in a request header and keeps it only in page memory. Refresh or sign out to clear it. The policy stores digests and an absolute expiry 24 hours after bootstrap. The server reads the policy again on every protected request. Mark an entry `"revoked": true` or remove it to deny subsequent requests. Previously displayed or downloaded information cannot be recalled.

初始化命令创建新策略并一次显示四个随机临时令牌，请妥善保管终端内容。令牌有效期 24 小时，网页刷新或退出后清除。令牌不得放进链接、源码、截图、Issue 或证据中。服务端对每次请求重读策略，将对应条目的 `revoked` 设为 `true` 即可撤销后续访问。已显示或下载的内容无法收回。

| Role / 角色 | Read cases | Original reports | Import and handoff | Recompute | Activity log |
| --- | --- | --- | --- | --- | --- |
| viewer 查看 | ✓ | | | | |
| operator 处置 | ✓ | ✓ | ✓ | | |
| reviewer 复核 | ✓ | ✓ | | ✓ | |
| admin 管理 | ✓ | ✓ | ✓ | ✓ | ✓ |

Default scope is `example-enterprise / eu-demo / prod-sim`. Set `--tenant`, `--region` and `--environment` **during initialization** to choose another. The default scoped sample includes nine reports and thirteen cases. The separate refund tenant stays outside this workspace. A mixed manual upload fails as a unit. A scoped database cannot be reopened without its scope. Rotate by creating a fresh policy with the same scope and protecting the replacement file. Keep account names stable for handoff history. A trusted local administrator controls this file.

默认范围含 9 份样例报告和 13 案，退款样例来自其他租户。在初始化时可指定租户、地区和环境。跨范围手动导入将整批拒绝。打开既有工作区时不能省略或更换绑定范围。需要轮换时请生成同一范围的新策略，保护新文件，保留稳定的人员标识。可信本机管理员控制策略文件。

Open a case and provide a work reference, an eligible assignee and a deadline. Under scoped access only the current assignee may acknowledge the assignment. Stale edits conflict. Recurrence makes a previous round's handoff visibly stale. Operators cannot turn a handoff into a closure. The activity page shows the latest 256 actions, including imports, downloads, reviews and handoffs. The retained local journal holds earlier entries. Failed authentication and ordinary list views are outside this action log.

案件交接记录工单编号、接手人和到期时间。启用策略后只有当前接手人可以确认。并发旧版本会被拒绝，风险复发后需要重新分派。交接不改变复核结论。操作日志显示最近 256 条成功操作，包括导入、原件读取、复核和交接，持久目录保留更早的日志。登录失败和普通页面浏览不在此记录范围内。

## Recovery / 恢复

1. Stop the writer and confirm it has exited. Copy the **entire** state directory, policy and application version into a protected backup. Keep the policy separate from the data directory. Do not copy an active database.
2. Restore to a new private directory. Open it with the same application and scope. A second writer, an invalid journal, missing original, empty database or changed scope fails closed. When restoring a backup, check totals, original bytes, the last review and the latest handoff before returning it to service.
3. If validation fails, keep both copies. Reopen the last verified backup with its matching binary. For a clean rehearsal, start without `--state` and import synthetic reports. Earlier versions without state support can read the original manifest only.

停止写入进程后整体备份目录，另存访问策略和匹配的程序版本。在新目录恢复，核对范围、报告数、原件、复算与交接，确认无误后再使用。损坏时保留故障副本，用匹配版本打开最近的有效备份。省略 `--state` 可以在内存里重新演练。旧版只读入口可使用原始清单。

This is a synthetic local evaluation. The storage limit is 32 distinct reports, 8 MiB per report and 32 MiB total, with up to 256 review runs and 256 handoffs per case. The local digest chain helps detect accidental damage. Protect the database and backups using host permissions and storage encryption. The design relies on the host administrator and clock. It does not establish federated identity, tamper-proof audit retention, high availability, cross-region replication or production authorization.

当前仅面向本机合成验证。最多 32 份不同报告，每份不超过 8 MiB，总计不超过 32 MiB。每案最多 256 次复算和 256 次交接。摘要链用于发现意外损坏，仍需主机权限和存储加密保护。身份联邦、外部不可变审计、高可用、跨地区复制与生产授权均需单独验证。

## 处理中撤权与重新登录 · Access changes

请求进入、工作区提交前和首次发送受保护响应前都会重新检查本机策略。策略丢失、身份变化、登录凭据更换、权限撤销、有效期届满或作用域变化时拒绝发布。分派还会复查接收人。后台调度另行核对当前工作区、授权代次和在任操作员。请求级校验信息只在内存保留，不会随用户、活动日志或数据库写入。目录关联要求所有贡献记录在目录的两项截止时间内可见。

受保护页面约每 10 秒和切回可见状态时检查登录身份，浏览器休眠或系统繁忙会延后检查。退出、失效或更换登录时，中断在途读取，丢弃旧会话迟到的下载及复算结果。已发送的字节、已复制的内容或已下载的文件无法撤回。处置同一主机时，操作系统账户、目录权限和受信设备仍由使用方管理。

The local service checks the active credential, role and scope when a request starts, before publishing workspace changes and before sending a protected response. The UI checks again about every ten seconds and on return to a visible tab. Browser suspension can delay checks. A new sign-in discards unfinished response bodies even if the same local credential is reused. A credential change cannot retract data already sent, copied or downloaded. Every contributing observation must satisfy both catalog cutoffs before a link is shown.
