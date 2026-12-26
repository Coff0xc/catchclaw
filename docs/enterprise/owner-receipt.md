# 责任人签收与超时转派 / Owner receipts and escalation

[规划 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [验收 #242](https://github.com/Coff0xc/catchclaw/issues/242)

这项本机演练核对一件事。网关检查确认 `support-mcp` 风险后，指定的人是否查看并签收了这一轮的依据？签收只停止这一项的责任人转派计时。补证、处置、独立复核、关单和复发随访各自保留状态。没有真实网关、客户账号、消息发送或工单回写。

This local exercise asks whether the named recipient reviewed and accepted the evidence for the current `support-mcp` finding. The receipt stops that assignment’s owner timer. Evidence collection, remediation, independent verification, closure and follow-up keep their own states. The exercise has no live gateway, customer accounts, notifications or ticket writes.

## 启动 / Start

从仓库根目录进入 `go`。使用新的私有目录，策略文件放在状态目录之外。第一次命令只向当前终端显示临时令牌一次。请勿复制到工单、截图、命令参数或日志中。第二次命令打印本机地址，浏览器按需登录。

Start in the repository root. Use fresh private paths and keep the policy outside the state directory. The first command prints temporary credentials once. Keep them out of tickets, screenshots, command arguments and logs. Open the loopback address printed by the second command.

```sh
cd go
go run -mod=readonly ./cmd/catchclaw-workbench --init-access local-owner.json --owner-demo support-mcp
go run -mod=readonly ./cmd/catchclaw-workbench --access local-owner.json --state local-owner-state
```

预设仅适用于 `example-enterprise / eu-demo / prod-sim / public-ingress` 中的 `support-mcp-binding-v1` 和 `support-mcp.entry.example`。请从空库的「检查任务」开始。全量样例已经包含后续发现，不能替当前任务签收。

The preset covers only `support-mcp-binding-v1` at `support-mcp.entry.example` in `example-enterprise / eu-demo / prod-sim / public-ingress`. Start on **Checks** in an empty store. Loading the full sample first introduces later findings that cannot stand in for this check.

| 登录 / Login | 本轮权限 / Responsibility |
| --- | --- |
| `operator` | `local-operator` 是主责，可接手、签收或拒收。 / The named primary can take the assignment, confirm receipt or decline. |
| `admin` | `local-admin` 可登记离岗。只有转到值班队列后，才按独立的替补授权签收。 / The administrator can record absence. Only after redirection can this explicitly registered backup receive the assignment. |
| `reviewer`、`viewer` | 不签收。原有复核和只读权限保持不变。 / Neither can confirm. Their existing review and viewing permissions are unchanged. |

## 操作 / Walkthrough

1. 用 `operator` 登录，在「检查任务」选择「模拟网关变更」。应查 5，已取证 4，确认风险 2，缺证 1，另有未认领线索 1。责任人签收为 0/2，未映射 1。另一项风险仍在分母中。
2. 在 `support-mcp` 行选择「核对交接」。核对已登记的主责，填写交接编号，例如 `OPS-42`，设置处置时限后选择「分派」。再次填写编号并「确认接手」。打开「交接摘要」查看依据。到这里仍为 0/2。
3. 在时限内选择「确认收到本轮依据」，再选「完成」。返回检查页应为 1/2。来源覆盖数、案件风险和处置期限不变。关闭服务并以同一文件和目录重启，签收时间保持不变。
4. 用另一组新路径重做步骤 1–2。在检查页选择「拒收并转派」，或让管理员选择「离岗转派」，也可以保持服务运行，等待五分钟超时。三种情况都只转派一次。用 `admin` 登录，进入原案件，按预设改派给替补，重新接手、查看并签收。原来的处置期限和转派原因继续可查。转派本身不会代签。
5. 在「检查任务」先「复核修复」，再「随访复发」。原案件进入下一轮，原签收只作为历史保留。新一轮需要重新交接。

1. Sign in as `operator`. Choose **Checks → Simulate gateway change**. Expect 5 checks, 4 verified, 2 confirmed risks and 1 evidence gap. A separate lead awaits ownership. The owner count is 0/2, including one unmapped risk.
2. Select **Review handoff** on `support-mcp`. Confirm the registered recipient, enter a work reference such as `OPS-42`, set the remediation interval and choose **Assign**. Enter a reference again and **Acknowledge**. Open **Handoff summary** and review the evidence. The count remains 0/2.
3. Before the deadline select **Confirm evidence received**, then **Done**. The count becomes 1/2. Source coverage, risk status and the remediation deadline stay unchanged. Restarting with the same policy and store preserves the receipt time.
4. Repeat steps 1–2 with fresh paths. On **Checks**, choose **Decline and redirect**, have the admin record **Recipient absent**, or leave the service running until the five-minute timeout. Each path redirects once. Sign in as `admin`, open the original case, reassign to the named backup, acknowledge, review and confirm. The previous remediation deadline and reason for redirection remain visible.
5. Select **Verify repair**, then **Check for recurrence**. The original case enters a fresh round. Its previous receipt remains historical and the new round requires a fresh handoff.

## 时限和统计口径 / Clocks and counts

| 时钟 / Clock | 口径 / Meaning |
| --- | --- |
| 取证 / Source | 缺证跟踪来源保管人。外部证据回执有独立的 15 分钟窗口，历史回执沿用原轮次。 / Missing observations stay with the source custodian. External replies have their own 15-minute window. Archived replies stay in their original round. |
| 签收 / Owner | 服务端从派发起计 5 分钟。到达时限时主责不再能首次签收。有签收的新一轮重新计时，未签收且结论和版本未变时保留最早时限。 / The service allows five minutes from assignment. At the deadline the primary can no longer issue a first receipt. A new check after confirmation gets a new timer. Repeating an unchanged unresolved check preserves its original deadline. |
| 处置 / Remediation | 首次分派时单独设定。同一风险轮次的替补沿用原期限。 / Set separately on the first handoff. A replacement in the same risk round retains that deadline. |
| 复核 / Verification | 以独立回读、生效版本、正反用例和随访结果为准。 / Independent readback, effective revision, positive and negative checks and follow-up govern disposition. |

`GET /api/checks` 的 `owner_delivery` 按当前授权范围和检查轮次统计。应签收总数等于已签加待签。已到期中单列未签，另报未映射、已转派、逾期签收和时间不可核的数量。转派可以与已签重叠。未知时长保留在签收总数中，排除在中位数和 P90 之外。来源覆盖率继续单列。

`owner_delivery` on `GET /api/checks` counts the current authorized scope and check round. Total equals confirmed plus pending. Due assignments include a separate count of those still pending. Unmapped, redirected, late and unverifiable timing are independent dimensions. A redirected assignment can later be confirmed. Confirmed receipts without usable timing remain in counts and are excluded from the median and P90. Source coverage remains separate.

合成导出中的观测时钟与本机时钟不可直接相减。原始变更时刻未知时，仅统计同一份依据首次由调度器在本机发布到指定人签收的时间。报告另行导入、时钟倒退或转派时间无法核实时不推算。修复应用时间也不能替代最初变化时间。这些数字不表示客户响应时长、节省人力或生产服务水平。

The frozen observation clock cannot be compared to the host clock. The original change time is unavailable. The measurable fallback is first local publication of this evidence by dispatch to confirmed receipt. Separate imports, reversed clocks or an unverified transfer timeline yield no interval. A repair timestamp cannot substitute for the original change. These results establish no customer response time, staffing savings or production service level.

## 约束、恢复和回退 / Authorization and recovery

受信任的本地策略保管人管理 `owner_realm`、`users[].subject_ref` 和 `responsibilities[].dispatch`。主责审批在责任记录上，替补审批在 `dispatch.backup`。两者都有 `approval_ref`、`not_before` 和 `expires_at`。有效期包含起始时刻，截止时刻即失效。导入报告和请求体无权修改这些登记。

The trusted local administrator controls `owner_realm`, `users[].subject_ref` and `responsibilities[].dispatch`. The responsibility record carries the primary approval. The backup approval lives in `dispatch.backup`. Each has an `approval_ref`, an inclusive `not_before` and an exclusive `expires_at`. Uploaded reports and request bodies cannot change the register.

- 预设在现有责任表内登记范围、路由、业主、独立的主责与替补审批和有效期。初始化的角色及审批有效期为 24 小时。主体引用独立于令牌、令牌摘要、用户名和文件修改时间。更换登录材料可保留相同主体。新用户须登记新引用。演练不依赖外部身份服务。
- 任务、检查轮次、来源授权、内核案件、工作台案件、风险轮次、生效版本、报告和当前摘要均须相符。服务端在提交前复核。浏览器仅提交当前摘要修订，重复确认返回原回执。工单接收和来源回执不能代签。
- 已观察到撤权的受控请求可以更新库头中的签收标识。恢复同一份旧策略不能重新激活原交接。未被本机观察到的离线策略变更无法追溯。
- 按[工作台恢复手册](workbench-recovery.md)暂停计划、核对在途记录并离线备份。恢复到新库时，更换目标库的签收标识，保留原始事件和证据，核对 `snapshot_digest` 与 `restored_digest`。重新分派、接手、查看和签收。直接复制数据库、恶意修改主机或生产级不可抵赖签名不在验收范围内。
- 回退时保留预设库和策略，另用普通 `--init-access` 的策略和独立状态目录，或恢复之前核对过的旧版快照。普通 v1 回执按原规则复核，不自动升级为任务签收。

- The existing responsibility table holds the scoped route and owner, separate primary and backup approvals, and their validity windows. Bootstrap accounts and approvals last 24 hours. Subject references are independent of credentials, credential digests, display names and file timestamps. Rotating login material can retain the same subject. Replacements require fresh references. The exercise uses no external identity service.
- The task, check round, source grant, kernel and workbench case identities, risk round, effective revision, report and summary must match. The service rechecks authorization before commit. The browser posts only the current summary revision. Retries return the original receipt. Ticket transport and source responses cannot sign for a person.
- Observing a withdrawal on a protected request can update the receipt epoch in the database header. Reinstalling an old policy cannot reactivate that assignment. Offline policy transitions the host never observed cannot be reconstructed.
- Follow the [workbench recovery guide](workbench-recovery.md). Pause the schedule and reconcile pending work before offline backup. Restore rotates the target receipt epoch and preserves the records and evidence. Check both `snapshot_digest` and `restored_digest`. Reassign, acknowledge, review and confirm again. Raw database cloning, hostile host administrators and production non-repudiation are outside the exercise.
- For rollback preserve the exercise store and policy. Use a separate ordinary `--init-access` policy and state directory, or restore the verified older snapshot. Existing v1 receipts retain their original verification rules and never become task receipts automatically.

## 复现 / Reproduce

在 `go` 目录运行合成测试。浏览器验证需要本机 Chrome 和仓库演示脚本所需的 Node 环境。 / Run the synthetic tests from `go`. The optional browser check needs local Chrome and the Node environment used by the repository smoke script.

```sh
go test -mod=readonly ./internal/enterprise/workbench -run '^TestOwner' -count=1
go test -mod=readonly ./internal/enterprise/dispatch ./internal/enterprise/workbench -count=1
go build -mod=readonly -o ../catchclaw-workbench-demo.exe ./cmd/catchclaw-workbench
cd ..
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench-demo.exe --owner-only --screenshots
```

本机合成验收中，16 次并发签收仅追加 1 条记录。暂停周期巡检并推进 5 分钟，签收组有 2 条超时，未签收对照组有 3 条。另测第 300、301、600 秒换轮时限和拒收竞争。中英文 Chrome 共核对 8 种布局，覆盖主责、拒收转替补、两次重启和只读角色。

In the local synthetic run, 16 concurrent confirmations appended one record. With periodic checks off, advancing five minutes produced two overdue tasks after receipt and three in the unsigned control. Additional tests covered the 300, 301 and 600 second boundaries and concurrent rejection. Eight English and Chinese Chrome layouts covered primary receipt, decline and backup, two restarts and the viewer role.
