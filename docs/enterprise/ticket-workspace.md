# 从当前工单核对本机交接 · Compare a ticket handoff with current cases

[#232](https://github.com/Coff0xc/catchclaw/issues/232) · [独立发件箱 / CLI outbox](ticket-queue.md) · [工作台 / Workbench](local-workspace.md)

这条演练回答一个具体问题。工单 `7001` 已完成，仍受影响的 `mcp-secondary` 有没有收到本机模拟交接？工作台从当前原件核对三个部署，CLI 重新计算同一批原件。审批、接收器送达、负责人接受、工作台证据确认、业务结果和修复复核分别记录。

Ticket `7001` is complete. Has the local simulator received a handoff for `mcp-secondary`, which is still affected? The workbench checks three current cases. The CLI independently replays the same synthetic originals. Approval, local receipt, owner acceptance, workbench evidence confirmation, business outcomes and repair review remain separate.

## 准备 · Start

在受信任的本机打开两个终端，均从仓库根目录进入 `go`。将以下命令中的 `demo-outbox` 统一换成一个新的、私有的本机目录路径。先初始化发件箱，再启动工作台。使用 `--state` 保存工作区时另选独立目录。只用合成样例，不放入企业材料、凭据或真实工单地址。

Use two terminals on a trusted machine. Start in the repository root and enter `go` in each. Replace `demo-outbox` everywhere with one fresh private local path. Initialize the outbox first. Keep optional workbench `--state` storage separate. Use only synthetic examples. Do not supply customer material, credentials or real ticket endpoints.

```sh
cd go
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action init
go run -mod=readonly ./cmd/catchclaw-workbench --ticket-queue demo-outbox
```

### 从当前原案下载 · Download from the active workspace

1. 打开终端显示的本机地址。在 **供应链公告**（`#advisories`）依次选择 **载入发现** 和 **载入升级复核**，停在第二步。先不要载入回退或首页的整套样例。
2. 进入 **工单对账**（`#ticket`），选择 **一张工单，三个部署**，点 **核对当前原案**。默认的独立演练不提供交接。核对 `mcp-live` 已验证、`mcp-secondary` 仍受影响、`mcp-unknown` 待补证。
3. 点击 **核对本机回执**。看到两项可交接、一项待补证后点 **下载交接引用**。在下方命令中将 `ticket-handoff.json` 换成下载文件的路径。该文件只有格式、合成标识、发件箱与工单材料的摘要及三项有序工作引用，没有审批、负责人、原报告、时钟或执行指令。

1. Open the printed loopback URL. In **Supply advisories** (`#advisories`), select **Load discovery** and **Verify upgrade**. Stop before rollback. Start without the full homepage sample.
2. In **Ticket reconciliation** (`#ticket`), choose **One issue, three deployments** and **Check current cases**. The isolated example cannot export a handoff. Expect `mcp-live` verified, `mcp-secondary` affected and `mcp-unknown` awaiting evidence.
3. Select **Check local receipts**. Two rows are ready and one needs evidence. Choose **Download handoff references**. Substitute the file path for `ticket-handoff.json` below. The file contains the format, synthetic mode, queue and exchange digests, and three ordered item references. It carries no approvals, names, original reports, clocks or instructions.

## 在第二个终端执行 · Run in the second terminal

每一步后回网页再次点击 **核对本机回执**。命令使用演练时间，不必等待。首次准备会重算三个部署的全部原件，单批最多两项。这里只批准次部署。审批材料来自另行登记的样例，网页不能审批或发送。

Select **Check local receipts** again after each command. The CLI clock is synthetic. No wall-clock waiting is needed. Preparation recomputes all three deployments and stages at most two. Only the secondary deployment gets a separately registered sample approval. The web client has no approval or send operation.

```sh
cd go
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action prepare --handoff ticket-handoff.json --limit 2 --at 2026-12-20T12:55:00Z
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action approve --approval cmd/ticket-queue/testdata/secondary.json --at 2026-12-20T12:55:10Z
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action send --request demo-1 --stop before --at 2026-12-20T12:55:11Z
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action send --request demo-1 --stop after --at 2026-12-20T12:55:12Z
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action reconcile --at 2026-12-20T12:55:13Z
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action send --request demo-1 --at 2026-12-20T12:55:14Z
```

| 检查点 / Step | 接收器写入 / Receiver | 已对账 / Recorded | 次部署 / Secondary |
| --- | ---: | ---: | --- |
| 准备 / Prepare | 0 | 0 | 待独立审批 / Pending approval |
| 审批 / Approve | 0 | 0 | 已批准，待发送 / Approved |
| 发送前中断 / Stop before | 0 | 0 | 已预留 / Reserved |
| 接收后应答丢失 / Stop after | 1 | 0 | 待 CLI 对账 / Awaiting reconciliation |
| 对账并重试 / Reconcile and retry | 1 | 1 | 本机模拟已接收 / Local receipt |

此时工单仍为已完成，次部署仍受影响。没有新增业务结果或工作台证据确认。回执只在两份本机记录一致时显示。CLI 的 `status` 面向本机操作员，包含发件箱与历史，不要上传到网页。

The ticket remains complete and the secondary deployment remains affected. No business outcome or workbench evidence confirmation is added. The receipt appears only when the two stores agree. CLI `status` includes the private outbox and operator history. Keep that output off the web form.

## 撤销、复发和退出 · Withdraw, reopen and exit

```sh
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action revoke --approval-id secondary-fix-1 --at 2026-12-20T12:55:15Z
```

再次核对可见审批已撤销，历史回执数为 1，当前回执和下载入口消失。在公告页选择 **载入回退**，回到工单页重新核对。主部署在原案中重开，原计划需要复核。回退只影响变更的部署。下列命令永久退出该本机队列，保留记录。重启工作台时去掉 `--ticket-queue` 即可恢复原来的独立对账入口。

After withdrawal, one prior receipt remains counted. The current receipt and download disappear. Select **Load rollback** under advisories and compare current cases again. The primary deployment reopens in the existing case and requires a new plan. Unchanged neighbors retain their own evidence. The following command permanently retires this local queue while keeping history. Restart without `--ticket-queue` for the original standalone workflow.

```sh
go run -mod=readonly ./cmd/ticket-queue --state demo-outbox --action rollback --at 2026-12-20T12:55:16Z
```

## 核对边界 · Verification boundary

- 工作台启动时固定本机目录、两个文件、队列实例与独立登记。每次核对短暂以只读方式读取 `outbox.db` 和 `receiver.db`。缺失、占用、超出每库 64 MiB 的演练读取上限、记录损坏或实例替换时挂起，不建库、不补记。启动登记失败需先修正再重启。网页不能选择文件路径或上传回执结论。
- 配置访问策略时，处置员和管理员可下载引用。处置员仍受原案转派限制。复核员可查摘要，看不到回执引用和接收角色。只读查看员无权读取工单原件或交接。未配置访问策略时沿用受信任的本机操作员模式。
- 独立原件只覆盖内置的 `mcp-rollout` 第三版。缺页、改过的交换、不同原件、旧计划和已撤销的来源均不能生成新交接。默认审批有效期为合成 UTC 12:55:10 至 12:59:30，终点不含在内。CLI 通过 `--at` 推进队列时间，真实登录权限在每次请求时重新核对。
- 文件摘要仅用于比对。已经下载的文件不会在线接收撤回，需在 CLI 单独撤销批准或停用队列。已存在的独立 CLI 记录不能倒签为工作台交接。两份文件和操作员仍属同一本机信任范围，无法证明生产服务收件、现实身份或修复结果。
- Registration pins the local directory, both files, the queue instance and its independent routing directory. Each comparison briefly opens `outbox.db` and `receiver.db` read-only. Missing, locked, damaged, replaced or oversized stores are held. The synthetic reader allows 64 MiB per file. It never creates a store or reconciles in the background. Restart after failed initial registration. A browser cannot choose a path or supply a receipt.
- With access controls, operators and administrators may export references. Operator assignment restrictions still apply. Reviewers see summaries without receipt references or recipient roles. Viewers lack access to original ticket evidence and handoffs. Without a policy the existing trusted local operator model applies.
- Only the bundled `mcp-rollout` revision 3 is registered. Gaps, changed exchanges or originals, obsolete plans and withdrawn grants block new exports. The sample approval starts at 12:55:10 UTC and expires at 12:59:30 UTC, exclusive. The CLI advances synthetic queue time through `--at`. The workbench checks real session access on every request.
- Digests compare evidence. Downloaded references do not receive live withdrawals. Revoke the separate approval or retire the queue in the CLI. An earlier independent CLI delivery cannot be reclassified as a workspace handoff. Both stores and the operator remain within one local trust boundary. This does not establish real service delivery, human identity or repair.

## 本机接口 · Local API

三次请求都只提交同一份工单交换原件，并使用工作台现有的同源会话和角色检查。不要用下载的交接引用、审批文件、完整 CLI 包或回执替代原件。所有 Web 操作只读。视图已过期时会返回 `409`，请重新核对当前原案。

All three requests use the same original ticket exchange and existing same-origin session and role checks. They never accept the reference file, an approval, a full CLI bundle or a receipt in place of the exchange. Web operations are read-only. Refresh the current comparison on `409`.

| 请求 / Request | 结果 / Response |
| --- | --- |
| `POST /api/tickets/current` | 保留原报告。启用队列时另附 `X-CatchClaw-Ticket-Revision`。 / Original report plus a view revision header when the queue option is enabled. |
| `POST /api/tickets/queue` | 携带同一修订头。按部署只读核对本机记录。 / Resubmit the same revision header for a per-deployment comparison. |
| `POST /api/tickets/handoff` | 携带同一修订头。重新检查当前范围、案件和队列后下载最小引用。 / Resubmit the revision header to recheck scope, current cases and registered stores before downloading references. |

## 验收命令 · Acceptance commands

在 `go` 目录运行。原生测试实际启动 CLI 子进程，通过工作台 HTTP 处理器核对，无需外部服务。

Run from `go`. The native test uses real CLI subprocesses and the workbench HTTP handler. No external service is required.

```sh
go test -mod=readonly -count=1 ./internal/enterprise/ticket ./cmd/ticket-queue ./internal/enterprise/workbench -run 'TestWorkspace(Handoff|Queue)|TestTicketWorkspace'
go test -mod=readonly -tags reviewintegration -count=1 -v ./internal/enterprise/workbench -run '^TestNativeTicketWorkspace$'
```

本机合成验收使用 Windows 和 Go 1.27.5。三轮乱序测试全部通过。两次原生重放各启动 21 个 CLI 子进程，重启一次工作台会话，核实上表的 `0/0 → 1/0 → 1/1`，撤销前保留八条队列事件。两次耗时 1.169 秒和 1.264 秒，均不含构建。原独立演练仍为 15 个子进程、两次传递、两份回执和 14 条历史事件。

On Windows with Go 1.27.5, three shuffled test runs passed. Each of two native replays started 21 CLI processes and reopened the workspace once. Both matched the counts above with eight queue events retained before withdrawal. Elapsed times were 1.169 s and 1.264 s excluding builds. The independent exercise still used 15 processes and retained two transfers, two receipts and 14 history entries. These local timings describe the synthetic exercise only.
