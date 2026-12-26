# 认领入口的网关补证 · Gateway evidence for a claimed entry

[检查任务 / Checks](dispatch.md) · [往轮回执 / Earlier receipts](dispatch-late.md) · [#239](https://github.com/Coff0xc/catchclaw/issues/239)

**认领解决归属，网关回读补齐配置证据。** `candidate-mcp` 的登记要求公开提供服务，独立观测记录了强制鉴权。平台方仍需提供同一绑定的生效配置。这里只读本机生成的合成导出，不连接客户服务、网关或公网目标，不改任何入口配置。来源标识仅用于演练，不能证明真实采集者身份。

**A claim establishes ownership. A gateway readback supplies configuration evidence.** The directory expects `candidate-mcp` to be public. An independent observer recorded required authentication. The platform provider still needs to supply the effective configuration for the same binding. This exercise reads generated local exports only. It never contacts customer services, gateways or public targets or changes any configuration. The source references do not authenticate a real provider.

## 两次独立演练 · Two independent rehearsals

从[本机工作区](local-workspace.md)启动交互程序。源码用户可在 `go/` 运行 `go run ./cmd/catchclaw-workbench`，打开终端打印的本机地址。默认工作区在内存中，所有能访问该端口的本机进程都受信。要验证重启，请在仓库外使用独立的私有 `--state` 目录和 `--access` 策略。两次演练请分开工作区，勿删除已有目录。

Start the interactive [local workspace](local-workspace.md). From source, run `go run ./cmd/catchclaw-workbench` in `go/` and open the printed loopback address. The default workspace is in memory and trusts local processes that can reach the port. For restart tests use a private `--state` directory outside the repository and an `--access` policy. Use separate workspaces for the two alternatives. Keep existing directories intact.

1. 打开 **检查任务**，点 **模拟网关变更**。首轮 5 项中 4 项已核实，1 条待认领线索单列。
2. 在 **外部线索** 找到 `candidate-mcp`，点 **核对归属并认领**。本轮分母变为 6。该项显示缺少网关回读，原来的 `unobserved-mcp` 仍缺外部证据。
3. 在 **认领入口的网关补证** 面板核对责任人、绑定和接收截止时间。选 **核对样例 A · 强制鉴权** 或 **核对样例 B · 可选鉴权**。每个工作区只有一份可采纳的回读。另一份须用新的独立工作区复现。
4. 展开 **认领与独立来源**，核对三个来源的引用和时间，点入口名查看案件。点 **立即检查** 进入新一轮，旧回执保留在原轮，新任务等待新的来源材料。

1. Open **Checks** and choose **Simulate gateway change**. Four of five entries are verified. One unclaimed lead is separate.
2. Under **External leads** choose **Verify ownership** for `candidate-mcp`. Six entries are now in scope. The new item needs gateway evidence. The original `unobserved-mcp` still needs external evidence.
3. Under **Gateway evidence for the claimed entry**, check the owner, binding and deadline. Select **Check sample A · Required authentication** or **Check sample B · Optional authentication**. One readback can be accepted per workspace. Start a separate workspace for the other example.
4. Expand **Claim and independent sources** and inspect the references and times. Open the linked case. Select **Run now**. The next request awaits new evidence and shows the earlier receipt separately.

| 独立场景 / Scenario | 本轮已核实 / Verified | 待补证 / Pending | 第六项 / Sixth entry |
| --- | --- | --- | --- |
| 未认领 / Unclaimed | 4/5 | 1 | 分母外 / Outside coverage |
| 仅认领 / Claimed only | 4/6 | 2 | `needs_evidence` · `gateway_endpoint_not_observed` |
| [A](../../go/internal/enterprise/dispatch/testdata/claimed-gateway-aligned.json) | 5/6 | 1 | `expected` · `controls_as_expected` |
| [B](../../go/internal/enterprise/dispatch/testdata/claimed-gateway-disputed.json) | 4/6 | 2 | `needs_evidence` · `authentication_not_reconciled` |
| 再次检查同一窗口 / Next check in the same window | 4/6 | 2 | 原轮可回看 / Prior receipt retained |

表中均以初始观测窗口、未补其他材料为前提。两份材料都通过来源校验，B 的鉴权要求与独立观测不一致。即使三路都有回执，也要继续补证。前五项不变，已确认风险仍为 2 项，没有新增关单建议。

The table assumes the initial observation window without other submissions. Both source exports validate. B disagrees with the independent observation. Even with three responses, the controls remain unresolved. The first five tasks stay unchanged, two risks remain confirmed and no new closure is recommended.

## 受理边界 · Acceptance boundary

- **原始材料。** [登记、归属和独立观测](../../go/internal/enterprise/dispatch/lead.json)与上表两份平台回读分别预置。租户 `example-enterprise`、地域 `eu-demo`、环境 `prod-sim`、连接器 `public-ingress`、入口、绑定和路由须一致。必须匹配账户、登记、责任人、确认引用和认领时的授权代次。登记方、平台方和观测方分别为 `asset-team`、`platform-team`、`external-assurance`。
- **时间和版本。** 两份独立演练使用同一生效版本 `candidate-gateway-v1`。合成观测时间为 2026-12-20 12:00 UTC，获知截止为 12:32 UTC。本机接收时间另记。任务提交时必须仍是当前轮次，派发满 15 分钟即拒绝。换绑、过期、错来源、错版本、缺独立观测或撤权都不可用。恢复授权不能替旧认领补上新的授权证明。
- **结论。** [现有入口规则](../../go/internal/enterprise/perimeter/discover.go)仅重算这一项。单独导入 Go 报告可更新案件，无法替代任务回执。换轮后案件可保留已有结果，任务栏只统计本轮收件。上次有效时间可用于追溯，不会被改写成本轮观测时间。

- **Source material.** The [registration, confirmation and independent observation](../../go/internal/enterprise/dispatch/lead.json) and the two alternative gateway exports are frozen separately. Tenant `example-enterprise`, region `eu-demo`, environment `prod-sim`, connector `public-ingress`, endpoint, binding, route, account, enrollment, owner, confirmation and original grant generation must agree. Registry, gateway and observer authorities are `asset-team`, `platform-team` and `external-assurance`.
- **Time and revision.** Both rehearsals use effective revision `candidate-gateway-v1`. The synthetic observation is dated 2026-12-20 12:00 UTC with a knowledge cutoff of 12:32 UTC. Local arrival is recorded separately. The active task expires exactly 15 minutes after issue. Changed bindings, expired or revoked authority, a different version or source and a missing independent observation block acceptance. Renewing a grant cannot retroactively authorize an earlier claim.
- **Decision.** The [existing ingress rules](../../go/internal/enterprise/perimeter/discover.go) evaluate this entry alone. A standalone Go report may update a case but cannot satisfy a dispatch request. A later task counts only current deliveries. The case retains earlier findings and the last valid observation retains its original time.

## 接口和回退 · Interface and rollback

`GET /api/checks` exposes the eligible `gateway_task` and the accepted `claimed_gateway` record when present. An operator or administrator can request `GET /api/checks/example?gateway_task=<encoded-task-id>&sample=aligned` or use `sample=disputed`. Post the returned `claimed_gateway` command unmodified to `POST /api/checks` with the current grant, origin and session checks. An optional fresh `request_id` supports retries. Viewers and reviewers can see status only. The current external receipt and earlier archive routes reject gateway commands.

`GET /api/checks` 分别提供当前可补证任务 `gateway_task` 和已收记录 `claimed_gateway`。操作员或管理员通过上述样例接口取回完整命令，沿用同源、会话与当前 `X-CatchClaw-Grant` 检查提交。可加唯一 `request_id` 重试。只读用户和复核员可查状态，不能取样或提交。外部回执入口和往轮归档入口拒绝网关命令。

Pause scheduling, stop the writer and follow [workspace recovery](local-workspace.md) to restore a verified snapshot into a new private directory. Reopen it with its matching executable, scope and authorization. Older v1 claims without `claim_grant` remain ineligible. Keep the original history and use a fresh synthetic workspace to rehearse a new claim.

暂停计划并停止写入后，按[工作区恢复流程](local-workspace.md)将已验证快照恢复到全新私有目录，使用对应版本、范围和授权。旧 v1 认领记录缺少 `claim_grant` 时不能据此提交回执。保留原历史，另开独立工作区重新演练认领。

## 本机验收 · Local verification

在 `go/` 运行领域核验、工作台、旧回执和 CLI 回归。Run the domain, workbench, prior receipt and CLI regressions from `go/`.

```sh
go test -mod=readonly -count=1 -run '^Test(ClaimedGateway|ChecksGateway|Archive|ChecksArchive|DispatchMatchesCLI)' ./internal/enterprise/dispatch ./internal/enterprise/workbench
go test -mod=readonly -count=1 -run '^TestRiskPerimeter' ./internal/cli
go vet ./internal/enterprise/dispatch ./internal/enterprise/workbench
```

从仓库根目录运行[浏览器回归](../../scripts/workbench-continuity.mjs)。A/B 分开验证，待提交页为英文 320 像素，结果页为英文 1366 像素和中文 320 像素，重启后核对原回执，再核对中文 320 像素的跨轮历史。Run the [browser checks](../../scripts/workbench-continuity.mjs) from the repository root with the local binary. Both examples cover the pending request in English at 320 px, the result in English at 1366 px and Chinese at 320 px, restart and the historical view in Chinese at 320 px.

```sh
node scripts/workbench-smoke.mjs --bin /path/to/catchclaw-workbench --screenshots --continuity-only
```
