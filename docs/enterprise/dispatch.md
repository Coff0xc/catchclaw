# 入口检查派发与独立复核 · Offline dispatch

对应 [#28](https://github.com/Coff0xc/catchclaw/issues/28) 与 [#103](https://github.com/Coff0xc/catchclaw/issues/103)。此模块只读取本机合成导出。不会解析公网地址、探测目标、联系第三方或写入企业系统。策略配置、执行方和确认材料由本机操作员预置。合成的来源引用只用于核对已登记身份，不能证明真实采集者的身份或授权。

## 从一次网关变化开始

打开[独立工作台](local-workspace.md)的「检查任务」。预览五个登记入口、来源、有效期和替补。点击「模拟网关变更」，核对两条风险、两条预期和一条缺证。点「复核修复」再点「随访复发」，从入口名回到同一个案件查看三次证据。认领 `candidate-mcp` 后它进入下一轮分母，仍需平台方补齐网关材料。

独立演练时可在首轮点击「补入样例回执」补齐 `unobserved-mcp`。也可以设置间隔并启用计划，离开页面再返回查看轮次。停止服务会停止计时；使用 `--state` 时，下次启动补跑到期窗口。暂停计划保留手动动作。撤销来源授权后，旧任务回执失效，仅管理员可以恢复授权，恢复后需另行启用定时。历史案件仍受工作台自身的访问策略保护。

The standalone workbench uses a single transaction for the queue, idempotency key, source reports, case journal and operator action. A rejected import leaves the task and its request ID uncommitted. The engine can also run with a dedicated database. The timer belongs to the local service. The browser refresh button reads state and never triggers a check.

| Interactive API | Access and purpose |
| --- | --- |
| `GET /api/checks` | Current preview, scoped tasks, leads, latest events and links back to cases. No embedded original reports. |
| `POST /api/checks` | Operator command. The browser supplies a unique request ID and the current grant in `X-CatchClaw-Grant`. Renewing a revoked grant requires an administrator. |
| `GET /api/checks/example` | Operator-only synthetic independent receipt for the outstanding discovery task, when eligible. |
| `POST /api/checks/receipt` | Only an external observation, gateway event or task receipt. Uploaded JSON cannot pause, revoke, claim or change the plan. |

The same origin, session and optional token checks apply. Both POST routes require the grant number from the current preview in `X-CatchClaw-Grant`. A scoped workspace with a different tenant, region or environment does not mount this driver. The registered sources are offline fixtures. A periodic replay records a new check window without manufacturing a new source observation. A missing queue or a snapshot that disagrees with the recorded digest blocks recovery, including after revocation.

使用[合成材料](../../go/internal/enterprise/workbench/material/perimeter.json)和[另行登记的线索](../../go/internal/enterprise/dispatch/lead.json)。下表是未补证、未认领时独立计算的三个时间点。五个登记对象始终计入应查分母，另有一条待认领线索。

| UTC 截止点 | 网关事件 | 可判定 | 确认风险 | 符合预期或建议关单 | 待补证 |
| --- | --- | ---: | ---: | ---: | ---: |
| 2026-12-20 12:01 | initial-gateway | 4/5 | 2 | 2 | 1 |
| 2026-12-20 12:21 | repaired-gateway | 4/5 | 0 | 4 | 1 |
| 2026-12-20 12:31 | recurrence-gateway | 3/5 | 1 | 2 | 2 |

- 首轮把鉴权变为可选的 `support-mcp` 派给 `team-support-mcp`，将意外公开的 `agent-admin` 派给 `team-agent-admin`。`approved-api` 和 `private-mcp` 符合预期。`unobserved-mcp` 缺少本对象的外部观测，交给 `external-assurance`。
- 修复时同时检查原始风险、绑定、生效版本、变更后的网关与外部观测、合法请求放行及未授权请求拒绝。内核只给出关单建议。
- 随访时 `support-mcp` 在原案重开一次。另有 `agent-admin` 虽仍为私有，业务验证只覆盖 `gateway-v2`，无法证明 `gateway-v3`，所以转交业务证据提供方。最终保留初始报告、两份修复报告和两份随访报告。

## 本机接口

在仓库 `go/` 下执行以下离线回归。测试会直接比较四份现有 Go CLI 报告的原始 JSON，另验上述第五份待复核结论、授权、超时、重放、缺证和恢复。

```sh
go test -count=1 -v ./internal/enterprise/dispatch
go vet ./internal/enterprise/dispatch
```

宿主从 `github.com/Coff0xc/catchclaw/go/internal/enterprise/dispatch` 调用。数据库路径和 `material` 由宿主指定，浏览器命令不能覆盖。

| Go 调用 | 用途 |
| --- | --- |
| `Open(path, material)` | 使用单独的 bbolt 文件，空路径使用进程内存。打开时检查材料指纹、范围、快照摘要和日志末序号 |
| `View()` | 获取隔离快照。启用前可查 `preview.targets`、`expected_tasks`、`missing_sources`、`executors`、`backup`、`max_age_ms` |
| `Apply(command, now)` | 在单写者事务中保存状态、请求去重键和审计事件。返回最新快照 |
| `Tick(now)` | 宿主后台调用，独立于页面刷新。每次补跑最多八个已到期窗口。若 `next_at` 仍到期，继续调用 |
| `History(after, limit)` | 按升序返回指定序号之后的 1 到 500 条记录。快照只留最近 128 条，内存模式查询更早事件会报错 |
| `Close()` | 释放文件。重启时使用同一份材料和同一文件，恢复授权、下次时间、任务、证据和交接记录 |

`now` 是调度、交接和回执失效使用的时钟。材料中的 `cutoffs` 是证据时钟，可配置 `discovery`、`repair`、`follow` 与 `max_age_ms`。默认采用表中三个截止点，证据有效期为 24 小时。重放旧证据不会刷新 `observed_at`。补跑的每个窗口都有独立的覆盖记录，不能据此声称停机期间取得了新观测。

### 操作命令

以下 JSON 各自是一条 `Command`。每条命令都可带唯一 `request_id`。同一键和相同输入返回最新状态，不重复派发。重复使用该键提交不同内容会失败。

```json
{"action":"enable","interval_seconds":300,"request_id":"shift-a"}
```

| action | 输入和结果 |
| --- | --- |
| `manual` | 立即核查当前证据窗口 |
| `enable`、`pause` | 间隔 1 至 86400 秒，默认 300。首次启用立即核查。暂停后仍处理既有任务的超时 |
| `change` | 可传 `observation`，包含 `grant`、`authority_ref` 和原始 `export`。演练中来源为 `platform-team`，依次使用材料的 `exports[1]`、`exports[3]`、`exports[6]`。校验来源、批次和内容摘要，再由事件选择证据窗口。拒绝跨级和过时事件，重复事件不新建任务。省略参数会选择当前窗口的预置网关批次 |
| `repair`、`follow` | 按顺序复算预置变更与随访。无法直接提交判断或关单结果 |
| `reassign` | 提供当前 `task_id` 与 `reason` 代码，如 `declined`。待处置、待补证的任务转给 `on-call`。满 5 分钟未处理自动转派，提前拒收不提前记作超时 |
| `revoke`、`resume` | 撤权停止计划、隐藏详情、作废已发授权与未决回执。恢复时重新核对当前证据并保留历史。重新启用周期需单独执行 `enable` |

`tasks[].id` 针对当前轮次、授权、版本和绑定，后续轮次会更换。`case_id` 采用 Go 复核器的租户、地域、环境、连接器和完整入口绑定，同一案件跨轮次稳定。每个来源的执行方、回执批次、观测引用和缺失状态可查 `requests`。来源掉线时保留最近有效时点和缺证起点。缺少新的登记清单时保留既有分母并转待复核。

### 独立外部补证

针对首轮 `unobserved-mcp`，将以下 `task_id` 换成当前任务 ID，将空对象 `export` 换成[完整导出](../../go/internal/enterprise/dispatch/testdata/recovered.json)的 JSON 对象。授权代次取当前 `grant`。

```json
{
  "action": "receipt",
  "receipt": {
    "task_id": "<tasks[].id>",
    "grant": 1,
    "authority_ref": "external-assurance",
    "revision": "gateway-v1",
    "known_at": "2026-12-20T12:02:00Z",
    "export": {}
  }
}
```

只接受待补外部证据的当前任务，派发后 15 分钟内有效。回执的实际观测时间不得早于网关观测，也不得晚于任务证据截止点。`known_at` 为补证到达后的知识截止点，必须晚于先前截止点并处于证据有效期内。只允许单条、完整、来自独立登记来源的观测。租户、地域、环境、连接器、入口、路由、绑定和生效版本都要一致。相同批次不同内容会被拒绝。补证仅重新计算该对象，不会覆盖其他入口。示例补证后为 5/5 可判定，版本变更后再次缺证。

### 待认领与排除

外部线索可先到达。使用 `action=observe`，传入 `observation.grant`、`observation.authority_ref=external-assurance` 和 `observation.export`。使用 [lead.json](../../go/internal/enterprise/dispatch/lead.json) 的 `observation` 对象即可复现。相同绑定合并首次与最近观测。相同路由换绑仍须独立核实。

```json
{
  "action": "claim",
  "lead_id": "<leads[].id>",
  "claim": {
    "account_ref": "account-example-enterprise",
    "registration_ref": "asset-candidate-mcp",
    "confirmation_ref": "team-confirmed-candidate-mcp",
    "owner": "team-candidate-mcp"
  }
}
```

操作员预置 `ownership.registration`、账户、确认有效期和团队确认。客户端省略 `claim` 时只查本机登记，显式提供时四项必须完全匹配。归属成立后立即发起下一轮，应查变为六个。新收录的 `candidate-mcp` 仍需平台团队补网关观测。误归时用 `{"action":"exclude","lead_id":"<id>","reason":"not_owned"}` 记录原因，24 小时后或取得更新观测时重新核实。

## English operator notes

Run the two commands above from `go/` to reproduce the offline workflow. Open the synthetic material, inspect the scope and executors with `View`, then call `Apply` with the three registered gateway events in order. The host must call `Tick` while the browser is closed. A persistent host reopens the same dedicated database and drains due windows. Polling does not refresh source timestamps.

Check `tasks[].requests` before handing off an incident. A complete source export can still omit an endpoint. Use the external receipt example for that specific active check. Claim the separate candidate only against the operator's approved account, asset registration and owner confirmation. The sixth asset still needs a gateway readback. A changed route binding needs a fresh review. The repeatable scenario verifies the original MCP case, reopens it once and leaves the API revision awaiting its own business evidence.

The adapter accepts synthetic material only. It performs no live probes, customer access, notification delivery or enforcement. Source references and local checksums support reproducibility. Production identity, independent collection, protected audit retention and enterprise authorization require separate validation.
