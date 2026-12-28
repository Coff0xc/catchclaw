# 实时证据与执行前核对 / Runtime evidence and authorization

[中文路线](README.md) · [English roadmap](README.en.md) · [Issue #28](https://github.com/Coff0xc/catchclaw/issues/28)

[现场登记与本机工作区 / Field provisioning](field-workspace.md) · [连续计算与运行状态 / Operations](runtime-operations.md)

## 中文

安全团队可把企业已获授权的来源接到独立运行的 CatchClaw 服务。每次推送后来源获得序号和持久回执。业务系统准备执行操作时，可查询当前权限、业务授权及累计已确认的业务结果是否支持该操作。调查人员可按登记的任务映射，跨平台查找实际调用、委托和独立业务结果。

### 动手运行 / Quick start

在仓库根目录运行，使用 [go.mod](../../go/go.mod) 要求的 Go 版本或更高版本。完整演练自动启动回环 HTTP、发送合成导出、核对判定和关联、重启、复测重投后退出。目录必须尚不存在。不要使用真实凭据或客户材料。

Run from the repository root with the Go toolchain declared in `go.mod` or later. The full synthetic exercise starts a loopback HTTP service, sends exports, checks decisions and correlation, restarts, checks replay and exits. Use a new directory.

```sh
go -C go run ./cmd/catchclaw-runtime --exercise-demo ../runtime-exercise
```

如需手动操作，先创建另一份演练，再启动服务。To run the same exercise manually, initialize another directory and start the service.

```sh
go -C go run ./cmd/catchclaw-runtime --init-demo ../runtime-demo
go -C go run ./cmd/catchclaw-runtime --config ../runtime-demo/config.json --state ../runtime-demo/state --listen 127.0.0.1:8080
```

在本机浏览器打开 `http://127.0.0.1:8080/runtime/`，输入合成演练消费者凭据后查看来源、核对拟执行操作和跨平台关联。详见[实时工作台](runtime-workbench.md)。也可通过下列 HTTP 示例操作。[原生 OTLP 导出适配](runtime-connectors.md)及[本机准入演练](runtime-admission.md)使用独立授权。

Open `http://127.0.0.1:8080/runtime/` with the local synthetic consumer credentials. The [runtime workbench](runtime-workbench.md) exposes source status, proposal review, and correlation. The [native OTLP export adapter](runtime-connectors.md) and [local admission exercise](runtime-admission.md) have separate registration and authority requirements.

生成目录含配置、10 个来源导出、`proposal.json`、`correlation.json` 及 `state/`。`demo-credentials.json` 存放本次合成演练的随机凭据，有效期 1 小时。将演练目录保存在受控本机路径，勿提交。过期后创建新目录。按 Ctrl+C 停止，使用同一配置与状态目录重启。

The generated directory contains configuration, ten source exports, two review requests and a state directory. Separate random credentials in `demo-credentials.json` expire after one hour. Keep the directory private and out of version control. Stop with Ctrl+C and use the same configuration and state directory to restart.

### 调用本机接口 / Local API exercise

以下 PowerShell 7 示例只针对刚启动的合成服务。首先核对缺证判定，随后推送所有来源，再次核对授权并跨平台关联。凭据从本机文件读取，不打印。The following requests are for the new local synthetic service. The first decision should hold for missing evidence. After pushing the ten sources, review the same action, query the mapped task and inspect the durable receipts. See the [single-source retry exercise](live-feed.md#单来源发送与重试--send-and-retry-one-source).

```powershell
$dir = './runtime-demo'
$url = 'http://127.0.0.1:8080'
$demo = Get-Content -Raw -LiteralPath "$dir/demo-credentials.json" | ConvertFrom-Json
$review = @{
    'X-CatchClaw-Consumer' = 'reviewer-demo'
    'X-CatchClaw-Consumer-Generation' = '1'
    'Authorization' = 'Bearer ' + $demo.consumers.'reviewer-demo'
}
try {
    Invoke-RestMethod -Method Post -Uri "$url/v1/runtime/authorize" `
        -Headers $review -ContentType 'application/json' -InFile "$dir/proposal.json" `
        -NoProxy -MaximumRedirection 0 | Select-Object -ExpandProperty result
    foreach ($file in Get-ChildItem -LiteralPath "$dir/exports" -Filter '*.json') {
        $id = $file.BaseName
        $producer = @{
            'X-CatchClaw-Source' = $id
            'X-CatchClaw-Generation' = '1'
            'X-CatchClaw-Sequence' = '1'
            'Authorization' = 'Bearer ' + $demo.sources.$id
        }
        Invoke-RestMethod -Method Post -Uri "$url/v1/runtime/batches" `
            -Headers $producer -ContentType 'application/json' -InFile $file.FullName `
            -NoProxy -MaximumRedirection 0 | Select-Object code,sequence,received_at
    }
    Invoke-RestMethod -Method Get -Uri "$url/v1/runtime/status" `
        -Headers $review -NoProxy -MaximumRedirection 0
    Invoke-RestMethod -Method Post -Uri "$url/v1/runtime/authorize" `
        -Headers $review -ContentType 'application/json' -InFile "$dir/proposal.json" `
        -NoProxy -MaximumRedirection 0
    Invoke-RestMethod -Method Post -Uri "$url/v1/runtime/correlate" `
        -Headers $review -ContentType 'application/json' -InFile "$dir/correlation.json" `
        -NoProxy -MaximumRedirection 0
    Invoke-RestMethod -Method Get -Uri "$url/v1/runtime/audit" `
        -Headers $review -NoProxy -MaximumRedirection 0
} finally {
    Remove-Variable -Name demo,review,producer -ErrorAction SilentlyContinue
}
```

| 接口 / Endpoint | 当前契约 / Contract |
| --- | --- |
| `GET /healthz` | 最小就绪状态。配置无效时返回 503。Minimal readiness or 503. |
| `GET /readyz` | 当前配置及存储可用性。Current configuration and durable store readiness. |
| `GET /runtime/` | 本机实时工作台，现场配置需显式启用。Loopback desk, explicitly enabled for field workspaces. [Operator guide](runtime-workbench.md) |
| `POST /v1/runtime/batches` | 来源凭据、代次和序号。首次 201，原样重投 200，缺号或冲突 409。Scoped producer credentials and durable intake. [Producer contract](live-feed.md) |
| `GET /v1/runtime/status` | 授权范围内的来源状态、缺口、新鲜度、原始快照完整性与 `preflight_mode`。Consumer with `status`. Scoped source health and review mode. |
| `GET /v1/runtime/operations` | Consumer with `operations`. 授权范围的积压、阻塞、进度、新鲜度、已接纳配置修订、本机服务启动时刻、核对写入就绪布尔值及可选后台统计。Scoped backlog, blockers, progress, freshness, accepted configuration revision, local service start time, review write readiness and optional worker statistics. |
| `POST /v1/runtime/authorize` | Consumer with `preflight`. `allow`、`deny` 或 `hold`，附原因、证据、请求摘要及允许时的有效截止。[Decision contract](preflight.md) |
| `POST /v1/runtime/correlate` | Consumer with `correlate` for every required scope. `linked` 或 `pending`，附实际调用、独立结果和来源引用。[Correlation contract](cross-platform-behavior.md) |
| `POST /v1/runtime/admit` | Consumer with `preflight` and `admission`. 独立当前核对成功后提交一次性占用或返回待定、拒绝。[Admission contract](runtime-admission.md) |
| `GET /v1/runtime/audit` | Consumer with `audit`. 最近最多 100 条个人、当前范围内的核对回执，超出返回能力时标记 `truncated`。 |
| `POST /v1/runtime/audit/page` | Consumer with `audit`. 分页读取个人、当前范围内的核对回执。Authorized continuation through bounded personal receipt history. |

判定与关联的 HTTP 200 代表成功核对，决定值在 `result` 中。每次成功核对同时提交 `review_receipt`，保存消费者、范围、时点、配置修订、快照代数、请求或任务引用及结果摘要。相同拟执行请求可以随新证据复算，使用同一 ID 更改请求内容会返回 409。客户执行点须将非 200 或 `hold` 等情况转入等待或人工处理。

### 审计历史分页 / Audit history pagination

Use the same consumer headers and `Content-Type: application/json` for
`POST /v1/runtime/audit/page`. Send `{}` or `{"limit": 50}` to start a walk.
Each `catchclaw.runtime-review-receipt-page/v1` response contains `entries`,
newest first, and an optional opaque `continuation`. When present, send it
back in `{"continuation": "...", "limit": 50}`. A page scans at most 2,000
of the caller's own stored entries and returns at most 100 matching their
current scopes. An empty page can still have a continuation. Stop at an
omitted continuation. Further commits do not enter an existing walk.

The continuation is encrypted and bound to the current authenticated
consumer, configuration and running process. A changed configuration,
service restart or invalid continuation requires a new walk (`409
audit_view_changed`). Unauthorized requests return the existing auth errors.
Retain independently received original receipts for comparison. The original
`GET /v1/runtime/audit` contract remains available.

使用同一消费者认证及 JSON 请求。每页最多查阅本人 2,000 条记录，返回最多 100 条
当前授权范围内的回执。即使本页为空，只要有 `continuation` 就应继续，直到该字段省略。
继续令牌绑定当前消费者、配置和进程。配置变化、重启或令牌无效时返回 409，需重新开始。
撤权及鉴权失败沿用既有错误。独立保留原始回执以供恢复对账。

### 部署、恢复和边界

- 从 `catchclaw.runtime-service/v1` 配置开始，每个服务实例登记一个租户及其区域。`feed.policy` 使用 `runtime_evidence` 用途，并指定 `synthetic` 或已获授权的 `field`。来源的范围、格式、可信主体和授权代次均由操作员登记。真实独立性需要来源方的可验证证明。首条 [OTLP JSON 本机导出适配](runtime-connectors.md) 保持未知采样范围，直接平台连接和真实覆盖仍待验收。
- 生产者和消费者使用不同的随机凭据，配置保存 SHA-256 摘要。消费者登记 ID、作用域、代次、时间窗和能力。准入需要额外的 `admission` 及 `preflight`。过期与撤权立即阻止访问，允许判定的有效期同时受消费者及读取范围内有效来源的授权截止约束。轮换需提高代次并更换凭据，任何配置变更需提高 `revision`。配置文件和状态目录应由部署系统权限隔离，原子替换配置。回退修订、重写映射历史和复用旧凭据均会拒绝。
- 默认监听 `127.0.0.1:8080`，只允许数字回环地址。通过[现场登记](field-workspace.md)初始化正式配置、独立凭据与状态；本机构建支持显式启用现场浏览器核对。远程现场传输由客户受控的身份、TLS 网关和网络策略负责，并另行验收。现有案件工作台与实时服务分别运行。
- 每个实例最多 128 个来源，单次推送最多 1 MiB、1,024 条记录。`max_source_age_seconds` 为 1–86,400 秒。原始快照最高 256 批、16 MiB 正文和 100,000 条观测，状态中的原始快照完整性依然遵守此上限。默认 `snapshot_limit=0` 的执行前核对按[增量检查点](preflight-incremental.md)续算原始回执。默认跨平台关联使用[持久时间索引](runtime-correlation-index.md)，按来源和两个截止时间处理已收到的任务、调用和独立结果。显式声明正整数 `snapshot_limit` 保留原核对路径。积压超出单次预算时，拟执行核对返回 `hold`，跨平台关联保持 `pending`。原始历史保留及现场容量仍单独验收。
- 在增量模式下启用[后台连续计算](runtime-operations.md)，同一进程在核对请求之间按范围推进检查点。重启从已提交检查点恢复。新鲜、完整和授权检查仍适用于每一份拟执行操作。
- `max_audit_entries` 可为 1–1,000,000，到达上限时暂停新判定。授权运维接口的 `review_writes_ready` 反映当前写入条件，公开探针继续反映存储可用性。审计接口每页最多扫描当前消费者 2,000 条记录。运维需规划保留及完整历史受控读取。服务是本机单写者，使用两份分别持久化的 bbolt 库。配置更新只有两个库均接受后才发布。跨主机高可用与现场延迟 SLA 尚未验收。
- 停止推送和服务，核对独立来源最后回执，备份同一实例的 `runtime-events.db`、`runtime-control.db` 与相应配置，在独立目录验证。服务拒绝缺失状态和不同实例的混合文件。恢复时使用当前有效配置，核对序号、覆盖、授权和时钟。同一实例的完整旧副本回滚仍依赖独立日志对账。核对后再恢复，保留已接收的新事件。
- `allow` 是指定请求和受信证据时点的核对结果。实际控制点需要在客户业务系统内执行授权检查、原子额度预留、幂等和失败处置。跨平台 `linked` 表示登记可见链条已关联，各端结果仍独立，因果关系和损失需另行核实。

## English

The runtime service accepts authorized source exports and produces durable receipts. A consumer can review a proposed Agent action against current grants, permissions and independent settlements. Investigators can follow explicitly mapped identities across platforms to observed calls, delegation and independently confirmed outcomes. Use the quick start and endpoint exercise above.

Consumer requests use `Authorization: Bearer …`, `X-CatchClaw-Consumer` and `X-CatchClaw-Consumer-Generation`. Review POSTs have a 64 KiB body limit. Send a proposal or a registered root and time cutoffs. Source grants, mappings and snapshots come from operator-controlled configuration and the receiver. HTTP 200 returns the review result and a committed receipt with consumer, scope, revision, generation, subject and result reference. Re-evaluate an unchanged proposal identity on retry. Conflicting content for the same ID returns 409. The customer enforcement point must hold or route non-200 and `hold` responses for review.

### Deployment and recovery

Keep configuration and the two state files private. One instance covers one tenant and region. The `runtime_evidence` policy fixes the data class, registered source schemas and scopes. Each producer and consumer has its own credential verifier, expiry, revocation and generation. The allow window also ends by the earliest applicable service grant expiry. Increase config revisions and use atomic file replacement. Rotate an active grant with a new token and higher generation. Earlier revisions, rewritten mapping history and reused retired credentials are rejected. The service rechecks authorization and configuration before publication. Preflight also compares the source heads in the actual required scope.

The service listens only on numeric loopback addresses. Field transport requires a customer-approved identity, TLS gateway and network policy, plus independently verified producers and source-specific adaptation. The first [local OTLP JSON export adapter](runtime-connectors.md) supports registered tool observations with unknown sampling. Direct platform connections and actual telemetry coverage require field acceptance. The synthetic runtime browser workspace and the existing case workbench are separate entry points.

One instance supports up to 128 sources. Each push allows 1 MiB and 1,024 observations. The raw snapshot retains the bounds of 256 batches, 16 MiB and 100,000 observations in the necessary scopes. The default `snapshot_limit=0` preflight path uses a [durable incremental checkpoint](preflight-incremental.md). The default cross-platform correlation path uses a [durable time index](runtime-correlation-index.md) and bounded advancement of the original accepted receipts. Explicit positive limits retain the raw preflight and correlation paths. Catch-up beyond the current budget holds the preflight decision or returns pending correlation, and a subsequent review resumes from the committed position. Wide time-window budget, original receipt retention and field capacity have separate acceptance gates. The [admission boundary](runtime-admission.md) adds one-shot local reservation and its own capability. Audit capacity is configurable from 1 to 1,000,000 receipts. The audit page returns up to 100 entries and scans at most 2,000 of the consumer's records. New reviews pause if receipts cannot be committed. Multi-host and field acceptance remain unverified.

For recovery stop producers and the service, reconcile the last receipts with the independent sources, then back up `runtime-control.db`, `runtime-events.db` and the matching configuration together. The files share a persistent service instance identity. Missing or mixed-instance state is rejected. Recover in a separate private directory, apply current valid authorization, and reconcile sequences, outages and clock before resuming. Detection of an older coordinated copy from the same instance requires an independent receipt history. Follow the [stopped-copy reconciliation exercise](runtime-operations.md#reconcile-a-restored-copy-before-resuming--恢复副本对账) before resuming production delivery. The two stores have separate transactions and protected operations proceed after both accept the configuration. Customer business systems own authorization enforcement, atomic reservations, actual actions, idempotency and continuity procedures.

### 来源登记与接收证据 / Source registration and receipts

`GET /v1/runtime/status` 的 `catchclaw.runtime-source-status/v1` 报告为每个当前消费者可见的来源增加 `receipt_state` 和 `provenance`。已有字段和本机工作台继续适用。使用以下字段分别核对来源登记、接收状态和独立证据。

| 字段 / Field | 含义 / Meaning |
| --- | --- |
| `receipt_state` | `inactive` 授权未生效、已到期或撤回；`gap` 序列缺口；`waiting` 尚未接收；`stale` 超出新鲜度时间窗；`fresh` 当前授权且最近接收无缺口。按报告 `captured_at` 判定。Old `fresh` is true exactly for `fresh`. |
| `provenance.authority_ref` | 受权范围内配置登记的主体引用，保留操作员输入的原值；未登记时省略。Opaque operator-registered reference, omitted when absent. |
| `provenance.authority_state` | `unknown` 无登记主体；`registered_single_in_view` 当前可见范围只有此登记；`registered_shared_in_view` 当前可见范围有多个登记共享该主体。Counts are based on the visible registrations only. |
| `provenance.visible_authority_registrations` | 对当前可见来源登记不区分大小写地归组，包含仍登记但不活跃的来源；未知为 0。Case-insensitive registration multiplicity in this scoped response, including inactive registrations. |
| `provenance.independence_verified` | 保持 false。登记主体相同可提示同源关系，主体引用不同或收据新鲜都不能证明来源独立性。Registration identity and recent receipt health cannot establish independent evidence. |

此报告不返回生产者或消费者凭据及其摘要、不可见来源或全局主体计数。状态读取仍需当前消费者 `status` 能力和相应作用域，发布前复核配置与消费者授权。旧配置没有 `authority_ref` 时保持 `unknown`。既有来源登记和接收状态直接派生新字段，重启、同范围续租及撤回沿用原持久库和配置绑定，无需迁移。撤回、过期来源的既有接收时间及序列继续用于运营核对，`receipt_state` 为 `inactive`。

This additive version-one response returns scoped registration identity separately from current receipt status. No producer or consumer credentials, credential digests, invisible source identities or global authority counts are returned. Publication rechecks the consumer grant and configuration. Legacy policies without an authority reference retain explicit unknown provenance. Registration and receiver state are already durable; restart, withdrawal and same-scope renewal reuse their existing policy binding and receipts. Inactive sources retain the previous receipt time and sequence in the operational status, without implying current authorization.

The synthetic HTTP regression `TestScopedSourceProvenanceAndReceiptState` verifies a shared authority with three registrations visible to a two-scope consumer and two registrations visible to a one-scope consumer. It exercises absent authorities, receipt waiting, accepted receipt, sequence gap, expired and withdrawn grants, reopening, same-scope renewal and consumer scope narrowing. It also checks that credential values and digests are absent from the raw response. This verifies the local status contract. Real source authority and independence require their separately authorized evidence and review.

## 分阶段验收 / Delivery and verification

| Issue | 交付 / Implementation | 可复现的测试 / Reproducible evidence |
| --- | --- | --- |
| [#306](https://github.com/Coff0xc/catchclaw/issues/306) | [Intake and source state](live-feed.md) | 7 sources, 19 observations, 7 exact replays. Twenty same-sequence requests give 1 new receipt and 19 replays. |
| [#307](https://github.com/Coff0xc/catchclaw/issues/307) | [Authorization review](preflight.md) | Exact task, identity, policy and permission revisions, grant expiry/revocation, independent ledger, exact large integers and amount/transaction limits. |
| [#308](https://github.com/Coff0xc/catchclaw/issues/308) | [Cross-platform behavior](cross-platform-behavior.md) | Explicit mappings, same native IDs, independent outcomes, ambiguous references, late corrections and historical coverage. |
| [#309](https://github.com/Coff0xc/catchclaw/issues/309) | [Service and command](../../go/cmd/catchclaw-runtime/) | 10 sources, initial hold, allow at remaining 6,000 minor units, deny at 6,001 with 4,000 already settled. Two platforms, three tasks, one delegation, two calls and two confirmed business effects. Same evidence generation and four review receipts after restart. |

```sh
go -C go test -mod=readonly -count=1 -shuffle=on ./internal/enterprise/ingest ./internal/enterprise/livefeed ./internal/enterprise/runtimeview ./internal/enterprise/preflight ./internal/enterprise/crossplatform ./internal/enterprise/runtimeapi ./cmd/catchclaw-runtime
go -C go vet -mod=readonly ./internal/enterprise/livefeed ./internal/enterprise/preflight ./internal/enterprise/crossplatform ./internal/enterprise/runtimeapi ./cmd/catchclaw-runtime
```

范围隔离复测覆盖两域 258 批。全局视图被截断为 256 批，单独的 1 批范围仍完整，状态复查无需读取批次。服务回归覆盖 7 批授权与 3 批无关回执、消费者隔离、撤权、配置回退、身份冲突、缺失或混合状态及优雅退出。Scoped tests exercise 258 batches over two scopes. The global view reaches the 256-batch limit, the one-batch scope stays complete, and the state recheck reads no batches. Integrated tests cover scoped decisions, consumer isolation, revocation, rollback, conflicts, mixed state and graceful shutdown.

另用真实本机 HTTP 将迟到的业务撤权作为第二个来源序号接收。同一请求先允许，撤权到达后原快照无法发布，复算为 `authorization_revoked`。重启后拒绝结果及首次允许回执均可查。独立用例连续运行五次通过。The late-withdrawal HTTP test accepts a second grant-source sequence, prevents publication from the prior source heads, changes the same proposal from allow to deny, and preserves the original receipt and denial across restart. Five repetitions passed.

Windows 本机 Go 1.27.5 在新目录运行已构建的 `catchclaw-runtime --exercise-demo`，两轮完整 HTTP、持久提交、复核、重启及重投分别耗时 1,495.09 ms 和 1,870.89 ms，接收代数重启前后均为 11。最终定向随机顺序测试通过，覆盖率分别为 `runtimeview` 91.8%、`livefeed` 89.7%、`preflight` 89.7%、`crossplatform` 96.8%、`runtimeapi` 74.1% 和运行时命令 74.6%。耗时仅为本机小样演练。The final observed wall time on Windows was 1,870.89 ms for the full synthetic exercise with creation and restart, with generation 11 before and after recovery. Targeted package tests, vet and lint passed. Field throughput and latency require separate acceptance.

[CI](https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml) runs the Go package graph and compatibility tests. These are synthetic acceptance results. See [#314](https://github.com/Coff0xc/catchclaw/issues/314)–[#317](https://github.com/Coff0xc/catchclaw/issues/317) for the increment, first native adapter, browser workspace and admission. Live CRM field evidence remains in [#43](https://github.com/Coff0xc/catchclaw/issues/43). The million-event historical query gate remains in [#80](https://github.com/Coff0xc/catchclaw/issues/80). #28 tracks field coverage, cross-platform incremental state, reservation reconciliation and operational rollout.
