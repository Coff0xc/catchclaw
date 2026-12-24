# 共享部署的影响核对 · Shared deployment review

[工作项 #116](https://github.com/Coff0xc/catchclaw/issues/116) 在 [#28](https://github.com/Coff0xc/catchclaw/issues/28) 的离线范围内回答四个问题。谁被配置为可用这项部署？谁实际调用过？哪次调用有独立业务回执？哪些数据有独立交付记录？

The exercise separates configured access, observed calls, ledger confirmations and delivery records. A match documents activity on the deployment. It cannot establish exploitation, causation, loss or damage. All inputs are synthetic. The evaluator never contacts an external system, executes a tool or grants access.

## 从一笔操作开始 · Follow one operation

在工作台选择共享部署的合成演练。两名 Agent 都叫 `Case assistant`，都配置为可用 MCP 部署 `router-live`。从资产页查看稳定资产 ID，再从关联进入委托记录。

- `case-analyst` 只有配置关系。当前观测没有调用证据，不能推断它从未调用。
- `case-publisher` 的运行身份是 `publisher-session-42`。请核对 `task-301` 下的 `operation-0`、`call-0` 和独立账本的 `receipt-0`。边界来源另行记录 `delivery-0` 向 `inbox-eu` 交付 `internal` 数据。
- `operation-1` 对应 `call-1` 和完成回执 `receipt-1`。这个本地更新未请求传输，不能计作第二次交付。

Both agents display the same name. Open `case-analyst` to see a configured dependency with no observed call in the available evidence. Follow `case-publisher` to its two calls. The first completed and has an independent delivery record. The second is a local update with a separate completion receipt. Look up `agent_key`, `deployment_key` and `relation_id` in the catalog, and `finding_id` in the delegation report. Each verified link carries the matching evidence references.

## 离线复算 · Offline replay

在仓库的 `go/` 目录运行。第一条命令输出一个包含三份原始材料的模板，第二条读取模板复算。已有独立工作台二进制的用户可用其路径替换 `go run ./cmd/catchclaw-workbench`。旧版 Windows PowerShell 用户可直接在工作台下载 UTF-8 JSON 模板，以免重定向输出改变编码。

From `go/`, export the template, then replay the saved UTF-8 JSON. A standalone workbench executable can replace the `go run` prefix and package path. The CLI envelope uses `schema` value `catchclaw.impact-bundle/v1` and three JSON objects.

```sh
go run ./cmd/catchclaw-workbench --analyze impact > impact-bundle.json
go run ./cmd/catchclaw-workbench --analyze impact --input impact-bundle.json
```

| 字段 / Field | 合成材料 / Synthetic document | 说明 / Purpose |
| --- | --- | --- |
| `assets` | [assets.json](../../go/internal/enterprise/impact/assets.json) | 资产、登记事实与观测关系。Raw [catalog](asset-catalog.md) input. |
| `delegation` | [delegation.json](../../go/internal/enterprise/impact/delegation.json) | 授权链、调用、业务回执和传输。Raw [delegation](delegation.md) input. |
| `mapping` | [sample.json](../../go/internal/enterprise/impact/sample.json) | 经授权的部署、来源和逐笔映射。Explicit permit, source identities and mapping revisions. |

在浏览器单独导入 `mapping` 时，必须已有与之匹配的两份当前报告。三份材料共用 `example-enterprise / eu-demo / prod-sim`，委托连接器为 `case-routing-exercise`。这个演练独立于原有入口、供应链、退款及其他样例。相同名称、相邻时间、相同工具或相同任务标识均不足以复用关联。

A mapping-only upload depends on both current reports. Keep the unrelated demonstration connectors separate. In Go, `impact.Sample()` and `impact.Scenario(name)` return only the mapping. `impact.Samples(name)` returns mapping, catalog input, delegation input and error, in that order. Evaluate the two source documents with `catalog.Evaluate` and `delegation.Evaluate`, check both errors, then call `impact.Evaluate(mapping, assetsReport, delegationReport)`. Supply their actual normalized outputs. Arbitrary uploaded report JSON is outside this API's trust boundary.

## 对照演练 · Replay matrix

事件截止时间固定在 `2026-12-20T12:30:00Z`。两个 `before-*` 场景的知悉截止时间为 `12:40Z`，其他场景为 `12:55Z`。每行都保留 2 个配置可用的 Agent、1 个有实际观测的 Agent 和 2 次原始调用。表中只统计严格关联后可归到这项部署的事实。

Each row retains two configured agents, one observed agent and two original runtime calls. The table counts only evidence linked to the permitted deployment. The correction and revocation become known at 12:45 UTC. Load all three inputs together when changing source documents or the knowledge cutoff.

| 场景 / Scenario | 关联调用 / Linked | 完成 / Effects | 交付 / Delivered | 说明 / Interpretation |
| --- | ---: | ---: | ---: | --- |
| `default` | 2 | 2 | 1 | 一次交付和一次本地更新。One delivery and one local update. |
| `missing` | 0 | 0 | 0 | 没有映射。No mapping. |
| `unbound` | 0 | 0 | 0 | 两条映射已解绑。Both mappings withdrawn. |
| `before-correction` | 1 | 1 | 0 | 第一笔调用标识错误。Wrong first call ID. |
| `corrected` | 2 | 2 | 1 | 补正版本已知。Correction visible. |
| `before-revocation` | 2 | 2 | 1 | 尚未收到撤权。Withdrawal still unknown. |
| `revoked` | 0 | 0 | 0 | 已知授权自 12:19 撤回。Permit revoked effective 12:19. |
| `rebound` | 0 | 0 | 0 | 同名部署更换绑定代次。New deployment binding generation. |
| `conflict` | 0 | 0 | 0 | 批准人与运行观测来源重复。Shared approval and runtime authority. |
| `no-receipt` | 2 | 0 | 0 | 缺少独立结果回执。No independent business receipts. |
| `no-transfer` | 2 | 2 | 0 | 保留账本结果，交付待核。Business completion remains verified without delivery evidence. |

## 判定契约 · Evidence contract

1. **范围和时间。** 映射格式为 `catchclaw.impact-input/v1`，限单个 UTF-8 JSON、2 MiB 和 1,024 条修订。三个输入须为 `synthetic`，租户、区域、环境、`at`、`known_at` 完全相同。委托来源还需匹配连接器。时窗使用左闭右开区间。授权、登记绑定须覆盖各相关事件和核对时点。仅当撤权的 `revocation_known_at` 到达才应用 `revoked_at`。
2. **来源和身份。** `permit` 指明部署 ID、来源的外部标识及绑定代次，以及登记、运行、授权、委托来源。资产和 Agent 都要有归属、唯一有效登记绑定和该来源的 `identity_verified=yes` 事实。配置关系用 `potential/can_use`，调用观测用 `called/calls`。来源过期、不完整、权限冲突、换绑或缺证时保留可见的原始观测，暂停受影响的关联。
3. **逐笔核对。** `bind` 关联同一运行身份、任务、操作、调用、末级授权、精确权限组合及调用时间。核对原始关系的批次、两个端点的绑定证据及调用引用。根据委托报告的来源、角色、事件时间、知悉时间和引用复算调用、回执、传输的事件摘要。完成只计唯一且精确匹配的 `completed`，交付还要有指向该回执的独立 `delivered` 和实际目的地、数据分类。`denied` 与 `blocked` 不计为成功。
4. **修订和回退。** 每个映射 ID 取知悉截止前的最高修订，补正需新证据和更晚知悉时间。`unbind` 不携带 `claim`。重复投递幂等，冲突或错误新版均不会回用旧版。变更任一来源后应对两份当前报告重新复算。若范围或时点不符，调用方须丢弃旧关联。原始证据由各自来源保留。

**Scope and time.** The strict mapping accepts one synthetic UTF-8 document up to 2 MiB with at most 1,024 revisions. Reject mismatched tenant, region, environment, delegation connector or effective and knowledge cutoffs. Half-open permission and binding windows must cover the review and the relevant events. A revocation applies from its effective time once the revocation is known.

**Identity and authority.** Pin the authorized deployment, inventory and runtime collectors, and grant and delegation authorities. Require an owner, a unique inventory binding and the positive `identity_verified=yes` observation for each endpoint. Keep `potential/can_use` separate from `called/calls`. Source separation is checked against operator declarations. The exercise does not authenticate a real organization.

**Exact evidence.** Match the runtime reference, timestamp, task, operation, call, terminal grant, actor and full permission tuple. Verify the cited source, role, evidence ID, timestamps and normalized event digest for each tool call, receipt and transfer. An independent `completed` ledger record counts once. A `delivered` transfer must also cite that receipt and identify the observed destination and data class. A denial or a blocked transfer never increments the corresponding success count.

**Corrections.** Replay the newest visible revision for each mapping ID. A fresh revision needs new evidence and a later knowledge time. An `unbind` has no claim. Conflicting revisions, reused evidence or a failed correction leave affected links unresolved. Re-evaluate both current sources whenever either changes. On scope or cutoff rejection, discard prior links. The output `catchclaw.impact/v1` includes both report digests for change detection. Source authentication remains an operator responsibility. `pending` counts diagnostic gaps. Incident counts and harm estimates require separate evidence.

## 验证 · Verification

```sh
go test -count=1 -v -run 'TestPairedExercise|TestScenarioMatrix|TestLateRevocationInActualDelegationReport' ./internal/enterprise/impact
go test -count=3 -shuffle=on -cover ./internal/enterprise/impact
go vet ./internal/enterprise/impact
```

测试还覆盖调用时间相差 1 纳秒、同名替换、来源轮换、权限撤回、证据引用复用、乱序和重复导入、跨范围拒绝，以及原始报告不被改写。测试 `TestLateRevocationInActualDelegationReport` 直接向委托材料加入迟到撤权。12:45 起关联从 2 条变为 0 条，原委托报告仍有 2 次完成和 1 次交付。

The tests exercise one-nanosecond mismatches, same-name substitution, rotated authorities, reused evidence, duplicate and reordered input, scope rejection and source immutability. A separate late grant revocation in the underlying delegation export removes both links at 12:45 while the original ledger and delivery observations remain available.

## 浏览器核对与回退 · Workspace checks

- 在「部署影响」加载合成材料，检查两次已关联调用、两条业务结果、一次独立交付。选择「获知撤权后」，展开「各来源的独立事实」。所有部署关联均已撤去，原始委托中的两次业务结果与一次交付仍可核实。选择「返回当前结果」离开临时演练。
- 在空工作区分别将上表的 `assets.json` 导入「AI 资产」，将 `delegation.json` 导入「委托与执行」，最后在「部署影响」导入 `sample.json` 中的映射。此时可以从资产进入已核实调用，也可以从调用返回部署。替换任一来源会撤下旧链接。新关联需要重新提交相同范围、相同时点的映射，旧标签页不能提交过期关联。
- 单独的三件套使用自带材料，不按名称跳转至工作区中恰好同名的记录。临时关联仅保留在内存，关闭服务时清除。授权撤回需要让新证据进入核对，系统不会主动联系授权方。

In **Deployment impact**, compare the verified pair with the revoked and corrected examples. Expand **Independent source records** to see which facts survived withdrawal. A standalone bundle never links by name to another report. For bidirectional links, upload the paired source documents to **AI assets** and **Delegated actions** before importing only the mapping. Changing either input invalidates the projection. Reimport the mapping after a restart.
