# 跨平台任务关联 / Cross-platform task correlation

[中文](#中文) · [English](#english) · [合成样例 / Synthetic example](#example) · [复算 / Replay](#replay)

## 中文

两个 Agent 都声称完成了退款，甚至连任务号、调用号和交易号都相同。先看 `mappings`，确认运营人员把哪些平台的原生根任务登记到同一企业任务。再按各自的 `scope` 展开 `tasks → delegations → attempts → outcomes`。最后查看每项的 `evidence_refs`，在 `citations` 核对来源、批次序号、原始运行引用、观测引用、来源修订和两个时点。

- **先看范围和缺口。** `required` 固定应核对的平台。每个连接器在一个企业根任务下只能有一组来源，至少两个连接器。即使 B 没有映射，也要保留 B。`missing` 列出没有当前有效映射的端点，`coverage` 分别列出各端的任务、调用、业务结果来源。已映射但尚未收到任务时看 `mapped_task_missing`。
- **再看时间。** `at` 截止业务事实，`known_at` 截止接收方当时已知的材料，须满足 `at ≤ known_at ≤ captured_at`。事件以接收批次的 `received_at` 为获知时间。导出结束不代表已经收到。每端只选此时已知且已经生效的最高修订，适用区间为 `[valid_from, valid_until)`，仅用区间内事实。更高修订过期或撤销后不会自动恢复旧修订。
- **分开读计数。** `calls` 统计实际尝试，`successful_calls` 只统计工具明确报告的成功。`outcomes` 统计独立来源可归属的终态，含失败、无效果及有依据的冲正。`business_effects` 仅统计 `settled`、`committed`、`completed_read`。`unresolved` 是还没有任何可归属终态的尝试数。冲正保留原交易及其引用，以上数字均不能用于计算净额或认定损失。
- 有实际可归属待定账本回执且尚无对应终态时，`pending_outcomes` 单独展示当前可见的最近业务时点、获知时点、交易、调用及原始证据。相同最近时点的冲突记录不发布此明细。待定回执保持 `outcome_pending`，原有终态、业务影响与未解决尝试计数沿用既有定义。终态在后续获知后取代该笔待定回执；历史获知时点仍可读取原待定证据。
- **按缺证处理。** `linked` 只说明登记范围内的可见链条已经连通。任一必要来源缺证、断流、采样、冲突或映射失效时为 `pending`，按 `reasons` 核对，仍可查看有依据的局部事实。来源当前已停用时，历史查询也不会返回该来源的事件或接收时间。截断快照只报缺口，不归属事实。租户、区域或根任务不符时不返回登记和事实明细。

### 登记与信任边界

本机运营方独立保管来源策略和映射。接入方先检查读取者获准访问全部必需范围，调用 `ValidateMappings(policy, set)` 核对配置，再用 `Evaluate(snapshot, policy, set, query)` 对受信接收方快照只读复算。请求方和导出数据都不能指定映射。来源策略用途为 `runtime_evidence`。每个来源须有明确的 `authority_ref`，任何结果方都不能同时是必要的任务或调用报告方。运营方还须在系统外核实真实独立性及 `proof_ref` 所指证明。引用本身不能证明来源身份。

相同修订、相同内容可重送。相同端点同修订内容冲突应在加载时拒绝。任务只沿显式父子边核对委托人及执行人。调用还要核对任务、执行人、部署和时序。账本按本端调用号或唯一操作号定位，核对目标、接收人和其他已给定的关联字段。业务回执按完整活动及关联号唯一匹配。`execute_tool` 记录只能证明发生尝试。不会根据同名、事件距离或另一端的交易补证。

以下测试仅验证本机合成输入。投产还需另行验证实际来源授权、身份、数据完整性和交付范围。该结果不签发授权，不批准执行或关单。

## English

Two agents report successful refunds with identical native task, call and transaction IDs. Start with `mappings` to see which native roots the operator registered against the enterprise task. Follow `tasks → delegations → attempts → outcomes` within each `scope`. Resolve each `evidence_refs` entry in `citations` to the source, sequence, run, observation, revision and both timestamps.

- **Check scope and gaps.** Keep every expected platform in `required`, even if a mapping is missing. One enterprise root requires at least two connectors, each with a single set of sources. `missing` lists endpoints without a current mapping. `coverage` shows the task, call and outcome sources separately. `mapped_task_missing` means the mapping exists but the registered task was not observed.
- **Read both clocks.** `at` limits business events. `known_at` limits receiver knowledge, with `at ≤ known_at ≤ captured_at`. The receiver first knew an event at the batch's `received_at`. Export completion can precede receipt. Each endpoint uses the highest known revision effective by `at` and only events within `[valid_from, valid_until)`. Expiry or withdrawal of that revision cannot revive its predecessor.
- **Keep the counts separate.** `calls` counts attempts. Only explicit tool success increments `successful_calls`. `outcomes` counts independently attributable terminal records, including failures, no effect and substantiated reversals. Only `settled`, `committed` and `completed_read` increment `business_effects`. `unresolved` counts attempts with no attributable terminal record. A reversal preserves the original transaction and evidence. These counts establish neither a net amount nor a financial loss.
- When a currently authorized attributable ledger transaction has a pending receipt and lacks a terminal receipt, `pending_outcomes` exposes its latest visible effective and knowledge times, exact transaction/attempt and original citations separately. Conflicting receipts at that latest time withhold the pending detail. The existing `outcome_pending` reason and terminal, effect and unresolved-attempt counts retain their original meanings. Once the terminal receipt is known, it supersedes that transaction's pending detail; a historical knowledge cutoff still exposes the original pending receipt.
- **Handle gaps.** `linked` means the visible chains connect within the registration. Missing evidence, a source gap, sampling, conflicts or an invalid mapping keep the result `pending`. Read `reasons` alongside any remaining supported facts. An inactive source contributes no events or receipt times, including in historical queries. A truncated snapshot produces no attributions. A tenant, region or root mismatch returns no registration or fact details.

### Registration and trust

Keep the source policy and mappings under independent local operator control. The caller must authorize the reader for every required scope, check configuration with `ValidateMappings(policy, set)`, then call `Evaluate(snapshot, policy, set, query)` on a trusted receiver snapshot. Keep registrations out of request bodies and source exports. Use a `runtime_evidence` policy with an explicit `authority_ref` for every source. No outcome authority may be a required task or call producer. Operators must verify actual independence and the material behind each `proof_ref` separately. References alone do not authenticate a producer.

Exact redelivery of a revision is safe. Reject contradictory registrations at the same endpoint and revision on load. Follow only explicit parent edges and check delegator, actor, deployment and event order. Bind ledger rows to a local attempt or an unambiguous operation and check target, recipient and any additional identifiers. Business receipts require a unique match on the full activity and correlation ID. An `execute_tool` span only proves an attempt. Names, time proximity and another connector's transactions cannot fill a gap.

The tests use local synthetic inputs only. Live producer authorization, identity, completeness and delivery scope require separate field evidence. The result grants no authority to execute an action or close a case.

## Example

[合成输入 / Synthetic inputs](../../go/internal/enterprise/crossplatform/fixture_test.go) · [报告字段 / Report fields](../../go/internal/enterprise/crossplatform/types.go)

2026-12-20 UTC · `demo-eu` · `eu-demo` · `prod-sim` · `synthetic`

| 来源 / Source | A | B | 登记类型 / Schema | 登记主体 / Authority |
| --- | --- | --- | --- | --- |
| 任务 / Task | a-tasks | b-tasks | `ingest.BehaviorTasksSchema` | task-owner |
| 调用 / Call | a-calls | b-calls | `ingest.BehaviorInvocationsSchema` | tool-owner |
| 账本 / Ledger | a-outcomes | b-outcomes | `ingest.BehaviorLedgerSchema` | book-owner |

两端分别报告同一组本地编号。Each connector independently reports the following native IDs.

| UTC | 两端各自的事实 / Per-connector history |
| --- | --- |
| 10:00 | `native-17` · `planner` · `dep-root` |
| 10:01 | `planner` → `worker-17` · `worker` · `dep-worker` · `op-1` |
| 10:02 | `call-1` · `refund` · `obj-1` · `succeeded` |
| 10:03 | `tx-1` · `call-1` · `settled` · `5000` CNY minor units |
| 10:05 | 导出结束 / Export ends |
| 10:06 | 接收六批，每源序号 1 / Six batches received, sequence 1 per source |

本机映射 / Local `MappingSet`

```json
{
  "schema": "catchclaw.cross-platform-mappings/v1",
  "tenant_id": "demo-eu",
  "region": "eu-demo",
  "root_task_id": "enterprise-17",
  "required": [
    {
      "scope": {"environment": "prod-sim", "connector": "agent-a"},
      "task_source_id": "a-tasks",
      "invocation_source_id": "a-calls",
      "outcome_source_id": "a-outcomes"
    },
    {
      "scope": {"environment": "prod-sim", "connector": "agent-b"},
      "task_source_id": "b-tasks",
      "invocation_source_id": "b-calls",
      "outcome_source_id": "b-outcomes"
    }
  ],
  "mappings": [
    {
      "endpoint": {
        "scope": {"environment": "prod-sim", "connector": "agent-a"},
        "task_source_id": "a-tasks",
        "invocation_source_id": "a-calls",
        "outcome_source_id": "a-outcomes"
      },
      "native_task_id": "native-17",
      "proof_ref": "order-a",
      "revision": 1,
      "valid_from": "2026-12-20T09:59:00Z",
      "valid_until": "2026-12-20T11:00:00Z",
      "known_at": "2026-12-20T10:00:00Z",
      "revoked": false
    },
    {
      "endpoint": {
        "scope": {"environment": "prod-sim", "connector": "agent-b"},
        "task_source_id": "b-tasks",
        "invocation_source_id": "b-calls",
        "outcome_source_id": "b-outcomes"
      },
      "native_task_id": "native-17",
      "proof_ref": "order-b",
      "revision": 1,
      "valid_from": "2026-12-20T09:59:00Z",
      "valid_until": "2026-12-20T11:00:00Z",
      "known_at": "2026-12-20T10:00:00Z",
      "revoked": false
    }
  ]
}
```

双时点查询 / `Query` for a snapshot captured at 10:30 UTC

```json
{
  "tenant_id": "demo-eu",
  "region": "eu-demo",
  "root_task_id": "enterprise-17",
  "at": "2026-12-20T10:05:00Z",
  "known_at": "2026-12-20T10:10:00Z"
}
```

| 单独改变的条件 / Independent variation | 预期 / Expected result |
| --- | --- |
| 完整材料 / Baseline | `linked` · 2 platforms · 4 tasks · 2 delegations · 2 calls · 2 successful calls · 2 outcomes · 2 business effects · 8 citations |
| B 账本为空，10:12 才收到 / B's ledger arrives at 10:12 | 10:10 `pending` · `outcome_missing` · 2 calls · 1 effect · 1 unresolved → 10:12 `linked` · 2 effects |
| B 错号，10:12 更正，10:14 撤销 / Wrong B root corrected at 10:12 and withdrawn at 10:14 | `mapped_task_missing` → `linked` → `mapping_revoked` |
| B 端标记断流 / B source has a gap | `pending` · `source_gap` · 2 observed outcomes |
| B 账本停用 / B ledger deactivated | `pending` · `source_inactive` · 1 outcome |
| B 重投相同回执 / B redelivers an identical receipt | 2 effects · 8 citations |
| B 增加一份相同事实的证明及另一笔独立交易 / B adds a second proof and a distinct transaction | 2 calls · 3 effects · 10 citations |
| 三端中 A、B 的不同账本共用同一观测引用 / A and B claim one observation reference in a three-connector replay | `pending` · `event_conflict` · 仅保留 C 的回执 / Only C's receipt survives |

## Replay

在仓库根目录执行。Run from the repository root.

```sh
go -C go test -mod=readonly -v -run '^Test(TwoIndependentPlatforms|NoBorrowingEvidence|MappingCorrectionsAndWithdrawal|ToolCallWithIndependentBusinessOutcome)$' ./internal/enterprise/crossplatform
go -C go test -mod=readonly -count=3 -shuffle=on -cover ./internal/enterprise/crossplatform
go -C go vet ./internal/enterprise/crossplatform
```

[重放和晚到回执 / Replay and late receipts](../../go/internal/enterprise/crossplatform/evaluate_test.go) · [范围与断流 / Scope and gaps](../../go/internal/enterprise/crossplatform/boundaries_test.go) · [冲正和并发复核 / Reversals and concurrent reads](../../go/internal/enterprise/crossplatform/attribution_test.go)
