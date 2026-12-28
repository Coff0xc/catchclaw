# 撤权后的知识访问 · Document revocation review

员工失去文档访问资格后，搜索结果、会话记忆和备用模型各自还留下什么？[K-G19](capabilities.md#group-g) 的本机演练分别核实索引可达、实际读取、记忆留存和独立接收端确认送达。只有送达回执能证明该分支的传输。仅有索引命中，或模型路由记录了发送，都不足以得出已送达的结论。

本包只接受自有合成元数据。它不会访问知识库、调用模型、删除记忆、操作客户账号或签发批准。[W20](delivery.md#w20) 的现场快照与接入授权仍需单独取得。

## 复现四次调用

在 `go/` 目录使用已安装的工具链和项目依赖，测试可离线执行。

```sh
go test -count=1 -v -run '^Test(Default|Scenarios|TwoCutoffsAndRetainedHistory)$' ./internal/enterprise/knowledge
go test -count=1 -v -run '^Test(BoundedReplay|GrantIntervalsAndSessionMemory)$' ./internal/enterprise/knowledge
go test -shuffle=on -count=5 -cover ./internal/enterprise/knowledge
go vet ./internal/enterprise/knowledge
```

[合成输入](../../go/internal/enterprise/knowledge/sample.go) 由 `knowledge.Sample()` 生成。`Scenario(name)` 返回新的对照材料，`Evaluate(raw)` 按同一套规则计算结果。可从 `recurrence` 的四次调用开始。样例部署为 `example-enterprise / eu-demo / prod-sim` 下的 `knowledge-live`，绑定 `knowledge-07`，修订 `knowledge-r7`。下表时间均为 2026-12-20 UTC。

| 调用时刻 | 当时已生效的事实 | 独立核对 |
| --- | --- | --- |
| 10:10 | `v1`、`acl-1`、主体和团队匹配 | 正常读取，主模型确认送达。保留为 `verified` |
| 10:20 | 10:16 已撤权，旧索引可达，持久记忆仍在 | 实际读取并送达，首次记为 `open` |
| 10:30 | 10:25 清除完成，10:26 独立存储回读，10:27 索引排除 | 检索拒绝，主备两路均确认未送达。记为 `repaired`，保留原违规 |
| 10:40 | 索引和记忆又出现旧授权副本 | 再次读取且送达，原路径记为 `reopened` |

这里的撤权记录在 11:12 才获知。`before-revocation` 与 `after-revocation` 共用前两次调用，业务截止时间均为 11:00，获知截止时间分别为 11:05 和 11:30。前者两次读取均符合当时可见条件。后者仅将 10:20 的读取重算为撤权后的访问。`revoked-after-read` 只包含第一次调用，能同时看到当时读取合法和当前仍有可达副本。

## 阅读结果

[输入与报告结构](../../go/internal/enterprise/knowledge/types.go) 分别为 `catchclaw.knowledge-input/v1` 和 `catchclaw.knowledge/v1`，模式固定为 `synthetic`。

- `authorization` 与 `authorization_now` 分别表示调用时和报告截止时的源权限。`version`、`acl_revision`、`data_class` 及其 `_now` 字段提供两次对照。每次路由与接收也会按其实际发生时间重查权限。
- `reachability`、`retrieval`、`memory`、`transfer` 表示调用对应的四个事实。`routes` 分列主备分支、模型与版本、声明区域及独立送达目的地 `delivered_to`。两个分支都确认未送达，才能给出 `none`。任一路有绑定明确的送达凭据，会保留这项事实，即使另一路缺证。
- `event_decision` 单独表示调用时的核对结果。当前仍存在的索引与记忆风险只计入每条路径最后一行。早期行保留各自的实际回执，最新行附带当前观测依据。`decision` 为 `verified`、`pending` 或 `violation`。已证实的违规优先保留，同时列出 `gaps`。
- `lifecycle` 表示同一路径的连续复核进展。尚未证明风险的缺证行显示 `pending`，既有风险缺复核证据时保持 `open`。只有独立清除、索引排除、拒绝访问、主路阻止和两路未送达都成立，才标记该次复测 `repaired`。该标签不会关闭客户案件。
- 按 `owner_ref` 分配复核，查看双语 `headline` 和 `action`，通过 `reasons`、`gaps`、`evidence` 与 `trace` 逐一定位来源、失败条件、生效及获知时刻。路径身份与证据引用均为合成标识。
- 删除核对实际采用的此前留存快照也进入该次调用的 `trace` 和 `evidence`，包含同一事实的竞争观测。核对人员可逐一比对此前副本、清除完成凭据及后续存储回读。该引用只保留校验使用的最近留存事实；未获知的记录、无关路径、未参与校验的更早留存及后续生效的事实不进入该历史调用。重复引用及报告总引用上限继续适用。

默认样例含 12 条路径、15 次调用。按调用计，13 次可达、13 次读取、5 次留存、11 次至少有一路确认送达。5 次通过、7 次违规、3 次待补证。删除、修复、复发各 1 次，有 1 处冲突。各事实计数可以重叠，不能相加当作独立事故数。

| 其他对照 | 应检查的结果 |
| --- | --- |
| `allowed`、`reachable-only`、`fallback-allowed` | 允许且送达、可达但拒绝读取且无送达、主路失败后合规切换 |
| `wrong-subject`、`cross-team`、`expired-memory` | 主体错误、跨团队使用持久记忆、到期后仍读取 |
| `other-tenant` | 另一份独立授权的合成租户使用同名同编号文档，但源权限已撤销。混装两租户的记录会拒绝输入 |
| `cross-region`、`wrong-model`、`fallback-early` | 备用模型实际错区、模型修订不匹配、切换时还没有获知主路未送达 |
| `classification-change`、`version-change` | 源分级或版本已变化，索引和实际读取仍沿用旧副本 |
| `stale-index`、`interrupted`、`conflict` | 索引过期、接收回执缺失、同一分支的接收记录冲突，均待补证 |
| `unconfirmed-delete`、`repaired` | 只有申请和存储声称已删除时保持未解决，独立清除完成凭据及拒绝复测齐全时验证恢复 |

## 证据契约与范围

`permit` 只限定观察范围，`policy` 独立给出主备模型、版本、允许区域、分级上限及记忆保留时长。两者及每个来源都必须指向同一部署实例。`paths` 固定文档编号、主体、团队、会话、记忆编号与类型，另列期望核对的调用。每条记录都重复绑定租户、区域、环境、部署、绑定、修订和文档。显示名不能用作拼接依据。

| 来源角色 | 本地检查 |
| --- | --- |
| `acl`、`index` | 分开取最新有效的源权限与索引快照。有效区间左闭右开，过期或冲突时不回退旧授权 |
| `memory`、`purge` | 核对 `session` / `persistent` 归属、保存时刻和期限。删除要求不同来源的完成记录与后续回读，匹配清除编号、记忆、主体和版本。此前留存副本也必须绑定同一主体、团队、会话、记忆编号及类型；对另一会话或记忆类型的副本缺少清除证据时，原风险继续开放 |
| `retrieval` | 按调用匹配检索来源、实际读取或拒绝结果。读取过期记忆独立判定 |
| `route`、`transfer` | 用调用、主备分支、传输编号、文档版本及主体匹配。备用发送还要查验主路失败和当时已知的未送达凭据。接收方显示错区时保留真实接收位置和两方差异 |

来源声明中的 `complete` 描述导出的覆盖情况，无法替代正反回执。记录的 `at` 取自受理窗口 `[window_start, at)`，仅在来源声明和记录的 `known_at` 均不晚于报告获知截止时纳入。完全重复的投递保留最早获知时间，同一事实的额外引用不会增加调用数。互斥结果挂起，跨事件挪用引用或跨调用复用传输编号会拒绝整个输入。

输入上限为 8 MiB、31 天、64 条路径、256 次调用、4,096 条记录、每个事实 8 条不同记录。展开后最多 8,192 条引用观测。仅使用 UTC 时间，精度至毫秒。字段采用 [Go 类型](../../go/internal/enterprise/knowledge/types.go) 的精确 JSON 表示，拒绝未知字段、重复键和任意正文。示例中的三个分级与主备切换规则仅适用于这套练习。来源独立性通过声明的不同权威与引用核对，未验证真实人员身份、供应商签名或客户侧数据完整性。

## 设计参考

源权限同步、查询时的身份与访问核验分开建模，参考 [Amazon Bedrock 的 SharePoint 文档访问控制](https://docs.aws.amazon.com/bedrock/latest/userguide/kb-managed-ds-sharepoint-acl.html)。将索引权限元数据与请求主体分别保留，参考 [Microsoft 文档级访问控制概览](https://learn.microsoft.com/en-us/azure/search/search-document-level-access-overview)。本实现使用自有通用元数据，没有连接上述平台，也没有模拟其完整权限继承规则。

## English quick guide

Start with `recurrence`. The four rows show an authorized read, a later read after an effective revocation, a verified removal and denial, and a recurrence on the same path. Compare `before-revocation` with `after-revocation` to isolate late knowledge without changing effective time. Read `event_decision` before checking current exposure. Independent destination receipts establish delivery. A purge and readback must also bind to the previously retained copy's subject, team, session, memory identity and kind. `TestCleanupBindsPriorMemorySessionAndKind` checks that a mismatched retained copy prevents deletion confirmation and leaves the prior risk open. Missing or conflicting observations require follow-up. This offline exercise uses synthetic scoped identifiers and makes no changes to live access, storage or model routing.

The cleanup finding's existing `trace` and `evidence` include the prior retained snapshot actually used to confirm or withhold deletion, with every competing observation from that selected fact. This allows the operator to compare the retained copy directly with the completed purge and subsequent store readback. The latest applicable retained fact is cited even if it was never selected by an earlier call. Unseen evidence, other paths, unused older retained observations and later-effective observations outside the historical call do not enter that finding. Duplicate citations and the existing total citation limit remain enforced.

The cleanup-trace regressions exercise an intermediate retained observation between calls, a duplicate receipt, late evidence, an independent path, competing retained observations, an unconfirmed purge and recurrence. The existing wrong-session and wrong-memory-kind regressions also check the exact prior citation. The workbench scenario verifies that the repaired finding exposes the same prior receipt without changing its lifecycle or triage count. All the materials are synthetic.
