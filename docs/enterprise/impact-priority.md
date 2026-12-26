# 业务处置顺序 · Business priorities

[工作项 #184](https://github.com/Coff0xc/catchclaw/issues/184) · [统一待办](triage.md) · [字段契约](../../go/internal/enterprise/priority/types.go) · [判定规则](../../go/internal/enterprise/priority/evaluate.go) · [原案绑定](../../go/internal/enterprise/workbench/priority_anchor.go)

同一份 `DEMO-MCP-01` 公告涉及三个部署。先联系哪一组，在哪里补证，哪个版本上确实有补偿措施？打开工作台，先加载内置案件，再进入 **业务处置顺序**，加载默认样例。从 **全部待办与观察项** 返回原案，核对主责、修订与引用。

| 部署 | 原始证据 | 处理建议 | 仍须核对 |
| --- | --- | --- | --- |
| `mcp-live` | 修复后回退，风险复发 | P1 处置，由 `owner-mcp-live` 跟进 | 业务后果未证实 |
| `mcp-unknown` | 上报为关键业务，当前版本缺证 | P2 加急核实，由 `owner-mcp-unknown` 补运行版本 | 未知版本不能推断受影响 |
| `mcp-secondary` | 风险仍在，当前修订的隔离措施有独立回读 | P3 处置，由 `owner-mcp-secondary` 跟进 | 回读到期或措施撤销后回到 P2 |

**仅供合成演练。** 敏感度和关键性是业务方上报的分类。独立回读指不同来源、权限主体和证据引用之间的结构化一致性。离线报告不能验证真实机构的独立性或原始数据的真实性。不要放入客户材料、真实人员标识、令牌或业务正文。此功能不调用外部系统、不写回案件或 CRM、不批准变更、不关单。

**Synthetic exercise only.** Load the built-in cases, then open **Business priorities**. Follow the original task from **All work items**. A rollback needs a response, a critical deployment with an unknown version needs urgent verification, and a scoped compensating control needs a separate readback. The priority projection uses reported business context. It cannot certify a real source or authorize remediation. Only matching cases receive a queue priority. Reopening the workspace drops this temporary projection and restores the original ordering.

## 使用自己的合成材料 · Use a scoped template

1. 用操作员或管理员身份导入受支持的 Go 报告，在 **业务处置顺序** 选择租户、区域、环境，下载当前模板。模板仅带案件绑定、时间窗口和待填字段，不含原始报告、人员或控制回执。
2. 保留每项 `binding`。填写 `sensitivity`（`public`、`internal`、`restricted`、`unknown`）与 `criticality`（`standard`、`important`、`critical`、`unknown`）。补充 `source.source_id`、`source.authority_ref`、`source.evidence_ref` 三个互异的合成引用，最长各 128 个 ASCII 字符，可用字母、数字、点、下划线、短横线和冒号。两项都未知且未申报控制时可保留空来源。删除某条分类仍保留对应原案，并列明缺口。
3. 核对 `at`、`known_at` 以及每项 `window`。模板默认一小时，按合成材料实际时限修改。区间包含 `valid_from`，不含 `valid_until`。撤回要同时填写 `revoked_at` 和 `revocation_known_at`。业务截止已越过撤回时刻且获知截止已覆盖撤回通知时，原结论停止适用。未生效、未获知、过期或已撤销的材料不能用于降低处理顺序。采用输入的双时点，离线回放不读取系统墙钟。
4. 如有补偿措施，可参照内置 `mcp-secondary` 条目添加 `control` 和 `control.readback`。两者各有自己的 `binding`、`window`、`source` 和同一 `control_id`。回执的 `claim_ref` 必须指向声明的 `source.evidence_ref`，`state` 只能为 `effective` 或 `ineffective`。单方申报、回读早于部署证据、复用原责任人或来源、跨版本借用回执均不能证明措施有效。
5. 在当前工作台导入填写后的 JSON。新报告、迟到事实、换版和复发会使相应旧绑定失效，重新下载模板后再核对。原主责缺失时显示缺口，经办人单列。保存新分析会按原有流程记一条审计活动，重复提交相同投影不会产生新处置。当前会话同一模块一次保留一个范围，查看其他范围或更早时点可用离线命令。

Use the operator-only **Download current template** action after loading Go reports. Fill the classification, source identifiers and validity window. Leave the generated case binding untouched. The optional readback needs the exact claim and a distinct observer. Upload that template to the same workspace. For a standalone CLI replay, also include the original synthetic JSON reports as objects in the top-level `reports` array.

## 判定边界 · Decision boundaries

- 绑定包含原案键、全历史规范摘要、连接器、部署、生效修订、版本和轮次。入口使用实际网关修订，供应链使用运行时修订与解析版本，行为报告用根任务部署与内核规则修订。没有运行版本时保留空值。修复目标版本、显示名称相似或引用同一公告均不能补齐绑定。
- 只有内核行为报告中可完整关联的违规结算交易才标为 `consequence=confirmed`。本版核对已归属调用、独立账本覆盖、交易终态、时序及违规发现的共同引用。单独的工具成功、受影响版本、入口暴露、口头损失或无账本的违规均保留 `unknown`。这项核对只说明存在上述已记录的交易，不能据此推算净损失。
- P1 处理已确认交易后果或复发。P2 处理当前风险，受限数据或关键业务的风险缺证进入 P2 加急核实。P3 包括普通核实、修复复核与有独立补偿证据的普通风险。P4 持续观察。控制不能降低已确认后果、复发、高影响或缺少分类的案件。报告中的 `reasons`、`gaps` 和 `evidence_refs` 分别列出依据、缺证和摘要引用。第一项引用为原案历史摘要，原始来源账号与观测正文不随回执公开。
- 每案只占统一待办的一行，原分组和过滤语义保留。同一优先级内沿用现有分组顺序。未加载分级时沿用原排序。专项发现、CRM 报告、案件生命周期、个人收件箱和原始账本各自独立。
- `GET /api/priority/template` 默认选择最新案件的范围，`GET /api/priority/template/{id}` 选择指定案件的范围。两者均要求操作权限。上传走 `POST /api/analysis/priority/upload`，使用分析页返回的 `revision` 和 `dependency_revision` 作为 `X-CatchClaw-Revision` 和 `X-CatchClaw-Dependency`，过期时返回 409。限定 UTF-8 单一 JSON，最大 8 MiB、最多 32 份原报告及 1,024 件原案。跨范围、错版、歧义键、冲突分类或额外的自定结论均拒绝。报告为临时投影，重启后需重新核对。

## 离线复现 · Reproduce locally

在仓库 `go/` 目录用独立工作台程序运行。选择尚未使用的文件名，重定向保存为无 BOM 的 UTF-8。下面的循环每次生成输入，再用 Go 内核和同一套判定规则复算。单独导出的模板如需离线核对，请将同范围原报告以 JSON 对象数组加入顶层 `reports`。对照旧材料时使用独立命令，避免更改当前工作台。

From `go/`, save each scenario as a new UTF-8 file and evaluate it with `--input`. A read-only scenario comparison does not update the live queue. `refund` and `refund-no-ledger` both produce a violation for T-17. Only the former establishes a settled consequence.

```sh
for scene in default shared-mcp discovery upgrade rollback missing duplicate revoked expired self-reported refund refund-no-ledger
do
  go run ./cmd/catchclaw-workbench --analyze priority --scenario "$scene" > "priority-$scene.json"
  go run ./cmd/catchclaw-workbench --analyze priority --input "priority-$scene.json"
done
go test -count=3 -shuffle=on -cover ./internal/enterprise/priority
go test -count=3 -shuffle=on ./internal/enterprise/workbench -run '^Test(Priority|Triage|GuidedInvestigationAtomicRestart|ModuleRegistryMatchesShellAndHelp|ScopedLocalAccess)'
go vet ./internal/enterprise/priority ./internal/enterprise/workbench
```

| 场景 | 可核验的差异 |
| --- | --- |
| `default`、`duplicate` | 9 份原始外部报告形成 13 案。重复原报告、重复上下文后投影逐字节一致 |
| `shared-mcp`、`discovery`、`upgrade`、`rollback` | 同一共享依赖的初次受影响、修复和复发。依次为 P2 处置、P3 复核、P1 处置 |
| `missing`、`self-reported`、`revoked`、`expired` | 无分类、自报措施、撤回和到期均不能沿用已核实的补偿顺序 |
| `refund`、`refund-no-ledger` | 同一 T-17 任务均由内核判为 `violated`。已结算且与违规发现关联时 P1，迟到撤权且缺账本时 P2，后果未知 |

[领域测试](../../go/internal/enterprise/priority/evaluate_test.go)覆盖双时点、独立来源、失效、重复、错版和冲突。[工作台测试](../../go/internal/enterprise/workbench/priority_test.go)逐项核对 12 个场景。[HTTP 与离线对照](../../go/internal/enterprise/workbench/priority_http_test.go)检查角色、来源范围、旧版回退顺序、模板上传、重复提交和原报告保留。域内计数对应合成案件，不代表客户现场准确率或处置时延。
