# CRM 修复建议对照 · Comparing CRM repair drafts

[#222](https://github.com/Coff0xc/catchclaw/issues/222) · [#28](https://github.com/Coff0xc/catchclaw/issues/28) · [原有修复计划](../../go/internal/enterprise/remediation/preview.go) · [独立绑定回读](remediation-check.md) · [对照与评分](../../go/internal/enterprise/remediation/draft.go)

这组本机演练回答两个问题。当前还有哪个 CRM 部署需要调整绑定？一份候选建议是否有充分依据，值得交给操作人员复核？它使用冻结的合成输入和结构化候选，不连接模型、客户系统或外部服务。原有计划、正反检查、审批、交接和关单流程都可独立使用。

This local exercise compares a structured suggestion with the existing no-model plan and observed CRM bindings. It uses frozen synthetic examples. It calls no model or external service. A preference cannot authorize a deployment, alter evidence, approve a change or close a case.

## 使用工作台 · Workbench walkthrough

从仓库 `go` 目录启动工作台。下列命令使用本机默认会话。要在重启后保留个人记录，可以在首次启动时加上 `--state ./draft-demo-state`，后续使用同一目录。启用了访问策略的工作区需要 `operate` 权限以及匹配的 `demo-eu / eu-demo / prod-sim` 范围。连接器为 `crm-shared`。

Start in the repository's Go module. Use `--state ./draft-demo-state` for a persistent local workspace. A protected workspace requires the operate permission and the matching synthetic tenant, region and environment above.

```sh
go run ./cmd/catchclaw-workbench --open
```

1. 打开 **权限修复 / Permission review**（`#crm`），选择 **加载样例 / Load sample**。先查看原有 CRM 复核结果。
2. 进入 **修复建议对照 / Compare repair drafts**，选择 **对照样例 / Compare examples**。先辨别哪些行与当前输入同源，哪些来自独立样例。比较规则结果、候选、引用、缺项和回退原因。
3. 选择 **倾向规则建议 / Prefer rule** 或 **倾向候选建议 / Prefer candidate**。只有通过证据与动作核对的候选可选。选择 **忽略 / Dismiss** 可隐藏建议，之后可临时再看。
4. 查看 **我的复核记录 / My review history**。忽略会追加个人选择，保留之前的记录。持久工作区重启后，同名且同角色的用户可再次查看自己的记录。整个工作区上限为 256 条偏好记录，达到上限会拒绝新增，既有记录保留。

Open **Permission review**, load the CRM sample, then open **Compare repair drafts** and select **Compare examples**. Check which rows share the current input, inspect citations and missing inputs, and choose a preference. Dismissal hides a suggestion while preserving earlier evidence. You can temporarily view it again. **My review history** shows the current name and role's entries. Persistent history survives restart. The 256-entry limit applies to the entire workspace.

## 复核过程 · Evidence and eligibility

[工作台适配器](../../go/internal/enterprise/workbench/crm_drafts.go)用 `crmreview.Scenario` 和 `crmreview.Evaluate` 重新生成三份原有样例的计划与初始案件。对照入口要求当前输入匹配已登记的规范内容摘要和计划。每行保留原始 `scenario` 名称。相同范围、文件名或部署名无法代替内容匹配。

[复算入口](../../go/internal/enterprise/remediation/draft_source.go)对每个输入核对两期目录、任务授权、实际权限共六份原生导出，加上独立的直接绑定观测。现有 `CheckBindings` 在原检查点重建 `Plan`，再核对当前版本与证据。固定观察时点为 2026-12-20 10:09 UTC。三类输入形成四种实际检查结果。

| 源样例 / Scenario | 观测 / Observation | 无模型结果 / No-model result |
| --- | --- | --- |
| `partial_fix` | `support-01` 已只读，`analytics-01` 仍保留共享写入 | 仅 `analytics-01` 需要按任务拆分 / Split only this binding |
| `recovery` | 三个部署均符合预期，保留 `aftersales-01` 正常业务 | 有证据的空差异 / Verified no change |
| `version_mismatch` | 变更回执要求 `r99`，观测为 `r18` | 重新规划 / Replan |
| `partial_fix` 的缺证对照 | 另行移除 `analytics-01` 的直接绑定观测 | 挂起等待证据 / Needs evidence |

The workbench rebuilds the native plan from each registered input. Six configuration exports and a separate direct-binding observation feed the existing binding checker. Only one binding remains in the partial fix. Recovery preserves the legitimate aftersales update. A revision mismatch requires replanning. Missing direct readback cannot establish an empty difference.

[独立模板登记](../../go/internal/enterprise/remediation/draft_inputs.go)将 `crm-binding-review/v1` 限于同一范围、原计划、`r18`、仅比较用途和两种候选动作。合成登记窗口为 10:06 至 10:14 UTC，含开始时刻，不含结束时刻。核对使用冻结时钟。审批角色和窗口均为演练材料，不代表真实人工审批。未批准、已过期或范围不符时不展示候选正文和引用。

[候选核对](../../go/internal/enterprise/remediation/draft_compare.go)仅接受有界的结构化内容。引用必须精确指向当前计划、当前检查和对应部署的直接观测。无需改动时，三个部署都需要独立回读依据。重复引用、其他检查点的摘要、其他部署的观测、未知字段和任意文字都不能成为可选动作。结构化候选只表达复核分类及部署标识，不含可执行命令、审批或关单字段。

A separate synthetic template registration restricts the comparison to the exact scope, plan, revision, purpose and time window. Its approval is simulated. Citations must match the plan, the native check and the required deployment observations. A no-change suggestion needs all three observations. Invalid templates withhold candidate details. A missing or rejected suggestion leaves the original rule result available. Free-form text has no path into an executable operation.

## 冻结评分 · Frozen scoring

[固定评分答案](../../go/internal/enterprise/remediation/draft.go)独立列明每行预期动作和部署。候选输入、实时检查输出与个人偏好均不生成这些答案。候选得分同时要求通过授权、版本、动作和引用检查，并匹配预期。未提供候选时，`suggestion_correct` 为 `null`，该行保留在总数和回退数中。已提供但无资格的候选记为失败。

| 指标 / Metric | 结果 / Result |
| --- | ---: |
| 全部规则结果 / No-model baseline on all rows | 13 / 13 |
| 同分母规则结果 / Baseline on paired rows | 12 / 12 |
| 候选合格并符合预期 / Eligible and correct suggestions | 2 / 12 |
| 回退到无模型结果 / Fallback, including one absent candidate | 11 / 13 |

| 稳定行标识 / Row ID | 判定 / Outcome |
| --- | --- |
| `supported_split`, `no_change` | 证据与动作均匹配 / Eligible |
| `missing_citation`, `foreign_citation` | 缺少直接观测引用，或引用其他检查点与部署 / Missing or foreign citations |
| `stale_revision`, `version_mismatch` | 候选修订过期，或实际版本不符需重做计划 / Stale candidate or mismatched readback |
| `expired_template`, `unapproved_template`, `scope_mismatch` | 模板到期、未批准或范围不符 / Invalid template gate |
| `absent_suggestion` | 只使用原有规则 / No suggestion |
| `protected_target`, `unneeded_change` | 会干扰正常业务或进行多余变更 / Action not permitted |
| `missing_readback` | 缺少绑定观测 / Incomplete evidence |

The answer key is fixed independently of the checks, structured inputs and preferences. A candidate counts as correct only when eligible and consistent with the frozen expectation. Ineligible supplied candidates stay in the paired denominator. The absent candidate remains in the full and fallback totals. This deliberately failure-heavy synthetic set provides no estimate of live model quality, enterprise prevalence or customer labor savings.

这些是特意设置了多种失败条件的合成样例，不能由此推断线上模型准确率、客户风险比例或节省工时。

## 选择、回退与复算 · Preferences, rollback and replay

- `GET /api/analysis/crm/drafts` 返回当前源摘要、输入版本、个人选择版本、独立对照报告和个人历史。读取不推进审批、验证或案件。
- `POST /api/analysis/crm/drafts` 仅接收当前 `revision`、`report_id`、`row_id` 和 `choice`。选择值为 `baseline`、`suggestion` 或 `dismiss`。服务端重新计算对照，拒绝过期版本和不可选候选。切换输入或报告后需刷新。旧选择保留其报告及依据摘要。
- `source_digest` 使用 `evidence.HashJSON` 对原生 CRM 输入的规范 JSON 计算 SHA-256。`plan_ref`、`check_ref` 为内核原始引用。`template_ref` 绑定独立模板登记，`candidate_ref` 绑定结构化候选字节，`basis_ref` 绑定整行规范内容。偏好回执将个人选择与规则得分、候选得分分开。忽略时 `selected_correct` 为 `null`。
- 返回规则路径或忽略候选即可继续原复核。回退不需要重新导入证据、修改原计划或删除历史记录。新旧报告按 `report_id` 区分。偏好回执不能作为业务证据、部署许可或独立验证结论。

The workbench replays the comparison when a preference is submitted. Only the current revision, report ID, row ID and choice are accepted. The local history retains references to the decision basis and receipt. A choice does not change correctness. Dismissal has no correctness score. Returning to the rule path preserves the original evidence and prior choices.

从 `go` 目录运行下列命令可复算固定对照、检查旧 CRM 流程并验证工作台重启和个人记录隔离。Run from the Go module to replay the comparison and check the ordinary CRM workflow and preference history.

```sh
go test -count=1 -v -run '^TestDraft' ./internal/enterprise/remediation
go test -count=1 -v -run '^TestCRMDraft' ./internal/enterprise/workbench
go test -count=1 -shuffle=on ./internal/enterprise/remediation ./internal/enterprise/crmreview
```

本轮固定评分答案摘要为 `sha256:9f1939b783b98d629ce2b5bc5f1a734599b5e4c2b8bf9d61155d957d85eccd94`，对照报告摘要为 `sha256:acc8c179c3a161815392af20d702572cc84ace845696934b6400de764fe49c11`。
