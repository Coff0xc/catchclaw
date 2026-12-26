# 复算剩余绑定差异 · Check outstanding binding changes

客服和分析部署原来都有不需要的更新权限，售后仍需获批更新。先用 `risk plan` 生成按任务拆分的方案。变更后，再用 `risk plan --check-plan` 核对**还差哪些绑定**。独立观察必须明确给出绑定名称。仅凭权限导出中缺少 `update`，无法证明部署已切换至 `crm:read-only`。

Support and analytics should lose update access. After-sales still needs approved updates. Create the original split with `risk plan`, then use `risk plan --check-plan` to identify outstanding binding changes. A direct observation must name each binding. An absent `update` grant alone does not establish which binding is active.

**仅限本机合成演练 · Local synthetic inputs only.** 复算只读取原有导入包、案件历史和文件。命令没有企业写入、审批、复核或关单权限。输出不能传给 `risk verify` 充当计划或验证记录。变更回执只锚定计划、执行时点与预期版本，实际状态仍需独立证据。

The check reads local packets, case history and supplied files. It cannot write to an enterprise system, approve a change, verify business outcomes or close a case. The result cannot replace a plan or a verification record. The change receipt identifies the plan, execution time and expected revision. Separate evidence must establish the actual state.

[原始预演](../../go/internal/enterprise/remediation/preview.go) · [差异核对](../../go/internal/enterprise/remediation/binding_check.go) · [证据检查](../../go/internal/enterprise/remediation/binding_evidence.go) · [CLI](../../go/internal/cli/risk_plan_check.go) · [业务复核](../../examples/enterprise/crm/README.zh-Hans.md)

## 先看结果 · Interpret the result

| `state` | `binding_changes` | 操作 · Next step |
| --- | --- | --- |
| `satisfied` | `[]` | 所有绑定与生效权限一致，其他事实未变。继续独立业务复核。All bindings and permissions match. Continue with independent business checks. |
| `remaining` | 非空数组 · Nonempty array | 只列出仍在原绑定的计划内对象。按当前版本重新评审。Review the remaining original moves against the current revision. |
| `needs_evidence` | `null` | 缺少可用快照、条件、完整范围或新鲜证据。补齐后再算。Supply complete, current observations and retry. |
| `replan` | `null` | 版本不符、保护项变化、意外绑定、其他字段漂移或评审过期。重新评估。Reassess version mismatches, unexpected changes or expired review windows. |

非法输入、范围越界、未登记的来源、错提案或错案件轮次会直接报错，没有判定输出。请先读 `state`。只有 `satisfied` 才能把空数组解释为目标已满足。`results` 列出已核对的部署和证据引用。全局前置条件不成立时，`reason_code` 解释为什么无法逐行比较。

Invalid documents, foreign scope, an unregistered source or a different proposal or case round produce an error without a report. Read `state` first. Only `satisfied` represents a verified empty configuration difference. `results` records per-deployment findings and evidence references. A global prerequisite failure is explained by `reason_code`.

## 可复现实例 · Reproduce the CRM example

在 `examples/enterprise/crm` 目录使用 Bash、`jq` 和本版本 `catchclaw`。以下命令新建临时目录。前半段导入样例并记录原始评估，只读核对本身不写账本。请勿使用真实凭据、业务正文或客户材料。

Use Bash, `jq` and the matching `catchclaw` binary from `examples/enterprise/crm`. Preparation creates a temporary directory, imports synthetic packets and records the original assessment. The comparison itself leaves the ledger unchanged. Do not use production credentials or customer data.

```bash
set -euo pipefail
work=$(mktemp -d)
mkdir "$work/out"
jq '.sources += [{
  "source_id":"crm-bindings",
  "schema":"catchclaw.direct-binding-snapshot/v1",
  "authority_ref":"observer:bindings",
  "scope":{"environment":"prod-sim","connector":"crm-shared"}
}]' import-policy.json > "$work/policy.json"
scope=(--policy "$work/policy.json" --region eu-demo --environment prod-sim --connector crm-shared)
import_crm_packet() {
  catchclaw risk import --policy "$work/policy.json" --region eu-demo --source "$1" --input "$2"
}
import_crm_packet directory directory.json
import_crm_packet approved-tasks tasks.json
import_crm_packet effective-permissions permissions.json
catchclaw risk assess "${scope[@]}" --at 2026-12-20T10:03:00Z --record > "$work/state.json"
case_id=$(jq -er '.cases[0].case_id' "$work/state.json")
catchclaw risk plan "${scope[@]}" --at 2026-12-20T10:03:00Z \
  --case "$case_id" --template binding-template.json > "$work/plan.json"
jq --arg plan "$(jq -er '.plan_id' "$work/plan.json")" '.plan_ref = $plan' \
  verification/change-receipt.json > "$work/change.json"
import_crm_packet directory verification/directory-readback.json
import_crm_packet approved-tasks verification/task-readback.json
import_crm_packet effective-permissions verification/permission-readback.json
jq --arg plan "$(jq -er '.plan_id' "$work/plan.json")" '.plan_ref = $plan' > "$work/bindings.json" <<'JSON'
{
  "schema": "catchclaw.direct-binding-snapshot/v1",
  "data_class": "synthetic",
  "scope": {"tenant_id":"demo-eu","region":"eu-demo","environment":"prod-sim","connector":"crm-shared"},
  "source_id": "crm-bindings",
  "plan_ref": "bind-to-your-plan",
  "batch_id": "bindings-r18",
  "change_id": "crm-repair-1",
  "effective_revision": "r18",
  "observed_at": "2026-12-20T10:04:30Z",
  "available_at": "2026-12-20T10:05:00Z",
  "complete": true,
  "bindings": [
    {"deployment_id":"support-01","release":"r17","binding":"crm:read-only","observation_id":"b-support"},
    {"deployment_id":"analytics-01","release":"r17","binding":"crm:read-only","observation_id":"b-analytics"},
    {"deployment_id":"aftersales-01","release":"r17","binding":"crm:shared-update","observation_id":"b-aftersales"}
  ]
}
JSON
catchclaw risk plan "${scope[@]}" --at 2026-12-20T10:09:00Z \
  --check-plan "$work/plan.json" --change "$work/change.json" --bindings "$work/bindings.json" \
  > "$work/check.json"
jq -e '.state == "satisfied" and .binding_changes == [] and (.results | length == 3)' "$work/check.json"
```

`--check-plan`、`--change` 与 `--bindings` 配套使用，与旧入口 `--case`、`--template` 互斥。绑定快照直接从 `--bindings` 读取，注册项仅供该核对使用。目录、任务和生效权限继续走原来的 `risk import`。`authority_ref` 必须与执行人及其他登记来源分开。合成标识不证明真实组织独立性。

Use the three check flags together, separately from `--case` and `--template`. The dedicated binding source registration governs the file read through `--bindings`. The other three sources still use `risk import`. Register an observer distinct from the executor and other sources. Synthetic identifiers alone cannot establish real-world organizational independence.

## 版本与允许字段 · Preconditions and allowed changes

- 原方案必须能从该轮案件的历史修订和原批次完整复算。仅采用 `split_by_task`，保留原始 `plan_ref`、`case_revision` 和部署键。The complete proposal must reproduce from its recorded case revision. Only the original task-specific split is eligible.
- 本示例中程序发布版本仍是 `r17`。回执、直接绑定和三路新配置记录的目标修订是 `r18`。新一轮回读均须在变更后、查询截止前且在评审窗口内。The deployment release stays at `r17`. The expected configuration revision is `r18` across the receipt and all four readbacks. Evidence must cover the post-change checkpoint within the review window.
- `allowed_fields` 只有 `binding`。对每个部署比较规范化的目录、任务、权限记录，忽略集合顺序、观测时间与事件编号。只允许已迁移的目标移除原有有效更新权限。售后、所有读取、负责人、别名、资源、审批条件和任务标识须保持不变。Only `binding` may change. The comparison preserves normalized fact multiplicity and ignores collection order, observation times and event IDs. Only migrated targets may lose their original update grants. Reads, protected writes, identity, ownership, tasks and approval conditions remain fixed.
- `check_id` 标识本次核对结果。查看 `binding_digest`、`binding_batch`、`directory`、`approved` 和 `effective` 可追到回读依据。哈希不代表签名或审批。Use `check_id` and the source references to reproduce a comparison. Digests do not authenticate a reviewer or constitute approval.

从 `go/` 运行以下测试，覆盖完整修复、单项未完成、重放、回退、保护项变化、缺证、版本与范围错误。原审批和关单路径另行检查 12 项正反业务用例。

From `go/`, run the following tests for full and partial changes, replay, rollback, protected workflows, missing evidence and scope or revision errors. The existing verification path independently checks twelve positive and negative business cases.

```sh
go test -mod=readonly -count=1 ./internal/enterprise/remediation
go test -mod=readonly -count=1 -run 'TestRiskPlan|TestRiskVerifiesClosesAndReopensCRMCase' ./internal/cli
```
