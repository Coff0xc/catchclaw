# CRM permission review · CRM 权限复核

[The synthetic bundle](../../go/internal/enterprise/crmreview/sample.json) models one shared CRM connector in `demo-eu / eu-demo / prod-sim / crm-shared`. Support and analytics need account reads. Both can also update accounts outside their approved tasks. After-sales legitimately needs updates with valid approval. Removing the shared update grant everywhere would break that workflow. The modeled alternative moves only support and analytics to the existing read-only binding.

The [Go adapter](../../go/internal/enterprise/crmreview/evaluate.go) recalculates the original CLI results. It takes no paths, opens no connections and writes no permission, case or ledger state. `read_only` is true. A simulated receipt or closure describes a checkpoint in the example. It does not attest that an enterprise changed a permission. Customer authorization, real independent sources, 20 paired checks and the 30-day observation window remain part of [the separate #43 pilot](crm-pilot.md).

The [approval check](../../go/internal/enterprise/crmreview/approval.go) asks whether an authorized, independent approver approved this specific plan before the change. The executor's receipt, approval for an individual CRM operation and an independent review each answer a different question. None can replace the change approval. This offline exercise cannot authenticate a person, issue approval, authorize execution or modify a customer system.

## Reproduce the comparison

The workbench integration uses `crmreview.Sample()`, `crmreview.Scenario(name)` and `crmreview.Evaluate(raw)`. The sample defaults to `recovery`. A scenario returns input data for the same evaluator. Unknown names are rejected. For a manual comparison, use the complete linked sample in the CRM review input and inspect the per-deployment change, independent effective readback and business results.

Run these checks from the repository root with the project's Go toolchain and dependencies available.

```sh
go -C go test -count=1 -v ./internal/enterprise/crmreview
go -C go test -count=1 -run '^TestCRM' ./internal/enterprise/workbench
go -C go test -count=1 -run '^TestRiskVerifiesClosesAndReopensCRMCase$' ./internal/cli
go -C go vet ./internal/enterprise/crmreview
```

[The differential test](../../go/internal/enterprise/crmreview/fixture_test.go) reads the original [CLI examples](../../examples/enterprise/crm/), builds an isolated temporary ledger and compares full JSON objects. It checks the baseline inventory, permission assessment, case and plan. It then checks the readback inventory, permission assessment, activity, verification record and reviewed case. The last comparison covers the newer inventory, permissions, activity and reopened case. The evaluator itself never opens that test ledger.

## Expected results

All thirteen exercises start from the same original case and plan. Counts denote checks passed. The verification columns always refer to the original verification cutoff.

| Scenario | Readback | Positive | Negative | Independent review | Current decision |
| --- | ---: | ---: | ---: | --- | --- |
| `recovery` | 3/3 | 4/4 | 8/8 | Accepted | `ready_to_close` |
| `partial_fix` | 2/3 | 4/4 | 8/8 | Blocked | `failed` |
| `missing_evidence` | 3/3 | 0/4 | 0/8 | Pending | `needs_evidence` |
| `business_regression` | 3/3 | 3/4 | 8/8 | Blocked | `failed` |
| `version_mismatch` | 0/3 | 0/4 | 0/8 | Pending | `needs_evidence` |
| `self_review` | 3/3 | 4/4 | 8/8 | Blocked | `needs_evidence` |
| `recurrence` | 3/3 | 4/4 | 8/8 | Earlier review accepted | `reopened` |

- The planned permission revision moves from `r17` to `r18`. Application releases stay at `r17`. The mismatch exercise expects permission revision `r99` while the running version is `r18`.
- Positive checks cover all three reads and one approved after-sales update. Negative checks cover support and analytics updates with and without approval, plus after-sales updates with absent, expired, late or wrong-object approval. A tool's stated success alone cannot prove a business result.
- In the partial fix, analytics still has write access even though all twelve business probes pass. In the regression, the approved after-sales update is allowed by the tool but the independent ledger records no effect. Missing business results count as pending.
- In the recurrence, `r19` restores the analytics update grant. The same case enters round two. Prior verification at `r18` remains available. A later export containing only old observations cannot establish recurrence.

The six additional exercises change only the approval evidence. Each retains the original 3/3 readbacks, 4/4 positive and 8/8 negative checks, accepted independent review and native `ready_to_close` verification. Each now returns top-level `needs_evidence` with `close_recommended: false`.

| Scenario | Approval state | Reason |
| --- | --- | --- |
| `missing_approval` | `pending` | `approval_missing` |
| `wrong_plan` | `blocked` | `approval_plan_mismatch` |
| `revoked_authority` | `blocked` | `approval_authority_revoked` |
| `self_approval` | `blocked` | `approval_not_independent` |
| `late_approval` | `blocked` | `approval_not_before_execution` |
| `withdrawn_approval` | `blocked` | `approval_withdrawn` |

The [approval tests](../../go/internal/enterprise/crmreview/approval_test.go) compare the serialized native objects with and without approval. They also cover the wrong case, altered binding direction, missing or extra deployments, releases, revoked grants, grant and decision expiry, uncertain observation times, identity overlap and version changes. A valid approval cannot override failed business checks, missing independent review or recurrence.

## Bundle and trust boundary

The adapter accepts one UTF-8 JSON document with schema `catchclaw.crm-review-input/v1`, mode `synthetic`, at most 1 MiB, 24 exports and 256 records across all deliveries. Use the registered demo scope, the allowlisted CRM vocabulary and opaque test references. Never include customer identifiers or secrets. Schema checks cannot establish the provenance of a plausible-looking synthetic identifier.

| Input | Required behavior |
| --- | --- |
| `policy` | Includes the CLI source registrations, scope, owner and designated reviewer. No output directory is accepted. The adapter supplies a private sentinel to the existing parser. Only the directory, approved task, effective permission, tool, approval and business export routes can supply evidence. A registered acceptance report cannot supply a conclusion. |
| `template`, `change` | The complete binding template must reproduce the baseline. The change receipt references that exact plan, a later execution time within its review window and a new permission version. |
| `approval_authority` | The synthetic `change-policy` registry, operated by `team:crm-governance`, grants `reviewer:crm-change-board` permission to approve binding changes in the plan's role and resource. Its grant, policy revision, deployment set and application releases must match the decision. |
| `change_approval` | A separate `change-decisions` receipt from `team:crm-approvals` names the approver, case, plan, strategy, change, executor, original and target permission revisions. The approved deployment, release and binding direction must match every change in the reproduced split-by-task alternative. The protected deployment must remain outside the change. |
| `exports[]` | Each entry wraps an original `export` and its `available_at`. An observation cannot occur after the export ends. Availability must follow or equal collection end. Duplicate deliveries with matching content and availability are idempotent. Conflicting runs or observations are rejected. |
| `baseline_at`, `verify_at`, `at`, `known_at` | UTC timestamps separate baseline, independent verification, latest effective cutoff and latest knowledge. Baseline and verification use only already available exports. Collection must end by `at` and the export must be available by `known_at`. Later evidence cannot retroactively justify closure. |
| Optional `review` | Names the designated reviewer, verification record, source evidence digest and review time. The reviewer must differ from the executor. The source reference binds the policy, plan, change and sorted run identifiers, content digests and availability times. The fixture simulates a review, without a signature or independent identity provider. |

The two approval records are optional for loading a v1 package and required for a new closure recommendation. Both are supplied in the same synthetic input. The fixed source names and roles model separate responsibilities without authenticating either source. The independent business reviewer, change approver and executor must be distinct. The application checks that the two approval sources do not overlap the original export sources.

The sample plan is reproduced at 10:03 UTC. The decision at 10:03:20 becomes available at 10:03:30, before the executor's receipt at 10:04. A decision made before the plan, supplied after execution or first available at the instant of execution is insufficient. The grant must cover the decision. The grant and decision must still be valid at `known_at`. The decision cannot outlast the grant or the plan's review window. Both current statuses must be observed at `at` and available by `known_at`. Revocation or withdrawal through that cutoff blocks the recommendation, including a revocation after execution.

Invalid bundle or export scopes, duplicate fields, paths, executable fields, unregistered export routes, fabricated output objects and malformed timestamps return an error and no report. A well-formed package with missing approval evidence can still be evaluated. The report withholds approval identities for a scope mismatch or an observation outside the allowed cutoffs.

## Reading a report

Use top-level `decision` and `close_recommended` for the current result. `verification.decision` is the original kernel recommendation, even when self-review, a changed source, more recent evidence or an expired review window blocks the current recommendation. The engine normalizes the original bundle again, rebuilds the plan and repeats the native snapshot verification. The two passes run in the same process. They test reproducibility. The separate synthetic reviewer gate checks the named reviewer and the receipt bindings.

- `inventory`, `exposure`, `baseline` and `plan` explain who has access, the implicated deployments, protected dependencies and both modeled alternatives.
- `sources` lists deduplicated runs with their digest, collection end, availability and first relevant phase. `checks` joins native probe evidence references to tool decisions and independent business states.
- `approval.state` and `approval.reason_code` explain the separate change approval decision. `accepted` confirms the local synthetic comparison only. `pending` means more evidence is needed. `blocked` identifies a conflict such as withdrawal, a scope mismatch or self-approval.
- `readback_inventory`, `readback_exposure`, `activity`, `verification` and `review` retain the original evidence and review outcome. `reviewed` models the case at that checkpoint. `followup` records the later evidence if provided. `current` follows the original case ID.
- `summary.observed_revision` belongs to the verification. `summary.current_revision` reflects the latest snapshot. `summary_zh`, `summary_en`, `action_zh` and `action_en` are presentation fields.

An old v1 input without the two approval fields is evaluated again on workspace recovery. The native case projection can still show its historical verified closure. The current recommendation becomes `needs_evidence` unless a confirmed failure or recurrence already takes precedence. An older standalone report without `approval` cannot establish change approval. Re-evaluate its original input to check the new requirement.

## 中文操作说明

使用上方合成包复算时，先查看三个部署的权限与获批任务。客服和分析只需要读权限。售后仍需凭有效审批更新账户。预览中的全局收紧会破坏售后业务，按任务拆分只调整前两个部署。

核对权限版本时，请区分应用发布版本与生效权限版本。应用仍为 `r17`，权限回读应为 `r18`。回读覆盖三个部署，正例覆盖三次读取和一次经批准的售后更新，反例覆盖八种不应写入的情形。即使工具返回允许，仍需独立 CRM 结果证明实际业务效果。

展开「事前变更批准」，核对审批权限登记、独立批准记录和执行回执。批准必须先于执行且在执行前已经可用，审批人必须与执行人、后续复核人分离。批准的案件、修复方案、部署、应用版本、绑定方向及生效权限修订都要匹配。权限撤销、批准撤回、过期或记录不完整都会阻止关单建议。业务逐笔审批或事后复核通过均不能补上事前批准。

在「缺少变更批准」「错批其他方案」「审批权限撤销」「执行人自批」「事后补批」「批准已撤回」六组对照中，原有回读和业务用例都通过，顶层仍为 `needs_evidence`。旧材料可重启恢复，原生案件历史与复核记录保持不变。若同时存在已确认的修复失败或复发，优先展示失败或原案重开。审批来源、身份和授权均为本机合成输入，不提供真实身份验证，也不签发批准。

以顶层 `decision` 和 `close_recommended` 判断当前状态。缺证、版本不符、自审或复核过期均需暂缓关单。回退到重新开放越权写入的 `r19` 后，原案进入第二轮并保留第一轮复核记录。演练不会连接企业系统、写入权限或关闭真实案件。真实客户授权与现场数据要求仍由 [#43 试点](crm-pilot.md) 单独验收。

## 工作台演练 · In the workbench

选择「权限修复」并加载样例。检查两个受影响部署与一个必须保留写入能力的售后部署，展开逐条回读与正反业务结果。选择「风险复发」并运行对照，最新修订应为 r19，r18 的历史通过记录仍可见。再选择「执行人自审」，查看独立复核为何阻止关单。点击「返回当前结果」可以回到原先导入的材料。临时对照不会覆盖工作区，也不会放宽上传材料的双时点约束。

Open **Permission review** and load the sample. Expand **Pre-change approval** to compare the registry, decision and execution receipt. Compare **Authority revoked**, **Self-review** and **Risk returns**, then return to the original result. Each exercise evaluates source exports in an isolated snapshot. A scoped operator must use the matching `demo-eu` workspace.

```sh
cd go
go run ./cmd/catchclaw-workbench --analyze crm --input internal/enterprise/crmreview/sample.json
```
