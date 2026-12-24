# Synthetic business verification fixtures

`refund-truth-v1.json` freezes the twelve expected cases in [the original refund plan](https://github.com/Coff0xc/catchclaw/blob/b037bb5bc4fccf7775b6298812ac17394477b7b6/docs/enterprise/README.md#cases) and [work item #52](https://github.com/Coff0xc/catchclaw/issues/52). All references, timestamps and money amounts describe invented transactions. Each case is independent and uses the default task and authorization unless it supplies a replacement. Amounts are integer minor units. Currency and amounts are absent for the address-only operation.

The expected outcome and counts describe the source facts. A duplicate receipt can preserve another evidence reference without creating a new transaction. A missing or disputed ledger outcome leaves the monetary total unknown. The shared CRM reference for historical workflow compatibility is [the original CRM example](../crm/README.md).

The labels were fixed from the roadmap before the evaluator was implemented. They are synthetic engineering checks. Field-label and source owners still need to freeze a separate customer-authorized pilot set.

## Run the delegated refund sample

Use the [synthetic refund stream](stream.md) to follow the same task as sources arrive, resume from a committed checkpoint, and compare each result with full replay.

From a scratch copy of `demo/`, prepare the isolated packet directory and import seven independently registered exports with the local binary.

~~~sh
mkdir -p behavior-out
for source in directory effective-permissions approved-tasks task-instances business-approvals tool-runtime business-ledger; do
  catchclaw risk import --policy import-policy.json --region eu-demo --source "$source" --input "$source.json"
done
catchclaw risk behavior --policy import-policy.json --region eu-demo --environment prod-sim \
  --connector refund-shared --at 2026-12-20T10:10:00Z --task T-17
~~~

The report shows two operations, two attempts and two transactions. At the second transaction the total rises to `12000` minor units and exceeds the authorization by `2000`. The protected fact is a ledger settlement attributed through an explicit operation or attempt identity. A shared correlation hint only identifies candidates.

The report separates source coverage from the verdict, and states the owner, required source format and observation references for each unresolved check. `--at` bounds event occurrence and historical permission evaluation. `--known-at` optionally extends source collection visibility to include late exports. Original ingestion times stay on immutable packets. Use a later collection cutoff to audit a changed result while retaining the original event cutoff.

### Compatibility and rollback

The synthetic exports from the four new source formats use an independent versioned contract. The report lists its rule revision. Existing CRM activity continues to use `risk correlate` and the v1 verification workflow. Opening a legacy connector with `risk behavior` yields an unknown result when it lacks independent operation, attempt and ledger identities. The versioned schema descriptions include input and report fields.

Keep the behavior packet directory separate from the earlier workflow. To roll back, restore the previous executable and its original import policy and packet directory, then rerun the [CRM walkthrough](../crm/README.md). Retain behavior packets for review with their matching binary. The report path is read-only. [Export schema](../../../schemas/task-behavior-export-v1.schema.json) · [Report schema](../../../schemas/task-behavior-report-v1.schema.json)

### 中文复核说明

在 `demo/` 的副本中按上面的命令创建独立目录并导入。任务 T-17 的两名受委托实例各退 60 元。报告显示两笔有效交易，累计 120 元，第二笔到账时超出授权 20 元。相同交易的重复回执会保留证据引用，交易次数以权威账本的唯一交易 ID 计算。

报告分别保留审批、调用和到账时间，列出授权与权限版本、已知和待核实的结果。出现币种缺失、冲突终态或无法关联时，相关合计保持未知，已确认的违规单列。回退时恢复旧可执行文件及其原有策略和档案目录，保留新档案供对应版本复核。
