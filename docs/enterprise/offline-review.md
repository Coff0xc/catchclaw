# Independent offline review

The [W15 roadmap](https://github.com/Coff0xc/catchclaw/issues/43) separates synthetic replay from an authorized customer pilot. The ZIP contract contains normalized, scoped evidence. The importing and reviewing policy files remain local to their operators. A manifest records the cutoff, build and executable digest, rule set, disclosure authority, recipient, retention deadline, source registrations, allowed run references, member digests, and English and Simplified Chinese summaries. [Manifest schema](../../schemas/offline-review-v1.schema.json) · [Disclosure schema](../../schemas/review-disclosure-v1.schema.json)

For authorized field preparation use the [read-only pilot kit](../../examples/enterprise/pilot/field/README.md) to check admission, freeze paired source exports and evaluate observation receipts. [简体中文](../../examples/enterprise/pilot/field/README.zh-Hans.md)

## Run the CRM example

Use Bash with `jq` and a build from the same revision as the examples. The sample uses synthetic evidence and a temporary import directory. Run these commands from the repository root.

```sh
bash examples/enterprise/crm/verification/pack-review.sh /path/to/catchclaw crm-review.zip
/path/to/catchclaw risk review replay --bundle crm-review.zip \
  --policy examples/enterprise/crm/verification/reviewer-policy.json --require-match
```

For the delegated refund scenario, run `bash examples/enterprise/behavior/pack-review.sh /path/to/catchclaw refund-review.zip` and replay with `--bundle refund-review.zip --policy examples/enterprise/behavior/reviewer-policy.json --require-match`. The task package uses a distinct scope and freezes the #52 task ID, event and collection cutoffs, and rule revision. For both packages, use verified operator-managed copies of the reviewer policies.

For an independent reviewer, configure a separate operator policy with the required source IDs and formats in the exact tenant, region, environment and connector. The named recipient occupies the scoped `verification_reviewers` role. Confirm the independent source permissions and retention window before sharing the ZIP. The example policy demonstrates the shape. Keep archive, backup and result access in the authorized region, record recipients and disposal dates, and remove their copies when custody ends. Temporary replay material is removed at process exit. CI retains synthetic artifacts for seven days.

`matched` means the recomputed result and stored result have identical canonical facts, including statuses, reasons, source and observation references. `partial` lists the available member digests checked and missing members. `mismatch` retains the independently computed result for comparison. `--require-match` gives automation a failing exit code for partial or differing results. Business decisions use the separate `computed.decision` field. Run packets preserve their reported provenance and original-input digest. The default disclosure carries normalized facts. Verify original source payloads separately when the authorized review requires them.

The replay recalculates the archived plan and post-change checks in a temporary local scope. CRM closure and recurrence remain governed by the existing risk ledger. The review command has no executor, case-transition or external connection entry point. The comparison is separate from approval of the case.

## Check compatibility and rollback

Use the [legacy comparison](../../examples/enterprise/crm/verification/legacy-replay.sh) with the W13 baseline (`deb306b`) and current executable. It imports prior v1 packets with W13, runs the same correlation query with the previous and current builds, and switches back to W13 on the same packet directory. The three reports must match byte for byte. The standalone [offline workflow](../../.github/workflows/offline-review.yml) builds both archives, recomputes them on two Linux runners with isolated network namespaces, checks that their boot IDs differ and compares the complete results. It also publishes the 23-case [synthetic comparison](../../examples/enterprise/pilot/README.md).

Preserve previous artifacts and evidence. When a newer component is unavailable, use the previous tested v1 workflow for old-format inputs and the indexed-query rollback option documented for W26. The review archive remains available to a build supporting its recorded rule set. New rule sets and result differences require explicit independent review before trusting the result.

## 中文复核说明

先在本地脱敏范围运行合成样例，按独立策略授予复核人同一租户、区域、环境和连接器的来源读取权限。归档记录审批范围、接收人、构建身份、规则版本、复核时刻、留存截止、明确允许的批次及材料摘要。ZIP 中保留规范化事实与原件摘要。需核对原始材料时由已授权的系统保管人按约定提供。

两次复算应得到相同业务结果、覆盖、原因和证据引用。缺材料时结果显示已验证成员与缺项，自动化可用 `--require-match` 阻止缺项误放行。实际关单仍由既有范围策略内的独立复核人处理。客户只读接入需要具名授权和[单租户准入证据](global-requirements.md)。
