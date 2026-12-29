# 现场试点的元数据比较边界 / Field pilot metadata comparison boundary

[#43](https://github.com/Coff0xc/catchclaw/issues/43) · [AP29](ai-security-platform-plan.en.md) · [Read-only field kit](../../examples/enterprise/pilot/field/README.md) · [原始合成校验记录](benchmarks/pilot-field-metadata-boundary.txt)

本次增量补齐旧配对元数据比较入口与现场原件回放之间的验收边界。真实客户授权、两路独立原件、20 组真实配对及 30 天持续观察仍须独立验收。没有新增真实现场证据，#43 保持 OPEN。

## Reproduced behavior

The legacy `pilot-report --labels PATH --observations PATH` entry calculates paired metrics using the supplied metadata. On baseline `258b0f3be015c86e6917cf1d8a99774e190d91c8`, an entirely synthetic existing rehearsal with its data-class assertion changed to exercise the negative path reported an empty `field_open_requirements` list. The comparison had received only two metadata files. It had neither admitted a field contract nor replayed an independently frozen native product receipt. The [regression test](../../go/cmd/pilot-report/metadata_boundary_test.go) reproduces the former result through the actual legacy CLI handler.

The [comparison implementation](../../go/internal/enterprise/pilot/report.go) now adds `scoped_field_receipt_replay_required` for any metadata-only comparison claiming the `field` class. Its statistical and quality calculations retain their existing behavior. The dedicated [field workflow](../../go/internal/enterprise/pilot/field_report.go) already matches the restricted source evidence and frozen pairs, evaluates supplied product receipts independently and measures actual closure and observation records. It recalculates its own outstanding requirements after those checks. Its exit status depends on the existing field acceptance criteria.

The sole production caller of `FieldEvidence.CompareField` is the [field CLI](../../go/cmd/pilot-report/field.go). The internal comparison requires that its caller resolve the currently active contract and renewal chain, bind the current authorization reference, validate the original contract at the frozen time, read the scoped evidence documents with the existing bounds and match their recomputed digests to the recorded freeze. The CLI enforces all of these prerequisites before the comparison. A valid renewal can extend authorization beyond the original contract's expiry while retaining the original freeze and evidence. Future callers of the internal method must perform the same prerequisite checks.

## Synthetic verification

| Entry | Verified result |
| --- | --- |
| Legacy comparison, wholly synthetic inputs | 20/20 supplied paired metrics and the established `field_materials_unavailable` requirement. |
| Legacy comparison, same synthetic metadata used to exercise a claimed field class | Identical calculations and the required `scoped_field_receipt_replay_required` requirement. The former empty list is no longer produced. |
| Native 20-pair synthetic CRM replay | 20/20 expected independent native receipts. `field report --require-ready` returns a failing status and retains the synthetic report and `field_materials_unavailable`. |
| Restricted field route exercised with an explicitly synthetic fixture and one retained pair | A native product receipt is replayed and its metrics are retained. The report stays `pending` with incomplete product observations and fewer than 20 pairs. `--require-ready` returns a failing status with the report intact. |

The last row exercises the field-labeled code path only with synthetic test data. It records no customer pair, successful field acceptance or actual recurrence window.

The complete `pilot-report` and pilot package tests passed. The existing native synthetic CRM CLI test matched 11/11 expected results with zero critical misses, evidence false clearances, false closures and unplanned severe regressions. Go vet for the two pilot packages passed. See the [unedited test results](benchmarks/pilot-field-metadata-boundary.txt).

From the repository root, reproduce the local checks:

```powershell
go -C go test -mod=readonly -count=1 -v -run '^(TestMetadataOnlyFieldComparisonRemainsOpen|TestFieldNativeCRMReceipts|TestFieldReplayUsesScopedRequirements)$' ./cmd/pilot-report
go -C go test -mod=readonly -count=1 ./cmd/pilot-report ./internal/enterprise/pilot
go -C go test -mod=readonly -count=1 -v -run '^TestSyntheticPilotCRM$' ./internal/cli
go -C go vet -mod=readonly ./cmd/pilot-report ./internal/enterprise/pilot
```

The existing `field admit`, `field freeze`, `field receipt` and `field report --require-ready` entry points continue to operate within the approved read-only local workspace. Their external prerequisites and independent acceptance review remain documented in the field kit.
