# AP22 ordinary task base layout / AP22 普通任务基块布局

[Canonical checked read](refund-canonical-read.md) · [Previous packed-tail experiment](refund-ap80-packed-tail-scale.md) · [Frozen performance gate #80](https://github.com/Coff0xc/catchclaw/issues/80)

The previous ordinary checked queries selected their original compressed task block through the verified compact reference directory, then looked up the original segment in its digest-keyed bbolt tree. The new optional layout places the existing compressed segment values in one bounded contiguous bbolt value, ordered by each segment's first task reference. Its small directory is sorted by original segment digest and records exact offsets and lengths. This is a physical layout for an existing authorized local historical store.

普通 checked 查询仍使用现有任务引用、原压缩块摘要、来源校验、关系求值及完整报告摘要。新的可选布局把已存在的压缩段按首次任务引用顺序放入一个连续值，使用原段摘要定位，并保留原段及原事件入口。

## Maintenance contract / 维护契约

- Use a separately prepared, closed local copy under the same current import policy, region and scope. The explicit maintenance action cannot create a missing store, combine with ingestion/query actions, or run while a materialized checkpoint exists. The current task index and incremental run interval are checked before writing.
- The base directory allows at most 32,768 task references. The packed payload is capped at 256 MiB. Every original compressed segment is hashed against its original key, every referenced slice against its existing digest and extent, and every original segment must have at least one reference. Shared segments are copied once. The complete new payload and its small directory receive independent SHA-256 digests in the report.
- The optional bucket uses the ordinary transaction, base generation and current generation seal. After packing the tail, base maintenance verifies that packed tail again from the original facts before rebinding its seal in the same transaction. The existing compact directory seal is carried by the existing feed maintenance path.
- The ordinary query reads and checks the sealed small directory and hashes the selected original compressed slice through the existing block reader. It never hashes or copies the whole packed payload per request. Failed, absent or stale optional data falls back to the original blocks and existing event reader. Old stores continue to read normally. Normal new writes invalidate the optional base layout; the next preparation is an explicit maintenance operation. A full index rebuild drops the stale optional copy. An idempotent replay commits no transaction and retains the seal.
- This maintenance duplicates compressed bytes locally. It creates no additional source data, collected evidence or business result. A cancellation or any rejected check leaves the previous transaction intact.

CLI maintenance on an authorized disposable copy follows the existing risk stream policy and scope flags. Select the exact local copy and use:

```sh
catchclaw risk stream --policy <approved-local-policy.json> --db <dedicated-copy.db> --region <authorized-region> --environment <authorized-environment> --connector <authorized-connector> --repack-task-base
```

For the frozen generation-428/base-403 synthetic benchmark only, the dedicated source copy is named `base-reference-428.db`. Copy the separately verified packed-tail reference first and verify the original and copy SHA-256; perform base maintenance on the distinct copy only. The guarded integration test uses `CATCHCLAW_REFUND_BASE_PACK_COPY` and runs `TestRepackRefundBasePack`. Expected scope is 20,000 original task references, 35 segments (71,513,865 compressed bytes), 1,440 directory bytes, and preservation of the verified packed tail. It reports actual payload/directory hashes and preparation wall time. Retain output and complete physical-file hashes before and after.

When the candidate is closed, set `CATCHCLAW_REFUND_BASE_PACK_VERIFY_COPY` to the same dedicated copy and use `TestVerifyRefundBasePack` outside the timed workload. The touched task 3800 must select 101 of the frozen 1,000,109 original observations at generation 428 and independently match ordinary, checked, event-index and full replay results. It verifies physical base and tail selection separately. The ordinary query telemetry emits `task_base_pack_state: "read"` only when the selected compressed block was successfully read and hashed from the optional layout.

## Small fixture verification / 小型合成夹具验证

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestPackedBase' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 -v -run '^TestRiskStreamPackedBaseCLI$' ./internal/cli
```

The 128-run local synthetic fixture independently verified 129 task references, a 38,977-byte original segment, its 80-byte directory and complete payload hash. Twelve historical cutoff combinations, concurrent readers, explicit event and whole-segment paths, checked pages, packed tail retention, reopen, cancellation, bounded layout and damaged optional data all preserved the original result. The smaller CLI fixture verified three tasks, one original compressed segment with 1,654 bytes, the same 80-byte directory, checked historical page byte equality and read-only refusal. The multi-segment layout fixture covers a shared range, two distinct original segments, first-task ordering, original whole/slice digest checks, bounds and structural or selected-payload damage.

The physical scale maintenance and cold-new-file measurement are separate evidence. The frozen paired experiment must verify the original ordered witness for all 500 pages per arm. Each candidate arm should report 500 verified base reads and the control arm zero; both arms should retain the prior compact-directory and packed-tail selection counts (six, four and four tail reads in the three pairs). A change in physical bytes, selected pages or expected selection counts requires investigation. No stable 100 ms P95 claim follows from these small fixtures.
