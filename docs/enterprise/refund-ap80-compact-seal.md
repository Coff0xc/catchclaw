# AP22 compact-directory seal write amplification / AP22 紧凑目录持久写放大

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Append phases](refund-ap80-append-phases.md) · [Checked historical read](refund-canonical-read.md)

The continuous million-event write-phase diagnostic identified synchronous transaction finalization as the dominant write latency interval. The measured write P95 was 240.9211 ms, including finalize P95 239.6583 ms and bbolt write P95 236.7111 ms. Each append adds four original observations. The first commit allocated about 2.18 MB even though the normalization, metadata, persist, publish and compact carry P95 values were each below 2 ms.

## Versioned seal location / seal 存储兼容

The original optional `refund-task-compact/v1` bucket stores two values: the immutable compact reference directory and its transaction-scoped `state`. bbolt 1.5.1 cannot split a leaf containing only these two keys. Changing the small seal therefore serializes the entire large overflow leaf during a durable commit, even while the reference bytes and their digest stay identical.

The existing original task directory, packed block validation, compact reference bytes, bucket sequence, current evidence generation and sealed digest remain authoritative. The first supported carry of a valid v1 seal writes its new exact transaction/base/through/digest/checksum to `refund-stream/v1/refund-task-compact-seal/v2`. Later carries update only that small metadata key, in the same synchronous original feed transaction. The old v1 bucket and seal remain byte-for-byte intact. On the next transaction an old binary rejects the stale v1 token and uses the original checked index. A later old writer cannot refresh or revive that v2 token.

An existing v2 key is authoritative for selecting the optional layout even if empty, malformed, stale or an unexpected nested bucket. In those cases ordinary queries use the original checked path; an inactive v1 seal is not revived. A new explicit index build or verified directory repack clears v2 and publishes a fresh v1 data/seal pair, giving old readers a current compatible initial layout. A build without compact references clears both optional locations. Explicit source-header maintenance reads the effective seal, independently rechecks the original directory and reference targets, rebinds only an exact current layout through v2, and refuses corrupt effective seals. Stale optional layouts are not reactivated. The original packed-tail and packed-base rules are unchanged. Exact redelivery and rejected writes roll back their managed transaction as before.

## Independent small-database verification / 独立原生小库验证

The [raw regression evidence](benchmarks/refund-compact-seal-write-fixtures.txt) creates and authorizes 20,000 standalone synthetic task records through the native import, builds the actual compact index and copies the same prepared read snapshot into two independent files. The compact reference value is 1,480,136 bytes with one leaf and 361 overflow pages. Each of two rounds performs the same four-observation newly committed export against a synchronous legacy carry control and the actual `AppendWithTiming` candidate. The control differs only in its original in-bucket seal update. Original observations, relationships, verified task directories, journals, generations and checked pages from independent full replay match between both arms. The candidate's compact bucket data and v1 seal remain identical to the preparation bytes.

| Round | Legacy allocated pages / bytes | Separate seal allocated pages / bytes | Legacy / candidate write calls |
| --- | ---: | ---: | ---: |
| 1 | 399 / 1,634,304 | 37 / 151,552 | 39 / 38 |
| 2 | 399 / 1,634,304 | 38 / 155,648 | 39 / 39 |

The actual per-transaction allocation savings are 362 pages (1,482,752 bytes) and 361 pages (1,478,656 bytes) in the archived run. An overflow extent can be written in a single bbolt call, so call counts need not decrease in proportion to byte/page savings. These are synchronous write counters and synthetic fixture correctness evidence, and a separate controlled continuous million-event comparison is needed to establish any sustained P95 benefit. The new regression additionally covers old-writer stale fallback, continued ordinary appends, valid v1 reopening/rebuild, v2 source-maintenance rebind, corrupt/empty/stale/nested optional keys, no revival of valid but inactive legacy bytes, and rejection of a damaged v1 before it can migrate. Explicit verified rebuild repairs optional keys, including malformed reserved metadata values. The preexisting redelivery, rollback and cold source-layout regressions continue to check original evidence and transaction consistency.
