# AP22 durable append diagnostics / AP22 持久化写入诊断

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Canonical checked read](refund-canonical-read.md)

The continuous synthetic mixed workload uses one writer, 20 concurrent readers, 72 separate durable writes with four observations each and a 45-second reader window. The scale control achieved 62,159 checked reads with 29.2432 ms read P95, 223.0825 ms write P95 and 2,926.2636 ms write P99. This longest write was the first fresh commit and started 0.4004 ms after its specified schedule. Process allocation and GC counts apply to the entire concurrent process, and the observed first-write latency does not identify an individual storage or CPU phase.

## 可选真实事务计时 / Optional actual transaction timing

The local store exposes `AppendWithTiming` and `AppendBatchWithTiming`. Both accept a caller-owned `*AppendTiming`; the existing `Append` and `AppendBatch` call the same implementation with nil timing. A batch remains one managed bbolt update with the original authorization, normalization, metadata, replay verification, facts, relationship indexes, generation advancement, incremental summary and seal maintenance. The store neither changes the configured synchronous writer nor returns success before the managed update completes.

A timed operation records mutually disjoint wall-clock intervals in nanoseconds. The timer invokes no clock measurement and registers no transaction callback for an untimed operation.

| Field | Actual interval |
| --- | --- |
| `normalize_ns` | Authorized route resolution, native export normalization and scope/format check, before the transaction |
| `transaction_enter_ns` | Managed update entry through the callback start, including writer lock acquisition and transaction initialization |
| `metadata_ns` | Store identity check and pending delta/summary loading |
| `persist_ns` | Original header, clock, observation, relationship and generation updates, including any exact redelivery verification or partial failed batch |
| `publish_ns` | Bounded incremental delta and tail summary publication |
| `carry_ns` | Verified compact-directory seal carry-forward |
| `finalize_ns` | Callback return through managed update return, including either actual synchronous commit or rollback |

The outcome is `committed`, `replayed`, `rolled_back`, `commit_failed`, `begin_failed` or `rejected`. An all-replay or empty batch retains its prior transaction and reports `replayed`. A pre-transaction authorization/normalization error has `rejected`; a begin error records entry only. A callback error reports rollback and a failed commit reports `commit_failed`, retaining the original error. A store caller gets the existing `Commit` results or errors regardless of timing.

The `commit_stats` object appears only following a successful bbolt transaction commit. A per-transaction `OnCommit` callback copies bbolt 1.5.1's own `Stats` values after durable synchronization, without reading closed database buckets or mapped evidence. `rebalance_ns`, `spill_ns` and `write_ns` are measured by bbolt within the finalize interval. The latter includes dirty-page handling, data and meta writes, their synchronization and possible scheduling or lock delays. `allocated_pages`, `allocated_bytes` and `write_calls` are per-transaction counters, not process-wide samples or physical-device writes. Finalize residual includes freelist preparation, file growth, lock/transaction close and bookkeeping. Timer resolution permits zero and some optional JSON fields may be omitted.

原始事实、权限、精确重投、失败整批回滚和每次真实落盘语义保持。每项阶段均是实际经过时间，不能将 `write_ns` 解释为纯机械盘时间，也不能使用进程累计分配推算独立写入分配。成功提交后才产生本事务底层统计。

## 小型独立验证 / Local fixture verification

The local [raw fixture output](benchmarks/refund-append-phases-fixtures.txt) exercises an existing 128-run synthetic database with prepared layouts. It verifies exact replay and empty batches do not alter a complete backup, unauthorized input is refused, a conflict rolls back a prior new item, a mixed batch commits exactly once, the ordinary and independent replay pages agree, the commit survives read-only reopening, and a read-only begin failure leaves the archive unchanged. The original APIs and a nil timing pointer preserve the same replay result. The tests also check once-only timing intervals and the nesting of successful transaction counters.

Any additional million-event measurement should retain the frozen export and page digests, 72 actual commits, each four observations, 20 readers, the complete 45-second window, per-write raw phase data and independent post-close full replay. Compare the same dedicated fresh reference copies and the same settings across arms. A separate writer-only diagnostic can help distinguish reader contention from synchronous transaction overhead. CPU, allocation, GC and storage metrics should be interpreted as process or system evidence until a controlled test supports a specific cause.
