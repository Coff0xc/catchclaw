# 持久化尾部顺序块 / Persisted sequential refund tail

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [紧凑任务目录](refund-ap80-compact-directory.md) · [规范读取](refund-canonical-read.md)

本切片增加单独授权的尾部维护入口，普通索引构建和原来的冻结读取口径继续适用。
已完成[独立物理布局的三组机械盘新副本对照](refund-ap80-packed-tail-scale.md)，3,000 页冻结摘要全部一致。
候选三组 P95 均改善，仍分别为 229.5583、109.5549、349.4369 ms。
**100 ms 稳定 P95 退出条件仍开放。**

## 产品入口 / Product entry point

On an existing, authorized synthetic refund database with a current task
index and verified incremental run summary, an operator can explicitly create
the additional sequential layout:

```text
risk stream --policy <policy.json> --db <synthetic-copy.db> --region <region> --environment <environment> --connector <connector> --repack-task-tail
```

This action rejects a missing or unrelated database, a missing, empty or
unverified tail, an existing materialized checkpoint, incompatible query or
maintenance options, cancellation and data outside the bounded layout. It
reports `generation`, `index_generation`, `runs`, `facts` and `packed_bytes`
using `catchclaw.refund-task-tail-pack/v1`. The explicit operation leaves
original source runs, facts, relationships, task blocks and source/index
generation intact. A successful maintenance transaction refreshes the
existing verified run summary and carries a valid compact task directory.

## 常规逐查询校验 / Ordinary per-query verification

The `refund-task-tail-pack/v1` namespace stores a bounded sequential value and
the checked transaction seal. The value begins with the existing delta digest
and the ordered run count. Each run section contains the original run key and
its concatenated-fact digest, row count, byte length and the ordered
fact-key suffix, length and unchanged raw JSON of each observation. The
maintenance transaction checks each original run digest and normalized fact
before publishing the new value. Limits are 64 runs, 4,096 facts and 4 MiB
of original fact bytes, plus bounded framing. The optional layout is eligible
only for that exact transaction, index base and current generation.

Each ordinary tail query reads the sequential value in its own read
transaction and checks the seal, delta digest, entire value SHA-256, bounded
structure and exact run list. It independently recomputes each visible run's
original fact digest and applies the same normalized observation, source-run,
two-cutoff, relationship and old-component boundary checks as the existing
reader. The graph receives packed rows only after all these checks succeed.
If the optional value is absent, stale, malformed or fails verification, the
original tail scan and its existing graph/event fallback remain available.
No decoded rows, ownership pointers or verified results survive a query.
The existing explicit `--reuse-tail` mechanism remains a separate path.

An ordinary original-index rebuild removes the optional tail namespace. Any
other committed transaction invalidates this snapshot-only layout; the next
ordinary reader uses the original path until the operator explicitly prepares
a new tail copy. A verified idempotent replay rolls back its empty transaction,
so a still-current layout remains eligible. This initial implementation
retains the independent mixed-write and cold-file performance gates.

只有 `--repack-task-tail` 显式维护成功才为当前库生成顺序布局。常规查询每次独立
校验原 run 的摘要及双时点，完整验证之前不会将顺序块的任何局部记录加入图。普通
真实提交会使顺序块失效，旧查询按原索引读取。模式选择不增加公开业务回执字段；
诊断量 `tail_pack_state=read` 表示当次完整顺序读取、图边界证明及尾部选择均成功，`tail_scan_ns` 与
`tail_boundary_ns` 分别反映普通尾部读取及后续边界检查时间。

## 小型实测及验证入口 / Small-store evidence and verification entry point

The focused tests compare checked ordinary pages to original full-event
replay across three business and four knowledge cutoffs, including the
late withdrawal and source gap. Twenty simultaneous ordinary readers each
validate the tail independently. The valid layout survives restart and a
verified replay, and it becomes unavailable after a new write or untracked
transaction. Eight independently malformed layouts (including a changed
raw fact with a checksum-valid outer seal) fall back to the original path
without publishing partial rows. Cancellation, the fact-byte bound,
checkpoint guards, unchanged original fact/run digests, normal rebuild
withdrawal and the actual CLI maintenance/page path are exercised. The
cross-component bridge regression uses a valid physical tail whose observation
is initially filtered by the business cutoff and later causes the original
boundary check to fall back to `delta`. At the later cutoff the successful
packed-read marker remains empty and the full checked page matches independent
event replay. The earlier marker implementation reproduced a false `read`
on this same fallback before the correction.
The Windows small-store initial strict-positive subphase timing assertion exposed
zero-duration timer granularity; the corrected tests check nested nonnegative
phase bounds while verifying selection and exact output independently.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestPackedTail' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 -v -run '^TestRiskStreamPackedTailCLI$' ./internal/cli
```

The next mechanical-disk experiment requires a fresh, independent candidate
copy named `tail-reference-428.db` prepared from the closed, verified compact
reference. Confirm its source's whole-file identity and retain the original
compact reference read-only. In an explicitly authorized private synthetic
environment, `TestRepackRefundTailPack` accepts this dedicated regular file
only through `CATCHCLAW_REFUND_TAIL_PACK_COPY`; it records maintenance time
and requires generation 428, index base 403, 25 runs and 100 facts. Build one
binary for both reference and candidate arms. Use the existing three fixed
seeds, 20×25 `block-reference` queries and checked digest, with no preload,
explicit preparation, tail reuse or cache flush. A successful ordinary
physical-tail query must record `tail_pack_state=read` and an empty
`tail_state`; both arms retain complete timing and frozen page hashes.
Capture candidate maintenance cost and whole-file hashes separately from all
timed copies.

After the trials, `TestVerifyRefundTailPack` accepts the dedicated closed
candidate only through `CATCHCLAW_REFUND_TAIL_PACK_VERIFY_COPY`. It opens
read-only, explicitly checks packed-tail selection on task 3800, and performs
the ordinary, checked and independent complete event replay against the
428-generation witness (1,000,109 observations, 101 selected). Retain both
source hashes before and after the experiment. This gated large-store helper
was exercised separately after the [complete fresh-file pairs](refund-ap80-packed-tail-scale.md).

Tail physical locality can reduce scattered fact-tree reads, but the
remaining base-block I/O, join-boundary seeks, CPU work and concurrent
storage queues also contribute to end-to-end P95. The new timing fields
separate the ordinary tail scan from boundary proof; only completed fresh
file paired measurements can establish the performance impact.
