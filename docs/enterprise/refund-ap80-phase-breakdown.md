# 退款查询分段复测 / Refund query phase breakdown

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [原始分段方法](refund-query-phases.md) · [上一轮百万观测复测](refund-canonical-read.md#canonical-scale-follow-up) · [任务引用目录试验 / Task-reference catalog experiment](refund-ap80-directory-experiment.md)

**100 ms 门槛仍未通过。** 第 428 代百万事件参考库的三组新副本配对，共 3,000 项首屏均与冻结的原始有序摘要一致。试验中的来源头排序阈值调整在两组更快，在第三组明显变慢；候选仅第二组达到 P95 目标。本次保留细分计时和全部原始记录，生产排序阈值继续采用 1,024 个可见来源。后续应优先测试实际任务目录的随机读取成本。

The 100 ms threshold remains open. We retain the new timing fields and every
sample from the separate sort-threshold experiment. The production threshold
remains 1,024 visible source keys. The experiment does not establish the
independent benefit of changing that threshold.

## 分段口径 / Phase boundaries

新字段在普通查询的可选 `QueryTiming` 中记录。未请求计时时不执行额外的时钟读取，不更改首屏或持久化数据。完整请求仍以请求开始到调用方完成首屏 JSON 编码为准。

| 子项 / Field | 区间 / Interval |
| --- | --- |
| `task_delta_ns` | `task_directory_ns` 子项，增量日志和索引代数校验。 |
| `task_lookup_ns` | `task_directory_ns` 其余部分，路径检查、任务目录桶定位和原始引用查找。 |
| `task_inflate_ns` | `selection_ns` 子项，解压任务块与限制校验。 |
| `task_rows_ns` | `selection_ns` 子项，完成的行解析、来源与时间筛选、关系图构建循环。 |
| `task_extend_ns` | `selection_ns` 子项，尾部日志及必要的关系延伸和增量回退尝试。 |

The first two intervals partition ordinary `task_directory_ns`. The last
three are non-overlapping subsets of `selection_ns`. For a failed partial
block read or event fallback, unfinished work and subsequent fallback time
remain in the parent interval. Record zero or omitted intervals at available
clock resolution. Add neither a subinterval nor another phase's percentile to
its parent. `task_extend_ns` can include existing tail-specific intervals.
See [query timing](../../go/internal/enterprise/stream/query.go) and [task reads](../../go/internal/enterprise/stream/task_read.go).

## 固定试验口径 / Frozen experiment

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, WDC WD10SPZX HDD,
generation 428, 1,000,109 synthetic observations, 20 readers × 25 different
tasks, fixed event and knowledge cutoffs, ordinary `block-reference` with
the checked full report digest. Both builds use the same phase telemetry on
master `b17975f6b2b4d66c0550ddd0e84960adeb81bb8d`. B changes only
`len(entries) >= 1024` to `len(entries) >= 256` in the
density test in [visibility.go](../../go/internal/enterprise/stream/visibility.go).
The density ratio, sorted key traversal, source-by-source authorization,
chronological validation and error order remain the original logic.
Targeted differential tests in both builds include the same-generation
header corruption case, the 252/256/428 source prefix boundaries and
independent full replay.

| Build | Test binary SHA-256 |
| --- | --- |
| A / base | `bc5cd17ecf97949240f2a4c2f8bb5f19431c2c9cc26ed288c0ea521fa96aeb97` |
| B / sort experiment | `cf5ef6faa1feca21534e4d66ddfad2562856d9a9bc305bbe2be53c80bc0f43e4` |

New files use the same verified synthetic reference retained in
`dist/ap80-verified-reference-20261227/reference-428.db`. Each source
stream was opened read-only with read sharing; the destination used
exclusive `CreateNew`, a 1 MiB copy buffer and a flushed close.
Only one 3,221,225,472-byte working copy existed at a time. All were
removed. Source length and last modification time matched before and
after each arm. There was no OS cache flush, explicit preparation,
task preload, tail reuse, or timed concurrent write workload.

| Pair | Frozen seed | Actual order | Run log |
| --- | ---: | --- | --- |
| 1 | 1582236524 | A → B | [raw](benchmarks/refund-ap80-phase-pair1-runlog.txt) |
| 2 | 857089304 | B → A | [raw](benchmarks/refund-ap80-phase-pair2-runlog.txt) |
| 3 | 1064129939 | A → B | [raw](benchmarks/refund-ap80-phase-pair3-runlog.txt) |

Copy durations ranged from 66.0371 to 85.4332 seconds. The logs retain
per-copy queue length, read/write rates and query output. Other isolated
development worktrees were created and checked on D: around 04:12 UTC
during pair 2, and host load varied. Post-copy queue lengths for the
third pair were 2 and 6. Windows fresh files do not prove a cold system
cache. The trial isolates the code difference but the observed device
and processor conditions are uncontrolled.

## 实测结果 / Measured results

Unit is milliseconds. The nearest-rank P95 includes the initial group of
20 requests. Later P95 uses only slots 20–499 (calls 2–25 per worker).
The source read is the single source-directory builder's interval.

| Pair / raw arm | First P95 | P50 | P95 | P99 | >100 ms / 500 | Wall ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 [A](benchmarks/refund-ap80-phase-base1-fresh.json) | 2453.0981 | 109.9608 | 787.3750 | 2268.4351 | 261 | 6256.0156 |
| 1 [B](benchmarks/refund-ap80-phase-sort1-fresh.json) | 843.1113 | 50.5249 | 398.7323 | 842.5759 | 106 | 2599.3547 |
| 2 [A](benchmarks/refund-ap80-phase-base2-fresh.json) | 717.0954 | 157.8563 | 576.3678 | 746.4194 | 330 | 6768.4738 |
| 2 [B](benchmarks/refund-ap80-phase-sort2-fresh.json) | 40.4095 | 40.9495 | 83.1212 | 99.3677 | 5 | 1114.2611 |
| 3 [A](benchmarks/refund-ap80-phase-base3-fresh.json) | 265.6479 | 60.7101 | 341.8750 | 535.3071 | 180 | 3202.2378 |
| 3 [B](benchmarks/refund-ap80-phase-sort3-fresh.json) | 9099.1889 | 459.5102 | 2030.6536 | 8797.6165 | 436 | 24510.6221 |

| Pair / arm | Source read ms | First source-wait P95 ms | Later P95 ms | Later >100 ms / 480 | Mean allocated bytes/query |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 A | 1657.2833 | 1658.3830 | 390.2163 | 241 | 2370480 |
| 1 B | 644.0094 | 655.0024 | 204.8189 | 86 | 2321729 |
| 2 A | 362.3994 | 362.9596 | 415.0776 | 310 | 2387772 |
| 2 B | 2.7026 | 3.2320 | 83.5201 | 5 | 2312680 |
| 3 A | 2.3060 | 2.3060 | 341.8750 | 166 | 2374351 |
| 3 B | 6028.9029 | 6121.7504 | 1326.1030 | 416 | 2385022 |

Median of the three full-run P95 values was 576.3678 → 398.7323 ms.
Across 1,500 queries per arm, 771 → 547 exceeded 100 ms. The candidate
was slower in the third pair, whose copy and query observed substantial
disk activity. Later ordinary directory lookup, block payload and
evaluation also varied independently of initial directory load; this
prevents causal attribution of the observed median. All six runs are
retained, including the one individual passing run and the large
regression. A single passing candidate trial is insufficient acceptance.

The new telemetry resolves the previous combined relationship intervals.
The denominator for each column is the sum of the 1,440 later-request
durations across that arm's three runs; results below are cumulative time
shares, with overlapping requests. Indented subphases belong to their
parent and are not additional time.

| Phase | A share | B share |
| --- | ---: | ---: |
| Sources | 2.91% | 2.09% |
| Relationships | 58.66% | 63.66% |
| ↳ Delta verification | 0.06% | 0.01% |
| ↳ Directory lookup | 28.32% | 21.83% |
| ↳ Payload lookup and verification | 0.12% | 10.27% |
| ↳ Selection | 30.12% | 31.55% |
| ↳ ↳ Inflate | 5.25% | 11.51% |
| ↳ ↳ Row parsing and graph | 11.34% | 9.81% |
| ↳ ↳ Tail extension | 12.14% | 9.20% |
| Evaluation | 17.16% | 18.03% |
| Complete report digest | 18.54% | 13.26% |

基线中增量摘要核验只占后续请求累计耗时 0.06%，实际目录定位占 28.32%。据此，下一项独立试验优先评估按数据库读事务绑定的有界任务引用目录。首次构建和并发等待必须计入实际请求计时；只缓存复制的引用，保留原始块哈希验证、事务和代数检查、迟到撤权及损坏/超限回退。既有预载整批等待和长驻热读另有口径。完成独立对照前不更改生产路径。

## 证据复核 / Reproduction

The six retained samples use the frozen task order and response digests
archived in the earlier phase evidence. The ordinary request checks
generation, task identity, time cutoffs, 32 posted refunds and 3,200 minor
currency units, the late-revocation reason, the first 50 evidence references
and the full report digest.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80PhaseBreakdownEvidence$' ./internal/cli
go -C go test -mod=readonly -count=1 -run '^TestRefund(Visibility|Phase|TaskDelta|CanonicalScaleEvidence)' ./internal/enterprise/stream ./internal/cli
```

The archive check independently validates phase nesting, frozen task order,
ordered page hashes, and reported P95 and threshold counts without opening
a large database. To repeat the experiment, build A from the current
instrumented source and B in a separate worktree with only the threshold
change described above. Run the two builds in the actual paired order in
a controlled synthetic test directory. Use distinct fresh copied files,
unused sample paths and the same seeds from this report. Run from
`go/internal/cli` using the prebuilt test binaries with the
[fixed task benchmark settings](refund-query-phases.md#fixture-preflight).
The benchmark executable must use the ordinary block reader and checked
digest; leave reuse and preparation disabled. Capture source and destination
length, source modification time, copy duration, the disk counter snapshots,
complete raw JSON and executable SHA-256. The independent full replay and
whole-file SHA-256 follow the timed experiment.

### Independent replay and retained reference identity

After all six timed copies were removed, the B test binary read the retained
reference directly in read-only mode using `phase-replay`, seed 1582236524,
`scale-task-00513`. The ordinary, checked, and normalized independent
full-replay page hashes all matched the archived value
`61054a5002308599bbd272fb313f7cbad259c4b6c0b39707457f519aed2f14bc`.
The reference had generation 428, 100 selected observations and 1,000,109
replayed observations. The independent event and full replay interval was
141.943 s. This correctness check used the original read-only reference
outside the timed fresh-copy comparison.

After replay, the full reference SHA-256 was independently recomputed in
35.189 s and matched the frozen fingerprint
`0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`.
The length 3,221,225,472 bytes and last modification time
2026-12-27T17:09:07.5019002Z remained unchanged.
[Raw replay and hash output](benchmarks/refund-ap80-phase-replay-and-reference-hash.txt).