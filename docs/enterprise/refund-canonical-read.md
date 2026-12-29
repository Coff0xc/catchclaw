# 退款事实规范化读取 / Canonical fact reads

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [后续请求残差](refund-query-residual.md)

当前优化减少规则计算中的重复 JSON 规范化工作。已有合成事件不需要迁移。
**428 批及 3,007 批已预热小库的首屏串行中位耗时分别降低 20.4% 和 13.6%。**
百万事件、20 并发、新副本机械盘 P95 小于 100 ms 的 #80 门槛仍未复验。

The candidate recognizes a bounded subset of JSON already in exactly the
canonical encoding used for evidence. Strictly ordered unescaped ASCII
object keys establish uniqueness, nested values use complete compact JSON
grammar, and integers must have their canonical spelling. The existing
strict decoder still enforces the target schema. Every uncertain layout,
escape, non-ASCII value, non-integer number, excessive depth, and large
document follows the original canonicalization path. This change neither
relies on a trusted caller's claim that input is normalized nor changes
the canonical evidence format.

## 小库同机测量 / Local same-machine measurements

Windows amd64 / 11th Gen Intel Core i7-11800H / Go 1.27.3 /
`GOMAXPROCS=16` (benchmark suffix). All data was constructed in temporary
stores by the existing `BenchmarkRefundPhasePage` fixture. The 428-run
store was 8,388,608 bytes with 2,430 observations; the 3,007-run store was
16,777,216 bytes with 5,009 observations. No existing large database was
opened or copied.

The benchmark measures query, checked full-report digest, first-page
construction, JSON encoding and byte comparison with the corresponding
reference page. Each entry is an average over 40 operations. The six entries
per arm use the existing AB/BA fixture order and three repetitions.

| Runs | Reference median ms/op | Candidate median ms/op | Reference / candidate allocs/op | Reference / candidate bytes/op |
| ---: | ---: | ---: | ---: | ---: |
| 428 | 7.533 | 5.993 | 15,180.5 / 5,809 | 2,987,636 / 2,441,493.5 |
| 3,007 | 9.672 | 8.358 | 15,188 / 5,802 | 5,230,628 / 4,683,154.5 |

First pair, reference followed by candidate. All raw run averages are listed
in ns/op, ordered AB1–3, BA1–3.

| Runs | Reference ns/op | Candidate ns/op |
| ---: | --- | --- |
| 428 | 7608790, 7890285, 7688508, 7262150, 7367552, 7457305 | 6604428, 6199770, 6512858, 5785582, 5161800, 5532230 |
| 3,007 | 10672718, 10302560, 9769162, 9029628, 8918682, 9575760 | 8715120, 8754372, 9294728, 7739002, 7823335, 8001245 |

A second pair reversed the build order (candidate followed by reference)
and reported the relationship and evaluation sub-times. The shared host
slowed substantially during the 3,007-run reference measurements. Its
unchanged digest median alone increased from the candidate's 2.446 ms to
7.309 ms, and the relationship phase from 1.517 ms to 4.744 ms. Thus the
second pair is preserved as observed and is **not** used to calculate a
larger claimed end-to-end speedup.

| Runs | Candidate ns/op | Reference ns/op |
| ---: | --- | --- |
| 428 | 5408288, 5476685, 6431132, 5803598, 5393762, 5161058 | 8086625, 8556038, 8480822, 7897535, 7856875, 7673992 |
| 3,007 | 7403285, 7148105, 7902300, 8204765, 8284275, 8040645 | 57861800, 29734815, 35137615, 20198580, 18889632, 34351118 |

| Runs | Candidate evaluation ns/op | Reference evaluation ns/op |
| ---: | --- | --- |
| 428 | 2249750, 1751960, 2293565, 1908428, 1946500, 1929315 | 3363025, 3829402, 3639360, 3483328, 3454932, 3353205 |
| 3,007 | 2515272, 2682442, 2802058, 2970372, 2917845, 2949962 | 15079500, 11786515, 11223300, 8989672, 8917322, 14787108 |

The independent microbenchmark reads the same canonical typed ledger
observation with the original and candidate decoders inside one test
binary. Both arms compare the entire decoded fact. Six averages of 10,000
operations each are obtained in AB/BA order.

| Decoder | Median ns/op | Allocations/op | Median bytes/op |
| --- | ---: | ---: | ---: |
| Reference | 19126 | 93 | 6033.5 |
| Checked canonical read | 6322.5 | 14 | 1620 |

Raw reference averages: 15930, 17840, 17630, 20412, 20801, 20654 ns/op.
Raw candidate averages: 6113, 6431, 6939, 5959, 6214, 6508 ns/op.
This isolates the targeted decoder reduction of 66.9% median time, with
the same observation and schema checks.

## 证据对照 / Evidence parity

The first-page benchmarks made 1,920 timed requests across the two pairs
and both builds. Each matched the corresponding independently generated
reference page byte for byte. To compare the two decoder builds explicitly,
`TestRefundCanonicalReadWitness` independently ran complete replay for
three tasks at two known-time cutoffs per fixture and hashed the six encoded
pages in stable order. The reference and candidate produced the same
witnesses:

| Fixture | Complete replay page SHA-256 (both builds) |
| ---: | --- |
| 428 | `8c80c3bdf21d18764b309d36dc25a7df298e2032de857fbd5366829ec17aa678` |
| 3,007 | `8597a09a50fee7a0b6bed40d47b298f832a11ee8c0369ba4e3d241e6699e6621` |

The fast-path grammar and strict decoder are differentially tested against
the original canonicalizer, including duplicate keys, nested objects,
number normalization, unknown fields, escaped characters and invalid
UTF-8. A five-second local fuzz run evaluated 51,368 inputs with two
workers without finding an acceptance, canonical-byte or decoded-value
discrepancy. Existing source visibility, event-index fallback, concurrent
revocation, late authorization and full replay tests were run against the
candidate.

## 复现 / Reproduce

From the `go` directory, the following commands exercise only small
generated stores and fact values. For a reference build use base
`872f549` with the same benchmark instrumentation, leaving the original
`DecodeDocument` implementation active.

```sh
go test ./internal/cli -run '^$' -bench '^BenchmarkRefundPhasePage/(428|3007)/(AB|BA)/checked$' -benchtime=40x -count=3 -benchmem
go test ./internal/enterprise/ingest -run '^$' -bench '^BenchmarkCanonicalFactRead$' -benchtime=10000x -count=3 -benchmem
go test ./internal/cli -run '^TestRefundCanonicalReadWitness$' -count=1 -v
go test ./internal/enterprise/ingest -run '^$' -fuzz '^FuzzPlainCanonicalRead$' -fuzztime=5s -parallel=2
```

The next #80 acceptance remains a separately authorized million-observation,
20-reader test on the frozen task and cutoff sequence, including a new file
copy and full replay checks. These small-store results do not characterize
first-read random I/O or the new-file HDD tail latency.
## Supplemental million-event fixture check (2026-12-27)

A follow-up same-device paired run was attempted under the existing authorization
to retain at most one disposable source copy at a time. The original synthetic
source was opened with read sharing and never modified. The available closed
source was 3,221,225,472 bytes, modification time
2026-12-23T16:07:42.4449629Z. The first copy took 60.1077322 s. Both benchmark
executables were built before preparation, from `5a88660` (before canonical-read
optimization) and `99c1c24` (integrated after).

The first 20-reader, 500-task ordinary checked-block read at the fixed cutoffs
and seed 1582236524 stopped on the harness's path assertion at task
`scale-task-00513`: expected `block`, received `event`. It exited after
38.43 s, with no accepted timing sample. The copied file was removed in the
failure path. Source size and modification time remained unchanged. The
second copy was not created.

Subsequent metadata-only readback established that the available source is
generation 403, with neither task-directory nor task-block bucket and no
task-delta or task-runs state. The accepted #80 workload specifically requires
the previously prepared generation-428 indexed snapshot. A full raw-fact
inspection timed out at two minutes; no whole-file equality claim is made.
No index was rebuilt or written to the original source. The prepared
generation-428 matching reference is required for the comparable pair, or a
separately approved preparation plan that retains the validated reference and
still uses one working copy at a time. Use the [metadata preflight and new synthetic reference preparation](refund-query-phases.md#fixture-preflight) on the closed reference before creating a timed copy.

The following small [attempt record](benchmarks/refund-canonical-read-million-attempt.txt)
retains the binary fingerprints, copy time, failed path assertion and metadata
result. It is a failed fixture precondition, not an accepted million-event
query measurement. #80 remains open; the earlier small-store paired results
and the existing frozen large-store observations retain their respective
scope.

<a id="canonical-scale-follow-up"></a>

## New verified reference and actual paired scale results (2026-12-27) / 新参考库及实际对照

[#380](https://github.com/Coff0xc/catchclaw/pull/380) introduced the read-only
[reference preflight and preparation procedure](refund-query-phases.md#fixture-preflight).
The previously missing prepared reference has now been replaced with an
independently generated synthetic reference. The first new HDD generation
stopped advancing after 460,000 committed business observations amid sustained
disk activity and was stopped after 766.615 s. It produced no valid timing
sample. A separate SSD preparation created the complete corpus from scratch.
No earlier reference was used or modified.

| Preparation / 准备步骤 | Actual evidence / 实测 |
| --- | --- |
| New corpus | 10,000 roots, 1,000,000 business observations and nine configuration observations; setup 156.422 s; corpus SHA-256 `c25e7657bd6787542cbcff976468051f85cdf1c2cbb884bb47911b3f397b28c0`. [Separate pre-index latency](benchmarks/refund-canonical-scale-base-latency-ns.json). |
| Index and waves | Index generation 403, 20,000 tasks, 10,000 blocks, zero skipped tasks, 71,513,865 compressed bytes, 63.852 s build; 25 waves of 100 revocations created generation 428. [Separate mixed wave samples](benchmarks/refund-canonical-scale-waves.json). |
| Read-only preflight | Both index buckets at 403, generation 428, 9,648-byte delta SHA-256 `45789b35b936e056f791d7c4e617143f5dfc4fd0aabc3121af2f14406fb0bd36`, 25 verified tail runs. |
| Full fact inspection | 1,000,109 observations, 986,579,462 serialized bytes, full fact SHA-256 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`, matching the archived fixture. Inspection 20.61 s on the SSD reference. |
| Independent replay | Seed 1582236524, `scale-task-00513`, 100 selected of 1,000,109 replayed observations. Reference and checked page SHA-256 both `61054a5002308599bbd272fb313f7cbad259c4b6c0b39707457f519aed2f14bc`, matching the normalized independent event-replay page. Full event/replay 21.604 s. |
| Preserved local reference | The 3,221,225,472-byte reference was copied to the development workspace's `dist/ap80-verified-reference-20261227/reference-428.db`. Source and independently read destination whole-file SHA-256 both `0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`. The reference remains synthetic; no database is added to Git. |

### New HDD copies / 机械盘新副本

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, WDC WD10SPZX HDD. A is the
original `5a88660` build, B the `99c1c24` build containing the canonical read
change. Test binary SHA-256 values were respectively
`473039e67cba48a9bbee4ce07e8271dfa1261a71d4a52ddbfac43c61450c133b` and
`17b811ce4e7001f29227f1ebaf2fe1c5e897bc3846397c857184486109b24f8e`.
Each arm used one exclusively created new
3,221,225,472-byte copy on D: with a flushed destination. The copy was deleted
after each run and the reference length and modification time were checked.
No OS cache flush, preloading, explicit preparation, or concurrent writes were
used during the measured reader workload. The frozen request settings were
20 readers × 25 distinct tasks, fixed cutoffs, `block-reference` and `checked`.

Each pair's task order and ordered digest match the historical checked witness
exactly, all 3,000 first-page checks passed, and an independent full replay was
performed for the specified task above. Units below are milliseconds; P95 is
the 475th sorted request, first-group P95 the 19th of the initial 20, and P99
the 495th of 500.

| Pair / arm and raw result | First P95 | P50 | P95 | P99 | >100 ms / 500 | Wall | Mean allocated bytes/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 [A](benchmarks/refund-canonical-scale-before1-fresh.json) | 3566.8791 | 208.1987 | 1321.5382 | 3424.3291 | 389 | 11173.5786 | 2902240 |
| 1 [B](benchmarks/refund-canonical-scale-after1-fresh.json) | 6359.2778 | 217.2098 | 1655.6587 | 6359.2778 | 362 | 17702.2107 | 2390283 |
| 2 [A](benchmarks/refund-canonical-scale-before2-fresh.json) | 138.0343 | 82.7510 | 317.3214 | 396.7926 | 204 | 2816.5987 | 2855050 |
| 2 [B](benchmarks/refund-canonical-scale-after2-fresh.json) | 8525.6589 | 183.7118 | 1052.0142 | 8177.2758 | 352 | 17712.5432 | 2387767 |
| 3 [A](benchmarks/refund-canonical-scale-before3-fresh.json) | 478.8034 | 145.6423 | 401.9241 | 563.8832 | 305 | 5866.7396 | 2923000 |
| 3 [B](benchmarks/refund-canonical-scale-after3-fresh.json) | 5950.7045 | 89.9371 | 532.9577 | 5949.7076 | 239 | 10298.1121 | 2395840 |

Execution order was A→B, B→A, A→B, with seeds 1582236524, 857089304, and
1064129939. The [run log](benchmarks/refund-canonical-scale-runs.txt) preserves
copy duration, post-copy disk queue snapshot and ordered digests. Copy times
ranged from 71.175 to 128.816 s and post-copy queue snapshots from 3 to 42.
These conditions vary between runs. The median per-run P95 was 401.9241 →
1052.0142 ms and requests exceeding 100 ms were 898 → 953 of 1,500. Median
mean allocation fell from 2,902,240 to 2,390,283 bytes/query. Every candidate
P95 exceeded 100 ms. This same-host observation shows slower candidate tail
latencies in all three pairs; variable disk load prevents a causal estimate of
the decoder change. Earlier small-store paired measurements have their own
scope. #80 remains open for the cold-new-file target and continuous capacity.

本次独立重建的百万事件参考库已恢复，并通过原冻结语料指纹、全事实摘要、索引
及独立回放核对。机械盘六份新文件的三组 3,000 次历史任务首屏输出全部与归档
逐槽一致。候选三轮 P95 均超过 100 ms，中位 P95 从 401.9241 增至
1052.0142 ms。磁盘负载变化与复制时长差异较大，因此保留全部实测并继续跟踪
#80，不能据此推断解码优化的独立时间收益。

Validate the archived timings, paths, fixed seeds, and ordered page digests
without opening a large database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundCanonicalScaleEvidence$' ./internal/cli
```

### Final dependency-upgrade compatibility / 依赖升级后的兼容核对

After #322 upgraded bbolt from 1.4.3 to 1.5.1, the final implementation
master `93c6525` passed the new metadata preflight on the retained reference.
An actual read-only 500-task, 20-reader compatibility run using two local
processors and seed 1582236524 also produced the original ordered page SHA-256
`b8a885a3d79a5238e8dc99086dbaf434921127c5f01fe776639f3cdf3b6e42b8`.
The whole-file SHA-256 was recomputed after both reads and remained
`0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`.
The [compatibility sample](benchmarks/refund-canonical-scale-final-compat.json)
is checked separately by the archive validator. This was a direct reference
read to verify backward compatibility after the dependency upgrade, with no
new-file copy. The sample is outside the three timed pairs and does not change
the #80 result.

### Ordinary base and CPU follow-up / 普通基块与 CPU 复验

The [combined generation-428 comparison](refund-ap80-base-cpu-scale.md) preserves six new independent file measurements, all 3,000 checked page witnesses, the explicit physical reference preparation and the full event replay. The candidate P95 values were 888.7176, 34.9000 and 59.1651 ms, leaving #80 open for stable 100 ms P95. The earlier experiments keep their independent scope and original raw samples.

The [subsequent same-reference row-relation comparison](refund-ap80-row-scale.md) independently retained another 3,000 exact checked page witnesses and achieved candidate P95 values of **38.1351, 41.1176 and 25.2888 ms**. All three candidate groups meet the measured historical 100 ms P95 subcondition. The original source and both independently derived physical references retain their full archival hashes after independent full replay. First-burst latency, controlled stable and mixed-write measurements, broader sustained capacity and #80's further conditions remain open.

The next independent [source-header cold-file experiment](refund-ap80-source-cold-scale.md) retains exact original source and page witnesses. All three candidate overall P95 values fall below 100 ms, while the initial 20-reader bursts remain above the target. Its [separate source lookup phase diagnostic](refund-ap80-source-phases-scale.md) partitions the measured original clock-prefix, source lookup and validation work. The [paced mixed transaction checks](refund-ap80-mixed-scale-round3.md) and [continuous mixed workload](refund-ap80-continuous-scale.md) extend the verified generation-specific oracle through 72 new durable commits per arm. The 45-second continuous read P95 is below 100 ms in both complete arms. The [instrumented write phase diagnostic](refund-ap80-write-phases-scale.md) documents the remaining write-tail and transaction allocation costs using actual committed transaction statistics. Each measured condition has its own original samples and independent final replay.

The [compact seal product change](refund-ap80-compact-seal.md) has independent compatibility and rollback checks. The subsequent [paired million-observation compact seal comparison](refund-ap80-compact-seal-scale.md) reduces bbolt allocated pages by 67.8% and measured durable write P95 from 217.4727 to 173.2230 ms. Both arms retain all exact generation-specific original witnesses and full final replay. The measured cold burst and write P95 targets remain open for #80.

The [opt-in dense original-source read](refund-ap80-dense-source-read.md) and [four independent new-file pairs](refund-ap80-dense-source-scale.md) retain the original 3 GiB physical source and 4,000 exact frozen historical page witnesses. The four candidate initial P95 values meet 100 ms under the recorded new-file conditions. Controlled physical cold-host repeatability remains open. The [read-transaction release](refund-ap80-read-transaction-release.md) preserves complete original generation data after ending the read snapshot. Its [extended mixed workload](refund-ap80-extended-scale.md) has four actual 120-second arms with exact final replay, both candidate read P95 values and all six 40-second read sub-windows below 100 ms. Measured candidate durable write P95 is 268.2403 and 203.6201 ms; initial durable write tails remain above two seconds. The durable-write P95 and longer independent capacity conditions remain open for #80.
