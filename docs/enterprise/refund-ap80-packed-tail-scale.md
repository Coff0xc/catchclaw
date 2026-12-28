# 顺序尾部百万观测复验 / Sequential-tail million-observation comparison

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [尾部产品入口与校验](refund-ap80-packed-tail.md) · [紧凑目录](refund-ap80-compact-directory.md) · [摘要 CPU 对照](refund-report-digest-stream.md)

**100 ms 稳定 P95 尚未达标。** 三组新副本配对，3,000 页与冻结原始摘要逐槽一致。候选每组 P95 均降低，仍分别为 229.5583、109.5549、349.4369 ms。独立的 14 个受影响尾部请求累计扫描时间从 38,973.9762ms 降至 400.5298ms，每次查询仍独立校验。完整原始记录、慢样本、首次及后续耗时、受影响任务全回放及三份参考文件 SHA 全部保留。

## 独立参考与物理对照 / Independent references and physical-layout experiment

The comparison uses one test binary from the exact local integrated source
`66b6a0275585d537638cf7dcd4782079c481f944` (tree
`cfbb4693edcdf4ce848c021ad7e3b06767789ae7`). Both arms include the final
compact-directory source `c8e569afe7ad9f1c66b48aaa2f3e36917ada44ec`, the
checked report transport CPU improvement
`7336cbdad9f2b797cfeb57ac584528d299a780e0` and the corrected successful-tail
state marker `acd8af2f59276cacfb564cbe05f8508b7bbdb5bc`.
The test binary SHA-256 was
`9a09d67ce39e389ee496be94083c1c3843767a69035fa6c92a10d3e5336907ba`.
The optional layout is the only intentional data difference between A and B.

A is the verified compact-only reference, SHA-256
`8bac5987f6cc5651c3a734e366ff613ab772b50149464805bc84b23532f73797`.
Its hash was independently read before migration (58.3959 s). A separate
closed copy took 236.8752 s with device queue 16 before copying and queue 4
afterwards. The copied input SHA-256 was identical (155.6342 s). The actual
`--repack-task-tail` command took **2,888.787 ms** including opening the
existing copy, preparing and committing the layout, output and close. It
reported generation 428, index generation 403, 25 summarized source runs,
100 original observations and 76,136 packed bytes. The prepared reference B
SHA-256 was
`714d5d1342be9f3567947db08d1c6afce23a21f5574023460b130c939de891b3`
(81.3507 s). Both references were 3,221,225,472 bytes, and the original
frozen generation-428 reference was never written. Retain the [preparation log](benchmarks/refund-ap80-tail-pack-prepare-runlog.txt)
and [reference manifest](benchmarks/refund-ap80-tail-pack-prepared-reference.json).

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, WDC WD10SPZX HDD. Each arm used
one exclusive new flushed destination copied with a 1 MiB buffer from a
closed read-shared reference. All 20 workers each made 25 distinct frozen
requests at fixed business and knowledge cutoffs, using ordinary
`block-reference` with checked complete report digest and **no shared tail
reuse, preload, explicit reader preparation, or OS cache flush**. No timed
copies were pre-read or reused. Other intentional local builds/tests were
paused; uncontrolled OS/device load remained. Source lengths and modification
times were checked following every query arm. Copies took 81.6798–129.7808 s,
and post-copy disk queue snapshots in A/B order were 4/7, 5/18 and 3/1.
Before the last B copy the observed queue was 29. A new file alone does not
guarantee a cold OS cache; these uncontrolled conditions also prevent causal
attribution of all end-to-end differences to the tail layout.

| Pair | Frozen seed | Actual order | Raw log |
| --- | ---: | --- | --- |
| 1 | 1582236524 | A → B | [pair 1](benchmarks/refund-ap80-tail-pack-pair1-runlog.txt) |
| 2 | 857089304 | B → A | [pair 2](benchmarks/refund-ap80-tail-pack-pair2-runlog.txt) |
| 3 | 1064129939 | A → B | [pair 3](benchmarks/refund-ap80-tail-pack-pair3-runlog.txt) |

All 3,000 timed pages match the frozen original ordered task witnesses,
including 14 affected tail tasks per physical layout. Both arms recorded one
compact task directory load and 499 subsequent compact-directory reuses per
file. A recorded zero packed-tail selections; B recorded respectively six,
four and four successful packed-tail reads for the exact frozen ordinary
tail queries. No query recorded shared tail reuse. This independent
per-query layout comparison preserves the original query timing method,
using the independently prepared compact and packed-tail physical references
as its two source files.

## 全量计时 / Complete end-to-end measurements

Milliseconds. Full P95 includes all 500 checked first-page encodings; initial
group P95 is the 19th of 20, later P95 the 456th of 480. All slow arms,
including a candidate just above 100 ms, are preserved individually.

| Pair / arm | First P95 | P50 | P95 | P99 | Maximum | >100 ms / 500 | Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 [A](benchmarks/refund-ap80-tail-pack-base1-fresh.json) | 6809.3858 | 28.5499 | 1103.2169 | 6808.8343 | 6809.3858 | 183 | 11992.6382 |
| 1 [B](benchmarks/refund-ap80-tail-pack-packed1-fresh.json) | 6765.8905 | 25.7079 | 229.5583 | 6765.3604 | 6765.8905 | 64 | 7875.5999 |
| 2 [A](benchmarks/refund-ap80-tail-pack-base2-fresh.json) | 260.7721 | 11.7402 | 786.0837 | 1629.2247 | 4431.7026 | 140 | 4940.2087 |
| 2 [B](benchmarks/refund-ap80-tail-pack-packed2-fresh.json) | 58.4328 | 21.8319 | 109.5549 | 128.4338 | 147.9543 | 36 | 891.0460 |
| 3 [A](benchmarks/refund-ap80-tail-pack-base3-fresh.json) | 3845.7321 | 269.3079 | 1703.2959 | 3834.2212 | 7006.1561 | 336 | 14552.3573 |
| 3 [B](benchmarks/refund-ap80-tail-pack-packed3-fresh.json) | 608.6353 | 68.8683 | 349.4369 | 537.3040 | 707.0386 | 196 | 2752.9423 |

| Pair / arm | Source read | First source-wait P95 | Initial compact lookup | Later P95 | Later >100 ms / 480 | Mean allocated bytes/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 3613.0902 | 3730.7137 | 69.6131 | 704.2265 | 163 | 2212708 |
| 1 B | 4175.1116 | 4232.1573 | 138.8517 | 185.5285 | 44 | 2140702 |
| 2 A | 3.1677 | 4.2467 | 2.8554 | 786.0837 | 120 | 2204355 |
| 2 B | 3.0573 | 4.6662 | 3.5196 | 109.9130 | 36 | 2139539 |
| 3 A | 3.9496 | 0.0000 | 209.6308 | 1087.6764 | 316 | 2188660 |
| 3 B | 16.2688 | 13.9926 | 7.7392 | 251.1426 | 176 | 2127508 |

Median full-run P95 was 1103.2169 → 229.5583 ms. Requests above 100 ms fell
from 659 to 296 of 1,500 per arm, but every B P95 remained above 100 ms and
the first B group still encountered a long source-directory load. All
three B P95s were lower than their paired A values. The physical-tail scan
timing identifies the specific eliminated read work, while other measured
phase variations and device activity preclude treating that full percentage
change as a general independent latency reduction.

## 尾部扫描与剩余成本 / Tail scan and remaining costs

Across the 14 affected tasks per arm, cumulative ordinary tail scan fell
from **38,973.9762 ms to 400.5298 ms**. The ordinary graph-boundary check
also fell from 3,838.1036 ms to 931.6359 ms. The latter uses the original
boundary method in both arms and should not be attributed solely to the
layout. In the third pair, task 3800's scan took 5114.8490 ms in A and
114.1278 ms in B, with subsequent boundary proof 693.5243 and 227.6324 ms.
All B scans rehashed their visible packed runs and validated their own rows;
none reused a previous checked or decoded tail.

| Pair / arm | Tail requests | Cumulative scan ms | Boundary ms | Task extension ms |
| --- | ---: | ---: | ---: | ---: |
| 1 A | 6 | 12421.4857 | 763.5646 | 13296.4786 |
| 1 B | 6 | 28.3270 | 236.1604 | 355.2589 |
| 2 A | 4 | 7806.2849 | 147.9368 | 7954.9847 |
| 2 B | 4 | 18.6644 | 267.7891 | 286.4535 |
| 3 A | 4 | 18746.2056 | 2926.6022 | 21701.2619 |
| 3 B | 4 | 353.5384 | 427.6864 | 781.2248 |

Across 1,440 later requests in each arm, summed latency shares below include
overlapping requests. Each indented subphase is part of its parent.

| Later phase | A share | B share |
| --- | ---: | ---: |
| Sources | 4.675% | 5.058% |
| Relationships | 50.168% | 36.253% |
| ↳ Delta verification | 0.006% | 0.107% |
| ↳ Directory lookup | 0.236% | 0.118% |
| ↳ Block payload lookup/hash | 8.770% | 2.880% |
| ↳ Selection | 40.993% | 33.144% |
| ↳ ↳ Inflate | 13.407% | 5.469% |
| ↳ ↳ Row parsing and graph | 12.461% | 22.245% |
| ↳ ↳ Tail extension | 12.935% | 1.732% |
| ↳ ↳ ↳ Tail scan | 11.737% | 0.488% |
| ↳ ↳ ↳ Boundary | 1.156% | 1.134% |
| Evaluation | 22.890% | 34.722% |
| Full report digest | 16.846% | 19.065% |
| Page JSON | 0.772% | 2.078% |

The [complete calculated statistics](benchmarks/refund-ap80-tail-pack-summary-stats.txt)
also list the per-arm subphase P95 values and each of the 14 affected slots
in both layouts. The sequential tail is now a small share of the later
candidate duration. The outstanding work includes source-header cold read
and ordinary base-block physical locality, independently profiled fact parsing,
evaluation/digest CPU/GC, and concurrent storage load. Existing tests for
source-header repacking can support a separate bounded-layout investigation;
that first-load change alone cannot establish the target because the measured
later candidate P95 also exceeded 100 ms on each arm. Additional CPU and
layout changes need independently reproduced exact reports and all frozen
ordinary pages on stable controlled HDD and separately measured mixed-write
workloads. Current evidence does not justify another identical critical-limit
retest or a stable 100 ms claim.

## 独立受影响任务回放和三份 SHA / Independent affected-task replay

Once all six timed copies had been removed, `TestVerifyRefundTailPack`
opened B read-only and confirmed actual task 3800's ordinary compact load,
packed-tail read and zero shared tail reuse. This first independent scan took
61.9809 ms and boundary check 170.5209 ms, outside the timed pairs. The
subsequent ordinary, checked and independent event/full replay selected 101
of 1,000,109 replayed observations, at generation 428. The ordinary, checked
and normalized independent event page SHA-256 all matched
`18ffafebd4ba424bff71088dc30f12f459d4e3a825b55ced128d9d122121d1bb`.
The full report digest was
`sha256:254eaed6e2c0094a51906b90e59c200c63670a78c8ead19841329c8130ec9939`.
The event and full replay took 407.9126 s (complete test 413.07 s).

The original frozen reference, independently validated compact A, and
packed-tail B whole-file SHA-256 values were recomputed after the replay:

| Reference | SHA-256 | Independent final read time |
| --- | --- | ---: |
| Original frozen | `0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c` | 33.3440 s |
| Compact A | `8bac5987f6cc5651c3a734e366ff613ab772b50149464805bc84b23532f73797` | 31.1713 s |
| Packed B | `714d5d1342be9f3567947db08d1c6afce23a21f5574023460b130c939de891b3` | 33.7193 s |

All three matched their closed reference lengths and modification times. See
[independent affected-task readback and final reference hashes](benchmarks/refund-ap80-tail-pack-finalize-runlog.txt).

The [archived runner](benchmarks/refund-ap80-tail-pack-runner.txt) (SHA-256
`1d09ce72afbdc3cc24c3970ffe6ab576acb2090c5e0f375c51060d9cadb2eb08`)
retains all exact copy, selection and SHA checks. For an independent
authorized repeat, build from the measured integrated source with
`go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <private-evidence>/tail-test.exe ./internal/cli`.
Adapt private reference paths, run from `go/internal/cli` in `Prepare`,
`Pair -Round 1`, `Pair -Round 2`, `Pair -Round 3`, `Finalize` order. The
archive validator reads the six exact histories without touching any large
database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80TailPackEvidence$' ./internal/cli
```

The earlier compact-only, canonical-read and directory experiments remain
independent evidence. #80 retains the measured stable 100 ms cold new-file
threshold and other capacity/continuous acceptance conditions.
