# AP22 普通任务行关系复验 / Ordinary row-relation scale verification

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Row scratch implementation and small-fixture evidence](refund-ap80-row-scratch-next.md) · [Prepared base layout](refund-ap80-base-pack.md)

**本轮三个新文件候选组 P95 全部达到 100 ms：38.1351、41.1176、25.2888 ms。** 两侧共 3,000 个冻结任务的完整有序 checked 页面摘要全部一致。两侧使用相同的已独立校验的物理参考，本轮只改变普通任务行关系求值缓冲。较早的失败组继续保留；持续容量、混合写入及首次并发尾延迟仍需独立验收。

## Identity and method / 身份与方法

Baseline exact integrated source `69c117f1fda08ddf3291143680b7250002bcfa31`, tree `9baa5ccab2a90bdac8a9e308b72a4818440f3f46`, test binary SHA-256 `9981e090d8b85139fa122dd508e6f86d11428f37ccbf7532ba8fe1da8e198272`. Candidate exact source `9758ff9e21f64b82aa657e0cdb4e2fa048bacd2e`, tree `2d16808e9a7cc799cdb72326d3cd0f38aace6470`, test binary SHA-256 `b0b129eda251fcfd609ea2afd19f6e97040ccd9f381847172f946bda84955f0a`. The candidate retains checked historical source, original relationship bytes, original task identity and complete digest. The only new application change is query-local scratch reuse in ordinary row relationship parsing and bounded short-ID hashing.

Both arms use a new flushed 3,221,225,472-byte file copied from the same separately retained, closed generation-428/base-403 reference with SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. This is the verified base, compact-directory and packed-tail reference prepared in the [preceding combined experiment](https://github.com/Coff0xc/catchclaw/pull/454). The original frozen generation-428 source remains separate.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, same local mechanical disk, 20 concurrent readers × 25 distinct frozen historical tasks, fixed business and knowledge cutoffs, ordinary `block-reference`, complete checked digests. No shared tail reuse, preload, explicit dynamic preparation, timed-copy preread, timed-copy reuse or OS cache flush. Local planned builds and tests were paused during the paired samples. Each arm creates and removes exactly one disposable new file, and the retained reference metadata is checked after every arm. A fresh file does not prove a cold operating-system cache, and phase elapsed times include scheduling and concurrent waits.

| Pair | Seed | Order | Raw log | Control / candidate samples |
| --- | ---: | --- | --- | --- |
| 1 | 1582236524 | A → B | [log](benchmarks/refund-ap80-row-scale-pair1-runlog.txt) | [A](benchmarks/refund-ap80-row-scale-base1-fresh.json) / [B](benchmarks/refund-ap80-row-scale-candidate1-fresh.json) |
| 2 | 857089304 | B → A | [log](benchmarks/refund-ap80-row-scale-pair2-runlog.txt) | [A](benchmarks/refund-ap80-row-scale-base2-fresh.json) / [B](benchmarks/refund-ap80-row-scale-candidate2-fresh.json) |
| 3 | 1064129939 | A → B | [log](benchmarks/refund-ap80-row-scale-pair3-runlog.txt) | [A](benchmarks/refund-ap80-row-scale-base3-fresh.json) / [B](benchmarks/refund-ap80-row-scale-candidate3-fresh.json) |

Every arm matches the ordered frozen task numbers and exact page witnesses, selects the optional verified base for all 500 ordinary requests, records one compact-directory load and 499 reuses, and retains respectively 6, 4 and 4 packed-tail reads. Copy times ranged from 54.3569 to 78.0916 seconds; post-copy queue snapshots in A/B order were 1/0, 1/0 and 0/0.

## Results / 实测

Milliseconds. P95 is the 475th of 500 requests; initial P95 is the 19th of 20 and later P95 the 456th of 480.

| Pair / arm | P50 | P95 | P99 | Max | Initial P95 | Later P95 | >100 | Mean allocated bytes | Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 20.4358 | 103.7096 | 1456.6150 | 1457.4314 | 1456.7583 | 74.8177 | 27 | 1,990,853 | 2178.6790 |
| 1 B | 15.3910 | 38.1351 | 735.4606 | 736.7511 | 736.7511 | 28.4728 | 20 | 1,950,625 | 1147.2432 |
| 2 A | 13.2692 | 34.1583 | 1125.5941 | 1128.4771 | 1127.9178 | 25.0024 | 20 | 2,001,468 | 1486.8007 |
| 2 B | 15.5609 | 41.1176 | 48.3700 | 57.6322 | 48.3700 | 33.2831 | 0 | 1,925,024 | 495.4432 |
| 3 A | 11.5547 | 22.3649 | 415.0018 | 418.7062 | 417.6656 | 18.3035 | 20 | 1,983,805 | 712.1618 |
| 3 B | 11.4140 | 25.2888 | 106.6553 | 111.0730 | 26.4540 | 19.7067 | 20 | 1,919,508 | 402.4552 |

All three candidate P95 measurements meet 100 ms, while two control arms meet it. The candidate P95 is slightly higher than the control in pairs 2 and 3. Mean allocated bytes are lower for the candidate in every pair. The independently measured small-fixture allocations and parsing microbenchmark support the allocation change, but uncontrolled host scheduling prevents treating every end-to-end latency difference as its causal effect. The first candidate still has an initial-group P95 of 736.7511 ms, and both prior combined-experiment failures and the above-threshold individual observations remain archived.

This repeatable three-pair historical workload satisfies the measured 100 ms P95 threshold on the recorded host during this experiment. A stable continuously operated environment, initial burst latency, mixed concurrent writes, broader runtime and cross-platform capacity, and the other AP22/parent exit conditions remain open. No synthetic evidence is classified as field acceptance.

After all disposable query files were removed, task 3800 independently selected both verified base and tail layouts and returned 101 of 1,000,109 replayed observations. Ordinary, checked and normalized event page SHA-256 matched `18ffafebd4ba424bff71088dc30f12f459d4e3a825b55ced128d9d122121d1bb`; complete report digest matched `sha256:254eaed6e2c0094a51906b90e59c200c63670a78c8ead19841329c8130ec9939`. Full event and historical report replay took 30,070.2658 ms outside timed requests. The original frozen reference, previous packed-tail reference and prepared base reference then all matched their complete archived SHA-256 values and file metadata. See the [independent replay and full-file hashes](benchmarks/refund-ap80-row-scale-finalize-runlog.txt).

## Reproduction / 复现

Build the two identified sources with `go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <evidence>/reader.exe ./internal/cli`. Run the [archived pair runner](benchmarks/refund-ap80-row-scale-runner.txt) three times in order, adapting the authorized private reference and witness paths. Both `BaselineReference` and `CandidateReference` must designate the same closed verified prepared reference. The archive can be independently checked without opening the large database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80RowScaleEvidence$' ./internal/cli
```
