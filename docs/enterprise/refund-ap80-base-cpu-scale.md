# AP22 普通基块与 CPU 百万观测复验 / Base layout and CPU scale comparison

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Base layout maintenance](refund-ap80-base-pack.md) · [CPU evaluator](refund-ap80-ordinary-cpu-next.md)

**稳定 100 ms P95 尚未达标。** 本轮三组相互独立的新文件配对保留 3,000 条原始计时及冻结完整报告摘要，候选 P95 为 888.7176、34.9000、59.1651 ms。两个候选组满足阈值，一个明显超出阈值。所有 1,500 个候选请求均真实选用新基块布局，全部 3,000 个有序页面摘要与原始见证一致。

## Measurement identity / 实测身份

The baseline builds the exact master source `add64c0b2927222b1b67969f005a1872ca11978f` (test binary SHA-256 `f6a0d48ab8b17ec7b7a3d4c3dbddbe4f3438597c12f793c22b1f7908682d23ca`). The integrated candidate source is `69c117f1fda08ddf3291143680b7250002bcfa31`, tree `9baa5ccab2a90bdac8a9e308b72a4818440f3f46` (test binary SHA-256 `9981e090d8b85139fa122dd508e6f86d11428f37ccbf7532ba8fe1da8e198272`). It contains the base layout and the CPU evaluation changes, whose independent heads are `fe1f1ff7e323c90194bda8ce1d2996dea95e0ca6` and `fced4cfcedab44115bb9c6ef559be5b11436935b` respectively. This is a combined comparison with two different binaries and physical source references. It cannot isolate the individual contribution of the two changes.

The closed baseline reference is the previously verified compact and packed-tail generation-428 store, full SHA-256 `714d5d1342be9f3567947db08d1c6afce23a21f5574023460b130c939de891b3`. The original frozen store SHA-256 is `0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`. Both were read before experimentation and matched their archival hashes. The [precheck](benchmarks/refund-ap80-base-cpu-reference-precheck.txt) records the exact file metadata.

A new exclusive closed copy took 69.4332 s. Its full SHA matched the baseline before maintenance (25.0450 s). The maintenance binary from integrated source `5294a108ac6d847b80fdda12de6493461e7e5f0b` (binary SHA-256 `6acae57229044fef7d944deb1c66871d2487d2817622806cea9a01ec5d4b299a`) performed the explicit base packing in 1,294.675 ms. The resulting reference carries base generation 403 and current generation 428, 20,000 original task references, 35 verified original compressed segments totaling 71,513,865 bytes, a 1,440-byte directory, and the preserved independently checked tail. Payload SHA-256 is `ecd09def3c0e1e9125bc6ad060b212ac02eac2f638c046f0fed064faedc609ae`; directory SHA-256 is `aa7cd56ad76ed78e6028ecae2c0a8bd67c7738bb701da0f1fa452f52dff6f2f3`. Both physical references remain 3,221,225,472 bytes. The new physical reference SHA-256 is `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629` (4.0122 s). See the [maintenance log](benchmarks/refund-ap80-base-cpu-prepare-runlog.txt) and [manifest](benchmarks/refund-ap80-base-cpu-prepared-reference.json).

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, the same local mechanical disk, 20 readers × 25 frozen distinct tasks per arm, fixed business and knowledge cutoffs, ordinary block references, complete checked reports, no shared tail reuse, preload, explicit dynamic preparation or cache flush. A new exclusive flushed 3 GiB copy is created and removed per arm; no timed copy is preread. Reference metadata is checked after each arm. Intentional local builds and tests were paused during the paired samples. New files do not guarantee a cold operating-system cache, and instantaneous device counters cannot isolate CPU scheduling, garbage collection or other host activity.

| Pair | Seed | Order | Raw log | Control / candidate samples |
| --- | ---: | --- | --- | --- |
| 1 | 1582236524 | A → B | [log](benchmarks/refund-ap80-base-cpu-pair1-runlog.txt) | [A](benchmarks/refund-ap80-base-cpu-base1-fresh.json) / [B](benchmarks/refund-ap80-base-cpu-candidate1-fresh.json) |
| 2 | 857089304 | B → A | [log](benchmarks/refund-ap80-base-cpu-pair2-runlog.txt) | [A](benchmarks/refund-ap80-base-cpu-base2-fresh.json) / [B](benchmarks/refund-ap80-base-cpu-candidate2-fresh.json) |
| 3 | 1064129939 | A → B | [log](benchmarks/refund-ap80-base-cpu-pair3-runlog.txt) | [A](benchmarks/refund-ap80-base-cpu-base3-fresh.json) / [B](benchmarks/refund-ap80-base-cpu-candidate3-fresh.json) |

Every arm matches the frozen original ordered task and checked report witness. Each recorded one compact-directory load, 499 reuses and respectively 6, 4 and 4 packed-tail reads. A recorded no base-pack selections; B recorded 500 verified base reads in every arm. No shared tail reuse was recorded. Copy durations ranged from 63.9876 to 84.2153 seconds; post-copy device queue snapshots in A/B order were 0/2, 0/0 and 0/1.

## Measured results / 实测结果

All time columns are milliseconds. P95 is the 475th of all 500 observations, with the initial 20 and subsequent 480 separately retained. `>100` counts all checked pages above the threshold.

| Pair / arm | P50 | P95 | P99 | Max | Initial P95 | Later P95 | >100 | Mean allocated bytes | Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 14.7874 | 38.1683 | 712.2920 | 716.2927 | 716.2927 | 27.2493 | 20 | 2,136,101 | 1116.9376 |
| 1 B | 20.2426 | 888.7176 | 933.6037 | 1016.9250 | 893.1486 | 348.2632 | 59 | 2,004,489 | 2403.5024 |
| 2 A | 26.0342 | 97.4471 | 143.6308 | 231.3778 | 166.1304 | 80.9642 | 23 | 2,145,580 | 928.3456 |
| 2 B | 15.7217 | 34.9000 | 47.7052 | 62.6690 | 37.4323 | 30.5423 | 0 | 2,010,573 | 462.0886 |
| 3 A | 95.3774 | 330.8119 | 419.8660 | 744.8537 | 300.8810 | 330.8119 | 240 | 2,110,853 | 3510.6764 |
| 3 B | 22.2431 | 59.1651 | 132.6095 | 161.4083 | 51.3731 | 59.7595 | 14 | 1,986,328 | 742.2622 |

The aggregate candidate mean allocated bytes are lower in each matched pair, by about 6%. The successful arms retain all validation; no timed operations were omitted. The first candidate is substantially slower than its control and remains in the evidence. P95 improves in pairs 2 and 3, but both A and B each meet the 100 ms threshold in only two of three runs.

Candidate 1 contains 39 later requests above 100 ms. Their summed concurrent elapsed phases include 4,218.589 ms of task rows, 5,843.525 ms of evaluation, 5,464.876 ms of report digest, 871.678 ms of inflation, and 4.430 ms of selected base payload retrieval. These are overlapping request times, not exclusive CPU samples. The very small measured payload phase and simultaneous amplification of multiple CPU-heavy phases motivate further allocation and source-directory work. A quick source or payload phase alone does not prove stable end-to-end latency. The other candidate runs demonstrate that a favorable interval can meet the target with complete checks intact.

After all disposable query copies were removed, the integrated candidate independently selected task 3800 through both prepared base and tail layouts and checked the two historical encodings and full event replay. It selected 101 observations and replayed all 1,000,109 at generation 428. The ordinary, checked and normalized event page SHA-256 all equal `18ffafebd4ba424bff71088dc30f12f459d4e3a825b55ced128d9d122121d1bb`, with complete report digest `sha256:254eaed6e2c0094a51906b90e59c200c63670a78c8ead19841329c8130ec9939`. The independent event/full replay took 158,090.0539 ms outside timed requests. Final full-file hashes and metadata of the original, control and candidate references all matched their pre-experiment identities. See the [independent replay and final file hash log](benchmarks/refund-ap80-base-cpu-finalize-runlog.txt).

## Reproduction / 复现

Build the separately identified baseline and candidate binaries with `go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <evidence>/reader.exe ./internal/cli`. The [preparation runner](benchmarks/refund-ap80-base-cpu-prepare-runner.txt) and [paired runner](benchmarks/refund-ap80-base-cpu-runner.txt) preserve explicit copy, file hash, task sequence, layout selections and page digest checks. Adapt the private authorized synthetic reference paths and run sequential pairs 1, 2, 3. The archive can be verified without loading the large database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80BaseCPUEvidence$' ./internal/cli
```

Stable 100 ms P95, a stable controlled host, mixed-write performance, wider runtime capacity, and independent continuous-operation acceptance remain open.
