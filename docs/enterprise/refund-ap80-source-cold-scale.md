# AP22 首次请求尾延迟复验 / Source-header initial burst verification

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Maintenance and local regression](refund-ap80-source-header-layout.md) · [Previous historical P95](refund-ap80-row-scale.md)

**首次 20 请求 P95 三组均降低，仍未全部达到 100 ms。** Candidate values were 1128.1553, 581.2292 and 125.4231 ms. The overall 500-request candidate P95 meets 100 ms in all three groups, with each higher than its respective control. All 3,000 frozen ordered checked page witnesses matched, and the first source-directory lookup selected the prepared traversal with one seek and 427 next operations in every candidate arm.

## Diagnostic and physical identity / 原始输入与诊断

The current master `3d9c58ebc63d7b8a38bc2109f13f96ec0c839d83` was independently rebuilt (test binary SHA-256 `bb7007d121677ee4069fd0d7715dffaa1ee9b86b4ea343eaaea2bfb06eb107f5`). A new-file exploratory diagnostic on seed 1582236524 checked 500 exact frozen witnesses. Overall P95 was 24.5671 ms, initial 20 P95 622.9054 ms, and the one source-directory read 532.3624 ms. The [raw diagnostic](benchmarks/refund-ap80-source-cold-diagnostic-baseline.json) and [run log](benchmarks/refund-ap80-source-cold-diagnostic-baseline-runlog.txt) are outside the subsequent paired series.

Both that diagnostic and the control use the retained closed packed-base reference SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`, size 3,221,225,472 bytes. The original frozen source SHA-256 and the packed-base reference SHA-256 were independently checked before the experiment, recorded in the [precheck](benchmarks/refund-ap80-source-cold-reference-precheck.txt).

The same exact integrated source `43ec2583c0ad874a01a428928b63d28da8cfdc9a`, tree `bb2775f3486b09c6e5249f8187abdb91bc3baeea`, test binary SHA-256 `717a2b9b47285c9656f69b06bc01ca4b6f8580319c3c4b2d4fa094e92bdcd571`, was used for both arms and preparation. It includes independent maintenance source `e96e0979637360a73f8a904ba1886ce75ed486fc`. An exclusive new source copy (83.0393 s) matched the complete prior packed-base SHA before maintenance. The authorized maintenance took 5,886.250 ms, with 428 original headers, 428 clock entries, 295,609 bytes and ordered original header digest `sha256:3491ae0817b798407276019bfbf89e070637bb6d42ff3e13e4939d57d05dea50`. All three current compact, packed-tail and packed-base layouts were separately verified and preserved. The new physical reference occupies 4,294,967,296 bytes (one GiB larger), SHA-256 `29efe7fa288b6c8466a7a7f69044b4f1549449cf282e3b0c5184420520d53cfe`. [Preparation log](benchmarks/refund-ap80-source-cold-prepare-runlog.txt) · [Prepared reference manifest](benchmarks/refund-ap80-source-cold-prepared-reference.json).

## Method and actual results / 实测

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, local mechanical disk, 20 readers × 25 frozen historical tasks, fixed business and knowledge cutoffs, ordinary checked block reference. Every arm creates one exclusive new flushed destination, with no pre-read, prior destination reuse, shared tail reuse, preload, explicit dynamic preparation or OS cache flush. Intentional local builds and tests were paused during the three pairs. A new file does not prove a cold OS cache. The candidate size and actual physical placement differ, and concurrent elapsed phases can include page faults or scheduling.

| Pair | Frozen seed | Order | Raw log | Control / candidate sample |
| --- | ---: | --- | --- | --- |
| 1 | 1582236524 | A → B | [log](benchmarks/refund-ap80-source-cold-pair1-runlog.txt) | [A](benchmarks/refund-ap80-source-cold-base1-fresh.json) / [B](benchmarks/refund-ap80-source-cold-candidate1-fresh.json) |
| 2 | 857089304 | B → A | [log](benchmarks/refund-ap80-source-cold-pair2-runlog.txt) | [A](benchmarks/refund-ap80-source-cold-base2-fresh.json) / [B](benchmarks/refund-ap80-source-cold-candidate2-fresh.json) |
| 3 | 1064129939 | A → B | [log](benchmarks/refund-ap80-source-cold-pair3-runlog.txt) | [A](benchmarks/refund-ap80-source-cold-base3-fresh.json) / [B](benchmarks/refund-ap80-source-cold-candidate3-fresh.json) |

Every arm checked all 500 ordered original page witnesses, reported one compact-directory load and 499 reuses, 500 verified packed-base selections, and respectively 6, 4 and 4 independently read packed tails. No shared tail reuse. The one source-directory miss in A reports `targeted`, 428 seeks and zero next operations. B reports `prepared_dense`, one seek and 427 next operations. The remaining 499 requests record no source-header traversal. Copy durations ranged from 68.9923 to 94.0516 s.

Milliseconds. Initial P95 is the 19th of the first 20 slots, later P95 the 456th of the remaining 480, total P95 the 475th of all 500.

| Pair / arm | P50 | Total P95 | P99 | Initial P95 | Later P95 | Source read | >100 | Mean allocated bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 10.3522 | 17.7947 | 1203.4696 | 1205.4557 | 14.9441 | 1102.0765 | 20 | 1,940,006 |
| 1 B | 15.2996 | 75.0157 | 1125.2433 | 1128.1553 | 57.0672 | 815.9795 | 20 | 1,930,523 |
| 2 A | 11.3951 | 33.8573 | 2691.1096 | 2700.6290 | 29.3772 | 2051.1962 | 20 | 1,928,931 |
| 2 B | 11.6926 | 48.8709 | 577.7875 | 581.2292 | 42.6444 | 561.1492 | 20 | 1,921,401 |
| 3 A | 9.6765 | 16.6279 | 1202.1941 | 1203.5706 | 14.1536 | 1180.5432 | 20 | 1,947,060 |
| 3 B | 10.2132 | 92.5596 | 125.4231 | 125.4231 | 73.1865 | 107.3479 | 22 | 1,947,763 |

Initial and source-read elapsed time improved in all three pairs. The logical seek reduction is verified; it cannot establish a specific count of device reads or a deterministic initial 100 ms threshold. The larger allocation of the candidate file and higher overall P95 in each pair are retained as tradeoffs. The ordinary historical 100 ms overall P95 subcondition still passes all three candidate groups in this experiment.

After the last timed copy was removed, the closed candidate independently selected task 3800 through `prepared_dense`, the checked compact/base/tail layouts and the ordinary reader. It returned 101 selected observations of the complete 1,000,109-event replay at generation 428. Ordinary reference, checked and normalized event page SHA-256 matched `18ffafebd4ba424bff71088dc30f12f459d4e3a825b55ced128d9d122121d1bb`, complete report digest `sha256:254eaed6e2c0094a51906b90e59c200c63670a78c8ead19841329c8130ec9939`. The independent event/full replay took 110271.6676 ms outside the paired queries. All three retained whole-file SHA-256 and metadata matched their initial values. See the [full replay and final hashes](benchmarks/refund-ap80-source-cold-finalize-runlog.txt).

## Reproduce / 复现

Build the exact candidate test binary with `go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <evidence>/reader.exe ./internal/cli`. Use the [preparation runner](benchmarks/refund-ap80-source-cold-prepare-runner.txt) on a separate authorized disposable source derivative, then the [pair runner](benchmarks/refund-ap80-source-cold-runner.txt) with the same binary and the two separately closed references. Run rounds 1–3 in order, adapting the private paths. Reverify all seven archived records without opening a large database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80SourceColdEvidence$' ./internal/cli
```

The initial burst gate, stable repeated cold host measurements, mixed and continuously arriving capacity remain independent conditions under #80.
