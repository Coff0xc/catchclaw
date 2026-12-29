# AP22 百万观测混合读写 / Million-observation mixed transaction comparison

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Local mixed regression](refund-ap80-mixed-next.md)

Two independent disposable copies of the same prepared generation-428 synthetic reference each executed 72 bounded waves of 20 ordinary checked readers and one durable writer. All 2,880 timed pages matched their actual-generation reference witnesses; both arms independently replayed the final 1,000,397 observations. The read P95 was 29.0496 ms and 29.1217 ms. The write P95 was 188.7768 ms and 205.5776 ms. The single cache-publication correction has a deterministic correctness regression, and the scale timing does not demonstrate a uniform latency improvement.

## Workload and identity

Both use the same retained closed 3,221,225,472-byte prepared packed-base reference SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. A measures the exact unmodified production source plus new harness `7626b2cd66b69657682e6ff3d5fdbe32526d8769` (test binary SHA-256 `e5adb21fdb11c1fa808cfc6dad3ae80708ce9c0cc30d95f6c1975ef4541a9c02`). B source `9784510bed8ba8093b23cfb80706db4984b04b10`, tree `cafa473601c72db9312e33ad10e453e5e2b21449`, binary SHA-256 `bdf387bba4827dd46ad1070d7ed008c5e038d4a77c8ae0e0c793b1feb4728e3e`, adds the checked cache publication correction `822faece9b08bc55e368077814f68948bb83609c`. Its separate read-only verifier checks both closed disposable copies.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, local mechanical disk, 72 waves, 20 readers and one writer ready at the gate, 72 distinct authorized synthetic exports of four observations each. Four fixed historical cases repeat five times per wave; each read matches the event-index/reference encoder for its observed generation. The 73 × 4 reference witnesses are obtained outside the timed wave intervals. The benchmark verifies rejection of an unknown source, atomic rollback after conflicting redelivery, reopen, idempotent original delivery and all four final pages. A real write invalidates the optional packed-base seal; after the bounded tail-run interval the affected root uses the verified ordinary delta path.

The two arms both observed the prior transaction in all 1,440 timed reads. Consequently the fixed-wave experiment verifies transactions in a concurrent workload but does not establish a continuously arriving mixed-service workload or show readers directly catching new commits during the gated intervals. Independent continuous measurement is a separate experiment.

## Measured results

| Metric | A | B |
| --- | ---: | ---: |
| Timed reads / committed writes | 1,440 / 72 | 1,440 / 72 |
| Read P95 (ms) | 29.0496 | 29.1217 |
| Read P99 (ms) | 34.2256 | 33.3744 |
| Read above 100 ms | 0 | 0 |
| Write P95 (ms) | 188.7768 | 205.5776 |
| Write P99 / maximum (ms) | 2389.9222 | 2240.9957 |
| Write above 100 ms | 24 | 29 |
| Sum of gated waves (ms) | 9782.1812 | 10444.5046 |
| Series including between-wave work (ms) | 13384.8073 | 14091.0461 |
| Reads per measured wave second | 147.2064 | 137.8715 |
| Writes per measured wave second | 7.3603 | 6.8936 |
| Process allocated bytes during waves | 7,053,966,072 | 7,040,329,256 |
| Process GC cycles during waves | 275 | 265 |
| Maximum sampled boundary heap bytes | 96,236,616 | 105,220,920 |
| Maximum sampled gate goroutines | 23 | 23 |
| Initial and final file bytes | 3,221,225,472 | 3,221,225,472 |

Resource samples represent the entire process and sampled boundaries. The complete oracle output outside the measured waves, process timings and disk counters are separately archived in the logs. The tested conditions retain host timing variation.

The two arms retain identical ordered exports SHA-256 `4ad382d55602b48c1a24b340386e8ef7a801e35b64eb150cac521339640c0b02`, ordered reference pages SHA-256 `8e6146c67b43fd17d7a44cecad0ea0e9e2c2dba634c99cf841f346aa23961af0` and measured ordered first-page aggregate SHA-256 `aa8d314f32a247132d67acff4644b0f0f0a76b2e66a7d879fd4fbe7d70d393b2`. See [A raw samples](benchmarks/refund-ap80-mixed-scale-round3-base.json), [A log](benchmarks/refund-ap80-mixed-scale-round3-base-runlog.txt), [B raw samples](benchmarks/refund-ap80-mixed-scale-round3-candidate.json) and [B log](benchmarks/refund-ap80-mixed-scale-round3-candidate-runlog.txt).

## Independent persistence verification

After each workload closed its independent disposable database, the same read-only verifier checked the affected root 1 (172 selected observations, ordinary `delta`) and unaffected root 2 (100 selected, ordinary `block`) against the event-only reference and full replay of 1,000,397 observations at generation 500. For both arms, task 1 page SHA-256 is `eff73d822d46c438091add1df188f9e8f99da2627759cfbb693d03fab59000eb`, full report digest `sha256:8f22efae7e7fdd6aa5c1f2b01062ca4e5d15ea874cd16bc92eb13828f17b96ba`; task 2 page SHA-256 is `0f2eb1bc556d67ea89b4e8cb62c7515b3029c1a5a3820a9d3f449fdde09f5243`, full report digest `sha256:bd5aca045ca2b2aa2aceecb8e5424b81718e4a58179b67c3e373ccca662d4895`. Each page witness is also equal to that arm's `final_after_reopen` and generation-500 reference entry. Physical copy hashes before and after the read-only verification remained unchanged: A `5633cd81cbf382fa763764b63797580379336521a7b90e1df04bfc29c5208aca`, B `ac84956f33eb4766feb9cd2eed88283428fd0dc633bed3b229c655ed8980fa8f`. Each disposable file was removed following its completed verification, retaining one large working copy at a time.

The [archived scale runner](benchmarks/refund-ap80-mixed-scale-round3-runner.txt) retains bounded paths, per-arm sample assertions, independent replay binding and cleanup. The synthetic source and other reference identities remain separately retained. #80 remains OPEN for steady continuously arriving work, initial burst, sustained and independent host/operational capacity.

Reproduce the archive checks without opening either large database:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80MixedScaleRound3Evidence$' ./internal/cli
```
