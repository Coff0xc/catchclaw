# AP22 新文件密集来源读取实测 / Dense original-source scale comparison

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Product option and local regressions](refund-ap80-dense-source-read.md) · [Prior physical-layout experiment](refund-ap80-source-cold-scale.md)

Three independent same-binary, newly flushed file pairs checked all 3,000 original ordered page witnesses. The requested dense source path completed first-20 P95 of 20.3122, 25.7696 and 36.1660 ms. All three measured candidate bursts are below 100 ms on this host. The original 3 GiB physical reference and default read strategy are preserved. A newly created file does not establish the OS page-cache state. The large first control's slower open and source reads show why the observed latency reduction cannot be attributed solely to the traversal setting. The independently controlled cold-host stability and durable write tail gates remain open.

## Source and measurement

The measured exact source is `9610a043145e4dadcb2c1e2b93218fd44e01630a`, tree `cddbbb2b07e310aa9ff45d43bf62f82d7bcac478`, test binary SHA-256 `a6c527078598c42c3872170cd63900fde4306467ca0037e1bbb7b33a37ea8d26`. Both arms use independently created and flushed 3,221,225,472-byte copies of the same closed generation-428 synthetic reference SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, 20 readers × 25 distinct frozen historical tasks, fixed clocks, ordinary checked digests, no preload/reused file/shared tail/explicit preparation or cache flush. Pair order A→B, B→A, A→B. The candidate sets `CATCHCLAW_REFUND_DENSE_SOURCES=1`; the control leaves it unset. Both arms use the same binary, physical source and frozen tasks. Original source header miss paths are `targeted` (428 seeks) and `requested_dense` (one seek, 427 next operations). Each arm reports one compact load, 499 reuses and 500 packed-base reads, preserving the same packed tail selection and all original ordered checked page hashes.

| Pair | Control first P95 (ms) | Candidate first P95 (ms) | Control overall P95 (ms) | Candidate overall P95 (ms) | Source read control / candidate (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 592.3760 | 20.3122 | 21.6518 | 18.2798 | 550.9040 / 2.6300 |
| 2 | 47.0385 | 25.7696 | 39.6878 | 25.3187 | 3.7020 / 2.8674 |
| 3 | 39.9813 | 36.1660 | 35.2242 | 31.1208 | 3.8448 / 2.6706 |

All candidates had zero requests over 100 ms. Open times varied from 18.7295 to 311.0370 ms, and separately measured copies took approximately 63–71 seconds. The previous small warmed-directory diagnostic retained a roughly 10% higher median elapsed cost with the option. The measured first request gate under these recorded new-file conditions is reached in all three candidate trials. The option remains explicit and opt-in because the device/cache conditions and other workloads vary.

## Integrated product confirmation

The independently combined read-transaction release and dense-source implementation plus initial archive test were built from clean source `25951731d3155e1336195645ebd8f8f1b4db1608`, tree `043aca1b625d5f96d59b18f66eab9f56ac4550d8`, binary SHA-256 `3fd8a7a88f960d0d65b20856fa93720a797e23532b7afaa50ee8105082330722`. A separate same-reference A→B new-file pair reran frozen seed 1582236524. All 1,000 exact checked original page witnesses matched with the same verified layouts. The first 20 P95 improved from 695.7772 to 18.6097 ms and overall P95 from 19.0210 to 16.8112 ms. Candidate over 100 ms count was zero. Source read time was 642.0045/2.7102 ms, with the same exact 428→1 seek count. The physical reference remains 3 GiB. The [combined run log](benchmarks/refund-ap80-dense-cold-integrated-runlog.txt) and the original samples below retain the independent fourth candidate burst. This combined source also preserves the separate managed read-transaction release and its checked-snapshot contract.

## Original raw evidence

| Arm | Raw JSON | SHA-256 |
| --- | --- | --- |
| 1 A | [data](benchmarks/refund-ap80-dense-cold-base1.json) | `6e5055304d60331e7fcdd93b92d07a2cb57f037e3b5c315056638233bf33cdc2` |
| 1 B | [data](benchmarks/refund-ap80-dense-cold-candidate1.json) | `8e3dc7a96c57502c402abb92d15896f0b8689c1cdd60a640682281354db8e691` |
| 2 A | [data](benchmarks/refund-ap80-dense-cold-base2.json) | `edb227ed9dce120599acb47ae63959757c3eeecfb0983212d1caa1575f8a216d` |
| 2 B | [data](benchmarks/refund-ap80-dense-cold-candidate2.json) | `a38ea880f56047ae0fcd75ac380df45e989c4eb639b6eb5a835ee33ea98a4fc3` |
| 3 A | [data](benchmarks/refund-ap80-dense-cold-base3.json) | `32cb571bf26fff6f31a33baacdd4d12e1402764154c50f64581b9d13b8a7fe80` |
| 3 B | [data](benchmarks/refund-ap80-dense-cold-candidate3.json) | `90cf25726d85a7303be18ef7f26aea191cdb0dd4a21d174c5b75adf1b9c3f028` |
| Integrated A | [data](benchmarks/refund-ap80-dense-cold-integrated-base.json) | `3c7ca408779163cfffb8339bc05473ea1de823e03461c1d13404ca9808449bab` |
| Integrated B | [data](benchmarks/refund-ap80-dense-cold-integrated-candidate.json) | `12ed83453d9ed5e1c08cca9755e7dbf01a279aa80e1cff5c60c3d37af27222eb` |

The [runner](benchmarks/refund-ap80-dense-cold-runner.txt) and original logs [1](benchmarks/refund-ap80-dense-cold-pair1-runlog.txt), [2](benchmarks/refund-ap80-dense-cold-pair2-runlog.txt) and [3](benchmarks/refund-ap80-dense-cold-pair3-runlog.txt) retain source metadata, copied-file sizes, actual disk counters, raw outcomes and per-arm cleanup. The archive test checks exact original byte hashes, historical frozen page witnesses, selection layout and traversal, and recomputed timings.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80DenseColdScaleEvidence$' ./internal/cli
```
