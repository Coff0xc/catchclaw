# AP22 紧凑引用更新实测 / Compact reference seal scale comparison

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Write phase diagnostic](refund-ap80-write-phases-scale.md) · [Continuous workload](refund-ap80-continuous-scale.md)

Two independent 45-second measured runs used the same frozen million-observation reference and actual durable transaction schedule. The compact metadata seal reduced bbolt allocated pages by 67.8% and the observed write P95 from 217.4727 to 173.2230 ms. The first-write and P95 100 ms targets remain open. Both arms returned exact original witnesses and retained full durable commit and independent final event replay checks.

## Reproducible workload and source identity

| Arm | Source commit | Source tree | Test binary SHA-256 |
| --- | --- | --- | --- |
| A | `b023ab7c311678b575caaba607b7360b057e0444` | `adff4710f4632c6332f1b4c3e68a78fac4d1e679` | `b5891bf55d545cfe1e7a8f901ccaed21b4766deb1dce5472feb6d898dfa24660` |
| B | `ee49febd8285e656b04f6413e76c10b028d1a765` | `46cfbad6537dce361878346679b4b45cda21a8f5` | `98f24c7c5f9408d36d586cd091023b34c55604fc47854356cf565c761915c537` |

The B source adds the exact compact-seal product change `1779d8bc1609396ec96444a2619f9a940159c67a` to A. Both start from separately copied 3 GiB generation-428 synthetic reference files, SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. The independent frozen wave oracle raw SHA-256 is `6b0beefe48cfd595856dcb9ad23dd5e3929426ce4ebc1f2bc68923f686ea7dba`. Each has the same 73 generations × four case witnesses and original export digest. A and B used the same B independent final verifier binary.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, 20 continuously looping readers, 45-second window, 72 actual durable writes scheduled every 500 ms, 4096 maximum requests per reader, 60-second hard limit, transaction phase timing enabled in both arms. Neither reader cap was reached. All 72 writers in each arm overlapped actual reads, every generation was sampled, and all initial, generation-specific and reopened page/report witnesses were verified.

## Actual results / 实测结果

| Metric | A | B |
| --- | ---: | ---: |
| Measured window (s) | 45.0227506 | 45.0177436 |
| Checked reads | 58,523 | 59,340 |
| Durable writes | 72 | 72 |
| Read P95 (ms) | 30.8156 | 30.1210 |
| Read P99 (ms) | 43.6894 | 42.2611 |
| Write P95 (ms) | 217.4727 | 173.2230 |
| Write P99 / max (ms) | 1914.4084 | 1906.0540 |
| Writes above 100 ms | 57 | 17 |
| Reads/s | 1299.8539 | 1318.1469 |
| Writes/s | 1.5992 | 1.5994 |
| Reads overlapping writes | 16,396 | 13,943 |
| Writers overlapping reads | 72 | 72 |
| Max sampled heap (bytes) | 150,225,808 | 142,220,616 |
| Process allocation (bytes) | 202,927,524,120 | 207,188,980,480 |
| GC cycles | 5,139 | 5,397 |

| Durable transaction metric | A | B |
| --- | ---: | ---: |
| Sum allocated pages | 38,521 | 12,388 |
| Sum allocated bytes | 157,782,016 | 50,741,248 |
| P95 allocated pages | 538 | 175 |
| Sum bbolt write calls | 4,214 | 4,142 |
| Managed finalize P95 (ms) | 216.9585 | 154.2369 |
| bbolt write/synchronization P95 (ms) | 214.1609 | 153.2309 |
| Spill P95 (ms) | 3.2388 | 1.1264 |
| Persist native observations P95 (ms) | 20.2639 | 28.7179 |
| First write (ms) | 1914.4084 | 1906.0540 |
| Sum of 72 write intervals (ms) | 10279.2541 | 8925.2648 |

The transaction-local allocated-byte difference is 107,040,768 bytes across 288 additional observations per arm. These are bbolt transaction statistics, including internal page allocation and write/synchronization elapsed time. The workload also reports higher candidate process allocation and native observation-persist P95. This single paired host measurement supports the physical write-amplification reduction and the observed P95 improvement under the recorded schedule. The remaining first-write and durable P95 targets and independently sustained capacity require further evidence.

## Original samples and independent replay

| Arm | Losslessly compressed original | Original bytes | Original SHA-256 | Gzip SHA-256 |
| --- | --- | ---: | --- | --- |
| A | [JSON.gz](benchmarks/refund-ap80-compact-seal-scale-base.json.gz) | 37,944,804 | `6732866b2f10d9e21584fff7ebc93b37f3f72838959bf87f3681be0654623c3a` | `056f8b68f7b0f0c44d9af5b3a751023b95e6e6f5d68f1e32f4e43c3f49f4089a` |
| B | [JSON.gz](benchmarks/refund-ap80-compact-seal-scale-candidate.json.gz) | 38,390,124 | `14e0a27d62ed4ff29492462fe370c6e2c4fb7812349c13c87ad7c66e69fe688f` | `269999bb53dcdd5ffa1790bc0c6153629f0c22dc1810ffa097a6ee3848332983` |

The [runner](benchmarks/refund-ap80-compact-seal-scale-runner.txt), [base log](benchmarks/refund-ap80-compact-seal-scale-base-runlog.txt) and [candidate log](benchmarks/refund-ap80-compact-seal-scale-candidate-runlog.txt) retain the measured original process results and full independent replay results. The affected root 1 and unaffected root 2 matched exact final page/report witnesses in both arms, processing 1,000,397 event observations per independent full replay at generation 500. The closed disposable database hashes were `0d9f37720eb9cd62792d2cd90402cf791f84cc04c707e3954e63678b15d83209` (A) and `5add6ac4d1a83113f14339aa6433fd45beff0fab64db403ad7300d894eaee1bc` (B). Each remained unchanged after independent read-only replay, prior to owned copy cleanup.

The archive validator checks original byte hashes, every measured generation-specific witness, the two sets of 72 committed transaction timings, their enclosing intervals, and the independently recomputed measured statistics:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80CompactSealScaleEvidence$' ./internal/cli
```

#80 remains open for stable first-request and durable write tail latency, broader independently sustained load and cross-platform capacity.
