# AP22 延长持续读写实测 / Extended durable mixed ledger capacity

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [120-second workload profile](refund-ap80-continuous-scale.md#bounded-extended-workload) · [Read-transaction lifetime](refund-ap80-read-transaction-release.md) · [Dense cold-source comparison](refund-ap80-dense-source-scale.md)

Four distinct completed 120-second closed-loop windows used 20 continuously looping readers, 216 distinctly scheduled durable commits and the same frozen 217-generation × four-case oracle. The independent total is 398,974 checked reads and 864 committed writes. Both candidate read P95 values are below 100 ms across each of their three separately reported 40-second intervals. The two candidate durable write P95 values are 268.2403 and 203.6201 ms. The 100 ms write target and initial durable-write tail remain open. Each arm independently verified the complete final 1,000,973-observation replay and the original affected/unaffected page and report witnesses.

## Source and original workload

| Arm | Source commit | Source tree | Test binary SHA-256 |
| --- | --- | --- | --- |
| A1, A2 | `78459039e1ba0596c6219ad1e8353c1decd448bc` | `8ad9aa676a545b9e441c84374c6cbfe882941216` | `51c67a01fec2b35302dfb2d28447c8055c39270a4756b5a59784dab6513af3d2` |
| B1 | `af4ff86f418bc7054f36c82ae3aeb7480483777d` | `9d739e3888a2f07b71ec23f3e6698e3bd51d6d8b` | `55b4b1d239402d4fbcc9ad6e9de422de1d59042d87a0c4251ce467c9cc4c86df` |
| B2 | `25951731d3155e1336195645ebd8f8f1b4db1608` | `043aca1b625d5f96d59b18f66eab9f56ac4550d8` | `3fd8a7a88f960d0d65b20856fa93720a797e23532b7afaa50ee8105082330722` |

B1 isolates the read-transaction lifetime change from A. B2 independently verifies the later combined source while the dense source-read option remains disabled for the continuous workload. The implementation uses the same frozen 3,221,225,472-byte generation-428 synthetic reference for each fresh disposable file. Before and after all paired measurements its full-file SHA-256 was independently confirmed as `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. The A binary independently verifies the reopened database in all four arms. The original small fixture and historical 45-second archive remain independently valid.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, 120-second reader window, a 500 ms commit schedule, 150-second hard limit and a 16,384-request cap per reader. Transaction-local append statistics enabled in all arms. The first pair measures A1→B1 and the later pair B2→A2, separated by cold-source measurements and normal host activity. No intentional local builds or other benchmark work occurred in the timed windows. The paired raw logs retain actual disk queue and elapsed counters. The independently checked scale oracle contains 217 generations, four cases, all 216 commits, 864 wave readers and a complete final replay, with raw SHA-256 `5ae940aad54e091c5709dbbc36ca0e2a509487e6fd9ea4894129381884904d42`. Its first 73 generations exactly match the previously frozen wave oracle; ordered exports SHA-256 `a89d0be2d99a48a91791621dec4daacf8fd0ebda64fc2374384521a2a04218be`, ordered reference pages SHA-256 `9f22abaac34abc31e1891113702bdfb7a10b88e5c7b765993e57806538ce19c7`.

## Measured results / 实测结果

| Metric | A1 | B1 | B2 | A2 |
| --- | ---: | ---: | ---: | ---: |
| Window (s) | 120.0783 | 120.0782 | 120.0621 | 120.1052 |
| Checked reads | 81,590 | 96,425 | 136,050 | 84,909 |
| Durable commits | 216 | 216 | 216 | 216 |
| Read P95 (ms) | 84.8720 | 68.9387 | 37.6628 | 73.8379 |
| Read P99 (ms) | 171.1249 | 122.3024 | 90.2220 | 151.5000 |
| Write P95 (ms) | 619.1983 | 268.2403 | 203.6201 | 271.2311 |
| Write P99 (ms) | 892.7040 | 364.3518 | 248.4048 | 342.8775 |
| Writes above 100 ms | 187 | 156 | 80 | 196 |
| Reads above 100 ms | 3,120 | 2,308 | 793 | 2,491 |
| First write (ms) | 1057.3712 | 2878.0597 | 2661.2092 | 1566.7059 |
| Maximum write (ms) | 1348.8805 | 2878.0597 | 2661.2092 | 1566.7059 |
| Reads/s | 679.4733 | 803.0186 | 1133.1640 | 706.9550 |
| Reads overlapping writers | 29,347 | 27,546 | 34,614 | 27,318 |
| Writers overlapping readers | 216 | 216 | 216 | 216 |
| Generations sampled | 217 | 217 | 217 | 217 |
| Readers reaching cap | 0 | 0 | 0 | 0 |
| Process allocated bytes | 349,701,985,768 | 442,877,242,840 | 602,206,855,792 | 373,463,331,224 |
| GC cycles | 5,675 | 6,769 | 8,457 | 5,748 |
| Sampled max heap bytes | 334,315,736 | 339,755,568 | 357,976,056 | 329,344,632 |

Durable write P95 decreases 56.7% and 24.9% in the two observed pairs. The candidate first and maximum writes are longer in both pairs. Overall process allocation and GC count increase as more queries complete. Host disk counters differ, especially during the first pair. The read-transaction change has a separate deterministic witness/hold-time diagnostic; the scale timing does not isolate a causal share of the improvements.

| Durable phase and allocation | A1 | B1 | B2 | A2 |
| --- | ---: | ---: | ---: | ---: |
| bbolt allocated pages | 37,437 | 37,437 | 37,437 | 37,437 |
| bbolt allocated bytes | 153,341,952 | 153,341,952 | 153,341,952 | 153,341,952 |
| bbolt write calls | 12,389 | 12,389 | 12,389 | 12,389 |
| Native observation persist P95 (ms) | 166.5986 | 61.7593 | 32.3541 | 115.4260 |
| Managed finalize P95 (ms) | 513.6424 | 224.6445 | 186.7603 | 192.1364 |
| bbolt write/synchronization P95 (ms) | 509.8346 | 223.1324 | 186.2397 | 186.1087 |

Actual managed write/synchronization elapsed time remains above the target and is similar in B2/A2. The paired implementation shortens reader snapshot retention; transaction-local allocated bytes and write calls are identical. These timings do not isolate device-only synchronization. The full durable commit, authorization, rollback, idempotency and independent replay conditions remain enforced.

### 40-second segments

Each operation is assigned by actual start time, with no sub-window warmup or sample removal. Final writes are scheduled before the end of the reader window. Values below are P95 in milliseconds.

| Arm | Read 0–40 s | Read 40–80 s | Read 80–120 s | Write 0–40 s | Write 40–80 s | Write 80–120 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 54.1344 | 100.3151 | 122.5869 | 252.7523 | 727.6311 | 383.8125 |
| B1 | 49.9269 | 82.8273 | 84.3904 | 298.0494 | 272.0645 | 224.6652 |
| B2 | 30.0154 | 53.3038 | 70.1113 | 226.9718 | 186.5841 | 203.0918 |
| A2 | 52.2584 | 81.8112 | 121.7780 | 306.0168 | 234.0119 | 295.1190 |

Both candidate read windows and all six candidate sub-windows satisfy 100 ms P95 on this host. Every candidate durable write segment remains above 100 ms. Broader continuous arrival patterns, independent hosts, first durable writes and longer sustained service capacity retain their individual acceptance gates.

## Raw archives and exact independent verification

| Record | Uncompressed bytes | Original SHA-256 | Lossless gzip SHA-256 |
| --- | ---: | --- | --- |
| [Oracle](benchmarks/refund-ap80-extended-oracle.json.gz) | 774,904 | `5ae940aad54e091c5709dbbc36ca0e2a509487e6fd9ea4894129381884904d42` | `f8f93a16e6f45336805b9e87906114cf0e039258c98092897acfd0b2c0e218ff` |
| [A1](benchmarks/refund-ap80-extended-baseline1.json.gz) | 53,682,963 | `9595acdd947b6668718c400f9ee17524c016bd6c5acd1ae6c646618c44532816` | `2abe8868a19ac0f0abb4c0dd5e57442c265e7928b2123e0a914385ce87501987` |
| [B1](benchmarks/refund-ap80-extended-candidate1.json.gz) | 66,072,447 | `9701a5c89336b7217c7beac534265c4453c7fcf821327ffbd6f8800938ea1737` | `fed8b76d01409510295af9aabbb5097e52fe6cf572620be91d72cde9657959bd` |
| [B2](benchmarks/refund-ap80-extended-candidate2.json.gz) | 91,818,088 | `80203530ea7b5eb4c5f479df08d737ac4d733ee5b1622cdc09ab3be4ef362baf` | `d11849686d999ab8cdd9f7fda36853b117205f6b6b4b50e00b40dde5b5f5311d` |
| [A2](benchmarks/refund-ap80-extended-baseline2.json.gz) | 55,803,841 | `b353f379b5b6a408ce548c942f81c9b5127724b98827ad16129d9b857f7e138b` | `d51c8df58f2f3416362186b9ec21012625987c2d7bbf67e14fb88c57da6fcd13` |

The [oracle runner](benchmarks/refund-ap80-extended-oracle-runner.txt), [oracle log](benchmarks/refund-ap80-extended-oracle-runlog.txt), [paired runner](benchmarks/refund-ap80-extended-runner.txt) and original logs [A1](benchmarks/refund-ap80-extended-baseline1-runlog.txt), [B1](benchmarks/refund-ap80-extended-candidate1-runlog.txt), [B2](benchmarks/refund-ap80-extended-candidate2-runlog.txt), [A2](benchmarks/refund-ap80-extended-baseline2-runlog.txt) preserve independent final verification. Each closed copy was fully read-only replayed for affected root 1 (316 selected observations) and unaffected root 2 (100) at generation 644, with 1,000,973 original observations. Both page SHA-256 `287bb2bd62b8d7404026210ef1a75901062140e4f10e35131d7c7a71ff0cde53` and `000e09bc92e00d5e59cd9c4b85a0423132c56003cfd998cfb39ae005efcdb5c7` and original full report digests agree. All disposable file hashes before and after independent read-only verification are identical, and each copy was cleaned only after that verification. The frozen source full-file SHA-256 was independently confirmed unchanged after all experiments.

The archive test independently checks the raw byte hashes, previous 73-generation prefix, each generation-specific checked page, actual commit intervals, exact original-bbolt transaction statistics, all recorded P95 and P99 values, 40-second segments and all complete workload conditions:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80ExtendedScaleEvidence$' ./internal/cli
```

#80 remains OPEN. The recorded local 120-second read condition succeeds in both candidate arms and all six candidate segments. Stable initial durable-write and durable-write 100 ms, independently sustained broader capacity and physical cold-host repeatability require further engineering and external evidence.
