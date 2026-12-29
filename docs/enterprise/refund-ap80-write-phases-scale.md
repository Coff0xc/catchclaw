# AP22 真实持久写入分阶段实测 / Durable write phase scale diagnostic

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Optional append timing](refund-ap80-append-phases.md) · [Continuous scale baseline](refund-ap80-continuous-scale.md)

The independent instrumented 45-second million-observation continuous run completed 62,227 exact checked reads and all 72 durable writes, with all 73 generations sampled and each writer overlapping a reader. Read P95 29.5254 ms; write P95 240.9211 ms and write P99/maximum 3090.6329 ms. All original-generation oracle and independent final full-replay checks passed. The separate previous A/B and unsuccessful capped experiment retain their distinct measured identities.

## Workload and identity / 实测范围

Exact integrated source `b023ab7c311678b575caaba607b7360b057e0444`, source tree `adff4710f4632c6332f1b4c3e68a78fac4d1e679`, test binary SHA-256 `b5891bf55d545cfe1e7a8f901ccaed21b4766deb1dce5472feb6d898dfa24660`. It contains the optional production timing change `bffa7b906a41bb721ab479d6278314b7d5e8b6a4` and the independent test adapter. The workload uses the same closed 3 GiB prepared synthetic generation-428 reference SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629` and independently archived wave oracle raw SHA-256 `6b0beefe48cfd595856dcb9ad23dd5e3929426ce4ebc1f2bc68923f686ea7dba`. The oracle's 73 × 4 reference cases and native export digest match earlier measurements.

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, 20 continuously looping bounded readers, 45 seconds, 72 real durable writes scheduled every 500 ms, 4096 maximum requests per reader and a 60-second hard window. The sole diagnostic change is `CATCHCLAW_REFUND_MIXED_WRITE_PHASES=1`. Each of the 72 actual commits records its non-overlapping append phase durations and transaction-local bbolt commit statistics. Complete original checked page/report witnesses, exact write generation, rollback, reopen and final independent verification remain enabled.

## Measured append phases / 写入阶段实测

| Appended phase | P95 ms | Maximum ms | Sum of 72 intervals ms |
| --- | ---: | ---: | ---: |
| Authorization and normalize | 1.1153 | 2.0290 | 29.5846 |
| Transaction entry | 0.5771 | 1.5039 | 10.0278 |
| Metadata / prior journal | 0.5055 | 0.7390 | 3.4415 |
| Persist native observations | 1.9829 | 18.9589 | 71.0293 |
| Publish journal | 0.5951 | 0.7119 | 4.2330 |
| Carry checked compact references | 0.5222 | 1.0017 | 3.5565 |
| Finalize managed transaction | 239.6583 | 3085.4794 | 12365.1335 |
| bbolt spill (inside finalize) | 3.0002 | 5.0001 | 108.7622 |
| bbolt write/sync (inside finalize) | 236.7111 | 3079.5844 | 12215.2292 |

All actual write intervals total 12,489.3616 ms. The measured managed transaction finalize phase accounts for approximately 99% of that summed elapsed time; transaction-local bbolt write/synchronization is 12,215.2292 ms within finalize. These elapsed counters include scheduling and internal work and do not isolate physical-device time. The first new generation 429 took 3090.6329 ms, including finalize 3085.4794 ms and bbolt write 3079.5844 ms. Its scheduled-start delay was 0.2028 ms.

Every transaction adds four synthetic observations. The measured single-transaction physical allocation statistics are materially larger than those logical rows:

| bbolt transaction statistic | Min | P50 | P95 | Max | Sum (72) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Allocated pages | 532 | 536 | 538 | 540 | 38,579 |
| Allocated bytes | 2,179,072 | 2,195,456 | 2,203,648 | 2,211,840 | 158,019,584 |
| Write calls | 55 | 58 | 61 | 62 | 4,214 |

These are bbolt transaction statistics, not directly measured device bytes. The high allocation and dominating write/synchronization elapsed phase motivate investigation of write amplification in current compact-reference maintenance while retaining every durable commit. No storage-change speedup follows from this diagnostic alone. Exact source, state and all original observed values are retained.

The full continuous measurement was 45.0265593 seconds, 1,382.0066 reads/s and 1.5991 writes/s. 22,026 reads overlapped a write, all 72 writers overlapped a read; 19,585 old-generation, 2,596 new-generation and two other overlap pairs, with 129 equal-clock boundary pairs. Read P99 40.4490 ms, 16 reads and 58 writes above 100 ms. Aggregate process allocation was 210,634,132,952 bytes and 4,989 GC cycles, sampled maximum heap 170,872,824 bytes. The bounded reader cap did not truncate the window.

## Raw evidence and exact durable witnesses

The raw 40,109,169-byte JSON is losslessly archived in [JSON.gz](benchmarks/refund-ap80-write-phases-scale.json.gz), uncompressed SHA-256 `d525831c95633ac375e94dc1ee94b9fac749aadbe5a223897d0927c4b43684b3`, gzip SHA-256 `84a29ae38e389adbd3ca794615addc8646e3a9d45bf3d13eb0397439291a7811`. The [run log](benchmarks/refund-ap80-write-phases-scale-runlog.txt) and [runner](benchmarks/refund-ap80-write-phases-scale-runner.txt) preserve source/oracle identities, actual checked intervals and independent verification. The full event replay on affected root 1 and unaffected root 2 matches the frozen final reference, with 1,000,397 observations at generation 500. The closed disposable copy's SHA-256 `20201e24cec3b74768e6dd964d6b844b483ba84ee28af42d109b5b5b38fcdf89` remained unchanged after the independent read-only replay, before owned copy cleanup.

The archive validator independently checks original byte SHA, each measured generation-specific page witness, all 72 successful durable timing records and their enclosing intervals, and the reported phase P95 values:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80WritePhasesScaleEvidence$' ./internal/cli
```

#80 retains its durable write tail, initial cold burst, broader and independently sustained capacity conditions. The optional diagnostic itself changes no transaction durability requirement.
