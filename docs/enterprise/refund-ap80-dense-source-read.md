# AP22 原始来源目录密集读取 / Dense original source reads

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Original source layout maintenance](refund-ap80-source-header-layout.md) · [Prior cold-file evidence](refund-ap80-source-cold-scale.md)

The opt-in `--read-dense-sources` changes the physical lookup order of a bounded original source-directory miss. It enables the existing ascending-key cursor traversal when the visible prefix has at least 128 entries and covers at least half the evidence generation, within the existing 128–8,192 generation bound. Sparse prefixes retain targeted seeks. The generation includes gap markers and remains only a cost hint. The valid prepared marker and existing default large-prefix strategy retain precedence. Reported lookup order `requested_dense` identifies a miss selecting the additional strategy. An invalid or stale prepared marker cannot authenticate sources.

The reader continues to decode every visible original header in clock order and checks the same authorized source, scope, format, identity and clock. Missing or damaged original rows retain chronological error order. Malformed clock entries and exceeded bounds use the original chronological reader. Query cache reuse retains its exact transaction, generation and visibility interval constraints. A hit requires no new source traversal. The preference changes no persistent data, does not preload observations and requires no layout maintenance. Existing callers retain their original strategy if the option is omitted. Programmatic dynamic queries use `stream.QueryOptions.PreferDenseSourceReads`.

The CLI supports the flag on read-only dynamic single-task and ordered batch queries, including the checked page output. It rejects the flag with ingestion, checkpoint operations, layout or index maintenance, and explicit dynamic batch preparation. Use existing authorized local synthetic databases and their matching policy as with the ordinary dynamic reader.

## Small fixture / 局部验收

On the same unmodified 428-source local synthetic fixture (2,097,152 bytes), the full independent report replay and checked first pages match exactly at all five recorded cutoff comparisons. Cross-cutoff changes and same-transaction cache hits preserve the expected evidence. The original header bytes and transaction ID remain unchanged. Foreign-source, multiple-damaged-header and malformed-clock cases retain the original first error and publish no invalid source snapshot. The CLI exercises read-only single-task and ordered batch output and rejects incompatible actions.

| Visible prefix | Default seeks / next | Requested seeks / next |
| ---: | ---: | ---: |
| 4 | 4 / 0 | 4 / 0 |
| 212 | 212 / 0 | 212 / 0 |
| 216 | 216 / 0 | 116 / 215 |
| 428 | 428 / 0 | 1 / 427 |
| 4 | 4 / 0 | 4 / 0 |

These are logical original-key operations. B-tree pages may still have non-contiguous physical placement on disk.

The following small warm-page diagnostic used Windows amd64, Intel i7-11800H, `GOMAXPROCS=4` and three 32-operation runs per arm. Setup, opening, copying, OS cache and first request are outside the timed interval. Independent workload fixture preparation was also active on the host, so these are only local observations. The candidate median elapsed cost increased on the warmed fixture.

| Path | ns/op, run 1 | run 2 | run 3 | Median ns/op | Median B/op |
| --- | ---: | ---: | ---: | ---: | ---: |
| Targeted | 2,338,253 | 1,507,684 | 1,459,300 | 1,507,684 | 557,004 |
| Requested dense | 1,659,012 | 1,584,950 | 1,670,831 | 1,659,012 | 560,144 |

The logical seek reduction is verified. The 10.0% increase in warmed directory median and the remaining cold-file and durable P95 gates require separate assessment. This option makes no first-request timing or stability claim.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundDenseSourcePreference.*$' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 -v -run '^TestRiskStreamDenseSourcePreferenceCLI$' ./internal/cli
go -C go test -mod=readonly -run '^$' -bench '^BenchmarkRefundDenseSourcePreference$' -benchmem -benchtime=32x -count=3 ./internal/enterprise/stream
go -C go vet -mod=readonly ./internal/enterprise/stream ./internal/cli
```

## Independent cold comparison / 独立冷请求复测

The existing `TestMeasureRefundCheckpoint` runner accepts the explicit environment setting `CATCHCLAW_REFUND_DENSE_SOURCES=1` only with the `block-reference` mode, fixed cutoffs, checked digest and without explicit preparation or incremental reuse. In the candidate artifact `dense_sources` records this setting. Leave it unset for the same-binary control. Use separately and exclusively created new files from the same independently hashed closed synthetic reference, the same frozen seed and twenty readers × 25 tasks. Retain every raw sample and compare exact ordered page digest, original validation phase, all twenty initial and all 500 overall timing samples, and the full-file identity of the closed reference. Measure copying and opening separately. The preserved file never participates directly in timing or mutation.

The default and candidate should record distinct original traversal methods on a full 428-source baseline without a current physical layout marker. This distinguishes a request preference from the previous 4 GiB prepared-file experiment. The historical raw archive validators retain their previous scope and fields. The independent million-event run, hardware stability, durable write tail, longer mixed load and real-world validation remain separate #80 acceptance conditions.

The [actual same-reference cold comparison](refund-ap80-dense-source-scale.md) retains three standalone pairs and an independent combined-source pair. All four candidate initial-20 P95 values are below 100 ms under the recorded new-file conditions, with all 4,000 frozen original page witnesses intact. The independently controlled cold-host condition remains open.
