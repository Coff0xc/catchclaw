# 普通退款任务的关系缓冲复用 / Ordinary refund task relationship scratch

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Ordinary evaluation CPU comparison](refund-ap80-ordinary-cpu-next.md) · [Checked report encoding](refund-report-digest-stream.md)

本轮独立候选只减少普通任务块逐行读取时关系抽取的分配。微基准每行平均从 1,773 ns 降至 1,406.5 ns，8 次分配降为 0。真实小库查询两种规模的分配次数均降低约 13.5%，平均耗时结果有波动。两个独立程序的完整回放首屏摘要一致。此次试验未测百万事件新文件的 P95。

This independent candidate reduces relationship-extraction allocations in the ordinary task-block reader. Average single-row microbenchmark time decreased from 1,773 to 1,406.5 ns and the allocation count from eight to zero. Allocations per complete small-store query fell about 13.5% at both sizes. Serial timings varied, and independent full-replay page witnesses match. A new million-event fresh-file latency claim requires its own measurement.

## Implementation

- [Relation identity](../../go/internal/enterprise/stream/index.go) hashes the exact kind byte followed by the original identity bytes in a fixed local 256-byte buffer for lengths up to 255 bytes. Longer identities use the existing concatenation. The SHA-256 output, domain prefix and relation ordering retain the original definition.
- [Packed row selection](../../go/internal/enterprise/stream/task_read.go) reuses an eight-field decode structure and a nine-key buffer within one SelectBlock invocation. The complete Observation is still decoded and the relationship fields are still extracted by the existing JSON unmarshaler. The field buffer is reset for each row, including after a malformed, missing or null field. The original unnamed struct is preserved through a type alias. The first regression test detected an accidental change in JSON error text from a named struct, which the alias corrected before measurement.
- The graph copies relationship keys by value and the delta overlap check reads them synchronously. Other callers of `links` and `relationships` retain separate result slices. Every row still undergoes the established run-reference, graph, cutoff and changed-tail checks. The ordinary reader publishes its selected rows only after the full checked component succeeds. The existing encoded blocks, offsets and source journals remain the physical inputs.

These buffers belong to a single query. There is no shared cache, change to report encoding or database migration.

## Correctness and independent witnesses

The [independent old-key oracle](../../go/internal/enterprise/stream/relation_scratch_test.go) compares exact prefix-and-identity SHA-256 bytes for empty, Unicode, invalid raw bytes, ordinary and boundary-length identities. It also compares the previous fresh-field JSON parser against both current entry points for sparse rows, nulls, repeated keys, unsupported formats, malformed JSON and type errors. The graph test observes unrelated rows remaining separate when the same scratch is overwritten, then joining only through a real third row. The full stream, verification and refund review test packages passed, including existing packed-base and compact-directory bounds, original-row overlap, delayed visibility, tail and damaged-block fallback tests.

The two CLI test executables were compiled independently. A is source `69c117f1fda08ddf3291143680b7250002bcfa31`. B is the change described here. Both ran the existing `TestRefundCanonicalReadWitness` on independent temporary stores. Each selected three roots under two ordered cutoffs in each store, using full comparison with all visible observations. The six encoded pages per store include their complete report SHA-256. All 12 paired witnesses match.

| Runs | Observations | DB bytes | Complete-replay-page SHA-256 A and B |
| ---: | ---: | ---: | --- |
| 428 | 2,430 | 8,388,608 | `8c80c3bdf21d18764b309d36dc25a7df298e2032de857fbd5366829ec17aa678` |
| 3,007 | 5,009 | 16,777,216 | `8597a09a50fee7a0b6bed40d47b298f832a11ee8c0369ba4e3d241e6699e6621` |

Original [test, microbenchmark, witness and ABBA output](benchmarks/refund-ap80-row-scratch-next.txt) includes the initial failed error-text check and the corrected tests.

## Single-row CPU and allocations

Windows amd64, Intel i7-11800H, Go 1.27.3, `GOMAXPROCS=2`. The new microbenchmark calls the original fresh parser and the candidate scratch parser on the same synthetic invocation row with six relation keys. Each operation independently compares the complete ordered key list and task count. The candidate scratch buffers are initialized once outside the timed loop. Two repetitions of each sub-benchmark with the order reversed produce 20,000 operations per sample.

| Order | Fresh ns/op | Scratch ns/op | Fresh bytes/op | Scratch bytes/op | Fresh allocations/op | Scratch allocations/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AB #1 | 1,736 | 1,545 | 584 | 0 | 8 | 0 |
| AB #2 | 1,679 | 1,330 | 584 | 0 | 8 | 0 |
| BA #1 | 1,982 | 1,374 | 584 | 0 | 8 | 0 |
| BA #2 | 1,695 | 1,377 | 584 | 0 | 8 | 0 |
| Mean | 1,773 | 1,406.5 | 584 | 0 | 8 | 0 |

The isolated, repeated-row mean improves 20.7%. The zero-allocation observation applies to this microbenchmark after scratch initialization. Complete queries decode varying rows and still allocate their source evidence, evaluator and report structures.

## Ordinary query small-store measurements

Four independent CLI processes ran A, B, B, A. The existing checked-digest sub-benchmark makes 100 timed serial ordinary-block queries per process at each small-store size. This includes all business rules, complete report hash, first-page encoding and byte comparison to each process's ordinary reference pages. The native synthetic fixture has 20 roots, each selecting 100 behavior observations and 32 posted refunds. Store construction, index construction, opening and reference generation are outside the timer. Each query verified its path and checked digest mode. All 800 measured operations passed.

| Runs | Arm | Total ns/op | Relationships ns/op | Bytes/op | Allocations/op |
| ---: | --- | ---: | ---: | ---: | ---: |
| 428 | A1 | 3,409,604 | 1,094,037 | 2,088,120 | 4,899 |
| 428 | B1 | 2,988,845 | 923,511 | 2,001,075 | 4,237 |
| 428 | B2 | 3,338,347 | 1,039,898 | 2,020,271 | 4,240 |
| 428 | A2 | 3,244,376 | 1,083,917 | 2,088,049 | 4,899 |
| 3,007 | A1 | 5,144,718 | 945,918 | 4,142,373 | 4,887 |
| 3,007 | B1 | 5,854,254 | 1,059,564 | 4,082,780 | 4,231 |
| 3,007 | B2 | 4,737,061 | 924,609 | 4,083,312 | 4,230 |
| 3,007 | A2 | 5,080,458 | 991,385 | 4,142,501 | 4,891 |

| Runs | Mean total A → B (ms) | Mean relationships A → B (ms) | Mean bytes A → B | Mean allocations A → B |
| ---: | ---: | ---: | ---: | ---: |
| 428 | 3.3270 → 3.1636 | 1.0890 → 0.9817 | 2,088,084.5 → 2,010,673 | 4,899 → 4,238.5 |
| 3,007 | 5.1126 → 5.2957 | 0.9687 → 0.9921 | 4,142,437 → 4,083,046 | 4,889 → 4,230.5 |

The allocation count fell 13.48% and 13.47%. Allocated bytes fell 3.71% and 1.43%. The 428-run mean operation improved 4.9%. The 3,007-run mean operation increased 3.6%, with a 2.4% increase in its relationships interval. The 3,007-run candidate also varied substantially between repetitions. These serial warm-store timings share the experimental host with other development activity. The reduced allocation direction is consistent across all four processes. A latency improvement across both sizes remains unestablished.

## Reproduce

From each exact baseline and candidate source checkout compile its own CLI test executable. Choose distinct local paths and run the binaries from a CLI package directory in a trusted checkout so the relative native fixture paths resolve.

```powershell
go -C go test -mod=readonly -c -o $binary ./internal/cli

$env:GOMAXPROCS = '2'
& $baseline '-test.run=^TestRefundCanonicalReadWitness$' '-test.v' '-test.count=1'
& $candidate '-test.run=^TestRefundCanonicalReadWitness$' '-test.v' '-test.count=1'
foreach ($binary in @($baseline, $candidate, $candidate, $baseline)) {
    & $binary '-test.run=^$' '-test.bench=^BenchmarkRefundPhasePage$/^(428|3007)$/^AB$/^checked$' `
      '-test.benchmem' '-test.benchtime=100x' '-test.count=1' '-test.timeout=180s'
}
```

From the candidate root, reproduce focused correctness, complete related packages and the microbenchmark.

```powershell
$env:GOMAXPROCS = '2'
go -C go test -mod=readonly -count=1 -v -run '^TestRefundRelation' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 ./internal/enterprise/stream ./internal/enterprise/verification ./internal/enterprise/refundreview
go -C go test -mod=readonly -run '^$' -bench '^BenchmarkRefundRelationshipScratch$' -benchmem -benchtime=20000x -count=2 ./internal/enterprise/stream
```

The measurements documented above used the independent small fixtures. The subsequent [million-observation same-reference verification](refund-ap80-row-scale.md) separately records all three fresh-file pairs, complete witnesses and the measured P95 threshold.
