# 退款普通查询的业务求值 CPU 优化 / Ordinary refund evaluation CPU improvement

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Canonical read](refund-canonical-read.md) · [Query phases](refund-query-phases.md) · [Packed-tail scale comparison](refund-ap80-packed-tail-scale.md)

本轮只优化已选择证据进入业务规则后的求值。两个独立小库中，候选与旧程序的完整回放首屏摘要一致。3,007 批串行基准的平均规则求值时间从 1.973 ms 降至 1.464 ms，4.947 ms 的平均整页请求降至 4.397 ms。428 批两组平均规则耗时接近。两种规模的整页分配次数均减少约 14.5%。百万事件冷文件稳定 P95 100 ms 仍是未完成的 #80 验收目标。

This iteration reduces repeated work inside the ordinary query's business evaluator. Two independent small-store witnesses match the original full-replay page digests. At 3,007 runs the average evaluation interval improved from 1.973 to 1.464 ms and the average full-page operation from 4.947 to 4.397 ms. The 428-run evaluation means are similar. Full-page allocations by count fell about 14.5% in both fixtures. The million-event fresh-file P95 target of 100 ms remains open.

## Implementation and invariants

The changes are confined to the [verification package](../../go/internal/enterprise/verification/). The ordinary `Store.QueryWithOptions` continues to call `AnalyzeBehavior` without a new option, persisted state or a database migration.

- [Fact collection](../../go/internal/enterprise/verification/behavior_facts.go) retains the first observation position and allocates additional positions only when a distinct citation is retained. Every repeat is compared with every earlier distinct citation. Conflicting facts or effective times still mark both retained observations. The original observation identity, kind, run, scope, time order, strict document decoding and typed validity checks remain mandatory.
- [Operation and effect grouping](../../go/internal/enterprise/verification/behavior_invocations.go) and [independent ledger evaluation](../../go/internal/enterprise/verification/behavior_effects.go) reference the completed local event slices by pointer instead of copying event values into each group. Input order, identity grouping, conflict handling, transaction attribution and final ordering retain the existing rules.
- Authorization resolution is cached only in the current evaluation after all selected grant observations have been bound. Task ancestry is keyed by the exact task, actor, deployment and attempt time. Different historical instants and different subjects receive independent resolution. Every invocation and effect still has its own checks and receipts. Permission review still evaluates each attempt instant with the original inventory and exposure functions. Its input list retains all directory, approved-task and effective-permission batches in their original order, including historical, incomplete or conflicting configuration.
- [Amount aggregation](../../go/internal/enterprise/verification/behavior_amounts.go) copies the cached grant proof before extending its own report citations. The complete SHA-256 report digest, source coverage, identity conflict semantics, independent business results and evidence beyond page one continue through the established encoders.

A behavior evaluation owns its decoded event slices, caches and report. The caches are discarded with that evaluation and never cross a query, grant, tenant or cutoff. The physical task directory and packed-tail layout are unchanged by this work.

## Independent result comparison

Both executables were compiled separately. A uses the frozen source baseline `add64c0b2927222b1b67969f005a1872ca11978f` and B includes the changes described here. Each ran `TestRefundCanonicalReadWitness` from the CLI package. The test creates independent native synthetic stores, selects three roots at each of two ordered effective/knowledge cutoffs in each store, independently compares the complete packed and full-replay reports, then hashes the six encoded pages for each store. There are 12 paired page witnesses across the two sizes. The checked page includes the complete report SHA-256. Both aggregates match.

| Runs | Observations | DB bytes | Complete-replay-page SHA-256 A and B |
| ---: | ---: | ---: | --- |
| 428 | 2,430 | 8,388,608 | `8c80c3bdf21d18764b309d36dc25a7df298e2032de857fbd5366829ec17aa678` |
| 3,007 | 5,009 | 16,777,216 | `8597a09a50fee7a0b6bed40d47b298f832a11ee8c0369ba4e3d241e6699e6621` |

Original [witness and benchmark output](benchmarks/refund-ap80-ordinary-cpu-next-abba.txt) retains both processes and the four measurement runs.

## Small-store timing and allocation evidence

Windows amd64, Intel i7-11800H, Go 1.27.3, `GOMAXPROCS=2`. Four separate processes executed A, B, B, A in that order using the same existing `BenchmarkRefundPhasePage` checked-digest sub-benchmark. Each process makes 100 serial calls in each of the 428- and 3,007-run temporary stores. Each of the 20 roots selects 100 behavior observations including 32 posted refunds. Query, complete checked digest, first-page encoding and byte comparison to that run's prebuilt reference page are timed together. Setup, task-index construction, reference-page generation and opening are excluded. Each operation checked the ordinary block read and checked digest paths. There are 800 timed operations across the four runs and both stores.

| Runs | Arm | ns/op | Evaluation ns/op | Bytes/op | Allocations/op |
| ---: | --- | ---: | ---: | ---: | ---: |
| 428 | A1 | 3,261,136 | 1,111,251 | 2,242,028 | 5,730 |
| 428 | B1 | 2,992,061 | 1,053,425 | 2,087,870 | 4,896 |
| 428 | B2 | 3,239,022 | 1,117,994 | 2,088,068 | 4,899 |
| 428 | A2 | 3,237,869 | 1,077,310 | 2,241,742 | 5,729 |
| 3,007 | A1 | 4,978,560 | 2,033,985 | 4,296,100 | 5,722 |
| 3,007 | B1 | 4,436,897 | 1,507,420 | 4,142,332 | 4,888 |
| 3,007 | B2 | 4,357,291 | 1,419,720 | 4,141,811 | 4,886 |
| 3,007 | A2 | 4,916,239 | 1,911,365 | 4,295,708 | 5,720 |

| Runs | Mean full operation A → B (ms) | Mean evaluation A → B (ms) | Mean allocated bytes A → B | Mean allocations A → B |
| ---: | ---: | ---: | ---: | ---: |
| 428 | 3.2495 → 3.1155 | 1.0943 → 1.0857 | 2,241,885 → 2,087,969 | 5,729.5 → 4,897.5 |
| 3,007 | 4.9474 → 4.3971 | 1.9727 → 1.4636 | 4,295,904 → 4,142,071.5 | 5,721 → 4,887 |

The evaluation means improved 0.8% and 25.8% respectively. Mean full operations improved 4.1% and 11.1%. The allocation-count improvements were 14.5% and 14.6%. Independent store construction and benchmark order are retained. The host was shared, so the near-equal 428-run evaluation intervals have limited timing resolution. This serial benchmark reports means. Latency quantiles require the separate concurrent workload.

## Profile and validation

A separate 160-operation profile of the 428-run checked sub-benchmark measured A/B full operations at 3.210/2.804 ms and evaluation at 1.169/0.924 ms. Allocation counts were 5,715/4,880 per operation. The [profile summaries](benchmarks/refund-ap80-ordinary-cpu-next-profile.txt) include the original benchmark rows, evaluator CPU focus and allocated-object samples. The short profiles include fixture setup. Their sampled percentages identify hotspots. The baseline identified allocations in orchestration, ancestry, approval lookup and fact collection. The candidate retains document decoding and effective-permission assessment as work that still appears in the profile.

The [targeted regression](../../go/internal/enterprise/verification/behavior_reuse_test.go) checks the later task revision, an identity mismatch at the same attempt time, independently normalized repeated and conflicting grant citations, missing numeric totals on conflicting approval, and a byte-identical complete report after reversing the repeated evidence. Existing verification, stream and refund review tests all passed, including historical visibility, prior and delayed revocation, refund amount handling and independent replay comparisons. The raw validation output is retained with the benchmark rows.

## Reproduce

Build a CLI test executable from each exact source tree. The [query benchmark](../../go/internal/cli/risk_stream_phase_benchmark_test.go) creates its own temporary 8/16 MiB synthetic databases. Use distinct local binary paths and execute these binaries from a CLI package directory in a trusted checkout. The relative fixture paths resolve from that directory.

```powershell
# From each respective source checkout, select a separate output file.
go -C go test -mod=readonly -c -o $binary ./internal/cli

# From go/internal/cli, with $baseline and $candidate set to the two test executables.
$env:GOMAXPROCS = '2'
& $baseline '-test.run=^TestRefundCanonicalReadWitness$' '-test.v' '-test.count=1'
& $candidate '-test.run=^TestRefundCanonicalReadWitness$' '-test.v' '-test.count=1'
foreach ($binary in @($baseline, $candidate, $candidate, $baseline)) {
    & $binary '-test.run=^$' '-test.bench=^BenchmarkRefundPhasePage$/^(428|3007)$/^AB$/^checked$' `
      '-test.benchmem' '-test.benchtime=100x' '-test.count=1' '-test.timeout=180s'
}
```

For a local profile of either executable in the same 428-run fixture:

```powershell
& $binary '-test.run=^$' '-test.bench=^BenchmarkRefundPhasePage/428/AB/checked$' `
  '-test.benchmem' '-test.benchtime=160x' '-test.count=1' `
  "-test.cpuprofile=$cpuProfile" "-test.memprofile=$memoryProfile"
go tool pprof -top -cum -focus='verification' $binary $cpuProfile
go tool pprof -top -alloc_objects $binary $memoryProfile
```

The old and new executables, unedited logs and binary profiles remain in the local ignored evidence directory. No million-observation reference or timed file copy was used in this experiment. The separate frozen-task fresh-file benchmark remains required before any claim about #80's stable P95.
