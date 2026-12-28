# Checked report digest transport / 完整报告摘要传输优化

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [规范事实读取](refund-canonical-read.md)

This independently tested CPU and allocation change preserves the complete
checked behavior report SHA-256. The checked page path streams the existing
field-ordered JSON encoder output directly into SHA-256, removing the
full-report output buffer. It keeps a five-byte suffix across encoder writes
to detect the existing six-byte ambiguous Unicode escape patterns and omit
the final newline. Unexpected schema, encoding errors or ambiguous escapes
still follow the original complete canonical hash path. The report layout
guard, source and scope authorization, historical cutoffs, selected facts,
report schema, evidence citations, checked/fallback path labels and ordinary
first-page output remain intact. No extra database writes or preparation are
needed. The independently buffered transport remains in the differential
benchmark as the control.

## 同进程摘要微测 / Same-process report transport benchmark

Windows amd64, Go 1.27.3, 11th Gen Intel Core i7-11800H, `GOMAXPROCS=16`.
Synthetic reports have 100 or 1,000 timeline rows and one finding per four
rows. Both arms hash the same projected report with every digest checked
against the independent `evidence.HashValue` of the actual report. AB is
buffered followed by streamed and BA reverses that sequence. Each subrun
has 200 operations; three subruns of each named order produce six observed
averages per arm and size. The [raw microbenchmark output](benchmarks/refund-ap80-cpu-digest-abba.txt)
contains every measurement. The test binary SHA-256 was
`dc981eda11edec4a00a25cd9d1f3eb6c902d69593877d235009f54b579f4db8d`.

| Rows | Buffered median ns/op | Streamed median ns/op | Buffered B/op | Streamed B/op | Buffered / streamed allocs/op |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 178459.0 | 168883.0 | 92398.0 | 40178.0 | 264 / 265 |
| 1,000 | 2099487.5 | 1886340.5 | 1300464.5 | 651790.0 | 2521 / 2519 |

Median time fell 5.4% and 10.2%; median bytes allocated fell 56.5% and
49.9% respectively. The slowest 100-row streamed measurement, 211496 ns/op,
exceeded all same-size buffered measurements. It remains in the reported
raw results. The 100-row streamed arm's median allocation count increased
by one, while allocated bytes fell. Across both arms, two sizes and six
subruns of 200 calls, all 4,800 digest comparisons matched independently
canonicalized reports.

## 完整首屏对照 / Warm complete checked-page comparison

The unchanged `BenchmarkRefundPhasePage` fixture builds local synthetic
428-run and 3,007-run stores, queries one historical task, calculates the
checked full report digest, encodes the first page, and compares its bytes
against the independently prepared reference page. Neither arm consults or
changes a million-event reference database. Separate binaries use baseline
source `c8ec475ceba83602c01e9ac93ec2446b0e8a3278` and candidate source
`70f5be83f558d9c867827de47e132350ce10f931` (tree
`7e8fb786386a41664bbf1924ccdf8896f8f34ef1`) containing only the report
transport code and its tests before later integration. The baseline and
candidate test binary SHA-256 values were respectively
`b9a1fdbc24ca120185228ddb2b09f2d21a4416c266d496dc3ee7e72b954b4aae`
and `15996bb59335537e3afbead9075e420da3a8f68bdd9db8498ece0789f930e348`.

| Rounds | Actual order | Baseline raw output | Candidate raw output |
| --- | --- | --- | --- |
| 1 | A → B | [A1](benchmarks/refund-ap80-cpu-base1-page.txt) | [B1](benchmarks/refund-ap80-cpu-candidate1-page.txt) |
| 2 | B → A | [A2](benchmarks/refund-ap80-cpu-base2-page.txt) | [B2](benchmarks/refund-ap80-cpu-candidate2-page.txt) |
| 3 | A → B | [A3](benchmarks/refund-ap80-cpu-base3-page.txt) | [B3](benchmarks/refund-ap80-cpu-candidate3-page.txt) |

Each arm and fixture measured 200 operations per round, for 2,400 timed
page comparisons, all byte-identical to their references. Median measured
results are shown below (milliseconds except allocated bytes per query).

| Fixture | A total | B total | A digest | B digest | A allocated bytes | B allocated bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 428 | 3.126980 | 2.919770 | 0.732946 | 0.764059 | 2441715 | 2251029 |
| 3,007 | 4.230106 | 3.973200 | 1.507551 | 1.247062 | 4682112 | 4304772 |

Median complete checked-page time decreased by 6.6% and 6.1%, and mean
allocated bytes per query (median across arms) fell by 7.8% and 8.1%. The
428-run digest median **increased** from 0.732946 to 0.764059 ms; the total
page path was faster but that component's measured timing did not improve.
For the 3,007-run fixture, the first candidate complete page average
(4.135896 ms) was slower than its paired baseline (4.074256 ms). Preserve
every pair, including these contrary observations. See the [calculated
median and complete raw figures](benchmarks/refund-ap80-cpu-summary.txt).

The change removes a measured report-sized buffer and reduces allocations.
These small-store results do not establish cold-file I/O improvements. The
million-event P95 threshold remains OPEN, and the previous measured long
tail reads and host device variability require their own physical-layout
experiments. No new mechanical-disk scale timing was made for this CPU slice.

## Reproduction and regression

The existing report shape guard and canonical equivalence tests, including
randomly populated nested reports, timestamp/error fallback, nil/empty
collections, non-ASCII values and escapes, continue to run. The additional
split-writer test checks every chunk width of representative values,
cross-write escape detection, empty writes, missing trailing newline and
exact SHA-256 equivalence.

```sh
go -C go test -mod=readonly -count=1 -run '^TestRefundReport' ./internal/enterprise/stream
go -C go test -mod=readonly -run '^$' -bench '^BenchmarkRefundReportDigestTransport$' -benchtime=200x -count=3 -benchmem ./internal/enterprise/stream
go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <private-evidence>/page-test.exe ./internal/cli
```

Build the last test binary independently from each recorded source. Run
from `go/internal/cli` with `GOMAXPROCS=16`,
`-test.run=^$ -test.bench=^BenchmarkRefundPhasePage/(428|3007)/AB/checked$ -test.benchtime=200x -test.count=1 -test.benchmem`.
Preserve all three paired outputs in AB, BA, AB order. Complete local stream
and CLI package tests and scoped vet passed. The next cold-file investigation
must independently preserve the ordinary, fixed-cutoff and non-reuse query
method and frozen page witnesses.
