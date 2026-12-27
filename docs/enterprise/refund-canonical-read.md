# 退款事实规范化读取 / Canonical fact reads

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [后续请求残差](refund-query-residual.md)

当前优化减少规则计算中的重复 JSON 规范化工作。已有合成事件不需要迁移。
**428 批及 3,007 批已预热小库的首屏串行中位耗时分别降低 20.4% 和 13.6%。**
百万事件、20 并发、新副本机械盘 P95 小于 100 ms 的 #80 门槛仍未复验。

The candidate recognizes a bounded subset of JSON already in exactly the
canonical encoding used for evidence. Strictly ordered unescaped ASCII
object keys establish uniqueness, nested values use complete compact JSON
grammar, and integers must have their canonical spelling. The existing
strict decoder still enforces the target schema. Every uncertain layout,
escape, non-ASCII value, non-integer number, excessive depth, and large
document follows the original canonicalization path. This change neither
relies on a trusted caller's claim that input is normalized nor changes
the canonical evidence format.

## 小库同机测量 / Local same-machine measurements

Windows amd64 / 11th Gen Intel Core i7-11800H / Go 1.27.3 /
`GOMAXPROCS=16` (benchmark suffix). All data was constructed in temporary
stores by the existing `BenchmarkRefundPhasePage` fixture. The 428-run
store was 8,388,608 bytes with 2,430 observations; the 3,007-run store was
16,777,216 bytes with 5,009 observations. No existing large database was
opened or copied.

The benchmark measures query, checked full-report digest, first-page
construction, JSON encoding and byte comparison with the corresponding
reference page. Each entry is an average over 40 operations. The six entries
per arm use the existing AB/BA fixture order and three repetitions.

| Runs | Reference median ms/op | Candidate median ms/op | Reference / candidate allocs/op | Reference / candidate bytes/op |
| ---: | ---: | ---: | ---: | ---: |
| 428 | 7.533 | 5.993 | 15,180.5 / 5,809 | 2,987,636 / 2,441,493.5 |
| 3,007 | 9.672 | 8.358 | 15,188 / 5,802 | 5,230,628 / 4,683,154.5 |

First pair, reference followed by candidate. All raw run averages are listed
in ns/op, ordered AB1–3, BA1–3.

| Runs | Reference ns/op | Candidate ns/op |
| ---: | --- | --- |
| 428 | 7608790, 7890285, 7688508, 7262150, 7367552, 7457305 | 6604428, 6199770, 6512858, 5785582, 5161800, 5532230 |
| 3,007 | 10672718, 10302560, 9769162, 9029628, 8918682, 9575760 | 8715120, 8754372, 9294728, 7739002, 7823335, 8001245 |

A second pair reversed the build order (candidate followed by reference)
and reported the relationship and evaluation sub-times. The shared host
slowed substantially during the 3,007-run reference measurements. Its
unchanged digest median alone increased from the candidate's 2.446 ms to
7.309 ms, and the relationship phase from 1.517 ms to 4.744 ms. Thus the
second pair is preserved as observed and is **not** used to calculate a
larger claimed end-to-end speedup.

| Runs | Candidate ns/op | Reference ns/op |
| ---: | --- | --- |
| 428 | 5408288, 5476685, 6431132, 5803598, 5393762, 5161058 | 8086625, 8556038, 8480822, 7897535, 7856875, 7673992 |
| 3,007 | 7403285, 7148105, 7902300, 8204765, 8284275, 8040645 | 57861800, 29734815, 35137615, 20198580, 18889632, 34351118 |

| Runs | Candidate evaluation ns/op | Reference evaluation ns/op |
| ---: | --- | --- |
| 428 | 2249750, 1751960, 2293565, 1908428, 1946500, 1929315 | 3363025, 3829402, 3639360, 3483328, 3454932, 3353205 |
| 3,007 | 2515272, 2682442, 2802058, 2970372, 2917845, 2949962 | 15079500, 11786515, 11223300, 8989672, 8917322, 14787108 |

The independent microbenchmark reads the same canonical typed ledger
observation with the original and candidate decoders inside one test
binary. Both arms compare the entire decoded fact. Six averages of 10,000
operations each are obtained in AB/BA order.

| Decoder | Median ns/op | Allocations/op | Median bytes/op |
| --- | ---: | ---: | ---: |
| Reference | 19126 | 93 | 6033.5 |
| Checked canonical read | 6322.5 | 14 | 1620 |

Raw reference averages: 15930, 17840, 17630, 20412, 20801, 20654 ns/op.
Raw candidate averages: 6113, 6431, 6939, 5959, 6214, 6508 ns/op.
This isolates the targeted decoder reduction of 66.9% median time, with
the same observation and schema checks.

## 证据对照 / Evidence parity

The first-page benchmarks made 1,920 timed requests across the two pairs
and both builds. Each matched the corresponding independently generated
reference page byte for byte. To compare the two decoder builds explicitly,
`TestRefundCanonicalReadWitness` independently ran complete replay for
three tasks at two known-time cutoffs per fixture and hashed the six encoded
pages in stable order. The reference and candidate produced the same
witnesses:

| Fixture | Complete replay page SHA-256 (both builds) |
| ---: | --- |
| 428 | `8c80c3bdf21d18764b309d36dc25a7df298e2032de857fbd5366829ec17aa678` |
| 3,007 | `8597a09a50fee7a0b6bed40d47b298f832a11ee8c0369ba4e3d241e6699e6621` |

The fast-path grammar and strict decoder are differentially tested against
the original canonicalizer, including duplicate keys, nested objects,
number normalization, unknown fields, escaped characters and invalid
UTF-8. A five-second local fuzz run evaluated 51,368 inputs with two
workers without finding an acceptance, canonical-byte or decoded-value
discrepancy. Existing source visibility, event-index fallback, concurrent
revocation, late authorization and full replay tests were run against the
candidate.

## 复现 / Reproduce

From the `go` directory, the following commands exercise only small
generated stores and fact values. For a reference build use base
`872f549` with the same benchmark instrumentation, leaving the original
`DecodeDocument` implementation active.

```sh
go test ./internal/cli -run '^$' -bench '^BenchmarkRefundPhasePage/(428|3007)/(AB|BA)/checked$' -benchtime=40x -count=3 -benchmem
go test ./internal/enterprise/ingest -run '^$' -bench '^BenchmarkCanonicalFactRead$' -benchtime=10000x -count=3 -benchmem
go test ./internal/cli -run '^TestRefundCanonicalReadWitness$' -count=1 -v
go test ./internal/enterprise/ingest -run '^$' -fuzz '^FuzzPlainCanonicalRead$' -fuzztime=5s -parallel=2
```

The next #80 acceptance remains a separately authorized million-observation,
20-reader test on the frozen task and cutoff sequence, including a new file
copy and full replay checks. These small-store results do not characterize
first-read random I/O or the new-file HDD tail latency.
## Supplemental million-event fixture check (2026-12-27)

A follow-up same-device paired run was attempted under the existing authorization
to retain at most one disposable source copy at a time. The original synthetic
source was opened with read sharing and never modified. The available closed
source was 3,221,225,472 bytes, modification time
2026-12-23T16:07:42.4449629Z. The first copy took 60.1077322 s. Both benchmark
executables were built before preparation, from `5a88660` (before canonical-read
optimization) and `99c1c24` (integrated after).

The first 20-reader, 500-task ordinary checked-block read at the fixed cutoffs
and seed 1582236524 stopped on the harness's path assertion at task
`scale-task-00513`: expected `block`, received `event`. It exited after
38.43 s, with no accepted timing sample. The copied file was removed in the
failure path. Source size and modification time remained unchanged. The
second copy was not created.

Subsequent metadata-only readback established that the available source is
generation 403, with neither task-directory nor task-block bucket and no
task-delta or task-runs state. The accepted #80 workload specifically requires
the previously prepared generation-428 indexed snapshot. A full raw-fact
inspection timed out at two minutes; no whole-file equality claim is made.
No index was rebuilt or written to the original source. The prepared
generation-428 matching reference is required for the comparable pair, or a
separately approved preparation plan that retains the validated reference and
still uses one working copy at a time. Use the [metadata preflight and new synthetic reference preparation](refund-query-phases.md#fixture-preflight) on the closed reference before creating a timed copy.

The following small [attempt record](benchmarks/refund-canonical-read-million-attempt.txt)
retains the binary fingerprints, copy time, failed path assertion and metadata
result. It is a failed fixture precondition, not an accepted million-event
query measurement. #80 remains open; the earlier small-store paired results
and the existing frozen large-store observations retain their respective
scope.
