# 持久化紧凑任务引用目录 / Persisted compact refund task references

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [之前的内存目录试验](refund-ap80-directory-experiment.md) · [规范读取](refund-canonical-read.md)

**100 ms 退出条件仍未满足。** 本轮实现独立有版本的持久化引用布局，并增加显式创建及兼容旧库的授权产品入口。三组新文件配对共 3,000 次查询均与原冻结摘要一致，候选一组达到 P95 门槛。普通索引继续使用原布局，运营者可在独立合成数据库上显式选择紧凑布局。完整原始样本、失败臂、准备成本、CPU 实测及独立回放均保留。

## 产品入口 / Product entry point

`risk stream` accepts two authorized maintenance operations on an existing
synthetic refund stream. The ordinary `--build-task-index` continues to
build the original index and removes any previously selected compact layout.

```text
risk stream --policy <policy.json> --db <synthetic-copy.db> --region <region> --environment <environment> --connector <connector> --build-task-index --compact-task-directory
risk stream --policy <policy.json> --db <synthetic-copy.db> --region <region> --environment <environment> --connector <connector> --repack-task-directory
```

The first command creates the packed index and optional compact references
in the same transaction. The second creates only the compact references from
the current existing index, with no new task payloads or source observations.
A missing or stale index, malformed reference rows, absent or oversized
referenced segments, a wrong segment or chunk checksum, an out-of-range
reference, an unverified
incremental run summary, a materialized checkpoint or cancellation rejects
this second operation. Either explicit layout operation rolls back when its
reference bound is exceeded. Opening a nonexistent or foreign database for
maintenance remains prohibited. Explicit directory maintenance reports its
base/current generation, task count and reference bytes.

The independently versioned `refund-task-compact/v1` layout uses sorted
74-byte task rows and an interned SHA-256 segment dictionary. At most 32,768
tasks are eligible. The original directory, block hashes, range checks,
source visibility, two cutoffs, graph selection and incremental expansion
remain authoritative. A complete structure and SHA-256 check precede reuse;
the layout's checked seal binds the exact transaction, index base and
current generation. Successful known feed commits carry the immutable seal;
an untracked commit or legacy writer invalidates it. Readers coalesce one
bounded copy in the current snapshot, preserve no mmap views beyond that
snapshot, and use original targeted lookup when the optional catalog is
unavailable, malformed, stale or exceeds its bound. An ordinary index build
without the explicit option preserves the pre-existing storage and read path.

## 独立参考与实测口径 / Independent reference and method

The original was independently hashed read-only (`0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`,
36.7448 s), then copied into a separate maintenance input. Its pre-maintenance
whole-file hash matched the frozen original (301.2858 s). This unusually slow
read is retained as actual preparation time. The actual
`--repack-task-directory` command took **7,979.096 ms**, including opening,
maintenance commit, report output and close. It produced 20,000 references in
1,481,128 bytes, with index generation 403 and evidence generation 428. Both
closed files remained 3,221,225,472 bytes. The migrated reference SHA-256 was
`8bac5987f6cc5651c3a734e366ff613ab772b50149464805bc84b23532f73797`
(131.3850 s). See the [preparation log](benchmarks/refund-ap80-compact-prepare-runlog.txt)
and [prepared reference manifest](benchmarks/refund-ap80-compact-prepared-reference.json).

### Final maintenance validation / 最终维护入口核对

Independent review found that preparation of an existing index should reject
damaged original reference targets even when their reference shape is valid.
The final entrance at `5c1168e77c21f06a302a9eab6c8e8ac31f1a6fe2` verifies
every referenced segment's existence, bounded size and complete SHA-256 once
in the same maintenance transaction, plus each referenced chunk's range and
own digest before committing the layout. Cancellation is checked during
segment hashing. Real temporary-store tests reject dangling references,
invalid extents, incorrect chunk hashes and damaged segment content, roll
back the attempted migration, and compare the ordinary fallback with full
replay. The normal reader and its per-request verification are unchanged.

A separately copied, closed original was verified again (original SHA read
35.4565 s, copy 82.8599 s, copied pre-maintenance SHA read 41.7679 s). The
final entrance took **864.549 ms** on this independent copy, with 20,000
references, 1,481,128 bytes, base 403 and generation 428. Its completed
whole-file SHA-256 was exactly the prior experimental B hash
`8bac5987f6cc5651c3a734e366ff613ab772b50149464805bc84b23532f73797`
(12.1164 s). This establishes equality of the prepared data bytes while
keeping the preparation cost records separate. Different device/cache
conditions do not establish a causal speed difference between preparation
entrances. The final test binary SHA-256 was
`4834500502f0273dc9f62bdd1799682394193cf7a491f07f1246d4fc140c81c4`.

The final binary then directly read the closed validated reference at seed
1582236524, reproduced all 500 ordered witnesses, and selected the optional
directory once with 499 subsequent reuses. The direct P95 was 107.0094 ms;
this is a compatibility readback outside the cold fresh-file comparisons.
Both whole-file hashes and original lengths/modification times were
rechecked after that read (validated reference 17.5039 s, original 32.3608 s).
The [final preparation log](benchmarks/refund-ap80-compact-validated-prepare-runlog.txt),
[final reference manifest](benchmarks/refund-ap80-compact-validated-reference.json),
[direct readback](benchmarks/refund-ap80-compact-validated-compat.json) and
[readback hash log](benchmarks/refund-ap80-compact-validated-readback.txt)
are separate from all six prior fresh-copy samples.

Both arms ran the **same** Windows amd64 Go 1.27.3 test binary
(SHA-256 `5f95b9871f294174eb739df76b08d4b5432520a63335e54f35428c57bab8cd5e`)
from the experiment source `c9a3e0df88179fa608272f0efd158bbf47535604`
(tree `3245d5f1c163d41cc475a4d0bcb912caf4fe1628`). The final product
activation change affects index-build selection only. Both measured arms
used ordinary read-only queries on already prepared file copies, without
an index build in the timed call. A used a fresh copy of the unchanged
legacy reference, B a fresh copy of the separately migrated reference. The
different physical layouts have different whole-file hashes, while the
historical corpus, generations and frozen request settings match. This is a
separate physical-layout experiment, with no retroactive substitution in
previous pairs.

Each arm used 20 readers × 25 distinct historical tasks, fixed business and
knowledge cutoffs, ordinary `block-reference` and checked full-report
digest. No preloading, explicit read preparation, tail reuse, cache flush
or concurrent synthetic writes occurred. Copies used read-sharing on the
closed source, exclusive `CreateNew`, 1 MiB buffer, flush, one disposable
file at a time. Only the new physical reference was written by maintenance;
the original remained read-only. Other intentional development disk and CPU
load was paused for the trial. OS activity remained uncontrolled. The D:
volume was the WDC WD10SPZX mechanical disk. Copy durations were
65.8039–110.3282 s; post-copy queue snapshots in A/B order were 0/2, 0/0,
and 1/28. These conditions preclude attributing all latency differences to
the layout. A new destination alone does not establish a cold OS cache.

All six complete samples matched their exact independently retained ordered
page SHA-256 and task sequence. The initial runner precondition attempt
exited before any timed file or query because PowerShell parsed its JSON
timestamp as a DateTime; the actual metadata matched, and the comparison
was normalized to UTC before the first accepted copy. Its [raw failure record](benchmarks/refund-ap80-compact-pair1-precondition-failed.txt)
is preserved.

| Pair | Frozen seed | Actual order | Raw log |
| --- | ---: | --- | --- |
| 1 | 1582236524 | A → B | [pair 1](benchmarks/refund-ap80-compact-pair1-runlog.txt) |
| 2 | 857089304 | B → A | [pair 2](benchmarks/refund-ap80-compact-pair2-runlog.txt) |
| 3 | 1064129939 | A → B | [pair 3](benchmarks/refund-ap80-compact-pair3-runlog.txt) |

## 完整首屏延迟 / Complete first-page latency

Milliseconds. P95 is the 475th of 500 sorted queries; first-group P95 is the
19th of the initial 20, later P95 the 456th of the remaining 480. All 500
queries include directory initialization, reader waits, report digest and
page encoding. A recorded no compact selection; B recorded one ordinary
compact load and 499 reuses in every run.

| Pair / arm | First P95 | P50 | P95 | P99 | Maximum | >100 ms / 500 | Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 [A](benchmarks/refund-ap80-compact-base1-fresh.json) | 876.2203 | 24.4369 | 131.4547 | 860.0246 | 876.2388 | 36 | 1628.5896 |
| 1 [B](benchmarks/refund-ap80-compact-compact1-fresh.json) | 617.3323 | 15.1527 | 132.3691 | 612.5263 | 617.8597 | 34 | 1208.4698 |
| 2 [A](benchmarks/refund-ap80-compact-base2-fresh.json) | 76.7873 | 66.4704 | 171.7459 | 224.5945 | 528.6920 | 111 | 1980.7669 |
| 2 [B](benchmarks/refund-ap80-compact-compact2-fresh.json) | 65.9603 | 17.5024 | 52.1252 | 62.6340 | 86.1125 | 0 | 563.7215 |
| 3 [A](benchmarks/refund-ap80-compact-base3-fresh.json) | 861.1034 | 84.0691 | 703.4656 | 1026.2068 | 4523.3639 | 225 | 8465.4268 |
| 3 [B](benchmarks/refund-ap80-compact-compact3-fresh.json) | 25.0541 | 35.4350 | 455.3439 | 1613.6007 | 9995.6093 | 155 | 10710.2838 |

| Pair / arm | Source read | First source-wait P95 | Compact load lookup | Later P95 | Later >100 ms / 480 | Mean allocated bytes/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 731.3896 | 733.3958 | — | 82.9697 | 16 | 2335035 |
| 1 B | 552.8098 | 575.9310 | 2.0985 | 85.1509 | 14 | 2331831 |
| 2 A | 4.9496 | 17.3371 | — | 172.3066 | 110 | 2314981 |
| 2 B | 8.3430 | 13.2761 | 3.9919 | 40.3370 | 0 | 2344905 |
| 3 A | 3.0010 | 3.9983 | — | 638.0324 | 205 | 2404828 |
| 3 B | 1.0115 | 2.5162 | 2.0040 | 490.1473 | 155 | 2364782 |

Median full-run P95 was 171.7459 → 132.3691 ms; requests above 100 ms were
372 → 189 of 1,500 per arm. Only the second candidate arm met the P95
threshold. The third candidate first group was fast, but the later
outliers included more than nine seconds of cold tail expansion. The complete
trial retains these failures; it does not certify a stable 100 ms result.

## 阶段证据及 CPU / Phase evidence and CPU

Across 1,440 later requests in each arm, directory lookup cumulative time fell
from **32,315.848 ms to 9.105 ms**. The percentages below use summed request
durations, including overlapping calls. Subphases are part of their parent.

| Later phase | A share | B share |
| --- | ---: | ---: |
| Sources | 3.655% | 5.365% |
| Relationships | 54.007% | 49.983% |
| ↳ Delta verification | 0.045% | 0.013% |
| ↳ Directory lookup | 22.578% | 0.008% |
| ↳ Payload lookup/hash | 0.069% | 0.047% |
| ↳ Selection | 31.310% | 49.913% |
| ↳ ↳ Inflate | 4.829% | 1.532% |
| ↳ ↳ Row parsing and graph | 12.966% | 16.012% |
| ↳ ↳ Tail extension | 11.725% | 30.368% |
| Evaluation | 23.618% | 23.568% |
| Full report digest | 16.552% | 17.917% |
| Page JSON | 1.474% | 1.478% |

The candidate eliminated almost all later directory lookup time in this
measurement. It did not eliminate tail read costs. In pair 3, four tail
queries in each arm spent a combined 15,980.4155 / 35,390.3802 ms extending
their task components. B's task 3800 single tail extension took 9,956.178 ms.
The six arms' complete calculated phase and top tail records are retained in
[phase statistics](benchmarks/refund-ap80-compact-summary-stats.txt) and
[tail profile](benchmarks/refund-ap80-compact-tail-profile.txt). Independent
coalesced tail reuse already exists behind a separate option. It was disabled
in the frozen comparison. Further investigation must measure any shared,
verified tail read strategy separately, with its initial cost included.

A separate local 428-run, warmed synthetic checked-page benchmark of 200
operations measured 3.392094 ms/op, with 1.013728 ms relationships,
1.176434 ms evaluation and 0.988650 ms full-report digest; allocated
2,434,203 bytes/op and 5,730 allocations/op. This CPU profile is diagnostic,
includes fixture setup and does not represent the million-event cold-file
target. Filtering to the benchmark operation stack shows `AnalyzeBehavior`,
`selectBlock`, `ingest.DecodeDocument`, `reportLayout.project` and JSON
encoding as visible CPU work. Preserve the exact [benchmark output](benchmarks/refund-ap80-compact-cpu-benchmark.txt),
[profile top](benchmarks/refund-ap80-compact-cpu-profile-top.txt),
[filtered operation profile](benchmarks/refund-ap80-compact-cpu-query-profile-top.txt),
and [raw profile](benchmarks/refund-ap80-compact-cpu.pprof) (SHA-256
`c6054bd83d06c4d9a01426c77bff3d67f5c523cc5c1d5b1b9757a1ebdf634a8a`).
This identifies the next independently measurable CPU opportunity in row
decoding, report projection and canonical report encoding while retaining
complete report and evidence equality.

## 原始证据和复现 / Independent replay and reproduction

After all six query copies were removed, the independent migrated reference
completed ordinary, checked and full event replay at seed 1582236524,
task `scale-task-00513`. Generation 428, 100 selected and 1,000,109 replayed;
ordinary, checked and normalized event page hashes were all
`61054a5002308599bbd272fb313f7cbad259c4b6c0b39707457f519aed2f14bc`.
The event and full replay interval was 312.8264 s, outside the timed pairs.
The original frozen reference and the independently migrated reference were
then hashed again in 79.4091 s and 123.7013 s respectively, and both hashes,
file lengths and modification times matched their prepared identities. See
[final independent replay and hash](benchmarks/refund-ap80-compact-finalize-runlog.txt).

Without opening a large database, validate every archived task order, checked
page digest, latency threshold count, compact state and phase structure:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80CompactEvidence$' ./internal/cli
go -C go test -mod=readonly -count=1 -run '^TestCompact' ./internal/enterprise/stream
go -C go test -mod=readonly -count=1 -run '^TestRiskStreamTaskIndexCLI$' ./internal/cli
```

For a separately authorized repeat, copy the closed synthetic reference into
a private evidence directory. The [archived runner](benchmarks/refund-ap80-compact-runner.txt)
records the exact sequence and guard conditions; adapt its source and working
directory to the independently approved synthetic files. Build the test
binary from the recorded experiment source with
`go -C go test -mod=readonly -c -buildvcs=false -trimpath -o <private-evidence>/compact-test.exe ./internal/cli`.
Run from `go/internal/cli` in order `Prepare`, `Pair -Round 1`, `Pair -Round 2`,
`Pair -Round 3`, `Finalize`. Retain every attempted sample and recheck both
whole-file reference hashes. The original series of #80 comparisons and its
existing reference are preserved. #80 remains OPEN for stable P95, mixed
writes, and continuing cold-file and CPU engineering.
