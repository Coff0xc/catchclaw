# 普通查询任务引用目录试验 / Ordinary query task-reference catalog experiment

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [任务分段计时](refund-ap80-phase-breakdown.md)

**100 ms 门槛仍未通过。** 三组新文件配对的 3,000 项首屏核对全部匹配冻结摘要。按读事务缓存任务目录引用的候选两组 P95 达标，第一组首次完整目录扫描用时 5,438.2412 ms，并发初批请求显著变慢。基线路径本身也有一组达标。保留全部实测和可复现实验补丁，现行产品路径保持原有按任务查找。

The three independent fresh-file pairs establish exact response parity and
show the cost of building a complete in-memory directory on the first
ordinary request. The catalog is retained as experiment evidence rather
than included in the default product path. #80 remains open.

## 试验实现与验证 / Implementation under study

Compared builds share the phase telemetry from
`7f323fdd3ffe58e111538889ce5d691535d36e3a`. The
[exact experiment patch](benchmarks/refund-ap80-directory-experiment.patch.gz)
has decompressed SHA-256
`a96dbc09db16acd9162c6858bc7e250b0bdbccdd632a35fa84fe5319ea924138`.
The compressed artifact SHA-256 is `b1cb243fecb87c859f2f0691bc122fa8d3983094af75f2e09e204a8223415961`. It applies to that source revision after decompression. Build A uses
`enableTaskReferenceCatalog = false`; B uses `true`. No other algorithm
switch differs. Both are ordinary `QueryWithOptions` builds with the checked
full-report digest. The measurement includes directory initialization and
reader wait inside `task_lookup_ns`.

- The B arm lazily scans and copies task directory keys and reference
  values inside the first ordinary read transaction. It allows at most
  32,768 entries and 2 MiB of raw key/reference bytes, with the additional
  in-memory allocation overhead recorded in query allocation measurements.
  It does not retain payloads or mmap pointers.
- Reuse requires the exact read transaction ID and matching task-index base
  and current evidence generation. One builder completes the map before
  publishing it. Same-generation maintenance commits invalidate it, an
  older snapshot cannot replace a newer published catalog, and writable
  transactions use their own directory.
- A malformed reference layout or exhausted bound disables the complete
  catalog for that snapshot and uses the original targeted directory lookup.
  A canceled partial scan is never published. For every selected reference,
  the ordinary per-request delta, block hash/range, event/knowledge cutoff,
  relationship and late revocation checks remain active.
- Synthetic differential tests cover exact entry and byte boundaries,
  cancellation during construction and retry, 20 concurrent readers sharing
  one load, older/writable readers, same-generation maintenance, generation
  advancement, malformed keys/references, corrupt payload fallback and
  ordinary report/page equivalence. Candidate and baseline targeted tests,
  candidate full stream and CLI package tests, and candidate vet passed.

The patch preserves those tests and the experiment switch. The production
tree in the evidence change does not contain this cache or its temporary
timing fields. The archive-only validator decodes the extra experiment
fields independently.
Terminal blank lines were removed from the displayed build logs; their
original command output remains in the local evidence directory.

| Arm | Test binary SHA-256 | Build and tests |
| --- | --- | --- |
| A | `01a23999b2a68d2938ebc34a1f91696795442ea8373d2b89b7476873ee30100d` | [raw output](benchmarks/refund-ap80-directory-baseline-tests-build.txt) |
| B | `df19b899d461b842de4b1a490452771f8ffbb62367843b3564b7a299d21d94b6` | [raw output](benchmarks/refund-ap80-directory-candidate-tests-build.txt) |

## 配对口径与原始样本 / Measurement

Windows amd64, Go 1.27.3, `GOMAXPROCS=16`, same WDC WD10SPZX
mechanical disk and independently verified generation-428 synthetic
reference, 1,000,109 observations. The frozen workload uses 20 readers,
500 distinct task identities with fixed event and knowledge cutoffs per
arm, ordinary `block-reference`, checked full-report digest, without
explicit preload, preparation, tail reuse or concurrent writers. Each
arm copies a separate 3,221,225,472-byte file from the closed synthetic
reference. The source stream is read-only, the destination is exclusive
`CreateNew` with a 1 MiB copy buffer and flush. Only one disposable
working file exists at a time; all were removed. The original size
and modification time were checked after every arm. No OS cache was flushed.
Other deliberate local builds and large reads were paused during these
six timed copies. Normal OS and user activity remained uncontrolled.

| Pair | Seed | Actual order | Raw log |
| --- | ---: | --- | --- |
| 1 | 1582236524 | A → B | [pair 1](benchmarks/refund-ap80-directory-pair1-runlog.txt) |
| 2 | 857089304 | B → A | [pair 2](benchmarks/refund-ap80-directory-pair2-runlog.txt) |
| 3 | 1064129939 | A → B | [pair 3](benchmarks/refund-ap80-directory-pair3-runlog.txt) |

The copies took 62.0839–81.1775 seconds. Post-copy queue length was
0/1, 0/0 and 0/2 in the respective A/B comparisons. Disk queue and read/write
snapshots are archived; a fresh destination alone does not establish a
cold OS cache. All B arms completed one catalog load and 499 catalog reuses;
all A arms used direct lookup.

## 结果与首次构建成本 / Results including first build

All times are milliseconds. The first-group and complete P95 take the
19th and 475th ordered request respectively. Later-call P95 uses slots
20–499, the remaining 480 requests. The complete P95 includes initial
catalog construction and cache waiting.

| Pair / arm (raw sample) | First P95 | P50 | P95 | P99 | Maximum | >100 ms / 500 | Wall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 [A](benchmarks/refund-ap80-directory-base1-fresh.json) | 866.2291 | 83.0514 | 257.2739 | 848.1956 | 873.8339 | 174 | 3188.9337 |
| 1 [B](benchmarks/refund-ap80-directory-catalog1-fresh.json) | 6712.9442 | 76.5799 | 333.1876 | 6683.4857 | 6751.1690 | 178 | 9114.3027 |
| 2 [A](benchmarks/refund-ap80-directory-base2-fresh.json) | 85.0908 | 79.3340 | 188.1926 | 244.4515 | 283.4214 | 158 | 2328.4200 |
| 2 [B](benchmarks/refund-ap80-directory-catalog2-fresh.json) | 56.4746 | 45.5016 | 82.5480 | 99.7587 | 153.8494 | 5 | 1256.8940 |
| 3 [A](benchmarks/refund-ap80-directory-base3-fresh.json) | 99.4317 | 47.8661 | 86.7068 | 99.4317 | 114.5373 | 4 | 1290.9008 |
| 3 [B](benchmarks/refund-ap80-directory-catalog3-fresh.json) | 48.4690 | 22.9981 | 55.0561 | 87.2818 | 94.1658 | 0 | 715.9492 |

| Pair / arm | Source read | Catalog build | First catalog-wait P95 | Later P95 | Later >100 ms / 480 | Mean allocated bytes/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 A | 630.8530 | — | — | 194.4120 | 154 | 2339394 |
| 1 B | 928.2682 | 5438.2412 | 5446.5298 | 207.3226 | 158 | 2356018 |
| 2 A | 5.6652 | — | — | 191.8507 | 158 | 2332996 |
| 2 B | 4.1575 | 12.6733 | 14.2925 | 83.3267 | 5 | 2342172 |
| 3 A | 4.8132 | — | — | 85.5477 | 3 | 2309841 |
| 3 B | 1.6421 | 6.9678 | 9.2799 | 55.0561 | 0 | 2334020 |

Median full-run P95 was 188.1926 → 82.5480 ms. The number of requests
over 100 ms was 336 → 183 across 1,500 requests per arm. The candidate
met the P95 bound twice, the baseline once. In pair 1, the candidate
builder spent 5.438 s scanning the directory and the first group suffered
a substantial increase in wait, despite comparable copy durations and
the complete eventual catalog. Later candidate requests in that pair also
had a higher P95. Both later pairs varied in phases unrelated to the
catalog. This dataset establishes the tradeoff but cannot certify a
general cold-file latency improvement or the #80 exit condition.

Across the 1,440 later requests, total actual directory-lookup time
fell from 3,378.9686 to 15.9378 ms, consistent with the recorded cache
states. The following shares use each arm's summed later request times as
denominator. These sums contain overlapping work from 20 readers.
Subphases belong to their parent.

| Later phase | A share | B share |
| --- | ---: | ---: |
| Sources | 4.223% | 4.486% |
| Relationships | 33.962% | 33.215% |
| ↳ Delta verification | 0.056% | 0.061% |
| ↳ Directory lookup | 3.029% | 0.020% |
| ↳ Payload lookup and verification | 0.105% | 0.092% |
| ↳ Selection | 30.762% | 33.029% |
| ↳ ↳ Inflate | 4.504% | 4.113% |
| ↳ ↳ Row parsing and graph | 23.197% | 23.619% |
| ↳ ↳ Tail extension | 0.709% | 2.873% |
| Evaluation | 34.876% | 35.265% |
| Complete report digest | 23.605% | 23.722% |

当前试验已证明读者可在严格事务边界内复用引用，完整扫描的首次等待则不适合默认启用。后续容量试验可探索在索引构建阶段生成独立有版本的紧凑引用布局，完整验证事务、代数、结构和摘要绑定，在兼容性缺失、维护提交、损坏或超限时回退。需要独立的新合成参考和迁移/建索引成本记录，原冻结参考库保持只读，不能把另一个物理布局直接计入同一口径。另对稳定小库运行 CPU 与分段分析，进一步定位后续请求中行解析、规则求值和完整报告摘要的成本。

## 复现 / Reproduce

Verify the recorded evidence without opening a database.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80DirectoryEvidence$' ./internal/cli
```

For a new authorized synthetic experiment, use a separate worktree at
`7f323fdd3ffe58e111538889ce5d691535d36e3a`, retain an independent
reference, and apply the archived patch. The decompressed patch was checked
with `git apply --check` against the restored telemetry baseline. Extract
the `.patch.gz` artifact with gzip or Windows `GZipStream` into a private
directory, verify the decompressed SHA-256 above, then apply that patch.
Build A with `enableTaskReferenceCatalog = false`, and B with that
same constant `true`.

```sh
go -C go test -mod=readonly -count=1 -run '^Test(TaskReferenceCatalog|RefundTaskReferenceCatalog|RefundVisibility|RefundPhase|TaskDelta)' ./internal/enterprise/stream ./internal/cli
go -C go test -mod=readonly -c -buildvcs=false -trimpath -o "<private-evidence>/base-test.exe" ./internal/cli
# Change the experiment selector from false to true, then build B.
go -C go test -mod=readonly -c -buildvcs=false -trimpath -o "<private-evidence>/catalog-test.exe" ./internal/cli
```

The [archived runner text](benchmarks/refund-ap80-directory-pair-script.txt)
records the actual paired loop. It is a reproduction record, including
the local reference path and exact cleanup scope. Adapt the path to an
approved synthetic reference, place the runner in a new private evidence
directory alongside the two test binaries, and run the three rounds
from the experiment's `go/internal/cli` directory. Each uses distinct
sample paths and one exclusively created disposable copy. Record any
failed attempt and never write to or pre-read the timed copy before the
benchmark.

### Independent full replay and unchanged original

After the three timed pairs, the B binary ran the independent event and
full-replay comparison on the retained reference in read-only mode, seed
1582236524, `scale-task-00513`, generation 428, 100 selected observations
and 1,000,109 replayed. Ordinary, checked and normalized independent event
pages matched the archived SHA-256
`61054a5002308599bbd272fb313f7cbad259c4b6c0b39707457f519aed2f14bc`.
The event and full replay interval was 141.672 s with other authorized
build/check activity possible. This is correctness evidence outside the
comparative timings.

The complete original SHA-256 was recomputed in 30.464 s and remained
`0a897f3a2da3c8a727e4209c24b2ca75927659313e7d1102f7e6840fd3b8df6c`.
The original size remained 3,221,225,472 bytes, modification time
2026-12-27T17:09:07.5019002Z.
[Raw replay/hash output](benchmarks/refund-ap80-directory-replay-and-reference-hash.txt).

The separate [persisted compact reference layout experiment](refund-ap80-compact-directory.md)
adds the explicit product maintenance operation and three new physical-layout
pairs. Its evidence and reference remain independently identified.
