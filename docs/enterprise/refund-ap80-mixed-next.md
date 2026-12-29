# AP22/#80 bounded mixed refund reads and writes

The ordinary checked page and authorized append APIs share one durable refund
stream. This test exercises the production transaction and read paths using
synthetic native exports. It complements the frozen cold-file measurements
and the earlier million-observation mixed and waves experiments.

## Workload

- The small fixture creates a 428-generation candidate and an independently
  built reference in temporary directories. Each has 2,430 observations,
  including twenty 100-row refund roots. The candidate explicitly prepares
  its compact reference directory and packed base.
- Every wave starts four ordinary checked readers (or twenty in the
  independently selectable high-concurrency arm) and one durable append
  together. The reader cases share a fixed order: an affected root with
  current knowledge, the same root with earlier knowledge, the same root
  with earlier event time, and an unaffected root. With twenty readers,
  each case occurs five times in reader-slot order. Each append introduces
  a native late revocation export with four distinct observations.
- The opt-in run repeats 72 waves, ending at generation 500 with 288 new
  observations, and crosses the 64-run tail-summary limit. Waves are bounded
  by a synchronization barrier. They model overlapping readers and a single
  writer under a fixed workload, without an unbounded arrival queue.
- The small fixture computes 292 (73 generations × four cases) reference
  pages on the independent database in advance, using the event index and
  full replay. It compares every ordinary first page byte-for-byte with the
  reference for its actual generation. Only the reference's explicit
  replay flag is normalized. The first-page digests include the complete
  underlying report. Earlier knowledge and event cutoffs are verified
  separately.
- The completed workload submits a batch with a novel export followed by
  a conflicting redelivery. It then rejects an unknown source, verifies
  that the original generation and pages survived, reopens the candidate
  and checks idempotent delivery and all four pages again. The compact
  directory stays valid while the previously prepared packed base seal
  expires at a real write. A touched task must use the checked delta
  extension after the bounded tail summary expires.

## Reproduction

Run from the repository root. The default regression runs four waves against
independent small files.

```powershell
$env:GOMAXPROCS = '2'
go -C go test -mod=readonly -count=1 -v -run '^TestRefundMixedNextChecked$' ./internal/cli
```

The 72-wave small experiment writes full raw timings and witnesses to a new
JSON file. Select an unused destination for each repetition.

```powershell
$env:CATCHCLAW_REFUND_MIXED_NEXT_SAMPLES = "$PWD/dist/mixed-small-new.json"
go -C go test -mod=readonly -count=1 -v -run '^TestMeasureRefundMixedNext$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_NEXT_SAMPLES
```

Set `CATCHCLAW_REFUND_MIXED_NEXT_READERS=20` before either measurement command
to exercise twenty simultaneous readers per wave (1,440 checked reads and
72 writes). Its four query cases and 292 reference witnesses use the same
identities and order as the four-reader arm. A separate output and scale
copy are required for each repetition. Clear the variable to restore the
four-reader default.

For an independent scale measurement, provide a closed, verified, synthetic
generation-428 reference with a current compact task directory and packed
base. Use an empty, dedicated destination directory for each run. The test
creates its own exclusive copy with the required filename
`mixed-next-428.db`, checks the starting generation and the known affected
root, then opens only that copy for writing. The source is opened for reading
by the copy helper and is never passed to the writer.

```powershell
$env:CATCHCLAW_REFUND_MIXED_NEXT_SOURCE = '<closed prepared generation-428 reference>'
$env:CATCHCLAW_REFUND_TASK_MIXED_COPY = '<unused directory>/mixed-next-428.db'
$env:CATCHCLAW_REFUND_MIXED_NEXT_SAMPLES = '<unused directory>/mixed-scale.json'
go -C go test -mod=readonly -count=1 -v -run '^TestMeasureRefundMixedNext$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_NEXT_SOURCE
Remove-Item Env:CATCHCLAW_REFUND_TASK_MIXED_COPY
Remove-Item Env:CATCHCLAW_REFUND_MIXED_NEXT_SAMPLES
```

The scale variant checks the ordinary event-index/reference encoder at each
quiescent generation on the new copy. These checks sit outside timed waves.
After the completed measurement closes its copy, verify an affected root
and an unaffected root independently against all 1,000,397 visible
observations at generation 500. The test opens the disposable copy
read-only and compares the ordinary checked page, complete report digest
and event-index/reference page with full replay.

```powershell
$env:CATCHCLAW_REFUND_MIXED_NEXT_VERIFY_COPY = '<completed copy directory>/mixed-next-428.db'
go -C go test -mod=readonly -count=1 -v -run '^TestVerifyRefundMixedNextScale$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_NEXT_VERIFY_COPY
```

Retain the verifier output next to each copy's raw measurement. Its full
replay operates on those two final-generation witnesses separately from
the timed waves. Match its page SHA-256 and full report digest for cases 0
and 3 to that particular measurement's `final_after_reopen` and
`reference_by_generation_and_case[72]`. Record the path and digest of each
closed disposable database alongside the corresponding measurement.

## Evidence interpretation

The raw file records each read's phases, generation, path, selected count,
canonical report digest and first-page SHA-256, as well as each write and
the reference witnesses ordered by generation and reader case. The ordered
native export and ordered reference-page digests support A/B comparison
across versions. The measured page aggregate depends on concurrent
scheduling because an individual reader may legitimately observe either
generation of its wave.

Read and write P95 use nearest rank for their separate samples. Throughput
uses the sum of gated wave intervals, starting when all readers and the writer are
ready and ending when all finish. Series wall time includes orchestration
and, in the scale variant, the in-between reference queries. Reference
building, baseline verification, rollback, restart and final validation
take place outside the mixed intervals. Allocation and GC
deltas are process-wide over the measured waves. Boundary heap and
gate-goroutine counts are sampled values rather than process peaks. Database
sizes describe the new candidate's file allocation.

This is a bounded local synthetic measurement. The two clocks, restart,
authorization and digest checks are engineering evidence. Stable hardware,
a continuously arriving mixed workload, longer runtime, broader graphs,
cross-platform service capacity and real deployment conditions still
require independent measurement under #80.

## Local measured evidence

Windows amd64, Go 1.27.3, `GOMAXPROCS=2`, live shared development host,
single local process per arm. The independently generated 428-generation
databases each used 8 MiB after indexing. After compact/base preparation the
candidate was 16 MiB and stayed 16 MiB after 72 durable writes. No scale
reference was used by these four runs.

The original product implementation was measured from
`7626b2cd66b69657682e6ff3d5fdbe32526d8769`, which contains the measurement
harness without a product change. The candidate
`822faece9b08bc55e368077814f68948bb83609c` adds the source-directory cache
ordering fix and uses the identical measurement harness.

| Readers | Product | Read P95 (ms) | Write P95 (ms) | Reads >100 ms | Read/s | Write/s | Gated wall (s) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | baseline | 25.8189 | 38.6040 | 0/288 | 156.90 | 39.22 | 1.8356 |
| 4 | candidate | 30.3535 | 28.6503 | 0/288 | 156.05 | 39.01 | 1.8456 |
| 20 | baseline | 74.2231 | 41.8316 | 12/1,440 | 249.83 | 12.49 | 5.7640 |
| 20 | candidate | 76.2398 | 56.5348 | 7/1,440 | 243.33 | 12.17 | 5.9178 |

| Readers / product | Series (s) | Independent oracle (s) | Allocated bytes | GC cycles | Max sampled heap (bytes) | Max gate goroutines |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 / baseline | 1.8422 | 14.9115 | 1,437,657,320 | 131 | 28,874,992 | 7 |
| 4 / candidate | 1.9101 | 17.0387 | 1,434,498,128 | 132 | 28,919,672 | 7 |
| 20 / baseline | 5.7807 | 12.2078 | 6,657,896,952 | 308 | 72,420,272 | 23 |
| 20 / candidate | 5.9453 | 12.7443 | 6,631,876,360 | 306 | 74,527,608 | 23 |

These timings are a single four-reader and twenty-reader comparison under
the stated local conditions. Both candidate read P95 values are under
100 ms and both exceed their matched baseline. The measured differences do
not establish a latency improvement or a stable service P95. The cache fix
addresses a deterministic unnecessary invalidation demonstrated by the
[baseline negative control](benchmarks/refund-ap80-mixed-next-cache-baseline-negative.txt)
and the
[candidate passing regression](benchmarks/refund-ap80-mixed-next-cache-candidate-regression.txt).
An earlier read transaction can reach the source-directory mutex after a
later transaction has already populated the checked directory. The earlier
read still independently validates its own original snapshot. The revised
publication condition preserves the later checked cache when this ordering
occurs, keeping the scope, transaction identity and historical validation
rules intact.

| Readers / product | Prior / new generation reads | Base-block / tail / delta reads | Compact load / reuse | Packed-base reads |
| --- | --- | --- | --- | ---: |
| 4 / baseline | 246 / 42 | 75 / 190 / 23 | 71 / 217 | 4 |
| 4 / candidate | 217 / 71 | 74 / 193 / 21 | 72 / 216 | 3 |
| 20 / baseline | 576 / 864 | 373 / 952 / 115 | 127 / 1,313 | 17 |
| 20 / candidate | 582 / 858 | 364 / 960 / 116 | 128 / 1,312 | 7 |

Every measured read observed either its wave's initial or committed
generation. Both occurred in every arm. The synchronization gate records
concurrent readiness. Individual operations can still complete before the
writer or after it, and the samples do not identify their full overlapping
time intervals.

All 3,456 measured pages across the four arms matched their exact independently
replayed reference page. Independent verification of every recorded
generation/case witness and every measured slot established identical
ordered reference pages
`4177b26b28aaf545f356efa0e410ffe72568189d83b9210b66780a7495eca6bf` and
identical ordered native exports
`4ad382d55602b48c1a24b340386e8ef7a801e35b64eb150cac521339640c0b02`.
No result counted the rejected batch as a committed write. After restart,
each arm reached generation 500 and selected 172, 100, 36 and 100
observations for the four cases respectively. Paths were delta, delta, delta
and block with complete report digest equality, and the affected current
case was revoked while both earlier cutoffs and the unaffected task stayed
unrevoked.

The separately tested
[read-only final verifier](benchmarks/refund-ap80-mixed-next-final-verifier-local.txt)
checked the complete 2,446-observation replay after four small-file writes
(generation 432) for the affected and unaffected roots. Its two ordinary
pages matched the independent event/reference/full replay witnesses exactly.
The selected scale verification uses this same entry with the final
1,000,397-observation expectation. The full replay compares authoritative
visible facts independently of the optional task projection and uses the
same validated scope, source visibility and business rules as the product.

Archived raw samples and execution logs (SHA-256 fingerprints of the exact
JSON samples):

| Sample | Raw output | SHA-256 |
| --- | --- | --- |
| Baseline, four readers | [JSON](benchmarks/refund-ap80-mixed-next-local-baseline4.json), [log](benchmarks/refund-ap80-mixed-next-local-baseline4.txt) | `a6e92ee5e77b9b8079ad5b7099d825032a244d889285ced80ce3cc0be11f60d2` |
| Candidate, four readers | [JSON](benchmarks/refund-ap80-mixed-next-local-candidate4.json), [log](benchmarks/refund-ap80-mixed-next-local-candidate4.txt) | `1e47618e618e165c9d19f9d54db12e776c6aaa549a40cb21076a26350ac1e766` |
| Baseline, twenty readers | [JSON](benchmarks/refund-ap80-mixed-next-local-baseline20.json), [log](benchmarks/refund-ap80-mixed-next-local-baseline20.txt) | `af83fdc8a12ac37e6ad9255d9894620ef466fa483a6c4d033e631ab04ef87a4f` |
| Candidate, twenty readers | [JSON](benchmarks/refund-ap80-mixed-next-local-candidate20.json), [log](benchmarks/refund-ap80-mixed-next-local-candidate20.txt) | `9293cb8f85f6206b56fa3b66044edbcc7cddd4da202fa25381b879c718aa5917` |
