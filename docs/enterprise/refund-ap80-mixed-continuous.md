# AP22/#80 continuous mixed refund workload

The earlier [bounded mixed waves measurement](refund-ap80-mixed-next.md)
starts a fixed group of readers and one writer together, then waits at a
barrier. On scale files it may observe only the earlier generation in every
wave. This opt-in local test exercises continuous closed-loop demand on the
same ordinary checked refund query and authorized native append APIs.

## Workload

- Twenty reader workers constantly serve four fixed task/cutoff cases,
  with at most one outstanding read per worker. The case is the worker
  index modulo four. Readers stop issuing requests at 45 seconds or 4,096
  requests per worker, whichever comes first (81,920 total maximum). A
  reader reaching the request cap makes the measured workload incomplete.
- One writer performs at most 72 native exports, with four late revocation
  observations per export. Its due times are 0.5, 1.0, 1.5 seconds through
  36 seconds. If the preceding commit runs late, the next write starts
  when the writer becomes available. No additional writes are issued.
- A 60-second context limit prevents additional reads and writes after the
  limit. An in-flight database operation can finish after its deadline,
  including an already started durable append. Outstanding operation overruns, incomplete
  writes, missing initial or final generation reads and lack of observed
  read/write overlap fail the declared workload. The raw timed samples
  are retained when measurement or final validation fails.
- Every read must match the reference case at the actual generation
  (428–500). The small fixture constructs a separate database and checks
  each of its 292 generation/case pages using event-index selection and
  complete replay. Its measured checked pages are compared byte-for-byte.
  The scale fixture loads an explicitly supplied, previously measured wave
  sample with its independently recorded SHA-256, matching native export
  digest, generation/case witness grid, wave commit identities, selected
  facts, cutoffs and page/report digests. It compares every continuous read
  to the frozen page SHA-256 and full report digest. The scale oracle's
  underlying wave event-reference pages remain separate from the timed run.
- Reader and writer intervals share a single monotonic origin. A read's
  reported generation must lie between generations committed before its
  operation began and those whose writes had begun before its operation
  ended. Each intersecting operation pair is counted with the read's
  generation equal to the write's previous generation, new generation or
  another legitimately visible generation. Equal timestamp boundaries
  cannot establish operation order at the host clock resolution. They are
  counted separately and excluded from strict overlap pairs.
- After all 72 writes, the harness rolls back a novel export followed by
  conflicting redelivery, rejects an unknown source, reopens the database,
  verifies idempotent redelivery and compares the final four checked pages
  with generation 500. The read-only final verifier can independently
  compare affected and unaffected current-cutoff roots with the full
  authoritative replay in completed scale copies.

The four fixed cases are a bounded business workload, including an affected
root, earlier knowledge, earlier observed time, and an unaffected root.
They do not model a diverse or open-loop incoming request queue. The reader
ready-to-start interval records overhead between consecutive closed-loop
operations. The writer planned-to-start interval records actual schedule
delay. Store-internal timing is retained for each checked read.

## Reproduce on a small independent fixture

Run from the repository root, using an unused output.

```powershell
$env:GOMAXPROCS = '2'
$env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SAMPLES = "$PWD/dist/mixed-continuous-small-new.json"
go -C go test -mod=readonly -timeout 3m -count=1 -v -run '^TestMeasureRefundMixedContinuous$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SAMPLES
```

The reference fixture and its full replays are constructed before the timed
window. The test generates a fresh candidate with compact task directory
and packed base and never accesses a scale database in this mode.

## Reproduce on a scale copy

Supply a previously completed successful wave sample
(`mode=scale-copy-event-index`) for the same prepared generation-428
synthetic reference, and the SHA-256 recorded for that exact sample. The
oracle must contain the same 73 generations, four cases and 72 native
exports. Its earlier wave timings are not used to measure this workload.
Use a new directory for each continuous run. The copy helper creates the
required disposable file with exclusive creation and only that copy is
opened for writing.

```powershell
$env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SOURCE = '<closed prepared generation-428 reference>'
$env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE = '<completed independent wave sample JSON>'
$env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE_SHA256 = '<independently recorded lowercase SHA-256>'
$env:GOMAXPROCS = '2'
go -C go test -mod=readonly -count=1 -v -run '^TestValidateRefundMixedContinuousScaleOracle$' ./internal/cli
$env:CATCHCLAW_REFUND_TASK_MIXED_COPY = '<unused directory>/mixed-continuous-428.db'
$env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SAMPLES = '<unused directory>/continuous.json'
go -C go test -mod=readonly -timeout 3m -count=1 -v -run '^TestMeasureRefundMixedContinuous$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SOURCE
Remove-Item Env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE
Remove-Item Env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE_SHA256
Remove-Item Env:CATCHCLAW_REFUND_TASK_MIXED_COPY
Remove-Item Env:CATCHCLAW_REFUND_MIXED_CONTINUOUS_SAMPLES
```

After closing the copy, use the existing verifier for the affected and
unaffected roots at generation 500 with 1,000,397 observations.

```powershell
$env:CATCHCLAW_REFUND_MIXED_NEXT_VERIFY_COPY = '<completed directory>/mixed-continuous-428.db'
go -C go test -mod=readonly -count=1 -v -run '^TestVerifyRefundMixedNextScale$' ./internal/cli
Remove-Item Env:CATCHCLAW_REFUND_MIXED_NEXT_VERIFY_COPY
```

Keep the continuous sample, its input oracle identity, the completed
disposable copy path and SHA-256, and the independent verifier output
together. Cross-check the two final verifier page SHA-256 and full report
digests with the continuous sample's final cases 0 and 3 and generation-500
reference witnesses.

## Raw timing format

The report records relative ready/start/end nanoseconds for every checked
read and planned/start/end nanoseconds for each append. The read P95 and
P99 cover the ordinary query, complete checked page digest and JSON
encoding. Outer read intervals also include the small fingerprinting
overhead and are used for temporal overlap validation. Write percentiles
use the actual append operation interval. Throughput uses total measured
wall time, including scheduled writer wait and completion of in-flight
operations. Estimates use nearest-rank percentiles.

All samples retain the actual generation, selected facts, page SHA-256,
complete report digest and ordinary phase timings. Resource samples are
process-wide, taken at the boundaries and about once per second. They
include the harness and retained timing records. Sampled heap and goroutine
values are observed maxima, not isolated service peaks.

The continuous workload explicitly checks whether observed operations
overlap and whether readers see both the starting and completed generation.
It gives a time-bounded local synthetic measurement under the recorded
host conditions. Broader graphs, open-loop arrival rates, longer service
operation, repeated stable-hardware runs and cross-platform capacity remain
independent #80 conditions.

## Local measurements and clock-boundary regression

These retained local runs used the original cap of 2,048 requests per
reader. The first continuous scale baseline with that configuration stopped
after 42.6729492 seconds, with every reader reaching the cap (40,960 matched
pages), 72 committed writes, and all 72 writes overlapping reads. The
reported read/write P95 values were 27.8033/238.0288 ms. It failed the
declared 45-second workload condition. Its raw output and disposable copy
were retained for separate validation. The subsequent configuration raises
the fixed cap to 4,096; it retains the 45-second reader window, 500 ms
writer cadence, 72 writes, and 60-second context limit. Compare scale arms
only when they use the same request-cap configuration. Reaching the
increased cap is still a failed run, even at the recorded window boundary.

Two runs on Windows amd64, Go 1.27.3, `GOMAXPROCS=2`, created fresh
2,430-observation local candidate/reference databases. Each candidate
started with 16 MiB allocation after the prepared layouts. Both committed
72 identical four-observation native exports. No scale database was opened.

| Measurement | First run (interval check failed) | Corrected run (passed) |
| --- | ---: | ---: |
| Measured wall | 45.0938 s | 45.0996 s |
| Checked-page records | 19,105 | 19,236 |
| Read P95 / P99 | 226.5970 / 414.2963 ms | 234.9771 / 397.5656 ms |
| Read latencies over 100 ms | 3,183 | 3,202 |
| Write P95 / P99 | 165.7187 / 285.7957 ms | 147.5823 / 176.4365 ms |
| Writer schedule-delay P95 | 80.5275 ms | 59.8678 ms |
| Last writer completion | 36.0073 s | 36.0892 s |
| Read / write throughput | 423.63 / 1.60 per sec | 426.52 / 1.60 per sec |
| Observed generations | 73/73 | 73/73 |
| Generation 428 / 500 reads | 306 / 3,670 | 332 / 3,562 |
| Reads overlapping a write | 2,662 | 2,198 |
| Writes overlapping a read | 72/72 | 72/72 |
| Earlier / new / other generation overlap pairs | 2,638 / 25 / 15 | 2,136 / 62 / 8 |
| Equal clock-boundary pairs | 49 | 51 |
| Allocated bytes over measured interval | 48,089,511,584 | 48,010,812,960 |
| GC cycles | 1,764 | 1,768 |
| Maximum sampled heap allocation | 96,318,416 bytes | 97,844,360 bytes |
| Maximum sampled goroutines | 24 | 24 |

The first run's logged percentiles and throughput excluded two reads
rejected by its original interval-ordering predicate. These reads had
exactly the same monotonic timestamp as the prior writer's completion
(0 ns difference), with independently correct old-generation pages.
The predicate classified equal timestamps as a strictly earlier commit.
The corrected predicate uses a strictly earlier writer completion for the
lower generation bound. The boundary regression also verifies that a
genuinely earlier generation after a completed commit is rejected.
Independent validation of the two preserved raw records with the corrected
predicate confirmed every per-generation/case witness and every temporal
bound. The first run remains failed and lacks the post-measurement final
restart evidence. The corrected run passed rollback, source authorization,
reopen, idempotent redelivery and all four final page checks. The final
harness also attempts the restart durability check when all writes have
completed even if the earlier interval measurement fails.

Both runs' independent reference digest grid and ordered native exports
were identical: reference pages
`4177b26b28aaf545f356efa0e410ffe72568189d83b9210b66780a7495eca6bf`
and ordered exports
`4ad382d55602b48c1a24b340386e8ef7a801e35b64eb150cac521339640c0b02`.
The corrected final database retained 16 MiB and reached generation 500.
The timed continuous read P95 exceeded 100 ms. The successful correctness
and overlap checks therefore leave the continuous latency condition open.

The separately provided scale wave JSON was validated read-only, without
opening its database. Its 292 generation/case references and ordered
export identities passed validation.
[Final regression log](benchmarks/refund-ap80-mixed-continuous-final-regression.txt).

Raw original samples remain locally at
`dist/swarm-ap-mixed-continuous-evidence/local45s.json` and
`dist/swarm-ap-mixed-continuous-evidence/local45s-checked.json`. The
following gzip archives decompress byte-for-byte to those files.

| Original sample | Raw SHA-256 | Compressed SHA-256 |
| --- | --- | --- |
| [First JSON.gz](benchmarks/refund-ap80-mixed-continuous-local-first.json.gz), [log](benchmarks/refund-ap80-mixed-continuous-local-first.txt) | `1b99c94e4daaa5c0f13862689b74e584bcda7844a594c65bfe9d4dc5b304fae6` | `33607691c7318c1c7e48e2ca2791cec71bd8c20590a1f3a999afee0ea70080cc` |
| [Corrected JSON.gz](benchmarks/refund-ap80-mixed-continuous-local-checked.json.gz), [log](benchmarks/refund-ap80-mixed-continuous-local-checked.txt) | `932a10a349156e9a4aa6c347df31cc50f992956a48e2511188f6e2003b8de0fc` | `7fe798510bfbff181f013dcfcf5fb59534eeaf82d2ad651008a49cff220b9543` |

[Boundary regression](benchmarks/refund-ap80-mixed-continuous-boundary-regression.txt)
and [initial focused regressions](benchmarks/refund-ap80-mixed-continuous-regression.txt)
are retained separately.
