# AP22/#80 continuous mixed refund workload

The earlier [bounded mixed waves measurement](refund-ap80-mixed-next.md)
starts a fixed group of readers and one writer together, then waits at a
barrier. On scale files it may observe only the earlier generation in every
wave. This opt-in local test exercises continuous closed-loop demand on the
same ordinary checked refund query and authorized native append APIs.

## Workload

- Twenty reader workers constantly serve four fixed task/cutoff cases,
  with at most one outstanding read per worker. The case is the worker
  index modulo four. Readers stop issuing requests at 45 seconds or 2,048
  requests per worker, whichever comes first. A cap reached early makes the
  measured workload incomplete.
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
