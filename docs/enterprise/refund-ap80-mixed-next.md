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
the timed waves.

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
