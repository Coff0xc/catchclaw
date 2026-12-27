# Durable cross-platform correlation projection

The receiver can evaluate a registered cross-platform mapping from a durable
projection of the original accepted task, invocation and outcome receipts.
This projection shares the event database with the independent preflight and
asset indexes. It does not increase the raw snapshot extraction limit.

Each source has its own durable checkpoint and receiver-known receipt prefix.
The query reads the latest prefix known by the requested cutoff, including
its sequence count, quality and sampling status. Observations are indexed by
effective time and receipt time with the original source run, sequence,
observation identity and ordering. A repeated observation retains its earliest
receipt. The existing association evaluator still resolves independent mapping
revisions, family and delegation edges, invocation ambiguity, event conflicts
and business outcome attribution.

A correlation query advances at most 128 receipts per checkpoint transaction,
within the 4 MiB and 2048 observation segment constraints. A single admitted
receipt can use the receiver's existing maximum receipt allowance. A pending
checkpoint cannot publish a linked result. The reader selects only the
required, currently authorized sources and their mapping-effective time
windows. A source gap retains the already received evidence as a pending
correlation. Inactive sources disclose no historical receipts or citations.
Authorization and source state are checked again before checkpoint commit and
report return.

A known-time query can differ before and after a late observation is received.
A durable receipt prefix includes the timestamp of the first omitted receipt,
so a ready projection cannot omit a receipt already known at the selected
cutoff. Result attribution uses the original domain evaluator.

The selected time-window read has a 16384 observation scan and 16 MiB index
payload budget shared by all required sources. Exhaustion returns a pending
report with `projection_budget`, rather than linking a truncated set of
evidence. This is a bounded source/time index, so queries spanning many unique
observations across a wide historical window may require more selective
registration or future entity-level projection.

Derived indexes preserve one another across known writer transactions. An
unaware writer invalidates the correlation index transaction marker. It is
then rebuilt in a new namespace from the original receipts. Ordinary restart
retains the committed source checkpoints and resumes the next segment.

The receiver also exposes mapping-scoped `AdvanceCorrelation` and
`CorrelationProgress` operations. The first advances one bounded checkpoint
segment, and the second reads the current metadata only. Neither reads
observation result rows nor builds an association report. The runtime scheduler
can use them to maintain shared source positions independently of viewer
requests. Progress is an aggregate of currently active required sources,
including pending and checkpointed receipt counts, blocked-source count and
receipt freshness. The caller must apply the registered mapping and current
consumer authorization when publishing these metrics.

## Runtime API and browser desk

For normal `snapshot_limit=0` service configurations, `POST /v1/runtime/correlate`
automatically uses the durable index. The existing result schema gains an
`index_progress` object describing the applied, pending and checkpointed
receipt batches, index readiness and query budget. The review receipt binds
the entire result, including this object. Current consumer and all required
source authorizations are checked before publication. A request with explicit
positive `snapshot_limit` retains the raw bounded evaluator and does not
report index progress.

In the bilingual [runtime desk](runtime-workbench.md), choose Cross-platform
correlation and the registered root task. Review the progress separately
from the chain evidence and independent business outcomes. A pending index
indicates recoverable catch-up; the operator can submit another review at
the same two cutoffs. A history-budget hold calls for narrower evidence
cutoffs. The full raw scope snapshot reported by the source status page can
remain incomplete while a specific indexed correlation is complete.

Enable `background_correlation_interval_ms` in the runtime or field workspace
configuration to advance registered mapping checkpoints without browser
reviews. The interval is independently scheduled and supports pause, restore
and authorized metadata-only progress. See [runtime operations](runtime-operations.md).

## Verification

From the repository's `go` directory:

```sh
go test ./internal/enterprise/crossplatform ./internal/enterprise/livefeed -count=1
go test ./internal/enterprise/crossplatform ./internal/enterprise/livefeed \
  -run 'TestDurableCorrelation|TestCorrelation|TestProjected' -count=3
go vet ./internal/enterprise/crossplatform ./internal/enterprise/livefeed
```

The independent local fixtures compare the projected evaluator with the
existing raw evaluator, and compare a 306-receipt history beyond the old raw
snapshot boundary with full original receipt replay. The regressions cover
bounded catch-up, restart, duplicate observations, gap and recovery,
late conflicting observations, historical knowledge, inactive source
redaction, incompatible writer detection, coexistence of three indexes,
consumer expiry before checkpoint commit, and exhausted query budgets.
