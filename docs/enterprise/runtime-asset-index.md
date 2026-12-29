# Runtime asset inventory and temporal queries

The local receiver derives asset inventory from accepted, registered agent
directory exports and AI asset inventory exports. The projection is stored in
the existing event database beside its independent preflight checkpoint.
Each asset is identified by a hash of tenant, region, connector scope, producer
identity and native asset identity. Identical names reported by separate
producers remain separate assets. The reported type and derived classification
remain traceable to their source observation and original source run.

## Effective and receiver-known time

The asset query takes an effective cutoff (`at`) and a receiver-known cutoff
(`known_at`). For each source-local asset it selects the latest eligible
observation whose observed time is at or before the effective cutoff and whose
receipt time is at or before the receiver-known cutoff. Ties use receipt time,
receipt generation and observation identity. All cutoffs default to the
current receiver capture time. Future cutoffs are rejected.

A late observation can change a historical effective view when the known
cutoff includes its receipt. Repeating an identical observation in a later
export preserves its first accepted receipt and original witness. Omitting an
asset from an export is not proof that it was deleted. An explicit inventory
observation with lifecycle `retired` remains visible as such.

## Index progress and pagination

The receiver validates each indexed batch against its registered binding,
sequence chain and original stored receipt, then commits observations and
source checkpoints in one transaction. Each query advances at most 128
pending receipts, subject to a 4 MiB and 2048 observation segment budget.
A single larger admitted receipt can be processed within the receiver's
existing maximum receipt bounds. The first producer rotates after each
committed segment to prevent a high-volume source from continually deferring
other sources in the same scope.

The response supplies `index_ready`, `pending_batches`, per-source
`indexed_through` and coverage. While the active, gap-free sources' index
is catching up, it returns no assets. Repeat the same query to advance until
`index_ready` is true. The index checkpoint survives process shutdown,
restart and ordinary source or preflight writes. An older or unaware writer
invalidates the derived index's transaction marker, after which queries
rebuild in a fresh namespace from preserved original receipts. The
classification rule digest is included in the namespace and response.
Changing the projection rules rebuilds the index under their new digest.
Both ordered pages and exact asset lookups also validate the selected derived
row's checksum, current tenant, region, scope, registered source, source-local
asset identity, and reported observation references before publication. The
v2 derived layout (`livefeed/assets/v2`) additionally stores the original
source receipt sequence in each checksummed version. The historical reader
resolves the source and sequence to the durable receipt, checks its recorded
run digest, and verifies that the source run, receipt generation and received
time agree with the selected asset version. It reads receipt metadata directly
from the current read transaction. The original batch bytes are validated at
index advancement. The receipt sequence must also remain within the verified
indexed position and current head of the registered source. An inconsistent
derived row makes the page unavailable.

On an existing v1 store, the first v2 query advances a separate index from the
preserved source receipts, using the same bounded catch-up and incomplete
result behavior. The v1 derived namespace and underlying receipts stay in
place. Returning to the previous reader or writing with an older index writer
invalidates the other layout's transaction marker and causes a fresh rebuild
on the next read. Asset IDs, generation values, effective/known cutoffs,
observation times, payload budgets and the public JSON shape are preserved.
At the runtime HTTP boundary an unavailable derived page returns the existing
`asset_inventory_unavailable` error.

The default page size is 50, with an upper limit of 200 assets and a 2 MiB
asset payload budget per page. Results are ordered by source-local asset ID.
To continue use `next_after` as `after_id`, retaining both cutoffs and the
original generation. A receiver generation change requires restarting the
query. Start a new query after a classification-rule change or service
upgrade. The bounded history search reports `query_budget_exceeded` and
`complete: false` if it cannot resolve the requested historical view within
its work budget. A continuation is always a visible asset ID.

The [source-local asset version history](runtime-assets.md#资产版本历史--asset-version-history)
uses the same v2 version index and durable receipts. It visits the selected
asset's source-local versions in reverse key order under the same two cutoffs.
History continuations pin the exact target, both cutoffs, receiver generation,
configuration revision and visible version anchor. The feature preserves the
existing durable schema and original receipts, and uses the same bounded
derived-index catch-up as the ordinary inventory query.

`complete` describes the scope's currently authorized, unbroken and indexed
receiver coverage with at least one receipt known by the requested cutoff for
each registered inventory source. This does not certify that a producer's
reported inventory exhausts all assets in the organization. With no registered
inventory sources, no receipts, expired or revoked producers, a sequence gap,
or a receiver-known cutoff that predates initial intake, coverage remains
incomplete. Revoked, expired and interrupted sources contribute no assets or
pagination identifiers. Inactive source positions are omitted from the
reported historical position fields. Source timestamps describe accepted
evidence freshness. They do not infer the actual deployed state.

Only the local operator's registered producers supply evidence. The index
does not discover external services or initiate collection. A consumer must
have an active grant for the selected scope at the runtime API boundary.

## Local verification

From the repository's `go` directory:

```sh
go test ./internal/enterprise/livefeed -run TestAsset -count=1
go test ./internal/enterprise/livefeed -count=1
go vet ./internal/enterprise/livefeed
```

`TestAssetIndexBitemporalRecoveryAndSourceIsolation` verifies accepted
receipts beyond the old 256-batch raw snapshot bound, checkpoints after
128 receipts, process restart and resumption, effective and known-time
queries compared with a full receipt replay, duplicate observations,
fixed-generation pagination, source-local identity, isolated scope access,
interrupted sequences, source grant revocation and expiry, and rebuilding
after an unaware writer. `TestAssetAndPreflightIndexesPreserveEachOther`
verifies that both indexes retain their durable progress across each other's
transactions. `TestAssetPagesRejectInconsistentDerivedIdentity` checks ten
checksum-valid but semantically inconsistent derived rows, including a valid
run hash from an older receipt, two incorrect receipt sequences, a mismatched
receipt generation and a mismatched receipt timestamp. Both query paths reject
each invalid row. Fresh index replay restores the original typed and legacy
directory assets after each tested transaction-marker invalidation.
`TestAssetReceiptLineageLayoutMigration` uses typed and legacy source receipts
with a late correction to reconstruct the preceding v1 on-disk layout,
reopens the database, and compares both query paths at both known-time cutoffs
with an independent original replay. The test repeats after another restart
and an older-writer transaction, checking exact original receipt, run, event,
batch and v1 namespace byte digests. The regressions use locally synthesized,
registered evidence.
## Same-store query measurement

`TestAssetIndexQueryMeasurement` uses 1,000 separately accepted single-record
batches across two registered inventory sources, one durable store and stable
effective/knowledge cutoffs. It compares the first 50 assets against an
independent oracle that re-reads and projects each original receipt, verifying
row equality for every query. Intake and eight bounded catch-up segments are
timed separately. Each trial performs 50 reads in each mode; execution order
alternates to reduce ordering effects.

Windows amd64, Intel Core i7-11800H (8 cores, 16 logical processors), Go 1.27.3.
Measurements taken 2026-12-27 on the development machine, in the presence of
other development activity. Times are average per read within each trial.

| Trial | Indexed first page | Replay first page |
|---|---:|---:|
| 1 | 1.218738 ms | 76.152302 ms |
| 2 | 1.061072 ms | 108.698436 ms |
| 3 | 1.100986 ms | 72.019788 ms |
| 4 | 1.065900 ms | 63.160732 ms |
| 5 | 0.926450 ms | 60.346154 ms |
| Median | 1.065900 ms | 72.019788 ms |

The indexed median is approximately 67.6 times faster in this workload.
Intake took 5.518271 s and index catch-up 312.5762 ms across eight segments.
The first indexed page after reopening the database took 1.6109 ms.
All 250 read pairs returned the same expected 50 rows. The result applies
to the asset catalog, one local reader, warm OS caches and 1,000 receipts.
The million-event cold-query, 20 concurrent reader gate in #80 remains
independent and open.

Reproduce from `go` on a privately controlled development machine:

```sh
CATCHCLAW_ASSET_BENCH=1 go test -count=1 -v -run '^TestAssetIndexQueryMeasurement$' ./internal/enterprise/livefeed
```

On Windows PowerShell set `$env:CATCHCLAW_ASSET_BENCH='1'` before running the
same Go command. The test creates its own temporary synthetic database.
