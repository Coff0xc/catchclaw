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

The default page size is 50, with an upper limit of 200 assets and a 2 MiB
asset payload budget per page. Results are ordered by source-local asset ID.
To continue use `next_after` as `after_id`, retaining both cutoffs and the
original generation. A receiver generation change requires restarting the
query. Start a new query after a classification-rule change or service
upgrade. The bounded history search reports `query_budget_exceeded` and
`complete: false` if it cannot resolve the requested historical view within
its work budget. A continuation is always a visible asset ID.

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
transactions. The regressions use locally synthesized, registered evidence.
