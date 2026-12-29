# Running continuous local projections

CatchClaw's runtime service receives explicitly authorized evidence on its
numeric loopback HTTP listener. Its background preflight worker can fold
already committed evidence into a durable scoped checkpoint while no review
requests are running. The worker does not send network requests to sources or
make business decisions. Source authorization, independent evidence freshness,
coverage and proposed actions are checked again at review time.

The independent asset worker processes registered directory and typed asset
inventory receipts into the [asset center](runtime-assets.md). It uses the same
durable receiver, advances one bounded segment per selected scope, and needs no
browser or asset query to make progress. Both workers can run concurrently by
interleaving their independently scheduled, bounded transactions.

The correlation worker advances the [cross-platform receipt index](runtime-correlation-index.md)
for registered mappings without materializing results. It shares source
checkpoints between mappings and has an independent schedule.

## Configuration

Provision a private workspace using `catchclaw-runtime --init-field DIR
--registration FILE` with the tenant operator's explicit field registration,
or use `--init-demo DIR` to exercise synthetic evidence. In either registration
or the generated runtime config, the following optional settings enable
background processing. For an existing workspace, preserve the remaining
fields and increment `revision` before atomically replacing the config file.

```json
{
  "snapshot_limit": 0,
  "background_preflight_interval_ms": 250,
  "background_preflight_batch_limit": 64,
  "background_asset_interval_ms": 500,
  "background_correlation_interval_ms": 750
}
```

The interval is 100 through 600000 milliseconds, or zero to disable background
processing. Omission is equivalent to zero. The worker walks the registered
scopes in order, wraps around to the first scope, and processes at most one
transaction per interval. The batch limit is 1 through 128, with zero or omission
using 128. Receipt bytes and observation counts retain the existing request
segment constraints. The explicit bounded snapshot mode (`snapshot_limit > 0`)
cannot be combined with an enabled worker. Legacy configurations without these
fields retain their previous behavior and config digest.

The asset interval independently accepts 100–600000 milliseconds or zero
to disable it. It can coexist with bounded snapshot mode. It rotates only
through scopes that contain a registered inventory source and remembers the
durable prefix across restart. Its maximum segment is 128 batches subject to
the existing byte and record budgets.

The correlation interval accepts 100–600000 milliseconds or zero to disable
it. It requires `snapshot_limit=0`, rotates across registered root mappings
and processes at most one bounded segment per interval. A consumer needs
both `operations` and `correlate` and authorization for every scope of a
mapping to see its root-specific progress.

Start a single process per private state directory. For example, on a system
where CatchClaw was installed on the executable search path:

```sh
catchclaw-runtime --config /srv/catchclaw/config.json --state /srv/catchclaw/state --listen 127.0.0.1:8080
```

As an example Linux service definition for an existing dedicated local
`catchclaw` account and installation, use the following systemd unit. The
operator must set the actual binary and workspace paths, provision the
directory with access for that account alone, and place the configuration
and two matching state files in the correct paths.

```ini
[Unit]
Description=CatchClaw governed local runtime
After=local-fs.target

[Service]
Type=simple
User=catchclaw
Group=catchclaw
WorkingDirectory=/srv/catchclaw
ExecStart=/usr/local/bin/catchclaw-runtime --config /srv/catchclaw/config.json --state /srv/catchclaw/state --listen 127.0.0.1:8080
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/srv/catchclaw/state

[Install]
WantedBy=multi-user.target
```

Use the same command with Windows paths in an operating-system supervisor
running as a dedicated account in a restricted NTFS directory. The Go runtime
is a foreground application supporting graceful shutdown on its normal signal
and cancellation paths. Service-manager installation and service account
configuration are platform-specific operator responsibilities.

## Health, readiness and scoped telemetry

- `GET /healthz` checks the currently readable and accepted service configuration.
- `GET /readyz` checks the accepted configuration, required control store
  metadata (including audit, request bindings and admissions), durable
  receiver metadata and incremental checkpoint metadata when enabled. The
  durable metadata checks also require the exact instance identities accepted
  when the paired control and receiver stores opened. Missing or changed
  instance metadata yields a fixed `503 runtime_unavailable` even if the
  previously accepted configuration remains readable. Scoped operations report
  `503 operations_unavailable` for the same condition. The health endpoint
  continues to describe the accepted configuration.
  Once the readiness metadata checks finish, the probe reads the bounded
  operator configuration again and requires the same accepted revision and
  canonical digest before reporting ready. A changed file can be adopted and
  checked by a subsequent probe. Both endpoints return only a status on
  success or a fixed error code on failure. A ready process can still hold
  an individual review pending evidence.
- `GET /v1/runtime/operations` requires a valid consumer bearer credential,
  consumer identity, generation and an explicit `operations` capability.
  It returns only the scopes granted to that consumer. Grant this capability
  at initial registration or with a properly rotated consumer generation.

Example operations response shape with illustrative synthetic values:

```json
{
  "schema": "catchclaw.runtime-operations/v1",
  "config_revision": 3,
  "runtime_started_at": "2026-01-01T11:55:00Z",
  "review_writes_ready": true,
  "background_enabled": true,
  "interval_ms": 250,
  "batch_limit": 64,
  "scopes": [
    {
      "scope": {"environment": "lab", "connector": "refunds"},
      "captured_at": "2026-01-01T12:00:00Z",
      "checkpointed_batches": 248,
      "pending_batches": 16,
      "relevant_sources": 7,
      "blocked_sources": 0,
      "oldest_active_receipt_at": "2026-01-01T11:59:50Z",
      "fresh": true,
      "worker": {
        "last_attempt_at": "2026-01-01T11:59:59Z",
        "last_completed_at": "2026-01-01T11:59:59Z",
        "result": "advanced",
        "applied_batches": 64,
        "attempts": 4,
        "failed_attempts": 0,
        "total_applied_batches": 248
      }
    }
  ]
}
```

Treat `checkpointed_batches` and `pending_batches` as durable receiver counts
for the preflight projection from currently active registered sources. An
inactive source counts toward `blocked_sources` and its prior receipt
positions are withheld. Freshness is true only when every relevant source
is active, sequence coverage has no gap, and the oldest relevant received
batch meets the age bound. A scope with no preflight-relevant sources has zero
counts and is not marked fresh. An idle worker can have no pending batches or
be waiting for a source gap, unreceived batch, or current source authorization.
Use `blocked_sources` and `pending_batches` to distinguish these conditions.
The optional worker object reports the latest attempt and in-process counters
(`advanced`, `idle` or `failed`). Each operations response also includes the
accepted `config_revision` shared by its scoped results and the UTC
`runtime_started_at` recorded when this local service opened. Use these fields
to identify a configuration change or service restart when in-process worker
counters reset. The durable checkpoint survives either event. The public
health and readiness probes each return the single `status` field on success.
The associated receiver and review transactions also require their opened
instance identities. An operator who encounters an instance mismatch should
stop the process and reconcile the matching control and receiver files using
the approved backup procedure. The checks preserve original receipts and
require neither a new identity nor a state migration.

`review_writes_ready` is a service-wide boolean available only to an authorized
operations consumer. It checks the accepted control revision, required control
metadata and remaining audit write capacity in one bounded metadata read. It
can be false when the audit store reaches `max_audit_entries` and new reviews
return HTTP 503 with `audit_unavailable`. `/readyz` continues to report the readable
store as ready, so the existing authorized audit history remains available for
reconciliation. Missing required control metadata fails readiness with its
fixed error. A later authorized configuration revision can increase audit
capacity within the existing limit. Preserve the original receipts and recheck
the accepted revision and boolean. This field indicates the ability to record
another review at the observed instant; each request still uses its own
authorization, evidence and decision gates. The response provides no service-wide
receipt counts, remaining quota, sequence or original receipt contents. Older
services may omit this field; a missing field conveys no write readiness.

`review_writes_ready` 是仅授权运维消费者可读取的实例级布尔值。一次有界元数据读取检查
已接纳的配置修订、必需的控制元数据和审计写入容量。审计库达到 `max_audit_entries`
时该值为 `false`，新核对返回 `audit_unavailable`，历史审计仍可按当前授权读取。
此时 `/readyz` 继续确认可读存储就绪；必需控制元数据异常时就绪接口返回固定错误。
由获准运维人员在支持的上限内发布新配置修订后复查，并保留原有回执。布尔值仅表示
观察时点的核对写入条件；具体核对仍须验证授权和证据。该字段省略于旧服务，缺失时
无法确认写入就绪。它不提供实例级回执数量、剩余配额或序号。

The extended response also returns `asset_background_enabled`,
`asset_interval_ms`, and a nested `asset` object per authorized scope. It
contains `through_batches`, `pending_batches`, `index_ready`, `complete`,
`classification_rule_digest`, relevant and blocked source counts, freshness,
and the optional asset worker counters. Asset readiness is distinct from
coverage; an indexed directory does not establish that its producer reported
every deployed asset. Inactive source batch positions and worker statistics
which would include inactive sources are withheld. `/readyz` checks the
asset index metadata alongside the receiver and control stores.

When at least one mapping is authorized to the operations consumer, the
response also includes `correlation_background_enabled`,
`correlation_interval_ms` and `correlations`. Each permitted root includes
required and blocked source counts, index progress and freshness with the
optional worker statistics. Inactive-source positions are excluded and
statistics that could expose a previous grant window are withheld. Readiness
checks mapping checkpoint metadata in incremental mode.

When a required preflight source authority is inactive, the worker
statistics for its scope are withheld. A new same-scope source grant permits
the durable positions to be reported again. The response rechecks relevant
source grant windows immediately before publication. An expiry or activation
after the progress capture returns HTTP 409 with `source_authority_changed`;
the operator can request a fresh capture.

If the config file is malformed, rolled back, or cannot be jointly accepted by
the two stores, the worker holds and protected endpoints return an unavailable
response. No raw source details, business values, credentials, filesystem paths
or other scopes' metrics are included in operations responses. Keep bearer
credentials out of shell history, logs and monitoring labels.

## Pause, recover and verify

1. To pause background work set `background_preflight_interval_ms` to zero in a
   new config revision. Confirm service readiness with the readiness probe and
   check the exact accepted `config_revision` using the authorized operations
   endpoint. Scoped review requests use the bounded incremental path. Set
   `background_asset_interval_ms` to zero to pause asset index advancement;
   authorized asset queries can still advance the bounded index themselves.
   Set `background_correlation_interval_ms` to zero to pause background
   association indexing; authorized correlation queries can still advance it.
2. For a backup stop the runtime and evidence producers, reconcile the latest
   independently recorded receipts, and preserve both matching databases
   (`runtime-events.db` and `runtime-control.db`) with the corresponding
   config. The receiver-owned checkpoint is transactionally committed with its
   indexes. It may be rebuilt from original receipts after an older compatible
   binary writes the database.
3. Restart with the same matching files and current justified authorization.
   An enabled worker continues from durable source positions. Expired grants
   and interrupted sequences hold scoped processing until evidence and source
   authority are restored. A cold or incomplete checkpoint cannot allow a
   request by itself.
4. Inspect scoped operations metrics and verify preflight results against
   independent source evidence. Checkpoint progress is not evidence freshness,
   proof of authorization, an admission ticket, or a customer action.

The service currently uses one event-store writer per local instance. Deploy
separate tenant/region instances with their own matching state and credentials.
No shared-database replica or remote-network listener is introduced by the
background worker.

## Reconcile a restored copy before resuming / 恢复副本对账

A healthy `/readyz` response confirms the configuration and local stores can
be used. An older coordinated backup from the same instance can also be
healthy. Keep the independent recovery references outside the backup directory
so that the backup cannot replace its own acceptance criteria.

1. At the agreed stop point, pause source delivery and new reviews. Resolve
   in-flight acknowledgements, then retain the current authorized tenant,
   region and configuration revision. Collect each authorized producer's last accepted
   sequence and original received time from the producer's separate receipt
   history. Record the review receipts already returned to the relevant
   consumers, including the receipt ID, subject, decision, result reference
   and snapshot generation. Record scope and stop time. Protect these
   references with the same retention and access rules as the original
   evidence.
2. Shut down the runtime gracefully. Copy
   `config.json`, `state/runtime-control.db` and `state/runtime-events.db`
   from the same stopped instance to a private backup location. Keep the
   original files and source history. Restore the backup into a fresh private
   directory and use the matching supported runtime executable. The
   operational backup remains protected and unmodified during the rehearsal.
3. Start the restored copy on a separate numeric loopback listener with source
   delivery and external control points disconnected. Check `/readyz`, then
   apply current valid authorization and query `/v1/runtime/status` with each
   necessary scoped consumer. Compare `tenant_id`, `region`, `config_revision`,
   `generation`, each source's `last_sequence` and `last_received_at`, and
   inspect `gap`, `active` and freshness against the independent source
   history. Compare the available `/v1/runtime/audit` entries to the
   independently retained review receipts. If the recent page is truncated,
   follow `/v1/runtime/audit/page` continuations until the walk ends (see the
   [audit paging contract](runtime-service.md#审计历史分页--audit-history-pagination)).
   Audit visibility is personal and scope-restricted. Inaccessible history
   requires separate approved evidence to reconcile. If configuration or the
   process changes, repeat the walk with current authorization.
4. For the controlled rehearsal, retry a retained original producer payload
   and sequence while its grant is current. Expect `replayed` with the
   original `sequence` and `received_at`. Compare relevant scoped review
   results in the isolated copy with the independently established current
   facts, including a denied or held result after a withdrawal. Rereview adds
   a receipt, so preserve the pre-rehearsal audit comparison separately.
5. Hold the production switch if receipts are missing, a source is ahead of
   its restored head, a review cannot be independently checked, or current
   authorization cannot be applied. Reconcile authorized missing evidence
   with its original sources before resuming. Record the measured outage,
   unreconciled source/receipt count, restore and validation duration, and
   operator decision. Release and deploy according to the applicable
   environment's RPO/RTO and change-control process.

`/readyz` 成功只确认配置和本地存储可用。同一实例的较旧整套备份也可能通过该检查。
先暂停来源投递和新复核，确认在途回执后，从各来源及消费者的独立历史保留序号、接收时点、
复核回执及租户、区域、配置修订和授权范围。停服后从同一实例备份配置及两份数据库。在新私有目录
使用匹配版本启动副本，隔离来源投递及实际业务控制点。以当前授权逐范围核对
`/v1/runtime/status` 的源序号、时点、缺口和代数，以及 `/v1/runtime/audit` 中原复核
回执。最近回执截断时可用 `/v1/runtime/audit/page` 逐页核对；不可见记录仍要用独立获准记录对账。
复投同一已收原件时应保留原序号及接收时点；独立复算最新事实（包括撤权后应拒绝的情形）。
对账不一致、当前授权缺失或仍有未接收的原件时，保持停用并记录待核项。实际复核只在隔离
副本写入，原备份及来源回执继续保留。记录停机时长、待对账项、实际恢复及验证耗时和操作决定。

## Local regression verification

Run from the repository's `go` directory:

```sh
go test ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./cmd/catchclaw-runtime -count=1
go vet ./internal/enterprise/livefeed ./internal/enterprise/runtimeapi ./cmd/catchclaw-runtime
go test -mod=readonly -count=5 -v -run '^TestRuntime(OperationsReviewWriteReadiness|ReadinessRequiresControlStoreMetadata)$' ./internal/enterprise/runtimeapi
```

`TestBackgroundPreflightCheckpointRecovery` compares a synthetic 270-batch
checkpoint with full replay, resumes from three committed batches after
restart, and tests gap/cancellation and repeated advancement. The HTTP-level
`TestRuntimeBackgroundOperationAndRestart` verifies bounded worker progress
without issuing review requests, shutdown and reopen, operations scope
authorization with an operations-only consumer, configuration failure and
pause/resume. The HTTP test checks that the accepted revision changes on
reload, the service start time changes on reopen, durable progress survives,
and both public probe bodies retain their existing shape. The field browser
regression checks explicit opt-in, loopback origin, consumer scope and
review-only access. These are local synthetic checks.

`TestRuntimeOperationsReviewWriteReadiness` uses the actual loopback HTTP
service with an audit capacity of one. The first review creates its durable
receipt, the operations boolean becomes false, further review attempts fail,
and the original receipt and public readiness responses remain available.
Restart preserves the exhausted state. An authorized new configuration and
another restart restore write readiness while retaining both original
receipts. `TestRuntimeReadinessRequiresControlStoreMetadata` checks missing
audit, request-binding and admission buckets, plus the admission marker, in
test-owned local stores. Each readiness and operations response returns its
fixed error without exposing internal details. These checks are local synthetic
evidence; independent operational observations and capacity acceptance remain
separate gates.

`TestBackgroundAssetIndexFairRecoveryAndReplay` independently advances 400
synthetic batches across two sources without asset queries and compares the
result with raw replay. It checks cancellation, restart, fair source progress,
concurrent readers, repeated evidence, withdrawal, and isolated scopes.
`TestAssetBackgroundWorkerAlongsidePreflight` sends 270 directory batches and
six preflight source batches through HTTP, checks both interval orderings,
separate pause and restart, scoped telemetry, and revoked source visibility.

The correlation worker regression verifies 275 task-source batches, two
registered mappings sharing source positions, independently timed preflight,
asset and correlation workers, restart, pause, resume, source withdrawal
and consumer scope/capability boundaries.

`TestRuntimeStoppedBackupRestoreReconcilesIndependentReceipts` runs the local
HTTP service against ten synthetic sources, retains producer and review
receipts outside the copied state and takes two stopped copies around a late
withdrawal. Both copies reach readiness. The older copy fails independent
source and review reconciliation, while the current copy preserves all source
heads and both original review receipts, returns the original acknowledgement
on exact replay, and independently recomputes the denied review. The original
instance retains its earlier audit after the separate restore rehearsal. This
is a single-host synthetic stopped-copy recovery test; field RPO/RTO, actual
failover, multiple machines and independent customer data have separate gates.

`TestPreflightOperationsSourceWithdrawal` uses a real local synthetic HTTP
service and an operations-only consumer. It confirms active checkpoint and
pending counts, withdrawal redaction after another worker attempt, reopen
and same-scope source renewal. `TestPreflightProgressSourceExpiry` covers
the exact expiry boundary, preserved durable historical work accounting and
the review hold without evidence reads. `TestPreflightOperationAuthorityWindow`
checks expiry and activation between capture and publication, including
unrelated source scopes.
