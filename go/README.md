# CatchClaw for Go developers

[Product overview](../README.md) · [简体中文](../README.zh-Hans.md) · [Architecture](../docs/enterprise/architecture.en.md) · [Enterprise plan](../docs/enterprise/README.en.md)

Run the commands below from this `go/` directory. Use the version declared in [go.mod](go.mod) or later. Users who only need a local browser workspace can use a [standalone ZIP](../docs/enterprise/workbench-packages.md).

## Start with a known report

```sh
go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample --check
go run ./cmd/catchclaw-workbench --open
```

The first command reads the ten local reports and prints the fourteen reconstructed cases. It does not start a service. The second starts an empty interactive session. Choose **Guided shift → Start exercise → Run check** and [follow seven steps](../docs/enterprise/guided-shift.md#en) through an ingress change and a supplier rollback. To inspect the 14-case history, select **Load sample** in a separate fresh session. See the [operator guide](../examples/enterprise/workbench/README.md).

The [T-17 timeline](../docs/enterprise/refund-timeline.md#en) uses two private temporary stores of embedded synthetic events. It checks the event index against full replay at each cutoff before returning and cleans up the stores. Run the engine and browser handler tests with `go test -run 'Timeline' ./internal/enterprise/refundreview ./internal/enterprise/workbench`.

The [runtime service](../docs/enterprise/runtime-service.md) hosts real loopback HTTP intake, preflight review and cross-platform correlation using the existing native export contracts. Run the synthetic integration and restart exercise from this `go/` directory with `go run ./cmd/catchclaw-runtime --exercise-demo ../runtime-exercise`.

## Choose an entry point

| Question | Package or command | Contract |
|---|---|---|
| How do I present a report? | [Standalone main](cmd/catchclaw-workbench) and [workbench](internal/enterprise/workbench) | The standalone import graph excludes the general CLI registry. The browser presents the domain output and sends bounded local requests. |
| How do I reconstruct a change? | [Ingestion](internal/enterprise/ingest), [risk](internal/enterprise/risk), [verification](internal/enterprise/verification) | Retain scoped originals, the effective time and when the system learned the facts. A later independent verification can change a recommendation. |
| Can the service resume? | [Dispatch](internal/enterprise/dispatch), [refund stream](internal/enterprise/stream) and [recovery](../docs/enterprise/tenant-recovery.md) | A paused schedule, a restored cursor and a repair conclusion have independent state. Compare against replay before using derived results. |
| How do I check live sources and proposed actions? | [Runtime command](cmd/catchclaw-runtime), [intake](internal/enterprise/livefeed), [preflight](internal/enterprise/preflight) and [correlation](internal/enterprise/crossplatform) | Authenticated source receipts, scoped views, deterministic decision and correlation, separate consumer authority and review history. |
| Which integration should I use? | [Gateway pages](cmd/ingress-sync), [directory pages](cmd/directory-sync), [ticket queue](cmd/ticket-queue) | These are explicit local workflows. Test against synthetic material and review the scope and trust assumptions first. |
| Can another reviewer reproduce the result? | [Offline verification](cmd/profile-review), [limited copy](cmd/review-copy), [recheck](cmd/recheck) and [review summary](cmd/review-summary) | Pin trust separately. Different inputs or a changed grant force a new check or a hold. |

## Full CLI and acceptance

If you maintain the full CLI, build it with an explicit output name. The standalone package above has its own entry point. On Windows use `catchclaw.exe` for the file name.

```sh
go build -o catchclaw .
./catchclaw accept --help
```

The [acceptance examples](../examples/acceptance/README.md) use paths relative to the **repository root** and a full CLI on the path. From this directory, change to the parent first. For local evidence and conditions, consult the [producer contract](../docs/enterprise/producer-coverage.md) and [signed review](../docs/enterprise/profile-review.md).

## Go SDK

The [acceptance engine](pkg/catchclaw/acceptance/engine.go) evaluates claims and the [verifier](pkg/catchclaw/verifier) checks the evidence it understands. The [evidence library](pkg/catchclaw/evidence) preserves stable references. Enterprise packages are internal to the module. Keep source-specific parsing at the adapter boundary. A new workbench analysis must also cover the [module registry](internal/enterprise/workbench/registry.go), actor permissions, input retention, browser presentation and reproducible tests.

## Development and CI

```sh
go test -count=1 -shuffle=on ./internal/enterprise/... ./pkg/catchclaw/acceptance ./pkg/catchclaw/verifier
go vet ./internal/enterprise/... ./cmd/catchclaw-workbench
```

From the repository root, run [browser checks](../docs/enterprise/browser-acceptance.md) and the [named capability tests](../docs/enterprise/capability-audit.md). The [main workflow](../.github/workflows/ci.yml) also runs the full package graph, independent process checks and compatibility fixtures. Keep packaging and a change to the on-disk format independently reversible.

[Security reporting](../SECURITY.md) · [Legal](../LEGAL.md) · [MIT license](../LICENSE) · [Coff0xc](https://github.com/Coff0xc)
