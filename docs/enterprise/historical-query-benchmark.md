# Historical correlation benchmark

Run this benchmark from the Go module.

```text
go test ./internal/cli -run '^$' -bench '^BenchmarkRiskHistory$' -benchtime 200ms -count 5 -benchmem -v
```

The benchmark uses synthetic CRM inputs and the existing W12 correlation command. It imports the directory, approved tasks and effective permissions from the shared CRM fixture, then adds a synthetic tool call, approval and independent business outcome per operation.

The three additions contain 1, 999 and 9,000 operations. The fixed query at 10:14 UTC returns one operation and checks byte-for-byte output after each later addition. The full query at 10:21 UTC returns 10,000 operations. The late query adds one independent ledger outcome and observes two distinct commits for its operation. All dates are December 20, 2026. Fixture generation and imports run outside the timed operation.

The `command` sub-benchmark measures the risk CLI entry point, including argument parsing, policy authorization and output encoding. The `phases` sub-benchmark reports loading, correlation including directory and permissions assessment, and JSON encoding separately. `B/op` is cumulative allocation per operation. Collect peak process memory separately from the benchmark process on the same machine and record whether fixture generation was included.

Preserve raw output and Go version for each revision. Compare medians of the five samples for each sub-benchmark. The fixed-output SHA-256 and byte length should agree before and after optimization. Link recording and benchmark inputs to [Issue #54](https://github.com/Coff0xc/catchclaw/issues/54) and [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28).

## Fresh-process corpus

From the Go module, materialize the fixed historical query inputs in a new directory.

```powershell
$env:CATCHCLAW_W26_CORPUS_DIR = Join-Path $env:TEMP ('w26-history-' + [Guid]::NewGuid().ToString('N'))
go test ./internal/cli -run '^TestPrepareHistoricalQueryCorpus$' -count 1 -v
```

The directory must be new. The test retains the import policy, immutable packets, derived index and `corpus.json` with logical byte sizes and the source packet set digest. Build each revision with `go build -trimpath` and run its executable in a new process. Use the same generated policy on each run and set the query cutoff to `2026-12-20T10:14:00Z` for the `eu-demo` / `prod-sim` / `crm-shared` scope. Alternate revisions. Time process start through redirected output and exit, record bytes and SHA-256 for each result, and record disk page cache conditions.

## Run, compare and recover

After importing the synthetic CRM sources, run the historical query from the fixture directory.

```text
catchclaw risk correlate --policy import-policy.json --region eu-demo --environment prod-sim --connector crm-shared --at 2026-12-20T10:15:00Z --history-stats --compare-full
```

The default reader uses derived entries when they match the present source packet set and every entry remains authorized by the current policy. Scope and collection time determine candidates. Unknown collection times stay eligible. Stderr reports the generation and counts when requested. Stdout retains the existing activity report.

- Add `--index=false` to replay the original packet layout. `--rebuild-index` regenerates derived metadata from validated authorized source packets. Existing stores without entries replay in full until rebuilt.
- Add `--reuse-decisions` to retain unchanged activity rows across queries. Each row depends on its calls, approvals, outcomes, timestamps, evidence references and configuration. Changes in policy or rule version reset reuse. Coverage is calculated from the current inputs. Use `--reuse-decisions=false` to compute each row afresh.
- Add `--compare-full` during rollout to compare coverage, effective configuration and every activity row, including reasons and evidence references. The diagnostics identify the first changed field or activity position. A mismatch returns the full reference report, discards reused rows for that scope and keeps the index on full replay for that scope. Rebuilding restores indexed reads and retains the comparison record under `.packet-index-v1`.
- Use `--compare-policy alternate.json` to apply two policies to the same authorized packet set. Stderr includes the shared input reference, the two policy references and the first differing field. An alternate policy that no longer authorizes a packet produces an explicit error instead of evaluating its facts.

`risk behavior` also accepts `--index=false`, `--compare-full` and `--history-stats`. It selects packets by `--known-at` when supplied. Business occurrence and permission checks still use the behavioral cutoff from `--at`. The row reuse switch applies to the existing `risk correlate` report.

The index and reused rows are local, derived files. Source packets are committed first, remain immutable and retain their v1 layout. A missing entry, changed packet metadata, revoked registration or interrupted publication takes the full replay path. The reader checks candidate payload digests. Skipped packets use local file metadata as a change signal. For a store that may have been modified outside the importer, `--compare-full` also audits all source payloads against any intact prior digest. A missing or corrupt derived file can be rebuilt without changing source bytes.
