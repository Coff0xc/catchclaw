# Historical correlation benchmark

From the Go module, run:

```text
go test ./internal/cli -run '^$' -bench '^BenchmarkRiskHistory$' -benchtime 200ms -count 5 -benchmem -v
```

The benchmark uses synthetic CRM inputs and the existing W12 correlation command. It imports the directory, approved tasks and effective permissions from the shared CRM fixture, then adds a synthetic tool call, approval and independent business outcome per operation.

The three additions contain 1, 999 and 9,000 operations. The fixed query at 10:14 UTC returns one operation and checks byte-for-byte output after each later addition. The full query at 10:21 UTC returns 10,000 operations. The late query adds one independent ledger outcome and observes two distinct commits for its operation. All dates are December 20, 2026. Fixture generation and imports run outside the timed operation.

The `command` sub-benchmark measures the risk CLI entry point, including argument parsing, policy authorization and output encoding. The `phases` sub-benchmark reports loading, correlation including directory and permissions assessment, and JSON encoding separately. `B/op` is cumulative allocation per operation. Collect peak process memory separately from the benchmark process on the same machine and record whether fixture generation was included.

Preserve raw output and Go version for each revision. Compare medians of the five samples for each sub-benchmark. The fixed-output SHA-256 and byte length should agree before and after optimization. Link recording and benchmark inputs to [Issue #54](https://github.com/Coff0xc/catchclaw/issues/54) and [Roadmap #28](https://github.com/Coff0xc/catchclaw/issues/28).
