# AP22 Source-directory phase diagnostic / 来源目录分阶段诊断

This independent diagnostic follows the separately recorded three-pair initial-burst comparison. It uses the same two closed, hashed synthetic references and the same new instrumented reader in both arms, exact source `0e4ab7314a20669a22d0f008414a63a002b5be49`, tree `6ee4a34d4cce12f331e2aa3b8137c17e9440de0d`, binary SHA-256 `63f9665542e8a814d744b977c21220e2a0d918b80220bc4444c529b5a9ea91bf`.

The control is the verified 3 GiB packed-base source, SHA-256 `d3712c712241272b4284321bb4ce712fc91be987569f1ac72daff844112fb629`. The candidate is the verified 4 GiB prepared source-header layout, SHA-256 `29efe7fa288b6c8466a7a7f69044b4f1549449cf282e3b0c5184420520d53cfe`. Both new exclusive flushed files used frozen seed 1582236524, 20 readers × 25 tasks, fixed two clocks and ordinary checked complete reports. No timed file pre-read, preload, explicit preparation or OS cache flush. All 1,000 ordered page witnesses matched; every arm retained existing compact, base and tail selections. [Raw A](benchmarks/refund-ap80-source-phases-base.json) · [Raw B](benchmarks/refund-ap80-source-phases-candidate.json) · [Run log](benchmarks/refund-ap80-source-phases-runlog.txt).

| Phase (ms) | A | B |
| --- | ---: | ---: |
| First 20 P95 | 83.8416 | 79.1230 |
| Total 500 P95 | 15.8707 | 15.1861 |
| Source directory read | 3.6788 | 59.2332 |
| Clock prefix | 0.5201 | 0.0000 |
| Original header lookup | 0.0000 | 57.2416 |
| Decode and original checks | 3.1587 | 1.9916 |
| Residual | 0.0000 | 0.0000 |
| Logical seek / next | 428 / 0 | 1 / 427 |

The source read reported much shorter elapsed durations than earlier cold-file samples, which varied up to seconds on the same machine. B's original cursor lookup phase dominated its recorded source read. These measurements are elapsed phases, and mmap access or JSON decoding can include page faults. Recorded zero-duration subintervals reflect the available timer granularity. Source layouts preserve the complete original validations. The initial P95 happened to meet 100 ms in both arms during this diagnostic; the preceding three-pair initial-burst measurements retain their independently recorded higher P95 values and adverse file-size/overall timing. This extra diagnostic is not a replacement for those samples or a new stability claim.

The [runner](benchmarks/refund-ap80-source-phases-runner.txt) additionally checks the non-overlapping phase sum against the original source read. The archive test validates exact frozen tasks, path selection and phase values without opening the large source:

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundAP80SourcePhasesScaleEvidence$' ./internal/cli
```
