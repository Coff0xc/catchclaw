# AP22 read snapshot release / AP22 提前释放只读事务

[#80](https://github.com/Coff0xc/catchclaw/issues/80) · [Durable append diagnostics](refund-ap80-append-phases.md) · [Compact seal scale comparison](refund-ap80-compact-seal-scale.md)

The earlier paired continuous workload showed 173.2230 ms write P95 and a first write of 1906.0540 ms. The bbolt counters include filesystem synchronization and page allocation. Active read transactions can also prevent reuse of older pages and delay a remap when the file grows. Previously the ordinary refund query held its bbolt `View` through pure report evaluation and any independent full replay comparison, even after it had decoded all required evidence.

The ordinary query now completes the authoritative source selection, two cutoffs, gap checks, event or packed relationship verification and optional full-replay input collection within a single read transaction. Its inputs are decoded Go values, including owned JSON messages, or references to an immutable decoded source window. The query closes the read transaction before performing report evaluation and comparison. The returned generation and reports still bind to exactly that single checked snapshot, even if another writer commits before evaluation completes. Existing synchronous commits, persisted freelist, index checks and recovery formats retain their semantics.

`QueryTiming.ReadTransaction` (`read_transaction_ns`) reports elapsed View entry through release, including lock wait and read selection. This interval excludes the subsequently measured `evaluation_ns`. Source and relationship timings are still subsets of the read phase. Historical archives that lack this optional field continue to decode.

## Local verification / 本地实际验证

The [raw test output](benchmarks/refund-read-transaction-release-fixtures.txt) uses a small synthetic fixture with 128 pre-existing runs. Four reading modes (event, ordinary packed, segment and incremental row reuse) captured exact old-generation selected and full-replay inputs, released the read transactions and committed a real authorized withdrawal. The new generation then visibly reflected the withdrawal. The original database was closed before evaluating all four old inputs. Their complete reports still matched the original event and full-replay report, and a read-only reopening independently observed the new committed generation.

The targeted test also paired 24 alternating groups, with 12 queries in each arm per group. Both arms use the same warmed source fixture, identical historical task and cutoff, evaluator and selected report. The control evaluates inside the read transaction, while the candidate calls the production query. Every complete result matched the original witness; all read transactions were closed after each operation.

| Actual local measurement | Control | Candidate |
| --- | ---: | ---: |
| Checked queries | 288 | 288 |
| Sum of measured read-transaction time | 102.7502 ms | 70.5335 ms |
| Sum of evaluation measured outside the View | 0 ms | 29.2607 ms |

The observed read-transaction hold-time sum decreased by 31.4% in this run. Individual groups vary, including groups with longer candidate intervals, and the local timer can report zero for short phases. Other local fixture preparation shared the host. The data establish earlier read-transaction release and exact historical results; they do not establish the durable-write P95 improvement of a larger continuous workload or the 100 ms acceptance target. No storage configuration, source corpus or write cadence was changed for this comparison.

本次变更将已解码的证据和全量回放输入从只读事务中安全移出，分析器不再占用 bbolt 读快照。四条查询路径在新一代持久提交、关闭原库之后仍与原代完整报告一致，重新打开后确认新一代已正确持久化。小型同机对照中读事务持有总时间下降 31.4%；持续持久写入和冷启动尾延迟仍需独立规模复测。

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefund(ReadInputsSurviveCommitAndClose|ReadTransactionHoldComparison|PhaseEventFallbackAndReplay)$' ./internal/enterprise/stream
```
