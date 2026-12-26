# 退款预执行的增量复核 · Incremental refund preflight

[#314](https://github.com/Coff0xc/catchclaw/issues/314) · [本机服务 · Local service](runtime-service.md) · [判定规则 · Review rules](preflight.md) · [接收端 · Receiver](../../go/internal/enterprise/livefeed/preflight.go) · [历史核对 · History checks](../../go/internal/enterprise/preflight/checkpoint.go)

## 中文

同一连接器已经接收 2,074 批，最新 256 批里只有账本。如何确认一笔 60 元的退款仍在 100 元授权内？接收器按来源序号补齐历史，核实原始调用、独立到账和当前授权。合成样例中同一笔 40 元交易重复出现，只计一次。60 元可通过，60.01 元超额。迟到的撤权即使业务时间更早也会阻止放行。

在仓库根目录运行下列命令。测试在临时目录构造合成证据，不需要客户连接、账户或运行服务。

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestPreflight' ./internal/enterprise/livefeed
go -C go test -mod=readonly -count=1 -v ./internal/enterprise/preflight
go -C go test -mod=readonly -shuffle=on -count=2 ./internal/enterprise/livefeed ./internal/enterprise/preflight
```

### 操作与结果

1. 在本机服务中，默认 `snapshot_limit=0` 让预执行按请求追平。显式设置 1–256 可切回原有有界快照判定。原始快照仍最多 256 批、16 MiB，截断时 `complete=false`。跨平台关联仍要求完整证据。切回旧判定不会删除收据或重置消费序号。
2. 每次请求最多新处理 2,048 批、32 MiB 或 16,384 条观察，以先到者为准。每段最多 128 批、2,048 条、目标 4 MiB，较大的合规单批可以独占一段。段与段之间释放写锁。超预算返回 `hold / checkpoint_pending`，在当前授权下用同一提议重试可从已提交序号继续。没有常驻后台计算。积压持续超过处理能力时会一直挂起。
3. 如有 `source_gap`，从接收器要求的下一序号起补发至已见缺口末尾。原样重投保留初次回执。来源撤销、到期或缺证时不能放行。一次判定另有 16 MiB 的原件回读预算，超出返回 `hold / witness_budget_exceeded`。反复重试相同证据不能减少这部分大小。
4. `coverage` 逐源列出已处理到的 `through_sequence`、当前业务窗口 `current_sequence`、最后接收时刻和收据前缀摘要。`evidence` 只列当前窗口和相关历史见证，可能少于历史批数。原始报告、收据和首次接收时刻保持不变。两条路径绑定的证据表示不同，判定 ID 可以不同。只有当前授权和来源仍有效时才能发布。结果不预留额度，不执行退款，也不保证多笔并发申请可同时兑现。

### 恢复和边界

- 每一租户、区域、环境与连接器按登记和本机实例隔离。七种必需来源是目录、获批任务、实际权限、行为任务、业务授权、调用与账本。登记了请求级审批时还须核对该来源。工具追踪和一般业务结果由跨平台路径处理。采集顺序与业务时间独立，缺失旧消费、未关联到账和冲突不会释放余额。
- 原有事件库首次使用时按需创建独立的 `livefeed/preflight/v1` 索引。每个分段在同一事务提交索引和来源位置。新进程从已提交位置恢复。来源授权换代时复用历史，重新检查当前有效期。旧二进制或其他未跟踪事务写过该库时，旧索引失效，各范围按需从已验证原件重建。失效命名空间保留在库中，原件和按不同业务标识增长的索引均占用磁盘。
- 事务标记和摘要只支持本机一致性核对。它们不能发现整库一致回退，不能代替独立留存的见证。日常复核不会重读全部旧原件，也不构成完整磁盘校验。重建或抽取时读到缺失、损坏的原件则停止。下表为单机合成检查，没有现场吞吐量或可用性承诺。

## English

Use the three commands above from the repository root. They create temporary synthetic evidence without starting a service. The example repeats one CNY 40 settlement against a CNY 100 grant. A CNY 60 proposal fits, CNY 60.01 exceeds the balance and an older business-time withdrawal received later still blocks the proposal.

- The local service defaults to on-demand preflight when `snapshot_limit=0`. Select 1–256 explicitly to restore the bounded evaluator without deleting receipts or resetting the checkpoint. Raw snapshots retain the 256-batch and 16 MiB caps. Truncation still means `complete=false`. Cross-platform correlation still needs a complete history.
- A review folds at most 2,048 new batches, 32 MiB or 16,384 observations, whichever comes first. Transactions release the writer between segments of up to 128 batches and 2,048 observations, targeting 4 MiB with a larger single eligible batch allowed. Retry the same proposal under current authority on `hold / checkpoint_pending`. No background worker drains the queue. Persistently excessive input can keep the review on hold.
- For `source_gap`, resend in order from the next expected sequence through the highest skipped position. A retry keeps the original receipt. An expired or revoked required source cannot support an allow. Reading the current and historical witnesses separately costs at most 16 MiB. `hold / witness_budget_exceeded` will persist while the required evidence exceeds that limit.
- `coverage` records each source's contiguous `through_sequence`, selected business window `current_sequence`, last receipt time and rolling receipt digest. `evidence` lists the current and relevant historical originals. Every original and first receipt remains available to the receiver. Decision IDs can differ from replay because the evidence representation differs. Recheck the grant and selected heads before publication. An allow neither reserves money nor executes a refund. Concurrent proposals may compete for the same balance.
- Each instance and registration separates tenant, region, environment and connector. The reducer needs directory, approved tasks, effective permissions, behavior tasks, grants, invocations and ledger, plus request approvals when registered. Tool spans and general business outcomes stay on the correlation path. Missing prior spend, contradictory identities or unmatched effects cannot restore funds.
- Existing stores build a separate `livefeed/preflight/v1` index on first use. Source positions and derived rows commit together. A restart resumes committed work. Rotation keeps history and rechecks the current grant. A write from an older binary or another untracked transaction invalidates the index. Each scope then rebuilds on demand from verified originals. Old namespaces remain on disk. Disk use grows with retained originals and distinct business identities.
- This local consistency mechanism cannot detect a coherent whole-file rollback or replace an independent witness. A warm review does not scrub the entire disk. Missing or damaged originals encountered during rebuilding or selection stop the review.

## 单次记录 · One local run

Windows amd64 · Go 1.27.5 · `GOMAXPROCS=2` · `TestPreflightRecoverablePrefix`

| 阶段 / Step | 新应用 / Applied | 原件读取 / Batches read | 毫秒 / ms |
| --- | ---: | ---: | ---: |
| 已有 7 批后分组写入 2,067 批 / Fixture append after the initial seven | — | — | 362.1462 |
| 首次追平，16 段后挂起 / Initial catch-up, held after 16 segments | 2,048 | 2,048 | 117.0193 |
| 重新打开后补齐 / Resume after reopen | 26 | 33 | 4.4336 |
| 再开库复核 100 次 / 100 unchanged reviews after another reopen | 0 | 7 × 100 | 37.0275 |
| 已接收一批后复核 / Review after one new receipt | 1 | 8 | 3.0052 |
| 测试参考全量回放 / Full test oracle at 2,074 | — | 2,074 | 73.8646 |

计时用 Go `time.Since`。复核包括再次读取来源状态，不含开库、HTTP 和服务审计。100 次为总耗时，每次读原件 10,444 字节，尾增读 11,829 字节。首次追平另写索引，参考回放只读，不能据此推算加速倍数或冷盘延迟。另一用例 `TestPreflightConcurrentDistinctTransfers` 追加 512 笔不同授权的调用与到账，20 个并发读者合计应用 1,031 批并与全量结果一致。

Go `time.Since` covers the review and a metadata recheck, excluding opening the file, HTTP and service audit. The 100-review figure is a total. Each reads 10,444 original bytes, versus 11,829 with one new receipt. Catch-up writes the index while the oracle only reads. These timings establish neither a speedup ratio nor cold-disk latency. In a separate test, 512 additional transfers under distinct grants gave 20 concurrent readers the same result as replay with 1,031 batches applied in total.
