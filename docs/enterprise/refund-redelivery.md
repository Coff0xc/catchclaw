# 退款材料重复投递 / Refund redelivery

[#237](https://github.com/Coff0xc/catchclaw/issues/237) · [#80](https://github.com/Coff0xc/catchclaw/issues/80) · [动态来源目录 / Dynamic source directory](refund-visibility.md)

## 中文

同一份退款材料迟些到达，第一次接收的证据和当时建立的检查点仍可使用。只要出现一条新证据，就要提交并重新核对。这条规则也适用于断流与恢复标记。

### 哪些情况能复用

- [导入](../../go/internal/enterprise/stream/store.go)对每份输入核对来源授权、租户、区域、范围与格式。取得写锁后再次确认当前库的策略和范围符合打开时的身份。已打开的写入者不能越过身份变化，空批也要过这道检查。
- 对相同批次和页，[逐项核对](../../go/internal/enterprise/stream/redelivery.go)完整来源头、原时钟键和该来源下所有观测的序号、数量及内容。新投递时间可以更晚。原始接收时间必须可读且非零，比较时沿用已有值，无法据此独立证明该时间的真实性。缺头但仍有预期时钟键或同源观测时拒绝写入。检查只访问相应键和观测前缀，无法发现所有无关数据损坏。
- [断流标记](../../go/internal/enterprise/stream/gap.go)按来源、状态、两个时间与证据引用核对已存身份。全部重复或空批在写锁内完成核对，结束事务时不发布变更。重复项仍返回 `replayed=true`、当前代数、零新增观测。混合批只提交一次，发现冲突则整批回滚。
- 事务和代数都不变时，已有长驻读取者可继续按原边界复用来源目录、已核验的增量记录与准备好的检查点。维护操作即使代数相同也会更换事务。重启后重新校验磁盘检查点。动态读取每次重算业务规则，没有增加判定缓存。
- 沿用原命令和磁盘格式。回退旧写入者会恢复重复提交和较弱的核对行为。遇到完整性错误应保留原库，在新的隔离库按受权原件重放，避免通过切回旧版绕过拒绝。

### 验证范围

[回归](../../go/internal/enterprise/stream/redelivery_test.go)全部使用新建的本地合成库。两种批次数各重投 16 次，逐次比对首屏与复用状态，再核对强制事件路径、全量回放、事务号、代数和完整数据库备份的 SHA-256。

带真实导入格式的合成退款案例连续送入 16 组双份重投、16 次断流重投和一次空批。错误授权范围与一新一冲突都不产生提交。重新建立检查点后，事务前进一次，代数不动。重启写入者后重复投递仍可用该检查点。旧件、新撤权、同一撤权再次投递合为一批时只增加一个事务和一代。在事件时点 190，获知时点 234 仍看不到撤权，到 235 即可见。时间均为合成 Unix 秒。

8 个并发写入者各投递旧件、新撤权和断流标记，20 个读者分别走动态路径和检查点入口。只新增一条观测。每份读取结果均等于更新前或更新后的完整回放首屏。单独更改两行中的第二行、损坏头或时钟、只残留时钟或只残留观测、缺行、改行、添行、无效接收时间、标记身份冲突与替换存储身份均被拒绝。

## English

An exact repeat can keep an existing refund checkpoint usable, even when the export arrives later. A new item commits once and requires a fresh check. The same rule applies to gap and reconciliation signals.

### What is checked

- [Ingestion](../../go/internal/enterprise/stream/store.go) authorizes and normalizes each input. Inside the write transaction it checks the store's current scope and policy against the writer's original identity, including for an empty batch.
- [Redelivery verification](../../go/internal/enterprise/stream/redelivery.go) compares the full source header, original clock key and every observation under the source prefix in ordinal order. It keeps the stored, nonzero receipt time. This comparison cannot independently authenticate that time. A missing header with a matching clock key or leftover observations fails. Unrelated rows are outside this check.
- [Signals](../../go/internal/enterprise/stream/gap.go) retain their source, state, event and knowledge times, and evidence reference. An empty batch or exact repeats finish without a commit. Duplicate receipts retain `replayed=true`, the current generation and zero added observations. A mixed batch commits once. Any conflict rolls back the batch.
- A long-lived reader may keep the source directory, verified tail and prepared checkpoint within their existing validity limits. A maintenance transaction invalidates the old view even at the same generation. Reopening verifies the stored checkpoint again. Dynamic queries still evaluate business rules on each read.
- Commands and storage format are unchanged. Reverting to the old writer restores empty commits and weaker validation. On an integrity error, preserve the store and replay authorized originals in a separate store.

### Test coverage

[Regression tests](../../go/internal/enterprise/stream/redelivery_test.go) create local synthetic stores only. Both sizes repeat one native export 16 times, checking pages and reuse each time. The final checks cover event-only selection, full replay, transaction ID, generation and the SHA-256 digest of a complete database backup.

A synthetic refund case exercises 16 double deliveries, 16 repeated gap markers, an empty batch, invalid scopes, and a conflict after a new item. Checkpoint maintenance changes the transaction while preserving the generation. Reopening the writer and redelivering retains the rebuilt checkpoint. A batch of one old item and two copies of a new withdrawal advances the transaction and generation once. At event time 190 the withdrawal becomes visible between knowledge times 234 and 235, in synthetic Unix seconds.

Eight concurrent writers each submit an old export, the new withdrawal and a repeated gap. Twenty readers use either dynamic reads or the checkpoint entry point. Exactly one observation is added. Every page matches full replay before or after the commit. Tests reject damage to the second of two observations, header or clock damage, orphaned clocks or facts, missing, changed or extra observations, invalid receipt times, signal identity conflicts and changed store identity.

## 同机对照 / Same-host comparison

A 使用 #226 冻结源码，仅用 Go overlay 加入[基准文件](../../go/internal/enterprise/stream/redelivery_benchmark_test.go)。B 使用 #237 工作树，包含 #235 和 #236 的首屏更新。两版分别以本版预热页逐字节校验后续首屏。对照反映两个快照的整体差异。把两份新测试同时覆盖到 A 可复现首次重投后目录或增量复用失效，检查点退回动态读取，仅第二行损坏也会被旧版接受。

A used the frozen #226 source with only the [benchmark file](../../go/internal/enterprise/stream/redelivery_benchmark_test.go) supplied via a Go overlay. B used the #237 tree including #235 and #236. Each version compared its pages byte for byte with its own warm page. The comparison covers both snapshots as a whole. Overlaying both new test files on A separately reproduced lost reuse after the first repeat, dynamic fallback from the checkpoint, and acceptance of a changed second row.

Windows amd64 · Intel Core i7-11800H · Go 1.27.5 · `GOMAXPROCS=4` · AB, BA, AB, BA · 24 次/轮 / 24 operations per round

| 批次 / Batches | 路径 / Route | A · ns/op × 4 | B · ns/op × 4 | 中位数 / Median ms, A → B | allocs/op, A → B |
| ---: | --- | --- | --- | ---: | ---: |
| 428 | `append` | 2490667, 2477308, 2490075, 2511604 | 58608, 55683, 56679, 56292 | 2.4904 → 0.0565 | 526 → 558 |
| 428 | `append-and-page` | 4717046, 4689783, 4709212, 4675829 | 450704, 526779, 400421, 1102383 | 4.6995 → 0.4887 | 6473 → 875.5 |
| 3007 | `append` | 2513642, 2592996, 2535300, 2515083 | 56217, 82992, 55271, 65621 | 2.5252 → 0.0609 | 545 → 564 |
| 3007 | `append-and-page` | 17588854, 17994200, 17568550, 17364850 | 2522558, 2629817, 2496038, 2610892 | 17.5787 → 2.5667 | 31316 → 921.5 |

每项新建 2 MiB 或 16 MiB 小库。先写入 427 或 3,006 个单观测任务批，建立任务索引，再按原生导出导入一条关联撤权。每次计时操作重复最后一条。带首屏项包含同一长驻读取者的动态查询、JSON 序列化和字节比较。两种规模下，每次提交数从 1 变为 0，带首屏项的增量载入从 1 变为 0，复用从 0 变为 1。单独重投的分配次数有所增加。表中为四轮每次平均值及中位数。共享主机还有其他任务。计时排除建库、打开、索引与预热。结果仅用于该合成场景，不推断百万规模、单次 CLI 启动、并发延迟分位数或客户环境。

Each case starts a fresh 2 or 16 MiB store with 427 or 3,006 single-observation task batches. The fixture builds a task index and ingests one related withdrawal through the native route. Timed operations repeat that final export. The page variant includes a dynamic read from the same open store, JSON serialization and byte comparison. In both sizes, commits per operation fell from 1 to 0. Page operations went from one tail load to one reuse. Append-only allocation counts increased. The table shows round averages and medians. The host ran other workloads. Setup, open, indexing and warm-up were excluded. These results do not measure a million events, CLI startup, concurrent latency percentiles or customer workloads.

## 本地复现 / Local reproduction

从仓库根目录执行。每轮都新建临时库。对照时分别从两个源码目录运行，A 仅映射上面的基准文件到旧源码中的相同相对位置。每次启动独立测试进程，按表中顺序交替四轮。

Run from the repository root. Each case creates its own temporary store. For the comparison, run each source tree separately. On A map only the new benchmark to its matching path in the old tree. Alternate fresh test processes in the order above.

```sh
cd go
go test ./internal/enterprise/stream -run '^TestRefundRedelivery' -count=3 -shuffle=on
go test ./internal/enterprise/stream -run '^$' -bench '^BenchmarkRefundRedelivery$' -benchtime=24x -benchmem -cpu=4 -count=1
```

A 的 `go test` 命令在包路径前添加 `-overlay=/absolute/path/overlay.json`，将示例路径换成各自的绝对路径。Windows 可用带盘符的正斜杠路径。

For A, insert `-overlay=/absolute/path/overlay.json` before the package path in the benchmark command. Replace both example paths with absolute paths. Windows accepts drive letters with forward slashes.

```json
{
  "Replace": {
    "/A/go/internal/enterprise/stream/redelivery_benchmark_test.go": "/B/go/internal/enterprise/stream/redelivery_benchmark_test.go"
  }
}
```
