# 退款流来源目录的读取与复用 / Refund source directories

[#226](https://github.com/Coff0xc/catchclaw/issues/226) · [#80](https://github.com/Coff0xc/catchclaw/issues/80) · [早期新副本实验 / Earlier fresh-copy tests](refund-dynamic-preparation.md)

## 中文

单次查询仍逐项校验所有可见来源。多个任务共用一个已打开的读取者时，只要它们看到同一批来源，就能省去重复解码来源头的工作。先在小型合成库上验证边界，再用百万条观测的独立副本复测。下方分列新文件、重启及变化时点。真实客户负载未验证。

### 在什么条件下生效

- [动态目录读取](../../go/internal/enterprise/stream/visibility.go)采用原有时钟截止规则。证据代数在 128 到 8,192 之间时，先收集可见时钟键，再复用一个游标查找来源头。至少有 1,024 个可见键且键数达到代数的一半时，按来源键顺序取原始字节。其余情况按时钟顺序精确查找。代数包含断流标记，只用于估计读取成本。超出范围、临时键表超限或时钟键长度异常时，交回原顺序读取器。上限限制临时空间，超过上限的来源也要核对。
- 无论读盘顺序如何，[校验与输出](../../go/internal/enterprise/stream/query.go)都按时钟和来源键的原始顺序进行。每份来源头独立核对授权范围、注册格式、身份和时间。重复时钟键不会被折叠，缺失或损坏时保留原路径首先报告的错误。检查点仍独立读取原始来源。
- 同一读取者、同一数据库事务和证据代数内，来源目录可复用于从最后一个可见时钟起、到第一个未来时钟之前的获知时点。两端没有对应时钟时，该端不设界。同一时刻的多个批次一起生效。仅保留一份最新目录。跨边界、提交维护事务或重启都要重新核对。不同获知时点不会共用已解码的增量记录。
- 事件截止、断流与恢复、共享配置、关系边界、业务规则和完整报告摘要逐次计算。返回给调用者的覆盖窗口时间独立复制。没有保存任务判定、报告或页面。本次目录改动没有更改命令或持久化格式。旧读取器可能缺少后续的[引用和金额修正](refund-citations.md)，不能据此认定旧报告仍有效。

### 结果怎么读

Windows amd64、i7-11800H、Go 1.27.5、`GOMAXPROCS=4`。每种规模新建临时合成库，每批一条独立任务观测，四批共享一个时钟，末组可能不足四批。428 批和 3,007 批分别占 2 MiB 和 16 MiB。每项串行运行五轮，每轮 64 次。下文取各轮每次平均耗时的中位数。建库、打开、进程启动和操作系统冷缓存不在本次计时范围内。

- 全可见时，顺序目录读取与动态未命中分别为 2.156 → 1.824 ms 和 18.976 → 16.705 ms，下降约 15.4% 和 12.0%。3,007 批动态路径有一轮达 31.503 ms，高于顺序参考的任意一轮，现有记录无法确定原因。
- 连续更换任务和获知时点，包含首次读取及后续 63 次区间命中，从 `Store.Query` 到首屏 JSON 的时间为 3.130 → 0.911 ms 和 19.843 → 5.744 ms。对照组每次清空目录指针，两组都重新计算报告。这里比较同一版本的两种目录命中情况，不能作为旧版 CLI 与新版 CLI 的直接对比。每次单独启动 CLI 都不会命中上一个进程的目录。
- 早期仅在测试里强制按键排序，五轮每轮 24 次。与复用游标按时钟查找相比，3,007 批全可见从 13.008 降到 12.259 ms。较早历史前缀反而变慢，24 条从 0.080 增到 0.086 ms，184 条从 0.666 增到 0.677 ms。最终实现只对大且密集的可见集合排序。这组探索性强制排序分支没有进入运行代码。

[目录与异常回归](../../go/internal/enterprise/stream/visibility_test.go)核对时钟边界、相同时钟、顺逆查询、取消、不同事务同一代数、缺失和错误来源、重复及损坏时钟、首个错误和调用方可见顺序。[退款复算](../../go/internal/enterprise/stream/visibility_replay_test.go)通过原生导入追加迟到撤权，逆序写入恢复及断流信号。40 组顺逆时点和 20 路并发读取全部与顺序目录下的全量回放、强制事件查询、动态报告和首屏逐项对照。20 路并发用于正确性复核，不产生延迟分位数。单独修改调用者收到的时间值也不会改变后续目录。

## English

A first query still validates every visible source. A long-lived reader can reuse immutable source headers and their positions while the set of visible runs remains unchanged. Each new knowledge time gets a separate tail state. Event time, gaps, reconciliation, configuration, relationship boundaries, rules and the full report digest remain per-query checks. Callers receive their own coverage timestamps. The optimization stores no task decisions or pages.

Within one transaction and evidence generation, the interval includes the last visible clock and excludes the first future clock. An empty side has no bound. Equal timestamps become visible together. The store keeps one current directory. A different prefix, a maintenance commit at the same evidence generation, or a restart forces a fresh check. Checkpoints read the original headers independently. The directory optimization left the CLI and disk format unchanged. Earlier binaries may lack the later [citation and amount corrections](refund-citations.md). Recompute affected reports with the current reader.

For generations 128 through 8,192 the [dynamic reader](../../go/internal/enterprise/stream/visibility.go) buffers a bounded list of clock keys. It fetches source headers in key order only for at least 1,024 visible entries covering at least half the generation count. That count includes gap markers and serves only as a cost hint. Sparse prefixes use exact cursor seeks. Outside the generation range, on overflow, or with a malformed clock key, the chronological reader handles the request. Both readers check every entry against the original source in clock order, preserving identity, scope, time, ordering and the first error.

The warm-page trial used Windows amd64, i7-11800H, Go 1.27.5 and `GOMAXPROCS=4`. Each fresh temporary store contains one independent synthetic task per run, with up to four runs per timestamp. File sizes were 2 MiB and 16 MiB. Each cell reports a serial 64-operation average. Medians cover five such runs. Setup, opening the database and process startup are excluded. No operating system cache was cleared.

Median full-prefix directory time fell from 2.156 to 1.824 ms for 428 runs and from 18.976 to 16.705 ms for 3,007. The latter also produced a 31.503 ms outlier. An earlier test-only experiment with five runs of 24 operations found that forced sorting helped the largest dense case (13.008 to 12.259 ms) but cost time on sparse prefixes (0.080 to 0.086 ms and 0.666 to 0.677 ms). That forced path was discarded.

For actual queries through first-page JSON, changing the task and knowledge time on every call reduced the median from 3.130 to 0.911 ms and from 19.843 to 5.744 ms when the directory could be reused. These are two modes of the same build. Separate CLI processes cannot share a directory. The replay test compares 40 time pairs and 20 concurrent readers with a fresh chronological full replay, forced event reads and dynamic results for late revocation and source gaps. Concurrency here checks correctness only. Cold startup, million-event copies, customer systems and production latency percentiles remain unverified by this trial.

## 百万观测的同机复测 / One-million-observation comparison

2026-12-26 UTC · Windows amd64 · i7-11800H · Go 1.27.5 · `GOMAXPROCS=16` · D 盘机械硬盘 / HDD

**同一文件重启后，连续切换获知时点的 500 次查询，三轮 P95 中位数从 93.5936 降到 46.9670 ms。** 这条路径每轮读取目录的次数从 500 降到 1，目录锁等待的 P95 中位数从 76.1678 ms 降到计时精度内的零，按进程分配字节总量计算的每次平均值中位数下降 15.8%。计时中每次仍执行规则计算、完整报告摘要和首屏 JSON 编码。

固定时点重启的 P95 中位数上升 5.1%，三对中两对更慢。新文件的 P95 中位数下降约 7.4%，但第一组 20 个请求的 P95 中位数仍有 1,728.1676 ms。整轮墙钟中位数几乎未变，超过 100 ms 的次数从 810 升到 857。仅有三组，不据此推断存储介质或差异的因果关系。[#80](https://github.com/Coff0xc/catchclaw/issues/80) 保留新副本尾延迟问题。

| 场景 / Phase | A P95 ms | B P95 ms | A P99 ms | B P99 ms | A >100 ms | B >100 ms | A → B 500 次总耗时 / wall ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| 新副本固定时点 / fresh | 613.9875 | 568.5244 | 1,783.6297 | 1,727.6297 | 810/1,500 | 857/1,500 | 5,843.4775 → 5,846.2006 |
| 重启后时点变化 / moving | 93.5936 | 46.9670 | 97.4667 | 56.1795 | 17/1,500 | 0/1,500 | 1,969.9435 → 878.9613 |
| 再重启固定时点 / repeat | 45.9880 | 48.3464 | 55.0991 | 59.1978 | 0/1,500 | 0/1,500 | 825.4447 → 873.4377 |

A 来自 [#231 合并提交](https://github.com/Coff0xc/catchclaw/tree/5f0ace589d3a96cc2030cebcbd7d6306bd87bcb8)。B 只替换该版本的动态来源目录代码，两个构建使用同一份[测量程序](../../go/internal/cli/risk_stream_checkpoint_scale_test.go)。以 1,000,109 条合成观测、428 个来源批次和 100 条增量行的已建索引为基准。相同轮号使用相同种子、500 个不重复根任务及 20 位并发读取者，任务选择不参与建库。比较顺序为 A1 B1 B2 A2 A3 B3。每个文件都按表中三种场景依次启用独立只读进程。没有指定任务预热、显式预载、检查点读取或尾部复用。进程启动、打开、复制与请求分别处理，未清空操作系统文件缓存。复制耗时见[运行记录](benchmarks/refund-visibility-runs.txt)。原件全程只读，前后核对大小与修改时间，没有计算全库文件摘要。

每次在项目临时目录使用一份新的 3,221,225,472 字节副本，完成后移除本轮文件，保留样本。第一次调用因 PowerShell 拆分测试参数在测量前退出，已移除副本并记录。修正参数后，六个有效副本共 18 轮、9,000 次请求。各组按最近秩取分位数，上表对三次分位数取中位数，超过阈值的次数合并计数。所有固定时点组都与原顺序[第 1 轮](benchmarks/refund-checkpoint-run1.json)、[第 2 轮](benchmarks/refund-checkpoint-run2.json)、[第 3 轮](benchmarks/refund-checkpoint-run3.json)的完整首屏有序摘要一致。变化时点组与对应旧构建摘要一致。逐请求还断言双时点、根任务、代数、32 笔交易、3,200 最小单位、50 条引用、后续证据和撤权原因。引用上限之外的内容由报告摘要覆盖，未对 9,000 次请求逐条执行全量回放。小型回放对照见上文。

**The interval helps when the cutoff moves within the same set of visible sources.** The median per-run P95 fell 49.8% there. The ordinary dynamic path read the directory once per process instead of 500 times. For fixed-time restarts P95 rose 5.1%. The fresh-file arm still missed the target on every trial, with more individual requests over 100 ms despite a lower median P95. Keep cold-file latency open. No production, one-shot CLI or physical cold-cache guarantee follows from this experiment.

Run the ordinary `block-reference` mode with `CATCHCLAW_REFUND_VISIBILITY=fixed`, then `moving`, then `fixed` again in distinct processes. Select the closed copy with `CATCHCLAW_REFUND_CHECKPOINT_DB` and use the corresponding reference seed in `CATCHCLAW_REFUND_CHECKPOINT_SEED`. Give each process a new `CATCHCLAW_REFUND_CHECKPOINT_SAMPLES` file. Leave the reuse and preparation flags unset. The query uses `Store.QueryWithOptions`, `Snapshot.FirstPage` and JSON encoding. The moving cutoff adds `(slot % 64)` milliseconds to the fixed knowledge time. All 64 cutoffs retain the same visible sources. The first 20 requests are included. No OS cache flush occurred. One temporary copy existed at a time. One launch failed before a query and is in the log. The six measured copies were removed. Every paired ordered response digest matched. This experiment predates subsequent changes to evidence projection and evaluates this change in isolation.

Verify all archived sequences, matching digests, phase timings and observed directory read counts without opening a database.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundTaskVisibilityEvidence$' ./internal/cli
```

从仓库根目录运行以下命令。基准只创建临时库。Run from the repository root. The [benchmarks](../../go/internal/enterprise/stream/visibility_benchmark_test.go) create their own temporary stores.

```powershell
Set-Location go
$env:GOMAXPROCS = '4'
go test ./internal/enterprise/stream -run '^TestRefundVisibility' -count=3 -shuffle=on
go vet ./internal/enterprise/stream
go test ./internal/enterprise/stream -run '^$' -bench '^BenchmarkRefundVisibility(Page)?$' -benchtime=64x -count=5 -benchmem -timeout 180s
```

| 标记 / Label | 含义 | Meaning |
| --- | --- | --- |
| `dense` / `sparse` | 全部来源 / 仅前 24 或 184 批 | All sources / the first 24 or 184 runs |
| `clock` / `dynamic` | 每次重新读取顺序目录 / 动态目录 | Fresh chronological / adaptive directory on every call |
| `page / miss` | 每次清空目录后执行单任务查询和首屏 JSON 编码 | Reset the directory before every task query and page encoding |
| `moving64` | 64 个相隔 1 纳秒的不同获知时点，首项未命中 | 64 distinct knowledge times spaced 1 ns apart, including the initial miss |

各轮时间单位为 ns/op。每列中位数独立计算。Per-run times are in ns/op. Each median is calculated independently.

| 批数、路径 / Runs, path | 1 | 2 | 3 | 4 | 5 | 中位 / Median ns/op | Median B/op | Median allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `428 / dense / clock` | 2136806 | 2156270 | 2595453 | 2291788 | 2152536 | 2156270 | 816886 | 5214 |
| `428 / dense / dynamic` | 1996567 | 1950245 | 1824194 | 1623741 | 1786891 | 1824194 | 556398 | 3921 |
| `428 / dense / moving64` | 27692 | 22078 | 26242 | 35416 | 23745 | 26242 | 8892 | 62 |
| `428 / sparse / clock` | 103828 | 88603 | 91205 | 88431 | 104881 | 91205 | 43604 | 279 |
| `428 / sparse / dynamic` | 84592 | 82811 | 88653 | 94902 | 89772 | 88653 | 28712 | 208 |
| `428 / sparse / moving64` | 2122 | 2102 | 2336 | 1728 | 1838 | 2102 | 682 | 5 |
| `3007 / dense / clock` | 18767505 | 19488769 | 17545888 | 19689044 | 18976259 | 18976259 | 7086603 | 61667 |
| `3007 / dense / dynamic` | 12763900 | 14506252 | 16705438 | 16794133 | 31502559 | 16705438 | 3979961 | 30131 |
| `3007 / dense / moving64` | 2035656 | 326453 | 256570 | 255131 | 297217 | 297217 | 62313 | 471 |
| `3007 / sparse / clock` | 1077431 | 1103009 | 993292 | 1031038 | 944972 | 1031038 | 388282 | 3707 |
| `3007 / sparse / dynamic` | 902552 | 991481 | 920434 | 962083 | 834662 | 920434 | 253619 | 3149 |
| `3007 / sparse / moving64` | 11603 | 11522 | 11427 | 18236 | 16980 | 11603 | 4251 | 51 |
| `428 / page / miss` | 3313047 | 3179288 | 3130128 | 3024256 | 2811248 | 3130128 | 1091122 | 8915 |
| `428 / page / moving64` | 876398 | 995967 | 866073 | 911164 | 1099653 | 911164 | 482520 | 1736 |
| `3007 / page / miss` | 20691441 | 20570375 | 19586550 | 19734861 | 19843489 | 19843489 | 7861310 | 37472 |
| `3007 / page / moving64` | 5940897 | 6496286 | 5554920 | 5570128 | 5743983 | 5743983 | 3622978 | 7325 |

| 样本 / Sample | 场景 / Phase | Open ms | First 20 P95 ms | P95 ms | P99 ms | >100 ms | Wall ms |
|---|---|---:|---:|---:|---:|---:|---:|
| [control1](benchmarks/refund-visibility-control1-fresh.json) | fresh | 482.662 | 1954.3823 | 658.2841 | 1952.1299 | 281 | 6322.1513 |
| [control1](benchmarks/refund-visibility-control1-moving.json) | moving | 0.518 | 82.2179 | 97.0755 | 104.1705 | 13 | 1969.9435 |
| [control1](benchmarks/refund-visibility-control1-repeat.json) | repeat | 0.523 | 48.1126 | 44.9734 | 51.4779 | 0 | 819.569 |
| [candidate1](benchmarks/refund-visibility-candidate1-fresh.json) | fresh | 555.615 | 1962.9894 | 582.9058 | 1912.9566 | 292 | 5861.9448 |
| [candidate1](benchmarks/refund-visibility-candidate1-moving.json) | moving | 0.518 | 58.3911 | 46.958 | 56.1795 | 0 | 848.116 |
| [candidate1](benchmarks/refund-visibility-candidate1-repeat.json) | repeat | 0.533 | 51.499 | 53.4283 | 64.1741 | 0 | 940.5566 |
| [candidate2](benchmarks/refund-visibility-candidate2-fresh.json) | fresh | 358.468 | 1643.7911 | 457.3711 | 1621.5293 | 278 | 5557.7672 |
| [candidate2](benchmarks/refund-visibility-candidate2-moving.json) | moving | 0.641 | 49.75 | 46.967 | 53.1125 | 0 | 878.9613 |
| [candidate2](benchmarks/refund-visibility-candidate2-repeat.json) | repeat | 0.522 | 50.9795 | 46.452 | 56.2389 | 0 | 856.7376 |
| [control2](benchmarks/refund-visibility-control2-fresh.json) | fresh | 337.952 | 1386.2905 | 613.9875 | 1372.3517 | 285 | 5843.4775 |
| [control2](benchmarks/refund-visibility-control2-moving.json) | moving | 0 | 87.3304 | 93.5936 | 97.4667 | 3 | 1977.8642 |
| [control2](benchmarks/refund-visibility-control2-repeat.json) | repeat | 0.53 | 46.5865 | 51.8768 | 61.2178 | 0 | 932.8932 |
| [control3](benchmarks/refund-visibility-control3-fresh.json) | fresh | 478.279 | 1803.9546 | 549.9474 | 1783.6297 | 244 | 5440.367 |
| [control3](benchmarks/refund-visibility-control3-moving.json) | moving | 0.538 | 83.4868 | 90.584 | 95.2176 | 1 | 1949.0707 |
| [control3](benchmarks/refund-visibility-control3-repeat.json) | repeat | 0 | 47.9062 | 45.988 | 55.0991 | 0 | 825.4447 |
| [candidate3](benchmarks/refund-visibility-candidate3-fresh.json) | fresh | 405.839 | 1728.1676 | 568.5244 | 1727.6297 | 287 | 5846.2006 |
| [candidate3](benchmarks/refund-visibility-candidate3-moving.json) | moving | 0.533 | 56.6753 | 52.3311 | 59.8516 | 0 | 924.6809 |
| [candidate3](benchmarks/refund-visibility-candidate3-repeat.json) | repeat | 0.523 | 52.079 | 48.3464 | 59.1978 | 0 | 873.4377 |

## 小样本复现与逐轮数据 / Small-fixture reproduction and per-run data

从仓库根目录运行以下命令。基准只创建临时库。Run from the repository root. The [benchmarks](../../go/internal/enterprise/stream/visibility_benchmark_test.go) create their own temporary stores.

```powershell
Set-Location go
$env:GOMAXPROCS = '4'
go test ./internal/enterprise/stream -run '^TestRefundVisibility' -count=3 -shuffle=on
go vet ./internal/enterprise/stream
go test ./internal/enterprise/stream -run '^$' -bench '^BenchmarkRefundVisibility(Page)?$' -benchtime=64x -count=5 -benchmem -timeout 180s
```

| 标记 / Label | 含义 | Meaning |
| --- | --- | --- |
| `dense` / `sparse` | 全部来源 / 仅前 24 或 184 批 | All sources / the first 24 or 184 runs |
| `clock` / `dynamic` | 每次重新读取顺序目录 / 动态目录 | Fresh chronological / adaptive directory on every call |
| `page / miss` | 每次清空目录后执行单任务查询和首屏 JSON 编码 | Reset the directory before every task query and page encoding |
| `moving64` | 64 个相隔 1 纳秒的不同获知时点，首项未命中 | 64 distinct knowledge times spaced 1 ns apart, including the initial miss |

各轮时间单位为 ns/op。每列中位数独立计算。Per-run times are in ns/op. Each median is calculated independently.

| 批数、路径 / Runs, path | 1 | 2 | 3 | 4 | 5 | 中位 / Median ns/op | Median B/op | Median allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `428 / dense / clock` | 2136806 | 2156270 | 2595453 | 2291788 | 2152536 | 2156270 | 816886 | 5214 |
| `428 / dense / dynamic` | 1996567 | 1950245 | 1824194 | 1623741 | 1786891 | 1824194 | 556398 | 3921 |
| `428 / dense / moving64` | 27692 | 22078 | 26242 | 35416 | 23745 | 26242 | 8892 | 62 |
| `428 / sparse / clock` | 103828 | 88603 | 91205 | 88431 | 104881 | 91205 | 43604 | 279 |
| `428 / sparse / dynamic` | 84592 | 82811 | 88653 | 94902 | 89772 | 88653 | 28712 | 208 |
| `428 / sparse / moving64` | 2122 | 2102 | 2336 | 1728 | 1838 | 2102 | 682 | 5 |
| `3007 / dense / clock` | 18767505 | 19488769 | 17545888 | 19689044 | 18976259 | 18976259 | 7086603 | 61667 |
| `3007 / dense / dynamic` | 12763900 | 14506252 | 16705438 | 16794133 | 31502559 | 16705438 | 3979961 | 30131 |
| `3007 / dense / moving64` | 2035656 | 326453 | 256570 | 255131 | 297217 | 297217 | 62313 | 471 |
| `3007 / sparse / clock` | 1077431 | 1103009 | 993292 | 1031038 | 944972 | 1031038 | 388282 | 3707 |
| `3007 / sparse / dynamic` | 902552 | 991481 | 920434 | 962083 | 834662 | 920434 | 253619 | 3149 |
| `3007 / sparse / moving64` | 11603 | 11522 | 11427 | 18236 | 16980 | 11603 | 4251 | 51 |
| `428 / page / miss` | 3313047 | 3179288 | 3130128 | 3024256 | 2811248 | 3130128 | 1091122 | 8915 |
| `428 / page / moving64` | 876398 | 995967 | 866073 | 911164 | 1099653 | 911164 | 482520 | 1736 |
| `3007 / page / miss` | 20691441 | 20570375 | 19586550 | 19734861 | 19843489 | 19843489 | 7861310 | 37472 |
| `3007 / page / moving64` | 5940897 | 6496286 | 5554920 | 5570128 | 5743983 | 5743983 | 3622978 | 7325 |
