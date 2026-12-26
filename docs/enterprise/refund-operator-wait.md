# 退款批查从启动到收到结果 / Waiting for a refund batch

[#280](https://github.com/Coff0xc/catchclaw/issues/280) · [#80](https://github.com/Coff0xc/catchclaw/issues/80) · [单次查询分项 / Query phases](refund-query-phases.md) · [批查命令 / Batch CLI](refund-batch.md)

**这次不发布目录整理命令。** 16 对实测中，整理后首个输出和完整结果全部更晚。三树合计叶页从 143 降到 108、从 948 降到 744，分别少 24.5% 和 21.5%。但完成命令的中位等待多了 198–323 ms。保留测试和诊断，默认读取方式不变。仅凭这组数据，不建议再跑百万事件整理对照。[#80](https://github.com/Coff0xc/catchclaw/issues/80) 的首次访问目标仍未通过。

**Keep this as a test-only study.** All 16 pairs delivered both the first stdout bytes and the complete result later after maintenance. Combined leaf counts fell from 143 to 108 and from 948 to 744. Median completion took 198–323 ms longer. These results do not justify a new maintenance command or a million-event rerun for this change alone. The first-access goal remains open.

## 这次量的是什么

[正式批查](../../go/internal/cli/risk_stream_batch.go)完成整批查询、关闭只读库并重新核对当前授权后，才写出有序的 JSON 数组。第一项内部计算完成时，用户仍然收不到结果。本次[父进程](../../go/internal/enterprise/stream/operator_wait_test.go)为每轮启动同一个原生可执行文件。两侧均使用 `risk stream --tasks ... --workers 20 --checked-digest`，没有预载、准备增量、使用检查点或预查任务。

- A 从原有布局启动。B 从同一初始内容开始，先打开已有合成库进行独占维护，核对、重写并提交三棵目录树，关闭写库，再启动与 A 相同的 CLI。B 的维护时间全部算入本轮等待。两侧各轮均从单独的临时工作文件开始，顺序为 AB、BA、AB、BA。
- 父进程用 Go 的 `time.Now`、`Sub` 和 `Since` 记录同一进程内的单调时差。起点在维护及构造子命令之前。表中的 `First` 为父进程首次收到非空标准输出块，`Last` 为收完最后一块，`Done` 为命令返回并收完管道。首块到达不能代替完整数组与成功退出。时钟取样和输出核验均在等待窗口之外。
- [小型输入](../../go/internal/cli/risk_stream_operator_wait_test.go)先按既有样例生成 428 或 3,007 批，再为根任务 0 追加一次迟到撤权并重复投递。重投不推进代数。业务时点为 2026-12-20 10:10 UTC，获知时点为 10:11 UTC。20 项按任务编号 19 到 0 排列。500 项把这些任务重复 25 遍，每遍轮转 3 个位置，便于不同工作线程读到撤权任务。两种清单均只含 20 个不同根任务。
- 生成输入、建索引、构建可执行文件、生成单任务参考输出、写入实验副本、事后核对与清理均单列于实际查询之外。每个工作文件从内存用普通文件写入，可能已在系统缓存中。没有清空文件缓存。新进程和新文件不能证明机械盘冷读。样本仅用于本机短批和重复任务，不适用于百万事件验收。
- 每次逐字节核对完整有序数组，参考来自原有单任务命令。各有一项受影响和未受影响任务另与事件路径及全量报告做比对。未对 500 项分别运行全量复算。

## What the user waits for

The batch command publishes one JSON array only after all queries finish, the database closes and the current policy is rechecked. The parent launches the real binary with the same `--workers 20 --checked-digest` arguments on both arms. A uses the existing layout. B opens the writer, validates and rewrites three directory trees, commits, closes and runs the identical command. Every B duration includes this preparation unless explicitly marked as child-only. Neither arm preloads data or queries the trial file before its assigned work.

Go monotonic elapsed time starts before any maintenance or command setup. `First` measures the first non-empty stdout chunk received by the parent, `Last` the final chunk received, and `Done` the completed command including pipe collection. A partial chunk cannot establish a valid result. Each group runs four paired trials in AB, BA, AB, BA order. Durations describe whole commands.

The two synthetic sources start with 428 and 3,007 batches. One late withdrawal for root 0 is submitted twice, advancing the generation only once. The effective and knowledge times are 10:10 and 10:11 UTC on December 20, 2026. The first list orders roots from 19 to 0. The longer list rotates by three slots on each of 25 passes over those same 20 roots. All output bytes must agree with individual CLI results, including duplicate order and the withdrawal. One affected task and one unaffected task per source also have event-index and full-report witnesses.

Compilation, fixture and index creation, reference production, file copying, post-run verification and cleanup are outside the command window. The parent writes one test file at a time from memory. The OS can cache those writes. These runs do not measure a physically cold disk, 500 distinct tasks or a million observations.

## 实测 / Measurements

Windows amd64 · Go 1.27.5 · `GOMAXPROCS=2` · 20 workers · D: HDD · 2026-12-26 UTC

共 32 个子进程，8,320 页全部逐字节一致。基代 428 的初始文件为 8 MiB，三树叶页从 106 / 9 / 28 变为 86 / 7 / 15。基代 3,007 的初始文件为 16 MiB，叶页从 695 / 64 / 189 变为 602 / 47 / 95。叶页数不能直接换算成磁盘读取次数或文件缩减量。

All 8,320 pages from 32 native commands matched byte for byte. The 8 MiB and 16 MiB starting files had fewer directory leaves after B. These counts do not measure disk seeks, physical contiguity or file shrinkage.

单位为毫秒。每格取同一条件 4 轮中间两值的平均数。维护为逐轮合计写库打开、整理、关库。子进程为逐轮 `Done − Launch`，仅用于解释成本。差值及比例按未舍入的完整等待中位数计算。每组相邻两轮配成一对。

Each cell is the median of four runs in milliseconds. Prep sums writer open, maintenance and close per trial. Child measures `Done − Launch` per trial. Differences and percentages use unrounded completion medians. Each adjacent pair compares one A and one B.

| 基代 / Base | 项数 / Pages | 布局 | 维护 / Prep | First | Last | Done | 子进程 / Child |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 428 | 20 | A | — | 88.393 | 89.156 | 94.834 | 94.834 |
| 428 | 20 | B | 206.271 | 293.617 | 293.944 | 298.685 | 93.698 |
| 428 | 500 | A | — | 1225.759 | 1229.049 | 1235.036 | 1235.036 |
| 428 | 500 | B | 195.335 | 1420.163 | 1425.475 | 1432.763 | 1239.582 |
| 3007 | 20 | A | — | 123.175 | 123.175 | 130.545 | 130.545 |
| 3007 | 20 | B | 314.002 | 433.823 | 434.206 | 441.970 | 130.313 |
| 3007 | 500 | A | — | 1871.068 | 1874.974 | 1883.141 | 1883.141 |
| 3007 | 500 | B | 340.089 | 2193.527 | 2197.732 | 2205.923 | 1870.132 |

| 基代 / Base | 项数 / Pages | B − A (Done) | 变化 / Change | B 更快 / B wins |
| ---: | ---: | ---: | ---: | ---: |
| 428 | 20 | +203.852 | +215.0% | 0/4 |
| 428 | 500 | +197.727 | +16.0% | 0/4 |
| 3007 | 20 | +311.425 | +238.6% | 0/4 |
| 3007 | 500 | +322.782 | +17.1% | 0/4 |

只看子进程，B 在 16 对中有 8 对更快。最大一组 500 项的子进程中位数少 13.009 ms，但本轮维护中位数为 340.089 ms。第一组第一次 A 耗时 272.889 ms，其余三次为 89.483–97.699 ms，这个较慢的样本也计入比较。所有原始计时以纳秒存储。连续 1,048,576 个时钟差中 1,048,565 个为零，最小正间隔为 516,200 ns。9 轮的首块和末块时间相同。零差表示当前测量无法区分，表格小数位只用来复算。

The child alone ran faster in 8 of 16 B trials. For 500 items at the larger base, the child median fell by 13.009 ms while median maintenance cost 340.089 ms. We retained the first A result of 272.889 ms even though the other three A trials in that group took 89.483–97.699 ms. The smallest observed positive clock interval was 516,200 ns. Of 1,048,576 consecutive differences, 1,048,565 were zero. Nine trials had identical first and last observations. A zero interval is unresolved at this precision. Decimal places are for reproducibility.

## 整理边界与回退 / Integrity and rollback

[实验代码](../../go/internal/enterprise/stream/operator_directory_test.go)只出现在测试构建中。它只重排 `runs`、`known-time` 和 `refund-task-directory/v1`，目标叶页填充率为 95%。单树上限为 100,000 项及 8 MiB 原始键值。这个限额不含克隆、临时索引、事务、页开销和 Go 堆。实验不移动压缩块、原始业务观测、关系或断流记录。恢复原行为只需走 A，测试结束后临时库由测试框架清理。

- 摘要覆盖按原键顺序读取的长度前缀键值、目录名和序号、策略绑定、增量记录及核对过的追加批次内容。证据代数、任务索引基代和条数独立比较。B 的数据库事务号只前进一次，只有原先有效的追加批次证明可以随事务重新绑定。A 的事务号保持不变。
- 已有任何版本检查点时拒绝维护，避免让原有投影失效。来源时钟不一致、未跟踪写入、目录异常、版本或授权不符、超限及取消均拒绝。另测第三棵树完成后中断、重试、再次执行、重启、只读打开、后续断流与恢复及重复投递。已停用的摘要不会因整理被重新启用。

The experiment exists only in Go test files. It rewrites the two original source indexes and the task-reference directory with a target leaf fill of 95%. Each tree is bounded to 100,000 entries and 8 MiB of key and value bytes. The bound excludes working allocations, database pages and process memory. Task payloads, original observations, relationship indexes and coverage markers stay in place.

Before and after proofs cover ordered length-prefixed keys and values, tree names and sequences, policy binding, incremental metadata and the verified contents of the tail. The evidence generation, index base and counts are checked separately. B advances the database transaction once and rebinds an already valid tail. A preserves the transaction. A saved checkpoint of any version prevents the experiment. Tests exercise rollback after all three rewrites, cancellation, stale or invalid metadata, retry, read-only reopen, late withdrawal, coverage changes and duplicate delivery. There is no production switch or migration to undo.

## 复现 / Reproduce

从仓库根目录运行，预先安装 Go 1.27.5 并备齐本地依赖。可将 `TEMP` 与 `TMP` 指向要测试的本机临时目录。测试只接受自己创建的合成样例。先执行普通正确性测试，再用 `check` 在两个小库上核对原生命令。最后的 `1` 才会执行完整的计时对照。

Run this PowerShell sequence from the repository root with Go 1.27.5 and cached dependencies. Select a local temporary volume via `TEMP` and `TMP` if needed. The harness creates its own fixtures. The `check` mode verifies both command paths without reporting a benchmark. Only `1` starts the paired study.

```powershell
$env:GOMAXPROCS = '2'
$env:GOPROXY = 'off'
$env:GOFLAGS = '-p=2 -buildvcs=false -mod=readonly'
go -C go test -count=1 -run '^TestRefundDirectoryStudy' ./internal/enterprise/stream
$env:CATCHCLAW_REFUND_OPERATOR_WAIT = 'check'
go -C go test -v -count=1 -timeout 5m -run '^TestRefundOperatorWait$' ./internal/enterprise/stream
$env:CATCHCLAW_REFUND_OPERATOR_WAIT = '1'
go -C go test -v -count=1 -timeout 5m -run '^TestRefundOperatorWait$' ./internal/enterprise/stream
Remove-Item -LiteralPath Env:CATCHCLAW_REFUND_OPERATOR_WAIT
```

## 是否扩大实验 / When to repeat at scale

先把只读打开与初始授权核对分开计时，再拆开增量元数据检查和任务目录定位。首批与整批应分别报告从 20 个请求放行起的完成时刻，同时保留单请求 P50、P95、P99、超限数和同文件重启结果。不同阶段的 P95 不能相加。若复测，应先固定同一构建、原料、时点、种子、500 个不同任务及独立原始报告见证。

未来可在测试代码中复用 `runOperatorTrial`，由受控环境逐轮给出单一、已批准、已关闭且可丢弃的工作副本，另行提供匹配的任务清单和有序参考输出。大库不得沿用小样例的整文件内存复制。每轮只处理一个工作副本，记录复制、维护、重新打开及正式查询的成本。B 经维护再开的库应标为维护后重读。若要测真正独立的已整理新文件，需另有可信的已整理基准源。本次入口不接受外部数据库路径。

Before a scale comparison, separate database open from initial authority checks and delta metadata from the task-directory lookup. Record completion from worker release for the first 20 and all 500, alongside per-request percentiles, violations and reopened reads. Never sum unrelated percentiles. Keep one build, matching cutoffs, identical task seeds, 500 distinct IDs and independent original-report checks.

A later test can reuse `runOperatorTrial` with one approved, disposable, stopped copy at a time plus its matching task list and ordered reference. Replace the small-fixture in-memory copy step. Record copy cost and include maintenance, reopen and delivery in user wait. Treat B after maintenance as a reread. An independent first access to a prearranged layout requires a separate trusted prepared source. This harness accepts no external database path.

<details>
<summary>逐轮计时及见证 / Trial timings and witnesses</summary>

`copy_ns` 是构造工作文件的时间，单独记录。`WriterOpen`、`Rewrite`、`WriterClose` 为连续区间。`Launch` 是从总起点到调用子进程前的累计时间。其余三个里程碑也从总起点计时，不可与前三项再次相加。叶页依次对应来源头、时钟和任务目录。

`copy_ns` records the fixture copy separately. `WriterOpen`, `Rewrite` and `WriterClose` are intervals. `Launch`, `First`, `Last` and `Done` are cumulative nanoseconds from the same origin. Leaf counts are ordered by source, clock and task directory.

```text
go=go1.27.5 os=windows arch=amd64 procs=2 clock_min_observed_ns=516200 zero_intervals=1048565
base=428 source_bytes=8388608 rows=[429 429 461] original_leaves=[106 9 28] proof=bf775c37d04fd86397dc237b12163db2a5112d2589ce5c5542a596f079e396ac
base=428 tasks=20 bytes=233077 response=sha256:7c49a1602b30582b12caa5fb274145a16ba834949dbecb116058197eafcae792
base=428 tasks=20 trial=1 arm=A copy_ns=3816500 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":266313300,"Last":266754700,"Done":272888900}
base=428 tasks=20 trial=2 arm=B copy_ns=2744700 leaves=[86 7 15] elapsed_ns={"WriterOpen":6776900,"Rewrite":242952600,"WriterClose":790300,"Launch":250519800,"First":337439200,"Last":338094100,"Done":342648000}
base=428 tasks=20 trial=3 arm=B copy_ns=2733200 leaves=[86 7 15] elapsed_ns={"WriterOpen":7131100,"Rewrite":152506400,"WriterClose":0,"Launch":159637500,"First":246253000,"Last":246777000,"Done":254722900}
base=428 tasks=20 trial=4 arm=A copy_ns=3283600 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":91147200,"Last":92147300,"Done":97698800}
base=428 tasks=20 trial=5 arm=A copy_ns=2702100 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":84711400,"Last":85355600,"Done":89482900}
base=428 tasks=20 trial=6 arm=B copy_ns=3135000 leaves=[86 7 15] elapsed_ns={"WriterOpen":7557200,"Rewrite":291541200,"WriterClose":619400,"Launch":299717800,"First":392785900,"Last":392785900,"Done":398249000}
base=428 tasks=20 trial=7 arm=B copy_ns=3359600 leaves=[86 7 15] elapsed_ns={"WriterOpen":7667500,"Rewrite":154353700,"WriterClose":0,"Launch":162021200,"First":249794200,"Last":249794200,"Done":254332000}
base=428 tasks=20 trial=8 arm=A copy_ns=3863800 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":85638500,"Last":86165500,"Done":91968500}
base=428 tasks=500 bytes=5826877 response=sha256:c94de2e479db137fdbf516443d17548d8d86a9004903a99866f93d66bd52cd82
base=428 tasks=500 trial=1 arm=A copy_ns=3264300 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1246563100,"Last":1254322000,"Done":1267358700}
base=428 tasks=500 trial=2 arm=B copy_ns=3188500 leaves=[86 7 15] elapsed_ns={"WriterOpen":5421200,"Rewrite":209334600,"WriterClose":456500,"Launch":215212300,"First":1477567600,"Last":1483789700,"Done":1491037100}
base=428 tasks=500 trial=3 arm=B copy_ns=5453500 leaves=[86 7 15] elapsed_ns={"WriterOpen":7573800,"Rewrite":201235200,"WriterClose":1304900,"Launch":210113900,"First":1436791400,"Last":1441253300,"Done":1449175900}
base=428 tasks=500 trial=4 arm=A copy_ns=3291800 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1211310300,"Last":1214485700,"Done":1224363600}
base=428 tasks=500 trial=5 arm=A copy_ns=3108100 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1226216700,"Last":1229817700,"Done":1236111800}
base=428 tasks=500 trial=6 arm=B copy_ns=3153000 leaves=[86 7 15] elapsed_ns={"WriterOpen":6411200,"Rewrite":173640000,"WriterClose":504100,"Launch":180555300,"First":1389873400,"Last":1391623100,"Done":1398559600}
base=428 tasks=500 trial=7 arm=B copy_ns=3851000 leaves=[86 7 15] elapsed_ns={"WriterOpen":11655500,"Rewrite":163185200,"WriterClose":1406900,"Launch":176247600,"First":1403534900,"Last":1409696400,"Done":1416350500}
base=428 tasks=500 trial=8 arm=A copy_ns=3232700 leaves=[106 9 28] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1225302200,"Last":1228281200,"Done":1233960000}
base=3007 source_bytes=16777216 rows=[3008 3008 3040] original_leaves=[695 64 189] proof=ba6161cad2f9597ef2ee3dc99aa8e5ab42d10b7627577a7e4227daa23705f333
base=3007 tasks=20 bytes=233097 response=sha256:6fe15b64a784a77f1e57f18c0b56f66aafcc3814d908f8ed4ce35b185218797a
base=3007 tasks=20 trial=1 arm=A copy_ns=6476400 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":122928900,"Last":122928900,"Done":130047700}
base=3007 tasks=20 trial=2 arm=B copy_ns=7621500 leaves=[602 47 95] elapsed_ns={"WriterOpen":11878400,"Rewrite":305206300,"WriterClose":927200,"Launch":318011900,"First":436122700,"Last":436887400,"Done":445824200}
base=3007 tasks=20 trial=3 arm=B copy_ns=5661600 leaves=[602 47 95] elapsed_ns={"WriterOpen":5979300,"Rewrite":260173800,"WriterClose":771300,"Launch":266924400,"First":395724600,"Last":395724600,"Done":405530100}
base=3007 tasks=20 trial=4 arm=A copy_ns=7388100 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":123421300,"Last":123421300,"Done":131041700}
base=3007 tasks=20 trial=5 arm=A copy_ns=8810100 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":124740100,"Last":124740100,"Done":131834800}
base=3007 tasks=20 trial=6 arm=B copy_ns=11711900 leaves=[602 47 95] elapsed_ns={"WriterOpen":9868300,"Rewrite":299132100,"WriterClose":992200,"Launch":309992600,"First":431524000,"Last":431524000,"Done":438114800}
base=3007 tasks=20 trial=7 arm=B copy_ns=6234500 leaves=[602 47 95] elapsed_ns={"WriterOpen":6502700,"Rewrite":436867000,"WriterClose":912200,"Launch":444281900,"First":568216800,"Last":568216800,"Done":576784900}
base=3007 tasks=20 trial=8 arm=A copy_ns=6072900 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":121784300,"Last":121784300,"Done":129046800}
base=3007 tasks=500 bytes=5827377 response=sha256:22db3d9d42f98b96e4fadaa245f9d817c94bc0dcec35716822482e78da5f3e90
base=3007 tasks=500 trial=1 arm=A copy_ns=8342300 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1877274000,"Last":1880655700,"Done":1889103900}
base=3007 tasks=500 trial=2 arm=B copy_ns=9581600 leaves=[602 47 95] elapsed_ns={"WriterOpen":6691300,"Rewrite":276919000,"WriterClose":0,"Launch":283610300,"First":2144821900,"Last":2147887300,"Done":2158209300}
base=3007 tasks=500 trial=3 arm=B copy_ns=10602900 leaves=[602 47 95] elapsed_ns={"WriterOpen":7997900,"Rewrite":337983100,"WriterClose":0,"Launch":345981000,"First":2200304900,"Last":2203053000,"Done":2211645500}
base=3007 tasks=500 trial=4 arm=A copy_ns=6851500 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1864861900,"Last":1869292300,"Done":1877178200}
base=3007 tasks=500 trial=5 arm=A copy_ns=8396400 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1853821600,"Last":1856962400,"Done":1868215500}
base=3007 tasks=500 trial=6 arm=B copy_ns=6609800 leaves=[602 47 95] elapsed_ns={"WriterOpen":6266700,"Rewrite":338930200,"WriterClose":353300,"Launch":345550200,"First":2219002500,"Last":2222262500,"Done":2231429400}
base=3007 tasks=500 trial=7 arm=B copy_ns=7690700 leaves=[602 47 95] elapsed_ns={"WriterOpen":6255300,"Rewrite":327513100,"WriterClose":858700,"Launch":334627100,"First":2186748300,"Last":2192411400,"Done":2200201200}
base=3007 tasks=500 trial=8 arm=A copy_ns=5955100 leaves=[695 64 189] elapsed_ns={"WriterOpen":0,"Rewrite":0,"WriterClose":0,"Launch":0,"First":1884043700,"Last":1887092500,"Done":1895873300}
```

</details>
