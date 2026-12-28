# 退款首屏查询的分项计时 · Timing the first refund page

[#258](https://github.com/Coff0xc/catchclaw/issues/258) · [#80](https://github.com/Coff0xc/catchclaw/issues/80) · [任务目录与选择分段复测 / Detailed task phases](refund-ap80-phase-breakdown.md) · [引用与金额 · Citations and amounts](refund-citations.md) · [来源目录 · Source visibility](refund-visibility.md) · [重复投递 · Redelivery](refund-redelivery.md)

**百万事件、20 并发、三对新副本的 P95 中位数从 665.81 降至 486.52 ms，仍未达标。** [实测明细 · Scale results](#scale)。Fresh reads still miss 100 ms. The reopened copy meets this bound under the measured workload.

**本地小库中，单独切换完整报告摘要实现，428 批和 3,007 批的串行查询耗时分别下降 44.28% 和 47.13%。** 这是已打开、已预热的合成库，每组四次平均耗时取中位数。没有测客户负载，不能据此判断百万事件的首批并发请求、机械盘新副本或单次 CLI 启动是否达标。默认摘要保持原样。

**Switching only the full report encoder reduced median serial time per operation by 44.28% and 47.13% in the two small fixtures.** These are medians of four run averages from warm local synthetic stores. This comparison establishes no customer, million-event, first-burst, fresh-disk or one-shot CLI latency. The default encoder is unchanged.

## 单独启用与回退 · Opt in and roll back

对已有本机合成库，把 `--checked-digest` 加到一次只读的 `risk stream` 首屏查询。移除该选项即可回到原实现。没有数据迁移。该选项可与 `--compare-full`、事件索引、分段读取或预载各自配合，不额外开启增量复用。读写混合、索引维护、完整报告、检查点和 `--reuse-tail` 不接受这个附加选项。原有 `--reuse-tail` 已经使用这种摘要。下面的对照命令在仓库根目录使用同一已建的演练库和随库批准的策略。

Use `--checked-digest` on an existing synthetic store for a single read-only first page. Omit the flag to restore the original encoder. No database migration. The flag preserves full comparison, event-only, segmented or preloaded reads under their existing constraints. Ingestion, maintenance, full reports, checkpoints and `--reuse-tail` reject the extra flag. Tail reuse already includes ordered encoding. The following PowerShell example uses an existing demo store and its matching policy.

```powershell
$query = @('risk', 'stream', '--policy', 'examples/enterprise/behavior/demo/import-policy.json',
  '--db', 'refund.db', '--region', 'eu-demo', '--environment', 'prod-sim',
  '--connector', 'refund-shared', '--task', 'T-17', '--at', '2026-12-20T10:10:00Z')
catchclaw @query
catchclaw @query --checked-digest
```

## 哪些工作进入计时 · What each interval includes

[测量程序](../../go/internal/cli/risk_stream_checkpoint_scale_test.go) 两侧都走普通的 `QueryWithOptions`。A 通过 `evidence.HashValue` 按原规则生成摘要。B 单独启用[已校验字段布局](../../go/internal/enterprise/stream/report_digest.go)，省去再次按词元解析并排序。二者都对完整报告计算 SHA-256，保留第 51 条以后材料的影响。首屏只展示前 50 个不同证据引用。两侧均不启用检查点、预载、显式准备、分段扫描或增量行复用。

Both arms call the ordinary [query](../../go/internal/enterprise/stream/query.go). A uses the original canonical value encoder. B uses the existing checked field layout for this report schema. Both hash the complete report, including evidence beyond the first 50 distinct citations. Neither arm requests a checkpoint, preload, explicit preparation, whole-segment scan or decoded tail reuse. Affected tasks still read and verify the journal through the ordinary `tail` path.

| 字段 · Field | 范围 · Scope |
| --- | --- |
| `open_ns` | 只读打开与初始范围检查，单列。Read-only open and initial scope checks, outside the request timer. |
| `total_ns` | 从发起 Go 查询到首屏 JSON 编码完成，包含第一批请求。From the Go API call through page JSON, including the first burst. |
| `sources_ns` = `proof_ns` | 代数、可见来源、缺口及共享配置。Generation, visible sources, gaps and configuration. |
| ↳ `source_wait_ns`, `source_read_ns` | 目录锁等待、未命中后从原始时钟及批次头构建目录。Directory lock wait and building the directory from clock keys and original headers. |
| ↳ `coverage_ns`, `configuration_ns` | 本次断流与恢复核对、加载可见的非行为配置。Active gap checks and loading visible non-behavior configuration. |
| `relationships_ns` = `lookup_ns` | 关联任务的证据读取、筛选及必要的事件索引回退。Locate and select task evidence, including an event-index fallback if necessary. |
| ↳ `task_directory_ns` | 普通任务块路径中的代数与增量元数据检查、目录定位。Generation, delta metadata and the ordinary task-directory lookup. |
| ↳ `task_payload_ns` | [读取与核验](../../go/internal/enterprise/stream/task_read.go)目标压缩块。Retrieve the requested compressed block and verify its range and digest. |
| ↳ `selection_ns` | 解压、双时点筛选、关系边界、需要时读取增量或回退事件索引。Decode, filter by both times, walk relationships and process any tail or fallback. |
| `evaluation_ns` | 已选材料的业务规则计算。Evaluate business rules on the selected inputs. |
| `first_page_ns` | 构造首屏，**包含**下列完整报告摘要。Build the first page, **including** its full-report digest. |
| ↳ `report_digest_ns` | 完整报告规范化与 SHA-256。Canonicalize and hash the full report. |
| `json_ns` = `encode_ns` | 调用方最终编码首屏，独立于构造首屏。The caller encodes the finished page separately. |
| `wall_ns` | 并发读者放行至所有请求结束，含逐项断言和结果指纹。Worker release through completion, including assertions and response fingerprints. |

`query_details[]` 与旧数组按同一槽位对齐。箭头行已计入上一主项。旧 `remaining_ns` 仍为总时间减去来源、关系和 JSON，已包含规则与首屏，不能重复相加。主项合计允许小于总时间，例如事务进出、报告归属复制和路径检查。计时在每个读者开始调用时启动，到首屏编码完成时结束。放行到调用之前的等待、编码后的业务断言和逐页摘要只计入并发窗口。计时包括调度和等待。可选时间为零时省略，计时精度可能让实际执行的阶段显示为零。先逐请求核对区间，再各自取分位数。

`query_details[]` aligns by slot with the existing arrays. Indented intervals belong to the parent immediately above them. The existing `remaining_ns` includes evaluation and first-page construction. Do not add these twice. Transaction entry and exit, result copying and measurement code can leave residual time. Timers include scheduling and waits within the measured interval. Each request ends at JSON encoding. Delays before invocation, post-encoding assertions and per-page hashing affect only the concurrent window. Optional zero durations may be omitted. A missing duration alone cannot prove a phase was skipped. Check intervals per request before computing quantiles.

## 小型验收 · Small-fixture acceptance

从仓库根目录运行。Run from the repository root.

```powershell
$env:GOMAXPROCS = '4'
go -C go test -mod=readonly -count=1 -run '^TestRefund(Phase|FirstPage|Report|TaskVisibilityEvidence)' ./internal/enterprise/stream ./internal/cli
go -C go test -mod=readonly -run '^$' -bench '^BenchmarkRefundPhasePage$' -benchmem -benchtime=20x -count=2 -timeout=180s ./internal/cli
```

[小库基准](../../go/internal/cli/risk_stream_phase_benchmark_test.go)按现有原生导出构造 3 批配置、4 批业务事实以及独立的单任务批。20 个根任务各选中 100 条业务观测及 32 笔入账。428 批对应 2,430 条观测、8 MiB，3,007 批对应 5,009 条观测、16 MiB。每个库先用普通路径独立生成 20 个参考页。每次计时包含普通查询、完整摘要、首屏 JSON 及逐字节对照。建库、建索引、打开和生成参考页均排除。每个子项重复两轮，运行顺序见下表。

The benchmark builds two temporary stores from native synthetic exports. Three configuration batches and four activity batches are supplemented with independent single-task batches. Each of 20 roots selects 100 business observations and 32 posted refunds. The 428-run store contains 2,430 observations in 8 MiB. The 3,007-run store contains 5,009 in 16 MiB. Before timing, the ordinary reader generates one reference page for each root. Every timed operation includes query, digest, page encoding and byte comparison. Setup, indexing, opening and reference generation are excluded. Each sub-benchmark runs twice.

Windows amd64 · i7-11800H · Go 1.27.5 · `GOMAXPROCS=4` · 20 次串行调用/项 · 20 serial operations per row

| 来源批次 · Runs | 顺序 · Order | 摘要 · Digest | 总耗时 ns/op | 摘要 ns/op | 首屏 ns/op | B/op | allocs/op |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 428 | AB | reference | 7897580 | 4350600 | 4400800 | 5028764 | 40428 |
| 428 | AB | reference | 7196955 | 3949965 | 3949965 | 5030336 | 40423 |
| 428 | AB | checked | 3957645 | 930395 | 930395 | 2986234 | 15283 |
| 428 | AB | checked | 4107005 | 1196225 | 1196225 | 2968668 | 15171 |
| 428 | BA | checked | 3850310 | 993685 | 993685 | 2977898 | 15172 |
| 428 | BA | checked | 4034905 | 1005610 | 1005610 | 2928044 | 15172 |
| 428 | BA | reference | 7147710 | 4098105 | 4098105 | 5022762 | 40429 |
| 428 | BA | reference | 6903200 | 3980330 | 3980330 | 5025144 | 40421 |
| 3007 | AB | reference | 10968845 | 6135580 | 6163690 | 8367163 | 45608 |
| 3007 | AB | reference | 10744850 | 5944940 | 5974330 | 8358695 | 45603 |
| 3007 | AB | checked | 6001470 | 1300585 | 1300585 | 5223002 | 15183 |
| 3007 | AB | checked | 5591430 | 1536310 | 1536310 | 5223733 | 15176 |
| 3007 | BA | checked | 5958600 | 1688190 | 1688190 | 5231947 | 15184 |
| 3007 | BA | checked | 5833775 | 1884295 | 1884295 | 5222018 | 15179 |
| 3007 | BA | reference | 11525545 | 6535885 | 6535885 | 8361624 | 45595 |
| 3007 | BA | reference | 11336440 | 6618120 | 6618120 | 8366754 | 45605 |

| 来源批次 · Runs | 总耗时 · Total ms/op A → B | 完整摘要 · Digest ms/op A → B | B/op A → B |
| ---: | ---: | ---: | ---: |
| 428 | 7.1723 → 3.9963 | 4.0392 → 0.9996 | 5,026,954 → 2,973,283 |
| 3,007 | 11.1526 → 5.8962 | 6.3357 → 1.6123 | 8,364,189 → 5,223,367.5 |

共 320 次计时请求，均与对应参考页逐字节一致。两种规模另取一项，与强制事件索引及全量回放独立核对。第三个小库有 2,109 条可见观测，普通任务和迟到撤权任务分别选中 100、101 条。四项见证的完整报告逐字节一致。事件回放首屏只归一化 `compared_full_replay` 后，与 A、B 均相同。各阶段使用同一台共享主机，不能据此推算生产性能。

All 320 timed requests matched their reference page byte for byte. One task per store also ran against forced event traversal and complete replay. A third fixture contained 2,109 visible observations. Its ordinary task selected 100 observations and the task with a late revocation selected 101. Across all four witnesses, complete reports matched byte for byte. Only `compared_full_replay` was normalized before comparing event pages to A and B. These measurements used a shared host.

[字段与证据测试](../../go/internal/enterprise/stream/query_phases_test.go)核对普通摘要、布局命中、特殊转义回退、仅出现在发现中的引用、首页之外证据的摘要变化，以及损坏任务目录到事件索引的回退。未知字段布局或不支持的转义仍交回原有规范化。普通调用不传计时器，不增加逐条记录的时钟采集，也不改变首屏、数据库、授权或规则。

The [tests](../../go/internal/enterprise/stream/report_digest_test.go) also cover changed schema fields, Unicode and unsupported encodings. A damaged task directory falls back to the event index. Unsupported layouts or escapes use the original canonicalizer. Ordinary calls request no timers and gain no per-row instrumentation. Existing pages, database formats, authorization and rules stay unchanged.

## 百万观测的复验入口 · Separate scale verification

<a id="fixture-preflight"></a>

### 新的合成源准备与只读预检 · New synthetic reference preparation and preflight

在创建计时副本之前，先在单独进程对已关闭的合成参考库运行元数据预检。该入口复用运行时的受权只读打开、任务增量日志及尾批次摘要校验。它检查第 428 代、两任务索引桶均为第 403 代、连续增量、历史增量摘要及 25 条与当前事务绑定的尾批次摘要。记录原件大小、修改时间和索引元数据。不会读取观测、任务载荷或全量回放。预检失败时先修正参考库条件，避免创建无效计时副本。不要对即将计时的独立副本执行预检。

Run the metadata preflight in a separate process on the closed synthetic reference before creating a timed copy. It verifies authorized read-only access, generation 428, both task index buckets at generation 403, a valid continuous delta with the archived digest and 25 tail run summaries bound to the current transaction. It reports the source size, modification time and index metadata. It reads no observations or task payloads and performs no replay. A pass establishes metadata eligibility only. Never run this preflight against a copy about to be timed.

```powershell
# Point to the closed synthetic reference, never a timed working copy.
$env:CATCHCLAW_REFUND_PREFLIGHT_DB = $reference
go -C go test -mod=readonly -count=1 -v -run '^TestPreflightRefundCheckpointFixture$' ./internal/enterprise/stream
```

若第 428 代参考库不可用，可从合成源模板独立生成新的参考库。以下 PowerShell 示例从仓库根目录运行。先为本次试验指定一个新建的空目录 `$work`，在每条命令成功后继续。在准备阶段会生成两份大库，请先确认可用空间及批准的范围。所有写入仅发生在这次新创建的合成文件；既有参考库不参与。第一步还运行既有百万规模基线测试，生成及测试可以用时较长。第二步在新生成的库上构建任务索引，第三步分轮追加 25 批、共 100 条合成撤权到独立新文件。

If the generation-428 reference is unavailable, prepare a new one from the synthetic source templates. Run the following from the repository root with `$work` pointing to a newly created empty directory and continue only after each command succeeds. Preparation creates two large stores, so confirm available space and the approved scope first. Only files created for this preparation are written. Existing references are never inputs. Generation also runs the original scale baseline, which may take considerable time. Build the task index on the newly generated base, then append the 25 batches of four synthetic revocations (100 total) to a newly created distinct database.

```powershell
$env:GOMAXPROCS = '16'
$env:CATCHCLAW_REFUND_SCALE_DIR = Join-Path $work 'base'
$env:CATCHCLAW_REFUND_SCALE_TASKS = '10000'
$env:CATCHCLAW_REFUND_SCALE_RESUME = '0'
go -C go test -mod=readonly -count=1 -timeout=0 -v -run '^TestMeasureRefundStreamScale$' ./internal/cli

$env:CATCHCLAW_REFUND_TASK_DB = Join-Path $env:CATCHCLAW_REFUND_SCALE_DIR 'refund.db'
$env:CATCHCLAW_REFUND_TASK_MODE = 'build'
go -C go test -mod=readonly -count=1 -timeout=0 -v -run '^TestMeasureRefundTaskIndex$' ./internal/cli

$reference = Join-Path $work 'reference-428.db'
$env:CATCHCLAW_REFUND_TASK_MIXED_COPY = $reference
$env:CATCHCLAW_REFUND_TASK_MODE = 'waves'
$env:CATCHCLAW_REFUND_TASK_SAMPLES = Join-Path $work 'waves.json'
go -C go test -mod=readonly -count=1 -timeout=0 -v -run '^TestMeasureRefundTaskIndex$' ./internal/cli

$env:CATCHCLAW_REFUND_PREFLIGHT_DB = $reference
go -C go test -mod=readonly -count=1 -v -run '^TestPreflightRefundCheckpointFixture$' ./internal/enterprise/stream

# Inspect the reference, outside the timed-copy workload.
$env:CATCHCLAW_REFUND_TASK_DB = $reference
$env:CATCHCLAW_REFUND_TASK_MODE = 'inspect'
go -C go test -mod=readonly -count=1 -timeout=0 -v -run '^TestMeasureRefundTaskIndex$' ./internal/cli
```

元数据预检通过后，参考库的独立全事实检查仍须与[历史记录](benchmarks/refund-incremental-runs.txt)一致，共 1,000,109 条观测、986,579,462 序列化字节，事实 SHA-256 为 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`。另外按下方 `phase-replay` 入口核对相同种子任务。文件物理尺寸、页布局及运行环境可能不同，分别记录。只有从这个已验证且已关闭的参考库逐次创建独立新副本、执行全部冻结任务序列并保留正确性及原始计时时，才有新的同机配对证据。预检、源库构建成本和热读都不计入冷读达标结果。

After preflight, the independent full-fact inspection must match the [archived source](benchmarks/refund-incremental-runs.txt), with 1,000,109 observations, 986,579,462 serialized bytes and fact SHA-256 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`. Use `phase-replay` below for an additional independent page witness with the frozen seed. Record physical file size, page layout and environment differences separately. Only successive fresh copies of this validated, closed reference with the complete frozen task sequences, correctness checks and raw timings provide new paired evidence on the same host. Preparation, preflight and warm measurements cannot establish the cold read threshold.


### 固定与变动时点的配对计时 · Paired timing at fixed and moving cutoffs

使用同一个测试构建以及独立关闭的授权合成副本。在 `TestMeasureRefundCheckpoint` 的原始环境变量中保留 `CATCHCLAW_REFUND_CHECKPOINT_DB`、`CATCHCLAW_REFUND_CHECKPOINT_SEED`，每轮为 `CATCHCLAW_REFUND_CHECKPOINT_SAMPLES` 指定未使用的路径。模式选择 `CATCHCLAW_REFUND_CHECKPOINT_MODE=block-reference` 和 `CATCHCLAW_REFUND_VISIBILITY=fixed` 或 `moving`。两侧唯一算法开关是 `CATCHCLAW_REFUND_DIGEST=reference` 或 `checked`，不得启用尾部复用或准备。顶层记录 `digest_mode`。每项 `digest_path` 记录实际路径，触发 `fallback` 时停止该次对照。留空摘要选项保持既有测量方式。

Use the same test build and independent closed synthetic copies. Keep the original DB and seed settings. Give each timed run a new output path. Select `block-reference` and fixed or moving visibility. Change only the digest selector between A and B. The actual digest path must match the requested arm. A fallback invalidates the comparison. An unset selector retains the earlier measurement mode.

```powershell
$env:GOMAXPROCS = '16'
$env:CATCHCLAW_REFUND_CHECKPOINT_MODE = 'block-reference'
$env:CATCHCLAW_REFUND_VISIBILITY = 'fixed'
$env:CATCHCLAW_REFUND_DIGEST = 'reference'
# Supply DB, seed and an unused samples path before each timed run.
go -C go test -mod=readonly -count=1 -v -run '^TestMeasureRefundCheckpoint$' -timeout=15m ./internal/cli

# Independent correctness check after timing, with DB and seed only.
$env:CATCHCLAW_REFUND_CHECKPOINT_MODE = 'phase-replay'
go -C go test -mod=readonly -count=1 -v -run '^TestMeasureRefundCheckpoint$' -timeout=15m ./internal/cli
```

`phase-replay` 对相同种子的第一个任务执行独立只读核对，不写采样文件，不要求旧检查点可用。核对 1,000,109 条可见观测、任务选中数、代数、撤权、交易与引用。保留原始事件回放页及归一化后页的摘要。该顺序运行只验证正确性。百万试验应另报首批 20 项、全部 500 项、打开至首批和打开至完成的总成本。早期归档采用当时的报告投影，不能代替本版对照。

The [replay witness](../../go/internal/cli/risk_stream_query_phases_test.go) reads the first task for the chosen seed without consulting an old checkpoint or writing samples. It checks the visible count, selected rows, generation, revocation, transactions and evidence, then prints fingerprints for both original and normalized event pages. Its sequential calls verify correctness only. Report the first 20, all 500, and elapsed time from open through each milestone separately. Earlier archives predate the evidence and amount corrections.

<a id="scale"></a>

## 百万观测同机实测 · One million observations on the same host

**新副本的 100 ms 目标未通过，#80 保持开放。** 同一可执行文件只切换完整报告摘要。三对新副本的 P95 中位数从 665.81 ms 降至 486.52 ms，仍有 872/1,500 项超过目标。第一对 B 比 A 慢。相同副本再开进程时，改变知悉时刻和固定知悉时刻的 P95 分别降至 33.73 和 32.51 ms。两组均无请求超过 100 ms。保留普通路径作为默认值。

**Fresh copies missed the 100 ms target.** Median P95 fell by 26.9% across three pairs, with one slower pair. With a reopened copy, the moving and fixed cutoff reductions were 30.6% and 36.3%. All six primary fresh runs exceeded 100 ms at P95. A warm result cannot certify first access or a one-off process.

[首批之后的请求 / Requests after each worker’s first call](refund-query-residual.md) · 三轮 B 各保留 480 项，仍有 812/1,440 项超过 100 ms。Excluding the first call of each worker leaves 812 of 1,440 requests over 100 ms across the three fresh B runs.

Windows amd64 · Intel i7-11800H · D: HDD · Go 1.27.5 · `GOMAXPROCS=16` · 3,221,225,472 bytes · 1,000,109 observations · generation 428 · 20 workers × 25 reads

每一轮逐次复制同一关闭的只读合成源，完成后清理这一份临时库，保留[运行记录](benchmarks/refund-phases-runs.txt)和原始纳秒数组。逐轮核对原件大小和最后写入时间。没有声称逐字节比对整库或清空系统缓存。每一对固定同一顺序的 500 个不同根任务。每份副本中依次独立启动新进程，首次固定时点 `fresh`、64 个知悉时刻 `moving`、恢复固定时点 `repeat`。知悉时刻从 10:10:00 UTC 按槽号模 64 递增毫秒，全部晚于最后观测，生效时刻不变。没有并发写入。打开库后的第一批包含 20 个不同读者各自的第一个槽位。

One temporary database at a time. The closed synthetic source stayed read-only. Size and modification time were checked after each cleanup. No whole-file equality claim or OS cache flush. The first fixed, moving and last fixed runs use separate processes on the same copy. The 64 knowledge cutoffs use slot modulo 64 in milliseconds after 10:10:00 UTC. All see the same underlying observations. There were no concurrent writes. Each pair uses the same 500 distinct roots in the same order. The first 20 slots are the first request of each worker.

### 三对汇总 · Three paired runs

单位为毫秒，分配量为每请求平均字节数，超限为三轮合计。P50、P95、P99 分别取排序后第 250、475、495 项，首批 P95 取前 20 项排序后第 19 项，再逐列取三轮中位数。`open + first` 和 `open + wall` 先逐轮相加再取中位数。它们只合计记录的时段，未覆盖进程启动、线程准备、基准框架和间隔。每轮有且仅有一次可测的来源目录读取。

Milliseconds except for counts and allocation bytes per query. Compute ranks 250, 475 and 495 per run, and rank 19 among the first 20. Take separate medians across the three runs. Counts over 100 ms are summed. Sum the two observed intervals within each run before taking their median. These sums omit process startup, worker setup and intervening harness work. Every run recorded one positive source directory read interval.

| 场景 · Arm | Open | First P95 | Open + first | P50 | P95 | P99 | Wall | Open + wall | >100 / 1500 | B/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fresh A | 482.0713 | 1327.0916 | 1793.1753 | 167.0946 | 665.8063 | 1298.9882 | 6508.0920 | 7053.1161 | 1043 | 5017261 |
| fresh B | 471.8474 | 1211.2619 | 1683.1093 | 115.4241 | 486.5202 | 1209.7456 | 4923.3246 | 5395.1720 | 872 | 2887599 |
| moving A | 0.5270 | 51.6181 | 52.1683 | 33.5950 | 48.6154 | 54.9989 | 873.6748 | 874.2250 | 0 | 5041771 |
| moving B | 0.5191 | 28.8108 | 29.3299 | 21.5563 | 33.7315 | 41.0935 | 584.6099 | 585.1290 | 0 | 2875477 |
| repeat A | 0.5173 | 49.9859 | 50.5166 | 34.6544 | 51.0061 | 56.4452 | 911.6389 | 911.6389 | 0 | 5056609 |
| repeat B | 0.5140 | 35.2589 | 35.7953 | 21.2127 | 32.5066 | 38.5737 | 567.4192 | 567.9332 | 0 | 2877353 |

### 分项 P95 · Median of per-run P95 values (ms)

| 场景 · Arm | Sources | Relationships | ↳ Directory | ↳ Payload | ↳ Selection | Evaluation | Page | ↳ Digest | JSON |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| fresh A | 57.3723 | 193.9993 | 115.1720 | 62.0964 | 107.3373 | 136.0165 | 230.8936 | 230.2569 | 1.0900 |
| fresh B | 77.8380 | 165.5803 | 98.8755 | 2.5299 | 97.6879 | 176.0487 | 98.4348 | 91.8970 | 3.3282 |
| moving A | 4.5111 | 9.1998 | 0.5283 | 0.0000 | 9.1685 | 17.4591 | 29.5230 | 29.4424 | 2.0143 |
| moving B | 4.3177 | 10.4979 | 0.5176 | 0.0000 | 10.4979 | 19.2482 | 9.9397 | 9.7353 | 1.7492 |
| repeat A | 4.0305 | 9.7767 | 0.5060 | 0.0000 | 9.7767 | 19.0025 | 30.0910 | 29.9831 | 2.3160 |
| repeat B | 4.1997 | 9.9980 | 0.5184 | 0.4088 | 9.8089 | 19.5075 | 9.2486 | 9.2486 | 1.7652 |

分项 P95 属于不同请求，不能相加。以第三对的第 475 名为例，A 的槽 159 用了 709.1641 ms，其中关系 193.5869、规则 160.6143、首屏 354.9629。B 的槽 255 用了 486.5202 ms，其中来源 45.5785、关系 2.0011、规则 329.5373、首屏 1.0035，另有约 108.4 ms 未归入上述主项。两者不是同一个任务。摘要计时缩短后，调度、事务边界、结果复制、规则求值和随机读取仍需分开测量。

Component P95s describe different observations. In pair three, the A request at rank 475 spent 354.9629 ms building its page. The corresponding rank on B was a different task. It spent 329.5373 ms in evaluation and 1.0035 ms in page construction. About 108.4 ms remained outside the named top-level phases for that request. These intervals include time off CPU. They cannot by themselves distinguish scheduling, storage, memory management and application work.

### 原始记录 · Raw records

A 为参考路径，B 为已校验布局。下列为实测顺序。B1* 的 500 次请求与结果检查已全部通过。外围脚本错误地要求每次摘要计时非零，24 次落在时钟精度内，导致该副本的后两项未运行。保留这份原始记录，以相同构建另取新副本完整复测 B1b，主表只含六份完整副本。另有三次重新打开的计时为零。零时长只表示无可分辨间隔，实际路径单独核对。

A is the reference, B the checked layout. The extra B1* fresh run completed all 500 requests. The wrapper then incorrectly required strictly positive digest intervals. It stopped before moving and repeat when 24 intervals rounded to zero. B1b reran the entire sequence with the same build. The table above includes the six complete copies only. Three warm opens also measured zero elapsed ticks. Use the explicit path to determine the work performed.

| 实测顺序 · Run | Open | First P95 | P50 | P95 | P99 | Wall | >100 / 500 | Zero digest ticks | B/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [A1 fresh](benchmarks/refund-phases-reference1-fresh.json) | 457.8002 | 1335.3751 | 109.2912 | 665.8063 | 1298.9882 | 5357.0082 | 268 | 0 | 5032724 |
| [A1 moving](benchmarks/refund-phases-reference1-moving.json) | 0.5210 | 52.3750 | 32.7898 | 47.3335 | 54.9989 | 868.2096 | 0 | 0 | 5030414 |
| [A1 repeat](benchmarks/refund-phases-reference1-repeat.json) | 0.0000 | 52.2876 | 34.6544 | 51.0061 | 58.0357 | 911.6389 | 0 | 0 | 5056609 |
| [B1* fresh](benchmarks/refund-phases-interrupted-fresh.json) | 285.8056 | 1393.3697 | 117.2331 | 574.9302 | 1414.2989 | 5809.8054 | 266 | 24 | 2914528 |
| [B1b fresh](benchmarks/refund-phases-checked1-fresh.json) | 426.7510 | 1332.7205 | 154.4199 | 696.7156 | 1332.7205 | 6619.8588 | 355 | 28 | 2923558 |
| [B1b moving](benchmarks/refund-phases-checked1-moving.json) | 0.0000 | 28.7798 | 22.5172 | 33.7315 | 41.0935 | 596.4979 | 0 | 1 | 2869596 |
| [B1b repeat](benchmarks/refund-phases-checked1-repeat.json) | 0.0000 | 37.1056 | 19.7162 | 30.6608 | 34.9332 | 538.0188 | 0 | 0 | 2877184 |
| [B2 fresh](benchmarks/refund-phases-checked2-fresh.json) | 471.8474 | 1211.2619 | 115.4241 | 446.4696 | 1209.7456 | 4923.3246 | 307 | 9 | 2885782 |
| [B2 moving](benchmarks/refund-phases-checked2-moving.json) | 0.5258 | 35.5293 | 21.0409 | 33.1731 | 37.4141 | 570.1058 | 0 | 1 | 2875477 |
| [B2 repeat](benchmarks/refund-phases-checked2-repeat.json) | 0.5364 | 35.2589 | 22.4383 | 33.7545 | 41.5965 | 593.0976 | 0 | 0 | 2892939 |
| [A2 fresh](benchmarks/refund-phases-reference2-fresh.json) | 545.0241 | 1327.0916 | 193.4110 | 536.5745 | 1324.9699 | 6508.0920 | 393 | 0 | 5010074 |
| [A2 moving](benchmarks/refund-phases-reference2-moving.json) | 0.5502 | 51.6181 | 33.5950 | 48.6154 | 53.5908 | 873.6748 | 0 | 0 | 5041771 |
| [A2 repeat](benchmarks/refund-phases-reference2-repeat.json) | 0.5173 | 49.0121 | 34.8332 | 51.2038 | 56.4452 | 918.1828 | 0 | 0 | 5059583 |
| [A3 fresh](benchmarks/refund-phases-reference3-fresh.json) | 482.0713 | 1240.8515 | 167.0946 | 709.1641 | 1239.8446 | 6660.1923 | 382 | 0 | 5017261 |
| [A3 moving](benchmarks/refund-phases-reference3-moving.json) | 0.5270 | 49.9198 | 34.0351 | 49.9198 | 58.2159 | 888.6851 | 0 | 0 | 5044793 |
| [A3 repeat](benchmarks/refund-phases-reference3-repeat.json) | 0.5307 | 49.9859 | 31.3215 | 46.4360 | 51.9892 | 828.9732 | 0 | 0 | 5044304 |
| [B3 fresh](benchmarks/refund-phases-checked3-fresh.json) | 479.2788 | 790.3939 | 85.1946 | 486.5202 | 790.3939 | 4611.6752 | 210 | 14 | 2887599 |
| [B3 moving](benchmarks/refund-phases-checked3-moving.json) | 0.5191 | 28.8108 | 21.5563 | 34.0102 | 41.6090 | 584.6099 | 0 | 1 | 2882911 |
| [B3 repeat](benchmarks/refund-phases-checked3-repeat.json) | 0.5140 | 33.0809 | 21.2127 | 32.5066 | 38.5737 | 567.4192 | 0 | 0 | 2877353 |

[归档验收](../../go/internal/cli/risk_stream_phase_evidence_test.go)逐组核对任务、路径、时刻模式、计时范围和首屏有序摘要。主表 9,000 次，加 B1* 共 9,500 次。每组的有序结果与[来源目录复测](refund-visibility.md)对应参考一致。查询期间逐项检查代数、任务、时点、32 笔入账、3,200 最小货币单位、50 个证据引用、额外证据标志和撤权判断。

The [archived evidence test](../../go/internal/cli/risk_stream_phase_evidence_test.go) checks task order, path, cutoff mode, timing ranges and ordered page digests against the matching independently recorded visibility sample. The 18 primary sets contain 9,000 reads, plus 500 from B1*. The running harness also checked each generation, task, cutoff, 32 transactions, gross of 3,200 minor units, evidence limit, additional evidence flag and revocation decision.

另对 B3 的 `scale-task-02983` 单独复核。普通任务块选中 100 条，事件索引与全量复算读取 1,000,109 条，用时 206,962.3107 ms。三条路径的完整报告摘要一致。事件页只归一化 `compared_full_replay` 后，与 A、B 的首屏相同。仅此一项在百万库做了全量见证。

One independent replay witness used seed 1064129939, task `scale-task-02983`. The task block selected 100 rows. Event traversal with complete replay read 1,000,109 observations and took 206,962.3107 ms outside the benchmark. The three report digests agreed. Normalizing only `compared_full_replay` yielded the same first page. The other timed requests did not run a full replay.

- Report SHA-256 `4536d1a2dcce484887df8b4b86a828cbfc8b9743441b32f68394a25156a6d1d0`
- A, B and normalized event page SHA-256 `2f98973c84f4d5177d11c094825a35416c43ad15b3e955e255f0bff70ec2b344`
- Original event page SHA-256 `06739db8a221619730c3220b79b30b8c3a6802244211e5e9e91765a294091991`

仅复查已提交的 19 组记录，可执行以下命令，无需取得百万事件数据库。Verify the 19 committed sets without the large store.

```sh
go -C go test -mod=readonly -count=1 -run '^TestRefundPhaseEvidence$' -v ./internal/cli
```
