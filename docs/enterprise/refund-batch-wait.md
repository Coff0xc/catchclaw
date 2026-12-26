# 查 500 个退款任务要等多久 · Waiting for one complete refund batch

[命令 / CLI](refund-batch.md) · [原始计时 / Measurements](benchmarks/refund-batch-wait.json) · [计时程序 / Timer](../../go/internal/cli/risk_stream_batch_wait_test.go) · [#292](https://github.com/Coff0xc/catchclaw/issues/292) · [English](#en)

## 操作建议

**新文件首次批量查询可考虑预载，访问刚读过的文件先用按需读取。** 在本机机械盘上，一条命令读取 500 个不同任务，允许 20 个读者。新副本开启增量复用和 80 MiB 任务块预载后，从启动到退出的中位数为 **3.802 秒**，相比仅使用经核对的摘要编码的 6.945 秒下降 45.3%。保留增量复用，只比较是否预载，6.671 秒降至 3.802 秒，下降 43.0%。

同一副本再启一个进程，增量复用和预载组合要 **0.625 秒**，仅使用经核对的摘要编码要 0.494 秒。保留增量复用、移除预载时为 0.496 秒。这三组重开文件的对照均看到预载增加等待。显式准备在新副本的三组对照中有一组快于只预载。三次测量不足以断定所有设备上的收益。默认行为不变。`--preload-task-index-mib 80` 限制的是压缩任务块字节数，不能作为进程总内存上限。

本次只比较显式选项，`checked` 也不是默认选项。`--tasks` 在所有读取完成并重新核对授权后写出一个有序 JSON 数组。第一段输出已经包含全部查询的等待。不要把批次时间除以 500 当作单任务时延，也不要根据批次总时间声称 [#80](https://github.com/Coff0xc/catchclaw/issues/80) 通过。另见[单任务分段计量](refund-query-phases.md#scale)与[排除每位读者首项后的分析](refund-query-residual.md)。

## 试验口径 · Conditions

| Mode | 只读选项 / Additional read flags |
| --- | --- |
| checked | `--checked-digest` |
| reuse | `--reuse-tail` |
| loaded | `--reuse-tail --preload-task-index-mib 80` |
| prepared | `--reuse-tail --preload-task-index-mib 80 --prepare-dynamic` |

同一台 Windows amd64、Intel i7-11800H、D 盘机械盘、Go 1.27.5、`GOMAXPROCS=16`。使用同一个原生命令和同一个计时程序。1,000,109 条合成观测，第 428 代，生效和获知时点均为 2026-12-20 10:10:00 UTC。固定的三份任务顺序来自[上轮](refund-query-phases.md#scale)的三个种子，每份 500 个不同任务。不同组的任务集合可能重叠。四种模式的运行顺序按下表轮换，每项先在新副本运行，再对同一文件重开进程。组间核对源库长度与修改时间。

| Round | Seed | Order | 含迟到撤权的根任务 / Changed roots | 数组字节 / JSON bytes |
| --- | ---: | --- | ---: | ---: |
| 1 | 1582236524 | checked → reuse → loaded → prepared | 6 | 5826212 |
| 2 | 857089304 | prepared → loaded → reuse → checked | 4 | 5826142 |
| 3 | 1064129939 | reuse → prepared → checked → loaded | 4 | 5826142 |

每一份合成副本为 3,221,225,472 字节。原件在复制和查询期间只读共享，使用同卷 `robocopy /J`，从未同时保留两份工作副本。12 轮实际复制耗时 58.239–60.879 秒，属于试验准备，不计入命令等待。初次外层 PowerShell 拆分测试参数，驱动程序在启动读取前退出。已保留该次复制与清理记录，修正引号后重做。合计 13 份副本逐一清理，原始长度与最后写入时间均未变。未逐字节比较整个库，没有清空操作系统或设备缓存。主机不是专用实验环境。

## 结果 · Results

单位毫秒，每格为三条进程观测的中位数。父进程在调用 `cmd.Run` 前计时，涵盖创建进程、读取清单和策略、授权、开库、可选预载或准备、查询、关库、发布前复查与管道输出。`First` 为第一次读到非空标准输出，`Complete` 为收到最后一段，`Exit` 为等待进程退出且管道读取完毕，`Verified` 另含父进程校验。输入清单生成、复制、清理与父进程自身启动另计。各列独立取中位数。

| Mode | File | First (ms) | Complete (ms) | Exit (ms) | Verified (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| checked | fresh | 6929.7075 | 6935.8294 | 6944.9478 | 6995.5325 |
| reuse | fresh | 6647.7800 | 6657.0548 | 6671.3543 | 6719.9399 |
| loaded | fresh | 3747.5928 | 3757.2764 | 3801.9890 | 3867.6473 |
| prepared | fresh | 3827.4662 | 3838.3518 | 3878.2525 | 3928.2686 |
| checked | restart | 479.5029 | 484.4421 | 493.7152 | 531.7153 |
| reuse | restart | 485.3260 | 488.0476 | 495.9756 | 541.8471 |
| loaded | restart | 586.2523 | 593.9857 | 625.4114 | 676.2719 |
| prepared | restart | 561.3215 | 564.5664 | 602.3438 | 644.6907 |

24 次进程启动、12,000 项首屏核验。每项核对顺序、根任务、时点、代数、32 笔交易、3,200 最小货币单位、撤权原因、首屏 50 条引用和尚有更多证据。每组 8 个完整数组的 SHA-256 一致。同一份文件重开时还逐字节比较上一次输出。每个数组的有序逐页摘要与旧试验保存的固定时点结果一致。这些是已有[全量复算对照](refund-query-phases.md#scale)的独立回归，本轮没有对所有 12,000 项重新遍历百万条原件。

<a id="en"></a>

## Guidance for operators

For this workload, loading the task index before querying a newly copied file helped even with preparation included. Median time to exit was 3.802 seconds with reuse and preload versus 6.671 seconds with reuse alone and 6.945 seconds with the checked encoder. The ranking changed after restart on the same file. The corresponding medians were 0.625, 0.496 and 0.494 seconds. Keep the defaults and measure with the intended file, budget and task mix. There are three process observations per cell. A fresh file does not ensure a cold system cache.

The timer starts just before launching the native command and includes policy checks, opening and closing the store, optional preparation, query work and output. The command verifies authority again before it emits the ordered array. First output is the first non-empty chunk observed by the parent. Exit includes draining the pipe. Verified includes independent parent-side checks. Copying the fixture and building the task manifest happen outside the timed call. Each of the 24 commands returned the same page sequence as the corresponding saved fixed-cutoff experiment. The 12,000 checked pages are repeated observations of three workloads. Per-query P95 and full replay have their own tests.

## 复核 · Reproduction

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefund(BatchWaitEvidence|PhaseResidualEvidence)$' ./internal/cli
```

以上两项仅读取已提交的小型记录。需要另测时，为每种条件单独准备一份已关闭写入的合成库副本。禁止把生产库或唯一原件交给试验。文件命名为 `batch-copy.db`，测试只读。调用方负责逐份创建与清理，保存输出后再开始下一项。不要在并发写入或清理中运行。

For new measurements, prepare the matching [synthetic fixture](refund-stream-incremental.md) and a single disposable closed copy per condition. Start in the repository root with a local Go toolchain. Supply `BATCH_DIR` as an absolute private directory containing that copy under the required name. On Windows set the environment values with PowerShell and quote dotted test flags separately. Run in the package directory so the test can locate the bundled policy and stored task order.

```sh
go -C go build -mod=readonly -buildvcs=false -trimpath -o "$BATCH_DIR/batch-reader.exe" .
go -C go test -mod=readonly -c -buildvcs=false -trimpath -o "$BATCH_DIR/batch-timer.exe" ./internal/cli
cd go/internal/cli
GOMAXPROCS=16 CATCHCLAW_REFUND_BATCH_COPY="$BATCH_DIR/batch-copy.db" \
  CATCHCLAW_REFUND_BATCH_MODE=loaded CATCHCLAW_REFUND_BATCH_ROUND=1 \
  "$BATCH_DIR/batch-timer.exe" '-test.count=1' '-test.v' '-test.timeout=8m' '-test.run' '^TestMeasureRefundBatchWait$'
```

The program accepts only the recorded modes and rounds. A single invocation starts two reader processes. After it exits, retain both `batch_wait` lines and verify cleanup before the next copy. A new measurement will have its own times and build digests. See the [retained evidence check](../../go/internal/cli/risk_stream_batch_wait_evidence_test.go) for the ordering and median assertions.
