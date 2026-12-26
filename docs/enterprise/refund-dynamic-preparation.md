# 长驻退款读取者的启动核验 · Preparing a refund reader

[工作项 #80](https://github.com/Coff0xc/catchclaw/issues/80) · [前一轮动态读取实验](refund-tail-runtime.md) · [读取实现](../../go/internal/enterprise/stream/prepare_dynamic.go) · [逐轮日志](benchmarks/refund-prepared-runs.txt)

> 归档计时走动态查询。另行比较的首屏与回放采用当时的 v1 检查点，不能证明当前 v2 命中性能。复测 `verify` 和 `replay` 时先[重建当前目录](refund-citations.md)，另计构建成本。
>
> Timed calls used the dynamic reader. The separate page and replay comparisons used a v1 checkpoint. Rebuild the current catalog before `verify` and `replay` and account for the build separately. These results give no v2 hit timings.

**结论**　B 在三组新副本上的首批和整轮请求 P95 均低于 100 ms，前提是长驻读取者已完成显式准备。打开到首批服务的估计耗时和打开到全部查询结束的中位数均上升。保留原有默认读取方式及 [#80](https://github.com/Coff0xc/catchclaw/issues/80) 跟踪，不把这组结果当作单次 CLI 启动达标。

## 适用场景

同一读者在固定获知时点反复查询不同任务，且能单独报告启动时间时，可显式调用 `Store.PrepareDynamic`。它不接受任务标识，不读检查点和具体任务块，也不预先计算业务判定。原有动态查询、事件索引、全量回放、固定时点检查点和单次 CLI 入口保持原行为。调用前可另选预载任务块，本次配对两边都选了预载。

[上轮 B 的三组预载结果](refund-tail-runtime.md#所有轮次)中，60 个首批请求全部超过 100 ms，每轮 19 个请求等待同一份来源目录。这个等待的首批 P95 为 419.5458、424.0208、399.8248 ms。之后还有 13 个增量查询和 5 个普通查询超时。将同一份来源目录及有界增量提前核对，可以减少多个读者同时等待首次读盘的时间。服务就绪前的准备成本仍须完整计量。

### 读取边界

1. 在一个只读事务内检查当前授权、来源目录及获知时钟，检查断流和恢复标记，按原有规则读取共享配置并核对来源身份。
2. 检查任务索引和增量摘要。无变动键时返回 `empty`。有增量时按原上限校验 64 个批次、4,096 条记录及 4 MiB 正文。首次成功核验返回 `load`，同一事务快照及获知截止内的后续命中返回 `reuse`。缺索引、旧库缺少增量摘要、摘要不可用或超出预算会返回 `Ready=false`、`unavailable`，普通查询仍可回到关系边界遍历或事件索引。
3. 有效范围限定为当前事务、证据代数和获知截止。事件截止改变时重新过滤观测。每个请求仍需检查覆盖、配置、关系边界，重新运行规则并生成完整报告摘要。准备时的 `ActiveGaps` 只说明当前缺口数，`Ready` 只说明读取结构的状态，两者不能代替业务证据判定。
4. 取消、授权、来源时钟和配置读取错误会返回错误。调用方应处理错误，不能将故障当作已核实。遇到新提交、较早获知时点或重启，读取者会自动重新核对相应数据，不能继承旧的“无风险”结论。

```go
// store is already open under its registered synthetic policy.
if _, err := store.PreloadTaskIndex(ctx, 80<<20); err != nil {
    return stream.Page{}, err
}
prep, err := store.PrepareDynamic(ctx, at, knownAt)
if err != nil {
    return stream.Page{}, err
}
if !prep.Ready {
    s, err := store.QueryWithOptions(ctx, taskID, at, knownAt, stream.QueryOptions{})
    if err != nil {
        return stream.Page{}, err
    }
    return s.FirstPage()
}
return store.PageWithReuse(ctx, taskID, at, knownAt, stream.QueryOptions{})
```

示例展示已建立任务索引的部署。没有合适索引或内存预算时可省略 `PreloadTaskIndex`。多次请求复用同一 `Store`，将准备与后续请求分开记录。撤回时移除显式准备步骤即可。没有磁盘格式、事件、索引或检查点迁移。

## 同机对照

- A 使用 [#189 的隔离源码](https://github.com/Coff0xc/catchclaw/tree/76ee0c80b01945072681add517ea9283f530224c)。B 在同一快照增加准备方法、测试与计时。冻结后的测试二进制 SHA-256 分别为 `087e5edfee496b1b149c8b538e51fea263737d8fab465c3ff11514fad7cce727` 和 `056d54ca09345ed95a621b7a539f808ec105a2749613bd55870534576faa8a50`。后加的归档自检不参与基准。
- Windows 11、i7-11800H、D 盘 WDC WD10SPZX 机械硬盘、Go 1.27.5、`GOMAXPROCS=16`。沿用第 428 代合成库，3,221,225,472 字节，包含 1,000,000 条初始业务观测、100 条迟到撤权和 9 条共享配置。规范化观测指纹 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8` 来自[上轮归档](refund-checkpoint-layout.md)，本轮没有对原库另做全表扫描。
- 依次运行 B1、A1、A2、B2、A3、B3。每轮仅用同卷独立新副本，`robocopy /J` 逐次复制，每份耗时 58.238 至 62.470 秒，原库以只读共享句柄保护。首读后另启进程重读同一文件。保留测量后删除该轮临时库，未清除系统和设备缓存。新文件不能保证物理冷启动。
- 两侧都显式使用 `PageWithReuse` 和 80 MiB 预载上限，实际校验并预载 71,513,865 字节。每组种子依次为 `1582236524`、`857089304`、`1064129939`。首批前没有执行具体任务查询。20 个读取者各查 25 次，相同种子使用相同的 500 个已知根任务和槽位顺序。计时从 Go 查询调用到首屏 JSON 编码完成。首批 P95 取前 20 个槽位升序第 19 项，整轮 P95、P99 取 500 项的第 475、495 项。
- 单位均为毫秒。打开、预载、动态准备和查询窗口分别记录。合计为四项之和，不含副本复制、进程启动和测试框架开销。启动至首批为前三项加首批 P95，仅用于估算从打开到首批服务的成本。超过 100 ms 按单次请求计数。表内每一行均链接原始纳秒记录。

## 三组对照结果

- 新副本查询 P95 的三轮中位数从 100.3859 降至 45.8226 ms。A 的三轮中一轮低于 100 ms，B 的三轮全部低于 100 ms。首批 P95 中位数从 545.3812 降至 26.1714 ms。每侧共 1,500 次首次进程请求，超过 100 ms 的次数从 77 降至 12。
- B 为此额外花费 1,430.1441 至 1,672.6943 ms，中位数 1,591.4331 ms。从打开到首批服务的估计耗时中位数从 2,397.3874 增至 3,437.1913 ms，增加 43.4%。从打开到全部 500 个请求结束的计时合计中位数从 3,681.2748 增至 3,866.8039 ms，增加 5.0%。第 1、3 组变慢，第 2 组变快。
- 重启后 A、B 的整轮 P95 中位数分别为 34.7564 和 34.7177 ms，所有请求均低于 100 ms。第 2 组从 29.9545 升至 36.1514 ms。同文件重启未呈现稳定的额外收益。
- 槽位 0 是第一个预定任务，其他并发请求可能更早完成。平均分配按查询窗口的累计分配字节数除以 500 计算，未计入预载与准备。表内各列先独立计算每轮数值，正文中位数取同类三轮的中间项。

| 版本、轮次、进程 | 打开 | 预载 | 动态准备 | 槽位 0 | 首批 P95 | 启动至首批 | P95 | P99 | 最大 | 超过 100 ms | 查询窗口 | 合计 | 平均分配 B/次 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [B1 首次](benchmarks/refund-prepared-candidate-loaded-reference1.json) | 46.2162 | 1756.6650 | 1430.1441 | 12.8743 | 26.1714 | 3259.1967 | 45.8226 | 55.8300 | 67.5467 | 0 | 456.2299 | 3689.2552 | 2,885,330 |
| [B1 重启](benchmarks/refund-prepared-candidate-loaded-reference1-repeat.json) | 0.5429 | 201.3442 | 3.5103 | 17.5731 | 36.1669 | 241.5643 | 34.7177 | 48.7499 | 66.1940 | 0 | 379.7821 | 585.1795 | 2,871,997 |
| [A1 首次](benchmarks/refund-prepared-control-loaded-reference1.json) | 84.0658 | 1732.7154 | — | 523.6274 | 536.6569 | 2353.4381 | 151.6570 | 579.8635 | 1168.1669 | 27 | 1800.3944 | 3617.1756 | 2,894,622 |
| [A1 重启](benchmarks/refund-prepared-control-loaded-reference1-repeat.json) | 0.5221 | 205.1938 | — | 20.5396 | 34.0261 | 239.7420 | 34.7564 | 54.9122 | 87.8586 | 0 | 404.9855 | 610.7014 | 2,898,976 |
| [A2 首次](benchmarks/refund-prepared-control-loaded-reference2.json) | 50.0837 | 1957.8503 | — | 545.3812 | 545.3812 | 2553.3152 | 75.5994 | 545.3812 | 1261.9503 | 24 | 1954.0469 | 3961.9809 | 2,859,779 |
| [A2 重启](benchmarks/refund-prepared-control-loaded-reference2-repeat.json) | 0.0000 | 206.7609 | — | 15.4107 | 39.3796 | 246.1405 | 29.9545 | 45.1481 | 77.8725 | 0 | 346.5438 | 553.3047 | 2,877,286 |
| [B2 首次](benchmarks/refund-prepared-candidate-loaded-reference2.json) | 46.9878 | 1752.5519 | 1672.6943 | 15.0905 | 31.1147 | 3503.3487 | 34.7909 | 50.7623 | 66.8359 | 0 | 394.5699 | 3866.8039 | 2,879,907 |
| [B2 重启](benchmarks/refund-prepared-candidate-loaded-reference2-repeat.json) | 0.0000 | 204.2384 | 4.5343 | 14.4314 | 42.3904 | 251.1631 | 36.1514 | 48.8883 | 71.3732 | 0 | 381.2561 | 590.0288 | 2,877,533 |
| [A3 首次](benchmarks/refund-prepared-control-loaded-reference3.json) | 50.5593 | 1800.4052 | — | 531.1759 | 546.4229 | 2397.3874 | 100.3859 | 546.4229 | 1162.3477 | 26 | 1830.3103 | 3681.2748 | 2,891,283 |
| [A3 重启](benchmarks/refund-prepared-control-loaded-reference3-repeat.json) | 0.5344 | 204.7699 | — | 21.6993 | 37.5353 | 242.8396 | 35.3596 | 53.9908 | 85.0260 | 0 | 402.8157 | 608.1200 | 2,899,322 |
| [B3 首次](benchmarks/refund-prepared-candidate-loaded-reference3.json) | 36.5771 | 1790.8542 | 1591.4331 | 11.8816 | 18.3269 | 3437.1913 | 64.5080 | 112.6414 | 173.8520 | 12 | 503.6281 | 3922.4925 | 2,881,358 |
| [B3 重启](benchmarks/refund-prepared-candidate-loaded-reference3-repeat.json) | 0.0000 | 203.5129 | 3.0595 | 20.7198 | 28.9173 | 235.4897 | 31.8383 | 40.2767 | 46.8109 | 0 | 353.4584 | 560.0308 | 2,869,901 |

### 主要耗时与剩余长尾

A 三轮首次读取各有 19 个请求记录了来源目录等待。每轮第一次读取增量分别耗时 1,049.5533、1,165.5999、1,069.9299 ms。A 第 2 组有 24 次请求超过 100 ms，第 3 组有 26 次，分布在 500 项样本的 P95 分界两侧。只看这个分位数容易漏掉首批等待。

B 每轮准备核对 428 份来源、9 条共享配置、100 条追加记录。没有活动断流标记。每个进程的增量核验只在准备阶段发生一次。真正收到请求后才检查与该任务关联的关系边界。下表是准备分项和请求期间的边界核对耗时，时钟分辨率可能使较短耗时为零。

| 轮次与进程 | 来源目录 | 缺口核对 | 共享配置 | 增量 | 动态准备 | 增量请求数 | 关系边界核对最大值 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B1 首次 | 345.9285 | 0.0000 | 131.9296 | 952.2860 | 1430.1441 | 6 | 45.7376 |
| B1 重启 | 2.5092 | 0.0000 | 0.0000 | 1.0011 | 3.5103 | 6 | 0.5543 |
| B2 首次 | 424.4089 | 0.0000 | 139.4008 | 1108.8846 | 1672.6943 | 4 | 37.1950 |
| B2 重启 | 2.5137 | 0.0000 | 1.0084 | 1.0122 | 4.5343 | 4 | 0.0000 |
| B3 首次 | 394.1988 | 0.0000 | 151.8571 | 1045.3772 | 1591.4331 | 4 | 99.5399 |
| B3 重启 | 1.5506 | 0.0000 | 0.0000 | 1.5089 | 3.0595 | 4 | 0.5241 |

B 的 12 次超时全部发生在第 3 组新副本，P99 为 112.6414 ms。其中普通预载请求 10 项、增量请求 2 项。最慢的槽位 156 共 173.8520 ms，关系处理约 81.97 ms，规则约 34.87 ms，首屏生成约 57.01 ms。普通预载请求中，槽位 149 的规则求值约 147.24 ms，槽位 150 的首屏生成约 128.99 ms。分项时间包含调度等待，仅凭本轮记录无法将这些长尾归因于磁盘或 CPU。

## 正确性、回退与缺口

- 两侧 12 个计时进程共 6,000 项请求。每轮的任务号顺序和按槽位排列的 500 项响应摘要，与对应种子已归档的检查点相同。B 的 3,000 项请求在准备以后运行。每次检查根任务、证据代数、撤权状态、32 笔交易、3,200 分金额、首屏 50 条证据引用及后续标志，没有复用业务判定。
- 最后一份 B 副本结束计时后另启独立进程。按原有 `verify` 口径，以启用增量复用的动态分段查询对照检查点，不调用启动准备。10,000 个根任务及其子任务共 20,000 个首屏逐项 JSON 一致，用时 32,217.251 ms，按任务键排序的摘要为 `63e24ec2c69eadcfe7cd6fda720445725d1156e1727226468657b73b8e64bd3b`。
- 只有 `scale-task-00000` 进行了强制事件索引和全部 1,000,109 条原始观测的完整回放。两份完整报告逐字节一致，摘要为 `3c4af3ebe58c7b254d22531614bbbee86f3493bbff0d7765a6d2143007a07c52`。复原回放标记后首屏与检查点相同。该项单独使用 `GOMAXPROCS=3`、`GOMEMLIMIT=2300MiB` 和 `GOGC=18`，耗时 155,704.400 ms，按 250 ms 间隔采样的工作集峰值为 4,060,942,336 字节。
- 本轮仅测预载后、已完成追加的静态合成副本。未测持续生产写入、NVMe 新副本、未预载动态查询及客户系统。3,007 个源包的历史对照仍见[原报告](refund-stream-acceptance.md)，属于另一条路径。
- [源与增量测试](../../go/internal/enterprise/stream/prepare_dynamic_test.go)还验证了事务变更、取消、源时钟与授权损坏、无任务块依赖、无索引、缺失摘要、跨时点及 65 个追加批次的回退。20 个并发准备者共享一次成功的增量扫描。[并发集成测试](../../go/internal/cli/risk_stream_prepare_dynamic_test.go)在撤权、断流与恢复写入期间将读取结果与同事务全量回放核对，重启后再与独立事件索引首屏比较。

## 如何复核

从仓库 `go/` 目录执行。第一项只读归档 JSON，检查任务顺序、摘要、时间区间、首屏路径与增量核验次数。另两项使用本地临时小库，覆盖无索引、旧写者缺摘要、来源损坏、缺口、迟到撤权、重启、取消、跨时点、超限与并发提交。

```sh
go test -count=1 -v ./internal/cli -run '^TestRefundTaskPreparedEvidence$'
go test -count=3 -shuffle=on ./internal/enterprise/stream -run '^TestPrepareDynamic'
go test -count=3 -shuffle=on ./internal/cli -run '^TestRefundTaskDynamicReadiness$'
```

独立复测大库时，请按[原有流程](refund-checkpoint-layout.md#如何复测)准备相同代数、已关闭的合成副本。使用单独的读取进程，每次指定一个全新的 JSON 输出路径。按以下设置运行 A，B 仅将 `CATCHCLAW_REFUND_PREPARE_DYNAMIC` 设为 `1`。这里的 `ready_ns` 记录任务块预载，`prepare_dynamic_ns` 单列来源和增量准备，`wall_ns` 记录整个查询窗口。

```sh
GOMAXPROCS=16 \
CATCHCLAW_REFUND_CHECKPOINT_DB="$copy" \
CATCHCLAW_REFUND_CHECKPOINT_MODE=loaded-reference \
CATCHCLAW_REFUND_CHECKPOINT_SEED=1582236524 \
CATCHCLAW_REFUND_CHECKPOINT_SAMPLES="$newfile" \
CATCHCLAW_REFUND_REUSE_TAIL=1 \
CATCHCLAW_REFUND_PREPARE_DYNAMIC=0 \
go test -count=1 -v -timeout=15m ./internal/cli -run '^TestMeasureRefundCheckpoint$'
```

Only use an authorized synthetic copy. Startup checks are explicit and are billed separately from query time. The reader recomputes the case for each request, including current coverage and transaction boundaries. Do not use a prepared request percentile as a cold-start or end-to-end latency promise.
