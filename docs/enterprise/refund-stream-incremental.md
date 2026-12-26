# 退款增量更新、回退与复测

[规模验收 #80](https://github.com/Coff0xc/catchclaw/issues/80) · [上一轮基线](refund-stream-next.md) · [合成输入](../../examples/enterprise/behavior/stream.md) · [运行记录](benchmarks/refund-incremental-runs.txt)

在一百万条业务观测上追加 100 条撤权，写完重启后 **495/500** 次仍可直接读取原压缩块。其余 5 次均涉及撤权，重新读取新增证据后每次得到 101 条关联观测。25 轮并行读写的读 P95 为 51.496 ms。终版复测的独立新副本 P95 为 **211.695 ms，未达 100 ms 目标**，立即重启复用同一文件为 43.394 ms。结果来自共享机器上的合成数据。

## 哪些数据可以复用

- [写入](../../go/internal/enterprise/stream/store.go)和[覆盖变更](../../go/internal/enterprise/stream/gap.go)在提交来源和代数的同一事务内维护[关系增量](../../go/internal/enterprise/stream/task_delta.go)。记录位于 `refund-stream/v1` 桶的 `refund-task-delta/v1` 键中，包含索引构建代数、已覆盖代数、去重排序后的关系标识和 SHA-256。相同批次重投不推进代数，失败的混合批次整体回滚。
- 新证据到旧连通分量的任意路径都必须先经过一条共享关系。[关系提取](../../go/internal/enterprise/stream/index.go)涵盖任务和父任务、授权、操作、尝试、交易和冲正、关联标识及事件身份。新事实的所有关系都加入增量。查询逐条检查整个旧分量，即使某条桥接证据尚未达到查询时点，也会检查与增量相交的关系。新任务和超大分量继续由事件索引读取。
- [查询](../../go/internal/enterprise/stream/query.go)按当前事务的代数和已知时点查找来源目录。权限、目录事实与断流或恢复信号随每次查询重新读取。复用的块只提供候选观测，仍需依据业务时点与已知时点过滤，重新计算可见关系并执行完整规则。内存预载也要通过相同检查。
- 关系增量最多保存 16,384 个不同标识，最大 524,336 字节。达到上限后再引入新标识，或发生代数断档、索引桶代数不一致、摘要错误时，整个索引回退到原事件路径。后续追加不能补齐缺失时间段。可在维护窗口使用 `--build-task-index` 原子重建。该方案不持续压缩增量，也不消除重建成本。
- 旧 v1 数据库无需迁移。两个派生索引桶仍保留构建时的代数，较老的读者遇到新代数会选择事件索引。旧写者产生的缺档会让新版也回退。强制 `--event-index` 可直接绕过派生索引。若显式预载发现断档会报错，若增量完整则允许预载，但受影响任务仍要核对增量。数据库和授权策略须由可信操作员管理，摘要只能检查内容一致性。

### 受影响的任务如何复算

1. [新增批次核对](../../go/internal/enterprise/stream/task_tail.go)在 `refund-task-runs/v1` 中保存最多 64 个新增业务来源批次的标识和内容摘要，绑定增量摘要和数据库事务编号。读取时核对当前可见批次原文，按时间过滤，将旧任务分量与新增事实一起重新连通。任何由新证据引入的可达关系都必须在原事件索引中只指向这批新增来源。若发现另一旧分量、身份不符或无法确认范围，则改为逐条核对。
2. [逐条核对](../../go/internal/enterprise/stream/task_overlap.go)从旧可见分量与新增关系的所有交点开始，使用原事件索引继续追踪。重叠证据必须按原始字节和出现次数匹配。两个观测即使使用同一事件标识，也不会因标识相同而被丢弃。新证据连到其他旧任务时，会继续读取与其相连的事实。
3. 两种增量核对各自最多处理 4,096 条、4 MiB 原始证据。无法确认一致、超预算或块引用损坏，放弃候选并从任务标识开始重新走事件索引。未确认的部分结果不会混入回退结果。主证据损坏时仍可能报错。

## 选择读取路径

沿用上一轮的 `risk stream` 参数。默认按需读取单块。可选的 `--read-segments` 适用于同一进程内分散查询多个历史任务，例如 Go 服务依次核对多笔退款。首次查询成本较高，单次命令通常更适合默认方式。该选项不能与 `--event-index` 或 `--preload-task-index-mib` 同时出现。

```sh
demo=examples/enterprise/behavior/demo
common=(--policy "$demo/import-policy.json" --db "$work/refund.db"
        --region eu-demo --environment prod-sim --connector refund-shared)
query=(--task scale-task-00000 --at 2026-12-20T10:10:00Z)
"$cli" risk stream "${common[@]}" "${query[@]}" --read-segments
"$cli" risk stream "${common[@]}" "${query[@]}" --event-index
```

Go 调用者可使用 `stream.QueryOptions{ReadSegments: true}`。[分段读取](../../go/internal/enterprise/stream/segment_read.go)首次访问时扫描最多 32,768 个任务的目录引用，超过容量直接查询磁盘目录。每次只读取实际命中的连续段。首次命中按 64 KiB 分块计算段摘要，同一库实例只同时执行一次新段扫描。256 个槽保存最近校验的摘要，槽碰撞会重新校验。每次仍独立校验请求块。压缩载荷由数据库映射提供，不在 Go 堆中保留整库副本。系统仍可能缓存已读取的页。该选项不会读取查询序列、预载未命中的段或缓存规则结论。

可从 `QueryTiming.Path` 核对实际读取路径。首屏和完整报告的公开格式均保持不变。

| 路径 | 本次读取 |
| --- | --- |
| `block` | 按需读取已校验的候选块 |
| `segment` | 使用受限目录和按需整段校验 |
| `preloaded` | 使用显式预载的压缩块 |
| `tail` | 旧候选块与已核实的新增来源批次合并 |
| `delta` | 沿相交关系继续读取，核对重叠原文 |
| `event` | 使用完整事件关系索引 |

本轮读取者只缓存一份与代数及已知时点匹配的来源目录。下列实验固定已知时点。后续[目录读取改动](refund-visibility.md)允许同一读者在同一事务和代数内，跨不同已知时点复用同一可见来源前缀。已解码的增量记录仍按确切的已知时点隔离。

## 验证方法与设备

与[前次测量](refund-stream-next.md)使用同一台 Windows 11 26200 机器，i7-11800H、约 16 GiB 内存、D 盘 WDC WD10SPZX SATA 机械硬盘、Go 1.27.3。常规测试 `GOMAXPROCS=16`。设备由多项工作共享，每次只运行一个规模测试进程。独立新副本使用 `robocopy /J` 从已关闭文件复制。复用测试也重启 Go 进程。没有清空文件系统或设备缓存，独立副本不能证明设备完全冷启动。

- 第 403 代数据含 403 个批次、10,000 个根任务和同数子任务，1,000,000 条业务观测加 9 条配置，规范化观测指纹为 `e5a3ca53c833f5ca087ea884ff1789ca56c1ffe7fd7f71657af6321d9c7fb875`。
- 第 428 代针对每 100 个根任务中的第一个追加撤权，分 25 批、每批 4 条。新增 100 条业务观测，规范化内容共 986,579,462 字节，1,000,109 条观测的指纹为 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`。库文件仍为 3,221,225,472 字节。原任务目录和压缩块分配页合计 76,795,904 字节，增量记录 9,648 字节，新增批次摘要 1,672 字节，后两项未计数据库页开销。
- [测量代码](../../go/internal/cli/risk_stream_task_scale_test.go)先查根任务 0，再串行预热 20 个任务。20 个读取者各执行 25 次，任务号仍为 `(17 + slot × 7919) % 10000`。每次计入来源读取、关系选择、规则计算、首屏生成、完整报告摘要与首屏 JSON 编码。首查和串行预热另计。每次验证 32 笔交易、3,200 分、50 条证据引用且仍有更多证据、任务身份、实际读取路径与撤权状态。
- 表中单位均为毫秒。中位数按上一轮口径取排序后第 251 项，P95 取第 475 项。分项 P95 不能相加得到总 P95。单项显示为 0 可能源于系统计时精度。每个链接包含原始纳秒样本，`mixed` 字段额外给出读代数、路径和每批写耗时。

### 固定第 403 代

默认按块读取。首次开发试验逐次计算整段摘要，尾部延迟反而变高。第二轮只缓存目录和段摘要。第三轮保留有界目录，使用 64 KiB 分块校验以便取消。`--read-segments` 采用有界目录和分块校验。表中长间隔复用表示在多次其他实验后才重新打开同一文件。此表各轮 500 个有序首屏的 SHA-256 均为 `fddcb3a0c1fa899bab59ad6045976cb9bd7053e0db8e2aceac2223ccf54121b4`。

| 读取条件 | 打开和首查 | 20 次预热 | 并发中位数 | 关系 P95 | 规则 P95 | 总 P95 | 最长 | 超 100 ms | P95 ≤ 100 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [按块，新副本](benchmarks/refund-incremental-default1.json) | 566.711 | 777.902 | 180.680 | 209.085 | 107.432 | 332.310 | 502.250 | 383 | 未达标 |
| [按块，复用](benchmarks/refund-incremental-default1-repeat.json) | 11.393 | 187.779 | 47.547 | 14.134 | 29.171 | 78.446 | 99.421 | 0 | 达标 |
| [逐次整段校验，新副本](benchmarks/refund-incremental-segment1.json) | 1437.143 | 863.415 | 81.368 | 175.964 | 92.292 | 459.160 | 668.546 | 167 | 未达标 |
| [逐次整段校验，复用](benchmarks/refund-incremental-segment1-repeat.json) | 14.263 | 242.531 | 46.654 | 17.904 | 25.466 | 73.740 | 121.901 | 3 | 达标 |
| [目录与整段校验，新副本](benchmarks/refund-incremental-segment2.json) | 1839.834 | 610.102 | 30.015 | 43.254 | 30.920 | 112.369 | 394.805 | 27 | 未达标 |
| [目录与整段校验，复用](benchmarks/refund-incremental-segment2-repeat.json) | 21.148 | 159.283 | 27.648 | 7.798 | 14.035 | 38.418 | 48.371 | 0 | 达标 |
| [分块校验，新副本](benchmarks/refund-incremental-segment3.json) | 1772.662 | 546.945 | 29.261 | 33.164 | 21.464 | 112.853 | 346.388 | 31 | 未达标 |
| [分块校验，复用](benchmarks/refund-incremental-segment3-repeat.json) | 21.304 | 161.173 | 28.231 | 8.476 | 14.596 | 38.357 | 56.368 | 0 | 达标 |
| [分块校验，长间隔复用](benchmarks/refund-incremental-segment3-hot.json) | 1767.306 | 614.054 | 29.215 | 28.313 | 22.707 | 74.365 | 366.606 | 20 | 达标 |

### 追加与重启

[写入负载](../../go/internal/cli/risk_stream_mixed_scale_test.go)在全新文件中复制只读来源，再由 1 个写者与 20 个读者同时开始。数据库复制不计入查询窗口。首版仅做选择性失效，第 403–408 代分别出现 219、77、77、69、56、2 次。五个最终撤权的抽样任务均在第 403 代读取。首版写完重启后五个任务都回到原事件索引。全量回放和之后的证据检查前后，结果摘要未变，延迟却相差很大。

新增批次摘要版的同一突发读写中，首个写提交耗时 3,069.353 ms，500 次读都在第 403 代完成。这次只能说明读取与写入启动时重叠，不能代表跨代稳态。两轮突发测试复制耗时分别为 60.882 和 128.997 秒，完整写入的窗口分别为 2.117 和 7.456 秒。两次复制及设备缓存状态不同，不能将差异全部归因于写入逻辑。

为覆盖全部提交前缀，`waves` 分 25 轮，同时释放 20 个读取者和一个写入批次。每轮等全部完成再启动下一轮，原有每个读取者的任务次序不变。500 次读取覆盖第 403–427 代，每代 20 次。其中 499 次直接读取原块，1 次核实新增批次。提交完成后重启第 428 代得到 495 次原块和 5 次新增批次。分轮不等同于连续吞吐测试，读延迟不含下一轮等待。

分轮副本复制耗时 70.706 秒，25 个并发窗口合计 3.907 秒。写入耗时从导出校验到持久提交，中位数 71.347 ms、P95 263.476 ms、最大 1,785.427 ms。500 次读取的 P95 为 51.496 ms。不能据此将写入、首次打开或冷数据加载计为 100 ms 内完成。

| 读取条件 | 打开和首查 | 20 次预热 | 并发中位数 | 关系 P95 | 规则 P95 | 总 P95 | 最长 | 超 100 ms | P95 ≤ 100 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [初版，读写并行](benchmarks/refund-incremental-mixed.json) | 2502.200 | 130.724 | 26.287 | 8.110 | 14.153 | 38.128 | 50.965 | 0 | 达标 |
| [初版，全部写完重启](benchmarks/refund-incremental-after.json) | 14.719 | 177.004 | 29.344 | 42.598 | 78.645 | 253.170 | 1038.250 | 92 | 未达标 |
| [初版，全量复算后重启](benchmarks/refund-incremental-after-repeat.json) | 14.744 | 664.444 | 253.145 | 590.293 | 357.596 | 1217.725 | 15746.721 | 407 | 未达标 |
| [初版，检查后复用](benchmarks/refund-incremental-after-hot.json) | 14.354 | 162.237 | 26.966 | 7.235 | 13.112 | 36.288 | 45.589 | 0 | 达标 |
| [批次摘要，读写同时开始](benchmarks/refund-incremental-mixed2.json) | 1124.493 | 132.369 | 25.840 | 7.919 | 13.723 | 37.317 | 41.776 | 0 | 达标 |
| [批次摘要，写完重启](benchmarks/refund-incremental-after2.json) | 14.325 | 179.759 | 32.411 | 9.835 | 20.840 | 51.166 | 75.774 | 0 | 达标 |
| [25 轮并行读写](benchmarks/refund-incremental-waves.json) | 854.087 | 137.614 | 27.715 | 12.048 | 21.028 | 51.496 | 56.828 | 0 | 达标 |
| [25 轮写完重启](benchmarks/refund-incremental-waves-after.json) | 22.457 | 153.410 | 26.079 | 8.206 | 12.640 | 36.514 | 49.249 | 0 | 达标 |

### 第 428 代独立副本

初版直接回退 5 个受影响任务。逐条核对版从变化的关系继续遍历。新增批次摘要版再检查新增批次能否独立补齐旧分量。各版都复用同一批 495 个不相关任务。各表使用相同的规范化证据指纹，第 428 代有序首屏摘要均为 `674388403a29d5eed269f1960f847a8bdc5ec115dc52e76614bc928f6ca08e6d`。摘要覆盖每页的完整报告指纹。

| 读取条件 | 打开和首查 | 20 次预热 | 并发中位数 | 关系 P95 | 规则 P95 | 总 P95 | 最长 | 超 100 ms | P95 ≤ 100 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| [初版，按块，新副本](benchmarks/refund-incremental-post-control.json) | 6474.217 | 763.176 | 222.980 | 796.638 | 271.162 | 1554.464 | 17632.052 | 396 | 未达标 |
| [初版，按块，复用](benchmarks/refund-incremental-post-control-repeat.json) | 15.254 | 158.297 | 29.002 | 7.764 | 15.188 | 41.937 | 65.200 | 0 | 达标 |
| [续读，按块，新副本](benchmarks/refund-incremental-post-delta.json) | 1554.874 | 664.894 | 188.404 | 353.237 | 157.440 | 560.800 | 4795.559 | 396 | 未达标 |
| [续读，按块，复用](benchmarks/refund-incremental-post-delta-repeat.json) | 13.814 | 159.341 | 28.476 | 7.955 | 13.631 | 40.367 | 52.886 | 0 | 达标 |
| [续读，按段，新副本](benchmarks/refund-incremental-post-segment.json) | 2533.214 | 597.564 | 32.054 | 148.803 | 159.507 | 491.659 | 2312.863 | 149 | 未达标 |
| [续读，按段，复用](benchmarks/refund-incremental-post-segment-repeat.json) | 21.388 | 152.149 | 26.848 | 8.296 | 14.230 | 38.955 | 48.105 | 0 | 达标 |
| [批次摘要，按段，新副本](benchmarks/refund-incremental-post-tail.json) | 3053.689 | 732.131 | 33.139 | 67.753 | 40.192 | 259.369 | 440.104 | 71 | 未达标 |
| [批次摘要，按段，复用](benchmarks/refund-incremental-post-tail-repeat.json) | 25.006 | 195.196 | 33.745 | 11.156 | 19.583 | 50.979 | 61.945 | 0 | 达标 |
| [串行首次校验，新副本](benchmarks/refund-incremental-post-serial.json) | 6436.208 | 1027.705 | 33.834 | 87.437 | 28.113 | 152.739 | 408.312 | 40 | 未达标 |
| [串行首次校验，复用](benchmarks/refund-incremental-post-serial-repeat.json) | 76.257 | 403.519 | 38.643 | 20.977 | 36.352 | 93.823 | 211.233 | 23 | 达标 |
| [终版独立新副本](benchmarks/refund-incremental-post-isolated.json) | 3265.139 | 673.322 | 28.077 | 110.617 | 39.612 | 211.695 | 498.930 | 50 | 未达标 |
| [终版立即重启](benchmarks/refund-incremental-post-isolated-repeat.json) | 21.294 | 165.139 | 27.823 | 9.970 | 13.952 | 43.394 | 65.472 | 0 | 达标 |

仅按旧分量失效时，5 个受影响任务从头查找旧关系，最长一次需 17.632 秒。沿相交关系继续读取后，同口径最长减至 4.796 秒。对可单独核实的 25 批增量改用来源摘要，结合分段读取，最长减至 440.104 ms。代价是首次打开与查询合计仍需 3.054 秒，不能只引用复用状态的 50.979 ms P95。

为减少机械盘上多个首次扫描之间的竞争，终版在同一库实例中只允许一次整段首次校验，已校验的段可并行命中。独立副本 P95 为 152.739 ms，40 次超过 100 ms，打开和首查为 6.436 秒。这一轮复用状态也出现较大波动，不能把首查和复用的变化都归因于校验顺序。

终版再次从已关闭的第 428 代数据库创建独立文件。测量时没有运行本轮的其他压测或复制任务。打开和首查合计 3.265 秒，500 次并发读中 50 次超过 100 ms，P95 为 211.695 ms，最长 498.930 ms。立即重启时 P95 为 43.394 ms，最长 65.472 ms。两轮独立新副本均未达标。后续应分别检查目录首次扫描、文件映射缺页和并发读取的长尾，不扩大预热范围来替代改进。

## 正确性、恢复与回退

- [CLI 与真实 Go 内核](../../go/internal/cli/risk_stream_delta_test.go)使用合成导出测试两路路径，核对代数、选取事实数、断流及恢复状态，并逐次比较完整报告与独立全量回放。并发用例中 20 个读者各查询 3 次，随后再次对照撤权任务与未受影响任务。覆盖迟到撤权、重复批次、事务中途失败、多批次乱序、跨任务冲突、权限版本变化、重启、重建与并行读写。
- [关系测试](../../go/internal/enterprise/stream/task_overlap_test.go)组合 4 个已知时点、8 个业务时点及 6 个任务，合计 192 组。每组比较每批原始观测内容及出现次数，覆盖相同原文、重用事件身份、冲正、旧孤立事实、隐藏委托和多跳桥接。
- [增量损坏测试](../../go/internal/enterprise/stream/task_delta_test.go)覆盖旧写者、缺档、错误摘要、容量耗尽和索引代数不一致。测试还会破坏临时副本中的块引用、修改原始事实或移除事实，确认失败不会公布部分候选。
- 按百万规模对第 428 代的 `scale-task-00000` 单独执行全量回放。初版 209.165 秒，逐条核对版 135.705 秒，分轮写入后的批次摘要版 159.696 秒。三次完整报告都与全量回放逐字节一致。复算首屏包含 `compared_full_replay=true`，SHA-256 均为 `0bf46332ca598ebe21457a505ce20ae9943d3058dcf4601347cf89285a1df413`。复算使用 `GOMAXPROCS=4`、`GOMEMLIMIT=2750MiB`、`GOGC=20`，单进程单任务运行，内存参数为软目标。三次采样峰值工作集分别为 4,117,708,800、4,046,602,240 和 4,041,428,992 字节。不同进程复用的文件缓存不同，不应按全量耗时计算加速比。未对百万规模的每个根任务做全量回放。

## 复测

先按[上一轮步骤](refund-stream-next.md)构建第 403 代合成库。为避免修改原始输入，使用已关闭的副本。以下命令从 `go` 目录执行，`$work` 指向本机临时目录。每轮使用新的样本路径，混写目标文件不能预先存在。

```sh
export GOMAXPROCS=16
export CATCHCLAW_REFUND_TASK_DB="$work/refund.db"
export CATCHCLAW_REFUND_TASK_MODE=segment
export CATCHCLAW_REFUND_TASK_SAMPLES="$work/segment.json"
go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundTaskIndex$'

export CATCHCLAW_REFUND_TASK_MIXED_COPY="$work/updated.db"
export CATCHCLAW_REFUND_TASK_MODE=waves
export CATCHCLAW_REFUND_TASK_SAMPLES="$work/waves.json"
go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundTaskIndex$'

export CATCHCLAW_REFUND_TASK_DB="$work/updated.db"
export CATCHCLAW_REFUND_TASK_MODE=after-segment
export CATCHCLAW_REFUND_TASK_SAMPLES="$work/after-segment.json"
go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundTaskIndex$'
```

- 第 403 代可选择 `block`、`segment`、`preloaded` 或 `event`。新副本须在执行读取前独立创建。诊断用 `inspect` 会读取全部事实，宜放在延迟测量后。
- `mixed` 同时启动所有读写，`waves` 按提交分轮。两模式都仅读取源文件，变更只写入新创建的 `CATCHCLAW_REFUND_TASK_MIXED_COPY`。
- 第 428 代使用 `after`、`after-segment`、`inspect` 或 `after-replay`。复算时单独设置前述运行时参数。
- 小库回归可执行 `go test -shuffle=on -count=3 ./internal/enterprise/stream` 和 `go test -shuffle=on -count=3 ./internal/cli -run '^Test(RefundStream|RefundTask|RiskStream)'`。
