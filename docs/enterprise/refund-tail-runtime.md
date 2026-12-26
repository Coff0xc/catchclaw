# 退款流的事务内增量复用和首屏报告摘要

[目标 #80](https://github.com/Coff0xc/catchclaw/issues/80) · [上轮检查点布局与归档数据](refund-checkpoint-layout.md) · [早期增量实验](refund-stream-incremental.md)

> 此处动态读取实验使用当时的首屏和规则。`verify`、`replay` 另行核对了 v1 检查点。现在复测这两项需先用当前程序[重建 v2 目录](refund-citations.md)。历史互读记录仅适用于该次实验的程序与样例。
>
> The timed dynamic reads used the earlier projection. The separate `verify` and `replay` checks used a v1 checkpoint. Rebuild a v2 catalog for those checks today. The archived compatibility results cover the binaries and fixtures tested then.

**#80 保持开放。** 任务块和分段的新副本各测一组，候选 P95 分别增加 12.6% 和 19.7%。显式预载的三个新副本中有两组满足 P95 低于 100 ms，首批均超过 100 ms。重启轮的查询延迟改善。默认读取继续使用兼容路径，候选作为独立的 `--reuse-tail` 选项提供。

## 哪些读取发生变化

- [增量批次](../../go/internal/enterprise/stream/task_tail.go)仍从原始观测核对，每个可见目录的首个受影响查询读取、校验批次及关系摘要。其余查询可以复用已解码数据，仍依照各自的事件时点重新建立可见关系、核验边界。遇到跨分量连边、校验失败或数据超限，继续走原有重叠检查或事件索引。每份目录按数据库事务、证据代数和知识截止隔离，还会核对增量目录摘要。上限仍为 64 个批次、4,096 条记录和 4 MiB 原始正文。内存中的已解码对象和索引另占空间。
- [首屏](../../go/internal/enterprise/stream/query.go)仍按原规则返回最多 50 条证据引用和完整报告的 SHA-256。[字段顺序](../../go/internal/enterprise/stream/report_digest.go)只对 v1 报告及其 11 个嵌套结构体生效，按字段标签核对后，由 Go 标准库进行 JSON 编码。未知结构、改变的标签、未支持的自定义编码、特殊转义或编码异常均委托原有 `evidence.CanonicalValue`。底层摘要实现不变。
- 不跨请求缓存业务决定、事件截止之后的关系图或完整报告摘要。所有覆盖变化、审批撤回和断流仍参与每次求值。首次构建字段顺序和首次读增量计入收到请求后的时间。已有命令无需变更，复用需显式开启。

## 百万观测同机对照

### 测量边界

- 使用[上轮 8 MiB 整理后的第 428 代合成库](refund-checkpoint-layout.md)，10,000 个根任务和同数子任务，含 1,000,000 条初始业务观测、100 条迟到撤权、9 条配置。规范化观测指纹沿用上轮扫描记录 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`。本轮未单独重算原始库文件的散列。
- Windows 11、i7-11800H、D 盘 WDC WD10SPZX 机械硬盘，Go 1.27.5、`GOMAXPROCS=16`。使用两个独立的 Go 源码目录。A 为 [#177](https://github.com/Coff0xc/catchclaw/tree/698b131bc1bbf0398cb84734cd13493b241d7a94) 的隔离源码，B 为同一份源码覆盖本轮流处理和测量改动。计时前冻结测试程序，A、B 的本地二进制 SHA-256 分别为 `654ab36ab3bac729d33d25b6372853a5532382b99910696cf6766789e7cea8f2` 和 `9d503c6de2705104a8e2ee298d390710ea9a7747249bf39be588040c35aa69f7`。下表是冻结实验版本的结果。显式选项在计时之后接入，单独做等价性回归。
- 依次测任务块第 1 组 A→B、预载第 1 组 B→A、分段第 1 组 A→B、预载第 2 和第 3 组 A→B。首组是三种模式的横向对照。后两组仅追加验证首组有明显改善的预载路径。未改变任务序列或对每个请求增加预热。相同种子对应上轮相同的 500 个不重复根任务，三个种子依次为 `1582236524`、`857089304`、`1064129939`。
- [运行日志](benchmarks/refund-dynamic-runs.txt)逐项列出复制、打开、准备、读取、内存采样和单一临时副本清理。原库始终持有只读共享句柄，`robocopy /J` 在同卷逐次复制 3,221,225,472 字节，单次复制 58.131–59.757 秒。每次只保留一个独立临时副本，完成首次读取、同文件新进程重启及对应核验后清理。未清空操作系统和设备缓存，独立文件不保证完全冷启动。
- 20 个并发读者各执行 25 次查询，槽位为 `w + 20 × i`。每次从 Go 查询开始到首屏 JSON 编码结束。P95、P99 取 500 项升序第 475、495 项，首批 P95 取前 20 项升序第 19 项。打开、准备、查询窗口分别计量。表中合计为三项之和，不含文件复制、进程启动和计时器之外的测试准备。平均分配按查询窗口累计字节除以 500。预载上限为 80 MiB，实际每次验证并载入 71,513,865 字节。其他路径没有预载。

### 所有轮次

时间单位为毫秒。超过 100 ms 一列按请求计数。各行链接为未改写的原始纳秒记录。

| 路径、组次及进程 | 打开 | 准备 | 首批 P95 | P95 | P99 | 最大 | 超过 100 ms | 查询窗口 | 合计 | 平均分配 B/次 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [任务块1 A 首次](benchmarks/refund-dynamic-control-block-reference1.json) | 41.3473 | — | 996.6977 | 715.9834 | 880.3853 | 3004.8851 | 423 | 7285.1302 | 7326.4775 | 5,038,954 |
| [任务块1 A 重启](benchmarks/refund-dynamic-control-block-reference1-repeat.json) | 0.5296 | — | 77.5946 | 68.1998 | 86.1665 | 107.2073 | 1 | 1113.3111 | 1113.8407 | 5,030,688 |
| [任务块1 B 首次](benchmarks/refund-dynamic-candidate-block-reference1.json) | 53.4877 | — | 1101.4061 | 805.9662 | 1101.4061 | 3704.3544 | 382 | 6976.5167 | 7030.0044 | 2,909,164 |
| [任务块1 B 重启](benchmarks/refund-dynamic-candidate-block-reference1-repeat.json) | 0.5256 | — | 26.3858 | 23.6629 | 26.3858 | 30.5206 | 0 | 445.8726 | 446.3982 | 2,897,401 |
| [分段1 A 首次](benchmarks/refund-dynamic-control-reference1.json) | 51.0039 | — | 2464.9699 | 1185.6220 | 2161.0634 | 2591.6550 | 83 | 4681.9638 | 4732.9677 | 5,059,760 |
| [分段1 A 重启](benchmarks/refund-dynamic-control-reference1-repeat.json) | 0.5370 | — | 74.3352 | 50.2509 | 60.7183 | 78.2290 | 0 | 842.8124 | 843.3494 | 5,058,332 |
| [分段1 B 首次](benchmarks/refund-dynamic-candidate-reference1.json) | 41.4519 | — | 2379.1483 | 1419.2708 | 2191.1347 | 2443.5498 | 93 | 4897.9829 | 4939.4348 | 2,901,867 |
| [分段1 B 重启](benchmarks/refund-dynamic-candidate-reference1-repeat.json) | 1.1455 | — | 63.9482 | 38.7638 | 52.8129 | 66.3664 | 0 | 518.3592 | 519.5047 | 2,898,590 |
| [预载1 A 首次](benchmarks/refund-dynamic-control-loaded-reference1.json) | 46.9346 | 1777.8199 | 512.2069 | 167.0361 | 642.9884 | 1288.4675 | 40 | 1956.7966 | 3781.5511 | 4,973,458 |
| [预载1 A 重启](benchmarks/refund-dynamic-control-loaded-reference1-repeat.json) | 0.5347 | 193.8386 | 42.3871 | 48.3456 | 70.2815 | 134.8605 | 2 | 611.9322 | 806.3055 | 4,992,064 |
| [预载1 B 首次](benchmarks/refund-dynamic-candidate-loaded-reference1.json) | 39.4924 | 1767.4067 | 502.2335 | 72.2232 | 502.7385 | 1391.0105 | 25 | 1981.6409 | 3788.5400 | 2,881,403 |
| [预载1 B 重启](benchmarks/refund-dynamic-candidate-loaded-reference1-repeat.json) | 0.0000 | 223.4100 | 38.7408 | 32.4103 | 46.4685 | 65.5664 | 0 | 374.5683 | 597.9783 | 2,911,021 |
| [预载2 A 首次](benchmarks/refund-dynamic-control-loaded-reference2.json) | 37.1256 | 1696.8685 | 559.8275 | 159.0556 | 559.8275 | 1261.8454 | 47 | 2089.0730 | 3823.0671 | 4,969,202 |
| [预载2 A 重启](benchmarks/refund-dynamic-control-loaded-reference2-repeat.json) | 0.0000 | 215.0491 | 48.7705 | 46.5647 | 60.2493 | 82.0203 | 0 | 583.7649 | 798.8140 | 4,961,984 |
| [预载2 B 首次](benchmarks/refund-dynamic-candidate-loaded-reference2.json) | 50.0561 | 1822.8560 | 489.0623 | 114.9725 | 489.0623 | 1201.6822 | 29 | 1798.2739 | 3671.1860 | 2,870,427 |
| [预载2 B 重启](benchmarks/refund-dynamic-candidate-loaded-reference2-repeat.json) | 0.5302 | 195.6518 | 32.9937 | 30.3661 | 47.0008 | 70.6475 | 0 | 353.3599 | 549.5419 | 2,870,577 |
| [预载3 A 首次](benchmarks/refund-dynamic-control-loaded-reference3.json) | 58.9519 | 1757.8082 | 564.0138 | 168.0582 | 564.0138 | 1220.1326 | 36 | 2023.1352 | 3839.8953 | 4,976,672 |
| [预载3 A 重启](benchmarks/refund-dynamic-control-loaded-reference3-repeat.json) | 0.0000 | 198.2405 | 43.0398 | 49.5964 | 73.2574 | 115.9532 | 1 | 644.1953 | 842.4358 | 5,010,238 |
| [预载3 B 首次](benchmarks/refund-dynamic-candidate-loaded-reference3.json) | 52.6770 | 1754.8343 | 525.2411 | 62.6855 | 525.2411 | 1218.0079 | 24 | 1857.8937 | 3665.4050 | 2,891,408 |
| [预载3 B 重启](benchmarks/refund-dynamic-candidate-loaded-reference3-repeat.json) | 0.6159 | 199.1991 | 35.0961 | 33.3024 | 48.4644 | 58.0502 | 0 | 365.0823 | 564.8973 | 2,870,808 |

### 路径开销与结论

- 任务块与分段在新副本上的首批、整轮 P95 和 P99 均超过 100 ms。任务块 B 的 6 个增量请求均超过 100 ms，首次增量读取核验耗时 3,160.868 ms，另有请求等待增量超过一秒。分段 B 的段内容读取与等待 P95 为 715.591 ms。两个模式仅有一组配对，无法外推稳定收益。
- 显式预载后，A 的整轮 P95 为 3 组全部未达标，B 的第 1、3 组达标。第 2 组 B 有 29 项超过 100 ms，其中首批 20 项、其余 9 项，P95 为 114.9725 ms。同组 A、B 的准备时间为 1,696.8685、1,822.8560 ms。三组首次的打开、准备和查询窗口之和的中位数由 3,823.067 降到 3,671.186 ms。第 1 组该合计略有增加。
- 重启后 10 轮均满足整轮 P95 目标，A 有 3 轮仍出现超 100 ms 的请求。单独看重启结果会漏掉新文件首次读取和预载成本。运行期应分别监控来源目录、增量核验、关系边界和规则求值，不应以首屏均值替代这些时间。

下表取 B 的新副本。来源、关系、规则和完整报告摘要为 500 项 P95。增量读取与核验每轮发生一次，列出这一次的耗时。增量等待与边界核对取最大值。分项包含并发等待，各分位数不能相加。

| 读取方式 | 来源 P95 | 关系 P95 | 规则 P95 | 完整摘要 P95 | 首次增量核验 | 最大增量等待 | 最大边界核对 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 任务块 1 | 65.383 | 345.884 | 282.193 | 111.590 | 3160.868 | 1433.282 | 725.403 |
| 分段 1 | 34.005 | 1269.955 | 76.218 | 24.443 | 2080.573 | 1573.072 | 112.371 |
| 预载 1 | 2.051 | 12.204 | 25.013 | 13.034 | 1291.831 | 1194.022 | 105.426 |
| 预载 2 | 12.617 | 9.283 | 32.494 | 20.415 | 1145.115 | 973.717 | 105.612 |
| 预载 3 | 2.839 | 15.035 | 26.524 | 14.491 | 1089.962 | 1086.678 | 123.552 |

### 正确性和兼容范围

- 20 份测量共 10,000 项请求，任务次序和按槽位排列的响应摘要全部与先前检查点归档一致。每次还核对读取路径、任务、代数、撤权状态、32 笔交易、3,200 分金额、50 条证据引用和后续标志。
- 最后一份 B 副本在计时结束后核对全部根与子任务。20,000 个首屏逐项与动态分段路径 JSON 比较，20,000 项全部逐字节一致，耗时 31,001.477 ms。按任务键排序后的摘要为 `63e24ec2c69eadcfe7cd6fda720445725d1156e1727226468657b73b8e64bd3b`。
- 只有 `scale-task-00000` 同时强制事件索引与全部 1,000,109 条观测回放。完整报告逐字节一致，完整摘要为 `3c4af3ebe58c7b254d22531614bbbee86f3493bbff0d7765a6d2143007a07c52`。仅还原 `compared_full_replay` 标志后首屏与检查点相同。该项使用 `GOMAXPROCS=3`、`GOMEMLIMIT=2300MiB` 和 `GOGC=18`，耗时 156,162.676 ms，采样工作集峰值 4,042,301,440 字节。这一项与 20,000 页动态对照的证据范围不同。
- 该实验只读已完成追加的第 428 代合成副本。未在本轮复测并发持续写入、NVMe 或 3,007 个源包的历史查询。[上轮历史基线](refund-stream-acceptance.md)继续单列。

## 小型合成对照

在 Windows 11、i7-11800H、D 盘 WDC WD10SPZX 机械硬盘上，用 Go 1.27.5、`GOMAXPROCS=4` 做局部回归。原版源自 [#177 的隔离快照](https://github.com/Coff0xc/catchclaw/tree/698b131bc1bbf0398cb84734cd13493b241d7a94)，候选只替换流处理和相关测试。两边使用同一份[夹具及读取程序](../../go/internal/cli/risk_stream_tail_sample_test.go)。以原版、候选为一对，执行顺序为原版先、候选先、原版先。

每库 20 个根任务、2,000 条业务观测、9 条配置，创建任务索引后追加 25 批各 4 条迟到撤权，共 2,109 条观测。每份库 8,388,608 字节。首组有 4 个根任务受撤权影响，另一组 20 个根任务全部受影响。其余撤权使用与查询任务无关的标识，仍进入来源覆盖。建库后关闭写者。第一次读取和重启均启动新的读取进程，重启复用同一文件，没有显式准备、预载或清空文件缓存。

20 个读取者同时放行，每人 5 次请求。槽位为 `w + 20 × i`，任务号为 `(槽位 + 3 × i) mod 20`。每次从查询调用开始计到首屏 JSON 编码结束。首次指新建文件上第一个读取进程。首批 P95 取前 20 项升序第 19 项，整轮 P95、P99 分别取 100 项升序第 95、99 项。表内延迟单位均为毫秒。除列出的三轮数值和超过 100 ms 的总次数之外，均为三个对应轮次的中位数。累计分配按从打开到完成的窗口除以 100，单位为字节/请求。计时器分辨率可能造成较短时长为零。

| 受影响任务 | 进程 | 版本 | 各轮 P95 | P95 | 首批 P95 | P99 | 打开 | 查询窗口 | 打开至完成 | 平均分配 | 超过 100 ms |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 首次 | 原版 | 68.795 / 69.842 / 70.490 | 69.842 | 75.760 | 91.647 | 0.527 | 200.977 | 201.433 | 4,590,039 | 1 |
| 4 | 首次 | 候选 | 43.443 / 46.695 / 41.472 | 43.443 | 62.153 | 64.721 | 0.000 | 125.752 | 125.752 | 2,555,335 | 1 |
| 4 | 重启 | 原版 | 68.977 / 62.677 / 67.044 | 67.044 | 81.756 | 85.696 | 0.000 | 201.323 | 201.857 | 4,612,397 | 0 |
| 4 | 重启 | 候选 | 49.966 / 45.852 / 48.758 | 48.758 | 66.502 | 66.502 | 0.000 | 126.378 | 126.378 | 2,534,362 | 0 |
| 20 | 首次 | 原版 | 81.804 / 82.897 / 69.178 | 81.804 | 66.979 | 105.020 | 0.000 | 231.564 | 232.095 | 5,574,205 | 4 |
| 20 | 首次 | 候选 | 50.538 / 48.226 / 52.553 | 50.538 | 52.804 | 67.632 | 0.554 | 132.092 | 132.675 | 2,941,691 | 0 |
| 20 | 重启 | 原版 | 76.378 / 86.456 / 94.774 | 86.456 | 104.926 | 109.138 | 0.000 | 237.194 | 237.710 | 5,540,758 | 8 |
| 20 | 重启 | 候选 | 48.776 / 53.785 / 48.779 | 48.779 | 56.962 | 59.056 | 0.000 | 134.265 | 134.265 | 2,943,112 | 1 |

- 首次读取时，4 个、20 个受影响任务的 P95 中位数分别下降 37.8% 和 38.2%，累计分配分别下降 44.3% 和 47.2%。重启后两组 P95 中位数分别下降 27.3% 和 43.6%。
- 候选 12 个读取进程各加载一次增量，共复用 708 次。候选 1,200 项请求中有 2 项超过 100 ms，分别为 109.913 和 101.389 ms。两项均位于第一轮的首批，其中规则求值分别为 87.265 和 83.528 ms。原版共有 13 项超过 100 ms。以上时长包含调度等待。
- 12 份库在计时完成后对全部根任务独立走事件索引并开启全量原始观测回放，共 240 次。完整报告逐字节核对，首屏完整摘要另与 `evidence.HashValue` 对照。去掉额外回放标记后，按槽位组合 100 次响应摘要，全部 24 个读取进程的摘要均匹配。
- 4 个受影响任务的有序响应摘要为 `97c472af91527b2f3eac1607bd211f168cecf96c3411a9861b0bb8a99db44461`。全部受影响时为 `9964c653250d7bf6fcbbbb0675a38b9c69446f1caf5c484cc646c4e3a3cd2700`。

原版样本 [1](benchmarks/refund-tail-sample-control1.json)、[2](benchmarks/refund-tail-sample-control2.json)、[3](benchmarks/refund-tail-sample-control3.json)。候选样本 [1](benchmarks/refund-tail-sample-candidate1.json)、[2](benchmarks/refund-tail-sample-candidate2.json)、[3](benchmarks/refund-tail-sample-candidate3.json)。小型合成回归未覆盖大库的寻道、低命中率和持续写入，不能由此推断百万规模是否达标。

### 接入显式选项后的核对

1. 百万规模计时结束后，将冻结版 B 的已核验增量缓存和定序报告编码移到 `Store.PageWithReuse`。普通查询直接按事件截止筛选增量，`Snapshot.FirstPage` 仍调用 `evidence.HashValue`。可用[显式选择测试](../../go/internal/cli/risk_stream_delta_test.go)检查兼容读取既不填充复用缓存，也不使用另一请求留下的增量。首屏定序编码的实现文件与冻结版 B 逐字节一致。
2. [显式路径回归](benchmarks/refund-tail-sample-opt-in.json)重新创建两份小库，每份测首次和重启。全部 4 组的 100 个槽位均走预期路径，组摘要与 B 及原版回放一致。每进程核验增量一次，之后分别复用 19、99 次。4 个受影响任务时 P95 为 65.6715、57.1709 ms，20 个受影响任务时为 62.1602、62.8544 ms。4 个受影响任务的重启轮有 1 项为 107.8833 ms。该复测用于核对接线，不计入前述三轮配对或百万规模结果。
3. [跨版本互读日志](benchmarks/refund-tail-compat.txt)记录两版写者分别按上面的夹具创建两种小库。每个写者关闭库，独立进程分别运行旧版和显式选项版的 CLI 读取程序。旧版读取普通首屏、`--event-index` 和无匹配检查点时的 `--checkpoint` 回退。新版额外测试 `--reuse-tail` 单独使用、搭配 `--read-segments`、搭配 `--preload-task-index-mib 1`。每种组合直接读取 20 个根任务，去掉 CLI 的行末换行，将任务摘要按相同的 100 个槽位排序，与写者关闭库后按原始观测回放得到的摘要比较。2 个写者 × 2 份夹具 × 20 个任务 ×（3 + 6）种读法共 720 次查询通过。
4. 在 #177 的隔离 Go 源码上只替换本轮 14 个源文件和测试文件。使用 Go 1.27.5 将流处理测试与相关 CLI 测试各随机排序运行三次，均通过。流处理包语句覆盖率 71.5%。两包 `go vet` 与 golangci-lint 2.15.0 通过。

## 启用、维护和撤回

默认 `risk stream` 动态查询、`--event-index`、`--full-report` 与 `--checkpoint` 都继续使用原有读取方式。可在一份已关闭的合成库上显式选择 `--reuse-tail`。本机 CLI 每次启动一个进程，跨请求复用适用于长驻读取者。预载会消耗额外的启动时间和内存。

以下 Bash 命令从仓库根目录运行。假设 `$cli` 为构建好的二进制，`$db` 指向可信的合成退款库，已完成任务索引构建。首个命令采用兼容路径，第二个命令选择复用，第三个命令增加显式预载，最后一个命令强制事件索引和全量回放。

```bash
query=(risk stream --policy examples/enterprise/behavior/demo/import-policy.json
       --region eu-demo --environment prod-sim --connector refund-shared
       --db "$db" --task scale-task-00000 --at 2026-12-20T10:10:00Z
       --known-at 2026-12-20T10:10:00Z)
"$cli" "${query[@]}"
"$cli" "${query[@]}" --reuse-tail
"$cli" "${query[@]}" --reuse-tail --preload-task-index-mib 80
"$cli" "${query[@]}" --event-index --compare-full
```

- Go 读取者用 `Store.PageWithReuse(ctx, task, at, knownAt, options)` 主动选择新路径。复用同一个 `Store`，为每次调用分配独立的 `QueryTiming`。需要对照时可设置 `CompareFull`。归档结果中的目录核验与等待计入 `sources_ns`，增量读取、等待、关系边界核验计入 `relationships_ns`，完整摘要包含于 `first_page_ns`。各分位数不能相加。
- 去掉 `--reuse-tail` 即可恢复兼容命令。Go 调用者使用 `Store.QueryWithOptions` 和 `Snapshot.FirstPage`。保留当前版本的证据和金额修正。增量复用没有新增持久化结构，撤回时无需改库、还原旧副本或丢弃后续证据。
- 在原始归档之外，[规范化测试](../../go/internal/enterprise/stream/report_digest_test.go)以固定种子生成 128 组结构体，另覆盖 Unicode、无效 UTF-8、转义字符、整数边界、时区、空与缺省切片、未知标签和非法时间。[事务测试](../../go/internal/enterprise/stream/task_tail_cache_test.go)覆盖并发首读、事件截止、知识截止、重复交付与取消。[动态读取测试](../../go/internal/cli/risk_stream_delta_test.go)对照跨任务连边、迟到撤权、断流和重启。

## 复核与复测

在 `go` 目录运行。前两项只读已提交的计时 JSON 和摘要。第三项只生成小型临时合成库，输出文件名必须尚未占用。两版小样本使用同一个 [测试文件](../../go/internal/cli/risk_stream_tail_sample_test.go)，分别在各自的 `go` 目录编译并运行，记录每轮不同的输出名。

```bash
go test -count=1 -v ./internal/cli -run '^TestRefundTaskTailEvidence$'
go test -count=1 -v ./internal/cli -run '^TestRefundTaskDynamicEvidence$'
GOMAXPROCS=4 CATCHCLAW_REFUND_TAIL_SAMPLE="$work/tail-sample.json" \
  go test -count=1 -v ./internal/cli -run '^TestMeasureRefundTailSample$'
go test -shuffle=on -count=3 ./internal/enterprise/stream
go test -shuffle=on -count=3 ./internal/cli -run '^Test(RefundStream|RefundTask|RefundCheckpoint|RiskStream)'
go vet ./internal/enterprise/stream ./internal/cli
golangci-lint run --timeout=5m --allow-parallel-runners ./internal/enterprise/stream ./internal/cli
```

复测百万规模需另备授权的合成专用副本。沿用[上轮的构建与读取命令](refund-checkpoint-layout.md#如何复测)，动态模式选 `block-reference`、`reference` 或 `loaded-reference`，候选增加 `CATCHCLAW_REFUND_REUSE_TAIL=1`。仅在完成全部计时以后运行 `verify` 和 `replay`。`verify` 同样按该开关选择动态分段读取方式。`replay` 始终强制走事件索引和全量回放。本机 Windows 缺少启用 cgo 所需的 GCC，竞态检测交给仓库的 [CI](../../.github/workflows/ci.yml)。
