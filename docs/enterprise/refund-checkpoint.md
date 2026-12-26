# 退款任务首屏检查点

[规模目标 #80](https://github.com/Coff0xc/catchclaw/issues/80) · [增量读取与写入](refund-stream-incremental.md) · [合成输入](../../examples/enterprise/behavior/stream.md) · [原始运行日志](benchmarks/refund-checkpoint-runs.txt)

> **版本范围**　下列百万事件命中数据来自内部目录 v1。当前程序写入 `catchclaw.refund-checkpoint/v2`，公开首屏和 `refund-first-pages/v1` 桶保持原格式。读取 v1 目录会动态复算。要使用检查点，在相同截止和授权下从原始观测运行 `--build-checkpoint`，单列构建成本。旧命中时延不能代替 v2 实测。见[证据引用和金额修正](refund-citations.md)。
>
> **Version scope**　These million-event checkpoint hits used the v1 catalog. Current readers recompute dynamically on v1. Run `--build-checkpoint` from the original observations for v2 and measure build and hit costs separately. The public page and bucket formats are unchanged.

**在固定时点的百万观测合成库中，20 并发、每轮 500 次随机任务查询的整体 P95 为 36.870、46.931 和 15.526 ms，三轮都低于 100 ms。首次单任务、首批 20 个并发请求和整体 P99 均超过 100 ms。** 第二轮最慢请求为 5,895.632 ms。该结果只适用于显式构建且精确命中的首屏。同一顺序、同样无预热的普通动态查询 P95 为 3,325.905、1,186.252 和 812.411 ms，三轮均未达标。

## 使用场景

对固定时点的一批退款做历史调查时，用户会陆续查看不同任务的决定、金额和关联证据。可以先为该时点所有任务生成首屏，后续按任务读取。该选项适用于反复查询同一份快照的工作负载。写入频繁、每次查询时点不同或需要完整时间线时，继续用[普通事件和增量查询](refund-stream-incremental.md#选择读取路径)。

现有命令默认行为和首屏 JSON 均保持不变。沿用现有 Go CLI 与导入策略，只接受 `data_class=synthetic`、`purpose=risk_assessment` 的已授权合成库。客户生产环境的授权、访问隔离和实时控制需另行验证。

构建需要写权限，读取为只读。CLI 构建会以读写方式打开库，建议使用关闭后的独立副本或安排维护窗口。同一进程共享 Go 存储实例时，若构建期间发生其他提交，构建会放弃发布。

构建和单任务读取均要求显式业务截止，省略 `--known-at` 时使用业务截止。以下在仓库根目录用 Bash 运行，`$cli` 指向已编译程序。

```bash
demo=examples/enterprise/behavior/demo
common=(--policy "$demo/import-policy.json" --db "$work/refund.db"
        --region eu-demo --environment prod-sim --connector refund-shared)
as_of=(--at 2026-12-20T10:10:00Z --known-at 2026-12-20T10:10:00Z)
"$cli" risk stream "${common[@]}" "${as_of[@]}" --build-checkpoint
"$cli" risk stream "${common[@]}" "${as_of[@]}" --checkpoint --task scale-task-00001
"$cli" risk stream "${common[@]}" "${as_of[@]}" --task scale-task-00001 --event-index
```

- [命令入口](../../go/internal/cli/risk_stream.go)只允许在已有且策略匹配的数据库中构建。与导入、预载或其他维护操作混用会报错。查询时 `--compare-full`、`--event-index` 或 `--full-report` 会绕过已计算的首屏。可用 `--read-segments` 指定未命中后的普通任务读取方式。
- Go 调用方显式使用 `Store.BuildCheckpoint` 与 `Store.CheckpointPage`。传入本次调用独占的 `QueryOptions.Timing`，可从 `Path == "checkpoint"` 确认命中。只读旧库或发现失效、损坏的派生数据时会执行既有查询。权限不匹配、主证据损坏等错误仍可导致查询失败。
- 发布一次只保留一对截止时点。任何后续数据库提交都会使这份首屏失效，包括不相关任务、权限变更、断流、恢复和未推进业务代数的重复批次。报告摘要包括全局覆盖，不能沿用旧页。重建前可继续用当前程序的普通读取。旧程序即使能读原始库，也可能遗漏发现引用或误报金额。检查点对来源的有效性以本地可信数据库、授权策略和事务边界为前提。内容摘要用于检测不一致，无法防止有数据库写权限的人伪造库和全部摘要。
- 发布新版时，如业务规则、报告或首屏投影语义变化，需要同步更新相应规则或格式版本。版本号不变的代码语义变化无法自动识别。

## 读取与完整性

1. [构建](../../go/internal/enterprise/stream/checkpoint.go)从可见原始观测收集业务截止时已可见的任务和父任务。按任务关系键（对单字节 `t` 和任务标识连接后的字节计算 SHA-256） 排序后，每批最多 96 个任务、最多 6 个并发读取者，调用现有规则和 `FirstPage`。每份首屏包含原始完整报告摘要，最多 50 条引用。仅演算具体时点，不接受查询顺序、样本序号或热度列表。
2. [编码](../../go/internal/enterprise/stream/checkpoint_codec.go)每行用 72 字节定长目录记录任务摘要、原首屏 JSON 摘要、偏移及长度。标准证据引用编码成 4 字节来源与版本序号加 32 字节原观测摘要，非标准引用保留原页 JSON。每页发布前重新解码并验证原始字节摘要。最多 100,000 个任务、100,000 个来源与版本组合，目录上限 8 MiB，单段 8 MiB，段合计上限 256 MiB。这些是编码大小限制，构建时还需查询内存和数据库写入空间。
3. 所有任务演算结束后，核对快照代数、事务编号和策略，在一个事务中替换 `refund-first-pages/v1`。取消、容量不足或中途有写入时不会发布部分结果。同次事务只延续原本有效的增量批次摘要，不修复旧写者缺失的区间。构建失败时原有检查点仍受其自身时点与事务约束。
4. [读取](../../go/internal/enterprise/stream/checkpoint_read.go)先核对当前策略、租户、区域、环境、连接器、业务与采集截止、规则版本、报告与首屏格式、代数、事务及目录摘要。按任务摘要二分定位目标段和行。首次按需校验目标段 SHA-256，每次还需验证原始页摘要、任务、范围和截止。再核实可见来源批次与有效断流标记的覆盖摘要，全部通过才返回。
5. 每个读取者使用独立只读事务。只有同一不可变事务和目录摘要才能共享校验状态。不同任务首次访问同一段时合并校验工作，其他已请求段的核对可与覆盖检查重叠。检查点额外保留的状态只包括解析后的目录、来源字典和校验状态，事务结束后不保留内存映射引用。文件系统仍可缓存读过的页面。没有主动预载、后台读取或为收集请求而等待。

## 测量条件

同一台 Windows 11 26200、i7-11800H、约 16 GiB 内存、D 盘 WDC WD10SPZX SATA 机械硬盘、Go 1.27.3。使用[增量复测](refund-stream-incremental.md)第 428 代的已关闭合成副本。包括 10,000 个根任务和同数子任务，1,000,000 条初始业务观测、100 条迟到撤权、9 条配置，构建后再次扫描主证据，规范化观测总计 986,579,462 字节，指纹 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`。

- [测量程序](../../go/internal/cli/risk_stream_checkpoint_scale_test.go)在构建完成后才生成读取顺序。每轮用新的种子，从 10,000 个根任务中无放回打乱取 500 个，20 个读者同时启动，每人连续读取 25 个不同任务。第 `w` 个读取者访问槽位 `w + 20 × i`。没有独立预热，首批 20 次全部计入统计。每次断言路径、代数、根任务、撤权状态、32 笔交易、3,200 分、50 条引用及更多证据标志。
- 每个新副本以 `robocopy /J` 从关闭的已构建文件直接复制。每轮一个新进程，重复轮使用同文件再开进程。均未清理系统或设备缓存，不能把独立副本等同于物理设备冷启动。共享机器的资源使用会波动。每次只运行一项规模测试，常规 `GOMAXPROCS=16`。
- 计时从进入查询到首屏 JSON 编码完毕。文件打开、事先构建整个检查点、进程启动及文件复制均不混入单次延迟。并发窗口为从放行全部读者到全部完成的墙钟时间。P50、P95、P99 取 500 项升序中的第 250、475、495 项。首批 20 项 P95 取前 20 个槽位中的第 19 项。分项分位数不能相加。计时器分辨率会使短耗时显示为 0。
- 本轮随机测量的原始 JSON 保留每个槽位的任务编号、总耗时、来源核对、关系查找、编码及其余开销，单位为纳秒。普通路径的其余开销还包括规则求值和首屏生成。`pages_sha256` 按槽位连接各首屏 JSON 的原始 SHA-256 后再次计算 SHA-256。每轮同时记录每次查询平均累计 Go 分配字节数。日志中每 250 ms 采样一次进程峰值工作集及当前私有内存，短进程可能没有有效采样。工作集包括映射页，私有内存采样峰值属于下界。

### 构建、存储与独立首查

终版从独立副本开始，打开 70.829 ms。扫描任务 133.971 秒、求值并打包 44.772 秒、原子提交 0.593 秒，构建合计 **179.336 秒**。7 段共 50,907,000 字节，加 38,310 字节目录，合计 48.59 MiB 编码数据。库文件前后均为 3,221,225,472 字节。数据库为该桶分配了 50,958,336 字节，实际使用 50,945,877 字节。本次使用了库中已有的空间，其他库可能需要扩容。构建进程使用 `GOMEMLIMIT=2200MiB`。采样峰值工作集 2,427,199,488 字节、私有内存峰值 237,879,296 字节。累计 Go 分配 106,781,815,048 字节，反映了重复规则求值和序列化负担。

[单任务独立副本](benchmarks/refund-checkpoint-standalone.json)按种子 `1025274445` 查询 `scale-task-00271`。打开 47.027 ms，首次查询 **808.536 ms**，其中来源与覆盖核对 703.297 ms，定位和校验 105.240 ms。打开和首次查询合计 **855.563 ms**。首查计时窗口累计分配 7,616,832 字节。这一场景明显超过 100 ms。三个并发轮次使用另外三份新副本，没有执行过这次独立查询。

### 构建后随机顺序的三轮独立对照

每行的时间单位为毫秒。普通查询在另一份独立新副本上运行相同顺序，显式使用 `ReadSegments` 和原增量路径，每次重新运行规则并生成完整报告摘要。三轮中的任务顺序及首屏摘要分别与对应检查点结果一致。重复轮使用对应检查点轮次的原文件，新开进程直接测量。

| 原始样本 | 打开 | 首批 20 项 P95 | P50 | P95 | P99 | 最大 | 超 100 ms | 并发窗口 | 平均分配 B/次 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [第 1 轮，检查点新副本](benchmarks/refund-checkpoint-run1.json) | 71.998 | 1544.884 | 0.521 | 36.870 | 1544.417 | 1545.437 | 20 | 1604.168 | 63216 |
| [第 1 轮，检查点重启](benchmarks/refund-checkpoint-run1-repeat.json) | 0.545 | 28.262 | 0.523 | 1.743 | 28.262 | 28.816 | 0 | 41.492 | 63464 |
| [第 1 轮，普通查询新副本](benchmarks/refund-checkpoint-reference1.json) | 58.943 | 11782.573 | 31.859 | 3325.905 | 10335.913 | 12050.672 | 95 | 15371.272 | 5067954 |
| [第 2 轮，检查点新副本](benchmarks/refund-checkpoint-run2.json) | 149.469 | 5895.632 | 0.525 | 46.931 | 5882.995 | 5895.632 | 20 | 5944.752 | 65558 |
| [第 2 轮，检查点重启](benchmarks/refund-checkpoint-run2-repeat.json) | 0.543 | 25.410 | 0.524 | 2.940 | 24.303 | 25.410 | 0 | 41.316 | 63634 |
| [第 2 轮，普通查询新副本](benchmarks/refund-checkpoint-reference2.json) | 82.185 | 3825.840 | 136.608 | 1186.252 | 3689.126 | 4104.258 | 276 | 9446.599 | 5025025 |
| [第 3 轮，检查点新副本](benchmarks/refund-checkpoint-run3.json) | 64.379 | 1748.656 | 0.518 | 15.526 | 1747.012 | 1749.264 | 20 | 1777.387 | 64282 |
| [第 3 轮，检查点重启](benchmarks/refund-checkpoint-run3-repeat.json) | 0.536 | 27.483 | 0.516 | 3.698 | 26.961 | 28.018 | 0 | 43.583 | 62148 |
| [第 3 轮，普通查询新副本](benchmarks/refund-checkpoint-reference3.json) | 44.210 | 2578.742 | 35.120 | 812.411 | 2445.327 | 2597.275 | 140 | 4849.024 | 5053958 |

在三轮检查点新副本测试中，每轮超过 100 ms 的请求恰好是首批 20 次读取。这些请求仅占样本的 4%，因此整体 P95 低于目标时，P99 仍可达到数秒。第二轮首批每项的段读取与等待约 4.93–5.01 秒，来源与覆盖核对约 0.81–0.91 秒。同轮普通查询最长 4,104.258 ms，短于检查点的 5,895.632 ms。不能将这组数据用于承诺单个 CLI 调用、任意短突发或首次打开都能在 100 ms 内完成。

| 轮次 | 读取种子 | 已撤权任务数 | 按槽位聚合的 500 页 SHA-256 |
| --- | ---: | ---: | --- |
| 1 | 1582236524 | 6 | `b8a885a3d79a5238e8dc99086dbaf434921127c5f01fe776639f3cdf3b6e42b8` |
| 2 | 857089304 | 4 | `7d05cc0206f1373ed5a6bd12c2dd62c83d032ad1e847eb5855d108df7ec999a1` |
| 3 | 1064129939 | 4 | `55e2e4dc7956c3353a0b0c4636da79e81d9d1b142abae54ff4d514365fb744bd` |

以下分项以毫秒计。检查点的段查询包括定位、段摘要校验、反序列化和原始页摘要复核。普通查询需要找到并读取关联观测。普通路径的其余时间还包括规则求值、首屏生成和完整报告摘要，不宜视为纯规则执行时间。当前读取策略始终要匹配。退款操作发生时的业务审批和风险规则由构建过程核对，命中同一快照才可复用其结论。

| 轮次与查询 | 来源及覆盖 P95 | 关系或段查询 P95 | 其余 P95 | 输出编码 P95 |
| --- | ---: | ---: | ---: | ---: |
| 第 1 轮，检查点新副本 | 1.670 | 25.145 | 0.529 | 1.020 |
| 第 1 轮，普通查询新副本 | 9.877 | 3185.134 | 93.489 | 1.504 |
| 第 2 轮，检查点新副本 | 1.506 | 46.931 | 0.512 | 1.006 |
| 第 2 轮，普通查询新副本 | 153.219 | 1138.792 | 559.094 | 1.410 |
| 第 3 轮，检查点新副本 | 14.499 | 1.782 | 0.506 | 0.762 |
| 第 3 轮，普通查询新副本 | 22.858 | 561.220 | 170.605 | 1.055 |

普通路径与本轮检查点使用相同随机任务顺序，均无查询预热。此前的[增量基准](refund-stream-incremental.md#第-428-代独立副本)预先执行了首查和 20 项预热，任务选择也不同，不能直接用其数值计算相对变化。检查点需要额外准备约三分钟。一个调查只涉及少数任务时，准备成本可能高于直接复算，持续变化的业务流仍需依赖动态查询。

## 正确性、追加与回退

- 使用独立重新打开的数据库，枚举所有 10,000 个根任务及其 10,000 个子任务，逐项执行原有查询和检查点读取。20,000 份首屏 JSON 全部逐字节一致，复核耗时 55.131 秒。按任务关系键升序，将每个键和对应页摘要连接后求 SHA-256，得到 `63e24ec2c69eadcfe7cd6fda720445725d1156e1727226468657b73b8e64bd3b`，与两次构建一致。这是所有任务对普通路径的核验，完整原始观测回放另行计量。
- 针对已撤权的 `scale-task-00000`，强制走事件索引，并额外加载全部 1,000,109 条可见观测，按原有规则逐字节比较完整报告。核对耗时 **30.740 秒**，完整报告摘要 `3c4af3ebe58c7b254d22531614bbbee86f3493bbff0d7765a6d2143007a07c52`。`compared_full_replay=true` 时首屏摘要为 `0bf46332ca598ebe21457a505ce20ae9943d3058dcf4601347cf89285a1df413`，与上一轮相同。仅将该标志还原为 `false` 后，首屏与检查点逐字节一致。该过程复用了证据检查已读过的文件，工作集峰值 4,081,496,064 字节、私有内存采样峰值 2,011,443,200 字节。此时间不能与未读取过的副本比较。百万规模只对这个任务运行了完整原始观测回放。
- [旧二进制](benchmarks/refund-checkpoint-legacy.json)和[新版普通读取](benchmarks/refund-checkpoint-current.json)使用上一轮 `after-segment` 的任务次序和预热方式，在已构建检查点的库上均得到 495 次 `segment`、5 次 `tail`。两者 500 页有序摘要均为 `674388403a29d5eed269f1960f847a8bdc5ec115dc52e76614bc928f6ca08e6d`，与[原增量结果](refund-stream-incremental.md#第-428-代独立副本)一致。P95 为 94.037、62.106 ms。这两次复用了逐页复核读过的文件，仅用于回退兼容性，不计入新副本验收。
- [小库回归](../../go/internal/cli/risk_stream_checkpoint_test.go)通过强制事件索引和完整回放核对命中与回退结果。覆盖旧库、权限变动、连接器不符、跨时区等价时点、不同业务及采集截止、未知任务、迟到撤权、断流与恢复、相同批次重投、写入失败、重启、20 个读者竞争提交，以及 16 种目录与载荷损坏或错配。[编码及发布测试](../../go/internal/enterprise/stream/checkpoint_codec_test.go)还验证空引用、50 项上限、非标准引用、错误偏移、来源序号越界、跨任务、截断、预算不足、状态变化和撤销发布。

### 追加一条迟到撤权

用单次读取后的独立副本进行写入实验，保留构建原件。来自 `business-approvals` 的一条撤权在 10:00:30 生效，10:10:00 导出。提交耗时 372.886 ms。`Store.CheckpointPage`与强制事件索引逐次比较，6 份首屏 JSON 全部一致。追加后两个任务均不再命中旧检查点。任务 1 新增撤权原因，任务 2 的撤权状态未变但完整报告摘要发生变化。

| 代数与读取阶段 | 任务号 | 实际路径 | 请求耗时 ms | 强制事件索引 ms |
| --- | ---: | --- | ---: | ---: |
| 428，追加前 | 1 | checkpoint | 90.407 | 7340.227 |
| 428，追加前 | 2 | checkpoint | 263.058 | 5156.178 |
| 429，追加后 | 1 | tail | 1199.244 | 7.054 |
| 429，追加后 | 2 | block | 66.681 | 8.175 |
| 429，重开文件 | 1 | tail | 10.972 | 9.954 |
| 429，重开文件 | 2 | block | 8.056 | 8.021 |

同一进程先查检查点或回退路径，再查强制事件索引。表中两列复用文件缓存的程度不同。追加后的首次动态查询超过一秒。这里的重开文件指同一进程关闭写入句柄，再按只读模式打开。随机压力测试中的重启则会更换进程。

## 开发过程中的同序列对照

先在另一份相同证据的副本构建，扫描 92.379 秒、投影 42.405 秒、提交 0.605 秒。7 段和全部 20,000 页有序摘要与最终版一致。首次构建时尚未延续普通增量查询的批次摘要，最终构建补上了这一点。初次[单任务](benchmarks/refund-checkpoint-first.json)打开加查询 1,034.937 ms。以下使用种子 `1774876121` 的同一随机序列，500 页摘要均为 `525005de05c410244fd438c9089af09923eb66ef1de3184fae3394c13a89ce7c`。

| 原始样本 | 打开 | 首批 20 项 P95 | P50 | P95 | P99 | 最大 | 超 100 ms | 并发窗口 | 平均分配 B/次 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [串行校验，新副本](benchmarks/refund-checkpoint-cold1.json) | 36.040 | 1264.041 | 0.519 | 216.584 | 1193.043 | 1335.275 | 36 | 1348.484 | 62416 |
| [串行校验，重启](benchmarks/refund-checkpoint-repeat1.json) | 0.000 | 61.109 | 0.000 | 19.805 | 42.486 | 61.109 | 0 | 72.023 | 64289 |
| [分段并发，新副本](benchmarks/refund-checkpoint-parallel1.json) | 40.810 | 1839.075 | 0.000 | 219.949 | 1779.098 | 1839.075 | 29 | 1890.251 | 62374 |
| [分段并发，重启](benchmarks/refund-checkpoint-parallel1-repeat.json) | 0.617 | 24.435 | 0.523 | 3.209 | 23.381 | 24.472 | 0 | 39.626 | 63490 |
| [重叠核对，新副本](benchmarks/refund-checkpoint-overlap1.json) | 36.159 | 1494.945 | 0.526 | 34.378 | 1494.405 | 1495.467 | 20 | 1565.306 | 65695 |
| [重叠核对，重启](benchmarks/refund-checkpoint-overlap1-repeat.json) | 0.000 | 23.110 | 0.519 | 2.253 | 22.593 | 23.757 | 0 | 35.399 | 63912 |

先核对覆盖再串行读取各请求段时，已完成的读取者会在后续请求中等其他段。不同段改为并发校验仍有 29 次超过 100 ms。最终顺序先定位并核对每个已授权请求需要的段。首个成功解码的请求随后核对当前来源和断流覆盖，其他读取者可同时核对自己请求的段。每次仍须取得完整的覆盖证明才能返回。该方式减少了后续请求的等待。与串行校验相比，这一轮最慢请求及并发窗口仍更长，不能把 P95 改善解释成所有单次都更快。

为评估机械硬盘的并发寻道开销，另用第 2 轮的同一种子，临时串行执行未验证段的首次扫描，同时允许覆盖核对与扫描重叠。单轮最慢耗时下降，但复用轮 P95 上升，设备状态也有差异。保留记录，未增加运行开关或合入该变体。

| 原始样本 | 打开 | 首批 20 项 P95 | P50 | P95 | P99 | 最大 | 超 100 ms | 并发窗口 | 平均分配 B/次 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [串行扫描试验](benchmarks/refund-checkpoint-serialized2.json) | 27.468 | 1276.323 | 0.525 | 32.215 | 1268.404 | 1307.316 | 20 | 1318.388 | 63268 |
| [串行扫描试验，重启](benchmarks/refund-checkpoint-serialized2-repeat.json) | 0.000 | 39.218 | 0.522 | 17.028 | 39.218 | 48.711 | 0 | 59.772 | 65159 |

## 复跑

先按[增量复测](refund-stream-incremental.md#复测)得到第 428 代。以下从 `go` 目录执行，`$prepared` 是该数据库关闭后的独立副本。大型构建和追加测试均由环境变量显式启用。后者会修改指定文件，应另备一次性副本。所有计时文件名必须未被占用。

```sh
export GOMAXPROCS=16
GOMEMLIMIT=2200MiB CATCHCLAW_REFUND_CHECKPOINT_BUILD_COPY="$prepared" \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestBuildRefundCheckpoint$'

measure_snapshot() {
  CATCHCLAW_REFUND_CHECKPOINT_DB="$1" \
  CATCHCLAW_REFUND_CHECKPOINT_MODE="$2" \
  CATCHCLAW_REFUND_CHECKPOINT_SEED="$3" \
  CATCHCLAW_REFUND_CHECKPOINT_SAMPLES="$4" \
    go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
}

measure_snapshot "$single_copy" first "$first_seed" "$work/first.json"
measure_snapshot "$round_copy" burst "$seed" "$work/burst.json"
measure_snapshot "$round_copy" repeat "$seed" "$work/repeat.json"
measure_snapshot "$reference_copy" reference "$seed" "$work/reference.json"

CATCHCLAW_REFUND_CHECKPOINT_DB="$prepared" CATCHCLAW_REFUND_CHECKPOINT_MODE=verify \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
GOMAXPROCS=3 GOMEMLIMIT=2300MiB GOGC=18 \
  CATCHCLAW_REFUND_CHECKPOINT_DB="$prepared" CATCHCLAW_REFUND_CHECKPOINT_MODE=replay \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
CATCHCLAW_REFUND_CHECKPOINT_INVALIDATE_COPY="$disposable" \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestInvalidateRefundCheckpointCopy$'

go test -shuffle=on -count=3 ./internal/enterprise/stream
go test -shuffle=on -count=3 ./internal/cli -run '^Test(RefundStream|RefundTask|RefundCheckpoint|RiskStream)'
```

- `$single_copy`、`$round_copy` 和 `$reference_copy` 是从 `$prepared` 分别独立复制的文件。按原始 JSON 的 `seed` 可重放同一任务序列。每轮更换种子、独立副本与输出路径。复用同一副本的 `repeat` 也新开进程。可使用 `go test -c` 预编译测试程序，排除编译对其他进程资源的占用。
- 普通读取与证据检查沿用[上一轮命令](refund-stream-incremental.md#复测)的 `after-segment` 和 `inspect` 模式。本轮 `replay` 强制走原事件关系，与上一轮 `after-replay` 的全量回放见证比较。单任务单进程使用 `GOMAXPROCS=3 GOMEMLIMIT=2300MiB GOGC=18`。内存参数为软目标，运行时需为映射页预留空间。
