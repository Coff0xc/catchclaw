# 退款检查点的来源核验与磁盘布局

[规模目标 #80](https://github.com/Coff0xc/catchclaw/issues/80) · [原始检查点](refund-checkpoint.md) · [动态增量查询](refund-stream-incremental.md) · [本轮日志](benchmarks/refund-layout-runs.txt)

> **版本范围**　下列百万事件计时和旧程序互读只验证当时的内部目录 v1。当前整理要求 v2，`--repack-checkpoint` 不能升级目录。旧版程序能读原始库，也可能沿用旧的引用与金额计算。见[兼容性与重建](refund-citations.md)。
>
> **Version scope**　The archived timings and older-reader checks cover the v1 catalog. Repacking requires a current v2 catalog. An older binary can still apply the earlier citation and amount rules when it reads the original store.

**#80 继续开放。** 机械盘新副本整理后的三组 20 并发查询 P95 为 156.049、11.059、32.205 ms。只有两组低于 100 ms，首批请求三组都超过一秒。归档的首屏一致性、迟到撤权和旧版回退检查均通过。整理保留为显式选项。

## 什么时候需要整理

固定调查时点、经常重启且机械硬盘寻道慢的合成环境，可以在已生成的检查点上整理来源索引。实际收益取决于文件布局和缓存状态。默认读取、完整报告和写入命令都不触发整理。频繁写入或调查截止不断变化时，直接使用动态路径。

下面的 Bash 命令从仓库根目录执行。`$cli` 是当前 Go 程序，`$work` 包含关闭后的合成库独立副本。整理需要写权限和与两个截止匹配的[有效 v2 检查点](refund-checkpoint.md#使用场景)。若只有 v1 或没有有效目录，先核实原始观测和授权，再按注释构建并单独记录成本。

```bash
common=(--policy examples/enterprise/behavior/demo/import-policy.json
        --db "$work/refund.db" --region eu-demo --environment prod-sim
        --connector refund-shared)
when=(--at 2026-12-20T10:10:00Z --known-at 2026-12-20T10:10:00Z)
# 仅在需要重建时执行 / Only when rebuilding from original observations
# "$cli" risk stream "${common[@]}" "${when[@]}" --build-checkpoint
"$cli" risk stream "${common[@]}" "${when[@]}" --repack-checkpoint
"$cli" risk stream "${common[@]}" "${when[@]}" --checkpoint --task scale-task-00001
"$cli" risk stream "${common[@]}" "${when[@]}" --event-index --task scale-task-00001
```

### 发布、授权与撤回

- [整理](../../go/internal/enterprise/stream/checkpoint_layout.go)先读现有目录，逐段验证 SHA-256，逐项检查偏移、字节范围、任务顺序、身份和原始首屏摘要。保留所有编码正文和来源序号，按每段 8 MiB 的上限重新成段，输入不含请求次序。任何旧代、旧事务、截止不符或不完整的检查点均拒绝整理。
- 对原有 `runs` 和 `known-time` 两棵树按键顺序重写，目标叶页填充率 95%。逐项比对原键、值、条目数和序号。每棵树最多 100,000 项且键值合计最多 8 MiB。只改布局，库文件中实际物理连续性由 bbolt、文件系统和可用页决定。业务观测、关系和断流记录均保持原样。
- 新目录、分段和两棵来源树在同一事务发布。只重新绑定原本有效的增量批次摘要。维护期间出现其他提交会放弃本次发布。重复整理保持证据代数和有序首屏摘要。跨进程写入遵循原数据库文件锁。
- [读取](../../go/internal/enterprise/stream/checkpoint_read.go)逐次核对当前策略摘要、授权登记、租户、区域、环境、连接器、规则版本、格式、代数、数据库事务和两个截止。[来源核对](../../go/internal/enterprise/stream/checkpoint.go)直接读取该事务中的原始时钟、可见批次头和有效断流信号，逐项检查来源登记、范围、格式、数据类别、用途、批次标识和时钟。只在相同事务和同一检查点复用覆盖核验结果。损坏的派生项或过期目录回退到动态查询。未获授权或原始证据异常可能直接报错。
- 长驻 Go 读取进程可显式调用 `Store.PrepareCheckpoint(ctx, at, knownAt)`，完成来源和覆盖检查后再接受查询。该同步调用可以由服务在后台运行，调用者负责等待或取消。返回 `true` 只表明当前事务的来源核验成功。它不接受任务号，不会主动读取首屏分段，不能预先保证任何任务命中。收到请求后仍核对授权、目录、事务、目标段和具体页面。CLI 单次读取保持按需核对。
- 这里只处理 `synthetic`、`risk_assessment` 授权。进程打开数据库时复制操作员策略。策略文件变更后须用新策略重开，程序没有外部撤权通知或在线身份管理。摘要依赖可信本地数据库和策略，无法证明写库者身份。
- 取消 `--checkpoint` 即可使用动态增量查询，`--event-index` 可绕过任务块。撤回读取选项时保留当前程序的证据与金额修正。要一并撤回物理重排，应保留整理前的关闭副本，先核对整理后是否有追加，再决定从哪个副本继续。直接覆盖已有新提交的库会丢失证据。

## 试验设计

沿用[上一轮设备与输入](refund-checkpoint.md#测量条件)。Windows 11 26200，i7-11800H，约 16 GiB 内存，D 盘 WDC WD10SPZX 机械硬盘，Go 1.27.3，常规 `GOMAXPROCS=16`。第 428 代合成库包含 10,000 个根任务和同数子任务，1,000,109 条观测，其中 100 条是迟到撤权，9 条是配置。旧库规范化观测指纹为 `a65010f7499d19d4ee4330bf83bf6e84a332ccb94e565aed4c94a6202ed871d8`，文件大小 3,221,225,472 字节。

[测试程序](../../go/internal/cli/risk_stream_checkpoint_scale_test.go)在构建完成后生成查询序列。复用已公开的三组种子 `1582236524`、`857089304`、`1064129939`，按同一顺序对照原测量、未整理和整理后结果。每轮 20 个读取者同时开始，每人执行 25 次。500 个根任务无重复。每个读取者按 `w + 20 × i` 选取槽位，首批即槽位 0–19。每次校验实际路径、任务号、代数、撤权状态、32 笔交易、3,200 分和 50 项证据引用及后续标记。

- 每个新副本用 `robocopy /J` 从相应的已关闭输入复制，使用新进程。重启轮在同一文件另起进程。每次只运行一项基准，未清空操作系统或设备缓存。独立副本不能证明物理设备完全冷启动。
- 单次查询从调用 Go API 到首屏 JSON 编码结束。打开文件、维护和显式准备单列。并发窗口从放行至全部完成。P50、P95、P99 为升序第 250、475、495 项。首批 P95 为其中第 19 项。全部时间单位为毫秒。原始 JSON 记录纳秒，计时器分辨率可能使短时长显示为零。
- 每份原始样本保留任务编号及按槽位合并的响应摘要。对每个首屏 JSON 取 SHA-256，再顺序拼接 500 个原始摘要并取 SHA-256。分项用时包含锁等待，分位数不能相加。日志每 250 ms 采样工作集与私有内存，短进程可能没有样本。

### 选择分组大小

先用同一组种子比较 64 KiB 与 8 MiB。64 KiB 共 800 段、目录 255,288 字节。8 MiB 共 7 段、目录 38,310 字节。单任务首次查询使用另一份新副本和种子 `1025274445`，对应 `scale-task-00271`。小段减少了单次校验的数据量，分散查 500 个任务时会访问更多不同位置。

| 试验 | 首查 | 首批 20 项 P95 | P95 | P99 | 最大 | 超 100 ms | 重启 P95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [64 KiB](benchmarks/refund-layout-burst-layout64.json) | [388.295](benchmarks/refund-layout-single-layout64.json) | 615.616 | 232.970 | 615.025 | 616.144 | 75 | [3.835](benchmarks/refund-layout-burst-layout64-repeat.json) |
| [8 MiB](benchmarks/refund-layout-burst-layout8192.json) | [466.645](benchmarks/refund-layout-single-layout8192.json) | 1116.040 | 3.006 | 1115.510 | 1116.040 | 20 | [2.084](benchmarks/refund-layout-burst-layout8192-repeat.json) |
| [8 MiB，按键排序读批次头](benchmarks/refund-layout-burst-ordered8192.json) | [441.882](benchmarks/refund-layout-single-ordered8192.json) | 1105.671 | 17.046 | 1104.680 | 1105.671 | 20 | [1.714](benchmarks/refund-layout-burst-ordered8192-repeat.json) |

另一次[排序读取的 64 KiB 首查](benchmarks/refund-layout-single-ordered64.json)为 359.851 ms。排序试验将最多 1,024 个原始批次按键读取，再按时钟顺序出具覆盖证明。单次收益有限，未保留排序读分支。按整轮 P95 选择 8 MiB，保留 [64 KiB 实验入口](../../go/internal/enterprise/stream/checkpoint_layout_test.go)供复验。8 MiB 首批慢于该次 64 KiB 试验，不能把整体改善解释为每项都更快。

[整理前后逐键比对](benchmarks/refund-layout-runs.txt)中，`runs` 的 428 项从 101 个叶页变为 86 个，`known-time` 的 428 项从 9 个叶页变为 7 个。两棵树合计分配空间从 466,944 降至 397,312 字节。包含断流桶、桶序号及带长度前缀的键值的摘要均为 `aaf93bab61426671644ac54a1974a7c6f65176facb78e3386b9ab91e763ad4c1`。这项试验先读过树的统计数据，其维护时间不能代替下方未预读的正式测量。

## 正式结果与验收

### 机械盘上的固定时点查询

同一组任务使用相同测试程序，分别读取未整理和 8 MiB 整理版的新副本。最后一列在该行文件上重启。表中「超 100 ms」按请求计数。

| 组别 | 打开 | 首批 20 项 P95 | P50 | P95 | P99 | 最大 | 超 100 ms | 并发窗口 | 重启 P95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [第 1 组整理前](benchmarks/refund-layout-baseline1.json) | 63.063 | 2073.746 | 0.536 | 7.832 | 2073.746 | 2073.746 | 20 | 2098.854 | [2.266](benchmarks/refund-layout-baseline1-repeat.json) |
| [第 1 组整理后](benchmarks/refund-layout-run1.json) | 48.765 | 1653.257 | 0.000 | 156.049 | 1569.363 | 1654.245 | 31 | 1848.592 | [3.425](benchmarks/refund-layout-run1-repeat.json) |
| [第 2 组整理前](benchmarks/refund-layout-baseline2.json) | 53.748 | 1401.775 | 0.544 | 14.777 | 1401.775 | 1401.775 | 20 | 1432.903 | [2.234](benchmarks/refund-layout-baseline2-repeat.json) |
| [第 2 组整理后](benchmarks/refund-layout-run2.json) | 35.370 | 1051.379 | 0.526 | 11.059 | 1049.253 | 1051.822 | 20 | 1075.262 | [7.958](benchmarks/refund-layout-run2-repeat.json) |
| [第 3 组整理前](benchmarks/refund-layout-baseline3.json) | 35.910 | 1400.376 | 0.539 | 26.593 | 1399.842 | 1400.376 | 20 | 1463.722 | [13.829](benchmarks/refund-layout-baseline3-repeat.json) |
| [第 3 组整理后](benchmarks/refund-layout-run3.json) | 49.672 | 1147.670 | 0.529 | 32.205 | 1147.670 | 1147.670 | 20 | 1165.269 | [2.281](benchmarks/refund-layout-run3-repeat.json) |

整理后每组最慢请求和并发总耗时均下降，整轮 P95 只有第 2 组改善。第 1 组除首批 20 项外，后续还出现 11 项超时，P95 从 7.832 增至 156.049 ms。第 2、3 组的首批 20 项占全组 4%，整轮 P95 看不到这些耗时超一秒的请求。新副本整轮 P95 达标 **2/3**，首批达标 **0/3**，同文件重启整轮达标 **3/3**。这些样本不足以支持默认开启整理。

| 单任务或启动方式 | 打开 | 显式准备 | 查询耗时或 P95 | 超 100 ms |
| --- | ---: | ---: | ---: | ---: |
| [整理前首查](benchmarks/refund-layout-origin-first.json) | 43.059 | — | 776.154 | 1/1 |
| [整理后首查](benchmarks/refund-layout-first.json) | 49.369 | — | 470.922 | 1/1 |
| [整理后先核对来源再首查](benchmarks/refund-layout-ready-first.json) | 67.142 | 389.601 | 100.296 | 1/1 |
| [整理后先核对来源再并发查第 1 组](benchmarks/refund-layout-ready-burst1.json) | 43.277 | 393.021 | 153.165 | 31/500 |

按需首查的来源核验从 674.826 降到 372.170 ms。显式准备之后单次查询中来源核验只需 0.539 ms，定位和校验页面仍需 99.757 ms。并发轮 P99 为 734.221 ms，最大 761.752 ms。显式准备把部分成本移到服务启动，不保证首次请求或整轮 P95 达标。

### 动态查询与规则开销

使用第 1 组相同的 500 个任务，在已包含 100 条迟到撤权的第 428 代上动态计算。测量期间没有并发追加。每种读取方式各用独立副本，再在原文件重启一次。分项 P95 取各自的第 475 项，通常对应不同请求。

| 路径 | 打开 | 预载 | 来源 P95 | 关系读取 P95 | 规则求值 P95 | 整轮 P95 | P99 | 超 100 ms | 并发窗口 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [任务块新副本](benchmarks/refund-layout-block-reference1.json) | 39.448 | — | 70.558 | 246.169 | 145.601 | 619.336 | 824.850 | 382 | 6413.894 |
| [任务块重启](benchmarks/refund-layout-block-reference1-repeat.json) | 0.000 | — | 3.754 | 7.512 | 14.400 | 41.713 | 47.164 | 0 | 759.939 |
| [分段新副本](benchmarks/refund-layout-reference1.json) | 37.680 | — | 15.495 | 1003.330 | 53.357 | 1144.336 | 2055.204 | 116 | 4499.438 |
| [分段重启](benchmarks/refund-layout-reference1-repeat.json) | 0.548 | — | 3.590 | 19.445 | 15.166 | 47.614 | 59.851 | 0 | 775.607 |
| [预载新副本](benchmarks/refund-layout-loaded-reference1.json) | 35.008 | 1742.008 | 20.333 | 11.619 | 35.176 | 114.447 | 554.089 | 29 | 1766.811 |
| [预载重启](benchmarks/refund-layout-loaded-reference1-repeat.json) | 0.000 | 186.498 | 2.000 | 5.536 | 20.239 | 43.988 | 58.543 | 0 | 579.324 |

- 分段新副本的目录读取在首批 P95 为 1,146.208 ms，整轮 P95 则为 0.000 ms。段内容读取整轮 P95 为 503.685 ms。二者均计入关系读取，含并发等待。任务块的新副本仅规则求值一项 P95 就达到 145.601 ms，仍需分别分析规则开销与存储等待。
- 预载 71,513,865 字节后，494 个未受增量影响的任务 P95 为 99.769 ms，其中 24 次超出 100 ms。其余 6 个需读增量的任务中有 5 次超出 100 ms，最慢的 `scale-task-02700` 用时 1,120.714 ms。按完整 500 项计算，P95 为 114.447 ms。三种动态路径新副本均未达标，重启后均达标。
- 下一轮优先计量增量批次核对、受影响关系读取和等待锁的时间，固定相同任务序列与存储条件，分别列出第一批、整轮和重启结果。不能把预载、准备或失败回退的耗时归入未报告的阶段。

### 维护与存储成本

[运行日志](benchmarks/refund-layout-runs.txt)中的 `repack-final` 使用新复制的关闭副本。复制 3,221,225,472 字节耗时 58,703.317 ms。打开 53.238 ms，整理 3,725.539 ms，其中扫描 718.502 ms、校验和重新分组 2,066.494 ms、提交 940.023 ms。Go 累计分配 657,300,848 字节，采样工作集峰值 272,982,016 字节，采样私有内存峰值 214,339,584 字节。

整理前后检查点均分配 50,958,336 字节，实际使用 50,945,877 字节，7 段正文合计 50,907,000 字节。单独试验的 64 KiB 方案分配 52,719,616 字节。整理后的索引页为 76,795,904 字节，增量目录 9,648 字节，批次摘要 1,672 字节，基代 403，覆盖至 428。重新扫描得到 986,579,462 字节规范化观测，指纹与原库相同。整理未缩小数据库文件。

### 正确性、兼容性与撤回

| 验收项 | 核验方法与实测结果 |
| --- | --- |
| 归档响应一致性 | 35 份 JSON 共 14,007 个请求。7 次单独首查和 28 轮各 500 次，全部与[先前检查点样本](refund-checkpoint.md)对应种子的任务次序和有序响应摘要相同。 |
| 全部任务首屏 | 原布局、8 MiB 和 64 KiB 三份库分别逐项对照独立动态计算。每份 20,000/20,000 个根与子任务首屏 JSON 逐字节一致，耗时分别为 59,434.640、58,107.702 和 60,791.310 ms。三次按任务键排序的摘要均为 `63e24ec2c69eadcfe7cd6fda720445725d1156e1727226468657b73b8e64bd3b`。 |
| 全量原始观测回放 | 只对已撤权的 `scale-task-00000` 同时强制事件路径并读取全部 1,000,109 条观测。完整报告逐字节相同，摘要为 `3c4af3ebe58c7b254d22531614bbbee86f3493bbff0d7765a6d2143007a07c52`，用时 30,975.724 ms。仅还原 `compared_full_replay` 标志后，首屏逐字节相同。 |
| 追加和重启 | 单独副本追加迟到撤权至第 429 代。任务 1 经 `tail` 返回撤权，任务 2 经 `block` 保持原决策。二者的证据覆盖摘要均更新，首屏与强制事件索引逐字节一致。重新打开后两项摘要与路径保持不变。 |
| 旧版读取 | 旧版读取整理后的 v1 库，三组共 1,500 次响应与原序列摘要一致。P95 分别为 [2.084](benchmarks/refund-layout-legacy1.json)、[7.002](benchmarks/refund-layout-legacy2.json) 和 [15.802](benchmarks/refund-layout-legacy3.json) ms。该项只验证回退兼容，未控制文件缓存。 |

[3,007 个源包的历史查询与 NVMe 基线](refund-stream-acceptance.md)继续沿用 #83 的原始记录。历史查询中位数为 359.305 → 约 0.552 ms。NVMe 复用副本 P95 为 35.588–42.621 ms，新副本为 136.634 ms。本轮没有重测 NVMe 或高包数历史查询。

### 不依赖百万库的复核

在 `go` 目录运行以下测试即可检查已提交的 JSON。测试核对请求顺序、并发数、数据大小、摘要、增量读取路径和分项计时，并重新计算每轮 P95 及超过 100 ms 的次数。测试通过仅表明记录相互一致，无法从摘要还原或重新执行原始查询。

```bash
go test -count=1 -v ./internal/cli -run '^TestRefundCheckpointLayoutEvidence$'
```

归档测量对应 Go 1.27.3。归档之后加强了同代不同事务的目录隔离、动态查询的批次头与时钟核验、断流记录在按时间筛选前的身份与内容核对。[小型回归测试](../../go/internal/enterprise/stream/checkpoint_layout_test.go)覆盖同代异常变更、伪恢复、时间篡改、无效登记和事务回退。Go 1.27.5 上的本地核验包括这些测试、归档样本检查、三轮随机顺序的流处理及相关 CLI 测试、`go vet` 和 golangci-lint 2.15.0。未对加强核验后的代码重新运行百万规模测量。

## 如何复测

先按[原检查点步骤](refund-checkpoint.md#复跑)生成第 428 代库，用当前程序构建 v2 检查点后关闭。每次复测使用专用临时目录。下文从 `go` 目录运行，`$control` 和 `$prepared` 是两份不同的关闭副本，禁止把唯一原始输入作为写入目标。

```bash
export GOMAXPROCS=16
CATCHCLAW_REFUND_CHECKPOINT_REPACK_COPY="$prepared" \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestRepackRefundCheckpoint$'

measure_refund_layout() {
  CATCHCLAW_REFUND_CHECKPOINT_DB="$1" \
  CATCHCLAW_REFUND_CHECKPOINT_MODE="$2" \
  CATCHCLAW_REFUND_CHECKPOINT_SEED="$3" \
  CATCHCLAW_REFUND_CHECKPOINT_SAMPLES="$4" \
    go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
}

measure_refund_layout "$single" first 1025274445 "$work/first.json"
measure_refund_layout "$single_ready" ready-first 1025274445 "$work/ready-first.json"
measure_refund_layout "$before" burst "$seed" "$work/baseline.json"
measure_refund_layout "$round" burst "$seed" "$work/run.json"
measure_refund_layout "$round" repeat "$seed" "$work/repeat.json"
measure_refund_layout "$ready" ready-burst "$seed" "$work/ready.json"
measure_refund_layout "$block" block-reference "$seed" "$work/block.json"
measure_refund_layout "$segment" reference "$seed" "$work/segment.json"
measure_refund_layout "$loaded" loaded-reference "$seed" "$work/loaded.json"
```

每个输入变量代表独立复制的已关闭文件。`$before` 取自 `$control`，其他查询输入取自 `$prepared`。只有重启测量复用该轮的同一文件。每轮换用对应种子和未被占用的输出文件名。正式测量通过 `go test -c` 提前构建测试程序，各进程在相应 Go 包目录执行。

```bash
CATCHCLAW_REFUND_REPACK_CONTROL="$control" CATCHCLAW_REFUND_REPACK_RESULT="$prepared" \
  go test -count=1 -timeout=0 -v ./internal/enterprise/stream -run '^TestCompareRefundLayoutCopies$'
CATCHCLAW_REFUND_CHECKPOINT_DB="$prepared" CATCHCLAW_REFUND_CHECKPOINT_MODE=verify \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
CATCHCLAW_REFUND_TASK_DB="$prepared" CATCHCLAW_REFUND_TASK_MODE=inspect \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundTaskIndex$'
GOMAXPROCS=3 GOMEMLIMIT=2300MiB GOGC=18 \
  CATCHCLAW_REFUND_CHECKPOINT_DB="$prepared" CATCHCLAW_REFUND_CHECKPOINT_MODE=replay \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestMeasureRefundCheckpoint$'
CATCHCLAW_REFUND_CHECKPOINT_INVALIDATE_COPY="$disposable" \
  go test -count=1 -timeout=0 -v ./internal/cli -run '^TestInvalidateRefundCheckpointCopy$'

go test -shuffle=on -count=3 ./internal/enterprise/stream
go test -shuffle=on -count=3 ./internal/cli -run '^Test(RefundStream|RefundTask|RefundCheckpoint|RiskStream)'
go vet ./internal/enterprise/stream ./internal/cli
golangci-lint run --timeout=5m --allow-serial-runners ./internal/enterprise/stream ./internal/cli
```

末项撤权试验会修改 `$disposable`，须使用可丢弃的单独副本。64 KiB 分组试验也会修改指定副本，例如从 `$control` 再复制一份为 `$small`，运行以下命令。它检查整理前后的批次树和时钟树，生产 CLI 没有自定义分组参数。

```bash
CATCHCLAW_REFUND_REPACK_COPY="$small" CATCHCLAW_REFUND_REPACK_GROUP_KIB=64 \
  go test -count=1 -timeout=0 -v ./internal/enterprise/stream -run '^TestRepackRefundCheckpointCopy$'
```
