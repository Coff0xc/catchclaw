# 首批调用后的退款查询 / Refund latency after the first call

#292 · #80 · [原实验 / Original #258 measurements](refund-query-phases.md)

**去掉每个读者的首次调用，仍有 812/1,440 项（56.4%）超过 100 ms。** 三轮整批合计仍是 872/1,500。以下只复算 B 组 `checked` 在机械盘新副本上的三轮固定时点查询。500 个不同根任务分给 20 个读者，每人 25 项。没有预载、显式准备或并发写入。

**Even after excluding each worker’s first call, 812 of 1,440 requests (56.4%) took over 100 ms.** The full count remains 872 of 1,500. This analysis uses the three fixed-cutoff `checked` fresh HDD runs only. Each run assigned 500 distinct roots to 20 workers with 25 calls each, without preload, explicit preparation or concurrent writes.

| 原始记录 / Run | 全部 / All 500 P95 | 后续 / Later 480 P50 | P95 | P99 | >100 ms / 480 | 末段 / Last 100 P95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [B1](benchmarks/refund-phases-checked1-fresh.json) | 696.7156 | 148.3453 | 526.2523 | 827.2610 | 335 | 269.9717 |
| [B2](benchmarks/refund-phases-checked2-fresh.json) | 446.4696 | 113.7929 | 343.5583 | 446.6999 | 287 | 195.5925 |
| [B3](benchmarks/refund-phases-checked3-fresh.json) | 486.5202 | 80.6958 | 337.4661 | 503.7402 | 190 | 128.2721 |

单位为毫秒。[测量代码](../../go/internal/cli/risk_stream_checkpoint_scale_test.go)按 `worker + 20 × i` 分槽。槽位 20–499 为每人第 2–25 次调用，400–499 为每人末 5 次。各轮独立排序，500 项的 P95 取第 475 项，480 项的 P50、P95、P99 取第 240、456、476 项，100 项的 P95 取第 95 项。不同读者可交叠，槽位不代表完成时间顺序。

All times are milliseconds. Slots use `worker + 20 × i`. Columns show all 500, then slots 20–499 (calls 2–25 per worker), then slots 400–499 (each worker’s final five). Sort each group independently per run. The one-based ranks are 475, then 240/456/476, then 95. Workers overlap. Slot order does not indicate completion order.

## 时间花在哪里 / Where the time went

- 每轮首批 20 项全部超限，19 项有可测的目录锁等待。来源核对占首批累计请求时间的 77.7%、89.0%、78.9%。后续 1,440 项合并后，来源占 2.3%，关联读取占 51.2%，规则占 30.3%。使用相同分母，关联内目录占 21.9%、压缩块占 3.9%、解码及筛选占 25.4%。
- 812 项慢请求中，耗时最长的主项分别有 402 项为关联读取、302 项为规则、84 项为首屏构造，另有 24 项。涉及迟到撤权的增量查询有 13/14 项超限，普通任务块查询也有 799/1,426 项超限。三轮最慢项均走增量，分别位于槽 30、146、157。
- Each first group had 20 slow calls and 19 measurable directory lock waits. Source checks occupied 77.7%, 89.0% and 78.9% of summed first-call durations. Across the 1,440 later calls, sources occupied 2.3%, relationships 51.2% and evaluation 30.3%. Directory lookup, compressed payload and selection within relationships took 21.9%, 3.9% and 25.4% of that same total.
- Among 812 slow calls, relationships took the longest in 402, evaluation in 302, page construction in 84 and other work in 24. The 100 ms threshold was exceeded by 13 of 14 late-revocation calls and 799 of 1,426 ordinary block reads. The slowest call in each run took the incremental path at slots 30, 146 and 157 respectively.

单次时长从 Go 查询到首屏 JSON 编码结束，包含等待与调度。并发请求的累计时间不能当作墙钟耗时或磁盘用时。新副本没有清空系统缓存。这里只诊断等待分布，不能证明预载效果、CLI 完整交付时间或真实企业负载达标。

Each request spans the Go query through first-page JSON encoding, including waits and scheduling. Summed request durations cannot identify wall time or disk time. The OS cache was retained. These records cannot establish preload effects, time to complete CLI output or performance on customer workloads.

## 复算 / Reproduce

从仓库根目录运行。[测试](../../go/internal/cli/risk_stream_phase_residual_test.go)仅读取上表三个 JSON 文件，不打开数据库。Run from the repository root. The test reads only the three linked JSON files and opens no database.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestRefundPhaseResidualEvidence$' ./internal/cli
```
