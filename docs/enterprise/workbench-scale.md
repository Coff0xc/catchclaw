# 工作台在多部署与多轮历史下的读取 / Workbench reads across deployments and history

[#271](https://github.com/Coff0xc/catchclaw/issues/271) · [Windows 原始记录 / Raw Windows API runs](workbench-scale-windows-qpc.json) · [合成来源 / Fixture](../../go/internal/enterprise/workbench/scale_fixture_test.go) · [计时方法 / Harness](../../go/internal/enterprise/workbench/scale_measure_test.go)

## 结论

500 个部署、每项三轮历史、20 个并发读者时，案件列表首次读取 P95 从 4.769 降到 1.988 毫秒，热读 P95 从 7.360 降到 1.078 毫秒。响应仍为 242,714 字节。单人首次中位数从 0.611 增至 0.854 毫秒，热读中位数从 0.544 降至 0.033 毫秒。只读一次的用户可能更慢。

只有 `GET /api/cases` 复用了当前导入快照的摘要数组。首页、筛选队列、详情、授权和派发流程沿用原实现。500 项、20 人热读时，从首页首个风险提醒读到含负责人和三轮历史的详情，P95 为 45.060 毫秒。列表提速不能直接推算这条路径或浏览器的收益。

## Findings

For 500 deployments, three reports per deployment and 20 concurrent readers, list P95 fell from 4.769 to 1.988 ms on first access and from 7.360 to 1.078 ms on repeated reads. The list remained 242,714 bytes. A single reader paid an initial median of 0.854 ms versus 0.611 ms and a warm median of 0.033 ms versus 0.544 ms. One-off reads can be slower.

Only `GET /api/cases` reuses the current imported summary array. Home, filtered triage, details, authorization and delivery keep their prior paths. For 500 deployments with 20 readers, the warm journey from the first home risk notice to detail with owner and history had a P95 of 45.060 ms. The list result cannot be extrapolated to that journey or browser performance.

## 样本与可核对的结果 / Inputs and expected results

固定 `example-enterprise / eu-demo / prod-sim / public-ingress`，三个时点为 2026-12-20 12:01、12:02、12:03 UTC。每轮从登记资产、网关配置、独立观测三种不同授权来源，经 `Policy.Authorize`、`ingest.Normalize` 和 `perimeter.Discover` 生成报告，再通过普通 `POST /api/reports` 一次上传三份。没有改写发现结论。每份低于 8 MiB，每个工作区低于 32 份和 32 MiB 的上限。每笔报告保留独立证据，重复上传相同内容不增加事件。

Three fixed windows at 12:01, 12:02 and 12:03 UTC on 2026-12-20 use the same synthetic scope above. Registered inventory, gateway and independent observer exports have distinct authorities. The real authorization, normalization and discovery engines generate each report. One ordinary multipart upload publishes all three. Every file fits the 8 MiB cap and each workspace fits the 32-report and 32 MiB caps. Replaying identical files does not grow history.

| 部署与案件 / Bindings and cases | 风险 / Risk | 缺证 / Unknown | 符合预期 / Expected | 事件 / Events | 每位负责人案件 / Cases per owner | 单份报告字节 / Bytes per report | 列表字节 / List bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 4 | 2 | 4 | 30 | 2 | 14,531 | 5,064 |
| 100 | 40 | 20 | 40 | 300 | 20 | 137,993 | 48,714 |
| 500 | 200 | 100 | 200 | 1,500 | 100 | 686,713 | 242,714 |

- 编号 `scale-0000` 起，交替为 Agent API 和 MCP。序号末位 0–3 有与登记可见性不符的独立公开观测，4–5 缺独立观测，6–9 为符合预期。五个负责人为 `scale-team-0` 至 `scale-team-4`。最后一项风险分别为 `scale-0003`、`scale-0093` 和 `scale-0493`。核验所有分页和最后一个空页，正常观测不会自动建议关单。
- Subjects start at `scale-0000` and alternate between Agent API and MCP. Final digits 0–3 have public observations inconsistent with the registered visibility, 4–5 lack observations and 6–9 match expectations. Five owners rotate across the set. The last risks are listed above. Tests walk all pages, including an empty page past the end, and check that ordinary observations produce no closure recommendation.

## 测量边界 / Measurement boundaries

这份记录只覆盖 Windows amd64 上的 Go 进程内 HTTP 处理器。Go 1.27.5，Intel Core i7-11800H，`GOMAXPROCS=4`，本机合成管理员、内存工作区、无监听端口。每个条件新建会话并独立上传，首次前没有访问对应接口。计时包含请求构造、处理器及 `httptest.ResponseRecorder` 捕获。未计入进程启动、网络、浏览器渲染、外部身份系统或客户磁盘。权限撤销、跨租户拒绝、并发替换、旧分页游标返回 409 和持久化重启另用本地合成测试核验。

These are in-process HTTP handler results on the Windows machine identified above. They include request construction, real routing and response capture with a local synthetic administrator in an in-memory workspace. Each condition starts a new session and publishes through the importer before the first access. The timing excludes process startup, transport, browser rendering, remote identity providers and customer storage. Separate tests cover role isolation, reauthorization before writing, a rejected mixed-tenant upload, concurrent replacement, stale cursors returning 409 and persistent restart.

| 阶段 / Stage, ms | 10 | 100 | 500 |
| --- | ---: | ---: | ---: |
| 生成三份原始报告，一次 / Generate all three, once | 6.202 | 39.488 | 203.332 |
| 建会话与路由，中位 / Open and route, median | 3.580 | 3.517 | 3.138 |
| 发布三份，中位 / Publish all three, median | 3.766 | 32.234 | 146.810 |

每个规模、并发数、路径、读法各重复三次，交替运行先后。共 180 次独立发布。首轮各读者同时发起一次，随后每人连续热读五次。1 人组首次和热读分别有 3、15 个样本，20 人组分别有 60、300 个。P50 和 P95 按排序后的最近秩取值，1 人首次 P95 只代表三个样本的最大值。墙钟取三轮中位数。分配按整轮 `runtime.MemStats` 增量除以读取次数，包含进程背景开销、计时和响应捕获，不等于峰值常驻内存。Windows 的短请求用系统高分辨率计数器，其他平台用 Go 单调时钟。

There are three trials per size, concurrency, route and mode, alternating mode order. Each first wave starts one request chain per reader at a shared barrier, followed by five consecutive warm chains per reader. Pooled nearest-rank percentiles use 3/15 first/warm samples for one reader and 60/300 for twenty. The single-reader first P95 therefore equals the maximum of three samples. Wall times are medians of three waves. Mean allocation counts and bytes use process-wide `runtime.MemStats` deltas per read, including timing, background work and recording. They do not measure peak resident memory. Short Windows operations use QueryPerformanceCounter. Other platforms use Go monotonic elapsed time.

`home` 和 `list` 分别访问 `GET /api/home`、`GET /api/cases`。`triage` 向 `POST /api/triage` 发送 `{"domain":"cases","group":"risk"}`。`detail` 定位首项案件。`action` 从首页返回内容解析第一条风险提醒，再按该 ID 请求并解析详情。11,340 次场景读取包含 13,608 个已计时 HTTP 请求，失败和重试均为零。任何非预期状态或字节差异直接中止。发布时钟和日志头会变化，因此逐个结果都与同一发布快照的普通读法比对，两次独立发布之间的动态字段不做改写。

The first four paths measure one request each. `action` reads home, decodes the first risk notice, fetches its case by the returned ID and verifies the owner and three events. The 11,340 measured reads included 13,608 HTTP requests with zero failures and zero retries. Any failed check aborts. Every response is compared byte for byte with the ordinary path on the same publication because timestamps and journal heads can differ between independently published workspaces.

## 列表对照 / List comparison

A = `ordinary`，原有整份编码。B = `bounded`，交付的按快照复用。两组使用同一测试程序。10 项对照均走原实现，差异体现计时波动。100 和 500 项的四种组合中，B 的热读整轮墙钟在每一对试验中都更低。以下时间为毫秒，最后一列为每次热读平均分配字节。

A uses ordinary whole-response encoding. B uses the delivered implementation in the same build. Both 10-case arms use the original reader, so differences there reflect variation. At 100 and 500 cases the bounded warm wave finished sooner in all 12 paired trials. Times are ms. The last column shows mean allocated bytes per warm read.

| 案件 / Cases | 并发 / Readers | 首次 P50 A → B | 首次 P95 A → B | Warm P50 A → B | Warm P95 A → B | Warm wall A → B | Bytes allocated A → B |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 1 | 0.061 → 0.058 | 0.102 → 0.141 | 0.016 → 0.019 | 0.042 → 0.040 | 0.109 → 0.108 | 13,078 → 13,078 |
| 10 | 20 | 0.021 → 0.050 | 0.091 → 0.310 | 0.027 → 0.021 | 0.239 → 0.215 | 1.560 → 1.049 | 13,633 → 13,502 |
| 100 | 1 | 0.187 → 0.188 | 0.188 → 0.211 | 0.111 → 0.009 | 0.149 → 0.040 | 0.587 → 0.083 | 56,854 → 57,731 |
| 100 | 20 | 0.216 → 0.186 | 1.429 → 0.351 | 0.122 → 0.015 | 1.079 → 0.371 | 4.730 → 1.106 | 61,109 → 57,688 |
| 500 | 1 | 0.611 → 0.854 | 0.680 → 0.927 | 0.544 → 0.033 | 0.651 → 0.195 | 2.713 → 0.263 | 253,532 → 254,409 |
| 500 | 20 | 1.390 → 0.719 | 4.769 → 1.988 | 0.559 → 0.052 | 7.360 → 1.078 | 18.576 → 2.615 | 293,051 → 254,315 |

## 500 项交付版本 / Delivered 500-case path

前三个数值列为毫秒。尾两列是响应体字节中位数和每次热读平均分配字节及次数。`action` 的字节为两次响应之和。

Times are ms. The last columns show median response bytes and mean allocated bytes / allocation count per warm read. `action` counts both bodies.

| 路径 / Route | 并发 / Readers | 首次 / First P50 / P95 | Warm P50 / P95 | Wall first / warm | Body bytes | Allocated bytes / calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| home | 1 | 1.530 / 1.856 | 1.186 / 3.246 | 1.539 / 6.023 | 409,292 | 829,208 / 1,663 |
| list | 1 | 0.854 / 0.927 | 0.033 / 0.195 | 0.866 / 0.263 | 242,714 | 254,409 / 47 |
| triage | 1 | 0.207 / 0.345 | 0.135 / 0.444 | 0.216 / 0.589 | 10,377 | 196,107 / 114 |
| detail | 1 | 0.188 / 0.292 | 0.094 / 0.180 | 0.193 / 0.518 | 4,405 | 78,208 / 539 |
| action | 1 | 3.338 / 3.623 | 2.799 / 3.607 | 3.348 / 13.751 | 413,697 | 1,112,313 / 2,788 |
| home | 20 | 4.385 / 11.057 | 1.435 / 19.849 | 12.718 / 46.788 | 409,292 | 789,545 / 1,662 |
| list | 20 | 0.719 / 1.988 | 0.052 / 1.078 | 2.107 / 2.615 | 242,714 | 254,315 / 46 |
| triage | 20 | 0.635 / 3.046 | 0.105 / 1.658 | 1.991 / 5.010 | 10,377 | 193,096 / 112 |
| detail | 20 | 0.131 / 1.293 | 0.114 / 1.140 | 0.938 / 4.081 | 4,405 | 75,127 / 538 |
| action | 20 | 7.913 / 21.863 | 2.891 / 45.060 | 22.734 / 82.846 | 413,697 | 1,250,313 / 2,785 |

## 取舍与回退 / Decision and rollback

单独的 500 项组件试验中，50 次平均摘要编码约 0.60 毫秒，原列表处理约 0.73 毫秒，首页动态投影约 0.20 毫秒。试过首页复用，但大块动态尾部使测试记录器扩容，分配增加，收益不稳定。首页继续一次性编码。这里的组件测量用于定位开销，不与上表相加。

同一导入快照有 64–2,048 个案件时，在首次读取列表时生成一次摘要数组。最多保留 1 MiB，超限仍通过普通路径完整返回。这个上限只约束保留的数组，不限制原始响应体、临时编码或其他并发快照。500 项实际保留 242,501 字节，100 项为 48,501 字节。工作区新建索引后不沿用旧数组。身份、权限、分派、签收和通知每次重新处理。响应仍经过原写出授权复验，浏览器仍收到 `Cache-Control: no-store`。没有新开关、服务或磁盘格式。

需要退回时使用原工作台构建，或将 `listCases` 末尾恢复为 `writeJSON(res, view)`。用下面的测试比较普通读法，保留工作区和授权配置，不用重建样本库。正式回退后应按所选版本运行对应测试。

A separate 50-iteration component probe at 500 cases averaged about 0.60 ms for summary JSON, 0.73 ms for the original list handler and 0.20 ms for home projection. Reusing summaries on home increased allocations in the response recorder when writing a large dynamic tail and had inconsistent benefits. Home keeps its original single encoding. Component numbers locate work and should not be added to the API timings.

For 64–2,048 imported cases, the first list read builds one immutable array per index. At most 1 MiB is retained. Larger encodings return the full ordinary response. The limit applies only to retained bytes per index, leaving the response, temporary encoding and any other live snapshots outside that cap. The 100/500 fixtures retained 48,501/242,501 bytes. A new imported index starts fresh. Identity, permissions, assignments, receipts and notices remain request-specific. The original write guard and `Cache-Control: no-store` stay in force.

Rollback uses the prior workbench build or restores `writeJSON(res, view)` at the end of `listCases`. The ordinary branch is exercised against the same snapshot before rollout. There is no new server, persistent format or migration. Preserve the workspace and access policy.

## 复现 / Reproduction

在 `go/` 目录中用 Go 1.27.5 和本机已有依赖执行。默认回归不跑宿主机性能比较。显式计时会在 `docs/enterprise/` 新建 `workbench-scale-<label>.json`，拒绝覆盖。浏览器材料写入仓库根下的新子目录，每个规模只上传三份 `report-*.json`，不上传 `workspace.json`。换规模时使用空工作区。Linux 的竞态检查需已启用 cgo 和 C 编译器。

Run in `go/` with Go 1.27.5 and available dependencies. Normal regression does not time the host. Opt-in timings create a new file under `docs/enterprise/` and refuse to overwrite existing evidence. The optional browser export creates a new folder at the repository root. Upload only the three numbered reports for one size into an empty workspace. The manifest is for an independent file check. Linux race testing requires cgo and a C compiler.

### Windows PowerShell

```powershell
$env:GOMAXPROCS = '4'
go test -mod=readonly -count=1 -shuffle=on -run '^TestWorkbenchScale' ./internal/enterprise/workbench
go test -mod=readonly -count=1 -run '^$' -bench '^BenchmarkWorkbenchScaleComponents$' -benchtime=50x -benchmem ./internal/enterprise/workbench
$env:CATCHCLAW_WORKBENCH_EXPORT = 'browser-271'
go test -mod=readonly -count=1 -run '^TestWorkbenchScaleExport$' ./internal/enterprise/workbench
$env:CATCHCLAW_WORKBENCH_EXPORT = ''
$env:CATCHCLAW_WORKBENCH_SCALE = 'windows-repeat'
go test -mod=readonly -count=1 -v -run '^TestMeasureWorkbenchScale$' ./internal/enterprise/workbench
$env:CATCHCLAW_WORKBENCH_SCALE = ''
```

### Linux Bash

```bash
export GOMAXPROCS=4
go test -mod=readonly -race -count=1 -shuffle=on -run '^TestWorkbenchScale' ./internal/enterprise/workbench
go test -mod=readonly -count=1 -run '^$' -bench '^BenchmarkWorkbenchScaleComponents$' -benchtime=50x -benchmem ./internal/enterprise/workbench
CATCHCLAW_WORKBENCH_EXPORT=browser-271-linux go test -mod=readonly -count=1 -run '^TestWorkbenchScaleExport$' ./internal/enterprise/workbench
CATCHCLAW_WORKBENCH_SCALE=linux-repeat go test -mod=readonly -count=1 -v -run '^TestMeasureWorkbenchScale$' ./internal/enterprise/workbench
```
