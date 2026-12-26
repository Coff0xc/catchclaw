# 在浏览器中打开和筛选案件 · Working with a larger case list

[#272](https://github.com/Coff0xc/catchclaw/issues/272) · [原始数据 / Observations](workbench-browser-scale.json) · [Go 处理器 / Handler study](workbench-scale.md) · [操作脚本 / Browser journey](../../scripts/workbench-scale.mjs) · [English](#en)

## 先看用户要等多久

500 个部署时，从点击 **风险列表** 到出现可用表格，中位时间从 56.60 降至 29.50 毫秒，P95 从 74.60 降至 44.80 毫秒。每次只绘制 50 项。页面上下都能翻页，窄屏在部署名下显示团队。筛选仍查询整个已授权集合，清空条件回到第一页。打开单个案件仍从服务器读取原案。

**筛选稍慢了。** 500 项中查找 `scale-0493` 的 P95 从 29.80 增至 31.90 毫秒。10 项和 100 项没有稳定的列表收益。500 个部署导入三份报告时，到出现 `scale-0000` 待办的中位数为 195.60 → 204.40 毫秒，P95 为 200.00 → 224.20 毫秒。只导入一份时为 99.90 → 95.20、143.00 → 110.70 毫秒，各有 12 个样本。导入在进入列表之前完成，不能把这部分差异归因于分页。

每次创建新的 Chrome 配置，首次导航就要 1.95 到 2.77 秒。六次都发生在载入任何报告之前，固定先做英文桌面 10 项。不要用首页已打开后的几十毫秒推算初次启动。启动和首次访问的原因由 [#275](https://github.com/Coff0xc/catchclaw/issues/275) 单独跟进。

## 样本与核对

Windows amd64，Intel Core i7-11800H，Go 1.27.5，Node 24.19.0，Chrome 159.0.8154.113 无头模式。固定同一版 [#271 的列表读取](workbench-scale.md)，A 为原始整表，B 为分页版。按 B1、A1、A2、B2、B3、A3 的顺序重起浏览器，共 144 个独立服务进程、432 次布局核对。每次开启空白内存工作区。服务只用本机回环。无客户数据、截图、外部身份源或并发标签页。

| 部署数 / Deployments | 团队 / Teams | 风险 / Risk | 缺证 / Gaps | 符合 / Expected | 1 份 / 3 份报告事件数 · Events | 单份字节数 / Bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 5 | 4 | 2 | 4 | 10 / 30 | 14,531 |
| 100 | 5 | 40 | 20 | 40 | 100 / 300 | 137,993 |
| 500 | 5 | 200 | 100 | 200 | 500 / 1,500 | 686,713 |

每组按入口的稳定标识、责任人、结论和时点核对全部案件。事件数来自已确认的每份原始报告，目标原案和首项待办另取详情逐条对照历史、证据 ID 和当前选择。三份报告时再打开最早版本。计时后遍历列表，要求无遗漏、无重复，检查前后翻页、焦点、无结果、清空、按状态和团队组合筛选。检查 1440 × 960 和 390 × 876 的中英文页面。耗时不作为 CI 门槛。

<a id="en"></a>

## What changed

For 500 deployments the median time to open the risk list fell from 56.60 to 29.50 ms. P95 went from 74.60 to 44.80 ms. The browser renders up to 50 rows at a time. Both ends have page controls. A compact owner label preserves the team on a narrow screen. Search still covers every authorized row. The table improved little at smaller sizes. Filtering 500 cases took slightly longer at P95, from 29.80 to 31.90 ms.

Before opening the list, importing three reports for 500 deployments took 195.60 → 204.40 ms at the median and 200.00 → 224.20 ms at P95. Importing one took 99.90 → 95.20 and 143.00 → 110.70 ms respectively, with 12 samples each. These variations precede list rendering. The first navigation in **each fresh Chrome profile** took 1.95–2.77 seconds, always the first English desktop journey before any import. [#275](https://github.com/Coff0xc/catchclaw/issues/275) tracks that separate cost.

Both builds used the same Go list handler. A rendered every row, B paged the list. Three pairs ran in the order B1, A1, A2, B2, B3, A3 on the Windows host above. One profile per run, one fresh application per combination of size, one or three files, English or Chinese and desktop or narrow display. Headless Chrome, no screenshots, no competing browser users. All 144 workspaces and 432 layout checks passed. The journey compares every subject, owner, outcome and time to the generated fixture, checks the two selected histories against the API and walks all pages outside the timings. It also checks focus, cleared and combined filters, previous and next actions, empty results and mobile owner visibility. Handler throughput and these sequential browser observations answer different questions.

## 计时定义 · Timed actions

- `setup` 与 `navigate` 使用 Node 单调时钟。前者计入启动 Go 服务、终端报告就绪与设置视口，后者包含导航、检查首页操作可用和调试通道往返。均不包含启动 Chrome 自身。Node measures service start through viewport setup, then navigation through readiness checks, including automation overhead. Browser process launch is separate.
- 其余时长在页面中从触发动作到条件满足并跨过下一个动画帧。计入两次帧等待，不是设备实际亮屏时间。The remaining clocks start at the browser event, wait for the new DOM and require it to survive a second animation frame. These are frame-aligned timings with a visible floor, not physical display latency.
- `import` 从文件选择变更至首项可操作，包含解析、核对、发布、取回和渲染。`firstDetail` 打开该原案。`refresh` 是回到概览后点击刷新。The import starts at file input change, excludes file selection and ends on the first actionable row. First detail opens that row. Refresh uses the overview button after returning.
- `list` 从打开风险列表至筛选框和表格出现。`filter` 一次输入匹配 `scale-0003`、`scale-0093` 或 `scale-0493`。`targetDetail` 只计打开这个案件，`history` 只计切到最早一轮。The menu is expanded before list timing. Search uses one complete input. The selected case and its earliest historical revision have separate clocks. Only three-report runs switch history.

## 观测结果 · Measurements

单位为毫秒。每版独立汇总。P50、P95 使用向上取整的次序统计量，n 为每版的样本数。All values in ms. Nearest rank within each version and size. n is per version. With 12 observations P95 equals the maximum.

| 部署数 / N | 动作 / Action | n | A P50 | A P95 | A max | B P50 | B P95 | B max |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | `setup` | 24 | 79.58 | 104.84 | 133.58 | 81.62 | 87.64 | 2572.81 |
| 10 | `navigate` | 24 | 178.99 | 2620.46 | 2769.00 | 174.36 | 2589.30 | 2688.85 |
| 10 | `import` | 24 | 41.00 | 51.50 | 52.20 | 37.90 | 50.40 | 52.90 |
| 10 | `firstDetail` | 24 | 45.60 | 47.20 | 47.40 | 43.20 | 46.90 | 47.50 |
| 10 | `refresh` | 24 | 30.50 | 31.90 | 32.00 | 31.20 | 32.40 | 33.20 |
| 10 | `list` | 24 | 29.60 | 31.40 | 32.00 | 30.10 | 32.90 | 39.60 |
| 10 | `filter` | 24 | 29.70 | 32.40 | 33.10 | 30.40 | 31.70 | 31.80 |
| 10 | `targetDetail` | 24 | 46.70 | 48.00 | 49.70 | 44.40 | 50.90 | 51.20 |
| 10 | `history` | 12 | 43.10 | 45.90 | 45.90 | 39.20 | 46.30 | 46.30 |
| 100 | `setup` | 24 | 77.31 | 87.42 | 88.68 | 78.97 | 85.58 | 85.94 |
| 100 | `navigate` | 24 | 175.82 | 189.93 | 203.07 | 176.50 | 189.70 | 204.65 |
| 100 | `import` | 24 | 59.20 | 79.70 | 82.30 | 61.40 | 78.20 | 81.60 |
| 100 | `firstDetail` | 24 | 43.50 | 46.30 | 63.30 | 44.00 | 45.90 | 45.90 |
| 100 | `refresh` | 24 | 30.00 | 32.50 | 32.60 | 30.90 | 32.70 | 32.80 |
| 100 | `list` | 24 | 29.50 | 31.30 | 32.60 | 30.10 | 31.60 | 45.40 |
| 100 | `filter` | 24 | 30.50 | 32.00 | 32.10 | 30.40 | 32.30 | 32.90 |
| 100 | `targetDetail` | 24 | 45.60 | 48.90 | 49.40 | 45.60 | 48.60 | 49.10 |
| 100 | `history` | 12 | 45.00 | 45.90 | 45.90 | 44.70 | 46.00 | 46.00 |
| 500 | `setup` | 24 | 81.91 | 85.91 | 86.40 | 80.56 | 86.96 | 88.80 |
| 500 | `navigate` | 24 | 174.28 | 188.59 | 191.06 | 173.48 | 188.47 | 189.56 |
| 500 | `import` | 24 | 143.00 | 198.50 | 200.00 | 110.70 | 219.90 | 224.20 |
| 500 | `firstDetail` | 24 | 42.20 | 43.30 | 43.50 | 41.30 | 54.20 | 56.00 |
| 500 | `refresh` | 24 | 30.90 | 33.10 | 49.10 | 30.80 | 32.40 | 44.90 |
| 500 | `list` | 24 | 56.60 | 74.60 | 85.10 | 29.50 | 44.80 | 45.70 |
| 500 | `filter` | 24 | 27.80 | 29.80 | 30.10 | 29.90 | 31.90 | 32.70 |
| 500 | `targetDetail` | 24 | 46.50 | 48.90 | 49.20 | 47.00 | 48.90 | 52.70 |
| 500 | `history` | 12 | 45.40 | 47.50 | 47.50 | 44.00 | 47.30 | 47.30 |

## 复现及回退 · Reproduction and rollback

仓库根目录执行。另选空目录名防止重写既有导出。Windows 运行时为二进制加 `.exe`，在 PowerShell 用 `$env:CATCHCLAW_WORKBENCH_EXPORT='browser-samples'` 单独设置变量。Run at the repository root with Node 24+, Chrome and Go. Use a new portable export name each time.

```sh
CATCHCLAW_WORKBENCH_EXPORT=browser-samples go -C go test -mod=readonly -count=1 -run '^TestWorkbenchScaleExport$' ./internal/enterprise/workbench
go -C go build -mod=readonly -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --scale browser-samples
node --test scripts/workbench-scale.test.mjs
```

`--scale` 只读取上述导出内三个规模的固定文件。演练完成后仅保留 `dist/platform-100/smoke-check/run-*/summary.json`。原始观测文件仅取各轮 `cases.scale` 数据。另用分页功能合入前、已含 [#271](https://github.com/Coff0xc/catchclaw/issues/271) 的二进制运行同一脚本，补 `--scale-full-list` 核对完整旧列表。网页分页不改变持久结构，停止工作台后可切回同一数据版本的旧程序。不要将单机结果当成客户容量承诺。

The script reads only the three fixed sets in that generated directory. It writes a local summary under `dist/platform-100/smoke-check/run-*/`. This archive retains the six `cases.scale` arrays and build metadata. To compare with A, point the same script at the pre-pagination binary with #271 and add `--scale-full-list`. The [archive check](../../scripts/workbench-scale.test.mjs) recomputes every table row. CI checks content, not local latency. To undo the UI change, stop the service and return to the previous compatible build. No workspace migration is involved.
