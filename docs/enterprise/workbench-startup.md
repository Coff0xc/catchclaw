# 工作台首次打开要等多久 · Opening the local workbench

[#275](https://github.com/Coff0xc/catchclaw/issues/275) · [原始观测 / Observations](workbench-startup.json) · [诊断脚本 / Probe](../../scripts/workbench-startup.mjs) · [列表测试 / Case list](workbench-browser-scale.md) · [English](#en) · [数据 / Tables](#data) · [复测 / Reproduce](#run)

## 空白工作台的三种打开方式

| 同一台 Windows 主机 | 自动化导航 P50 | 页面可操作 P50 |
|---|---:|---:|
| 新建独立 Chrome 配置，首次打开 | 2,736.76 ms | 2,115.70 ms |
| 浏览器和工作台服务都保留，再打开 | 103.45 ms | 97.30 ms |
| 保留浏览器，重启工作台服务后再打开 | 170.97 ms | 150.60 ms |

每行来自同一组六个本机空白工作区配置，中英文各三个。上表不含启动服务和 Chrome 的时间。两列起止点不同。前者沿用 #272 的驱动计时，后者从导航开始，等到控件连续两帧可用。两者都保留，避免用已经打开的浏览器估计首次使用体验。

**主要等待在发出文档请求之前。** 18 个直接首访包括空白工作台、受控工作区和只读报告。逐次计算首个文档 `requestStart` 占页面可操作时间的比例，中位数为 94.03%，范围 68.79%–96.29%。请求发出到文档收完的中位时间为 1.40 ms。浏览器接收 34 个脚本和两份样式表，解码后合计 560,678 字节，资源加载窗口中位数为 47.70 ms。

**单独打开样式表也要等待。** 另用六个新配置，先把一份内嵌样式表作为独立文档打开。没有工作台脚本和业务请求，首个文档请求前仍等待 2,437.10 ms（P50）。此时再打开空白工作台，驱动读数降到 263.27 ms。按每个配置相加，两次导航的中位数为 2,854.38 ms，且尚未计入中间切换。这个对照没有显示提前访问能缩短用户的总等待。

**还有个别慢例。** 原始记录的第一组，文档于 1,989.70 ms 收完，首次可操作帧在 2,163.50 ms，第二帧迟至 2,891.10 ms。文档收完后仍花了 901.40 ms。第 16 组的页面可操作时间为 2,501.50 ms，驱动记录为 3,413.38 ms。应保留慢例，也要区分页面进度与等待自动化确认的时间。

**产品决定。** 非受控首页每次读取一次概览。受控首页先检查访问，再在登录后按当前角色重新读取，两次访问的授权条件不同。本次保留原内嵌资产、路径、CSP、禁止缓存策略和访问检查。未添加预热、合并脚本或提前取回受控数据。去掉诊断入口即可回退，无工作区状态迁移。空白服务首次概览读取的中位时间是 63.00 ms，同一服务第二次为 3.80 ms。后续可以单独测量[概览构建](../../go/internal/enterprise/workbench/overview.go)和[内置演练来源初始化](../../go/internal/enterprise/workbench/exercise.go)，当前的浏览器计时不能把差异归因于其中某个函数。

<a id="en"></a>

## First use and returning visits

Opening a blank local workspace took **2,736.76 ms** at the median in a fresh browser profile. With that browser still running, it took **103.45 ms** for the same service and **170.97 ms** for a new service. These driver timings preserve the #272 definition and exclude service and browser launches. The corresponding page timings through two consecutive usable frames were 2,115.70, 97.30 and 150.60 ms. The two clocks use different boundaries.

For 18 direct first visits, the median share of page time before the browser's first document request was **94.03%**. Individual shares ranged from 68.79% to 96.29%. Median document transfer took 1.40 ms. The overlapping window for 34 scripts and two stylesheets took 47.70 ms, with 560,678 decoded bytes in total.

Six other profiles opened an embedded stylesheet directly, with no application script or API request. Median time to the first document request was still 2,437.10 ms. The subsequent home navigation took 263.27 ms in the driver. The two driver times within each profile added up to a median of 2,854.38 ms, excluding the transition between documents. This control gives no evidence of a net saving from opening another page first.

The long tail matters. Run 1 received the document at 1,989.70 ms. The first usable frame occurred at 2,163.50 ms and the second at 2,891.10 ms, leaving 901.40 ms after transfer. In run 16, the page clock recorded 2,501.50 ms and the driver recorded 3,413.38 ms. Both observations remain in the archive.

There was one initial overview request per unprotected visit. Protected visits rechecked the authorized view after login. The production assets, routes, embedding, CSP, no-store headers and access rules are unchanged. Removing the diagnostic mode requires no workspace migration. The first overview request for a blank service took 63.00 ms at the median versus 3.80 ms on a second visit to that service. A separate server study could distinguish overview assembly from initialization of the bundled exercises. Browser measurements alone cannot assign that difference to a particular function.

<a id="data"></a>

## 测量边界 · Measurement boundaries

Windows amd64 · Go 1.27.5 · Node 24.19.0 · Chrome 159.0.8154.113 headless · 1440 × 960 · 24 个隔离配置 / isolated profiles · 48 个工作台服务进程 / services · 72 次工作台访问 / app visits · 6 个独立样式文档 / style controls.

单位为毫秒，比例行除外。分位数取排序后第 `ceil(n × p)` 个值。各阶段可能重叠，不能将中位数相加。除启动和对照项以外，第一表针对 18 个直接首访。英文和中文的空白工作台各三次，不能按此判断语言性能差异。

Values are in milliseconds except for the percentage row. Quantiles use nearest rank. Stages can overlap, so do not add their medians. The first table covers 18 direct first visits except for launches, controls and the language rows. Three blank visits per language are too few to infer a language effect.

| 阶段 / Stage | n | Min | P50 | Max |
|---|---:|---:|---:|---:|
| profile | 24 | 383.63 | 512.40 | 824.84 |
| service | 48 | 68.47 | 77.59 | 282.12 |
| pause | 18 | 1732.24 | 2395.98 | 3189.77 |
| request | 18 | 1757.10 | 2576.70 | 3406.10 |
| request / action (%) | 18 | 68.79 | 94.03 | 96.29 |
| document transfer | 18 | 0.80 | 1.40 | 3.70 |
| assets | 18 | 37.00 | 47.70 | 75.50 |
| script | 18 | 7.60 | 8.78 | 15.22 |
| compile | 18 | 0.47 | 0.65 | 1.24 |
| document to action | 18 | 85.40 | 165.30 | 901.40 |
| first document · style | 6 | 1961.20 | 2437.10 | 3185.20 |
| style then home | 6 | 2715.77 | 2854.38 | 3485.55 |
| home · en | 3 | 2603.29 | 2736.76 | 2901.02 |
| home · zh | 3 | 2243.56 | 2775.58 | 3151.35 |

- `profile` 从准备临时配置到启用浏览器调试与请求拦截。`service` 从启动服务等到驱动发现就绪输出，含 65 ms 间隔的轮询。策略与角色令牌预先生成，不计入服务时间。`pause` 是驱动开始导航至收到首个文档的拦截通知。 / The profile clock includes the disposable profile and debugging setup. The service clock includes polling the ready banner every 65 ms and excludes synthetic policy creation. Pause runs from the driver navigation start to its first document interception event.
- `request` 是相对导航起点的 `requestStart`。`document transfer` 计至 `responseEnd`。`assets` 是首个样式或脚本开始至最后一个收到的窗口。`script` 和 `compile` 是 CDP Performance 计数器前后差值，含测量开销，不能当成单独的处理器占用。 / Request is relative to the page navigation start. Transfer ends at the document response end. Assets span first resource start to last resource completion. Script and compilation use CDP Performance counter deltas over the instrumented interval. They do not isolate processor use.
- `style then home` 逐配置相加两次驱动导航时间。`home · en` 和 `home · zh` 只取直接访问的空白工作台。 / Style then home sums the two driver observations within a control profile. Language rows use only direct blank workspace visits.

### 使用方式与权限 · By visit and role

`first` 是本配置第一次打开工作台。`sameService` 在空白页过渡后重开同一服务，`newService` 复用浏览器并启动新服务。`control` 的首次工作台访问发生在样式文档之后。该组后两次也留在原始数据中，未混入直接访问的分母。每组中英文数量相同。各行样本数至多六个，P95 等于最大值。

First is the first app visit, sameService revisits the same service after a blank page, and newService keeps the browser but starts a fresh service. Control opens the stylesheet before the first app visit. Later control visits remain in the archive and are excluded from the direct visits. Every group balances English and Chinese. With at most six samples per row, P95 equals the maximum.

| 模式 / Mode | Visit | n | Driver min | Driver P50 | Driver P95 | Request P50 | API P50 | Action P50 | Login P50 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| local | first | 6 | 2243.56 | 2736.76 | 3151.35 | 1865.40 | 63.00 | 2115.70 | — |
| local | sameService | 6 | 99.04 | 103.45 | 110.34 | 4.30 | 3.80 | 97.30 | — |
| local | newService | 6 | 169.83 | 170.97 | 203.84 | 3.50 | 63.00 | 150.60 | — |
| operator | first | 4 | 2678.90 | 2877.56 | 3390.78 | 2711.60 | 3.50 | 2859.60 | 99.20 |
| operator | sameService | 4 | 94.16 | 96.30 | 105.47 | 2.90 | 9.20 | 89.70 | 33.00 |
| operator | newService | 4 | 94.72 | 99.96 | 112.10 | 3.30 | 6.40 | 93.70 | 87.00 |
| viewer | first | 4 | 2754.33 | 2754.61 | 3412.95 | 2553.10 | 2.80 | 2700.20 | 29.00 |
| viewer | sameService | 4 | 86.55 | 92.06 | 102.01 | 2.50 | 3.10 | 88.00 | 28.10 |
| viewer | newService | 4 | 92.65 | 95.68 | 108.73 | 2.50 | 4.30 | 93.00 | 24.00 |
| manifest | first | 4 | 2834.83 | 3284.55 | 3550.45 | 2699.90 | 4.60 | 2824.60 | — |
| manifest | sameService | 4 | 93.63 | 96.67 | 107.19 | 2.60 | 3.10 | 97.00 | — |
| manifest | newService | 4 | 92.47 | 95.49 | 107.46 | 2.80 | 5.60 | 93.70 | — |
| control | first | 6 | 194.60 | 263.27 | 304.54 | 4.00 | 62.00 | 251.40 | — |

`API` 取首次概览读取的开始到完成。`Action` 从文档导航开始，受控工作区计到可登录，其他模式计到可用的工作台控件。`Login` 另从提交本机凭据计到角色对应的页面连续两帧可操作。`viewer` 无导入按钮，`manifest` 只读且没有入口检查。`operator` 和 `local` 可导入。登录和业务读取分开计时。

API measures the first overview fetch. Action starts at document navigation and ends at the usable login form or workspace control. Login measures the separate interval from local submission to two usable frames for that role. Viewers cannot import, and read-only manifests have neither import nor Checks. Local operators and authorized operators can import.

<a id="run"></a>

## 复测 · Reproduce

从仓库根目录运行。使用已安装的 Node 24、Go 与 Chrome 或 Chromium。Windows 为输出和 `--bin` 同时添加 `.exe`。 / Run from the repository root with Node 24, Go and Chrome or Chromium. On Windows add `.exe` to both the output and `--bin` paths.

```sh
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --startup en-local
node scripts/workbench-smoke.mjs --bin ./workbench-local --startup zh-control
node --test scripts/workbench-startup.test.mjs scripts/workbench-scale.test.mjs
go -C go test -count=3 -shuffle=on -run '^(TestHandlerServesReportsOnlyToItsLocalOrigin|TestModuleRegistryMatchesShellAndHelp|TestManifestCheckKeepsOriginalSampleBytes|TestScopedLocalAccess|TestAccessFailsClosedOnAmbiguity|TestInteractiveSessionMatchesManifest|TestLocalActionsRequireOriginAndInteractiveSession)$' ./internal/enterprise/workbench
```

本机复测通过五项 Node 静态测试，另有七项工作台 Go 测试乱序运行三轮通过。覆盖旧资源路径、内嵌模块、只读清单字节、访问策略、同源检查和 CSP。只使用合成材料。

Five offline Node tests passed. Seven Go workbench tests passed in three shuffled runs, covering the legacy asset route, embedded modules, read-only manifest bytes, local access, origin checks and CSP with synthetic material.

完整复测逐个运行以下模式，再逆序运行一遍，最后追加 `zh-local zh-control en-control en-local`。每次只运行一个进程组，使用全新临时浏览器配置。每份 `summary.json` 取 `cases.startup` 字段，将 `milliseconds.browserLaunch.samples[0]` 作为 `launch`。静态测试核对顺序、固定字段、时间关系和两张表，不设耗时门槛。

For the full study, run the following modes individually, then in reverse order, then append `zh-local zh-control en-control en-local`. Use one process group at a time. Each invocation creates a fresh profile. Each archived row uses `cases.startup` from its `summary.json` plus `milliseconds.browserLaunch.samples[0]` as `launch`. The offline test checks the order, field allowlist, clock ordering and both tables without speed thresholds.

```text
en-local en-control zh-operator en-viewer zh-manifest
zh-control zh-local en-manifest zh-viewer en-operator
```

本次只使用合成工作台、内置只读报告和短期本机凭据。所有访问保持调试通道拦截、仅本机回环，未读取个人浏览器配置，未接入客户系统或外部身份服务。原始数据不含请求地址、文件路径、凭据、页面内容和绝对时间。无法据此区分浏览器内部调度、宿主环境与拦截开销，也不能外推到生产现场。

All visits used synthetic workspaces, bundled read-only reports or temporary local credentials. Request interception and loopback isolation stayed enabled. No personal browser profile, customer service or external issuer was involved. The archive excludes request addresses, file paths, credentials, page contents and absolute times. This study cannot separate browser scheduling from host effects or interception overhead and cannot predict customer performance.
