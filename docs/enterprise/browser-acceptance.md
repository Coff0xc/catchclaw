# Workbench browser acceptance · 工作台浏览器验收

[The smoke test](../../scripts/workbench-smoke.mjs) drives the real Go workbench in an isolated, headless Chrome process. It uses only the Go fixtures under [sample](../../go/internal/enterprise/workbench/sample/) and the embedded synthetic exercises. It needs Node.js 24 or newer and an installed Chrome or Chromium with its normal browser sandbox available. No npm installation or browser download is required.

## Run from the checkout root

Build the standalone workbench if you do not already have it. The Go toolchain and project modules must be available. On Linux or macOS run

```sh
mkdir -p dist/platform-100/smoke-check
(cd go && go build -trimpath -o ../dist/platform-100/smoke-check/catchclaw-workbench ./cmd/catchclaw-workbench)
node scripts/workbench-smoke.mjs --screenshots
```

In Windows PowerShell run

```powershell
New-Item -ItemType Directory -Force -Path dist/platform-100/smoke-check | Out-Null
go -C go build -trimpath -o ../dist/platform-100/smoke-check/catchclaw-workbench.exe ./cmd/catchclaw-workbench
if ($LASTEXITCODE -ne 0) { throw "Build failed" }
node scripts/workbench-smoke.mjs --screenshots
```

- `--bin PATH` or `CATCHCLAW_BIN` selects another trusted local executable. The default is the standalone build above. Use `--full-cli` only if the selected executable takes `risk workbench` before the workbench flags.
- `--chrome PATH` or `CHROME_BIN` selects a browser executable by path. This is useful on CI runners where Chrome is outside the default install directories.
- `--screenshots` saves each viewport as a PNG. The same assertions run without it.
- `--core-only` runs #100–#103 against a build that predates the advisory walkthrough. The default run includes the overview, role changes, investigations and independent evidence flows below.

## What the test proves

The test uses the running Go server, browser navigation, real file inputs and the served JavaScript. It compares visible results with local API projections and fixed expectations. All calculations use synthetic inputs.

| Workflow | Required result |
| --- | --- |
| Overview and personal reading | Each language and screen size starts with a fresh workspace. The empty page exposes a usable sample button. Ten reports produce 14 cases, two pages of seven and three priority items. A viewer marking one of 13 scoped cases as read changes that viewer's count to 12 across restart. Other roles still have 13 unread items. |
| Sessions and delayed delivery | The browser holds a real administrator audit body until a viewer signs in. It also holds a real expired viewer's HTTP 401 until a reviewer signs in. Neither delayed result can replace or clear the current view. An expired idle reviewer's view must return to sign-in on the periodic access check. |
| Read-only manifest | All 14 cases can be read. Import, handoff, verification and exception controls are absent. A direct sample write is rejected. |
| #100 · Case lifecycle | Five API and MCP results arrive through the browser picker. A healthy readback alone leaves the original risk open. The matching independent review supports closure on the same case. |
| #101 · Roles and restart | An operator assigns and acknowledges a case, a reviewer verifies it, a viewer gets HTTP 403 on the audit log and an administrator sees four events. The original case, handoff and audit survive restart. |
| #102 · Inventory | Load 21 assets across 16 kinds, six links to cases, 47 controls, nine sources and 27 relationships. Open the case from the asset view, follow the reverse link and filter to one business effect. |
| #103 · Checks | Start with five registered entries, four verified and one separate lead. Add a missing receipt, transfer the work, verify a repair, observe one recurrence on the same case and claim entry six. |
| #103 · Background and recovery | Set a two-second interval and exit the entire owned browser. Require a later round within ten seconds. Use another clean profile to pause and restart the server. Compare the complete queue after another interval, revoke the synthetic source and renew it with scheduling still paused. |
| #104 · Advisory and handoff | Follow discovery, upgrade and rollback across three deployments. Affected counts move from two to one to two, with one deployment awaiting evidence. Only one case reopens. Inspect both languages of its summary without writing the system clipboard. |
| Delegation and sharing | Trace nine delegated calls including the late revocation and its retained business result. Inspect eight sharing assessments, separating an observed use with unknown delivery from two confirmed transfers. Check the five-source classified transfer. |
| Deployment impact | Compare eleven mappings including missing, late, revoked, conflicting and rebound inputs. Import both matching source files and a separate binding map. Follow both reverse links. Replacing one source revision must remove those links even when the labels stay unchanged. |
| Inventory and traces | The same 14 candidates move from 14 pending to ten mapped and four pending after loading the catalog. Filter five spans to two context-only rows. For default, before-parent, after-parent, cycle and conflict comparisons, assert 3, 1, 0, 2 and 2 gaps. |
| Usage and budgets | Compare nine evidence and policy windows across twelve rules. Check late billing, conflicting receipts, unit mismatch and independently confirmed recovery. A policy-only change preserves the facts digest. The deployment link appears only after loading the matching budget inventory. |
| [Keyboard journey](keyboard-review.md) | Use keyboard input to recover from one failed import, open a case, verify two decisions, review a changed task and return to the current report. Check focused names and roles in Chrome, a 2× visual viewport, monochrome mode and simulated RTL. Screen reader behavior needs human review. |
| [Source windows](ingress-sync.md) | Page completion is separate from endpoint coverage. The browser checks five bound routes, one unclaimed lead, a missing window, expiry, a changed fact at the same cursor, and recovery identical to a complete import. The receiver retains its own cursor. |
| [Change impact](change-impact.md) | Compare 19 changes and fallbacks. Missing an index link loses one critical task before the full pass recovers it. After a grant withdrawal four tasks are still unverifiable even though all eight were visited. |
| [Paired workflows](evaluation-calibration.md) | The same 72 samples in 24 independent families yield six regressions and one recovery. The browser filters these changes and checks six strata and the seven coverage rows. A different scorer, policy or cohort prevents a claim of improvement. A revoked review hides both samples and counts. |
| [Response priorities](impact-priority.md) | The live policy applies to 13 of 14 cases. The priority view explains why a critical deployment needs urgent verification and why an independently confirmed control changes one action's rank. A refund without ledger evidence keeps its violation, with the effect unconfirmed. No comparison adds to the case count. |
| [Asset paths and permission checks](access-review.md) | Follow 20 assets across 22 configured relationships. Inspect three calls, one confirmed transfer and one business effect separately. Check truncation and reverse traversal. Filter the CRM policy table by approval context and checkpoint. Of 18 combinations, one remains unknown. Excess actions move from two to zero and back to one on recurrence. |
| CRM change approval | An earlier input without approval stays pending. Adding matching evidence preserves the native verification. Compare all 13 exercises, including six blocked or missing approval cases. Check three readbacks, four positive and eight negative business probes, plus the separate historic and current versions after recurrence. |
| [CRM repair drafts](repair-drafts.md) | Check the 13 frozen rows in both languages. Dismiss a candidate, restart, compare the history and prefer the original rule. Reproduce with `--draft-only`. Row eligibility never changes the native approval or verification. |
| [Recipient confirmation](evidence-delivery.md) | Distinguish assignment, personal read, opening the evidence, and confirming receipt. Withdraw a role mapping while the summary is open. Verify a fresh protected receipt, then reload after restart and withdrawal. Exclude the unprotected exercise. Use `--refund-only` for this pair of workflows. |
| [Refund handoff](display.md) | Compare task, outcome, deadlines, amounts and timestamps with the native CLI, inbox, case, archived bytes and downloadable handoff. Include a half-hour offset, a repeated hour, a stale link, English fallback and a 320 px RTL layout. |
| Refund replay | Run seven comparisons on one task. Check exact minor units and visible CNY amounts, duplicate delivery, a missing ledger, late withdrawal and a reversal. Restart and compare the full history. The original decision must stay unchanged. |
| Exceptions and incidents | Run eleven dispositions and counterexamples. Import a twelfth record with a short control window. The page must move from active to expired without a click. The independent incident remains open after restart and successful control repair. |

The full run covers 62 named views and 218 layout checks. It includes English and Simplified Chinese mobile (390 × 876) and desktop (1366 or 1440 × 960) screens and narrower 320-pixel mixed-direction stress cases. The language and clock cases have their own matrix.

- Verify fallbacks and keyboard navigation, preserve both repeated clock hours, keep original UTC values and handle invalid options. Pseudo-RTL and expanded labels test layout only.
- Compare 18 paired handoff, 22 knowledge, 17 receiver, 30 recovery, 17 provenance, 20 governance and 15 multilingual regression scenarios with the Go projections. Revoking access must hide prior scores.
- Compare tool-change planning with the historical evidence, including a fourth affected task without full coverage. Follow three ticket bindings and one reopened case. Use the separate paired exercise to verify two calls, two completions and one delivery.
- With a local test issuer, run `CATCHCLAW_IDENTITY_BROWSER=1 go test -count=1 -run '^TestWorkbenchIdentityBrowser$' ./internal/enterprise/workbench` from `go/`. The Go fixture starts the callback test and supplies the browser runner's internal options. Only the synthetic authorization step is simulated in the browser. The exchange uses the local TLS fixture. The test verifies the same-tab proof, restored preferences, sign-in and logout. Each measurement waits for fonts and two animation frames. Both page and body scroll widths must fit the client width. The handoff modal must also stay inside the viewport. The run fails on uncaught JavaScript exceptions, console errors, visible unrendered values such as `[object HTML…]`, `[object Object]`, `NaN` or `undefined`, or exposed temporary credentials.

## Interpretation of timings

`summary.json` stores milliseconds and raw observations in `milliseconds`, with nearest-rank p50, p95, p99 and maximum. Each timing has its own sample count. Small sample maxima can equal all upper percentiles. Treat these results as a local interaction check only. There is one foreground tab, one sequential UI worker and no production workload.

| Metric | Measurement boundary |
| --- | --- |
| `browserLaunch` | 2 | 479.84 | 644.58 | 644.58 |
| `homeNavigationToAction` | 4 | 169.1 | 182.66 | 182.66 |
| `sampleToFirstCase` | 4 | 48.2 | 50.7 | 50.7 |
| `homeFilter` | 20 | 33.1 | 34.1 | 34.4 |
| `homeRefresh` | 12 | 30.2 | 33 | 33 |

The four home runs use fresh local services with en/zh and desktop/mobile in one browser profile. Each performs five filter changes and three refreshes. `workload` records the bounded fixture size. Case events count the displayed history rows. Raw telemetry volume is outside this measurement. Distinct supply deployment counts use the case scope and deployment identifier. Catalog counts come from a separate inventory exercise. The suite does not benchmark concurrent customers, a million events or a production SLA.

## Isolation and evidence

Each run starts loopback services on OS-assigned ports and creates a fresh profile for each browser. The runner reads the DevTools endpoint from that profile. It accepts no existing profile, debugging endpoint, external URL, customer token or report path. Browser page requests are restricted to the active workspace origin and inline resources. Background traffic goes to a rejecting local proxy. Non-loopback DNS resolution is disabled in Chrome.

The test generates temporary local tokens in memory. Only the test policy contains credential digests. Screens and browser storage are checked for disclosure. The delayed-response checks temporarily hold the delivery of one actual response in the isolated test page. They change timing only. They do not invent status codes, simulate a server-side authorization decision or return fabricated records.

The runner prints the path to `dist/platform-100/smoke-check/run-*/summary.json`. Inspect its `status`, `errors`, `layouts`, `cases`, `renderChecks` and `workload` together. An assertion failure exits nonzero. Normal completion and assertion failures remove the run's private `runtime` directory. A hard interruption can leave temporary state behind. Publish only the current run's `summary.json` and optional PNG files. Exclude `runtime` and old runs.

### Extending a scenario table

Use `sampleModule(module, expected)` to load the workspace result, then select each case through `compareScenario(module, scenario, expected)`. The helper waits for the old control to be replaced and checks the new route and result together. Compare the reported counts with the source-derived expectation. Call `checkAnalysis(module, revision)` after the series to ensure previews have not overwritten the published report. For a new screen, `matrix(name, expandedWidths)` verifies both languages and both viewport widths.

### Recorded local run

A local Windows run on 2026-12-26 UTC with Node.js v24.19.0 and Chrome 159.0.8154.113 passed all 218 layouts with screenshots enabled. The runner checked rendered content 1233 times. The periodic check advanced from round 4 to 5 while the browser was closed. A separate `--core-only` run passed its 44 layouts.

| Metric | n | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| `browserLaunch` | 2 | 479.84 | 644.58 | 644.58 |
| `homeNavigationToAction` | 4 | 169.1 | 182.66 | 182.66 |
| `sampleToFirstCase` | 4 | 48.2 | 50.7 | 50.7 |
| `homeFilter` | 20 | 33.1 | 34.1 | 34.4 |
| `homeRefresh` | 12 | 30.2 | 33 | 33 |

The slowest of four home navigations in this run took 182.66 ms. A previous run reached 4.46 seconds. These small samples cannot establish a performance improvement. Use fresh runs on each target platform to assess variability.

## 中文操作说明

从仓库根目录执行上方命令即可。使用已编译的独立工作台时传入 `--bin`，浏览器可用 `CHROME_BIN` 指定。脚本只需要本机 Node.js 24 和 Chrome 或 Chromium。无需 npm 包、已有服务、凭据或客户数据。

默认运行保留原有 52 组布局，并检查纯键盘复核、首页、个人已读、切换用户后的慢响应、会话到期、只读模式、跨 Agent 委托、共享与交付、部署影响、追踪缺证、来源分页与断点续传、资产多跳路径、CRM 授权三态矩阵、业务处置顺序、预算与服务恢复、退款复算与精确金额交接、[指定账号确认与撤权](evidence-delivery.md)、CRM 事前批准与[建议对照](repair-drafts.md)、限时例外和历史事件。还会核对知识权限、工作负载接收、恢复、来源证明、治理、两条流程逐项对比、变更影响全量核对、逐语言回归、工具变更、交接对照和工单处置。共 62 个具名视图、218 组布局，包含 320 像素的混排测试。独立登录演练使用本地模拟身份源。检查定时巡检时会真正退出本轮浏览器。

终端会输出本次 `summary.json` 的路径。`milliseconds` 中保留每项的原始值、样本数和分位数。首页计时覆盖 10 份报告、14 个案件、21 条案件历史和其中 8 个供应链部署。资产目录的 21 个资产属于独立演练。单标签页按顺序操作，无法据此推断企业并发容量或生产服务承诺。

添加 `--screenshots` 可保存每个视图的截图。请只发布本次摘要和 PNG，避免上传进程中断后可能残留的 `runtime` 目录。
