# 值班演练 · Guided shift

[中文](#zh) · [English](#en) · [工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [源码](../../go/internal/enterprise/workbench/shift.go) · [浏览器用例](../../scripts/workbench-shift.mjs)

<a id="zh"></a>

## 从一条网关变更走到交接

完整解压适用平台的 ZIP，运行包中的 `Start-CatchClaw` 启动器，保持终端打开。浏览器没有打开时，访问终端打印的本机地址和端口。也可在仓库 `go` 目录运行 `go run ./cmd/catchclaw-workbench --open`。首次选择 **值班演练 → 开始演练**。「模拟网关变更」下先显示预览，点击「发起检查」才执行第一步。所有来源都是内置合成材料，无需连接企业系统。

| 步骤标题 | 按钮 | 核对结果 | 下一步 |
|---|---|---|---|
| 1. 模拟网关变更 | 发起检查 | 五个登记入口中四个可判断。两个确认风险、两个符合预期、一个缺外部观测。另有一条待认领线索 | 查看 `support-mcp` 的鉴权变化、`agent-admin` 的可见性与 `unobserved-mcp` 的取证人 |
| 2. 复核修复 | 复核修复 | `support-mcp` 生效修订、独立回读和正反业务结果支持建议关单 | 打开复核历史，对照原案。建议关单仍需独立处置 |
| 3. 检查是否复发 | 执行随访 | `support-mcp` 原案重开一次，保留上次复核。此刻 3/5 可判断 | `agent-admin` 的旧修订测试不能证明新修订。另一个入口仍缺独立观测 |
| 4. 核对归属并认领 candidate-mcp | 确认归属 | `candidate-mcp` 获准登记后，应查从五个变为六个，待认领降至零。此路径为 3/6 | 认领保留网关缺证。若要单独复核第六项，请用[另一条时序](claimed-gateway.md)从首轮直接认领 |
| 5. 载入 DEMO-MCP-01 | 载入公告 | `DEMO-MCP-01` 三个部署中，两个受影响，一个待补证 | 逐个看运行版本、观测时间和责任人 |
| 6. 复核 mcp-live 升级 | 复核升级 | 仅 `mcp-live` 的 1.3.1 通过，建议关单。仍有一项受影响、一项缺证 | `mcp-secondary` 仍是旧时点的 1.3.0。`mcp-unknown` 仍缺运行版本 |
| 7. 载入回退记录 | 载入回退 | `mcp-live` 回到 1.3.0，原案重开一次。两项受影响已包含本次重开，缺证的一项仍在分母内 | 打开每个部署的交接摘要和原案。核对接收人、复核依据和补证事项 |

**查看原案，再继续演练。** 首轮点击 `support-mcp` 或「案件详情」，核对原始观测中的鉴权变化和证据引用。选择「返回值班演练」，在演练页点「复核修复」。有复核记录后才会出现「复核历史」。随访或回退后可切换到先前通过的报告，页面顶部仍显示原案当前状态。三个公告部署的证据各自独立。

演练内的案件页只供查阅。查看者能读到展示的事实和复核记录，打开原始 Go 报告仍需原件权限。演练暂停、案件不在本轮范围内或指定历史记录失效时，页面会提示重新选择。自行复算、导入新材料或分派请用普通「风险列表」。新增报告可能改变演练顺序，建议另开工作区做独立试验。

**回到现场。** 从「值班演练」重新进入，系统用当前派发记录和已提交的报告重建进度。刷新、换语言和查看原案均不会执行下一步。手动走相同的检查和公告步骤也可继续。其他顺序、额外材料或启用定时派发时，保留当前结果并引导回到原页面。页面展示的本机执行时刻与合成来源时点分开。

**换一条演练路径。** 「加载合成样例」直接展示 14 个原案及最终结果，受保护工作区只载入范围内的报告。已载入完整历史时，原件和复核记录仍可查看。若要逐步演练，请另启一个不指定 `--state` 的进程，打开新终端给出的地址。无清空按钮。默认会话保存在内存中，关闭网页不会停止服务，终端按 Ctrl+C 才会停止并清空临时会话。需要跨重启恢复时，用 `--state <目录>` 打开同一工作区，保留原访问策略。受保护工作区需要操作员或管理员提交步骤，其他角色只读。固定 `--reports` 模式不注册演练接口。

**一致性。** 每步检查授权代次、当前角色与账号、原始报告摘要、任务轮次和下一动作。写入时再次核对工作区修订，沿用检查与公告的提交事务。旧页面、重复点击、越步或中途撤权不能推进流程。完整合成样例和逐步演练是两条独立入口。完成七步不表示无人协助试用通过、真实客户授权、风险全部消除或通知已送达。

<a id="en"></a>

## Start from the first alert

Extract the whole ZIP. Open the platform's `Start-CatchClaw` launcher and keep the terminal open. If a browser does not open, use the local address and port in the terminal. From a source checkout, run `go run ./cmd/catchclaw-workbench --open` in `go`. Choose **Guided shift → Start exercise**. Under **Simulate gateway change**, inspect the preview and select **Run check** to run the first step. All evidence comes from local synthetic materials.

| Step heading | Button | What to verify |
|---|---|---|
| 1. Simulate gateway change | Run check | Four of five entries have enough evidence. Two confirmed risks, two expected and one pending. The separate candidate awaits ownership. Inspect the actual assignee on each request. |
| 2. Verify the repair | Verify repair | Compare the effective revision, independent readback and both business tests for `support-mcp`. Its case recommends closure. |
| 3. Check for recurrence | Run follow-up | The same case reopens once with its earlier review intact. Three of five can be assessed. `agent-admin` needs a business check for the new revision. `unobserved-mcp` lacks an observation. |
| 4. Verify and claim candidate-mcp | Confirm ownership | `candidate-mcp` joins the denominator with a gateway gap. This path reaches 3/6. To compare a readback immediately after the first check, use the separate [claimed gateway walkthrough](claimed-gateway.md). |
| 5. Load DEMO-MCP-01 | Load advisory | `DEMO-MCP-01` has two affected deployments and one missing version. Check the three owners. |
| 6. Verify the mcp-live upgrade | Verify upgrade | Only `mcp-live` at 1.3.1 qualifies for a closure recommendation. `mcp-secondary` still has an older observation. `mcp-unknown` still needs its running version. |
| 7. Load the rollback | Load rollback | `mcp-live` returns to 1.3.0 and its original case reopens once. Two affected include that recurrence. One still needs evidence. Review each handoff summary independently. |

**Inspect a case and resume.** After the first check, select `support-mcp` or **Case details**. Inspect observed authentication and evidence references. Select **Back to guided shift**, then **Verify repair** on the exercise page. **Review history** appears once a review exists. After follow-up or rollback, select an earlier successful review and compare it with the current status at the top. Each advisory deployment retains its own records.

Guided inspection is read-only. Viewers can read the displayed facts and reviews. The original Go report requires permission to read originals. A paused exercise, an out-of-scope case or an unavailable history link prompts you to choose again. Use the ordinary **Risk list** to assign work, import reports or run an independent calculation. Additional reports can change the sequence. Use a separate workspace for independent experiments.

Return through **Guided shift**. The service derives the next step from committed material. A browser reload, a language change and a case read do not advance it. The service rechecks the role and account, source grant, revision and step under the write lock. A changed selection, schedule, withdrawal or unrelated import can pause the exercise. Use the regular pages to inspect the actual results. Each source time stays separate from local execution time.

**Load sample** opens 14 original cases with the later results already present. An access policy can limit that sample. For a clean run, start another process without `--state` and open its own address. Closing a tab keeps the service running. Ctrl+C ends the default in-memory session. A saved workspace resumes with the same `--state` directory and original access settings. Only operators and administrators may advance steps. Manifest mode (`--reports`) exposes no shift endpoint.

## Reproduce · 复测

Run from the repository root using a local Go toolchain, Node 24+ and Chrome or Chromium. Substitute the extracted executable for the local build to test the ZIP. The browser driver uses a separate temporary profile. Test data stays local.

```sh
go -C go test -count=3 -shuffle=on -run '^TestShift' ./internal/enterprise/workbench
go -C go test -run '^TestOfflineGuideMatchesShippedUI$' ./cmd/package-workbench
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --shift-only --screenshots
```

演练中的 `#shift/case/<id>` 和 `#shift/review/<id>` 只指向本次网关任务或公告部署，历史记录可追加 `/<artifact>`。普通 `#case/<id>` 和 `#review/<id>` 链接继续使用原有流程。浏览器用例核对每次返回前后的步骤、修订与报告清单，覆盖语言切换、浏览器前进与后退、重启、过期链接和不同角色。

The guided case and review links retain the `#shift/` prefix when opening a historical report. Browser checks compare the step, revision and case list before and after inspection. They also exercise independent recalculation through the ordinary case routes. The regression checks each committed prefix across restarts, 12 competing submissions with one winner, mixed material, withdrawal, role changes, an unchanged read-only manifest and 69 browser layouts including both languages at 320 and 1440 pixels. A guided ZIP and a historical ZIP each require the exact guide corresponding to their embedded assets. The [offline upgrade checks](offline-upgrade.md) still require the original authorized archive, members and executable. These tests do not measure unassisted customer completion, elapsed staff effort or production notification delivery.
