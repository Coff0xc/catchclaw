# 值班演练 · Guided shift

[中文](#zh) · [English](#en) · [工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [源码](../../go/internal/enterprise/workbench/shift.go) · [浏览器用例](../../scripts/workbench-shift.mjs)

<a id="zh"></a>

## 从一条网关变更走到交接

完整解压适用平台的 ZIP，运行包中的 `Start-CatchClaw` 启动器，保持终端打开。浏览器没有打开时，访问终端打印的本机地址和端口。也可在仓库 `go` 目录运行 `go run ./cmd/catchclaw-workbench --open`。首次选择 **值班演练 → 开始演练**。打开页面只显示预览，点击「发起检查」才执行第一步。所有来源都是内置合成材料，无需连接企业系统。

| 操作 | 核对结果 | 下一步 |
|---|---|---|
| 1. 发起检查 | 五个登记入口中四个可判断。两个确认风险、两个符合预期、一个缺外部观测。另有一条待认领线索 | 查看 `support-mcp` 的鉴权变化、`agent-admin` 的可见性与 `unobserved-mcp` 的取证人 |
| 2. 复核修复 | `support-mcp` 生效修订、独立回读和正反业务结果支持建议关单 | 打开复核历史，对照原案。建议关单仍需独立处置 |
| 3. 执行随访 | `support-mcp` 原案重开一次，保留上次复核。此刻 3/5 可判断 | `agent-admin` 的旧修订测试不能证明新修订。另一个入口仍缺独立观测 |
| 4. 确认归属 | `candidate-mcp` 获准登记后，应查从五个变为六个，待认领降至零。此路径为 3/6 | 认领保留网关缺证。若要单独复核第六项，请用[另一条时序](claimed-gateway.md)从首轮直接认领 |
| 5. 载入公告 | `DEMO-MCP-01` 三个部署中，两个受影响，一个待补证 | 逐个看运行版本、观测时间和责任人 |
| 6. 复核升级 | 仅 `mcp-live` 的 1.3.1 通过，建议关单。仍有一项受影响、一项缺证 | `mcp-secondary` 仍是旧时点的 1.3.0。`mcp-unknown` 仍缺运行版本 |
| 7. 载入回退 | `mcp-live` 回到 1.3.0，原案重开一次。两项受影响已包含本次重开，缺证的一项仍在分母内 | 打开每个部署的交接摘要和原案。核对接收人、复核依据和补证事项 |

**回到现场。** 从「值班演练」重新进入，系统用当前派发记录和已提交的报告重建进度。刷新、换语言和查看原案均不会执行下一步。手动走相同的检查和公告步骤也可继续。其他顺序、额外材料或启用定时派发时，保留当前结果并引导回到原页面。页面展示的本机执行时刻与合成来源时点分开。

**换一条演练路径。** 「加载样例」直接展示 14 个原案及最终结果，受保护工作区只载入范围内的报告。已载入完整历史时，原件和复核记录仍可查看。若要逐步演练，请另启一个不指定 `--state` 的进程，打开新终端给出的地址。无清空按钮。默认会话保存在内存中，关闭网页不会停止服务，终端按 Ctrl+C 才会停止并清空临时会话。需要跨重启恢复时，用 `--state <目录>` 打开同一工作区，保留原访问策略。受保护工作区需要操作员或管理员提交步骤，其他角色只读。固定 `--reports` 模式不注册演练接口。

**一致性。** 每步检查授权代次、当前角色与账号、原始报告摘要、任务轮次和下一动作。写入时再次核对工作区修订，沿用检查与公告的提交事务。旧页面、重复点击、越步或中途撤权不能推进流程。完整合成样例和逐步演练是两条独立入口。完成七步不表示无人协助试用通过、真实客户授权、风险全部消除或通知已送达。

<a id="en"></a>

## Start from the first alert

Extract the whole ZIP. Open the platform's `Start-CatchClaw` launcher and keep the terminal open. If a browser does not open, use the local address and port in the terminal. From a source checkout, run `go run ./cmd/catchclaw-workbench --open` in `go`. Choose **Guided shift → Start exercise**. The preview does no work until you select **Run check**. All evidence comes from local synthetic materials.

| Action | What to verify |
|---|---|
| Run check | Four of five entries have enough evidence. Two confirmed risks, two expected and one pending. The separate candidate awaits ownership. Inspect the actual assignee on each request. |
| Verify repair | Compare the effective revision, independent readback and both business tests for `support-mcp`. Its case recommends closure. |
| Run follow-up | The same case reopens once with its earlier review intact. Three of five can be assessed. `agent-admin` needs a business check for the new revision. `unobserved-mcp` lacks an observation. |
| Confirm ownership | `candidate-mcp` joins the denominator with a gateway gap. This path reaches 3/6. To compare a readback immediately after the first check, use the separate [claimed gateway walkthrough](claimed-gateway.md). |
| Load advisory | `DEMO-MCP-01` has two affected deployments and one missing version. Check the three owners. |
| Verify upgrade | Only `mcp-live` at 1.3.1 qualifies for a closure recommendation. `mcp-secondary` still has an older observation. `mcp-unknown` still needs its running version. |
| Load rollback | `mcp-live` returns to 1.3.0 and its original case reopens once. Two affected include that recurrence. One still needs evidence. Review each handoff summary independently. |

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

The regression checks each committed prefix across restarts, 12 competing submissions with one winner, mixed material, withdrawal, role changes, an unchanged read-only manifest and 47 browser layouts including both languages at 320 and 1440 pixels. A guided ZIP and a historical ZIP each require the exact guide corresponding to their embedded assets. The [offline upgrade checks](offline-upgrade.md) still require the original authorized archive, members and executable. These tests do not measure unassisted customer completion, elapsed staff effort or production notification delivery.
