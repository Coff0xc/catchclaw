# 核对同一份历史报告 · Inspect the same historical report

[中文](#zh) · [English](#en) · [复测 / Reproduce](#test) · [值班演练 / Guided shift](guided-shift.md)

<a id="zh"></a>

## 上次复核通过，为什么现在重开了？

在[值班演练](guided-shift.md#zh)的第 3 步查看 `support-mcp`，或在第 7 步查看 `mcp-live`。两案使用本机合成材料，时间为 2026-12-20 UTC。

1. 在**复核历史**选中 12:21 的「建议关单」。核对该次生效版本、业务检查和证据可用时点。页首仍显示「案件已重开」。
2. 选择**案件详情**。核对「已观测事实」中的结论、生效时点和证据可用时点。有原件权限时，可选择**打开 Go 原始报告**。在案件和复核之间切换时，选中的仍是这份 12:21 报告。
3. 选择**查看当前案件**，查看 12:31 的随访。网关已经切到 `gateway-v3`，或组件已经从 1.3.1 回退到 1.3.0。早先通过的复核只覆盖当时的修订。
4. 选择**返回值班演练**，继续下一步或准备交接。查阅原件会记录读取审计，已发布的案件、演练进度和业务结论不变。

**普通案件和只读清单。** 在「风险列表」中选中案件，在「报告历史」里选择 12:21 的报告，再点**查看复核**。也可用下方 `--reports` 命令只读打开完整清单。两条路径都可以使用浏览器前进与后退。原始发现没有对应复核时，页面会说明这一点。如果最新观测尚未独立复核，旧记录可经「查看本案最近一次复核」单独打开。

**范围。** 报告编号仅在同一工作区内有效。带编号的链接会核对案件与报告，复核页还要求该报告包含复核。无效编号、空编号、额外路径或已暂停的演练不能自动跳到另一份报告。另一个工作区可能复用相同编号，请从该工作区的清单重新选择。查看者只能读取获准展示的事实。查阅历史不会授予原件访问、分派或复算权限。

**检查点证据。** 对具有原件访问权限的操作员和复核人，入口和供应链案件的「证据引用」按所选报告展示修复前、修复后回读及后续观察各自的生效和获知时点。每条引用保留原报告中对应的来源、观测及批次标识、修订和实际观测时刻。独立业务检查属于修复后回读检查点，随访时点只展示其对应的观测。案件绑定不匹配的检查点仅保留时间和待核提示，缺失的旧版来源或时间显示未记录。查看者继续使用原有引用视图。`GET /api/cases/{id}` 为有原件访问权限的用户返回按报告标识分组的 `checkpoint_evidence`。重启从已保存原报告重新生成，原件、历史案件结论和 `--check` 输出保持兼容。

<a id="en"></a>

## Why did a case reopen after a successful review?

Inspect `support-mcp` after step 3 or `mcp-live` after step 7 of the [guided shift](guided-shift.md#en). Both use local synthetic records from 20 December 2026 UTC.

1. Open **Review history** and select **Closure recommended** at 12:21. Check the effective version, business checks and evidence cutoff. The heading still shows **Reopened**.
2. Select **Case details**. Compare the decision, effective time and knowledge cutoff under **Observed facts**. If authorized, select **Open original Go report**. Switching between the two views keeps the same 12:21 report selected.
3. Select **View current case** to inspect the 12:31 follow-up. The gateway now runs `gateway-v3`, or the component has rolled back from 1.3.1 to 1.3.0. The earlier checks only covered the revision tested.
4. Select **Back to guided shift** to continue or prepare the handoff. Opening an original records an audit read. The published cases, exercise progress and business outcomes stay unchanged.

**Ordinary cases and read-only manifests.** Open the case in **Risk list**, select the 12:21 entry in **Report history**, then select **Review**. To inspect the complete sample in read-only mode, use the `--reports` command below. Both routes support browser Back and Forward. An initial finding without a paired repair review says so. When the current observation has no review, **Latest available review** opens the last review separately if one exists.

**Scope.** Report numbers are local to a workspace. A numbered link must match a report in that case. A review link additionally requires a review in that report. An unknown or empty number, an extra path segment or a paused exercise cannot silently open a different report. A different workspace can reuse the same number. Select the record again from its own list. Viewers see the permitted facts. Opening history grants no additional access to originals, assignment or recalculation.

**Checkpoint evidence.** In ingress and supply cases, operators and reviewers with original-report access see checkpoint evidence for the selected report. The baseline, effective readback and follow-up each retain their effective and knowledge cutoffs. Citations show the original matching source, observation, run, revision and observation time. Independent business checks belong to the readback, and follow-up evidence describes its own observations. A checkpoint with a mismatched case binding displays its cutoffs and a pending-evidence message. Missing legacy source identities and observation times are marked as unrecorded. Viewers retain the existing citation view. `GET /api/cases/{id}` returns `checkpoint_evidence` grouped by original report only for users with evidence access. Recovery derives it from the stored originals and preserves the original reports, decisions and `--check` contract.

<a id="test"></a>

## 复测 · Reproduce

**2026-12-26 独立走查。** 在隔离副本用工作台可执行文件运行 `--shift-only --screenshots`，整套值班演练通过 89 次布局检查。历史导航的 12 组走查全部通过，覆盖普通案件、只读清单、值班演练中的网关和供应链两案，以及中英文界面。范围限本机合成材料。

**Independent walkthrough on 26 December 2026.** The workbench binary and `--shift-only --screenshots` suite ran in an isolated checkout. All 89 layout checks in the shift suite passed, including successful navigation across all 12 combinations of entry point, case and language. The exercise used local synthetic data only.

**2026-12-28 检查点复测。** 使用 Chrome 159.0.8154.113 和独立构建的工作台运行 `--shift-only`。97 次布局检查通过，12 组历史导航中的检查点时间和证据引用全部匹配。两种只读角色、两次重启及原清单兼容检查通过。合成材料限本机演练。

**Checkpoint regression on 28 December 2026.** The locally built workbench passed `--shift-only` using Chrome 159.0.8154.113. All 97 layout checks and all 12 history journeys matched their checkpoint clocks and evidence references. Both read-only roles, two restarts and the original manifest checks passed using local synthetic material.

在仓库根目录运行。第一条命令可单独打开本机只读清单，按 Ctrl+C 退出。自动化检查使用 Node 24+、Go 和隔离的 Chrome 或 Chromium 配置。Windows 上为生成的可执行文件名加上 `.exe`。

Run from the repository root. The first command opens the read-only sample locally. Press Ctrl+C to stop it. Automated checks use Node 24+, Go and a separate Chrome or Chromium profile. On Windows, append `.exe` to the local binary name.

```sh
go -C go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample
```

```sh
node --test scripts/workbench-history.test.mjs
go -C go test -count=2 -shuffle=on -run '^Test(Shift|ManifestCheck|DiscoveryAndReview|ReviewConsistency|InteractiveSession|CaseCheckpointEvidence)' ./internal/enterprise/workbench
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --shift-only --screenshots
```

[浏览器用例](../../scripts/workbench-history.mjs)在 `cases.historyNavigation` 写入 12 组检查，涵盖两案、三种入口和中英文。验收包括 320 和 1440 像素视口，逐次核对原件链接、原始 UTF-8 内容、两种时间与结论。[演练脚本](../../scripts/workbench-shift.mjs)另验查看者、复核人、返回演练与重启。回退工作台程序前保留工作区备份。此改动沿用原有链接和存储格式，旧界面在切换视图时可能重新选择最新报告。

The [browser checks](../../scripts/workbench-history.mjs) record 12 journeys under `cases.historyNavigation` across two cases, three entry points and two languages. They cover 320 and 1440 pixel viewports, checking the original link, exact UTF-8 contents, both timestamps and decision. The [shift script](../../scripts/workbench-shift.mjs) separately checks viewer and reviewer permissions, returning to the guide and restart. Keep a workspace backup before rolling back the application. The route and storage formats are unchanged. An older UI may select the newest report again when switching views.
