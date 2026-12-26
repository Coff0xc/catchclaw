# 工作台模块与页面查找 · Workbench module guide

[工作台入门](../../examples/enterprise/workbench/README.zh-Hans.md) · [English quick start](../../examples/enterprise/workbench/README.md) · [#159](https://github.com/Coff0xc/catchclaw/issues/159)

## 按要处理的事项找页面

| 想解决的问题 | 从哪里开始 | Where to look |
|---|---|---|
| 有什么急需处理，谁负责，哪些证据过期 | 处置工作区里的概览、待办、检查任务和案件 | Open **Workspace** for the inbox, risk list, checks and follow-up. |
| 看完交接摘要后如何继续 | 关闭[摘要](shift-brief.md)后复核当前步骤，七步结束时[核对业务结果](shift-impact.md)。 | [Continue a guided shift](shift-brief.md#en), then [verify business evidence](shift-impact.md#en). |
| 哪个团队处理超额付款 | [联合巡检](combined-checks.md#zh)的退款账本记录两笔独立入账。[待办](inspection-triage.md)保留对应团队。 | Follow [two ledger entries](combined-checks.md#en) to the payments team. |
| 网页没有收到导入结果 | 从风险列表[只读核对原批次](import-receipts.md#zh)，再决定是否重试。 | [Compare selected files](import-receipts.md#en) before retrying. |
| 哪些 AI 服务、模型和依赖在范围内 | 资产与来源中的资产、控制、关联及清单与追踪 | Use **Assets & sources** to check coverage, evidence and inventory. |
| 撤权后还有谁能接触知识，是否送到了备用模型 | 数据访问中的外部共享、知识库与记忆 | Use **Data access** for sharing, retrieval, memory and delivery. |
| 哪个 Agent 代表谁行动，下游有无实际写入或费用 | Agent 业务行为中的委托、部署影响、工具执行约束、权限复核和用量 | Use **Agent actions** to follow permissions, tool calls, outcomes and metering. |
| 如何核对新版本、构建来源和回归 | 验证与治理中的模型来源、回归、责任人复核和恢复演练 | Use **Testing & governance** to verify a proposed change and its evidence. |
| 如何导出脱敏日志并继续上次交付 | 有权限的管理员可进入操作日志 | An authorized administrator can resume [audit export](audit-export.md) in a protected persistent workspace. |

在页面正文按 `/` 定位搜索框，或在手机上打开导航。试试 `MCP`、`RAG`、`撤权`、`invoice` 或 `refund`。输入多个词可缩小范围。回车打开第一项，下箭头移到第一项，Esc 清空条件，再按可退出搜索。输入框内的快捷键不会被接管。查找只在当前可见的页面名称、分组和提示词中进行。查某条业务记录请用待办或案件内搜索。

Press `/` outside an editable field or open **Menu** on your phone. Type one or more terms, press Enter to open the first match or use the down arrow to focus it. Escape clears the filter and exits search when already empty. Page search uses only the links available to this user. Search case or task contents from the risk list or work queue instead.

内存工作区关闭即清空。启用 `--state` 后，标有“临时”的分析仍需在重启后重新提供材料。演练对照不会替换当前结果。只读报告视图保留原始案件和复核入口。默认内存工作区仅供本机合成演示，多角色请使用[范围策略](local-workspace.md)。

An in-memory workspace resets at exit. With `--state`, results marked **Temp** still need fresh inputs after restart. Scenario comparisons leave published results unchanged. A read-only report opens only the case and review lists. Use a [scoped access policy](local-workspace.md) for different roles.

## 按证据复核 · Review the evidence

- [多跳路径与授权矩阵](access-review.md)可从资产详情与权限修复页进入。The offline **access-review** command can replay the original catalog at earlier cutoffs and compare approval contexts without changing a published workspace.
- [交接对照](handoff.md)按每一轮的预期对象核对误归、返工、等待和工时。The **Handoff** exercise uses two separate operator groups and retains setup cost.
- 使用 `--analyze MODULE` 获取内置输入。添加 `--scenario NAME` 选择该模块提供的对照输入。将文件另存为 UTF-8 后用 `--analyze MODULE --input FILE` 执行复算。The scenario option prints native synthetic input. It cannot be combined with a file or a server session. A registered offline command has no generic HTTP import endpoint.

## 从案件回放 · Replay a case

在空白工作区选择**加载合成样例**，打开 **T-17 → 退款证据复算 → 核对退款轨迹**。页面只对匹配的原案提供这个入口。[八个时点](refund-timeline.md#zh)展示超额和迟到撤权各自发生的时间。演练使用两个仅含合成事件的临时库。没有对应的租户范围或复核权限时不会显示入口。

Select **Load sample** on a fresh workspace and open **T-17 → Recalculate refund evidence → Compare refund timelines**. Only the matching original, within an authorized reviewer's scope, offers the [eight-window replay](refund-timeline.md#en). It creates two private temporary stores for synthetic events and removes them before returning.

## Contributor checks

The [registration list](../../go/internal/enterprise/workbench/registry.go) is the allowlist for the CLI, generic interactive analysis and embedded module scripts. It contains built-in components only. An input file cannot register a handler, add executable code or grant a permission.

1. Implement a bounded evaluator and synthetic template with an explicit scope and effective and known times. Declare dependencies and whether the original input may be retained. Prioritize rejecting ambiguous input and preserving the current result after a failed import.
2. Add a registration and a view in the matching section. Add localized navigation hints, an icon, triage logic and evidence labels. Route any case-specific action through its own permission check. A CLI-only evaluator has no generic HTTP upload or sample route.
3. Test the CLI, independent evaluation, authorized browser and API, conflicting revisions, cross-scope denial, replay, restart and a negative example. Cover both languages and a narrow viewport. Ensure original material remains restricted. Check the activity export allowlist for any new journal action.
4. In `go/`, run `go test -count=1 ./internal/enterprise/workbench` and `go run ./cmd/catchclaw-workbench --help`. Use the [compatibility review](capabilities.md) before making a coverage claim.
