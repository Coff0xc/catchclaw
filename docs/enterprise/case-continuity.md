# 重启后继续核对 MCP 案件 · Resume an MCP investigation

[#229](https://github.com/Coff0xc/catchclaw/issues/229) · [工作台 / Workbench](local-workspace.md) · [原案与调用 / Case links](case-impact.md) · [引导演练 / Guided exercises](guided-exercise.md)

## 首页中的几个分母

**完整工作区**加载多个彼此独立的合成样例。资产清单有 21 项，19 项有覆盖证据。14 个原案中有 13 个入口与供应链案件可以尝试定位资产，其中 6 个在目录的两个截止时间内有唯一匹配。单列的 1 个 Agent 行为案件是退款。此时原案与业务调用的关联未知。独立样例中的两次调用不能算到这些案件上。

**MCP 原案**演练只加载两个案件。两者均能定位资产和调用。因两个原案指向相同的调用关系，合计为 2 次独立调用、2 项业务操作完成、1 项确认送达。不能把这组数字翻倍，也不能用调用次数推断实际损失。

## 操作

1. 按[本机工作区](local-workspace.md)说明启用单独的 `--state` 目录。只使用合成材料。在空会话选择 **MCP 原案** 演练，查看案件关联与部署影响。关闭本地服务，再用原目录及原访问策略启动。
2. 之前的案件与持久来源仍保留。临时映射过期，重启不会自动复活。操作者可在概览顶部选择 **重新核对 MCP 关联**。工作台使用程序内置的材料重新计算，在本次会话显示调用依据。没有新报告、业务动作或关单。
3. 新增报告、更新资产清单或委托记录、主动替换映射、撤回映射许可后不再提供这一入口。普通部署影响样例不能恢复原案。需要核实自有合成材料时，按[原案映射流程](case-impact.md)显式重新提交。无权操作时请由当前范围的操作者处理。

## Understanding the counts

The full workspace loads independent examples. Its catalog covers 19 of 21 registrations. Six of 13 ingress and supply cases have an unambiguous current asset link. One refund case is counted separately. A missing case-to-call mapping means the outcome is unknown. An independent sample showing two calls does not establish activity for those cases.

For **MCP cases**, start with an empty retained workspace. Both original cases refer to the same two distinct calls, two completed operations and one delivery. Restart the service with the same state directory and access policy. The temporary link is gone. Choose **Recheck MCP links** on the overview to run the shipped mapping again for this session. Refresh stale pages before retrying. Changed evidence, a manually replaced mapping or a withdrawn grant retires the shortcut. Follow the [explicit input procedure](case-impact.md) for separate synthetic materials.

## Evidence and rollback · 验收与回退

- `GET /api/home` exposes `overview.case_coverage` when cases exist. `assets` is absent without a current catalog, `business` is absent without current case links. The original `GET /api/cases` and read-only CLI contract stay unchanged. The panel shows totals only.
- `POST /api/exercises/mcp-recheck` accepts only the operator's current `revision` from the `recheck` field. The service checks scope, four original reports in publication order, two dependency inputs, the bundled mapping and live authorization. It checks the revision again at publication. The journal retains the public exercise fingerprint. It never stores transient approvals, witness bodies or user-supplied mapping text. Older guided sessions have no explicit fingerprint. They require matching exercise history and all original inputs before offering the current bundled mapping.
- 复测覆盖 260 条审计事件后两次重启、6 路并发仅提交一次、读者不可操作、发布前撤权、跨范围、旧修订、换件和显式撤回。停用时不要点击复核，重启后临时映射清空。回退到旧程序时保留原状态副本，原案与持久来源按旧路径读取，不再有概览复核按钮。
- The browser exercise checks two service restarts and verifies the original case list before and after recomputation. The initial advisory and source-navigation checks in the same command run in separate workspaces.

```sh
go -C go test -mod=readonly -count=1 -run '^Test(CaseExercise|CaseCoverage)' ./internal/enterprise/workbench
go -C go build -trimpath -o ../catchclaw-workbench ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./catchclaw-workbench --continuity-only
```

Use an unused binary path and the appropriate executable suffix on Windows. [Browser requirements](browser-acceptance.md) apply.
