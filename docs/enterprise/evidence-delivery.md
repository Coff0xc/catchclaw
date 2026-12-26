# 谁收到了本轮风险依据 · Evidence handoff

[工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [Browser checks](browser-acceptance.md) · [#214](https://github.com/Coff0xc/catchclaw/issues/214) · [#28](https://github.com/Coff0xc/catchclaw/issues/28)

**值班人员想知道谁能处理、依据有没有更新、接收有没有耽误。** 风险概览会列出本轮已确认或重开的案件、待核案件数、每案交接进度和下一步。个人已读只整理自己的收件箱。接手意味着接受分派。确认收到只针对刚核对的证据。三种操作相互独立，均不会批准变更、执行修复或关单。

The overview tracks a current receipt for each confirmed or reopened case. Personal reading, assignment acceptance, delivery of a particular summary and independent verification remain separate. A receipt is a local account action. It says nothing about a customer's incident response time, work effort or correctness of the underlying determination.

## 两种方式复现 · Try both paths

1. 在仓库根目录运行下列命令。无访问文件时，加载样例，打开 `T-17`，填写交接编号并分派。核对交接摘要后选择「演练确认收到」。概览将其列入演练，指定账号的确认数与时间样本均不增加。
2. 在专用本机测试目录用 `--init-access` 生成临时访问策略。按本地管理约定保管首次输出。示例只适用于默认的合成租户、区域和环境。在策略顶层加入下列 `responsibilities` 字段，保留已有 `schema`、`scope` 和 `users`。将示例起止时刻替换成本次演练的短有效期。运行带 `--access` 的工作台。
3. 用 `local-operator` 加载样例，把 `support-mcp` 分派给 `local-operator`。责任团队应为 `team-support-mcp`。在「交接摘要」里核对证据后选择「确认收到本轮依据」。从概览进入交接进度，检查本机发布、查看与确认时刻。关闭并重新打开同一工作区。再次提交同一确认应保留首次时间。
4. 在摘要打开时移除授权，再尝试确认。工作台会要求重新核对。刷新后旧记录不再计入当前有效回执。此步骤不改变业务报告、复核历史或普通接手记录。

```sh
go -C go run ./cmd/catchclaw-workbench
# Stop the demo. In a shell with mktemp, initialize a fresh private directory.
private=$(mktemp -d)
go -C go run ./cmd/catchclaw-workbench --init-access "$private/access.json"
# Merge the responsibilities below into that file before continuing.
go -C go run ./cmd/catchclaw-workbench --access "$private/access.json" --state "$private/exercise"
```

```json
{
  "responsibilities": [
    {
      "case_id": "8b7e0bc7703175a77891f368ca0b5ac26b396d95c25a3436381c72c4f2c8f1c0",
      "owner": "team-support-mcp",
      "assignee": "local-operator",
      "approval_ref": "review-board-12",
      "not_before": "2026-12-26T05:00:00Z",
      "expires_at": "2026-12-26T06:00:00Z"
    }
  ]
}
```

The first command launches a disposable exercise. Assign `T-17` and choose **Confirm in exercise** in its handoff summary. For a protected rehearsal, initialize a fresh temporary policy, protect the one-time output and merge only the illustrated top-level field. Use a short current validity window. The path arguments to `go -C go` resolve from `go/`. For sensitive local files, use absolute paths in a private directory outside the checkout. Load the sample as `local-operator`. Assign `support-mcp` to that same account, review **Handoff summary**, then choose **Confirm evidence received**. Restart with the same state. Withdraw the mandate while the summary is open and check both the rejected write and the refreshed denominator.

## 授权与重放 · Authority and replay

- 授权由工作台之外的策略维护者提供。租户、区域与环境取自受保护工作区的单一策略。案件键包含来源范围与对象。责任团队、接收账号、批准引用和左闭右开的有效期逐项匹配。一个案件只能配置一项授权，最多 128 个案件。接收账号还需在当前策略或联合目录中拥有操作权限。显示名、文件名、上传的报告和工单状态都不能授予权限。
- `GET /api/cases/{id}/brief` returns a confirmation revision only for an eligible recipient with current evidence. A normal HTTP HEAD request does not mark the summary opened. The workbench sends `POST /api/cases/{id}/receipt` with just `{"revision":"…"}` through the existing same-origin session. A different protected assignee is denied, a superseded summary requires a fresh read, and retries reuse the existing receipt. The local server can prove it generated the requested summary and later recorded an explicit response. It cannot prove a human read or understood every word.
- 绑定当前报告、摘要、案件轮次、实质变化、分派事件、接收账号版本和授权。改派、同轮新依据、撤权、冲突、重开和账号变化均重新核验。策略文件修改时刻属于本地账号版本，常规重写可能要求重新确认。必须信任本机操作系统、目录、策略管理员和时钟。不能从本机文件修改时刻推出企业级防回滚保证。
- The complete local journal retains brief and receipt events. The visible activity list is limited to 256 events. Loading a prior workspace reconstructs publication and assignment times. A legacy entry carries no receipt binding. The optional confirmation metadata does not change original reports or `--reports … --check`. Before downgrading, preserve the current workspace and policy, stop the writer and use a verified earlier snapshot and matching policy. Earlier policy readers can reject unknown fields.

## 时间与分母 · How to read the numbers

| 量 / Measure | 计算规则 / Definition |
|---|---|
| 当前分母 / Eligible | 所有已确认或重开的案件，含未分派、归属不匹配、授权失效、缺少摘要依据和仍待接收。冲突或风险未知项另计。An uncertain observation is never counted as delivered. |
| 当前回执 / Current | 本轮由策略指定的有效账号查看摘要并明确确认。仅接手、个人已读、演练和历史回执全部排除。One current receipt per case. |
| 本机发布 / Publication | 取当前报告入库和本轮结论变化两者的较晚时刻，到有效回执。Start at the later committed publication or material change for this finding. |
| 报告内观测 / Observation | 仅在本轮证据记录可核对观测时刻且时序合理时单列。The earliest observation carried by the current signal can predate the import by days. Missing observations stay unknown. |
| 时间样本 / Duration samples | 只纳入时间顺序有效的指定账号确认。毫秒值按时间差截断，偶数样本中位取中间两数均值。P90 uses the nearest rank, rounded up. Each series has its own sample count. Empty series are omitted. The UI shortens long durations and retains milliseconds in the case. |

未接入真实来源的发生时刻、各阶段排队时延、独立复核人对正确归属的标注和人工工时，均不能由这组回执推算。现场仍须冻结同一批输入，独立标注责任人和部署，纳入错误转派、等待与返工时间。The synthetic sample times are not business performance results. No notifications or tickets are sent.

## 在交接中切换语言 · Switch language inside a handoff

打开交接摘要后，用 **English** 或 **中文** 核对同一份依据。标题、按钮、责任人计时说明、签收结果和失败指引随窗口切换。时间、时区和版本保持原值。关闭后工作台仍用原来的语言。复制只处理当前摘要文本。若提交失败，切换语言或复制都不会重试，也不会清除失败提示。关闭摘要，重新打开并核对最新分派、依据和授权。已有此版本回执时可核对签收时刻和版本，无需再提交。

Choose **中文** or **English** to check the same material in the other language. The heading, buttons, owner timer, confirmation and recovery instructions change together. The timestamp, time zone and revision remain the same. The rest of the workbench keeps its original language. Copying the displayed text or switching language never retries a failed confirmation. Close and reopen the summary to check the assignment, evidence and current authorization. A recorded receipt shows the confirmation time and version without prompting for another confirmation.

## 验收 · Checks

```sh
go -C go test -count=1 -shuffle=on -run '^TestDelivery' ./internal/enterprise/workbench
node scripts/workbench-smoke.mjs --refund-only
node scripts/workbench-smoke.mjs --owner-only
node scripts/workbench-smoke.mjs --handoff-only
```

Windows amd64 · Go 1.27.5 · Node 24 · Chrome 159。合成处理器覆盖并发 12 次只写一条、同一轮新证据、冲突公告、过期与错范围、改派给同一或另一账号、重开、提交前撤权、存储失败和只读入口。事后插入 260 次正常读取再重启，回执从完整记录恢复。在浏览器中，受保护样例有 3 个已确认或重开案件。正确账号确认 1 项，撤权后回到 0 项。另一份退款演练产生 1 份演练回执和 0 份有效计时。The two language paths exercise both the local exercise and the protected workflow, including a policy withdrawal during the dialog and a process restart.
