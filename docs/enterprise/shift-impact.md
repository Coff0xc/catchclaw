# 从值班交接核对两案的业务结果 · Check business outcomes at handoff

[中文](#zh) · [English](#en) · [复测 / Reproduce](#replay) · [#261](https://github.com/Coff0xc/catchclaw/issues/261)

<a id="zh"></a>

## 同一个工作区，七步完成后再核对

在工作台选择「值班演练 → 开始演练」，完成[七步演练](guided-shift.md#zh)。在「准备交接」下选择 **核对业务结果**。页面用当前工作区里的原始报告在本机复算。无需更换工作区或载入独立的 MCP 演练。查看「交接摘要」后仍可回来核对。按原案分派、接手、确认收件或改派后，回到「值班演练」重新打开业务核对。旧链接会失效，九份原报告和已核对的业务结果保留。

1. 查看两张原案。入口 `support-mcp` 的生效修订是 `gateway-v3`。公告涉及的 `mcp-live` 已回退到 `runtime-rollback / 1.3.0`。点击案件名可以查看原证，浏览器后退会重新检查当前资格。
2. 对照「仅配置可达」与「去重调用」。`case-analyst` 获准使用此部署，当前证据里没有它的调用。两次实际调用都属于 `case-publisher`，委托链为 `operator-21 → workflow-planner → publisher-session-42`，授权为 `root-301 → worker-301`。
3. 在每次调用下选择 **展开逐项证据**。分别核对网关路由、运行组件、原始授权、转委托、工具调用、业务账本和独立交付。表中同时给出发生与获知时间。选择 **返回交接** 回到原来的七步结果。

| 调用 | 业务账本 | 独立交付 |
| --- | --- | --- |
| `call-0` · `case.publish` | `receipt-0` 已完成 | `delivery-0` 确认送达 `inbox-eu` |
| `call-1` · `case.update` | `receipt-1` 已完成 | 仅本地更新，未请求传输 |

**两案合计有 1 个仅配置可达的 Agent，2 次调用，2 笔业务完成和 1 次确认送达。** 每笔操作都需要两份独立的案件见证，按部署键、主体键、任务、操作、调用和委托发现项去重。业务传输回执不代表值班交接已被签收。共同使用部署不能证明事故原因、数据泄露或实际损失。任务 `T-17`、同名主体和其他部署不计入本次核对。

### 何时无法核对

- 只有本机默认会话或受保护工作区中的操作员、管理员可主动复算。查看者和复核者保持原先的只读权限。只读报告模式 `--reports` 不注册此接口。
- 仅接受固定合成范围 `example-enterprise / eu-demo / prod-sim` 的四次检查发布和三次公告发布，合计九份原始报告。打开原件和交接摘要留下的审计记录会保留。上传相同文件、载入完整样例、已有其他分析或改变发布顺序均无法获取本项批准。
- 启用定时派发、撤销来源授权、换账号或失效链接会阻止旧页面复算。续授权不会复活旧批准。缺映射、撤回、错时点、缺见证或任何一项来源改变时，不能把结果显示为零次调用或零损失。原件、七步进度和原有工作区分析保持原样。
- 这里核对的是预制合成证据。批准和见证由独立夹具限定。本机不会从请求、案件或导入内容签发批准，不调用工具，不连接企业系统。复算结果只供当前查阅，重新进入时再次检查，不做后台实时推送。使用原 `--state` 目录和访问策略重启后可重新核对。

<a id="en"></a>

## Review both cases in the same workspace

Choose **Guided shift → Start exercise** and finish the [seven steps](guided-shift.md#en). Under **Prepare the handoff**, select **Check business outcomes**. The workbench uses the original reports in this workspace. After assigning, accepting, acknowledging a receipt or changing the assignee, return to Guided shift to open a fresh comparison. The old link expires. All nine original reports remain available and the business evidence is unchanged.

1. Open either original case. The gateway revision on `support-mcp` is `gateway-v3`. The service on `mcp-live` has rolled back to `runtime-rollback / 1.3.0`. Browser Back rechecks eligibility.
2. Compare configured access with observed use. The evidence contains no call by `case-analyst`. Both calls came from `case-publisher` through `operator-21 → workflow-planner → publisher-session-42`, with grants `root-301 → worker-301`.
3. Select **Inspect source evidence** under each call. Check the two case witnesses, original grant, delegation, tool record, independent business ledger and any delivery receipt. Compare event time with the time each record became known. Select **Back to handoff** to resume the completed shift.

| Call | Business ledger | Independent delivery |
| --- | --- | --- |
| `call-0` · `case.publish` | `receipt-0` completed | `delivery-0` confirms delivery to `inbox-eu` |
| `call-1` · `case.update` | `receipt-1` completed | Local update with no transfer requested |

**The two cases share one configured-only agent, two distinct calls, two business completions and one confirmed delivery.** Each operation requires a separate gateway and runtime witness. The rollup counts each deployment, agent, task, operation, call and delegation finding combination once. Task `T-17`, other deployments and similar names do not qualify. A delivery receipt does not prove that the on-call owner accepted a handoff. Shared use does not establish causation, a data breach or financial loss.

### When the comparison is unavailable

- The default local session, an operator or an administrator can request a comparison. Viewers and reviewers retain their usual read access. A server started with `--reports` has no guided comparison endpoint.
- Only the fixed synthetic scope `example-enterprise / eu-demo / prod-sim` qualifies. The service verifies four check publications and three advisory publications spanning nine original reports. Reads of originals and handoff summaries remain in the audit trail. Uploading identical files, loading the full sample, adding another analysis or changing publication order cannot supply this approval.
- Scheduling, source withdrawal, role changes and stale links prevent use of the earlier view. Renewal cannot restore the original approval. Missing mappings, withdrawals, changed sources or cutoffs and missing witnesses leave outcomes unverified. The comparison does not update the workspace, close cases or overwrite existing analyses.
- All material is synthetic. No request, case or upload can create an approval. The workbench runs no external tool and connects to no enterprise service. Results exist only for the current view. Reopening checks eligibility again. There is no live push. A saved shift can be reconstructed with the same `--state` directory and access policy.

<a id="replay"></a>

## 复算依据与验证 · Evidence and reproduction

固定时间为 2026-12-20 UTC。两案在 12:30 有独立观测，12:31 生成案件记录，专属批准于 12:31:30 获知。两次调用发生在 12:32 和 12:34。事件截止 12:42，映射于 12:47 获知，知悉截止 12:55。浏览器时钟只影响显示。

The synthetic clock is 2026-12-20 UTC. Both observations are at 12:30, the case reports at 12:31 and the approvals known at 12:31:30. Calls occurred at 12:32 and 12:34. The effective cutoff is 12:42. Both mappings became known at 12:47, before the knowledge cutoff of 12:55. Browser time settings affect display only.

[预制映射和见证 / Frozen comparison](../../go/internal/enterprise/workbench/material/shift_impact.json) · [范围与摘要 / Source pins](../../go/internal/enterprise/workbench/shift_impact.go) · [跨案去重 / Rollup](../../go/internal/enterprise/workbench/linked_cases.go) · [独立四报告演练 / Separate four-report exercise](case-impact.md)

`GET /api/shift` 仅在符合条件时给出 `impact_revision`。演练页以当前来源授权和该修订请求 `POST /api/shift/impact/review`。接口不接受案件选择、映射或批准文件。响应中的 `report` 是现有 Go 内核输出的 `catchclaw.case-impact/v1`，其余字段是跨案去重结果、仅配置可达的主体和逐笔证据。

An eligible `GET /api/shift` includes `impact_revision`. The page submits only that revision with the current grant to `POST /api/shift/impact/review`. It accepts no case selector, mapping or approval file. The response contains the native `catchclaw.case-impact/v1` in `report`, plus `distinct`, `configured_only` and `calls`. The ordinary CLI template remains the separate four-report exercise. Neither history can borrow approvals from the other.

从仓库根目录运行。命令行对照用例在临时目录组装九份原件，调用原有 `--analyze case-impact --input` 路径，逐字节比较逐案报告。浏览器用例使用独立临时配置。Run from the repository root with a local Go toolchain, Node 24+ and Chrome or Chromium. The CLI test builds a temporary nine-report bundle, runs the existing command path and compares the case report byte for byte. The browser uses a temporary profile.

```sh
go -C go test -count=3 -shuffle=on -run '^Test(Shift|CaseImpact|CaseCoverage|CaseExercise)' ./internal/enterprise/workbench
go -C go test ./internal/enterprise/caseimpact ./internal/enterprise/impact ./internal/enterprise/delegation
go -C go build -trimpath -buildvcs=false -o ../workbench-local ./cmd/catchclaw-workbench
node scripts/workbench-smoke.mjs --bin ./workbench-local --shift-only --screenshots
```

[浏览器验证 / Browser assertions](../../scripts/workbench-shift.mjs) · [报告对照 / Report comparison](../../go/internal/enterprise/workbench/shift_impact_test.go) · [交接与重启 / Handoff and restart](../../go/internal/enterprise/workbench/shift_impact_handoff_test.go) · [反例 / Negative checks](../../go/internal/enterprise/workbench/shift_impact_boundary_test.go)
