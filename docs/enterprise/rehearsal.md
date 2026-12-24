# CRM 变更交接与单项能力暂停演练

[Issue #142](https://github.com/Coff0xc/catchclaw/issues/142) 对应 [K-G23、K-G24](capabilities.md#group-g) 和 [W25 的无客户批准分支](delivery.md#w25)。这项演练回答两个问题。发送者退出后，怎样确认操作是否已经生效？暂停一项获准的更新操作时，哪些读写业务仍符合预期？

**范围只限合成材料。** [演练包](../../go/internal/enterprise/rehearsal/) 在内存中重放一个 CRM 权限变更和一次服务暂停。它没有连接器、命令执行、凭据、网络、系统时钟或持久化接收者。演练结果始终是 `read_only=true`、`close_recommended=false`。原始 CRM 结论和案件状态分别保留在 `crm_decision` 和 `crm_case_state`，`owner_ref` 取自原案件。工作台的检查队列不参与能力暂停。

工作台中打开 **恢复演练** 并加载样例。若同一范围的 **权限修复** 使用完全相符的原始 JSON，两个页面会相互链接。匹配仅忽略字符串外的空白。变更任一来源后，旧链接必须重新核对。可在 **对照场景** 选择发送方重启、补偿前漂移或恢复后业务未提交。对照不会改写已载入结果。

In **Recovery drill**, load the synthetic input. The **Permission review** link appears only for matching source material in the same scope. A change to either input invalidates the prior link. Compare a sender restart, a lost receipt and a partial change. Verify the two approved changes and the six reads across the pause and recovery. All 24 checks use a simulated clock. There is no live execution or case closure.

## 复现一次完整演练

在仓库的 `go` 目录执行。第一步输出合成输入，请选择尚未使用的本地文件名，使用 UTF-8 保存。第二步复算并输出报告。

```sh
go run ./cmd/catchclaw-workbench --analyze rehearsal > rehearsal-sample.json
go run ./cmd/catchclaw-workbench --analyze rehearsal --input rehearsal-sample.json
go test -count=1 -v ./internal/enterprise/rehearsal
```

也可以直接调用 `rehearsal.Sample()` 或 `rehearsal.Scenario("restart")` 获取输入字节，再用 `rehearsal.Evaluate(raw)` 重放。[输入及报告字段](../../go/internal/enterprise/rehearsal/types.go) 使用 `catchclaw.rehearsal-input/v1` 和 `catchclaw.rehearsal/v1`。输入限 1 MiB、8 次投递事件、每组最多 32 个绑定和 64 个检查项。未声明字段、重复键、非合成模式或无法复算的 CRM 材料会返回错误，不输出部分报告。请勿提交真实的客户数据、授权文件、密钥、地址或命令。

### 默认样例

范围为 `demo-eu / eu-demo / prod-sim / crm-shared`，原始案件负责人为 `team:crm-connectors`。日期为 2026-12-20，以下为合成 UTC 时钟。

| 时间 | 验证动作 | 预期结果 |
| --- | --- | --- |
| 10:03:00 | 用 [CRM 导出](../../go/internal/enterprise/crmreview/sample.json) 重算权限、案件和修复预览 | 按任务拆分共享绑定，保留售后所需权限 |
| 10:03:20 至 10:03:30 | 变更委员会审批并提供决定 | 审批在执行前已可见，不能拿事后复核代替 |
| 10:03:55 至 10:03:58 | 发放短时执行许可，独立回读全部三项绑定 | 生效版本 `r17`，部署版本、绑定和目标集合完全匹配 |
| 10:04:00 | 模拟提交一次 | `analytics-01`、`support-01` 从 `crm:shared-update` 调整到 `crm:read-only`，权限版本变为 `r18`，应用版本仍为 `r17` |
| 10:09:00 | 复算已提供的独立 CRM 回读、工具调用、审批和业务结果 | 三项版本回读、4 个正例、8 个反例及原始复核凭据均匹配 |
| 10:09:10 至 10:09:12 | 单独授权暂停 `aftersales-01 / crm:account / update` 并探测 | 有效批准的更新也被拒绝，三个部署都能读取，其他拒绝规则仍有效 |
| 10:10:10 至 10:10:12 | 单独授权恢复并再次探测 | 仅合规售后更新得到 `committed`，独立探测确认时才计算恢复用时 |

默认输出 `decision=passed`、`handoff.state=applied` 和 `drill.state=recovered`。两轮共 24 条探测记录，6 次读取成功，17 次拒绝且无副作用，1 次合规更新成功。恢复用时 `recovery_ms=62000`，由暂停时刻到恢复探测时刻计算。恢复请求本身比探测早 2 秒。该数值不代表生产恢复时间、持续可用性或服务等级。旁路业务的覆盖面限于这三个部署和已枚举的用例。

## 如何判断是否应当停止

[交接逻辑](../../go/internal/enterprise/rehearsal/handoff.go) 通过 `crmreview.Evaluate` 复用原生修复计划、审批与独立复算。审批摘要绑定案件、策略、计划、目标、方向、应用版本、前后权限版本和执行者。发送、补偿、暂停、恢复使用各自的签发者、批准者和执行者。许可必须在前置证据之后签发，操作前可见，有效期最长 120 秒，截止时刻失效。事后才获知的早期撤权也会在重放时阻断。独立观测必须与范围、动作摘要及版本匹配，事前回读和动作后探测分别限制在 30 秒内。

| 场景名 | 判读方法 |
| --- | --- |
| `lost-receipt`、`restart`、`duplicate` | 使用原范围和变更 ID 定位幂等键，另核对原始请求摘要。丢失回执或发送者退出后仅查已留存的接收状态，投递重复时返回同一回执。三种情形均只应用一次 |
| `interrupted`、`unknown`、`conflict` | 中断未查、状态未知或同键不同载荷均停止。没有前次历史的重投只查状态，保持挂起。不得推断未执行，也不自动再次发送 |
| `expired`、`revoked`、`late-approval`、`self-approval`、`drift`、`out-of-scope` | 拒绝过期、撤权、迟到、自批、版本漂移或越界对象，提交次数为零 |
| `partial`、`compensate`、`compensation-drift` | 部分应用后停止。补偿必须单独获批，绑定实际回执并核实当前版本、受影响子集和其余原始绑定。新版本 `r18-partial-compensated` 还需独立回读三个部署。补偿恢复了原有权限风险，仍需重新评估 |
| `missing-evidence`、`recurrence`、`business-regression` | 原始回读缺失、已有后续复发或业务退化均不能开始暂停演练 |
| `paused`、`no-resume`、`self-resume`、`unverified-resume` | 只有暂停证据、缺少恢复授权、自批恢复或缺少恢复探测时均不给出恢复用时 |
| `leak`、`collateral`、`missing-probe`、`no-effect` | 分别验证暂停失效、连带阻断读取、缺少探测以及工具允许但业务未提交。明确失败优先于未覆盖项 |

`handoff.targets` 表示批准的完整变更集合，`applied_targets` 仅列出接收回执确认的子集。`applications` 是模拟器内部应用次数，回执丢失时可能为 1，不能用它证明操作已确认。状态未知转人工核对。只有独立回读检查到全部绑定恢复，才有 `compensation_verified=true`。`drill.isolated` 与 `drill.unaffected` 仅概括暂停阶段，遇到缺证要查看 `reason_code` 和 `probes` 中的 `pending`。各阶段的证据引用和时间保留在 `events` 中。

## 现场仍缺少什么

每次 `Evaluate` 都从空白内存开始，依赖提供的历史重建接收者。演练仅验证同一合同内的重投、补偿与状态查询语义，未证明真实接收系统能跨进程持久去重。审批、执行、观测的身份引用和内容摘要只用于合成材料的一致性核对，无法证明客户身份、凭据有效或来源真正独立。现场仍需客户范围与可逆模板批准、真实身份及撤权验证、接收系统的持久幂等回执和状态查询、受控回退与人工接管、独立业务结果及恢复观测。任何演练结果都不授权现场操作或关单。
