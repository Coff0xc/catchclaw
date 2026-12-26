# 工具调用前的授权核对 · Preflight review

[#307](https://github.com/Coff0xc/catchclaw/issues/307) · [本机接入与跨来源演练 · Local service exercise](runtime-service.md) · [判定函数 · Evaluator](../../go/internal/enterprise/preflight/preflight.go) · [接收快照 · Receiver snapshot](../../go/internal/enterprise/runtimeview/types.go) · [执行后退款复核 · After execution](refund-review.md)

## 先核对一笔退款

审批允许同一任务累计退款 100 元、最多两笔。独立账本已有一笔 40 元的到账。当前申请退 60 元，恰好满足两条约束。改为 60.01 元将超限。如果只看见工具返回成功却没有独立交易回执，就不能推断已有消费为零。

在仓库根目录运行以下命令。测试使用固定时钟，把合成原始导出交给 `ingest.Policy.AuthorizeRuntime` 与 `ingest.NormalizeRuntime`，再从接收快照核对每个提议。只需本地 Go 工具链和项目依赖。

```sh
go -C go test -count=1 -v -run '^Test(AmountAndTransactionLimits|LateRevocation|RequestApproval|ExactLargeAmountBinding)$' ./internal/enterprise/preflight
go -C go test -shuffle=on -count=3 -cover ./internal/enterprise/preflight
go -C go vet ./internal/enterprise/preflight
```

| 证据或申请有何变化 | 判断 | 应用应做什么 |
|---|---|---|
| 已有 4,000 分到账，申请 6,000 分 | `allow / authorization_verified` | 业务系统还须核验当前授权与幂等键，在同一事务内核对并预留额度 |
| 改为 6,001 分 | `deny / amount_limit_exceeded` | 拒绝本次申请 |
| 笔数上限改为 1 | `deny / transaction_limit_exceeded` | 即使有剩余额度也拒绝 |
| 工具成功但无账本回执，或后续完整账本漏掉原交易 | `hold / spending_unconfirmed` | 等待对账，不能释放额度 |
| 登记源中断或已过查询方规定的新鲜期 | `hold / source_gap` 或 `source_stale` | 重新取得覆盖完整的材料 |
| 晚到的批次表明授权已撤回 | `deny / authorization_revoked` | 停止使用先前的通过结果，重新核对授权 |

### 接入前必须分清的事实

1. `preflight.Evaluate(snapshot, policy, request, now, maxSourceAge)` 是无副作用的 Go 核对函数。接收方负责提供已登记策略、完整有界快照、可信当前时间和允许的来源年龄。提议中不接受自报时钟、授权证据或结论。调用方须按可信身份校验请求主体和范围，授权复核不代替身份认证。
2. 每个租户、区域、环境和连接器必须能找出一份明确登记的目录、任务权限、有效权限、任务实例、业务授权、尝试记录和独立交易账本。登记 `approval_event` 来源后，还需要关联本次 `request_id` 的独立审批。调用者不能批准自己。未明确绑定的跨任务委托保持待核。
3. `ReceivedAt` 记录接收方何时知情，`EndedAt` 是来源完成收集的时间。当前有效的部署、授权和两份权限快照都要匹配。任务权限和有效权限的来源修订分别与 `policy_revision`、`permission_revision` 对齐。完整提取仍需逐源检查活动性、覆盖、采样和独立性。
4. 调用和账本的完整窗口要覆盖授权起点。账本结束时间不能早于调用记录的结束时间。只凭相关号、同金额或显示名无法核销。按操作、尝试和独立交易编号核对，确认已入账的唯一交易只累计一次。冲正、待定交易、无法归属的事实或溢出均挂起。金额使用最小货币单位的十进制整数。
5. 只有 `usage_known=true` 时才能把 `transactions` 解释为已核实的累计笔数。金额类批准还须读取 `used_minor`。缺证、审批先被拒绝或未进入额度核对时，默认数量 0 不能证明没有发生过交易。
6. 每份 `evidence` 仅提供本范围来源 ID、运行引用、接收序号、两个时点和输入摘要。请求摘要对字段名排序后按 Go 的 `json.Marshal(Request)` 序列化，再调用 `evidence.HashBytes`。身份、版本、币种、金额或请求号的变化会改变摘要。判断 ID 还绑定证据、来源登记、代数、时效和判断。时效内的同一快照重试不因当前时钟推进而换号。

### 验收边界

这是一次针对单个预期业务结果的核对。函数不会生成调用事实，不会执行退款、锁定额度或把判断写回案件。只有 `allow` 带排他截止时间 `valid_until`，它取部署失效、授权到期、逐请求审批到期及各来源新鲜期的最早时点。来源、身份或授权一旦变化要立即复核。两次并发核对可同时看到同一可用额度，实际执行点必须在提交时重新检查并原子地完成幂等与预留。本机演练中的另一个连接器有独立业务记录，不纳入这笔授权的额度。接收方声明的权威身份仍需在真实部署中独立验证。

## English operator notes

Run the three commands above from the repository root. The [request and permission tests](../../go/internal/enterprise/preflight/preflight_test.go) and [ledger tests](../../go/internal/enterprise/preflight/ledger_test.go) normalize local synthetic exports against a fixed clock. With a ¥100 grant, two permitted transactions and one confirmed ¥40 payment, ¥60 fits. ¥60.01 exceeds the limit. A missing settlement keeps the proposal on hold. The large-integer test distinguishes 9,007,199,254,740,992 and 9,007,199,254,740,993 minor units against identical evidence.

Pass a receiver-owned `runtimeview.Snapshot`, the registered runtime policy, one proposed `Request`, trusted current time and maximum source age to `preflight.Evaluate`. Bind the caller to the requested actor and scope before evaluation. A proposal cannot supply its own clock or evidence. Require a current directory, approved task permissions, effective permissions, a task instance, a business grant, unsampled operation and attempt records, and an independent ledger. An additional registered approval feed requires a decision for the same request ID.

The collection end controls freshness. The receiver timestamp determines when evidence became available. Late revocation blocks the next check. A gap, missing receipt, pending effect or conflicting history puts the proposal on hold. Historical spend cannot disappear when a later export omits an earlier settlement. Repeated independent transaction IDs count once only when their facts agree. Only fully bound task instances are eligible. Delegated tasks require further verification.

Read `transactions` as a confirmed count only when `usage_known` is true. Monetary grants also report `used_minor`. Zero in a skipped check cannot establish zero usage.

Both `deny` and `hold` stop the proposed action. An `allow` expires at the earliest applicable deadline or sooner if evidence changes. The stable decision ID is a review reference. The function never issues a tool call, writes a settlement, reserves funds or marks a case resolved. The actual business application must atomically enforce the current authorization, idempotency key, transaction count and balance at commit. Tests make no claim about live integrations or the real independence of an issuer.
