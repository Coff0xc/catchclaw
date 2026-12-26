# 本机执行前准入 / Local pre-execution admission

[#28](https://github.com/Coff0xc/catchclaw/issues/28) · [#317](https://github.com/Coff0xc/catchclaw/issues/317) · [实时服务](runtime-service.md)

客户业务控制点可通过 `POST /v1/runtime/admit` 提交与 `/v1/runtime/authorize` 相同的拟执行请求。接收者必须同时具有该范围的 `preflight` 和 `admission` 能力。服务重新计算当前证据，发布前再次核对来源序号、缺口、授权代次与配置。独立原始回执保持不变。`admit` 只表示本机控制边界已经对该请求占用整项业务授权，响应有效期至多五秒。业务系统负责实际执行、当前身份及幂等检查。

为保守处理调用成功与独立业务结果之间的时间差，一项业务授权仅有一次本机准入。占用与审计回执在同一个事务提交，跨消费者并发也只能产生一次 `admit`。重复请求或使用同一授权的新请求得到 `hold`。改变已绑定请求内容返回 409。过期、响应丢失和进程重启均保留占用。审计提交失败会回退整个事务。后续执行需新的独立业务授权。已有占用的独立结果核销、跨主机一致性、实际客户执行点联调与容灾另行验收。

## 合成演练 / Synthetic exercise

按[运行手册](runtime-service.md)使用新的合成目录启动服务，并先推送十个来源。生成的 `control-demo` 消费者只对 CRM 范围具有准入能力。以下操作仅用于该本机合成实例。

```powershell
$dir = './runtime-demo'
$demo = Get-Content -Raw -LiteralPath "$dir/demo-credentials.json" | ConvertFrom-Json
$headers = @{
    'Authorization' = 'Bearer ' + $demo.consumers.'control-demo'
    'X-CatchClaw-Consumer' = 'control-demo'
    'X-CatchClaw-Consumer-Generation' = '1'
}
try {
    1..2 | ForEach-Object {
        Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8080/v1/runtime/admit' `
            -Headers $headers -ContentType 'application/json' -InFile "$dir/proposal.json" `
            -NoProxy -MaximumRedirection 0 | Select-Object -ExpandProperty result
    }
} finally {
    Remove-Variable demo,headers -ErrorAction SilentlyContinue
}
```

独立账本已入账 4,000 分，在完整证据下首次申请剩余 6,000 分得到 `admit`，再次得到 `hold` 和 `authorization_reserved`。缺证、撤权及超额请求均沿用领域判定。验证接口和准入接口使用不同能力。不要向实际业务服务发送演练请求。已占用的合成实例不可重复完成首次准入，可用另一个新目录独立演练。

## English

The local `/v1/runtime/admit` endpoint takes the exact preflight proposal. Its consumer needs both `preflight` and `admission` in the proposal scope. The service evaluates current receiver evidence and rechecks configuration, authorized source heads, and expiry before publication. An `admit` decision has a validity bound of at most five seconds. A customer-controlled application remains responsible for the actual action, current identity and idempotency.

The initial conservative mode reserves an entire business authorization once, even for concurrent consumers. The reservation and audit receipt commit together. Retries and new proposals under the same authorization hold. Conflicting request identity returns 409. An expired or lost response and service restart preserve the reservation. Audit capacity failure rolls back the reservation. A subsequent action requires a new independent business authorization. Independent reconciliation and release of outstanding reservations, multi-host coordination, and field enforcement remain separate acceptance work.

The example above uses a fresh local synthetic instance and a separate `control-demo` consumer. Import the ten demo exports first. The first valid request can return `admit`, a repeat returns `hold`, and an over-budget or revoked request follows the preflight verdict. A regular reviewer lacks the admission capability. No application action occurs in this exercise.
