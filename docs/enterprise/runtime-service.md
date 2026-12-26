# 实时证据与执行前核对 · Runtime service plan

[中文路线](README.md) · [Issue #28](https://github.com/Coff0xc/catchclaw/issues/28)

## 分阶段交付

| 工作项 | 本阶段契约 | 后续验收 |
| --- | --- | --- |
| [#306 实时接入](https://github.com/Coff0xc/catchclaw/issues/306) | [实时接收器](live-feed.md) | 受权来源、独立接收时钟、原生导出、事务收据、逐源序号、缺口、重投与恢复 |
| [#307 执行前核对](https://github.com/Coff0xc/catchclaw/issues/307) | 由可信接收快照复算拟执行动作 | 有效权限、授权版本、撤权、额度和独立账本 |
| [#308 跨平台关联](https://github.com/Coff0xc/catchclaw/issues/308) | 经登记的跨平台任务和业务映射 | 双时点、原生 ID 碰撞、缺证及独立结果 |
| [#309 服务集成](https://github.com/Coff0xc/catchclaw/issues/309) | 联接以上三个契约 | 作用域消费者、状态与复核收据、实际合成 HTTP 全链路、恢复和操作手册 |

运行时接收器与既有合成退款库、离线工作台分别管理。真实现场接入需要 #28 的书面授权及独立来源材料。执行前判定只提供当前证据核对，客户业务系统保留实际执行点、原子额度预留、幂等和人工接管。

## Delivery stages

The [live receiver](live-feed.md) introduces explicitly registered runtime source exports, durable receipts, source sequences and a bounded read view. The pre-execution and cross-platform packages independently consume that view. The integration work tracked in [#309](https://github.com/Coff0xc/catchclaw/issues/309) adds the actual service and operator instructions, with separate producer and consumer authority.

Existing offline and synthetic paths retain their original data-class restrictions. Production onboarding requires authorized tenant-specific sources, independent evidence and service acceptance. The decision endpoint provides an evidence review before a customer action; the customer's business system owns execution and atomic reservation.
