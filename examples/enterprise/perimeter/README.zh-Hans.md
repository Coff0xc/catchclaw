# 发现公网 Agent API 和 MCP 入口风险

[English](README.md) · [路线 #28](https://github.com/Coff0xc/catchclaw/issues/28)

本样例用 `risk import` 导入三份本地合成数据。资产清单记录入口的预期可见范围、部署和责任人。网关提供有效配置版本、可见范围和鉴权要求。独立外部来源报告从外部观察到的可见范围与鉴权结果。三路来源的归属由操作方在策略中声明。参照 [运行命令](README.md) 可复现以下结果。

| 入口 | 预期结果 |
|---|---|
| `agent-admin` | 私有 Agent API 意外公开，结论为 `confirmed_risk` |
| `support-mcp` | 公网 MCP 入口鉴权变弱，结论为 `confirmed_risk` |
| `approved-api`、`private-mcp` | 观测符合登记预期，结论为 `expected` |
| `unobserved-mcp` | 缺少独立外部观测，结论为 `needs_evidence` |

入口 ID、绑定 ID 和不含凭据的路由引用必须在同一租户、地区和连接器下完全匹配。路由复用时生成新绑定 ID。首版要求所有入口鉴权，支持明确采集窗口的单页完整快照。`--at` 指定业务时点，`--known-at` 指定来源可用时点，`--max-age` 指定快照最长有效年龄，默认 24 小时。来源缺失、较新快照不完整、绑定存在歧义时保留待核结果。

命令读取本地合成数据包。真实接入需要单独授权、确认来源独立性及采集范围。报告保留可复算的来源批次与观测引用。

## 修复复核与复发

继续导入 `gateway-repaired.json`、`external-repaired.json` 和 `business-repaired.json`，分别作为网关、独立外部观测、独立业务验证的修复后快照。使用 `risk perimeter-verify` 指定入口、基线时点、回读时点和本地变更记录。[完整命令](README.md#verify-a-repair-and-watch-for-recurrence)

只有基线风险已证实、同一入口仍匹配原绑定与登记用途、回读版本与变更目标一致、独立外部观测符合预期，且获准请求成功及未获准请求被拒后才建议关单。回读和业务结果均须晚于变更生效时点。缺证保留待核，明确的控制或业务回归报告失败。

合成样例同时复核 Agent API 和 MCP 修复。用 `--follow-at` 复核稍后采集的同一绑定，MCP 鉴权再次变弱时返回 `reopened`，同时保留原案件 ID、基线和修复后证据。两个独立 CI 运行器会断网重算并逐字节比较四份报告。
