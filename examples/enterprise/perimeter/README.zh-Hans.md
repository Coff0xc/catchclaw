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
