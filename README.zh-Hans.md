# CatchClaw

**帮企业发现 AI Agent 的风险，查清影响了谁，并在修复后确认业务还能正常跑。**

平台团队能查到哪些部署需要处理，安全团队能看到结论依据，业务团队能核实真实结果和修复后的影响。每条结论都能追到原始记录。证据不够时先挂起，风险再次出现时重开原案件。

[English](README.md) · [产品路线](https://github.com/Coff0xc/catchclaw/issues/28) · [企业技术计划](docs/enterprise/README.md)

## 先看一个具体问题

同一个 MCP 服务有两个部署，厂商公告指出当前版本受影响。其中一个部署升级后，实际运行版本和业务验证都通过了。另一个还在用旧版本，风险仍然存在。后来已升级的部署回退，CatchClaw 重新打开原案件，保留第一次发现和修复时的证据。

把[浏览器案例演示](examples/enterprise/workbench/demo.html)保存为 HTML 文件后双击打开。在 GitHub 文件页可以选择 **Download raw file**。演示包含供应链、公网入口和退款三个案例，可以直接查看结论、证据和复核结果。

在仓库根目录进入 `go`，运行 `go run . risk workbench`，打开打印的本地网址。点击 **加载合成样例**，再打开 **support-mcp**，看看一次修复为什么没能持续生效。也可以[直接导入 Go 报告](examples/enterprise/workbench/README.zh-Hans.md)，网页会自动更新案件。

| 你要回答的问题 | 可复跑样例 |
|---|---|
| Agent 真的按批准范围执行了吗？ | 一次获批 100 元的退款，两次各退 60 元。关联审批、调用与实际到账，定位超额的交易。[退款](examples/enterprise/behavior/README.md) |
| 哪个 Agent API 或 MCP 入口意外公开了？ | 对比资产登记、网关配置和独立的外部观测，找到受影响的入口及责任人。[公网入口](examples/enterprise/perimeter/README.zh-Hans.md) |
| 厂商公告影响了哪些模型、MCP 服务或插件？ | 核对实际部署版本，区分受影响、待核和已验证修复。[供应链](examples/enterprise/supply/README.zh-Hans.md) |

在 **support-mcp** 案件页先点 **复算修复结果**，再点 **复算并纳入随访**。Go 内核会分别核对修复时和回退后的证据。复算记录可随时回看，案件标题始终显示最新状态。当前使用本机合成数据，真实企业试点需要授权和各来源的实际导出。[发布安全验收](examples/acceptance/README.md)也可用独立证据复算。
