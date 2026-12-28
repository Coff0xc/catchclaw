# CatchClaw

**以证据驱动的 AI Agent 安全工作台与持久运行时**

[![CI](https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/Coff0xc/catchclaw/actions/workflows/ci.yml) [![Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml/badge.svg?branch=master)](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml)

CatchClaw 面向企业 AI 基础设施、平台安全和风险运营团队，将资产、AI 入口、供应链、Agent 权限与实际业务行为纳入同一套证据核对流程。从确认风险、分派责任人到复核修复与跟踪复发，每条结论都可以回到相应的已登记来源、时间窗与原始记录。

[English](README.md) · [简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

[快速上手](#快速上手) · [核心能力](#核心能力) · [架构与工作原理](#架构与工作原理) · [实际演练](#实际演练) · [工程验收](#工程验收与产品路线)

![CatchClaw 中文实际浏览器录屏：风险分布筛选、案件速览抽屉、侧栏折叠、主题切换及已读确认](examples/enterprise/workbench/studio-demo-zh.gif)

录屏来自本机实际运行的 CatchClaw，使用 **10 份报告、14 个案件、19 项专项核对**的完整合成工作区。还可以查看[中文静态截图](examples/enterprise/workbench/overview-zh.png)及[单文件案例预览](examples/enterprise/workbench/demo.html)。

<details>
<summary>English recording / 英文操作演示</summary>

![CatchClaw 英文实际浏览器录屏](examples/enterprise/workbench/studio-demo-en.gif)

</details>

## 核心能力

CatchClaw 围绕 AI 安全基础治理、风险处置及实际业务结果验证组织调查路径。以下能力以当前源码、已实现的接入契约和验收范围为准。

| 能力 | 工作台与运行时可核对的内容 | 实际入口 |
| --- | --- | --- |
| AI 资产与归属 | 已授权的 Agent、模型、服务、工具和部署清单。保留来源身份、归属、版本、关系证据、观测时点及未知项。支持已登记的 Kubernetes、Docker、Ollama、VS Code MCP、Copilot MCP 原生目录导出。 | [授权资产中心](docs/enterprise/runtime-assets.md) · [原生目录](docs/enterprise/local-asset-catalogs.md) |
| AI 入口安全姿态 | 用分别获准的资产、网关生效配置和独立外部观测核实 API/MCP 意外暴露、鉴权变化、来源缺证和恢复后复发。 | [入口姿态核对](docs/enterprise/perimeter-posture-review.md) · [检查任务与调度](docs/enterprise/dispatch.md) |
| AI 供应链与补丁 | 逐个部署核对实际版本、适用公告、厂商补丁依据和后续回读，区分受影响、版本未知及已验证修复。 | [供应链公告](docs/enterprise/advisory-operations.md) · [补丁证据](docs/enterprise/supply-patch-review.md) |
| 权限、委托与数据访问 | 核对实际绑定、委托关系、授权变更、知识库与长期记忆访问、转发及接收方回执。支持按范围审阅跨平台任务和 Agent 调用。 | [权限修复](docs/enterprise/access-review.md) · [委托](docs/enterprise/delegation.md) · [知识与传输](docs/enterprise/knowledge.md) |
| 执行前授权核对 | 根据当前授权、有时效的审批、权限、额度和独立记录的既有业务结果，评估拟执行动作。由明确接入的业务控制点使用判定结果。 | [执行前核对](docs/enterprise/preflight.md) · [单次准入契约](docs/enterprise/runtime-admission.md) |
| 案件、待办与修复复核 | 按实际部署或业务对象维护案件身份和历史，分派责任人，核实生效版本、独立回读、正反业务用例、交接签收与回退复发。 | [案件生命周期](docs/enterprise/case-lifecycle.md) · [工单交接](docs/enterprise/ticket-workspace.md) · [证据回执](docs/enterprise/evidence-delivery.md) |
| 行为、质量与变更治理 | 关联任务、委托、工具调用与独立业务结果，追查费用与退款。检查工具变更、模型来源、评测明细、建议草稿和修复差异。 | [跨平台行为](docs/enterprise/cross-platform-behavior.md) · [变更影响](docs/enterprise/change-impact.md) · [检测质量](docs/enterprise/detection-quality.md) |
| 持久运行时与连续接入 | 接收已登记来源的导出，保持持久序列回执、精确重投、增量检查点与重启恢复。按租户、区域、来源和消费者授权提供查阅与后台续算。 | [实时证据服务](docs/enterprise/runtime-service.md) · [持续接入](docs/enterprise/runtime-spool.md) · [运行状态](docs/enterprise/runtime-operations.md) |

### 从风险发现到独立复核

一个 MCP 服务涉及三个实际部署。一个团队完成升级，第二个部署最近一次观测仍受影响，第三个部署缺少有效版本证据。CatchClaw 为各部署保留独立案件及证据时点，分别组织升级复核、责任分派与补证。某个部署随后回退时，重开相应案件并保留此前的复核历史。

同样的闭环适用于 Agent 的业务行为。以退款为例，获批额度、调用请求、独立入账记录与撤权时点分别保存，才能核实实际重复退款或仍待确认的影响。接收方是否确认收到最新依据也作为独立记录核对。相关入口见[MCP 调用与业务影响](docs/enterprise/case-impact.md)、[退款复核](docs/enterprise/refund-review.md)和[处置要求变化](docs/enterprise/advisory-delivery.md)。

这些流程共享证据判定契约，让调查人员可以说明发现从何而来、应由哪个团队处理以及修复是否获得足够依据。

## 快速上手

### 从源码启动本机工作台

使用 [go.mod 中声明的 Go 版本或更高版本](go/go.mod)。在仓库根目录执行以下命令，浏览器会打开本机 CatchClaw。

~~~sh
go -C go run ./cmd/catchclaw-workbench --open
~~~

默认使用内存中的合成会话，仅监听本机回环地址。如果浏览器没有自动打开，请使用终端显示的地址。保持终端运行，按 Ctrl+C 结束。需要跨重启继续工作时，按[受控本地工作区](docs/enterprise/local-workspace.md)配置状态目录和访问策略。

### 选择适合的安装方式

| 安装方式 | 适用场景 | 下载与使用 |
| --- | --- | --- |
| 独立工作台 ZIP | 在 Windows、macOS 或 Linux 直接尝试案件界面和合成演练，无需安装 Go。 | 从可信提交的 [Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) 成功运行下载目标平台 ZIP 与同批外部 SHA-256 清单。[安装与校验](docs/enterprise/workbench-packages.md) |
| 发行防御套件 | 工作台、持久运行时、接入连接器、检测质量评估、供应链补丁核对和入口姿态核对。当前源码支持 Windows、macOS、Linux 的 x64/ARM64 共六个目标。 | [发布与源码构建](docs/enterprise/suite-release.md) · [GitHub Releases](https://github.com/Coff0xc/catchclaw/releases) |
| Linux 容器 | 在受控 Linux 主机运行相同防御套件，包含非特权运行、持久状态和就绪探针的部署说明。 | [Docker 构建与部署](deploy/README.md) |
| 静态文件 | 先查看已有案例，无需启动工作台。 | 下载并打开[单文件案例演示](examples/enterprise/workbench/demo.html)。互动导入、派发与复算须启动 Go 工作台。 |

CI 独立工作台制品未作项目发行签名，保留 **7 天**。下载同一轮构建的校验清单，核对完整 ZIP 与包内文件，完整解压并运行对应的 `Start-CatchClaw.cmd`、`Start-CatchClaw.command` 或 `Start-CatchClaw.sh`。历史公开套件候选 `suite-v7.4.0-rc.1` 含三项程序，当前源码构建含六项程序，新的六程序候选尚未公开正式签发。各发行标签以自身的制品清单、证明和验收记录为准。[候选记录与校验流程](docs/enterprise/suite-release.md)

### 启动持久运行时

本机运行时支持独立来源登记和有范围的消费者核对。使用包含 `--serve-demo` 的当前源码，在仓库根目录为合成演练选择新的私有目录。

~~~sh
go -C go run ./cmd/catchclaw-runtime --serve-demo ../runtime-desk-demo
~~~

命令初始化十路合成来源并启动本机服务，输出实时工作台地址和私有凭据文件位置。按照[实时工作台教程](docs/enterprise/runtime-workbench.md)核对执行前判定、跨平台关联、来源状态及当前账号回执。已有的 `--exercise-demo` 入口可复验十来源合成回路及重启恢复。[运行时服务](docs/enterprise/runtime-service.md)

接入明确授权的实际环境前，按[现场工作区](docs/enterprise/field-workspace.md)完成来源与消费者独立登记。可配置持续 OTLP 及[资产目录导出](docs/enterprise/runtime-asset-spool.md)、[增量执行前核对](docs/enterprise/preflight-incremental.md)和[持久跨平台关联](docs/enterprise/runtime-correlation-index.md)。

## 架构与工作原理

浏览器连接本机 Go 服务，领域包负责判定、复算和案件投影。持续接入与执行前判定由独立运行时服务处理。离线复核程序使用接收方获准的材料和策略，可独立检查关键结论。

~~~mermaid
flowchart TB
    A["获准资产清单 · 来源导出 · 合成报告"] --> B["来源身份、授权范围、证据时间窗"]
    B --> C["Go 领域判定与复算"]
    C --> D["案件工作台：风险、责任人、交接、修复复核"]
    B --> E["持久运行时：回执、索引、增量检查点"]
    E --> F["实时工作台：资产、执行前核对、跨平台关联"]
    G["受控原件、披露材料与接收方策略"] --> H["独立离线复核"]
~~~

- **案件工作台**将报告和处置记录与具体对象关联。配置本机状态目录后可保留原件及历史，临时核对在重启后按当前材料重新加载。
- **持久运行时**通过已登记的来源与消费者保存回执、推进检查点及处理来源撤权。持久状态支持当前已验证的恢复契约。
- **独立复核与受限披露**允许对获准材料进行发布前检查和独立重算，保留证据支持程度及控制结果两个判定维度。

完整的领域包、状态格式、接口边界和恢复模型见[架构说明](docs/enterprise/architecture.md)及[Go 入口与依赖](go/README.md)。受控材料的独立验证见[发布验收演练](examples/acceptance/README.md)、[独立复核](docs/enterprise/profile-review.md)及[受限披露副本](docs/enterprise/review-copy.md)。

## 实际演练

### 完整合成工作区

在空白工作台中，以操作者或本机管理员身份选择 **完整工作区 → 开始演练**。当前版本载入 **10 份报告、14 个案件、19 项专项核对**，每项核对保留各自的范围和证据时点。范围受限的工作区按当前授权载入合格材料。

- 在工作概览查看实际案件工作量与风险环图，点击分布条或风险指标按优先级筛选案件，再打开 **速览** 抽屉检查获准记录。
- 打开 `support-mcp`，比较修复前后的回读和后来复发。也可以使用 **全部待办与观察项** 追踪责任人、缺证和专项发现。
- 使用 `Ctrl/⌘ + K` 在获准页面中查找功能，按需折叠桌面侧边栏或切换浅色与暗色模式。界面动效依据实际操作、证据数量和状态变化，并支持系统的减少动态效果偏好。

**加载合成样例** 是仅导入案件报告的快捷入口，适合直接查看已记录的 14 个案件。**导入 Go 报告** 支持本机合成报告。另有 MCP 案件、共享服务和模型费用专项演练，可用新的空白工作区分别打开。[合成工作区教程](docs/enterprise/guided-exercise.md) · [样例与报告格式](examples/enterprise/workbench/README.zh-Hans.md)

### 七步值班演练

在空白工作台选择 **值班演练 → 开始演练**。按真实的合成演练进度依次完成以下操作。

1. **发起检查**，核对已登记入口的证据与缺证。打开 `support-mcp` 查看原案。
2. **复核修复**，查看生效配置、独立回读和业务用例。
3. **执行随访**，在合成网关回退后观察原案重开。
4. **确认归属**，核实独立观测中的候选资产对应记录。
5. **载入公告**，核对同一合成公告涉及的三个部署与团队。
6. **复核升级**，检查运行版本及实际有效的修复证据。
7. **载入回退**，观察 `mcp-live` 重开，并核实仍受影响、未知版本及各自的交接要求。

每一步都可以打开相关案件、查看证据、返回演练继续。原有复核记录保持可追踪。[七步手册](docs/enterprise/guided-shift.md#zh) · [值班演练截图](examples/enterprise/workbench/shift-zh.png)

## 文档与集成

| 关注领域 | 阅读入口 |
| --- | --- |
| 平台安全运营 | [工作台模块索引](docs/enterprise/workbench-modules.md) · [联合巡检](docs/enterprise/combined-checks.md) · [风险例外](docs/enterprise/exceptions.md) |
| 权限与业务影响 | [权限修复核对](docs/enterprise/remediation-check.md) · [CRM 建议草稿](docs/enterprise/repair-drafts.md) · [退款轨迹](docs/enterprise/refund-timeline.md#zh) |
| 模型、工具与评测 | [工具变更](docs/enterprise/toolchange.md) · [模型来源](docs/enterprise/provenance.md) · [逐条评测结果](docs/enterprise/promptfoo-assertions.md) |
| 现场接入与运维 | [现场工作区](docs/enterprise/field-workspace.md) · [接入适配器](docs/enterprise/runtime-connectors.md) · [身份与目录同步](docs/enterprise/directory-sync.md) · [受控备份和区域限制](docs/enterprise/residency.md) |
| 试点与独立测量 | [交接对照](docs/enterprise/handoff.md) · [客户要求](docs/enterprise/global-requirements.md) · [只读现场试点](examples/enterprise/pilot/field/README.md) |
| 研发人员 | [技术计划](docs/enterprise/README.md) · [浏览器验收](docs/enterprise/browser-acceptance.md) · [兼容与恢复](docs/enterprise/tenant-recovery.md) |

## 工程验收与产品路线

CatchClaw 的当前阶段验收涵盖合成与本机授权测试、真实界面操作、可重复构建、六平台的防御套件，以及部分独立恢复和回放场景。各能力的证据、支持范围与退出条件以对应验收记录为准。实际现场数据和独立验证纳入单独的验收要求。

- [AP01–AP30 产品与工程总计划](docs/enterprise/ai-security-platform-plan.md) · [English master plan](docs/enterprise/ai-security-platform-plan.en.md)
- [阶段验收：已实施成果、实测记录及剩余门槛](docs/enterprise/ai-security-platform-iteration-acceptance.md) · [能力核验](docs/enterprise/capability-audit.md) · [生产就绪矩阵](docs/enterprise/production-readiness.md)
- [产品总路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [实施总任务 #333](https://github.com/Coff0xc/catchclaw/issues/333) · [产品调研](docs/enterprise/product-direction.md)

**独立外部验收仍有待满足的条件。** [客户试点 #43](https://github.com/Coff0xc/catchclaw/issues/43) 保持开放，所需材料包括具名书面授权、两路独立权威原件、至少 20 组真实标注与裁决配对、原始耗时记录及关闭后 30 天持续观察。[百万事件查询 #80](https://github.com/Coff0xc/catchclaw/issues/80) 保持开放，当前已完成参考库恢复、配对测试和多项持久化读取优化，冷文件环境下稳定 P95 100ms 目标仍待达成，见[历史查询测量](docs/enterprise/refund-canonical-read.md)及阶段验收。

独立留出集、真实企业 SSO、跨主机高可用、实际接入覆盖、辅助技术用户体验与正式发行等条件，亦按 AP 逐项验收。合成数据与本机演练结果只用于对应的合成和工程验证。

## 开发与 CI

公开的 Go [验收包](go/pkg/catchclaw/acceptance)、[证据包](go/pkg/catchclaw/evidence)和[验证器](go/pkg/catchclaw/verifier)提供输入、证据及判定契约。在仓库根目录可运行现有验收入口。

~~~sh
go -C go run ./cmd/catchclaw-workbench --reports internal/enterprise/workbench/sample --check
go -C go test ./internal/enterprise/... ./pkg/catchclaw/acceptance ./pkg/catchclaw/verifier
node scripts/verify-capability-audit.mjs
~~~

`catchclaw risk workbench` 与 `--reports` 只读入口继续兼容。独立工作台、持久运行时及完整 CLI 的构建和入口分别见 [Go 文档](go/README.md)。

[CI](.github/workflows/ci.yml) · [CodeQL](.github/workflows/codeql.yml) · [离线复核](.github/workflows/offline-review.yml) · [工作台包](.github/workflows/workbench-packages.yml) · [防御套件候选](.github/workflows/suite-candidate.yml) · [容器验证](.github/workflows/production-container.yml) · [发行](.github/workflows/release.yml) · [验收记录](docs/enterprise/platform-acceptance.md) · [贡献指南](CONTRIBUTING.md)

## 安全与许可

CatchClaw 内置演练只使用合成材料。现场使用须限定于自有或明确授权的环境和来源。按组织的授权、数据保护、凭据、保留及披露规则操作，记录缺证和复核依据。客户实际业务控制及修复由获准责任人实施。

敏感安全问题请按[安全报告流程](SECURITY.md)提交。分发前阅读[法律说明](LEGAL.md)和 [MIT 许可](LICENSE)。

项目维护者 [Coff0xc](https://github.com/Coff0xc)。
