# CatchClaw

**发现企业 AI 风险，找到该处理的团队，验证修复有没有真正生效。**

同一个 MCP 服务有三个部署。客服团队已升级，第二个团队还在用受影响的版本，第三个部署查不到版本。现在能关工单吗？

在 CatchClaw 里，这三个部署各有自己的案件。你可以核对生效版本和业务回执，把升级和补证分别交给对应团队。某个部署回退时，只重开它的案件，保留之前的修复记录。

[English](README.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

[安装防御套件](docs/enterprise/suite-release.md) · [接入自有授权环境](docs/enterprise/field-workspace.md) · [值班演练](docs/enterprise/guided-shift.md#zh) · [产品验收](docs/enterprise/production-readiness.md) · [产品路线](https://github.com/Coff0xc/catchclaw/issues/28)

[下一代 AI 安全平台产品与工程总计划](docs/enterprise/ai-security-platform-plan.md) · [English master plan](docs/enterprise/ai-security-platform-plan.en.md) · [实施总任务 #333](https://github.com/Coff0xc/catchclaw/issues/333)

![本机合成工作台中的责任人、复发案件和待补证部署](examples/enterprise/workbench/overview-zh.png)

## 第一次打开

当前源码已支持 Windows、macOS、Linux 的版本化防御套件，包含案件工作台、持续证据服务和文件接入连接器。参阅[发行与源码构建](docs/enterprise/suite-release.md)及 [Linux 容器部署](deploy/README.md)，已正式发布的版本请见 [Releases](https://github.com/Coff0xc/catchclaw/releases)。

1. 在 [Workbench packages 构建记录](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) 中选择可信提交的成功运行，按[设备对照表](docs/enterprise/workbench-packages.md)下载 Windows、macOS 或 Linux 的 ZIP。从同一轮下载单独的 `SHA256SUMS`，先核对 ZIP 再完整解压。CI 构建尚未签名，保留 7 天。
2. 运行 **Start-CatchClaw**，保留终端窗口。Linux 在解压目录执行 `./Start-CatchClaw.sh`。浏览器会打开本机工作台。若未自动打开，复制终端打印的本机网址。
3. 在空工作区选择 **值班演练 → 开始演练 → 发起检查**。5 个登记入口中，4 个已有足够证据。打开 `support-mcp` 看原案，回到演练后点 **复核修复**，再点 **执行随访**。网关回退后，原案重开。
4. 点击 **确认归属**，再点 **载入公告**。先核对 `DEMO-MCP-01` 三个部署的责任人，再点 **复核升级** 和 **载入回退**。只有 `mcp-live` 重开，`mcp-secondary` 要先确认是否仍运行上次发现的受影响版本，再决定是否升级。`mcp-unknown` 从未确认运行版本。[逐步核对七个操作](docs/enterprise/guided-shift.md#zh)

**已加载完整样例？** **加载合成样例** 会直接展示 14 个案件及后续结果。点 **查看 support-mcp** 即可查阅复核历史。想从第一步开始，请新开空白会话。[MCP 案件和共享服务](docs/enterprise/guided-exercise.md)可追查实际调用和业务后果。也可以[导入自己生成的合成 Go 报告](examples/enterprise/workbench/README.zh-Hans.md)，案件会自动更新。

使用 **查找页面** 或 `Ctrl/⌘ + K` 快速访问获准页面，点击工作量图表或风险指标筛选实际案件，再用 **速览** 在侧边抽屉查看获准案件。桌面侧边栏可收起，主题按钮切换浅色和暗色模式。进度指示对应实际操作与证据计数，界面遵循系统的减少动态效果设置。

<details>
<summary>从源码运行或先看静态演示</summary>

已安装 Go 1.26 或更高版本时，在仓库根目录执行

```sh
go -C go run ./cmd/catchclaw-workbench --open
```

默认会话保存在本机内存。按需查看 [T-17 退款轨迹](docs/enterprise/refund-timeline.md#zh)会创建两个合成事件临时库，正常结束后清理。按 Ctrl+C 结束。需要保留进度时使用[受控的本地工作区](docs/enterprise/local-workspace.md)。已有的 `catchclaw risk workbench` 和 `--reports` 只读入口继续兼容。

只想先看效果，可以把[单文件案例演示](examples/enterprise/workbench/demo.html)保存成 HTML 后打开。静态页展示三条已有记录，导入、派发和复算需要启动工作台。

</details>

## 工作台能查什么

| 场景 | 你能核对的事实 |
|---|---|
| 网关变更后，哪些 AI 入口意外公开了 | 将登记清单、实际生效策略和独立外部观测放在一起看。进入[检查任务](docs/enterprise/dispatch.md)，跟踪断流、未认领线索和回退复发。 |
| 同一份公告影响几个团队 | [逐部署核对公告](docs/enterprise/advisory-operations.md)，区分仍受影响、已验证修复和缺少版本。再看[本机工单交接](docs/enterprise/ticket-workspace.md)是否与各个部署一致。 |
| 退款获批 100 元，为什么退了 120 元 | [重放两笔 60 元到账](docs/enterprise/refund-review.md)，区分调用重试和重复入账，检查[委托关系](docs/enterprise/delegation.md)、迟到撤权及冲正。 |
| Agent 的下一步操作是否符合授权 | [执行前核对](docs/enterprise/preflight.md)当前权限、有效审批、额度，以及独立确认的已有业务结果。 |
| 两个 Agent 平台上究竟做了什么 | 通过[登记的跨平台映射](docs/enterprise/cross-platform-behavior.md)核对任务、调用、委托和独立业务结果。 |
| 权限收回后，还有谁读取了数据 | 核对[知识库与长期记忆的读取、转发和交付回执](docs/enterprise/knowledge.md)。另一个 [MCP 案例](docs/enterprise/case-impact.md)演示如何区分配置通路和实际传输。 |
| 一次工具或模型升级要复查哪些任务 | 查[工具字段变化](docs/enterprise/toolchange.md)、[模型来源](docs/enterprise/provenance.md)和[逐条评测结果](docs/enterprise/promptfoo-assertions.md)。高总分也可能掩盖一项关键失败。 |
| 谁确认收到了这一轮的依据 | 查看[分派与回执](docs/enterprise/evidence-delivery.md)和[处置要求变化](docs/enterprise/advisory-delivery.md)。分别核对个人已读、接受分派和指定账号对本轮证据的确认。 |
| CRM 权限修复还差哪一步 | 按实际绑定检查[剩余差异](docs/enterprise/remediation-check.md)，再对照[建议草稿与引用](docs/enterprise/repair-drafts.md)。 |
| 能否更快交给正确负责人 | [交接对照](docs/enterprise/handoff.md)同时记录返工、未完成项和接入成本。合成数字只用于验证计算方法。 |

## 当前边界

这是本机运行的中英文工作台。Go 内核负责判断和复算，后台在浏览器关闭后仍能按计划核对已配置的合成来源。样例仅使用合成材料，缺证会挂起，关闭工单不能代替回读。工作台不会修改客户部署或自行获得现场采集权限。

真实试点需要具名授权和独立记录。[客户试点 #43](https://github.com/Coff0xc/catchclaw/issues/43)与[百万事件查询 #80](https://github.com/Coff0xc/catchclaw/issues/80)单独验收。[能力核验](docs/enterprise/capability-audit.md)列出限定场景、部分支持和缺口。

### 接入实时来源

独立[实时证据服务](docs/enterprise/runtime-service.md)通过本机 HTTP 接收登记的来源导出，为推送保存持久回执，核对拟执行操作和跨平台任务。在仓库根目录运行十来源合成演练，其中包括重启复验。

```sh
go -C go run ./cmd/catchclaw-runtime --exercise-demo ../runtime-exercise
```

本机合成实例和显式启用的获准现场实例可在 `/runtime/` 打开[实时工作台](docs/enterprise/runtime-workbench.md)（含[授权 AI 资产中心](docs/enterprise/runtime-assets.md)）。先按[现场工作区](docs/enterprise/field-workspace.md)登记来源与消费者，使用[持续 OTLP 接入](docs/enterprise/runtime-spool.md)提交导出，并从[运行状态](docs/enterprise/runtime-operations.md)查看后台计算与就绪情况。[增量执行前核对](docs/enterprise/preflight-incremental.md)可在重启后从已提交检查点继续。[单次准入](docs/enterprise/runtime-admission.md)提供独立的控制接入契约。[持久跨平台关联索引](docs/enterprise/runtime-correlation-index.md)可在原始快照上限之外有界续算。真实现场、宽历史窗口容量及占用核销仍需按[产品验收矩阵](docs/enterprise/production-readiness.md)逐项验收。

使用[获授权供应链版本与厂商补丁核对](docs/enterprise/supply-patch-review.md)读取独立登记的组件清单、实际部署版本及厂商公告，生成可机读 JSON 或本机双语 HTML 报告，查看适用补丁依据、缺证及修复后复发。

使用[AI API 与 MCP 外部入口姿态核对](docs/enterprise/perimeter-posture-review.md)关联分别获准的资产、网关配置和既有独立外部观测，核实意外暴露、鉴权变化、独立恢复观察及复发。

运维团队可查[人员与组同步](docs/enterprise/directory-sync.md)、[受控工作区](docs/enterprise/local-workspace.md)和[备份与区域限制](docs/enterprise/residency.md)。发布审核请使用[独立复核](docs/enterprise/profile-review.md)与[最小披露副本](docs/enterprise/review-copy.md)。完整版 CLI 和独立工作台的[入口与依赖](go/README.md)分别维护。

[工作台模块](docs/enterprise/workbench-modules.md) · [产品调研](docs/enterprise/product-direction.md) · [技术计划](docs/enterprise/README.md) · [逐项验收](docs/enterprise/platform-acceptance.md) · [发布安全验收](examples/acceptance/README.md) · [安全](SECURITY.md) · [法律](LEGAL.md) · [许可](LICENSE)
