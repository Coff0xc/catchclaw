# 从企业 AI 的部署记录到修复复核

[English](architecture.en.md) · [工作台](../../examples/enterprise/workbench/README.zh-Hans.md) · [复现记录](platform-acceptance.md) · [能力清单](capability-audit.md) · [早期设计](https://github.com/Coff0xc/catchclaw/blob/85f9fe366f22396476b5e03c52798c58b811c067/docs/enterprise/architecture.md)

[下一代目标架构、统一领域模型与阶段计划](ai-security-platform-plan.md)

## 先确定问题和依据

以共享模型服务为例。配置允许客服 Agent 访问，只能证明存在权限。调用记录可以证明哪个 Agent 发出了请求。判断资料是否交给了指定的服务，还需核对实际传输与接收方。若要核实退款有没有生效，就要查独立账本。修复授权后，历史上的付款仍可能需要处置。

工作台组织操作者的调查。Go 领域包负责确定性判定。离线命令允许另一名接收人在自己的授权和材料下复核。独立运行的[实时证据服务](runtime-service.md)接收来源推送，并为客户控制点的执行前授权核对和跨平台调查提供结果。当前实现采用单个 Go 模块、内嵌网页、本机状态和合成输入。生产连接、客户授权、真实身份生命周期、跨主机高可用和法定合规均需另验。

```mermaid
flowchart TB
  I[登记清单与获准的来源导出] --> H[来源、权限和时间窗]
  H --> D[本地检查派发和独立回执]
  D --> G[入口或公告的部署报告]
  F[网页导入或本地样例] --> G
  G --> C[按部署投影案件与历史]
  C --> W[责任人、证据待办与交接]
  C --> V[生效版本、独立回读与领域复核条件]
  V --> C
  H --> E[委托、调用、传输与业务结果]
  E -.按稳定标识核对.-> W
  A[受控原件及接收方策略] --> B[独立验证器与离线复核]
  L[获准的实时导出] --> R[回环接收器与持久回执]
  R --> S[限定范围的收据快照]
  S --> P[拟执行动作授权核对]
  S --> X[跨平台任务、委托与独立结果]
  P --> J[消费方复核回执]
  X --> J
```

图中每条路径有自己的准入条件。网页上的关联视图可以帮助解释案件。补证建议不会直接发起调度。离线复核需要接收方自己持有相应的原件和策略。

<a id="packages"></a>

## 当前入口和包边界

- [独立工作台](../../go/cmd/catchclaw-workbench/)只调用企业工作台。`--reports` 从目录生成只读视图。交互模式支持内存会话，`--state` 会在本机保存报告原件。要限制身份和范围，还需按[本地运行说明](local-workspace.md)配置 `--access`。`--analyze` 在无浏览器时重放指定分析。
- [原 CLI](../../go/internal/cli/) 保留 `risk workbench`、`risk` 子命令与 `accept`。独立工作台不需要旧采集注册表。公开的[验收包](../../go/pkg/catchclaw/acceptance/)、[证据包](../../go/pkg/catchclaw/evidence/)和[验证器](../../go/pkg/catchclaw/verifier/)仍处理原有输入和签名。企业包的内部结构没有作为公共 SDK 发布。
- 各[本地命令](../../go/cmd/)单独构建。`directory-sync` 发布目录，`ingress-sync` 接收分页文件，`ticket-queue` 演练交付，`pilot-report` 支持试点材料。`profile-review`、`review-copy`、`review-summary`、`review-mcp` 和 `recheck` 处理不同形式的受限复核。`package-workbench` 负责打包和离线升级。安装工作台不会启动这些独立程序。
- [`catchclaw-runtime`](../../go/cmd/catchclaw-runtime/) 通过本机服务将实时回执、授权核对、明确登记的跨平台映射和复核回执串联。配置绑定租户、区域、来源与消费者，两份持久化库共用实例标识。按授权范围限制快照，发布前重新核对本范围来源状态。实际业务执行点由客户管理。

| 职责 | 代码 | 可回答的问题 |
| --- | --- | --- |
| 入口、来源与独立观测 | [ingest](../../go/internal/enterprise/ingest/) · [sourceview](../../go/internal/enterprise/sourceview/) · [inventory](../../go/internal/enterprise/inventory/) · [catalog](../../go/internal/enterprise/catalog/) · [feedsync](../../go/internal/enterprise/feedsync/) · [perimeter](../../go/internal/enterprise/perimeter/) · [supply](../../go/internal/enterprise/supply/) | 来源身份与时间窗，目录归一，入口、公告和实际部署版本核对。来源缺失可独立处置 |
| 身份、委托与业务后果 | [exposure](../../go/internal/enterprise/exposure/) · [accessreview](../../go/internal/enterprise/accessreview/) · [delegation](../../go/internal/enterprise/delegation/) · [usage](../../go/internal/enterprise/usage/) · [sharing](../../go/internal/enterprise/sharing/) · [receiver](../../go/internal/enterprise/receiver/) · [knowledge](../../go/internal/enterprise/knowledge/) · [impact](../../go/internal/enterprise/impact/) · [caseimpact](../../go/internal/enterprise/caseimpact/) · [priority](../../go/internal/enterprise/priority/) | 分别保留可达权限、委托、调用、传输、接收与独立业务结果。共同上下游不构成因果 |
| 变更与行为质量 | [toolchange](../../go/internal/enterprise/toolchange/) · [changeimpact](../../go/internal/enterprise/changeimpact/) · [provenance](../../go/internal/enterprise/provenance/) · [governance](../../go/internal/enterprise/governance/) · [calibration](../../go/internal/enterprise/calibration/) · [regression](../../go/internal/enterprise/regression/) | 对照工具变更、生产者证据、流程回归、样本族和语言。缺少样本时限制结论 |
| 案件、计划与复核 | [risk](../../go/internal/enterprise/risk/) · [remediation](../../go/internal/enterprise/remediation/) · [verification](../../go/internal/enterprise/verification/) · [crmreview](../../go/internal/enterprise/crmreview/) · [rehearsal](../../go/internal/enterprise/rehearsal/) · [exceptions](../../go/internal/enterprise/exceptions/) · [ledger](../../go/internal/enterprise/ledger/) · [pilot](../../go/internal/enterprise/pilot/) · [review](../../go/internal/enterprise/review/) | 冻结作用域与业务约束，生成差异，核实独立回读和正反用例。区分建议、例外与人工决议 |
| 退款流与案件复算 | [stream](../../go/internal/enterprise/stream/) · [refundreview](../../go/internal/enterprise/refundreview/) | [退款轨迹](refund-timeline.md#zh)在临时事件库逐时点重放。持久事件库及批查由 CLI 打开 |
| 实时接收与执行前核对 | [livefeed](../../go/internal/enterprise/livefeed/) · [runtimeview](../../go/internal/enterprise/runtimeview/) · [preflight](../../go/internal/enterprise/preflight/) · [crossplatform](../../go/internal/enterprise/crossplatform/) · [runtimeapi](../../go/internal/enterprise/runtimeapi/) | 原始回执、增量检查点、限定范围快照、拟执行请求、跨平台任务及结果、单次准入与复核回执 |
| 实时证据适配与展示 | [runtimeconnector](../../go/internal/enterprise/runtimeconnector/) · [runtimeweb](../../go/internal/enterprise/runtimeweb/) | 本机 OTLP 导出转换、明确授权范围与采样未知、合成实时工作台 |
| 调度、分派与交接 | [dispatch](../../go/internal/enterprise/dispatch/) · [inspection](../../go/internal/enterprise/inspection/) · [handoff](../../go/internal/enterprise/handoff/) · [ticket](../../go/internal/enterprise/ticket/) | 跟踪检查、回执和责任人。工单受理不能证明业务变化 |
| 工作台与托管 | [workbench](../../go/internal/enterprise/workbench/) · [identity](../../go/internal/enterprise/identity/) · [residency](../../go/internal/enterprise/residency/) · [portable](../../go/internal/enterprise/portable/) | 本机页面、登录与目录、材料边界、离线交接及恢复。按工作流选择持久化方式 |
| 接收方验收 | [profilereview](../../go/internal/enterprise/profilereview/) · [reviewsummary](../../go/internal/enterprise/reviewsummary/) · [disclosure](../../go/internal/enterprise/disclosure/) · [reviewoci](../../go/internal/enterprise/reviewoci/) · [recheck](../../go/internal/enterprise/recheck/) | 独立核对登记原件、授权、声明与异议。受限摘要保留可复核上限 |

可以从仓库根目录用 `go -C go list -deps ./cmd/catchclaw-workbench` 查看实际构建依赖。表格按职责分组，直接依赖以 `go -C go list -f '{{.Name}} {{.Imports}}' ./internal/enterprise/... ./cmd/...` 为准。不要由目录名推断服务已经在线。

## 独立程序包含哪些能力

当前源码包含 54 个企业 Go 包和 13 个独立命令。工作台程序依赖其中 39 个企业包。独立复核和受限披露由单独程序完成，百万事件查询通过完整 CLI 运行。`catchclaw-runtime` 提供本机运行时服务与合成浏览器入口，`catchclaw-runtime-connector` 独立转换已获准的本机原生导出。安装工作台本身不会创建这些服务。

[联合巡检](combined-checks.md)将权限、组件和退款核对加入已有的入口检查。[巡检内核](inspection.md)逐类核对目标和证据。[调度器](inspection-schedule.md)维护轮次与本机交接。检查完成不能证明业务获准。[业务影响视图](shift-impact.md)另外核对有时效的映射、实际调用和独立结果。恢复交付前还得[核对发送与接收两端](recovery-delivery.md)，有一端回退就先查清差异。

## 数据与身份契约

下表描述七类业务对象及其稳定条件。不同入口保留各自的版本化格式。新增字段须通过[跨版本读取测试](acceptance-compatibility.md)。不把这七个概念当作可任意上传的七种 JSON。

| 对象 | 需要保留的关系 | 何时停止推断 |
| --- | --- | --- |
| 来源批次 | 来源、范围、修订、时间窗、游标、接收状态及来源权限 | 页不全、越界、撤权或过期时保留上次已确认的位置。空增量不能证明对象消失 |
| 资产与部署 | 租户、区域、环境、可信来源命名空间、稳定部署身份、版本及归属 | 同名、同域或别名冲突进入认领。共享服务需要区分不同部署 |
| 观测 | 事件身份、有效时间、获知时间、来源、证据引用、更正关系与完整度 | 后来的更正应按其获知时间生效。两个内容相同的上游副本不能证明相互独立 |
| 案件 | 控制、对象、部署身份、适用公告或入口、轮次、风险与当前复核状态 | 缺件挂起，矛盾保留。正常观测不会单独解除已确认风险 |
| 变更计划 | 目标与版本、模板、变更差异、应允许及应禁止的业务、审批范围与回退条件 | 目标、依据或授权变了就要重新核对。个人偏好和模型草案无执行权 |
| 复核记录 | 独立来源、实际生效版本、有效窗口、业务检查结果、剩余缺口与历史证据 | 新版本需要重新验证。一个部署通过不代表其他实例通过 |
| 处置事件 | 操作者、当时范围、顺序、幂等标识、前后状态与交接回执 | 重试不得再次计入同一业务后果。回放保持历史，不能重发生产动作 |

## 案件与证据如何协同

1. **入口变更**　服务在运行时推进[定时和事件派发](dispatch.md)。工作台在同一事务提交任务、请求标识、报告与案件日志。模拟变更时 5 个登记入口分为 2 个风险、2 个符合预期、1 个缺证。未登记线索单列，认领后进入下一轮。浏览器刷新不触发派发。
2. **公告和处置**　[同一公告](advisory-operations.md)关联三个部署。每个部署独立选择负责团队、下一步和需要的证据。认领、打开材料、[责任人确认收件](owner-receipt.md)、[工单交付](ticket-workspace.md)、工具调用和业务生效分别记录。不可从任一早期事件推断后续结果。
3. **修复与复发**　[案件投影](case-lifecycle.md)先看有效时点，再看获知时点。同一时点的反证触发挂起。必须看当前 `lifecycle.close_recommended`，旧的 `reviewed` 和历史建议只记录过去。入口复核必须核对生效配置、独立观测和正反业务结果。依赖复核要求独立运行回读、厂商明确修复和同版本指定业务结果，目前没有分别列出正反两项。最终决议留给有权人员。复发增加轮次，保留以往依据。
4. **影响与回退**　[授权复核](access-review.md)区分配置、可达、调用和后果。[变更预演](rehearsal.md)检查必须保留的正常路径。[辅助草案](repair-drafts.md)只影响当前人的查看选择，无法替代审批、修改结果或消除历史影响。

### 时间与可复现性

- [退款事件流](refund-stream-incremental.md)按任务查事件，用检查点和增量处理重复、迟到撤权与中断。全量回放用于对照。[动态准备](refund-dynamic-preparation.md)预读有限的目录与配置，将准备成本计入首批等待。工作台的[七种复算](refund-review.md)在内存中重算。单独选择**核对退款轨迹**时，Go 用两份私有临时库分别重放原案和撤权对照，结束后清理。[每个时点](refund-timeline-engine.md)都有完整回放作为对照。网页不接收事件库路径。
- [验收收据复用](receipt-reuse.md)单独验证来源与策略。授权、原件、控制或证据发生变化时需要重验。签名、原始摘要与本次接收判断分别保存。切换显示语言不得改变授权、金额、时刻或控制标识。
- [分页入口](ingress-sync.md)的浏览器分析只投影合成窗口。独立接收器自行保存游标和接收历史。[工作负载许可](workload-lease.md)与数据来源许可需分别有效。游标不变也可能有内容更正。

## 部署、隔离与恢复

| 组件 | 当前保证范围 | 现场验收还需要 |
| --- | --- | --- |
| 工作台 | 默认本机回环地址，静态资源随二进制分发。持久模式使用本机 bbolt 单写者。[目录更新](directory-sync.md)和[经代理登录](broker-identity.md)按受保护操作复核 | 真实员工与服务身份、停用延迟、密钥托管、网络隔离与运维审计 |
| 调度与交付 | [任务接管](dispatch-failover.md)使用同一台机器的专用事务文件。[工单队列](ticket-queue.md)有独立的本地接收端。不同事务文件间不承诺全局原子性 | 受权接收端真实回执、接管隔离、时钟与跨主机故障演练 |
| 审计和恢复 | [审计导出](audit-export.md)固定分页边界。[备份恢复](workbench-recovery.md)先停机，再[预览恢复后到期的工作](recovery-preview.md)并向新目录恢复。[用途与区域](residency.md)仅限制已接入的操作 | 物理驻留证明、实际恢复时间与数据丢失窗口、客户批准的披露渠道 |
| 接收方 | [受限副本](review-copy.md)、[本地 OCI 材料](oci-review.md)和[只读 MCP](review-mcp.md)均受预登记材料和用途限制 | 独立签发、原件可得性、生产身份与责任分工 |
| 更新 | [离线升级](offline-upgrade.md)按受信旧构建和隔离副本测试切换及回退。保留旧程序和原数据，先验证再切换 | 发行签名、客户支持矩阵及各目标环境的回退演练 |

未来引入共享数据库或常驻多租户服务前，先固定租户键、来源更正、审批与交接的兼容契约。在隔离副本双读比对案件、来源计数和业务结果。切换期间保持单一写入者。对账有差异则停止切换，保留新增事件并核对恢复后的重放结果。[现场范围和交付顺序](README.md#roadmap)由实际授权决定。
