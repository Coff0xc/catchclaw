# 企业 AI 风险产品的下一步

[English summary](product-direction.en.md) · [交付路线](https://github.com/Coff0xc/catchclaw/issues/28) · [全球企业交付需求](global-requirements.md)

调研覆盖 2026-12-24 至 2026-12-26。用于回看原架构的代码基线为 [#99 合入版本](https://github.com/Coff0xc/catchclaw/tree/85f9fe366f22396476b5e03c52798c58b811c067)。下文区分厂商公开说明、仓库实测和产品假设。厂商公开信息仅用于判断能力边界，没有替代独立测试。本文没有使用真实客户业务记录。

## 1　企业为什么需要独立核对

一个公共 MCP 服务恢复鉴权后，工单显示已修复。值班人员仍需确认四件事。受影响的是哪个部署，变更是否已生效，之前的调用究竟影响了哪些业务，已经获批的正常请求是否还能成功。供应商通常掌握其中一部分记录，企业内部又把这些记录分给不同团队。将控制面的配置、独立观测、授权和最终结果核对到同一有效时段，是 CatchClaw 可以验证的商业假设。

建议先面向已有多个 Agent 平台、共享工具和独立业务系统的企业。第一条部署路径为内网单租户只读核验，第二条为多团队分权协作。小团队可以直接打开内置演练和本地报告。判断产品价值时，观察首次得到可行动结论所用的时间、找错责任人的次数、补证往返次数、独立复核工时和误关事件。

## 2　AI 产品形态已经分化

| 产品形态与一手材料 | 已有信号 | 企业需要补齐的事实 |
|---|---|---|
| 办公与业务平台内置助手。[Microsoft Agent Registry](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview) · [OpenAI Frontier](https://openai.com/business/frontier/) | 租户内已有 Agent 清单、身份或授权控制。可见信息受管理范围影响 | 实例由谁创建、谁获准使用、实际调用身份、外部共享受众、离职后还有哪些委托未失效 |
| 云托管运行环境。[AWS AgentCore](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html) · [Google Agent Gateway](https://docs.cloud.google.com/gemini/platform/govern/gateways/agent-gateway-overview) | 网关可检查调用主体、目标和条件，策略适用范围与流量路径相关 | 服务是否都经过预期网关、策略当时的修订、网关允许后下游是否真正写入、旁路流量是否有独立证据 |
| 低代码与区域云平台。[Dify](https://docs.dify.ai/en/self-host/use-dify/build/workflow-chatflow) · [阿里云百炼](https://help.aliyun.com/zh/model-studio/agent-overview) | 工作流可以由消息、定时或事件启动。知识、记忆、工具和运行环境分别配置 | 发布快照、触发来源、连接器授权范围、节点级操作、多个业务部门共用同一连接器的影响 |
| 长时运行和恢复执行。[LangGraph 持久化](https://docs.langchain.com/oss/python/langgraph/persistence) · [Anthropic 工程案例](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents) | 任务可能跨会话，以检查点、长期存储或交接材料继续 | 恢复时是否仍有权执行、重试是否重复产生副作用、旧指令与记忆是否已失效 |
| 软件开发 Agent。[GitHub 会话与提交跟踪](https://docs.github.com/en/copilot/how-tos/copilot-on-github/use-copilot-agents/manage-and-track-agents) | 一次任务可关联会话日志、提交和 PR | 发起人、执行身份、合并审批、构建产物和实际发布是不同事件。写出代码不能证明已影响生产 |
| 跨组织与多 Agent 协作。[A2A 核心概念](https://a2a-protocol.org/latest/topics/key-concepts/) · [MCP 工具规范](https://modelcontextprotocol.io/specification/2026-07-28/server/tools) | Agent 声明能力，任务可异步完成，工具目录可以变化 | 谁在何时把哪项权限委托给了谁、工具定义是否在批准后发生变化、某次调用与哪份产出相关 |
| 端侧、个人与自托管助手。[OpenClaw 信任模型](https://docs.openclaw.ai/gateway/security/trust-model) | 同一设备上的网关、使用者和工具可能共享信任边界 | 企业设备登记、受管配置和连接器授权。默认不采集私人对话、浏览器正文和凭据 |
| 模型与数据供应链。[CycloneDX AI/ML-BOM](https://cyclonedx.org/capabilities/mlbom/) | 模型、数据集、配置和依赖可记录来源 | 发布清单里的版本、实际加载的版本、推理请求命中的路由和业务任务必须分别取得证据 |
| 会保留记忆的企业搜索助手。[Azure AI Search](https://learn.microsoft.com/en-us/azure/search/search-security-best-practices) · [AgentCore Memory](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/memory-organization.html) | 文档可有权限过滤，长期记忆按命名空间组织 | 权限变更是否同步到索引、摘要和记忆，撤权后是否还有真实读取或对外转发 |
| 操作桌面和浏览器的 Agent。[Copilot Studio](https://learn.microsoft.com/en-us/microsoft-copilot-studio/monitor-computer-use) | 可以留存步骤和活动供人复查，具体记录取决于配置 | 按钮点击、应用收到请求、后台提交成功分别对应什么记录，接管后谁负责任。优先使用应用回执，默认不留屏幕内容 |
| 语音、聊天和邮件客服。[Amazon Connect](https://docs.aws.amazon.com/connect/latest/adminguide/contacts-contact-chains-attributes.html) | 一次联系可能经转接形成多个相关记录 | 交接给坐席后权限和确认如何延续，是否重复承诺、重复退款，各渠道如何核对同一请求 |
| 代购、下单与履约。[UCP checkout](https://ucp.dev/2026-01-11/specification/checkout/) · [UCP order](https://ucp.dev/2026-01-11/specification/order/) | 结账、订单和后续履约各有状态 | 购买时的金额、币种、商户、收货范围是否被批准，授权、扣款、撤单、到账和履约有没有独立记录 |
| 跨模型路由和成本运营。[FOCUS 的 AI 计量字段](https://focus.finops.org/docs/specification/v1-5/features/ai-model-billing/) | 成本可按 SKU、输入输出方向和缓存使用拆分 | 任务实际命中哪个路由、计量单位是否相同、重试或回退是否重复计费、最终账单能否对上预算与业务成果 |
| 企业自建模型与微调流水线。[MLflow 模型注册表](https://mlflow.org/docs/latest/ml/model-registry/workflow/) | 模型可以注册版本、标记与可变化的部署别名 | 训练材料的来源与授权、评估版本、别名变动、实际加载的权重与适配器需要分别核对。同一别名不能证明推理走的是同一版本 |
| 可安装技能和扩展。[Agent Skills 规范](https://agentskills.io/specification) | 一个技能可包含元数据、指令、脚本和辅助材料，权限字段的实现仍依赖客户端 | 发布者、安装目录摘要、依赖、声明的工具、实际授予权限及使用记录要分开。技能更新后识别新增权限，保留旧版和影响范围 |
| 仓储机器人、边缘和工业设备的 AI 协作。[ROS 2 安全域设计](https://design.ros2.org/articles/ros2_security_enclaves.html) | 运行时安全身份和权限可对应进程、设备等不同边界 | 把设备身份、应用授权、指令接收和独立传感或现场记录分开。先验数字孪生或测试环境，由设备控制及安全系统保留执行权 |

以上 16 种形态用于拆解场景。同一个产品往往跨越多行。表里的第三方链接只描述上游提供的信息，不能据此认定 CatchClaw 已接入该平台。逐项实现见[能力核验](capability-audit.md)。

### 如何处理能见度差异

取一个发起退款的客服 Agent。平台可以证明谁登录并同意委托，工具网关能证明它接受了一次调用，订单系统可能记录了两次独立写入，支付方又可能撤回其中一笔。若只采用一个平台的“成功”状态，调查者无法同时回答授权、执行和最终影响。

| 事实 | 可信边界 | 产品需要保留的反例 |
|---|---|---|
| 代表谁执行 | [Entra Agent ID 委托流程](https://learn.microsoft.com/en-us/entra/agent-id/agent-on-behalf-of-oauth-flow)区分用户、蓝图、代理实例和下游 API | 同一人通过不同实例调用，或任务恢复后原委托已撤销。只保存受控身份引用、权限与时点，不保存令牌 |
| 哪个任务用了工具 | [OpenTelemetry GenAI 示例](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/non-normative/examples-agent-calls.md)可以帮助还原操作关系 | 部分追踪被抽样、父事件晚到或跨组织没有共享 ID。缺失上下文时标为缺证，禁止按时间接近合并 |
| 当时能做什么 | 工具目录、策略、有效部署与服务端实际接受的请求分开记录 | 批准之后工具的参数、描述或输出改变。沿依赖图找需重查的任务，单列仅扩展排查的候选 |
| 发生了什么 | 支付账本、外部交付或业务系统的独立记录 | 失败后重试两次只记一次账，超额后冲正仍保留过程风险。确认送达不推出数据损失 |
| 后续的安全状态 | 现场生效版本、正常业务成功、越权动作被拒和再次回读 | 同一工单下有三个部署，工单关闭时一个已修复、一个仍受影响、一个版本未知。一次回退只重开对应案件 |

身份协议仍在演进。[NIST NCCoE 项目](https://pages.nist.gov/nccoe-ai-identity/index.html)关注可实施的身份与授权，[AAuth 草案](https://openid.net/specs/aauth-protocol-1_0.html)提供另一种方向。优先抽象主体、委托、受众、凭证有效窗和撤销依据。协议特有字段放在版本化适配层，实验性草案不能直接决定生产授权。

### 趋势判断和可能证伪它的信号

| 产品假设 | 对底层设计的影响 | 用什么现场数据判断是否继续投入 |
|---|---|---|
| 更多工作从一次问答变成持续任务 | 同时保存生效时间、获知时间、检查点、撤权和补偿记录，支持确定性回放 | 任务持续时长分布，跨授权周期任务占比，迟到撤权改变结论的比例 |
| 同一任务可能调用多个模型、工具和 Agent | 保存多条有方向的关系和各自的授权依据。名称和时间接近只用于请求核实 | 跨平台任务比例，带可信关联 ID 的调用比例，独立抽样误归率 |
| 风险可通过记忆、知识库和共享工具持续传播 | 将知识版本、权限、受众和删除状态纳入后续复查。区分数据可达、实际读取、已传输 | 能否得到带版本的 ACL 与读取记录，受影响的真实任务数，删除后回读覆盖率 |
| 平台自身会提供更完整的策略和检测能力 | 优先复用客户现有平台判定。保留原始引用、核对覆盖盲区、处理平台之间的分歧 | 追加采集成本、重复告警率、仅跨系统核对才能发现的事项数 |
| 客户希望逐步开放自动处置 | 先生成受限变更建议、验证不会破坏已批准动作，再由客户的执行系统审批和回读 | 可逆动作比例，误拒率，补偿耗时，业务回归率。缺回退条件时保留人工流程 |

长任务能力不能按统一速度外推到所有行业。METR 对任务类型和时间跨度的限制有专门说明。[时间跨度研究](https://metr.org/time-horizons/) · [跨领域限制](https://metr.org/blog/2025-07-14-how-does-time-horizon-vary-across-domains/) 类似 τ-bench 的研究通过业务状态检验任务结果，适合借鉴为回归验收方法。客户环境的独立结果记录仍需另行取得。[τ-bench 论文](https://arxiv.org/abs/2406.12045)

## 3　竞争判断

| 已有产品 | 公开覆盖范围 | 应当如何验证 CatchClaw 的新增价值 |
|---|---|---|
| [Microsoft Agent 365](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview) | 目录、风险视图、平台内管理动作 | 已有租户清单的客户能否少做一次手工映射，跨第二个平台找全同一个服务的部署 |
| [Wiz AI-SPM](https://www.wiz.io/blog/wiz-ai-spm-secures-ai-agents) | AI 资产与云环境、身份和数据风险关联 | 从可达路径进一步区分实际调用和已确认业务后果，给出独立可复跑的证据 |
| [Prisma AIRS](https://www.paloaltonetworks.com/ai-security/agent-security) | Agent 发现、供应链与运行时安全 | 用已有告警做输入，按部署去重，验证修复后的正反业务结果，跟踪回退 |
| [Zenity](https://zenity.io/platform/ai-observability) | 跨环境发现、所有者、权限、数据与集成关系 | 核验外部回执、账本与平台报告能否在断网环境独立复算，降低跨团队交接工时 |

这些公开材料足以说明，清单、风险图和运行时可视化已经是竞争领域。它们不能证明任何厂商缺少某项功能，也不能证明 CatchClaw 领先。下一轮现场对照应允许客户使用原有工具最擅长的流程，比较从原始变化到责任人接收和复核完成的全过程。

## 4　代码基线中最昂贵的错误

1. **一个字段承担四种业务含义。** 原版 [Workspace.finish](https://github.com/Coff0xc/catchclaw/blob/85f9fe366f22396476b5e03c52798c58b811c067/go/internal/enterprise/workbench/workspace.go#L231-L250) 直接按最新报告决定标题。仅有正常观测时，原风险会从已确认列表消失。同一时点的正常观测与通过复核又被当成冲突。修正时要分开观测、风险、案件处置和复核建议。只有有权复核者才能在相应流程完成关单。
2. **同一个名称可能指向不同对象。** [原案件键](https://github.com/Coff0xc/catchclaw/blob/85f9fe366f22396476b5e03c52798c58b811c067/go/internal/enterprise/workbench/workspace.go#L116-L130) 保留了连接器范围，这是一个有用的隔离边界。要跨系统关联，增加带授权和有效期的绑定映射，保留原案 ID。演练中的退款任务属于 demo-eu，另两组案例属于 example-enterprise，不能串成同一起事故。
3. **接收了数据不代表覆盖全部资产。** 原 [入口批量核对](https://github.com/Coff0xc/catchclaw/blob/85f9fe366f22396476b5e03c52798c58b811c067/go/internal/enterprise/perimeter/discover.go#L69-L101) 从内部清单列举对象。外部先报的未登记对象要单列待认领。无法获得完整分母的来源不能显示为 100% 覆盖。
4. **证据来源和平台身份要分开。** [原始导入适配器](https://github.com/Coff0xc/catchclaw/blob/85f9fe366f22396476b5e03c52798c58b811c067/go/internal/enterprise/ingest/adapters.go#L24-L44) 读取 19 类本地格式。一个格式可能来自多个供应商，一个供应商也可能需要多个来源。文件内的租户声明不能代替服务端授权，配置的来源 ID 仍需由操作方核对实际独立性。
5. **业务演练的可恢复状态无法自然复用。** 退款流有[事件索引和持久存储](../../go/internal/enterprise/stream/store.go)，权限案件有[本地台账](../../go/internal/enterprise/ledger/ledger.go)，原工作台只维护进程快照。保留各自权威记录，按来源重建视图，明确一次导入失败、重复交付、撤权后恢复的行为。

## 5　投资顺序与退出条件

- **先建立可以核对的共同事实。** 保留稳定标识、版本、作用域、授权依据和引用。将具体判断留在对应领域，跨领域只共享案件进度、证据和关系语义。新增一种资产类型时，要能使用已有字段与规则直接登记、检查和显示。新增一种全新语义仍需独立验证器。
- **优先交付有真实操作者的路径。** 首批场景为 MCP 入口策略变化、共享服务公告、业务授权撤回和知识库共享边界。每条都要有应查范围、来源缺失、负责人、处置建议、复测和复发对照。
- **保留隔离运行的能力。** 一个进程和一个本机工作区可以服务合成演练。企业共享需要独立核验身份撤销、访问隔离、证据加密、审计保存、备份恢复及支持人员权限。区域、语言、身份和合同范围分别验收。
- **按真实缺口引入基础设施。** 在本机复现持续写入与并发查询瓶颈后再选存储。保留全量回放作为参照，在多写者、跨区恢复或共享队列有实测需要时拆分服务。避免把引入图数据库、消息队列或模型服务本身当作交付结果。
- **引入模型时限制决策权。** 先让模型解释引用、辅助分类和草拟交接内容。移除引用、混入跨租户材料、切换语言或出现相互矛盾的来源时，必须能退回到确定性结果。模型不可签发授权或替代独立复核。

### 执行前判定如何进入产品

长期可以同时支持事后核对与企业现有控制点。先比较同一任务的审批和实际业务结果，再验证在执行开始前所能知道的信息是否足以决定放行、挂起或转交人工。运行时只能看到本次请求及当时的授权。后来到账或撤权的事实必须按获知时点另记。参考 [OPA Agent Tool Calling](https://www.openpolicyagent.org/docs/agent-tool-calling) 对决策点和执行点的分工，以及 [OPA 决策日志](https://www.openpolicyagent.org/docs/management-decision-logs) 里的决策标识和规则版本。

| 阶段 | 应交付的共同接口 | 验收与推进条件 |
|---|---|---|
| 1　本机预演 | 在受控合成事件输入中表示授权、规则版本、任务、拟执行操作、目标和预计额度。复用现有 [委托](delegation.md)、[权限复核](access-review.md) 与 [退款轨迹](refund-timeline.md#zh)；规则结果返回原始引用与缺项 | 在调用时点的合法、越权、撤销、金额不明和重复请求用例上冻结判断。对照之后独立业务回执，查出漏判、误拒、证据缺失，保留回放 |
| 2　旁路观察 | 通过客户批准的只读事件来源接收拟执行请求、当时可知的策略版本、实际控制结果和独立业务结果。保留不重复的决策标识与来源状态 | 演练超时、重复交付、乱序、重启及授权版本变化，统计覆盖率、误拒、漏判、P50/P95 与新增处理成本。未知条件显式挂起，先验证合规与可用性 |
| 3　受控策略集成 | 让客户现有网关或业务应用作为执行点。CatchClaw 可在经授权的范围内提出确定性的审批依据和复核结果，限定有效期及策略代次。高价值操作的额度预留和幂等由实际业务系统保证 | 按租户和业务风险验证失联时的处置、版本切换、并发额度、撤权、回退、人工接管及业务连续性。只有现场通过才扩大适用范围 |
| 4　修复复核闭环 | 保留拟议变更、责任人确认、应用后独立回读与业务正反证据，原案及业务损失另行追踪 | 修复必须匹配当前运行版本，缺证挂起，复发重开。自动化措施逐类获授权，保留隔离、人工停止和回退能力 |

前两阶段的核心事实、有效期、双时钟、业务授权交集和累计额度由 CatchClaw 自研并保持可重放。优先复用已获许可的来源协议和规则求值器，以适配层保存外部决策标识、版本和证据。策略语言由客户现有控制点决定。当前仓库有本机演练和事后复核，尚无生产内联控制的延迟、可用性或责任边界验收。

### 从公开研究到可证伪的测试

[CRM-Agent-Bench](https://arxiv.org/abs/2610.32004)提出对有状态业务过程的核验，[EnterpriseSim](https://arxiv.org/abs/2612.01881)把并发修改、重试和事务结果放入测试。两项预印本提供设计线索，不能代表客户现场的错误率。我们从每一类变化构造正反对照，包括同一授权下的一次真实入账和多次入账、原批准后换版、先收到交付再收到父任务、失联后收到过期回执。每次指定“谁能独立证实”和“什么时候已经有足够证据”。跨平台标识缺失时计入未知，不能用模型猜出中间关系。

### 怎么判断付费价值

建议在同一租户用现有流程和工作台交替处理冻结的两次更新。独立复核者先标注应核部署、负责人、行动与缺口。计时到正确负责人收到有证据的结论，错误交接、补证和返工继续计时。原始变化时间不明时单列从观察开始的耗时。中位数和 P90 同时写出样本数、总数与等待中的工作，不能从完成最快的样本外推。

- 错归率以给出归属的条目为分母，漏判率以独立真值中的实际风险为分母。另列完全未尝试归属、缺少真值、在途及有效外部回执的覆盖率。分母为零时不生成百分比。
- 人工按人分钟记录，调查、复核、补证、误报处理和维护都计入。接入成本单列。只有可复用的净节约为正才讨论回收期。两次更新是扩展的最低观察条件，不能当作统计显著或合同承诺。
- 任一关键漏判、缺证误关、错误归属或越界披露先停止扩展。用原始输入复查并保留纠正记录。另找一名没有参与开发的复核人，从交接摘要定位原证据与后续回退。现场前置条件见 [#28](https://github.com/Coff0xc/catchclaw/issues/28)，CRM 的 20 对和 30 天随访独立跟踪 [#43](https://github.com/Coff0xc/catchclaw/issues/43)。

## 6　为全球企业保留哪些选择

先选择证据允许处理的区域和用途，再配置登录、复核人、保留期、导出和删除。当前本机工作台在内存中保留每份合成报告原件，启用 `--state` 后原件会写入本地库，限定身份和作用域需另配 `--access`。按需查看 [T-17 退款轨迹](refund-timeline.md#zh)会使用两个仅含内置合成事件的临时数据库，正常结束后清理。面向生产的目标是默认只保存脱敏标识、版本、时点和受限引用。对确有必要的正文，由客户系统管理访问和保留，跨区只交付经过批准的最少字段。访问者的界面语言、证据所在区域、主体身份、合同与管辖范围分别配置。

| 需要确认的条件 | 工程动作 | 对应材料 |
|---|---|---|
| 涉及欧盟个人数据的目的、最小化和留存 | 限制字段、按用途分开保管、验证删除和审计访问，评估备份恢复是否重引入已删数据 | [GDPR 第 5 条](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/) |
| 适用高风险 AI 规则时的运行记录 | 先核实角色、分类、适用时点和应记录的事件，再确定记录设计和保留政策 | [欧盟 AI Act 第 12 条](https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12) |
| 中国境内资料是否可以跨境提供 | 先识别数据类别、主体和接收方，核对适用条件及所需机制。先提供区域内运行和最小字段导出选项 | [国家网信办规定](https://www.cac.gov.cn/2024-03/22/c_1712776611775634.htm) |
| 谁能批准、接管、停止和恢复 | 对照业务影响划分责任，演练停止、独立回读与恢复，并核实接管人的权限 | [新加坡 IMDA Agentic AI 治理框架](https://www.imda.gov.sg/-/media/imda/files/about/emerging-tech-and-research/artificial-intelligence/mgf-for-agentic-ai.pdf) |

这些是产品评审问题，不能作为法律意见或认证。Go 工作台仍以本地演练和受控验证为边界。当前提供英文、简体中文、显式语言回退和 IANA 时区对照。多语言评测覆盖的是特定语料中的行为，界面覆盖、地区合同、辅助技术和其他语种翻译均需单独验收。详见[全球企业要求](global-requirements.md)和[显示偏好](display.md)。

治理和风险检查可参考 [NIST AI RMF Playbook](https://airc.nist.gov/airmf-resources/playbook/) 和 [OWASP Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/)。风险分类用于选择测试，覆盖声明仍按部署、数据来源、证据有效期、地区和版本逐项发布。
