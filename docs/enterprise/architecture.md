# 从 Go 验收内核到企业风险处置

[计划首页](README.md) · [工作包](delivery.md) · [CRM 验收样例](crm-pilot.md) · [企业交付约束](global-requirements.md)

## 现有代码与改动边界

本页保留原阶段设计与候选接口，当前开工顺序和数据边界见[工作台工程设计](README.md#design)。Go 的 [CLI 入口](../../go/internal/cli/risk.go)提供业务行为、入口、供应链和本地工作台等命令。[工作区](../../go/internal/enterprise/workbench/workspace.go)按范围和案件身份归并报告，[本机只读接口](../../go/internal/enterprise/workbench/http.go)提供列表、详情和原始证据。下文的共享服务和写入接口属于后续设计。

| 现有事实 | 保留 | 需要修改或隔离的边界 |
|---|---|---|
| [main.go](../../go/main.go) 通过空导入注册采集模块，[cli.Run](../../go/internal/cli/cli.go) 识别 `accept` | 现有二进制、默认命令和输出契约 | [W10](delivery.md#w10) 的新 `risk` 命令只接受获准导出。服务构建目标不得导入旧采集注册表 |
| [根 SDK](../../go/pkg/catchclaw/engine.go)、[RunStore](../../go/pkg/catchclaw/store.go)、[MCP server](../../go/internal/mcpserver/server.go) 以采集为主 | 原有调用者和独立运行历史 | 通过适配器传递观测，企业业务对象不依赖 `internal/core`。未来 MCP 只读查询使用独立授权入口 |
| [Finding.Remediation](../../go/internal/core/types.go)、[报告](../../go/internal/report/report.go)、[基线](../../go/internal/baseline/baseline.go) 已有建议与历史比较 | 原始建议文本、旧指纹和旧报表 | 旧指纹依赖目标、模块、标题。历史 `Resolved` 只映射为未再观察到，不导入为已修复。上游建议只作材料 |
| [inventory](../../go/pkg/catchclaw/acceptance/inventory.go)、[Overlay](../../go/pkg/catchclaw/acceptance/overlay.go)、[Compile](../../go/pkg/catchclaw/acceptance/plan.go) 生成组件、版本约束和声明 | 将现有 `Subject` 用作某一时点的验收输入 | 企业资产在多个版本间延续。资产快照投影到 `Subject`，保留部署、时间与来源映射，关键规则零匹配须可见 |
| [LoadEvidencePaths](../../go/pkg/catchclaw/acceptance/adapters.go)、[生产者导入器](../../go/pkg/catchclaw/acceptance/producer_adapters.go)、[Bundle](../../go/pkg/catchclaw/evidence/bundle.go) | 文件解析、内容引用、来源标记与隔离 | 导入可信度由受控环境决定。格式适配器不得自行授予本地信任。外部报告不能直接产生可执行修复 |
| [BundleIndex](../../go/pkg/catchclaw/acceptance/index.go)、[Relevant](../../go/pkg/catchclaw/acceptance/relevance.go)、[Request.Items](../../go/pkg/catchclaw/acceptance/receipt.go)、[newScope](../../go/pkg/catchclaw/verifier/verifier.go) 各自筛选 | 现有 `Verifier` 接口与注册工厂 | [W02](delivery.md#w02) 为内建验证器统一候选、上下文、排除和隔离集合。冲突判断使用同一集合。保留外部 SDK 的兼容构造路径 |
| [BuildProfile](../../go/pkg/catchclaw/acceptance/profile.go)、[门禁](../../go/pkg/catchclaw/acceptance/gate.go)、[漂移](../../go/pkg/catchclaw/drift/drift.go)、[质疑](../../go/pkg/catchclaw/challenge/challenge.go) | 双轴裁决、统计、签名、原始收据验证 | 发布结论与处置状态分别存储。条件接受、外部签名有效、单项满足都不能直接关闭企业案件 |

<a id="packages"></a>

## 目标依赖与目录

先保留单 Go 模块、内存关系索引和本地文件台账。多团队协作在 S3 引入服务和共享数据库。以下路径为建议落点，能力表中子路径表示职责归属，不强制每项拆一个包。

```text
go/
  internal/cli/                   参数、退出码、序列化，新增 risk 子命令
  internal/enterprise/
    ingest/                       SourceRun、适配器注册、游标及去重
    adapters/                     目录、授权、OTel、工单等边缘转换
    inventory/                    资产归一、时态关系、影响分析
    exposure/                     批准用途、实际授权和行为的比较
    risk/                         案件、子项、事件、优先级和例外
    remediation/                  受限模板、变更计划、业务影响预演
    verification/                 复用现有验收包、回读、复测和复发
    workflow/                     编排、事务、发件箱和任务对账
    store/                        本地实现，后续 PostgreSQL 与对象引用
    presentation/                 原因码、本地化、脱敏视图
    service/                      私有 API、身份、授权、指标
  pkg/catchclaw/                  保留现有公开包，新增 risk SDK 门面前先稳定契约
  cmd/catchclaw-server/           S3 可选独立服务构建入口
schemas/                          新对象独立版本，保留所有既有签名格式
examples/enterprise/              自制 CRM 样例、分阶段期望与失败场景
i18n/                             消息资源、术语、审核元数据
web/                              S3 处置工作台，只调用受权服务
```

- 依赖方向为入口 → 应用编排 → 领域接口。`inventory`、`exposure`、`risk`、`remediation` 做纯数据变换，禁止直接访问网络、数据库或模型。`verification` 组合现有公开验收包和企业结果。旧验收包无需反向导入企业模块。
- 适配器实现编排层需要的接口，旧报告继续走现有导入函数。注册表按格式与版本静态装配，多重匹配报歧义。新适配器先覆盖文件模式。外部系统授权不足、缺字段、限流、不可用要区分。
- `pkg/catchclaw/risk` 未来仅暴露稳定 DTO 和方法，公开签名不引用内部类型。SDK、CLI、服务与只读 MCP 共用相同用例函数。建议通过 Go 依赖清单测试锁定服务不能引入采集执行模块，核对交叉编译与无网络运行。

## 数据与身份契约

| 拟议契约 | 核心字段与唯一性 | 创建者与约束 |
|---|---|---|
| `source-run/v1` | `tenant_id, region, source_id, scope, run_id, mode, cursor, started_at, ended_at, completeness, errors` | 同步器。`full/delta` 表示导入模式，`complete/partial/failed/unknown` 表示完整性。增量无记录不代表资产消失 |
| `asset-snapshot/v1` | `asset_id, deployment_id, environment, owner_ref, external_refs, release, valid_from, valid_to`，每条边含主体、动作、资源、条件、来源及有效区间 | 目录投影。稳定部署键包含租户、环境和可信的外部命名空间。展示名称不作主键。别名冲突由人员裁定 |
| `observation/v1` | `source_run_id, external_event_id, source_revision, observed_at, ingested_at, scope, evidence_refs, redaction, lineage` | 导入器。身份键含租户、来源、外部事件及修订。无稳定 ID 时按规范事实去重并显式标注不确定性。未提供观察时间必须保留未知 |
| `risk-case/v1` | `case_id, revision, control_id, cause_ref, affected[], protected[], priority, evidence_grade, owner, due_at, state, exception_refs, incident_refs` | 案件引擎。按租户、环境、稳定控制和共享根因归并。根因未定时先分离。每个部署单独保留状态、责任人与证据 |
| `change-plan/v1` | `plan_id, case_revision, template_version, target_versions, proposed_diff, required_tasks, approval_scope, stops, fallback, expires_at` | 计划引擎。模板绑定允许字段、适用条件和回退。有权批准的对象是确定的目标集合与版本，任一改变须重新预演 |
| `verification-record/v1` | `change_ref, effective_revision, checked_at, scope, required_checks, receipts, observed_results, business_checks, residuals, reviewer, decision` | 复核引擎。保留受影响项与必须保护的正常项。核对实际生效版本、时间和证据来源，缺一项不得自动关单 |
| `case-event/v1` | `tenant_id, case_id, seq, event_id, expected_revision, actor, reason_code, at, before_ref, after_ref, correlation_id` | 追加日志。与状态投影及待发事件同事务，按租户和事件 ID 幂等。回放只重建状态，不重放生产副作用 |

文件使用 `catchclaw.<名称>/v1` 形式的 `schema` 字段。S1 先定前三类、案件与事件，S2 增加变更和验证。所有机器格式独立于显示语言。租户、可访问区域和实际操作者来源于受信上下文，不能仅从报告或客户端参数取得。数据分类、过期与来源冲突必须传递到下游。

**四类事实分别存储**。任务策略说明应该允许什么，权限快照说明当前可做什么，运行轨迹说明尝试过什么，业务账本说明什么实际生效。每条关系用有效时点查询，补录记录保留原发生时间与入库时间。缺少委托主体、时间或条件时标记未知。没有任务用途表时先请求业务确认，不能按低使用频率自动收回权限。

## 案件与证据如何协同

1. **采集边界**。给每份授权输入记下范围、完整度、更新时间和来源健康。先执行驻留与字段策略，再落地必要数据。重复页去重，失败批次不能推进已完成游标。全量对账和增量消费并行时按来源修订排序，旧事件进入历史。
2. **识别和分派**。只有业务授权表和生效范围均完整、条件可比时才判断权限多余或业务缺权。评估分开记录 `verified/supported/missing/conflicted` 与 `satisfied/violated/unknown/constrained`。配置层已证实过权，不推断发生过越权交易。已发生后果优先响应，高影响缺证优先调查。案件严重性不按重复告警数量加总。
3. **修复预演**。求出受影响集合和依赖该配置的正常业务集合。冻结版本和必需流程，生成有界变更。校验应允许、应拒绝、审批条件、受保护业务和变更窗口。若任一依赖未知则缩小范围或要求人工复核。方案只可输出受审模板允许的字段，无任意脚本。
4. **审批与执行**。申请、审批、执行、复核按租户策略分权。审批绑定目标、变更摘要、版本、时限和业务范围。生产变更由企业已有通道执行。每个目标有独立操作 ID，超时后先对账。不能确认既往执行结果时禁止盲重试。分批失败停止下一批，恢复方案也需授权。
5. **独立复核**。回读受影响部署和正常依赖，核对批准版本及实际策略。读取变更后的业务用例与来源证明，交由验证器逐声明裁决。只有全部必需项满足、业务健康、证据足够新且无未决异议时，才允许受权复核人关闭。外部报告与本地受控复算保留各自信任上限。

| 原状态与事件 | 结果 | 不变量 |
|---|---|---|
| 新信号 | `triage` → `confirmed` 或 `dismissed` | 误报保留依据、审阅人和复核时间，证据不足留在待核实 |
| 已确认并认领 | `assigned` → `in_review` | 未知责任人转平台队列，不能静默丢弃 |
| 方案获批且外部系统已受理 | `in_progress` | 版本不符、审批过期或依赖扩大退回评审。草稿和批准本身不表示执行 |
| 变更实施或人工声明完成 | `pending_verification` | 部分成功按子项记录，主单仍待复核。证据缺失增加 `needs_evidence` 标记但不降低原风险 |
| 全范围复测完成、复核人确认 | `verified_closed` | 不得用告警消失、工单关闭、单独的 `ACCEPT` 或过期收据替代。历史损害留给独立事件处理 |
| 临时控制、风险接受 | `mitigated` 或 `accepted_until` | 记录补偿措施、范围、批准人和到期日，二者不计入已修复。到期或范围失效返回核实 |
| 同根因在关闭后再现 | `triage`，增加处置轮次 | 保留所有历史验证记录，关联触发的授权、配置或行为变化 |

### 时间与可复现性

保留原格式运行 ID、完整包摘要、时间及原始签名。另设可比较的语义指纹，覆盖规范声明、控制、验证器与版本、适用策略、主体约束、相关事实、来源等级和时效判断。不能只删顶层时间字段，也不能修改原有签名格式。导入时间、显示语言和无关观测不应影响语义。真实观察时间、授权到期和新增相关反证必须使对应判断重新计算。缺少稳定事实来源或时效边界时不缓存。

先计算一次不可变快照摘要，按组件、控制、类型和声明提示建立候选索引。影响计算既追踪上次使用的项，也追踪可能加入该范围的新事实。新增反证、策略收紧、授权到期、删除与未知来源都进入差分测试。缺边或无法证明完备时全量执行。按[查询与增量计算](README.md#index)先验证索引选取范围，再将增量判定与全量并行对照。确认一致后另行验收结果复用。出现关键漏判立即停用缓存并全量复核。

## 检查任务与外部证据的交接

[主动派发](README.md#dispatch)和[外部确认](README.md#external)是下一轮设计。当前 [入口核对](../../go/internal/enterprise/perimeter/discover.go)只读已有合成材料，[工作台](../../go/internal/enterprise/workbench/http.go)只读报告。新能力按以下边界接入。

| 责任 | 记录与约束 | 失败与恢复 |
|---|---|---|
| 后台计划 | 保存范围、触发依据、授权期限、检查项、证据窗口、接收方和交接期限。按本轮应查对象登记覆盖分母 | 暂停或重启后按持久记录恢复。未收到确认时先查原任务状态。撤权后停止相关派发和读取 |
| 证据提供方 | 受控连接器和独立监测服务分别返回来源归属、对象绑定、观测时点、可用时点、覆盖状态和原件引用 | 同一来源的转发件保留共同出处。旧版本、重复、迟到或冲突的回执单独标注，缺少独立性时保留待核 |
| 资产与来源核对 | 对登记清单和获准外部记录双向对账。外部独有记录保留来源内标识和待认领状态，确认归属后再关联正式部署 | 错归更正保留历史。路由换绑后重新核定，旧案和旧回执保留在原绑定上。没有回执时显示盲区 |
| 风险判断与交接 | 复用[来源覆盖](../../go/internal/enterprise/sourceview/source.go)和[修复复核](../../go/internal/enterprise/perimeter/verify.go)。处置项引用案件与修订，分别追踪执行回执、责任人接收和业务复核 | 同一修订重试只更新一项。责任人拒收转派。外部工单已关闭而复核缺证时保持待核并说明分歧 |

先在合成范围验收授权到期、回执乱序、独立来源失联、归属更正和原案重开。现场接入使用独立只读契约。现有 v1 清单与只读浏览器接口单独回归。

## 接口和部署演进

- **本地**。现有 `risk import / inventory / assess / show / plan / correlate / verify` 处理合成导出。`plan` 生成预演草稿。`verify` 会记录复核结果，`--close` 还要求证据齐备和独立复核人。CRM 台账状态为 `open`、`pending_verification`、`verified_closed`。工作台显示来源报告中的结论和复核建议，实际关单需从相应台账核对。[复核入口](../../go/internal/cli/risk_verify.go) · [状态转换](../../go/internal/enterprise/ledger/verification.go)
- **持久化**。S1 单写者、本地受限目录、追加事件和原子快照，启动校验尾记录并可由日志重建。S3 PostgreSQL 存目录、关系、案件修订、发件箱和游标，区域对象存储保留受控材料，使用租户复合键和数据库策略双重隔离。按批迁移先演练、核对数量与语义摘要，再切换单一写入方。失败冻结写入，回放新增事件核对后恢复旧版本。不可逆迁移须有备份恢复路径。
- **API**。建议 `POST /v1/imports`、`GET /v1/cases`、`POST /v1/cases/{id}/plans`、`POST /v1/plans/{id}/approvals`、`POST /v1/cases/{id}/verifications` 与 `POST /v1/cases/{id}/transitions`。异步响应返回操作引用。写请求使用 `Idempotency-Key` 与适用的 `If-Match`。相同键不同请求报冲突，旧修订报前置条件失败，事件有去重标识和递增版本。审核人与调用主体来自服务端鉴权。业务状态不依赖 HTTP 文案。
- **分权**。观察员只读脱敏材料。案件负责人提案，业务审批人核对必要功能，独立执行身份接收已批准任务，复核人看证据关单。平台管理员只管租户和运行配置，未获数据授权时不能读取原文。AI 助手只能在授权资料内生成带引用的草案。无模型、无外网情况下仍能执行确定性流程。
- **兼容**。现有 `schemas/` 一些结构禁止额外字段。对历史格式做原样读取，新字段或枚举先验证老读者能否接受。必要时升主版本并提供独立转换工具，保留原件和转换关系。每次升级测试上一受支持版本读取、导出、回滚、离线签名验证及多语言一致性。
