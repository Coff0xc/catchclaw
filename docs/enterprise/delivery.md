# W01–W30 原工作包与阶段门槛

[计划首页](README.md) · [工程能力](capabilities.md) · [风险覆盖表](risks.md) · [全球企业要求](global-requirements.md) · [演示用例](crm-pilot.md)

**当前开工顺序见[风险工作台路线](README.md#roadmap)。** 原 W01–W13、W24 的业务核对和 W26 的历史查询已交付，W15 正在等待现场材料。暂缓项见[恢复条件](README.md#backlog)。下文保留原始时间估算、前置关系、能力和风险编号，供历史 Issue 与设计引用。

**W01–W04 的原始拆分**

1. `chore: restore the quality gate`。对照 [b6313cf 的 CI](https://github.com/Coff0xc/catchclaw/actions/runs/50974355456) 修复 7 条拼写、13 条 staticcheck、1 条 unused，保持行为不变。
2. `test: distinguish imported and locally evaluated evidence`。在 [examples_test.go](../../go/pkg/catchclaw/acceptance/examples_test.go) 保留测试控制的直接加载路径，通过 CI 的 CLI 冒烟检查验证四例外部导入。CLI 预期与直接加载预期分开保存。见 [S0 断言](crm-pilot.md#s0)。
3. `fix: exercise strict acceptance with local evaluation`。使用 Go 集成测试从原始合成配置生成观测，通过严格策略求值、签署、验签和门禁。公开 CLI 用统计样例演示同一流程。生产环境本地证据的绑定条件在 [W03](#w03) 处理。将 [README](../../README.md) 和 [示例](../../examples/acceptance/README.md) 与已验证行为对齐。
4. `test: specify claim scope and language invariants`。先写冲突、缺证、多语言与跨范围回归，再拆 W02–W04 的实现。每个独立提交需有可解释的测试结果。

**每项完成定义**　接口、错误语义和证据来源有记录。正常、异常、缺证、冲突、修复、复发适用用例均通过。新增字段具备兼容、权限、脱敏与翻译测试。给出开关、迁移或回退办法。没有可验证输入的集成继续标为实验性，不能仅凭静态映射宣称已支持。

## 工作包索引

[S0 修复可信基线](#s0) · [S1 只读资产与首张风险单](#s1) · [S2 修复建议与独立复核](#s2) · [S3 多团队与第二种平台](#s3) · [S4 扩大风险类型与受控执行](#s4) · [S5 跨区域运营与持续优化](#s5)

技术编号链接到对应的能力分组，风险编号链接到完整复核条件。每一阶段默认继承上一阶段的交付门槛。表内前置项描述开发依赖，方便在不接生产数据时提前做接口原型。

<a id="s0"></a>

## S0　修复可信基线 · 第 1–2 周

先合并 W01 的最小修复。W02、W03、W04 可以并行，W05 整合。

**退出条件**　CI 全绿，来源区别可复现，旧格式可读，重放与语言一致。未达标只允许合成数据迭代。

<a id="w01"></a>

### W01　修复验收示例与 CI

**主责**　核心　·　**前置**　无　·　**落点**　cli/accept.go、acceptance/examples_test.go、examples/acceptance、ci.yml

先单独修复 lint。再给同一配置建立外部导入与受控本地复算两组测试，在测试目录中由验证器实际读取并求值。收窄示例中的配置声明。

**验收**　四个导入案例断言双轴、处置和退出码，另有本地严格通过案例。未签名文件不能自称 local。

**能力**　[K-A1](capabilities.md#group-a)

<a id="w02"></a>

### W02　统一证据范围与隔离

**主责**　核心　·　**前置**　[W01](#w01)　·　**落点**　acceptance/index.go、relevance.go、receipt.go、verifier/verifier.go

先写同组件不同控制、多声明提示、无标识、重复项矩阵，再统一适用函数和只读索引。把包摘要移出逐声明循环。

**验收**　内建验证器与冲突检查引用同一集合。旧数据变更有逐条原因，恶化项不被覆盖率隐藏。

**能力**　[K-A2](capabilities.md#group-a)

<a id="w03"></a>

### W03　绑定计划、签发人与原始语义

**主责**　核心　·　**前置**　[W01](#w01)　·　**落点**　acceptance/plan.go、attestation、cli/accept.go、presentation

重算计划身份并核对实际 Overlay，分开实现签名有效性与信任授权。严格模式绑定主体、策略、已接受基线和候选证据。另加旁路原因码与类型参数。

**验收**　错误主体、过期授权、错包或不匹配计划被拒。演示模式明示限度，历史签名与正文不变。

**能力**　[K-A3](capabilities.md#group-a) [K-A4](capabilities.md#group-a) [K-H01](capabilities.md#group-h)

<a id="w04"></a>

### W04　格式和语言契约测试

**主责**　质量　·　**前置**　[W01](#w01)　·　**落点**　acceptance/inventory.go、schemas、i18n、ci.yml

修复 SPDX 2.3 识别。把现有九种文档加入 Schema 正反测试，新增消息键与参数校验，CLI 先提供中英相同样例。

**验收**　SPDX-2.3 自制样本和现有 CycloneDX 正常。未知版本有解释。伪本地化、复数与缺键测试可离线运行。

**能力**　[K-F1](capabilities.md#group-f) [K-B1](capabilities.md#group-b) [K-H02](capabilities.md#group-h)

<a id="w05"></a>

### W05　建立可重复计算基准

**主责**　核心　·　**前置**　[W02](#w02) [W03](#w03)　·　**落点**　acceptance/engine.go、profile.go、verification、测试基准

在新结果旁记录逐声明语义指纹，保留原有运行身份。提交固定时钟重放样例和 BuildProfile 基准。

**验收**　时间变化和无关证据不影响可比结论，相关反证、配置或信任变化触发复核。记录 100/1000 条证据和 1/10/50 声明的耗时及分配。

**能力**　[K-E1](capabilities.md#group-e)

<a id="s1"></a>

## S1　只读资产与首张风险单 · 第 3–4 周

先只接合成目录、任务授权和有效权限导出。以最小的三实例关系验证归属与分派。 [简体中文离线演示](../../examples/enterprise/crm/README.zh-Hans.md)覆盖导入、风险评估、台账和恢复。

**退出条件**　空目录可重复得到同一根因和两个受影响子项，断网运行且断流不误关。缺授权分母只输出调查项。

<a id="w06"></a>

### W06　来源登记、导入注册与驻留

**主责**　接入　·　**前置**　[W02](#w02) [W04](#w04)　·　**落点**　ingest、adapters、schemas、examples/enterprise

定稿 source-run、observation。先写目录、任务授权和有效权限三个本地导出适配器，保留来源和完整性，再桥接已有报告。入口检查数据类别与区域。

**验收**　同一批重放不重复。未知格式、半页数据、越区目的地、伪造租户各自有明确状态。

**能力**　[K-F6](capabilities.md#group-f) [K-G01](capabilities.md#group-g) [K-G02](capabilities.md#group-g) [K-H03](capabilities.md#group-h)

<a id="w07"></a>

### W07　建立部署与所有者目录

**主责**　接入　·　**前置**　[W06](#w06)　·　**落点**　inventory、acceptance/overlay.go 的单向投影

定义 asset-snapshot，区分逻辑资产和部署，登记可信别名、负责人和生效区间。构建按时点查询的内存关系。

**验收**　同名跨租户不合并，人员离职转待认领，历史部署可追溯。目录覆盖分母和未接入来源分开。

**能力**　[K-G03](capabilities.md#group-g) [K-G04](capabilities.md#group-g)

**场景**　[R-A1](risks.md#area-a) [R-A2](risks.md#area-a)

<a id="w08"></a>

### W08　比较业务用途与有效权限

**主责**　核心　·　**前置**　[W05](#w05) [W07](#w07)　·　**落点**　exposure、inventory、CRM 用例

先实现本地授权矩阵与条件匹配端口。以 CRM 三实例对照，外部授权系统只通过可选客户端接入。

**验收**　定位两处过权，保留一个正常审批写入依赖。缺用途表或授权条件时报告未知，不按未使用推断违规。

**能力**　[K-G05](capabilities.md#group-g) [K-G06](capabilities.md#group-g)

**场景**　[R-B1](risks.md#area-b) [R-C2](risks.md#area-c)

<a id="w09"></a>

### W09　归并风险并分派责任

**主责**　核心　·　**前置**　[W08](#w08)　·　**落点**　risk、baseline 结果适配器

定义 risk-case。保留上游发现引用，按稳定控制与共享根因归并，逐部署记录状态、影响、负责人及核实优先级。

**验收**　两个过权子项合为一单，另一根因不并。断流和范围缩小时旧单保持开放，输出补证理由。

**能力**　[K-G07](capabilities.md#group-g) [K-G08](capabilities.md#group-g)

**场景**　[R-P2](risks.md#area-p)

<a id="w10"></a>

### W10　本地台账和首个可演示版本

**主责**　平台　·　**前置**　[W09](#w09)　·　**落点**　store、workflow、cli、i18n、distribution

定义 case-event，单写者幂等日志、恢复和快照。接通拟议 import、assess、show，发布离线资料和两种语言的示例。

**验收**　空目录导入至风险单全程断网。进程中断可恢复，重复输入不重复派单，输出不含敏感原文。

**能力**　[K-G09](capabilities.md#group-g) [K-H04](capabilities.md#group-h)

<a id="s2"></a>

## S2　修复建议与独立复核 · 第 5–8 周

W11 与 W12 并行，随后 W13–W15。先交付本地草案和本地复测，外部系统由客户控制。

**退出条件**　CRM 正反用例全部通过，跨机离线重算，例外过期可重开。若无获准客户数据，标记为实验室结果。

<a id="w11"></a>

### W11　修复预览和业务保护

**主责**　核心　·　**前置**　[W10](#w10)　·　**落点**　remediation、risk plan、CRM 期望文件

定义 change-plan，先实现声明式只读绑定模板，比较全局收紧与按任务拆分两种方案。预演所有依赖方的正反用例。

**验收**　全局收紧因售后回归不可批准。正确方案只改变两个绑定。变更前置版本过期须重新规划。

**能力**　[K-G10](capabilities.md#group-g) [K-G11](capabilities.md#group-g)

<a id="w12"></a>

### W12　关联审批、工具事件和业务结果

**主责**　接入　·　**前置**　[W08](#w08)　·　**落点**　adapters/otel、verification、verifier/approval

支持最小化工具事件导出、审批和业务账本。按主体、对象、操作、时间与任务核对。将配置启用、批准有效、实际先批准后执行分成声明。

**验收**　事后批准、对象不匹配、无关联键、账本缺失和有效批准各有不同结果。采样缺失不视作无操作。

**能力**　[K-C2](capabilities.md#group-c) [K-C3](capabilities.md#group-c)

**场景**　[R-K1](risks.md#area-k) [R-N1](risks.md#area-n)

<a id="w13"></a>

### W13　回读、复核与复发

**主责**　核心　·　**前置**　[W11](#w11) [W12](#w12)　·　**落点**　verification、risk、risk verify

定义 verification-record，增加独立回读和验收编排、子项聚合与受权关闭。变更后同控制漂移重开。

**验收**　匹配版本的应允和应拒用例均通过方可建议关闭。缺一项挂起。复发保留旧轮次与关联证据。

**能力**　[K-G12](capabilities.md#group-g) [K-G13](capabilities.md#group-g)

**场景**　[R-P3](risks.md#area-p)

<a id="w14"></a>

### W14　例外与事件分流

**主责**　平台　·　**前置**　[W09](#w09) [W13](#w13)　·　**落点**　risk、workflow、审计事件

实现误报、风险接受、临时缓解、到期与复审。事件处置在独立引用下跟踪。S2 从客户现有审批流程导入已授权的回执，核对申请人、审批人和授权范围。两人相同或身份不可核实时，例外不生效。

**验收**　冻结时钟越过截止日自动恢复核实。身份变更使旧审批待复核，修复控制不会关闭关联事件。

**能力**　[K-G14](capabilities.md#group-g)

**场景**　[R-P1](risks.md#area-p)

<a id="w15"></a>

### W15　独立复核与交付试点

[#43](https://github.com/Coff0xc/catchclaw/issues/43) 已交付离线包与只读 CRM 工具。[现场验收](README.md#pilot)仍需获准来源、真实配对工时和 30 天随访。

**原主责**　质量　·　**原前置**　[W13](#w13) [W14](#w14)　·　**落点**　verification/export、i18n、离线测试

打包计划、最小披露证据、版本、时刻、必要收据与审阅说明。第二台机器独立重跑并对账，形成单租户安装手册。

**验收**　无网重算一致。缺原件时标明只可核对的范围。保全与删除流程留痕，真实数据需客户授权及 S2 准入。

**能力**　[K-A5](capabilities.md#group-a) [K-F3](capabilities.md#group-f) [K-H15](capabilities.md#group-h)

<a id="s3"></a>

## S3　多团队与第二种平台 · 第 9–13 周

接入团队先做 W16，平台团队独立开展 W18。W17 产出影响集合，W19 连接审批。先交付 W20 的一个真实数据源。

**退出条件**　试点目标是两个来源、一次无发版变更、一张可审阅工单及一份独立复核记录。租户、审计、恢复或语言门槛缺一则收缩到单租户。

<a id="w16"></a>

### W16　接入第二平台并持续对账

**主责**　接入　·　**前置**　[W15](#w15)　·　**落点**　adapters、ingest、drift、evidence/redact.go

选一家试点使用的平台，将目录、工具契约和脱敏轨迹对照。实现增量断点、周期性全量对账、字段筛选与失效来源提示。

**验收**　演示一次无发版的权限变化，一次来源中断，一次退役仍有活动。新建和丢失字段有兼容记录。

**能力**　[K-C1](capabilities.md#group-c) [K-C4](capabilities.md#group-c) [K-C5](capabilities.md#group-c) [K-G15](capabilities.md#group-g)

**场景**　[R-A3](risks.md#area-a) [R-C1](risks.md#area-c) [R-F2](risks.md#area-f)

<a id="w17"></a>

### W17　影响路径与补证任务

**主责**　核心　·　**前置**　[W16](#w16)　·　**落点**　inventory/impact、verification、risk

按依赖反向查找受影响实例，展示变化原因。将可覆盖多个控制的材料合并为补证任务，显示剩余未知项。

**验收**　共享身份变化找全关联项。缺边时扩大范围，循环依赖能终止。仅建议重验，仍用全量作最终判断。

**能力**　[K-E2](capabilities.md#group-e) [K-E4](capabilities.md#group-e)

**场景**　[R-B2](risks.md#area-b)

<a id="w18"></a>

### W18　私有 API、身份和处置工作台

**主责**　平台　·　**前置**　[W15](#w15)　·　**落点**　service、store、pkg/catchclaw/risk、web

拆成四条交付线。① 租户数据层、密钥与单区恢复 ② OIDC、SCIM 与角色 ③ 版本 API 和 SDK ④ 本地化资产、处置、变更和审计界面。前三项先通过隔离测验。

**验收**　跨租户访问被拒。退组后缓存和后台任务失权。完成一次同区备份恢复，核对案件、证据引用和撤权记录，已撤销权限不能因恢复重新生效。CLI、API、Web 语义一致。键盘、RTL 与中文导出可用。

**能力**　[K-G17](capabilities.md#group-g) [K-G18](capabilities.md#group-g) [K-H06](capabilities.md#group-h) [K-H07](capabilities.md#group-h) [K-H08](capabilities.md#group-h) [K-H09](capabilities.md#group-h) [K-H12](capabilities.md#group-h)

<a id="w19"></a>

### W19　企业审批和审计通路

**主责**　平台　·　**前置**　[W17](#w17) [W18](#w18)　·　**落点**　workflow、service/audit、service/authn

先写事务发件箱和审计，再接一个企业工单或 PR 草稿与 SIEM。按客户需要接 SAML 代理。展示最终门禁、阻断原因与补证清单。

**验收**　重复回调只产生一次状态变化，投递中断可补发。本地审计失败停止写入。外部工单不能直接关单。

**能力**　[K-F2](capabilities.md#group-f) [K-G16](capabilities.md#group-g) [K-H10](capabilities.md#group-h) [K-H11](capabilities.md#group-h)

<a id="w20"></a>

### W20　数据边界与记忆隔离

**主责**　接入　·　**前置**　[W16](#w16) [W18](#w18)　·　**落点**　exposure、adapters、数据隔离夹具

先核对源 ACL 与检索权限，再扩到撤权传播、数据分类与路由、记忆范围。首个数据源先用已获准快照。

**验收**　双租户同文档名、撤权滞后、备用路由与错区均有期望值。仅可访问时不宣称已有外发。

**能力**　[K-G19](capabilities.md#group-g)

**场景**　[R-E1](risks.md#area-e) [R-E2](risks.md#area-e) [R-F1](risks.md#area-f) [R-F3](risks.md#area-f) [R-G1](risks.md#area-g)

<a id="s4"></a>

## S4　扩大风险类型与受控执行 · 第 4–6 个月

分供应链、评测、业务控制三条线。首个受控动作依赖全部三条线的相关验证，执行能力可独立停用。

**退出条件**　已声明支持的版本和语言均附复测样例。演练证明审批失效、回读中断和业务回归都能停下。没有批准的客户执行渠道时保留只读。

<a id="w21"></a>

### W21　供应链与运行环境

**主责**　接入　·　**前置**　[W17](#w17) [W20](#w20)　·　**落点**　acceptance/inventory.go、imports.go、verifier、adapters

按模型与数据集、组件别名、声明主体、VEX、构建来源分别提交契约。对照批准部署模板与当前环境。

**验收**　同名不同版本、来源未证实、跨环境绑定可区分。一个共享组件有完整受影响清单和升级后复核。

**能力**　[K-B2](capabilities.md#group-b) [K-B3](capabilities.md#group-b) [K-B4](capabilities.md#group-b) [K-B5](capabilities.md#group-b) [K-B6](capabilities.md#group-b)

**场景**　[R-H1](risks.md#area-h) [R-H2](risks.md#area-h) [R-H3](risks.md#area-h) [R-I1](risks.md#area-i) [R-I3](risks.md#area-i)

<a id="w22"></a>

### W22　评测生产方和跨语言样本

**主责**　接入　·　**前置**　[W16](#w16) [W20](#w20)　·　**落点**　adapters、acceptance/producer_adapters.go、fixtures

分别为 promptfoo、PyRIT、AI-Infra-Guard、Inspect 增补或实现适配器。冻结语义映射，批准的脱敏失败样本转回归集。

**验收**　缺评分器、零执行和未映射项不提升证据。翻译样本不增加独立簇。每个标为支持的版本有可再分发的契约样例。

**能力**　[K-D1](capabilities.md#group-d) [K-D2](capabilities.md#group-d) [K-D3](capabilities.md#group-d) [K-D4](capabilities.md#group-d) [K-C6](capabilities.md#group-c) [K-H05](capabilities.md#group-h)

**场景**　[R-D1](risks.md#area-d) [R-D3](risks.md#area-d)

<a id="w23"></a>

### W23　评测可比性及执行约束

**主责**　核心　·　**前置**　[W21](#w21) [W22](#w22)　·　**落点**　statistics、drift、verifier、adapters/policy

锁定模型、采样、语言和评分器版本，分层回放。接入已有策略测试结果，核实业务接收端实际执行的限制。

**验收**　评分器变化标不可直接比较，低样本组不能被总分掩盖。合成非法参数会被业务层拒绝，合法任务仍可完成。

**能力**　[K-D5](capabilities.md#group-d) [K-D6](capabilities.md#group-d) [K-G20](capabilities.md#group-g)

**场景**　[R-D2](risks.md#area-d) [R-I2](risks.md#area-i) [R-L1](risks.md#area-l)

<a id="w24"></a>

### W24　多 Agent、业务后果和可用性

[#52](https://github.com/Coff0xc/catchclaw/issues/52) 已交付操作、尝试和交易核对。见[行为分析](README.md#behavior)与[合成验收](roadmap-acceptance.md)。下列扩展按业务依赖和观测条件复评。

**原主责**　核心　·　**原前置**　[W19](#w19) [W20](#w20)　·　**落点**　inventory、exposure、verification

分别交付委托链身份与权限交集、业务幂等与审批预览、费用与步数预算、隔离故障演练。每一项独立开关与失败样例。

**验收**　转委派不扩大批准范围，重复消息未造成重复业务效果，未核对的效果保持未知。成本与隔离恢复满足预置业务目标。

**能力**　[K-G21](capabilities.md#group-g) [K-G22](capabilities.md#group-g)

**场景**　[R-B3](risks.md#area-b) [R-C3](risks.md#area-c) [R-J1](risks.md#area-j) [R-J2](risks.md#area-j) [R-J3](risks.md#area-j) [R-K2](risks.md#area-k) [R-K3](risks.md#area-k) [R-M1](risks.md#area-m) [R-M2](risks.md#area-m) [R-M3](risks.md#area-m)

<a id="w25"></a>

### W25　受控执行和应急恢复

**主责**　平台　·　**前置**　[W19](#w19) [W23](#w23) [W24](#w24)　·　**落点**　workflow、service、verification

只接客户已批准的一种可逆模板和现有执行系统。先影子模式，再按白名单分批。支持暂停、人工接管、回读和恢复。

**验收**　过期批准、自批、版本冲突和越界目标均阻断。超时先对账，失败能停，恢复有独立授权，无客户批准时仅交付演练。

**能力**　[K-G23](capabilities.md#group-g) [K-G24](capabilities.md#group-g)

**场景**　[R-N2](risks.md#area-n)

<a id="s5"></a>

## S5　跨区域运营与持续优化 · 第 7–12 个月

W26–W29 分别评估投入产出，W30 最后决定是否启用模型辅助。

**退出条件**　按合同选择实际可交付的区域、语言和控制包。升级、容灾、撤权、退出迁移有演练数据。未达标项不进入支持矩阵。

<a id="w26"></a>

### W26　策略归因与增量复核

[#54](https://github.com/Coff0xc/catchclaw/issues/54) 已交付历史查询和全量对照。[#80](https://github.com/Coff0xc/catchclaw/issues/80) 继续跟踪退款流在新副本和不同存储上的尾延迟。见[查询与增量计算](README.md#index)。

**原主责**　核心　·　**原前置**　[W17](#w17) [W23](#w23) [W25](#w25)　·　**落点**　acceptance、inventory/impact、verification/cache

同一证据分别应用新旧策略。先输出差异，再以全量作为基准比对受影响集，最后小范围启用结果复用。

**验收**　所有标注关键项零漏判。对新反证、到期、策略变化和不完整索引退回全量。测量节省时间及缓存成本。

**能力**　[K-E5](capabilities.md#group-e) [K-E6](capabilities.md#group-e) [K-E3](capabilities.md#group-e)

<a id="w27"></a>

### W27　独立审阅与分发

**主责**　接入　·　**前置**　[W15](#w15) [W19](#w19) [W25](#w25)　·　**落点**　challenge、mcpserver、distribution

将质疑绑定到具体事实和复核人。增加受权只读 MCP 视图，可选将最小披露包按制品摘要关联到客户 OCI 仓库。

**验收**　重导入无关材料不能消除质疑。只读接口不能执行和批准。同名标签切换时不会取错报告。

**能力**　[K-A6](capabilities.md#group-a) [K-F4](capabilities.md#group-f) [K-F5](capabilities.md#group-f)

<a id="w28"></a>

### W28　治理与行业控制包

**主责**　治理　·　**前置**　[W20](#w20) [W23](#w23) [W24](#w24)　·　**落点**　risk、policy packs、复审日历

分开交付知识来源与记忆留存、分组质量与人工兜底、用途和供应商复核、事件影响及纠正措施。按合同选择首个地区行业组合。

**验收**　每个控制有范围、负责人、时限和人工判断出口。到期转复核，未知组不被显示为合规。

**能力**　[K-G25](capabilities.md#group-g)

**场景**　[R-E3](risks.md#area-e) [R-G2](risks.md#area-g) [R-G3](risks.md#area-g) [R-L2](risks.md#area-l) [R-L3](risks.md#area-l) [R-N3](risks.md#area-n) [R-O1](risks.md#area-o) [R-O2](risks.md#area-o) [R-O3](risks.md#area-o)

<a id="w29"></a>

### W29　区域扩展与商业交付

**主责**　平台　·　**前置**　[W18](#w18) [W19](#w19) [W25](#w25)　·　**落点**　service/ops、离线介质、客户交接包

同区高可用、分区恢复、升级回退、客户支持和数据退出。跨区域只发可关闭的批准汇总。

**验收**　故障切换与回放无重复执行，恢复时间和数据损失有实测记录。客户要求未达标则限制部署声明。

**能力**　[K-G26](capabilities.md#group-g) [K-H13](capabilities.md#group-h) [K-H14](capabilities.md#group-h)

<a id="w30"></a>

### W30　建议辅助与社区维护

**主责**　质量　·　**前置**　[W26](#w26) [W27](#w27) [W28](#w28) [W29](#w29)　·　**落点**　remediation、评测集、贡献指南

将已复核且获准的脱敏用例整理为模板测试。小范围试用带证据引用的模型草稿，与无模型基线对比。

**验收**　错误引用、敏感字段、过宽改动可拦截。仅在质量和处置时间达标时保留。关闭模型仍可完整处置。

**能力**　[K-G27](capabilities.md#group-g)
