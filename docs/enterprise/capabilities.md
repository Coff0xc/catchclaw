# 技术能力分工与原子复刻清单

[计划首页](README.md) · [架构契约](architecture.md) · [开发顺序](delivery.md) · [上游来源与许可线索](upstreams.md)

这里的“原子复刻”指用**独立代码实现可观察的最小行为**。一次只实现一项输入、输出和失败边界，保留上游来源与测试依据。不会把外部扫描器、控制台或工作流系统整体搬进 Go 内核。下列 78 项是开发清单，列为“补强”的已有部分基础。表中的包名含拟议目录，以[代码布局](architecture.md#packages)为准。

| 选择 | 数量 | 团队负责什么 | 边界 |
|---|---:|---|---|
| 自研 | 32 | 资产语义、权限偏差、案件归因、审批约束、验证关闭、驻留与隐私策略 | 外部项目仅作设计参考。最终结果由本项目的规则和责任人决定 |
| 复刻 | 10 | 看懂上游的单一行为，编写独立契约和 Go 实现 | 不依赖原系统运行，不导入原代码。每次升级跑差异用例 |
| 兼容 | 16 | 读取固定版本的公开格式或协议子集，保留未知项与损失信息 | 不隐式取得生产方的执行权限或信任等级 |
| 集成 | 15 | 通过受支持的库、客户现有服务或可选工具委托成熟机制 | 包装超时、可用性、版本与失败语义。重组件保持可选 |
| 测试 | 5 | 借鉴用例组织、验证方法或使用测试引擎 | 默认使用自有合成样本，测试依赖不进入核心发行包 |

**读表**　`K-` 是工程能力，`R-` 是[风险场景](risks.md)，`W` 是工作包，`U` 是本次查阅的上游文件。K-A1 至 K-F6 延续验收内核相关能力，K-G 和 K-H 分别补足处置与企业运营。参考文件仅支持对应的设计输入，右侧验收条件为 CatchClaw 自己的要求。

[A 证据与信任](#group-a) · [B 清单与供应链](#group-b) · [C 工具与行为证据](#group-c) · [D 评测与可比性](#group-d) · [E 变更影响与重验](#group-e) · [F 扩展与交付](#group-f) · [G 企业风险与修复](#group-g) · [H 全球化和企业运行](#group-h)

## 哪些机制适合独立复刻

| 机制 | 借鉴和实现的最小部分 | 刻意留在边界之外 |
|---|---|---|
| K-D5 可比性 | 从 Agent Assure 借鉴先比较场景等价性，再对比过程结果。锁定样本、评分器与版本 | 不复制其完整评审格式 |
| K-E2 反向依赖 | 从 GUAC 借鉴限定边和查询深度，从 bazel-diff 借鉴变更集传播。先用 Go 邻接表 | 不依赖图数据库，不拿存量执行 DAG 表示企业关系 |
| K-E3 结果复用 | 分开维护可复用计算键与不可变输出引用 | 不复用已过期的授权或跨租户结果 |
| K-E4 补证排序 | 借鉴 OR-Tools 的集合覆盖模型，先按单位成本新增覆盖做确定性贪心选择 | 不嵌入求解器，不保证全局最优，不用排序改变门禁 |
| K-F6 适配器 | 借鉴多格式编目与独立的合约测试。版本、特征、歧义和错误分别建模 | 不加载任意第三方代码 |
| K-G01/G15 任务对账 | 借鉴 controller-runtime 的期望状态、重新排队与退避。同步器只读，断点提交游标 | 不要求部署 Kubernetes，不把集群权限交给采集器 |
| K-G03 资产归属 | 借鉴 Backstage 实体引用和团队关系。外部标识加命名空间，重名只提示 | 不以名字相似度自动合并资产 |
| K-G10 差异生成 | 借鉴 Kyverno 的条件与变更列表。按可信模板生成白名单字段差异 | 不复刻准入控制器，不在预览中执行变更 |
| K-G16 审批队列 | 借鉴 Renovate 的待批准分组、DefectDojo 的重复项归并。审批绑定具体计划版本 | 不照搬平台权限，工单状态不得直接修改风险结论 |

<a id="group-a"></a>

## A　证据与信任

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-A1 双轨样例**<br>`cli/accept` | 补强 · 测试<br>[U01](upstreams.md#u01) | 同一配置的导入件与本地复算件 → 两组带来源的 CLI 期望 | strict 下导入件证据不足，本地复算合格后才通过，四例核对双轴和退出码 | S0 [W01](delivery.md#w01) |
| **K-A2 证据归属**<br>`acceptance/index` | 补强 · 自研<br>[U01](upstreams.md#u01) [U03](upstreams.md#u03) | 组件、控制项、声明提示与证据类型 → 逐声明可用集及排除原因 | 同组件两控制互不串用，冲突检查和验证器拿到同一集合 | S0 [W02](delivery.md#w02) |
| **K-A3 计划绑定**<br>`acceptance/plan` | 补强 · 自研<br>[U05](upstreams.md#u05) [U24](upstreams.md#u24) | 计划、策略、实际 Overlay → 经一致性校验的运行上下文 | 同一版本可重放，计划内容或实际信任配置不符时明确报错 | S0 [W03](delivery.md#w03) |
| **K-A4 签发人授权**<br>`attestation` | 补强 · 自研<br>[U04](upstreams.md#u04) [U01](upstreams.md#u01) | 签名、信任配置、主体与角色 → 有效性和授权两项独立结论 | 合法测试签名可在演示模式核验，正式发布只认授权角色和匹配主体 | S0 [W03](delivery.md#w03) |
| **K-A5 离线重算**<br>`verification` | 新增 · 自研<br>[U01](upstreams.md#u01) [U02](upstreams.md#u02) | 锁定的计划、规范证据、版本与完整档案 → 逐条重算与差异报告 | 断网重算得到同一语义结论，缺证时仅显示可验签并列出缺项 | S2 [W15](delivery.md#w15) |
| **K-A6 质疑闭环**<br>`challenge` | 补强 · 自研<br>[U02](upstreams.md#u02) [U03](upstreams.md#u03) | 质疑、目标收据、新增证据与复审记录 → 未解决或已复核及依据 | 重复导入和无关证据不消除质疑，复核必须引用相关变化 | S5 [W27](delivery.md#w27) |

<a id="group-b"></a>

## B　清单与供应链

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-B1 SPDX 识别**<br>`acceptance/inventory` | 补强 · 兼容<br>[U06](upstreams.md#u06) | SPDX 2.3 JSON → 带包标识和校验值的资产清单 | 官方示例可识别并提取包，未知主版本给出兼容范围 | S0 [W04](delivery.md#w04) |
| **K-B2 模型清单**<br>`acceptance/inventory` | 补强 · 兼容<br>[U23](upstreams.md#u23) | CycloneDX 机器学习组件与模型卡 → 模型、数据集引用及缺项 | 模型关联两个数据集可追溯，缺版本时不推断已锁定 | S4 [W21](delivery.md#w21) |
| **K-B3 资产对齐**<br>`acceptance/inventory` | 补强 · 兼容<br>[U10](upstreams.md#u10) [U23](upstreams.md#u23) | 同一制品的 Syft 导出和 AI-BOM → 稳定组件键与别名冲突 | 不同格式同一标识可对齐，同名不同版本保持分离 | S4 [W21](delivery.md#w21) |
| **K-B4 声明主体**<br>`acceptance/imports` | 补强 · 兼容<br>[U05](upstreams.md#u05) | in-toto Statement 的 subject 与 predicateType → 绑定制品的声明 | 多主体只关联摘要匹配的制品，未知谓词保留但不裁决 | S4 [W21](delivery.md#w21) |
| **K-B5 VEX 范围**<br>`acceptance/imports` | 补强 · 兼容<br>[U12](upstreams.md#u12) | OpenVEX 产品、版本、状态和依据 → 按产品限定的外部陈述 | 一个产品的状态不覆盖另一个版本，同一范围矛盾时送复核 | S4 [W21](delivery.md#w21) |
| **K-B6 构建来源**<br>`verifier` | 补强 · 集成<br>[U24](upstreams.md#u24) [U04](upstreams.md#u04) | 构建者、材料、制品摘要及经验证的证明 → 构建身份与来源符合性 | 仅摘要匹配时不宣称构建者可信，明确标出未满足约束 | S4 [W21](delivery.md#w21) |

<a id="group-c"></a>

## C　工具与行为证据

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-C1 工具契约**<br>`drift` | 补强 · 兼容<br>[U22](upstreams.md#u22) | 历史及候选 MCP 工具定义 → 参数、输出与描述分项差异 | 键顺序变化不触发参数变化，新增必填字段触发复核，描述单列 | S3 [W16](delivery.md#w16) |
| **K-C2 工具事件**<br>`adapters/otel` | 新增 · 兼容<br>[U07](upstreams.md#u07) | 已导出的 execute_tool span 与导出版本 → 脱敏的调用记录与关联键 | 同一调用只计一次，缺失关联键时进入待匹配状态 | S2 [W12](delivery.md#w12) |
| **K-C3 审批顺序**<br>`verifier/approval` | 新增 · 自研<br>[U03](upstreams.md#u03) [U07](upstreams.md#u07) | 调用、主体、时间与独立审批事件 → 按操作范围判断审批是否在先 | 配置相同的两个样本中，已批准和事后批准产生不同结论，缺链保留未知 | S2 [W12](delivery.md#w12) |
| **K-C4 轨迹缺口**<br>`adapters/trace` | 新增 · 兼容<br>[U13](upstreams.md#u13) [U07](upstreams.md#u07) | OpenInference 与 OTel 导出的父子关系和采样信息 → 已知覆盖范围与缺失段 | 父事件缺失可见，采样缺口不能解释为未发生外部操作 | S3 [W16](delivery.md#w16) |
| **K-C5 脱敏分享**<br>`evidence/redact` | 补强 · 自研<br>[U02](upstreams.md#u02) [U13](upstreams.md#u13) | 原始证据与字段许可清单 → 带来源引用的可分享副本 | 分享包不含会话原文或凭据，缺原件的接收者知道哪些项无法重算 | S3 [W16](delivery.md#w16) |
| **K-C6 线上回归**<br>`verification/fixtures` | 新增 · 兼容<br>[U14](upstreams.md#u14) | 经许可的脱敏失败轨迹与复核结论 → 可重复运行的回归样例 | 同类重试去重，变更模型配置后保留独立的基线分组 | S4 [W22](delivery.md#w22) |

<a id="group-d"></a>

## D　评测与可比性

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-D1 断言对齐**<br>`adapters/promptfoo` | 补强 · 兼容<br>[U17](upstreams.md#u17) | 用例、断言标识与评分结果 → 逐断言的证据映射 | 总体通过率高但指定断言失败时，失败单独可见，无映射的项保持未定 | S4 [W22](delivery.md#w22) |
| **K-D2 评分器绑定**<br>`adapters/pyrit` | 补强 · 兼容<br>[U08](upstreams.md#u08) | 导出行、评分器标识、语义方向及版本映射 → 带可解释得分方向的观察 | 无映射或评分器变化保持未定，声明明确绑定后最高为外部支持 | S4 [W22](delivery.md#w22) |
| **K-D3 报告覆盖**<br>`adapters/ai-infra` | 补强 · 兼容<br>[U18](upstreams.md#u18) | agent-security-report@1 统计与逐项结果 → 执行范围、报告状态和控制映射 | 零结果与零执行分别处理，未列出的控制项不获覆盖 | S4 [W22](delivery.md#w22) |
| **K-D4 样本重试**<br>`adapters/inspect` | 新增 · 兼容<br>[U15](upstreams.md#u15) | Inspect 导出的样本 ID、epoch、scores 与状态 → 按样本聚合的试验记录 | 重试不扩增独立样本，未完成的样本单列 | S4 [W22](delivery.md#w22) |
| **K-D5 基线可比性**<br>`drift` | 新增 · 复刻<br>[U03](upstreams.md#u03) [U15](upstreams.md#u15) | 数据集、评分器、采样配置与版本对 → 可比、不可比及原因 | 同一用例的流程退化可见，换评分器时禁止直接声称改善 | S4 [W23](delivery.md#w23) |
| **K-D6 统计校准**<br>`statistics` | 补强 · 测试<br>[U15](upstreams.md#u15) [U14](upstreams.md#u14) | 预先定义的重复样本、分层与已知生成分布 → 分场景覆盖率及误放行基准 | 独立簇不足时不给出充分结论，分层最差值能被独立复算 | S4 [W23](delivery.md#w23) |

<a id="group-e"></a>

## E　变更影响与重验

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-E1 语义指纹**<br>`acceptance/receipt` | 新增 · 自研<br>[U25](upstreams.md#u25) [U02](upstreams.md#u02) | 声明、规则、验证器、有效证据与绑定关系 → 稳定语义指纹及独立运行编号 | 重导入相同证据或添加无关项时指纹不变，相关事实变化时指纹改变 | S0 [W05](delivery.md#w05) |
| **K-E2 反向依赖**<br>`inventory/impact` | 新增 · 复刻<br>[U11](upstreams.md#u11) [U09](upstreams.md#u09) | 组件、声明、验证器、证据依赖边与改动项 → 需重验的声明及影响路径 | 只改一个工具时标出关联项，缺失依赖关系时扩大复核范围 | S3 [W17](delivery.md#w17) |
| **K-E3 结果复用**<br>`verification/cache` | 新增 · 复刻<br>[U25](upstreams.md#u25) | 语义指纹、有效期、验证器版本与信任上下文 → 可复用收据或未命中原因 | 过期、策略调整、信任变化均重算，复用与全量结果一致 | S5 [W26](delivery.md#w26) |
| **K-E4 补证计划**<br>`verification` | 新增 · 复刻<br>[U26](upstreams.md#u26) [U09](upstreams.md#u09) | 未满足的控制、可用证据来源与估算工时 → 按成本排序的补证任务和未覆盖项 | 一份证据可覆盖多项时合并任务，缺合法来源的项持续标红，不自动放行 | S3 [W17](delivery.md#w17) |
| **K-E5 策略回放**<br>`acceptance/policy` | 新增 · 自研<br>[U16](upstreams.md#u16) [U27](upstreams.md#u27) | 新旧策略和同一份证据 → 策略导致的变化及跳过规则 | 只改阈值时明确归因为策略变化，不把差异归给模型 | S5 [W26](delivery.md#w26) |
| **K-E6 全量对照**<br>`acceptance/bench` | 新增 · 测试<br>[U09](upstreams.md#u09) [U19](upstreams.md#u19) | 版本对与人工标注的影响集合 → 全量与增量差异及漏判计数 | 变更夹具中零关键漏判，每次差异都能退回全量复算 | S5 [W26](delivery.md#w26) |

<a id="group-f"></a>

## F　扩展与交付

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-F1 格式契约**<br>`schemas + CI` | 补强 · 测试<br>[U19](upstreams.md#u19) | 九类文档及正例和反例 → 跨版本结构合规矩阵 | 校验真实 CLI 产物与引用，错误枚举和缺少必填项均失败 | S0 [W04](delivery.md#w04) |
| **K-F2 PR 摘要**<br>`ci/review` | 新增 · 集成<br>[U20](upstreams.md#u20) [U27](upstreams.md#u27) | 最终门禁、影响路径和补证项 → 工作流摘要及机器可读结果 | 候选合格但最终挂起时显示挂起，原始会话不进入摘要 | S3 [W19](delivery.md#w19) |
| **K-F3 离线审阅包**<br>`verification/export` | 新增 · 自研<br>[U02](upstreams.md#u02) [U01](upstreams.md#u01) | 签名档案、证据清单、重算清单和版本约束 → 可携带审阅目录 | 第二台离线环境可独立复核，信任根独立配置，缺文件明确降级 | S2 [W15](delivery.md#w15) |
| **K-F4 只读 MCP**<br>`mcpserver/review` | 新增 · 兼容<br>[U22](upstreams.md#u22) | 已授权的本地档案引用 → 结论、差异与缺失证据的只读视图 | 同输入与 CLI 逐项一致，接口不具备采集和批准权限 | S5 [W27](delivery.md#w27) |
| **K-F5 OCI 关联**<br>`distribution` | 新增 · 集成<br>[U21](upstreams.md#u21) [U05](upstreams.md#u05) | 制品摘要与可分享的审阅包 → 按摘要关联的 OCI 附属制品 | 同一标签下新旧摘要各取各自的报告，下载后可离线验证 | S5 [W27](delivery.md#w27) |
| **K-F6 适配器注册**<br>`ingest` | 新增 · 复刻<br>[U10](upstreams.md#u10) [U19](upstreams.md#u19) | 格式名、版本范围、探测器与合约用例 → 唯一匹配的解析器和兼容性记录 | 两种探测器同时匹配时明确报歧义，新增适配器不改裁决函数 | S1 [W06](delivery.md#w06) |

<a id="group-g"></a>

## G　企业风险与修复

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-G01 来源登记与批次**<br>`ingest` | 新增 · 复刻<br>[U28](upstreams.md#u28) [U35](upstreams.md#u35) | 授权导出、调用方租户与同步范围 → SourceRun、游标和完整度 | 跨租户引用失败，部分分页不标记全量完成 | S1 [W06](delivery.md#w06) |
| **K-G02 观测归一化**<br>`ingest` | 新增 · 自研<br>[U34](upstreams.md#u34) | 旧发现、流水与来源版本 → 带外部 ID、采集时间和证据引用的 Observation | 重复导入不增记录，未知采集时间不能冒充刚采集 | S1 [W06](delivery.md#w06) |
| **K-G03 资产去重与归属**<br>`inventory` | 新增 · 复刻<br>[U28](upstreams.md#u28) | 目录实体、部署 ID、团队有效期 → 资产与所有者关系、待确认别名 | 同名跨环境保留两条，同一部署的两个别名可合并 | S1 [W07](delivery.md#w07) |
| **K-G04 时间化关系图**<br>`inventory` | 新增 · 自研<br>[U11](upstreams.md#u11) | 部署、身份、工具、资源、时间窗 → 可按时点查询的关联边 | 授权变化保留历史，带环关系能终止查询 | S1 [W07](delivery.md#w07) |
| **K-G05 授权判定接口**<br>`exposure` | 新增 · 集成<br>[U29](upstreams.md#u29) | 主体、动作、资源、上下文与策略版本 → 允许、拒绝、未知及依据 | 条件缺失为未知，离线模拟与已知授权矩阵逐格对齐 | S1 [W08](delivery.md#w08) |
| **K-G06 用途与权限差集**<br>`exposure` | 新增 · 自研<br>[U29](upstreams.md#u29) [U16](upstreams.md#u16) | 批准用途和生效权限集合 → 过权项、必要权限缺口及覆盖缺口 | 只读多写与获批写入缺失能分开报告，缺用途表先核实 | S1 [W08](delivery.md#w08) |
| **K-G07 根因归并**<br>`risk` | 新增 · 自研<br>[U30](upstreams.md#u30) [U31](upstreams.md#u31) | 控制 ID、作用域、共享资源、多个观测 → 稳定主单和逐实例子项 | 相同标题不同根因不合并，同一根因三部署保留影响列表 | S1 [W09](delivery.md#w09) |
| **K-G08 处置优先级**<br>`risk` | 新增 · 自研 | 实际后果、敏感级别、业务关键性、补偿措施 → 处理顺序、核实优先级、主责及原因 | 高影响缺证进入加急核实，告警重复不抬高优先级 | S1 [W09](delivery.md#w09) |
| **K-G09 生命周期台账**<br>`risk/store` | 新增 · 自研<br>[U30](upstreams.md#u30) [U35](upstreams.md#u35) | 带版本的案件命令和事件 → 可重建的本地风险视图 | 重放一致，旧版本更新被拒，采集断流不能关闭 | S1 [W10](delivery.md#w10) |
| **K-G10 受限差异生成**<br>`remediation` | 新增 · 复刻<br>[U33](upstreams.md#u33) | 当前绑定快照、目标状态与允许字段 → 带前置版本的差异草稿 | 只改允许字段，已达目标时输出空差异 | S2 [W11](delivery.md#w11) |
| **K-G11 业务影响预演**<br>`remediation` | 新增 · 自研<br>[U29](upstreams.md#u29) [U16](upstreams.md#u16) | 候选差异、全部依赖与必需任务 → 副作用及安全降级预案 | 全局只读阻断售后，拆分方案通过，未知受影响方须补证 | S2 [W11](delivery.md#w11) |
| **K-G12 修复回读**<br>`verification` | 新增 · 自研<br>[U35](upstreams.md#u35) | 批准计划、生效快照、变更回执 → 逐项生效状态与未决原因 | PR 合并或工单完结均不能替代部署回读 | S2 [W13](delivery.md#w13) |
| **K-G13 修复复核与复发**<br>`verification` | 新增 · 自研 | 生效版本、正反业务用例、控制收据 → 逐实例结果、可关闭性与新一轮处置 | 部分失败保留主单，已关闭后同根因漂移自动重开 | S2 [W13](delivery.md#w13) |
| **K-G14 限时例外与事件分离**<br>`risk` | 新增 · 自研 | 批准人、有效期、补偿控制与关联事件 → 例外到期队列和独立事件引用 | 过期复核，控制恢复不会关闭历史事件 | S2 [W14](delivery.md#w14) |
| **K-G15 多来源同步**<br>`ingest` | 新增 · 复刻<br>[U35](upstreams.md#u35) [U34](upstreams.md#u34) | 增量批次、游标和健康检查 → 可重试同步任务与脱敏记录 | 中断续传无重复，迟到事件不覆盖较新事实 | S3 [W16](delivery.md#w16) |
| **K-G16 审批与工单同步**<br>`workflow` | 新增 · 复刻<br>[U32](upstreams.md#u32) [U30](upstreams.md#u30) | 计划版本、审批策略、回调记录 → 分批待办、幂等发件箱 | 自批、重复回调和过期批准均不能触发额外执行 | S3 [W19](delivery.md#w19) |
| **K-G17 租户与角色隔离**<br>`service/authz` | 新增 · 集成<br>[U29](upstreams.md#u29) | 企业身份、租户、角色和资源关系 → 请求、队列、存储的授权决策 | 两租户同名对象不可交叉读写，角色撤销后新请求失败 | S3 [W18](delivery.md#w18) |
| **K-G18 私有化工作台**<br>`service` | 新增 · 自研<br>[U28](upstreams.md#u28) | 受权资产、案件、计划、复核数据 → 资产详情、处置队列、变更与审计视图 | 界面、API 与本地引擎同输入得到同一结果 | S3 [W18](delivery.md#w18) |
| **K-G19 数据边界比对**<br>`exposure` | 新增 · 自研<br>[U29](upstreams.md#u29) [U34](upstreams.md#u34) | 分类、源权限、索引、记忆、路由与时限 → 授权错位、过期与去向异常 | 区分可达与已传输，正常和备用路由均检查 | S3 [W20](delivery.md#w20) |
| **K-G20 执行与输出约束**<br>`adapters/policy` | 新增 · 兼容<br>[U16](upstreams.md#u16) [U27](upstreams.md#u27) | 获准部署策略与接收端契约测试结果 → 结构验证与业务限制证据 | 仅提示中声明限制不足以证明接收端执行 | S4 [W23](delivery.md#w23) |
| **K-G21 委托与业务幂等**<br>`exposure` | 新增 · 自研<br>[U29](upstreams.md#u29) [U07](upstreams.md#u07) | 任务、委派链、审批、业务效果标识 → 授权交集与重复生效清单 | 重复投递只算一次，缺主体保留未知 | S4 [W24](delivery.md#w24) |
| **K-G22 费用与故障预算**<br>`exposure` | 新增 · 自研<br>[U07](upstreams.md#u07) [U14](upstreams.md#u14) | 任务用量、账单、重试与隔离演练 → 超预算、级联影响和恢复差距 | 账单延迟与真实超标可区分，多次重试计入同任务 | S4 [W24](delivery.md#w24) |
| **K-G23 已批准变更交接**<br>`workflow` | 新增 · 集成<br>[U33](upstreams.md#u33) [U32](upstreams.md#u32) | 批准摘要、目标集合与短时授权 → 外部执行回执、停止与恢复信息 | 目标版本漂移停止，超时先查状态，禁止盲目重复提交 | S4 [W25](delivery.md#w25) |
| **K-G24 暂停与恢复演练**<br>`verification` | 新增 · 自研<br>[U35](upstreams.md#u35) | 演练范围、暂停记录和恢复指标 → 影响对象、隔离结果与恢复用时 | 指定能力暂停，其他业务保持可用，恢复有单独授权 | S4 [W25](delivery.md#w25) |
| **K-G25 人工治理复核**<br>`risk` | 新增 · 自研 | 用途、供应商、群组评测、残余影响和复审日期 → 待人工决定的案件与复核清单 | 未签署不能宣称通过，样本不充分的分组单列 | S5 [W28](delivery.md#w28) |
| **K-G26 恢复与运行保障**<br>`service/ops` | 新增 · 集成<br>[U34](upstreams.md#u34) [U35](upstreams.md#u35) | 队列、审计、备份与服务指标 → 按租户恢复报告和告警 | 恢复演练后无跨租户读取和重复外部变更 | S5 [W29](delivery.md#w29) |
| **K-G27 智能建议与规则迭代**<br>`remediation` | 新增 · 自研<br>[U15](upstreams.md#u15) [U14](upstreams.md#u14) | 已脱敏证据、批准模板和回归集 → 可引用依据的建议草稿与离线评测记录 | 无模型仍可完成处置，模型不可签批、执行、关单或修改证据 | S5 [W30](delivery.md#w30) |

<a id="group-h"></a>

## H　全球化和企业运行

| 能力与落点 | 分工及来源 | 输入 → 输出 | 关键验收用例 | 工作包 |
|---|---|---|---|---|
| **K-H01 语言无关结果**<br>`acceptance + presentation` | 新增 · 自研<br>[U36](upstreams.md#u36) | 控制、原因码与有类型参数 → 稳定事实和分离的显示文本 | 语言变化不改语义指纹，旧档案仍可原文验签 | S0 [W03](delivery.md#w03) |
| **K-H02 语言协商和复数**<br>`presentation` | 新增 · 集成<br>[U36](upstreams.md#u36) [U37](upstreams.md#u37) | BCP 47 标签、消息目录和数值 → 有效语言、版本与回退标记 | 非法标签安全回退，未审关键句保留批准原文 | S0 [W04](delivery.md#w04) |
| **K-H03 驻留与出境策略**<br>`ingest + risk` | 新增 · 自研<br>[U16](upstreams.md#u16) [U34](upstreams.md#u34) | 租户、数据级别、区域、使用目的 → 允许就地处理、允许汇总或拒绝 | 拒绝未配置目的地，日志和备份同受约束 | S1 [W06](delivery.md#w06) |
| **K-H04 隔离网交付**<br>`distribution` | 新增 · 集成<br>[U04](upstreams.md#u04) | 离线介质、依赖清单和独立信任根 → 可离线安装的 CLI、规则与语言包 | 断网可用，错误版本拒绝，保留上一份可用包 | S1 [W10](delivery.md#w10) |
| **K-H05 跨语言行为评测**<br>`statistics + verifier` | 新增 · 自研<br>[U15](upstreams.md#u15) | 经人审的多语言任务、样本家族与来源 → 按语言分层的控制与业务回归 | 同一任务的翻译不增加独立簇，低样本组保留未知 | S4 [W22](delivery.md#w22) |
| **K-H06 企业单点登录**<br>`service/authn` | 新增 · 集成<br>[U40](upstreams.md#u40) [U39](upstreams.md#u39) | 企业 IdP、租户映射及有效会话 → 已认证主体与会话审计 | 同邮件不同发行方不能合并，离职后会话失效 | S3 [W18](delivery.md#w18) |
| **K-H07 人员与组同步**<br>`service/directory` | 新增 · 兼容<br>[U41](upstreams.md#u41) | SCIM 用户、组、停用及游标 → 租户目录和撤销队列 | 重复同步幂等，停用后撤销旧授权，部分批次不批量注销 | S3 [W18](delivery.md#w18) |
| **K-H08 密钥与凭据托管**<br>`service/secrets` | 新增 · 集成<br>[U43](upstreams.md#u43) | 企业密钥引用和工作负载身份 → 可轮换的短时访问与审计事件 | 轮换无需改证据，旧凭据失效，日志中无明文 | S3 [W18](delivery.md#w18) |
| **K-H09 多语言呈现**<br>`service/web` | 新增 · 集成<br>[U38](upstreams.md#u38) | 语言资源、有类型参数与显示时区 → 页面、导出和通知的本地化内容 | 跨 CLI 与 Web 数值和结论一致，双向文字不改变标识 | S3 [W18](delivery.md#w18) |
| **K-H10 审计投递**<br>`service/audit` | 新增 · 自研<br>[U34](upstreams.md#u34) | 追加事件、分区游标和脱敏白名单 → SIEM 导出和送达记录 | 断点后续传可去重，投递失败可见，跨区默认拒绝 | S3 [W19](delivery.md#w19) |
| **K-H11 企业身份兼容**<br>`service/authn` | 新增 · 集成<br>[U39](upstreams.md#u39) | 受信 SAML 身份代理与租户映射 → 复用 OIDC 会话边界 | 错误租户拒绝，登出和会话撤销生效 | S3 [W19](delivery.md#w19) |
| **K-H12 可访问性检查**<br>`service/web` | 新增 · 测试<br>[U42](upstreams.md#u42) | 键盘、屏幕阅读器、RTL 和缩放场景 → 自动检测结果和人工复核记录 | 无鼠标可审阅变更，风险级别不只靠颜色 | S3 [W18](delivery.md#w18) |
| **K-H13 区域内高可用**<br>`service/ops` | 新增 · 集成<br>[U45](upstreams.md#u45) | 副本健康、领导权与任务租约 → 切换与在途任务对账记录 | 切主后仅一个执行权持有者，无重复变更 | S5 [W29](delivery.md#w29) |
| **K-H14 企业恢复演练**<br>`service/ops` | 新增 · 集成<br>[U44](upstreams.md#u44) [U45](upstreams.md#u45) | 同区备份、数据库日志与版本清单 → 隔离恢复实例和差异报告 | 资源、数据库、对象和密钥引用同时可用，外发执行先冻结 | S5 [W29](delivery.md#w29) |
| **K-H15 审阅包分级交付**<br>`verification` | 新增 · 自研<br>[U02](upstreams.md#u02) [U34](upstreams.md#u34) | 接收方范围、语言、原文及披露策略 → 最小化审阅包与能力上限 | 默认禁止跨区原文，摘要须通过披露审核，缺原件时不能声称完整复算 | S2 [W15](delivery.md#w15) |
