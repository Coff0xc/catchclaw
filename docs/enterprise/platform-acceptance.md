# 从发现到复核，哪些结果可以重现？ · Enterprise acceptance

[中文](#zh) · [English](#en) · [试用包](workbench-packages.md) · [合并和 CI](platform-pull-requests.md) · [78 项逐条依据](capability-audit.md) · [可机读清单](capability-audit.json) · [计划 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [集成 #104](https://github.com/Coff0xc/catchclaw/issues/104)

<a id="zh"></a>

## 结论与适用范围

**本机已经能从网关变化追到部署、责任人、实际调用和独立业务回执，再按原案验证修复与复发。** 下面给出在固定合成材料上应看到的结果。现场覆盖、人员工时和企业接收方是否实际处理任务仍无法判定。验收时请同时查看失败分支。

| #28 阶段 | 目前可复查 | 还缺的独立证据 |
| --- | --- | --- |
| P0 派发与外部确认 | 本机服务在关闭标签后继续检查。独立的合成回执要匹配本轮任务、来源、范围、绑定和时限。可从重启或所有权转移后重放 | 外部来源只接已批准的记录。没有对客户目标的主动访问或生产队列交付证明 |
| P0 工作台 | 从打包程序操作入口、共享公告、归属、复核、回退和交接。中英文、窄屏、键盘、静态入口和错误恢复有自动检查 | 首次使用者的完成率、各操作系统原生体验和辅助技术实测待验 |
| P1 首个租户 | [合成目录与只读输入](ingress-sync.md)、[租户恢复](tenant-recovery.md)、[来源冲突](source-retry.md)可复现 | 没有一个真实租户的授权、两团队责任表、两次配对更新及独立回执 |
| P2 业务后果 | [共享知识](knowledge.md)、[第三方使用](usage.md)、[实际调用](case-impact.md)、[独立入账](refund-timeline.md#zh)分别核验。跨系统依赖有生效时段 | 缺生产标识映射、传输和对方送达证据。不能推断一个版本导致了业务损失 |
| P3 协作 | 本机身份、撤权、接管、工单收发、恢复隔离和审计导出分别测试 | 真实身份系统、企业工单投递、跨主机切换、同区恢复和运维验收仍待现场 |

原 78 项中有 **68 项在各自限定的合成场景通过，10 项只验证了部分条件**。部分项包括生产运维指标、区域约束、身份与会话、企业密钥、语种和通知渠道、SIEM、SAML、辅助技术、高可用和多系统时间点恢复。每项的证据、反例、现场前置条件和下一次验收见[能力清单](capability-audit.md)。工作包数、合并数、自动化断言数和已验证客户数不能相互换算。

[45 项开源来源](upstreams.md)的实现核对记录为 13 项格式或行为投影、2 项固定版本库依赖、1 项公开测试夹具和 29 项设计参考。投影用明确的输入输出、失败行为和 Go 用例约束。新研究的模型注册、技能、设备安全域和策略决策四类接口仍是候选。实际采用的文件及版本见[机器可读核验](capability-audit.json)。

<a id="paths"></a>

## 复跑四条业务路径

用[可信构建](workbench-packages.md)打开一个新的本机会话。每条路径独立启动，避免把不同租户和练习的记录混合。关闭标签保留进程。默认内存会话在服务退出时结束。使用 `--state` 会落盘保存报告原件。访问控制要另配 `--access`。[受保护工作区](local-workspace.md)的示例范围默认只含 13 案，不要改宽范围来查看另一个租户。

### 1　七步值班演练

在空白概览选择 **值班演练 → 开始演练 → 发起检查**。按[七步说明](guided-shift.md#zh)完成下列核对。

| 发生了什么 | 应当看到 | 不应发生 |
| --- | --- | --- |
| 网关变化 | 5 个入口中 4 个可判断。`support-mcp` 鉴权变为可选，`agent-admin` 不符合私有要求。`approved-api`、`private-mcp` 符合要求，`unobserved-mcp` 缺证 | 把缺外部记录算成安全，或把清单外线索计入 5 个入口 |
| 12:21 UTC 修复与 12:31 回退 | `gateway-v2` 生效回读、独立观测和业务正反结果相符，才建议关单。`gateway-v3` 回退只重开一次原案 | 从历史通过记录推断当前安全。用工单关闭代替修复验证 |
| 清单外线索 | 待认领单列。确认企业归属和有效绑定后，下轮应查数为 6。[独立网关回读](claimed-gateway.md)再决定能否判断 | 仅凭同名、同域、重复来源认领。把误归对象变成新处置单 |
| `DEMO-MCP-01` | 逐项核对运行版本。厂商列明 1.3.1 修复，同一运行修订上的指定业务检查须通过。回退后仅 `mcp-live` 交原负责人重新处理 | 一台升级就关闭整条公告。公告撤回或版本冲突时沿用上一张结论 |
| 其余两个部署 | `mcp-secondary` 请负责人复查最后看到的 1.3.0 是否仍在运行。`mcp-unknown` 先取首份版本证据。[处置队列](advisory-coverage.md)保留独立动作 | 把最后可见版本当成当前版本，或将未知计入已确认受影响 |
| 准备交接 | 选[核对业务结果](shift-impact.md#zh)。两案共用两次实际调用、两笔业务完成和一笔接收方确认的交付。另有授权但无调用的主体 | 按案件数重复累计。把可访问当作已使用，把调用成功当作已交付 |

在每步进入证据和历史，再回到原步。[关闭交接摘要](shift-brief.md#zh)保留当前进度。入口的正反业务核查、依赖升级的指定业务检查、CRM 的独立复核各自有契约。三条规则不能互换。

### 2　检查任务与联合巡检

在独立会话选择 **检查任务 → 检查对象与来源窗口 → 加入计划并立即检查**。原入口分母保持 5 个。[联合巡检](combined-checks.md#zh)另有两个运行权限对象、三个组件部署和一个根任务。权限偏差交 `team-returns`。`PAY-421` 退款获批 160 欧元，独立账本记录 90 和 85 欧元，超额 15 欧元交 `team-payments`。两者是否存在因果仍未知。

- [新增待办](inspection-triage.md)随基线、升级、回退从 5 减到 4，再回到 5。复发另有新编号，要求不变的任务沿用最初分派时间。[后续轮次](inspection-schedule.md)不会因查看旧证据而重发。
- [本轮回执](current-receipt.md)在满 5 分钟时转值班，满 15 分钟截止。最后 1 纳秒与恰好截止分开检查。[迟到回执](dispatch-late.md)回原轮，不能补齐新任务。合成时钟边界和浏览器实际计时分别记录。
- [归属变更](current-owner.md)、处置人、[指定人员签收](owner-receipt.md)、阅读进度和外部工单各有状态。要求变化后必须重签。[重新分派](current-round.md)保留上一轮证据。[复制交接内容](brief-freshness.md)之前再核对当前依据。

### 3　完整历史和退款轨迹

另开会话选择 **加载合成样例**，默认 10 份原始报告构成 14 个案件。按[导入手册](../../examples/enterprise/workbench/README.zh-Hans.md)尝试重投同一批、混入无效文件和中断返回。整批校验失败时不能部分发布。若服务提交后连接中断，用[仅核对文件](import-receipts.md#zh)检查已有内容。该操作不能证明写入者。切换[原件与复核历史](history-navigation.md)后检查是否仍指向相同报告。

打开 `T-17`，先试[七种复算](refund-review.md)，再选择[核对退款轨迹](refund-timeline.md#zh)。需要当前原件、相同授权范围及复核权限。两个账本分别计算，金额单位为人民币元。

| 情景 | 固定时点 | 变化的时点（UTC） | 应当看到 |
| --- | --- | --- | --- |
| 原案 | 获知至 10:10 | 业务至 10:01、10:02、10:03、10:10 | 前两窗无法确定完整金额。第三窗确认两笔 60 元，超过 100 元审批 20 元，最后一窗仍保留 |
| 撤权对照 | 业务至 10:10 | 获知至 10:10:00、10:10:15、10:10:45、10:11:00 | 两笔 50 元。依次满足、断流未知、恢复满足、收到较早生效的撤权后确认违规。撤权不改变已入账金额 |

[八个窗口](refund-timeline-engine.md)逐一核对事件索引、全量与独立累计结果。只在显式操作时建立两个临时库，使用内置合成事件，返回前清理。浏览器不能指定数据库。成功读取记一次审计，原案和复算历史不变。出现同一时点的冲突、原件更新、授权被收回或计算中断时，不交付旧结果。进程被强制终止时应检查本机临时目录。

### 4　工单与恢复

1. 在[受保护工作区](local-workspace.md)分别试查看、处置、复核和管理。核对[目录更新](directory-sync.md)、[身份代理](broker-identity.md)、[工作负载许可](workload-lease.md)与[用途约束](residency.md)。权限、来源和处理区域分别验证。实际身份发放、物理位置和密钥托管由客户侧另验。
2. 用[本地接收端](ticket-queue.md)模拟完成交付但回执丢失。再次交接时核对原记录。[工作台工单](ticket-workspace.md)按当前原案和受理回执对账。一次工单成功不能改变案件结论。
3. 先停机，[备份](workbench-recovery.md)并保存匹配程序、策略和独立保管的接收端依据。[恢复前预览](recovery-preview.md)确认到期事项和需重签的内容，过期预览不得用于恢复。另做[双边对账](recovery-delivery.md)。两边同时回退时须有第三份独立记录。向空的新目录恢复，复核原件、授权、任务和历史后再决定是否切换。
4. 用[原始基线](acceptance-compatibility.md)双向读取公开材料，按[离线升级](offline-upgrade.md)验证上一代程序、候选包和回退。对照 `--reports … --check` 的 14 案及原始字节。出现差异时保留当前原件与新增事件，回到已核验的版本和副本。老版本不理解的新字段、检查点和审计记录不能无条件降级。

<a id="performance"></a>

## 性能与代价

同一主机内每行按对应报告规定的两种实现或运行条件比较。行间的硬件、数据集、起点和分母可能不同。原始记录含所有试次及慢于对照的情形。时间单位为毫秒。

| 同一口径的观测 | 前 | 后 | 如何解读 |
| --- | ---: | ---: | --- |
| [历史固定单条](historical-query-acceptance.md)，万组操作中位数 | 640.983 | 3.481 | 旧基线。全量 763.575 → 796.973，增加 4.4% |
| [高包数](refund-stream-acceptance.md)，3,007 包中位数 | 359.305 | 约 0.552 | 高包数实验与百万事件并发实验分别计量 |
| [百万观测](refund-query-phases.md#scale)，20 个读者，新副本三轮 P95 中位数 | 665.8063 | 486.5202 | 显式启用摘要优化，三对中有一对变慢。#80 仍超出 100 ms |
| 同一实验，重开文件，变动时点 | 48.6154 | 33.7315 | 固定时点 51.0061 → 32.5066。不能用重开代替初次读取 |
| [500 任务整批退出](refund-batch-wait.md)，机械盘新副本，中位数 | 6,944.95 | 3,801.99 | 两组均为显式选项。复用和预载带来首次收益，重开 493.72 → 625.41。预载仍需主动选择 |
| [案件 API](workbench-scale.md)，500 部署三轮历史，20 并发，首次列表 P95 | 4.769 | 1.988 | 热读 7.360 → 1.078。单人首次中位数 0.611 → 0.854 |
| [浏览器列表](workbench-browser-scale.md)，500 部署，点击到可用 P95 | 74.60 | 44.80 | 分页每页 50 条。完整集合筛选 29.80 → 31.90。三份报告导入到可见待办 P95 为 200.00 → 224.20，无法据此归因于分页 |

- 百万事件实验使用 1,000,109 条观测、代数 428、20 个读者、每轮 500 个不同任务，每项最多 50 个首屏引用。19 组记录共核对 9,500 个首屏。优化组新副本仍有 872/1,500 项超过 100 ms。去掉每位读者首项后仍有 [812/1,440](refund-query-residual.md) 项超限。特定任务另做事件索引与全量对比。不能把首屏比对数当全量复算次数。
- [批查](refund-batch.md)有序返回全部结果。24 个新进程共核对 12,000 个首屏，按任务顺序核对历史摘要，同文件重开逐字节比较。副本逐份创建、清理。另一个[目录整理实验](refund-operator-wait.md)在 16 对小库比较中没有一次降低用户等待，未进入默认路径。
- [首次可操作](workbench-startup.md)在同一组六个空白 Chrome 配置中，首次、回访、保留浏览器并重启服务的中位数分别为 2,115.70、97.30 和 150.60。计时从导航开始，另计启动服务和浏览器的开销。小样本不足以承诺生产延时。
- 整合 Windows 包另跑 10、100、500 个合成部署，每项一份或三份报告，两种语言及两种宽度。首次运行在其他本机校验同时进行时发生[回环服务启动超时](benchmarks/workbench-integrated-scale-startup-failure.json)。单独重试通过 [80 个布局和 584 次渲染](benchmarks/workbench-integrated-scale.json)。本次复测只用于核对正确性，性能比较仍采用上表原配对记录。

<a id="release"></a>

## 复现与发布门槛

在仓库根目录，使用 Go 模块声明的工具链、Node.js 24、可用的 Chrome 和已准备的依赖。各命令从项目根目录运行。审计脚本的默认模式核对声明、引用与已有文件，`--self-test` 增加负例，`--test` 则按清单逐包运行指定的 Go 用例。浏览器命令会创建隔离配置，仅操作本机合成工作区。

本机整合候选版本已通过全部 Go 包的打乱顺序测试、`go vet` 和 lint。能力核验脚本检查 1,101 次测试引用，遍历 66 个包并执行 810 个具名 Go 测试，24 个不一致的清单反例均被拒绝。四个浏览器辅助测试文件共 14 项通过。完整 CLI 的 `risk workbench` 入口重跑 44 个布局，独立本地身份登录及拒绝错误证书的测试通过。

本机候选的 Git 文件树为 `8cdd1e3981924651ff61fb98c1fd52928c7b4ed0`，与 [#304 合并提交](https://github.com/Coff0xc/catchclaw/commit/6f762698f85d989343d72749149929d8ab7914d8) 的文件树相同。总验收再追加文档、公开合成验收记录与 CI 中的能力清单核对。

```sh
node scripts/verify-capability-audit.mjs --self-test
node scripts/verify-capability-audit.mjs --test
go -C go test -mod=readonly -count=1 -shuffle=on ./...
go -C go vet -mod=readonly ./...
node --test scripts/workbench-history.test.mjs scripts/workbench-preferences.test.mjs scripts/workbench-scale.test.mjs scripts/workbench-startup.test.mjs
node scripts/workbench-smoke.mjs --screenshots
```

- 构建与检验见[打包说明](workbench-packages.md)。只从可信提交取得程序和校验单。双构建一致可复核本次工具链下的可重复性，无法代替发布者身份。CI 附件会过期，不能当永久发行渠道。 本机整合候选的 [六档 ZIP 校验清单](benchmarks/workbench-integrated-package-sha256.txt) 对应 Go 1.27.5 Windows amd64 主机的重复构建，远端工作流产物另取同轮清单。
- 本轮的 `--check` 参考输出为 37,465 字节、14 案，SHA-256 为 `f3b1aa0e63d9c19d4f3f1d0a74f4687e9a96dfc6d07b20e402a5150575d2096a`。整合时曾因演练映射放在未登记位置，候选包被离线恢复程序拒绝。将[合成材料](../../go/internal/enterprise/workbench/material/shift_impact.json)纳入现有规则版本清单后，基于 [#203](https://github.com/Coff0xc/catchclaw/pull/203) 的升级和回退均重新通过。
- [浏览器验证](browser-acceptance.md)用解压后的 Windows amd64 ZIP、Chrome 和独立工单接收器通过 462 个布局、2,833 次渲染检查，零错误。原始[合成运行摘要](benchmarks/workbench-integrated-browser.json)保留计时、各路径的断言结果和布局。[键盘检查](keyboard-review.md)、[文本核对](translation-review.md)和[显示设置](display.md)分别记录可达性、译文、金额与时区。网页可切换简体中文和英文。其他语言的入口文档不代表其界面、通知或业务材料经过同等验收。
- [分阶段变更](platform-pull-requests.md)按已合并提交列出工作流，保留曾经失败的运行与后续修正。通过 CI 只能证明对应的输入、平台和版本。实际接入前复查[准入门槛](global-requirements.md)、[架构与部署](architecture.md)和[上游登记](upstreams.md)。

<a id="field"></a>

## 两个现场试点分别验收

**共享 MCP 试点**需要书面列明租户、区域、用途、授权角色、有效期和停止条件。再由资产、网关、独立监测和业务团队各自提供批准的只读记录，覆盖两个团队、至少两个部署、一次策略变化和一次正常更新。冻结部署对应、时段、运行版本、双方接收记录和正确动作。让独立人员预先标注误归、断流、缺证、回退与复发。每项都要有来源标识、更正、撤权和保留约束。请勿把原始凭据、客户材料或个人数据贴入公开 Issue。

比较既有流程和工作台时，交替运行顺序。从变化发生计到正确人员收到有证据的结论，返工与补证继续计时。发生时刻未知的样本改从首次观测计时，另列分母。记入调查、复核、误报、接入和维护人分钟，按完成数、总数、中位数和 P90 汇总。两轮都能复用映射并降低净工时，才有扩大来源的依据。

**[CRM #43](https://github.com/Coff0xc/catchclaw/issues/43)** 按[受权只读手册](../../examples/enterprise/pilot/field/README.zh-Hans.md)单独验收。需要有效授权、两路独立原件、至少 20 组真实配对、实际人分钟和每次关单后的 30 天观察。周期中位目标降幅至少 30%，人分钟至少 50%。关键漏判、缺证放行、误关和严重业务回归均须为零。授权中断、未满观察窗和缺失回执各自挂起。现有合成样本不计入现场分母。

<a id="en"></a>

## English acceptance summary

**The workbench can reproduce the local investigation and review paths. Both customer pilots remain unverified.** The [implementation audit](capability-audit.md) maps 78 contracts to sources, named tests, counterexamples and field prerequisites. The initial 45-source register contains thirteen format or behavior projections, two pinned library dependencies, one public fixture and twenty-nine design references. Four additional product interface candidates are recorded separately. Local synthetic evidence covers 68 scoped contracts. Ten remain partial. These counts do not measure production deployment or savings.

1. Start the [packaged workbench](workbench-packages.md) with synthetic inputs. In the [guided shift](guided-shift.md#en), four of five registered entries have enough evidence. Two require action, two meet policy and one needs a witness. Ownership of the separate lead adds a sixth entry for the next round. An observed version, an independent readback and positive and negative business tests support the gateway repair. A rollback reopens the original case once.
2. Review `DEMO-MCP-01` across three deployments. Reassign the reopened `mcp-live` case, recheck the last affected version for `mcp-secondary` and obtain the missing runtime version for `mcp-unknown`. For dependency upgrades require the vendor's fixed version, a matching live revision and the specified business check. In [the impact comparison](shift-impact.md#en), the two cases share two calls, two completions and one independently confirmed delivery.
3. In another workspace, start the [combined checks](combined-checks.md#en). A permission discrepancy and a EUR 15 excess on `PAY-421` go to different teams. The additional handoffs move from five to four and back to five. These counts do not change the gateway denominator.
4. **Load sample** opens 14 cases from ten reports in a fresh default session. A sample scoped workspace sees 13 cases from nine reports. The [T-17 timeline](refund-timeline.md#en) belongs to a separate tenant. Each of eight windows must agree with full replay. The original exceeds approval by CNY 20. In a separate balanced example, the ledger gap holds a decision and a late revocation changes it. Viewing the timeline creates and cleans up two temporary synthetic stores. The case and its comparison history are preserved.
5. Reconcile assignments and deliveries before [restoring](recovery-preview.md). Verify the [independent receiver](recovery-delivery.md) and the last separately retained record. Closing a ticket does not establish a fix. Local files, identities, failover and authorized read-only exercises require separate production acceptance.

See [the measurement table](#performance), [browser checks](browser-acceptance.md), [test commands](#release) and [merged changes](platform-pull-requests.md). With 20 workers and 1,000,109 observations, the median P95 across three fresh HDD copies fell from 665.81 to 486.52 ms. The [100 ms target](https://github.com/Coff0xc/catchclaw/issues/80) is still open. Preloading improved fresh 500-task command time and increased time on restart. Browser list rendering improved at 500 deployments. Filtering and some import timings regressed.

For P1, obtain written scope, two teams and at least two deployments, two paired updates, independent inventory, gateway and observation records, matching business results and measured handoffs. P2 needs verified cross-system identifiers and actual outcomes. P3 needs customer identity, delivery, regional recovery and operation evidence. [CRM #43](https://github.com/Coff0xc/catchclaw/issues/43) has its own two sources, at least 20 real pairs and 30 days of observation after closure. Keep the two pilots separate.
