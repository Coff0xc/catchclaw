# 78 项企业能力核验 · Enterprise capability audit

[原始清单](capabilities.md) · [机器可读逐项依据](capability-audit.json) · [原工作包依赖](delivery.md) · [企业准入](global-requirements.md) · [主线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [集成验收 #104](https://github.com/Coff0xc/catchclaw/issues/104)

按 2026-12-26 UTC 的本地实现与命名测试复核，**68 项具备限定场景的合成验收，10 项部分支持，0 项未覆盖**。每个原始编号只计一次。优先级与现场准入按 #28 正文，读取时 Issue 的 `updated_at` 为 2026-12-26T14:29:49Z。当前实现与测试以本文件所在版本为准。原 W01–W30 的工作状态、单个 PR 的合并状态与本表分别追踪。

The local evidence covers 68 contracts in bounded synthetic scenarios. Another 10 have partial support and 0 lack direct coverage. These counts establish no customer authorization, deployment readiness or live business outcome. Each row pairs an implementation or boundary with the next acceptance check. The [JSON file](capability-audit.json) retains the original contract, references, tests and prerequisites.

| 组别 | 合成验收 | 部分支持 | 未覆盖 | 合计 |
| --- | ---: | ---: | ---: | ---: |
| A · 证据与信任 | 6 | 0 | 0 | 6 |
| B · 清单与供应链 | 6 | 0 | 0 | 6 |
| C · 工具与行为证据 | 6 | 0 | 0 | 6 |
| D · 评测与可比性 | 6 | 0 | 0 | 6 |
| E · 变更影响与重验 | 6 | 0 | 0 | 6 |
| F · 扩展与交付 | 6 | 0 | 0 | 6 |
| G · 企业风险与修复 | 26 | 1 | 0 | 27 |
| H · 全球化和企业运行 | 6 | 9 | 0 | 15 |
| 总计 | 68 | 10 | 0 | 78 |

## 当前能证明什么

- **合成验收**要求实际实现与命名用例共同覆盖原项的限定场景。单一场景可通过，完整工作包仍可能需要客户授权、真实导出、第三方接收或独立复测。
- **部分支持**列出缺失的输入、判定、反例或交付证据。现有演练可以继续迭代，缺证时保留待核。
- **未覆盖**表示在本次防御性模块中没有找到直接实现目标结果的路径。此前没有直接实现的五项，目前只读 MCP 和 OCI 已核对限定格式，工作负载密钥、身份代理和同区接管均有本机演练，仍列为部分支持。独立工作台的[构建边界](../../go/cmd/package-workbench/build_test.go)另有检查。
- 表中给出首个入口。JSON 的 `implementation`、`tests`、`context` 均相对仓库根目录，列出实现、命名用例及背景或边界。文档、上游线索和 Issue 状态本身不能证明通过。
- **这不是产品完成率。** 即使存在直接实现，仍可能缺真实运营数据。部分支持项为 K-G26、K-H03、K-H06、K-H08、K-H09、K-H10、K-H11、K-H12、K-H13、K-H14。现场授权、生产身份和跨主机运行单独验收。

## 对照 #28 的交付条件

1. **P0 · 首次使用和本机派发。** 让独立新用户从[工作台包](workbench-packages.md)完成[入口派发](dispatch.md)与[公告交接](advisory-operations.md)。逐项核对浏览器关闭时的调度、五个登记入口、一条待认领线索、三个公告部署、回退复发和 14 个原案，记录完成时间与求助点。[自动化浏览器演练](browser-acceptance.md)和新用户独立完成度分开统计。
2. **P1 · 现场对照。** 一个获准租户、两个使用团队和至少两个共享 MCP 部署，提供目录、网关生效记录、独立外部回执、同版本业务检查及责任人签收。两轮对照要复核断流、误归、修复和复发，计入接入及维护工时。关键错误触发暂停扩围，净工时下降后再扩源。
3. **P2 · 从受影响部署到业务。** [MCP 原案演练](case-impact.md)核对两个原案、两次调用、两笔独立业务完成和一笔交付。共享部署、可达、实际使用、送达与已证损失分别判断。撤回授权映射后撤去关联，保留原案。客户环境仍需同范围、同版本、同时窗的独立事实。
4. **P3 · 团队协作。** [目录登录](identity.md)、[工单对账](ticket.md)、[审计回执](audit-export.md)和[停机恢复](workbench-recovery.md)可做本机对照。扩大范围须取得试点结果、接收端授权并验证多团队隔离、撤权、幂等与恢复。工单已完成时仍按部署回读复核。
5. **两项单列。** [#43](https://github.com/Coff0xc/catchclaw/issues/43) 的 [CRM 只读试点](crm-pilot.md)需两路独立来源、至少 20 组真实预标注配对和关单后 30 天观察。处理周期中位降幅至少 30%，调查复核人分钟中位降幅至少 50%，关键漏判、缺证误放、误关和严重业务回归均为零。[#80](https://github.com/Coff0xc/catchclaw/issues/80) 的[百万事件、20 并发查询](refund-stream-acceptance.md)按每次单任务首屏最多 50 项证据引用计，P95 目标为 100 ms。[固定检查点](refund-checkpoint.md)、[动态增量](refund-stream-incremental.md)和[来源核验及布局](refund-checkpoint-layout.md)分列首查、首批、整体和介质。部分路径达标仍不能代表所有新副本稳定达标。

## 开源参考与实际使用

原计划的“复刻、兼容、集成”等词表示分工。原表 114 次引用指向 [45 个来源](upstreams.md)，其中 K-G08、K-G13、K-G14、K-G25 在原表没有指定上游。下表按本次找到的本地证据给每个来源归一类。JSON 的 `upstream_refs` 保留各项原始线索，`upstream_register` 的 `items` 只列有明确复用或字段对照依据的条目。例如 U22 的工具定义参与 K-C1，K-F4 的只读资源协议要用独立的[接收方测试](review-mcp.md)验证。

| 本地使用方式 | 数量 | 上游索引 |
| --- | ---: | --- |
| 直接依赖 | 2 | [U36](upstreams.md#u36) [U40](upstreams.md#u40) |
| 公开测试样例 | 1 | [U06](upstreams.md#u06) |
| 限定格式或字段 | 13 | [U05](upstreams.md#u05) [U07](upstreams.md#u07) [U08](upstreams.md#u08) [U10](upstreams.md#u10) [U12](upstreams.md#u12) [U13](upstreams.md#u13) [U15](upstreams.md#u15) [U17](upstreams.md#u17) [U18](upstreams.md#u18) [U22](upstreams.md#u22) [U23](upstreams.md#u23) [U24](upstreams.md#u24) [U41](upstreams.md#u41) |
| 仅作设计参考 | 29 | [U01](upstreams.md#u01) [U02](upstreams.md#u02) [U03](upstreams.md#u03) [U04](upstreams.md#u04) [U09](upstreams.md#u09) [U11](upstreams.md#u11) [U14](upstreams.md#u14) [U16](upstreams.md#u16) [U19](upstreams.md#u19) [U20](upstreams.md#u20) [U21](upstreams.md#u21) [U25](upstreams.md#u25) [U26](upstreams.md#u26) [U27](upstreams.md#u27) [U28](upstreams.md#u28) [U29](upstreams.md#u29) [U30](upstreams.md#u30) [U31](upstreams.md#u31) [U32](upstreams.md#u32) [U33](upstreams.md#u33) [U34](upstreams.md#u34) [U35](upstreams.md#u35) [U37](upstreams.md#u37) [U38](upstreams.md#u38) [U39](upstreams.md#u39) [U42](upstreams.md#u42) [U43](upstreams.md#u43) [U44](upstreams.md#u44) [U45](upstreams.md#u45) |

- 直接依赖按 [go.mod](../../go/go.mod)、[go.sum](../../go/go.sum) 与导入代码三处核对。[语言目录](../../go/internal/i18n/catalog.go)使用 `golang.org/x/text v0.45.0`，[登录核验](../../go/internal/enterprise/identity/oidc.go)使用 `github.com/coreos/go-oidc/v3 v3.22.0`。统计范围只含原表 45 个项目。其他模块及其传递依赖须另核对发行清单。
- [公开 SPDX 测试样例](provenance.md)锁定来源提交、文件路径、内容和六个预期包。CC0-1.0 只引用样例的 `dataLicense`。上游索引中的文件 Git blob ID 用于追溯当时读到的内容，不能替代发行版本、提交号或完整许可审查。
- 限定格式指本地解析器只处理所列字段和版本。SCIM 快照、MCP 工具定义和 Inspect 评测均有此边界。仅作设计参考的条目没有在本次证据中认定为直接引入。补证任务用本地算法合并，未加载 OR-Tools。每次变更上游或发行内容时重新核实许可、分发范围与降级路径。

## 从原始快照到当前版本

2026-12-24 UTC 的初始快照为 **17 项合成验收、41 项部分支持、20 项未覆盖**，共 141 次测试引用，涉及 26 个包中的 109 个顶层用例。JSON 的 `previous_snapshot` 保留 56 项分类变化前的状态。下表还列出补强了证据、但分类未变的工作。PR 链接用于定位代码，“本地核对”只表示按工作树复核。

| 工作项与代码 | 复查入口 | 涉及的原始编号 |
| --- | --- | --- |
| [#124](https://github.com/Coff0xc/catchclaw/issues/124) · [PR #130](https://github.com/Coff0xc/catchclaw/pull/130) | [CRM 事前批准](crm-review.md) | K-G12、K-G13、K-G16、K-G18、K-G23 |
| [#127](https://github.com/Coff0xc/catchclaw/issues/127) · [PR #132](https://github.com/Coff0xc/catchclaw/pull/132) | [工作台风险概览](overview.md) | K-G08、K-G09、K-G17、K-G18 |
| [#129](https://github.com/Coff0xc/catchclaw/issues/129) · [PR #134](https://github.com/Coff0xc/catchclaw/pull/134) | [限时例外](exceptions.md) | K-G14、K-G16、K-G17、K-G18、K-G25 |
| [#128](https://github.com/Coff0xc/catchclaw/issues/128) · [PR #135](https://github.com/Coff0xc/catchclaw/pull/135) | [轨迹缺口](portable.md) | K-C4、K-C6、K-G18 |
| [#133](https://github.com/Coff0xc/catchclaw/issues/133) · [PR #137](https://github.com/Coff0xc/catchclaw/pull/137) | [用量与预算](usage.md) | K-E5、K-G18、K-G22、K-G24、K-G27 |
| [#136](https://github.com/Coff0xc/catchclaw/issues/136) · [PR #139](https://github.com/Coff0xc/catchclaw/pull/139) | [统一待办](triage.md) | K-G08、K-G18 |
| [#138](https://github.com/Coff0xc/catchclaw/issues/138) · [PR #146](https://github.com/Coff0xc/catchclaw/pull/146) | [接收端约束](receiver.md) | K-G20 |
| [#145](https://github.com/Coff0xc/catchclaw/issues/145) · [PR #148](https://github.com/Coff0xc/catchclaw/pull/148) | [引导演练](guided-exercise.md) | K-G18 |
| [#140](https://github.com/Coff0xc/catchclaw/issues/140) · [PR #151](https://github.com/Coff0xc/catchclaw/pull/151) | [多语言回归](regression.md) | K-C6、K-D2、K-D4、K-D5、K-D6、K-H05 |
| [#142](https://github.com/Coff0xc/catchclaw/issues/142) · [PR #153](https://github.com/Coff0xc/catchclaw/pull/153) | [受控交接与恢复演练](rehearsal.md) | K-G23、K-G24 |
| [#144](https://github.com/Coff0xc/catchclaw/issues/144) · [PR #155](https://github.com/Coff0xc/catchclaw/pull/155) | [模型制品来源](provenance.md) | K-B1、K-B2、K-B3、K-B4、K-B5、K-B6 |
| [#149](https://github.com/Coff0xc/catchclaw/issues/149) · [PR #156](https://github.com/Coff0xc/catchclaw/pull/156) | [人工治理复核](governance.md) | K-G25 |
| [#147](https://github.com/Coff0xc/catchclaw/issues/147) · [PR #157](https://github.com/Coff0xc/catchclaw/pull/157) | [停机恢复](workbench-recovery.md) | K-G09、K-G26、K-H03、K-H13、K-H14 |
| [#152](https://github.com/Coff0xc/catchclaw/issues/152) · [PR #161](https://github.com/Coff0xc/catchclaw/pull/161) | [审计导出与回执](audit-export.md) | K-C5、K-G26、K-H03、K-H10、K-H14、K-H15 |
| [#150](https://github.com/Coff0xc/catchclaw/issues/150) · [PR #162](https://github.com/Coff0xc/catchclaw/pull/162) | [离线门禁摘要](review-summary.md) | K-A5、K-A6、K-C5、K-F2、K-F3、K-H15 |
| [#154](https://github.com/Coff0xc/catchclaw/issues/154) · [PR #163](https://github.com/Coff0xc/catchclaw/pull/163) | [知识与记忆](knowledge.md) | K-G19、K-H03 |
| [#159](https://github.com/Coff0xc/catchclaw/issues/159) · [PR #164](https://github.com/Coff0xc/catchclaw/pull/164) | [工作台模块登记](workbench-modules.md) | K-G18 |
| [#160](https://github.com/Coff0xc/catchclaw/issues/160) · [PR #165](https://github.com/Coff0xc/catchclaw/pull/165) | [原案影响核对](case-impact.md) | K-G21 |
| [#158](https://github.com/Coff0xc/catchclaw/issues/158) · [PR #169](https://github.com/Coff0xc/catchclaw/pull/169) | [企业登录与目录](identity.md) | K-G14、K-G17、K-G26、K-H06、K-H07、K-H11、K-H14 |
| [#166](https://github.com/Coff0xc/catchclaw/issues/166) · [PR #171](https://github.com/Coff0xc/catchclaw/pull/171) | [工单对账](ticket.md) | K-G07、K-G12、K-G13、K-G16、K-G18、K-G21 |
| [#167](https://github.com/Coff0xc/catchclaw/issues/167) · [PR #172](https://github.com/Coff0xc/catchclaw/pull/172) | [工具变更与补证](toolchange.md) | K-C1、K-E2、K-E4、K-E6、K-G04、K-G18 |
| [#168](https://github.com/Coff0xc/catchclaw/issues/168) · [PR #173](https://github.com/Coff0xc/catchclaw/pull/173) | [语言与时区](display.md) | K-G18、K-H02、K-H09、K-H12 |
| [#80](https://github.com/Coff0xc/catchclaw/issues/80) · [PR #175](https://github.com/Coff0xc/catchclaw/pull/175) | [退款检查点与来源核验](refund-checkpoint-layout.md) | K-E3、K-E6、K-G15 |
| [#141](https://github.com/Coff0xc/catchclaw/issues/141) · [PR #178](https://github.com/Coff0xc/catchclaw/pull/178) | [独立工作台交付](workbench-packages.md) | K-G18、K-H04、K-H09、K-H12 |
| [#170](https://github.com/Coff0xc/catchclaw/issues/170) · [PR #177](https://github.com/Coff0xc/catchclaw/pull/177) | [逐断言核对](promptfoo-assertions.md) | K-D1 |
| [#174](https://github.com/Coff0xc/catchclaw/issues/174) · [PR #181](https://github.com/Coff0xc/catchclaw/pull/181) | [独立复核摘要](review-summary.md) | K-A5、K-A6、K-F3 |
| [#182](https://github.com/Coff0xc/catchclaw/issues/182) · [PR #185](https://github.com/Coff0xc/catchclaw/pull/185) | [跨秒重放一致性](promptfoo-assertions.md) | K-D1、K-E1 |
| [#176](https://github.com/Coff0xc/catchclaw/issues/176) · [PR #187](https://github.com/Coff0xc/catchclaw/pull/187) | [跨版本格式矩阵](acceptance-compatibility.md) | K-F1、K-H01 |
| [#179](https://github.com/Coff0xc/catchclaw/issues/179) · [PR #192](https://github.com/Coff0xc/catchclaw/pull/192) | [时态关系与权限矩阵](access-review.md) | K-G04、K-G05 |
| [#184](https://github.com/Coff0xc/catchclaw/issues/184) · [PR #195](https://github.com/Coff0xc/catchclaw/pull/195) | [处置优先级](impact-priority.md) | K-G08 |
| [#180](https://github.com/Coff0xc/catchclaw/issues/180) · [PR #198](https://github.com/Coff0xc/catchclaw/pull/198) | [签署档案逐声明复验](profile-review.md) | K-A5、K-F3、K-H01 |
| [#188](https://github.com/Coff0xc/catchclaw/issues/188) · [PR #199](https://github.com/Coff0xc/catchclaw/pull/199) | [业务回归与分层对照](evaluation-calibration.md) | K-D5、K-D6 |
| [#194](https://github.com/Coff0xc/catchclaw/issues/194) · [PR #203](https://github.com/Coff0xc/catchclaw/pull/203) | [纯键盘审阅](keyboard-review.md) | K-H12 |
| [#193](https://github.com/Coff0xc/catchclaw/issues/193) · [PR #206](https://github.com/Coff0xc/catchclaw/pull/206) | [离线入口同步](ingress-sync.md) | K-G15 |
| [#191](https://github.com/Coff0xc/catchclaw/issues/191) · [PR #208](https://github.com/Coff0xc/catchclaw/pull/208) | [动态准备成本](refund-dynamic-preparation.md) | K-E3、K-E6 |
| [#202](https://github.com/Coff0xc/catchclaw/issues/202) · [PR #211](https://github.com/Coff0xc/catchclaw/pull/211) | [双租户恢复与审计](tenant-recovery.md) | K-G17、K-G26、K-H10、K-H14 |
| [#197](https://github.com/Coff0xc/catchclaw/issues/197) · [PR #213](https://github.com/Coff0xc/catchclaw/pull/213) | [影响集全量对照](change-impact.md) | K-E6 |
| [#207](https://github.com/Coff0xc/catchclaw/issues/207) · [PR #216](https://github.com/Coff0xc/catchclaw/pull/216) | [金额与时区交接](refund-review.md) | K-H09 |
| [#183](https://github.com/Coff0xc/catchclaw/issues/183) · [PR #219](https://github.com/Coff0xc/catchclaw/pull/219) | [绑定差异与空变更](remediation-check.md) | K-G10 |
| [#186](https://github.com/Coff0xc/catchclaw/issues/186) · [PR #221](https://github.com/Coff0xc/catchclaw/pull/221) | [评分与控制覆盖](producer-coverage.md) | K-D2、K-D3 |
| [#190](https://github.com/Coff0xc/catchclaw/issues/190) · [PR #223](https://github.com/Coff0xc/catchclaw/pull/223) | [接收方最小披露](review-copy.md) | K-C5、K-H15 |
| [#196](https://github.com/Coff0xc/catchclaw/issues/196) · [PR #224](https://github.com/Coff0xc/catchclaw/pull/224) | [异议与证据更正](challenge-review.md) | K-A6 |
| [#200](https://github.com/Coff0xc/catchclaw/issues/200) · [PR #225](https://github.com/Coff0xc/catchclaw/pull/225) | [验证结果受限复用](receipt-reuse.md) | K-E3 |
| [#201](https://github.com/Coff0xc/catchclaw/issues/201) · [PR #231](https://github.com/Coff0xc/catchclaw/pull/231) | [登记档案只读查询](review-mcp.md) | K-F4 |
| [#204](https://github.com/Coff0xc/catchclaw/issues/204) · [PR #233](https://github.com/Coff0xc/catchclaw/pull/233) | [关键翻译回退](translation-review.md) | K-H02 |
| [#205](https://github.com/Coff0xc/catchclaw/issues/205) · [PR #240](https://github.com/Coff0xc/catchclaw/pull/240) | [本地制品审阅](oci-review.md) | K-F5 |
| [#209](https://github.com/Coff0xc/catchclaw/issues/209) · [PR #241](https://github.com/Coff0xc/catchclaw/pull/241) | [隔离升级与回退](offline-upgrade.md) | K-H04 |
| [#210](https://github.com/Coff0xc/catchclaw/issues/210) · [PR #244](https://github.com/Coff0xc/catchclaw/pull/244) | [工作负载轮换](workload-lease.md) | K-H08 |
| [#212](https://github.com/Coff0xc/catchclaw/issues/212) · [PR #247](https://github.com/Coff0xc/catchclaw/pull/247) | [上游身份代理](broker-identity.md) | K-H06、K-H11 |
| [#214](https://github.com/Coff0xc/catchclaw/issues/214) · [PR #248](https://github.com/Coff0xc/catchclaw/pull/248) | [签收与当前证据](evidence-delivery.md) | K-G16、K-G18 |
| [#215](https://github.com/Coff0xc/catchclaw/issues/215) · [PR #251](https://github.com/Coff0xc/catchclaw/pull/251) | [单机接管](dispatch-failover.md) | K-H13 |
| [#217](https://github.com/Coff0xc/catchclaw/issues/217) · [PR #252](https://github.com/Coff0xc/catchclaw/pull/252) | [目录变更与撤权](directory-sync.md) | K-H07 |
| [#218](https://github.com/Coff0xc/catchclaw/issues/218) · [PR #253](https://github.com/Coff0xc/catchclaw/pull/253) | [用途与区域](residency.md) | K-H03、K-H10 |
| [#220](https://github.com/Coff0xc/catchclaw/issues/220) · [PR #257](https://github.com/Coff0xc/catchclaw/pull/257) | [工单队列与回执](ticket-queue.md) | K-G16 |
| [#222](https://github.com/Coff0xc/catchclaw/issues/222) · [PR #259](https://github.com/Coff0xc/catchclaw/pull/259) | [建议草案与无模型对照](repair-drafts.md) | K-G27 |
| [#226](https://github.com/Coff0xc/catchclaw/issues/226) · [PR #260](https://github.com/Coff0xc/catchclaw/pull/260) | [时点窗口与百万事件对照](refund-visibility.md) | K-E6 |
| [#227](https://github.com/Coff0xc/catchclaw/issues/227) · [PR #262](https://github.com/Coff0xc/catchclaw/pull/262) | [撤回公告后重新核实](advisory-status.md) | K-G13 |
| [#228](https://github.com/Coff0xc/catchclaw/issues/228) · [PR #266](https://github.com/Coff0xc/catchclaw/pull/266) | [从回执来源回到检查任务](check-navigation.md) | K-G15 |
| [#229](https://github.com/Coff0xc/catchclaw/issues/229) · [PR #268](https://github.com/Coff0xc/catchclaw/pull/268) | [案件与实际调用的关联](case-continuity.md) | K-G18 |
| [#230](https://github.com/Coff0xc/catchclaw/issues/230) · [PR #225](https://github.com/Coff0xc/catchclaw/pull/225) | [区分重复采集与不同观测时刻](profile-review.md) | K-F3 |
| [#232](https://github.com/Coff0xc/catchclaw/issues/232) · [PR #270](https://github.com/Coff0xc/catchclaw/pull/270) | [逐部署工单交接与独立回执](ticket-workspace.md) | K-G16 |
| [#235](https://github.com/Coff0xc/catchclaw/issues/235) · [PR #273](https://github.com/Coff0xc/catchclaw/pull/273) | [补齐退款行为证据引用](refund-citations.md) | K-G21 |
| [#236](https://github.com/Coff0xc/catchclaw/issues/236) · [PR #273](https://github.com/Coff0xc/catchclaw/pull/273) | [未知币种与累计金额](refund-citations.md) | K-G21 |
| [#237](https://github.com/Coff0xc/catchclaw/issues/237) · [PR #274](https://github.com/Coff0xc/catchclaw/pull/274) | [整批重投与结果一致性](refund-redelivery.md) | K-E6 |
| [#238](https://github.com/Coff0xc/catchclaw/issues/238) · [PR #276](https://github.com/Coff0xc/catchclaw/pull/276) | [历史轮次补证](dispatch-late.md) | K-G15 |
| [#239](https://github.com/Coff0xc/catchclaw/issues/239) · [PR #281](https://github.com/Coff0xc/catchclaw/pull/281) | [登记后独立复核](claimed-gateway.md) | K-G03 |
| [#242](https://github.com/Coff0xc/catchclaw/issues/242) · [PR #282](https://github.com/Coff0xc/catchclaw/pull/282) | [指定签收人与接手期限](owner-receipt.md) | K-G16 |
| [#243](https://github.com/Coff0xc/catchclaw/issues/243) · [PR #283](https://github.com/Coff0xc/catchclaw/pull/283) | [双语值班演练](guided-shift.md) | K-G18 |
| [#245](https://github.com/Coff0xc/catchclaw/issues/245) · [PR #287](https://github.com/Coff0xc/catchclaw/pull/287) | [本轮补证的两个时限](current-receipt.md) | K-G15 |
| [#246](https://github.com/Coff0xc/catchclaw/issues/246) · [PR #289](https://github.com/Coff0xc/catchclaw/pull/289) | [处置要求变化与重新签收](advisory-delivery.md) | K-G16 |
| [#249](https://github.com/Coff0xc/catchclaw/issues/249) · [PR #291](https://github.com/Coff0xc/catchclaw/pull/291) | [公告部署分母与未关联案件](advisory-coverage.md) | K-G13 |
| [#250](https://github.com/Coff0xc/catchclaw/issues/250) · [PR #293](https://github.com/Coff0xc/catchclaw/pull/293) | [复发与重新分派](current-round.md) | K-G16 |
| [#254](https://github.com/Coff0xc/catchclaw/issues/254) · [PR #295](https://github.com/Coff0xc/catchclaw/pull/295) | [从值班步骤查回原案](guided-shift.md) | K-G18 |
| [#255](https://github.com/Coff0xc/catchclaw/issues/255) · [PR #297](https://github.com/Coff0xc/catchclaw/pull/297) | [恢复前预览期限与补发](recovery-preview.md) | K-G26、K-H14 |
| [#256](https://github.com/Coff0xc/catchclaw/issues/256) · [PR #298](https://github.com/Coff0xc/catchclaw/pull/298) | [语言切换和交接摘要](evidence-delivery.md) | K-G16、K-H09 |
| [#258](https://github.com/Coff0xc/catchclaw/issues/258) · [PR #299](https://github.com/Coff0xc/catchclaw/pull/299) | [百万事件首屏逐段实测](refund-query-phases.md) | K-E6 |
| [#261](https://github.com/Coff0xc/catchclaw/issues/261) · [PR #299](https://github.com/Coff0xc/catchclaw/pull/299) | [七步演练后独立核对业务影响](shift-impact.md) | K-G18 |
| [#263](https://github.com/Coff0xc/catchclaw/issues/263) · [PR #299](https://github.com/Coff0xc/catchclaw/pull/299) | [工单两端与备份对账](recovery-delivery.md) | K-G26、K-H14 |
| [#264](https://github.com/Coff0xc/catchclaw/issues/264) · [PR #299](https://github.com/Coff0xc/catchclaw/pull/299) | [限定多任务只读查询](refund-batch.md) | K-E6 |
| [#265](https://github.com/Coff0xc/catchclaw/issues/265) · [PR #300](https://github.com/Coff0xc/catchclaw/pull/300) | [四类检查的独立分母](inspection.md) | K-G15、K-G21 |
| [#267](https://github.com/Coff0xc/catchclaw/issues/267) · [PR #300](https://github.com/Coff0xc/catchclaw/pull/300) | [联合巡检的交接和重启](inspection-schedule.md) | K-G15、K-G16 |
| [#269](https://github.com/Coff0xc/catchclaw/issues/269) · [PR #300](https://github.com/Coff0xc/catchclaw/pull/300) | [在工作台选择、交接与退出联合巡检](combined-checks.md) | K-G18、K-G16 |
| [#271](https://github.com/Coff0xc/catchclaw/issues/271) · [PR #301](https://github.com/Coff0xc/catchclaw/pull/301) | [多部署、三轮历史和并发读者实测](workbench-scale.md) | K-G18 |
| [#272](https://github.com/Coff0xc/catchclaw/issues/272) · [PR #301](https://github.com/Coff0xc/catchclaw/pull/301) | [大列表的逐页操作与浏览器计时](workbench-browser-scale.md) | K-G18、K-H12 |
| [#275](https://github.com/Coff0xc/catchclaw/issues/275) · [PR #301](https://github.com/Coff0xc/catchclaw/pull/301) | [分开测量浏览器首次打开和回访](workbench-startup.md) | K-G18 |
| [#277](https://github.com/Coff0xc/catchclaw/issues/277) · [PR #302](https://github.com/Coff0xc/catchclaw/pull/302) | [同批次回执冲突与双时钟复核](source-retry.md) | K-G01、K-G12、K-G13 |
| [#280](https://github.com/Coff0xc/catchclaw/issues/280) · [PR #302](https://github.com/Coff0xc/catchclaw/pull/302) | [批查首字节与完整结果的等待时间](refund-operator-wait.md) | K-E6 |
| [#278](https://github.com/Coff0xc/catchclaw/issues/278) · [PR #302](https://github.com/Coff0xc/catchclaw/pull/302) | [换组后重新核实归属与签收](current-owner.md) | K-G03、K-G13、K-G16 |
| [#279](https://github.com/Coff0xc/catchclaw/issues/279) · [PR #302](https://github.com/Coff0xc/catchclaw/pull/302) | [按有效部署编号跨页检索原案](deployment-search.md) | K-G18 |
| [#284](https://github.com/Coff0xc/catchclaw/issues/284) · [PR #302](https://github.com/Coff0xc/catchclaw/pull/302) | [联合巡检在概览与分诊单列待办](inspection-triage.md) | K-G16、K-G18 |
| [#285](https://github.com/Coff0xc/catchclaw/issues/285) · [PR #303](https://github.com/Coff0xc/catchclaw/pull/303) | [复制前复核交接摘要](brief-freshness.md) | K-G16 |
| [#286](https://github.com/Coff0xc/catchclaw/issues/286) · [PR #303](https://github.com/Coff0xc/catchclaw/pull/303) | [在案件与复核之间保留选中的原件](history-navigation.md) | K-G18、K-H12 |
| [#288](https://github.com/Coff0xc/catchclaw/issues/288) · [PR #303](https://github.com/Coff0xc/catchclaw/pull/303) | [导入回执不明时只读核对原批次](import-receipts.md) | K-G01、K-G17、K-G18 |
| [#290](https://github.com/Coff0xc/catchclaw/issues/290) · [PR #303](https://github.com/Coff0xc/catchclaw/pull/303) | [阅读交接摘要后留在当前演练](shift-brief.md) | K-G16、K-G18、K-H12 |
| [#292](https://github.com/Coff0xc/catchclaw/issues/292) · [PR #304](https://github.com/Coff0xc/catchclaw/pull/304) | [500 项整批调用与首批之后的单任务耗时](refund-batch-wait.md) | K-E6 |
| [#294](https://github.com/Coff0xc/catchclaw/issues/294) · [PR #304](https://github.com/Coff0xc/catchclaw/pull/304) | [按业务与获知时点分开回放原案和撤权对照](refund-timeline-engine.md) | K-G21、K-E6 |
| [#296](https://github.com/Coff0xc/catchclaw/issues/296) · [PR #304](https://github.com/Coff0xc/catchclaw/pull/304) | [从匹配的原案查证退款轨迹](refund-timeline.md) | K-G18、K-G21 |

## 启动条件与外部依赖

每项均可继续做 L 类本地开发。表内附加标记指出扩大验证范围所需的条件。原 W 编号和前置项只用于追溯初始分工，当前启动顺序按 #28 的 P0–P3 与授权范围决定。

| 标记 | 适用条件 |
| --- | --- |
| `L` | 当前可在隔离环境核验。使用仓库夹具、合成材料、固定时钟或本机模拟服务，不需要客户接入。 |
| `P0` | 按 #28 在本机对照入口与公告两条演练。后台重启、重复任务、回执、认领和交接需逐项验，独立新用户完成度另计。 |
| `P1` | 现场需具名租户、授权区域与用途、两团队至少两部署、获准目录及网关、独立外部监测和同版本业务记录。两轮对照通过、净工时下降再扩源。 |
| `P2` | 真实跨系统关联需受权的部署身份、有效时窗、任务与业务映射、独立账本或边界观测及数据分类。缺相应来源只报已证事实。 |
| `P3` | 扩大协作依赖已完成的现场对照、具名多团队、企业接收端及撤权、恢复、审计和去重验收。 |
| `CRM` | #43 现场另需客户只读授权、两路独立来源、至少 20 组人工预标注的真实配对、两种流程工时和关单后 30 天随访。 |
| `FMT` | 互操作需固定外部格式和版本、可复算的导出及反例。复用第三方样例或代码前核实许可与再分发范围。自有合成测试可先行。 |
| `R` | 外发或分发前需确定接收范围、独立信任配置、材料披露与保留规则。真实数据另需客户授权和区域准入。 |
| `ID` | 身份接入需企业指定受信发行方、账号与目录映射、租户范围、角色撤销和会话策略。可先用本机模拟服务。 |
| `X` | 真实变更需客户单独审批、受限执行点、版本与幂等约束、停止和恢复演练。默认保留人工交接。 |
| `OPS` | 生产运行需指定区域、备份和密钥策略、恢复目标、隔离恢复环境与独立核验人。 |
| `LANG` | 语言能力上线需目标语言、关键内容审阅人及适用的本地化、辅助技术或行为样本。界面翻译与行为评测分别取证。 |
| `DATA` | 真实样本和治理结论需使用授权、去标识化、适用范围、独立标注或负责人的正式签署。模型建议另需独立对照集。 |
| `EXT` | 连接外部服务需已获授权的测试端点、最小身份、收发范围和可验证回执。本地可先做导出或模拟端测试。 |

## A · 证据与信任

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-A1 双轨样例**<br>[W01](delivery.md#w01) · 测试<br>[U01](upstreams.md#u01) | 合成验收<br>L | CI 对四个导入件核对双轴结论和退出码。本地审批配置另经验证器求值，严格模式可通过。结论限固定示例，外部文件不能自称本地可信。 [实现](../../go/pkg/catchclaw/acceptance/engine.go) · [测试](../../go/pkg/catchclaw/acceptance/examples_test.go) | 修改同一配置再次跑四组 CLI 和本地对照，逐项检查退出码与处置。 |
| **K-A2 证据归属**<br>[W02](delivery.md#w02) · 自研<br>[U01](upstreams.md#u01) [U03](upstreams.md#u03) | 合成验收<br>L | 逐声明筛选组件、控制与提示，冲突判断和验证器使用同一可见集。归属正确只证明证据适用性，外部证据仍保留原信任等级。 [实现](../../go/pkg/catchclaw/acceptance/index.go) · [测试](../../go/pkg/catchclaw/acceptance/scope_test.go) | 给同一组件再加一项无关控制，回放确认相关覆盖和冲突均不变。 |
| **K-A3 计划绑定**<br>[W03](delivery.md#w03) · 自研<br>[U05](upstreams.md#u05) [U24](upstreams.md#u24) | 合成验收<br>L | 载入计划时校验内容标识，实际 Overlay 和签发输入必须匹配。只约束本地计划与运行输入，企业策略的来源需单独授权。 [实现](../../go/pkg/catchclaw/acceptance/plan.go) · [测试](../../go/pkg/catchclaw/acceptance/plan_binding_test.go) | 用同编号不同内容的计划和不同生产方信任表复跑，均应拒绝。 |
| **K-A4 签发人授权**<br>[W03](delivery.md#w03) · 自研<br>[U04](upstreams.md#u04) [U01](upstreams.md#u01) | 合成验收<br>R | 有效签名、可信密钥和获授权角色可分别判断，严格发布核对主体和有效期。测试签名无法授予客户发布权，生产信任根由接收方配置。 [实现](../../go/pkg/catchclaw/attestation/attestation.go) · [测试](../../go/pkg/catchclaw/attestation/release_test.go) | 按候选、基线和质疑角色重放过期、错角色与错主体的有效签名。 |
| **K-A5 离线重算**<br>[W15](delivery.md#w15) · 自研<br>[U01](upstreams.md#u01) [U02](upstreams.md#u02) | 合成验收<br>R · CRM | 接收方用自己的授权、策略、版本与原件逐声明离线复算，逐项指出签署结论差异和缺件。限定登记的档案。仅能验签时不能签发放行结论。 [实现](../../go/internal/enterprise/profilereview/check.go) · [测试](../../go/internal/enterprise/profilereview/review_test.go) | 在断网环境删去一份原件再恢复，核对每条差异、退出码和签署原文。 |
| **K-A6 质疑闭环**<br>[W27](delivery.md#w27) · 自研<br>[U02](upstreams.md#u02) [U03](upstreams.md#u03) | 合成验收<br>R | 复核意见绑定原收据、相关变更、新证据和独立复算，保留其他异议及已签历史。受权范围外或只有摘要变化时异议保留。 [实现](../../go/internal/enterprise/reviewsummary/corrections.go) · [测试](../../go/cmd/review-summary/correction_cases_test.go) | 对同一质疑分别提交无关更改、合格更正和错范围复审，只有合格更正可消解。 |

## B · 清单与供应链

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-B1 SPDX 识别**<br>[W04](delivery.md#w04) · 兼容<br>[U06](upstreams.md#u06) | 合成验收<br>FMT | 锁定 SPDX 2.3 官方 Maven 样例，核对六个包标识与唯一已声明的校验值，另五项保持缺失。未知主版本提示支持范围。公开样例依据文档内的 CC0-1.0 声明使用。通过限定字段检查不代表支持全部 SPDX 图关系。 [实现](../../go/pkg/catchclaw/acceptance/inventory_profiles.go) · [测试](../../go/pkg/catchclaw/acceptance/inventory_profiles_test.go) | 加入另一份获准的 2.3 样例，核对多算法、缺摘要和重名包，记录未支持的语义。 |
| **K-B2 模型清单**<br>[W21](delivery.md#w21) · 兼容<br>[U23](upstreams.md#u23) | 合成验收<br>FMT | 在受限 CycloneDX 1.6 模型卡中分别追踪训练和评测数据集。缺版本时保留引用，模型和构建材料均待核。只核对本地文件中的标识、用途和摘要，未验证供应方实际训练过程。 [实现](../../go/pkg/catchclaw/acceptance/model_profiles.go) · [测试](../../go/internal/enterprise/provenance/evaluate_test.go) | 由获准导出端提供两版模型卡，重放角色互换、缺版本和摘要冲突。 |
| **K-B3 资产对齐**<br>[W21](delivery.md#w21) · 兼容<br>[U10](upstreams.md#u10) [U23](upstreams.md#u23) | 合成验收<br>FMT | 把 Syft 16.1.13、CycloneDX 和 SPDX 清单中的同一制品对齐。异版本保留两项，别名冲突要求复审。限定通用包标识、文件摘要和部署绑定。不能仅凭显示名跨版本合并。 [实现](../../go/pkg/catchclaw/acceptance/model_profiles.go) · [测试](../../go/internal/enterprise/provenance/evaluate_test.go) | 用实际获准的多包导出对照同名异版本、缺文件关系和冲突别名，给出逐对象去向。 |
| **K-B4 声明主体**<br>[W21](delivery.md#w21) · 兼容<br>[U05](upstreams.md#u05) | 合成验收<br>FMT | 解析 in-toto Statement v1 的两个主体，只将摘要匹配的一项绑定制品，未知谓词保留证据并挂起。绑定只表明陈述指向该制品。构建者与过程另行核验。 [实现](../../go/pkg/catchclaw/acceptance/statement_profiles.go) · [测试](../../go/pkg/catchclaw/acceptance/inventory_profiles_test.go) | 用获准构建产物复核多主体、未知谓词和缺失摘要，核对未定原因与引用。 |
| **K-B5 VEX 范围**<br>[W21](delivery.md#w21) · 兼容<br>[U12](upstreams.md#u12) | 合成验收<br>FMT | 受限 OpenVEX 0.2.0 输入保留三个版本的产品状态，当前部署单独判定。同范围矛盾挂起，受影响版本可见。当前结论只描述适用的外部陈述。部署实际生效与业务复核仍需独立取证。 [实现](../../go/pkg/catchclaw/acceptance/statement_profiles.go) · [测试](../../go/internal/enterprise/provenance/evaluate_test.go) | 以获准的多版本厂商声明复验撤回、冲突、产品更名和适用时间窗。 |
| **K-B6 构建来源**<br>[W21](delivery.md#w21) · 集成<br>[U24](upstreams.md#u24) [U04](upstreams.md#u04) | 合成验收<br>FMT · R | 在独立配置的测试信任下分别核对主体、构建者、构建方式、两项材料和证明时效。签名有效但构建者未获批仍挂起。只覆盖限定 SLSA v1 谓词与本地证明。未据此认证构建平台、供应方或发布权限。 [实现](../../go/internal/enterprise/provenance/proof.go) · [测试](../../go/internal/enterprise/provenance/evaluate_test.go) | 在客户独立信任配置下验证获批来源、旧密钥、缺材料和构建方式变化。 |

## C · 工具与行为证据

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-C1 工具契约**<br>[W16](delivery.md#w16) · 兼容<br>[U22](upstreams.md#u22) | 合成验收<br>FMT | 比较两版 MCP 工具定义，键与集合换序不产生差异。必填项、输出和说明单列，单加必填项命中两项任务。仅处理受支持的 JSON Schema 子集。遇到远程引用或未支持的关键字拒绝输入，无法证明工具实际行为。 [实现](../../go/internal/enterprise/toolchange/schema.go) · [测试](../../go/internal/enterprise/toolchange/toolchange_test.go) | 以额外的获准定义复核嵌套字段、方言差异和未知关键字，分别记录比较结果和拒绝原因。 |
| **K-C2 工具事件**<br>[W12](delivery.md#w12) · 兼容<br>[U07](upstreams.md#u07) | 合成验收<br>P2 | 版本化工具导出以 trace 与 span 标识去重，缺关联键显示待匹配。受限 OTLP 另测敏感正文丢弃与重复项。原生 CRM 导出可做业务核对。OTLP 视图仅保留候选，不能独自证明审批或到账。 [实现](../../go/internal/enterprise/ingest/activity.go) · [测试](../../go/internal/cli/risk_correlate_test.go) | 把同一条导出重复送达，再移除关联键，确认只保留一条尝试且不虚构业务结果。 |
| **K-C3 审批顺序**<br>[W12](delivery.md#w12) · 自研<br>[U03](upstreams.md#u03) [U07](upstreams.md#u07) | 合成验收<br>P2 | 同一配置下可区分事前批准、事后批准、对象不一致、缺关联和时间相同。仅核对已取得的独立证据，未设在线拦截点。 [实现](../../go/internal/enterprise/verification/approval.go) · [测试](../../go/internal/enterprise/verification/approval_test.go) | 用同一操作换主体、对象、过期时点和账本缺口，分开断言审批与实际效果。 |
| **K-C4 轨迹缺口**<br>[W16](delivery.md#w16) · 兼容<br>[U13](upstreams.md#u13) [U07](upstreams.md#u07) | 合成验收<br>FMT · P2 | 在受限 OTLP JSON 中保留 OpenInference 类型，按范围、trace、span 核对父子关系与采样位。缺父、晚到、重复、冲突、跨轨迹和环路均有逐段解释。只统计收到的脱敏段。未采样或缺段均不能推断外部操作没有发生。 [实现](../../go/internal/enterprise/portable/trace.go) · [测试](../../go/internal/enterprise/portable/trace_test.go) | 用已获许可的两种独立导出重放相同链路，比较采样缺口、父晚到和边界丢失，验证不增加业务结论。 |
| **K-C5 脱敏分享**<br>[W16](delivery.md#w16) · 自研<br>[U02](upstreams.md#u02) [U13](upstreams.md#u13) | 合成验收<br>R | 按接收人和允许字段生成分级副本，列出原件引用、可查差异和缺件上限。摘要接收人不能从副本独立复算原文。 [实现](../../go/internal/enterprise/disclosure/projection.go) · [测试](../../go/internal/enterprise/disclosure/review_test.go) | 比较同区原件、异区摘要、拒绝和中断写入，核对每份文件的披露清单。 |
| **K-C6 线上回归**<br>[W22](delivery.md#w22) · 兼容<br>[U14](upstreams.md#u14) | 合成验收<br>DATA · FMT | 把经许可、脱敏并有独立复核结论的合成观测转成回放包。重试不扩样，模型与配置变化另建基线，导出前重验授权。只复算已提供记录与断言。没有采集客户轨迹、运行原模型或直接接入 MLflow。 [实现](../../go/internal/enterprise/regression/fixtures.go) · [测试](../../go/internal/enterprise/regression/inspect_test.go) | 用授权失败样本复核源头撤回、导出许可和重复尝试。跨版本重放应逐项解释变化。 |

## D · 评测与可比性

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-D1 断言对齐**<br>[W22](delivery.md#w22) · 兼容<br>[U17](upstreams.md#u17) | 合成验收<br>FMT | 在合成 Promptfoo 报告里，用例得分 0.99 且汇总通过时，退款批准断言仍可单独失败。按计划、导出和逐项映射核对，缺失、冲突与未映射均不放行。外部结果只提供支持。现有限定版本与本地映射不能授予独立验证权，旧版聚合记录不计入单项控制覆盖。 [实现](../../go/pkg/catchclaw/acceptance/promptfoo.go) · [测试](../../go/pkg/catchclaw/acceptance/promptfoo_test.go) | 以获准的两版导出复测断言顺序、同名跨用例和组件、评分错误及缺失项，核对 CLI 与离线重导一致。 |
| **K-D2 评分器绑定**<br>[W22](delivery.md#w22) · 兼容<br>[U08](upstreams.md#u08) | 合成验收<br>FMT | 按导出、声明、评分器版本和数值方向核对 PyRIT 映射。变更或缺映射时不套用旧结论。仅限登记的格式。外部评分最多提供支持。 [实现](../../go/pkg/catchclaw/acceptance/pyrit_binding.go) · [测试](../../go/pkg/catchclaw/acceptance/producer_coverage_test.go) | 改动评分方向、版本及对应行，逐项复核未定、外部支持与独立验证。 |
| **K-D3 报告覆盖**<br>[W22](delivery.md#w22) · 兼容<br>[U18](upstreams.md#u18) | 合成验收<br>FMT | 对照报告状态、实际执行范围、列明的控制和逐条发现，区分零执行与完成后零结果。只接受登记的报告版本与明确列出的控制。 [实现](../../go/pkg/catchclaw/acceptance/producer_adapters.go) · [测试](../../go/pkg/catchclaw/acceptance/producer_coverage_test.go) | 将空报告、缺控制、统计不符和已完成的零发现报告逐项对照。 |
| **K-D4 样本重试**<br>[W22](delivery.md#w22) · 兼容<br>[U15](upstreams.md#u15) | 合成验收<br>FMT | 用受限 Inspect 样本和轮次重建逐项评分。重试与重复轮次不扩增样本，缺轮、未计分和冲突分别记录，先前失败保留。范围为已裁剪的结构化导出。没有加载原生日志包或重新请求模型。 [实现](../../go/internal/enterprise/regression/inspect.go) · [测试](../../go/internal/enterprise/regression/inspect_test.go) | 用获准导出端生成固定版本对照集，逐轮核对缺失、评分器变化、重复与更正。 |
| **K-D5 基线可比性**<br>[W23](delivery.md#w23) · 复刻<br>[U03](upstreams.md#u03) [U15](upstreams.md#u15) | 合成验收<br>FMT | 冻结任务、数据集、评分含义、采样和版本对，逐流程比较退化与恢复。仅使用预登记的合成样本，禁止由不可比变更声称改善。 [实现](../../go/internal/enterprise/calibration/cohort.go) · [测试](../../go/internal/enterprise/calibration/contract_test.go) | 在固定样本上替换评分器与采样参数，检查阻断原因及各任务差异。 |
| **K-D6 统计校准**<br>[W23](delivery.md#w23) · 测试<br>[U15](upstreams.md#u15) [U14](upstreams.md#u14) | 合成验收<br>DATA | 按预先冻结的样本族和分层报告误放行与最差界限，独立族不足时保留未知。试点报告另用冻结的人工标签核对误判、业务回归及缺证，未引入现场数据。固定生成分布不能代表客户人群或真实模型表现。 [实现](../../go/internal/enterprise/calibration/strata.go) · [测试](../../go/internal/enterprise/calibration/strata_test.go) | 复算各层分母、尾部区间和最差层，删减独立族后核对结论降级。 |

## E · 变更影响与重验

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-E1 语义指纹**<br>[W05](delivery.md#w05) · 自研<br>[U25](upstreams.md#u25) [U02](upstreams.md#u02) | 合成验收<br>L | 逐声明指纹使用适用证据、完整性与裁决，运行标识独立保留。可定位实质变化的声明。指纹相同只说明该计算范围内语义一致，不能自行延长授权。 [实现](../../go/pkg/catchclaw/acceptance/semantics.go) · [测试](../../go/pkg/catchclaw/acceptance/semantics_test.go) | 重导同一证据、追加无关项、变更相关事实及审批到期，逐组对照指纹和运行身份。 |
| **K-E2 反向依赖**<br>[W17](delivery.md#w17) · 复刻<br>[U11](upstreams.md#u11) [U09](upstreams.md#u09) | 合成验收<br>P2 | 同名工具按部署隔离。沿证据、验证器、声明回查受影响任务，用第二种遍历复核。缺边时由一项直接命中扩大到同部署四项。只覆盖显式登记的依赖。未知任务另计缺口，不能推定其他部署或编造缺失路径。 [实现](../../go/internal/enterprise/toolchange/graph.go) · [测试](../../go/internal/enterprise/toolchange/toolchange_test.go) | 以新一批获准工具对照独立人工标注，按部署核实缺边、回路和来源撤回后的复核范围。 |
| **K-E3 结果复用**<br>[W26](delivery.md#w26) · 复刻<br>[U25](upstreams.md#u25) | 合成验收<br>L | 接收方复验原件、验证器和信任范围，命中可省去验证器调用，失效或派生数据损坏后重算。仅限登记的审批控制和合成信任。无权请求没有验证器结果。 [实现](../../go/internal/enterprise/recheck/run.go) · [测试](../../go/internal/enterprise/recheck/run_test.go) | 重启后比较命中、失效、混合批次与强制全量的结论及调用次数。 |
| **K-E4 补证计划**<br>[W17](delivery.md#w17) · 复刻<br>[U26](upstreams.md#u26) [U09](upstreams.md#u09) | 合成验收<br>P0 | 按合法来源和预计工时合并补证。合成演练用两份申请覆盖四项需求中的三项，共 18 人分钟。第四项来源撤权，仍须补证。只对有限候选求最低合计工时，估算不含未知任务和等待时间。建议不会派单或放行。 [实现](../../go/internal/enterprise/toolchange/plan.go) · [测试](../../go/internal/enterprise/toolchange/toolchange_test.go) | 用实际获准的工时对照合并与分开申请，验证增量成本、同价排序和撤权后的缺口。 |
| **K-E5 策略回放**<br>[W26](delivery.md#w26) · 自研<br>[U16](upstreams.md#u16) [U27](upstreams.md#u27) | 合成验收<br>L | 先冻结可见事实，再按两版限额分别核对每个任务和整个部署。区分阈值变化、启停、结论变化与证据缺口，策略变更不改事实摘要。限七类用量与故障预算规则。不能把阈值差异解释为模型改进。 [实现](../../go/internal/enterprise/usage/policy.go) · [测试](../../go/internal/enterprise/usage/evaluate_test.go) | 将同样的冻结和逐规则归因用于一项授权规则，分别替换策略和证据，验证跳过、结论变化与摘要边界。 |
| **K-E6 全量对照**<br>[W26](delivery.md#w26) · 测试<br>[U09](upstreams.md#u09) [U19](upstreams.md#u19) | 合成验收<br>L | 冻结人工影响标签，按任务核对增量与全量，派生索引失效时退回原件回放。整批重投逐条比对。百万事件、20 并发同机比较首次、变化时点与重复查询。只读批查可限定工作数，启用快速摘要仍保留完整结果对照。目录整理原型缩小了叶页数，却让 16 对小库对照的用户等待全部增加。本轮未上线。四种显式选项、三组任务和同文件重启共核对 12,000 项首屏。批查总等待与单任务 P95 分别验收。覆盖已登记的工具与策略变化。不能由此推断所有模型变化的影响或查询性能。 [实现](../../go/internal/enterprise/changeimpact/index.go) · [测试](../../go/internal/enterprise/changeimpact/binding_test.go) | 替换一条关联或修订，比较每个关键标签和漏判数，再强制撤回索引。 |

## F · 扩展与交付

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-F1 格式契约**<br>[W04](delivery.md#w04) · 测试<br>[U19](upstreams.md#u19) | 合成验收<br>FMT | 九类文档覆盖必填项、枚举与本地引用。另以 #99 和当前 CLI 交叉读取，核对签名与篡改反例。仅适用于已列版本与格式。跨版本脚本和常规 Go 测试分别运行。 [实现](../../go/pkg/catchclaw/acceptance/engine.go) · [测试](../../go/pkg/catchclaw/acceptance/schema_contract_test.go) | 新发行前固定上一构建，双向复放有效、缺件、错误枚举与错钥样本。 |
| **K-F2 PR 摘要**<br>[W19](delivery.md#w19) · 集成<br>[U20](upstreams.md#u20) [U27](upstreams.md#u27) | 合成验收<br>EXT | 读取签名候选与独立信任输入，以最终门禁生成受限摘要和机器结果。候选通过但存在未解决异议时显示挂起，补证项受限，原始会话不输出。只核对本地材料，未向远端 PR 发布评论或获得上线权。 [实现](../../go/cmd/review-summary/main.go) · [测试](../../go/internal/enterprise/reviewsummary/review_test.go) | 向受权接收端提供脱敏结果，重放同一阻断项，验证展示与退出码一致且不泄露输入路径或正文。 |
| **K-F3 离线审阅包**<br>[W15](delivery.md#w15) · 自研<br>[U02](upstreams.md#u02) [U01](upstreams.md#u01) | 合成验收<br>R · CRM | 接收方单独固定版本、授权、清单与信任，核对可携档案、原件和缺失时的降级。两路离线运行器分别复核。信任根由接收人提供。示例不含生产密钥。 [实现](../../go/internal/enterprise/profilereview/packet.go) · [测试](../../go/internal/enterprise/profilereview/materials_test.go) | 用新档案在两个隔离环境分别复算，删除原件，比较两端报告与退出码。 |
| **K-F4 只读 MCP**<br>[W27](delivery.md#w27) · 兼容<br>[U22](upstreams.md#u22) | 合成验收<br>R | 本机只读 MCP 资源按授权引用读取档案。双版本原生进程逐项对照离线 CLI，覆盖缺件、撤权和差异。仅有本机标准输入输出。无采集、写入或审批接口。 [实现](../../go/cmd/review-mcp/server.go) · [测试](../../go/cmd/review-mcp/protocol_test.go) | 固定客户端和协议版，比较同进程内材料变化、迟到取消和最终权限失效。 |
| **K-F5 OCI 关联**<br>[W27](delivery.md#w27) · 集成<br>[U21](upstreams.md#u21) [U05](upstreams.md#u05) | 合成验收<br>EXT · R | 按制品摘要和接收授权查本地 OCI 审阅材料。同标签的新旧主体分别取回并离线核对附件。仅处理指定本地布局，未对接在线仓库。 [实现](../../go/internal/enterprise/reviewoci/layout.go) · [测试](../../go/internal/enterprise/reviewoci/layout_test.go) | 在获准导出的布局核对多个附件、标签移动、缺块、主体不符和接收范围变化。 |
| **K-F6 适配器注册**<br>[W06](delivery.md#w06) · 复刻<br>[U10](upstreams.md#u10) [U19](upstreams.md#u19) | 合成验收<br>FMT | 已按版本化 schema 登记本地解析器。未知或同时命中两个适配器均拒绝。适用范围是显式版本标识的本地格式，未实现任意文件的语义猜测或动态扩展。 [实现](../../go/internal/enterprise/ingest/adapters.go) · [测试](../../go/internal/enterprise/ingest/ingest_test.go) | 新增一个测试适配器，复跑唯一匹配、歧义和未知版本，确认裁决逻辑无需改变。 |

## G · 企业风险与修复

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-G01 来源登记与批次**<br>[W06](delivery.md#w06) · 复刻<br>[U28](upstreams.md#u28) [U35](upstreams.md#u35) | 合成验收<br>P1 · CRM | 登记来源后校验租户、区域、作用域和批次。部分分页保留未完成状态，不发完成游标。同一批次在截止时刻内有矛盾回执时拒绝按顺序采信。导入回执不明时，重新选择原文件可核对内容是否已存在，无法据此反推哪一次请求写入。本地授权导出只证明声明范围内的批次，未验证真实来源覆盖。 [实现](../../go/internal/enterprise/ingest/ingest.go) · [测试](../../go/internal/enterprise/ingest/ingest_test.go) | 用连续两页逐次重放，模拟中断、跨租户第二页和相同批次重试，核对完整度与游标。 |
| **K-G02 观测归一化**<br>[W06](delivery.md#w06) · 自研<br>[U34](upstreams.md#u34) | 合成验收<br>P1 | 规范观测保留来源、外部标识和证据引用，重放去重，未知采集时间保持未知。标识相同但内容改变属于冲突，导入时间不能给原事件补时。 [实现](../../go/internal/enterprise/ingest/ingest.go) · [测试](../../go/internal/enterprise/ingest/ingest_test.go) | 补录早发生晚到的事实，核对采集、到达、重复和冲突四种语义。 |
| **K-G03 资产去重与归属**<br>[W07](delivery.md#w07) · 复刻<br>[U28](upstreams.md#u28) | 合成验收<br>P1 | 稳定身份按租户、区域和环境区分。受信别名可指向同一部署，人员离开后回到待认领。清单外对象在认领后的新一轮核对网关和独立回执，旧回执保持原轮次。复核按最新来源引用确定部署归属，证据冲突时保留待核状态。同名或冲突别名不能自动合并，现场归属需资产团队独立确认。 [实现](../../go/internal/enterprise/inventory/inventory.go) · [测试](../../go/internal/enterprise/inventory/inventory_test.go) | 在两个实际部署对照别名、换绑和离职事件，核对历史负责人和当前接单对象。 |
| **K-G04 时间化关系图**<br>[W07](delivery.md#w07) · 自研<br>[U11](upstreams.md#u11) | 合成验收<br>P2 | 按时点跟踪多跳配置、委托、调用、交付与独立后果，覆盖有环、撤权与迟到更正。可达不能证明实际调用或业务生效。 [实现](../../go/internal/enterprise/catalog/trace.go) · [测试](../../go/internal/enterprise/catalog/trace_test.go) | 引入两个独立导出，核对稳定标识、同名关系、历史窗口与断流后路径。 |
| **K-G05 授权判定接口**<br>[W08](delivery.md#w08) · 集成<br>[U29](upstreams.md#u29) | 合成验收<br>P1 · EXT | CRM 按动作、主体、有效条件与策略版本生成允许、拒绝和未知矩阵。每个检查点对照 18 个独立预期格。本机矩阵无法证明与客户策略引擎等价。 [实现](../../go/internal/enterprise/accessreview/crm.go) · [测试](../../go/internal/enterprise/accessreview/accessreview_test.go) | 由获准的外部决策方核对相同矩阵，分列条件不完整、策略变化和授权撤销。 |
| **K-G06 用途与权限差集**<br>[W08](delivery.md#w08) · 自研<br>[U29](upstreams.md#u29) [U16](upstreams.md#u16) | 合成验收<br>CRM | CRM 模板可区分两个过权、余下的正常审批依赖、必要权限缺口和证据缺口。只适用受支持的资源与条件表达式。未知条件不推为过权。 [实现](../../go/internal/enterprise/exposure/exposure.go) · [测试](../../go/internal/enterprise/exposure/exposure_test.go) | 现场分别移除必要读权限、放宽写条件和缺失用途表，核对每项解释及覆盖分母。 |
| **K-G07 根因归并**<br>[W09](delivery.md#w09) · 自研<br>[U30](upstreams.md#u30) [U31](upstreams.md#u31) | 合成验收<br>P0 · P1 | CRM 按范围和根因归并，保留受影响与正常实例。公告与工单对账都能展开三个部署，逐项列出负责人和处置。部署仍须分别复核。工单状态、共享标题或单项修复均不能说明其他部署已修复。 [实现](../../go/internal/enterprise/ticket/reconcile.go) · [测试](../../go/internal/enterprise/ticket/reconcile_test.go) | 在同名公告中更换发布来源或部署绑定，验证原案、责任人和复发轮次不串用。 |
| **K-G08 处置优先级**<br>[W09](delivery.md#w09) · 自研 | 合成验收<br>P1 | 按具体后果、信息敏感度、关键业务和补偿控制排序，区分先处置与先核实。重复观测不增加优先级。样例中 14 案有 13 案进入排序，未覆盖对象单列。 [实现](../../go/internal/enterprise/priority/evaluate.go) · [测试](../../go/internal/enterprise/priority/evaluate_test.go) | 由实际负责人核对排序理由，测量缺证转交与漏接率，保留未覆盖分母。 |
| **K-G09 生命周期台账**<br>[W10](delivery.md#w10) · 自研<br>[U30](upstreams.md#u30) [U35](upstreams.md#u35) | 合成验收<br>CRM | 本地事件台账可重放，拒绝过期并发写。概览重建旧版变更，已读进度与处置分离。范围缩小或来源失联不能关闭旧案。恢复时重新核对日志。只有本地台账的恢复语义，未承诺跨节点一致性或高可用。 [实现](../../go/internal/enterprise/workbench/recovery_snapshot.go) · [测试](../../go/internal/enterprise/workbench/recovery_test.go) | 故障注入后比较历史与当前视图，核对旧修订写入和断流均不覆写已保存事实。 |
| **K-G10 受限差异生成**<br>[W11](delivery.md#w11) · 复刻<br>[U33](upstreams.md#u33) | 合成验收<br>CRM | 核对原始绑定、获准计划与变更回执。只允许受审字段，目标已经满足时返回可核对的空差异。未知不能当作零差异，命令不写生产。 [实现](../../go/internal/enterprise/remediation/binding_check.go) · [测试](../../go/internal/enterprise/remediation/binding_negative_test.go) | 在同一计划下回读部分修复、越界变化、已满足目标及回退，核对前置版本。 |
| **K-G11 业务影响预演**<br>[W11](delivery.md#w11) · 自研<br>[U29](upstreams.md#u29) [U16](upstreams.md#u16) | 合成验收<br>CRM | 可比对全局收紧与拆分方案。前者阻断售后，后者保留必要审批写入。依赖或覆盖不完整时停止预览。只覆盖完整的直接绑定与 CRM 正反任务，实际执行仍由客户独立决定。 [实现](../../go/internal/enterprise/remediation/preview.go) · [测试](../../go/internal/cli/risk_plan_test.go) | 新增未列依赖方必须阻断方案，补齐后重验允许、拒绝及有审批的售后写入。 |
| **K-G12 修复回读**<br>[W13](delivery.md#w13) · 自研<br>[U35](upstreams.md#u35) | 合成验收<br>CRM | CRM 核对审批权限、事前批准、执行回执及逐部署生效快照。公告演练中外部工单已完成，仍逐项得到一项已验、一项受影响和一项缺版本。两种合成流程各按原件复核，工单不会改写案件。真实审批身份、部署和结果均需独立证明。 [实现](../../go/internal/enterprise/ticket/reconcile.go) · [测试](../../go/internal/enterprise/ticket/reconcile_test.go) | 按获准现场样本交叉核对批准、执行、生效和业务证据，复核一部署版本错位或批准失效时主单仍挂起。 |
| **K-G13 修复复核与复发**<br>[W13](delivery.md#w13) · 自研 | 合成验收<br>CRM | 三部署及正反用例逐项核对，关单建议与授权关单分离。复发重开保留原轮次和证据。工单仍显示完成时，公告部署回退也能查到重开。撤回公告要重新核实。按精确部署分别统计受影响、待核、可建议关单和持续观察，未关联者单列。入口和依赖复核均先验证三个阶段的截止时刻。覆盖合成闭环。真实关单质量与复发需现场配对和完整观察期。 [实现](../../go/internal/enterprise/ticket/reconcile.go) · [测试](../../go/internal/enterprise/ticket/reconcile_test.go) | 现场复核部分生效、负例意外写入、重复回执及恢复后再漂移，检查主单只重开一次。 |
| **K-G14 限时例外与事件分离**<br>[W14](delivery.md#w14) · 自研 | 合成验收<br>CRM · ID | 例外绑定案件轮次、受理人、审批权限与独立补偿控制。到期、离职、撤权或控制失败后重验。控制恢复或案件修复均保留开放事件。本机可另行复核目录版本和交接权限，尚无客户目录、工单和外部事件系统的同步关单验收。 [实现](../../go/internal/enterprise/workbench/identity.go) · [测试](../../go/internal/enterprise/workbench/identity_http_test.go) | 接入获准的身份与事件导出，测试同名账号替换、交接、控制恢复及复发，逐轮核实事件引用仍独立。 |
| **K-G15 多来源同步**<br>[W16](delivery.md#w16) · 复刻<br>[U35](upstreams.md#u35) [U34](upstreams.md#u34) | 合成验收<br>P0 · P1 | 独立入口接收方检查网关与观测窗口，覆盖中断续传、迟到更正、重复页和重启。网页显示脱敏投影。迟到回执只补原任务，新一轮按生效修订和取证截止时间判断。联合巡检分别列出入口、运行权限、组件与付款核对的应查对象，单项缺证不会消除另一项确认的风险。仅用受控的本机文件。网页对照不会提交接收端游标。 [实现](../../go/internal/enterprise/feedsync/store.go) · [测试](../../go/internal/enterprise/feedsync/boundary_test.go) | 固定两路获准导出的真实窗口和修订，在中断后与独立来源逐项对账。 |
| **K-G16 审批与工单同步**<br>[W19](delivery.md#w19) · 复刻<br>[U32](upstreams.md#u32) [U30](upstreams.md#u30) | 合成验收<br>P3 · EXT | 本地分批工单与独立接收器核对批准、替补、重复回执和中断对账。工作台按责任范围和当前证据确认收件。复发后重新分派，处置要求变更时重新签收。签收仅停止本轮转派。交接对照分开统计完成、等待和返工，成本或回执缺失时不估算节省。部署更换团队后重新分派，旧签收保留在历史。复制前核对当前双语摘要，关闭后重读演练进度，保留旧回执与独立的签收操作。两类回执各自保留。工单交付不证明业务完成。 [实现](../../go/internal/enterprise/ticket/queue_plan.go) · [测试](../../go/internal/enterprise/ticket/queue_test.go) | 核对真实获准的接收协议，测量撤权、送达不明、补证与回退后的独立回执。 |
| **K-G17 租户与角色隔离**<br>[W18](delivery.md#w18) · 集成<br>[U29](upstreams.md#u29) | 合成验收<br>P3 · ID | 隔离工作区并发核对同名资源、审计、队列和恢复，角色或目录撤销时重新验权。本机按范围隔离数据库，尚未验证共享生产多租户服务。 [实现](../../go/internal/enterprise/workbench/access.go) · [测试](../../go/internal/enterprise/workbench/tenant_recovery_test.go) | 以授权的两个独立租户对照排队、读取、交接、撤权与恢复，检查每个接收对象。 |
| **K-G18 私有化工作台**<br>[W18](delivery.md#w18) · 自研<br>[U28](upstreams.md#u28) | 合成验收<br>P0 · P3 | 工作台提供引导、资产、队列、处置、复核和受限审计。页面、API 与命令按合成输入对照同一 Go 结果。七步值班演练可重启续做，告警、实际调用和业务结果分开核对。用 10、100、500 个合成绑定分别测量单读者和 20 个读者的列表、筛选、首页和详情。24 个本机 Chrome 配置分开记录首访、回访和服务重启。当前部署编号可从风险、复核和分诊三处检索，未采信失效和冲突的绑定。联合巡检与原案分开计数。查阅历史复核时保留原件选择，导入中断后可只读核对同一批报告。整合候选版从解压后的 Windows amd64 包通过 462 个布局、2,833 次渲染检查，保留发布摘要。工作台的分析视图与独立命令有各自的生命周期。企业上线与新用户独立完成仍需实测。 [实现](../../go/internal/enterprise/workbench/registry.go) · [测试](../../go/internal/enterprise/workbench/registry_test.go) | 请未参与开发的用户独立完成入口和公告任务，记录求助点、误操作与时间。 |
| **K-G19 数据边界比对**<br>[W20](delivery.md#w20) · 自研<br>[U29](upstreams.md#u29) [U34](upstreams.md#u34) | 合成验收<br>P2 | 以 15 次调用核对文档权限、索引可达、实际读取、会话记忆和主备路由。独立接收回执才可证实送达，清理也要回读。合成材料给出 5 次通过、7 次违规和 3 次缺证。未访问客户知识库、执行删除或证明泄露后果。 [实现](../../go/internal/enterprise/knowledge/access.go) · [测试](../../go/internal/enterprise/knowledge/evaluate_test.go) | 在获准的两路导出中核实撤权、到期、备用模型切换和修复后复发，逐调用与实际接收记录对照。 |
| **K-G20 执行与输出约束**<br>[W23](delivery.md#w23) · 兼容<br>[U16](upstreams.md#u16) [U27](upstreams.md#u27) | 合成验收<br>FMT · P2 | 12 次合成尝试逐项核对定义、请求结构、业务限制、工具执行和独立账本。仅有提示限制不能证明接收端拒绝，拒绝后仍入账也能识别。只复核已有定义与回执，不执行请求或承担在线拦截。未接入外部策略服务。 [实现](../../go/internal/enterprise/receiver/evaluate.go) · [测试](../../go/internal/enterprise/receiver/rules_test.go) | 用获准接收端的成对记录核实拒绝、未执行、重复投递和实际入账，缺一路证据时分别标明上限。 |
| **K-G21 委托与业务幂等**<br>[W24](delivery.md#w24) · 自研<br>[U29](upstreams.md#u29) [U07](upstreams.md#u07) | 合成验收<br>P2 | 逐级核对授权交集和生效时间，区分重复投递与重复生效。两条 MCP 原案按明确映射共用两次调用，两笔业务完成和一笔独立交付均去重。首屏也保留判断所用的证据引用，币种不明时不展示跨组总金额。另有独立付款样本，160 欧元的批准对应两笔共 175 欧元入账。退款工作台独立检验原策略、七路来源及更新时刻。原案与撤权对照分别回放四个窗口，区分业务生效时间与获知时间，索引和全量结论逐窗相符。当前原件有冲突或版本改变时拒绝显示旧轨迹。只适用具备明确授权和部署绑定的合成任务。缺主体或回执保留未知，原案关联不能证明损失或归因。 [实现](../../go/internal/enterprise/caseimpact/evaluate.go) · [测试](../../go/internal/enterprise/caseimpact/evaluate_test.go) | 用实际授权关系与独立账本验证同一任务的重试、两次生效、主体缺失和迟到撤权。 |
| **K-G22 费用与故障预算**<br>[W24](delivery.md#w24) · 自研<br>[U07](upstreams.md#u07) [U14](upstreams.md#u14) | 合成验收<br>EXT · P2 | 按授权部署、任务和尝试核对模型调用、独立计量和结算，识别重试、成本偏移、错误预算与隔离后仍失败的任务。独立恢复回执决定恢复用时。仅限单部署合成时间窗。混币或单位不符的行、估价、冲突和缺证不计入已核实金额，不能据此确认付款、因果或生产服务目标。 [实现](../../go/internal/enterprise/usage/evaluate.go) · [测试](../../go/internal/enterprise/usage/evaluate_test.go) | 用获准的脱敏用量和账单对照多个窗口，复核跨账期冲销、分摊、隔离后故障与独立恢复，不凭估价补证。 |
| **K-G23 已批准变更交接**<br>[W25](delivery.md#w25) · 集成<br>[U33](upstreams.md#u33) [U32](upstreams.md#u32) | 合成验收<br>X · EXT | 在内存中用批准摘要、短时许可和独立快照模拟交接。版本漂移先停，超时或发送方退出后先查状态，同一变更不盲目重提。仅覆盖 W25 无客户授权时的合成分支。没有外部执行器、持久接收端或实际变更，不能建议关单。 [实现](../../go/internal/enterprise/rehearsal/handoff.go) · [测试](../../go/internal/enterprise/rehearsal/evaluate_test.go) | 取得客户单独批准后，在受限接收端复验版本漂移、重启、丢回执、幂等与补偿授权。 |
| **K-G24 暂停与恢复演练**<br>[W25](delivery.md#w25) · 自研<br>[U35](upstreams.md#u35) | 合成验收<br>X | 按模拟时钟核对指定能力的暂停、独立恢复许可、旁路业务以及恢复时间。缺独立状态或旁路检查仍挂起，已知失败保留。仅核对内存演练。没有暂停真实业务或工作台队列，不能据此承诺生产恢复目标。 [实现](../../go/internal/enterprise/rehearsal/drill.go) · [测试](../../go/internal/enterprise/rehearsal/evaluate_test.go) | 取得具名授权后在隔离测试环境核对受限能力、旁路业务、恢复许可和实际耗时。 |
| **K-G25 人工治理复核**<br>[W28](delivery.md#w28) · 自研 | 合成验收<br>DATA | 将用途、供应商、残余影响和分组回归绑定到人工决定。检查独立签名、材料版本与复审日期，未签不能通过，低样本和既有失败保留。仅核对固定演练信任下的合成记录，不签发授权、批准发布或形成合规结论。 [实现](../../go/internal/enterprise/governance/evaluate.go) · [测试](../../go/internal/enterprise/governance/review_test.go) | 由真实责任人与独立复核人提供受权记录，再验变更重审、过期、拒绝和样本不足的处置顺序。 |
| **K-G26 恢复与运行保障**<br>[W29](delivery.md#w29) · 集成<br>[U34](upstreams.md#u34) [U35](upstreams.md#u35) | 部分支持<br>OPS · P3 | 核对双租户日志、固定窗口、游标、备份、调度冻结和本机接管后的去重。本机恢复预览区分已签收、即将转派与原轮补证到期，工单另对照独立接收方。缺生产服务指标、跨租户告警和真实接收端对账。 [实现](../../go/internal/enterprise/workbench/recovery.go) · [测试](../../go/internal/enterprise/workbench/audit_export_access_test.go) | 在隔离故障演练中记录积压、延迟、告警及每笔外部操作的接收情况。 |
| **K-G27 智能建议与规则迭代**<br>[W30](delivery.md#w30) · 自研<br>[U15](upstreams.md#u15) [U14](upstreams.md#u14) | 合成验收<br>DATA | 固定 13 个 CRM 用例，逐条检查脱敏引用、模板批准和正常流程。候选不可用时保留无模型方案，个人选择不改变判定。不调用模型，无法估计线上模型质量或客户节省的时间。 [实现](../../go/internal/enterprise/remediation/draft.go) · [测试](../../go/internal/enterprise/remediation/draft_contract_test.go) | 用另行批准的独立候选集，与无模型方案配对盲评，记录误导建议、采纳与撤回。 |

## H · 全球化和企业运行

| 能力、原工作包与上游参考 | 本地状态与附加条件 | 已核实的事实和边界 | 下一项验收 |
| --- | --- | --- | --- |
| **K-H01 语言无关结果**<br>[W03](delivery.md#w03) · 自研<br>[U36](upstreams.md#u36) | 合成验收<br>LANG | 控制、原因、参数与显示分离。原签署档案在不同显示语言下核对身份、结论和原件。仅限已接入格式。签署正文保持原文。 [实现](../../go/pkg/catchclaw/presentation/decision.go) · [测试](../../go/pkg/catchclaw/presentation/decision_test.go) | 历史档案跨语言逐项验签，并比较语义指纹、原因码与参数类型。 |
| **K-H02 语言协商和复数**<br>[W04](delivery.md#w04) · 集成<br>[U36](upstreams.md#u36) [U37](upstreams.md#u37) | 合成验收<br>LANG | 按语言标签、复数和目录版本显示结果。关键译文未审核或有变化时整句回退，原文不可信时停止。技术基准仅涉及中英文，尚无新增市场的母语签核。 [实现](../../go/internal/i18n/review.go) · [测试](../../go/internal/i18n/catalog_test.go) | 请母语审核者核对关键句、译文失配和回退标记，保持历史 JSON 兼容。 |
| **K-H03 驻留与出境策略**<br>[W06](delivery.md#w06) · 自研<br>[U16](upstreams.md#u16) [U34](upstreams.md#u34) | 部分支持<br>P1 · CRM · R | 就地备份、恢复和固定审计页按区域、目的、类型与登记决定是否放行。获准的跨区摘要只有三项计数。目录位置由操作者声明，未控制所有输出渠道或证明物理驻留。 [实现](../../go/internal/enterprise/residency/decision.go) · [测试](../../go/internal/enterprise/residency/decision_test.go) | 逐项核对真实位置、索引、日志与其他导出目的地，验证撤权后的交付边界。 |
| **K-H04 隔离网交付**<br>[W10](delivery.md#w10) · 集成<br>[U04](upstreams.md#u04) | 合成验收<br>R | 固定外部信任和介质清单，对照六个工作台包，验收版本不符、中断、离线核对及隔离回退。本机已运行旧版和新版。六目标构建不等于六台真机，公开 CI 包仍未签名。 [实现](../../go/cmd/package-workbench/offline_archive.go) · [测试](../../go/cmd/package-workbench/offline_archive_test.go) | 逐架构验证获准发行介质及离线安装、恢复和回退。 |
| **K-H05 跨语言行为评测**<br>[W22](delivery.md#w22) · 自研<br>[U15](upstreams.md#u15) | 合成验收<br>LANG · DATA | 六个经人工复核标记的合成样例含十二轮观测，跨中、英、阿三种语言去重后有三个独立家族。误放与误拦分开，低样本组保持未知。只有固定材料和合成复核记录，未证明译文质量、真实模型表现或其他语言覆盖。 [实现](../../go/internal/enterprise/regression/language.go) · [测试](../../go/internal/enterprise/regression/replay_test.go) | 由目标语言独立审阅人提供获准原生与翻译配对，再核对分层误放、误拦和低样本界限。 |
| **K-H06 企业单点登录**<br>[W18](delivery.md#w18) · 集成<br>[U40](upstreams.md#u40) [U39](upstreams.md#u39) | 部分支持<br>ID · P3 | 本机发行方测试按主体、发行方和租户隔离，支持撤销、目录换组、代理退出及会话失效。依赖上游认证与登录审计，未证明企业端到端会话治理。 [实现](../../go/internal/enterprise/identity/oidc.go) · [测试](../../go/internal/enterprise/identity/grants_test.go) | 由身份团队复核完整登录记录、停用传播与跨实例会话退出。 |
| **K-H07 人员与组同步**<br>[W18](delivery.md#w18) · 兼容<br>[U41](upstreams.md#u41) | 合成验收<br>ID · P3 | 分页导出的人员、组、停用及增量在独立批准后发布。撤销记录支持游标续读，部分批次不批量注销。本地 SCIM 文件模式，不配置真实账号。 [实现](../../go/internal/enterprise/identity/sync.go) · [测试](../../go/internal/enterprise/identity/sync_pages_test.go) | 在获准租户逐批对照撤销、重复页、迟到和发布中断，测量停用到拒绝的时延。 |
| **K-H08 密钥与凭据托管**<br>[W18](delivery.md#w18) · 集成<br>[U43](upstreams.md#u43) | 部分支持<br>ID · OPS | 合成代理按登记签发短时工作负载许可，轮换和撤销独立于原始证据，接收器在发布前复核。未接入真实企业密钥服务或硬件身份。 [实现](../../go/internal/enterprise/feedsync/workload.go) · [测试](../../go/internal/enterprise/feedsync/workload_test.go) | 用受权托管方验证密钥引用、轮换、失效及脱敏审计事件，检查泄露边界。 |
| **K-H09 多语言呈现**<br>[W18](delivery.md#w18) · 集成<br>[U38](upstreams.md#u38) | 部分支持<br>LANG | 退款交接以最小货币单位保留原数，页面和导出核对数字、时区、偏移与双向标识。仅覆盖已接入的语言和渠道，通知与其他格式需要单独核验。 [实现](../../go/internal/enterprise/workbench/refund_handoff.go) · [测试](../../go/internal/enterprise/workbench/refund_handoff_test.go) | 逐语言核对真实支持币种、夏令时重叠、长标识、通知与跨格式导出。 |
| **K-H10 审计投递**<br>[W19](delivery.md#w19) · 自研<br>[U34](upstreams.md#u34) | 部分支持<br>P3 · EXT · R | 固定审计窗口与独立回执按游标去重，重启后续传。跨区域复制还须核对用途和许可。没有在线 SIEM 接收或实际入库证明。 [实现](../../go/internal/enterprise/workbench/audit_export.go) · [测试](../../go/internal/enterprise/workbench/audit_cli_test.go) | 与获准接收器逐页对照到达顺序、重复回执、补发与区域策略。 |
| **K-H11 企业身份兼容**<br>[W19](delivery.md#w19) · 集成<br>[U39](upstreams.md#u39) | 部分支持<br>ID · P3 | 受信代理的上游发行方与稳定主体须匹配 OIDC 目录，模拟联合登出与撤权。代理导出由上游校验，未验证真实 SAML 服务或跨协议互操作。 [实现](../../go/internal/enterprise/identity/broker.go) · [测试](../../go/internal/enterprise/identity/broker_directory_test.go) | 与受权代理完成异租户拒绝、同名身份、单点登出和会话恢复演练。 |
| **K-H12 可访问性检查**<br>[W18](delivery.md#w18) · 测试<br>[U42](upstreams.md#u42) | 部分支持<br>LANG | 中英浏览器按键盘任务路径核对焦点、可访问名称、对比与缩放，检查单色与模拟反向布局。案件与复核间保留所选原件，关闭摘要后焦点回到演练中的同一案件。浏览器可访问性树和模拟布局不能替代用户与辅助技术实测。 [实现](../../go/internal/enterprise/workbench/web/app.js) · [测试](../../go/internal/enterprise/workbench/registry_test.go) | 安排屏幕阅读器和母语用户独立完成复核与回退，统计失焦、阻断和求助点。 |
| **K-H13 区域内高可用**<br>[W29](delivery.md#w29) · 集成<br>[U45](upstreams.md#u45) | 部分支持<br>OPS | 本机两位参与者在专用事务库内交接执行权，验证重启、过期、撤权与回执丢应答幂等。同机单一事务文件没有覆盖生产多副本健康和网络分区。 [实现](../../go/internal/enterprise/dispatch/failover.go) · [测试](../../go/internal/enterprise/dispatch/failover_fencing_test.go) | 在受权的同区域多主机部署验证唯一执行权、任务接管和实际交付对账。 |
| **K-H14 企业恢复演练**<br>[W29](delivery.md#w29) · 集成<br>[U44](upstreams.md#u44) [U45](upstreams.md#u45) | 部分支持<br>OPS | 从冻结的版本和日志隔离恢复两个工作区，验证目录防回退、游标、审计和队列。本地停机复原前可预览到期工作，持独立参照对比发件与接收两端，拒绝一端或两端倒退。未完成同区域数据库、对象版本与企业密钥引用的联合时间点恢复。 [实现](../../go/internal/enterprise/workbench/recovery_snapshot.go) · [测试](../../go/internal/enterprise/workbench/tenant_recovery_test.go) | 冻结外发，按批准恢复点对账对象、日志与密钥，独立批准后恢复出站。 |
| **K-H15 审阅包分级交付**<br>[W15](delivery.md#w15) · 自研<br>[U02](upstreams.md#u02) [U34](upstreams.md#u34) | 合成验收<br>R · CRM | 独立核对接收人、区域、语言和披露策略，异区原件默认拒绝，摘要须显式获准并注明可复核上限。只对批准的材料范围和接收等级生效，不能证明真实渠道送达。 [实现](../../go/internal/enterprise/disclosure/review.go) · [测试](../../go/internal/enterprise/disclosure/review_test.go) | 比较各等级的实际文件、原件缺失说明及授权撤销后能否再次生成。 |

## 复核方法

在仓库根目录运行[离线核验脚本](../../scripts/verify-capability-audit.mjs)。默认只读工作树，逐项核对原始编号、合同、验收原文、前置项、分组、上游文件、实际用法、增量、Markdown 和本地链接、实现路径及 Go 测试函数。脚本不联网查询上游、GitHub 或客户系统。测试是否真正满足业务合同仍需人工审阅。

```sh
node scripts/verify-capability-audit.mjs
node scripts/verify-capability-audit.mjs --self-test
node scripts/verify-capability-audit.mjs --test
node --test scripts/workbench-preferences.test.mjs
```

第二条在内存中验证遗漏、重复、无效引用、未知条件、上游版本或许可线索漂移、失效测试及统计和 Markdown 失配等 24 个反例，不写入文件。

第三条需要已安装的项目 Go 工具链和缓存依赖。禁止依赖下载后，逐包以 `go test -mod=readonly -count=1 -json -run` 核对通过集合。当前 1101 次测试引用对应 66 个包中的 810 个不同顶层用例。同名跨包分别计数，重复引用不会重复累计，缺失、跳过或多跑顶层用例均不通过。

最后一条单独核对[语言和时区](display.md)。浏览器、打包实机、带构建标签的[原生命令对照](review-summary.md)、完整 CI、客户试点和性能测量均另行报告，不计入上述 Go 用例数。
