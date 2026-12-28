# 检测质量首条基准 / First detection-quality benchmark

[AP05 #336](https://github.com/Coff0xc/catchclaw/issues/336) · [平台路线，第 7 节](ai-security-platform-plan.md#7-准确性全面性性能及独立验收) · [Evidence corpus](../../go/internal/enterprise/detectionquality/testdata/corpus.json) · [Independent label format](../../go/internal/enterprise/detectionquality/testdata/labels.json)

## 中文

首条检测质量基准覆盖 AP01 的受权 AI 资产分类。它使用与产品相同的来源注册、导出归一化、资产投影及分类逻辑，从两份独立文件读取证据与预期标签，输出机器可读取的逐项核对和候选门禁。执行时不打开网络，也不读取客户材料。

从仓库根目录运行以下命令。已经编译的 `catchclaw-quality` 可在本机直接运行，Windows 版为 `catchclaw-quality.exe`。

```sh
go -C go run -mod=readonly ./cmd/catchclaw-quality
go -C go run -mod=readonly ./cmd/catchclaw-quality --help
go -C go run -mod=readonly ./cmd/catchclaw-quality --corpus internal/enterprise/detectionquality/testdata/corpus.json --labels internal/enterprise/detectionquality/testdata/labels.json
```

默认运行随程序内置的合成基准。提交证据在固定的接收时点经历 `ingest.AuthorizeRuntime`、`ingest.NormalizeRuntime`、`assetgraph.ProjectBatch`，然后才与标签按 submission ID 和来源本地 native ID 核对。授权、归一化或观测一致性拒绝的提交不会进入实际评分。不同来源相同 ID 的两条样例分别保留。输出中只保留合成 ID、分类、理由码和已标注的元数据状态，没有传播原始观测正文。

两种质量入口按照语料声明的提交顺序，维持已接收观测的内容指纹。相同的来源范围、事件身份和版本产生同一观测 ID，其归一化的事实、类型及观察时刻必须一致。该指纹和实际持久化接收端共享，兼容原有事件摘要。相同事实在新批次重投仍可接收，合法的新版本及不同授权来源范围使用各自的身份。一批中的任一观测出现内容冲突时，整批返回 `observation_conflict`，不登记新的观测、不产生资产和复核样本。独立标签要求接收时，此拒绝触发候选硬门禁；明确标注为拒绝的合成用例仍可通过验收。被拒绝的观测不会扩大来源或分组样本支持。

### 本轮样例与结果

| 分类 | 正样例 / TP | 反样例 / TN | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AI | 7 | 13 | 0 | 0 | 100% | 100% |
| 非 AI | 2 | 18 | 0 | 0 | 100% | 100% |
| AI 支撑组件 | 11 | 9 | 0 | 0 | 100% | 100% |
| 三类 micro 合计 | 20 | 40 | 0 | 0 | 100% | 100% |

39 个资产标签中，20 个具有确定分类，16 个属于类型证据不足，3 个属于确定类型与声明矛盾。本轮 20 个明确分类均正确，16 个未知及 3 个矛盾均保持预期状态。14 项所有者、版本及生命周期元数据状态核对通过。5 个已授权的注册来源中 3 个提交完整证据，1 个未提交，1 个仅提交了错误租户的证据，因此实际来源接收覆盖为 3/5（60%）。同时验证未登记来源、租户不符、地域不符、范围不符、数据类别不符和不完整分页这六种拒绝情形。

### 口径和门禁

- 三个明确类别分别计算 one-vs-rest TP、FP、FN、TN。只有具有明确真实标签的资产计入各类混淆矩阵。对明确正标签错误挂起、输出未知/冲突或缺少预测均导致该真实类的 FN，并计入充分标签弃权或未识别项。已知反样例上的弃权在该类二元矩阵中为 TN，同时按真实类别汇总弃权。未标注预测和标签对应预测缺失是覆盖失败。
- 真实标签为未知或矛盾时，样本单独计入两种状态，不进入明确分类的混淆矩阵。如果系统在这类证据上强行输出确定类型，计入 `unsafe_concrete`，硬门禁失败。未知与矛盾也必须分别匹配。
- `precision = TP/(TP+FP)`，`recall = TP/(TP+FN)`。分母为零时记录 JSON null 并使对应候选门禁失败。micro 合计汇总三个二元矩阵，同一充分样例在不同类别贡献多个矩阵计数；实际资产数另见 `asset_summary`。
- 来源接收分母为已授权并能通过当前注册契约的全部来源。单个来源成功提交一个完整、可投影的样例即计为已接收，拒绝提交、未知范围以及未提交的来源按独立标签核对并保留在分母内。每个来源的范围及状态都在报告中。此值衡量本轮材料接收覆盖。
- 默认每类 precision/recall 均要求 1.0，充分证据的错误弃权最多 0，最低来源覆盖 0.5 是此含故意缺源用例的候选阈值。可用 `--min-precision`、`--min-recall`、`--max-known-abstentions`、`--min-source-coverage` 调整候选门槛。授权预期、来源预期、标签对应覆盖、缺证安全及标注元数据检查仍是硬门禁。
- 候选门禁通过时输出 JSON 且退出 0；门禁未通过仍输出完整 JSON 并退出非零。文件或参数不合法时直接失败。机器报告同时包含产品版本、分类规则版本及来自实际领域规则的摘要、语料 ID/版本/摘要、标签版本/摘要、固定观察时点、许可、作者/标注角色及所有阈值。无运行时当前时间或随机值参与结果，可逐字节重复。
- 分类及证据复核报告的每个实际资产结果同时列出受权来源、范围、`source_run_id`、`observation_id`、`observed_at`（来源观察时刻）及 `received_at`（固定接收时刻）。复核人员可用同一语料重放至归一化观测，核对这些标识和双时钟。缺少预测的标签行没有实际观测标识或时刻；未标注的实际预测仍保留观测引用。观测标识、接收时刻或观察时序不符合契约时产生 `invalid_asset_lineage`，门禁失败。该引用记录不增加原始观测内容。

例如，要求覆盖率高于当前样例实际覆盖，应产生失败报告及非零退出码。

```sh
go -C go run ./cmd/catchclaw-quality --min-source-coverage 0.61
```

### 独立标注和真实支持等级

本仓库的合成样例按 MIT 许可提供，覆盖首批资产分类规则、通用组件、明确身份、证据缺失和域内矛盾。标签在独立文档中逐项附有事实理由，标注角色和语料维护角色分别记录。这份开发用例由项目维护流程构造，尚未经过独立人工盲评。

保持证据语料、规则调整使用的校准样本以及正式保留集分离。对新语料，同一资产证据使用经批准的独立来源。由两名独立审阅者冻结其分类及理由，核对分歧，版本化保留原始标签，记录许可、授权、数据类别和登记时间，禁止在看到分类结果后直接修改期望。可在不修改程序的前提下使用自己的本机合成语料及独立人工标签。外部语料的标签作者与语料所有者字段必须不同；实际角色独立性由验收流程证明。

[规划第 7 节](ai-security-platform-plan.md) 的公开支持目标为每个准备声明支持的关键分类至少 100 个独立留出正样例、100 个独立留出反样例及另外的未知、矛盾、边界集。本轮三类正样例分别为 7/2/11，反样例分别为 13/18/9，远小于目标，存在样本量不足和共享分类规则导致的关联性。本轮是固定开发回归语料，无法估计现场总体置信区间。机器报告的 `support_claim.sample_size_met` 和 `public_claim_eligible` 均为 false；本地候选门禁通过后仍保持限定支持等级。禁止复制相同样例以虚增独立样本量。

`support_claim.groups` 按 `group_basis: source_scoped_asset_id` 单独计算每类样本支持上限。通过实际归一化取得的稳定、来源范围绑定资产身份只计一次，同一资产的重复提交和历史修订都归入同组。对同一类别同时存在正反标签的组计为 `mixed_groups`；包含未知或矛盾标签的组计为 `unresolved_groups`。这两种组都不计入正反支持下限。没有实际资产身份或观测引用的行也不计入支持。`sample_size_met` 现在要求每类 `positive_groups` 和 `negative_groups` 均达到 100，原逐行混淆矩阵、候选门禁和 v1 报告入口继续适用。

来源范围内的资产组只能给出独立样本量的上限。相同逻辑资产的跨来源关联、共享场景、校准与保留集分割、冻结时点以及审阅者实际独立性仍需独立证据。现有语料及标签摘要与门槛记录支持复跑核对；摘要本身无法证明先于评测冻结或与校准集分离。机器报告的 `independent_holdout_verified` 与 `public_claim_eligible` 始终为 false，即使分组样本数达到数值下限。

本阶段评估来源本地的类型判断和注册边界。组织实际归属、全量资产发现、未登记资产、跨源身份融合、实时攻击检测、外部覆盖及客户真实业务结果仍需各自的独立验收。未知所有者、未知版本、退役状态和未提供来源是补证或运营状态，不推导存在漏洞。已有客户授权、实际独立来源和有效期、双人盲标、校准/保留集、语言/区域和组件覆盖是进入真实现场及扩大公开支持的必备证据。

## English

The first AP05 harness evaluates the source-local asset classification contract from AP01. It accepts a bounded synthetic corpus separately from a versioned labels document. Every authorized submission passes through the product's runtime intake authorization, normalization and asset projection at a fixed receipt clock before labels are joined. The command is local and works with an embedded benchmark or the two fixture files supplied explicitly. Use the three commands above.

Both quality modes process submissions in the corpus's declared order and retain a content fingerprint for every accepted observation. The same source scope, event identity and revision must keep its normalized facts, kind and effective observation clock consistent. The fingerprint is shared with durable live intake and preserves the existing stored event digest encoding. Identical facts may be re-exported in a new batch. Legitimate revisions or distinct authorized scopes retain their own observation identities. An inconsistent observation rejects the complete submission with `observation_conflict`, leaving the prior observation ledger intact and contributing no new asset or review samples. If the independent labels required an accepted submission, the candidate gate fails. A deliberately rejected synthetic fixture can still satisfy its independently recorded expectation. Rejected rows contribute no new source or grouped sample support.

The table records the synthetic results. Twenty assets have sufficient category evidence (7 AI, 2 non-AI, 11 supporting). Sixteen genuinely unknown and three conflicting labels remained in their expected states. Fourteen metadata checks preserved owner availability, version availability and active/retired/unknown lifecycle. Three of five authorized registered sources delivered a complete usable page. A withheld source and a wrong-tenant source remain in the 60% denominator. Six denied attempts cover unregistered source, tenant, region, scope, data class and incomplete pagination. Same native IDs in different sources are kept separate.

Known classes use one-vs-rest confusion matrices on sufficient labels. An incorrect abstention on a sufficient positive counts as a false negative, including a missing prediction. A known negative that abstains is binary TN for the other class, while the abstention is separately charged to its true class. Unknown and conflicting ground truth is excluded from conclusive matrices and reported separately. A concrete classification where evidence should remain unknown or conflicting is a hard failure. Precision and recall are null with zero denominators. Micro totals pool the three matrices, and unique asset totals have separate counters. Unlabeled projections, missing predictions, rejected source mismatches and metadata disagreements are hard failures.

Default candidate thresholds are 1.0 precision and recall for each class, zero abstentions on sufficient labels and 0.5 minimum source coverage for this intentionally incomplete benchmark. Adjust these with the CLI flags. Authorization, source expectations, unknown/conflict safety and evidence-state checks remain mandatory. Valid reports go to standard output; a failed gate also returns a nonzero status. Invalid files or options fail without a fabricated report. The output binds the corpus, labels, actual domain rule version and digest, product version, fixed clock, license and candidate thresholds.

Each actual classification and evidence-review row also carries the authorized source and scope, `source_run_id`, `observation_id`, `observed_at` (source observation clock) and `received_at` (fixed receipt clock). A reviewer can replay the supplied corpus to its normalized observations and match both IDs and clocks. A label with no prediction has no actual observation IDs or clocks; unlabeled predictions retain their actual citations. Invalid observation identities, receipt clock or observed/receipt ordering fail the gate with `invalid_asset_lineage`. These references do not disclose raw observation payloads.

The fixture data and separately authored labels are MIT-licensed project regression materials. They have documented roles and reasons for each label. No independent human holdout review has been performed yet. Users may supply their own independent manually labeled synthetic files. Keep source evidence, calibration material, blind holdout labels and reconciliation records separate. Label two independent reviews before seeing the candidate results, preserve disputed labels and record source authority and licensing.

The roadmap's aspirational minimum for a public supported classification is 100 applicable independently labeled holdout positives and 100 negatives per critical class, in addition to separate missing-evidence, conflict and boundary sets. This benchmark falls well short at 7/2/11 positives and 13/18/9 negatives. Scenarios share deterministic classification rules, so a field confidence interval cannot be estimated from these fixed regression rows. The machine report records the minimum counts and explicitly withholds eligibility for a public claim. Its passing development gate supports bounded synthetic acceptance only. A field decision requires separately authorized sources, independent blinded labels, actual population and coverage evidence, and operational validation. Missing owner/version, retired life cycle and absent evidence remain evidence or operational states; the harness issues no vulnerability or exploit verdict.

The additive `support_claim.groups` records per-class support by `group_basis: source_scoped_asset_id`. A stable asset identity from actual authorized normalization contributes at most one group to each class, including repeated submissions and historical revisions. A group with both positive and negative labels for that class is mixed; one containing unknown or conflicting ground truth is unresolved. Neither counts toward the positive or negative support floor. Rows without actual asset and observation identities contribute no support. The `sample_size_met` screen now requires 100 positive and 100 negative groups for every class. Row-level confusion matrices, the candidate gate and v1 report entry points retain their existing contracts.

Source-scoped asset groups are an upper bound on independent samples. Cross-source aliases, common scenario design, calibration/holdout disjointness, the time of label freezing and actual reviewer independence require separate evidence. The existing corpus and label digests and thresholds allow reproducibility checks. They cannot establish prior freezing or partition separation. Both `independent_holdout_verified` and `public_claim_eligible` remain false even if the grouped numeric sample floor is met.

## 检查 / Validation

```sh
go -C go test -mod=readonly -count=1 ./internal/enterprise/detectionquality ./cmd/catchclaw-quality
go -C go vet -mod=readonly ./internal/enterprise/detectionquality ./cmd/catchclaw-quality
```

回归测试包含原始报告的确定性复跑、独立标签更改不影响预测、明确标签被错误挂起时计漏检、未知类型被输出为确定类别时硬失败、缺失或未标注的预测、来源比例/授权预期、元数据不符、非法语料、非法参数及门禁失败退出。The tests exercise deterministic replay, labels independent of predictions, false negatives due to abstention, unsafe classification of unknown evidence, missing or extra labels, authorization and source coverage, metadata contradictions, malformed input and the CLI failure path.

`TestClassificationObservationConsistency` 和 `TestReviewObservationConsistency` 分别复投同一观测并修改资产身份、事实字段及观察时钟；旧实现的六项反向对照均接收，修复后全部拒绝。合法同事实新批次和新版本四项对照通过。两种入口的原始来源分母、正反支持分组保持一致；明确冲突拒绝标签的基准矩阵不变。`TestQualityObservationHistoryAtomicAndScoped` 验证整批拒绝不会占用新观测身份，并核对不同已授权租户、地域、范围和来源的身份独立性。`TestObservationContentDigestPreservesStoredEncoding` 核对现有持久化摘要的字节编码。Windows 原生命令验证中，两种内置基准均退出 0，两种外部冲突语料均输出失败 JSON 并退出 1，冲突提交返回 `observation_conflict`、投影数为零且分组支持不变。所有材料均为本机合成语料，独立留出、真实样本数量和现场验收条件仍按既有流程确定。

`TestClassificationObservationConsistency` and `TestReviewObservationConsistency` replay the same observation while changing its native asset identity, a fact or the effective clock. All six negative controls were accepted by the preceding implementation and are refused with the shared check. Four valid repeat/new-revision controls pass. Each report retains the original source denominator and grouped sample support. Expected rejections preserve the original raw confusion matrix. `TestQualityObservationHistoryAtomicAndScoped` verifies that a rejected batch leaves fresh observation identities available and legitimate tenant, region, scope and source identities separate. `TestObservationContentDigestPreservesStoredEncoding` verifies the stored fingerprint encoding. The Windows native command exercise also returned exit 0 for each embedded baseline and exit 1 with a failed JSON report (`observation_conflict`, zero projected assets and unchanged support groups) for each conflicting supplied corpus. These are local synthetic measurements; independent holdout and field acceptance retain their separate criteria.

## 资产证据缺口规则验收 / Evidence review quality

运行时资产工作台的补证项使用共享的 `assetreview.Evaluate`，质量程序调用同一实现。运行以下命令验证独立的证据语料和标签。本轮只验证当前来源证据状态，所有输出为 `needs_evidence` 或 `review_required`。

The asset workspace and the quality command both call the shared `assetreview.Evaluate` rules. Use the following commands to run the independent review benchmark. All review items are evidence-status work items, with state `needs_evidence` or `review_required`.

```sh
go -C go run -mod=readonly ./cmd/catchclaw-quality --review
go -C go run -mod=readonly ./cmd/catchclaw-quality --review --corpus internal/enterprise/detectionquality/testdata/review-corpus.json --labels internal/enterprise/detectionquality/testdata/review-labels.json
```

| 规则 / Rule | TP | TN | FP | FN |
| --- | ---: | ---: | ---: | ---: |
| `classification_unresolved`（类型未知 / Unknown classification） | 1 | 18 | 0 | 0 |
| `classification_conflict`（类型矛盾 / Conflicting classification） | 1 | 18 | 0 | 0 |
| `ownership_unresolved`（未确认所有者 / Unconfirmed ownership） | 14 | 5 | 0 | 0 |
| `version_unknown`（明确 AI 或支撑组件缺少版本 / Missing AI or supporting component version） | 5 | 14 | 0 | 0 |
| `lifecycle_unknown`（未知生命周期 / Unknown lifecycle） | 7 | 12 | 0 | 0 |
| Micro 合计 / Total | 28 | 67 | 0 | 0 |

19 条合成观测中每项规则均有正反标签。已退役组件跳过本轮检查，旧来源未提供生命周期时保持未知，只有有效确认的所有者满足归属要求。两个注册来源收到完整材料、一个缺源，覆盖为 2/3，未登记来源和跨租户提交均拒绝。对于同一资产的三次连续观测，第一次缺版本、第二次提供版本、第三次再次缺失。中间规则项消失，复发沿用同一 finding ID，三次观测时间及证据引用各不相同。门禁硬性检查修复/复发、证据引用、遗漏的未知/矛盾补证项、授权和缺失资源。

Nineteen labeled synthetic observations include a positive and negative for every review rule. Retired assets are skipped for current review, older directories retain an unknown lifecycle, and only explicitly active confirmed ownership satisfies the owner check. Two of three registered sources delivered evidence; unregistered and wrong-tenant submissions were rejected. Across three consecutive observations of one asset, a missing-version item disappears when version evidence arrives and returns with its original finding ID on recurrence, with distinct ordered observation evidence. Repair/recurrence, lineage, missing unknown/conflicting review items, authorization and missing or unlabeled assets remain hard gates.

机器报告额外绑定补证规则及所依赖的资产分类规则的实际摘要，按 Code 计算二元矩阵。Code 存在但状态错误有独立硬失败，未知/矛盾应补证却缺少对应项时即使降低数值阈值也失败。默认参数与原分类入口相同。正反样例数量远不足每项 100+100 的独立留出目标，机器报告保持限定支持。复发三条共享同一资产身份且具有逻辑关联，不是三份独立现场样本。

The report binds the actual review-rule digest and its upstream classification-rule digest. The binary matrices measure rule-code presence, and a wrong state is a separate hard failure. Omitting the expected unknown/conflict item cannot be waived with lower numeric thresholds. The existing candidate threshold flags apply. The sample remains well below the 100+100 independent holdout floor for each rule and cannot substantiate a public or field quality claim. The three recurrence observations share an asset and are correlated.

### 分组样本支持核验 / Grouped sample support verification

| 分类或规则 / Class or rule | 正组 / Positive | 反组 / Negative | 混合 / Mixed | 未判定 / Unresolved |
| --- | ---: | ---: | ---: | ---: |
| AI | 7 | 13 | 0 | 19 |
| Non-AI | 2 | 18 | 0 | 19 |
| Supporting | 11 | 9 | 0 | 19 |
| `classification_unresolved` | 1 | 16 | 0 | 0 |
| `classification_conflict` | 1 | 16 | 0 | 0 |
| `ownership_unresolved` | 12 | 5 | 0 | 0 |
| `version_unknown` | 3 | 13 | 1 | 0 |
| `lifecycle_unknown` | 7 | 10 | 0 | 0 |

回归测试在两个已受权的分类提交上分别复制 50 次，复核基准材料复制 100 次。原逐行矩阵的全部类别或规则均超过正反样本数下限，分组计数仍与上表一致；候选门禁保持原结果，公开支持和独立留出验收继续未达。复发的三个观测只形成一个 `version_unknown` 混合组。另验证 100 个确定的正组和反组达到数值筛选后，混合、未知及缺少身份的证据不会虚增计数，公开支持仍为 false。

The regression tests repeat each of two authorized classification submissions 50 times and the base evidence-review submission 100 times. Every row-based class or rule passes the old numeric sample floor, while grouped counts remain those in the table. The regression gate retains its original result and independent holdout acceptance and public eligibility remain withheld. The three recurrence observations form a single mixed `version_unknown` group. A separate threshold test reaches 100 conclusive positive and negative groups, then verifies that contrary, unresolved and missing-identity evidence does not inflate support. Public eligibility remains false.
