# 获授权供应链版本与补丁核对 / Authorized supply patch review

[Platform roadmap](ai-security-platform-plan.en.md) · [Existing supply advisory workflow](advisory-operations.md) · [Independent repair verification](advisory-status.md)

## 中文

面向个人开发和企业操作员，`catchclaw-supply-review` 在本机核对已经授权的组件清单、独立部署有效版本和登记厂商公告。它识别明确受影响、未影响、已声明修复版本和缺证的部署，并仅在厂商提供唯一、明确适用、可用且目标版本已声明为修复版本的补丁路径时建议该目标。补丁建议带公告引用、厂商授权身份、补丁引用、对应版本及原始观测证据。

### 使用

从仓库根目录构建并运行。演练使用内置合成材料和固定历史观察时点，登记有效期截止 2031-01-01 UTC。

```sh
go -C go run -mod=readonly ./cmd/catchclaw-supply-review --demo
go -C go run -mod=readonly ./cmd/catchclaw-supply-review --registration internal/enterprise/supply/testdata/patch-review/registration.json --evidence internal/enterprise/supply/testdata/patch-review/evidence.json
go -C go build -mod=readonly -o ../dist/catchclaw-supply-review ./cmd/catchclaw-supply-review
```

Windows 构建时输出文件尾缀为 .exe，PowerShell 使用对应路径。已构建程序接受 `--help`、`--demo` 或同时提供两个本机 JSON 文件。命令将 JSON 报告写到标准输出。有效报告即使包含受影响或待补证状态也以 0 退出；非法登记、文件或证据结构返回非零退出。建议由用户或具有审批权限的业务系统另行处置。

如需同一份证据的双语本机可读报告，选择 HTML 格式并将标准输出保存到获准目录，在本机浏览器打开该文件。每个观察点均展示部署、运行版本、判断、适用补丁及引用、来源覆盖、原始回执、缺证、观察到的修复及复发。HTML 是只读自包含文件，使用自动转义，无网络资源和脚本。

```sh
go -C go run -mod=readonly ./cmd/catchclaw-supply-review --demo --format html > supply-patch-review.html
```

[登记文件示例](../../go/internal/enterprise/supply/testdata/patch-review/registration.json) · [证据文件示例](../../go/internal/enterprise/supply/testdata/patch-review/evidence.json)

### 授权、边界和时钟

登记使用 `catchclaw.supply-review-registration/v1`，明确租户、地域、环境、连接器、数据类别、审批引用、运营方身份、UTC 授权起止和显式撤权状态。每路来源有单独的已批准身份、格式、作用域、授权引用、有效期和撤权状态。

| 来源 | 允许的格式 |
| --- | --- |
| 清单 / Inventory | catchclaw.supply-inventory-export/v1 |
| 运行回读 / Runtime | catchclaw.supply-runtime-export/v1 |
| 厂商 / Vendor | catchclaw.supply-advisory-export/v1 或 v2，同一登记只选一种 |

本机登记必须在实际启动时有效，授权窗口为左闭右开。证据文件打开前验证整体授权；文件应只包含运营方有权处理的材料。逐路验证授权后才归一化对应捕获。已撤权、过期、错误来源及越域的捕获不会进入计算。历史时点也必须位于授权窗口，不能以回看历史规避当前撤权或过期。厂商公告与组件使用完全相同的 publisher/product/origin/type 身份；厂商源的授权主体还必须精确等于组件发布方。三个来源主体及运营方相互独立，真实主体身份、材料许可与独立性须由登记方另行证明。

证据用 `catchclaw.supply-review-evidence/v1`，包含固定时点列表、接收的捕获、同一租户/地域/范围/数据类别以及最大证据年龄。每次捕获包括已注册来源 ID、独立收到材料的 received_at 和原始版本化导出。收集起止必须位于来源授权内，结束不晚于接收。点位中的 at 指有效观察截止，known_at 指实际已知截止，均不能晚于授权审查时的当前时钟。收到时间超过 known_at 的材料不能影响更早复算。

沿用同一来源最新完整全量快照选择、不完整/陈旧/歧义/缺源处理。若某路有已知的拒绝捕获，该路保持挂起，直至运营方核对材料并提交受控证据包。报告保留各路状态、已选捕获的 SHA-256、独立接收时间、原始观察和修订引用。当前获准的完整运行回读中出现、但清单遗漏或不能唯一确认的部署槽位，也列为 `needs_evidence`；唯一的运行记录及其引用作为待绑定身份和版本保留。运行记录存在歧义时保留待补证槽位，不能选择其中一个版本。拒绝、撤权、过期或未来回读不能新增这一证据。清单尚未确认时不生成厂商判断、风险引用、补丁建议、修复或复发结论。没有清单时不能推断安全分母；可在证据文件声明 deployment_id 和 dependency_id，保留目标的待补证结果。

登记和证据文件各最多 8 MiB，一份登记最多三路来源，证据最多 256 次捕获、32 个时点，每次捕获最多 4,096 条归一化记录，整包最多 8,192 条记录及 8,192 行判断结果。

此入口使用专属 supply_advisory_review 路由。现有合成风险评估、CRM pilot 和实时接入的授权及格式边界保持各自契约。允许明确登记的 field 数据在此只读局部核对，但公开演练均使用合成资料，真实授权和来源真实性需独立现场验收。登记声明本身不能证明厂商公告的数字签名或真实性。

当清单和运行回读均唯一、完整且获准，但同一部署槽位的绑定或组件精确身份不一致时，仍返回 `needs_evidence`。报告新增可选 `runtime_conflict`，分别保存 `reported_runtime`（实际回读的绑定、组件、报告版本及修订）和 `evidence`（原始运行观测引用）。原 `runtime` 生效版本保持缺证，冲突引用不进入已匹配证据列表，也不能作为厂商版本判断、补丁推荐、修复或复发的依据。HTML 单独展示报告身份、版本和冲突观测，与清单身份并列供人工核对。未知、歧义、不完整、陈旧、已撤权、拒收或超出当前双时钟的运行材料不能提供该冲突记录。若来源主体未满足独立性，仍保留独立性补证理由；冲突记录只是分别登记的来源报告。

### 版本、公告与补丁

v1 只使用原有精确版本状态。该格式没有明确可用的适用补丁引用，因此可判定版本状态但不能推导具体补丁推荐。v2 使用新的结构：

- notice_ref 是独立来源中的公告引用；status 为 active 或 withdrawn。撤回公告须没有版本声明和补丁路径。
- version_scheme 为 exact 或 numeric_triplet。单条 statements 可使用精确 version。numeric_triplet 还可使用 min_inclusive 和 max_exclusive 的显式双界区间，仅支持三个无前导零的十进制无符号整数（每段最多 uint64）。日期版本、预发布、构建元数据、前缀和平台特殊规则只采用厂商明确精确声明；不能比较则补证。未知版本不能表示未受影响。
- 声明 state 为 affected、unaffected、fixed 或 under_investigation。无匹配、调查中、重叠状态矛盾及同一公告记录歧义均挂起。实际部署版本来自独立有效版本回读，产品显示名称或别名不能替代运行身份。
- patches 中每条路径含 applies_to 版本选择器、target_version、patch_ref 和 availability（available、withdrawn 或 unknown）。当前版本明确 affected，路径明确适用且只有一个非矛盾候选，availability 为 available 且目标版本明确 fixed 才产生 recommended_for_review。多个候选、补丁未知/撤回、目标固定状态冲突、当前与目标相同或无适用路径时，保留当前受影响结论并记录补证理由。不会仅凭版本号选择最大值或推断所有更新版本都修复。实际补丁兼容性、取得方式、完整性、审批和业务验证仍需另行确认。

以上只评估获准的本地版本/补丁声明及运行回读。报告没有漏洞利用、外部扫描、补丁下载或变更执行入口。

### 合成验收

样例包含 10 个部署、3 个独立注册来源、7 个捕获及 6 个观察时点。所有产品名、公告和补丁引用都是虚构的。

| 部署/版本 | 初次判断 | 建议或补证 |
| --- | --- | --- |
| MCP 1.2.3 | affected | synthetic-patch-1-2-4 → 1.2.4 |
| MCP 2.4.1 | affected | 厂商路径可用性未确认 |
| MCP 0.9.0 | unaffected | 无适用修复建议 |
| MCP 未知版本 | needs_evidence | 独立有效版本缺失 |
| MCP 1.2.3-rc1 | needs_evidence | 版本规则中无精确声明且范围不支持 |
| MCP 3.0.0 | needs_evidence | 厂商声明未覆盖该版本 |
| MCP 1.2.1 | needs_evidence | 区间与精确声明矛盾 |
| Model release-a | affected | 精确声明 release-b 及 synthetic-model-patch-b |
| 同名但另一发布方 | needs_evidence | 厂商授权身份不能证明该发布方 |
| 同名但另一来源 | needs_evidence | 来源绑定不同，厂商公告缺失 |

首个 MCP 部署在第二点位回读独立、较新且修订不同的 1.2.4，保留观察到有效固定版本；第三点位发生运行版本回退 1.2.3，保持相同 finding ID 并标识 affected 复发。随后厂商撤回导致建议暂停。更正已观测但晚收到，于第五点位仍挂起；第六点位才采用恢复的厂商声明。公告变化或重复旧快照不能伪造新部署回读、修复或复发。

本路径只输出版本风险与补丁候选。发现固定版本后，仍需独立生效版本、修订、正反业务样例和随访才能判断修复是否完整。完整跨平台物料图谱、标准 OSV/VEX 接入、持久化同步知识库、客户现场覆盖、实际补丁执行和多租户服务仍各自验收。

## English

The local command produces version-specific decisions and a reviewable patch recommendation from explicitly authorized inventory, distinct effective deployment evidence and a registered vendor statement. Use the commands above with the embedded synthetic exercise or two local JSON files. A valid report exits successfully even with affected or pending deployments. An invalid file, authorization or evidence envelope exits nonzero.

Use `--format html` to save the same authorized review as a self-contained bilingual local report. It shows every checkpoint, deployment version, decision and patch basis, coverage, receipt and observation evidence, observed fixes and recurrence. It uses automatic HTML escaping, embedded static styles and no external content or scripts. JSON remains the default for machine consumers.

The registration records the operator's scope, data class, identity, approval reference, current validity and explicit revocation. Each producer has its own registered format, authority and authorization window. Global current approval is checked before the evidence file is opened. Each captured export is normalized only through its registered local read-only route, with collection and receipt within authorization. A vendor issuer must exactly match the component publisher; inventory, runtime, vendor and operator identities must be independent. Actual authenticity, permitted data and approval independence require independent operator verification.

The evidence document records authorized scope, ordered effective/knowledge checkpoints, maximum snapshot age and captured source exports with independently supplied receipt time. Effective time and actual knowledge are separate. A later delivery is excluded before its receipt cutoff. A rejected capture, incomplete or stale snapshot, missing registration, ambiguous snapshot/record or deployment-binding mismatch prevents a definitive decision in the affected source path. Unknown version/identity remains explicit. Source receipt references include normalized export digest, run ID, receipt time, observation ID and revision.

A slot present in a current authorized complete runtime snapshot is retained as `needs_evidence` if its inventory record is missing or cannot be uniquely confirmed. When the runtime record is unique, the report preserves its reported identity, version and observation citation for reconciliation; HTML labels it as awaiting inventory binding. Ambiguous runtime records leave the slot pending without selecting a version. Rejected, revoked, stale or future runtime observations cannot introduce these rows or citations. A pending inventory binding cannot support a vendor applicability decision, finding identity, patch recommendation, observed fix or recurrence. The inventory coverage denominator remains unknown when a complete inventory is unavailable.

When unique, complete and authorized inventory and runtime records for the same deployment slot disagree on the binding or exact component identity, the report remains `needs_evidence`. The optional additive `runtime_conflict` contains `reported_runtime`, the actual reported binding, component, version and revision, and `evidence`, its original runtime observation citation. The existing effective `runtime` remains absent and the conflicting citation stays separate from matched evidence. Neither vendor version applicability, patch recommendation, repair nor recurrence follows from the unbound report. The bilingual HTML presents the conflicting reported identity, version and citation separately alongside the inventory identity. Unknown, ambiguous, incomplete, stale, revoked, rejected or future runtime coverage cannot supply this record. Shared registered authority retains the existing independence deficiency; the conflicting record remains a reported observation only.

Each input file is limited to 8 MiB, with up to three registered sources, 256 captures, 32 checkpoints, 4,096 normalized records per capture and 8,192 aggregate records and findings.

The v1 vendor format retains exact supplied version decisions without a recommendation based on its fixed-version list. V2 adds a notice reference, active/withdrawn status, explicit exact or bounded numeric_triplet selectors and structured patch paths. Intervals are inclusive lower bound/exclusive upper bound over three unsigned decimal components without leading zeroes. The profile does not infer SemVer prerelease/build ordering, date-version rules, aliases or other dialects. Explicit opaque version equality remains available. Contradictory declarations, investigation status, withdrawal and absent coverage remain pending.

A patch recommendation requires an affected release, exactly one nonconflicting applicable vendor path, expressly available patch and an unambiguous fixed target different from the deployed version. The output binds the approved vendor, notice, patch reference, selector and observation receipt. Multiple paths, unknown availability, a contradictory or unknown target, or missing explicit applicability remain evidence gaps. The command does not choose a latest version by lexical or numeric inference. The operator still validates patch artifact, compatibility, approval, effective deployment and business checks.

The synthetic table summarizes local results. Fresh independent runtime observations establish a fixed version and later rollback on the same component binding. A stable finding identity and history distinguish recurrence from changed vendor wording or an old duplicate observation. Withdrawal suspends the recommendation; a corrected notice is visible only after actual receipt. No business closure follows merely from a fixed version.

The first path is limited to existing model, MCP service and plugin identities and explicitly registered local material. It does not retrieve advisories or execute changes. Broader BOM and dependencies, native advisory feeds, signed advisory/VEX provenance, durable synchronized knowledge, field operating evidence and patch execution/review remain subsequent work.

## 验收 / Verification

```sh
go -C go test -mod=readonly ./internal/enterprise/ingest ./internal/enterprise/sourceview ./internal/enterprise/supply ./cmd/catchclaw-supply-review
go -C go vet -mod=readonly ./internal/enterprise/ingest ./internal/enterprise/sourceview ./internal/enterprise/supply ./cmd/catchclaw-supply-review
```

Tests exercise exact and bounded-range boundaries, unsupported dialects, contradictory and duplicate statements, unauthorized or expired sources, shared authorities, scope and source mismatches, partial and stale snapshots, missing evidence, withdrawal and knowledge-time delivery, explicit patch availability and multiple/conflicting paths, legacy exact-format compatibility, current fixed deployment evidence, recurrence and the CLI. Tests can inject a fixed authorization clock for deterministic replay; the installed CLI uses the actual current UTC clock.

补证回归从原始合成证据中删去一个清单槽位或整个清单，保留其运行回读。对六个点位逐项检查原始运行证明及版本，确认无补丁或修复/复发结论，并验证歧义及拒收的运行材料不产生唯一回读。Regression also removes a single inventory slot or the entire inventory from the synthetic material, checks runtime-only rows and receipt linkage across all six checkpoints, and verifies pending results and no recommendation in both JSON and HTML. Ambiguous or rejected runtime data cannot supply a unique observation.

身份冲突回归分别更改绑定、组件类型、发布方、产品及来源，重新归一化原件核对回读及观测引用；固定版本的冲突报告不产生修复或复发结论。合成材料使用 `field` 格式验证未知报告版本仍保持未知。歧义记录、歧义快照、陈旧、撤权、到期、错误租户或作用域、不完整、未收到和有效时点之后的观测都不会产生冲突证据。另通过正常两文件入口生成 JSON 及双语 HTML，六个时点均保留冲突回读，同时保持待补证状态。The identity-conflict regression changes each binding or component identity field, independently normalizes the original capture and checks the reported runtime and precise citation. A fixed-version conflict cannot establish repair or recurrence. Synthetic documents in the `field` format confirm that an unknown reported version remains unknown. Ambiguous records or snapshots, stale, withdrawn, expired, wrong-tenant or wrong-scope, incomplete, not-yet-received and post-effective-cutoff observations supply no conflict record. The explicit two-file JSON and HTML path preserves pending conflict evidence at six checkpoints.
