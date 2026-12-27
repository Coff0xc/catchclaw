# 获授权入口姿态复核 / Authorized local perimeter posture review

[Platform roadmap](ai-security-platform-plan.en.md) · [Existing supply review registration and timing](supply-patch-review.md) · [Registration fixture](../../go/internal/enterprise/perimeter/testdata/posture-review/registration.json) · [Evidence fixture](../../go/internal/enterprise/perimeter/testdata/posture-review/evidence.json)

## 中文

新入口 `catchclaw-perimeter-review` 面向已经获得明确纳管批准的企业 Agent API 或 MCP 入口，使用三路已提供的本机材料：资产登记、网关生效配置、独立外部观察。它复用原有 perimeter 的姿态核对，从这些材料判断意外公网暴露、公开入口鉴权变弱、与预期一致或待补证，保留来源、修订、时间和原始观察引用。

该程序只读本机文件，不连接、探测、请求或扫描被描述的入口，不自动获取第三方数据，也不执行变更。入口 ID、部署、绑定及路由引用均是登记中的不透明标识。数据结构不接收目标 URL、请求载荷、认证凭据或探测参数。真实外部记录应由企业事先从已明确批准的独立来源取得，并在授权范围内提供。

### 使用

在仓库根目录执行，从本机编译或运行：

```sh
go -C go run -mod=readonly ./cmd/catchclaw-perimeter-review --demo
go -C go run -mod=readonly ./cmd/catchclaw-perimeter-review --registration internal/enterprise/perimeter/testdata/posture-review/registration.json --evidence internal/enterprise/perimeter/testdata/posture-review/evidence.json
go -C go build -mod=readonly -o ../dist/catchclaw-perimeter-review ./cmd/catchclaw-perimeter-review
```

Windows 输出文件名可加 .exe。内置演练使用合成资料，登记到期时间是 2031-01-01 UTC。真实本机核对必须提供两份各自获批准的 JSON。程序先验证当前登记再打开证据文件，然后逐路验证授权后归一化已提供材料。JSON 报告写到标准输出；有效报告（包括已确认风险和待补证）以 0 退出，非法输入或整体授权无效返回非零。使用 --help 查看参数。

如需同一份本机核对的双语可读报告，可将 HTML 标准输出保存在获准目录后在浏览器打开。报告逐点展示清单覆盖、入口、网关配置回读、独立外部观察、风险及理由、原始回执和观察到的恢复及复发。报告是自包含、自动转义的只读 HTML 文件，无外链或脚本。

```sh
go -C go run -mod=readonly ./cmd/catchclaw-perimeter-review --demo --format html > perimeter-posture-review.html
```

### 明确登记与独立来源

登记格式为 catchclaw.perimeter-review-registration/v1，沿用与[供应链核对](supply-patch-review.md)相同的局部授权/证据时钟契约。明确租户、地域、环境、连接器、数据类别、运营方身份、审批引用、有效期和显式撤权状态。每路来源具备单独主体、审批引用、授权有效期、撤权标志和精确范围。

| 角色 | 已允许导出格式 | 证明 |
| --- | --- | --- |
| 资产 | catchclaw.ingress-assets-export/v1 | 受权资产、当前绑定、部署、协议及预期可见性 |
| 网关 | catchclaw.ingress-gateway-export/v1 | 对应绑定的有效配置修订、可见性和鉴权状态 |
| 外部观察 | catchclaw.ingress-observer-export/v1 | 企业已取得的独立观察，精确绑定、实际可见性及实际鉴权状态 |

三个来源主体需相互独立，并与运营方独立。主体引用不同本身不能证明真实组织独立性；现场授权、来源身份、记录真实和许可需运营方留存独立证明。当前整体授权与来源授权都必须有效，历史重放不能规避撤权或过期。未经批准的记录不能进入计算，任何已知的被拒捕获都会使相应来源在当前核对中保持挂起。未登记、不完整、歧义、陈旧或缺失的来源不可推断为安全。

该专用目的 perimeter_posture_review 只接受上述三类来源，合成或明确授权的 field 数据可用。现有 synthetic risk assessment、实时接入、CRM 和业务 canary 契约保持原有边界。本入口不接收 canary 材料，也不会执行它。

证据格式 catchclaw.perimeter-review-evidence/v1 包含相同的租户、地域、范围、数据类别、最大证据年龄、连续查询时点和捕获列表。每次捕获提供已登记来源 ID、received_at 和原始导出。收集时间不可越过来源授权或实际接收时间。每个查询 at 和 known_at 分别是观察有效截止及已知截止。已晚到且在当前 known_at 之后的材料不能影响早期判断；新收到的材料不得自动刷新另一来源的观察时间。

一份登记最多三路来源，两个文件各最多 8 MiB，最多 256 次捕获、32 个点位、单捕获 4,096 条归一化记录、合计 8,192 条记录和 8,192 行姿态判断。报告中的 inventory_endpoints 为已取得完整资产清单时的独立入口数；清单未知时为 null。可在证据文件提供单一 opaque endpoint_id 限定查询，未找到仍保留待补证。

### 判断和修复观察

核对仅使用同一企业范围及精确 endpoint_id、binding_id、route_ref。改变绑定或意图不继承旧修复历史，独立外部观察与网关不能用其他入口的材料替代。实际观察确认公网暴露且资产预期私有时，报告 unexpected_public_exposure；公开入口实际鉴权为 optional 或 none 时报告 public_authentication_weakened。对应来源/绑定缺失、冲突、未见观察或未知需要补证。仅在现有核对所需的可见性和鉴权都与预期一致时给 expected。独立外部观察已明确的暴露/弱鉴权事实可以确认其对应风险，未知字段不会被推断成额外风险或合规结果。报告没有请求级验证结果。

逐点输出三源覆盖、每次选中材料的独立接收时间、摘要、来源回执、原始观察引用和修订。相同资产/部署/协议/预期可见性与绑定下，只有较晚独立网关和外部观察均更新、网关有效修订与前次确认风险不同并且现有姿态核对变为 expected，才标记 posture_restored_after_risk。仅修改资产预期、旧记录重放、来源停止或缺证都不会造成修复观察。已观察到恢复后，只有同一绑定和意图的两路重新观察均为较晚且再次确认风险，才标记 confirmed_risk_recurred。同一配置修订上的外部状态复发不被描述为配置回退。重复导入同一时点不会重复计为复发。

### 已复跑合成场景

样例包含 3 个独立注册来源、9 个 Agent API/MCP 入口、10 次捕获与 6 个点位。以下两条主要链路共享时点：

| 有效/已知 UTC（2026-06-01） | 私有 Agent API | 公共 MCP |
| --- | --- | --- |
| 11:10 / 11:10 | 意外公网暴露 | 公网实际弱鉴权 |
| 11:30 / 11:30 | 已观察到符合预期 | 已观察到符合预期 |
| 11:50 / 11:50 | 网关变动但外部材料未到，待补证 | 仍只有此前符合预期的观察 |
| 11:51 / 12:05 | 晚到外部材料后独立确认风险复发 | 独立确认较晚弱鉴权复发 |
| 12:15 / 12:15 | 外部快照缺页，待补证 | 外部快照缺页，待补证 |
| 12:25 / 12:25 | 再次确认风险，不重复计复发 | 再次确认风险，不重复计复发 |

其余入口分别覆盖正常公开、观察未知、错网关绑定、错外部绑定、外部记录缺失、变更预期可见性以及同时存在暴露和弱鉴权。两条主要链路的恢复/复发使用不同时点的网关及外部证据。预期意图变化的入口使用新的 finding ID，没有继承旧修复标志。报告以观察状态和待审核风险为限；来源缺证、授权撤回、符合预期及观察到修复均不自动结案。独立业务正反校验、真实客户试点、外部覆盖与审计源真实性属于后续验收。

## English

The local perimeter-review command evaluates three previously provided, operator-authorized materials: registered ingress assets and expected visibility, effective gateway policy, and independent external observations. It uses the same perimeter assessment logic as the older synthetic discovery path, with a distinct scoped read-only registration and the shared local capture/receipt/checkpoint infrastructure. It neither accesses an endpoint nor obtains external records. It accepts opaque registered endpoint/binding/route IDs, not URLs, credentials, request payloads or probing parameters.

Use the build and invocation commands above. The embedded exercise is synthetic and its registration expires at 00:00 UTC on 2031-01-01. The operator provides current authorization before the evidence file is opened, and each source grant is checked before a capture is normalized. Existing field and synthetic intake boundaries are separate; the dedicated perimeter posture route admits only the three formats in the table and excludes business canaries.

Choose `--format html` to save the same review as a self-contained bilingual local report containing every effective and knowledge cutoff, registered inventory coverage, gateway and outside observation, risk reasons, evidence receipts, observed restoration and recurrence. It uses automatically escaped HTML with embedded static styles and no scripts or external content. JSON is the default format for machine consumers.

Keep the tenant, region, scope, producer authority, approved evidence and separate receipt time under operator control. Producer identities and operator identity must be independent. Source identities and approval refs in a document are local assertions subject to independent organizational verification. Effective/knowledge cutoffs are ordered, authorized and no later than the current evaluation clock. A rejected capture, source revocation, expired grant, incomplete or stale snapshot, incompatible binding, ambiguous receipt or missing observation prevents definitive review for that source path. Unknown inventory coverage is null, never interpreted as zero assets or safety.

The report reconciles the same exact asset binding and expected intent. A public independent observation of a registered private-intent ingress confirms unexpected exposure. A public independent observation with optional or absent authentication confirms weakened authentication. Unknown, missing and contradictory evidence does not establish additional risk or normality. Expected means the existing posture assessment corroborates required controls; it is not a business-use decision.

A restoration observation requires the same asset, deployment, protocol, expected visibility and binding, later independent gateway and observer evidence, changed gateway revision, and an expected decision. Recurrence requires renewed independently observed confirmed risk after that restoration on the same subject. A revision need not change for recurrence of the observed external state, so the report does not infer a configuration rollback. Changed intent has a distinct finding identity. Empty or withdrawn source evidence cannot close a case. Actual client authorization, business checks and real-world source coverage remain independently accepted requirements.

The synthetic fixture contains nine ingress subjects, three independent registered sources, ten captures and six cutoffs. The primary API and MCP histories exercise confirmed risk, fresh restored posture, late receipt, recurrence, incomplete coverage and deduplication. Additional rows exercise healthy public controls, unknown and absent observation, binding mismatches, an intent change and combined exposure/authentication risk. Each registered data file is limited to 8 MiB and the combined evaluation to 8,192 records and 8,192 findings; up to 256 captures and 32 cutoffs are accepted. All example identities and observations are synthetic.

## 检查 / Verification

```sh
go -C go test -mod=readonly ./internal/enterprise/ingest ./internal/enterprise/sourceview ./internal/enterprise/localreview ./internal/enterprise/perimeter ./internal/enterprise/supply ./cmd/catchclaw-perimeter-review ./cmd/catchclaw-supply-review
go -C go vet -mod=readonly ./internal/enterprise/ingest ./internal/enterprise/sourceview ./internal/enterprise/localreview ./internal/enterprise/perimeter ./internal/enterprise/supply ./cmd/catchclaw-perimeter-review ./cmd/catchclaw-supply-review
```

The tests also verify authorization withdrawal, expired grants, wrong tenant/region/scope, source identity and binding, current and late receipts, conflicting snapshots, missing denominator, old synthetic route isolation, explicit local field-format registration using synthetic content, evidence-only recurrence and the local command. The supply review and its JSON/HTML outputs retain their original contracts while sharing the same local review core.
