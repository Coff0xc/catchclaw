# 工作台如何判断案件是否可以关单

工作台按租户、区域、环境、连接器和对象身份聚合证据。入口还绑定路由和接入标识，供应链还绑定部署、依赖槽位、来源和公告。一个报告保留一条历史记录。包含随访的复核报告会同时参与基线、回读和随访三个时间点的计算，单独导入时也能重建复发过程。

## 读取案件

`GET /api/cases` 和 `GET /api/cases/{id}` 都返回 `lifecycle`。判断当前能否建议关单时直接读取 `lifecycle.close_recommended`。字段缺失、证据不足或证据矛盾时均不得关单。旧字段 `reviewed` 只表示历史上做过复核，事件里的 `review.close_recommended` 只代表当次结果。

| 字段 | 含义 |
| --- | --- |
| `observation` | 最近一次实际观测，例如 `expected` 或 `fixed` |
| `risk` | 案件层面的风险结论，取 `confirmed`、`clear` 或 `unknown` |
| `state` | `monitoring` 表示仅观察，`open` 表示已发现风险，`pending_verification` 表示待复核或待人复审 |
| `verification` | 最近一次复核的结论，尚未复核时省略 |
| `round` | 从 1 开始，每次证实复发加 1 |
| `reason`、`conflict` | 当前处置原因及是否存在未解决的证据矛盾 |

## 按两个时点回看已接纳报告 / Report-based historical projection

在案件或复核详情打开 **按双时点重放案件 / Replay case at two cutoffs**。默认填入所选报告的有效时点和获知时点。按 **重放历史投影 / Replay projection** 可查看在指定时点的案件结论、处置原因、轮次、参与重放的事件与依据摘要。已授权的原件审阅角色还可查看原件引用。

新增的只读接口是 `GET /api/cases/{id}/projection`，响应使用 [`catchclaw.case-projection/v1`](../../schemas/case-projection-v1.schema.json)。以下两个查询参数必须为 RFC 3339（支持纳秒及显式偏移），获知时点不能早于有效时点。查询结果统一返回 UTC 时点。

| 参数 | 含义 |
| --- | --- |
| `at` | 报告的有效时间上限，包含该时点 |
| `known_at` | 报告声明的获知时间上限，包含该时点 |
| `publication_revision` | 仅交互工作区支持的可选正整数字符串，须对应实际接纳报告的一批发布修订 |

省略发布修订号时，使用本机最后一批报告的发布修订，并在响应中返回它。后到报告即使声明较早的获知时点，也只能在它的本机发布修订之后参与重放。仅有审阅或去重等动作的日志序号不可用作报告发布修订。界面自动填回服务返回的修订号，继续使用同一依据时保留该值。只读报告目录没有本机发布日志，因此省略该字段。

这里的两个时钟来自报告。发布修订来自既有持久原件回执，重启时由原件日志重建。对包含基线、回读和随访的复核报告，只有报告与所有嵌入信号均落在两个截止时点且整份原件已接纳时，才将它纳入投影。单独的较早报告仍可独立入选。这保持已有的报告级数据边界，避免从较晚接纳的复核报告提前推断原案。

返回 `projected` 时使用原有的 `risk.Project`、责任归属及供应链公告判定。供应链案件先在相同精确范围和公告标识内查找候选记录，由既有公告逻辑按供应商、组件与部署绑定确定实际关联组。只有目标案件及该精确组的可见原件进入重放依据。结果为 `no_report_at_cutoff` 时不返回案件状态或原件引用，历史状态未知。关联资产、当前分派、例外、交接签收及临时业务影响属于各自的现有工作流，此报告投影不重放它们。

- `event_id` 是以 [现有规范化 JSON 摘要](../../go/pkg/catchclaw/evidence/hash.go) 计算的 SHA-256，输入对象含 `schema`、稳定 `case_id` 与原报告的 `report_digest`（规范化报告 JSON 摘要）。报告名称、导入顺序和本机文件编号不影响逻辑事件身份。
- `basis_digest` 由 `schema`、`case_id`、UTC `at`、UTC `known_at` 及按字典序排序、去重的参与重放报告规范化摘要数组 `reports` 计算。同名公告的其他供应商组件不会改变目标案件的依据摘要或原件引用。历史发现中每条支持证据仍需按具体组件核对。
- 原件权限遵循已有访问策略。普通读者可查看案件投影与逻辑事件标识，但不接收本机原件编号、原件摘要明细或原件下载链接。具备原件权限的角色可见 `originals`，包含原件编号、文件名、规范化摘要、原始字节 SHA-256 及可用的首次接纳发布回执。

未知案件或超出工作区范围返回 404，未授权或已撤权身份按现有 401/403 边界处理。重复、未知、无效参数或超出当前发布修订的查询返回 400 和 `invalid_case_projection_query` 错误码。无法重放原件时返回 503 和 `case_projection_unavailable`。历史查询不写入原件、已读、案件状态、分派或审计日志。现有 `GET /api/cases/{id}`、历史报告展示和 `--check` 均保留原有接口语义。

### Reproducing the contract

From a fresh local synthetic workspace, load the sample, open a repaired or reopened case and use **Replay case at two cutoffs**. The selected report clocks and optional local publication revision are shown as separate controls. Keep the returned revision to repeat the same report set. The live case header remains current while the history panel reports the selected as-of decision.

The endpoint derives its result from already admitted report evidence and the existing journal receipts. It requires no database migration or new mutable projection state. Older read-only manifests remain supported. Downgrading to the previous executable restores its earlier read surface without altering retained originals. The published schema covers the response shape; server validation additionally enforces the exact scope, clocks, publication bound and role.

Focused checks cover late imports, report-set pinning across concurrent reads and restart, duplicate canonical reports, compound verification, sibling advisory holds, independently reproduced event and basis digests, old read-only manifests, roles and revocation. Run the contract tests and local small-sample benchmarks with the existing Go toolchain.

```sh
go -C go test -mod=readonly -count=1 -v -run '^TestCaseProjection' -bench '^BenchmarkCaseProjection$' -benchtime=500ms -benchmem ./internal/enterprise/workbench
```

The browser lifecycle and scoped-role journeys exercise the actual history control and check that the current case and original access permissions remain unchanged. Use a locally built workbench and the [browser acceptance guide](browser-acceptance.md).

### 本地验收记录 / Local acceptance

Implementation `9fc2b42` passed six focused projection tests, including the separate supplier-group negative control, rejection of a non-publication journal revision, independent reconstruction of the original digests, and the published JSON schema. The complete workbench package passed in 80.568 s, risk in 1.109 s, ledger in 1.499 s and the existing CLI compatibility selection in 6.177 s. Go vet, the standalone native executable build, JavaScript syntax and all five history navigation tests passed.

The actual Chromium core journey passed 45 responsive layouts. The new history control replayed an earlier finding while the current case continued to recommend closure, pinned the accepted report revision, showed no original download link to a viewer and preserved the case list. Its [raw browser summary](benchmarks/ap-case-projection-browser-core.json) records SHA-256 `f98df447622559016889567744ee551f2bc896cb5f6c77899b51abee2818000b`; the retained local run also contains the 320 px history-panel screenshot.

The [small-sample replay output](benchmarks/ap-case-projection-regression.txt) records the measured workbench sample on Windows amd64 (Intel i7-11800H). Each benchmark used the same ten original reports and fourteen recorded cases. The final run was concurrent with other local Go verification work.

| Query fixture | Iterations | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: |
| Ingress case | 4,752 | 156,539 | 22,687 | 224 |
| Supply case with exact advisory group | 100 | 6,680,804 | 425,618 | 6,424 |

The repository text copy has Git-normalized LF line endings and SHA-256 `6a544a19ac30a52aeeccfa14cc81f9a5f35c69c022461e5c7e2e7cc76c0c16bc`. The original CRLF output remains in the local `dist/ap-foundation-case-evidence` directory with SHA-256 `32b1508fd5cfcea05b556cf6c1eca6ea2ce54e52f009b236e71de38d5bf891b0`, alongside the full package, CLI, build, vet and browser logs.

本次增量验收限定于现有工作台报告原件与持久发布日志的版本化历史读取。AP01/AP03 的通用事件、发现、修复和交付投影，跨域迁移及可恢复索引、长历史容量、独立环境恢复仍需继续验收。上述小样本耗时不参与 #80 百万事件历史查询的稳定 P95 验收。

## 判定与复核

[`risk.Project`](../../go/internal/enterprise/risk/projection.go) 按生效时点 `at`、获知时点 `known_at` 从早到晚重放。相同双时点的报告先比较实际配置、版本和复核结论，再计算处置。上传顺序和文件名不决定案件结果。

| 证据变化 | 结果 |
| --- | --- |
| 已有风险，随后普通观测正常 | 保留原风险，转入待复核，原因是 `verification_required` |
| 正常观测与同一时点的复核回读一致，版本、独立来源和业务用例均通过 | `verification_passed`，可以建议关单，仍需人工复审 |
| 同一时点的配置、版本或复核结果矛盾 | `conflicting_reports`，挂起。后续普通正常观测无法消除矛盾 |
| 缺少证据或业务验证失败 | `evidence_incomplete` 或 `verification_failed`，均不建议关单 |
| 复核通过后出现新的运行证据，确认同一风险复发 | `risk_recurred`，重开并保留前一轮证据。旧变更的随访不能覆盖新一轮风险 |

本次收紧了入口随访的版本要求。若原业务用例通过时生效的是 `gateway-v2`，随访看到配置正常的 `gateway-v3`，CLI 和工作台都会返回 `needs_evidence`，原因为 `follow_up_revision_requires_review`。新版本需要重新验证业务结果。同版本正常随访可维持建议，确认风险复发时优先重开。

## 信任边界与兼容性

本地工作台处理合成报告。导入时重算内核案件标识，核对角色、登记来源、批次引用、时间窗口、业务用例和结论的一致性。报告内部自洽无法证明来源真实。独立复算需要原始导出、授权策略和变更记录。工作台不自动关单。权限案件台账依据策略确定复审人，并通过 [`risk.ReviewState`](../../go/internal/enterprise/risk/projection.go) 校验复审人与执行人分离，才可记录 `verified_closed`。

`--check` 继续使用原 JSON 结构，内置 14 案的输出有逐字节回归测试。可在 `go/` 下运行以下命令。

```sh
go test -count=1 ./internal/enterprise/risk ./internal/enterprise/ledger ./internal/enterprise/workbench
go test -count=1 ./internal/cli -run '^Test(RiskPerimeter|RiskSupply|RiskVerify|RiskWorkbench)'
```
