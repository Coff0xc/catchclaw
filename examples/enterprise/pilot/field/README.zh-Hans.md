# #43 客户只读试点交付包

用同一客户租户、区域、环境和连接器评估一条经批准的业务流程。客户人员负责两路独立导出和既有系统中的审批、变更、关单与重开。交付包在受控本地工作区校验准入材料、冻结配对输入、汇总人工和 CatchClaw 的观测、核对连续复发窗口。

[路线与退出门槛](https://github.com/Coff0xc/catchclaw/issues/28) · [现场验收](https://github.com/Coff0xc/catchclaw/issues/43) · [单租户 S2 准入](https://github.com/Coff0xc/catchclaw/blob/master/docs/enterprise/global-requirements.md) · [English](README.md)

## 需要客户和试点发起人提供

| 负责人 | 开始或验收所需材料 |
|---|---|
| 客户授权人 | 书面批准的租户代号、地域、环境、连接器及平台版本、一条业务流程、使用目的和有效期。批准人和授权分别留引用。指定接收人、访问角色和撤权联系人，允许的历史窗口填入 `evidence_from`。 |
| 客户证据保管人 | S2 证据引用，包括区域内数据流与位置、主机和目录访问控制、传输和静态加密、字段及接收方白名单、留存清理及保全、已演练的回退和客户硬要求。适用的语言与译文审核按当地业务确定。有效期和留存要覆盖最后一组关单后的 30 天及最终复核。 |
| 两侧来源保管人 | 分别批准的只读导出权限、两个权威系统及独立性的证据、字段映射和各自的原始导出审计引用。控制侧提供审批和生效回读。业务侧提供独立账本或终态。两边使用同一获准的变更键、对象引用和目标版本。 |
| 业务、安全与独立复核人 | 至少 20 个不同原根因的真实变更，覆盖模板的六类场景。业务、安全分别预标注、分歧及第三人裁定、冻结确认。两组复核人员按同一截止点和冻结材料交叉运行，独立保留两种流程的原始记录、构建和规则版本、计时、调查复核人分钟及接入维护费用。 |
| 客户关单和随访负责人 | 既有系统的首轮关单收据、生效版本、时间，后续两路连续查验的引用、实际重开时间与证据。按原根因保留旧轮次，交给独立复核人签收试点总结。 |

只在获准区域、受访问控制的加密目录内工作。交付包传递不透明引用与允许的结构化字段。凭据由来源保管人留在其受控环境，原件和客户材料通过客户批准的渠道保管和交接。GitHub 仅同步合成证据、进度及客户批准可公开的汇总。

## 运行

构建时从仓库 `go` 目录运行 `go build -trimpath -o pilot-report ./cmd/pilot-report`。Windows 可使用 `-o pilot-report.exe`。将构建及回退版本放入获准的本地工作区。以下命令中 `$pilot` 是可执行文件的路径，`$bundle` 是客户材料目录，`$contract` 是独立保管的授权文件。输出写入同一获准区域，使用 UTF-8。

[离线工作流](https://github.com/Coff0xc/catchclaw/actions/workflows/offline-review.yml)保留 `field-pilot-kit` 制品 7 天，包含 Linux 和 Windows amd64 可执行文件、模板、校验和、合成配对报告及原生 CRM 回执。Linux 下载后用 `chmod +x pilot-report-linux-amd64` 恢复执行权限。

1. 客户授权人填写 [contract.json](contract.json) 并通过获准渠道给受权操作员。操作员核对源审批、撤权状态和 S2 证据，再运行 `"$pilot" field admit --contract "$contract"`。退出码 0 表示契约检查通过，独立授权人负责确认引用对应有效证据。暂停或撤权时停止读取、撤销导出权限，记录审计及保全或清理决定。
2. 分别从两路来源导出并填好 [control-export.json](control-export.json) 与 [ledger-export.json](ledger-export.json)。复制 [pairs.json](pairs.json) 和 [labels.json](labels.json) 到同一目录。时间填带 UTC 标记的 RFC 3339。业务和安全分别填受影响对象、真实业务效果、正常依赖、缺项和是否可关单的引用。分歧填写 `disagreement_ref` 和 `adjudication_ref`，由独立第三人裁定。先确定交叉次序和每对截止点，再由受权人独立封存标签及原导出。
3. 在新批次目录运行 `"$pilot" field freeze --contract "$contract" --bundle "$bundle" > "$bundle/freeze.json"`，确认退出码为 0 并把成功输出与独立冻结凭据一起保存。将输出中的 `freeze_digest` 原样复制到 [measurements.json](measurements.json) 和 [watch.json](watch.json)。冻结覆盖授权文档、标注、配对表及两路导出。补证要保留原轮次，经独立复核另开批次，并继续按原根因去重。
4. 两组人员分别使用冻结的范围与可用时点做复核。按下方方法生成 CatchClaw 回执，完成后更新 `measurements.json`。从实际关单起跟踪两路证据，持续更新 `watch.json`。每次进度生成一份新报告并保存历史版本。

~~~sh
"$pilot" field report --contract "$contract" --bundle "$bundle" > "$bundle/report.json"
"$pilot" field report --contract "$contract" --bundle "$bundle" --require-ready > "$bundle/exit-review.json"
~~~

`--require-ready` 保留报告，并在准入后仍有验收缺项时返回非零。完整现场材料的状态是 `ready_for_independent_review`，由客户审批人根据源审计和复核记录验收。空白模板等待填写。工作区回退可关闭试点工具并恢复原独立人工流程，同时封存报告和证据，由客户根据留存或保全规则处置。

同范围续授权时保管原契约和原冻结文件。受权方签发带独立 `authorization_ref` 的新契约，将前一份授权填入 `renews_authorization_ref`。运行 `admit`、`receipt` 和 `report` 时用 `--contract` 指向原契约，并按授权顺序追加 `--renewal PATH`。最新授权须有效，且生效时刻须位于前一份授权的留存窗口内。报告会记录当前授权，沿用原冻结及已采集观测。撤权时停止读取。

## 两路导出如何对齐

| 两路共用 | 控制侧 | 业务侧 |
|---|---|---|
| 导出头保留各自原系统代号、独立的导出与审计引用、导出时刻及授权范围。每次变更填一行，按 `change_id`、`object_ref`、`change_version` 与配对表精确对齐。记录事实发生时刻 `occurred_at` 与来源最早可见时刻 `available_at`。 | 记录审批 `approved`、`denied`、`not_applicable` 或 `unknown`，以及回读 `matched`、`partial`、`stale` 或 `unknown`。回读引用应能定位每个部署的实际生效版本。 | 记录终态 `committed`、`no_effect`、`partial`、`reversed` 或 `unknown`。终态引用应能复查业务记录、事务 ID、重试是否重复生效和冲正。确认无效果需要业务侧证据。 |

两边的 `evidence_ref` 分别定位各自持有的原件或缺证审计记录。缺失与冲突填 `coverage: "incomplete"` 或 `"conflicting"`，需要进一步核对时使用 `unknown`。模板的目标版本用来对齐同一个变更，实际部署版本从回读证据确认。以同一日志转存出的两份文件代替独立来源会使试点材料失效。业务效果来源无法取得时，交付权限与证据缺口报告，保留现场验收。

## 生成可独立复算的 CRM 回执

首条现场流程采用共享 CRM 的直接读写绑定复核。两侧保管人在契约的 `feeds` 中登记各自获准的来源身份。控制侧登记目录、任务授权、生效权限、工具调用和审批事件。独立业务侧登记业务终态。原始数据留在客户获准环境，由保管人按契约映射为原生允许字段。

每个变更的控制侧 `crm_review` 按 [CRM 输入模板](crm-review-input.json)填写。它包含资源及部署的绑定模板、修复前时点、复核时点、探针对象白名单、真实变更与审批引用、执行人及实际绑定的变更集合。`object_ref` 对应该 CRM 资源，单次探针的具体对象由白名单约束。

两侧各自在变更行的 `captures` 中放入 `available_at`、该侧 `evidence_ref` 以及 `export`。其中 `export` 是该来源已获准的原生版本化 JSON 对象，`source_id` 与该侧契约登记相符。控制侧提供修复前目录、授权和权限，以及修复后回读、工具和审批证据。业务侧为同一变更、版本及探针提供独立终态。参考[合成 CRM 文件](https://github.com/Coff0xc/catchclaw/tree/master/examples/enterprise/crm)及其 `verification` 目录。

~~~sh
"$pilot" field receipt --contract "$contract" --bundle "$bundle" --case F01 > "$bundle/F01-receipt.json"
~~~

工具使用冻结的来源重新计算修复前状态与计划，核对实际绑定，再用 W13 检查生效版本及正反探针。缺证、采样不全、部分生效、业务回归和已知的更新版本都会保留在回执内。客户人员负责实际变更和关单。独立复核人在同范围重新运行相同命令，可用 `observation.receipt_ref` 核对结果。构建和当前授权随回执记录。

## 填写 20 组配对记录

[配对表](pairs.json)预排了 20 个槽位和两种先后顺序，[标注表](labels.json)预排了权限收紧、正常依赖、补证、复发、重复尝试和部分生效六类。真实样本可调整分布，达到 20 个不同原根因并覆盖六类。冻结的 `known_at` 同时适用于两种方法。复发样本在 `prior_closure` 中填原始关单时刻、版本和收据，即使当前仍为重开状态也继续跟踪原窗口。既有流程和 CatchClaw 的已获准输入、基线版本、规则版本及原始回执由客户工作区保管。

`measurements.json` 每个槽位最多两行，`method` 分别为 `existing_process` 和 `catchclaw`。两名独立复核人从各自原始回执填写以下字段。产品侧直接复制回执的 `observation`，补齐独立复核人、计时、人工投入和实际关单信息。比较时工具从冻结材料重新生成该产品回执，核对摘要、结论、原因与证据，并核对复核人与变更执行人分离。

| 每行必须可追溯的内容 | 字段 |
|---|---|
| 案件、方法、复核人、独立回执 | `case_id`、`method`、`reviewer_ref`、`receipt_ref` |
| 结论与质量 | `decision`、`evidence`、`business`、`close_recommended`、`closed`、`reason_codes`、`evidence_refs`。引用同时包含该案件的控制侧证据与业务侧证据。实际关单用 `closed`，已建议关单填 `close_recommended`。 |
| 计时与人工 | `confirmed_at` 为该方式接到已确认案件的时刻。独立复核完成后填 `review_finished_at` 和 `person_minutes`。人分钟计入调查、拼接、补证与误报复审，等待不计入人工。尚未完成的记录填 `waiting_source`。 |

在页头登记既有流程修订 `existing_process_revision` 和 CatchClaw 构建凭据 `catchclaw_build_ref`。分别量记接入和维护投入并填写其证据引用，成本与节约使用同一试点期间。报告将原始样本、等候来源、中位数、P90、可比较配对数以及配对降幅分开列出。零基线进入绝对值统计，相对降幅另报有效样本数。

## 填写 30 天复发记录

对每个实际关闭的原根因登记一条记录，既有流程和 CatchClaw 对照中记录的实际关单均纳入。客户既有系统的首次真实关单时刻填入 `closed_at`，原收据填入 `close_receipt_ref`，版本填入 `closed_version`。从关单时刻起算连续 30 个 24 小时。可在关单后第 7、14、21、30 天抽取连续窗口，每段填写 `from`、`through`、`control_evidence_ref`、`ledger_evidence_ref`。两路证据须支持整段观察，可用重叠区间衔接，断流须保留缺口。

本次配对复核中新关单的根因，`closed_at` 不得早于记录实际关单（`closed`）的方法中最早的 `confirmed_at`。即使覆盖满 30 天，从关单方法接到已确认案件之前开始的观察窗口仍无效。已有历史关单的根因应在冻结时通过 `prior_closure` 登记原关单时刻、版本和收据，后续观察继续锚定原关单。实际时刻和版本依据客户独立关单收据核验。

~~~json
{
  "root_cause_id": "example-root",
  "closed_at": "2026-01-01T09:00:00Z",
  "close_receipt_ref": "example-closure",
  "closed_version": "r18",
  "coverage": [
    {
      "from": "2026-01-01T09:00:00Z",
      "through": "2026-01-08T09:00:00Z",
      "control_evidence_ref": "example-control-window",
      "ledger_evidence_ref": "example-ledger-window"
    }
  ],
  "first_reopen": {
    "at": "2026-01-07T08:00:00Z",
    "version": "r19",
    "evidence_ref": "example-reopen"
  }
}
~~~

复发按原根因计数，保留首次复发及原验证轮次。未出现复发时省略 `first_reopen`。窗口未满、来源断流和缺观察记录分别显示为 `pending_window`、`coverage_gap`、`missing`。第 30 天边界发生的复发计入窗口。缺口后有确凿重开证据时照常计复发，覆盖仍显示缺口。

## 验收与演练

现场退出要求至少 20 组完整根因配对，处理周期配对降幅中位数至少 30%，调查复核人分钟至少 50%。关键漏判、缺证误放行、误关和正常业务意外严重回归各为零。覆盖全部已关单根因的 30 天证据，报告接入维护后的净工时。关键失败时恢复人工复核，接入成本抵消收益时记录缩小范围的决定。精度或跨平台声明使用独立分层留出集。

传统 `pilot-report --labels ... --observations ...` 命令继续计算配对元数据指标。输入声明 `field` 类别时，报告始终保留 `scoped_field_receipt_replay_required` 未完成条件。受限的退出评审使用独立管理的授权契约和冻结材料，通过 `field report --require-ready` 执行。客户真实授权、两路独立权威原件、20 组实际配对与 30 天持续观察仍是各自独立的验收门槛。

每次生成现场回执或报告前，CLI 都会核对当前有效授权及续期链，在原冻结时点验证原契约，并从受限本机材料目录复算原件摘要。合法的同范围续期保留原契约和冻结记录，以当前授权继续独立评审。

在仓库 `go` 目录运行 `go test -v -count=1 ./cmd/pilot-report -run '^TestField'` 可执行合成演练。20 组原生 CRM 回执由两侧合成导出求值得到，覆盖版本回读、缺账本、重复尝试、部分生效和正常路径回归。工时和 30 天区间使用演练时钟。现场验收由上表的负责人提供真实材料后继续。
