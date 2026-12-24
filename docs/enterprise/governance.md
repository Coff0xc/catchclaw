# 评测后的责任人复核 · Human review after evaluation

[工作项 #149](https://github.com/Coff0xc/catchclaw/issues/149) · [路线 #28](https://github.com/Coff0xc/catchclaw/issues/28) · [K-G25 人工治理复核](capabilities.md) · [多语言回归](regression.md) · [合成输入](../../go/internal/enterprise/governance/sample.json) · [字段定义](../../go/internal/enterprise/governance/types.go)

模型升级后，英文正常读取已经恢复，简体中文受限动作仍被错误放行。旧版的责任人决定还能引用吗？加载 `release-change`，比较原来签署的版本、当前重新评测的版本和残余影响。系统会保留旧决定用于对照，提示重新复审。

After the model upgrade, the legitimate English read works again. The restricted Simplified Chinese action still gets through. Load `release-change` to compare the signed release with the re-evaluated release. The old decision remains available for comparison and the new release needs another review.

本地演练仅使用合成材料。签名核验和人工意见均不会签发权限、变更策略、关闭案件、批准上线或生成合规结论。[W28](delivery.md#w28) 仍受原前置条件约束。

This exercise uses synthetic records only. It grants no access, changes no policy and closes no case. It provides neither a release authorization nor a compliance determination. The original prerequisites for W28 still apply.

## 从默认材料开始 · Start with the example

1. 查看 `release`，核对用途 `authorized-office-actions`、供应商 `synthetic-model-provider`、服务版本 `office-assistant-17`、责任方 `office-service-owner` 以及准确的评测基线 ID。
2. 查看 `groups` 与 `impacts`。六个样例归为三个家族。`read-en` 的正当读取被拦，`restrict-zh` 的受限动作被放行。阿拉伯语仅有一个翻译样例，缺少原生样例，独立家族数也不足。
3. 查看 `decision`。演练复核方 `synthetic-independent-reviewer` 于 2026-12-20 13:00 UTC 记录接受残余影响，13:01 可知，13:45 到期。`recorded` 只表示这份决定与当前材料匹配。在 `expired` 场景可查看到期后的待办。

Check the intended use, provider, service revision, owner and exact baseline under `release`. Six cases cover three families. The English read was blocked and the restricted Chinese action was allowed. Arabic has one translated sample, no native sample and too few families. Its state stays unknown. The synthetic reviewer recorded the decision at 13:00 UTC on 20 December 2026. It became available at 13:01 and is due for review at 13:45. `recorded` indicates a matching record. `expired` shows the next review becoming due.

在仓库的 `go/` 目录运行。首先复算默认材料，再逐个运行签名和变更反例。已有独立工作台二进制时可替换 `go run ./cmd/catchclaw-workbench`。

Run from `go/`. Evaluate the default material and then exercise the independent comparisons. A standalone workbench binary can replace `go run ./cmd/catchclaw-workbench`.

```sh
go run ./cmd/catchclaw-workbench --analyze governance --input internal/enterprise/governance/sample.json
go test -count=1 -v -run 'TestIndependentFixtures|TestMaterialAndVersionChanges' ./internal/enterprise/governance
go test -count=3 -shuffle=on -cover ./internal/enterprise/governance
go vet ./internal/enterprise/governance
```

## 如何处理结果 · Reading a disposition

优先查看 `state`、`reason` 和双语 `action`。`signature_state` 单独说明验签结果。即使 `trusted`，范围、身份、证据和日期仍需核对。没有可信且适用的决定时，不显示未经核实的签批人和签署内容。

Read `state`, `reason` and the bilingual `action` first. `signature_state` describes signature verification alone. A trusted signature still requires independent actor, scope, timing and evidence checks. An invalid or unavailable record does not expose unverified decision fields.

| 场景 / Scenario | 状态 / State | 验签 / Signature | 复核结果 / Review |
| --- | --- | --- | --- |
| `default` | `recorded` | `trusted` | 已记录，保留两项失败和一个未知组 / two failures and one unknown group remain |
| `unsigned` · `late-review` | `pending` | `missing` | 记录缺失或尚不可知 / absent or not yet available |
| `rejected` | `rejected` | `trusted` | 拒绝接受，处理后重审 / address the rejection and resubmit |
| `expired` | `expired` | `trusted` | 到期即复审 / renewal is due at the exact deadline |
| `actor-change` · `scope-change` · `premature` | `invalid` | `trusted` | 声明身份不符、范围错误或签署过早 / wrong actor, wrong scope or premature decision |
| `invalid-signature` · `due-change` · `decision-change` | `invalid` | `invalid` | 签名、复审日期或意见被改变 / signature, deadline or disposition altered |
| `owner-change` · `provider-change` · `purpose-change` | `changed` | `trusted` | 仅对应责任方、供应商或用途变动 / only the declared owner, provider or use changes |
| `evidence-change` | `changed` | `trusted` | 替换评测回执，计数不变 / new evidence reference, unchanged counts |
| `group-change` | `changed` | `trusted` | 5 个样例，2 个家族，仍有两项失败 / 5 samples, 2 families, both failures retained |
| `release-change` | `changed` | `trusted` | 模型版本更新，仍有 1 项误放 / new model, one false allow remains |
| `policy-change` | `changed` | `trusted` | 策略更新，仍有 1 项误拦 / new policy, one legitimate request remains blocked |
| `incomplete` | `changed` | `trusted` | 缺证 1 项，未知 2 组，待查影响 3 项 / one evidence gap, two unknown groups, three impacts |
| `revoked` | `blocked` | `not_checked` | 评测后撤回授权，不返回评测明细 / withdrawal after evaluation, evaluation rows withheld |

## 输入和签名边界 · Input and signature boundaries

[本地计算](../../go/internal/enterprise/governance/evaluate.go) 使用 `Sample()`、`Scenario(name)` 和 `Evaluate(raw)`。后两者须检查返回错误。仅接收一份 4 MiB 以内的 `catchclaw.governance-input/v1` 合成 UTF-8 JSON。字段使用不透明引用，禁止放入真实身份、提示词、工单正文、凭据和签名密钥。未知字段、重复键、额外文档、跨范围输入和无法选择的基线均返回错误，不产生部分报告。

Use the Go API to obtain a fresh example, select a scenario or evaluate one input. Check errors from `Scenario` and `Evaluate`. The input limit is 4 MiB. Keep identity, prompts, case text, credentials and signing keys out of the document. Duplicate keys, unknown fields, extra documents, foreign inputs and unknown baselines produce no partial report. The result schema is `catchclaw.governance/v1`.

1. `regression` 必须包含 [#140](https://github.com/Coff0xc/catchclaw/issues/140) 的原始合成投影。不能传入历史报告或另一个回放包。每次从头复算所有基线，再按完整 `baseline_id` 取出本次待审查的分组和逐项结果。租户、区域、环境必须精确相同。
2. 所有时间按 UTC。评测 `known_at` 不晚于治理复核 `at`，治理复核 `at` 不晚于 `known_at`。核验回归材料转用许可和两个当前时点的有效期。原评测有效、后来被撤回时也停止显示受保护明细。缺记录或在两个截止时点尚不可用的记录保持待审。
3. [签名核验](../../go/internal/enterprise/governance/review.go) 复用仓库的 [attestation.Verify](../../go/pkg/catchclaw/attestation/attestation.go) 和 [Go Ed25519](https://pkg.go.dev/crypto/ed25519#Verify)。签署对象是 [规范化](../../go/pkg/catchclaw/evidence/canonical.go) 的 `review.body`，含演练专用格式、范围、记录号、签批方、决定、签署时间、知悉时间、复审日期与评测快照。签名时间还必须与记录一致。
4. 仅信任演练专用固定公钥 `ed25519:3b68847b7709b4a7`，拒绝输入自带公钥。声明的签批方须匹配固定身份，且独立于服务责任人、供应商、授权人、来源方和评测复核人。签署须晚于材料知悉时间，复审日期须晚于签署。拒绝意见不会因时间过去而转为接受。
5. `changes` 逐项列出变更字段。比较完整材料、计划、事实、配置、分组、影响和限制。即使只变更对照基线或重复送达一行，仍需重审原始文件。纯 JSON 排版或界面建议翻译不影响事实。旧决定以 `decision.reviewed` 保存已签署的版本和数字。对照当前 `summary` 和 `baseline` 检查差异。

The evaluator recomputes the original synthetic regression source, including all comparison baselines, and selects one exact baseline for display. A prior report or replay packet is unsupported. Tenant, region and environment must match. The evaluation must be known by the current review time. Both review cutoffs must still have permission to use the material. A later withdrawal can suppress the evaluation rows.

The canonical signed body covers the scope, actor, decision, dates and complete evaluation snapshot. Verification uses the repository verifier with one synthetic public key. Embedded keys are refused. The identity must match the trusted synthetic principal and be independent of the owner, provider, permit issuer, data sources and labeling reviewers. Signing follows the evaluation knowledge cutoff. Renewal follows signing. An old rejection stays rejected.

`changes` compares the original document, plan, facts, release configuration, groups, impacts and limitations. A changed comparator or repeated row still changes the reviewed export, even if counts stay identical. JSON formatting and translated action copy are excluded from this distinction. Compare `decision.reviewed` to the current `summary` and `baseline`. Signature failures, wrong-scope records and premature reviews withhold the old record.

## 证据与适用范围 · Evidence and scope

[样例生成](../../go/internal/enterprise/governance/sample.go) 只读取固定的 [合成签署记录](../../go/internal/enterprise/governance/counterexamples.json) 和示例。仓库没有配套私钥，模块也没有签发、联网或外部写入入口。演练身份与真实自然人无关联。真实试点仍需客户另行确认适用范围、信任根、审阅职责、签署渠道和地区要求。

The example and counterexamples contain public verification material and synthetic records only. There is no corresponding private key, signer, network client or external write path in this module. A customer deployment still requires explicit scope, trust anchors, named responsibilities, an approved signing process and regional review.

- [独立复核测试](../../go/internal/enterprise/governance/review_test.go) 核对原始评测、签署生效和复审边界。Checks the original evaluation, issuance and renewal boundaries.
- [变化与授权测试](../../go/internal/enterprise/governance/changes_test.go) 核对重放、样本变化、角色分离和迟到撤权。Checks evidence drift, group changes, separation of duties and late withdrawal.
- [输入和验签测试](../../go/internal/enterprise/governance/validation_test.go) 核对替换密钥、篡改、重复字段、受限内容和输入上限。Checks key substitution, altered records, duplicate fields, excluded content and size limits.
