# 针对一条声明复核证据更正

[K-A6 · #196](https://github.com/Coff0xc/catchclaw/issues/196) 为[离线门禁摘要](review-summary.md)增加可选的逐项复核。原收据包含整包摘要。即使只追加不相关的检查，所有收据的哈希也可能变化。现在，重导档案、更改时间或更换收据都不能自行解除质疑。

复核的单位是一份已签名的质疑。若两人针对同一条声明提出不同意见，签署其中一项的更正只影响这一项。复核成功仍保留独立发布审查，不授权部署、关闭业务案件、写入客户系统或对外发送任何材料。

## 用本地合成样本验证

在仓库 `go/` 目录和已有依赖缓存的环境执行。集成测试编译实际的 `catchclaw` 和 `review-summary`，在测试临时目录生成合成快照和一次性密钥，签署复核后删除签名私钥，再用公钥重新验签。测试退出时清理临时目录。

```sh
export GOPROXY=off GOTOOLCHAIN=local
go test -mod=readonly -buildvcs=false -shuffle=on -count=3 \
  ./pkg/catchclaw/acceptance ./pkg/catchclaw/challenge \
  ./internal/enterprise/reviewsummary ./cmd/review-summary
go test -mod=readonly -buildvcs=false -tags reviewintegration -count=1 -v \
  -run '^TestNativeChallengeReviewOffline$' ./cmd/review-summary
```

合成声明要求同一网关组件的 `access.mode` 不等于 `anonymous`。原快照为 `token`，复核快照为 `mutual_tls`。两份档案均通过原策略，复核人须核对质疑和两份原件，判断差异是否回应质疑。程序能复算选中字段的变化，无法判断自由文本中的争论是否成立，也无法证明提交人已列出全部异议或现场配置确已生效。

## 接收方先固定信任与范围

沿用 `catchclaw.release-authorization/v1` 和现有严格模式。接收方独立配置产品、主体、已接受基线 ID、计划 ID、策略摘要、角色、主体标识及授权时段。基线与候选发布人、质疑人的公钥通过 `--trust` 传入。质疑人的签名及 `actor` 须匹配其 `challenge_reviewer` 授权。另用 `--correction-trust` 固定实际复核人的公钥，不能从档案内嵌公钥自动取得信任。复核人须在签署时和核验时均有有效的 `challenge_reviewer` 授权，授权主体一致，密钥与主体均独立于该质疑人及两位发布人。需由接收方维护唯一、稳定的人员标识及可信时钟。

本轮仅处理经 `--challenge` 明确提供的 `refutes` 或 `disagrees_with_fixture` 基线质疑。两份档案必须对应同一份固定计划和实际使用的覆盖配置。受支持声明仅有一个 `config` 验证器、一个在清单中唯一存在的组件、一个控制项和一条明确的配置路径。两份规范化证据包都必须自含。对两份签名档案分别执行原计划，要求争议收据与重算结果一致，且各自只引用一份本地、完整、无删改标记的内联 JSON 配置快照，达到 `verified / satisfied / accept_claim`。原件与更正件需具有相同来源、目标和生产者。更正观察必须晚于质疑，不能晚于候选档案。

只比较指定路径上的无歧义标量。接受非空且无首尾空白的字符串、布尔值及可精确表示的安全整数，按配置验证器实际比较的文本核对。大小写重名键、复合值、属性回退、不明组件、同一范围的多条快照、复合检查和其他验证器均保留待复核。后续支持其他验证器时需要先定义它们实际使用的差异字段。

## 准备、签署及独立复核

以下 Bash 示例使用受控合成输入。`inputs` 是只读档案目录，`operator` 是接收方独立管理的计划、授权与公钥目录，`review_key` 仅在复核人的隔离签署环境配置。若原计划使用覆盖配置，将 `--overlay "$operator/overlay.yaml"` 添加到数组中。所有输出都应使用新文件。请勿在处理不受信任变更的 CI 环境配置签名私钥。

```bash
set -eu
work=$(mktemp -d)
go build -mod=readonly -buildvcs=false -trimpath -o "$work/review-summary" ./cmd/review-summary
base=(--strict --authorization "$operator/authorization.json" --plan "$operator/plan.json"
      --baseline "$inputs/original.profile.json" --profile "$inputs/candidate.profile.json"
      --bundle "$inputs/candidate.bundle.json" --baseline-bundle "$inputs/original.bundle.json"
      --trust "$operator/baseline.pem" --trust "$operator/publisher.pem" --trust "$operator/objector.pem"
      --challenge "$inputs/objection.json")
review_held() {
  status=0
  "$work/review-summary" "${base[@]}" "$@" || status=$?
  test "$status" -eq 2
}
review_held --prepare-review "$work/draft.json" > "$work/pending.json"
```

先检查待签差异 `draft.json` 与原质疑、原收据及两份快照。依据 `original.item_id`、`corrected.item_id` 定位实际条目，沿已固定计划的配置路径核实变化。确认该差异足以回应这一条质疑后，复核人才可执行签署步骤。签署前重新计算差异，任何替换均会失败。

```bash
review_held --confirm-review "$work/draft.json" --review-key "$review_key" \
  --correction-trust "$operator/checker.pem" --review-out "$work/review.json" \
  > "$work/confirmed.json"
```

接收方独立重建上述 `base` 参数，使用独立公钥和签名旁证离线复核。此步骤无需私钥和草稿。可重复提供 `--challenge`、`--challenge-review` 与授权复核公钥，逐份核验。签署时只允许选择一条明确的质疑。

```bash
review_held --challenge-review "$work/review.json" --correction-trust "$operator/checker.pem" \
  --markdown-out "$work/summary.md" > "$work/summary.json"
```

### 如何判读

退出码沿用原契约。正常评估时，`0` 表示门禁接受，`1` 表示输入、验证、复算或输出失败并应停止使用本轮文件，`2` 表示已生成摘要且门禁未接受。上述合成流程的三次成功调用均为 `2`。请始终检查 `challenge_reviews` 的逐项状态，单看返回码无法知道质疑是否已解除。`number` 是外附 `--challenge` 的一基序号，`counts.challenges` 始终统计原始异议总数。

| 情形 | 状态或原因 |
| --- | --- |
| 仅改时间、换包装、追加无关项或改变同一快照的旁支字段 | `pending / no_relevant_change` |
| 补交第二份竞争快照、跨来源或换目标 | `ambiguous_evidence`、`observation_scope_changed` |
| 缺原件、原件摘要错配、收据无法重现 | `original_evidence_required`、`evidence_bundle_mismatch`、`receipt_replay_mismatch` |
| 超出首版可验证范围 | `different_claim_scope`、`unsupported_claim_verifier`、`ambiguous_claim_scope` |
| 只有差异、未署名、仅确认收悉 | `signed_review_required`、`unsigned_review`、`explicit_resolution_required` |
| 未独立固定公钥、授权失效、同人换钥 | `review_key_not_pinned`、`reviewer_grant_invalid`、`reviewer_not_independent` |
| 复核被改写、引用另一份差异、错质疑或重复复核 | `invalid_review_signature`、`reviewed_difference_mismatch`、`review_challenge_mismatch`、`ambiguous_review` |
| 完整核验命中 | `resolved / independent_correction_verified`，保留 `independent_release_review_required` 和其他未决阻断 |

严重输入错误会直接返回 `1`，包括原质疑与原收据错绑、签名档案不可信、非严格模式请求解除和签署时替换草稿。未知或缺失的复核材料不会把门禁改为通过。复核输入上限为每份草稿或旁证 32 KiB、每个证据包 64 MiB、最多 64 份复核和 32 把独立复核公钥。JSON 与 Markdown 只输出固定状态及序号。草稿和签名旁证包含可关联的摘要和密钥标识，低熵配置值仍可能由摘要推测，应按受限材料保管。

## 兼容变化与回退

旧版 `Profile`、`Receipt`、`Challenge` 和 `GateReport` 的签名正文保持不变，仍可验签。历史签名只证明当时的原件完整。新签名旁证 `catchclaw.challenge-review/v1` 绑定明确动作 `resolve_this_dispute`、签署时间、复核密钥及 `catchclaw.challenge-correction/v1` 差异。差异绑定原质疑正文摘要及签发密钥标识、计划、策略、声明、配置字段、前后签名档案正文及发布密钥标识、原始和更正收据、证据包、实际引用条目及选中值摘要。

新版本的常规 `acceptance.Gate` 和 `accept gate` 取消了旧版按时间及收据变化自动解除的行为。同样的输入过去可能通过，现在会因 `signed_challenge` 挂起。仅验签旧文件不会恢复旧裁决。回退时使用当前版本去掉全部更正选项，保留原质疑及严格输入，重新运行门禁即可恢复未决状态，无须改写或重新签发旧文件。不要用缺少此修正的旧二进制做新的发布判断。

[真实命令回归](../../go/cmd/review-summary/corrections_native_test.go) · [合成输入与签署流程](../../go/cmd/review-summary/corrections_test.go) · [差异、授权和历史兼容反例](../../go/cmd/review-summary/correction_cases_test.go)
